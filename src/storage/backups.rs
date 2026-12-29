use std::fs;
use std::path::{Path, PathBuf};

use crate::crypto::format::{encode_hex, DocumentHeader, FileKind, KdfParams, SALT_LEN};
use crate::crypto::ratchet::RatchetMaterial;
use crate::crypto::{open_document_with_key, peek_header, seal_v2_with_key, MasterKey};
use crate::storage::{
    atomic_write_0600, backups_dir_for, ensure_secure_dir, hardening::secure_wipe_file,
    read_regular_file, StorageError,
};

pub const MAX_BACKUPS_PER_VAULT: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    pub path: PathBuf,
    pub timestamp_unix: i64,
    pub size_bytes: u64,
}

/// Creates a rotated encrypted backup snapshot sealed strictly as `FileKind::Backup`.
///
/// Using a domain-separated `FileKind::Backup` inside the AEAD AAD guarantees that copying
/// a `.bak` file over `vault.bpv` can NEVER be used to reset the vault's attempt ratchet.
pub fn create_encrypted_backup(
    vault_path: &Path,
    vault_id: &[u8; 16],
    master_key: &MasterKey,
) -> Result<Option<PathBuf>, StorageError> {
    if !vault_path.exists() {
        return Ok(None);
    }
    let raw = read_regular_file(vault_path)?;
    let (header, plaintext) = open_document_with_key(FileKind::Vault, &raw, master_key)
        .map_err(|e| StorageError::InvalidBackup(format!("failed to authenticate vault for backup: {e}")))?;
    if &header.vault_id != vault_id {
        return Err(StorageError::InvalidBackup(
            "vault ID mismatch while creating backup".into(),
        ));
    }

    let (_, backup_doc) = seal_v2_with_key(
        FileKind::Backup,
        header.vault_id,
        header.max_failed_attempts,
        header.protection_flags,
        header.kdf,
        header.salt,
        RatchetMaterial::DISABLED,
        master_key,
        &plaintext,
    )
    .map_err(|e| StorageError::InvalidBackup(format!("failed to seal backup: {e}")))?;

    let dir = backups_dir_for(vault_path);
    ensure_secure_dir(&dir)?;

    let prefix = encode_hex(vault_id);
    let now_ms = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    let filename = format!("{prefix}.{now_ms}.bak");
    let dest = dir.join(filename);

    atomic_write_0600(&dest, &backup_doc)?;
    prune_old_backups(vault_path, vault_id)?;
    Ok(Some(dest))
}

/// Re-encrypts all existing backups for `vault_id` under a rotated master key and salt,
/// so compromised previous credentials can no longer decrypt local backups and all
/// backups remain immediately restorable with the active session key.
#[allow(clippy::too_many_arguments)]
pub fn reencrypt_backups_for_rotation(
    vault_path: &Path,
    vault_id: &[u8; 16],
    old_key: &MasterKey,
    new_key: &MasterKey,
    new_salt: [u8; SALT_LEN],
    new_kdf: KdfParams,
    new_max_failed_attempts: u16,
    protection_flags: u8,
) -> Result<(), StorageError> {
    let items = list_backups(vault_path, vault_id)?;
    for item in items {
        let Ok(raw) = read_regular_file(&item.path) else {
            continue;
        };
        // Support both v2 FileKind::Backup and legacy v1 FileKind::Vault backups.
        let decrypted = open_document_with_key(FileKind::Backup, &raw, old_key)
            .or_else(|_| open_document_with_key(FileKind::Vault, &raw, old_key));
        if let Ok((hdr, plaintext)) = decrypted {
            if &hdr.vault_id != vault_id {
                continue;
            }
            if let Ok((_, re_sealed)) = seal_v2_with_key(
                FileKind::Backup,
                *vault_id,
                new_max_failed_attempts,
                protection_flags,
                new_kdf,
                new_salt,
                RatchetMaterial::DISABLED,
                new_key,
                &plaintext,
            ) {
                let _ = atomic_write_0600(&item.path, &re_sealed);
            }
        }
    }
    Ok(())
}

/// Lists encrypted backups belonging to `vault_id`, sorted newest first.
pub fn list_backups(vault_path: &Path, vault_id: &[u8; 16]) -> Result<Vec<BackupInfo>, StorageError> {
    let dir = backups_dir_for(vault_path);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let prefix = format!("{}.", encode_hex(vault_id));
    let mut items = Vec::new();

    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with(&prefix) || !name.ends_with(".bak") {
            continue;
        }
        let middle = &name[prefix.len()..name.len() - 4];
        let ts_ms = middle.parse::<i128>().unwrap_or(0);
        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        items.push(BackupInfo {
            path,
            timestamp_unix: (ts_ms / 1000) as i64,
            size_bytes,
        });
    }

    // Sort newest first by filename timestamp descending.
    items.sort_by(|a, b| b.path.cmp(&a.path));
    Ok(items)
}

fn prune_old_backups(vault_path: &Path, vault_id: &[u8; 16]) -> Result<(), StorageError> {
    let items = list_backups(vault_path, vault_id)?;
    if items.len() > MAX_BACKUPS_PER_VAULT {
        for old in &items[MAX_BACKUPS_PER_VAULT..] {
            let _ = secure_wipe_file(&old.path);
        }
    }
    Ok(())
}

/// Decrypts an encrypted backup (supporting both v2 `FileKind::Backup` and legacy v1 `FileKind::Vault`
/// snapshots) after validating its header and matching `vault_id`.
pub fn decrypt_backup_with_key(
    backup_path: &Path,
    expected_vault_id: &[u8; 16],
    master_key: &MasterKey,
) -> Result<(DocumentHeader, zeroize::Zeroizing<Vec<u8>>), StorageError> {
    let bytes = read_regular_file(backup_path)?;
    let header = peek_header(&bytes).map_err(|e| StorageError::InvalidBackup(e.to_string()))?;
    if &header.vault_id != expected_vault_id {
        return Err(StorageError::InvalidBackup(
            "backup belongs to a different vault".into(),
        ));
    }
    match header.kind {
        FileKind::Backup => open_document_with_key(FileKind::Backup, &bytes, master_key)
            .map_err(|e| StorageError::InvalidBackup(e.to_string())),
        FileKind::Vault => open_document_with_key(FileKind::Vault, &bytes, master_key)
            .map_err(|e| StorageError::InvalidBackup(e.to_string())),
        FileKind::Export => Err(StorageError::InvalidBackup(
            "file is an export (.bpe), not a vault backup".into(),
        )),
    }
}

/// Securely destroys ALL encrypted backups associated with `vault_id` (used on self-destruct).
/// Also inspects any `.bak` file in the backup directory whose BLKP header matches `vault_id`
/// in case a backup was renamed manually.
pub fn wipe_all_backups_for_vault(
    vault_path: &Path,
    vault_id: &[u8; 16],
) -> Result<usize, StorageError> {
    let dir = backups_dir_for(vault_path);
    if !dir.exists() {
        return Ok(0);
    }
    let prefix = format!("{}.", encode_hex(vault_id));
    let mut wiped = 0usize;

    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let matches_name = name.starts_with(&prefix) && name.ends_with(".bak");
        let matches_header = if !matches_name && name.ends_with(".bak") {
            read_regular_file(&path)
                .ok()
                .and_then(|raw| peek_header(&raw).ok())
                .is_some_and(|h| &h.vault_id == vault_id)
        } else {
            false
        };
        if (matches_name || matches_header) && secure_wipe_file(&path).is_ok() {
            wiped += 1;
        }
    }
    Ok(wiped)
}
