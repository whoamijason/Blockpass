use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use thiserror::Error;

use crate::crypto::format::{
    encode_hex, validate_document_envelope, DocumentHeader, FileKind, FormatError,
    CIPHERTEXT_OFFSET_V2, FORMAT_VERSION_V1, FORMAT_VERSION_V2, RATCHET_SLOT_OFFSET,
};
use crate::crypto::ratchet::{
    backoff_ms_for_failures, chain_step, verify_ratchet, RatchetError, TOKEN_LEN,
};
use crate::storage::{
    atomic_write_0600, backups::wipe_all_backups_for_vault, hardening::secure_wipe_file,
    legacy_attempts_path_for, open_regular_file_rw, read_regular_file, StorageError, VaultDirLock,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct LegacyAttemptRecord {
    vault_id: String,
    failed_attempts: u32,
    last_failure_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureOutcome {
    Remaining {
        failed: u32,
        max_attempts: u16,
        backoff_ms: u64,
    },
    SelfDestructed {
        wiped_files: usize,
    },
}

#[derive(Debug, Error)]
pub enum AttemptError {
    #[error("storage error (fail-closed — unlock refused): {0}")]
    Storage(#[from] StorageError),
    #[error("invalid vault format: {0}")]
    Format(#[from] FormatError),
    #[error("security integrity violation (fail-closed): {0}")]
    Tampered(String),
}

/// Read-only inspection of a vault's current attempt state (never modifies disk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAttemptInspection {
    pub header: DocumentHeader,
    pub failed_attempts: u32,
    pub remaining_attempts: u32,
    pub is_legacy_v1: bool,
}

/// Outcome of durably pre-burning an attempt BEFORE running Argon2id / decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreBurnOutcome {
    /// Self-destruct is disabled (`max_failed_attempts == 0`).
    Disabled,
    /// Attempt token was durably advanced and fsynced on disk before credential check.
    Burned {
        failed_after_burn: u32,
        remaining_after_burn: u32,
        max_attempts: u16,
        next_token: Option<[u8; TOKEN_LEN]>,
    },
    /// Remaining attempts were already 0 (e.g., process was killed mid-Argon2id on the final attempt).
    AlreadyExhausted,
}

fn read_legacy_v1_attempts(vault_path: &Path, vault_id: &[u8; 16]) -> Option<LegacyAttemptRecord> {
    let path = legacy_attempts_path_for(vault_path);
    let raw = read_regular_file(&path).ok()?;
    let rec: LegacyAttemptRecord = serde_json::from_slice(&raw).ok()?;
    if rec.vault_id == encode_hex(vault_id) {
        Some(rec)
    } else {
        None
    }
}

/// Securely wipes the legacy v1 `.vault.bpv.attempts` file if it still exists on disk.
pub fn wipe_legacy_attempts_file(vault_path: &Path) -> bool {
    let path = legacy_attempts_path_for(vault_path);
    if path.exists() {
        secure_wipe_file(&path).is_ok()
    } else {
        false
    }
}

/// Read-only inspection used by the Auth screen to report remaining attempts or tamper status.
pub fn inspect_vault_attempts(vault_path: &Path) -> Result<VaultAttemptInspection, AttemptError> {
    let raw = read_regular_file(vault_path)?;
    let env = validate_document_envelope(&raw)?;
    if env.header.kind != FileKind::Vault {
        return Err(AttemptError::Tampered(
            "File is not a Blockpass vault (backup or export files cannot be opened directly)."
                .into(),
        ));
    }

    match env.header.version {
        FORMAT_VERSION_V2 => {
            let token = env
                .current_token
                .ok_or_else(|| AttemptError::Tampered("missing v2 ratchet slot".into()))?;
            let status = verify_ratchet(
                &env.header.vault_id,
                &env.header.attempt_epoch,
                env.header.max_failed_attempts,
                &env.header.chain_anchor,
                &token,
            )
            .map_err(|e| AttemptError::Tampered(e.to_string()))?;

            Ok(VaultAttemptInspection {
                header: env.header,
                failed_attempts: u32::from(status.failed),
                remaining_attempts: u32::from(status.remaining),
                is_legacy_v1: false,
            })
        }
        FORMAT_VERSION_V1 => {
            if env.header.max_failed_attempts == 0 {
                return Ok(VaultAttemptInspection {
                    header: env.header,
                    failed_attempts: 0,
                    remaining_attempts: 0,
                    is_legacy_v1: true,
                });
            }
            let rec = read_legacy_v1_attempts(vault_path, &env.header.vault_id).ok_or_else(|| {
                AttemptError::Tampered(
                    "Legacy v1 attempts file is missing or modified externally; unlock refused (fail-closed)."
                        .into(),
                )
            })?;
            let max = u32::from(env.header.max_failed_attempts);
            let remaining = max.saturating_sub(rec.failed_attempts);
            Ok(VaultAttemptInspection {
                header: env.header,
                failed_attempts: rec.failed_attempts,
                remaining_attempts: remaining,
                is_legacy_v1: true,
            })
        }
        other => Err(AttemptError::Format(FormatError::UnsupportedVersion(other))),
    }
}

/// Durably pre-burns one attempt BEFORE verifying credentials, under an exclusive directory lock.
///
/// Security invariants:
/// 1. Refuses symlinks, read-only files/directories, or non-Vault file kinds (Fail-Closed).
/// 2. Validates the BLAKE3 hash-chain ratchet BEFORE touching credentials; any tampering aborts
///    immediately with 0 guesses allowed (Option A: strict fail-closed).
/// 3. Writes `T_{k+1} = step(T_k)` in-place at offset 142 and executes `fdatasync()` BEFORE
///    returning, preventing `chmod 400`, `SIGKILL`, and parallel-process bypasses.
pub fn pre_burn_attempt_locked(
    vault_path: &Path,
    _lock: &VaultDirLock,
) -> Result<(DocumentHeader, Vec<u8>, PreBurnOutcome), AttemptError> {
    let mut file = open_regular_file_rw(vault_path)?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(StorageError::Io)?;

    let env = validate_document_envelope(&raw)?;
    let header = env.header.clone();
    if header.kind != FileKind::Vault {
        return Err(AttemptError::Tampered(
            "Refused to open a non-vault file (backups and exports cannot be opened directly as vaults)."
                .into(),
        ));
    }

    if header.version == FORMAT_VERSION_V2 {
        let current_token = env
            .current_token
            .ok_or_else(|| AttemptError::Tampered("missing v2 ratchet slot".into()))?;
        let status = verify_ratchet(
            &header.vault_id,
            &header.attempt_epoch,
            header.max_failed_attempts,
            &header.chain_anchor,
            &current_token,
        )
        .map_err(|e: RatchetError| AttemptError::Tampered(e.to_string()))?;

        if header.max_failed_attempts == 0 {
            return Ok((header, raw, PreBurnOutcome::Disabled));
        }

        if status.remaining == 0 {
            return Ok((header, raw, PreBurnOutcome::AlreadyExhausted));
        }

        let next_token = chain_step(&header.vault_id, &header.attempt_epoch, &current_token);
        file.seek(SeekFrom::Start(RATCHET_SLOT_OFFSET as u64))
            .map_err(StorageError::Io)?;
        file.write_all(&next_token).map_err(StorageError::Io)?;
        file.sync_data().map_err(StorageError::Io)?;

        raw[RATCHET_SLOT_OFFSET..CIPHERTEXT_OFFSET_V2].copy_from_slice(&next_token);

        return Ok((
            header,
            raw,
            PreBurnOutcome::Burned {
                failed_after_burn: u32::from(status.failed) + 1,
                remaining_after_burn: u32::from(status.remaining) - 1,
                max_attempts: status.max_attempts,
                next_token: Some(next_token),
            },
        ));
    }

    // Legacy v1 vault pre-burn path (for backward-compatible upgrade on first valid unlock).
    if header.max_failed_attempts == 0 {
        return Ok((header, raw, PreBurnOutcome::Disabled));
    }

    let rec = read_legacy_v1_attempts(vault_path, &header.vault_id).ok_or_else(|| {
        AttemptError::Tampered(
            "Legacy v1 attempts file is missing or modified externally; unlock refused (fail-closed)."
                .into(),
        )
    })?;

    let max = u32::from(header.max_failed_attempts);
    if rec.failed_attempts >= max {
        return Ok((header, raw, PreBurnOutcome::AlreadyExhausted));
    }

    let next_failed = rec.failed_attempts.saturating_add(1);
    let updated = LegacyAttemptRecord {
        vault_id: encode_hex(&header.vault_id),
        failed_attempts: next_failed,
        last_failure_unix: time::OffsetDateTime::now_utc().unix_timestamp(),
    };
    let bytes = serde_json::to_vec(&updated)
        .map_err(|e| AttemptError::Storage(StorageError::CorruptState(e.to_string())))?;
    let att_path = legacy_attempts_path_for(vault_path);
    // Fail-closed: if writing legacy attempts fails (chmod 400, dir 500, symlink), abort!
    atomic_write_0600(&att_path, &bytes)?;

    let max_attempts = header.max_failed_attempts;
    Ok((
        header,
        raw,
        PreBurnOutcome::Burned {
            failed_after_burn: next_failed,
            remaining_after_burn: max.saturating_sub(next_failed),
            max_attempts,
            next_token: None,
        },
    ))
}

/// Overwrites the local v2 ratchet token slot in-place to mirror authoritative Guardian state.
pub fn mirror_local_ratchet_token_locked(
    vault_path: &Path,
    new_token: &[u8; TOKEN_LEN],
    _lock: &VaultDirLock,
) -> Result<(), AttemptError> {
    let mut file = open_regular_file_rw(vault_path)?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(StorageError::Io)?;
    let env = validate_document_envelope(&raw)?;
    if env.header.version != FORMAT_VERSION_V2 || env.header.kind != FileKind::Vault {
        return Ok(());
    }
    // Verify the mirrored token belongs to the vault's authenticated chain before writing.
    verify_ratchet(
        &env.header.vault_id,
        &env.header.attempt_epoch,
        env.header.max_failed_attempts,
        &env.header.chain_anchor,
        new_token,
    )
    .map_err(|e| AttemptError::Tampered(e.to_string()))?;

    file.seek(SeekFrom::Start(RATCHET_SLOT_OFFSET as u64))
        .map_err(StorageError::Io)?;
    file.write_all(new_token).map_err(StorageError::Io)?;
    file.sync_data().map_err(StorageError::Io)?;
    Ok(())
}

/// Finalizes a failed standalone attempt after `pre_burn_attempt_locked`.
/// Triggers irreversible wipe immediately if remaining attempts reached 0.
pub fn finalize_failed_attempt(
    vault_path: &Path,
    vault_id: &[u8; 16],
    burn: PreBurnOutcome,
) -> Result<Option<FailureOutcome>, StorageError> {
    match burn {
        PreBurnOutcome::Disabled => Ok(None),
        PreBurnOutcome::AlreadyExhausted => {
            let wiped_files = execute_self_destruct(vault_path, vault_id)?;
            Ok(Some(FailureOutcome::SelfDestructed { wiped_files }))
        }
        PreBurnOutcome::Burned {
            failed_after_burn,
            remaining_after_burn,
            max_attempts,
            ..
        } => {
            if remaining_after_burn == 0 {
                let wiped_files = execute_self_destruct(vault_path, vault_id)?;
                Ok(Some(FailureOutcome::SelfDestructed { wiped_files }))
            } else {
                Ok(Some(FailureOutcome::Remaining {
                    failed: failed_after_burn,
                    max_attempts,
                    backoff_ms: backoff_ms_for_failures(failed_after_burn),
                }))
            }
        }
    }
}

/// Writes a legacy v1 attempts file strictly for backward-compatibility migration tests.
pub fn write_legacy_v1_attempts_for_test(
    vault_path: &Path,
    vault_id: &[u8; 16],
    failed_attempts: u32,
) -> Result<(), StorageError> {
    let rec = LegacyAttemptRecord {
        vault_id: encode_hex(vault_id),
        failed_attempts,
        last_failure_unix: 0,
    };
    let bytes = serde_json::to_vec(&rec).map_err(|e| StorageError::CorruptState(e.to_string()))?;
    atomic_write_0600(&legacy_attempts_path_for(vault_path), &bytes)
}

/// Permanently wipes the vault, all its encrypted backups, temp files, and any legacy attempt tracker.
pub fn execute_self_destruct(
    vault_path: &Path,
    vault_id: &[u8; 16],
) -> Result<usize, StorageError> {
    let mut wiped = 0usize;

    // 1. Wipe all backups associated with this vault_id first (closes backup bypass).
    wiped += wipe_all_backups_for_vault(vault_path, vault_id)?;

    // 2. Wipe main vault file.
    if vault_path.exists() && secure_wipe_file(vault_path).is_ok() {
        wiped += 1;
    }

    // 3. Wipe legacy v1 attempt counter file if present.
    if wipe_legacy_attempts_file(vault_path) {
        wiped += 1;
    }

    // 4. Clean any leftover temp files in vault directory.
    if let Some(parent) = vault_path.parent() {
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name.starts_with(".blockpass.tmp.") && secure_wipe_file(&p).is_ok() {
                        wiped += 1;
                    }
                }
            }
        }
    }

    Ok(wiped)
}
