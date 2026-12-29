pub mod attempts;
pub mod backups;
pub mod hardening;

use directories::ProjectDirs;
use rand::{rngs::OsRng, RngCore};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::crypto::format::{encode_hex, MAX_DOCUMENT_LEN};
use crate::storage::hardening::sync_dir;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("following symbolic links is refused for security")]
    SymlinkRefused,
    #[error("file exceeds maximum safe size limit")]
    FileTooLarge,
    #[error("invalid backup: {0}")]
    InvalidBackup(String),
    #[error("corrupted local state: {0}")]
    CorruptState(String),
}

/// Exclusive BSD `flock(LOCK_EX)` held on a vault's parent directory.
///
/// Locking the directory inode rather than `vault.bpv` directly guarantees mutual
/// exclusion across both in-place `pwrite` ratchet updates AND atomic `rename`
/// replacements, closing multi-process race conditions without creating dotfiles.
pub struct VaultDirLock {
    _dir_file: File,
}

impl VaultDirLock {
    pub fn acquire_for_vault(vault_path: &Path) -> Result<Self, StorageError> {
        let parent = vault_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Self::acquire_dir(parent)
    }

    pub fn acquire_dir(dir: &Path) -> Result<Self, StorageError> {
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() {
            return Err(StorageError::SymlinkRefused);
        }
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)?;
        let rc = unsafe { libc::flock(dir_file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(StorageError::Io(std::io::Error::last_os_error()));
        }
        Ok(Self {
            _dir_file: dir_file,
        })
    }
}

impl Drop for VaultDirLock {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self._dir_file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn default_vault_path() -> PathBuf {
    if let Some(dirs) = ProjectDirs::from("", "", "blockpass") {
        return dirs.data_dir().join("vault.bpv");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("blockpass")
            .join("vault.bpv");
    }
    PathBuf::from("blockpass-vault.bpv")
}

pub fn backups_dir_for(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("backups")
}

/// Legacy v1 attempts path retained strictly for v1 -> v2 migration and secure cleanup.
/// BLKP v2 vaults NEVER create or rely on this file.
pub fn legacy_attempts_path_for(vault_path: &Path) -> PathBuf {
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = vault_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("vault.bpv");
    parent.join(format!(".{stem}.attempts"))
}

pub fn ensure_secure_dir(dir: &Path) -> Result<(), StorageError> {
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
    }
    // Enforce 0700 on leaf directory.
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() {
        return Err(StorageError::SymlinkRefused);
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Checks if a vault file has overly permissive permissions and returns a warning if tightened.
pub fn check_and_tighten_permissions(path: &Path) -> Result<Option<String>, StorageError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(StorageError::SymlinkRefused);
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        return Ok(Some(format!(
            "Insecure permissions ({mode:o}) detected on vault; automatically tightened to 600."
        )));
    }
    Ok(None)
}

/// Reads a regular file safely without following symlinks and enforcing MAX_DOCUMENT_LEN.
pub fn read_regular_file(path: &Path) -> Result<Vec<u8>, StorageError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(StorageError::SymlinkRefused);
    }
    if !meta.file_type().is_file() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    if meta.len() as usize > MAX_DOCUMENT_LEN {
        return Err(StorageError::FileTooLarge);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    std::io::Read::read_to_end(&mut file, &mut buf)?;
    Ok(buf)
}

/// Opens a regular file read+write without following symlinks and enforcing MAX_DOCUMENT_LEN.
pub fn open_regular_file_rw(path: &Path) -> Result<File, StorageError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(StorageError::SymlinkRefused);
    }
    if !meta.file_type().is_file() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    if meta.len() as usize > MAX_DOCUMENT_LEN {
        return Err(StorageError::FileTooLarge);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    Ok(file)
}

/// Atomically writes `data` to `path` with mode `0600`, `O_NOFOLLOW`, `fsync(file)`, `rename`, and `fsync(dir)`.
pub fn atomic_write_0600(path: &Path, data: &[u8]) -> Result<(), StorageError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_secure_dir(parent)?;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(StorageError::SymlinkRefused);
        }
    }

    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let tmp_path = parent.join(format!(".blockpass.tmp.{}", encode_hex(&suffix)));

    let write_res = (|| -> Result<(), StorageError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    let _ = sync_dir(parent);
    Ok(())
}
