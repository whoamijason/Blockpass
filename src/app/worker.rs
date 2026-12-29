use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use zeroize::Zeroizing;

use crate::crypto::format::{
    DocumentHeader, FileKind, KdfParams, FLAG_GUARDIAN, FLAG_NONE, FORMAT_VERSION_V1,
    FORMAT_VERSION_V2, VAULT_ID_LEN,
};
use crate::crypto::ratchet::{generate_ratchet, verify_ratchet, RatchetMaterial};
use crate::crypto::{
    combine_guarded_master_key, derive_master_key, open_document, open_document_with_key,
    peek_envelope, peek_header, random_salt, random_vault_id, seal_new_document, seal_v2_with_key,
    split_password_key, CryptoError, MasterKey,
};
use crate::domain::VaultPayload;
use crate::guardian::client::{GuardianClient, GuardianClientError};
use crate::guardian::protocol::GuardianResponse;
use crate::storage::attempts::{
    execute_self_destruct, finalize_failed_attempt, mirror_local_ratchet_token_locked,
    pre_burn_attempt_locked, wipe_legacy_attempts_file, FailureOutcome, PreBurnOutcome,
};
use crate::storage::backups::{
    create_encrypted_backup, decrypt_backup_with_key, list_backups, reencrypt_backups_for_rotation,
    BackupInfo,
};
use crate::storage::{
    atomic_write_0600, check_and_tighten_permissions, ensure_secure_dir, open_regular_file_rw,
    read_regular_file, VaultDirLock,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptScope {
    Export,
    Import,
    RotateCredentials,
    UpdatePolicy,
}

pub enum WorkerRequest {
    CreateVault {
        req_id: u64,
        vault_path: PathBuf,
        username: Zeroizing<String>,
        password: Zeroizing<String>,
        max_failed_attempts: u16,
        kdf: KdfParams,
        guardian: GuardianClient,
        prefer_standalone: bool,
    },
    UnlockVault {
        req_id: u64,
        vault_path: PathBuf,
        username: Zeroizing<String>,
        password: Zeroizing<String>,
        guardian: GuardianClient,
    },
    SaveVault {
        req_id: u64,
        vault_path: PathBuf,
        header: DocumentHeader,
        master_key: MasterKey,
        payload: VaultPayload,
        create_backup_first: bool,
        success_note: String,
    },
    UpdateSecurityPolicy {
        req_id: u64,
        vault_path: PathBuf,
        header: DocumentHeader,
        active_username: Zeroizing<String>,
        confirm_password: Zeroizing<String>,
        expected_key: MasterKey,
        new_max_failed_attempts: u16,
        payload: VaultPayload,
        guardian: GuardianClient,
        success_note: String,
    },
    ExportVault {
        req_id: u64,
        vault_path: PathBuf,
        vault_header: DocumentHeader,
        export_path: PathBuf,
        active_username: Zeroizing<String>,
        confirm_password: Zeroizing<String>,
        expected_key: MasterKey,
        kdf: KdfParams,
        payload: VaultPayload,
        guardian: GuardianClient,
    },
    InspectImport {
        req_id: u64,
        vault_path: PathBuf,
        vault_header: DocumentHeader,
        import_path: PathBuf,
        username: Zeroizing<String>,
        password: Zeroizing<String>,
        guardian: GuardianClient,
    },
    RotateCredentials {
        req_id: u64,
        vault_path: PathBuf,
        old_header: DocumentHeader,
        current_username: Zeroizing<String>,
        current_password: Zeroizing<String>,
        expected_key: MasterKey,
        new_username: Zeroizing<String>,
        new_password: Zeroizing<String>,
        max_failed_attempts: u16,
        kdf: KdfParams,
        payload: VaultPayload,
        guardian: GuardianClient,
    },
    RestoreBackup {
        req_id: u64,
        vault_path: PathBuf,
        backup_path: PathBuf,
        expected_vault_id: [u8; VAULT_ID_LEN],
        current_header: DocumentHeader,
        current_key: MasterKey,
    },
    Shutdown,
}

pub enum WorkerResponse {
    VaultOpened {
        req_id: u64,
        header: DocumentHeader,
        master_key: MasterKey,
        username: Zeroizing<String>,
        payload: VaultPayload,
        warnings: Vec<String>,
        backups: Vec<BackupInfo>,
        created: bool,
    },
    AuthFailed {
        req_id: u64,
        message: String,
        outcome: Option<FailureOutcome>,
    },
    VaultSaved {
        req_id: u64,
        header: DocumentHeader,
        backups: Vec<BackupInfo>,
        note: String,
    },
    ExportDone {
        req_id: u64,
        header: DocumentHeader,
        path: PathBuf,
        entry_count: usize,
    },
    ImportDecrypted {
        req_id: u64,
        payload: VaultPayload,
    },
    CredentialsRotated {
        req_id: u64,
        header: DocumentHeader,
        master_key: MasterKey,
        new_username: Zeroizing<String>,
        backups: Vec<BackupInfo>,
    },
    BackupRestored {
        req_id: u64,
        header: DocumentHeader,
        payload: VaultPayload,
        backups: Vec<BackupInfo>,
    },
    CredentialAttemptFailed {
        req_id: u64,
        scope: AttemptScope,
        message: String,
        outcome: Option<FailureOutcome>,
    },
    OpError {
        req_id: u64,
        message: String,
    },
}

pub struct CryptoWorker {
    tx: Sender<WorkerRequest>,
    rx: Receiver<WorkerResponse>,
    handle: Option<thread::JoinHandle<()>>,
}

impl CryptoWorker {
    pub fn spawn() -> Self {
        let (req_tx, req_rx) = mpsc::channel::<WorkerRequest>();
        let (resp_tx, resp_rx) = mpsc::channel::<WorkerResponse>();

        let handle = thread::Builder::new()
            .name("blockpass-crypto-worker".into())
            .spawn(move || {
                while let Ok(req) = req_rx.recv() {
                    if matches!(req, WorkerRequest::Shutdown) {
                        break;
                    }
                    let resp = handle_request(req);
                    if resp_tx.send(resp).is_err() {
                        break;
                    }
                }
            })
            .expect("failed to spawn crypto worker thread");

        Self {
            tx: req_tx,
            rx: resp_rx,
            handle: Some(handle),
        }
    }

    pub fn send(&self, req: WorkerRequest) -> Result<(), String> {
        self.tx
            .send(req)
            .map_err(|_| "crypto worker is unavailable".into())
    }

    pub fn try_recv(&self) -> Option<WorkerResponse> {
        self.rx.try_recv().ok()
    }
}

impl Drop for CryptoWorker {
    fn drop(&mut self) {
        let _ = self.tx.send(WorkerRequest::Shutdown);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn format_failure_message(prefix: &str, outcome: &Option<FailureOutcome>) -> String {
    match outcome {
        Some(FailureOutcome::SelfDestructed { wiped_files }) => format!(
            "Attempt limit reached. The vault and all local backups were permanently deleted ({wiped_files} files)."
        ),
        Some(FailureOutcome::Remaining {
            failed,
            max_attempts,
            ..
        }) if *max_attempts > 0 => {
            let left = u32::from(*max_attempts).saturating_sub(*failed);
            format!("{prefix} {left} attempt(s) remaining before vault deletion.")
        }
        _ => prefix.to_string(),
    }
}

fn format_guardian_unavailable(err: &GuardianClientError) -> String {
    format!(
        "{err}. This vault is bound to blockpassd (fail-closed). Start it with: sudo systemctl start blockpassd.socket"
    )
}

/// Reads the current live ratchet state from `vault.bpv` so saves/restores never reset burned attempts.
fn preserve_current_ratchet(
    vault_path: &Path,
    fallback_header: &DocumentHeader,
) -> Result<RatchetMaterial, String> {
    if fallback_header.max_failed_attempts == 0 {
        return Ok(RatchetMaterial::DISABLED);
    }
    let raw = read_regular_file(vault_path).map_err(|e| format!("failed to read vault state: {e}"))?;
    let env = peek_envelope(&raw).map_err(|e| format!("invalid vault envelope: {e}"))?;
    if env.header.version == FORMAT_VERSION_V2
        && env.header.vault_id == fallback_header.vault_id
        && env.header.max_failed_attempts == fallback_header.max_failed_attempts
    {
        if let Some(token) = env.current_token {
            verify_ratchet(
                &env.header.vault_id,
                &env.header.attempt_epoch,
                env.header.max_failed_attempts,
                &env.header.chain_anchor,
                &token,
            )
            .map_err(|e| e.to_string())?;
            return Ok(RatchetMaterial {
                attempt_epoch: env.header.attempt_epoch,
                chain_anchor: env.header.chain_anchor,
                current_token: token,
            });
        }
    }
    generate_ratchet(
        &fallback_header.vault_id,
        fallback_header.max_failed_attempts,
    )
    .map_err(|e| e.to_string())
}

pub fn handle_request(req: WorkerRequest) -> WorkerResponse {
    match req {
        WorkerRequest::CreateVault {
            req_id,
            vault_path,
            username,
            password,
            max_failed_attempts,
            kdf,
            guardian,
            prefer_standalone,
        } => handle_create_vault(
            req_id,
            vault_path,
            username,
            password,
            max_failed_attempts,
            kdf,
            guardian,
            prefer_standalone,
        ),

        WorkerRequest::UnlockVault {
            req_id,
            vault_path,
            username,
            password,
            guardian,
        } => handle_unlock_vault(req_id, vault_path, username, password, guardian),

        WorkerRequest::SaveVault {
            req_id,
            vault_path,
            header,
            master_key,
            payload,
            create_backup_first,
            success_note,
        } => handle_save_vault(
            req_id,
            vault_path,
            header,
            master_key,
            payload,
            create_backup_first,
            success_note,
        ),

        WorkerRequest::UpdateSecurityPolicy {
            req_id,
            vault_path,
            header,
            active_username,
            confirm_password,
            expected_key,
            new_max_failed_attempts,
            payload,
            guardian,
            success_note,
        } => handle_update_policy(
            req_id,
            vault_path,
            header,
            active_username,
            confirm_password,
            expected_key,
            new_max_failed_attempts,
            payload,
            guardian,
            success_note,
        ),

        WorkerRequest::ExportVault {
            req_id,
            vault_path,
            vault_header,
            export_path,
            active_username,
            confirm_password,
            expected_key,
            kdf,
            payload,
            guardian,
        } => handle_export_vault(
            req_id,
            vault_path,
            vault_header,
            export_path,
            active_username,
            confirm_password,
            expected_key,
            kdf,
            payload,
            guardian,
        ),

        WorkerRequest::InspectImport {
            req_id,
            vault_path,
            vault_header,
            import_path,
            username,
            password,
            guardian,
        } => handle_inspect_import(
            req_id,
            vault_path,
            vault_header,
            import_path,
            username,
            password,
            guardian,
        ),

        WorkerRequest::RotateCredentials {
            req_id,
            vault_path,
            old_header,
            current_username,
            current_password,
            expected_key,
            new_username,
            new_password,
            max_failed_attempts,
            kdf,
            payload,
            guardian,
        } => handle_rotate_credentials(
            req_id,
            vault_path,
            old_header,
            current_username,
            current_password,
            expected_key,
            new_username,
            new_password,
            max_failed_attempts,
            kdf,
            payload,
            guardian,
        ),

        WorkerRequest::RestoreBackup {
            req_id,
            vault_path,
            backup_path,
            expected_vault_id,
            current_header,
            current_key,
        } => handle_restore_backup(
            req_id,
            vault_path,
            backup_path,
            expected_vault_id,
            current_header,
            current_key,
        ),

        WorkerRequest::Shutdown => unreachable!(),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_create_vault(
    req_id: u64,
    vault_path: PathBuf,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    max_failed_attempts: u16,
    kdf: KdfParams,
    guardian: GuardianClient,
    prefer_standalone: bool,
) -> WorkerResponse {
    let payload = VaultPayload::default();
    let serialized = match serde_json::to_vec(&payload) {
        Ok(b) => Zeroizing::new(b),
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to serialize vault: {e}"),
            }
        }
    };

    if let Some(parent) = vault_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Err(e) = ensure_secure_dir(parent) {
            return WorkerResponse::AuthFailed {
                req_id,
                message: format!("failed to prepare vault directory: {e}"),
                outcome: None,
            };
        }
    }
    let _lock = match VaultDirLock::acquire_for_vault(&vault_path) {
        Ok(l) => l,
        Err(e) => {
            return WorkerResponse::AuthFailed {
                req_id,
                message: format!("failed to lock vault directory: {e}"),
                outcome: None,
            }
        }
    };

    let vault_id = random_vault_id();
    let salt = random_salt();
    let ratchet = match generate_ratchet(&vault_id, max_failed_attempts) {
        Ok(r) => r,
        Err(e) => {
            return WorkerResponse::AuthFailed {
                req_id,
                message: e.to_string(),
                outcome: None,
            }
        }
    };

    let pwd_key = match derive_master_key(&username, &password, &salt, kdf) {
        Ok(k) => k,
        Err(e) => {
            return WorkerResponse::AuthFailed {
                req_id,
                message: e.to_string(),
                outcome: None,
            }
        }
    };

    let use_guardian = !prefer_standalone && guardian.is_available();
    let (master_key, protection_flags) = if use_guardian {
        let (auth_verifier, client_share) = split_password_key(&pwd_key);
        match guardian.create_guard(
            vault_id,
            max_failed_attempts,
            ratchet.attempt_epoch,
            ratchet.chain_anchor,
            ratchet.current_token,
            auth_verifier,
        ) {
            Ok(GuardianResponse::GuardCreated { guardian_pepper }) => (
                combine_guarded_master_key(&client_share, &guardian_pepper),
                FLAG_GUARDIAN,
            ),
            Ok(GuardianResponse::Error { message }) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format!("Guardian refused vault creation: {message}"),
                    outcome: None,
                }
            }
            Ok(_) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: "Unexpected response from Blockpass Guardian service.".into(),
                    outcome: None,
                }
            }
            Err(e) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format_guardian_unavailable(&e),
                    outcome: None,
                }
            }
        }
    } else {
        (pwd_key, FLAG_NONE)
    };

    let (header, doc) = match seal_v2_with_key(
        FileKind::Vault,
        vault_id,
        max_failed_attempts,
        protection_flags,
        kdf,
        salt,
        ratchet,
        &master_key,
        &serialized,
    ) {
        Ok(v) => v,
        Err(e) => {
            return WorkerResponse::AuthFailed {
                req_id,
                message: e.to_string(),
                outcome: None,
            }
        }
    };

    if let Err(e) = atomic_write_0600(&vault_path, &doc) {
        return WorkerResponse::AuthFailed {
            req_id,
            message: format!("failed to create vault: {e}"),
            outcome: None,
        };
    }

    // Ensure no legacy .vault.bpv.attempts exists for a v2 vault.
    let _ = wipe_legacy_attempts_file(&vault_path);
    let backups = list_backups(&vault_path, &header.vault_id).unwrap_or_default();

    WorkerResponse::VaultOpened {
        req_id,
        header,
        master_key,
        username: Zeroizing::new(username.trim().to_string()),
        payload,
        warnings: Vec::new(),
        backups,
        created: true,
    }
}

fn handle_unlock_vault(
    req_id: u64,
    vault_path: PathBuf,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    guardian: GuardianClient,
) -> WorkerResponse {
    let mut warnings = Vec::new();
    let lock = match VaultDirLock::acquire_for_vault(&vault_path) {
        Ok(l) => l,
        Err(e) => {
            return WorkerResponse::AuthFailed {
                req_id,
                message: format!("failed to lock vault directory (fail-closed): {e}"),
                outcome: None,
            }
        }
    };

    match check_and_tighten_permissions(&vault_path) {
        Ok(Some(w)) => warnings.push(w),
        Ok(None) => {}
        Err(e) => {
            return WorkerResponse::AuthFailed {
                req_id,
                message: format!("failed to open vault: {e}"),
                outcome: None,
            }
        }
    }

    let peek_raw = match read_regular_file(&vault_path) {
        Ok(b) => b,
        Err(e) => {
            return WorkerResponse::AuthFailed {
                req_id,
                message: format!("failed to read vault: {e}"),
                outcome: None,
            }
        }
    };

    let peek_env = match peek_envelope(&peek_raw) {
        Ok(e) => e,
        Err(e) => {
            return WorkerResponse::AuthFailed {
                req_id,
                message: e.to_string(),
                outcome: None,
            }
        }
    };

    if peek_env.header.kind != FileKind::Vault {
        return WorkerResponse::AuthFailed {
            req_id,
            message: "Refused to open non-vault file (backups and exports cannot be opened directly as vaults)."
                .into(),
            outcome: None,
        };
    }

    // Branch A: Guardian-protected BLKP v2 vault (authoritative isolated enforcement in blockpassd).
    if peek_env.header.is_guardian_protected() {
        let header = peek_env.header.clone();
        // Verify local ratchet integrity too (fail-closed on local tampering).
        if let Some(tok) = peek_env.current_token {
            if let Err(e) = verify_ratchet(
                &header.vault_id,
                &header.attempt_epoch,
                header.max_failed_attempts,
                &header.chain_anchor,
                &tok,
            ) {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format!("Security integrity violation (fail-closed): {e}"),
                    outcome: None,
                };
            }
        }

        // Check Guardian status BEFORE running Argon2id (fail-closed if unavailable/destroyed/tampered).
        match guardian.get_status(header.vault_id) {
            Ok(GuardianResponse::Status {
                exists: true,
                destroyed: true,
                ..
            }) => {
                let wiped_files = execute_self_destruct(&vault_path, &header.vault_id).unwrap_or(0);
                let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format_failure_message("", &outcome),
                    outcome,
                };
            }
            Ok(GuardianResponse::Status {
                exists: true,
                tampered: true,
                ..
            }) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message:
                        "Guardian state integrity violation detected; unlock refused (fail-closed)."
                            .into(),
                    outcome: None,
                };
            }
            Ok(GuardianResponse::Status { exists: false, .. }) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: "No Guardian record found for this vault (it may belong to another user/machine or was destroyed)."
                        .into(),
                    outcome: None,
                };
            }
            Ok(GuardianResponse::Status { .. }) => {}
            Ok(other) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format!("Unexpected Guardian status response: {other:?}"),
                    outcome: None,
                }
            }
            Err(e) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format_guardian_unavailable(&e),
                    outcome: None,
                }
            }
        }

        let pwd_key = match derive_master_key(&username, &password, &header.salt, header.kdf) {
            Ok(k) => k,
            Err(e) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: e.to_string(),
                    outcome: None,
                }
            }
        };
        let (auth_verifier, client_share) = split_password_key(&pwd_key);

        match guardian.authenticate(header.vault_id, auth_verifier) {
            Ok(GuardianResponse::Authenticated {
                guardian_pepper,
                new_epoch,
                new_anchor,
                new_token,
            }) => {
                let master_key = combine_guarded_master_key(&client_share, &guardian_pepper);
                let (opened_header, plaintext) =
                    match open_document_with_key(FileKind::Vault, &peek_raw, &master_key) {
                        Ok(v) => v,
                        Err(_) => {
                            return WorkerResponse::AuthFailed {
                                req_id,
                                message: "Vault authentication failed after Guardian unwrap (file may be tampered)."
                                    .into(),
                                outcome: None,
                            }
                        }
                    };
                let mut payload: VaultPayload = match serde_json::from_slice(&plaintext) {
                    Ok(p) => p,
                    Err(_) => {
                        return WorkerResponse::AuthFailed {
                            req_id,
                            message: "vault decrypted but internal structure is corrupted".into(),
                            outcome: None,
                        }
                    }
                };
                payload.sanitize_untrusted();

                // Synchronize vault.bpv with Guardian's fresh epoch & reset ratchet.
                let synced_ratchet = RatchetMaterial {
                    attempt_epoch: new_epoch,
                    chain_anchor: new_anchor,
                    current_token: new_token,
                };
                let final_header = match serde_json::to_vec(&payload)
                    .ok()
                    .map(Zeroizing::new)
                    .and_then(|ser| {
                        seal_v2_with_key(
                            FileKind::Vault,
                            opened_header.vault_id,
                            opened_header.max_failed_attempts,
                            opened_header.protection_flags,
                            opened_header.kdf,
                            opened_header.salt,
                            synced_ratchet,
                            &master_key,
                            &ser,
                        )
                        .ok()
                    }) {
                    Some((new_hdr, new_doc)) if atomic_write_0600(&vault_path, &new_doc).is_ok() => {
                        new_hdr
                    }
                    _ => opened_header,
                };
                let backups = list_backups(&vault_path, &final_header.vault_id).unwrap_or_default();
                return WorkerResponse::VaultOpened {
                    req_id,
                    header: final_header,
                    master_key,
                    username: Zeroizing::new(username.trim().to_string()),
                    payload,
                    warnings,
                    backups,
                    created: false,
                };
            }
            Ok(GuardianResponse::AuthFailed {
                failed,
                max_attempts,
                backoff_ms,
                next_token,
            }) => {
                if max_attempts > 0 {
                    let _ = mirror_local_ratchet_token_locked(&vault_path, &next_token, &lock);
                }
                let outcome = Some(FailureOutcome::Remaining {
                    failed,
                    max_attempts,
                    backoff_ms,
                });
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format_failure_message("Invalid credentials or corrupted file.", &outcome),
                    outcome,
                };
            }
            Ok(GuardianResponse::BackoffActive {
                remaining_ms,
                failed,
                max_attempts,
            }) => {
                let outcome = Some(FailureOutcome::Remaining {
                    failed,
                    max_attempts,
                    backoff_ms: remaining_ms,
                });
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format!(
                        "Security cooldown active: wait {}s before retrying.",
                        (remaining_ms / 1000) + 1
                    ),
                    outcome,
                };
            }
            Ok(GuardianResponse::SelfDestructed) => {
                let wiped_files = execute_self_destruct(&vault_path, &header.vault_id).unwrap_or(0);
                let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format_failure_message("", &outcome),
                    outcome,
                };
            }
            Ok(GuardianResponse::Tampered { reason }) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format!("Guardian security integrity violation (fail-closed): {reason}"),
                    outcome: None,
                };
            }
            Ok(GuardianResponse::Error { message }) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format!("Guardian error (fail-closed): {message}"),
                    outcome: None,
                };
            }
            Ok(GuardianResponse::NotFound) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: "Guardian record missing for this vault (fail-closed).".into(),
                    outcome: None,
                };
            }
            Ok(_) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: "Unexpected Guardian response (fail-closed).".into(),
                    outcome: None,
                };
            }
            Err(e) => {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format_guardian_unavailable(&e),
                    outcome: None,
                };
            }
        }
    }

    // Branch B: Standalone BLKP v2 (or legacy BLKP v1 auto-migrating to v2).
    // PRE-BURN BEFORE VERIFY: durably advance the ratchet token BEFORE running Argon2id!
    let (peeked, raw, burn) = match pre_burn_attempt_locked(&vault_path, &lock) {
        Ok(v) => v,
        Err(e) => {
            return WorkerResponse::AuthFailed {
                req_id,
                message: e.to_string(),
                outcome: None,
            }
        }
    };

    if matches!(burn, PreBurnOutcome::AlreadyExhausted) {
        let wiped_files = execute_self_destruct(&vault_path, &peeked.vault_id).unwrap_or(0);
        let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
        return WorkerResponse::AuthFailed {
            req_id,
            message: format_failure_message("", &outcome),
            outcome,
        };
    }

    match open_document(FileKind::Vault, &raw, &username, &password) {
        Ok((header, master_key, plaintext)) => {
            let mut payload: VaultPayload = match serde_json::from_slice(&plaintext) {
                Ok(p) => p,
                Err(_) => {
                    return WorkerResponse::AuthFailed {
                        req_id,
                        message: "vault decrypted but internal structure is corrupted".into(),
                        outcome: None,
                    }
                }
            };
            payload.sanitize_untrusted();

            let was_legacy_v1 = header.version == FORMAT_VERSION_V1;

            // Reset ratchet with fresh epoch (and transparently upgrade v1 -> BLKP v2!).
            let fresh_ratchet = match generate_ratchet(&header.vault_id, header.max_failed_attempts)
            {
                Ok(r) => r,
                Err(e) => {
                    return WorkerResponse::AuthFailed {
                        req_id,
                        message: format!("failed to reset ratchet: {e}"),
                        outcome: None,
                    }
                }
            };

            let serialized = match serde_json::to_vec(&payload) {
                Ok(b) => Zeroizing::new(b),
                Err(e) => {
                    return WorkerResponse::AuthFailed {
                        req_id,
                        message: format!("failed to re-serialize vault: {e}"),
                        outcome: None,
                    }
                }
            };

            let (final_header, new_doc) = match seal_v2_with_key(
                FileKind::Vault,
                header.vault_id,
                header.max_failed_attempts,
                FLAG_NONE,
                header.kdf,
                header.salt,
                fresh_ratchet,
                &master_key,
                &serialized,
            ) {
                Ok(v) => v,
                Err(e) => {
                    return WorkerResponse::AuthFailed {
                        req_id,
                        message: format!("failed to re-seal vault: {e}"),
                        outcome: None,
                    }
                }
            };

            if let Err(e) = atomic_write_0600(&vault_path, &new_doc) {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format!("failed to update vault ratchet state: {e}"),
                    outcome: None,
                };
            }

            if was_legacy_v1 {
                let wiped_legacy = wipe_legacy_attempts_file(&vault_path);
                if wiped_legacy {
                    warnings.push(
                        "Vault upgraded to BLKP v2 (tamper-proof embedded ratchet; legacy .attempts file securely wiped)."
                            .into(),
                    );
                } else {
                    warnings.push(
                        "Vault upgraded to BLKP v2 (tamper-proof embedded ratchet).".into(),
                    );
                }
            } else {
                let _ = wipe_legacy_attempts_file(&vault_path);
            }

            let backups = list_backups(&vault_path, &final_header.vault_id).unwrap_or_default();

            WorkerResponse::VaultOpened {
                req_id,
                header: final_header,
                master_key,
                username: Zeroizing::new(username.trim().to_string()),
                payload,
                warnings,
                backups,
                created: false,
            }
        }
        Err(CryptoError::AuthenticationFailed) => {
            let outcome = finalize_failed_attempt(&vault_path, &peeked.vault_id, burn)
                .ok()
                .flatten();
            let msg = format_failure_message("Invalid credentials or corrupted file.", &outcome);
            WorkerResponse::AuthFailed {
                req_id,
                message: msg,
                outcome,
            }
        }
        Err(e) => WorkerResponse::AuthFailed {
            req_id,
            message: e.to_string(),
            outcome: None,
        },
    }
}

fn handle_save_vault(
    req_id: u64,
    vault_path: PathBuf,
    header: DocumentHeader,
    master_key: MasterKey,
    payload: VaultPayload,
    create_backup_first: bool,
    success_note: String,
) -> WorkerResponse {
    let _lock = match VaultDirLock::acquire_for_vault(&vault_path) {
        Ok(l) => l,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to lock vault directory: {e}"),
            }
        }
    };

    if create_backup_first {
        let _ = create_encrypted_backup(&vault_path, &header.vault_id, &master_key);
    }

    // Preserve active ratchet token so normal vault edits never reset prior failed Export/Import attempts!
    let ratchet = match preserve_current_ratchet(&vault_path, &header) {
        Ok(r) => r,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to verify vault ratchet before save: {e}"),
            }
        }
    };

    let serialized = match serde_json::to_vec(&payload) {
        Ok(b) => Zeroizing::new(b),
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to serialize vault: {e}"),
            }
        }
    };

    let (new_header, doc) = match seal_v2_with_key(
        FileKind::Vault,
        header.vault_id,
        header.max_failed_attempts,
        header.protection_flags,
        header.kdf,
        header.salt,
        ratchet,
        &master_key,
        &serialized,
    ) {
        Ok(v) => v,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to encrypt vault: {e}"),
            }
        }
    };

    if let Err(e) = atomic_write_0600(&vault_path, &doc) {
        return WorkerResponse::OpError {
            req_id,
            message: format!("failed to save vault: {e}"),
        };
    }

    let backups = list_backups(&vault_path, &new_header.vault_id).unwrap_or_default();
    WorkerResponse::VaultSaved {
        req_id,
        header: new_header,
        backups,
        note: success_note,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_update_policy(
    req_id: u64,
    vault_path: PathBuf,
    header: DocumentHeader,
    active_username: Zeroizing<String>,
    confirm_password: Zeroizing<String>,
    expected_key: MasterKey,
    new_max_failed_attempts: u16,
    payload: VaultPayload,
    guardian: GuardianClient,
    success_note: String,
) -> WorkerResponse {
    let lock = match VaultDirLock::acquire_for_vault(&vault_path) {
        Ok(l) => l,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to lock vault directory: {e}"),
            }
        }
    };

    let fresh_ratchet = if header.is_guardian_protected() {
        let pwd_key =
            match derive_master_key(&active_username, &confirm_password, &header.salt, header.kdf) {
                Ok(k) => k,
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: e.to_string(),
                    }
                }
            };
        let (auth_verifier, client_share) = split_password_key(&pwd_key);
        match guardian.update_policy(header.vault_id, auth_verifier, new_max_failed_attempts) {
            Ok(GuardianResponse::Authenticated {
                guardian_pepper,
                new_epoch,
                new_anchor,
                new_token,
            }) => {
                let derived = combine_guarded_master_key(&client_share, &guardian_pepper);
                if !derived.ct_eq(&expected_key) {
                    return WorkerResponse::OpError {
                        req_id,
                        message: "Master password verification failed.".into(),
                    };
                }
                RatchetMaterial {
                    attempt_epoch: new_epoch,
                    chain_anchor: new_anchor,
                    current_token: new_token,
                }
            }
            Ok(GuardianResponse::AuthFailed {
                failed,
                max_attempts,
                backoff_ms,
                next_token,
            }) => {
                if max_attempts > 0 {
                    let _ = mirror_local_ratchet_token_locked(&vault_path, &next_token, &lock);
                }
                let outcome = Some(FailureOutcome::Remaining {
                    failed,
                    max_attempts,
                    backoff_ms,
                });
                return WorkerResponse::CredentialAttemptFailed {
                    req_id,
                    scope: AttemptScope::UpdatePolicy,
                    message: format_failure_message(
                        "Confirmation master password does not match.",
                        &outcome,
                    ),
                    outcome,
                };
            }
            Ok(GuardianResponse::BackoffActive { remaining_ms, .. }) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!(
                        "Security cooldown active: wait {}s before retrying.",
                        (remaining_ms / 1000) + 1
                    ),
                }
            }
            Ok(GuardianResponse::SelfDestructed) => {
                let wiped_files = execute_self_destruct(&vault_path, &header.vault_id).unwrap_or(0);
                let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
                return WorkerResponse::CredentialAttemptFailed {
                    req_id,
                    scope: AttemptScope::UpdatePolicy,
                    message: format_failure_message("", &outcome),
                    outcome,
                };
            }
            Ok(GuardianResponse::Tampered { reason }) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!("Guardian integrity violation (fail-closed): {reason}"),
                }
            }
            Ok(GuardianResponse::Error { message }) => {
                return WorkerResponse::OpError { req_id, message }
            }
            Ok(_) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: "Unexpected Guardian response.".into(),
                }
            }
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: format_guardian_unavailable(&e),
                }
            }
        }
    } else {
        let (_, _, burn) = match pre_burn_attempt_locked(&vault_path, &lock) {
            Ok(v) => v,
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: e.to_string(),
                }
            }
        };
        if matches!(burn, PreBurnOutcome::AlreadyExhausted) {
            let wiped_files = execute_self_destruct(&vault_path, &header.vault_id).unwrap_or(0);
            let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
            return WorkerResponse::CredentialAttemptFailed {
                req_id,
                scope: AttemptScope::UpdatePolicy,
                message: format_failure_message("", &outcome),
                outcome,
            };
        }

        let check_key =
            match derive_master_key(&active_username, &confirm_password, &header.salt, header.kdf) {
                Ok(k) => k,
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: e.to_string(),
                    }
                }
            };
        if !check_key.ct_eq(&expected_key) {
            let outcome = finalize_failed_attempt(&vault_path, &header.vault_id, burn)
                .ok()
                .flatten();
            return WorkerResponse::CredentialAttemptFailed {
                req_id,
                scope: AttemptScope::UpdatePolicy,
                message: format_failure_message(
                    "Confirmation master password does not match.",
                    &outcome,
                ),
                outcome,
            };
        }

        match generate_ratchet(&header.vault_id, new_max_failed_attempts) {
            Ok(r) => r,
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: e.to_string(),
                }
            }
        }
    };

    let serialized = match serde_json::to_vec(&payload) {
        Ok(b) => Zeroizing::new(b),
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to serialize vault: {e}"),
            }
        }
    };

    let (new_header, doc) = match seal_v2_with_key(
        FileKind::Vault,
        header.vault_id,
        new_max_failed_attempts,
        header.protection_flags,
        header.kdf,
        header.salt,
        fresh_ratchet,
        &expected_key,
        &serialized,
    ) {
        Ok(v) => v,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to encrypt vault: {e}"),
            }
        }
    };

    if let Err(e) = atomic_write_0600(&vault_path, &doc) {
        return WorkerResponse::OpError {
            req_id,
            message: format!("failed to save updated policy: {e}"),
        };
    }

    let backups = list_backups(&vault_path, &new_header.vault_id).unwrap_or_default();
    WorkerResponse::VaultSaved {
        req_id,
        header: new_header,
        backups,
        note: success_note,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_export_vault(
    req_id: u64,
    vault_path: PathBuf,
    vault_header: DocumentHeader,
    export_path: PathBuf,
    active_username: Zeroizing<String>,
    confirm_password: Zeroizing<String>,
    expected_key: MasterKey,
    kdf: KdfParams,
    payload: VaultPayload,
    guardian: GuardianClient,
) -> WorkerResponse {
    let lock = match VaultDirLock::acquire_for_vault(&vault_path) {
        Ok(l) => l,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to lock vault directory: {e}"),
            }
        }
    };

    let reset_ratchet = if vault_header.is_guardian_protected() {
        let pwd_key = match derive_master_key(
            &active_username,
            &confirm_password,
            &vault_header.salt,
            vault_header.kdf,
        ) {
            Ok(k) => k,
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: e.to_string(),
                }
            }
        };
        let (auth_verifier, client_share) = split_password_key(&pwd_key);
        match guardian.authenticate(vault_header.vault_id, auth_verifier) {
            Ok(GuardianResponse::Authenticated {
                guardian_pepper,
                new_epoch,
                new_anchor,
                new_token,
            }) => {
                let check_key = combine_guarded_master_key(&client_share, &guardian_pepper);
                if !check_key.ct_eq(&expected_key) {
                    return WorkerResponse::OpError {
                        req_id,
                        message: "Confirmation master password does not match.".into(),
                    };
                }
                RatchetMaterial {
                    attempt_epoch: new_epoch,
                    chain_anchor: new_anchor,
                    current_token: new_token,
                }
            }
            Ok(GuardianResponse::AuthFailed {
                failed,
                max_attempts,
                backoff_ms,
                next_token,
            }) => {
                if max_attempts > 0 {
                    let _ = mirror_local_ratchet_token_locked(&vault_path, &next_token, &lock);
                }
                let outcome = Some(FailureOutcome::Remaining {
                    failed,
                    max_attempts,
                    backoff_ms,
                });
                return WorkerResponse::CredentialAttemptFailed {
                    req_id,
                    scope: AttemptScope::Export,
                    message: format_failure_message(
                        "Confirmation master password does not match.",
                        &outcome,
                    ),
                    outcome,
                };
            }
            Ok(GuardianResponse::BackoffActive { remaining_ms, .. }) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!(
                        "Security cooldown active: wait {}s before retrying.",
                        (remaining_ms / 1000) + 1
                    ),
                }
            }
            Ok(GuardianResponse::SelfDestructed) => {
                let wiped_files =
                    execute_self_destruct(&vault_path, &vault_header.vault_id).unwrap_or(0);
                let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
                return WorkerResponse::CredentialAttemptFailed {
                    req_id,
                    scope: AttemptScope::Export,
                    message: format_failure_message("", &outcome),
                    outcome,
                };
            }
            Ok(GuardianResponse::Tampered { reason }) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!("Guardian integrity violation (fail-closed): {reason}"),
                }
            }
            Ok(GuardianResponse::Error { message }) => {
                return WorkerResponse::OpError { req_id, message }
            }
            Ok(_) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: "Unexpected Guardian response.".into(),
                }
            }
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: format_guardian_unavailable(&e),
                }
            }
        }
    } else {
        // Standalone Pre-Burn BEFORE password verification.
        let (_, _, burn) = match pre_burn_attempt_locked(&vault_path, &lock) {
            Ok(v) => v,
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: e.to_string(),
                }
            }
        };
        if matches!(burn, PreBurnOutcome::AlreadyExhausted) {
            let wiped_files =
                execute_self_destruct(&vault_path, &vault_header.vault_id).unwrap_or(0);
            let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
            return WorkerResponse::CredentialAttemptFailed {
                req_id,
                scope: AttemptScope::Export,
                message: format_failure_message("", &outcome),
                outcome,
            };
        }

        let check_key = match derive_master_key(
            &active_username,
            &confirm_password,
            &vault_header.salt,
            vault_header.kdf,
        ) {
            Ok(k) => k,
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: e.to_string(),
                }
            }
        };
        if !check_key.ct_eq(&expected_key) {
            let outcome = finalize_failed_attempt(&vault_path, &vault_header.vault_id, burn)
                .ok()
                .flatten();
            return WorkerResponse::CredentialAttemptFailed {
                req_id,
                scope: AttemptScope::Export,
                message: format_failure_message(
                    "Confirmation master password does not match.",
                    &outcome,
                ),
                outcome,
            };
        }

        match generate_ratchet(&vault_header.vault_id, vault_header.max_failed_attempts) {
            Ok(r) => r,
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: e.to_string(),
                }
            }
        }
    };

    let entry_count = payload.entries.len();
    let serialized = match serde_json::to_vec(&payload) {
        Ok(b) => Zeroizing::new(b),
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to serialize export: {e}"),
            }
        }
    };

    // Reset the active vault's ratchet after valid confirmation password.
    let updated_header = match seal_v2_with_key(
        FileKind::Vault,
        vault_header.vault_id,
        vault_header.max_failed_attempts,
        vault_header.protection_flags,
        vault_header.kdf,
        vault_header.salt,
        reset_ratchet,
        &expected_key,
        &serialized,
    ) {
        Ok((new_hdr, new_vault_doc)) if atomic_write_0600(&vault_path, &new_vault_doc).is_ok() => {
            new_hdr
        }
        _ => vault_header.clone(),
    };

    // Seal portable .bpe export (never bound to Guardian, readable on any Linux machine / RO USB).
    let (_, _, doc) = match seal_new_document(
        FileKind::Export,
        vault_header.vault_id,
        0,
        kdf,
        &active_username,
        &confirm_password,
        &serialized,
    ) {
        Ok(v) => v,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to encrypt export: {e}"),
            }
        }
    };

    if let Err(e) = atomic_write_0600(&export_path, &doc) {
        return WorkerResponse::OpError {
            req_id,
            message: format!("failed to write export file: {e}"),
        };
    }

    WorkerResponse::ExportDone {
        req_id,
        header: updated_header,
        path: export_path,
        entry_count,
    }
}

fn handle_inspect_import(
    req_id: u64,
    vault_path: PathBuf,
    vault_header: DocumentHeader,
    import_path: PathBuf,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    guardian: GuardianClient,
) -> WorkerResponse {
    // 1. Read and validate .bpe file kind BEFORE counting any attempt (typos in path don't burn attempts).
    let raw = match read_regular_file(&import_path) {
        Ok(b) => b,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to read import file: {e}"),
            }
        }
    };

    let export_hdr = match peek_header(&raw) {
        Ok(h) => h,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: e.to_string(),
            }
        }
    };
    if export_hdr.kind != FileKind::Export {
        return WorkerResponse::OpError {
            req_id,
            message: "File is not an encrypted Blockpass export (.bpe).".into(),
        };
    }

    // 2. Fail-closed pre-check: ensure active vault attempt enforcement is writable/reachable BEFORE
    // running Argon2id on the .bpe file (prevents chmod 400 vault.bpv bypass during Import!).
    let lock = match VaultDirLock::acquire_for_vault(&vault_path) {
        Ok(l) => l,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to lock vault directory (fail-closed): {e}"),
            }
        }
    };

    if vault_header.max_failed_attempts > 0 {
        if vault_header.is_guardian_protected() {
            match guardian.get_status(vault_header.vault_id) {
                Ok(GuardianResponse::Status {
                    exists: true,
                    destroyed: true,
                    ..
                }) => {
                    let wiped_files =
                        execute_self_destruct(&vault_path, &vault_header.vault_id).unwrap_or(0);
                    let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
                    return WorkerResponse::CredentialAttemptFailed {
                        req_id,
                        scope: AttemptScope::Import,
                        message: format_failure_message("", &outcome),
                        outcome,
                    };
                }
                Ok(GuardianResponse::Status {
                    exists: true,
                    tampered: true,
                    ..
                }) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: "Guardian state integrity violation (fail-closed).".into(),
                    }
                }
                Ok(GuardianResponse::Status { exists: true, .. }) => {}
                Ok(_) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: "Guardian state missing for active vault (fail-closed).".into(),
                    }
                }
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: format_guardian_unavailable(&e),
                    }
                }
            }
        } else {
            // Confirm vault.bpv is openable R/W and its ratchet is valid before trying .bpe credentials.
            if let Err(e) = open_regular_file_rw(&vault_path) {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!("Active vault is not writable for attempt tracking (fail-closed): {e}"),
                };
            }
            if let Ok(vraw) = read_regular_file(&vault_path) {
                if let Ok(venv) = peek_envelope(&vraw) {
                    if let Some(tok) = venv.current_token {
                        match verify_ratchet(
                            &venv.header.vault_id,
                            &venv.header.attempt_epoch,
                            venv.header.max_failed_attempts,
                            &venv.header.chain_anchor,
                            &tok,
                        ) {
                            Ok(st) if st.remaining == 0 => {
                                let wiped_files =
                                    execute_self_destruct(&vault_path, &vault_header.vault_id)
                                        .unwrap_or(0);
                                let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
                                return WorkerResponse::CredentialAttemptFailed {
                                    req_id,
                                    scope: AttemptScope::Import,
                                    message: format_failure_message("", &outcome),
                                    outcome,
                                };
                            }
                            Ok(_) => {}
                            Err(e) => {
                                return WorkerResponse::OpError {
                                    req_id,
                                    message: format!("Vault ratchet integrity violation (fail-closed): {e}"),
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Decrypt .bpe (read-only on .bpe; compatible with read-only USB drives!).
    match open_document(FileKind::Export, &raw, &username, &password) {
        Ok((_, _, plaintext)) => {
            let mut payload: VaultPayload = match serde_json::from_slice(&plaintext) {
                Ok(p) => p,
                Err(_) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: "export file has invalid internal contents".into(),
                    }
                }
            };
            payload.sanitize_untrusted();
            WorkerResponse::ImportDecrypted { req_id, payload }
        }
        Err(CryptoError::AuthenticationFailed) => {
            if vault_header.max_failed_attempts == 0 {
                return WorkerResponse::OpError {
                    req_id,
                    message: "Invalid export file credentials or tampered file.".into(),
                };
            }

            // Count failed Import credentials against the active vault's self-destruct counter (Option A).
            if vault_header.is_guardian_protected() {
                match guardian.burn_attempt(vault_header.vault_id) {
                    Ok(GuardianResponse::AuthFailed {
                        failed,
                        max_attempts,
                        backoff_ms,
                        next_token,
                    }) => {
                        let _ = mirror_local_ratchet_token_locked(&vault_path, &next_token, &lock);
                        let outcome = Some(FailureOutcome::Remaining {
                            failed,
                            max_attempts,
                            backoff_ms,
                        });
                        WorkerResponse::CredentialAttemptFailed {
                            req_id,
                            scope: AttemptScope::Import,
                            message: format_failure_message(
                                "Invalid export file credentials or tampered file.",
                                &outcome,
                            ),
                            outcome,
                        }
                    }
                    Ok(GuardianResponse::SelfDestructed) => {
                        let wiped_files =
                            execute_self_destruct(&vault_path, &vault_header.vault_id).unwrap_or(0);
                        let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
                        WorkerResponse::CredentialAttemptFailed {
                            req_id,
                            scope: AttemptScope::Import,
                            message: format_failure_message("", &outcome),
                            outcome,
                        }
                    }
                    Ok(GuardianResponse::BurnDisabled) => WorkerResponse::OpError {
                        req_id,
                        message: "Invalid export file credentials or tampered file.".into(),
                    },
                    Ok(GuardianResponse::Tampered { reason }) => WorkerResponse::OpError {
                        req_id,
                        message: format!("Guardian integrity violation (fail-closed): {reason}"),
                    },
                    Ok(GuardianResponse::Error { message }) => {
                        WorkerResponse::OpError { req_id, message }
                    }
                    Ok(_) => WorkerResponse::OpError {
                        req_id,
                        message: "Unexpected Guardian response.".into(),
                    },
                    Err(e) => WorkerResponse::OpError {
                        req_id,
                        message: format_guardian_unavailable(&e),
                    },
                }
            } else {
                match pre_burn_attempt_locked(&vault_path, &lock) {
                    Ok((hdr, _, burn)) => {
                        let outcome = finalize_failed_attempt(&vault_path, &hdr.vault_id, burn)
                            .ok()
                            .flatten();
                        WorkerResponse::CredentialAttemptFailed {
                            req_id,
                            scope: AttemptScope::Import,
                            message: format_failure_message(
                                "Invalid export file credentials or tampered file.",
                                &outcome,
                            ),
                            outcome,
                        }
                    }
                    Err(e) => WorkerResponse::OpError {
                        req_id,
                        message: e.to_string(),
                    },
                }
            }
        }
        Err(CryptoError::WrongFileKind) => WorkerResponse::OpError {
            req_id,
            message: "File is not an encrypted Blockpass export (.bpe).".into(),
        },
        Err(e) => WorkerResponse::OpError {
            req_id,
            message: e.to_string(),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_rotate_credentials(
    req_id: u64,
    vault_path: PathBuf,
    old_header: DocumentHeader,
    current_username: Zeroizing<String>,
    current_password: Zeroizing<String>,
    expected_key: MasterKey,
    new_username: Zeroizing<String>,
    new_password: Zeroizing<String>,
    max_failed_attempts: u16,
    kdf: KdfParams,
    payload: VaultPayload,
    guardian: GuardianClient,
) -> WorkerResponse {
    let lock = match VaultDirLock::acquire_for_vault(&vault_path) {
        Ok(l) => l,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to lock vault directory: {e}"),
            }
        }
    };

    let new_salt = random_salt();
    let new_pwd_key = match derive_master_key(&new_username, &new_password, &new_salt, kdf) {
        Ok(k) => k,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: e.to_string(),
            }
        }
    };

    let (new_key, fresh_ratchet) = if old_header.is_guardian_protected() {
        let old_pwd_key = match derive_master_key(
            &current_username,
            &current_password,
            &old_header.salt,
            old_header.kdf,
        ) {
            Ok(k) => k,
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: e.to_string(),
                }
            }
        };
        let (old_auth_verifier, old_client_share) = split_password_key(&old_pwd_key);
        let (new_auth_verifier, new_client_share) = split_password_key(&new_pwd_key);

        match guardian.rotate_guard(
            old_header.vault_id,
            old_auth_verifier,
            new_auth_verifier,
            max_failed_attempts,
        ) {
            Ok(GuardianResponse::Authenticated {
                guardian_pepper,
                new_epoch,
                new_anchor,
                new_token,
            }) => {
                let verify_old = combine_guarded_master_key(&old_client_share, &guardian_pepper);
                if !verify_old.ct_eq(&expected_key) {
                    return WorkerResponse::OpError {
                        req_id,
                        message: "Current password is incorrect.".into(),
                    };
                }
                (
                    combine_guarded_master_key(&new_client_share, &guardian_pepper),
                    RatchetMaterial {
                        attempt_epoch: new_epoch,
                        chain_anchor: new_anchor,
                        current_token: new_token,
                    },
                )
            }
            Ok(GuardianResponse::AuthFailed {
                failed,
                max_attempts,
                backoff_ms,
                next_token,
            }) => {
                if max_attempts > 0 {
                    let _ = mirror_local_ratchet_token_locked(&vault_path, &next_token, &lock);
                }
                let outcome = Some(FailureOutcome::Remaining {
                    failed,
                    max_attempts,
                    backoff_ms,
                });
                return WorkerResponse::CredentialAttemptFailed {
                    req_id,
                    scope: AttemptScope::RotateCredentials,
                    message: format_failure_message("Current password is incorrect.", &outcome),
                    outcome,
                };
            }
            Ok(GuardianResponse::BackoffActive { remaining_ms, .. }) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!(
                        "Security cooldown active: wait {}s before retrying.",
                        (remaining_ms / 1000) + 1
                    ),
                }
            }
            Ok(GuardianResponse::SelfDestructed) => {
                let wiped_files =
                    execute_self_destruct(&vault_path, &old_header.vault_id).unwrap_or(0);
                let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
                return WorkerResponse::CredentialAttemptFailed {
                    req_id,
                    scope: AttemptScope::RotateCredentials,
                    message: format_failure_message("", &outcome),
                    outcome,
                };
            }
            Ok(GuardianResponse::Tampered { reason }) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!("Guardian integrity violation (fail-closed): {reason}"),
                }
            }
            Ok(GuardianResponse::Error { message }) => {
                return WorkerResponse::OpError { req_id, message }
            }
            Ok(_) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: "Unexpected Guardian response.".into(),
                }
            }
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: format_guardian_unavailable(&e),
                }
            }
        }
    } else {
        // Standalone Pre-Burn BEFORE verifying current password.
        let (_, _, burn) = match pre_burn_attempt_locked(&vault_path, &lock) {
            Ok(v) => v,
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: e.to_string(),
                }
            }
        };
        if matches!(burn, PreBurnOutcome::AlreadyExhausted) {
            let wiped_files =
                execute_self_destruct(&vault_path, &old_header.vault_id).unwrap_or(0);
            let outcome = Some(FailureOutcome::SelfDestructed { wiped_files });
            return WorkerResponse::CredentialAttemptFailed {
                req_id,
                scope: AttemptScope::RotateCredentials,
                message: format_failure_message("", &outcome),
                outcome,
            };
        }

        let verify_key = match derive_master_key(
            &current_username,
            &current_password,
            &old_header.salt,
            old_header.kdf,
        ) {
            Ok(k) => k,
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: e.to_string(),
                }
            }
        };
        if !verify_key.ct_eq(&expected_key) {
            let outcome = finalize_failed_attempt(&vault_path, &old_header.vault_id, burn)
                .ok()
                .flatten();
            return WorkerResponse::CredentialAttemptFailed {
                req_id,
                scope: AttemptScope::RotateCredentials,
                message: format_failure_message("Current password is incorrect.", &outcome),
                outcome,
            };
        }

        let ratchet = match generate_ratchet(&old_header.vault_id, max_failed_attempts) {
            Ok(r) => r,
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: e.to_string(),
                }
            }
        };
        (new_pwd_key, ratchet)
    };

    // Create backup of pre-rotation state and re-encrypt all local backups under the new master key.
    let _ = create_encrypted_backup(&vault_path, &old_header.vault_id, &expected_key);
    let _ = reencrypt_backups_for_rotation(
        &vault_path,
        &old_header.vault_id,
        &expected_key,
        &new_key,
        new_salt,
        kdf,
        max_failed_attempts,
        old_header.protection_flags,
    );

    let serialized = match serde_json::to_vec(&payload) {
        Ok(b) => Zeroizing::new(b),
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to serialize vault: {e}"),
            }
        }
    };

    let (new_header, doc) = match seal_v2_with_key(
        FileKind::Vault,
        old_header.vault_id,
        max_failed_attempts,
        old_header.protection_flags,
        kdf,
        new_salt,
        fresh_ratchet,
        &new_key,
        &serialized,
    ) {
        Ok(v) => v,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: e.to_string(),
            }
        }
    };

    if let Err(e) = atomic_write_0600(&vault_path, &doc) {
        return WorkerResponse::OpError {
            req_id,
            message: format!("failed to save re-encrypted vault: {e}"),
        };
    }

    let backups = list_backups(&vault_path, &new_header.vault_id).unwrap_or_default();
    WorkerResponse::CredentialsRotated {
        req_id,
        header: new_header,
        master_key: new_key,
        new_username: Zeroizing::new(new_username.trim().to_string()),
        backups,
    }
}

fn handle_restore_backup(
    req_id: u64,
    vault_path: PathBuf,
    backup_path: PathBuf,
    expected_vault_id: [u8; VAULT_ID_LEN],
    current_header: DocumentHeader,
    current_key: MasterKey,
) -> WorkerResponse {
    let _lock = match VaultDirLock::acquire_for_vault(&vault_path) {
        Ok(l) => l,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to lock vault directory: {e}"),
            }
        }
    };

    let (_, plaintext) =
        match decrypt_backup_with_key(&backup_path, &expected_vault_id, &current_key) {
            Ok(v) => v,
            Err(e) => {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!("failed to authenticate backup: {e}"),
                }
            }
        };

    let mut payload: VaultPayload = match serde_json::from_slice(&plaintext) {
        Ok(p) => p,
        Err(_) => {
            return WorkerResponse::OpError {
                req_id,
                message: "backup decrypted but internal structure is corrupted".into(),
            }
        }
    };
    payload.sanitize_untrusted();

    // Preserve active ratchet token so restoring a backup never resets burned attempts.
    let ratchet = match preserve_current_ratchet(&vault_path, &current_header) {
        Ok(r) => r,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to verify vault ratchet before restore: {e}"),
            }
        }
    };

    let serialized = match serde_json::to_vec(&payload) {
        Ok(b) => Zeroizing::new(b),
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to serialize restored vault: {e}"),
            }
        }
    };

    let (header, doc) = match seal_v2_with_key(
        FileKind::Vault,
        current_header.vault_id,
        current_header.max_failed_attempts,
        current_header.protection_flags,
        current_header.kdf,
        current_header.salt,
        ratchet,
        &current_key,
        &serialized,
    ) {
        Ok(v) => v,
        Err(e) => {
            return WorkerResponse::OpError {
                req_id,
                message: format!("failed to seal restored vault: {e}"),
            }
        }
    };

    if let Err(e) = atomic_write_0600(&vault_path, &doc) {
        return WorkerResponse::OpError {
            req_id,
            message: format!("failed to write restored vault: {e}"),
        };
    }

    let backups = list_backups(&vault_path, &header.vault_id).unwrap_or_default();
    WorkerResponse::BackupRestored {
        req_id,
        header,
        payload,
        backups,
    }
}
