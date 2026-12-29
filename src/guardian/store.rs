use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::crypto::format::{encode_hex, MAX_ATTEMPTS_LIMIT, NONCE_LEN, VAULT_ID_LEN};
use crate::crypto::ratchet::{
    backoff_ms_for_failures, chain_step, generate_ratchet, verify_ratchet, EPOCH_LEN, TOKEN_LEN,
    ZERO_TOKEN,
};
use crate::guardian::protocol::{
    GuardianRequest, GuardianResponse, GUARDIAN_PROTOCOL_VERSION,
};
use crate::storage::{
    atomic_write_0600, ensure_secure_dir, open_regular_file_rw, read_regular_file, VaultDirLock,
};

const GRD_MAGIC: [u8; 4] = *b"BKGD";
const GRD_VERSION: u16 = 1;
const GRD_AAD_LEN: usize = 100;
const GRD_WRAPPED_PEPPER_OFFSET: usize = 100;
const GRD_WRAPPED_PEPPER_LEN: usize = 48; // 32B pepper + 16B Poly1305 tag
const GRD_TOKEN_OFFSET: usize = 148;
const GRD_DESTROYED_OFFSET: usize = 180;
const GRD_FILE_LEN: usize = 197;

const MAX_VAULTS_PER_UID: usize = 32;
const PEPPER_WRAP_CONTEXT: &str = "blockpass-v2-pepper-wrap";

#[derive(Debug, Clone)]
struct GuardRecord {
    owner_uid: u32,
    vault_id: [u8; VAULT_ID_LEN],
    max_failed_attempts: u16,
    attempt_epoch: [u8; EPOCH_LEN],
    chain_anchor: [u8; TOKEN_LEN],
    wrap_nonce: [u8; NONCE_LEN],
    wrapped_pepper: [u8; GRD_WRAPPED_PEPPER_LEN],
    current_token: [u8; TOKEN_LEN],
    destroyed: bool,
}

impl GuardRecord {
    fn aad_bytes(&self) -> [u8; GRD_AAD_LEN] {
        let mut buf = [0u8; GRD_AAD_LEN];
        buf[0..4].copy_from_slice(&GRD_MAGIC);
        buf[4..6].copy_from_slice(&GRD_VERSION.to_le_bytes());
        buf[6..10].copy_from_slice(&self.owner_uid.to_le_bytes());
        buf[10..26].copy_from_slice(&self.vault_id);
        buf[26..28].copy_from_slice(&self.max_failed_attempts.to_le_bytes());
        buf[28..44].copy_from_slice(&self.attempt_epoch);
        buf[44..76].copy_from_slice(&self.chain_anchor);
        buf[76..100].copy_from_slice(&self.wrap_nonce);
        buf
    }

    fn to_bytes(&self) -> [u8; GRD_FILE_LEN] {
        let mut buf = [0u8; GRD_FILE_LEN];
        buf[0..GRD_AAD_LEN].copy_from_slice(&self.aad_bytes());
        buf[GRD_WRAPPED_PEPPER_OFFSET..GRD_TOKEN_OFFSET].copy_from_slice(&self.wrapped_pepper);
        buf[GRD_TOKEN_OFFSET..GRD_DESTROYED_OFFSET].copy_from_slice(&self.current_token);
        buf[GRD_DESTROYED_OFFSET] = u8::from(self.destroyed);
        buf
    }

    fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != GRD_FILE_LEN {
            return Err("invalid guardian record size".into());
        }
        if bytes[0..4] != GRD_MAGIC {
            return Err("invalid guardian record signature".into());
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != GRD_VERSION {
            return Err(format!("unsupported guardian record version ({version})"));
        }
        let owner_uid = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        let mut vault_id = [0u8; VAULT_ID_LEN];
        vault_id.copy_from_slice(&bytes[10..26]);
        let max_failed_attempts = u16::from_le_bytes([bytes[26], bytes[27]]);
        if max_failed_attempts != 0 && !(3..=MAX_ATTEMPTS_LIMIT).contains(&max_failed_attempts) {
            return Err("invalid max_failed_attempts in guardian record".into());
        }
        let mut attempt_epoch = [0u8; EPOCH_LEN];
        attempt_epoch.copy_from_slice(&bytes[28..44]);
        let mut chain_anchor = [0u8; TOKEN_LEN];
        chain_anchor.copy_from_slice(&bytes[44..76]);
        let mut wrap_nonce = [0u8; NONCE_LEN];
        wrap_nonce.copy_from_slice(&bytes[76..100]);
        let mut wrapped_pepper = [0u8; GRD_WRAPPED_PEPPER_LEN];
        wrapped_pepper.copy_from_slice(&bytes[GRD_WRAPPED_PEPPER_OFFSET..GRD_TOKEN_OFFSET]);
        let mut current_token = [0u8; TOKEN_LEN];
        current_token.copy_from_slice(&bytes[GRD_TOKEN_OFFSET..GRD_DESTROYED_OFFSET]);
        let destroyed = match bytes[GRD_DESTROYED_OFFSET] {
            0 => false,
            1 => true,
            _ => return Err("corrupted destroyed flag in guardian record".into()),
        };

        Ok(Self {
            owner_uid,
            vault_id,
            max_failed_attempts,
            attempt_epoch,
            chain_anchor,
            wrap_nonce,
            wrapped_pepper,
            current_token,
            destroyed,
        })
    }
}

fn wrap_pepper(
    auth_verifier: &[u8; 32],
    pepper: &[u8; 32],
    aad: &[u8; GRD_AAD_LEN],
    wrap_nonce: &[u8; NONCE_LEN],
) -> Result<[u8; GRD_WRAPPED_PEPPER_LEN], String> {
    let wrap_key = Zeroizing::new(blake3::derive_key(PEPPER_WRAP_CONTEXT, auth_verifier));
    let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(wrap_nonce),
            Payload { msg: pepper, aad },
        )
        .map_err(|_| "failed to wrap guardian pepper".to_string())?;
    let mut out = [0u8; GRD_WRAPPED_PEPPER_LEN];
    if ct.len() != GRD_WRAPPED_PEPPER_LEN {
        return Err("unexpected wrapped pepper length".into());
    }
    out.copy_from_slice(&ct);
    Ok(out)
}

fn unwrap_pepper(
    auth_verifier: &[u8; 32],
    wrapped_pepper: &[u8; GRD_WRAPPED_PEPPER_LEN],
    aad: &[u8; GRD_AAD_LEN],
    wrap_nonce: &[u8; NONCE_LEN],
) -> Option<Zeroizing<[u8; 32]>> {
    let wrap_key = Zeroizing::new(blake3::derive_key(PEPPER_WRAP_CONTEXT, auth_verifier));
    let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
    let plain = cipher
        .decrypt(
            XNonce::from_slice(wrap_nonce),
            Payload {
                msg: wrapped_pepper,
                aad,
            },
        )
        .ok()?;
    if plain.len() != 32 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&plain);
    Some(out)
}

/// Cryptographically shreds the wrapped pepper in-place on disk (CSPRNG -> zeros -> tombstone + fsync).
fn crypto_shred_record_file(file: &mut File) -> Result<(), String> {
    let mut rng_buf = [0u8; NONCE_LEN + GRD_WRAPPED_PEPPER_LEN];
    OsRng.fill_bytes(&mut rng_buf);
    file.seek(SeekFrom::Start(76)).map_err(|e| e.to_string())?;
    file.write_all(&rng_buf).map_err(|e| e.to_string())?;
    file.sync_data().map_err(|e| e.to_string())?;

    let zeros = [0u8; NONCE_LEN + GRD_WRAPPED_PEPPER_LEN];
    file.seek(SeekFrom::Start(76)).map_err(|e| e.to_string())?;
    file.write_all(&zeros).map_err(|e| e.to_string())?;
    file.seek(SeekFrom::Start(GRD_DESTROYED_OFFSET as u64))
        .map_err(|e| e.to_string())?;
    file.write_all(&[1u8]).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(())
}

/// Authoritative per-UID Guardian storage engine run by `blockpassd`.
pub struct GuardianStore {
    state_dir: PathBuf,
    enforce_backoff: bool,
    backoff_until: HashMap<(u32, [u8; VAULT_ID_LEN]), Instant>,
}

impl GuardianStore {
    pub fn new(state_dir: PathBuf, enforce_backoff: bool) -> Result<Self, String> {
        ensure_secure_dir(&state_dir).map_err(|e| e.to_string())?;
        Ok(Self {
            state_dir,
            enforce_backoff,
            backoff_until: HashMap::new(),
        })
    }

    fn uid_dir(&self, uid: u32) -> PathBuf {
        self.state_dir.join(format!("uid_{uid}"))
    }

    fn record_path(&self, uid: u32, vault_id: &[u8; VAULT_ID_LEN]) -> PathBuf {
        self.uid_dir(uid)
            .join(format!("{}.grd", encode_hex(vault_id)))
    }

    fn count_active_records(&self, uid_dir: &Path) -> usize {
        let Ok(entries) = fs::read_dir(uid_dir) else {
            return 0;
        };
        entries
            .flatten()
            .filter(|e| {
                e.path()
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".grd"))
            })
            .count()
    }

    pub fn handle_request(&mut self, peer_uid: u32, req: GuardianRequest) -> GuardianResponse {
        match req {
            GuardianRequest::Ping => GuardianResponse::Pong {
                version: GUARDIAN_PROTOCOL_VERSION,
                tpm_available: Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists(),
            },
            GuardianRequest::CreateGuard {
                vault_id,
                max_failed_attempts,
                attempt_epoch,
                chain_anchor,
                initial_token,
                auth_verifier,
            } => self.handle_create(
                peer_uid,
                vault_id,
                max_failed_attempts,
                attempt_epoch,
                chain_anchor,
                initial_token,
                &auth_verifier,
            ),
            GuardianRequest::GetStatus { vault_id } => self.handle_status(peer_uid, vault_id),
            GuardianRequest::Authenticate {
                vault_id,
                auth_verifier,
            } => self.handle_authenticate(peer_uid, vault_id, &auth_verifier),
            GuardianRequest::BurnAttempt { vault_id } => self.handle_burn(peer_uid, vault_id),
            GuardianRequest::RotateGuard {
                vault_id,
                old_auth_verifier,
                new_auth_verifier,
                new_max_failed_attempts,
            } => self.handle_rotate_or_policy(
                peer_uid,
                vault_id,
                &old_auth_verifier,
                &new_auth_verifier,
                new_max_failed_attempts,
            ),
            GuardianRequest::UpdatePolicy {
                vault_id,
                auth_verifier,
                new_max_failed_attempts,
            } => self.handle_rotate_or_policy(
                peer_uid,
                vault_id,
                &auth_verifier,
                &auth_verifier,
                new_max_failed_attempts,
            ),
            GuardianRequest::DestroyGuard {
                vault_id,
                auth_verifier,
            } => self.handle_destroy(peer_uid, vault_id, &auth_verifier),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_create(
        &mut self,
        peer_uid: u32,
        vault_id: [u8; VAULT_ID_LEN],
        max_failed_attempts: u16,
        attempt_epoch: [u8; EPOCH_LEN],
        chain_anchor: [u8; TOKEN_LEN],
        initial_token: [u8; TOKEN_LEN],
        auth_verifier: &[u8; 32],
    ) -> GuardianResponse {
        // Validate policy and initial hash-chain token before creating state.
        let status = match verify_ratchet(
            &vault_id,
            &attempt_epoch,
            max_failed_attempts,
            &chain_anchor,
            &initial_token,
        ) {
            Ok(s) => s,
            Err(e) => {
                return GuardianResponse::Error {
                    message: format!("invalid initial ratchet: {e}"),
                }
            }
        };
        if status.failed != 0 {
            return GuardianResponse::Error {
                message: "initial ratchet token must start at 0 failed attempts".into(),
            };
        }

        let uid_dir = self.uid_dir(peer_uid);
        if let Err(e) = ensure_secure_dir(&uid_dir) {
            return GuardianResponse::Error {
                message: format!("failed to prepare uid state dir: {e}"),
            };
        }
        let _lock = match VaultDirLock::acquire_dir(&uid_dir) {
            Ok(l) => l,
            Err(e) => {
                return GuardianResponse::Error {
                    message: format!("failed to lock guardian store: {e}"),
                }
            }
        };

        let path = self.record_path(peer_uid, &vault_id);
        if path.exists() {
            return GuardianResponse::Error {
                message: "a guardian record already exists for this vault_id".into(),
            };
        }
        if self.count_active_records(&uid_dir) >= MAX_VAULTS_PER_UID {
            return GuardianResponse::Error {
                message: format!("maximum guarded vaults per UID ({MAX_VAULTS_PER_UID}) reached"),
            };
        }

        let mut pepper = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *pepper);
        let mut wrap_nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut wrap_nonce);

        let mut rec = GuardRecord {
            owner_uid: peer_uid,
            vault_id,
            max_failed_attempts,
            attempt_epoch,
            chain_anchor,
            wrap_nonce,
            wrapped_pepper: [0u8; GRD_WRAPPED_PEPPER_LEN],
            current_token: initial_token,
            destroyed: false,
        };
        let aad = rec.aad_bytes();
        rec.wrapped_pepper = match wrap_pepper(auth_verifier, &pepper, &aad, &wrap_nonce) {
            Ok(w) => w,
            Err(e) => return GuardianResponse::Error { message: e },
        };

        if let Err(e) = atomic_write_0600(&path, &rec.to_bytes()) {
            return GuardianResponse::Error {
                message: format!("failed to persist guardian record: {e}"),
            };
        }

        GuardianResponse::GuardCreated {
            guardian_pepper: pepper,
        }
    }

    fn handle_status(&self, peer_uid: u32, vault_id: [u8; VAULT_ID_LEN]) -> GuardianResponse {
        let path = self.record_path(peer_uid, &vault_id);
        if !path.exists() {
            return GuardianResponse::Status {
                exists: false,
                destroyed: false,
                failed_attempts: 0,
                max_attempts: 0,
                tampered: false,
            };
        }
        let raw = match read_regular_file(&path) {
            Ok(r) => r,
            Err(_) => {
                return GuardianResponse::Status {
                    exists: true,
                    destroyed: false,
                    failed_attempts: 0,
                    max_attempts: 0,
                    tampered: true,
                }
            }
        };
        let rec = match GuardRecord::parse(&raw) {
            Ok(r) => r,
            Err(_) => {
                return GuardianResponse::Status {
                    exists: true,
                    destroyed: false,
                    failed_attempts: 0,
                    max_attempts: 0,
                    tampered: true,
                }
            }
        };
        if rec.owner_uid != peer_uid || rec.vault_id != vault_id {
            return GuardianResponse::Status {
                exists: true,
                destroyed: false,
                failed_attempts: 0,
                max_attempts: 0,
                tampered: true,
            };
        }
        if rec.destroyed {
            return GuardianResponse::Status {
                exists: true,
                destroyed: true,
                failed_attempts: u32::from(rec.max_failed_attempts),
                max_attempts: rec.max_failed_attempts,
                tampered: false,
            };
        }
        match verify_ratchet(
            &rec.vault_id,
            &rec.attempt_epoch,
            rec.max_failed_attempts,
            &rec.chain_anchor,
            &rec.current_token,
        ) {
            Ok(st) => GuardianResponse::Status {
                exists: true,
                destroyed: false,
                failed_attempts: u32::from(st.failed),
                max_attempts: st.max_attempts,
                tampered: false,
            },
            Err(_) => GuardianResponse::Status {
                exists: true,
                destroyed: false,
                failed_attempts: 0,
                max_attempts: rec.max_failed_attempts,
                tampered: true,
            },
        }
    }

    fn handle_authenticate(
        &mut self,
        peer_uid: u32,
        vault_id: [u8; VAULT_ID_LEN],
        auth_verifier: &[u8; 32],
    ) -> GuardianResponse {
        let uid_dir = self.uid_dir(peer_uid);
        if !uid_dir.exists() {
            return GuardianResponse::NotFound;
        }
        let _lock = match VaultDirLock::acquire_dir(&uid_dir) {
            Ok(l) => l,
            Err(e) => {
                return GuardianResponse::Error {
                    message: format!("failed to lock guardian store: {e}"),
                }
            }
        };

        let path = self.record_path(peer_uid, &vault_id);
        if !path.exists() {
            return GuardianResponse::NotFound;
        }

        let mut file = match open_regular_file_rw(&path) {
            Ok(f) => f,
            Err(e) => {
                return GuardianResponse::Error {
                    message: format!("guardian state inaccessible (fail-closed): {e}"),
                }
            }
        };
        let mut raw = Vec::with_capacity(GRD_FILE_LEN);
        if let Err(e) = file.read_to_end(&mut raw) {
            return GuardianResponse::Error {
                message: format!("failed to read guardian state: {e}"),
            };
        }
        let rec = match GuardRecord::parse(&raw) {
            Ok(r) => r,
            Err(e) => return GuardianResponse::Tampered { reason: e },
        };
        if rec.owner_uid != peer_uid || rec.vault_id != vault_id {
            return GuardianResponse::Tampered {
                reason: "guardian record owner_uid or vault_id mismatch".into(),
            };
        }
        if rec.destroyed {
            return GuardianResponse::SelfDestructed;
        }

        let status = match verify_ratchet(
            &rec.vault_id,
            &rec.attempt_epoch,
            rec.max_failed_attempts,
            &rec.chain_anchor,
            &rec.current_token,
        ) {
            Ok(s) => s,
            Err(e) => {
                return GuardianResponse::Tampered {
                    reason: e.to_string(),
                }
            }
        };

        // Enforce server-side CLOCK_MONOTONIC backoff before burning/checking.
        if self.enforce_backoff {
            if let Some(&until) = self.backoff_until.get(&(peer_uid, vault_id)) {
                let now = Instant::now();
                if now < until {
                    return GuardianResponse::BackoffActive {
                        remaining_ms: (until - now).as_millis() as u64,
                        failed: u32::from(status.failed),
                        max_attempts: status.max_attempts,
                    };
                }
            }
        }

        // If already at 0 remaining (e.g., process killed right after prior pre-burn), shred now!
        if rec.max_failed_attempts > 0 && status.remaining == 0 {
            let _ = crypto_shred_record_file(&mut file);
            self.backoff_until.remove(&(peer_uid, vault_id));
            return GuardianResponse::SelfDestructed;
        }

        // PRE-BURN: durably advance the hash chain on disk BEFORE attempting unwrap!
        let mut next_token = ZERO_TOKEN;
        let mut failed_after_burn = 0u32;
        let mut remaining_after_burn = 0u32;

        if rec.max_failed_attempts > 0 {
            next_token = chain_step(&rec.vault_id, &rec.attempt_epoch, &rec.current_token);
            if let Err(e) = file
                .seek(SeekFrom::Start(GRD_TOKEN_OFFSET as u64))
                .and_then(|_| file.write_all(&next_token))
                .and_then(|_| file.sync_data())
            {
                return GuardianResponse::Error {
                    message: format!("failed to persist pre-burn ratchet (fail-closed): {e}"),
                };
            }
            failed_after_burn = u32::from(status.failed) + 1;
            remaining_after_burn = u32::from(status.remaining) - 1;
        }

        // Attempt authenticated unwrap of guardian_pepper using auth_verifier.
        let aad = rec.aad_bytes();
        match unwrap_pepper(auth_verifier, &rec.wrapped_pepper, &aad, &rec.wrap_nonce) {
            Some(pepper) => {
                // Valid credentials! Reset epoch + ratchet + re-wrap pepper with fresh nonce.
                self.backoff_until.remove(&(peer_uid, vault_id));
                let fresh = match generate_ratchet(&rec.vault_id, rec.max_failed_attempts) {
                    Ok(r) => r,
                    Err(e) => {
                        return GuardianResponse::Error {
                            message: e.to_string(),
                        }
                    }
                };
                let mut new_nonce = [0u8; NONCE_LEN];
                OsRng.fill_bytes(&mut new_nonce);
                let mut updated = GuardRecord {
                    owner_uid: peer_uid,
                    vault_id: rec.vault_id,
                    max_failed_attempts: rec.max_failed_attempts,
                    attempt_epoch: fresh.attempt_epoch,
                    chain_anchor: fresh.chain_anchor,
                    wrap_nonce: new_nonce,
                    wrapped_pepper: [0u8; GRD_WRAPPED_PEPPER_LEN],
                    current_token: fresh.current_token,
                    destroyed: false,
                };
                let new_aad = updated.aad_bytes();
                updated.wrapped_pepper =
                    match wrap_pepper(auth_verifier, &pepper, &new_aad, &new_nonce) {
                        Ok(w) => w,
                        Err(e) => return GuardianResponse::Error { message: e },
                    };
                drop(file);
                if let Err(e) = atomic_write_0600(&path, &updated.to_bytes()) {
                    return GuardianResponse::Error {
                        message: format!("failed to reset guardian record: {e}"),
                    };
                }
                GuardianResponse::Authenticated {
                    guardian_pepper: pepper,
                    new_epoch: fresh.attempt_epoch,
                    new_anchor: fresh.chain_anchor,
                    new_token: fresh.current_token,
                }
            }
            None => {
                if rec.max_failed_attempts > 0 && remaining_after_burn == 0 {
                    let _ = crypto_shred_record_file(&mut file);
                    self.backoff_until.remove(&(peer_uid, vault_id));
                    return GuardianResponse::SelfDestructed;
                }
                let backoff_ms = if rec.max_failed_attempts > 0 {
                    backoff_ms_for_failures(failed_after_burn)
                } else {
                    0
                };
                if self.enforce_backoff && backoff_ms > 0 {
                    self.backoff_until.insert(
                        (peer_uid, vault_id),
                        Instant::now() + Duration::from_millis(backoff_ms),
                    );
                }
                GuardianResponse::AuthFailed {
                    failed: failed_after_burn,
                    max_attempts: rec.max_failed_attempts,
                    backoff_ms,
                    next_token,
                }
            }
        }
    }

    fn handle_burn(&mut self, peer_uid: u32, vault_id: [u8; VAULT_ID_LEN]) -> GuardianResponse {
        let uid_dir = self.uid_dir(peer_uid);
        if !uid_dir.exists() {
            return GuardianResponse::NotFound;
        }
        let _lock = match VaultDirLock::acquire_dir(&uid_dir) {
            Ok(l) => l,
            Err(e) => {
                return GuardianResponse::Error {
                    message: format!("failed to lock guardian store: {e}"),
                }
            }
        };

        let path = self.record_path(peer_uid, &vault_id);
        if !path.exists() {
            return GuardianResponse::NotFound;
        }

        let mut file = match open_regular_file_rw(&path) {
            Ok(f) => f,
            Err(e) => {
                return GuardianResponse::Error {
                    message: format!("guardian state inaccessible (fail-closed): {e}"),
                }
            }
        };
        let mut raw = Vec::with_capacity(GRD_FILE_LEN);
        if let Err(e) = file.read_to_end(&mut raw) {
            return GuardianResponse::Error {
                message: format!("failed to read guardian state: {e}"),
            };
        }
        let rec = match GuardRecord::parse(&raw) {
            Ok(r) => r,
            Err(e) => return GuardianResponse::Tampered { reason: e },
        };
        if rec.owner_uid != peer_uid || rec.vault_id != vault_id {
            return GuardianResponse::Tampered {
                reason: "guardian record owner_uid or vault_id mismatch".into(),
            };
        }
        if rec.destroyed {
            return GuardianResponse::SelfDestructed;
        }
        if rec.max_failed_attempts == 0 {
            return GuardianResponse::BurnDisabled;
        }

        let status = match verify_ratchet(
            &rec.vault_id,
            &rec.attempt_epoch,
            rec.max_failed_attempts,
            &rec.chain_anchor,
            &rec.current_token,
        ) {
            Ok(s) => s,
            Err(e) => {
                return GuardianResponse::Tampered {
                    reason: e.to_string(),
                }
            }
        };

        if status.remaining <= 1 {
            let _ = crypto_shred_record_file(&mut file);
            self.backoff_until.remove(&(peer_uid, vault_id));
            return GuardianResponse::SelfDestructed;
        }

        let next_token = chain_step(&rec.vault_id, &rec.attempt_epoch, &rec.current_token);
        if let Err(e) = file
            .seek(SeekFrom::Start(GRD_TOKEN_OFFSET as u64))
            .and_then(|_| file.write_all(&next_token))
            .and_then(|_| file.sync_data())
        {
            return GuardianResponse::Error {
                message: format!("failed to persist burned attempt: {e}"),
            };
        }

        let failed_after = u32::from(status.failed) + 1;
        let backoff_ms = backoff_ms_for_failures(failed_after);
        if self.enforce_backoff && backoff_ms > 0 {
            self.backoff_until.insert(
                (peer_uid, vault_id),
                Instant::now() + Duration::from_millis(backoff_ms),
            );
        }

        GuardianResponse::AuthFailed {
            failed: failed_after,
            max_attempts: rec.max_failed_attempts,
            backoff_ms,
            next_token,
        }
    }

    fn handle_rotate_or_policy(
        &mut self,
        peer_uid: u32,
        vault_id: [u8; VAULT_ID_LEN],
        old_auth_verifier: &[u8; 32],
        new_auth_verifier: &[u8; 32],
        new_max_failed_attempts: u16,
    ) -> GuardianResponse {
        if new_max_failed_attempts != 0
            && !(3..=MAX_ATTEMPTS_LIMIT).contains(&new_max_failed_attempts)
        {
            return GuardianResponse::Error {
                message: "invalid attempt limit (use 0 or 3..=100)".into(),
            };
        }

        // First authenticate old_auth_verifier (with full pre-burn & self-destruct protection!).
        let pepper = match self.handle_authenticate(peer_uid, vault_id, old_auth_verifier) {
            GuardianResponse::Authenticated {
                guardian_pepper, ..
            } => guardian_pepper,
            other => return other,
        };

        let uid_dir = self.uid_dir(peer_uid);
        let _lock = match VaultDirLock::acquire_dir(&uid_dir) {
            Ok(l) => l,
            Err(e) => {
                return GuardianResponse::Error {
                    message: format!("failed to lock guardian store: {e}"),
                }
            }
        };

        let fresh = match generate_ratchet(&vault_id, new_max_failed_attempts) {
            Ok(r) => r,
            Err(e) => {
                return GuardianResponse::Error {
                    message: e.to_string(),
                }
            }
        };
        let mut new_nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut new_nonce);
        let mut updated = GuardRecord {
            owner_uid: peer_uid,
            vault_id,
            max_failed_attempts: new_max_failed_attempts,
            attempt_epoch: fresh.attempt_epoch,
            chain_anchor: fresh.chain_anchor,
            wrap_nonce: new_nonce,
            wrapped_pepper: [0u8; GRD_WRAPPED_PEPPER_LEN],
            current_token: fresh.current_token,
            destroyed: false,
        };
        let new_aad = updated.aad_bytes();
        updated.wrapped_pepper = match wrap_pepper(new_auth_verifier, &pepper, &new_aad, &new_nonce)
        {
            Ok(w) => w,
            Err(e) => return GuardianResponse::Error { message: e },
        };

        let path = self.record_path(peer_uid, &vault_id);
        if let Err(e) = atomic_write_0600(&path, &updated.to_bytes()) {
            return GuardianResponse::Error {
                message: format!("failed to update guardian record: {e}"),
            };
        }

        GuardianResponse::Authenticated {
            guardian_pepper: pepper,
            new_epoch: fresh.attempt_epoch,
            new_anchor: fresh.chain_anchor,
            new_token: fresh.current_token,
        }
    }

    fn handle_destroy(
        &mut self,
        peer_uid: u32,
        vault_id: [u8; VAULT_ID_LEN],
        auth_verifier: &[u8; 32],
    ) -> GuardianResponse {
        match self.handle_authenticate(peer_uid, vault_id, auth_verifier) {
            GuardianResponse::Authenticated { .. } => {}
            other => return other,
        }
        let uid_dir = self.uid_dir(peer_uid);
        let _lock = match VaultDirLock::acquire_dir(&uid_dir) {
            Ok(l) => l,
            Err(e) => {
                return GuardianResponse::Error {
                    message: format!("failed to lock guardian store: {e}"),
                }
            }
        };
        let path = self.record_path(peer_uid, &vault_id);
        if let Ok(mut file) = open_regular_file_rw(&path) {
            let _ = crypto_shred_record_file(&mut file);
        }
        self.backoff_until.remove(&(peer_uid, vault_id));
        GuardianResponse::Destroyed
    }
}
