pub mod format;
pub mod generator;
pub mod ratchet;
pub mod totp;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::format::{
    validate_document_envelope, DocumentHeader, FileKind, FormatError, KdfParams,
    ParsedDocumentEnvelope, FLAG_NONE, FORMAT_VERSION_V1, FORMAT_VERSION_V2, NONCE_LEN, SALT_LEN,
    VAULT_ID_LEN,
};
use crate::crypto::ratchet::{generate_ratchet, RatchetMaterial, ZERO_EPOCH, ZERO_TOKEN};

const SALT_BIND_CONTEXT: &str = "blockpass-v1-salt-bind";
const VAULT_AEAD_CONTEXT: &str = "blockpass-v1-vault-aead";
const EXPORT_AEAD_CONTEXT: &str = "blockpass-v1-export-aead";
const BACKUP_AEAD_CONTEXT: &str = "blockpass-v2-backup-aead";

const GUARDIAN_AUTH_CONTEXT: &str = "blockpass-v2-guardian-auth";
const GUARDIAN_CLIENT_SHARE_CONTEXT: &str = "blockpass-v2-client-share";
const GUARDIAN_MASTER_COMBINE_CONTEXT: &str = "blockpass-v2-vault-master";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("username and password cannot be empty")]
    EmptyCredentials,
    #[error("invalid file format: {0}")]
    Format(#[from] FormatError),
    #[error("unexpected file kind")]
    WrongFileKind,
    #[error("invalid credentials or corrupted file")]
    AuthenticationFailed,
    #[error("this vault requires the Blockpass Guardian service (blockpassd)")]
    GuardianRequired,
    #[error("internal key derivation error")]
    KdfFailed,
    #[error("authenticated encryption error")]
    EncryptionFailed,
    #[error("invalid TOTP configuration: {0}")]
    InvalidTotp(String),
}

/// 256-bit derived master key held in memory, locked when permitted by OS and zeroized on Drop.
#[derive(Zeroize)]
pub struct MasterKey {
    bytes: Box<[u8; 32]>,
    #[zeroize(skip)]
    mlocked: bool,
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    pub fn from_bytes(raw: [u8; 32]) -> Self {
        let mut boxed = Box::new(raw);
        let mlocked = crate::storage::hardening::mlock_slice(&mut *boxed);
        Self {
            bytes: boxed,
            mlocked,
        }
    }

    pub fn clone_key(&self) -> Self {
        Self::from_bytes(*self.bytes)
    }

    pub fn is_mlocked(&self) -> bool {
        self.mlocked
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&*other.bytes))
    }

    fn derive_subkey(&self, kind: FileKind) -> Zeroizing<[u8; 32]> {
        let context = match kind {
            FileKind::Vault => VAULT_AEAD_CONTEXT,
            FileKind::Export => EXPORT_AEAD_CONTEXT,
            FileKind::Backup => BACKUP_AEAD_CONTEXT,
        };
        Zeroizing::new(blake3::derive_key(context, &*self.bytes))
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.mlocked {
            crate::storage::hardening::munlock_slice(&mut *self.bytes);
            self.mlocked = false;
        }
    }
}

pub fn normalize_username(raw: &str) -> Result<Zeroizing<String>, CryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CryptoError::EmptyCredentials);
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn random_vault_id() -> [u8; VAULT_ID_LEN] {
    let mut id = [0u8; VAULT_ID_LEN];
    OsRng.fill_bytes(&mut id);
    id
}

fn derive_effective_salt(salt: &[u8; SALT_LEN], normalized_user: &str) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(SALT_BIND_CONTEXT);
    hasher.update(salt);
    hasher.update(&(normalized_user.len() as u32).to_le_bytes());
    hasher.update(normalized_user.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(hasher.finalize().as_bytes());
    out
}

/// Derives a 256-bit key binding both normalized username and password via BLAKE3 + Argon2id.
/// For standalone vaults and portable `.bpe` exports, this is directly the `MasterKey`.
/// For Guardian-protected vaults, call `split_password_key` + `combine_guarded_master_key`.
pub fn derive_master_key(
    username: &str,
    password: &str,
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<MasterKey, CryptoError> {
    kdf.validate()?;
    let norm_user = normalize_username(username)?;
    if password.is_empty() {
        return Err(CryptoError::EmptyCredentials);
    }

    let effective_salt = derive_effective_salt(salt, &norm_user);
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|_| CryptoError::KdfFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut raw_key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), &*effective_salt, &mut *raw_key)
        .map_err(|_| CryptoError::KdfFailed)?;

    Ok(MasterKey::from_bytes(*raw_key))
}

/// Splits an Argon2id password key into two domain-separated 256-bit shares:
/// - `auth_verifier`: sent to `blockpassd` to prove credentials and unwrap `guardian_pepper`.
/// - `client_share`: stays strictly inside client RAM and is never transmitted to `blockpassd`.
pub fn split_password_key(pwd_key: &MasterKey) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let auth_verifier = Zeroizing::new(blake3::derive_key(
        GUARDIAN_AUTH_CONTEXT,
        pwd_key.as_bytes(),
    ));
    let client_share = Zeroizing::new(blake3::derive_key(
        GUARDIAN_CLIENT_SHARE_CONTEXT,
        pwd_key.as_bytes(),
    ));
    (auth_verifier, client_share)
}

/// Combines `client_share` (password-derived) and `guardian_pepper` (daemon-held) into the final `MasterKey`.
pub fn combine_guarded_master_key(
    client_share: &[u8; 32],
    guardian_pepper: &[u8; 32],
) -> MasterKey {
    let mut hasher = blake3::Hasher::new_derive_key(GUARDIAN_MASTER_COMBINE_CONTEXT);
    hasher.update(client_share);
    hasher.update(guardian_pepper);
    let mut raw = Zeroizing::new([0u8; 32]);
    raw.copy_from_slice(hasher.finalize().as_bytes());
    MasterKey::from_bytes(*raw)
}

/// Encrypts `plaintext` into a BLKP v2 envelope with explicit protection flags and ratchet state.
#[allow(clippy::too_many_arguments)]
pub fn seal_v2_with_key(
    kind: FileKind,
    vault_id: [u8; VAULT_ID_LEN],
    max_failed_attempts: u16,
    protection_flags: u8,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    ratchet: RatchetMaterial,
    master_key: &MasterKey,
    plaintext: &[u8],
) -> Result<(DocumentHeader, Vec<u8>), CryptoError> {
    let nonce = random_nonce();
    let header = DocumentHeader {
        version: FORMAT_VERSION_V2,
        kind,
        vault_id,
        max_failed_attempts,
        kdf,
        salt,
        nonce,
        protection_flags,
        attempt_epoch: ratchet.attempt_epoch,
        chain_anchor: ratchet.chain_anchor,
    };
    header.validate()?;

    let header_bytes = header.to_v2_bytes();
    let subkey = master_key.derive_subkey(kind);
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let xnonce = XNonce::from_slice(&header.nonce);

    let ciphertext = cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext,
                aad: &header_bytes,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut doc = Vec::with_capacity(header_bytes.len() + ratchet.current_token.len() + ciphertext.len());
    doc.extend_from_slice(&header_bytes);
    doc.extend_from_slice(&ratchet.current_token);
    doc.extend_from_slice(&ciphertext);
    Ok((header, doc))
}

/// Encrypts `plaintext` into a standalone BLKP v2 document using an existing `MasterKey`,
/// generating a fresh nonce and (for `FileKind::Vault`) a fresh one-way hash-chain ratchet.
#[allow(clippy::too_many_arguments)]
pub fn seal_with_key(
    kind: FileKind,
    vault_id: [u8; VAULT_ID_LEN],
    max_failed_attempts: u16,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    master_key: &MasterKey,
    plaintext: &[u8],
) -> Result<(DocumentHeader, Vec<u8>), CryptoError> {
    let ratchet = if kind == FileKind::Vault {
        generate_ratchet(&vault_id, max_failed_attempts)
            .map_err(|_| CryptoError::Format(FormatError::InvalidMaxAttempts))?
    } else {
        RatchetMaterial::DISABLED
    };
    seal_v2_with_key(
        kind,
        vault_id,
        max_failed_attempts,
        FLAG_NONE,
        kdf,
        salt,
        ratchet,
        master_key,
        plaintext,
    )
}

/// Derives a fresh salt + standalone key from `(username, password)` and seals a new BLKP v2 document.
pub fn seal_new_document(
    kind: FileKind,
    vault_id: [u8; VAULT_ID_LEN],
    max_failed_attempts: u16,
    kdf: KdfParams,
    username: &str,
    password: &str,
    plaintext: &[u8],
) -> Result<(DocumentHeader, MasterKey, Vec<u8>), CryptoError> {
    let salt = random_salt();
    let master_key = derive_master_key(username, password, &salt, kdf)?;
    let (header, doc) = seal_with_key(
        kind,
        vault_id,
        max_failed_attempts,
        kdf,
        salt,
        &master_key,
        plaintext,
    )?;
    Ok((header, master_key, doc))
}

/// Seals a legacy BLKP v1 document (used exclusively for backward-compatibility and migration tests).
pub fn seal_v1_legacy_document(
    kind: FileKind,
    vault_id: [u8; VAULT_ID_LEN],
    max_failed_attempts: u16,
    kdf: KdfParams,
    username: &str,
    password: &str,
    plaintext: &[u8],
) -> Result<(DocumentHeader, MasterKey, Vec<u8>), CryptoError> {
    let salt = random_salt();
    let master_key = derive_master_key(username, password, &salt, kdf)?;
    let nonce = random_nonce();
    let header = DocumentHeader {
        version: FORMAT_VERSION_V1,
        kind,
        vault_id,
        max_failed_attempts,
        kdf,
        salt,
        nonce,
        protection_flags: FLAG_NONE,
        attempt_epoch: ZERO_EPOCH,
        chain_anchor: ZERO_TOKEN,
    };
    header.validate()?;

    let header_bytes = header.to_v1_bytes();
    let subkey = master_key.derive_subkey(kind);
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let xnonce = XNonce::from_slice(&header.nonce);

    let ciphertext = cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext,
                aad: &header_bytes,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut doc = Vec::with_capacity(header_bytes.len() + ciphertext.len());
    doc.extend_from_slice(&header_bytes);
    doc.extend_from_slice(&ciphertext);
    Ok((header, master_key, doc))
}

/// Inspects the unencrypted (but AAD-authenticated upon open) header of a v1 or v2 document.
pub fn peek_header(document: &[u8]) -> Result<DocumentHeader, CryptoError> {
    let env = validate_document_envelope(document)?;
    Ok(env.header)
}

/// Inspects the full envelope (header, AAD slice, optional v2 ratchet token, ciphertext).
pub fn peek_envelope(document: &[u8]) -> Result<ParsedDocumentEnvelope<'_>, CryptoError> {
    Ok(validate_document_envelope(document)?)
}

/// Opens and authenticates a v1 or v2 document with an already-derived `MasterKey`.
pub fn open_document_with_key(
    expected_kind: FileKind,
    document: &[u8],
    master_key: &MasterKey,
) -> Result<(DocumentHeader, Zeroizing<Vec<u8>>), CryptoError> {
    let env = validate_document_envelope(document)?;
    if env.header.kind != expected_kind {
        return Err(CryptoError::WrongFileKind);
    }

    let subkey = master_key.derive_subkey(expected_kind);
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let xnonce = XNonce::from_slice(&env.header.nonce);

    let plaintext = cipher
        .decrypt(
            xnonce,
            Payload {
                msg: env.ciphertext,
                aad: env.aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    Ok((env.header, Zeroizing::new(plaintext)))
}

/// Opens and authenticates a standalone (non-Guardian) Vault, Export, or Backup document.
pub fn open_document(
    expected_kind: FileKind,
    document: &[u8],
    username: &str,
    password: &str,
) -> Result<(DocumentHeader, MasterKey, Zeroizing<Vec<u8>>), CryptoError> {
    let env = validate_document_envelope(document)?;
    if env.header.kind != expected_kind {
        return Err(CryptoError::WrongFileKind);
    }
    if env.header.is_guardian_protected() {
        return Err(CryptoError::GuardianRequired);
    }

    let master_key = derive_master_key(username, password, &env.header.salt, env.header.kdf)?;
    let (header, plaintext) = open_document_with_key(expected_kind, document, &master_key)?;
    Ok((header, master_key, plaintext))
}
