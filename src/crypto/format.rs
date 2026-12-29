use thiserror::Error;

use crate::crypto::ratchet::{EPOCH_LEN, TOKEN_LEN, ZERO_EPOCH, ZERO_TOKEN};

pub const MAGIC: [u8; 4] = *b"BLKP";
pub const FORMAT_VERSION_V1: u16 = 1;
pub const FORMAT_VERSION_V2: u16 = 2;
pub const FORMAT_VERSION: u16 = FORMAT_VERSION_V2;

pub const HEADER_LEN_V1: usize = 93;
pub const HEADER_LEN_V2: usize = 142;
pub const HEADER_LEN: usize = HEADER_LEN_V2;
pub const RATCHET_SLOT_LEN: usize = TOKEN_LEN;
pub const RATCHET_SLOT_OFFSET: usize = HEADER_LEN_V2;
pub const CIPHERTEXT_OFFSET_V2: usize = HEADER_LEN_V2 + RATCHET_SLOT_LEN;

pub const POLY1305_TAG_LEN: usize = 16;
pub const MIN_DOCUMENT_LEN_V1: usize = HEADER_LEN_V1 + POLY1305_TAG_LEN;
pub const MIN_DOCUMENT_LEN_V2: usize = CIPHERTEXT_OFFSET_V2 + POLY1305_TAG_LEN;
pub const MIN_DOCUMENT_LEN: usize = MIN_DOCUMENT_LEN_V1;
/// Upper bound on document size (64 MiB) to protect against OOM DoS on untrusted imports.
pub const MAX_DOCUMENT_LEN: usize = 64 * 1024 * 1024;

pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const VAULT_ID_LEN: usize = 16;
pub const MAX_ATTEMPTS_LIMIT: u16 = 100;

/// Protection flag bitmask stored in AAD (v2+).
pub const FLAG_NONE: u8 = 0x00;
/// Vault encryption key is split with the isolated `blockpassd` Guardian service.
pub const FLAG_GUARDIAN: u8 = 0x01;
/// Vault Guardian state is additionally bound to a hardware TPM 2.0 NV counter (Phase 3).
pub const FLAG_TPM: u8 = 0x02;
pub const KNOWN_PROTECTION_FLAGS_MASK: u8 = FLAG_GUARDIAN | FLAG_TPM;

/// Safe KDF bounds to prevent DoS from forged headers while allowing strong parameters.
pub const MIN_M_COST_KIB: u32 = 8 * 1024; // 8 MiB floor (for low-RAM/tests)
pub const MAX_M_COST_KIB: u32 = 1024 * 1024; // 1 GiB ceiling
pub const MIN_T_COST: u32 = 1;
pub const MAX_T_COST: u32 = 32;
pub const MIN_P_COST: u32 = 1;
pub const MAX_P_COST: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FileKind {
    Vault = 1,
    Export = 2,
    Backup = 3,
}

impl FileKind {
    pub fn from_byte(b: u8) -> Result<Self, FormatError> {
        match b {
            1 => Ok(Self::Vault),
            2 => Ok(Self::Export),
            3 => Ok(Self::Backup),
            _ => Err(FormatError::InvalidFileKind(b)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Production OWASP/RFC 9106 recommended Argon2id parameters (64 MiB, 3 iterations, 4 lanes).
    pub const PRODUCTION: Self = Self {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 4,
    };

    /// Lightweight valid Argon2id parameters strictly for automated tests.
    pub const FAST_TEST: Self = Self {
        m_cost_kib: MIN_M_COST_KIB,
        t_cost: 1,
        p_cost: 1,
    };

    pub fn validate(self) -> Result<(), FormatError> {
        if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&self.m_cost_kib)
            || !(MIN_T_COST..=MAX_T_COST).contains(&self.t_cost)
            || !(MIN_P_COST..=MAX_P_COST).contains(&self.p_cost)
            || self.m_cost_kib < 8 * self.p_cost
        {
            return Err(FormatError::InvalidKdfParams);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentHeader {
    pub version: u16,
    pub kind: FileKind,
    pub vault_id: [u8; VAULT_ID_LEN],
    /// 0 means disabled; 3..=100 means self-destruct after this many consecutive failures.
    pub max_failed_attempts: u16,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    /// Bitmask of required OS/hardware protection layers (AAD-authenticated in v2).
    pub protection_flags: u8,
    /// Random 128-bit epoch for the embedded hash-chain ratchet (AAD-authenticated in v2).
    pub attempt_epoch: [u8; EPOCH_LEN],
    /// Terminal hash-chain anchor `T_N = step^N(T_0)` (AAD-authenticated in v2).
    pub chain_anchor: [u8; TOKEN_LEN],
}

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("invalid or truncated file")]
    Truncated,
    #[error("file is too large to process safely")]
    TooLarge,
    #[error("unrecognized Blockpass file signature")]
    InvalidMagic,
    #[error("unsupported format version ({0})")]
    UnsupportedVersion(u16),
    #[error("unknown file kind ({0})")]
    InvalidFileKind(u8),
    #[error("KDF parameters out of safe range")]
    InvalidKdfParams,
    #[error("invalid attempt limit (use 0 to disable or 3..=100)")]
    InvalidMaxAttempts,
    #[error("unsupported or tampered protection flags ({0:#04x})")]
    InvalidProtectionFlags(u8),
    #[error("header ratchet fields are inconsistent or tampered")]
    InvalidRatchetHeader,
}

impl DocumentHeader {
    pub fn is_guardian_protected(&self) -> bool {
        self.protection_flags & FLAG_GUARDIAN != 0
    }

    pub fn is_tpm_protected(&self) -> bool {
        self.protection_flags & FLAG_TPM != 0
    }

    pub fn validate(&self) -> Result<(), FormatError> {
        if self.version != FORMAT_VERSION_V1 && self.version != FORMAT_VERSION_V2 {
            return Err(FormatError::UnsupportedVersion(self.version));
        }
        if self.max_failed_attempts != 0
            && !(3..=MAX_ATTEMPTS_LIMIT).contains(&self.max_failed_attempts)
        {
            return Err(FormatError::InvalidMaxAttempts);
        }
        self.kdf.validate()?;

        if self.version == FORMAT_VERSION_V1 {
            if self.kind == FileKind::Backup {
                return Err(FormatError::InvalidFileKind(self.kind as u8));
            }
            if self.protection_flags != FLAG_NONE {
                return Err(FormatError::InvalidProtectionFlags(self.protection_flags));
            }
            if self.attempt_epoch != ZERO_EPOCH || self.chain_anchor != ZERO_TOKEN {
                return Err(FormatError::InvalidRatchetHeader);
            }
        } else {
            if self.protection_flags & !KNOWN_PROTECTION_FLAGS_MASK != 0 {
                return Err(FormatError::InvalidProtectionFlags(self.protection_flags));
            }
            // Exports are always portable across machines and never bind to a local daemon.
            if self.kind == FileKind::Export && self.protection_flags != FLAG_NONE {
                return Err(FormatError::InvalidProtectionFlags(self.protection_flags));
            }
            match self.kind {
                FileKind::Vault => {
                    if self.max_failed_attempts == 0 {
                        if self.attempt_epoch != ZERO_EPOCH || self.chain_anchor != ZERO_TOKEN {
                            return Err(FormatError::InvalidRatchetHeader);
                        }
                    } else if self.attempt_epoch == ZERO_EPOCH || self.chain_anchor == ZERO_TOKEN {
                        return Err(FormatError::InvalidRatchetHeader);
                    }
                }
                FileKind::Export | FileKind::Backup => {
                    if self.attempt_epoch != ZERO_EPOCH || self.chain_anchor != ZERO_TOKEN {
                        return Err(FormatError::InvalidRatchetHeader);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn to_v1_bytes(&self) -> [u8; HEADER_LEN_V1] {
        let mut buf = [0u8; HEADER_LEN_V1];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4..6].copy_from_slice(&FORMAT_VERSION_V1.to_le_bytes());
        buf[6] = self.kind as u8;
        buf[7..23].copy_from_slice(&self.vault_id);
        buf[23..25].copy_from_slice(&self.max_failed_attempts.to_le_bytes());
        buf[25..29].copy_from_slice(&self.kdf.m_cost_kib.to_le_bytes());
        buf[29..33].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        buf[33..37].copy_from_slice(&self.kdf.p_cost.to_le_bytes());
        buf[37..69].copy_from_slice(&self.salt);
        buf[69..93].copy_from_slice(&self.nonce);
        buf
    }

    pub fn to_v2_bytes(&self) -> [u8; HEADER_LEN_V2] {
        let mut buf = [0u8; HEADER_LEN_V2];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4..6].copy_from_slice(&FORMAT_VERSION_V2.to_le_bytes());
        buf[6] = self.kind as u8;
        buf[7..23].copy_from_slice(&self.vault_id);
        buf[23..25].copy_from_slice(&self.max_failed_attempts.to_le_bytes());
        buf[25..29].copy_from_slice(&self.kdf.m_cost_kib.to_le_bytes());
        buf[29..33].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        buf[33..37].copy_from_slice(&self.kdf.p_cost.to_le_bytes());
        buf[37..69].copy_from_slice(&self.salt);
        buf[69..93].copy_from_slice(&self.nonce);
        buf[93] = self.protection_flags;
        buf[94..110].copy_from_slice(&self.attempt_epoch);
        buf[110..142].copy_from_slice(&self.chain_anchor);
        buf
    }

    /// Serializes header according to `self.version`.
    pub fn to_bytes(&self) -> Vec<u8> {
        if self.version == FORMAT_VERSION_V1 {
            self.to_v1_bytes().to_vec()
        } else {
            self.to_v2_bytes().to_vec()
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < HEADER_LEN_V1 {
            return Err(FormatError::Truncated);
        }
        if bytes[0..4] != MAGIC {
            return Err(FormatError::InvalidMagic);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != FORMAT_VERSION_V1 && version != FORMAT_VERSION_V2 {
            return Err(FormatError::UnsupportedVersion(version));
        }

        let kind = FileKind::from_byte(bytes[6])?;
        let mut vault_id = [0u8; VAULT_ID_LEN];
        vault_id.copy_from_slice(&bytes[7..23]);
        let max_failed_attempts = u16::from_le_bytes([bytes[23], bytes[24]]);
        let m_cost_kib = u32::from_le_bytes([bytes[25], bytes[26], bytes[27], bytes[28]]);
        let t_cost = u32::from_le_bytes([bytes[29], bytes[30], bytes[31], bytes[32]]);
        let p_cost = u32::from_le_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[37..69]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[69..93]);

        let (protection_flags, attempt_epoch, chain_anchor) = if version == FORMAT_VERSION_V2 {
            if bytes.len() < HEADER_LEN_V2 {
                return Err(FormatError::Truncated);
            }
            let flags = bytes[93];
            let mut epoch = [0u8; EPOCH_LEN];
            epoch.copy_from_slice(&bytes[94..110]);
            let mut anchor = [0u8; TOKEN_LEN];
            anchor.copy_from_slice(&bytes[110..142]);
            (flags, epoch, anchor)
        } else {
            (FLAG_NONE, ZERO_EPOCH, ZERO_TOKEN)
        };

        let header = Self {
            version,
            kind,
            vault_id,
            max_failed_attempts,
            kdf: KdfParams {
                m_cost_kib,
                t_cost,
                p_cost,
            },
            salt,
            nonce,
            protection_flags,
            attempt_epoch,
            chain_anchor,
        };
        header.validate()?;
        Ok(header)
    }

    pub fn vault_id_hex(&self) -> String {
        encode_hex(&self.vault_id)
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = nibble(hi_b)?;
        let lo = nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDocumentEnvelope<'a> {
    pub header: DocumentHeader,
    pub aad: &'a [u8],
    pub current_token: Option<[u8; TOKEN_LEN]>,
    pub ciphertext: &'a [u8],
}

pub fn validate_document_envelope(bytes: &[u8]) -> Result<ParsedDocumentEnvelope<'_>, FormatError> {
    if bytes.len() < MIN_DOCUMENT_LEN_V1 {
        return Err(FormatError::Truncated);
    }
    if bytes.len() > MAX_DOCUMENT_LEN {
        return Err(FormatError::TooLarge);
    }
    if bytes[0..4] != MAGIC {
        return Err(FormatError::InvalidMagic);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    match version {
        FORMAT_VERSION_V1 => {
            let header = DocumentHeader::parse(&bytes[..HEADER_LEN_V1])?;
            Ok(ParsedDocumentEnvelope {
                header,
                aad: &bytes[..HEADER_LEN_V1],
                current_token: None,
                ciphertext: &bytes[HEADER_LEN_V1..],
            })
        }
        FORMAT_VERSION_V2 => {
            if bytes.len() < MIN_DOCUMENT_LEN_V2 {
                return Err(FormatError::Truncated);
            }
            let header = DocumentHeader::parse(&bytes[..HEADER_LEN_V2])?;
            let mut token = [0u8; TOKEN_LEN];
            token.copy_from_slice(&bytes[RATCHET_SLOT_OFFSET..CIPHERTEXT_OFFSET_V2]);
            Ok(ParsedDocumentEnvelope {
                header,
                aad: &bytes[..HEADER_LEN_V2],
                current_token: Some(token),
                ciphertext: &bytes[CIPHERTEXT_OFFSET_V2..],
            })
        }
        other => Err(FormatError::UnsupportedVersion(other)),
    }
}
