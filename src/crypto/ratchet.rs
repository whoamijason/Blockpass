use rand::{rngs::OsRng, RngCore};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::format::{MAX_ATTEMPTS_LIMIT, VAULT_ID_LEN};

pub const EPOCH_LEN: usize = 16;
pub const TOKEN_LEN: usize = 32;
pub const ZERO_EPOCH: [u8; EPOCH_LEN] = [0u8; EPOCH_LEN];
pub const ZERO_TOKEN: [u8; TOKEN_LEN] = [0u8; TOKEN_LEN];

const RATCHET_STEP_CONTEXT: &str = "blockpass-v2-attempt-ratchet";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RatchetError {
    #[error("invalid self-destruct attempt limit policy")]
    InvalidPolicy,
    #[error("attempt counter integrity verification failed (external tampering or corruption detected)")]
    Tampered,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetMaterial {
    pub attempt_epoch: [u8; EPOCH_LEN],
    pub chain_anchor: [u8; TOKEN_LEN],
    pub current_token: [u8; TOKEN_LEN],
}

impl RatchetMaterial {
    pub const DISABLED: Self = Self {
        attempt_epoch: ZERO_EPOCH,
        chain_anchor: ZERO_TOKEN,
        current_token: ZERO_TOKEN,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RatchetStatus {
    pub failed: u16,
    pub remaining: u16,
    pub max_attempts: u16,
}

pub fn random_epoch() -> [u8; EPOCH_LEN] {
    let mut epoch = [0u8; EPOCH_LEN];
    loop {
        OsRng.fill_bytes(&mut epoch);
        if epoch != ZERO_EPOCH {
            return epoch;
        }
    }
}

/// Computes a single one-way hash-chain step:
/// `T_{k+1} = BLAKE3_derive_key("blockpass-v2-attempt-ratchet", vault_id || epoch || T_k)`.
///
/// Advancing forward requires no secret, while stepping backward (`T_{k+1} -> T_k`)
/// requires finding a 256-bit BLAKE3 preimage.
pub fn chain_step(
    vault_id: &[u8; VAULT_ID_LEN],
    epoch: &[u8; EPOCH_LEN],
    token: &[u8; TOKEN_LEN],
) -> [u8; TOKEN_LEN] {
    let mut hasher = blake3::Hasher::new_derive_key(RATCHET_STEP_CONTEXT);
    hasher.update(vault_id);
    hasher.update(epoch);
    hasher.update(token);
    *hasher.finalize().as_bytes()
}

/// Generates a fresh epoch and one-way hash chain `(T_0, T_N = step^N(T_0))` for a vault.
/// When `max_failed_attempts == 0`, returns the canonical zeroed disabled ratchet.
pub fn generate_ratchet(
    vault_id: &[u8; VAULT_ID_LEN],
    max_failed_attempts: u16,
) -> Result<RatchetMaterial, RatchetError> {
    if max_failed_attempts == 0 {
        return Ok(RatchetMaterial::DISABLED);
    }
    if !(3..=MAX_ATTEMPTS_LIMIT).contains(&max_failed_attempts) {
        return Err(RatchetError::InvalidPolicy);
    }

    let attempt_epoch = random_epoch();
    let mut seed = Zeroizing::new([0u8; TOKEN_LEN]);
    loop {
        OsRng.fill_bytes(&mut *seed);
        if *seed != ZERO_TOKEN {
            break;
        }
    }

    let mut cursor = *seed;
    for _ in 0..max_failed_attempts {
        cursor = chain_step(vault_id, &attempt_epoch, &cursor);
    }

    Ok(RatchetMaterial {
        attempt_epoch,
        chain_anchor: cursor,
        current_token: *seed,
    })
}

/// Verifies that `current_token` belongs to the authenticated chain anchored at `anchor`
/// within `0..=max_attempts` steps, returning exact failed and remaining counts.
pub fn verify_ratchet(
    vault_id: &[u8; VAULT_ID_LEN],
    epoch: &[u8; EPOCH_LEN],
    max_attempts: u16,
    anchor: &[u8; TOKEN_LEN],
    current_token: &[u8; TOKEN_LEN],
) -> Result<RatchetStatus, RatchetError> {
    if max_attempts == 0 {
        let anchor_zero = bool::from(anchor.ct_eq(&ZERO_TOKEN));
        let token_zero = bool::from(current_token.ct_eq(&ZERO_TOKEN));
        let epoch_zero = bool::from(epoch.ct_eq(&ZERO_EPOCH));
        if anchor_zero && token_zero && epoch_zero {
            return Ok(RatchetStatus {
                failed: 0,
                remaining: 0,
                max_attempts: 0,
            });
        }
        return Err(RatchetError::Tampered);
    }

    if !(3..=MAX_ATTEMPTS_LIMIT).contains(&max_attempts) {
        return Err(RatchetError::InvalidPolicy);
    }

    if bool::from(anchor.ct_eq(&ZERO_TOKEN))
        || bool::from(current_token.ct_eq(&ZERO_TOKEN))
        || bool::from(epoch.ct_eq(&ZERO_EPOCH))
    {
        return Err(RatchetError::Tampered);
    }

    let mut cursor = *current_token;
    let mut found_remaining: Option<u16> = None;

    for remaining in 0..=max_attempts {
        if bool::from(cursor.ct_eq(anchor)) && found_remaining.is_none() {
            found_remaining = Some(remaining);
        }
        if remaining < max_attempts {
            cursor = chain_step(vault_id, epoch, &cursor);
        }
    }

    match found_remaining {
        Some(remaining) => Ok(RatchetStatus {
            failed: max_attempts - remaining,
            remaining,
            max_attempts,
        }),
        None => Err(RatchetError::Tampered),
    }
}

/// Progressive brute-force delay schedule in milliseconds based on cumulative failures.
pub fn backoff_ms_for_failures(failed: u32) -> u64 {
    match failed {
        0 | 1 => 0,
        2 => 1000,
        3 => 2000,
        4 => 4000,
        _ => 8000,
    }
}
