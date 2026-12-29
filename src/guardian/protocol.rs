use std::io::{self, Read, Write};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::format::VAULT_ID_LEN;
use crate::crypto::ratchet::{EPOCH_LEN, TOKEN_LEN};

pub const IPC_MAGIC: [u8; 4] = *b"BPG1";
pub const GUARDIAN_PROTOCOL_VERSION: u16 = 1;
pub const MAX_IPC_FRAME_LEN: usize = 4096;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid IPC frame magic")]
    InvalidMagic,
    #[error("IPC frame exceeds maximum safe size")]
    FrameTooLarge,
    #[error("truncated or malformed IPC payload")]
    Malformed,
    #[error("unknown IPC opcode ({0})")]
    UnknownOpcode(u8),
}

#[derive(Debug)]
pub enum GuardianRequest {
    Ping,
    CreateGuard {
        vault_id: [u8; VAULT_ID_LEN],
        max_failed_attempts: u16,
        attempt_epoch: [u8; EPOCH_LEN],
        chain_anchor: [u8; TOKEN_LEN],
        initial_token: [u8; TOKEN_LEN],
        auth_verifier: Zeroizing<[u8; 32]>,
    },
    GetStatus {
        vault_id: [u8; VAULT_ID_LEN],
    },
    Authenticate {
        vault_id: [u8; VAULT_ID_LEN],
        auth_verifier: Zeroizing<[u8; 32]>,
    },
    BurnAttempt {
        vault_id: [u8; VAULT_ID_LEN],
    },
    RotateGuard {
        vault_id: [u8; VAULT_ID_LEN],
        old_auth_verifier: Zeroizing<[u8; 32]>,
        new_auth_verifier: Zeroizing<[u8; 32]>,
        new_max_failed_attempts: u16,
    },
    UpdatePolicy {
        vault_id: [u8; VAULT_ID_LEN],
        auth_verifier: Zeroizing<[u8; 32]>,
        new_max_failed_attempts: u16,
    },
    DestroyGuard {
        vault_id: [u8; VAULT_ID_LEN],
        auth_verifier: Zeroizing<[u8; 32]>,
    },
}

#[derive(Debug)]
pub enum GuardianResponse {
    Pong {
        version: u16,
        tpm_available: bool,
    },
    GuardCreated {
        guardian_pepper: Zeroizing<[u8; 32]>,
    },
    Status {
        exists: bool,
        destroyed: bool,
        failed_attempts: u32,
        max_attempts: u16,
        tampered: bool,
    },
    Authenticated {
        guardian_pepper: Zeroizing<[u8; 32]>,
        new_epoch: [u8; EPOCH_LEN],
        new_anchor: [u8; TOKEN_LEN],
        new_token: [u8; TOKEN_LEN],
    },
    AuthFailed {
        failed: u32,
        max_attempts: u16,
        backoff_ms: u64,
        next_token: [u8; TOKEN_LEN],
    },
    BackoffActive {
        remaining_ms: u64,
        failed: u32,
        max_attempts: u16,
    },
    SelfDestructed,
    Tampered {
        reason: String,
    },
    NotFound,
    Destroyed,
    BurnDisabled,
    Error {
        message: String,
    },
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], ProtocolError> {
        if self.pos + N > self.buf.len() {
            return Err(ProtocolError::Malformed);
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.buf[self.pos..self.pos + N]);
        self.pos += N;
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.read_exact::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16, ProtocolError> {
        Ok(u16::from_le_bytes(self.read_exact::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, ProtocolError> {
        Ok(u32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, ProtocolError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_bool(&mut self) -> Result<bool, ProtocolError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtocolError::Malformed),
        }
    }

    fn read_string(&mut self) -> Result<String, ProtocolError> {
        let len = self.read_u16()? as usize;
        if len > 1024 || self.pos + len > self.buf.len() {
            return Err(ProtocolError::Malformed);
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        String::from_utf8(slice.to_vec()).map_err(|_| ProtocolError::Malformed)
    }

    fn finish(&self) -> Result<(), ProtocolError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(ProtocolError::Malformed)
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let clamped = bytes.len().min(1024);
    out.extend_from_slice(&(clamped as u16).to_le_bytes());
    out.extend_from_slice(&bytes[..clamped]);
}

impl GuardianRequest {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(160));
        match self {
            Self::Ping => out.push(1),
            Self::CreateGuard {
                vault_id,
                max_failed_attempts,
                attempt_epoch,
                chain_anchor,
                initial_token,
                auth_verifier,
            } => {
                out.push(2);
                out.extend_from_slice(vault_id);
                out.extend_from_slice(&max_failed_attempts.to_le_bytes());
                out.extend_from_slice(attempt_epoch);
                out.extend_from_slice(chain_anchor);
                out.extend_from_slice(initial_token);
                out.extend_from_slice(&**auth_verifier);
            }
            Self::GetStatus { vault_id } => {
                out.push(3);
                out.extend_from_slice(vault_id);
            }
            Self::Authenticate {
                vault_id,
                auth_verifier,
            } => {
                out.push(4);
                out.extend_from_slice(vault_id);
                out.extend_from_slice(&**auth_verifier);
            }
            Self::BurnAttempt { vault_id } => {
                out.push(5);
                out.extend_from_slice(vault_id);
            }
            Self::RotateGuard {
                vault_id,
                old_auth_verifier,
                new_auth_verifier,
                new_max_failed_attempts,
            } => {
                out.push(6);
                out.extend_from_slice(vault_id);
                out.extend_from_slice(&**old_auth_verifier);
                out.extend_from_slice(&**new_auth_verifier);
                out.extend_from_slice(&new_max_failed_attempts.to_le_bytes());
            }
            Self::UpdatePolicy {
                vault_id,
                auth_verifier,
                new_max_failed_attempts,
            } => {
                out.push(7);
                out.extend_from_slice(vault_id);
                out.extend_from_slice(&**auth_verifier);
                out.extend_from_slice(&new_max_failed_attempts.to_le_bytes());
            }
            Self::DestroyGuard {
                vault_id,
                auth_verifier,
            } => {
                out.push(8);
                out.extend_from_slice(vault_id);
                out.extend_from_slice(&**auth_verifier);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let op = r.read_u8()?;
        let req = match op {
            1 => Self::Ping,
            2 => Self::CreateGuard {
                vault_id: r.read_exact::<VAULT_ID_LEN>()?,
                max_failed_attempts: r.read_u16()?,
                attempt_epoch: r.read_exact::<EPOCH_LEN>()?,
                chain_anchor: r.read_exact::<TOKEN_LEN>()?,
                initial_token: r.read_exact::<TOKEN_LEN>()?,
                auth_verifier: Zeroizing::new(r.read_exact::<32>()?),
            },
            3 => Self::GetStatus {
                vault_id: r.read_exact::<VAULT_ID_LEN>()?,
            },
            4 => Self::Authenticate {
                vault_id: r.read_exact::<VAULT_ID_LEN>()?,
                auth_verifier: Zeroizing::new(r.read_exact::<32>()?),
            },
            5 => Self::BurnAttempt {
                vault_id: r.read_exact::<VAULT_ID_LEN>()?,
            },
            6 => Self::RotateGuard {
                vault_id: r.read_exact::<VAULT_ID_LEN>()?,
                old_auth_verifier: Zeroizing::new(r.read_exact::<32>()?),
                new_auth_verifier: Zeroizing::new(r.read_exact::<32>()?),
                new_max_failed_attempts: r.read_u16()?,
            },
            7 => Self::UpdatePolicy {
                vault_id: r.read_exact::<VAULT_ID_LEN>()?,
                auth_verifier: Zeroizing::new(r.read_exact::<32>()?),
                new_max_failed_attempts: r.read_u16()?,
            },
            8 => Self::DestroyGuard {
                vault_id: r.read_exact::<VAULT_ID_LEN>()?,
                auth_verifier: Zeroizing::new(r.read_exact::<32>()?),
            },
            other => return Err(ProtocolError::UnknownOpcode(other)),
        };
        r.finish()?;
        Ok(req)
    }
}

impl GuardianResponse {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(160));
        match self {
            Self::Pong {
                version,
                tpm_available,
            } => {
                out.push(1);
                out.extend_from_slice(&version.to_le_bytes());
                out.push(u8::from(*tpm_available));
            }
            Self::GuardCreated { guardian_pepper } => {
                out.push(2);
                out.extend_from_slice(&**guardian_pepper);
            }
            Self::Status {
                exists,
                destroyed,
                failed_attempts,
                max_attempts,
                tampered,
            } => {
                out.push(3);
                out.push(u8::from(*exists));
                out.push(u8::from(*destroyed));
                out.extend_from_slice(&failed_attempts.to_le_bytes());
                out.extend_from_slice(&max_attempts.to_le_bytes());
                out.push(u8::from(*tampered));
            }
            Self::Authenticated {
                guardian_pepper,
                new_epoch,
                new_anchor,
                new_token,
            } => {
                out.push(4);
                out.extend_from_slice(&**guardian_pepper);
                out.extend_from_slice(new_epoch);
                out.extend_from_slice(new_anchor);
                out.extend_from_slice(new_token);
            }
            Self::AuthFailed {
                failed,
                max_attempts,
                backoff_ms,
                next_token,
            } => {
                out.push(5);
                out.extend_from_slice(&failed.to_le_bytes());
                out.extend_from_slice(&max_attempts.to_le_bytes());
                out.extend_from_slice(&backoff_ms.to_le_bytes());
                out.extend_from_slice(next_token);
            }
            Self::BackoffActive {
                remaining_ms,
                failed,
                max_attempts,
            } => {
                out.push(6);
                out.extend_from_slice(&remaining_ms.to_le_bytes());
                out.extend_from_slice(&failed.to_le_bytes());
                out.extend_from_slice(&max_attempts.to_le_bytes());
            }
            Self::SelfDestructed => out.push(7),
            Self::Tampered { reason } => {
                out.push(8);
                push_str(&mut out, reason);
            }
            Self::NotFound => out.push(9),
            Self::Destroyed => out.push(10),
            Self::BurnDisabled => out.push(11),
            Self::Error { message } => {
                out.push(12);
                push_str(&mut out, message);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let op = r.read_u8()?;
        let resp = match op {
            1 => Self::Pong {
                version: r.read_u16()?,
                tpm_available: r.read_bool()?,
            },
            2 => Self::GuardCreated {
                guardian_pepper: Zeroizing::new(r.read_exact::<32>()?),
            },
            3 => Self::Status {
                exists: r.read_bool()?,
                destroyed: r.read_bool()?,
                failed_attempts: r.read_u32()?,
                max_attempts: r.read_u16()?,
                tampered: r.read_bool()?,
            },
            4 => Self::Authenticated {
                guardian_pepper: Zeroizing::new(r.read_exact::<32>()?),
                new_epoch: r.read_exact::<EPOCH_LEN>()?,
                new_anchor: r.read_exact::<TOKEN_LEN>()?,
                new_token: r.read_exact::<TOKEN_LEN>()?,
            },
            5 => Self::AuthFailed {
                failed: r.read_u32()?,
                max_attempts: r.read_u16()?,
                backoff_ms: r.read_u64()?,
                next_token: r.read_exact::<TOKEN_LEN>()?,
            },
            6 => Self::BackoffActive {
                remaining_ms: r.read_u64()?,
                failed: r.read_u32()?,
                max_attempts: r.read_u16()?,
            },
            7 => Self::SelfDestructed,
            8 => Self::Tampered {
                reason: r.read_string()?,
            },
            9 => Self::NotFound,
            10 => Self::Destroyed,
            11 => Self::BurnDisabled,
            12 => Self::Error {
                message: r.read_string()?,
            },
            other => return Err(ProtocolError::UnknownOpcode(other)),
        };
        r.finish()?;
        Ok(resp)
    }
}

pub fn write_frame<W: Write>(stream: &mut W, payload: &[u8]) -> Result<(), ProtocolError> {
    if payload.len() > MAX_IPC_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge);
    }
    let mut header = [0u8; 8];
    header[0..4].copy_from_slice(&IPC_MAGIC);
    header[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

pub fn read_frame<R: Read>(stream: &mut R) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header)?;
    if header[0..4] != IPC_MAGIC {
        return Err(ProtocolError::InvalidMagic);
    }
    let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len == 0 || len > MAX_IPC_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge);
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    stream.read_exact(&mut buf)?;
    Ok(buf)
}
