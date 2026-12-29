use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::format::VAULT_ID_LEN;
use crate::crypto::ratchet::{EPOCH_LEN, TOKEN_LEN};
use crate::guardian::protocol::{
    read_frame, write_frame, GuardianRequest, GuardianResponse, ProtocolError,
};
use crate::guardian::DEFAULT_SOCKET_PATH;

const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Error)]
pub enum GuardianClientError {
    #[error("Blockpass Guardian service (blockpassd) is unavailable at {0}")]
    Unavailable(String),
    #[error("Guardian IPC protocol error: {0}")]
    Protocol(#[from] ProtocolError),
}

/// Client for talking to the privilege-separated `blockpassd` Guardian daemon over Unix domain socket.
#[derive(Debug, Clone)]
pub struct GuardianClient {
    socket_path: PathBuf,
}

impl Default for GuardianClient {
    fn default() -> Self {
        Self::system_default()
    }
}

impl GuardianClient {
    /// Connects strictly to the hardcoded system Guardian socket `/run/blockpass/guardian.sock`.
    /// Never reads environment overrides in production to prevent socket spoofing.
    pub fn system_default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
        }
    }

    /// Explicit socket path constructor (used for automated tests and custom deployments).
    pub fn with_socket(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn send(&self, req: &GuardianRequest) -> Result<GuardianResponse, GuardianClientError> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .map_err(|_| GuardianClientError::Unavailable(self.socket_path.display().to_string()))?;
        let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));

        let encoded = req.encode();
        write_frame(&mut stream, &encoded)?;
        let resp_bytes = read_frame(&mut stream)?;
        let resp = GuardianResponse::decode(&resp_bytes)?;
        Ok(resp)
    }

    /// Probes whether `blockpassd` is running and responsive.
    pub fn probe(&self) -> Option<(u16, bool)> {
        match self.send(&GuardianRequest::Ping) {
            Ok(GuardianResponse::Pong {
                version,
                tpm_available,
            }) => Some((version, tpm_available)),
            _ => None,
        }
    }

    pub fn is_available(&self) -> bool {
        self.probe().is_some()
    }

    pub fn create_guard(
        &self,
        vault_id: [u8; VAULT_ID_LEN],
        max_failed_attempts: u16,
        attempt_epoch: [u8; EPOCH_LEN],
        chain_anchor: [u8; TOKEN_LEN],
        initial_token: [u8; TOKEN_LEN],
        auth_verifier: Zeroizing<[u8; 32]>,
    ) -> Result<GuardianResponse, GuardianClientError> {
        self.send(&GuardianRequest::CreateGuard {
            vault_id,
            max_failed_attempts,
            attempt_epoch,
            chain_anchor,
            initial_token,
            auth_verifier,
        })
    }

    pub fn get_status(
        &self,
        vault_id: [u8; VAULT_ID_LEN],
    ) -> Result<GuardianResponse, GuardianClientError> {
        self.send(&GuardianRequest::GetStatus { vault_id })
    }

    pub fn authenticate(
        &self,
        vault_id: [u8; VAULT_ID_LEN],
        auth_verifier: Zeroizing<[u8; 32]>,
    ) -> Result<GuardianResponse, GuardianClientError> {
        self.send(&GuardianRequest::Authenticate {
            vault_id,
            auth_verifier,
        })
    }

    pub fn burn_attempt(
        &self,
        vault_id: [u8; VAULT_ID_LEN],
    ) -> Result<GuardianResponse, GuardianClientError> {
        self.send(&GuardianRequest::BurnAttempt { vault_id })
    }

    pub fn rotate_guard(
        &self,
        vault_id: [u8; VAULT_ID_LEN],
        old_auth_verifier: Zeroizing<[u8; 32]>,
        new_auth_verifier: Zeroizing<[u8; 32]>,
        new_max_failed_attempts: u16,
    ) -> Result<GuardianResponse, GuardianClientError> {
        self.send(&GuardianRequest::RotateGuard {
            vault_id,
            old_auth_verifier,
            new_auth_verifier,
            new_max_failed_attempts,
        })
    }

    pub fn update_policy(
        &self,
        vault_id: [u8; VAULT_ID_LEN],
        auth_verifier: Zeroizing<[u8; 32]>,
        new_max_failed_attempts: u16,
    ) -> Result<GuardianResponse, GuardianClientError> {
        self.send(&GuardianRequest::UpdatePolicy {
            vault_id,
            auth_verifier,
            new_max_failed_attempts,
        })
    }
}
