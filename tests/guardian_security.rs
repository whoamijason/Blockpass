use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tempfile::TempDir;
use zeroize::Zeroizing;

use blockpass::app::worker::{handle_request, AttemptScope, WorkerRequest, WorkerResponse};
use blockpass::crypto::format::{encode_hex, FileKind, KdfParams};
use blockpass::crypto::ratchet::generate_ratchet;
use blockpass::crypto::{open_document, random_vault_id, CryptoError};
use blockpass::guardian::client::GuardianClient;
use blockpass::guardian::protocol::{read_frame, write_frame, GuardianRequest, GuardianResponse};
use blockpass::guardian::store::GuardianStore;
use blockpass::storage::attempts::FailureOutcome;
use blockpass::storage::{atomic_write_0600, legacy_attempts_path_for, read_regular_file};

struct TestGuardianServer {
    socket_path: PathBuf,
    state_dir: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestGuardianServer {
    fn start(dir: &TempDir) -> Self {
        let socket_path = dir.path().join("guardian.sock");
        let state_dir = dir.path().join("guardian_state");
        let listener = UnixListener::bind(&socket_path).expect("bind test guardian socket");
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let state_c = state_dir.clone();

        let handle = thread::spawn(move || {
            let mut store = GuardianStore::new(state_c, false).unwrap();
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut cred = libc::ucred {
                            pid: 0,
                            uid: u32::MAX,
                            gid: u32::MAX,
                        };
                        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
                        let rc = unsafe {
                            libc::getsockopt(
                                stream.as_raw_fd(),
                                libc::SOL_SOCKET,
                                libc::SO_PEERCRED,
                                &mut cred as *mut libc::ucred as *mut libc::c_void,
                                &mut len,
                            )
                        };
                        if rc != 0 {
                            continue;
                        }
                        let Ok(raw) = read_frame(&mut stream) else {
                            continue;
                        };
                        let Ok(req) = GuardianRequest::decode(&raw) else {
                            continue;
                        };
                        let resp = store.handle_request(cred.uid, req);
                        let _ = write_frame(&mut stream, &resp.encode());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            socket_path,
            state_dir,
            stop,
            handle: Some(handle),
        }
    }

    fn client(&self) -> GuardianClient {
        GuardianClient::with_socket(self.socket_path.clone())
    }

    fn stop_now(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for TestGuardianServer {
    fn drop(&mut self) {
        self.stop_now();
    }
}

#[test]
fn guardian_anti_rollback_snapshot_defeated_by_crypto_shred() {
    let dir = TempDir::new().unwrap();
    let srv = TestGuardianServer::start(&dir);
    let client = srv.client();
    assert!(client.is_available());

    let vault_path = dir.path().join("vault.bpv");
    let snapshot_path = dir.path().join("attacker_snapshot.bpv");

    // 1. Create Guardian-protected vault (limit = 3)
    let resp = handle_request(WorkerRequest::CreateVault {
        req_id: 1,
        vault_path: vault_path.clone(),
        username: "nokia".to_string().into(),
        password: "UltraSecretMaster#2026".to_string().into(),
        max_failed_attempts: 3,
        kdf: KdfParams::FAST_TEST,
        guardian: client.clone(),
        prefer_standalone: false,
    });
    let header = match resp {
        WorkerResponse::VaultOpened { header, .. } => header,
        _ => panic!("expected Guardian vault creation to succeed"),
    };
    assert!(header.is_guardian_protected());
    assert!(!legacy_attempts_path_for(&vault_path).exists());

    // 2. ATTACK: Copy vault.bpv at failed_attempts = 0 BEFORE trying any wrong password!
    let snap_bytes = read_regular_file(&vault_path).unwrap();
    atomic_write_0600(&snapshot_path, &snap_bytes).unwrap();

    // Direct offline decryption without Guardian MUST be refused / impossible!
    assert!(matches!(
        open_document(
            FileKind::Vault,
            &snap_bytes,
            "nokia",
            "UltraSecretMaster#2026"
        ),
        Err(CryptoError::GuardianRequired)
    ));

    // 3. Exhaust all 3 attempts with wrong passwords -> Guardian crypto-shreds guardian_pepper!
    for i in 1..=3 {
        let r = handle_request(WorkerRequest::UnlockVault {
            req_id: i + 10,
            vault_path: vault_path.clone(),
            username: "nokia".to_string().into(),
            password: format!("WrongGuess#{i}").into(),
            guardian: client.clone(),
        });
        match (i, r) {
            (
                1 | 2,
                WorkerResponse::AuthFailed {
                    outcome: Some(FailureOutcome::Remaining { failed, .. }),
                    ..
                },
            ) => assert_eq!(failed, i as u32),
            (
                3,
                WorkerResponse::AuthFailed {
                    outcome: Some(FailureOutcome::SelfDestructed { .. }),
                    ..
                },
            ) => {}
            other => panic!("unexpected outcome at attempt {i}: {:?}", other.0),
        }
    }
    assert!(!vault_path.exists());

    // 4. ATTACK: Restore pre-attack snapshot.bpv back onto vault.bpv and try the EXACT CORRECT password!
    atomic_write_0600(&vault_path, &snap_bytes).unwrap();
    let r_restored = handle_request(WorkerRequest::UnlockVault {
        req_id: 99,
        vault_path: vault_path.clone(),
        username: "nokia".to_string().into(),
        password: "UltraSecretMaster#2026".to_string().into(),
        guardian: client.clone(),
    });
    // MUST FAIL with SelfDestructed and wipe the restored snapshot too!
    assert!(matches!(
        r_restored,
        WorkerResponse::AuthFailed {
            outcome: Some(FailureOutcome::SelfDestructed { .. }),
            ..
        }
    ));
    assert!(
        !vault_path.exists(),
        "restored snapshot of a crypto-shredded vault must be wiped immediately"
    );
}

#[test]
fn guardian_unavailable_fails_closed_no_downgrade() {
    let dir = TempDir::new().unwrap();
    let mut srv = TestGuardianServer::start(&dir);
    let client = srv.client();
    let vault_path = dir.path().join("vault.bpv");

    let resp = handle_request(WorkerRequest::CreateVault {
        req_id: 1,
        vault_path: vault_path.clone(),
        username: "alice".to_string().into(),
        password: "AliceMaster#2026".to_string().into(),
        max_failed_attempts: 5,
        kdf: KdfParams::FAST_TEST,
        guardian: client.clone(),
        prefer_standalone: false,
    });
    assert!(matches!(resp, WorkerResponse::VaultOpened { .. }));

    // Stop Guardian daemon -> unlocking even with RIGHT password MUST fail closed!
    srv.stop_now();
    let r = handle_request(WorkerRequest::UnlockVault {
        req_id: 2,
        vault_path: vault_path.clone(),
        username: "alice".to_string().into(),
        password: "AliceMaster#2026".to_string().into(),
        guardian: client.clone(),
    });
    match r {
        WorkerResponse::AuthFailed { message, .. } => {
            assert!(message.contains("blockpassd"));
        }
        _ => panic!("must fail closed when Guardian daemon is unavailable"),
    }
}

#[test]
fn guardian_cross_uid_isolation_prevents_interference() {
    let dir = TempDir::new().unwrap();
    let mut store = GuardianStore::new(dir.path().join("state"), false).unwrap();
    let vault_id = random_vault_id();
    let ratchet = generate_ratchet(&vault_id, 3).unwrap();
    let verifier = Zeroizing::new([0x42u8; 32]);

    let created = store.handle_request(
        1000,
        GuardianRequest::CreateGuard {
            vault_id,
            max_failed_attempts: 3,
            attempt_epoch: ratchet.attempt_epoch,
            chain_anchor: ratchet.chain_anchor,
            initial_token: ratchet.current_token,
            auth_verifier: verifier.clone(),
        },
    );
    assert!(matches!(created, GuardianResponse::GuardCreated { .. }));

    // Different UID (1001) cannot see, burn, authenticate, or destroy UID 1000's vault!
    assert!(matches!(
        store.handle_request(1001, GuardianRequest::GetStatus { vault_id }),
        GuardianResponse::Status { exists: false, .. }
    ));
    assert!(matches!(
        store.handle_request(1001, GuardianRequest::BurnAttempt { vault_id }),
        GuardianResponse::NotFound
    ));
    assert!(matches!(
        store.handle_request(
            1001,
            GuardianRequest::Authenticate {
                vault_id,
                auth_verifier: verifier.clone(),
            }
        ),
        GuardianResponse::NotFound
    ));

    // UID 1000's vault remains completely untouched with 0 failed attempts
    assert!(matches!(
        store.handle_request(1000, GuardianRequest::GetStatus { vault_id }),
        GuardianResponse::Status {
            exists: true,
            destroyed: false,
            failed_attempts: 0,
            max_attempts: 3,
            tampered: false,
        }
    ));
}

#[test]
fn guardian_grd_file_tamper_in_place_detected_fail_closed() {
    let dir = TempDir::new().unwrap();
    let srv = TestGuardianServer::start(&dir);
    let client = srv.client();
    let vault_path = dir.path().join("vault.bpv");

    let resp = handle_request(WorkerRequest::CreateVault {
        req_id: 1,
        vault_path: vault_path.clone(),
        username: "rootuser".to_string().into(),
        password: "RootMaster#2026".to_string().into(),
        max_failed_attempts: 3,
        kdf: KdfParams::FAST_TEST,
        guardian: client.clone(),
        prefer_standalone: false,
    });
    let header = match resp {
        WorkerResponse::VaultOpened { header, .. } => header,
        _ => panic!("create failed"),
    };

    // Burn 1 failure
    let _ = handle_request(WorkerRequest::UnlockVault {
        req_id: 2,
        vault_path: vault_path.clone(),
        username: "rootuser".to_string().into(),
        password: "WrongPass!".to_string().into(),
        guardian: client.clone(),
    });

    // Simulate root trying to zero out the ratchet token inside the .grd binary record (offset 148..180)
    let uid = unsafe { libc::geteuid() };
    let grd_path = srv
        .state_dir
        .join(format!("uid_{uid}"))
        .join(format!("{}.grd", encode_hex(&header.vault_id)));
    let mut grd_bytes = read_regular_file(&grd_path).unwrap();
    assert_eq!(grd_bytes.len(), 197);
    grd_bytes[148..180].fill(0x00);
    atomic_write_0600(&grd_path, &grd_bytes).unwrap();

    // Even with the CORRECT password, Guardian detects tamper and refuses (fail-closed)!
    let r = handle_request(WorkerRequest::UnlockVault {
        req_id: 3,
        vault_path: vault_path.clone(),
        username: "rootuser".to_string().into(),
        password: "RootMaster#2026".to_string().into(),
        guardian: client.clone(),
    });
    match r {
        WorkerResponse::AuthFailed {
            message,
            outcome: None,
            ..
        } => assert!(
            message.to_lowercase().contains("integrity") || message.to_lowercase().contains("tamper"),
            "expected tamper fail-closed message, got: {message}"
        ),
        _ => panic!("tampered .grd must fail closed"),
    }
}

#[test]
fn guardian_export_is_portable_and_import_failures_trigger_crypto_shred() {
    let dir = TempDir::new().unwrap();
    let srv = TestGuardianServer::start(&dir);
    let client = srv.client();
    let vault_path = dir.path().join("vault.bpv");
    let export_path = dir.path().join("portable.bpe");

    // Create Guardian vault
    let (header, master_key, payload) = match handle_request(WorkerRequest::CreateVault {
        req_id: 1,
        vault_path: vault_path.clone(),
        username: "nokia".to_string().into(),
        password: "MasterSecret#2026".to_string().into(),
        max_failed_attempts: 3,
        kdf: KdfParams::FAST_TEST,
        guardian: client.clone(),
        prefer_standalone: false,
    }) {
        WorkerResponse::VaultOpened {
            header,
            master_key,
            payload,
            ..
        } => (header, master_key, payload),
        _ => panic!("create failed"),
    };

    // Export .bpe from Guardian vault -> .bpe MUST be portable (no FLAG_GUARDIAN)
    let exp = handle_request(WorkerRequest::ExportVault {
        req_id: 2,
        vault_path: vault_path.clone(),
        vault_header: header.clone(),
        export_path: export_path.clone(),
        active_username: "nokia".to_string().into(),
        confirm_password: "MasterSecret#2026".to_string().into(),
        expected_key: master_key,
        kdf: KdfParams::FAST_TEST,
        payload,
        guardian: client.clone(),
    });
    let updated_header = match exp {
        WorkerResponse::ExportDone { header, .. } => header,
        _ => panic!("export failed"),
    };
    let bpe_bytes = read_regular_file(&export_path).unwrap();
    let (bpe_hdr, _, _) = open_document(
        FileKind::Export,
        &bpe_bytes,
        "nokia",
        "MasterSecret#2026",
    )
    .expect(".bpe export must open portably without Guardian");
    assert!(!bpe_hdr.is_guardian_protected());

    // Fail importing .bpe 3 times -> Guardian crypto-shreds active vault + wipes vault.bpv!
    for i in 1..=3 {
        let r = handle_request(WorkerRequest::InspectImport {
            req_id: 20 + i,
            vault_path: vault_path.clone(),
            vault_header: updated_header.clone(),
            import_path: export_path.clone(),
            username: "nokia".to_string().into(),
            password: "WrongBpePassword!".to_string().into(),
            guardian: client.clone(),
        });
        match (i, r) {
            (
                1 | 2,
                WorkerResponse::CredentialAttemptFailed {
                    scope: AttemptScope::Import,
                    outcome: Some(FailureOutcome::Remaining { failed, .. }),
                    ..
                },
            ) => assert_eq!(failed, i as u32),
            (
                3,
                WorkerResponse::CredentialAttemptFailed {
                    scope: AttemptScope::Import,
                    outcome: Some(FailureOutcome::SelfDestructed { .. }),
                    ..
                },
            ) => {}
            _ => panic!("unexpected import failure result at attempt {i}"),
        }
    }

    assert!(!vault_path.exists());
    assert!(export_path.exists());
    assert!(matches!(
        client.get_status(updated_header.vault_id),
        Ok(GuardianResponse::Status {
            exists: true,
            destroyed: true,
            ..
        })
    ));
}
