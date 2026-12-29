use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::Arc;
use std::thread;
use tempfile::TempDir;

use blockpass::app::worker::{handle_request, WorkerRequest, WorkerResponse};
use blockpass::crypto::format::{
    DocumentHeader, FileKind, KdfParams, CIPHERTEXT_OFFSET_V2, FLAG_NONE, FORMAT_VERSION_V2,
    RATCHET_SLOT_OFFSET,
};
use blockpass::crypto::generator::{
    evaluate_strength, generate_password, PasswordGenMode, PasswordGenOptions, StrengthLevel,
    WORDLIST,
};
use blockpass::crypto::ratchet::{generate_ratchet, ZERO_EPOCH, ZERO_TOKEN};
use blockpass::crypto::totp::{generate_hotp_raw, generate_totp, parse_totp_input, TotpAlgorithm};
use blockpass::crypto::{
    open_document, peek_header, random_vault_id, seal_new_document, seal_v1_legacy_document,
    CryptoError,
};
use blockpass::domain::sanitize::{sanitize_multiline, sanitize_single_line, truncate_graphemes};
use blockpass::domain::{EntryDraft, ImportStrategy, VaultEntry, VaultPayload};
use blockpass::guardian::client::GuardianClient;
use blockpass::storage::attempts::{
    finalize_failed_attempt, inspect_vault_attempts, pre_burn_attempt_locked,
    write_legacy_v1_attempts_for_test, AttemptError, FailureOutcome,
};
use blockpass::storage::backups::{create_encrypted_backup, list_backups};
use blockpass::storage::{
    atomic_write_0600, legacy_attempts_path_for, read_regular_file, StorageError, VaultDirLock,
};

fn hermetic_guardian(dir: &TempDir) -> GuardianClient {
    GuardianClient::with_socket(dir.path().join("no-guardian.sock"))
}

#[test]
fn roundtrip_and_strict_aead_authentication() {
    let vault_id = random_vault_id();
    let payload = b"{\"entries\":[{\"title\":\"GitHub\",\"password\":\"S3cur3!Pass\"}]}";

    let (header, _key, doc) = seal_new_document(
        FileKind::Vault,
        vault_id,
        5,
        KdfParams::FAST_TEST,
        "alice",
        "SuperSecretMaster#2026",
        payload,
    )
    .expect("seal succeeds");
    assert_eq!(header.version, FORMAT_VERSION_V2);

    // Exact credentials succeed
    let (parsed, _k2, plain) = open_document(
        FileKind::Vault,
        &doc,
        "alice",
        "SuperSecretMaster#2026",
    )
    .expect("open succeeds");
    assert_eq!(parsed, header);
    assert_eq!(&*plain, payload);

    // Trimmed username matches, wrong username fails identically
    assert!(open_document(FileKind::Vault, &doc, "  alice  ", "SuperSecretMaster#2026").is_ok());
    assert!(matches!(
        open_document(FileKind::Vault, &doc, "bob", "SuperSecretMaster#2026"),
        Err(CryptoError::AuthenticationFailed)
    ));
    assert!(matches!(
        open_document(FileKind::Vault, &doc, "alice", "WrongPassword"),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Domain separation: Vault cannot be opened as Export or Backup
    assert!(matches!(
        open_document(FileKind::Export, &doc, "alice", "SuperSecretMaster#2026"),
        Err(CryptoError::WrongFileKind)
    ));
    assert!(matches!(
        open_document(FileKind::Backup, &doc, "alice", "SuperSecretMaster#2026"),
        Err(CryptoError::WrongFileKind)
    ));

    // 1-bit tamper in header AAD (max_failed_attempts byte at offset 23) MUST fail!
    let mut tampered_header = doc.clone();
    tampered_header[23] ^= 0x01;
    assert!(open_document(
        FileKind::Vault,
        &tampered_header,
        "alice",
        "SuperSecretMaster#2026"
    )
    .is_err());

    // 1-bit tamper in chain_anchor (AAD offset 110) MUST fail!
    let mut tampered_anchor = doc.clone();
    tampered_anchor[110] ^= 0x01;
    assert!(matches!(
        open_document(
            FileKind::Vault,
            &tampered_anchor,
            "alice",
            "SuperSecretMaster#2026"
        ),
        Err(CryptoError::AuthenticationFailed)
    ));

    // 1-bit tamper in ciphertext MUST fail!
    let mut tampered_ct = doc.clone();
    tampered_ct[CIPHERTEXT_OFFSET_V2 + 2] ^= 0x80;
    assert!(matches!(
        open_document(
            FileKind::Vault,
            &tampered_ct,
            "alice",
            "SuperSecretMaster#2026"
        ),
        Err(CryptoError::AuthenticationFailed)
    ));

    // 1-bit tamper in Poly1305 tag (last byte) MUST fail!
    let mut tampered_tag = doc.clone();
    let last = tampered_tag.len() - 1;
    tampered_tag[last] ^= 0x01;
    assert!(matches!(
        open_document(
            FileKind::Vault,
            &tampered_tag,
            "alice",
            "SuperSecretMaster#2026"
        ),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[test]
fn header_validation_rejects_dos_kdf_and_invalid_max_attempts() {
    let ratchet = generate_ratchet(&[7u8; 16], 5).unwrap();
    let mut header = DocumentHeader {
        version: FORMAT_VERSION_V2,
        kind: FileKind::Vault,
        vault_id: [7u8; 16],
        max_failed_attempts: 2, // invalid (<3 and !=0)
        kdf: KdfParams::FAST_TEST,
        salt: [1u8; 32],
        nonce: [2u8; 24],
        protection_flags: FLAG_NONE,
        attempt_epoch: ratchet.attempt_epoch,
        chain_anchor: ratchet.chain_anchor,
    };
    assert!(header.validate().is_err());

    header.max_failed_attempts = 5;
    header.kdf.m_cost_kib = u32::MAX; // DoS memory request
    assert!(header.validate().is_err());

    // Zeroed anchor with non-zero max_failed_attempts MUST be rejected
    header.kdf = KdfParams::FAST_TEST;
    header.chain_anchor = ZERO_TOKEN;
    assert!(header.validate().is_err());

    header.chain_anchor = ratchet.chain_anchor;
    assert!(header.validate().is_ok());

    // Disabled self-destruct requires zeroed epoch & anchor
    header.max_failed_attempts = 0;
    assert!(header.validate().is_err());
    header.attempt_epoch = ZERO_EPOCH;
    header.chain_anchor = ZERO_TOKEN;
    assert!(header.validate().is_ok());
}

#[test]
fn rfc_6238_official_totp_test_vectors() {
    let seed_sha1 = b"12345678901234567890";
    let seed_sha256 = b"12345678901234567890123456789012";
    let seed_sha512 =
        b"1234567890123456789012345678901234567890123456789012345678901234";

    let vectors = [
        (59u64, "94287082", "46119246", "90693936"),
        (1111111109, "07081804", "68084774", "25091201"),
        (1234567890, "89005924", "91819424", "93441116"),
        (2000000000, "69279037", "90698825", "38618901"),
    ];

    for (ts, exp1, exp256, exp512) in vectors {
        let step = ts / 30;
        assert_eq!(
            generate_hotp_raw(seed_sha1, step, 8, TotpAlgorithm::Sha1).unwrap(),
            exp1
        );
        assert_eq!(
            generate_hotp_raw(seed_sha256, step, 8, TotpAlgorithm::Sha256).unwrap(),
            exp256
        );
        assert_eq!(
            generate_hotp_raw(seed_sha512, step, 8, TotpAlgorithm::Sha512).unwrap(),
            exp512
        );
    }

    let uri = "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30&algorithm=SHA1";
    let cfg = parse_totp_input(uri).expect("valid otpauth uri");
    assert_eq!(cfg.digits, 6);
    assert_eq!(cfg.period, 30);
    assert_eq!(cfg.issuer.as_deref(), Some("GitHub"));
    let code = generate_totp(&cfg, 1_700_000_000).unwrap();
    assert_eq!(code.code.len(), 6);
    assert!((1..=30).contains(&code.remaining_secs));

    let raw_cfg = parse_totp_input("jbsw-y3dp ehpk-3pxp").expect("valid raw base32");
    assert_eq!(raw_cfg.secret_base32, "JBSWY3DPEHPK3PXP");
}

#[test]
fn password_generator_and_strength_meter() {
    let uniq: HashSet<&str> = WORDLIST.iter().copied().collect();
    assert_eq!(uniq.len(), WORDLIST.len());
    assert!(WORDLIST.len() >= 512);

    let opts = PasswordGenOptions {
        mode: PasswordGenMode::Random,
        length: 24,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
        exclude_ambiguous: true,
        ..Default::default()
    };
    let p = generate_password(&opts);
    assert_eq!(p.len(), 24);
    assert!(p.chars().any(|c| c.is_ascii_lowercase()));
    assert!(p.chars().any(|c| c.is_ascii_uppercase()));
    assert!(p.chars().any(|c| c.is_ascii_digit()));
    assert!(p.chars().any(|c| !c.is_ascii_alphanumeric()));
    assert!(!p.chars().any(|c| matches!(c, '0' | 'O' | 'o' | '1' | 'l' | 'I')));

    let pp_opts = PasswordGenOptions {
        mode: PasswordGenMode::Passphrase,
        words: 6,
        separator: '-',
        capitalize: true,
        include_number: true,
        ..Default::default()
    };
    let pp = generate_password(&pp_opts);
    assert_eq!(pp.split('-').count(), 6);

    assert_eq!(evaluate_strength("123456").score, StrengthLevel::VeryWeak);
    assert!(matches!(
        evaluate_strength(&p).score,
        StrengthLevel::Strong | StrengthLevel::VeryStrong
    ));
}

#[test]
fn self_destruct_wipes_vault_all_backups_without_attempts_sidecar() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("vault.bpv");
    let vault_id = random_vault_id();

    let (_, key, doc) = seal_new_document(
        FileKind::Vault,
        vault_id,
        3,
        KdfParams::FAST_TEST,
        "owner",
        "MasterPass#2026",
        b"{}",
    )
    .unwrap();
    atomic_write_0600(&vault_path, &doc).unwrap();

    // BLKP v2 NEVER creates a plaintext .attempts sidecar file!
    assert!(!legacy_attempts_path_for(&vault_path).exists());

    // Create 3 rotated FileKind::Backup snapshots
    for _ in 0..3 {
        create_encrypted_backup(&vault_path, &vault_id, &key).unwrap();
        thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(list_backups(&vault_path, &vault_id).unwrap().len(), 3);

    // Pre-burn failures 1 & 2 persist inside vault.bpv ratchet without deleting vault
    {
        let lock = VaultDirLock::acquire_for_vault(&vault_path).unwrap();
        let (_, _, b1) = pre_burn_attempt_locked(&vault_path, &lock).unwrap();
        let r1 = finalize_failed_attempt(&vault_path, &vault_id, b1).unwrap();
        assert!(matches!(
            r1,
            Some(FailureOutcome::Remaining { failed: 1, .. })
        ));

        let (_, _, b2) = pre_burn_attempt_locked(&vault_path, &lock).unwrap();
        let r2 = finalize_failed_attempt(&vault_path, &vault_id, b2).unwrap();
        assert!(matches!(
            r2,
            Some(FailureOutcome::Remaining { failed: 2, .. })
        ));
    }
    assert!(vault_path.exists());
    assert!(!legacy_attempts_path_for(&vault_path).exists());
    let inspected = inspect_vault_attempts(&vault_path).unwrap();
    assert_eq!(inspected.failed_attempts, 2);
    assert_eq!(inspected.remaining_attempts, 1);

    // Failure 3 triggers total wipe of vault + all 3 backups!
    {
        let lock = VaultDirLock::acquire_for_vault(&vault_path).unwrap();
        let (_, _, b3) = pre_burn_attempt_locked(&vault_path, &lock).unwrap();
        let r3 = finalize_failed_attempt(&vault_path, &vault_id, b3).unwrap();
        match r3 {
            Some(FailureOutcome::SelfDestructed { wiped_files }) => {
                assert!(wiped_files >= 4); // 3 backups + vault
            }
            other => panic!("expected self destruct, got {other:?}"),
        }
    }

    assert!(!vault_path.exists(), "vault must be deleted");
    assert!(
        list_backups(&vault_path, &vault_id).unwrap().is_empty(),
        "all backups must be deleted to prevent bypass"
    );
}

#[test]
fn ratchet_tampering_to_zero_or_junk_fails_closed_without_wiping_backups() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("vault.bpv");
    let vault_id = random_vault_id();

    let (_, key, doc) = seal_new_document(
        FileKind::Vault,
        vault_id,
        3,
        KdfParams::FAST_TEST,
        "owner",
        "MasterPass#2026",
        &serde_json::to_vec(&VaultPayload::default()).unwrap(),
    )
    .unwrap();
    atomic_write_0600(&vault_path, &doc).unwrap();
    create_encrypted_backup(&vault_path, &vault_id, &key).unwrap();

    // Burn 2 attempts so T_0 & T_1 are irreversibly gone from disk
    {
        let lock = VaultDirLock::acquire_for_vault(&vault_path).unwrap();
        let _ = pre_burn_attempt_locked(&vault_path, &lock).unwrap();
        let _ = pre_burn_attempt_locked(&vault_path, &lock).unwrap();
    }
    assert_eq!(inspect_vault_attempts(&vault_path).unwrap().failed_attempts, 2);

    // Attack: overwrite ratchet slot with all zeros (trying to reset attempts to 0)
    let mut tampered = read_regular_file(&vault_path).unwrap();
    tampered[RATCHET_SLOT_OFFSET..CIPHERTEXT_OFFSET_V2].fill(0x00);
    atomic_write_0600(&vault_path, &tampered).unwrap();

    assert!(matches!(
        inspect_vault_attempts(&vault_path),
        Err(AttemptError::Tampered(_))
    ));

    // Even with the CORRECT password, UnlockVault MUST refuse (Option A: strict fail-closed)!
    let resp = handle_request(WorkerRequest::UnlockVault {
        req_id: 1,
        vault_path: vault_path.clone(),
        username: "owner".to_string().into(),
        password: "MasterPass#2026".to_string().into(),
        guardian: hermetic_guardian(&dir),
    });
    assert!(matches!(resp, WorkerResponse::AuthFailed { outcome: None, .. }));
    // Option A: backups are preserved (no accidental wipe on corruption)
    assert_eq!(list_backups(&vault_path, &vault_id).unwrap().len(), 1);
}

#[test]
fn readonly_vault_refuses_unlock_fail_closed_closing_chmod_bypass() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("vault.bpv");
    let vault_id = random_vault_id();

    let (_, _, doc) = seal_new_document(
        FileKind::Vault,
        vault_id,
        3,
        KdfParams::FAST_TEST,
        "owner",
        "MasterPass#2026",
        &serde_json::to_vec(&VaultPayload::default()).unwrap(),
    )
    .unwrap();
    atomic_write_0600(&vault_path, &doc).unwrap();

    // Attack: chmod 0400 vault.bpv so pre-burn write cannot advance the ratchet
    fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o400)).unwrap();

    let resp = handle_request(WorkerRequest::UnlockVault {
        req_id: 1,
        vault_path: vault_path.clone(),
        username: "owner".to_string().into(),
        password: "MasterPass#2026".to_string().into(),
        guardian: hermetic_guardian(&dir),
    });
    // Restore permissions so TempDir cleanup succeeds regardless of assertion
    let _ = fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o600));

    match resp {
        WorkerResponse::AuthFailed {
            message,
            outcome: None,
            ..
        } => {
            assert!(
                message.to_lowercase().contains("fail-closed")
                    || message.to_lowercase().contains("permission"),
                "expected fail-closed error, got: {message}"
            );
        }
        _ => panic!("read-only vault MUST refuse unlock (fail-closed)"),
    }
}

#[test]
fn backup_copied_over_vault_cannot_reset_attempt_counter() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("vault.bpv");
    let vault_id = random_vault_id();

    let (_, key, doc) = seal_new_document(
        FileKind::Vault,
        vault_id,
        3,
        KdfParams::FAST_TEST,
        "owner",
        "MasterPass#2026",
        &serde_json::to_vec(&VaultPayload::default()).unwrap(),
    )
    .unwrap();
    atomic_write_0600(&vault_path, &doc).unwrap();
    let bak_path = create_encrypted_backup(&vault_path, &vault_id, &key)
        .unwrap()
        .unwrap();

    // Attack: copy .bak over vault.bpv to try resetting attempts
    let bak_bytes = read_regular_file(&bak_path).unwrap();
    assert_eq!(peek_header(&bak_bytes).unwrap().kind, FileKind::Backup);
    atomic_write_0600(&vault_path, &bak_bytes).unwrap();

    // Even with the right password, opening a FileKind::Backup as a vault is refused!
    let resp = handle_request(WorkerRequest::UnlockVault {
        req_id: 1,
        vault_path: vault_path.clone(),
        username: "owner".to_string().into(),
        password: "MasterPass#2026".to_string().into(),
        guardian: hermetic_guardian(&dir),
    });
    assert!(matches!(resp, WorkerResponse::AuthFailed { .. }));
}

#[test]
fn parallel_unlock_race_serialized_by_flock_and_wipes_at_limit() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("vault.bpv");
    let vault_id = random_vault_id();

    let (_, _, doc) = seal_new_document(
        FileKind::Vault,
        vault_id,
        3,
        KdfParams::FAST_TEST,
        "owner",
        "MasterPass#2026",
        &serde_json::to_vec(&VaultPayload::default()).unwrap(),
    )
    .unwrap();
    atomic_write_0600(&vault_path, &doc).unwrap();

    let vp = Arc::new(vault_path.clone());
    let sock = Arc::new(dir.path().join("no-guardian.sock"));
    let mut handles = Vec::new();
    for i in 0..6 {
        let vp_c = Arc::clone(&vp);
        let sock_c = Arc::clone(&sock);
        handles.push(thread::spawn(move || {
            handle_request(WorkerRequest::UnlockVault {
                req_id: i + 1,
                vault_path: (*vp_c).clone(),
                username: "owner".to_string().into(),
                password: format!("WrongGuess#{i}").into(),
                guardian: GuardianClient::with_socket((*sock_c).clone()),
            })
        }));
    }

    let mut self_destruct_count = 0usize;
    let mut remaining_count = 0usize;
    for h in handles {
        match h.join().unwrap() {
            WorkerResponse::AuthFailed {
                outcome: Some(FailureOutcome::SelfDestructed { .. }),
                ..
            } => self_destruct_count += 1,
            WorkerResponse::AuthFailed {
                outcome: Some(FailureOutcome::Remaining { .. }),
                ..
            } => remaining_count += 1,
            WorkerResponse::AuthFailed { outcome: None, .. } => {}
            _ => panic!("wrong passwords must never open vault"),
        }
    }

    assert_eq!(self_destruct_count, 1, "exactly one thread triggers self-destruct");
    assert_eq!(remaining_count, 2, "at most 2 remaining-attempt failures before wipe");
    assert!(!vault_path.exists(), "vault must be destroyed");
}

#[test]
fn legacy_v1_vault_fails_closed_when_attempts_deleted_and_auto_migrates_to_v2() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("vault.bpv");
    let vault_id = random_vault_id();

    let (_, _, v1_doc) = seal_v1_legacy_document(
        FileKind::Vault,
        vault_id,
        3,
        KdfParams::FAST_TEST,
        "owner",
        "MasterPass#2026",
        &serde_json::to_vec(&VaultPayload::default()).unwrap(),
    )
    .unwrap();
    atomic_write_0600(&vault_path, &v1_doc).unwrap();

    // Missing legacy .attempts file on a v1 vault with max_attempts > 0 MUST fail closed!
    let resp_missing = handle_request(WorkerRequest::UnlockVault {
        req_id: 1,
        vault_path: vault_path.clone(),
        username: "owner".to_string().into(),
        password: "MasterPass#2026".to_string().into(),
        guardian: hermetic_guardian(&dir),
    });
    assert!(matches!(resp_missing, WorkerResponse::AuthFailed { .. }));

    // Write valid legacy v1 .attempts (1 previous failure) -> unlock succeeds and migrates to v2!
    write_legacy_v1_attempts_for_test(&vault_path, &vault_id, 1).unwrap();
    assert!(legacy_attempts_path_for(&vault_path).exists());

    let resp_ok = handle_request(WorkerRequest::UnlockVault {
        req_id: 2,
        vault_path: vault_path.clone(),
        username: "owner".to_string().into(),
        password: "MasterPass#2026".to_string().into(),
        guardian: hermetic_guardian(&dir),
    });
    match resp_ok {
        WorkerResponse::VaultOpened {
            header, warnings, ..
        } => {
            assert_eq!(header.version, FORMAT_VERSION_V2);
            assert!(warnings.iter().any(|w| w.contains("BLKP v2")));
        }
        _ => panic!("expected legacy v1 vault to unlock and migrate to v2"),
    }

    // Legacy .vault.bpv.attempts MUST be permanently wiped!
    assert!(!legacy_attempts_path_for(&vault_path).exists());
    // Upgraded vault on disk is BLKP v2 with 0 failed attempts
    let inspected = inspect_vault_attempts(&vault_path).unwrap();
    assert_eq!(inspected.header.version, FORMAT_VERSION_V2);
    assert_eq!(inspected.failed_attempts, 0);
    assert_eq!(inspected.remaining_attempts, 3);
}

#[test]
fn symlink_refused_and_ansi_sanitized() {
    let dir = TempDir::new().unwrap();
    let real = dir.path().join("real.bpv");
    let link = dir.path().join("link.bpv");
    atomic_write_0600(&real, b"hello").unwrap();
    symlink(&real, &link).unwrap();

    assert!(matches!(
        read_regular_file(&link),
        Err(StorageError::SymlinkRefused)
    ));
    assert!(matches!(
        atomic_write_0600(&link, b"evil"),
        Err(StorageError::SymlinkRefused)
    ));

    let evil = "GitHub\x1b[31m\x1b]52;c;ZXZpbA==\x07\u{202E}ok\nline2";
    assert_eq!(sanitize_single_line(evil), "GitHubok line2");
    assert_eq!(sanitize_multiline(evil), "GitHubok\nline2");

    let truncated = truncate_graphemes("Hello 🚀🎉 world", 9, false);
    assert!(unicode_width::UnicodeWidthStr::width(truncated.as_str()) <= 9);
}

#[test]
fn import_merge_strategies_and_password_history() {
    let mut base = VaultPayload::default();
    let mut e1 = VaultEntry::from_draft(
        EntryDraft {
            title: "GitHub".into(),
            username: "alice".into(),
            password: "OldPassword1!".into(),
            website: "https://github.com".into(),
            notes: "".into(),
            tags_csv: "dev, code".into(),
            favorite: true,
            totp: None,
        },
        1000,
    );
    e1.apply_draft(
        EntryDraft {
            title: "GitHub".into(),
            username: "alice".into(),
            password: "NewPassword2!".into(),
            website: "https://github.com".into(),
            notes: "Updated".into(),
            tags_csv: "dev".into(),
            favorite: true,
            totp: None,
        },
        2000,
    );
    assert_eq!(e1.password_history.len(), 1);
    assert_eq!(e1.password_history[0].password, "OldPassword1!");
    base.entries.push(e1.clone());

    let incoming = vec![
        e1.clone(),
        VaultEntry::from_draft(
            EntryDraft {
                title: "Proton".into(),
                username: "".into(),
                password: "ProtonPass#99".into(),
                website: "".into(),
                notes: "".into(),
                tags_csv: "".into(),
                favorite: false,
                totp: None,
            },
            3000,
        ),
    ];

    let preview = base.preview_import(&incoming);
    assert_eq!(preview.total_in_file, 2);
    assert_eq!(preview.new_entries, 1);
    assert_eq!(preview.duplicate_entries, 1);

    let report = base.merge_import(incoming, ImportStrategy::SkipDuplicates, 4000);
    assert_eq!(report.added, 1);
    assert_eq!(report.skipped, 1);
    assert_eq!(base.entries.len(), 2);
}
