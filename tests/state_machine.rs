use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};
use tempfile::TempDir;

use blockpass::app::worker::{handle_request, WorkerResponse};
use blockpass::app::{AppState, AuthField, AuthMode, EntryFormField, ModalState, Screen};
use blockpass::crypto::format::KdfParams;
use blockpass::guardian::client::GuardianClient;
use blockpass::storage::backups::create_encrypted_backup;
use blockpass::storage::hardening::HardeningReport;
use blockpass::ui::theme::ThemeMode;

fn press(code: KeyCode) -> KeyEvent {
    KeyEvent {
        code,
        modifiers: KeyModifiers::NONE,
        kind: KeyEventKind::Press,
        state: KeyEventState::NONE,
    }
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent {
        code: KeyCode::Char(c),
        modifiers: KeyModifiers::CONTROL,
        kind: KeyEventKind::Press,
        state: KeyEventState::NONE,
    }
}

fn type_str(app: &mut AppState, s: &str) {
    for c in s.chars() {
        let req = app.handle_key(press(KeyCode::Char(c)));
        assert!(req.is_none());
    }
}

fn make_app(dir: &TempDir) -> AppState {
    let mut app = AppState::with_guardian(
        dir.path().join("vault.bpv"),
        ThemeMode::Auto,
        false,
        HardeningReport {
            dumpable_disabled: true,
            core_limit_zero: true,
            mlock_supported: true,
        },
        GuardianClient::with_socket(dir.path().join("no-guardian.sock")),
        true,
    );
    app.kdf_params = KdfParams::FAST_TEST;
    app
}

fn create_and_unlock(app: &mut AppState, user: &str, pass: &str, max_attempts: &str) {
    type_str(app, user);
    app.handle_key(press(KeyCode::Tab));
    type_str(app, pass);
    app.handle_key(press(KeyCode::Tab));
    type_str(app, pass);
    app.handle_key(press(KeyCode::Tab));
    app.handle_key(press(KeyCode::Backspace));
    app.handle_key(press(KeyCode::Backspace));
    type_str(app, max_attempts);
    app.handle_key(press(KeyCode::Tab)); // Submit
    let req = app.handle_key(press(KeyCode::Enter)).expect("create req");
    let resp = handle_request(req);
    app.handle_worker_response(resp);
    assert!(matches!(app.screen, Screen::Workspace(_)));
}

#[test]
fn text_input_isolation_and_bracketed_paste_never_trigger_shortcuts() {
    let dir = TempDir::new().unwrap();
    let mut app = make_app(&dir);

    type_str(&mut app, "qwert");
    assert!(!app.should_quit);

    app.handle_paste("q\n🚀");
    assert!(!app.should_quit);
    assert!(app.pending_op.is_none());

    app.handle_key(press(KeyCode::Tab));
    assert!(app.handle_key(press(KeyCode::Enter)).is_none());
    assert!(app.pending_op.is_none());
}

#[test]
fn entry_crud_generator_focus_restoration_and_stable_selection_after_delete() {
    let dir = TempDir::new().unwrap();
    let mut app = make_app(&dir);
    create_and_unlock(&mut app, "nokia", "MasterPass#2026", "5");

    app.handle_key(press(KeyCode::Char('n')));
    type_str(&mut app, "GitHub");
    app.handle_key(press(KeyCode::Tab));
    type_str(&mut app, "nokia@dev.io");
    app.handle_key(press(KeyCode::Tab));
    app.handle_key(ctrl('g'));
    assert!(matches!(
        &app.screen,
        Screen::Workspace(ws) if matches!(ws.modal, Some(ModalState::Generator(_)))
    ));
    app.handle_key(press(KeyCode::Enter));
    match &app.screen {
        Screen::Workspace(ws) => match &ws.modal {
            Some(ModalState::EntryForm(f)) => {
                assert_eq!(f.title.as_str(), "GitHub");
                assert_eq!(f.username.as_str(), "nokia@dev.io");
                assert!(!f.password.is_empty());
            }
            other => panic!("expected EntryForm restored, got {other:?}"),
        },
        _ => panic!("expected workspace"),
    }

    while !matches!(
        &app.screen,
        Screen::Workspace(ws) if matches!(&ws.modal, Some(ModalState::EntryForm(f)) if f.focus == EntryFormField::Notes)
    ) {
        app.handle_key(press(KeyCode::Tab));
    }
    app.handle_paste("q line1\n🚀 line2");
    assert!(!app.should_quit);

    let req = app.handle_key(ctrl('s')).expect("save req");
    app.handle_worker_response(handle_request(req));

    app.handle_key(press(KeyCode::Char('n')));
    app.handle_key(press(KeyCode::Tab));
    app.handle_key(press(KeyCode::Tab));
    type_str(&mut app, "OnlyPassword#999");
    let req = app.handle_key(ctrl('s')).expect("save req 2");
    app.handle_worker_response(handle_request(req));

    if let Screen::Workspace(ws) = &app.screen {
        assert_eq!(ws.payload.entries.len(), 2);
        assert!(ws.selected_id.is_some());
    }

    app.handle_key(press(KeyCode::Char('d')));
    let req = app.handle_key(press(KeyCode::Enter)).expect("delete save req");
    app.handle_worker_response(handle_request(req));

    if let Screen::Workspace(ws) = &app.screen {
        assert_eq!(ws.payload.entries.len(), 1);
        assert_eq!(ws.selected_id, Some(ws.payload.entries[0].id));
    }
}

#[test]
fn stale_worker_response_discarded_after_lock() {
    let dir = TempDir::new().unwrap();
    let mut app = make_app(&dir);
    create_and_unlock(&mut app, "alice", "MasterPass#2026", "0");

    app.handle_key(press(KeyCode::Char('L')));
    assert!(matches!(app.screen, Screen::Auth(_)));

    type_str(&mut app, "alice");
    app.handle_key(press(KeyCode::Tab));
    type_str(&mut app, "MasterPass#2026");
    let req = app.handle_key(press(KeyCode::Enter)).expect("unlock req");
    let resp = handle_request(req);
    assert!(matches!(resp, WorkerResponse::VaultOpened { .. }));

    app.pending_op = None;
    app.handle_worker_response(resp);

    assert!(matches!(app.screen, Screen::Auth(_)));
}

#[test]
fn export_and_import_with_exported_credentials_end_to_end() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let export_file = dir_a.path().join("portable.bpe");

    let mut app_a = make_app(&dir_a);
    create_and_unlock(&mut app_a, "alice", "AliceSecret#123", "5");

    app_a.handle_key(press(KeyCode::Char('n')));
    type_str(&mut app_a, "Production Server");
    app_a.handle_key(press(KeyCode::Tab));
    type_str(&mut app_a, "root");
    app_a.handle_key(press(KeyCode::Tab));
    type_str(&mut app_a, "ProdRoot!987");
    let req = app_a.handle_key(ctrl('s')).unwrap();
    app_a.handle_worker_response(handle_request(req));

    app_a.handle_key(press(KeyCode::Char('x')));
    if let Screen::Workspace(ws) = &mut app_a.screen {
        if let Some(ModalState::Export(ex)) = &mut ws.modal {
            ex.path.set_value(export_file.display().to_string());
        }
    }
    app_a.handle_key(press(KeyCode::Tab));
    type_str(&mut app_a, "AliceSecret#123");
    let req = app_a.handle_key(press(KeyCode::Enter)).expect("export req");
    app_a.handle_worker_response(handle_request(req));
    assert!(export_file.exists());

    let mut app_b = make_app(&dir_b);
    create_and_unlock(&mut app_b, "bob", "BobDifferent#456", "5");

    // Attempt import with wrong credentials once -> rejected and decrements active vault counter
    app_b.handle_key(press(KeyCode::Char('i')));
    type_str(&mut app_b, &export_file.display().to_string());
    app_b.handle_key(press(KeyCode::Tab));
    type_str(&mut app_b, "bob");
    app_b.handle_key(press(KeyCode::Tab));
    type_str(&mut app_b, "BobDifferent#456");
    let req = app_b.handle_key(press(KeyCode::Enter)).expect("bad import req");
    app_b.handle_worker_response(handle_request(req));
    assert!(matches!(
        &app_b.screen,
        Screen::Workspace(ws) if matches!(&ws.modal, Some(ModalState::Import(im)) if im.error.is_some())
    ));

    // Supply Account A's credentials -> decrypts & merges into Bob's vault
    if let Screen::Workspace(ws) = &mut app_b.screen {
        if let Some(ModalState::Import(im)) = &mut ws.modal {
            if let blockpass::app::ImportStep::Credentials {
                username, password, ..
            } = &mut im.step
            {
                username.set_value("alice");
                password.set_value("AliceSecret#123");
            }
        }
    }
    let req = app_b.handle_key(press(KeyCode::Enter)).expect("good import req");
    app_b.handle_worker_response(handle_request(req));
    let req = app_b.handle_key(press(KeyCode::Enter)).expect("merge save req");
    app_b.handle_worker_response(handle_request(req));

    if let Screen::Workspace(ws) = &app_b.screen {
        assert_eq!(ws.payload.entries.len(), 1);
        assert_eq!(ws.payload.entries[0].title, "Production Server");
        assert_eq!(ws.payload.entries[0].password, "ProdRoot!987");
    } else {
        panic!("expected workspace");
    }
}

#[test]
fn end_to_end_self_destruct_via_auth_screen() {
    let dir = TempDir::new().unwrap();
    let mut app = make_app(&dir);
    create_and_unlock(&mut app, "nokia", "CorrectMaster#1", "3");

    if let Screen::Workspace(ws) = &app.screen {
        create_encrypted_backup(&app.vault_path, &ws.header.vault_id, &ws.master_key).unwrap();
    }

    app.handle_key(press(KeyCode::Char('L')));
    assert!(matches!(
        &app.screen,
        Screen::Auth(a) if a.mode == AuthMode::Unlock
    ));

    for attempt in 1..=3 {
        if let Screen::Auth(a) = &mut app.screen {
            a.backoff_until = None;
            a.username.set_value("nokia");
            a.password.set_value("WrongPass#999");
            a.focus = AuthField::Submit;
        }
        let req = app
            .handle_key(press(KeyCode::Enter))
            .unwrap_or_else(|| panic!("attempt {attempt} should produce req"));
        let resp = handle_request(req);
        app.handle_worker_response(resp);
    }

    assert!(!app.vault_path.exists());
    match &app.screen {
        Screen::Auth(a) => {
            assert_eq!(a.mode, AuthMode::CreateVault);
            assert!(a.error.as_deref().unwrap_or("").contains("permanently deleted"));
        }
        _ => panic!("expected Auth(CreateVault) after self-destruct"),
    }
}

#[test]
fn self_destruct_via_export_wrong_password_wipes_vault_and_exits_workspace() {
    let dir = TempDir::new().unwrap();
    let export_file = dir.path().join("out.bpe");
    let mut app = make_app(&dir);
    create_and_unlock(&mut app, "nokia", "CorrectMaster#1", "3");

    app.handle_key(press(KeyCode::Char('x')));
    for attempt in 1..=3 {
        if let Screen::Workspace(ws) = &mut app.screen {
            if let Some(ModalState::Export(ex)) = &mut ws.modal {
                ex.path.set_value(export_file.display().to_string());
                ex.confirm_password.set_value("WrongConfirm#999");
            }
        }
        let req = app
            .handle_key(press(KeyCode::Enter))
            .unwrap_or_else(|| panic!("export attempt {attempt} should produce req"));
        app.handle_worker_response(handle_request(req));
    }

    assert!(!app.vault_path.exists(), "vault must be destroyed on export failure limit");
    assert!(!export_file.exists());
    assert!(matches!(
        &app.screen,
        Screen::Auth(a) if a.mode == AuthMode::CreateVault
            && a.error.as_deref().unwrap_or("").contains("permanently deleted")
    ));
}

#[test]
fn self_destruct_via_import_wrong_password_wipes_active_vault_preserving_bpe() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let export_file = dir_a.path().join("readonly_source.bpe");

    // Vault A exports .bpe
    let mut app_a = make_app(&dir_a);
    create_and_unlock(&mut app_a, "alice", "AlicePass#123", "5");
    app_a.handle_key(press(KeyCode::Char('x')));
    if let Screen::Workspace(ws) = &mut app_a.screen {
        if let Some(ModalState::Export(ex)) = &mut ws.modal {
            ex.path.set_value(export_file.display().to_string());
            ex.confirm_password.set_value("AlicePass#123");
        }
    }
    let req = app_a.handle_key(press(KeyCode::Enter)).unwrap();
    app_a.handle_worker_response(handle_request(req));
    assert!(export_file.exists());

    // Vault B (limit 3) fails importing .bpe 3 times -> Vault B wiped, .bpe untouched (Option A)!
    let mut app_b = make_app(&dir_b);
    create_and_unlock(&mut app_b, "bob", "BobPass#456", "3");
    app_b.handle_key(press(KeyCode::Char('i')));
    for attempt in 1..=3 {
        if let Screen::Workspace(ws) = &mut app_b.screen {
            if let Some(ModalState::Import(im)) = &mut ws.modal {
                if let blockpass::app::ImportStep::Credentials {
                    path,
                    username,
                    password,
                    ..
                } = &mut im.step
                {
                    path.set_value(export_file.display().to_string());
                    username.set_value("alice");
                    password.set_value("WrongImportPass!");
                }
            }
        }
        let req = app_b
            .handle_key(press(KeyCode::Enter))
            .unwrap_or_else(|| panic!("import attempt {attempt} should produce req"));
        app_b.handle_worker_response(handle_request(req));
    }

    assert!(!app_b.vault_path.exists(), "active vault B must be wiped");
    assert!(export_file.exists(), "Option A: source .bpe file must remain untouched");
    assert!(matches!(
        &app_b.screen,
        Screen::Auth(a) if a.mode == AuthMode::CreateVault
    ));
}

#[test]
fn self_destruct_via_rotate_credentials_and_policy_change_password_enforcement() {
    // 1. Changing max_attempts in Settings requires master password confirmation!
    let dir = TempDir::new().unwrap();
    let mut app = make_app(&dir);
    create_and_unlock(&mut app, "nokia", "MasterPass#2026", "3");

    app.handle_key(press(KeyCode::Char('s')));
    if let Screen::Workspace(ws) = &mut app.screen {
        if let Some(ModalState::Settings(st)) = &mut ws.modal {
            st.max_attempts_input.set_value("0");
        }
    }
    // Pressing Enter without password MUST be blocked locally
    assert!(app.handle_key(press(KeyCode::Enter)).is_none());
    assert!(matches!(
        &app.screen,
        Screen::Workspace(ws) if matches!(&ws.modal, Some(ModalState::Settings(st)) if st.error.is_some())
    ));

    // Providing wrong password 3 times in Settings -> self-destruct!
    for attempt in 1..=3 {
        if let Screen::Workspace(ws) = &mut app.screen {
            if let Some(ModalState::Settings(st)) = &mut ws.modal {
                st.security_confirm_password.set_value("WrongMaster!");
            }
        }
        let req = app
            .handle_key(press(KeyCode::Enter))
            .unwrap_or_else(|| panic!("policy attempt {attempt} should produce req"));
        app.handle_worker_response(handle_request(req));
    }
    assert!(!app.vault_path.exists());
    assert!(matches!(&app.screen, Screen::Auth(a) if a.mode == AuthMode::CreateVault));

    // 2. Failing current_password 3 times in RotateCredentials -> self-destruct!
    let dir2 = TempDir::new().unwrap();
    let mut app2 = make_app(&dir2);
    create_and_unlock(&mut app2, "nokia", "MasterPass#2026", "3");
    app2.handle_key(press(KeyCode::Char('s')));
    app2.handle_key(ctrl('2'));
    for attempt in 1..=3 {
        if let Screen::Workspace(ws) = &mut app2.screen {
            if let Some(ModalState::Settings(st)) = &mut ws.modal {
                st.current_password.set_value("WrongCurrent#1");
                st.new_username.set_value("nokia");
                st.new_password.set_value("NewMasterPass#99");
                st.confirm_new_password.set_value("NewMasterPass#99");
            }
        }
        let req = app2
            .handle_key(press(KeyCode::Enter))
            .unwrap_or_else(|| panic!("rotate attempt {attempt} should produce req"));
        app2.handle_worker_response(handle_request(req));
    }
    assert!(!app2.vault_path.exists());
    assert!(matches!(&app2.screen, Screen::Auth(a) if a.mode == AuthMode::CreateVault));
}
