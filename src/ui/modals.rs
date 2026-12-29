use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{
    AppState, EntryFormField, EntryFormModal, ExportField, ExportModal, GeneratorModal,
    HistoryModal, ImportField, ImportModal, ImportStep, ModalState, SettingsModal, SettingsTab,
    WorkspaceState,
};
use crate::crypto::generator::{evaluate_strength, PasswordGenMode, StrengthLevel};
use crate::crypto::totp::parse_totp_input;
use crate::domain::format_timestamp_utc;
use crate::domain::sanitize::{sanitize_single_line, truncate_graphemes};
use crate::ui::theme::{render_bar, Glyphs, Palette};
use crate::ui::{centered_rect_fixed, render_input_line};

pub fn render_modal(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    ws: &WorkspaceState,
    modal: &ModalState,
    palette: &Palette,
    glyphs: Glyphs,
) {
    match modal {
        ModalState::EntryForm(f) => render_entry_form(frame, area, f, palette, glyphs),
        ModalState::Generator(g) => render_generator(frame, area, g, palette, glyphs),
        ModalState::DeleteConfirm { title, .. } => {
            render_delete_confirm(frame, area, title, palette, glyphs)
        }
        ModalState::History(h) => render_history(frame, area, ws, h, palette, glyphs),
        ModalState::Export(ex) => render_export(frame, area, ws, ex, palette, glyphs),
        ModalState::Import(im) => render_import(frame, area, im, palette, glyphs),
        ModalState::Settings(st) => render_settings(frame, area, app, ws, st, palette, glyphs),
        ModalState::Help { scroll } => render_help(frame, area, app, *scroll, palette, glyphs),
    }
}

fn render_entry_form(
    frame: &mut Frame,
    area: Rect,
    f: &EntryFormModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(4).clamp(36, 76);
    let h = area.height.saturating_sub(2).clamp(18, 34);
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let title = if f.editing_id.is_some() {
        " Edit Credential "
    } else {
        " New Credential "
    };
    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(title, palette.title_active()));

    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(3), // Title
            Constraint::Length(3), // Username (opt)
            Constraint::Length(3), // Password (req)
            Constraint::Length(1), // Strength + Ctrl+G hint
            Constraint::Length(3), // Website (opt)
            Constraint::Length(3), // Tags (opt)
            Constraint::Length(3), // TOTP (opt)
            Constraint::Length(1), // Favorite toggle + TOTP validation
            Constraint::Min(3),    // Notes (opt)
            Constraint::Length(1), // Error / Footer
        ])
        .split(inner);

    let (t_txt, t_c) = f.title.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[0],
        "Title (optional if website or username is set)",
        &t_txt,
        t_c,
        "e.g. GitHub, Bank, VPS Server",
        f.focus == EntryFormField::Title,
        palette,
        glyphs,
    );

    let (u_txt, u_c) = f.username.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[1],
        "Username / email (optional)",
        &u_txt,
        u_c,
        "e.g. user@domain.com",
        f.focus == EntryFormField::Username,
        palette,
        glyphs,
    );

    let (p_txt, p_c) = f.password.display_and_caret(f.reveal_password, glyphs.ascii);
    render_input_line(
        frame,
        chunks[2],
        if f.reveal_password {
            "Password * (visible · Ctrl+G generator · Ctrl+R hide)"
        } else {
            "Password * (Ctrl+G generator · Ctrl+R show)"
        },
        &p_txt,
        p_c,
        "Required",
        f.focus == EntryFormField::Password,
        palette,
        glyphs,
    );

    let strength = evaluate_strength(f.password.as_str());
    let s_style = match strength.score {
        StrengthLevel::VeryWeak | StrengthLevel::Weak => palette.error(),
        StrengthLevel::Fair => palette.warning(),
        StrengthLevel::Strong | StrengthLevel::VeryStrong => palette.success(),
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" Strength: ", palette.muted()),
            Span::styled(
                format!(
                    "{} {} ({:.0} bits)",
                    render_bar(strength.ratio, 12, glyphs),
                    strength.label,
                    strength.bits
                ),
                s_style,
            ),
        ])),
        chunks[3],
    );

    let (w_txt, w_c) = f.website.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[4],
        "Website / URL (optional)",
        &w_txt,
        w_c,
        "e.g. https://github.com",
        f.focus == EntryFormField::Website,
        palette,
        glyphs,
    );

    let (tg_txt, tg_c) = f.tags.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[5],
        "Comma-separated tags (optional)",
        &tg_txt,
        tg_c,
        "e.g. work, dev, personal",
        f.focus == EntryFormField::Tags,
        palette,
        glyphs,
    );

    let (totp_txt, totp_c) = f.totp_secret.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[6],
        "2FA TOTP: Base32 secret or otpauth:// URI (optional)",
        &totp_txt,
        totp_c,
        "e.g. JBSWY3DPEHPK3PXP or otpauth://totp/...",
        f.focus == EntryFormField::TotpSecret,
        palette,
        glyphs,
    );

    // Favorite toggle + live TOTP validation badge
    let fav_box = if f.favorite { "[X]" } else { "[ ]" };
    let fav_style = if f.focus == EntryFormField::Favorite {
        palette.selected_row()
    } else {
        palette.surface()
    };
    let mut row7 = vec![
        Span::styled(
            format!(" {fav_box} Favorite (Space) "),
            fav_style,
        ),
        Span::raw("   "),
    ];
    if !f.totp_secret.as_str().trim().is_empty() {
        match parse_totp_input(f.totp_secret.as_str()) {
            Ok(cfg) => row7.push(Span::styled(
                format!(
                    "{} Valid TOTP ({} digits · {}s · {})",
                    glyphs.check,
                    cfg.digits,
                    cfg.period,
                    cfg.algorithm.label()
                ),
                palette.success(),
            )),
            Err(e) => row7.push(Span::styled(
                format!("{} {}", glyphs.cross, e),
                palette.error(),
            )),
        }
    }
    frame.render_widget(Paragraph::new(Line::from(row7)), chunks[7]);

    // Multiline notes
    let notes_focused = f.focus == EntryFormField::Notes;
    let notes_block = Block::default()
        .borders(Borders::ALL)
        .border_type(if notes_focused {
            glyphs.border_active()
        } else {
            glyphs.border_inactive()
        })
        .border_style(if notes_focused {
            palette.border_active()
        } else {
            palette.border_inactive()
        })
        .title(Span::styled(
            " Notes (optional · Enter newline · Ctrl+S save) ",
            if notes_focused {
                palette.title_active()
            } else {
                palette.title_inactive()
            },
        ));
    let notes_inner = notes_block.inner(chunks[8]);
    let notes_text = if f.notes.is_empty() && !notes_focused {
        Paragraph::new(Span::styled("Optional additional notes…", palette.muted()))
            .block(notes_block)
    } else {
        Paragraph::new(f.notes.as_str())
            .wrap(Wrap { trim: false })
            .block(notes_block)
    };
    frame.render_widget(notes_text, chunks[8]);
    if notes_focused && notes_inner.width > 0 && notes_inner.height > 0 {
        let (ln, col) = f.notes.multiline_caret_pos();
        let cy = notes_inner.y + (ln as u16).min(notes_inner.height.saturating_sub(1));
        let cx = notes_inner.x + (col as u16).min(notes_inner.width.saturating_sub(1));
        frame.set_cursor_position((cx, cy));
    }

    if let Some(err) = &f.error {
        frame.render_widget(
            Paragraph::new(Span::styled(
                format!(" {} {err}", glyphs.cross),
                palette.error(),
            )),
            chunks[9],
        );
    } else {
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(" Tab/↑↓ ", palette.key_hint()),
                Span::raw("Field  "),
                Span::styled("Ctrl+G ", palette.key_hint()),
                Span::raw("Generate  "),
                Span::styled("Ctrl+S ", palette.key_hint()),
                Span::raw("Save  "),
                Span::styled("Esc ", palette.key_hint()),
                Span::raw("Cancel"),
            ])),
            chunks[9],
        );
    }
}

fn render_generator(
    frame: &mut Frame,
    area: Rect,
    g: &GeneratorModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(6).clamp(36, 66);
    let h = 19u16.min(area.height.saturating_sub(2));
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(
            " CSPRNG Password Generator ",
            palette.title_active(),
        ));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(3), // Preview
            Constraint::Length(1), // Strength
            Constraint::Min(7),    // Options
            Constraint::Length(1), // Footer
        ])
        .split(inner);

    let preview_block = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_inactive())
        .border_style(palette.border_inactive())
        .title(Span::styled(" Preview ", palette.muted()));
    frame.render_widget(
        Paragraph::new(Span::styled(g.preview.as_str(), palette.title_active()))
            .alignment(Alignment::Center)
            .block(preview_block),
        chunks[0],
    );

    let strength = evaluate_strength(&g.preview);
    let s_style = match strength.score {
        StrengthLevel::VeryWeak | StrengthLevel::Weak => palette.error(),
        StrengthLevel::Fair => palette.warning(),
        StrengthLevel::Strong | StrengthLevel::VeryStrong => palette.success(),
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" Strength: ", palette.muted()),
            Span::styled(
                format!(
                    "{} {} ({:.0} bits)",
                    render_bar(strength.ratio, 14, glyphs),
                    strength.label,
                    strength.bits
                ),
                s_style,
            ),
        ])),
        chunks[1],
    );

    let rows: Vec<String> = match g.options.mode {
        PasswordGenMode::Random => vec![
            "Mode               < Random >".into(),
            format!("Length             < {} chars >", g.options.length),
            format!("Lowercase (a-z)    [{}]", bool_mark(g.options.lowercase)),
            format!("Uppercase (A-Z)    [{}]", bool_mark(g.options.uppercase)),
            format!("Digits (0-9)       [{}]", bool_mark(g.options.digits)),
            format!("Symbols (!@#...)   [{}]", bool_mark(g.options.symbols)),
            format!(
                "Avoid ambiguous    [{}]",
                bool_mark(g.options.exclude_ambiguous)
            ),
        ],
        PasswordGenMode::Passphrase => vec![
            "Mode               < Passphrase >".into(),
            format!("Words              < {} words >", g.options.words),
            format!("Capitalize         [{}]", bool_mark(g.options.capitalize)),
            format!("Include number     [{}]", bool_mark(g.options.include_number)),
        ],
    };

    let opt_lines: Vec<Line> = rows
        .into_iter()
        .enumerate()
        .map(|(i, text)| {
            let sel = i == g.selected_row;
            let prefix = if sel { glyphs.pointer } else { " " };
            Line::from(Span::styled(
                format!(" {prefix} {text} "),
                if sel {
                    palette.selected_row()
                } else {
                    palette.surface()
                },
            ))
        })
        .collect();
    frame.render_widget(Paragraph::new(opt_lines), chunks[2]);

    let enter_label = if g.return_to_entry_form.is_some() {
        "Use in entry"
    } else {
        "Copy"
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" ↑↓ ", palette.key_hint()),
            Span::raw("Option  "),
            Span::styled("←→/Space ", palette.key_hint()),
            Span::raw("Adjust  "),
            Span::styled("r ", palette.key_hint()),
            Span::raw("New  "),
            Span::styled("Enter ", palette.key_hint()),
            Span::raw(format!("{enter_label}  ")),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Back"),
        ])),
        chunks[3],
    );
}

fn render_delete_confirm(
    frame: &mut Frame,
    area: Rect,
    entry_title: &str,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(6).clamp(36, 62);
    let h = 10u16.min(area.height.saturating_sub(2));
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.error())
        .style(palette.surface())
        .title(Span::styled(
            format!(" {} Confirm Deletion ", glyphs.warn),
            palette.error(),
        ));

    let clean = truncate_graphemes(entry_title, w.saturating_sub(14) as usize, glyphs.ascii);
    let lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::raw(" Permanently delete "),
            Span::styled(format!("'{clean}'"), palette.title_active()),
            Span::raw("?"),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " An automatic local encrypted backup will be saved before deleting.",
            palette.muted(),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(" [Enter / y] Delete ", palette.error()),
            Span::raw("    "),
            Span::styled(" [Esc / n] Cancel ", palette.key_hint()),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: true })
            .block(block),
        popup,
    );
}

fn render_history(
    frame: &mut Frame,
    area: Rect,
    ws: &WorkspaceState,
    h: &HistoryModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(6).clamp(36, 68);
    let ht = area.height.saturating_sub(4).clamp(12, 22);
    let popup = centered_rect_fixed(w, ht, area);
    frame.render_widget(Clear, popup);

    let title = format!(
        " Password History · {} ",
        truncate_graphemes(&h.entry_title, 28, glyphs.ascii)
    );
    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(title, palette.title_active()));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([Constraint::Min(4), Constraint::Length(2)])
        .split(inner);

    let items = ws
        .payload
        .find_by_id(h.entry_id)
        .map(|e| e.password_history.as_slice())
        .unwrap_or(&[]);

    if items.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                " No previous passwords recorded for this entry.",
                palette.muted(),
            )),
            chunks[0],
        );
    } else {
        let mask_ch = if glyphs.ascii { '*' } else { '•' };
        let lines: Vec<Line> = items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                let sel = i == h.selected_idx;
                let prefix = if sel { glyphs.pointer } else { " " };
                let pwd = if h.reveal {
                    sanitize_single_line(&item.password)
                } else {
                    std::iter::repeat_n(mask_ch, item.password.chars().count().clamp(8, 20))
                        .collect()
                };
                let date = format_timestamp_utc(item.changed_at);
                Line::from(Span::styled(
                    format!(" {prefix} {date}   {pwd} "),
                    if sel {
                        palette.selected_row()
                    } else {
                        palette.surface()
                    },
                ))
            })
            .collect();
        frame.render_widget(Paragraph::new(lines), chunks[0]);
    }

    let footer = if h.confirm_purge {
        Line::from(vec![
            Span::styled(
                format!(" {} Purge all password history? ", glyphs.warn),
                palette.error(),
            ),
            Span::styled("[Enter/y] Yes  ", palette.error()),
            Span::styled("[Esc/n] No", palette.key_hint()),
        ])
    } else {
        Line::from(vec![
            Span::styled(" ↑↓ ", palette.key_hint()),
            Span::raw("Nav  "),
            Span::styled("v ", palette.key_hint()),
            Span::raw("Show/Hide  "),
            Span::styled("c ", palette.key_hint()),
            Span::raw("Copy  "),
            Span::styled("D ", palette.key_hint()),
            Span::raw("Purge  "),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Close"),
        ])
    };
    frame.render_widget(Paragraph::new(footer), chunks[1]);
}

fn render_export(
    frame: &mut Frame,
    area: Rect,
    ws: &WorkspaceState,
    ex: &ExportModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(6).clamp(38, 70);
    let h = 16u16.min(area.height.saturating_sub(2));
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(
            " Export Encrypted Vault (.bpe) ",
            palette.title_active(),
        ));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(3), // explanation
            Constraint::Length(3), // path
            Constraint::Length(3), // confirm password
            Constraint::Min(1),    // error
            Constraint::Length(1), // footer
        ])
        .split(inner);

    frame.render_widget(
        Paragraph::new(vec![
            Line::from(format!(
                "Exporting {} entry/entries in encrypted and authenticated format.",
                ws.payload.entries.len()
            )),
            Line::from(Span::styled(
                format!(
                    "Importing will require username '{}' and your current master password.",
                    sanitize_single_line(ws.active_username.as_str())
                ),
                palette.muted(),
            )),
        ])
        .wrap(Wrap { trim: true }),
        chunks[0],
    );

    let (p_txt, p_c) = ex.path.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[1],
        "Destination file path (.bpe)",
        &p_txt,
        p_c,
        "e.g. ~/blockpass-backup.bpe",
        ex.focus == ExportField::Path,
        palette,
        glyphs,
    );

    let (pw_txt, pw_c) = ex.confirm_password.display_and_caret(false, glyphs.ascii);
    render_input_line(
        frame,
        chunks[2],
        "Confirm current master password",
        &pw_txt,
        pw_c,
        "Re-enter your master password",
        ex.focus == ExportField::ConfirmPassword,
        palette,
        glyphs,
    );

    if let Some(err) = &ex.error {
        frame.render_widget(
            Paragraph::new(Span::styled(
                format!("{} {err}", glyphs.cross),
                palette.error(),
            )),
            chunks[3],
        );
    }

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" Tab/↑↓ ", palette.key_hint()),
            Span::raw("Field  "),
            Span::styled("Enter ", palette.key_hint()),
            Span::raw("Export encrypted  "),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Cancel"),
        ])),
        chunks[4],
    );
}

fn render_import(
    frame: &mut Frame,
    area: Rect,
    im: &ImportModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(6).clamp(38, 70);
    let h = 19u16.min(area.height.saturating_sub(2));
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(
            " Import Encrypted Data (.bpe) ",
            palette.title_active(),
        ));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    match &im.step {
        ImportStep::Credentials {
            path,
            username,
            password,
            focus,
        } => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .margin(1)
                .constraints([
                    Constraint::Length(2), // hint
                    Constraint::Length(3), // path
                    Constraint::Length(3), // exported user
                    Constraint::Length(3), // exported pass
                    Constraint::Min(1),    // error
                    Constraint::Length(1), // footer
                ])
                .split(inner);

            frame.render_widget(
                Paragraph::new(Span::styled(
                    "Enter the login credentials associated with the exported file.",
                    palette.muted(),
                ))
                .wrap(Wrap { trim: true }),
                chunks[0],
            );

            let (pt, pc) = path.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                chunks[1],
                "Exported file path (.bpe)",
                &pt,
                pc,
                "e.g. ./blockpass-export.bpe",
                *focus == ImportField::Path,
                palette,
                glyphs,
            );

            let (ut, uc) = username.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                chunks[2],
                "Username for exported data",
                &ut,
                uc,
                "Username used when exporting the file",
                *focus == ImportField::Username,
                palette,
                glyphs,
            );

            let (pwt, pwc) = password.display_and_caret(false, glyphs.ascii);
            render_input_line(
                frame,
                chunks[3],
                "Password for exported data",
                &pwt,
                pwc,
                "Master password of the exported file",
                *focus == ImportField::Password,
                palette,
                glyphs,
            );

            if let Some(err) = &im.error {
                frame.render_widget(
                    Paragraph::new(Span::styled(
                        format!("{} {err}", glyphs.cross),
                        palette.error(),
                    )),
                    chunks[4],
                );
            }

            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" Tab/↑↓ ", palette.key_hint()),
                    Span::raw("Field  "),
                    Span::styled("Enter ", palette.key_hint()),
                    Span::raw("Verify & decrypt  "),
                    Span::styled("Esc ", palette.key_hint()),
                    Span::raw("Cancel"),
                ])),
                chunks[5],
            );
        }

        ImportStep::Preview {
            preview, strategy, ..
        } => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .margin(1)
                .constraints([
                    Constraint::Min(7),    // summary
                    Constraint::Length(1), // footer
                ])
                .split(inner);

            let lines = vec![
                Line::from(Span::styled(
                    format!(
                        "{} .bpe file verified and authenticated successfully.",
                        glyphs.check
                    ),
                    palette.success(),
                )),
                Line::from(""),
                Line::from(format!("  Entries in file     : {}", preview.total_in_file)),
                Line::from(format!("  New entries         : {}", preview.new_entries)),
                Line::from(format!(
                    "  Possible duplicates : {}",
                    preview.duplicate_entries
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled("  Duplicate strategy  : ", palette.muted()),
                    Span::styled(format!(" < {} > ", strategy.label()), palette.selected_row()),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    "  A local encrypted backup will be created before merging.",
                    palette.muted(),
                )),
            ];
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), chunks[0]);

            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" ←→/Space ", palette.key_hint()),
                    Span::raw("Strategy  "),
                    Span::styled("Enter ", palette.key_hint()),
                    Span::raw("Confirm import  "),
                    Span::styled("Esc ", palette.key_hint()),
                    Span::raw("Cancel"),
                ])),
                chunks[1],
            );
        }
    }
}

fn render_settings(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    ws: &WorkspaceState,
    st: &SettingsModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(4).clamp(40, 74);
    let h = area.height.saturating_sub(2).clamp(20, 28);
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(
            " Settings, Security & Backups ",
            palette.title_active(),
        ));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(2), // Tabs
            Constraint::Min(10),   // Content
            Constraint::Length(1), // Error
            Constraint::Length(1), // Footer
        ])
        .split(inner);

    let tab_style = |active: bool| {
        if active {
            palette.selected_row()
        } else {
            palette.muted()
        }
    };
    let tabs = Line::from(vec![
        Span::styled(" [Ctrl+1] Security ", tab_style(st.tab == SettingsTab::Security)),
        Span::raw("  "),
        Span::styled(
            " [Ctrl+2] Credentials ",
            tab_style(st.tab == SettingsTab::Credentials),
        ),
        Span::raw("  "),
        Span::styled(
            format!(" [Ctrl+3] Backups ({}) ", ws.backups.len()),
            tab_style(st.tab == SettingsTab::Backups),
        ),
    ]);
    frame.render_widget(Paragraph::new(tabs), chunks[0]);

    match st.tab {
        SettingsTab::Security => {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3), // max attempts
                    Constraint::Length(3), // auto lock
                    Constraint::Length(3), // clipboard clear
                    Constraint::Length(3), // confirm master password (if changing limit)
                    Constraint::Length(2), // theme selector
                    Constraint::Min(1),    // warning note
                ])
                .split(chunks[1]);

            let (m_t, m_c) = st.max_attempts_input.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                rows[0],
                "Self-destruct: max failed attempts (0 = disabled, 3..100)",
                &m_t,
                m_c,
                "0",
                st.security_focus == 0,
                palette,
                glyphs,
            );

            let (a_t, a_c) = st.auto_lock_input.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                rows[1],
                "Inactivity auto-lock in minutes (0 = disabled)",
                &a_t,
                a_c,
                "5",
                st.security_focus == 1,
                palette,
                glyphs,
            );

            let (c_t, c_c) = st.clip_clear_input.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                rows[2],
                "Automatic clipboard clear in seconds (0 = disabled)",
                &c_t,
                c_c,
                "20",
                st.security_focus == 2,
                palette,
                glyphs,
            );

            let (p_t, p_c) = st
                .security_confirm_password
                .display_and_caret(false, glyphs.ascii);
            render_input_line(
                frame,
                rows[3],
                "Master password (required only to change self-destruct limit)",
                &p_t,
                p_c,
                "Confirm password if modifying limit",
                st.security_focus == 3,
                palette,
                glyphs,
            );

            let theme_style = if st.security_focus == 4 {
                palette.selected_row()
            } else {
                palette.surface()
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" Visual theme (←→/Space): ", palette.muted()),
                    Span::styled(format!(" < {} > ", app.theme_mode.label()), theme_style),
                ])),
                rows[4],
            );

            frame.render_widget(
                Paragraph::new(Span::styled(
                    format!(
                        "{} Reaching the limit wipes vault.bpv, backups, and Guardian pepper.",
                        glyphs.warn
                    ),
                    palette.warning(),
                ))
                .wrap(Wrap { trim: true }),
                rows[5],
            );
        }

        SettingsTab::Credentials => {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Length(3),
                    Constraint::Length(3),
                    Constraint::Length(1),
                    Constraint::Length(3),
                ])
                .split(chunks[1]);

            let (t0, c0) = st.current_password.display_and_caret(false, glyphs.ascii);
            render_input_line(
                frame,
                rows[0],
                "Current master password",
                &t0,
                c0,
                "Confirm your current password",
                st.cred_focus == 0,
                palette,
                glyphs,
            );

            let (t1, c1) = st.new_username.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                rows[1],
                "New username",
                &t1,
                c1,
                "Username",
                st.cred_focus == 1,
                palette,
                glyphs,
            );

            let (t2, c2) = st.new_password.display_and_caret(false, glyphs.ascii);
            render_input_line(
                frame,
                rows[2],
                "New master password (min. 8 chars)",
                &t2,
                c2,
                "New password",
                st.cred_focus == 2,
                palette,
                glyphs,
            );

            let strength = evaluate_strength(st.new_password.as_str());
            let s_style = match strength.score {
                StrengthLevel::VeryWeak | StrengthLevel::Weak => palette.error(),
                StrengthLevel::Fair => palette.warning(),
                StrengthLevel::Strong | StrengthLevel::VeryStrong => palette.success(),
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" Strength: ", palette.muted()),
                    Span::styled(
                        format!(
                            "{} {} ({:.0} bits)",
                            render_bar(strength.ratio, 12, glyphs),
                            strength.label,
                            strength.bits
                        ),
                        s_style,
                    ),
                ])),
                rows[3],
            );

            let (t3, c3) = st.confirm_new_password.display_and_caret(false, glyphs.ascii);
            render_input_line(
                frame,
                rows[4],
                "Confirm new master password",
                &t3,
                c3,
                "Re-enter the new password",
                st.cred_focus == 3,
                palette,
                glyphs,
            );
        }

        SettingsTab::Backups => {
            let mut lines = vec![
                Line::from(Span::styled(
                    "Automatic encrypted backups (max 3). Also wiped if self-destruct triggers.",
                    palette.muted(),
                )),
                Line::from(""),
            ];
            if ws.backups.is_empty() {
                lines.push(Line::from("  No local backups yet. Press 'b' to create one."));
            } else {
                for (i, b) in ws.backups.iter().enumerate() {
                    let sel = i == st.backup_selected;
                    let prefix = if sel { glyphs.pointer } else { " " };
                    lines.push(Line::from(Span::styled(
                        format!(
                            " {prefix} {}   ({} bytes) ",
                            format_timestamp_utc(b.timestamp_unix),
                            b.size_bytes
                        ),
                        if sel {
                            palette.selected_row()
                        } else {
                            palette.surface()
                        },
                    )));
                }
            }
            if st.confirm_restore {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!(
                        " {} Press Enter again to confirm restore (replaces current vault).",
                        glyphs.warn
                    ),
                    palette.warning(),
                )));
            }
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), chunks[1]);
        }
    }

    if let Some(err) = &st.error {
        frame.render_widget(
            Paragraph::new(Span::styled(
                format!(" {} {err}", glyphs.cross),
                palette.error(),
            )),
            chunks[2],
        );
    }

    let footer = match st.tab {
        SettingsTab::Security => Line::from(vec![
            Span::styled(" Ctrl+1/2/3 ", palette.key_hint()),
            Span::raw("Tab  "),
            Span::styled("Tab/↑↓ ", palette.key_hint()),
            Span::raw("Field  "),
            Span::styled("Enter ", palette.key_hint()),
            Span::raw("Save  "),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Close"),
        ]),
        SettingsTab::Credentials => Line::from(vec![
            Span::styled(" Ctrl+1/2/3 ", palette.key_hint()),
            Span::raw("Tab  "),
            Span::styled("Tab/↑↓ ", palette.key_hint()),
            Span::raw("Field  "),
            Span::styled("Enter ", palette.key_hint()),
            Span::raw("Rotate credentials  "),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Close"),
        ]),
        SettingsTab::Backups => Line::from(vec![
            Span::styled(" Ctrl+1/2/3 ", palette.key_hint()),
            Span::raw("Tab  "),
            Span::styled("b ", palette.key_hint()),
            Span::raw("Create backup  "),
            Span::styled("Enter ", palette.key_hint()),
            Span::raw("Restore  "),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Close"),
        ]),
    };
    frame.render_widget(Paragraph::new(footer), chunks[3]);
}

fn render_help(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    scroll: usize,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(4).clamp(40, 78);
    let h = area.height.saturating_sub(2).clamp(16, 30);
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(
            " Help, Security Diagnostics & Log ",
            palette.title_active(),
        ));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([Constraint::Min(6), Constraint::Length(1)])
        .split(inner);

    let ok_flag = |b: bool| {
        if b {
            format!("{} Active", glyphs.check)
        } else {
            format!("{} Limited by OS", glyphs.warn)
        }
    };

    let guard_status = match &app.screen {
        crate::app::Screen::Workspace(ws) if ws.header.is_guardian_protected() => {
            format!(
                "{} Guardian Isolated (blockpassd + BLKP v2 split-key)",
                glyphs.check
            )
        }
        crate::app::Screen::Workspace(_) => {
            format!("{} BLKP v2 Embedded BLAKE3 Ratchet (standalone)", glyphs.check)
        }
        _ if app.guardian_available => {
            format!("{} blockpassd reachable", glyphs.check)
        }
        _ => format!("{} Standalone mode", glyphs.warn),
    };

    let mut lines = vec![
        Line::from(Span::styled("Workspace Shortcuts", palette.title_active())),
        Line::from("  ↑/↓ or j/k  Navigate entries or scroll details"),
        Line::from("  Tab / Enter Switch pane (or open details on narrow terminals)"),
        Line::from("  /           Search by title, username, website, notes, or #tag"),
        Line::from("  f / *       Filter favorites only / toggle favorite"),
        Line::from("  n / e / d   New credential / Edit / Delete (with backup)"),
        Line::from("  c / u / w   Copy password / username / website"),
        Line::from("  t / v / h   Copy 2FA TOTP / Show or hide password / History"),
        Line::from("  g           Open CSPRNG password generator"),
        Line::from("  x / i       Export vault (.bpe) / Import .bpe with credentials"),
        Line::from("  s           Settings (self-destruct, rotate credentials, backups)"),
        Line::from("  L / q       Lock session (zeroize RAM) / Quit safely"),
        Line::from(""),
        Line::from(Span::styled("Active Linux Hardening", palette.title_active())),
        Line::from("  Cryptography    Argon2id + BLAKE3 + XChaCha20-Poly1305 (AAD)"),
        Line::from(format!("  Attempt guard   {guard_status}")),
        Line::from(format!(
            "  PR_SET_DUMPABLE {} (blocks core dumps and non-root ptrace)",
            ok_flag(app.hardening.dumpable_disabled)
        )),
        Line::from(format!(
            "  RLIMIT_CORE=0   {}",
            ok_flag(app.hardening.core_limit_zero)
        )),
        Line::from(format!(
            "  mlock (RAM)     {}",
            ok_flag(app.hardening.mlock_supported)
        )),
        Line::from(format!("  Clipboard       {}", app.clipboard_backend.label())),
        Line::from(format!("  Vault path      {}", app.vault_path.display())),
        Line::from(""),
        Line::from(Span::styled(
            format!("Durable alert & error log ({})", app.error_log.len()),
            palette.title_active(),
        )),
    ];

    if app.error_log.is_empty() {
        lines.push(Line::from(Span::styled("  No alerts recorded.", palette.muted())));
    } else {
        for item in &app.error_log {
            lines.push(Line::from(format!("  · {}", sanitize_single_line(item))));
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll as u16, 0)),
        chunks[0],
    );

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" ↑↓ ", palette.key_hint()),
            Span::raw("Scroll  "),
            Span::styled("Esc / ? ", palette.key_hint()),
            Span::raw("Close"),
        ])),
        chunks[1],
    );
}

fn bool_mark(b: bool) -> &'static str {
    if b { "X" } else { " " }
}
