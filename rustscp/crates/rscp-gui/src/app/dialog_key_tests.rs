//! Enter and Escape in the dialogs, pressed as a user does it.

use super::commands::tests::{sent, Headless};
use super::*;
use crate::messages::{AuthPrompt, HostKeyPrompt, OverwritePromptKind, OverwritePromptRequest};
use egui::{Event, Modifiers};
use rscp_core::{HostKeyDecision, OverwriteChoice};
use tokio::sync::oneshot;

fn press(ui: &mut Headless, key: Key) {
    ui.press(Modifiers::NONE, key);
    ui.settle();
}

fn key_event(key: Key, pressed: bool) -> Event {
    Event::Key {
        key,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: Modifiers::NONE,
    }
}

/// Without the release, as when a key is held down.
fn key_down(ui: &mut Headless, key: Key) {
    ui.step(vec![key_event(key, true)]);
}

/// The window with the widget that has the focus.
fn focused_window(ui: &Headless) -> Option<egui::Id> {
    let focused = ui.ctx.memory(|memory| memory.focused())?;
    Some(ui.ctx.read_response(focused).unwrap().layer_id.id)
}

/// The dialog is far away from this point of the local panel.
const PANEL: egui::Pos2 = egui::pos2(200.0, 560.0);

fn type_text(ui: &mut Headless, text: &str) {
    for letter in text.chars() {
        ui.step(vec![Event::Text(letter.into())]);
    }
}

fn deleted(cmd: UiCommand) -> Option<usize> {
    match cmd {
        UiCommand::DeleteRemote { items, .. } => Some(items.len()),
        _ => None,
    }
}

fn transferred(cmd: UiCommand) -> Option<()> {
    matches!(
        cmd,
        UiCommand::Upload { .. } | UiCommand::Download { .. } | UiCommand::ForegroundTransfer { .. }
    )
    .then_some(())
}

fn ask_to_overwrite(ui: &mut Headless) -> oneshot::Receiver<OverwriteChoice> {
    let (responder, answer) = oneshot::channel();
    ui.app.overwrite_prompt.queue.push_back(OverwritePromptRequest {
        tab_id: ui.app.tabs[0].id,
        kind: OverwritePromptKind::Transfer,
        query: rscp_core::OverwriteQuery {
            direction: TransferDirection::Upload,
            source_path: "/new".into(),
            dest_path: "/old".into(),
            source_size: 1,
            dest_size: 2,
            source_mtime: None,
            dest_mtime: None,
            dest_unknown: false,
        },
        responder,
    });
    answer
}

#[test]
fn delete_question_takes_enter_and_escape() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    // Enter would open it.
    let tab = &mut ui.app.tabs[0];
    let dir = tab.remote_entries.iter().position(|entry| entry.is_dir()).unwrap();
    tab.remote_selected = [dir].into();
    let listed = |cmd| matches!(cmd, UiCommand::ListRemote { .. }).then_some(());

    press(&mut ui, Key::F8);
    assert!(ui.app.delete_confirm.open);
    press(&mut ui, Key::Escape);
    assert!(!ui.app.delete_confirm.open && ui.app.pending_delete.is_none());
    assert!(sent(&mut commands, deleted).is_none());

    press(&mut ui, Key::F8);
    press(&mut ui, Key::Enter);
    assert!(!ui.app.delete_confirm.open);
    assert_eq!(sent(&mut commands, deleted), Some(1));
    // The panel behind it has not got the key.
    assert!(sent(&mut commands, listed).is_none());
    press(&mut ui, Key::Enter);
    assert!(sent(&mut commands, listed).is_some(), "it gets the next one");
}

#[test]
fn transfer_question_takes_enter_and_escape() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();

    press(&mut ui, Key::F5);
    assert!(ui.app.copy_confirm.open);
    // The cursor is in the target, which is selected.
    type_text(&mut ui, "x");
    assert_eq!(ui.app.copy_confirm.target, "x");
    press(&mut ui, Key::Escape);
    assert!(!ui.app.copy_confirm.open && ui.app.pending_transfer.is_none());
    assert!(sent(&mut commands, transferred).is_none());

    press(&mut ui, Key::F5);
    press(&mut ui, Key::Enter);
    assert!(!ui.app.copy_confirm.open);
    assert!(sent(&mut commands, transferred).is_some());

    // Also after something was clicked.
    let txt = UiText::for_lang(Lang::En);
    press(&mut ui, Key::F5);
    let background = ui.app.copy_confirm.background;
    ui.click_button(txt.copy_background, txt.copy_background);
    assert_ne!(ui.app.copy_confirm.background, background);
    press(&mut ui, Key::Enter);
    assert!(!ui.app.copy_confirm.open);
    assert!(sent(&mut commands, transferred).is_some());
}

#[test]
fn overwrite_question_takes_keys_once_it_was_seen() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    for (key, expected) in [
        (Key::Enter, OverwriteChoice::Overwrite),
        (Key::Escape, OverwriteChoice::Cancel),
    ] {
        let mut answer = ask_to_overwrite(&mut ui);
        ui.settle();
        // This was pressed for something else.
        ui.press(Modifiers::NONE, key);
        assert!(answer.try_recv().is_err());
        ui.wait_until_seen();
        ui.press(Modifiers::NONE, key);
        assert_eq!(answer.try_recv().unwrap(), expected);
        ui.settle();
    }
}

#[test]
fn key_that_is_held_down_answers_only_once() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    ui.app.error_messages.push("first".into());
    ui.wait_until_seen();
    for _ in 0..3 {
        key_down(&mut ui, Key::Enter);
    }
    assert!(ui.app.error_messages.is_empty());
    press(&mut ui, Key::F8);
    for _ in 0..5 {
        key_down(&mut ui, Key::Enter);
    }
    assert!(ui.app.delete_confirm.open);
    assert!(sent(&mut commands, deleted).is_none());
}

#[test]
fn only_the_dialog_on_top_gets_the_keys() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    press(&mut ui, Key::F8);
    ui.app.error_messages.push("something has failed".into());
    ui.wait_until_seen();
    press(&mut ui, Key::Enter);
    assert!(ui.app.error_messages.is_empty() && ui.app.delete_confirm.open);
    // Pressed twice by mistake.
    press(&mut ui, Key::Enter);
    assert!(sent(&mut commands, deleted).is_none());
    ui.wait_until_seen();
    press(&mut ui, Key::Enter);
    assert_eq!(sent(&mut commands, deleted), Some(1));
}

#[test]
fn enter_does_not_accept_a_host_key() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let (responder, mut decision) = oneshot::channel();
    ui.app.pending_hostkeys.push_back(HostKeyPrompt {
        info: rscp_core::HostKeyInfo {
            host: "a".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: "SHA256:x".into(),
            key_base64: String::new(),
        },
        previous_fingerprint: None,
        responder,
    });
    ui.settle();
    press(&mut ui, Key::Escape);
    assert!(decision.try_recv().is_err(), "nobody can have read it");
    ui.wait_until_seen();
    press(&mut ui, Key::Enter);
    assert!(decision.try_recv().is_err());
    press(&mut ui, Key::Escape);
    assert_eq!(decision.try_recv().unwrap(), HostKeyDecision::Reject);
}

#[test]
fn escape_takes_back_what_was_changed_in_the_transfer_settings() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let before = ui.app.transfer_options.preserve_permissions;
    for (key, expected) in [(Key::Escape, before), (Key::Enter, !before)] {
        ui.app.transfer_opts_dialog.open_for(&ui.app.transfer_options, false);
        ui.settle();
        ui.app.transfer_options.preserve_permissions = !before;
        press(&mut ui, key);
        assert!(!ui.app.transfer_opts_dialog.open);
        assert_eq!(ui.app.transfer_options.preserve_permissions, expected, "{key:?}");
    }
}

#[test]
fn login_takes_enter_after_another_dialog_was_closed() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let tabs = ui.app.tabs.len();
    ui.app.login_form.open = true;
    ui.app.login_form.host = "example.com".into();
    ui.settle();
    ui.app.login_form.advanced_open = true;
    ui.settle();
    press(&mut ui, Key::Escape);
    assert!(!ui.app.login_form.advanced_open && ui.app.login_form.open);
    ui.wait_until_seen();
    press(&mut ui, Key::Enter);
    assert!(!ui.app.login_form.open || ui.app.tabs.len() > tabs);

    // It can come up by itself.
    ui.app.login_form.open = true;
    ui.settle();
    press(&mut ui, Key::Escape);
    assert!(ui.app.login_form.open);
    ui.wait_until_seen();
    press(&mut ui, Key::Escape);
    assert!(!ui.app.login_form.open);
}

/// Every picture of the visual audit has some dialogs.
#[test]
fn escape_closes_the_dialogs() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let mut left = Vec::new();
    for step in 0..AUDIT_FILES.len() {
        ui.app.audit.as_mut().unwrap().configured_step = Some(step);
        ui.app.audit.as_mut().unwrap().step = step;
        ui.app.configure_audit_step(step);
        // These have to be closed with a decision, or go on.
        ui.app.multi_editor.docs.clear();
        ui.app.multi_editor.open = false;
        for _ in 0..20 {
            ui.step(Vec::new());
        }
        for _ in 0..6 {
            press(&mut ui, Key::Escape);
        }
        if ui.app.any_modal_open() && !ui.app.fg_progress.open {
            left.push(AUDIT_FILES[step]);
        }
        ui.app.fg_progress.open = false;
    }
    // Changes could be lost if nobody waited any more, so that takes its button.
    assert_eq!(left, ["27_waiting_for_uploads.png"]);
}

#[test]
fn keys_belong_to_the_text_that_is_typed() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    for key in [Key::Enter, Key::Escape] {
        // Somebody types while the question comes up.
        ui.app.focus_remote_filter = true;
        ui.settle();
        let mut answer = ask_to_overwrite(&mut ui);
        ui.wait_until_seen();
        type_text(&mut ui, "a");
        assert!(ui.app.tabs[0].remote_filter.ends_with('a'));
        press(&mut ui, key);
        assert!(answer.try_recv().is_err(), "{key:?}");
        // After that nothing has the focus, and the question is on top.
        press(&mut ui, Key::Escape);
        assert_eq!(answer.try_recv().unwrap(), OverwriteChoice::Cancel);
    }
    ui.app.tabs[0].remote_filter.clear();
    // The filter has hidden what was selected.
    ui.app.tabs[0].remote_selected = [5].into();

    // Or goes back to the panels while a question is open.
    press(&mut ui, Key::F8);
    ui.app.focus_remote_filter = true;
    ui.settle();
    press(&mut ui, Key::Enter);
    assert!(ui.app.delete_confirm.open && sent(&mut commands, deleted).is_none());
}

#[test]
fn dialog_gets_no_keys_after_a_click_beside_it() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    press(&mut ui, Key::F8);
    let layer = ui.ctx.layer_id_at(PANEL).unwrap();
    assert_eq!(layer.order, egui::Order::Background);
    ui.wait(0.6);
    ui.click(PANEL);
    ui.settle();
    press(&mut ui, Key::Enter);
    assert!(ui.app.delete_confirm.open && sent(&mut commands, deleted).is_none());
    // The menu of the panel comes and goes, but the dialog has not been used since.
    for pressed in [true, false] {
        ui.step(vec![
            Event::PointerMoved(PANEL),
            Event::PointerButton {
                pos: PANEL,
                button: egui::PointerButton::Secondary,
                pressed,
                modifiers: Modifiers::NONE,
            },
        ]);
    }
    ui.settle();
    assert!(egui::Popup::is_any_open(&ui.ctx));
    press(&mut ui, Key::Escape);
    ui.settle();
    assert!(!egui::Popup::is_any_open(&ui.ctx) && ui.app.delete_confirm.open);
    press(&mut ui, Key::Enter);
    assert!(ui.app.delete_confirm.open && sent(&mut commands, deleted).is_none());
    // A click into the dialog brings them back.
    let txt = UiText::for_lang(Lang::En);
    ui.click_text(txt.delete_warn_remote);
    ui.settle();
    press(&mut ui, Key::Enter);
    assert_eq!(sent(&mut commands, deleted), Some(1));

    // To cancel does no harm.
    ui.app.active_pane = ActivePane::Remote;
    press(&mut ui, Key::F8);
    assert!(ui.app.delete_confirm.open);
    ui.wait(0.6);
    ui.click(PANEL);
    press(&mut ui, Key::Escape);
    assert!(!ui.app.delete_confirm.open && sent(&mut commands, deleted).is_none());
}

#[test]
fn click_that_was_not_meant_for_the_panels_leaves_the_keys_to_the_dialog() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    // The second one of a double click on the button that has opened the dialog.
    press(&mut ui, Key::F8);
    ui.click(PANEL);
    ui.settle();
    press(&mut ui, Key::Enter);
    assert_eq!(sent(&mut commands, deleted), Some(1));

    // The edge of the window can be dragged from outside.
    ui.app.active_pane = ActivePane::Remote;
    press(&mut ui, Key::F8);
    assert!(ui.app.delete_confirm.open);
    ui.wait(0.6);
    let window = egui::Id::new("winscp_delete_confirm_dialog_v2");
    let area = ui.ctx.memory(|memory| memory.area_rect(window)).unwrap();
    ui.click(area.left_bottom() + vec2(-3.0, 3.0));
    ui.settle();
    press(&mut ui, Key::Enter);
    assert_eq!(sent(&mut commands, deleted), Some(1));

    // The one that brings the program to the front.
    ui.app.active_pane = ActivePane::Remote;
    press(&mut ui, Key::F8);
    assert!(ui.app.delete_confirm.open);
    ui.wait(0.6);
    ui.step(vec![Event::WindowFocused(true)]);
    ui.click(PANEL);
    std::thread::sleep(Duration::from_millis(550));
    ui.settle();
    press(&mut ui, Key::Enter);
    assert_eq!(sent(&mut commands, deleted), Some(1));
}

#[test]
fn message_is_closed_before_the_text_behind_it() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    // The cursor is in the target of the transfer.
    press(&mut ui, Key::F5);
    for key in [Key::Enter, Key::Escape] {
        ui.app.error_messages.push("something else has failed".into());
        ui.wait(1.2);
        press(&mut ui, key);
        assert!(ui.app.error_messages.is_empty() && ui.app.copy_confirm.open, "{key:?}");
        assert!(sent(&mut commands, transferred).is_none());
        ui.wait_until_seen();
    }
    // The text still has the cursor.
    type_text(&mut ui, "y");
    assert_eq!(ui.app.copy_confirm.target, "y");
    press(&mut ui, Key::Enter);
    assert!(sent(&mut commands, transferred).is_some());

    // A question about files is never answered that way.
    press(&mut ui, Key::F5);
    let mut answer = ask_to_overwrite(&mut ui);
    ui.wait(1.2);
    press(&mut ui, Key::Enter);
    assert!(answer.try_recv().is_err() && !ui.app.copy_confirm.open);
}

#[test]
fn every_overwrite_question_has_to_be_seen() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let mut first = ask_to_overwrite(&mut ui);
    let mut second = ask_to_overwrite(&mut ui);
    let mut third = ask_to_overwrite(&mut ui);
    ui.wait_until_seen();
    // Pressed twice by mistake.
    ui.press(Modifiers::NONE, Key::Enter);
    ui.press(Modifiers::NONE, Key::Enter);
    assert_eq!(first.try_recv().unwrap(), OverwriteChoice::Overwrite);
    assert!(second.try_recv().is_err());
    // The transfer of the one that was seen is cancelled, and another takes its place.
    ui.wait_until_seen();
    drop(second);
    ui.press(Modifiers::NONE, Key::Enter);
    assert!(third.try_recv().is_err());
}

#[test]
fn first_of_two_keys_counts() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    press(&mut ui, Key::F8);
    ui.step(vec![key_event(Key::Escape, true), key_event(Key::Enter, true)]);
    assert!(!ui.app.delete_confirm.open && sent(&mut commands, deleted).is_none());
}

#[test]
fn tab_stays_in_the_dialog() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    press(&mut ui, Key::F8);
    let dialog = Some(egui::Id::new("winscp_delete_confirm_dialog_v2"));
    // All around, in both directions.
    for modifiers in [Modifiers::NONE, Modifiers::SHIFT] {
        for count in 0..8 {
            ui.press(modifiers, Key::Tab);
            ui.settle();
            assert_eq!(focused_window(&ui), dialog, "{modifiers:?} {count}");
        }
    }
    for key in [Key::ArrowDown, Key::ArrowUp, Key::ArrowLeft, Key::ArrowRight] {
        for _ in 0..4 {
            press(&mut ui, key);
            assert_eq!(focused_window(&ui), dialog, "{key:?}");
        }
    }
    // The mouse still gets to the panels.
    let layer = ui.ctx.layer_id_at(PANEL).unwrap();
    assert_eq!(layer.order, egui::Order::Background);
    press(&mut ui, Key::Escape);
    press(&mut ui, Key::Escape);
    assert!(!ui.app.delete_confirm.open);

    // The first one is not the button that deletes.
    press(&mut ui, Key::F8);
    press(&mut ui, Key::Tab);
    press(&mut ui, Key::Enter);
    assert!(sent(&mut commands, deleted).is_none());
    assert!(!ui.app.delete_confirm.open, "it is one that closes the dialog");
}

#[test]
fn typing_goes_into_the_first_field() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    ui.app.tabs[0].remote_selected.clear();
    ui.app.open_select_mask_dialog(true);
    ui.settle();
    type_text(&mut ui, "*.png");
    press(&mut ui, Key::Enter);
    let tab = &ui.app.tabs[0];
    assert!(!tab.remote_selected.is_empty());
    for index in &tab.remote_selected {
        assert!(tab.remote_entries[*index].name.ends_with(".png"));
    }

    ui.app.run_custom_command(rscp_core::CustomCommand {
        id: Uuid::new_v4(),
        name: "Pack".into(),
        command: "tar -czf !?Name?old.tgz! .".into(),
        shortcut: String::new(),
        remote: true,
        apply_to_dirs: true,
        show_results: false,
    });
    ui.settle();
    type_text(&mut ui, "new.tgz");
    press(&mut ui, Key::Enter);
    let run = |cmd| match cmd {
        UiCommand::RunCommands { commands, .. } => commands.into_iter().next(),
        _ => None,
    };
    let command = sent(&mut commands, run).expect("the command is run");
    assert!(command.contains("new.tgz") && !command.contains("old.tgz"), "{command}");
}

#[test]
fn escape_takes_back_what_was_changed_in_a_site() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.app.login_form.open = true;
    ui.settle();
    let before = ui.app.login_form.tunnel_host.clone();
    for (key, expected) in [(Key::Escape, before.as_str()), (Key::Enter, "jump")] {
        ui.app.login_form.advanced_open = true;
        ui.settle();
        ui.app.login_form.tunnel_host = "jump".into();
        ui.app.login_form.host = "example.com".into();
        press(&mut ui, key);
        assert!(!ui.app.login_form.advanced_open && ui.app.login_form.open);
        ui.wait_until_seen();
        assert_eq!(ui.app.login_form.tunnel_host, expected, "{key:?}");
        assert_eq!(ui.app.login_form.host, "example.com", "not a part of that dialog");
    }

    let site = ui.app.site_store.list()[0].clone();
    ui.app.login_form.load_site(&site, &ui.app.vault);
    ui.app.login_form.editing_saved_site = true;
    ui.app.login_form.host = "elsewhere".into();
    ui.app.login_form.site_search = "x".into();
    ui.settle();
    press(&mut ui, Key::Escape);
    assert!(ui.app.login_form.site_search.is_empty() && ui.app.login_form.editing_saved_site);
    press(&mut ui, Key::Escape);
    assert!(!ui.app.login_form.editing_saved_site);
    assert_ne!(ui.app.login_form.host, "elsewhere");
    assert!(ui.app.login_form.open);
    press(&mut ui, Key::Escape);
    assert!(!ui.app.login_form.open);
}

#[test]
fn escape_stops_before_it_closes() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.find_dialog.open = true;
    ui.app.find_dialog.searching = true;
    ui.settle();
    press(&mut ui, Key::Escape);
    let cancelled = |cmd| matches!(cmd, UiCommand::CancelFind { .. }).then_some(());
    assert!(ui.app.find_dialog.open && sent(&mut commands, cancelled).is_some());
    press(&mut ui, Key::Escape);
    assert!(!ui.app.find_dialog.open);

    ui.app.kutd_dialog.open = true;
    ui.app.kutd_dialog.active = true;
    ui.settle();
    press(&mut ui, Key::Escape);
    let stopped = |cmd| matches!(cmd, UiCommand::ToggleKeepUpToDate { enable: false, .. }).then_some(());
    assert!(ui.app.kutd_dialog.open && sent(&mut commands, stopped).is_some());
    press(&mut ui, Key::Escape);
    assert!(!ui.app.kutd_dialog.open);
}

/// Those that no picture shows.
#[test]
fn escape_closes_the_small_dialogs() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    for index in 0..7 {
        match index {
            0 => ui.app.open_select_mask_dialog(false),
            1 => ui.app.custom_cmds_dialog.open = true,
            2 => ui.app.server_info_dialog.open = true,
            3 => ui.app.cleanup_dialog.open = true,
            4 => ui.app.about_open = true,
            5 => ui.app.bookmarks_dialog.open = true,
            _ => ui.app.genurl_dialog.open = true,
        }
        ui.settle();
        assert!(ui.app.any_modal_open(), "{index}");
        press(&mut ui, Key::Escape);
        assert!(!ui.app.any_modal_open(), "{index}");
    }
}

#[test]
fn button_behind_a_dialog_is_not_pressed() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    // A button of the main window has the focus.
    let button = ui.ctx.viewport(|viewport| {
        let widgets = viewport.prev_pass.widgets.get_layer(egui::LayerId::background());
        widgets.filter(|widget| widget.enabled && widget.sense.is_focusable()).last().unwrap().id
    });
    ui.ctx.memory_mut(|memory| memory.request_focus(button));
    ui.settle();
    assert_eq!(ui.ctx.memory(|memory| memory.focused()), Some(button));
    let mut answer = ask_to_overwrite(&mut ui);
    ui.wait_until_seen();
    assert!(ui.ctx.memory(|memory| memory.focused()).is_none());
    press(&mut ui, Key::Enter);
    assert_eq!(answer.try_recv().unwrap(), OverwriteChoice::Overwrite);
}

/// The windows that are not registered would leave their keys to those that they cover.
#[test]
fn every_window_is_registered() {
    let mut windows = 0;
    let sources = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for file in ["", "app"].into_iter().flat_map(|dir| std::fs::read_dir(sources.join(dir)).unwrap())
    {
        let path = file.unwrap().path();
        if path.is_dir() || path.ends_with("dialog_key_tests.rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap();
        for part in source.split(".id(egui::Id::new(\"").skip(1) {
            let id = part.split('"').next().unwrap();
            // The old one is not used any more.
            if id == "winscp_preferences_dialog_v2" {
                continue;
            }
            windows += 1;
            let is_known = source.contains(&format!("(ctx, \"{id}\""));
            assert!(is_known, "{id} in {}", path.display());
        }
    }
    assert!(windows > 30);
}

#[test]
fn keys_after_tab_belong_to_where_it_goes() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let mut first = ask_to_overwrite(&mut ui);
    let mut second = ask_to_overwrite(&mut ui);
    ui.wait_until_seen();
    // All in one frame: the button that gets the focus is pressed, and not the default one.
    ui.step(vec![key_event(Key::Tab, true), key_event(Key::Enter, true)]);
    assert!(first.try_recv().is_err());
    ui.settle();
    assert_eq!(first.try_recv().unwrap(), OverwriteChoice::Cancel);
    // It still has the focus, but the next question has not been seen.
    ui.step(vec![key_event(Key::Enter, false)]);
    press(&mut ui, Key::Enter);
    assert!(second.try_recv().is_err());
    ui.wait_until_seen();
    press(&mut ui, Key::Enter);
    assert_eq!(second.try_recv().unwrap(), OverwriteChoice::Cancel);
}

#[test]
fn button_with_the_focus_is_pressed_once_when_enter_is_held_down() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let mut answers: Vec<_> = (0..4).map(|_| ask_to_overwrite(&mut ui)).collect();
    ui.wait_until_seen();
    press(&mut ui, Key::Tab);
    for _ in 0..100 {
        key_down(&mut ui, Key::Enter);
    }
    let answered = answers.iter_mut().filter_map(|answer| answer.try_recv().ok()).count();
    assert_eq!(answered, 1);
}

fn ask_to_log_in(ui: &mut Headless, fields: usize) -> oneshot::Receiver<Option<Vec<String>>> {
    let (responder, answer) = oneshot::channel();
    let field = |index| rscp_core::AuthPromptField {
        label: format!("Field {index}"),
        echo: true,
    };
    ui.app.pending_auth.push_back(AuthPrompt {
        request: rscp_core::AuthPromptRequest {
            kind: rscp_core::AuthPromptKind::KeyboardInteractive,
            host: "a".into(),
            port: 22,
            username: "me".into(),
            instructions: String::new(),
            fields: (0..fields).map(field).collect(),
            attempt: 0,
        },
        answers: vec![String::new(); fields],
        just_opened: true,
        responder,
    });
    answer
}

#[test]
fn password_is_not_sent_before_it_is_typed() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let mut first = ask_to_log_in(&mut ui, 2);
    let mut second = ask_to_log_in(&mut ui, 1);
    ui.step(Vec::new());
    ui.step(Vec::new());
    // The second press of the key that has opened the connection.
    for key in [Key::Enter, Key::Escape] {
        ui.press(Modifiers::NONE, key);
        assert!(first.try_recv().is_err(), "{key:?}");
    }
    // The cursor is still there. What is typed right after Tab goes into the next field.
    type_text(&mut ui, "one");
    ui.step(vec![key_event(Key::Tab, true)]);
    type_text(&mut ui, "two");
    ui.wait_until_seen();
    assert_eq!(ui.app.pending_auth[0].answers, ["one", "two"]);
    ui.press(Modifiers::NONE, Key::Enter);
    ui.press(Modifiers::NONE, Key::Enter);
    assert_eq!(first.try_recv().unwrap().unwrap(), ["one", "two"]);
    ui.settle();
    assert!(second.try_recv().is_err());

    // Enter goes from field to field.
    let mut third = ask_to_log_in(&mut ui, 2);
    ui.wait_until_seen();
    type_text(&mut ui, "x");
    press(&mut ui, Key::Enter);
    assert_eq!(second.try_recv().unwrap().unwrap(), ["x"]);
    ui.wait_until_seen();
    type_text(&mut ui, "a");
    press(&mut ui, Key::Enter);
    type_text(&mut ui, "b");
    assert!(third.try_recv().is_err());
    press(&mut ui, Key::Enter);
    assert_eq!(third.try_recv().unwrap().unwrap(), ["a", "b"]);
}

#[test]
fn preferences_keep_the_changes_when_the_search_is_left() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let before = ui.app.prefs.confirm_delete;
    ui.app.prefs_dialog.open = true;
    ui.settle();
    ui.app.prefs.confirm_delete = !before;
    ui.app.prefs_dialog.search = "font".into();
    ui.settle();
    press(&mut ui, Key::Escape);
    assert!(ui.app.prefs_dialog.open && ui.app.prefs_dialog.search.is_empty());
    assert_eq!(ui.app.prefs.confirm_delete, !before);
    press(&mut ui, Key::Escape);
    assert!(!ui.app.prefs_dialog.open);
    assert_eq!(ui.app.prefs.confirm_delete, before);

    // What was left on another page does not matter.
    ui.app.prefs_dialog.open = true;
    ui.app.prefs_dialog.page = PrefsPage::Editors;
    ui.app.prefs_dialog.new_ed_mask = "*.log".into();
    ui.settle();
    press(&mut ui, Key::Enter);
    assert!(ui.app.prefs_dialog.open, "it has not been added");
    ui.app.prefs_dialog.page = PrefsPage::Panels;
    ui.settle();
    ui.app.prefs.confirm_delete = !before;
    press(&mut ui, Key::Enter);
    assert!(!ui.app.prefs_dialog.open && ui.app.prefs_dialog.new_ed_mask.is_empty());
    assert_eq!(ui.app.prefs.confirm_delete, !before);
}

#[test]
fn transfer_settings_do_not_take_back_what_others_have_changed() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.app.transfer_opts_dialog.open_for(&ui.app.transfer_options, false);
    ui.settle();
    // Such as the settings of a backup.
    let mut options = ui.app.transfer_options.clone();
    options.preserve_permissions = !options.preserve_permissions;
    let expected = options.preserve_permissions;
    ui.app.set_transfer_options(options);
    ui.settle();
    press(&mut ui, Key::Escape);
    assert!(!ui.app.transfer_opts_dialog.open);
    assert_eq!(ui.app.transfer_options.preserve_permissions, expected);
}

#[test]
fn enter_saves_the_site_that_is_edited() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    let site = ui.app.site_store.list()[0].clone();
    let host = |ui: &Headless| {
        let sites = ui.app.site_store.list();
        sites.iter().find(|other| other.id == site.id).unwrap().host.clone()
    };
    ui.app.login_form.open = true;
    ui.app.login_form.load_site(&site, &ui.app.vault);
    ui.app.login_form.editing_saved_site = true;
    ui.app.login_form.host = "elsewhere".into();
    ui.wait_until_seen();
    press(&mut ui, Key::Enter);
    assert_eq!(host(&ui), "elsewhere");
    assert!(ui.app.login_form.open && !ui.app.login_form.editing_saved_site);
    let connected = |cmd| matches!(cmd, UiCommand::Connect { .. }).then_some(());
    assert!(sent(&mut commands, connected).is_none());

    // The question under the tree has a default button as well.
    ui.wait_until_seen();
    press(&mut ui, Key::Delete);
    assert!(matches!(
        ui.app.login_form.tree_prompt,
        crate::dialogs::LoginTreePrompt::DeleteSiteConfirm { .. }
    ));
    press(&mut ui, Key::Enter);
    assert!(ui.app.site_store.list().iter().all(|other| other.id != site.id));
    assert!(ui.app.login_form.open);
}

/// Those whose default button was only for the mouse.
#[test]
fn enter_presses_the_default_button() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    let tab_id = ui.app.tabs[0].id;

    ui.app.find_dialog.open = true;
    ui.app.find_dialog.selected_idx = None;
    ui.app.find_dialog.selected_indices.clear();
    ui.settle();
    press(&mut ui, Key::Enter);
    let found = |cmd| matches!(cmd, UiCommand::FindFiles { .. }).then_some(());
    assert!(sent(&mut commands, found).is_some() && ui.app.find_dialog.searching);
    // It does not go on when the dialog is closed with the mouse.
    let txt = UiText::for_lang(Lang::En);
    ui.click_button(txt.btn_close, txt.btn_close);
    let cancelled = |cmd| matches!(cmd, UiCommand::CancelFind { .. }).then_some(());
    assert!(sent(&mut commands, cancelled).is_some() && !ui.app.find_dialog.open);

    ui.app.kutd_dialog.open = true;
    ui.app.kutd_dialog.active = false;
    ui.app.kutd_dialog.local_dir = "C:\\".into();
    ui.app.kutd_dialog.remote_dir = "/a".into();
    ui.app.kutd_dialog.time_offset_input = " -3600 ".into();
    ui.settle();
    press(&mut ui, Key::Enter);
    let started = |cmd| match cmd {
        UiCommand::ToggleKeepUpToDate { enable: true, options, .. } => Some(options.time_offset_secs),
        _ => None,
    };
    assert_eq!(sent(&mut commands, started), Some(-3600));
    ui.app.kutd_dialog.open = false;
    ui.settle();

    ui.app.bookmarks_dialog.open = true;
    ui.app.bookmarks_dialog.show_profiles_tab = false;
    ui.app.bookmarks_dialog.manual_path = "/srv".into();
    ui.settle();
    press(&mut ui, Key::Enter);
    assert!(!ui.app.bookmarks_dialog.open);
    let listed = |cmd| match cmd {
        UiCommand::ListRemote { path, .. } => Some(path),
        _ => None,
    };
    assert_eq!(sent(&mut commands, listed).as_deref(), Some("/srv"));

    ui.app.cleanup_dialog.open = true;
    ui.app.cleanup_dialog.clear_known_hosts = false;
    ui.app.cleanup_dialog.clear_temp_files = false;
    ui.app.cleanup_dialog.clear_session_log = false;
    ui.settle();
    press(&mut ui, Key::Enter);
    assert!(ui.app.cleanup_dialog.open, "nothing is chosen");
    ui.app.cleanup_dialog.clear_session_log = true;
    ui.settle();
    press(&mut ui, Key::Enter);
    assert!(!ui.app.cleanup_dialog.open);

    // Unfinished transfers would be cancelled.
    ui.app.disconnect_tab_by_id(tab_id);
    ui.wait_until_seen();
    assert!(ui.app.is_ending());
    press(&mut ui, Key::Enter);
    let ended = |cmd| matches!(cmd, UiCommand::Disconnect { .. }).then_some(());
    assert!(sent(&mut commands, ended).is_some() && !ui.app.is_ending());
}

#[test]
fn enter_synchronizes_only_what_was_seen() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    let executed = |cmd| matches!(cmd, UiCommand::SyncExecute { .. }).then_some(());
    let compared = |cmd| matches!(cmd, UiCommand::SyncPreview { .. }).then_some(());
    ui.app.open_sync_dialog();
    let checklist = ui.app.sync_dialog.checklist.take().expect("the one of the demo");
    ui.wait_until_seen();
    press(&mut ui, Key::Enter);
    assert!(sent(&mut commands, compared).is_some(), "there is nothing to do yet");

    ui.app.sync_dialog = crate::dialogs::SyncDialogState::default();
    ui.settle();
    ui.app.open_sync_dialog();
    ui.app.sync_dialog.checklist = None;
    ui.wait_until_seen();
    ui.app.sync_dialog.checklist = Some(checklist);
    ui.step(Vec::new());
    press(&mut ui, Key::Enter);
    assert!(sent(&mut commands, executed).is_none(), "the list has just come up");
}

#[test]
fn escape_closes_the_document_after_a_question() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.open_document("text", false);
    press(&mut ui, Key::Escape);
    press(&mut ui, Key::Escape);
    assert!(ui.app.multi_editor.docs.is_empty() && !ui.app.multi_editor.open);

    ui.open_document("text", false);
    ui.app.multi_editor.docs[0].content = "changed".into();
    ui.app.multi_editor.docs[0].dirty = true;
    ui.settle();
    press(&mut ui, Key::Escape);
    let is_asked = |ui: &Headless| ui.app.multi_editor.docs[0].confirm_discard;
    assert!(is_asked(&ui));
    // The second one goes on with the text.
    press(&mut ui, Key::Escape);
    assert!(!is_asked(&ui) && ui.app.multi_editor.open);
    type_text(&mut ui, "z");
    assert!(ui.document().content.contains('z'), "the cursor is back");
}

#[test]
fn key_that_closes_a_message_is_not_for_the_text_behind_it() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    let run = |cmd| matches!(cmd, UiCommand::RunCommands { .. }).then_some(());
    ui.app.active_pane = ActivePane::Remote;
    ui.app.prefs.show_command_line = true;
    ui.app.focus_command_line = true;
    ui.settle();
    type_text(&mut ui, "ls");
    assert_eq!(ui.app.command_line, "ls");
    ui.app.error_messages.push("first".into());
    ui.wait(1.2);
    // Held down for a while.
    for _ in 0..50 {
        key_down(&mut ui, Key::Enter);
    }
    assert!(ui.app.error_messages.is_empty());
    ui.step(vec![key_event(Key::Enter, false)]);
    // Another one comes up, and nobody has typed since.
    ui.app.error_messages.push("second".into());
    ui.wait(0.4);
    press(&mut ui, Key::Enter);
    assert!(ui.app.error_messages.is_empty());
    // Pressed twice.
    press(&mut ui, Key::Enter);
    assert!(sent(&mut commands, run).is_none() && ui.app.command_line == "ls");
    // The cursor is still there, and later the key is for the text again.
    ui.wait(0.6);
    press(&mut ui, Key::Enter);
    assert!(sent(&mut commands, run).is_some());
}

#[test]
fn enter_after_tab_is_the_same_however_fast_it_comes() {
    // How often Tab is pressed before, so also from the last button to the first one.
    let deletes = |tabs: usize, at_once: bool| {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        ui.app.active_pane = ActivePane::Remote;
        press(&mut ui, Key::F8);
        for _ in 0..tabs {
            press(&mut ui, Key::Tab);
        }
        if at_once {
            ui.step(vec![
                key_event(Key::Tab, true),
                key_event(Key::Tab, false),
                key_event(Key::Enter, true),
                key_event(Key::Enter, false),
            ]);
            ui.wait_until_seen();
        } else {
            press(&mut ui, Key::Tab);
            press(&mut ui, Key::Enter);
        }
        (ui.app.delete_confirm.open, sent(&mut commands, deleted).is_some())
    };
    let slow: Vec<_> = (0..6).map(|tabs| deletes(tabs, false)).collect();
    let fast: Vec<_> = (0..6).map(|tabs| deletes(tabs, true)).collect();
    assert_eq!(slow, fast);
    // Both buttons were among them.
    assert!(slow.contains(&(false, true)) && slow.contains(&(false, false)), "{slow:?}");
}

#[test]
fn tab_that_is_held_down_does_not_delay_other_keys() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    press(&mut ui, Key::F8);
    // As with few frames per second.
    for _ in 0..20 {
        ui.step(vec![key_event(Key::Tab, true), key_event(Key::Tab, true)]);
    }
    ui.press(Modifiers::NONE, Key::Escape);
    for _ in 0..6 {
        ui.step(Vec::new());
    }
    assert!(!ui.app.delete_confirm.open);
}

#[test]
fn arrow_keys_do_not_get_to_the_texts_behind_a_dialog() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    ui.app.prefs.show_command_line = true;
    ui.app.prefs.show_queue_panel = false;
    ui.settle();
    press(&mut ui, Key::F8);
    let dialog = Some(egui::Id::new("winscp_delete_confirm_dialog_v2"));
    for key in [Key::ArrowDown, Key::ArrowUp, Key::ArrowLeft, Key::ArrowRight] {
        press(&mut ui, Key::Tab);
        for count in 0..4 {
            press(&mut ui, key);
            assert_eq!(focused_window(&ui), dialog, "{key:?} {count}");
        }
    }
}

#[test]
fn advanced_settings_cannot_get_lost_behind_the_login_dialog() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.app.login_form.open = true;
    ui.app.login_form.advanced_open = true;
    ui.settle();
    let login = egui::Id::new("winscp_login_dialog_v2");
    let area = ui.ctx.memory(|memory| memory.area_rect(login)).unwrap();
    ui.click(area.left_bottom() + vec2(12.0, -12.0));
    ui.wait_until_seen();
    press(&mut ui, Key::Escape);
    assert!(!ui.app.login_form.advanced_open && ui.app.login_form.open);

    // The form is filled with something else meanwhile.
    ui.app.login_form.advanced_open = true;
    ui.settle();
    let config = SessionConfig {
        host: "other".into(),
        initial_remote_dir: Some("/other".into()),
        ..SessionConfig::default()
    };
    ui.app.login_form.load_from_session_config(&config);
    ui.wait_until_seen();
    press(&mut ui, Key::Escape);
    assert_eq!(ui.app.login_form.initial_remote_dir, "/other");
}

#[test]
fn enter_does_not_give_up_documents() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.open_document("text", false);
    ui.app.multi_editor.docs[0].content = "changed".into();
    ui.app.multi_editor.docs[0].dirty = true;
    assert!(ui.app.asks_before_closing());
    ui.wait_until_seen();
    assert!(ui.app.is_ending());
    press(&mut ui, Key::Enter);
    press(&mut ui, Key::Enter);
    assert!(ui.app.is_ending() && !ui.app.quit_confirmed);
    press(&mut ui, Key::Escape);
    assert!(!ui.app.is_ending() && ui.document().content == "changed");
}

#[test]
fn enter_goes_to_the_selected_result() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.find_dialog.open = true;
    ui.app.find_dialog.results = ui.app.tabs[0].remote_entries.clone();
    ui.app.find_dialog.selected_idx = Some(1);
    ui.settle();
    press(&mut ui, Key::Enter);
    let found = |cmd| matches!(cmd, UiCommand::FindFiles { .. }).then_some(());
    assert!(sent(&mut commands, found).is_none());
    assert!(!ui.app.find_dialog.open && !ui.app.find_dialog.results.is_empty());
}

#[test]
fn two_dialogs_with_the_transfer_settings_take_back_their_own_changes() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let before = ui.app.transfer_options.preserve_permissions;
    ui.app.transfer_opts_dialog.open_for(&ui.app.transfer_options, false);
    ui.settle();
    ui.app.transfer_options.preserve_permissions = !before;
    ui.app.prefs_dialog.open = true;
    ui.settle();
    press(&mut ui, Key::Escape);
    assert!(!ui.app.prefs_dialog.open && ui.app.transfer_opts_dialog.open);
    assert_eq!(ui.app.transfer_options.preserve_permissions, !before);
    ui.wait_until_seen();
    press(&mut ui, Key::Escape);
    assert_eq!(ui.app.transfer_options.preserve_permissions, before);
}

/// Clicks into the filter of a panel that no dialog covers.
fn click_filter(ui: &mut Headless) {
    let hint = UiText::for_lang(Lang::En).filter_hint;
    let place = ui.places_of(hint).into_iter().find(|pos| {
        ui.ctx.layer_id_at(*pos).is_some_and(|layer| layer.order == egui::Order::Background)
    });
    ui.click(place.expect("a filter beside the dialog"));
    ui.settle();
}

fn filters(ui: &Headless) -> String {
    let tab = &ui.app.tabs[0];
    format!("{}{}", tab.local_filter, tab.remote_filter)
}

#[test]
fn click_into_a_text_behind_a_dialog_takes_the_cursor_there() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    // From a text of the dialog.
    press(&mut ui, Key::F5);
    let target = ui.app.copy_confirm.target.clone();
    ui.wait(0.6);
    click_filter(&mut ui);
    type_text(&mut ui, "e");
    assert_eq!((filters(&ui).as_str(), &ui.app.copy_confirm.target), ("e", &target));
    press(&mut ui, Key::Enter);
    assert!(sent(&mut commands, transferred).is_none() && ui.app.copy_confirm.open);
    press(&mut ui, Key::Escape);
    assert!(!ui.app.copy_confirm.open);

    // From each of its buttons.
    for tabs in 1..4 {
        ui.app.tabs[0].local_filter.clear();
        ui.app.tabs[0].remote_filter.clear();
        ui.app.active_pane = ActivePane::Remote;
        press(&mut ui, Key::F8);
        assert!(ui.app.delete_confirm.open);
        ui.wait(0.6);
        for _ in 0..tabs {
            press(&mut ui, Key::Tab);
        }
        click_filter(&mut ui);
        ui.step(vec![key_event(Key::Space, true), Event::Text(" ".into())]);
        ui.step(vec![key_event(Key::Space, false)]);
        press(&mut ui, Key::Enter);
        assert_eq!(filters(&ui), " ", "{tabs}");
        assert!(ui.app.delete_confirm.open && sent(&mut commands, deleted).is_none(), "{tabs}");
        press(&mut ui, Key::Escape);
        press(&mut ui, Key::Escape);
        assert!(!ui.app.delete_confirm.open);
    }
}

#[test]
fn new_lines_are_typed_as_well() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.open_document("text", false);
    // Escape brings the cursor into the text.
    ui.app.multi_editor.docs[0].content = "changed".into();
    ui.app.multi_editor.docs[0].dirty = true;
    ui.settle();
    press(&mut ui, Key::Escape);
    press(&mut ui, Key::Escape);
    ui.app.error_messages.push("first".into());
    ui.wait(1.2);
    press(&mut ui, Key::Enter);
    assert!(ui.app.error_messages.is_empty());
    ui.wait(0.6);
    let lines = |ui: &Headless| ui.document().content.matches('\n').count();
    press(&mut ui, Key::Enter);
    assert_eq!(lines(&ui), 1);
    ui.app.error_messages.push("second".into());
    ui.wait(0.4);
    press(&mut ui, Key::Enter);
    assert_eq!((lines(&ui), ui.app.error_messages.len()), (2, 1), "nobody has read it");
}

#[test]
fn question_takes_keys_while_transfers_go_on() {
    let mut ui = Headless::new();
    let (events, _commands) = ui.detach_backend();
    let tab_id = ui.app.tabs[0].id;
    let mut items: Vec<_> = (0..60).map(|_| demo_queue_items().remove(0)).collect();
    for item in &mut items {
        item.id = Uuid::new_v4();
    }
    ui.app.tabs[0].queue_items = items.clone();
    ui.app.disconnect_tab_by_id(tab_id);
    // One after another is done.
    for _ in 0..40 {
        items.pop();
        let items = items.clone();
        let _ = events.send(AppEvent::QueueUpdated { tab_id, items });
        ui.step(Vec::new());
    }
    assert!(ui.app.is_ending());
    ui.press(Modifiers::NONE, Key::Escape);
    assert!(!ui.app.is_ending() && ui.app.tabs[0].connected);
}

#[test]
fn cancel_in_the_preferences_keeps_what_was_decided_elsewhere() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let before = ui.app.transfer_options.preserve_permissions;
    for (key, expected) in [(Key::Escape, before), (Key::Enter, !before)] {
        ui.app.prefs_dialog.open = true;
        ui.settle();
        ui.app.transfer_opts_dialog.open_for(&ui.app.transfer_options, false);
        ui.settle();
        ui.app.transfer_options.preserve_permissions = !before;
        press(&mut ui, key);
        assert!(!ui.app.transfer_opts_dialog.open && ui.app.prefs_dialog.open);
        ui.wait_until_seen();
        press(&mut ui, Key::Escape);
        assert!(!ui.app.prefs_dialog.open);
        assert_eq!(ui.app.transfer_options.preserve_permissions, expected, "{key:?}");
    }
}

#[test]
fn arrow_keys_go_from_button_to_button() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let _answer = ask_to_overwrite(&mut ui);
    ui.wait_until_seen();
    let focus = |ui: &Headless| {
        let focused = ui.ctx.memory(|memory| memory.focused()).unwrap();
        ui.ctx.read_response(focused).unwrap().rect
    };
    // To the first button below the title.
    press(&mut ui, Key::Tab);
    let title = focus(&ui);
    while focus(&ui).top() < title.bottom() + 10.0 {
        press(&mut ui, Key::Tab);
    }
    let first = focus(&ui);
    let mut row = vec![first];
    loop {
        press(&mut ui, Key::ArrowRight);
        let next = focus(&ui);
        if next == *row.last().unwrap() {
            break;
        }
        assert!(next.left() >= row.last().unwrap().right(), "{next:?} {row:?}");
        row.push(next);
    }
    assert!(row.len() >= 3, "{row:?}");
    for before in row.iter().rev().skip(1) {
        press(&mut ui, Key::ArrowLeft);
        assert_eq!(focus(&ui), *before);
    }
    press(&mut ui, Key::ArrowDown);
    assert!(focus(&ui).top() >= first.bottom());
}

/// Whether the question of F8 is still open, and whether something was deleted.
fn outcome_of_enter(tabs: usize, then: impl Fn(&mut Headless)) -> (bool, bool) {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    press(&mut ui, Key::F8);
    for _ in 0..tabs {
        press(&mut ui, Key::Tab);
    }
    then(&mut ui);
    ui.wait_until_seen();
    (ui.app.delete_confirm.open, sent(&mut commands, deleted).is_some())
}

#[test]
fn chosen_button_stays_chosen() {
    let mut cancelled = false;
    for tabs in 1..5 {
        let at_once = outcome_of_enter(tabs, |ui| press(ui, Key::Enter));
        let after_message = outcome_of_enter(tabs, |ui| {
            ui.app.error_messages.push("something else has failed".into());
            ui.wait_until_seen();
            press(ui, Key::Enter);
            assert!(ui.app.error_messages.is_empty() && ui.app.delete_confirm.open);
            ui.wait_until_seen();
            press(ui, Key::Enter);
        });
        assert_eq!(after_message, at_once, "{tabs}");
        // This one takes the focus itself.
        let after_password = outcome_of_enter(tabs, |ui| {
            let mut answer = ask_to_log_in(ui, 1);
            ui.wait_until_seen();
            type_text(ui, "secret");
            press(ui, Key::Enter);
            assert!(answer.try_recv().unwrap().is_some() && ui.app.delete_confirm.open);
            ui.wait_until_seen();
            press(ui, Key::Enter);
        });
        assert_eq!(after_password, at_once, "{tabs}");
        cancelled |= at_once == (false, false);

        for key in [Key::ArrowLeft, Key::ArrowRight] {
            let slowly = outcome_of_enter(tabs, |ui| {
                press(ui, key);
                press(ui, Key::Enter);
            });
            let fast = outcome_of_enter(tabs, |ui| {
                ui.step(vec![key_event(key, true), key_event(Key::Enter, true)]);
            });
            assert_eq!(fast, slowly, "{tabs} {key:?}");
        }
    }
    assert!(cancelled);
}

#[test]
fn dialog_that_was_left_stays_left_after_a_message() {
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.active_pane = ActivePane::Remote;
    press(&mut ui, Key::F8);
    ui.wait(0.6);
    ui.click(PANEL);
    ui.app.error_messages.push("something else has failed".into());
    ui.wait_until_seen();
    press(&mut ui, Key::Enter);
    assert!(ui.app.error_messages.is_empty(), "this one has just come up");
    ui.wait_until_seen();
    press(&mut ui, Key::Enter);
    assert!(ui.app.delete_confirm.open && sent(&mut commands, deleted).is_none());
}

#[test]
fn preferences_and_transfer_settings_can_both_be_cancelled() {
    for prefs_first in [true, false] {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        let before = ui.app.transfer_options.preserve_permissions;
        if prefs_first {
            // What is changed in the Preferences is taken back with them.
            ui.app.prefs_dialog.open = true;
            ui.settle();
            ui.app.transfer_options.preserve_permissions = !before;
            ui.app.transfer_opts_dialog.open_for(&ui.app.transfer_options, false);
        } else {
            ui.app.transfer_opts_dialog.open_for(&ui.app.transfer_options, false);
            ui.settle();
            ui.app.transfer_options.preserve_permissions = !before;
            ui.app.prefs_dialog.open = true;
            ui.settle();
            // The other one is used first.
            let window = egui::Id::new("winscp_transfer_options_dialog_v2");
            ui.ctx.move_to_top(egui::LayerId::new(egui::Order::Middle, window));
        }
        ui.wait_until_seen();
        press(&mut ui, Key::Escape);
        assert!(!ui.app.transfer_opts_dialog.open && ui.app.prefs_dialog.open, "{prefs_first}");
        ui.wait_until_seen();
        press(&mut ui, Key::Escape);
        assert!(!ui.app.prefs_dialog.open);
        assert_eq!(ui.app.transfer_options.preserve_permissions, before, "{prefs_first}");
        let stored = ui.app.prefs.transfer_options.clone();
        let stored = stored.map(|value| value["preserve_permissions"].as_bool());
        assert!(stored.flatten().is_none_or(|stored| stored == before), "{prefs_first}");
    }
}

#[test]
fn key_pressed_twice_on_a_button_is_not_for_the_text_behind_it() {
    for (is_held, key) in [(false, Key::Enter), (true, Key::Enter), (false, Key::Escape)] {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        press(&mut ui, Key::F5);
        ui.app.error_messages.push("something else has failed".into());
        ui.wait(1.2);
        // To the button that closes the message, and not to the title.
        press(&mut ui, Key::Tab);
        press(&mut ui, Key::Tab);
        if is_held {
            for _ in 0..60 {
                key_down(&mut ui, key);
            }
            ui.step(vec![key_event(key, false)]);
        } else {
            press(&mut ui, key);
            press(&mut ui, key);
        }
        assert!(ui.app.error_messages.is_empty(), "{is_held} {key:?}");
        assert!(ui.app.copy_confirm.open, "{is_held} {key:?}");
        assert!(sent(&mut commands, transferred).is_none(), "{is_held} {key:?}");
        // The cursor is back in the target.
        ui.wait_until_seen();
        type_text(&mut ui, "z");
        assert!(ui.app.copy_confirm.target.contains('z'));
        press(&mut ui, Key::Enter);
        assert!(sent(&mut commands, transferred).is_some());
    }
}

const LOGIN: &str = "winscp_login_dialog_v2";
const LEAVE_SITE: &str = "winscp_leave_site_dialog_v1";
const COMMANDS: &str = "winscp_custom_commands_dialog_v1";
const CONFIRM_COMMANDS: &str = "winscp_confirm_commands_v1";
const PROPERTIES: &str = "winscp_properties_dialog_v2";

/// Where a text is shown in this window, from top to bottom.
fn places_in(ui: &Headless, window: &str, text: &str) -> Vec<egui::Pos2> {
    let window = egui::Id::new(window);
    let is_there =
        |pos: &egui::Pos2| ui.ctx.layer_id_at(*pos).is_some_and(|layer| layer.id == window);
    let mut places: Vec<_> = ui.places_of(text).into_iter().filter(is_there).collect();
    places.sort_by(|a, b| a.y.total_cmp(&b.y));
    places
}

/// Clicks a row of a list. The fields below it can have the same text.
fn click_row(ui: &mut Headless, window: &str, text: &str) {
    // Not the second click of a double click.
    ui.wait(0.6);
    let place = places_in(ui, window, text).first().copied();
    ui.click(place.unwrap_or_else(|| panic!("'{text}' is not shown")));
    ui.settle();
}

/// Clicks a button at the bottom of a window. The title can have the same text.
fn click_at_bottom(ui: &mut Headless, window: &str, text: &str) {
    ui.wait(0.6);
    let place = places_in(ui, window, text).last().copied();
    ui.click(place.unwrap_or_else(|| panic!("'{text}' is not shown")));
    ui.settle();
}

/// The Login dialog with two stored sites. The host of the first one was changed in the form.
fn edit_first_site(ui: &mut Headless, master: Option<&str>) -> [SiteEntry; 2] {
    let path = ui.dir.path().join(Uuid::new_v4().to_string()).join("sites.json");
    let mut store = SiteStore::load(&path).unwrap();
    let mut vault = Vault::new_machine_default();
    let sites = ["First site", "Second site"].map(|name| {
        let config = SessionConfig {
            name: name.into(),
            host: format!("host of {name}"),
            username: "me".into(),
            auth: AuthMethod::Password("pw".into()),
            ..Default::default()
        };
        let site = SiteEntry::from_config(&config, "", &vault).unwrap();
        store.upsert(site.clone()).unwrap();
        site
    });
    store.save().unwrap();
    if let Some(master) = master {
        store.change_master_password(&mut vault, "", master).unwrap();
    }
    ui.app.site_store = SiteStore::load(&path).unwrap();
    ui.app.vault = ui.app.site_store.initial_vault();
    ui.app.login_form = LoginFormState::new_open();
    let first = ui.app.site_store.list()[0].clone();
    ui.app.login_form.load_site(&first, &ui.app.vault);
    ui.app.login_form.editing_saved_site = true;
    ui.app.login_form.host = "typed".into();
    ui.settle();
    sites
}

/// Host of the site in the file.
fn host_in_file(ui: &Headless, id: Uuid) -> String {
    let store = SiteStore::load(ui.app.site_store.path()).unwrap();
    store.list().iter().find(|site| site.id == id).unwrap().host.clone()
}

#[test]
fn leaving_an_edited_site_asks() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    let connected = |cmd| matches!(cmd, UiCommand::Connect { .. }).then_some(());
    type Leave = fn(&mut Headless);
    // How the user goes away, and which host is shown then.
    let ways: [(Leave, Option<&str>); 5] = [
        (|ui| click_row(ui, LOGIN, "Second site"), Some("host of Second site")),
        (
            |ui| {
                click_row(ui, LOGIN, "Second site");
                // The second click of a double click, which also brings that window to the front.
                let place = places_in(ui, LOGIN, "Second site")[0];
                ui.click(place);
                ui.settle();
            },
            Some("host of Second site"),
        ),
        (
            |ui| click_row(ui, LOGIN, UiText::for_lang(Lang::En).login_new_site),
            Some(""),
        ),
        (
            |ui| {
                let txt = UiText::for_lang(Lang::En);
                ui.app.login_form.tree_prompt = crate::dialogs::LoginTreePrompt::PasteSessionUrl;
                ui.app.login_form.tree_prompt_input = "sftp://me@pasted/".into();
                ui.settle();
                click_row(ui, LOGIN, txt.btn_ok);
            },
            Some("pasted"),
        ),
        (
            |ui| click_at_bottom(ui, LOGIN, UiText::for_lang(Lang::En).btn_close),
            None,
        ),
    ];
    for (index, (leave, host)) in ways.into_iter().enumerate() {
        for answer in [txt.btn_cancel, txt.btn_dont_save, txt.btn_save] {
            let what = format!("{index} {answer}");
            let [first, _] = edit_first_site(&mut ui, None);
            leave(&mut ui);
            assert!(ui.shows(txt.site_leave_ask), "{what}");
            let form = &ui.app.login_form;
            assert!(form.open && form.editing_saved_site && form.host == "typed", "{what}");
            assert_eq!(host_in_file(&ui, first.id), first.host, "{what}");

            click_at_bottom(&mut ui, LEAVE_SITE, answer);
            assert!(!ui.shows(txt.site_leave_ask), "{what}");
            let expected = if answer == txt.btn_save { "typed" } else { first.host.as_str() };
            assert_eq!(host_in_file(&ui, first.id), expected, "{what}");
            let form = &ui.app.login_form;
            if answer == txt.btn_cancel {
                assert!(form.open && form.editing_saved_site && form.host == "typed", "{what}");
                continue;
            }
            assert!(!form.editing_saved_site, "{what}");
            assert_eq!(form.open, host.is_some(), "{what}");
            assert!(host.is_none_or(|host| form.host == host), "{what}: {}", form.host);
            assert!(sent(&mut commands, connected).is_none(), "{what}");
        }
    }
}

#[test]
fn enter_saves_the_site_that_is_left_and_escape_stays_there() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let [first, second] = edit_first_site(&mut ui, None);
    click_row(&mut ui, LOGIN, "Second site");
    press(&mut ui, Key::Escape);
    let form = &ui.app.login_form;
    assert!(!ui.shows(txt.site_leave_ask) && form.editing_saved_site && form.host == "typed");

    click_row(&mut ui, LOGIN, "Second site");
    press(&mut ui, Key::Enter);
    assert_eq!(host_in_file(&ui, first.id), "typed");
    assert_eq!(ui.app.login_form.selected_site_id, Some(second.id));
    assert!(!ui.shows(txt.site_leave_ask) && ui.app.login_form.open);
}

#[test]
fn site_without_changes_is_left_without_a_question() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    let [first, second] = edit_first_site(&mut ui, None);
    // A click on the site that is edited does not take the changes back.
    click_row(&mut ui, LOGIN, "First site");
    let form = &ui.app.login_form;
    assert!(!ui.shows(txt.site_leave_ask) && form.editing_saved_site && form.host == "typed");

    ui.app.login_form.host = first.host.clone();
    click_row(&mut ui, LOGIN, "Second site");
    assert!(!ui.shows(txt.site_leave_ask) && !ui.app.login_form.editing_saved_site);
    assert_eq!(ui.app.login_form.selected_site_id, Some(second.id));

    // What was typed for a new site is not stored, either.
    click_row(&mut ui, LOGIN, txt.login_new_site);
    assert!(ui.app.login_form.selected_site_id.is_none() && !ui.shows(txt.site_leave_ask));
    ui.app.login_form.host = "typed".into();
    click_row(&mut ui, LOGIN, "Second site");
    assert!(ui.shows(txt.site_leave_ask) && ui.app.login_form.host == "typed");
    press(&mut ui, Key::Escape);
    // It stays in the form when the dialog is closed.
    click_at_bottom(&mut ui, LOGIN, txt.btn_close);
    assert!(!ui.app.login_form.open && ui.app.login_form.host == "typed");
    ui.app.login_form.open = true;
    click_row(&mut ui, LOGIN, "Second site");
    click_at_bottom(&mut ui, LEAVE_SITE, txt.btn_dont_save);

    ui.wait(0.6);
    let place = places_in(&ui, LOGIN, "Second site")[0];
    ui.click(place);
    ui.click(place);
    ui.settle();
    let host = |cmd| match cmd {
        UiCommand::Connect { config, .. } => Some(config.host),
        _ => None,
    };
    assert_eq!(sent(&mut commands, host), Some(second.host));
}

/// Host of the session that is opened.
fn connected_host(cmd: UiCommand) -> Option<String> {
    match cmd {
        UiCommand::Connect { config, .. } => Some(config.host),
        _ => None,
    }
}

#[test]
fn site_is_not_used_for_a_login_while_it_is_edited() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    let [first, _] = edit_first_site(&mut ui, None);
    click_at_bottom(&mut ui, LOGIN, txt.login_btn_login);
    assert!(sent(&mut commands, connected_host).is_none());
    let form = &ui.app.login_form;
    assert!(form.open && form.editing_saved_site && form.host == "typed");

    click_at_bottom(&mut ui, LOGIN, txt.btn_save);
    assert_eq!(host_in_file(&ui, first.id), "typed");
    click_at_bottom(&mut ui, LOGIN, txt.login_btn_login);
    assert_eq!(sent(&mut commands, connected_host).as_deref(), Some("typed"));
    assert!(!ui.app.login_form.open);
}

#[test]
fn opening_a_folder_or_a_workspace_asks_about_the_edited_site() {
    let txt = UiText::for_lang(Lang::En);
    for is_workspace in [false, true] {
        for answer in [txt.btn_cancel, txt.btn_dont_save, txt.btn_save] {
            let what = format!("{is_workspace} {answer}");
            let mut ui = Headless::new();
            let (_events, mut commands) = ui.detach_backend();
            let [first, second] = edit_first_site(&mut ui, None);
            if is_workspace {
                ui.app.site_store.upsert_workspace(WorkspaceEntry {
                    id: Uuid::new_v4(),
                    name: "Work".into(),
                    folder: String::new(),
                    tabs: vec![WorkspaceTabEntry {
                        needs_route: false,
                        site_id: Some(second.id),
                        site_name: second.name.clone(),
                        session_url: None,
                        local_dir: None,
                        remote_dir: None,
                    }],
                    created_at: Utc::now(),
                });
                ui.app.site_store.save().unwrap();
                ui.settle();
                if !ui.shows("Work") {
                    click_row(&mut ui, LOGIN, &format!("{} (1)", txt.site_workspaces));
                }
                ui.wait(0.6);
                let place = places_in(&ui, LOGIN, "Work")[0];
                ui.click(place);
                ui.click(place);
            } else {
                assert!(ui.app.site_store.move_site_to_folder(second.id, "Prod".into()));
                ui.app.site_store.save().unwrap();
                ui.settle();
                let pos = places_in(&ui, LOGIN, "Prod")[0];
                for pressed in [true, false] {
                    ui.step(vec![
                        Event::PointerMoved(pos),
                        Event::PointerButton {
                            pos,
                            button: egui::PointerButton::Secondary,
                            pressed,
                            modifiers: Modifiers::NONE,
                        },
                    ]);
                }
                ui.click_text(&format!("{} (1)", txt.site_ctx_login_all));
            }
            ui.settle();
            assert!(ui.shows(txt.site_leave_ask), "{what}");
            assert!(sent(&mut commands, connected_host).is_none(), "{what}");
            let form = &ui.app.login_form;
            assert!(form.open && form.editing_saved_site && form.host == "typed", "{what}");

            click_at_bottom(&mut ui, LEAVE_SITE, answer);
            assert!(!ui.shows(txt.site_leave_ask), "{what}");
            let stays = answer == txt.btn_cancel;
            let opened = sent(&mut commands, connected_host);
            assert_eq!(opened, (!stays).then_some(second.host), "{what}");
            let form = &ui.app.login_form;
            assert_eq!((form.open, form.editing_saved_site), (stays, stays), "{what}");
            let expected = if answer == txt.btn_save { "typed" } else { first.host.as_str() };
            assert_eq!(host_in_file(&ui, first.id), expected, "{what}");
        }
    }
}

#[test]
fn new_site_without_a_server_is_not_saved_when_it_is_left() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let [_, second] = edit_first_site(&mut ui, None);
    ui.app.login_form = LoginFormState::new_open();
    ui.app.login_form.username = "me".into();
    ui.settle();
    click_row(&mut ui, LOGIN, "Second site");
    assert!(ui.shows(txt.site_leave_ask));
    press(&mut ui, Key::Enter);
    assert_eq!(ui.app.site_store.list().len(), 2);
    click_at_bottom(&mut ui, LEAVE_SITE, txt.btn_save);
    assert_eq!(ui.app.site_store.list().len(), 2);
    // What was typed does not vanish, either.
    assert!(ui.shows(txt.site_leave_ask) && ui.app.login_form.username == "me");

    ui.app.login_form.host = "typed".into();
    ui.settle();
    press(&mut ui, Key::Enter);
    assert!(!ui.shows(txt.site_leave_ask));
    assert_eq!(ui.app.login_form.selected_site_id, Some(second.id));
    let sites = ui.app.site_store.list();
    assert!(sites.len() == 3 && sites.iter().any(|site| site.host == "typed"));
}

#[test]
fn changes_of_a_site_wait_for_the_master_password() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let [first, _] = edit_first_site(&mut ui, Some("master"));
    ui.app.login_form.password = "typed too".into();
    click_row(&mut ui, LOGIN, "Second site");
    click_at_bottom(&mut ui, LEAVE_SITE, txt.btn_save);
    assert!(ui.shows(txt.vault_ask_locked) && !ui.shows(txt.site_leave_ask));
    ui.wait_until_seen();
    press(&mut ui, Key::Escape);
    let form = &ui.app.login_form;
    assert!(form.editing_saved_site && form.selected_site_id == Some(first.id));
    assert_eq!((form.host.as_str(), form.password.as_str()), ("typed", "typed too"));
    assert_eq!(host_in_file(&ui, first.id), first.host);
}

#[test]
fn reset_and_delete_of_commands_ask_first() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let own = rscp_core::CustomCommand {
        id: Uuid::new_v4(),
        name: "My own".into(),
        command: "echo own".into(),
        shortcut: String::new(),
        remote: true,
        apply_to_dirs: false,
        show_results: true,
    };
    ui.app.custom_cmd_store.upsert(own.clone());
    // To the top, where it can be seen.
    while ui.app.custom_cmd_store.move_up(own.id) {}
    ui.app.save_custom_commands();
    let before = ui.app.custom_cmd_store.list().to_vec();
    let is_unchanged = |ui: &Headless| {
        let file = CustomCommandStore::load(ui.app.custom_cmd_store.path()).unwrap();
        ui.app.custom_cmd_store.list() == before && file.list() == before
    };
    ui.app.custom_cmds_dialog.open = true;
    click_at_bottom(&mut ui, COMMANDS, txt.cc_reset);
    assert!(ui.shows(txt.cc_ask_reset) && is_unchanged(&ui));
    ui.wait_until_seen();
    press(&mut ui, Key::Enter);
    assert!(ui.shows(txt.cc_ask_reset) && is_unchanged(&ui), "Enter does not decide this");
    press(&mut ui, Key::Escape);
    assert!(!ui.shows(txt.cc_ask_reset) && is_unchanged(&ui));
    assert!(ui.app.custom_cmds_dialog.open);

    for key in [Key::Escape, Key::Enter] {
        click_row(&mut ui, COMMANDS, "My own");
        click_at_bottom(&mut ui, COMMANDS, txt.btn_delete);
        assert!(ui.shows(txt.cc_ask_delete) && is_unchanged(&ui));
        ui.wait_until_seen();
        press(&mut ui, key);
        assert!(!ui.shows(txt.cc_ask_delete) && ui.app.custom_cmds_dialog.open);
        assert_eq!(is_unchanged(&ui), key == Key::Escape);
    }
    let left: Vec<_> = before.iter().filter(|cmd| cmd.id != own.id).cloned().collect();
    assert_eq!(ui.app.custom_cmd_store.list(), left);

    ui.app.custom_cmd_store.upsert(own.clone());
    click_at_bottom(&mut ui, COMMANDS, txt.cc_reset);
    click_at_bottom(&mut ui, CONFIRM_COMMANDS, txt.cc_reset);
    assert!(!ui.shows(txt.cc_ask_reset));
    let commands = ui.app.custom_cmd_store.list();
    assert!(!commands.is_empty() && commands.iter().all(|cmd| cmd.name != own.name));
}

#[test]
fn changes_of_a_command_are_not_lost_with_a_click() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.app.custom_cmds_dialog.open = true;
    let [first, second] = &ui.app.custom_cmd_store.list().to_vec()[..2] else {
        unreachable!();
    };
    let stored = |ui: &Headless| {
        let commands = ui.app.custom_cmd_store.list();
        commands.iter().find(|cmd| cmd.id == first.id).unwrap().command.clone()
    };
    let shown = |ui: &Headless| {
        let dialog = &ui.app.custom_cmds_dialog;
        (dialog.edit_name.clone(), dialog.edit_command.clone())
    };
    click_row(&mut ui, COMMANDS, &first.name);
    assert_eq!(shown(&ui), (first.name.clone(), first.command.clone()));
    click_row(&mut ui, COMMANDS, &second.name);
    assert!(!ui.shows(txt.cc_ask_leave), "nothing was typed");
    assert_eq!(shown(&ui).0, second.name);

    click_row(&mut ui, COMMANDS, &first.name);
    ui.app.custom_cmds_dialog.edit_command = "echo typed".into();
    click_row(&mut ui, COMMANDS, &first.name);
    assert!(!ui.shows(txt.cc_ask_leave) && shown(&ui).1 == "echo typed");
    for answer in [txt.btn_cancel, txt.btn_dont_save, txt.btn_save] {
        click_row(&mut ui, COMMANDS, &second.name);
        assert!(ui.shows(txt.cc_ask_leave) && shown(&ui).1 == "echo typed", "{answer}");
        assert_eq!(stored(&ui), first.command, "{answer}");
        click_at_bottom(&mut ui, CONFIRM_COMMANDS, answer);
        assert!(!ui.shows(txt.cc_ask_leave), "{answer}");
        let is_left = answer != txt.btn_cancel;
        assert_eq!(shown(&ui).0 == second.name, is_left, "{answer}");
        let is_saved = answer == txt.btn_save;
        let expected = if is_saved { "echo typed" } else { first.command.as_str() };
        assert_eq!(stored(&ui), expected, "{answer}");
        if is_left && !is_saved {
            click_row(&mut ui, COMMANDS, &first.name);
            ui.app.custom_cmds_dialog.edit_command = "echo typed".into();
        }
    }

    // One that has no command yet cannot be saved, but it does not vanish.
    click_at_bottom(&mut ui, COMMANDS, txt.cc_new);
    ui.app.custom_cmds_dialog.edit_name = "Half".into();
    click_at_bottom(&mut ui, COMMANDS, txt.cc_new);
    assert!(ui.shows(txt.cc_ask_leave));
    ui.wait_until_seen();
    press(&mut ui, Key::Enter);
    assert!(ui.shows(txt.cc_ask_leave) && shown(&ui).0 == "Half");
    press(&mut ui, Key::Escape);
    assert!(!ui.shows(txt.cc_ask_leave) && shown(&ui).0 == "Half");
}

/// A command at the top of the list, and the dialog where it is chosen.
fn choose_command(ui: &mut Headless, remote: bool) -> Uuid {
    let id = Uuid::new_v4();
    ui.app.custom_cmd_store.upsert(rscp_core::CustomCommand {
        id,
        name: "My own".into(),
        command: "echo stored".into(),
        shortcut: String::new(),
        remote,
        apply_to_dirs: false,
        show_results: false,
    });
    while ui.app.custom_cmd_store.move_up(id) {}
    ui.app.custom_cmds_dialog.open = true;
    click_row(ui, COMMANDS, "My own");
    assert_eq!(ui.app.custom_cmds_dialog.edit_command, "echo stored");
    id
}

fn command_line(cmd: UiCommand) -> Option<String> {
    match cmd {
        UiCommand::RunCommands { commands, .. } => commands.into_iter().next(),
        _ => None,
    }
}

#[test]
fn changed_command_is_not_run_as_it_was() {
    let txt = UiText::for_lang(Lang::En);
    for is_double_click in [false, true] {
        // Whether the stored one or the typed one is run.
        for (answer, expected) in [
            (txt.btn_cancel, (false, false)),
            (txt.btn_dont_save, (true, false)),
            (txt.btn_save, (false, true)),
        ] {
            let what = format!("{is_double_click} {answer}");
            let mut ui = Headless::new();
            let (_events, mut commands) = ui.detach_backend();
            let id = choose_command(&mut ui, true);
            ui.app.custom_cmds_dialog.edit_command = "echo typed".into();
            if is_double_click {
                ui.wait(0.6);
                let place = places_in(&ui, COMMANDS, "My own")[0];
                ui.click(place);
                ui.click(place);
                ui.settle();
            } else {
                click_at_bottom(&mut ui, COMMANDS, txt.cc_run);
            }
            assert!(ui.shows(txt.cc_ask_leave), "{what}");
            assert!(sent(&mut commands, command_line).is_none(), "{what}");

            click_at_bottom(&mut ui, CONFIRM_COMMANDS, answer);
            assert!(!ui.shows(txt.cc_ask_leave), "{what}");
            let line = sent(&mut commands, command_line).unwrap_or_default();
            let is_run = (line.contains("echo stored"), line.contains("echo typed"));
            assert_eq!(is_run, expected, "{what}: {line}");
            let is_cancelled = answer == txt.btn_cancel;
            assert_eq!(ui.app.custom_cmds_dialog.open, is_cancelled, "{what}");
            let stored = ui.app.custom_cmd_store.list();
            let stored = &stored.iter().find(|cmd| cmd.id == id).unwrap().command;
            let expected = if answer == txt.btn_save { "echo typed" } else { "echo stored" };
            assert_eq!(stored, expected, "{what}");
        }
    }
}

#[test]
fn command_that_is_for_the_server_now_waits_for_a_connection() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    ui.app.tabs[0].connected = false;
    let id = choose_command(&mut ui, false);
    ui.app.custom_cmds_dialog.edit_remote = true;
    click_at_bottom(&mut ui, COMMANDS, txt.cc_run);
    click_at_bottom(&mut ui, CONFIRM_COMMANDS, txt.btn_save);
    assert!(!ui.shows(txt.cc_ask_leave) && ui.app.custom_cmds_dialog.open);
    assert!(sent(&mut commands, command_line).is_none());
    let stored = ui.app.custom_cmd_store.list();
    assert!(stored.iter().any(|cmd| cmd.id == id && cmd.remote));
}

/// The Properties of files on the server with these permissions.
fn show_permissions(ui: &mut Headless, modes: &[u32]) {
    let tab = &ui.app.tabs[0];
    let files = tab.remote_entries.iter().filter(|entry| entry.is_file());
    let mut files: Vec<RemoteEntry> = files.take(modes.len()).cloned().collect();
    for (file, mode) in files.iter_mut().zip(modes) {
        file.permissions = Some(FilePermissions::new(*mode));
    }
    ui.app.props_dialog.owner_tab_id = Some(tab.id);
    let files: Vec<&RemoteEntry> = files.iter().collect();
    assert_eq!(files.len(), modes.len());
    ui.app.props_dialog.open_for_entries(true, &files);
    ui.settle();
}

/// Permissions of the items, and what is done to them.
fn permissions_changed(cmd: UiCommand) -> Option<(Vec<Option<u32>>, u32, u32, bool)> {
    match cmd {
        UiCommand::ChmodRecursive {
            items,
            change,
            add_x_to_dirs,
            ..
        } => {
            let modes = items.into_iter().map(|(_, mode)| mode).collect();
            Some((modes, change.set, change.clear, add_x_to_dirs))
        }
        _ => None,
    }
}

#[test]
fn one_ticked_box_changes_only_that_bit() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    show_permissions(&mut ui, &[0o600, 0o644]);
    // The rows are for the owner, the group and the others.
    let group_reads = places_in(&ui, PROPERTIES, "R")[1];
    ui.click(group_reads);
    click_at_bottom(&mut ui, PROPERTIES, txt.props_apply_chmod);
    let modes = vec![Some(0o600), Some(0o644)];
    let expected = (modes, 0o640, 0o7133, false);
    assert_eq!(sent(&mut commands, permissions_changed), Some(expected));
}

#[test]
fn wrong_octal_value_cannot_be_applied() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let (_events, mut commands) = ui.detach_backend();
    show_permissions(&mut ui, &[0o644]);
    let field = places_in(&ui, PROPERTIES, txt.props_octal)[0] + vec2(50.0, 0.0);
    for (typed, applied) in [("08", None), ("99999", None), ("640", Some(0o640))] {
        ui.wait(0.6);
        ui.click(field);
        press(&mut ui, Key::End);
        for _ in 0..6 {
            press(&mut ui, Key::Backspace);
        }
        type_text(&mut ui, typed);
        ui.settle();
        assert_eq!(ui.app.props_dialog.octal_input, typed);
        assert_eq!(ui.shows(txt.props_octal_invalid), applied.is_none(), "{typed}");
        click_at_bottom(&mut ui, PROPERTIES, txt.props_apply_chmod);
        let sent = sent(&mut commands, permissions_changed);
        assert_eq!(sent.map(|(_, set, ..)| set), applied, "{typed}");
    }
}

#[test]
fn user_name_can_be_typed_with_defaults_that_have_none() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    // As the versions before have stored them.
    ui.app.site_store.set_default_site_template(Some(SessionConfig {
        auth: AuthMethod::Anonymous,
        ..Default::default()
    }));
    ui.app.login_form = LoginFormState::new_open();
    ui.app.login_form.reset_new_site_with_store(&ui.app.site_store);
    ui.settle();
    let label = places_in(&ui, LOGIN, txt.login_user_name)[0];
    ui.click(label + vec2(200.0, 0.0));
    type_text(&mut ui, "me");
    assert_eq!(ui.app.login_form.username, "me");
}

#[test]
fn another_protocol_keeps_a_port_of_the_user() {
    use Protocol::{Ftp, FtpsExplicit, FtpsImplicit, Scp, Sftp, WebDav};
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.app.login_form = LoginFormState::new_open();
    for (before, port, after, expected) in [
        (Sftp, "22", Ftp, "21"),
        (Sftp, "2222", Ftp, "2222"),
        (Sftp, "2222", Scp, "2222"),
        (FtpsImplicit, "990", FtpsExplicit, "21"),
        (FtpsImplicit, "21", WebDav, "21"),
        (Ftp, " ", Sftp, "22"),
    ] {
        ui.app.login_form.protocol = before;
        ui.app.login_form.port = port.into();
        ui.wait(0.6);
        let label = places_in(&ui, LOGIN, txt.login_file_protocol)[0];
        ui.click(label + vec2(150.0, 0.0));
        ui.settle();
        // The list lies above everything else, so its text is painted last.
        let item = *ui.places_of(after.display_name()).last().expect("the list is open");
        ui.click(item);
        ui.settle();
        let form = &ui.app.login_form;
        assert_eq!((form.protocol, form.port.as_str()), (after, expected), "{before:?} {port:?}");
    }
}

#[test]
fn fingerprint_of_a_server_is_asked_for_where_it_is_checked() {
    let txt = UiText::for_lang(Lang::En);
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.app.login_form = LoginFormState::new_open();
    ui.app.login_form.advanced_open = true;
    let (connection, tls) = (AdvancedCategory::Connection, AdvancedCategory::Tls);
    for (protocol, page, host_key, certificate) in [
        (Protocol::Sftp, connection, true, false),
        (Protocol::Sftp, tls, false, false),
        (Protocol::Ftp, tls, false, false),
        (Protocol::FtpsExplicit, connection, false, false),
        (Protocol::FtpsExplicit, tls, false, true),
        (Protocol::WebDavs, tls, false, true),
        (Protocol::S3, tls, false, true),
    ] {
        ui.app.login_form.protocol = protocol;
        ui.app.login_form.advanced_category = page;
        ui.settle();
        let shown = (ui.shows(txt.adv_expected_hostkey), ui.shows(txt.adv_expected_certificate));
        assert_eq!(shown, (host_key, certificate), "{protocol:?} {page:?}");
    }
    let label = ui.places_of(txt.adv_expected_certificate)[0];
    ui.click(label + vec2(0.0, 22.0));
    type_text(&mut ui, "ab:cd");
    assert_eq!(ui.app.login_form.build_config().expected_hostkey.as_deref(), Some("ab:cd"));
}

#[test]
fn quitting_asks_about_a_site_that_is_edited() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    ui.app.tabs[0].queue_items.clear();
    ui.app.prefs.confirm_close_open_sessions = false;
    edit_first_site(&mut ui, None);
    assert!(ui.app.asks_before_closing());
    ui.wait_until_seen();
    assert!(ui.shows(UiText::for_lang(Lang::En).end_site_edit));
    // Nothing else would tell that the changes are gone.
    press(&mut ui, Key::Enter);
    assert!(ui.app.is_ending() && !ui.app.quit_confirmed);
    press(&mut ui, Key::Escape);
    assert!(!ui.app.is_ending() && ui.app.login_form.has_unsaved_edit());
}

#[test]
fn keep_up_to_date_takes_over_the_time_offset_of_the_same_tab() {
    let mut ui = Headless::new();
    let _backend = ui.detach_backend();
    let [first, second] = [0, 1].map(|index| ui.app.tabs[index].id);
    ui.app.tabs.iter_mut().for_each(|tab| tab.connected = true);
    ui.app.sync_dialog.owner_tab_id = Some(first);
    ui.app.sync_dialog.time_offset_input = "3600".into();
    let mut offset_in = |index: usize| {
        ui.app.active_tab = index;
        ui.app.open_keep_up_to_date_dialog();
        assert_eq!(ui.app.kutd_dialog.owner_tab_id, Some([first, second][index]));
        ui.app.kutd_dialog.time_offset_input.clone()
    };
    assert_eq!(offset_in(0), "3600");
    // That is another server.
    assert_eq!(offset_in(1), "0");
}
