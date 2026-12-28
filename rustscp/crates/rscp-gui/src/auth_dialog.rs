//! Credential prompt (password, passphrase, 2FA rounds) and the error message box.

use crate::dialog_keys::{message_keys, question_keys};
use crate::dialogs::centered_window_pos;
use crate::i18n::UiText;
use crate::icons::{self, DialogBtnStyle, IconKind};
use crate::messages::AuthPrompt;
use egui::{Color32, RichText, TextEdit};
use rscp_core::AuthPromptKind;
use std::collections::VecDeque;

fn header(ui: &mut egui::Ui, icon: IconKind, title: &str, subtitle: &str) {
    ui.horizontal(|ui| {
        icons::draw_icon(ui, icon, 24.0);
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.label(RichText::new(title).size(13.5).strong());
            if !subtitle.is_empty() {
                ui.label(RichText::new(subtitle).small().weak());
            }
        });
    });
    ui.add_space(6.0);
}

/// Row of right-aligned buttons. The fixed height keeps the layout from claiming the whole window.
fn footer(ui: &mut egui::Ui, add_buttons: impl FnOnce(&mut egui::Ui)) {
    let size = egui::vec2(ui.available_width(), 28.0);
    ui.allocate_ui_with_layout(
        size,
        egui::Layout::right_to_left(egui::Align::Center),
        add_buttons,
    );
}

/// Shows the oldest pending credential prompt. The connection waits for the answer.
pub fn show_auth_dialog(ctx: &egui::Context, pending: &mut VecDeque<AuthPrompt>, txt: &UiText) {
    // The connection attempt was dropped meanwhile: nobody waits for the answer any more.
    while pending.front().is_some_and(|p| p.responder.is_closed()) {
        pending.pop_front();
    }
    let waiting = pending.len();
    let Some(prompt) = pending.front_mut() else {
        return;
    };

    let request = &prompt.request;
    let label = request.fields.first().map(|field| &field.label);
    let place = (&request.host, request.port, &request.username);
    let question = (waiting, place, request.attempt, &request.instructions, label);
    let keys = question_keys(ctx, "winscp_auth_dialog", question);
    let mut submit = keys.enter;
    let mut cancel = false;
    let mut focus_next = false;
    egui::Window::new(txt.auth_title)
        .id(egui::Id::new("winscp_auth_dialog"))
        .default_pos(centered_window_pos(ctx, 430.0, 210.0))
        .default_width(430.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            let req = &prompt.request;
            let target = if req.username.is_empty() {
                format!("{}:{}", req.host, req.port)
            } else {
                format!("{}@{}:{}", req.username, req.host, req.port)
            };
            header(ui, IconKind::Lock, txt.auth_title, &target);

            if req.attempt > 0 {
                let color = if ui.visuals().dark_mode {
                    Color32::from_rgb(245, 112, 112)
                } else {
                    Color32::from_rgb(192, 32, 32)
                };
                ui.label(RichText::new(txt.auth_rejected).color(color));
                ui.add_space(4.0);
            }
            if !req.instructions.trim().is_empty() {
                ui.add(egui::Label::new(req.instructions.trim()).wrap());
                ui.add_space(4.0);
            }

            let last = req.fields.len().saturating_sub(1);
            for (idx, (field, answer)) in
                req.fields.iter().zip(prompt.answers.iter_mut()).enumerate()
            {
                // Server-driven rounds bring their own label; the others are translated here.
                let label = match req.kind {
                    AuthPromptKind::KeyboardInteractive => field.label.trim(),
                    AuthPromptKind::UserName => txt.auth_user,
                    AuthPromptKind::Password => txt.auth_password,
                    AuthPromptKind::Passphrase => txt.auth_passphrase,
                };
                ui.label(RichText::new(label).strong());
                let resp = ui.add(
                    TextEdit::singleline(answer)
                        .id_salt(("auth_field", idx))
                        .password(!field.echo)
                        .desired_width(f32::INFINITY),
                );
                if idx == 0 && prompt.just_opened {
                    resp.request_focus();
                }
                if std::mem::take(&mut focus_next) {
                    resp.request_focus();
                }
                if resp.lost_focus() && keys.enter_in_text {
                    submit = idx == last;
                    focus_next = idx != last;
                }
                ui.add_space(4.0);
            }
            prompt.just_opened = false;

            ui.separator();
            footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_cancel, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    cancel = true;
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Check),
                    txt.btn_ok,
                    DialogBtnStyle::Primary,
                    true,
                )
                .clicked()
                {
                    submit = true;
                }
            });
        });

    if keys.escape {
        cancel = true;
    }
    if submit || cancel {
        if let Some(done) = pending.pop_front() {
            let _ = done.responder.send((!cancel).then_some(done.answers));
        }
    }
}

/// Message box listing failed operations. Without it an error would only reach the session log.
pub fn show_error_dialog(ctx: &egui::Context, errors: &mut Vec<String>, txt: &UiText) {
    if errors.is_empty() {
        return;
    }
    let mut close = false;
    let keys = message_keys(ctx, "winscp_error_dialog", errors.len());
    egui::Window::new(txt.error_title)
        .id(egui::Id::new("winscp_error_dialog"))
        .default_pos(centered_window_pos(ctx, 460.0, 190.0))
        .default_width(460.0)
        .collapsible(false)
        .resizable(true)
        .show(ctx, |ui| {
            header(ui, IconKind::Warning, txt.error_title, "");
            egui::ScrollArea::vertical()
                .max_height(260.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for err in errors.iter() {
                        ui.add(egui::Label::new(err).wrap());
                        ui.add_space(3.0);
                    }
                });
            ui.separator();
            footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_ok, DialogBtnStyle::Primary, true)
                    .clicked()
                {
                    close = true;
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Clipboard),
                    txt.log_copy,
                    DialogBtnStyle::Standard,
                    true,
                )
                .clicked()
                {
                    ctx.copy_text(errors.join("\r\n"));
                }
            });
        });
    if close || keys.escape || keys.enter {
        errors.clear();
    }
}
