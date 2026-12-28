//! Saved synchronization profiles in the Synchronize dialog, and the questions about them.

use crate::dialog_keys::{dialog_keys, is_on_top, question_keys, start_typing_in};
use crate::dialogs::{centered_window_pos, dialog_footer, dialog_header};
use crate::i18n::UiText;
use crate::icons::{self, DialogBtnStyle, IconKind};
use crate::messages::ServerIdentity;
use crate::site_dialogs::DialogAnswer;
use egui::{RichText, TextEdit};
use rscp_core::SyncOptions;
use std::path::PathBuf;
use uuid::Uuid;

/// The Synchronize dialog uses its directories instead of those of the panels, and its settings for
/// transfers instead of the general ones.
#[derive(Debug, Clone)]
pub struct ChosenProfile {
    pub id: Uuid,
    pub name: String,
    /// Of the session it was chosen in. Its directories mean something else on any other server.
    pub server: ServerIdentity,
    /// As it is saved, maybe with variables in it.
    pub saved_local_dir: PathBuf,
    pub local_dir: PathBuf,
    pub remote_dir: String,
    /// As they are saved.
    pub options: SyncOptions,
    pub use_trash: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileRequest {
    /// `None` for the directories of the panels.
    Choose(Option<Uuid>),
    SaveAs,
    Update,
    Delete,
}

/// The part of the Synchronize dialog that is about profiles. The program does what is requested.
#[derive(Default)]
pub struct ProfileRow {
    /// Those of the site that the tab of the dialog is connected to.
    pub listed: Vec<(Uuid, String)>,
    /// The session is one of a saved site, which a profile needs.
    pub has_site: bool,
    pub chosen: Option<ChosenProfile>,
    pub request: Option<ProfileRequest>,
}

pub fn show_profile_row(
    ui: &mut egui::Ui,
    row: &mut ProfileRow,
    is_changed: bool,
    txt: &UiText,
) {
    let mut request = None;
    ui.horizontal(|ui| {
        ui.label(RichText::new(txt.sp_profile).strong());
        let chosen = row.chosen.as_ref();
        let shown = chosen.map_or(txt.sp_none, |profile| profile.name.as_str());
        egui::ComboBox::from_id_salt("sync_profile_combo")
            .selected_text(RichText::new(shown))
            .width(200.0)
            .truncate()
            .show_ui(ui, |ui| {
                let id = chosen.map(|profile| profile.id);
                if ui.selectable_label(id.is_none(), txt.sp_none).clicked() && id.is_some() {
                    request = Some(ProfileRequest::Choose(None));
                }
                for (listed, name) in &row.listed {
                    if ui.selectable_label(id == Some(*listed), name).clicked() {
                        request = Some(ProfileRequest::Choose(Some(*listed)));
                    }
                }
            });
        let (standard, has_site) = (DialogBtnStyle::Standard, row.has_site);
        let can_change = has_site && chosen.is_some();
        for (icon, label, enabled, wanted) in [
            (IconKind::Save, txt.sp_save_as, has_site, ProfileRequest::SaveAs),
            (IconKind::Refresh, txt.sp_update, can_change, ProfileRequest::Update),
            (IconKind::Delete, txt.btn_delete, chosen.is_some(), ProfileRequest::Delete),
        ] {
            let button = icons::dialog_button(ui, Some(icon), label, standard, enabled);
            if button.clicked() {
                request = Some(wanted);
            }
            if !has_site {
                button.on_hover_text(txt.sp_needs_site);
            }
        }
        if is_changed {
            let color = ui.visuals().warn_fg_color;
            ui.label(RichText::new(txt.sp_changed).small().color(color));
        }
    });
    if !row.has_site {
        ui.add(egui::Label::new(RichText::new(txt.sp_needs_site).small()).wrap());
    }
    row.request = request.or(row.request);
}

/// What the user has to answer before a profile is saved or deleted.
pub enum ProfileQuestion {
    Name {
        input: String,
        is_new: bool,
    },
    /// A profile with this name exists already, for this site.
    Overwrite {
        name: String,
        site: String,
    },
    Delete {
        id: Uuid,
        name: String,
    },
}

pub fn show_profile_question(
    ctx: &egui::Context,
    question: &mut ProfileQuestion,
    txt: &UiText,
) -> DialogAnswer {
    match question {
        ProfileQuestion::Name { input, is_new } => ask_for_name(ctx, input, is_new, txt),
        ProfileQuestion::Overwrite { name, site } => {
            let what = format!("{name} ({site})");
            let button = (IconKind::Save, txt.sp_overwrite);
            ask_to_confirm(ctx, txt.sp_ask_overwrite, &what, button, txt)
        }
        ProfileQuestion::Delete { name, .. } => {
            let button = (IconKind::Delete, txt.btn_delete);
            ask_to_confirm(ctx, txt.sp_ask_delete, name, button, txt)
        }
    }
}

/// The Synchronize dialog waits for the answer.
fn put_in_front(ctx: &egui::Context, window: &str) {
    if is_on_top(ctx, "winscp_sync_dialog_v2") {
        ctx.move_to_top(egui::LayerId::new(egui::Order::Middle, egui::Id::new(window)));
    }
}

fn ask_for_name(
    ctx: &egui::Context,
    input: &mut String,
    is_new: &mut bool,
    txt: &UiText,
) -> DialogAnswer {
    let mut answer = DialogAnswer::None;
    let mut open = true;
    put_in_front(ctx, "winscp_sync_profile_name");
    let keys = dialog_keys(ctx, "winscp_sync_profile_name");
    egui::Window::new(txt.sp_title)
        .id(egui::Id::new("winscp_sync_profile_name"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 380.0, 130.0))
        .default_width(380.0)
        .min_width(380.0)
        .max_width(380.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.label(txt.sp_name);
            let field = ui.add(
                TextEdit::singleline(input)
                    .id_salt("sync_profile_name")
                    .desired_width(f32::INFINITY),
            );
            if std::mem::take(is_new) {
                start_typing_in(ui, &field, input);
            }
            let can_save = !input.trim().is_empty();
            dialog_footer(ui, |ui| {
                let standard = DialogBtnStyle::Standard;
                if icons::dialog_button(ui, None, txt.btn_cancel, standard, true).clicked() {
                    answer = DialogAnswer::Cancel;
                }
                let (icon, primary) = (Some(IconKind::Save), DialogBtnStyle::Primary);
                let save = icons::dialog_button(ui, icon, txt.btn_save, primary, can_save);
                if save.clicked() || (can_save && keys.confirms(ctx)) {
                    answer = DialogAnswer::Submit;
                }
            });
        });
    if answer == DialogAnswer::None && (keys.escape || !open) {
        answer = DialogAnswer::Cancel;
    }
    answer
}

fn ask_to_confirm(
    ctx: &egui::Context,
    title: &str,
    what: &str,
    (icon, label): (IconKind, &str),
    txt: &UiText,
) -> DialogAnswer {
    let mut answer = DialogAnswer::None;
    let mut open = true;
    put_in_front(ctx, "winscp_sync_profile_question");
    let keys = question_keys(ctx, "winscp_sync_profile_question", (title, what));
    egui::Window::new(txt.sp_title)
        .id(egui::Id::new("winscp_sync_profile_question"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 420.0, 140.0))
        .default_width(420.0)
        .min_width(420.0)
        .max_width(420.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Warning, title, Some(what));
            dialog_footer(ui, |ui| {
                let standard = DialogBtnStyle::Standard;
                if icons::dialog_button(ui, None, txt.btn_cancel, standard, true).clicked() {
                    answer = DialogAnswer::Cancel;
                }
                let button = icons::dialog_button(ui, Some(icon), label, DialogBtnStyle::Danger, true);
                if button.clicked() || keys.enter {
                    answer = DialogAnswer::Submit;
                }
            });
        });
    if answer == DialogAnswer::None && (keys.escape || !open) {
        answer = DialogAnswer::Cancel;
    }
    answer
}
