use crate::app::shown_name;
use crate::dialog_keys::{dialog_keys, is_on_top, question_keys, start_typing_in};
use crate::i18n::{Lang, UiText};
use crate::icons::{self, DialogBtnStyle, IconKind};
use crate::messages::{
    AppPreferences, HostKeyPrompt, ServerIdentity, SyncProgress, SyncRun, SyncScope, UiCommand,
    ViewMode,
};
use crate::site_dialogs::{
    self, join_names, open_vault, secrets_of, storage_error_text, ImportKind, VaultReason,
};
use crate::sync_profile_dialog::{show_profile_row, ChosenProfile, ProfileRow};
use crate::theme::UiTheme;
use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use egui::{Color32, RichText, ScrollArea, Sense, TextEdit};
use rscp_core::sync::{ScannedDir, UndoneSyncItem};
use rscp_core::{
    format_size, normalize_remote_path, parent_remote_path, AuthMethod,
    ChecksumAlg, CustomCommand, CustomCommandError, CustomCommandPrompt, DirSizeSummary, FileMask, FilePermissions,
    FilenameCaseMode, FindOptions, FsCapabilities, HostKeyDecision, IncompleteFile, IncompleteSide,
    ModeChange, OverwritePolicy, Protocol, ProxyConfig, RemoteEntry, ResumeSupport, SessionConfig,
    SshTunnelConfig, SyncActionKind, SyncChecklistItem, SyncComparison, SyncCriterion,
    SyncDirection, SyncOptions, TransferMode, TransferOptions, TransferRest,
};
use rscp_script::{
    generate_code_snippet, generate_session_url, generate_session_url_with_options,
    parse_session_url, CodeGenFormat, UrlGenOptions,
};
use rscp_storage::{
    CustomCommandStore, EncryptedBlob, LocationProfile, LockedSecrets, SiteEntry, SiteStore,
    StorageError, Vault, WorkspaceEntry,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use uuid::Uuid;

const SITE_COLOR_PALETTE: [Option<&str>; 8] = [
    None,
    Some("#D32F2F"),
    Some("#F57C00"),
    Some("#FBC02D"),
    Some("#2E7D32"),
    Some("#1976D2"),
    Some("#7B1FA2"),
    Some("#546E7A"),
];

fn parse_hex_color(hex: &str) -> Option<Color32> {
    let clean = hex.trim().strip_prefix('#').unwrap_or(hex.trim());
    if clean.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&clean[0..2], 16).ok()?;
    let g = u8::from_str_radix(&clean[2..4], 16).ok()?;
    let b = u8::from_str_radix(&clean[4..6], 16).ok()?;
    Some(Color32::from_rgb(r, g, b))
}

fn site_color_picker(
    ui: &mut egui::Ui,
    color_hex: &mut Option<String>,
    enabled: bool,
    txt: &UiText,
) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let dark = ui.visuals().dark_mode;
        for opt in SITE_COLOR_PALETTE {
            let selected = match (&*color_hex, opt) {
                (None, None) => true,
                (Some(cur), Some(cand)) => cur.eq_ignore_ascii_case(cand),
                _ => false,
            };
            let sense = if enabled {
                Sense::click()
            } else {
                Sense::hover()
            };
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), sense);
            if ui.is_rect_visible(rect) {
                let painter = ui.painter();
                let bg = match opt.and_then(parse_hex_color) {
                    Some(c) => c,
                    None => {
                        if dark {
                            Color32::from_rgb(56, 58, 64)
                        } else {
                            Color32::from_rgb(242, 242, 242)
                        }
                    }
                };
                let border = if selected {
                    egui::Stroke::new(2.0, Color32::from_rgb(0, 120, 215))
                } else if resp.hovered() && enabled {
                    egui::Stroke::new(1.5, ui.visuals().text_color())
                } else {
                    egui::Stroke::new(1.0, ui.visuals().weak_text_color())
                };
                painter.rect(
                    rect,
                    egui::CornerRadius::same(3),
                    bg,
                    border,
                    egui::StrokeKind::Inside,
                );
                if opt.is_none() {
                    let st = egui::Stroke::new(1.2, Color32::from_rgb(186, 54, 48));
                    painter.line_segment(
                        [
                            egui::pos2(rect.min.x + 3.0, rect.max.y - 3.0),
                            egui::pos2(rect.max.x - 3.0, rect.min.y + 3.0),
                        ],
                        st,
                    );
                }
            }
            let resp = match opt {
                None => resp.on_hover_text(txt.site_color_none),
                Some(hex) => resp.on_hover_text(hex),
            };
            if enabled && resp.clicked() {
                *color_hex = opt.map(str::to_string);
            }
        }
    });
}

fn parse_local_datetime_to_system_time(input: &str) -> Option<SystemTime> {
    let trimmed = input.trim();
    let ndt = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M"))
        .ok()?;
    let dt = Local.from_local_datetime(&ndt).earliest()?;
    let secs = dt.timestamp();
    if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    }
}

fn format_system_time_short(t: Option<SystemTime>) -> String {
    match t {
        Some(st) => {
            let dt: DateTime<Local> = st.into();
            dt.format("%Y-%m-%d %H:%M").to_string()
        }
        None => "—".to_string(),
    }
}

// ── Shared Dialog Presentation Helpers ───────────────────────────────────

pub fn centered_window_pos(ctx: &egui::Context, width: f32, height: f32) -> egui::Pos2 {
    let rect = ctx.content_rect();
    egui::pos2(
        (rect.center().x - width * 0.5).max(16.0),
        (rect.center().y - height * 0.5).max(36.0),
    )
}

pub(crate) fn side_window_pos(ctx: &egui::Context, width: f32, height: f32, dx: f32) -> egui::Pos2 {
    let rect = ctx.content_rect();
    egui::pos2(
        (rect.center().x + dx - width * 0.5)
            .clamp(16.0, (rect.width() - width - 16.0).max(16.0)),
        (rect.center().y - height * 0.5).max(40.0),
    )
}

fn info_callout(ui: &mut egui::Ui, text: &str) {
    let dark = ui.visuals().dark_mode;
    let fill = if dark {
        Color32::from_rgb(28, 44, 62)
    } else {
        Color32::from_rgb(236, 245, 254)
    };
    let border = if dark {
        Color32::from_rgb(54, 102, 148)
    } else {
        Color32::from_rgb(156, 198, 234)
    };
    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, border))
        .corner_radius(egui::CornerRadius::same(2))
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            ui.horizontal_top(|ui| {
                icons::draw_icon(ui, IconKind::Info, 16.0);
                ui.add_space(2.0);
                ui.add(egui::Label::new(RichText::new(text).small()).wrap());
            });
        });
}

fn badge_pill(ui: &mut egui::Ui, icon: IconKind, label: &str) {
    let border = if ui.visuals().dark_mode {
        Color32::from_rgb(76, 82, 92)
    } else {
        Color32::from_rgb(184, 198, 214)
    };
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(egui::Stroke::new(1.0, border))
        .corner_radius(egui::CornerRadius::same(2))
        .inner_margin(egui::Margin::symmetric(5, 2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                icons::draw_icon(ui, icon, 12.0);
                ui.label(RichText::new(label).small());
            });
        });
}

#[allow(clippy::too_many_arguments)]
fn selectable_icon_row(
    ui: &mut egui::Ui,
    icon: IconKind,
    label: &str,
    right_label: Option<&str>,
    selected: bool,
    zebra: bool,
    monospace: bool,
    row_height: f32,
    min_width: f32,
) -> egui::Response {
    selectable_icon_row_ex(
        ui,
        icon,
        None,
        label,
        right_label,
        selected,
        zebra,
        monospace,
        row_height,
        min_width,
        Sense::click(),
    )
}

#[allow(clippy::too_many_arguments)]
fn selectable_icon_row_ex(
    ui: &mut egui::Ui,
    icon: IconKind,
    dot_color: Option<Color32>,
    label: &str,
    right_label: Option<&str>,
    selected: bool,
    zebra: bool,
    monospace: bool,
    row_height: f32,
    min_width: f32,
    sense: Sense,
) -> egui::Response {
    let width = ui.available_width().max(min_width);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, row_height), sense);

    if ui.is_rect_visible(rect) {
        let dark = ui.visuals().dark_mode;
        let clip = rect.intersect(ui.clip_rect());
        let painter = ui.painter_at(clip);

        if selected {
            let fill = if dark {
                Color32::from_rgb(9, 71, 113)
            } else {
                Color32::from_rgb(204, 232, 255)
            };
            painter.rect(
                rect,
                egui::CornerRadius::same(2),
                fill,
                egui::Stroke::new(1.0, Color32::from_rgb(0, 120, 215)),
                egui::StrokeKind::Inside,
            );
        } else if response.hovered() {
            painter.rect_filled(
                rect,
                egui::CornerRadius::same(2),
                ui.visuals().widgets.hovered.bg_fill,
            );
        } else if zebra {
            painter.rect_filled(rect, egui::CornerRadius::ZERO, ui.visuals().faint_bg_color);
        }

        let icon_size = 14.0;
        let icon_rect = egui::Rect::from_min_size(
            egui::pos2(
                (rect.min.x + 6.0).round(),
                (rect.center().y - icon_size * 0.5).round(),
            ),
            egui::vec2(icon_size, icon_size),
        );
        icons::paint_icon(&painter, icon_rect, icon);

        let text_start_x = if let Some(dot) = dot_color {
            let dot_center = egui::pos2((rect.min.x + 26.5).round(), rect.center().y.round());
            painter.circle_filled(dot_center, 4.0, dot);
            painter.circle_stroke(
                dot_center,
                4.0,
                egui::Stroke::new(0.8, Color32::from_black_alpha(70)),
            );
            rect.min.x + 35.0
        } else {
            rect.min.x + 25.0
        };

        let text_color = if selected && dark {
            Color32::WHITE
        } else {
            ui.visuals().text_color()
        };
        let font_id = if monospace {
            egui::TextStyle::Monospace.resolve(ui.style())
        } else {
            egui::TextStyle::Body.resolve(ui.style())
        };

        let mut max_text_x = rect.max.x - 6.0;
        if let Some(right) = right_label {
            let right_color = if selected && dark {
                Color32::from_rgb(215, 232, 248)
            } else {
                ui.visuals().weak_text_color()
            };
            let right_font = egui::TextStyle::Small.resolve(ui.style());
            let rg = painter.layout_no_wrap(right.to_owned(), right_font, right_color);
            let r_pos = egui::pos2(
                (rect.max.x - 8.0 - rg.size().x).round(),
                (rect.center().y - rg.size().y * 0.5).round(),
            );
            max_text_x = (r_pos.x - 8.0).max(text_start_x + 4.0);
            painter.galley(r_pos, rg, right_color);
        }

        let text_clip = egui::Rect::from_min_max(
            egui::pos2(text_start_x, rect.min.y),
            egui::pos2(max_text_x, rect.max.y),
        )
        .intersect(clip);
        let text_painter = ui.painter_at(text_clip);
        let galley = text_painter.layout_no_wrap(label.to_owned(), font_id, text_color);
        let text_pos = egui::pos2(
            text_start_x.round(),
            (rect.center().y - galley.size().y * 0.5).round(),
        );
        text_painter.galley(text_pos, galley, text_color);
    }

    response
}

pub(crate) fn dialog_header(
    ui: &mut egui::Ui,
    icon: IconKind,
    title: &str,
    subtitle: Option<&str>,
) {
    ui.horizontal_top(|ui| {
        icons::draw_icon(ui, icon, 24.0);
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(title).size(13.5).strong());
            if let Some(sub) = subtitle {
                ui.add(
                    egui::Label::new(
                        RichText::new(sub)
                            .small()
                            .color(ui.visuals().weak_text_color()),
                    )
                    .wrap(),
                );
            }
        });
    });
    ui.add_space(6.0);
}

pub(crate) fn white_box<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let border = if ui.visuals().dark_mode {
        Color32::from_rgb(69, 69, 69)
    } else {
        Color32::from_rgb(189, 189, 189)
    };
    egui::Frame::group(ui.style())
        .fill(ui.visuals().extreme_bg_color)
        .stroke(egui::Stroke::new(1.0, border))
        .corner_radius(egui::CornerRadius::same(2))
        .inner_margin(egui::Margin::same(6))
        .show(ui, add_contents)
}

/// Height of the body of a window that can be resized and has something below the body. It is the
/// height of the last frame that tells how much that takes: if the two together were too high by a
/// single point, the window would grow with every frame.
pub(crate) struct BodyHeight {
    pub height: f32,
    id: egui::Id,
    top: f32,
}

impl BodyHeight {
    /// `rest` is what the footer takes in the first frame.
    pub fn new(ui: &egui::Ui, id: &str, rest: f32, min: f32) -> Self {
        let id = egui::Id::new(id);
        let rest = ui.data(|data| data.get_temp(id)).unwrap_or(rest);
        Self {
            height: (ui.available_height() - rest).max(min),
            id,
            top: ui.cursor().top(),
        }
    }

    /// To be called below the footer.
    pub fn finish(self, ui: &egui::Ui) {
        let rest = ui.min_rect().bottom() - self.top - self.height;
        // The largest one, because the footer can change, e.g. when a document is modified.
        ui.data_mut(|data| {
            let known: &mut f32 = data.get_temp_mut_or(self.id, rest);
            *known = known.max(rest);
        });
    }
}

pub(crate) fn dialog_footer(ui: &mut egui::Ui, add_buttons: impl FnOnce(&mut egui::Ui)) {
    ui.add_space(6.0);
    ui.separator();
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            add_buttons(ui);
        });
    });
}

fn sync_kind_meta(kind: SyncActionKind, txt: &UiText) -> (IconKind, &'static str, Color32) {
    match kind {
        SyncActionKind::UploadNew => (
            IconKind::Upload,
            txt.sync_act_upload_new,
            Color32::from_rgb(38, 146, 58),
        ),
        SyncActionKind::UploadUpdate => (
            IconKind::Upload,
            txt.sync_act_upload_upd,
            Color32::from_rgb(38, 146, 58),
        ),
        SyncActionKind::DownloadNew => (
            IconKind::Download,
            txt.sync_act_download_new,
            Color32::from_rgb(0, 114, 198),
        ),
        SyncActionKind::DownloadUpdate => (
            IconKind::Download,
            txt.sync_act_download_upd,
            Color32::from_rgb(0, 114, 198),
        ),
        SyncActionKind::DeleteRemote => (
            IconKind::Delete,
            txt.sync_act_del_remote,
            Color32::from_rgb(202, 46, 42),
        ),
        SyncActionKind::DeleteLocal => (
            IconKind::Delete,
            txt.sync_act_del_local,
            Color32::from_rgb(202, 46, 42),
        ),
        SyncActionKind::MkDirRemote => (
            IconKind::NewFolder,
            txt.sync_act_mkdir_remote,
            Color32::from_rgb(184, 128, 12),
        ),
        SyncActionKind::MkDirLocal => (
            IconKind::NewFolder,
            txt.sync_act_mkdir_local,
            Color32::from_rgb(184, 128, 12),
        ),
        SyncActionKind::UpdateTimestampRemote => (
            IconKind::Refresh,
            txt.sync_act_ts_remote,
            Color32::from_rgb(38, 146, 58),
        ),
        SyncActionKind::UpdateTimestampLocal => (
            IconKind::Refresh,
            txt.sync_act_ts_local,
            Color32::from_rgb(0, 114, 198),
        ),
    }
}

/// Settings of a transfer in one line. Names everything that differs from the default, because
/// e.g. a forgotten mask leaves files out without a word.
pub(crate) fn transfer_summary_text(opts: &TransferOptions, txt: &UiText) -> String {
    let mode = match opts.mode {
        TransferMode::Binary => txt.mode_binary,
        TransferMode::Ascii => txt.mode_ascii,
        TransferMode::Automatic => txt.mode_automatic,
    };
    let resume = match opts.resume {
        ResumeSupport::On => txt.xfer_resume_on.to_string(),
        ResumeSupport::Smart(bytes) => {
            let threshold = format!("{} KB", bytes / 1024);
            txt.xfer_resume_smart.replace("100 KB", &threshold)
        }
        ResumeSupport::Off => txt.xfer_resume_off.to_string(),
    };
    let quoted = |mask: &FileMask| {
        const LONGEST: usize = 80;
        let mut text: String = mask.raw.trim().chars().take(LONGEST).collect();
        if text.len() < mask.raw.trim().len() {
            text.push('\u{2026}');
        }
        format!("\"{text}\"")
    };
    let mut parts = vec![mode.to_string(), resume];
    let text_mask_differs = opts.text_mask != FileMask::default_text_extensions();
    if opts.mode == TransferMode::Automatic && text_mask_differs {
        parts.push(format!("{} {}", txt.xfer_text_mask, quoted(&opts.text_mask)));
    }
    parts.push(if opts.preserve_timestamp {
        txt.xfer_preserve_ts.to_string()
    } else {
        txt.xfer_no_timestamp.to_string()
    });
    if opts.overwrite != OverwritePolicy::Overwrite {
        let ow = match opts.overwrite {
            OverwritePolicy::Overwrite => txt.xfer_ow_overwrite,
            OverwritePolicy::Skip => txt.xfer_ow_skip,
            OverwritePolicy::Resume => txt.xfer_ow_resume,
            OverwritePolicy::NewerOnly => txt.xfer_ow_newer,
            OverwritePolicy::Rename => txt.xfer_ow_rename,
            OverwritePolicy::Ask => txt.xfer_ow_ask,
        };
        parts.push(format!("{} {ow}", txt.xfer_overwrite));
    }
    if opts.filename_case != FilenameCaseMode::Unchanged {
        let case = filename_case_label(opts.filename_case, txt);
        parts.push(format!("{} {case}", txt.xfer_case_label));
    }
    if let Some(mode) = opts.upload_chmod {
        parts.push(format!("{} {mode:04o}", txt.xfer_upload_chmod));
    }
    for (is_on, label) in [
        (opts.preserve_permissions, txt.xfer_preserve_perm),
        (opts.exclude_hidden, txt.xfer_excl_hidden),
        (opts.exclude_empty_dirs, txt.xfer_excl_empty),
        (opts.remove_bom, txt.xfer_remove_bom),
    ] {
        if is_on {
            parts.push(label.to_string());
        }
    }
    if let Some(bps) = opts.speed_limit_bps {
        parts.push(format!("{} {}", txt.fg_speed_limit, bps.div_ceil(1024)));
    }
    if !opts.mask.raw.trim().is_empty() {
        parts.push(format!("{} {}", txt.xfer_file_mask, quoted(&opts.mask)));
    }
    parts.join(" | ")
}

fn filename_case_label(mode: FilenameCaseMode, txt: &UiText) -> &'static str {
    match mode {
        FilenameCaseMode::Unchanged => txt.xfer_case_unchanged,
        FilenameCaseMode::Lower => txt.xfer_case_lower,
        FilenameCaseMode::Upper => txt.xfer_case_upper,
        FilenameCaseMode::FirstUpper => txt.xfer_case_first,
        FilenameCaseMode::Lower83 => txt.xfer_case_83,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AdvancedCategory {
    #[default]
    Environment,
    Directories,
    RecycleBin,
    Connection,
    Sftp,
    ScpShell,
    SshAuth,
    Proxy,
    Tunnel,
    Ftp,
    Tls,
    WebDav,
    S3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProxyKind {
    #[default]
    None,
    Socks5,
    HttpConnect,
}

#[derive(Default, Clone, PartialEq, Eq)]
pub enum LoginTreePrompt {
    #[default]
    None,
    RenameSite(Uuid),
    RenameFolder(String),
    MoveSiteToFolder(Uuid),
    NewFolder,
    DeleteSiteConfirm {
        id: Uuid,
        name: String,
    },
    DeleteFolderConfirm {
        folder: String,
        count: usize,
    },
    PasteSessionUrl,
    SaveAsSite,
    RenameWorkspace(Uuid),
    DeleteWorkspaceConfirm {
        id: Uuid,
        name: String,
    },
}

/// What the user has asked for in the Login dialog. If the vault has to be opened for it, it is done
/// once the Master Password was entered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginTask {
    /// These are about the site in the form.
    Connect,
    OpenSsh,
    GenerateUrl,
    Save,
    SaveAs(String),
    SiteOpenSsh(Uuid),
    SiteGenerateUrl(Uuid),
    FolderConnect(String),
    FolderOpenSsh(String),
    OpenWorkspace(Uuid),
    /// Writes changes that could not be saved before, and shows the message.
    SaveSites(String),
}

/// Something in the Login dialog that gives the form another content, or closes the dialog.
#[derive(Clone)]
enum SiteStep {
    Show(Uuid),
    Login(Uuid),
    Edit(Uuid),
    Duplicate(Uuid),
    /// A copy that is not stored yet.
    CloneNew(Uuid),
    NewSite {
        folder: String,
    },
    /// Settings from elsewhere, and what the status line tells about them.
    Fill(Box<SessionConfig>, Option<&'static str>),
    /// Opens other sites, which closes the dialog.
    Task(LoginTask),
    Close,
}

/// A stored site as the form has got it, to tell what another window does with it.
#[derive(Clone)]
struct LoadedSite {
    id: Uuid,
    stored: serde_json::Value,
}

/// Settings that have a meaning only together: names in the form and names of the stored fields.
const COUPLED_SETTINGS: [(&[&str], &[&str]); 4] = [
    (
        &["protocol", "host", "port", "username", "auth", "extra_password", "aws_profile"],
        &[
            "protocol",
            "host",
            "port",
            "username",
            "auth_kind",
            "encrypted_password",
            "private_key_path",
            "encrypted_passphrase",
            "use_agent",
            "s3_access_key",
            "encrypted_s3_secret",
            "encrypted_s3_session_token",
            "aws_profile",
        ],
    ),
    (&["proxy"], &["proxy", "encrypted_proxy_password"]),
    (&["ssh_tunnel"], &["ssh_tunnel", "encrypted_tunnel_secret"]),
    (
        &["recycle_deleted", "recycle_overwritten", "recycle_bin_path"],
        &["recycle_deleted", "recycle_overwritten", "recycle_bin_path"],
    ),
];

fn to_json(value: &impl serde::Serialize) -> serde_json::Value {
    serde_json::to_value(value).unwrap_or_default()
}

fn find_site(store: &SiteStore, id: Uuid) -> Option<&SiteEntry> {
    store.list().iter().find(|s| s.id == id)
}

/// `site` was built from the form that shows `now` and has shown `before` when it was filled. What
/// the user has not touched becomes as it is in `stored`, where another window may have changed it.
fn keep_untouched(
    site: SiteEntry,
    before: &serde_json::Value,
    now: &serde_json::Value,
    stored: &SiteEntry,
) -> SiteEntry {
    let changed = |field: &&str| before[*field] != now[*field];
    let (serde_json::Value::Object(stored), serde_json::Value::Object(mut fields)) =
        (to_json(stored), to_json(&site))
    else {
        return site;
    };
    // A setting that is not used is left out, so the names of both are needed.
    let names: BTreeSet<String> = fields.keys().chain(stored.keys()).cloned().collect();
    for name in names {
        let field = name.as_str();
        let touched = match COUPLED_SETTINGS.iter().find(|(_, names)| names.contains(&field)) {
            Some((shown, _)) => shown.iter().any(changed),
            None => changed(&field),
        };
        if touched {
            continue;
        }
        match stored.get(field) {
            Some(value) => fields.insert(name, value.clone()),
            None => fields.remove(field),
        };
    }
    serde_json::from_value(serde_json::Value::Object(fields)).unwrap_or(site)
}

fn is_ssh(protocol: Protocol) -> bool {
    matches!(protocol, Protocol::Sftp | Protocol::Scp)
}

/// Whether the certificate of the server is checked.
fn uses_tls(protocol: Protocol) -> bool {
    matches!(
        protocol,
        Protocol::FtpsExplicit | Protocol::FtpsImplicit | Protocol::WebDavs | Protocol::S3
    )
}

fn has_anonymous_login(protocol: Protocol) -> bool {
    matches!(
        protocol,
        Protocol::Ftp
            | Protocol::FtpsExplicit
            | Protocol::FtpsImplicit
            | Protocol::WebDav
            | Protocol::WebDavs
    )
}

#[derive(Clone)]
pub struct LoginFormState {
    pub open: bool,
    pub advanced_open: bool,
    pub advanced_category: AdvancedCategory,
    pub selected_site_id: Option<Uuid>,
    pub show_login_on_startup: bool,
    pub editing_saved_site: bool,
    pub name: String,
    pub folder: String,
    pub color_hex: Option<String>,
    pub protocol: Protocol,
    pub host: String,
    pub port: String,
    pub username: String,
    pub password: String,
    pub anonymous: bool,
    pub note: String,
    // SSH / Auth / Shell
    pub use_private_key: bool,
    pub private_key_path: String,
    pub passphrase: String,
    pub use_agent: bool,
    pub sftp_server_cmd: String,
    pub scp_shell: String,
    pub ssh_compression: bool,
    pub ssh_agent_forwarding: bool,
    // Directories / Environment
    pub initial_remote_dir: String,
    pub initial_local_dir: String,
    pub sync_browsing_on_connect: bool,
    pub remember_last_dir: bool,
    /// Both are off without a path.
    pub recycle_deleted: bool,
    pub recycle_overwritten: bool,
    pub recycle_bin_path: String,
    pub keepalive_secs: String,
    pub timeout_secs: String,
    pub expected_hostkey: String,
    // Protocol specifics
    pub ftp_passive: bool,
    pub ftp_post_login_cmds: String,
    pub accept_invalid_certs: bool,
    pub webdav_base_path: String,
    pub s3_region: String,
    pub s3_bucket: String,
    pub s3_endpoint: String,
    pub s3_path_style: bool,
    pub s3_session_token: String,
    pub aws_profile: String,
    pub use_aws_env: bool,
    // Proxy
    pub proxy_kind: ProxyKind,
    pub proxy_host: String,
    pub proxy_port: String,
    pub proxy_user: String,
    pub proxy_pass: String,
    // SSH Tunnel (Jump Host)
    pub tunnel_enabled: bool,
    pub tunnel_host: String,
    pub tunnel_port: String,
    pub tunnel_user: String,
    pub tunnel_password: String,
    pub tunnel_key_path: String,
    // Vault / Status
    /// Stored secrets of the loaded site that the vault cannot decrypt; saving keeps them.
    locked_secrets: LockedSecrets,
    loaded: Option<LoadedSite>,
    /// What the form showed when it was filled, see [`Self::shown_settings`]. The rest was typed.
    shown: serde_json::Value,
    /// Has to wait until the user has decided what becomes of the changes in the form.
    leaving: Option<SiteStep>,
    /// Needs the vault to be opened first. Taken by the program, which asks for the password.
    pub vault_request: Option<(VaultReason, LoginTask)>,
    /// The question for the Master Password or another dialog about the sites has to be answered
    /// first.
    pub blocked: bool,
    pub master_password_input: String,
    pub status_msg: Option<String>,
    pub status_is_error: bool,
    // Site tree search, virtual empty folders, and inline tree prompts
    pub site_search: String,
    pub focus_site_search: bool,
    pub extra_folders: Vec<String>,
    pub tree_prompt: LoginTreePrompt,
    pub tree_prompt_input: String,
    prompt_needs_focus: bool,
    /// The form when the advanced settings were opened.
    before_advanced: Option<Box<Self>>,
}

impl LoginFormState {
    /// Whether the form has something that is lost when it gets another content.
    pub fn has_unsaved_edit(&self) -> bool {
        let is_editable = self.selected_site_id.is_none() || self.editing_saved_site;
        is_editable && self.shown != self.shown_settings()
    }

    /// Whether the user is just being asked what becomes of the changes in the form.
    pub fn is_leaving(&self) -> bool {
        self.leaving.is_some()
    }

    /// Whether the form has what a login needs at least.
    fn can_connect(&self) -> bool {
        self.protocol == Protocol::Local
            || !self.host.trim().is_empty()
            || (self.protocol == Protocol::S3
                && (!self.s3_bucket.trim().is_empty() || self.use_aws_env))
    }

    /// Changes the form on behalf of the program: the user has not typed that.
    fn fill_in(&mut self, change: impl FnOnce(&mut Self)) {
        let before = self.shown_settings();
        change(self);
        let now = self.shown_settings();
        for (field, value) in now.as_object().into_iter().flatten() {
            if self.shown[field] == before[field] {
                self.shown[field] = value.clone();
            }
        }
    }

    fn fill(&mut self, config: &SessionConfig, message: Option<&'static str>) {
        self.load_from_session_config(config);
        if let Some(message) = message {
            self.set_status_ok(message);
        }
    }

    /// Opens the dialog with a new site. If something in the form is not saved, the user is asked
    /// about that first.
    pub fn open_with(&mut self, config: SessionConfig, message: Option<&'static str>) {
        self.open = true;
        if self.has_unsaved_edit() {
            self.leaving = Some(SiteStep::Fill(Box::new(config), message));
        } else {
            self.fill(&config, message);
        }
    }

    /// Makes a new site of what is shown.
    fn clone_to_new_site(&mut self) {
        self.selected_site_id = None;
        self.editing_saved_site = false;
        if !self.name.is_empty() {
            self.fill_in(|form| form.name = format!("{} (Copy)", form.name));
        }
    }

    fn cancel_site_edit(&mut self, store: &SiteStore, vault: &Vault) {
        let saved = store.list().iter().find(|site| Some(site.id) == self.selected_site_id);
        match saved.cloned() {
            Some(site) => self.load_site(&site, vault),
            None => self.editing_saved_site = false,
        }
    }

    /// Takes back what was changed in the advanced settings.
    fn cancel_advanced(&mut self, before: Self) {
        // The rest belongs to the Login dialog.
        let now = std::mem::take(self);
        *self = Self {
            open: now.open,
            advanced_open: now.advanced_open,
            show_login_on_startup: now.show_login_on_startup,
            name: now.name,
            folder: now.folder,
            protocol: now.protocol,
            host: now.host,
            port: now.port,
            username: now.username,
            password: now.password,
            anonymous: now.anonymous,
            vault_request: now.vault_request,
            blocked: now.blocked,
            master_password_input: now.master_password_input,
            status_msg: now.status_msg,
            status_is_error: now.status_is_error,
            site_search: now.site_search,
            focus_site_search: now.focus_site_search,
            extra_folders: now.extra_folders,
            tree_prompt: now.tree_prompt,
            tree_prompt_input: now.tree_prompt_input,
            prompt_needs_focus: now.prompt_needs_focus,
            leaving: now.leaving,
            before_advanced: None,
            ..before
        };
    }
}

impl Default for LoginFormState {
    fn default() -> Self {
        Self {
            open: false,
            advanced_open: false,
            advanced_category: AdvancedCategory::default(),
            selected_site_id: None,
            show_login_on_startup: true,
            editing_saved_site: false,
            name: String::new(),
            folder: String::new(),
            color_hex: None,
            protocol: Protocol::Sftp,
            host: String::new(),
            port: String::new(),
            username: String::new(),
            password: String::new(),
            anonymous: false,
            note: String::new(),
            use_private_key: false,
            private_key_path: String::new(),
            passphrase: String::new(),
            use_agent: false,
            sftp_server_cmd: String::new(),
            scp_shell: String::new(),
            ssh_compression: false,
            ssh_agent_forwarding: false,
            initial_remote_dir: String::new(),
            initial_local_dir: String::new(),
            sync_browsing_on_connect: false,
            remember_last_dir: false,
            recycle_deleted: false,
            recycle_overwritten: false,
            recycle_bin_path: String::new(),
            keepalive_secs: String::new(),
            timeout_secs: String::new(),
            expected_hostkey: String::new(),
            ftp_passive: true,
            ftp_post_login_cmds: String::new(),
            accept_invalid_certs: false,
            webdav_base_path: String::new(),
            s3_region: String::new(),
            s3_bucket: String::new(),
            s3_endpoint: String::new(),
            s3_path_style: true,
            s3_session_token: String::new(),
            aws_profile: String::new(),
            use_aws_env: false,
            proxy_kind: ProxyKind::None,
            proxy_host: String::new(),
            proxy_port: String::new(),
            proxy_user: String::new(),
            proxy_pass: String::new(),
            tunnel_enabled: false,
            tunnel_host: String::new(),
            tunnel_port: String::new(),
            tunnel_user: String::new(),
            tunnel_password: String::new(),
            tunnel_key_path: String::new(),
            locked_secrets: LockedSecrets::default(),
            loaded: None,
            shown: serde_json::Value::Null,
            leaving: None,
            vault_request: None,
            blocked: false,
            master_password_input: String::new(),
            status_msg: None,
            status_is_error: false,
            site_search: String::new(),
            focus_site_search: false,
            extra_folders: Vec::new(),
            tree_prompt: LoginTreePrompt::None,
            tree_prompt_input: String::new(),
            prompt_needs_focus: false,
            before_advanced: None,
        }
    }
}

impl LoginFormState {
    pub fn set_status_ok(&mut self, msg: impl Into<String>) {
        self.status_msg = Some(msg.into());
        self.status_is_error = false;
    }

    pub fn set_status_err(&mut self, msg: impl Into<String>) {
        self.status_msg = Some(msg.into());
        self.status_is_error = true;
    }

    fn open_tree_prompt(&mut self, prompt: LoginTreePrompt, input: impl Into<String>) {
        self.tree_prompt = prompt;
        self.tree_prompt_input = input.into();
        self.prompt_needs_focus = true;
    }

    fn close_tree_prompt(&mut self) {
        self.tree_prompt = LoginTreePrompt::None;
        self.tree_prompt_input.clear();
        self.prompt_needs_focus = false;
    }

    pub fn new_open() -> Self {
        let mut form = Self {
            open: true,
            show_login_on_startup: true,
            protocol: Protocol::Sftp,
            port: "22".to_string(),
            ftp_passive: true,
            keepalive_secs: "30".to_string(),
            timeout_secs: "30".to_string(),
            s3_path_style: true,
            proxy_port: "1080".to_string(),
            tunnel_port: "22".to_string(),
            ..Default::default()
        };
        form.shown = form.shown_settings();
        form
    }

    pub fn reset_new_site(&mut self) {
        self.selected_site_id = None;
        self.before_advanced = None;
        self.editing_saved_site = false;
        self.name.clear();
        self.folder.clear();
        self.color_hex = None;
        self.protocol = Protocol::Sftp;
        self.host.clear();
        self.port = Protocol::Sftp.default_port().to_string();
        self.username.clear();
        self.password.clear();
        self.anonymous = false;
        self.note.clear();
        self.use_private_key = false;
        self.private_key_path.clear();
        self.passphrase.clear();
        self.use_agent = false;
        self.sftp_server_cmd.clear();
        self.scp_shell.clear();
        self.ssh_compression = false;
        self.ssh_agent_forwarding = false;
        self.initial_remote_dir.clear();
        self.initial_local_dir.clear();
        self.sync_browsing_on_connect = false;
        self.remember_last_dir = false;
        self.apply_recycle_bin("", false, false);
        self.keepalive_secs = "30".to_string();
        self.timeout_secs = "30".to_string();
        self.expected_hostkey.clear();
        self.ftp_passive = true;
        self.ftp_post_login_cmds.clear();
        self.accept_invalid_certs = false;
        self.webdav_base_path.clear();
        self.s3_region.clear();
        self.s3_bucket.clear();
        self.s3_endpoint.clear();
        self.s3_path_style = true;
        self.s3_session_token.clear();
        self.aws_profile.clear();
        self.use_aws_env = false;
        self.proxy_kind = ProxyKind::None;
        self.proxy_host.clear();
        self.proxy_port = "1080".to_string();
        self.proxy_user.clear();
        self.proxy_pass.clear();
        self.tunnel_enabled = false;
        self.tunnel_host.clear();
        self.tunnel_port = "22".to_string();
        self.tunnel_user.clear();
        self.tunnel_password.clear();
        self.tunnel_key_path.clear();
        self.locked_secrets = LockedSecrets::default();
        self.loaded = None;
        self.close_tree_prompt();
        self.shown = self.shown_settings();
    }

    /// A new site with the default settings of the user.
    pub fn reset_new_site_with_store(&mut self, site_store: &SiteStore) {
        self.reset_new_site();
        if let Some(tpl) = site_store.default_site_template() {
            self.load_from_session_config(tpl);
            self.name.clear();
            self.shown = self.shown_settings();
        }
    }

    /// Neither the root nor the home directory can be the bin: then everything would be in it.
    fn has_unusable_bin(&self) -> bool {
        let path = self.recycle_bin_path.trim();
        !path.is_empty() && normalize_remote_path(&format!("/{path}")) == "/"
    }

    fn apply_recycle_bin(&mut self, path: &str, deleted: bool, overwritten: bool) {
        self.recycle_bin_path = path.to_string();
        let has_bin = !path.trim().is_empty();
        self.recycle_deleted = deleted && has_bin;
        self.recycle_overwritten = overwritten && has_bin;
    }

    fn apply_aws_profile_opt(&mut self, profile: Option<&str>) {
        match profile {
            Some(p) if p.eq_ignore_ascii_case("env") => {
                self.use_aws_env = true;
                self.aws_profile.clear();
            }
            Some(p) if !p.trim().is_empty() => {
                self.use_aws_env = true;
                self.aws_profile = p.trim().to_string();
            }
            _ => {
                self.use_aws_env = false;
                self.aws_profile.clear();
            }
        }
    }

    fn apply_proxy_config(&mut self, proxy: &ProxyConfig) {
        match proxy {
            ProxyConfig::None => {
                self.proxy_kind = ProxyKind::None;
                self.proxy_host.clear();
                self.proxy_port = "1080".to_string();
                self.proxy_user.clear();
                self.proxy_pass.clear();
            }
            ProxyConfig::Socks5 {
                host,
                port,
                username,
                password,
            } => {
                self.proxy_kind = ProxyKind::Socks5;
                self.proxy_host = host.clone();
                self.proxy_port = port.to_string();
                self.proxy_user = username.clone().unwrap_or_default();
                self.proxy_pass = password.clone().unwrap_or_default();
            }
            ProxyConfig::HttpConnect {
                host,
                port,
                username,
                password,
            } => {
                self.proxy_kind = ProxyKind::HttpConnect;
                self.proxy_host = host.clone();
                self.proxy_port = port.to_string();
                self.proxy_user = username.clone().unwrap_or_default();
                self.proxy_pass = password.clone().unwrap_or_default();
            }
        }
    }

    fn apply_tunnel_config(&mut self, tunnel: Option<&SshTunnelConfig>) {
        if let Some(tunnel) = tunnel {
            self.tunnel_enabled = tunnel.enabled;
            self.tunnel_host = tunnel.host.clone();
            self.tunnel_port = tunnel.port.to_string();
            self.tunnel_user = tunnel.username.clone();
            match &tunnel.auth {
                AuthMethod::Password(pw) => {
                    self.tunnel_password = pw.clone();
                    self.tunnel_key_path.clear();
                }
                AuthMethod::PrivateKey { path, passphrase } => {
                    self.tunnel_key_path = path.to_string_lossy().into_owned();
                    self.tunnel_password = passphrase.clone().unwrap_or_default();
                }
                _ => {
                    self.tunnel_password.clear();
                    self.tunnel_key_path.clear();
                }
            }
        } else {
            self.tunnel_enabled = false;
            self.tunnel_host.clear();
            self.tunnel_port = "22".to_string();
            self.tunnel_user.clear();
            self.tunnel_password.clear();
            self.tunnel_key_path.clear();
        }
    }

    fn apply_login(&mut self, cfg: &SessionConfig) {
        self.anonymous = false;
        self.use_private_key = false;
        self.use_agent = false;
        self.password.clear();
        self.private_key_path.clear();
        self.passphrase.clear();
        self.s3_session_token.clear();
        let extra_password = || cfg.extra_password.clone().unwrap_or_default();
        match &cfg.auth {
            // Elsewhere it only means that the name and the password are not known.
            AuthMethod::Anonymous => {
                self.anonymous = has_anonymous_login(self.protocol);
            }
            AuthMethod::Password(pw) => {
                self.password = pw.clone();
            }
            AuthMethod::PrivateKey { path, passphrase } => {
                self.use_private_key = true;
                self.private_key_path = path.to_string_lossy().into_owned();
                self.passphrase = passphrase.clone().unwrap_or_default();
                self.password = extra_password();
            }
            AuthMethod::Agent => {
                self.use_agent = true;
                self.password = extra_password();
            }
            AuthMethod::AwsCredentials {
                access_key,
                secret_key,
                session_token,
            } => {
                self.username = access_key.clone();
                self.password = secret_key.clone();
                self.s3_session_token = session_token.clone().unwrap_or_default();
            }
            AuthMethod::BearerToken(tok) => {
                self.password = tok.clone();
            }
        }
    }

    pub fn load_from_session_config(&mut self, cfg: &SessionConfig) {
        self.selected_site_id = None;
        self.before_advanced = None;
        self.editing_saved_site = false;
        self.close_tree_prompt();
        self.name = cfg.name.clone();
        self.folder.clear();
        self.color_hex = cfg.color_hex.clone();
        self.protocol = cfg.protocol;
        self.host = cfg.host.clone();
        self.port = cfg.port.to_string();
        self.username = cfg.username.clone();
        self.note = cfg.note.clone();
        self.sftp_server_cmd = cfg.sftp_server_cmd.clone().unwrap_or_default();
        self.scp_shell = cfg.scp_shell.clone().unwrap_or_default();
        self.ssh_compression = cfg.ssh_compression;
        self.ssh_agent_forwarding = cfg.ssh_agent_forwarding;
        self.initial_remote_dir = cfg.initial_remote_dir.clone().unwrap_or_default();
        self.initial_local_dir = cfg
            .initial_local_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.sync_browsing_on_connect = cfg.sync_browsing_on_connect;
        self.remember_last_dir = cfg.remember_last_dir;
        let bin = &cfg.recycle_bin_path;
        self.apply_recycle_bin(bin, cfg.recycle_deleted, cfg.recycle_overwritten);
        self.keepalive_secs = cfg.keepalive_secs.to_string();
        self.timeout_secs = cfg.timeout_secs.to_string();
        self.expected_hostkey = cfg.expected_hostkey.clone().unwrap_or_default();
        self.ftp_passive = cfg.ftp_passive;
        self.ftp_post_login_cmds = cfg.ftp_post_login_cmds.join("\n");
        self.accept_invalid_certs = cfg.accept_invalid_certs;
        self.webdav_base_path = cfg.webdav_base_path.clone().unwrap_or_default();
        self.s3_region = cfg.s3_region.clone().unwrap_or_default();
        self.s3_bucket = cfg.s3_bucket.clone().unwrap_or_default();
        self.s3_endpoint = cfg.s3_endpoint.clone().unwrap_or_default();
        self.s3_path_style = cfg.s3_path_style;
        self.apply_aws_profile_opt(cfg.aws_profile.as_deref());
        self.apply_proxy_config(&cfg.proxy);
        self.apply_tunnel_config(cfg.ssh_tunnel.as_ref());
        self.apply_login(cfg);
        self.locked_secrets = LockedSecrets::default();
        self.loaded = None;
        // It is not stored anywhere.
        self.shown = serde_json::Value::Null;
    }

    pub fn load_site(&mut self, entry: &SiteEntry, vault: &Vault) {
        self.selected_site_id = Some(entry.id);
        self.before_advanced = None;
        self.editing_saved_site = false;
        self.close_tree_prompt();
        self.name = entry.name.clone();
        self.folder = entry.folder.clone();
        self.color_hex = entry.color_hex.clone();
        self.protocol = entry.protocol;
        self.host = entry.host.clone();
        self.port = entry.port.to_string();
        self.username = entry.username.clone();
        self.note = entry.note.clone();
        self.sftp_server_cmd = entry.sftp_server_cmd.clone().unwrap_or_default();
        self.scp_shell = entry.scp_shell.clone().unwrap_or_default();
        self.ssh_compression = entry.ssh_compression;
        self.ssh_agent_forwarding = entry.ssh_agent_forwarding;
        self.ftp_passive = entry.ftp_passive;
        self.ftp_post_login_cmds = entry.ftp_post_login_cmds.join("\n");
        self.accept_invalid_certs = entry.accept_invalid_certs;
        self.use_agent = entry.use_agent;
        self.initial_remote_dir = entry.initial_remote_dir.clone().unwrap_or_default();
        self.initial_local_dir = entry
            .initial_local_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.sync_browsing_on_connect = entry.sync_browsing_on_connect;
        self.remember_last_dir = entry.remember_last_dir;
        let bin = &entry.recycle_bin_path;
        self.apply_recycle_bin(bin, entry.recycle_deleted, entry.recycle_overwritten);
        self.webdav_base_path = entry.webdav_base_path.clone().unwrap_or_default();
        self.s3_region = entry.s3_region.clone().unwrap_or_default();
        self.s3_bucket = entry.s3_bucket.clone().unwrap_or_default();
        self.s3_endpoint = entry.s3_endpoint.clone().unwrap_or_default();
        self.s3_path_style = entry.s3_path_style;
        self.apply_aws_profile_opt(entry.aws_profile.as_deref());
        self.keepalive_secs = entry.keepalive_secs.to_string();
        self.timeout_secs = entry.timeout_secs.to_string();
        self.expected_hostkey = entry.expected_hostkey.clone().unwrap_or_default();

        let (cfg, locked) = entry.to_session_config_partial(vault);
        self.apply_proxy_config(&cfg.proxy);
        self.apply_tunnel_config(cfg.ssh_tunnel.as_ref());
        self.apply_login(&cfg);
        self.locked_secrets = locked;
        self.loaded = Some(LoadedSite {
            id: entry.id,
            stored: to_json(entry),
        });
        self.shown = self.shown_settings();
    }

    /// The settings in the form by name.
    fn shown_settings(&self) -> serde_json::Value {
        let mut shown = to_json(&self.build_config());
        shown["folder"] = self.folder.trim().trim_matches('/').into();
        shown
    }

    /// Shows the selected site as it is in the store by now, unless the user is editing it.
    pub fn follow_store(&mut self, store: &SiteStore, vault: &Vault) {
        let Some(id) = self.selected_site_id.filter(|_| !self.editing_saved_site) else {
            return;
        };
        let Some(site) = find_site(store, id) else {
            // Deleted in another window. The form has the settings still, as those of a new site.
            self.selected_site_id = None;
            return;
        };
        if self.loaded.as_ref().is_some_and(|l| l.id == id && l.stored == to_json(site)) {
            return;
        }
        let prompt = (
            std::mem::take(&mut self.tree_prompt),
            std::mem::take(&mut self.tree_prompt_input),
            self.prompt_needs_focus,
        );
        self.load_site(site, vault);
        (self.tree_prompt, self.tree_prompt_input, self.prompt_needs_focus) = prompt;
    }

    /// Takes the locked secrets from the store again, as they may have got another key.
    pub fn renew_locked_secrets(&mut self, store: &SiteStore) {
        if self.locked_secrets.is_empty() {
            return;
        }
        let Some(loaded) = &self.loaded else {
            return;
        };
        let Some(site) = find_site(store, loaded.id) else {
            return;
        };
        let now = to_json(site);
        let same_login = ["protocol", "host", "port", "username", "auth_kind"]
            .iter()
            .all(|field| loaded.stored[*field] == now[*field]);
        if !same_login {
            return;
        }
        // A locked vault leaves every secret the way it is stored.
        let (_, stored) = site.to_session_config_partial(&Vault::new_locked());
        let renew = |locked: &mut Option<EncryptedBlob>, stored: Option<EncryptedBlob>| {
            if locked.is_some() && stored.is_some() {
                *locked = stored;
            }
        };
        let locked = &mut self.locked_secrets;
        renew(&mut locked.password, stored.password);
        renew(&mut locked.passphrase, stored.passphrase);
        renew(&mut locked.s3_session_token, stored.s3_session_token);
        renew(&mut locked.proxy_password, stored.proxy_password);
        renew(&mut locked.tunnel_secret, stored.tunnel_secret);
    }

    /// Fill in the locked secrets that `vault` can decrypt by now. Values typed meanwhile win.
    pub fn open_locked_secrets(&mut self, vault: &Vault) {
        if self.locked_secrets.is_empty() || !vault.is_unlocked() {
            return;
        }
        let open = |blob: &mut Option<EncryptedBlob>, field: &mut String| {
            if let Some(plain) = blob.as_ref().and_then(|b| vault.decrypt(b).ok()) {
                if field.is_empty() {
                    *field = plain;
                }
                *blob = None;
            }
        };
        self.fill_in(|form| {
            let locked = &mut form.locked_secrets;
            open(&mut locked.password, &mut form.password);
            open(&mut locked.passphrase, &mut form.passphrase);
            open(&mut locked.s3_session_token, &mut form.s3_session_token);
            open(&mut locked.proxy_password, &mut form.proxy_pass);
            open(&mut locked.tunnel_secret, &mut form.tunnel_password);
        });
    }

    /// Names the sites that were left out as a stored secret cannot be read.
    fn set_status_unreadable(&mut self, txt: &UiText, sites: &[String]) {
        self.set_status_err(format!("{} {}", txt.vault_unreadable_sites, join_names(sites)));
    }

    /// Config to open a session with. If a stored secret cannot be read, returns `None` and requests
    /// the password for it, so that no empty password is sent.
    fn config_to_open(
        &mut self,
        site_store: &mut SiteStore,
        vault: &mut Vault,
        task: &LoginTask,
        txt: &UiText,
    ) -> Option<Box<SessionConfig>> {
        for vault_checked in [false, true] {
            self.renew_locked_secrets(site_store);
            self.open_locked_secrets(vault);
            let cfg = self.build_config();
            // The key or the agent may do without the password that nobody can read.
            if self.locked_secrets.missing_in(&cfg).is_empty()
                || (vault_checked && self.locked_secrets.only_extra_password(&cfg))
            {
                return Some(Box::new(cfg));
            }
            if !vault_checked && !vault_is_open(self, site_store, vault, task, txt) {
                return None;
            }
        }
        self.vault_request = Some((VaultReason::OtherKey, task.clone()));
        None
    }

    /// Takes another protocol. As in the original, the port goes with it only while it is the
    /// default one of the protocol before, so a port of the user stays.
    fn choose_protocol(&mut self, protocol: Protocol) {
        let port = self.port.trim();
        if port.is_empty() || port.parse() == Ok(self.protocol.default_port()) {
            self.port = protocol.default_port().to_string();
        }
        self.protocol = protocol;
    }

    fn is_anonymous(&self) -> bool {
        self.anonymous && has_anonymous_login(self.protocol)
    }

    /// The settings as defaults of new sites. That there is no user name says nothing there.
    fn template_config(&self) -> SessionConfig {
        let mut config = self.build_config();
        if !self.is_anonymous() && matches!(config.auth, AuthMethod::Anonymous) {
            config.auth = AuthMethod::Password(String::new());
        }
        config
    }

    pub fn build_config(&self) -> SessionConfig {
        let port = self
            .port
            .trim()
            .parse::<u16>()
            .unwrap_or_else(|_| self.protocol.default_port());

        // Keys win over the environment, so those that were typed before are left out.
        let uses_aws_env = self.protocol == Protocol::S3 && self.use_aws_env;
        let username = if uses_aws_env || self.is_anonymous() {
            String::new()
        } else {
            self.username.trim().to_string()
        };
        let is_ssh = is_ssh(self.protocol);
        let auth = if uses_aws_env {
            AuthMethod::AwsCredentials {
                access_key: String::new(),
                secret_key: String::new(),
                session_token: None,
            }
        } else if self.protocol == Protocol::S3 {
            AuthMethod::AwsCredentials {
                access_key: username.clone(),
                secret_key: self.password.clone(),
                session_token: (!self.s3_session_token.trim().is_empty())
                    .then(|| self.s3_session_token.trim().to_string()),
            }
        } else if self.is_anonymous() {
            AuthMethod::Anonymous
        } else if is_ssh && self.use_private_key && !self.private_key_path.trim().is_empty() {
            AuthMethod::PrivateKey {
                path: PathBuf::from(self.private_key_path.trim()),
                passphrase: (!self.passphrase.is_empty()).then(|| self.passphrase.clone()),
            }
        } else if is_ssh && self.use_agent {
            AuthMethod::Agent
        } else if !is_ssh
            && username.is_empty()
            && self.password.is_empty()
            && self.locked_secrets.password.is_none()
        {
            AuthMethod::Anonymous
        } else {
            AuthMethod::Password(self.password.clone())
        };
        let has_extra_password =
            matches!(auth, AuthMethod::PrivateKey { .. } | AuthMethod::Agent)
                && !self.password.is_empty();

        let proxy_port = self.proxy_port.trim().parse::<u16>().unwrap_or(1080);
        let proxy_user =
            (!self.proxy_user.trim().is_empty()).then(|| self.proxy_user.trim().to_string());
        let proxy_pass = (!self.proxy_pass.is_empty()).then(|| self.proxy_pass.clone());
        let proxy = match self.proxy_kind {
            ProxyKind::None => ProxyConfig::None,
            ProxyKind::Socks5 => ProxyConfig::Socks5 {
                host: self.proxy_host.trim().to_string(),
                port: proxy_port,
                username: proxy_user,
                password: proxy_pass,
            },
            ProxyKind::HttpConnect => ProxyConfig::HttpConnect {
                host: self.proxy_host.trim().to_string(),
                port: proxy_port,
                username: proxy_user,
                password: proxy_pass,
            },
        };

        let ssh_tunnel = if self.tunnel_enabled && !self.tunnel_host.trim().is_empty() {
            let t_port = self.tunnel_port.trim().parse::<u16>().unwrap_or(22);
            let t_auth = if !self.tunnel_key_path.trim().is_empty() {
                AuthMethod::PrivateKey {
                    path: PathBuf::from(self.tunnel_key_path.trim()),
                    passphrase: (!self.tunnel_password.is_empty())
                        .then(|| self.tunnel_password.clone()),
                }
            } else if !self.tunnel_password.is_empty()
                || self.locked_secrets.tunnel_secret.is_some()
            {
                AuthMethod::Password(self.tunnel_password.clone())
            } else {
                AuthMethod::Agent
            };
            Some(SshTunnelConfig {
                enabled: true,
                host: self.tunnel_host.trim().to_string(),
                port: t_port,
                username: self.tunnel_user.trim().to_string(),
                auth: t_auth,
            })
        } else {
            None
        };

        let ftp_post_login_cmds: Vec<String> = self
            .ftp_post_login_cmds
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToString::to_string)
            .collect();

        let aws_profile = uses_aws_env.then(|| match self.aws_profile.trim() {
            "" => "env".to_string(),
            name => name.to_string(),
        });

        let has_bin = !self.recycle_bin_path.trim().is_empty();

        SessionConfig {
            name: self.name.trim().to_string(),
            protocol: self.protocol,
            host: self.host.trim().to_string(),
            port,
            username,
            auth,
            extra_password: has_extra_password.then(|| self.password.clone()),
            initial_remote_dir: (!self.initial_remote_dir.trim().is_empty())
                .then(|| self.initial_remote_dir.trim().to_string()),
            initial_local_dir: (!self.initial_local_dir.trim().is_empty())
                .then(|| PathBuf::from(self.initial_local_dir.trim())),
            keepalive_secs: self.keepalive_secs.trim().parse::<u64>().unwrap_or(30),
            timeout_secs: self.timeout_secs.trim().parse::<u64>().unwrap_or(30),
            proxy,
            ftp_passive: self.ftp_passive,
            accept_invalid_certs: self.accept_invalid_certs,
            expected_hostkey: (!self.expected_hostkey.trim().is_empty())
                .then(|| self.expected_hostkey.trim().to_string()),
            webdav_base_path: (!self.webdav_base_path.trim().is_empty())
                .then(|| self.webdav_base_path.trim().to_string()),
            s3_region: (!self.s3_region.trim().is_empty())
                .then(|| self.s3_region.trim().to_string()),
            s3_bucket: (!self.s3_bucket.trim().is_empty())
                .then(|| self.s3_bucket.trim().to_string()),
            s3_endpoint: (!self.s3_endpoint.trim().is_empty())
                .then(|| self.s3_endpoint.trim().to_string()),
            s3_path_style: self.s3_path_style,
            ssh_tunnel,
            note: self.note.clone(),
            sftp_server_cmd: (!self.sftp_server_cmd.trim().is_empty())
                .then(|| self.sftp_server_cmd.trim().to_string()),
            scp_shell: (!self.scp_shell.trim().is_empty())
                .then(|| self.scp_shell.trim().to_string()),
            ssh_compression: self.ssh_compression,
            ssh_agent_forwarding: self.ssh_agent_forwarding,
            ftp_post_login_cmds,
            sync_browsing_on_connect: self.sync_browsing_on_connect,
            remember_last_dir: self.remember_last_dir,
            color_hex: self.color_hex.clone(),
            aws_profile,
            // The boxes stay checked while another path is being typed.
            recycle_deleted: self.recycle_deleted && has_bin,
            recycle_overwritten: self.recycle_overwritten && has_bin,
            recycle_bin_path: self.recycle_bin_path.trim().to_string(),
        }
    }
}

pub enum LoginAction {
    None,
    Connect(Box<SessionConfig>),
    ConnectMultiple(Vec<(Option<Uuid>, SessionConfig)>),
    OpenPreferences,
    OpenTransferSettings,
    OpenSshTerminal(Box<SessionConfig>),
    OpenSshTerminalMultiple(Vec<SessionConfig>),
    OpenGenerateUrl(Box<SessionConfig>),
    OpenCleanup,
    OpenWorkspace(WorkspaceEntry),
    OpenAbout,
    OpenLoggingPreferences,
    Import(ImportKind),
    /// `true` for everything that is configured, `false` for the sites only.
    Export(bool),
    /// Unlock the vault with this Master Password.
    Unlock(String),
    SetShowLoginOnStartup(bool),
}

enum SiteTreeCtxAction {
    // Menu A: Saved Site
    SiteLogin(SiteEntry),
    SiteOpenSsh(SiteEntry),
    SiteEdit(SiteEntry),
    SiteDelete { id: Uuid, name: String },
    SiteRename { id: Uuid, name: String },
    SiteDuplicate(Uuid),
    SiteCloneNew(SiteEntry),
    SiteMoveFolder { id: Uuid, folder: String },
    SiteGenerateUrl(SiteEntry),
    SiteCopyUrl(SiteEntry),
    SiteDesktopShortcut(Uuid),
    // Menu B: Folder
    FolderLoginAll(String),
    FolderOpenSshAll(String),
    FolderNewSite(String),
    FolderRename(String),
    FolderDelete { folder: String, count: usize },
    FolderNewSubfolder(String),
    // New Site
    NewSiteLogin,
    NewSiteOpenSsh,
    NewSiteSave,
    NewSiteReset,
    NewSitePasteUrl,
    NewSiteGenerateUrl,
    // Workspaces
    WorkspaceOpen(WorkspaceEntry),
    WorkspaceRename { id: Uuid, name: String },
    WorkspaceDelete { id: Uuid, name: String },
    // Shared
    NewFolder,
    FindSite,
}

fn folder_matches(candidate: &str, target: &str) -> bool {
    let c = candidate.trim().trim_matches('/');
    let t = target.trim().trim_matches('/');
    if t.is_empty() {
        return false;
    }
    c == t || c.starts_with(&format!("{t}/"))
}

fn remove_folder_from_extra(extra_folders: &mut Vec<String>, target: &str) {
    extra_folders.retain(|f| !folder_matches(f, target));
}

fn rename_folder_in_extra(extra_folders: &mut Vec<String>, old_folder: &str, new_folder: &str) {
    let old_f = old_folder.trim().trim_matches('/');
    let new_f = new_folder.trim().trim_matches('/');
    let prefix = format!("{old_f}/");
    for f in extra_folders.iter_mut() {
        if f == old_f {
            *f = new_f.to_string();
        } else if let Some(rest) = f.strip_prefix(&prefix) {
            *f = format!("{new_f}/{rest}");
        }
    }
    let mut seen = BTreeSet::new();
    extra_folders.retain(|f| seen.insert(f.clone()));
}

/// Saves the sites and shows `done`, or what is in the way. Returns whether they are saved.
fn save_sites(
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    txt: &UiText,
    done: &str,
) -> bool {
    match site_dialogs::save_sites(site_store, vault) {
        Ok(()) => {
            form.set_status_ok(done);
            return true;
        }
        Err(StorageError::MasterPasswordChanged) => {
            form.vault_request =
                Some((VaultReason::Changed, LoginTask::SaveSites(done.to_string())));
        }
        Err(e) => {
            let reason = storage_error_text(&e, txt);
            form.set_status_err(format!("{} {reason}", txt.err_save_prefix));
        }
    }
    false
}

/// Whether the vault is open. If it is not, requests the password, after which `task` is repeated.
fn vault_is_open(
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    task: &LoginTask,
    txt: &UiText,
) -> bool {
    match open_vault(site_store, vault) {
        Ok(None) => return true,
        Ok(Some(reason)) => form.vault_request = Some((reason, task.clone())),
        Err(e) => form.set_status_err(storage_error_text(&e, txt)),
    }
    false
}

/// Puts the site of the form into the list and saves it. Returns whether the list has it. Until
/// then nothing is changed, neither in the list nor in the form.
fn save_form_site(
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    task: &LoginTask,
    txt: &UiText,
) -> bool {
    // Another window may have changed the site or the Master Password. If the file cannot be read,
    // saving tells about it.
    let _ = site_store.reload();
    let cfg = form.build_config();
    let folder = form.folder.trim().trim_matches('/').to_string();
    let shown = form.shown_settings();
    let mut vault_ready = vault.is_unlocked() && !site_store.vault_outdated();
    let entry = loop {
        form.renew_locked_secrets(site_store);
        match SiteEntry::from_config_keeping(&cfg, &folder, vault, &form.locked_secrets) {
            Ok(mut entry) => {
                if let Some(id) = form.selected_site_id {
                    entry.id = id;
                    if let Some(prev) = find_site(site_store, id) {
                        entry.bookmarks = prev.bookmarks.clone();
                        entry.location_profiles = prev.location_profiles.clone();
                        if form.loaded.as_ref().is_some_and(|l| l.id == id) {
                            entry = keep_untouched(entry, &form.shown, &shown, prev);
                        }
                    }
                }
                let stored = |secret| {
                    site_store.list().iter().any(|s| secrets_of(s).any(|known| known == secret))
                };
                if vault_ready || secrets_of(&entry).all(stored) {
                    break entry;
                }
            }
            Err(StorageError::VaultLocked) if !vault_ready => {}
            Err(e) => {
                let reason = storage_error_text(&e, txt);
                form.set_status_err(format!("{} {reason}", txt.err_save_prefix));
                return false;
            }
        }
        if !vault_is_open(form, site_store, vault, task, txt) {
            return false;
        }
        vault_ready = true;
    };

    let id = entry.id;
    let changed_elsewhere = match (find_site(site_store, id), &form.loaded) {
        (Some(prev), Some(loaded)) => loaded.id == id && loaded.stored != to_json(prev),
        _ => false,
    };
    if let Err(e) = site_store.upsert(entry.clone()) {
        let reason = storage_error_text(&e, txt);
        form.set_status_err(format!("{} {reason}", txt.err_save_prefix));
        return false;
    }
    form.folder = folder;
    form.name = entry.name.clone();
    // A retyped secret has replaced its locked value for good. The site can also have some that the
    // form makes no use of.
    form.locked_secrets = entry.to_session_config_partial(vault).1;
    form.selected_site_id = Some(id);
    form.editing_saved_site = false;
    // Otherwise `follow_store` puts the changes of the other window into the form.
    if !changed_elsewhere {
        form.loaded = Some(LoadedSite {
            id,
            stored: to_json(&entry),
        });
        form.shown = form.shown_settings();
    }
    save_sites(form, site_store, vault, txt, txt.login_msg_saved);
    true
}

/// Configs of the sites that can be opened, and names of those with a secret that cannot be read.
fn site_configs_to_open(
    sites: &[SiteEntry],
    vault: &Vault,
) -> (Vec<(Option<Uuid>, SessionConfig)>, Vec<String>) {
    let mut ready = Vec::new();
    let mut unreadable = Vec::new();
    for site in sites {
        match site.to_session_config(vault) {
            Ok(cfg) => ready.push((Some(site.id), cfg)),
            Err(_) => unreadable.push(site.name.clone()),
        }
    }
    (ready, unreadable)
}

/// Configs of stored sites. While the vault is locked there are none, and `task` is repeated after
/// the Master Password was entered. Sites with an unreadable secret are left out and named.
fn stored_sites_to_open(
    ids: &[Uuid],
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    task: &LoginTask,
    txt: &UiText,
) -> Vec<(Option<Uuid>, SessionConfig)> {
    let sites = |store: &SiteStore| -> Vec<SiteEntry> {
        ids.iter().filter_map(|id| find_site(store, *id)).cloned().collect()
    };
    if sites(site_store).is_empty() {
        if !ids.is_empty() {
            form.set_status_err(txt.err_site_gone);
        }
        return Vec::new();
    }
    let (mut ready, mut unreadable) = site_configs_to_open(&sites(site_store), vault);
    if !unreadable.is_empty() {
        if !vault_is_open(form, site_store, vault, task, txt) {
            return Vec::new();
        }
        (ready, unreadable) = site_configs_to_open(&sites(site_store), vault);
    }
    if !unreadable.is_empty() {
        if ids.len() == 1 {
            form.vault_request = Some((VaultReason::OtherKey, task.clone()));
        } else {
            form.set_status_unreadable(txt, &unreadable);
        }
    }
    ready
}

/// Take out of `ws` the tabs whose site has a secret that cannot be decrypted, and return the names
/// of those sites. Opening such a tab would fall back to its URL, i.e. to an empty password.
fn take_locked_workspace_tabs(
    ws: &mut WorkspaceEntry,
    site_store: &SiteStore,
    vault: &Vault,
) -> Vec<String> {
    let mut locked = Vec::new();
    ws.tabs.retain(|tab| {
        let site = tab
            .site_id
            .and_then(|id| site_store.list().iter().find(|s| s.id == id))
            .or_else(|| site_store.find_by_name(&tab.site_name));
        match site {
            Some(site) if site.to_session_config(vault).is_err() => {
                locked.push(site.name.clone());
                false
            }
            _ => true,
        }
    });
    locked
}

/// Does `task`, or requests the password that it needs in `form.vault_request`.
pub fn run_login_task(
    task: LoginTask,
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    txt: &UiText,
) -> LoginAction {
    match &task {
        LoginTask::Connect => {
            if let Some(cfg) = form.config_to_open(site_store, vault, &task, txt) {
                form.open = false;
                if form.selected_site_id.is_none() {
                    // The tab has the settings from now on, and can save them as a site.
                    form.shown = form.shown_settings();
                }
                return LoginAction::Connect(cfg);
            }
        }
        LoginTask::OpenSsh => {
            if let Some(cfg) = form.config_to_open(site_store, vault, &task, txt) {
                return LoginAction::OpenSshTerminal(cfg);
            }
        }
        LoginTask::GenerateUrl => {
            if let Some(cfg) = form.config_to_open(site_store, vault, &task, txt) {
                return LoginAction::OpenGenerateUrl(cfg);
            }
        }
        LoginTask::Save => {
            save_form_site(form, site_store, vault, &task, txt);
        }
        LoginTask::SaveAs(name) => {
            let before = (
                std::mem::replace(&mut form.name, name.clone()),
                form.selected_site_id.take(),
            );
            if save_form_site(form, site_store, vault, &task, txt) {
                form.close_tree_prompt();
            } else {
                (form.name, form.selected_site_id) = before;
            }
        }
        LoginTask::SiteOpenSsh(id) => {
            let ready = stored_sites_to_open(&[*id], form, site_store, vault, &task, txt);
            if let Some((_, cfg)) = ready.into_iter().next() {
                return LoginAction::OpenSshTerminal(Box::new(cfg));
            }
        }
        LoginTask::SiteGenerateUrl(id) => {
            let ready = stored_sites_to_open(&[*id], form, site_store, vault, &task, txt);
            if let Some((_, cfg)) = ready.into_iter().next() {
                return LoginAction::OpenGenerateUrl(Box::new(cfg));
            }
        }
        LoginTask::FolderConnect(folder) => {
            let ids: Vec<Uuid> = site_store.sites_in_folder(folder).iter().map(|s| s.id).collect();
            let batch = stored_sites_to_open(&ids, form, site_store, vault, &task, txt);
            if !batch.is_empty() {
                // Stay open to show which sites were left out.
                form.open = batch.len() != ids.len();
                return LoginAction::ConnectMultiple(batch);
            }
        }
        LoginTask::FolderOpenSsh(folder) => {
            let ids: Vec<Uuid> = site_store
                .sites_in_folder(folder)
                .iter()
                .filter(|s| matches!(s.protocol, Protocol::Sftp | Protocol::Scp))
                .map(|s| s.id)
                .collect();
            let batch = stored_sites_to_open(&ids, form, site_store, vault, &task, txt);
            if !batch.is_empty() {
                let cfgs = batch.into_iter().map(|(_, cfg)| cfg).collect();
                return LoginAction::OpenSshTerminalMultiple(cfgs);
            }
        }
        LoginTask::OpenWorkspace(id) => {
            for vault_checked in [false, true] {
                let Some(mut ws) = site_store.find_workspace_by_id(*id).cloned() else {
                    form.set_status_err(txt.err_site_gone);
                    break;
                };
                let locked = take_locked_workspace_tabs(&mut ws, site_store, vault);
                if locked.is_empty() {
                    form.open = false;
                    return LoginAction::OpenWorkspace(ws);
                }
                if !vault_checked {
                    if !vault_is_open(form, site_store, vault, &task, txt) {
                        break;
                    }
                    continue;
                }
                form.set_status_unreadable(txt, &locked);
                if !ws.tabs.is_empty() {
                    return LoginAction::OpenWorkspace(ws);
                }
            }
        }
        LoginTask::SaveSites(done) => {
            save_sites(form, site_store, vault, txt, done);
        }
    }
    LoginAction::None
}

/// Placeholder that shows a secret is stored although the field is empty.
fn locked_secret_hint(secret: &Option<EncryptedBlob>) -> &'static str {
    if secret.is_some() {
        "••••••••"
    } else {
        ""
    }
}

/// Name, arguments and description of a shortcut that opens `site`, one of `sites`.
fn site_shortcut(site: &SiteEntry, sites: &[SiteEntry]) -> (String, String, String) {
    let file_name =
        |site: &SiteEntry| rscp_win_shell::sanitize_shortcut_name(&site.name).to_lowercase();
    let full_name = site.full_name();
    // The shortcut of another site would be replaced.
    let is_taken =
        sites.iter().any(|other| other.id != site.id && file_name(other) == file_name(site));
    let name = if is_taken && !site.folder.is_empty() {
        format!("{} ({})", site.name, site.folder)
    } else {
        site.name.clone()
    };
    let args = format!("--site {}", rscp_win_shell::quote_windows_cmdline_arg(&full_name));
    (name, args, format!("RustSCP - {full_name}"))
}

fn create_site_desktop_shortcut(
    id: Uuid,
    form: &mut LoginFormState,
    site_store: &SiteStore,
    txt: &UiText,
) {
    let Some(site) = find_site(site_store, id) else {
        form.set_status_err(txt.err_site_gone);
        return;
    };
    let (name, args, desc) = site_shortcut(site, site_store.list());
    match std::env::current_exe() {
        Ok(exe) => match rscp_win_shell::create_desktop_shortcut(&name, &exe, &args, &desc) {
            Ok(_) => form.set_status_ok(txt.site_msg_shortcut_created),
            Err(e) => form.set_status_err(format!("{} {e}", txt.err_shortcut_prefix)),
        },
        Err(e) => form.set_status_err(format!("{} {e}", txt.err_shortcut_prefix)),
    }
}

fn trigger_paste_session_url(form: &mut LoginFormState, txt: &UiText) {
    let clip = rscp_win_shell::read_clipboard_text().unwrap_or_default();
    let parsed = (!clip.trim().is_empty())
        .then(|| parse_session_url(&clip).ok())
        .flatten();
    match parsed {
        Some(cfg) => form.open_with(cfg, Some(txt.site_msg_url_pasted)),
        None => form.open_tree_prompt(LoginTreePrompt::PasteSessionUrl, clip),
    }
}

fn render_site_context_menu(
    ui: &mut egui::Ui,
    txt: &UiText,
    site: &SiteEntry,
) -> Option<SiteTreeCtxAction> {
    let mut act = None;
    let is_ssh = matches!(site.protocol, Protocol::Sftp | Protocol::Scp);
    if icons::menu_item(ui, IconKind::Connect, txt.site_ctx_login, "Enter", true).clicked() {
        act = Some(SiteTreeCtxAction::SiteLogin(site.clone()));
    }
    if icons::menu_item(
        ui,
        IconKind::TerminalSsh,
        txt.act_open_ssh_terminal,
        "Ctrl+P",
        is_ssh,
    )
    .clicked()
    {
        act = Some(SiteTreeCtxAction::SiteOpenSsh(site.clone()));
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::Edit, txt.site_ctx_edit, "", true).clicked() {
        act = Some(SiteTreeCtxAction::SiteEdit(site.clone()));
    }
    if icons::menu_item(ui, IconKind::Delete, txt.login_delete_site, "Del", true).clicked() {
        act = Some(SiteTreeCtxAction::SiteDelete {
            id: site.id,
            name: site.name.clone(),
        });
    }
    if icons::menu_item(ui, IconKind::Rename, txt.login_rename_site, "F2", true).clicked() {
        act = Some(SiteTreeCtxAction::SiteRename {
            id: site.id,
            name: site.name.clone(),
        });
    }
    if icons::menu_item(ui, IconKind::Duplicate, txt.login_duplicate_site, "", true).clicked() {
        act = Some(SiteTreeCtxAction::SiteDuplicate(site.id));
    }
    if icons::menu_item(ui, IconKind::TabNew, txt.site_ctx_clone_new, "", true).clicked() {
        act = Some(SiteTreeCtxAction::SiteCloneNew(site.clone()));
    }
    if icons::menu_item(ui, IconKind::FolderOpen, txt.site_ctx_move_folder, "", true).clicked() {
        act = Some(SiteTreeCtxAction::SiteMoveFolder {
            id: site.id,
            folder: site.folder.clone(),
        });
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::GenerateUrl, txt.act_generate_url, "", true).clicked() {
        act = Some(SiteTreeCtxAction::SiteGenerateUrl(site.clone()));
    }
    if icons::menu_item(ui, IconKind::Clipboard, txt.site_ctx_copy_url, "", true).clicked() {
        act = Some(SiteTreeCtxAction::SiteCopyUrl(site.clone()));
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::NewFolder, txt.site_ctx_new_folder, "", true).clicked() {
        act = Some(SiteTreeCtxAction::NewFolder);
    }
    if icons::menu_item(
        ui,
        IconKind::ExternalOpen,
        txt.site_ctx_desktop_shortcut,
        "",
        true,
    )
    .clicked()
    {
        act = Some(SiteTreeCtxAction::SiteDesktopShortcut(site.id));
    }
    if icons::menu_item(ui, IconKind::Find, txt.site_ctx_find_site, "Ctrl+F", true).clicked() {
        act = Some(SiteTreeCtxAction::FindSite);
    }
    act
}

fn render_folder_context_menu(
    ui: &mut egui::Ui,
    txt: &UiText,
    folder_name: &str,
    items_count: usize,
    has_ssh: bool,
) -> Option<SiteTreeCtxAction> {
    let mut act = None;
    let login_all_label = format!("{} ({})", txt.site_ctx_login_all, items_count);
    if icons::menu_item(
        ui,
        IconKind::Connect,
        &login_all_label,
        "Enter",
        items_count > 0,
    )
    .clicked()
    {
        act = Some(SiteTreeCtxAction::FolderLoginAll(folder_name.to_string()));
    }
    if icons::menu_item(
        ui,
        IconKind::TerminalSsh,
        txt.site_ctx_open_ssh_all,
        "Ctrl+P",
        has_ssh,
    )
    .clicked()
    {
        act = Some(SiteTreeCtxAction::FolderOpenSshAll(folder_name.to_string()));
    }
    ui.separator();
    if icons::menu_item(
        ui,
        IconKind::TabNew,
        txt.site_ctx_new_site_in_folder,
        "",
        true,
    )
    .clicked()
    {
        act = Some(SiteTreeCtxAction::FolderNewSite(folder_name.to_string()));
    }
    if icons::menu_item(ui, IconKind::Rename, txt.site_ctx_rename_folder, "F2", true).clicked() {
        act = Some(SiteTreeCtxAction::FolderRename(folder_name.to_string()));
    }
    if icons::menu_item(
        ui,
        IconKind::Delete,
        txt.site_ctx_delete_folder,
        "Del",
        true,
    )
    .clicked()
    {
        act = Some(SiteTreeCtxAction::FolderDelete {
            folder: folder_name.to_string(),
            count: items_count,
        });
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::NewFolder, txt.site_ctx_new_folder, "", true).clicked() {
        act = Some(SiteTreeCtxAction::FolderNewSubfolder(
            folder_name.to_string(),
        ));
    }
    if icons::menu_item(ui, IconKind::Find, txt.site_ctx_find_site, "Ctrl+F", true).clicked() {
        act = Some(SiteTreeCtxAction::FindSite);
    }
    act
}

fn render_new_site_context_menu(
    ui: &mut egui::Ui,
    txt: &UiText,
    can_connect: bool,
    can_ssh: bool,
) -> Option<SiteTreeCtxAction> {
    let mut act = None;
    if icons::menu_item(ui, IconKind::Connect, txt.site_ctx_login, "Enter", can_connect).clicked() {
        act = Some(SiteTreeCtxAction::NewSiteLogin);
    }
    if icons::menu_item(
        ui,
        IconKind::TerminalSsh,
        txt.act_open_ssh_terminal,
        "Ctrl+P",
        can_ssh,
    )
    .clicked()
    {
        act = Some(SiteTreeCtxAction::NewSiteOpenSsh);
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::Save, txt.btn_save, "", true).clicked() {
        act = Some(SiteTreeCtxAction::NewSiteSave);
    }
    if icons::menu_item(ui, IconKind::Refresh, txt.site_ctx_reset, "", true).clicked() {
        act = Some(SiteTreeCtxAction::NewSiteReset);
    }
    if icons::menu_item(
        ui,
        IconKind::Clipboard,
        txt.site_ctx_paste_url,
        "Ctrl+V",
        true,
    )
    .clicked()
    {
        act = Some(SiteTreeCtxAction::NewSitePasteUrl);
    }
    if icons::menu_item(ui, IconKind::GenerateUrl, txt.act_generate_url, "", true).clicked() {
        act = Some(SiteTreeCtxAction::NewSiteGenerateUrl);
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::NewFolder, txt.site_ctx_new_folder, "", true).clicked() {
        act = Some(SiteTreeCtxAction::NewFolder);
    }
    if icons::menu_item(ui, IconKind::Find, txt.site_ctx_find_site, "Ctrl+F", true).clicked() {
        act = Some(SiteTreeCtxAction::FindSite);
    }
    act
}

fn render_workspace_context_menu(
    ui: &mut egui::Ui,
    txt: &UiText,
    ws: &WorkspaceEntry,
) -> Option<SiteTreeCtxAction> {
    let mut act = None;
    if icons::menu_item(ui, IconKind::Connect, txt.ws_open, "Enter", true).clicked() {
        act = Some(SiteTreeCtxAction::WorkspaceOpen(ws.clone()));
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::Rename, txt.ws_rename, "F2", true).clicked() {
        act = Some(SiteTreeCtxAction::WorkspaceRename {
            id: ws.id,
            name: ws.name.clone(),
        });
    }
    if icons::menu_item(ui, IconKind::Delete, txt.ws_delete, "Del", true).clicked() {
        act = Some(SiteTreeCtxAction::WorkspaceDelete {
            id: ws.id,
            name: ws.name.clone(),
        });
    }
    act
}

fn folder_header_row(
    ui: &mut egui::Ui,
    folder_name: &str,
    dnd_hovered: bool,
) -> egui::Response {
    let width = ui.available_width().max(100.0);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 20.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let clip = rect.intersect(ui.clip_rect());
        let painter = ui.painter_at(clip);
        if dnd_hovered {
            let fill = if ui.visuals().dark_mode {
                Color32::from_rgb(9, 71, 113)
            } else {
                Color32::from_rgb(204, 232, 255)
            };
            painter.rect(
                rect,
                egui::CornerRadius::same(2),
                fill,
                egui::Stroke::new(1.5, Color32::from_rgb(0, 120, 215)),
                egui::StrokeKind::Inside,
            );
        } else if response.hovered() {
            painter.rect_filled(
                rect,
                egui::CornerRadius::same(2),
                ui.visuals().widgets.hovered.bg_fill,
            );
        }
        let icon_rect = egui::Rect::from_min_size(
            egui::pos2((rect.min.x + 2.0).round(), (rect.center().y - 7.0).round()),
            egui::vec2(14.0, 14.0),
        );
        icons::paint_icon(&painter, icon_rect, IconKind::Folder);

        let text_clip = egui::Rect::from_min_max(
            egui::pos2(rect.min.x + 20.0, rect.min.y),
            egui::pos2(rect.max.x - 4.0, rect.max.y),
        )
        .intersect(clip);
        let text_painter = ui.painter_at(text_clip);
        let font_id = egui::TextStyle::Body.resolve(ui.style());
        let color = ui.visuals().strong_text_color();
        let galley = text_painter.layout_no_wrap(folder_name.to_owned(), font_id, color);
        let text_pos = egui::pos2(
            (rect.min.x + 20.0).round(),
            (rect.center().y - galley.size().y * 0.5).round(),
        );
        text_painter.galley(text_pos, galley, color);
    }
    response
}

#[derive(Default)]
struct FolderTreeNode {
    subfolders: BTreeMap<String, FolderTreeNode>,
    sites: Vec<SiteEntry>,
}

impl FolderTreeNode {
    fn insert_folder_path(&mut self, path: &str) {
        let mut cur = self;
        for seg in path.split('/').map(str::trim).filter(|s| !s.is_empty()) {
            cur = cur.subfolders.entry(seg.to_string()).or_default();
        }
    }

    fn insert_site(&mut self, folder: &str, site: SiteEntry) {
        let mut cur = self;
        for seg in folder.split('/').map(str::trim).filter(|s| !s.is_empty()) {
            cur = cur.subfolders.entry(seg.to_string()).or_default();
        }
        cur.sites.push(site);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_folder_tree_node(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    node: &FolderTreeNode,
    parent_path: &str,
    depth: usize,
    selected_site_id: Option<Uuid>,
    site_store: &SiteStore,
    txt: &UiText,
    clicked_site: &mut Option<SiteEntry>,
    double_clicked_site: &mut Option<SiteEntry>,
    ctx_action: &mut Option<SiteTreeCtxAction>,
    dnd_move_site: &mut Option<(Uuid, String)>,
) {
    let dragged_site = egui::DragAndDrop::payload::<Uuid>(ctx).map(|p| *p);

    for (seg_name, child) in &node.subfolders {
        let full_path = if parent_path.is_empty() {
            seg_name.clone()
        } else {
            format!("{parent_path}/{seg_name}")
        };
        let all_in_folder = site_store.sites_in_folder(&full_path);
        let items_count = all_in_folder.len();
        let has_ssh = all_in_folder
            .iter()
            .any(|s| matches!(s.protocol, Protocol::Sftp | Protocol::Scp));

        ui.push_id(("folder_hdr", full_path.as_str()), |ui| {
            let mut cstate = egui::collapsing_header::CollapsingState::load_with_default_open(
                ctx,
                ui.make_persistent_id(("site_folder", full_path.as_str())),
                true,
            );
            let header_res = ui.horizontal(|ui| {
                let prev_x = ui.spacing().item_spacing.x;
                ui.spacing_mut().item_spacing.x = 2.0;
                cstate.show_toggle_button(ui, egui::collapsing_header::paint_default_icon);
                ui.spacing_mut().item_spacing.x = prev_x;

                let pointer_pos = ui.input(|i| i.pointer.hover_pos());
                let pre_rect = egui::Rect::from_min_size(
                    ui.cursor().min,
                    egui::vec2(ui.available_width().max(100.0), 20.0),
                );
                let dnd_hovered = dragged_site.is_some()
                    && pointer_pos.is_some_and(|pos| pre_rect.contains(pos));

                let hresp = folder_header_row(ui, seg_name, dnd_hovered);
                if hresp.clicked() {
                    cstate.toggle(ui);
                }
                if let Some(drag_id) = dragged_site {
                    if pointer_pos.is_some_and(|pos| hresp.rect.contains(pos))
                        && ui.input(|i| i.pointer.any_released())
                    {
                        *dnd_move_site = Some((drag_id, full_path.clone()));
                        let _ = egui::DragAndDrop::take_payload::<Uuid>(ctx);
                    }
                }
                hresp.context_menu(|ui| {
                    ui.set_min_width(240.0);
                    if let Some(act) =
                        render_folder_context_menu(ui, txt, &full_path, items_count, has_ssh)
                    {
                        *ctx_action = Some(act);
                        ui.close();
                    }
                });
            });
            cstate.show_body_indented(&header_res.response, ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                render_folder_tree_node(
                    ctx,
                    ui,
                    child,
                    &full_path,
                    depth + 1,
                    selected_site_id,
                    site_store,
                    txt,
                    clicked_site,
                    double_clicked_site,
                    ctx_action,
                    dnd_move_site,
                );
            });
            cstate.store(ctx);
        });
    }

    let row_min_w = (220.0 - (depth as f32) * 16.0).max(120.0);
    for site in &node.sites {
        ui.push_id(("site_row", site.id), |ui| {
            let selected = selected_site_id == Some(site.id);
            let dot_color = site.color_hex.as_deref().and_then(parse_hex_color);
            let resp = selectable_icon_row_ex(
                ui,
                IconKind::Site,
                dot_color,
                &site.name,
                None,
                selected,
                false,
                false,
                22.0,
                row_min_w,
                Sense::click_and_drag(),
            );
            if resp.dragged() {
                egui::DragAndDrop::set_payload(ctx, site.id);
            }
            if resp.double_clicked() {
                *double_clicked_site = Some(site.clone());
            } else if resp.clicked() {
                *clicked_site = Some(site.clone());
            }
            resp.context_menu(|ui| {
                ui.set_min_width(240.0);
                if let Some(act) = render_site_context_menu(ui, txt, site) {
                    *ctx_action = Some(act);
                    ui.close();
                }
            });
        });
    }
}

fn duplicate_site(
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    id: Uuid,
    txt: &UiText,
) {
    // The copy keeps the encrypted secrets, which another window may have given another key.
    let _ = site_store.reload();
    if let Some(copy) = site_store.duplicate_site(id) {
        form.load_site(&copy, vault);
        save_sites(form, site_store, vault, txt, txt.site_msg_duplicated);
    }
}

/// Does `step`, for which the form gives up what it has.
fn take_site_step(
    step: SiteStep,
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    txt: &UiText,
) -> Option<LoginTask> {
    // Another window may have changed or deleted the site while the user was asked.
    let load = |form: &mut LoginFormState, id: Uuid| match find_site(site_store, id) {
        Some(site) => {
            form.load_site(site, vault);
            true
        }
        None => {
            form.set_status_err(txt.err_site_gone);
            false
        }
    };
    match step {
        SiteStep::Show(id) => {
            load(form, id);
        }
        SiteStep::Login(id) => return load(form, id).then_some(LoginTask::Connect),
        SiteStep::Edit(id) => {
            if load(form, id) {
                form.editing_saved_site = true;
            }
        }
        SiteStep::Duplicate(id) => duplicate_site(form, site_store, vault, id, txt),
        SiteStep::CloneNew(id) => {
            if load(form, id) {
                form.clone_to_new_site();
            }
        }
        SiteStep::NewSite { folder } => {
            form.reset_new_site_with_store(site_store);
            form.fill_in(|form| form.folder = folder);
        }
        SiteStep::Fill(config, message) => form.fill(&config, message),
        SiteStep::Task(task) => return Some(task),
        SiteStep::Close => form.open = false,
    }
    None
}

/// Does `step`, or lets [`show_leave_site_dialog`] ask first if changes would get lost.
fn go_to(
    step: SiteStep,
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    txt: &UiText,
) -> Option<LoginTask> {
    let is_kept = match &step {
        // It is there already.
        SiteStep::Show(id) | SiteStep::Edit(id) => {
            if form.editing_saved_site && form.selected_site_id == Some(*id) {
                return None;
            }
            false
        }
        // What was typed for a new site is still there when the dialog is opened again.
        SiteStep::Task(_) | SiteStep::Close => !form.editing_saved_site,
        _ => false,
    };
    if !is_kept && form.has_unsaved_edit() {
        form.leaving = Some(step);
        return None;
    }
    take_site_step(step, form, site_store, vault, txt)
}

/// Logs in to a stored site for something outside of the dialog. The dialog is opened if it has to
/// ask about changes in the form first.
pub fn log_in_to_site(
    id: Uuid,
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    txt: &UiText,
) -> Option<LoginTask> {
    let task = go_to(SiteStep::Login(id), form, site_store, vault, txt);
    form.open |= form.leaving.is_some();
    task
}

/// Does the step that has been waiting for the decision about the changes in the form.
fn leave_site(
    save: bool,
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    txt: &UiText,
) -> Option<LoginTask> {
    let step = form.leaving.take()?;
    if save {
        let is_in_list = save_form_site(form, site_store, vault, &LoginTask::Save, txt);
        // Otherwise the form still has the changes, or tells why they are not in the file.
        if !is_in_list || form.status_is_error || form.vault_request.is_some() {
            return None;
        }
    } else {
        form.cancel_site_edit(site_store, vault);
    }
    take_site_step(step, form, site_store, vault, txt)
}

/// Asks what becomes of the changes in the form, and goes on with what has to wait for that.
fn show_leave_site_dialog(
    ctx: &egui::Context,
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    txt: &UiText,
) -> Option<LoginTask> {
    form.leaving.as_ref()?;
    let waiting = ["winscp_login_dialog_v2", "winscp_advanced_site_dialog_v2"];
    if waiting.into_iter().any(|window| is_on_top(ctx, window)) {
        let window = egui::Id::new("winscp_leave_site_dialog_v1");
        ctx.move_to_top(egui::LayerId::new(egui::Order::Middle, window));
    }

    let mut open = true;
    let mut cancel = false;
    let mut save: Option<bool> = None;
    // A new site without a server would only be in the way in the list.
    let can_save = form.selected_site_id.is_some() || form.can_connect();
    let keys = dialog_keys(ctx, "winscp_leave_site_dialog_v1");
    egui::Window::new(txt.site_leave_title)
        .id(egui::Id::new("winscp_leave_site_dialog_v1"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 420.0, 150.0))
        .default_width(420.0)
        .min_width(420.0)
        .max_width(420.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            let name = match form.name.trim() {
                "" => form.host.trim(),
                name => name,
            };
            let name = (!name.is_empty()).then_some(name);
            dialog_header(ui, IconKind::Warning, txt.site_leave_ask, name);
            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_cancel, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    cancel = true;
                }
                if icons::dialog_button(
                    ui,
                    None,
                    txt.btn_dont_save,
                    DialogBtnStyle::Standard,
                    true,
                )
                .clicked()
                {
                    save = Some(false);
                }
                let button = icons::dialog_button(
                    ui,
                    Some(IconKind::Save),
                    txt.btn_save,
                    DialogBtnStyle::Primary,
                    can_save,
                );
                if button.clicked() || (can_save && keys.enter) {
                    save = Some(true);
                }
            });
        });

    if cancel || !open || keys.escape {
        form.leaving = None;
        return None;
    }
    leave_site(save?, form, site_store, vault, txt)
}

pub fn show_login_dialog(
    ctx: &egui::Context,
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    txt: &UiText,
) -> LoginAction {
    if !form.open {
        form.leaving = None;
        return LoginAction::None;
    }

    let mut action = LoginAction::None;
    let mut task: Option<LoginTask> = None;
    let mut step: Option<SiteStep> = None;
    let mut open = form.open;
    let mut always_open = true;
    let mut close_requested = false;
    // It also comes up by itself, with the message about a connection that has failed.
    let keys = question_keys(ctx, "winscp_login_dialog_v2", &form.status_msg);
    let is_on_top = is_on_top(ctx, "winscp_login_dialog_v2");
    // The advanced settings are a part of this dialog, and have to be closed first.
    let blocked = form.blocked || form.advanced_open || form.leaving.is_some();

    egui::Window::new(txt.login_title)
        .id(egui::Id::new("winscp_login_dialog_v2"))
        .open(if blocked { &mut always_open } else { &mut open })
        .default_pos(centered_window_pos(ctx, 810.0, 565.0))
        .default_size([810.0, 565.0])
        .min_size([760.0, 515.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            if blocked {
                ui.disable();
            }
            let is_top_window = !blocked && is_on_top;
            let can_ssh_now = is_ssh(form.protocol) && !form.host.trim().is_empty();
            let is_form_editable = form.selected_site_id.is_none() || form.editing_saved_site;
            // The default button is the one that ends the editing first.
            let is_editing_site = form.selected_site_id.is_some() && form.editing_saved_site;
            // As in the original, not before the changes are saved or cancelled.
            let can_connect_now = form.can_connect() && !is_editing_site;

            // Keyboard shortcuts inside Login Dialog when no text box or inline prompt is active
            if is_top_window
                && !form.advanced_open
                && !ctx.egui_wants_keyboard_input()
                && form.tree_prompt == LoginTreePrompt::None
            {
                if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::F)) {
                    form.focus_site_search = true;
                } else if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::V)) {
                    trigger_paste_session_url(form, txt);
                } else if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::P)) {
                    if can_ssh_now {
                        task = Some(LoginTask::OpenSsh);
                    }
                } else if keys.enter {
                    if is_editing_site {
                        task = Some(LoginTask::Save);
                    } else if can_connect_now {
                        task = Some(LoginTask::Connect);
                    }
                } else if let Some(id) = form.selected_site_id {
                    if ctx.input(|i| i.key_pressed(egui::Key::F2)) {
                        let current_name = form.name.clone();
                        form.open_tree_prompt(LoginTreePrompt::RenameSite(id), current_name);
                    } else if ctx.input(|i| i.key_pressed(egui::Key::Delete)) {
                        form.tree_prompt = LoginTreePrompt::DeleteSiteConfirm {
                            id,
                            name: form.name.clone(),
                        };
                        form.tree_prompt_input.clear();
                        form.prompt_needs_focus = false;
                    }
                }
            }

            // As in the original, Escape takes back one thing after the other.
            if keys.escape && !blocked && form.tree_prompt == LoginTreePrompt::None {
                if !form.site_search.is_empty() {
                    form.site_search.clear();
                } else if is_editing_site {
                    form.cancel_site_edit(site_store, vault);
                } else {
                    close_requested = true;
                }
            }

            let mut form_enter_login = false;

            // Two-column WinSCP Login.dfm layout: left SessionTree, right Session form
            ui.horizontal_top(|ui| {
                // LEFT: SessionTree panel
                ui.vertical(|ui| {
                    ui.set_width(264.0);

                    // Incremental Site Search Box (Ctrl+F)
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        icons::draw_icon(ui, IconKind::Find, 14.0);
                        let search_w = if form.site_search.is_empty() {
                            240.0
                        } else {
                            218.0
                        };
                        let sresp = ui.add(
                            TextEdit::singleline(&mut form.site_search)
                                .hint_text(txt.site_search_hint)
                                .desired_width(search_w),
                        );
                        if form.focus_site_search {
                            sresp.request_focus();
                            form.focus_site_search = false;
                        }
                        if !form.site_search.is_empty()
                            && icons::clear_inline_button(ui, txt.act_clear_filter).clicked()
                        {
                            form.site_search.clear();
                        }
                    });
                    ui.add_space(4.0);

                    let tree_height = if form.tree_prompt == LoginTreePrompt::None {
                        315.0
                    } else {
                        170.0
                    };

                    let mut clicked_site: Option<SiteEntry> = None;
                    let mut double_clicked_site: Option<SiteEntry> = None;
                    let mut ctx_action: Option<SiteTreeCtxAction> = None;
                    let mut dnd_move_site: Option<(Uuid, String)> = None;

                    white_box(ui, |ui| {
                        ui.set_min_height(tree_height);
                        ui.set_min_width(248.0);
                        ScrollArea::vertical()
                            .id_salt("login_site_tree")
                            .max_height(tree_height)
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                let is_new = form.selected_site_id.is_none();
                                let new_site_resp = selectable_icon_row(
                                    ui,
                                    IconKind::Connect,
                                    txt.login_new_site,
                                    None,
                                    is_new,
                                    false,
                                    false,
                                    22.0,
                                    220.0,
                                );
                                if new_site_resp.clicked() {
                                    let folder = String::new();
                                    step = Some(SiteStep::NewSite { folder });
                                }
                                new_site_resp.context_menu(|ui| {
                                    ui.set_min_width(240.0);
                                    if let Some(act) = render_new_site_context_menu(
                                        ui,
                                        txt,
                                        can_connect_now,
                                        can_ssh_now,
                                    ) {
                                        ctx_action = Some(act);
                                        ui.close();
                                    }
                                });

                                // Root folder drop target while dragging a site
                                if let Some(drag_id) =
                                    egui::DragAndDrop::payload::<Uuid>(ctx).map(|p| *p)
                                {
                                    let pointer_pos = ui.input(|i| i.pointer.hover_pos());
                                    let root_rect = egui::Rect::from_min_size(
                                        ui.cursor().min,
                                        egui::vec2(ui.available_width().max(220.0), 20.0),
                                    );
                                    let hovered =
                                        pointer_pos.is_some_and(|pos| root_rect.contains(pos));
                                    let root_resp =
                                        folder_header_row(ui, txt.site_root_folder, hovered);
                                    if pointer_pos.is_some_and(|pos| root_resp.rect.contains(pos))
                                        && ui.input(|i| i.pointer.any_released())
                                    {
                                        dnd_move_site = Some((drag_id, String::new()));
                                        let _ = egui::DragAndDrop::take_payload::<Uuid>(ctx);
                                    }
                                }

                                ui.separator();

                                let search_q = form.site_search.trim().to_ascii_lowercase();
                                let sites = site_store.list().to_vec();
                                let mut tree_root = FolderTreeNode::default();

                                if search_q.is_empty() {
                                    for extra in &form.extra_folders {
                                        let clean = extra.trim().trim_matches('/');
                                        if !clean.is_empty() {
                                            tree_root.insert_folder_path(clean);
                                        }
                                    }
                                }

                                for s in sites {
                                    if !search_q.is_empty() {
                                        let matched = s
                                            .name
                                            .to_ascii_lowercase()
                                            .contains(&search_q)
                                            || s.host.to_ascii_lowercase().contains(&search_q)
                                            || s.username.to_ascii_lowercase().contains(&search_q)
                                            || s.folder.to_ascii_lowercase().contains(&search_q)
                                            || s.note.to_ascii_lowercase().contains(&search_q);
                                        if !matched {
                                            continue;
                                        }
                                    }
                                    let folder = s.folder.clone();
                                    tree_root.insert_site(&folder, s);
                                }

                                if tree_root.sites.is_empty() && tree_root.subfolders.is_empty() {
                                    ui.label(RichText::new(txt.login_no_sites).italics().weak());
                                } else {
                                    render_folder_tree_node(
                                        ctx,
                                        ui,
                                        &tree_root,
                                        "",
                                        0,
                                        form.selected_site_id,
                                        site_store,
                                        txt,
                                        &mut clicked_site,
                                        &mut double_clicked_site,
                                        &mut ctx_action,
                                        &mut dnd_move_site,
                                    );
                                }

                                // Workspaces section
                                ui.add_space(4.0);
                                ui.separator();
                                let workspaces: Vec<WorkspaceEntry> = site_store
                                    .workspaces()
                                    .iter()
                                    .filter(|ws| {
                                        search_q.is_empty()
                                            || ws.name.to_ascii_lowercase().contains(&search_q)
                                            || ws.tabs.iter().any(|t| {
                                                t.site_name
                                                    .to_ascii_lowercase()
                                                    .contains(&search_q)
                                            })
                                    })
                                    .cloned()
                                    .collect();
                                egui::CollapsingHeader::new(
                                    RichText::new(format!(
                                        "{} ({})",
                                        txt.site_workspaces,
                                        workspaces.len()
                                    ))
                                    .strong(),
                                )
                                .id_salt("login_workspaces_section")
                                .default_open(!workspaces.is_empty())
                                .show(ui, |ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    if workspaces.is_empty() {
                                        ui.label(RichText::new(txt.ws_empty).italics().weak());
                                    } else {
                                        for ws in &workspaces {
                                            ui.push_id(("ws_row", ws.id), |ui| {
                                                let tab_count = format!("({})", ws.tabs.len());
                                                let tooltip = ws
                                                    .tabs
                                                    .iter()
                                                    .map(|t| t.site_name.as_str())
                                                    .collect::<Vec<_>>()
                                                    .join("\n");
                                                let resp = selectable_icon_row(
                                                    ui,
                                                    IconKind::Commander,
                                                    &ws.name,
                                                    Some(&tab_count),
                                                    false,
                                                    false,
                                                    false,
                                                    22.0,
                                                    210.0,
                                                );
                                                let resp = if tooltip.is_empty() {
                                                    resp
                                                } else {
                                                    resp.on_hover_text(tooltip)
                                                };
                                                if resp.double_clicked() {
                                                    ctx_action = Some(
                                                        SiteTreeCtxAction::WorkspaceOpen(
                                                            ws.clone(),
                                                        ),
                                                    );
                                                }
                                                resp.context_menu(|ui| {
                                                    ui.set_min_width(220.0);
                                                    if let Some(act) =
                                                        render_workspace_context_menu(ui, txt, ws)
                                                    {
                                                        ctx_action = Some(act);
                                                        ui.close();
                                                    }
                                                });
                                            });
                                        }
                                    }
                                });
                            });
                    });

                    // Execute drag-and-drop site move into folder/root
                    if let Some((site_id, target_folder)) = dnd_move_site {
                        if site_store.move_site_to_folder(site_id, target_folder.clone()) {
                            if form.selected_site_id == Some(site_id) {
                                form.fill_in(|form| form.folder = target_folder);
                            }
                            save_sites(form, site_store, vault, txt, txt.site_msg_moved);
                        }
                    }

                    // Execute deferred site tree interactions & context menu actions
                    if let Some(s) = double_clicked_site {
                        step = Some(SiteStep::Login(s.id));
                    } else if let Some(s) = clicked_site {
                        step = Some(SiteStep::Show(s.id));
                    }

                    if let Some(ctx_act) = ctx_action {
                        match ctx_act {
                            SiteTreeCtxAction::SiteLogin(site) => {
                                step = Some(SiteStep::Login(site.id));
                            }
                            SiteTreeCtxAction::SiteOpenSsh(site) => {
                                task = Some(LoginTask::SiteOpenSsh(site.id));
                            }
                            SiteTreeCtxAction::SiteEdit(site) => {
                                step = Some(SiteStep::Edit(site.id));
                            }
                            SiteTreeCtxAction::SiteDelete { id, name } => {
                                form.tree_prompt =
                                    LoginTreePrompt::DeleteSiteConfirm { id, name };
                                form.tree_prompt_input.clear();
                                form.prompt_needs_focus = false;
                            }
                            SiteTreeCtxAction::SiteRename { id, name } => {
                                form.open_tree_prompt(LoginTreePrompt::RenameSite(id), name);
                            }
                            SiteTreeCtxAction::SiteDuplicate(id) => {
                                step = Some(SiteStep::Duplicate(id));
                            }
                            SiteTreeCtxAction::SiteCloneNew(site) => {
                                step = Some(SiteStep::CloneNew(site.id));
                            }
                            SiteTreeCtxAction::SiteMoveFolder { id, folder } => {
                                form.open_tree_prompt(
                                    LoginTreePrompt::MoveSiteToFolder(id),
                                    folder,
                                );
                            }
                            SiteTreeCtxAction::SiteGenerateUrl(site) => {
                                task = Some(LoginTask::SiteGenerateUrl(site.id));
                            }
                            SiteTreeCtxAction::SiteCopyUrl(site) => {
                                // The URL has no password, so the vault may stay locked.
                                let (cfg, _) = site.to_session_config_partial(vault);
                                ctx.copy_text(generate_session_url(&cfg, false));
                                form.set_status_ok(txt.site_msg_url_copied);
                            }
                            SiteTreeCtxAction::SiteDesktopShortcut(id) => {
                                create_site_desktop_shortcut(id, form, site_store, txt);
                            }
                            SiteTreeCtxAction::FolderLoginAll(folder) => {
                                let connect = LoginTask::FolderConnect(folder);
                                step = Some(SiteStep::Task(connect));
                            }
                            SiteTreeCtxAction::FolderOpenSshAll(folder) => {
                                task = Some(LoginTask::FolderOpenSsh(folder));
                            }
                            SiteTreeCtxAction::FolderNewSite(folder) => {
                                step = Some(SiteStep::NewSite { folder });
                            }
                            SiteTreeCtxAction::FolderRename(folder) => {
                                form.open_tree_prompt(
                                    LoginTreePrompt::RenameFolder(folder.clone()),
                                    folder,
                                );
                            }
                            SiteTreeCtxAction::FolderDelete { folder, count } => {
                                form.tree_prompt =
                                    LoginTreePrompt::DeleteFolderConfirm { folder, count };
                                form.tree_prompt_input.clear();
                                form.prompt_needs_focus = false;
                            }
                            SiteTreeCtxAction::FolderNewSubfolder(folder) => {
                                form.open_tree_prompt(
                                    LoginTreePrompt::NewFolder,
                                    format!("{folder}/"),
                                );
                            }
                            SiteTreeCtxAction::NewSiteLogin => {
                                if can_connect_now {
                                    task = Some(LoginTask::Connect);
                                }
                            }
                            SiteTreeCtxAction::NewSiteOpenSsh => {
                                if can_ssh_now {
                                    task = Some(LoginTask::OpenSsh);
                                }
                            }
                            SiteTreeCtxAction::NewSiteSave => {
                                task = Some(LoginTask::Save);
                            }
                            SiteTreeCtxAction::NewSiteReset => {
                                let folder = String::new();
                                step = Some(SiteStep::NewSite { folder });
                            }
                            SiteTreeCtxAction::NewSitePasteUrl => {
                                trigger_paste_session_url(form, txt);
                            }
                            SiteTreeCtxAction::NewSiteGenerateUrl => {
                                task = Some(LoginTask::GenerateUrl);
                            }
                            SiteTreeCtxAction::WorkspaceOpen(ws) => {
                                let open = LoginTask::OpenWorkspace(ws.id);
                                step = Some(SiteStep::Task(open));
                            }
                            SiteTreeCtxAction::WorkspaceRename { id, name } => {
                                form.open_tree_prompt(LoginTreePrompt::RenameWorkspace(id), name);
                            }
                            SiteTreeCtxAction::WorkspaceDelete { id, name } => {
                                form.tree_prompt =
                                    LoginTreePrompt::DeleteWorkspaceConfirm { id, name };
                                form.tree_prompt_input.clear();
                                form.prompt_needs_focus = false;
                            }
                            SiteTreeCtxAction::NewFolder => {
                                form.open_tree_prompt(LoginTreePrompt::NewFolder, String::new());
                            }
                            SiteTreeCtxAction::FindSite => {
                                form.focus_site_search = true;
                            }
                        }
                    }

                    // Inline Prompt Card under the Site Tree
                    if form.tree_prompt != LoginTreePrompt::None {
                        ui.add_space(5.0);
                        let prompt_snapshot = form.tree_prompt.clone();
                        white_box(ui, |ui| {
                            ui.set_min_width(248.0);
                            if !blocked && keys.escape {
                                form.close_tree_prompt();
                                return;
                            }
                            match prompt_snapshot {
                                LoginTreePrompt::None => {}
                                LoginTreePrompt::RenameSite(id) => {
                                    ui.horizontal(|ui| {
                                        icons::draw_icon(ui, IconKind::Rename, 14.0);
                                        ui.label(
                                            RichText::new(txt.login_rename_site).small().strong(),
                                        );
                                    });
                                    ui.add_space(2.0);
                                    let resp = ui.add(
                                        TextEdit::singleline(&mut form.tree_prompt_input)
                                            .desired_width(240.0),
                                    );
                                    if form.prompt_needs_focus {
                                        resp.request_focus();
                                        form.prompt_needs_focus = false;
                                    }
                                    let enter = resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                    let can_apply = !form.tree_prompt_input.trim().is_empty();
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Check),
                                            txt.btn_ok,
                                            DialogBtnStyle::Primary,
                                            can_apply,
                                        )
                                        .clicked()
                                            || (enter && can_apply)
                                        {
                                            let new_name =
                                                form.tree_prompt_input.trim().to_string();
                                            if site_store.rename_site(id, new_name.clone()) {
                                                if form.selected_site_id == Some(id) {
                                                    form.fill_in(|form| form.name = new_name);
                                                }
                                                let done = txt.login_msg_saved;
                                                save_sites(form, site_store, vault, txt, done);
                                            }
                                            form.close_tree_prompt();
                                        }
                                        if icons::dialog_button(
                                            ui,
                                            None,
                                            txt.btn_cancel,
                                            DialogBtnStyle::Standard,
                                            true,
                                        )
                                        .clicked()
                                        {
                                            form.close_tree_prompt();
                                        }
                                    });
                                }
                                LoginTreePrompt::RenameFolder(old_folder) => {
                                    ui.horizontal(|ui| {
                                        icons::draw_icon(ui, IconKind::Rename, 14.0);
                                        ui.label(
                                            RichText::new(txt.site_ctx_rename_folder)
                                                .small()
                                                .strong(),
                                        );
                                    });
                                    ui.add_space(2.0);
                                    let resp = ui.add(
                                        TextEdit::singleline(&mut form.tree_prompt_input)
                                            .hint_text(txt.site_folder_name)
                                            .desired_width(240.0),
                                    );
                                    if form.prompt_needs_focus {
                                        resp.request_focus();
                                        form.prompt_needs_focus = false;
                                    }
                                    let enter = resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                    let new_clean = form
                                        .tree_prompt_input
                                        .trim()
                                        .trim_matches('/')
                                        .to_string();
                                    let can_apply =
                                        !new_clean.is_empty() && new_clean != old_folder;
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Check),
                                            txt.btn_ok,
                                            DialogBtnStyle::Primary,
                                            can_apply,
                                        )
                                        .clicked()
                                            || (enter && can_apply)
                                        {
                                            site_store.rename_folder(&old_folder, &new_clean);
                                            rename_folder_in_extra(
                                                &mut form.extra_folders,
                                                &old_folder,
                                                &new_clean,
                                            );
                                            let old_prefix = format!("{old_folder}/");
                                            let folder = if form.folder == old_folder {
                                                Some(new_clean.clone())
                                            } else {
                                                let rest = form.folder.strip_prefix(&old_prefix);
                                                rest.map(|rest| format!("{new_clean}/{rest}"))
                                            };
                                            if let Some(folder) = folder {
                                                form.fill_in(|form| form.folder = folder);
                                            }
                                            let done = txt.site_msg_folder_renamed;
                                            save_sites(form, site_store, vault, txt, done);
                                            form.close_tree_prompt();
                                        }
                                        if icons::dialog_button(
                                            ui,
                                            None,
                                            txt.btn_cancel,
                                            DialogBtnStyle::Standard,
                                            true,
                                        )
                                        .clicked()
                                        {
                                            form.close_tree_prompt();
                                        }
                                    });
                                }
                                LoginTreePrompt::MoveSiteToFolder(id) => {
                                    ui.horizontal(|ui| {
                                        icons::draw_icon(ui, IconKind::FolderOpen, 14.0);
                                        ui.label(
                                            RichText::new(txt.site_ctx_move_folder)
                                                .small()
                                                .strong(),
                                        );
                                    });
                                    ui.add_space(2.0);
                                    let mut all_folders: BTreeSet<String> =
                                        site_store.folders().into_iter().collect();
                                    for extra in &form.extra_folders {
                                        let clean = extra.trim().trim_matches('/');
                                        if !clean.is_empty() {
                                            all_folders.insert(clean.to_string());
                                        }
                                    }
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing = egui::vec2(4.0, 3.0);
                                        if ui.small_button(txt.site_root_folder).clicked() {
                                            form.tree_prompt_input.clear();
                                        }
                                        for f in &all_folders {
                                            if ui.small_button(f).clicked() {
                                                form.tree_prompt_input = f.clone();
                                            }
                                        }
                                    });
                                    ui.add_space(2.0);
                                    let resp = ui.add(
                                        TextEdit::singleline(&mut form.tree_prompt_input)
                                            .hint_text(txt.site_folder_name)
                                            .desired_width(240.0),
                                    );
                                    if form.prompt_needs_focus {
                                        resp.request_focus();
                                        form.prompt_needs_focus = false;
                                    }
                                    let enter = resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Check),
                                            txt.btn_ok,
                                            DialogBtnStyle::Primary,
                                            true,
                                        )
                                        .clicked()
                                            || enter
                                        {
                                            let dest = form
                                                .tree_prompt_input
                                                .trim()
                                                .trim_matches('/')
                                                .to_string();
                                            if site_store.move_site_to_folder(id, dest.clone()) {
                                                if form.selected_site_id == Some(id) {
                                                    form.fill_in(|form| form.folder = dest);
                                                }
                                                let done = txt.site_msg_moved;
                                                save_sites(form, site_store, vault, txt, done);
                                            }
                                            form.close_tree_prompt();
                                        }
                                        if icons::dialog_button(
                                            ui,
                                            None,
                                            txt.btn_cancel,
                                            DialogBtnStyle::Standard,
                                            true,
                                        )
                                        .clicked()
                                        {
                                            form.close_tree_prompt();
                                        }
                                    });
                                }
                                LoginTreePrompt::NewFolder => {
                                    ui.horizontal(|ui| {
                                        icons::draw_icon(ui, IconKind::NewFolder, 14.0);
                                        ui.label(
                                            RichText::new(txt.site_ctx_new_folder)
                                                .small()
                                                .strong(),
                                        );
                                    });
                                    ui.add_space(2.0);
                                    let resp = ui.add(
                                        TextEdit::singleline(&mut form.tree_prompt_input)
                                            .hint_text(txt.site_folder_name)
                                            .desired_width(240.0),
                                    );
                                    if form.prompt_needs_focus {
                                        resp.request_focus();
                                        form.prompt_needs_focus = false;
                                    }
                                    let enter = resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                    let folder_clean = form
                                        .tree_prompt_input
                                        .trim()
                                        .trim_matches('/')
                                        .to_string();
                                    let can_apply = !folder_clean.is_empty();
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Check),
                                            txt.btn_ok,
                                            DialogBtnStyle::Primary,
                                            can_apply,
                                        )
                                        .clicked()
                                            || (enter && can_apply)
                                        {
                                            if !form
                                                .extra_folders
                                                .iter()
                                                .any(|f| f == &folder_clean)
                                            {
                                                form.extra_folders.push(folder_clean.clone());
                                            }
                                            if form.selected_site_id.is_none() {
                                                form.fill_in(|form| form.folder = folder_clean);
                                            }
                                            form.set_status_ok(txt.site_msg_folder_created);
                                            form.close_tree_prompt();
                                        }
                                        if icons::dialog_button(
                                            ui,
                                            None,
                                            txt.btn_cancel,
                                            DialogBtnStyle::Standard,
                                            true,
                                        )
                                        .clicked()
                                        {
                                            form.close_tree_prompt();
                                        }
                                    });
                                }
                                LoginTreePrompt::DeleteSiteConfirm { id, name } => {
                                    ui.horizontal_top(|ui| {
                                        icons::draw_icon(ui, IconKind::Warning, 16.0);
                                        ui.vertical(|ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(txt.site_confirm_delete).small(),
                                                )
                                                .wrap(),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&name).small().strong(),
                                                )
                                                .wrap(),
                                            );
                                        });
                                    });
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Delete),
                                            txt.btn_delete,
                                            DialogBtnStyle::Danger,
                                            true,
                                        )
                                        .clicked()
                                            || (!blocked && keys.enter)
                                        {
                                            if site_store.remove_by_id(id) {
                                                let done = txt.login_msg_deleted;
                                                if save_sites(form, site_store, vault, txt, done)
                                                    && form.selected_site_id == Some(id)
                                                {
                                                    form.reset_new_site_with_store(site_store);
                                                }
                                            }
                                            form.close_tree_prompt();
                                        }
                                        if icons::dialog_button(
                                            ui,
                                            None,
                                            txt.btn_cancel,
                                            DialogBtnStyle::Standard,
                                            true,
                                        )
                                        .clicked()
                                        {
                                            form.close_tree_prompt();
                                        }
                                    });
                                }
                                LoginTreePrompt::DeleteFolderConfirm { folder, .. } => {
                                    // Another window may have added sites to it meanwhile.
                                    let count = site_store.sites_in_folder(&folder).len();
                                    let dark = ui.visuals().dark_mode;
                                    ui.horizontal_top(|ui| {
                                        icons::draw_icon(ui, IconKind::Warning, 16.0);
                                        ui.vertical(|ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(txt.site_confirm_delete_folder)
                                                        .small(),
                                                )
                                                .wrap(),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!("{folder} ({count})"))
                                                        .small()
                                                        .strong(),
                                                )
                                                .wrap(),
                                            );
                                        });
                                    });
                                    ui.add_space(4.0);
                                    let btn_w = ui.available_width().min(242.0);
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(txt.site_ungroup_folder).small(),
                                            )
                                            .wrap()
                                            .min_size(egui::vec2(btn_w, 24.0)),
                                        )
                                        .clicked()
                                    {
                                        site_store.delete_folder(&folder, false);
                                        remove_folder_from_extra(
                                            &mut form.extra_folders,
                                            &folder,
                                        );
                                        if folder_matches(&form.folder, &folder) {
                                            form.fill_in(|form| form.folder.clear());
                                        }
                                        let done = txt.site_msg_folder_deleted;
                                        save_sites(form, site_store, vault, txt, done);
                                        form.close_tree_prompt();
                                    }
                                    ui.add_space(3.0);
                                    let (danger_bg, danger_fg) = if dark {
                                        (
                                            Color32::from_rgb(122, 32, 30),
                                            Color32::from_rgb(255, 224, 222),
                                        )
                                    } else {
                                        (
                                            Color32::from_rgb(252, 232, 230),
                                            Color32::from_rgb(165, 24, 20),
                                        )
                                    };
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(txt.site_delete_folder_all)
                                                    .small()
                                                    .color(danger_fg),
                                            )
                                            .fill(danger_bg)
                                            .stroke(egui::Stroke::new(
                                                1.0,
                                                Color32::from_rgb(202, 46, 42),
                                            ))
                                            .wrap()
                                            .min_size(egui::vec2(btn_w, 24.0)),
                                        )
                                        .clicked()
                                    {
                                        let selected_in_folder =
                                            form.selected_site_id.is_some_and(|sid| {
                                                site_store
                                                    .sites_in_folder(&folder)
                                                    .iter()
                                                    .any(|s| s.id == sid)
                                            });
                                        site_store.delete_folder(&folder, true);
                                        remove_folder_from_extra(
                                            &mut form.extra_folders,
                                            &folder,
                                        );
                                        if selected_in_folder {
                                            form.reset_new_site_with_store(site_store);
                                        } else if folder_matches(&form.folder, &folder) {
                                            form.fill_in(|form| form.folder.clear());
                                        }
                                        let done = txt.site_msg_folder_deleted;
                                        save_sites(form, site_store, vault, txt, done);
                                        form.close_tree_prompt();
                                    }
                                    ui.add_space(3.0);
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(txt.btn_cancel).small(),
                                            )
                                            .min_size(egui::vec2(btn_w, 22.0)),
                                        )
                                        .clicked()
                                    {
                                        form.close_tree_prompt();
                                    }
                                }
                                LoginTreePrompt::PasteSessionUrl => {
                                    ui.horizontal(|ui| {
                                        icons::draw_icon(ui, IconKind::Clipboard, 14.0);
                                        ui.label(
                                            RichText::new(txt.site_ctx_paste_url)
                                                .small()
                                                .strong(),
                                        );
                                    });
                                    ui.add_space(2.0);
                                    let resp = ui.add(
                                        TextEdit::singleline(&mut form.tree_prompt_input)
                                            .hint_text(txt.site_paste_url_hint)
                                            .desired_width(240.0),
                                    );
                                    if form.prompt_needs_focus {
                                        resp.request_focus();
                                        form.prompt_needs_focus = false;
                                    }
                                    let enter = resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                    let can_apply = !form.tree_prompt_input.trim().is_empty();
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Check),
                                            txt.btn_ok,
                                            DialogBtnStyle::Primary,
                                            can_apply,
                                        )
                                        .clicked()
                                            || (enter && can_apply)
                                        {
                                            match parse_session_url(&form.tree_prompt_input) {
                                                // This prompt stays until the form gets them.
                                                Ok(cfg) => {
                                                    let message = Some(txt.site_msg_url_pasted);
                                                    form.open_with(cfg, message);
                                                }
                                                Err(e) => {
                                                    form.set_status_err(format!("{e}"));
                                                }
                                            }
                                        }
                                        if icons::dialog_button(
                                            ui,
                                            None,
                                            txt.btn_cancel,
                                            DialogBtnStyle::Standard,
                                            true,
                                        )
                                        .clicked()
                                        {
                                            form.close_tree_prompt();
                                        }
                                    });
                                }
                                LoginTreePrompt::SaveAsSite => {
                                    ui.horizontal(|ui| {
                                        icons::draw_icon(ui, IconKind::Save, 14.0);
                                        ui.label(
                                            RichText::new(txt.site_save_as).small().strong(),
                                        );
                                    });
                                    ui.add_space(2.0);
                                    let resp = ui.add(
                                        TextEdit::singleline(&mut form.tree_prompt_input)
                                            .hint_text(txt.login_site_name)
                                            .desired_width(240.0),
                                    );
                                    if form.prompt_needs_focus {
                                        resp.request_focus();
                                        form.prompt_needs_focus = false;
                                    }
                                    let enter = resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                    let can_apply = !form.tree_prompt_input.trim().is_empty();
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Save),
                                            txt.btn_save,
                                            DialogBtnStyle::Primary,
                                            can_apply,
                                        )
                                        .clicked()
                                            || (enter && can_apply)
                                        {
                                            let name = form.tree_prompt_input.trim().to_string();
                                            task = Some(LoginTask::SaveAs(name));
                                        }
                                        if icons::dialog_button(
                                            ui,
                                            None,
                                            txt.btn_cancel,
                                            DialogBtnStyle::Standard,
                                            true,
                                        )
                                        .clicked()
                                        {
                                            form.close_tree_prompt();
                                        }
                                    });
                                }
                                LoginTreePrompt::RenameWorkspace(id) => {
                                    ui.horizontal(|ui| {
                                        icons::draw_icon(ui, IconKind::Rename, 14.0);
                                        ui.label(RichText::new(txt.ws_rename).small().strong());
                                    });
                                    ui.add_space(2.0);
                                    let resp = ui.add(
                                        TextEdit::singleline(&mut form.tree_prompt_input)
                                            .desired_width(240.0),
                                    );
                                    if form.prompt_needs_focus {
                                        resp.request_focus();
                                        form.prompt_needs_focus = false;
                                    }
                                    let enter = resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                    let can_apply = !form.tree_prompt_input.trim().is_empty();
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Check),
                                            txt.btn_ok,
                                            DialogBtnStyle::Primary,
                                            can_apply,
                                        )
                                        .clicked()
                                            || (enter && can_apply)
                                        {
                                            let new_name =
                                                form.tree_prompt_input.trim().to_string();
                                            match site_store.rename_workspace(id, &new_name) {
                                                Ok(()) => {
                                                    let done = txt.login_msg_saved;
                                                    save_sites(form, site_store, vault, txt, done);
                                                }
                                                Err(e) => form.set_status_err(format!(
                                                    "{} {}",
                                                    txt.err_save_prefix,
                                                    storage_error_text(&e, txt)
                                                )),
                                            }
                                            form.close_tree_prompt();
                                        }
                                        if icons::dialog_button(
                                            ui,
                                            None,
                                            txt.btn_cancel,
                                            DialogBtnStyle::Standard,
                                            true,
                                        )
                                        .clicked()
                                        {
                                            form.close_tree_prompt();
                                        }
                                    });
                                }
                                LoginTreePrompt::DeleteWorkspaceConfirm { id, name } => {
                                    ui.horizontal_top(|ui| {
                                        icons::draw_icon(ui, IconKind::Warning, 16.0);
                                        ui.vertical(|ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(txt.site_confirm_delete).small(),
                                                )
                                                .wrap(),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&name).small().strong(),
                                                )
                                                .wrap(),
                                            );
                                        });
                                    });
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Delete),
                                            txt.ws_delete,
                                            DialogBtnStyle::Danger,
                                            true,
                                        )
                                        .clicked()
                                            || (!blocked && keys.enter)
                                        {
                                            if site_store.remove_workspace(id) {
                                                let done = txt.login_msg_deleted;
                                                save_sites(form, site_store, vault, txt, done);
                                            }
                                            form.close_tree_prompt();
                                        }
                                        if icons::dialog_button(
                                            ui,
                                            None,
                                            txt.btn_cancel,
                                            DialogBtnStyle::Standard,
                                            true,
                                        )
                                        .clicked()
                                        {
                                            form.close_tree_prompt();
                                        }
                                    });
                                }
                            }
                        });
                    }

                    ui.add_space(5.0);
                    // Bottom-left Manage & Tools menus (matching Login.dfm)
                    ui.horizontal(|ui| {
                        let selected_id = form.selected_site_id;
                        let has_selected = selected_id.is_some();

                        ui.menu_button(format!("{} ▼", txt.login_manage), |ui| {
                            if icons::menu_item(
                                ui,
                                IconKind::Rename,
                                txt.login_rename_site,
                                "F2",
                                has_selected,
                            )
                            .clicked()
                            {
                                if let Some(id) = selected_id {
                                    let current_name = form.name.clone();
                                    form.open_tree_prompt(
                                        LoginTreePrompt::RenameSite(id),
                                        current_name,
                                    );
                                }
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::Duplicate,
                                txt.login_duplicate_site,
                                "",
                                has_selected,
                            )
                            .clicked()
                            {
                                step = selected_id.map(SiteStep::Duplicate);
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::TabNew,
                                txt.site_ctx_clone_new,
                                "",
                                has_selected,
                            )
                            .clicked()
                            {
                                form.clone_to_new_site();
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::FolderOpen,
                                txt.site_ctx_move_folder,
                                "",
                                has_selected,
                            )
                            .clicked()
                            {
                                if let Some(id) = selected_id {
                                    let current_folder = form.folder.clone();
                                    form.open_tree_prompt(
                                        LoginTreePrompt::MoveSiteToFolder(id),
                                        current_folder,
                                    );
                                }
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::NewFolder,
                                txt.site_ctx_new_folder,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                form.open_tree_prompt(LoginTreePrompt::NewFolder, String::new());
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::Delete,
                                txt.login_delete_site,
                                "Del",
                                has_selected,
                            )
                            .clicked()
                            {
                                if let Some(id) = selected_id {
                                    form.tree_prompt = LoginTreePrompt::DeleteSiteConfirm {
                                        id,
                                        name: form.name.clone(),
                                    };
                                    form.tree_prompt_input.clear();
                                    form.prompt_needs_focus = false;
                                }
                                ui.close();
                            }
                            ui.separator();
                            if icons::menu_item(
                                ui,
                                IconKind::Clipboard,
                                txt.site_ctx_paste_url,
                                "Ctrl+V",
                                true,
                            )
                            .clicked()
                            {
                                trigger_paste_session_url(form, txt);
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::GenerateUrl,
                                txt.act_generate_url,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                task = Some(LoginTask::GenerateUrl);
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::ExternalOpen,
                                txt.site_ctx_desktop_shortcut,
                                "",
                                has_selected,
                            )
                            .clicked()
                            {
                                if let Some(id) = selected_id {
                                    create_site_desktop_shortcut(id, form, site_store, txt);
                                }
                                ui.close();
                            }
                            ui.separator();
                            if icons::menu_item(
                                ui,
                                IconKind::Import,
                                txt.login_import_winscp,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::Import(ImportKind::WinScpIni);
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::Import,
                                txt.login_import_ssh,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::Import(ImportKind::SshConfig);
                                ui.close();
                            }
                            ui.separator();
                            if icons::menu_item(
                                ui,
                                IconKind::Save,
                                txt.act_export_sites,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::Export(false);
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::Import,
                                txt.act_import_sites_json,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::Import(ImportKind::SitesJson);
                                ui.close();
                            }
                        });

                        ui.menu_button(format!("{} ▼", txt.login_tools), |ui| {
                            if icons::menu_item(
                                ui,
                                IconKind::Import,
                                txt.login_import_winscp,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::Import(ImportKind::WinScpIni);
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::Import,
                                txt.login_import_ssh,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::Import(ImportKind::SshConfig);
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::Import,
                                txt.tools_import_filezilla,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::Import(ImportKind::FileZillaXml);
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::Import,
                                txt.tools_import_putty_reg,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::Import(ImportKind::PuttyReg);
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::Import,
                                txt.tools_import_putty_win,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::Import(ImportKind::PuttyRegistry);
                                ui.close();
                            }
                            ui.separator();
                            if icons::menu_item(
                                ui,
                                IconKind::Save,
                                txt.tools_export_backup,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::Export(true);
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::Import,
                                txt.tools_import_backup,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::Import(ImportKind::Backup);
                                ui.close();
                            }
                            ui.separator();
                            if icons::menu_item(
                                ui,
                                IconKind::Settings,
                                txt.act_preferences,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::OpenPreferences;
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::TransferSettings,
                                txt.act_transfer_settings,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::OpenTransferSettings;
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::Cleanup,
                                txt.act_cleanup,
                                "",
                                true,
                            )
                            .clicked()
                            {
                                action = LoginAction::OpenCleanup;
                                ui.close();
                            }
                            ui.separator();
                            if icons::menu_item(ui, IconKind::Info, txt.tools_about, "", true)
                                .clicked()
                            {
                                action = LoginAction::OpenAbout;
                                ui.close();
                            }
                        });
                    });

                    if site_store.has_master_password() {
                        ui.add_space(5.0);
                        ui.horizontal(|ui| {
                            icons::draw_icon(ui, IconKind::Lock, 14.0);
                            if vault.is_unlocked() && !site_store.vault_outdated() {
                                ui.label(RichText::new(txt.vault_unlocked).small().weak());
                                return;
                            }
                            let input = &mut form.master_password_input;
                            let resp = ui.add(
                                TextEdit::singleline(input)
                                    .password(true)
                                    .hint_text(txt.login_master_password)
                                    .desired_width(135.0),
                            );
                            let enter = resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            let clicked = icons::dialog_button(
                                ui,
                                Some(IconKind::Key),
                                txt.login_unlock_vault,
                                DialogBtnStyle::Standard,
                                !input.is_empty(),
                            )
                            .clicked();
                            if (clicked || enter) && !input.is_empty() {
                                action = LoginAction::Unlock(input.clone());
                            }
                        });
                    }
                });

                ui.add_space(8.0);

                // RIGHT: Session GroupBox + Note
                ui.vertical(|ui| {
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        dialog_header(ui, IconKind::Site, txt.login_session_group, None);

                        let enter_pressed = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        ui.add_enabled_ui(is_form_editable, |ui| {
                            egui::Grid::new("login_session_grid")
                                .num_columns(2)
                                .spacing([8.0, 6.0])
                                .show(ui, |ui| {
                                    ui.label(txt.login_file_protocol);
                                    egui::ComboBox::from_id_salt("login_proto_combo")
                                        .width(280.0)
                                        .selected_text(form.protocol.display_name())
                                        .show_ui(ui, |ui| {
                                            for &p in Protocol::all() {
                                                let is_chosen = form.protocol == p;
                                                if ui
                                                    .selectable_label(is_chosen, p.display_name())
                                                    .clicked()
                                                {
                                                    form.choose_protocol(p);
                                                }
                                            }
                                        });
                                    ui.end_row();

                                    ui.label(if form.protocol == Protocol::Local {
                                        txt.login_local_path
                                    } else {
                                        txt.login_host_name
                                    });
                                    ui.horizontal(|ui| {
                                        let host_resp = ui.add(
                                            TextEdit::singleline(&mut form.host)
                                                .desired_width(205.0),
                                        );
                                        if host_resp.lost_focus() && enter_pressed {
                                            form_enter_login = true;
                                        }
                                        if form.protocol != Protocol::Local {
                                            ui.label(txt.login_port_number);
                                            let port_resp = ui.add(
                                                TextEdit::singleline(&mut form.port)
                                                    .desired_width(55.0),
                                            );
                                            if port_resp.lost_focus() && enter_pressed {
                                                form_enter_login = true;
                                            }
                                        }
                                    });
                                    ui.end_row();

                                    if form.protocol != Protocol::Local {
                                        let creds_enabled = if form.protocol == Protocol::S3 {
                                            !form.use_aws_env
                                        } else {
                                            !form.is_anonymous()
                                        };
                                        ui.label(if form.protocol == Protocol::S3 {
                                            txt.login_access_key
                                        } else {
                                            txt.login_user_name
                                        });
                                        let user_resp = ui.add_enabled(
                                            creds_enabled,
                                            TextEdit::singleline(&mut form.username)
                                                .desired_width(280.0),
                                        );
                                        if user_resp.lost_focus() && enter_pressed {
                                            form_enter_login = true;
                                        }
                                        ui.end_row();

                                        ui.label(if form.protocol == Protocol::S3 {
                                            txt.login_secret_key
                                        } else {
                                            txt.login_password
                                        });
                                        let pass_resp = ui.add_enabled(
                                            creds_enabled,
                                            TextEdit::singleline(&mut form.password)
                                                .password(true)
                                                .hint_text(locked_secret_hint(
                                                    &form.locked_secrets.password,
                                                ))
                                                .desired_width(280.0),
                                        );
                                        if pass_resp.lost_focus() && enter_pressed {
                                            form_enter_login = true;
                                        }
                                        ui.end_row();
                                    }

                                    if form.protocol == Protocol::S3 {
                                        ui.label("");
                                        ui.checkbox(&mut form.use_aws_env, txt.adv_aws_use_env);
                                        ui.end_row();

                                        ui.label(txt.adv_aws_profile);
                                        ui.add_enabled(
                                            form.use_aws_env,
                                            TextEdit::singleline(&mut form.aws_profile)
                                                .hint_text("default")
                                                .desired_width(220.0),
                                        );
                                        ui.end_row();
                                    }

                                    if has_anonymous_login(form.protocol) {
                                        ui.label("");
                                        ui.checkbox(&mut form.anonymous, txt.login_anonymous);
                                        ui.end_row();
                                    }

                                    ui.label(txt.login_site_name);
                                    ui.horizontal(|ui| {
                                        let name_resp = ui.add(
                                            TextEdit::singleline(&mut form.name)
                                                .desired_width(155.0),
                                        );
                                        if name_resp.lost_focus() && enter_pressed {
                                            form_enter_login = true;
                                        }
                                        ui.label(txt.login_folder);
                                        let folder_resp = ui.add(
                                            TextEdit::singleline(&mut form.folder)
                                                .desired_width(95.0),
                                        );
                                        if folder_resp.lost_focus() && enter_pressed {
                                            form_enter_login = true;
                                        }
                                    });
                                    ui.end_row();

                                    ui.label(txt.site_color);
                                    site_color_picker(
                                        ui,
                                        &mut form.color_hex,
                                        is_form_editable,
                                        txt,
                                    );
                                    ui.end_row();
                                });
                        });

                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 1.0;
                                if icons::dialog_button(
                                    ui,
                                    Some(IconKind::Settings),
                                    txt.login_advanced,
                                    DialogBtnStyle::Standard,
                                    true,
                                )
                                .clicked()
                                {
                                    form.advanced_open = true;
                                }
                                ui.menu_button("▼", |ui| {
                                    if icons::menu_item(
                                        ui,
                                        IconKind::Settings,
                                        txt.adv_title,
                                        "",
                                        true,
                                    )
                                    .clicked()
                                    {
                                        form.advanced_open = true;
                                        ui.close();
                                    }
                                    if icons::menu_item(
                                        ui,
                                        IconKind::FileText,
                                        txt.prefs_page_logging,
                                        "",
                                        true,
                                    )
                                    .clicked()
                                    {
                                        action = LoginAction::OpenLoggingPreferences;
                                        ui.close();
                                    }
                                });
                            });
                            if is_ssh(form.protocol)
                                && form.use_private_key
                                && !form.private_key_path.is_empty()
                            {
                                badge_pill(ui, IconKind::Key, txt.badge_key);
                            }
                            if !matches!(form.proxy_kind, ProxyKind::None) {
                                badge_pill(ui, IconKind::Proxy, txt.badge_proxy);
                            }
                            if form.tunnel_enabled {
                                badge_pill(ui, IconKind::Tunnel, txt.badge_tunnel);
                            }
                        });
                    });

                    ui.add_space(6.0);
                    ui.label(txt.login_note);
                    ui.add_enabled(
                        is_form_editable,
                        TextEdit::multiline(&mut form.note)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY),
                    );

                    if let Some(msg) = &form.status_msg {
                        ui.add_space(4.0);
                        let dark = ui.visuals().dark_mode;
                        let (icon, color) = if form.status_is_error {
                            (
                                IconKind::Warning,
                                if dark {
                                    Color32::from_rgb(244, 118, 108)
                                } else {
                                    Color32::from_rgb(202, 46, 42)
                                },
                            )
                        } else {
                            (
                                IconKind::Check,
                                if dark {
                                    Color32::from_rgb(88, 200, 114)
                                } else {
                                    Color32::from_rgb(30, 128, 52)
                                },
                            )
                        };
                        ui.horizontal_top(|ui| {
                            icons::draw_icon(ui, icon, 14.0);
                            ui.add(egui::Label::new(RichText::new(msg).small().color(color)).wrap());
                        });
                    }
                });
            });

            if form_enter_login
                && is_top_window
                && !form.advanced_open
                && form.tree_prompt == LoginTreePrompt::None
            {
                if is_editing_site {
                    task = Some(LoginTask::Save);
                } else if can_connect_now {
                    task = Some(LoginTask::Connect);
                }
            }

            let can_connect = can_connect_now;
            let (login_style, save_style) = if is_editing_site {
                (DialogBtnStyle::Standard, DialogBtnStyle::Primary)
            } else {
                (DialogBtnStyle::Primary, DialogBtnStyle::Standard)
            };
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .checkbox(&mut form.show_login_on_startup, txt.prefs_show_login_startup)
                    .changed()
                {
                    action = LoginAction::SetShowLoginOnStartup(form.show_login_on_startup);
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Quit),
                        txt.btn_close,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                    {
                        close_requested = true;
                    }

                    // Login split button
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 1.0;
                        if icons::dialog_button(
                            ui,
                            Some(IconKind::Connect),
                            txt.login_btn_login,
                            login_style,
                            can_connect,
                        )
                        .clicked()
                        {
                            task = Some(LoginTask::Connect);
                        }
                        ui.menu_button("▼", |ui| {
                            if icons::menu_item(
                                ui,
                                IconKind::Connect,
                                txt.site_ctx_login,
                                "Enter",
                                can_connect,
                            )
                            .clicked()
                            {
                                task = Some(LoginTask::Connect);
                                ui.close();
                            }
                            if icons::menu_item(
                                ui,
                                IconKind::TerminalSsh,
                                txt.act_open_ssh_terminal,
                                "Ctrl+P",
                                can_ssh_now,
                            )
                            .clicked()
                            {
                                task = Some(LoginTask::OpenSsh);
                                ui.close();
                            }
                        });
                    });

                    // Read-only lock: Edit vs Save split button + Cancel Edit
                    let shown_site = form.selected_site_id.filter(|_| !form.editing_saved_site);
                    if let Some(id) = shown_site {
                        if icons::dialog_button(
                            ui,
                            Some(IconKind::Edit),
                            txt.site_edit_btn,
                            DialogBtnStyle::Standard,
                            true,
                        )
                        .clicked()
                        {
                            step = Some(SiteStep::Edit(id));
                        }
                    } else {
                        if form.selected_site_id.is_some()
                            && form.editing_saved_site
                            && icons::dialog_button(
                                ui,
                                None,
                                txt.site_cancel_edit,
                                DialogBtnStyle::Standard,
                                true,
                            )
                            .clicked()
                        {
                            form.cancel_site_edit(site_store, vault);
                        }

                        // Save split button
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 1.0;
                            if icons::dialog_button(
                                ui,
                                Some(IconKind::Save),
                                txt.btn_save,
                                save_style,
                                true,
                            )
                            .clicked()
                            {
                                task = Some(LoginTask::Save);
                            }
                            ui.menu_button("▼", |ui| {
                                if icons::menu_item(ui, IconKind::Save, txt.btn_save, "", true)
                                    .clicked()
                                {
                                    task = Some(LoginTask::Save);
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::Save,
                                    txt.site_save_as,
                                    "",
                                    true,
                                )
                                .clicked()
                                {
                                    let default_name = if form.name.trim().is_empty() {
                                        if form.username.trim().is_empty() {
                                            form.host.trim().to_string()
                                        } else {
                                            format!(
                                                "{}@{}",
                                                form.username.trim(),
                                                form.host.trim()
                                            )
                                        }
                                    } else {
                                        form.name.clone()
                                    };
                                    form.open_tree_prompt(
                                        LoginTreePrompt::SaveAsSite,
                                        default_name,
                                    );
                                    ui.close();
                                }
                                ui.separator();
                                if icons::menu_item(
                                    ui,
                                    IconKind::Settings,
                                    txt.site_set_defaults,
                                    "",
                                    true,
                                )
                                .clicked()
                                {
                                    let defaults = form.template_config();
                                    site_store.set_default_site_template(Some(defaults));
                                    save_sites(form, site_store, vault, txt, txt.login_msg_saved);
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::Refresh,
                                    txt.site_reset_defaults,
                                    "",
                                    site_store.default_site_template().is_some(),
                                )
                                .clicked()
                                {
                                    site_store.set_default_site_template(None);
                                    save_sites(form, site_store, vault, txt, txt.login_msg_saved);
                                    ui.close();
                                }
                            });
                        });
                    }
                });
            });
        });

    if !open || close_requested {
        step = Some(SiteStep::Close);
    }
    if let Some(step) = step {
        task = go_to(step, form, site_store, vault, txt);
    }
    if let Some(next) = show_leave_site_dialog(ctx, form, site_store, vault, txt) {
        task = Some(next);
    }
    if let Some(task) = task {
        action = run_login_task(task, form, site_store, vault, txt);
    }
    form.follow_store(site_store, vault);
    action
}

pub fn show_advanced_site_dialog(ctx: &egui::Context, form: &mut LoginFormState, txt: &UiText) {
    if !form.advanced_open {
        form.before_advanced = None;
        return;
    }

    // Another site may be chosen meanwhile.
    let is_same_site = |before: &LoginFormState| {
        before.selected_site_id == form.selected_site_id
            && before.editing_saved_site == form.editing_saved_site
    };
    if !form.before_advanced.as_deref().is_some_and(is_same_site) {
        form.before_advanced = None;
        form.before_advanced = Some(Box::new(form.clone()));
    }
    if is_on_top(ctx, "winscp_login_dialog_v2") {
        // That one can only be used again when this one is closed.
        let window = egui::Id::new("winscp_advanced_site_dialog_v2");
        ctx.move_to_top(egui::LayerId::new(egui::Order::Middle, window));
    }
    let mut open = form.advanced_open;
    let mut cancel = false;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_advanced_site_dialog_v2");
    let editable = !form.blocked
        && form.leaving.is_none()
        && (form.selected_site_id.is_none() || form.editing_saved_site);

    egui::Window::new(txt.adv_title)
        .id(egui::Id::new("winscp_advanced_site_dialog_v2"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 710.0, 470.0))
        .default_size([710.0, 470.0])
        .min_size([640.0, 410.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.horizontal_top(|ui| {
                // Left category list (matching SiteAdvanced.dfm)
                ui.vertical(|ui| {
                    ui.set_width(196.0);
                    white_box(ui, |ui| {
                        ui.set_min_height(355.0);
                        ui.set_min_width(182.0);
                        ScrollArea::vertical()
                            .id_salt("adv_categories_scroll")
                            .max_height(355.0)
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                let categories = [
                                    (
                                        AdvancedCategory::Environment,
                                        IconKind::Settings,
                                        txt.adv_cat_environment,
                                    ),
                                    (
                                        AdvancedCategory::Directories,
                                        IconKind::Folder,
                                        txt.adv_cat_directories,
                                    ),
                                    (
                                        AdvancedCategory::RecycleBin,
                                        IconKind::Delete,
                                        txt.adv_cat_recycle_bin,
                                    ),
                                    (
                                        AdvancedCategory::Connection,
                                        IconKind::Connect,
                                        txt.adv_cat_connection,
                                    ),
                                    (
                                        AdvancedCategory::Sftp,
                                        IconKind::Site,
                                        txt.adv_cat_sftp,
                                    ),
                                    (
                                        AdvancedCategory::ScpShell,
                                        IconKind::Console,
                                        txt.adv_cat_scp,
                                    ),
                                    (
                                        AdvancedCategory::SshAuth,
                                        IconKind::Key,
                                        txt.adv_cat_ssh_auth,
                                    ),
                                    (
                                        AdvancedCategory::Proxy,
                                        IconKind::Proxy,
                                        txt.adv_cat_proxy,
                                    ),
                                    (
                                        AdvancedCategory::Tunnel,
                                        IconKind::Tunnel,
                                        txt.adv_cat_tunnel,
                                    ),
                                    (
                                        AdvancedCategory::Ftp,
                                        IconKind::TransferSettings,
                                        txt.adv_cat_ftp,
                                    ),
                                    (AdvancedCategory::Tls, IconKind::Lock, txt.adv_cat_tls),
                                    (
                                        AdvancedCategory::WebDav,
                                        IconKind::Cloud,
                                        txt.adv_cat_webdav,
                                    ),
                                    (AdvancedCategory::S3, IconKind::Cloud, txt.adv_cat_s3),
                                ];
                                for (cat, icon, label) in categories {
                                    let selected = form.advanced_category == cat;
                                    if selectable_icon_row(
                                        ui,
                                        icon,
                                        label,
                                        None,
                                        selected,
                                        false,
                                        false,
                                        24.0,
                                        178.0,
                                    )
                                    .clicked()
                                    {
                                        form.advanced_category = cat;
                                    }
                                }
                            });
                    });
                });

                ui.add_space(8.0);

                // Right settings panel
                ui.vertical(|ui| {
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.set_min_height(355.0);
                        ui.set_min_width(455.0);

                        ui.add_enabled_ui(editable, |ui| match form.advanced_category {
                            AdvancedCategory::Environment => {
                                dialog_header(ui, IconKind::Settings, txt.adv_cat_environment, None);
                                ui.separator();
                                ui.add_space(4.0);
                                egui::Grid::new("adv_env_grid")
                                    .num_columns(2)
                                    .spacing([8.0, 6.0])
                                    .show(ui, |ui| {
                                        ui.label(txt.site_color);
                                        site_color_picker(ui, &mut form.color_hex, editable, txt);
                                        ui.end_row();
                                    });
                                ui.add_space(8.0);
                                ui.label(txt.login_note);
                                ui.add(
                                    TextEdit::multiline(&mut form.note)
                                        .desired_rows(6)
                                        .desired_width(f32::INFINITY),
                                );
                            }
                            AdvancedCategory::Directories => {
                                dialog_header(ui, IconKind::Folder, txt.adv_cat_directories, None);
                                ui.separator();
                                ui.add_space(4.0);
                                egui::Grid::new("adv_dir_grid")
                                    .num_columns(2)
                                    .spacing([8.0, 6.0])
                                    .show(ui, |ui| {
                                        ui.label(txt.adv_remote_dir);
                                        ui.add(
                                            TextEdit::singleline(&mut form.initial_remote_dir)
                                                .desired_width(260.0),
                                        );
                                        ui.end_row();

                                        ui.label(txt.adv_local_dir);
                                        ui.horizontal(|ui| {
                                            ui.add(
                                                TextEdit::singleline(&mut form.initial_local_dir)
                                                    .desired_width(175.0),
                                            );
                                            if icons::dialog_button(
                                                ui,
                                                Some(IconKind::FolderOpen),
                                                txt.btn_browse,
                                                DialogBtnStyle::Standard,
                                                editable,
                                            )
                                            .clicked()
                                            {
                                                if let Some(p) =
                                                    rfd::FileDialog::new().pick_folder()
                                                {
                                                    form.initial_local_dir =
                                                        p.to_string_lossy().into_owned();
                                                }
                                            }
                                        });
                                        ui.end_row();
                                    });
                                ui.add_space(8.0);
                                ui.checkbox(
                                    &mut form.sync_browsing_on_connect,
                                    txt.adv_sync_on_connect,
                                );
                                ui.checkbox(&mut form.remember_last_dir, txt.adv_remember_dir);
                            }
                            AdvancedCategory::RecycleBin => {
                                dialog_header(ui, IconKind::Delete, txt.adv_cat_recycle_bin, None);
                                ui.separator();
                                ui.add_space(4.0);
                                let has_bin = !form.recycle_bin_path.trim().is_empty();
                                for (value, label) in [
                                    (&mut form.recycle_deleted, txt.adv_bin_deleted),
                                    (&mut form.recycle_overwritten, txt.adv_bin_overwritten),
                                ] {
                                    ui.add_enabled(has_bin, egui::Checkbox::new(value, label));
                                }
                                ui.add_space(8.0);
                                ui.label(txt.adv_bin_path);
                                ui.add(
                                    TextEdit::singleline(&mut form.recycle_bin_path)
                                        .hint_text("/tmp/recycle-bin")
                                        .desired_width(320.0),
                                );
                                ui.add_space(4.0);
                                if form.has_unusable_bin() {
                                    let color = ui.visuals().error_fg_color;
                                    let text = RichText::new(txt.adv_bin_unusable).color(color);
                                    ui.add(egui::Label::new(text).wrap());
                                }
                                let hint = RichText::new(txt.adv_bin_hint).small();
                                ui.add(egui::Label::new(hint).wrap());
                            }
                            AdvancedCategory::Connection => {
                                dialog_header(ui, IconKind::Connect, txt.adv_cat_connection, None);
                                ui.separator();
                                ui.add_space(4.0);
                                egui::Grid::new("adv_conn_grid")
                                    .num_columns(2)
                                    .spacing([8.0, 6.0])
                                    .show(ui, |ui| {
                                        ui.label(txt.adv_keepalive);
                                        ui.add(
                                            TextEdit::singleline(&mut form.keepalive_secs)
                                                .desired_width(80.0),
                                        );
                                        ui.end_row();

                                        ui.label(txt.adv_timeout);
                                        ui.add(
                                            TextEdit::singleline(&mut form.timeout_secs)
                                                .desired_width(80.0),
                                        );
                                        ui.end_row();

                                        if is_ssh(form.protocol) {
                                            ui.label(txt.adv_expected_hostkey);
                                            ui.add(
                                                TextEdit::singleline(&mut form.expected_hostkey)
                                                    .desired_width(240.0),
                                            );
                                            ui.end_row();
                                        }
                                    });
                            }
                            AdvancedCategory::Sftp => {
                                dialog_header(ui, IconKind::Site, txt.adv_cat_sftp, None);
                                ui.separator();
                                ui.add_space(4.0);
                                egui::Grid::new("adv_sftp_grid")
                                    .num_columns(2)
                                    .spacing([8.0, 6.0])
                                    .show(ui, |ui| {
                                        ui.label(txt.adv_sftp_server);
                                        ui.add(
                                            TextEdit::singleline(&mut form.sftp_server_cmd)
                                                .hint_text("sudo /usr/lib/openssh/sftp-server")
                                                .desired_width(260.0),
                                        );
                                        ui.end_row();
                                    });
                                ui.add_space(10.0);
                                info_callout(ui, txt.adv_sftp_note);
                            }
                            AdvancedCategory::ScpShell => {
                                dialog_header(ui, IconKind::Console, txt.adv_cat_scp, None);
                                ui.separator();
                                ui.add_space(4.0);
                                egui::Grid::new("adv_scp_grid")
                                    .num_columns(2)
                                    .spacing([8.0, 6.0])
                                    .show(ui, |ui| {
                                        ui.label(txt.adv_scp_shell);
                                        ui.add(
                                            TextEdit::singleline(&mut form.scp_shell)
                                                .hint_text("/bin/bash")
                                                .desired_width(260.0),
                                        );
                                        ui.end_row();
                                    });
                                ui.add_space(10.0);
                                info_callout(ui, txt.adv_sftp_note);
                            }
                            AdvancedCategory::SshAuth => {
                                dialog_header(ui, IconKind::Key, txt.adv_cat_ssh_auth, None);
                                ui.separator();
                                ui.add_space(4.0);
                                ui.checkbox(&mut form.use_agent, txt.adv_use_agent);
                                ui.checkbox(&mut form.use_private_key, txt.adv_private_key);
                                ui.add_space(4.0);
                                egui::Grid::new("adv_ssh_grid")
                                    .num_columns(2)
                                    .spacing([8.0, 6.0])
                                    .show(ui, |ui| {
                                        ui.label(txt.adv_private_key);
                                        ui.horizontal(|ui| {
                                            ui.add_enabled(
                                                form.use_private_key,
                                                TextEdit::singleline(&mut form.private_key_path)
                                                    .desired_width(175.0),
                                            );
                                            if icons::dialog_button(
                                                ui,
                                                Some(IconKind::FolderOpen),
                                                txt.btn_browse,
                                                DialogBtnStyle::Standard,
                                                editable && form.use_private_key,
                                            )
                                            .clicked()
                                            {
                                                if let Some(p) = rfd::FileDialog::new().pick_file()
                                                {
                                                    form.private_key_path =
                                                        p.to_string_lossy().into_owned();
                                                }
                                            }
                                        });
                                        ui.end_row();

                                        ui.label(txt.adv_passphrase);
                                        ui.add_enabled(
                                            form.use_private_key,
                                            TextEdit::singleline(&mut form.passphrase)
                                                .password(true)
                                                .hint_text(locked_secret_hint(
                                                    &form.locked_secrets.passphrase,
                                                ))
                                                .desired_width(205.0),
                                        );
                                        ui.end_row();
                                    });
                                ui.add_space(8.0);
                                ui.checkbox(&mut form.ssh_compression, txt.adv_ssh_compression);
                                ui.checkbox(
                                    &mut form.ssh_agent_forwarding,
                                    txt.adv_ssh_agent_fwd,
                                );
                                ui.add_space(10.0);
                                info_callout(ui, txt.adv_auth_password_note);
                            }
                            AdvancedCategory::Proxy => {
                                dialog_header(ui, IconKind::Proxy, txt.adv_cat_proxy, None);
                                ui.separator();
                                ui.add_space(4.0);
                                egui::Grid::new("adv_proxy_grid")
                                    .num_columns(2)
                                    .spacing([8.0, 6.0])
                                    .show(ui, |ui| {
                                        ui.label(txt.adv_proxy_type);
                                        egui::ComboBox::from_id_salt("adv_proxy_kind_combo")
                                            .selected_text(match form.proxy_kind {
                                                ProxyKind::None => txt.adv_proxy_none,
                                                ProxyKind::Socks5 => txt.adv_proxy_socks5,
                                                ProxyKind::HttpConnect => txt.adv_proxy_http,
                                            })
                                            .show_ui(ui, |ui| {
                                                ui.selectable_value(
                                                    &mut form.proxy_kind,
                                                    ProxyKind::None,
                                                    txt.adv_proxy_none,
                                                );
                                                ui.selectable_value(
                                                    &mut form.proxy_kind,
                                                    ProxyKind::Socks5,
                                                    txt.adv_proxy_socks5,
                                                );
                                                ui.selectable_value(
                                                    &mut form.proxy_kind,
                                                    ProxyKind::HttpConnect,
                                                    txt.adv_proxy_http,
                                                );
                                            });
                                        ui.end_row();

                                        let enabled = !matches!(form.proxy_kind, ProxyKind::None);
                                        ui.label(txt.adv_proxy_host);
                                        ui.horizontal(|ui| {
                                            ui.add_enabled(
                                                enabled,
                                                TextEdit::singleline(&mut form.proxy_host)
                                                    .desired_width(165.0),
                                            );
                                            ui.label(txt.adv_proxy_port);
                                            ui.add_enabled(
                                                enabled,
                                                TextEdit::singleline(&mut form.proxy_port)
                                                    .desired_width(55.0),
                                            );
                                        });
                                        ui.end_row();

                                        ui.label(txt.login_user_name);
                                        ui.add_enabled(
                                            enabled,
                                            TextEdit::singleline(&mut form.proxy_user)
                                                .desired_width(220.0),
                                        );
                                        ui.end_row();

                                        ui.label(txt.login_password);
                                        ui.add_enabled(
                                            enabled,
                                            TextEdit::singleline(&mut form.proxy_pass)
                                                .password(true)
                                                .hint_text(locked_secret_hint(
                                                    &form.locked_secrets.proxy_password,
                                                ))
                                                .desired_width(220.0),
                                        );
                                        ui.end_row();
                                    });
                            }
                            AdvancedCategory::Tunnel => {
                                dialog_header(ui, IconKind::Tunnel, txt.adv_cat_tunnel, None);
                                ui.separator();
                                ui.add_space(4.0);
                                ui.checkbox(&mut form.tunnel_enabled, txt.adv_tunnel_enable);
                                ui.add_space(4.0);
                                let en = form.tunnel_enabled;
                                egui::Grid::new("adv_tunnel_grid")
                                    .num_columns(2)
                                    .spacing([8.0, 6.0])
                                    .show(ui, |ui| {
                                        ui.label(txt.adv_tunnel_host);
                                        ui.horizontal(|ui| {
                                            ui.add_enabled(
                                                en,
                                                TextEdit::singleline(&mut form.tunnel_host)
                                                    .desired_width(165.0),
                                            );
                                            ui.label(txt.adv_tunnel_port);
                                            ui.add_enabled(
                                                en,
                                                TextEdit::singleline(&mut form.tunnel_port)
                                                    .desired_width(55.0),
                                            );
                                        });
                                        ui.end_row();

                                        ui.label(txt.adv_tunnel_user);
                                        ui.add_enabled(
                                            en,
                                            TextEdit::singleline(&mut form.tunnel_user)
                                                .desired_width(220.0),
                                        );
                                        ui.end_row();

                                        ui.label(txt.adv_tunnel_password);
                                        ui.add_enabled(
                                            en,
                                            TextEdit::singleline(&mut form.tunnel_password)
                                                .password(true)
                                                .hint_text(locked_secret_hint(
                                                    &form.locked_secrets.tunnel_secret,
                                                ))
                                                .desired_width(220.0),
                                        );
                                        ui.end_row();

                                        ui.label(txt.adv_tunnel_key);
                                        ui.horizontal(|ui| {
                                            ui.add_enabled(
                                                en,
                                                TextEdit::singleline(&mut form.tunnel_key_path)
                                                    .desired_width(165.0),
                                            );
                                            if icons::dialog_button(
                                                ui,
                                                Some(IconKind::FolderOpen),
                                                txt.btn_browse,
                                                DialogBtnStyle::Standard,
                                                editable && en,
                                            )
                                            .clicked()
                                            {
                                                if let Some(p) = rfd::FileDialog::new().pick_file()
                                                {
                                                    form.tunnel_key_path =
                                                        p.to_string_lossy().into_owned();
                                                }
                                            }
                                        });
                                        ui.end_row();
                                    });
                            }
                            AdvancedCategory::Ftp => {
                                dialog_header(
                                    ui,
                                    IconKind::TransferSettings,
                                    txt.adv_cat_ftp,
                                    None,
                                );
                                ui.separator();
                                ui.add_space(4.0);
                                ui.checkbox(&mut form.ftp_passive, txt.adv_ftp_passive);
                                ui.add_space(8.0);
                                ui.label(txt.adv_ftp_post_cmds);
                                ui.add(
                                    TextEdit::multiline(&mut form.ftp_post_login_cmds)
                                        .code_editor()
                                        .desired_rows(5)
                                        .desired_width(f32::INFINITY),
                                );
                            }
                            AdvancedCategory::Tls => {
                                dialog_header(ui, IconKind::Lock, txt.adv_cat_tls, None);
                                ui.separator();
                                ui.add_space(4.0);
                                ui.checkbox(
                                    &mut form.accept_invalid_certs,
                                    txt.adv_accept_invalid_certs,
                                );
                                if uses_tls(form.protocol) {
                                    ui.add_space(6.0);
                                    ui.label(txt.adv_expected_certificate);
                                    ui.add_enabled(
                                        !form.accept_invalid_certs,
                                        TextEdit::singleline(&mut form.expected_hostkey)
                                            .desired_width(f32::INFINITY),
                                    );
                                }
                                ui.add_space(10.0);
                                info_callout(ui, txt.adv_tls_note);
                            }
                            AdvancedCategory::WebDav => {
                                dialog_header(ui, IconKind::Cloud, txt.adv_cat_webdav, None);
                                ui.separator();
                                ui.add_space(4.0);
                                egui::Grid::new("adv_webdav_grid")
                                    .num_columns(2)
                                    .spacing([8.0, 6.0])
                                    .show(ui, |ui| {
                                        ui.label(txt.adv_webdav_base);
                                        ui.add(
                                            TextEdit::singleline(&mut form.webdav_base_path)
                                                .hint_text("/dav")
                                                .desired_width(240.0),
                                        );
                                        ui.end_row();
                                    });
                            }
                            AdvancedCategory::S3 => {
                                dialog_header(ui, IconKind::Cloud, txt.adv_cat_s3, None);
                                ui.separator();
                                ui.add_space(4.0);
                                egui::Grid::new("adv_s3_grid")
                                    .num_columns(2)
                                    .spacing([8.0, 6.0])
                                    .show(ui, |ui| {
                                        ui.label(txt.adv_s3_region);
                                        ui.add(
                                            TextEdit::singleline(&mut form.s3_region)
                                                // Where an empty region comes from.
                                                .hint_text(if form.use_aws_env {
                                                    "~/.aws/config"
                                                } else {
                                                    "us-east-1"
                                                })
                                                .desired_width(240.0),
                                        );
                                        ui.end_row();

                                        ui.label(txt.adv_s3_bucket);
                                        ui.add(
                                            TextEdit::singleline(&mut form.s3_bucket)
                                                .desired_width(240.0),
                                        );
                                        ui.end_row();

                                        ui.label(txt.adv_s3_endpoint);
                                        ui.add(
                                            TextEdit::singleline(&mut form.s3_endpoint)
                                                .desired_width(240.0),
                                        );
                                        ui.end_row();

                                        ui.label(txt.adv_s3_token);
                                        ui.add_enabled(
                                            !form.use_aws_env,
                                            TextEdit::singleline(&mut form.s3_session_token)
                                                .password(true)
                                                .hint_text(locked_secret_hint(
                                                    &form.locked_secrets.s3_session_token,
                                                ))
                                                .desired_width(240.0),
                                        );
                                        ui.end_row();

                                        ui.label("");
                                        ui.checkbox(&mut form.s3_path_style, txt.adv_s3_path_style);
                                        ui.end_row();

                                        ui.label("");
                                        ui.checkbox(&mut form.use_aws_env, txt.adv_aws_use_env);
                                        ui.end_row();

                                        ui.label(txt.adv_aws_profile);
                                        ui.add_enabled(
                                            form.use_aws_env,
                                            TextEdit::singleline(&mut form.aws_profile)
                                                .hint_text("default")
                                                .desired_width(240.0),
                                        );
                                        ui.end_row();
                                    });
                            }
                        });
                    });
                });
            });

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_cancel, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    cancel = true;
                }
                if icons::dialog_button(ui, None, txt.btn_ok, DialogBtnStyle::Primary, true)
                    .clicked()
                {
                    close_requested = true;
                }
            });
        });

    // In a text of several lines, the field keeps the focus.
    close_requested |= keys.confirms(ctx);
    cancel |= !open || keys.escape;
    if close_requested && editable && form.has_unusable_bin() {
        // The page tells why.
        form.advanced_category = AdvancedCategory::RecycleBin;
        close_requested = false;
    }
    if close_requested || cancel {
        let before = form.before_advanced.take();
        if let Some(before) = before.filter(|_| !close_requested) {
            form.cancel_advanced(*before);
        }
        form.advanced_open = false;
    }
}

#[derive(Default)]
pub struct CopyConfirmState {
    pub open: bool,
    pub is_upload: bool,
    pub is_move: bool,
    pub source_summary: String,
    pub target: String,
    pub background: bool,
    pub open_transfer_settings: bool,
    /// The settings of this transfer become the default.
    pub save_settings: bool,
    /// Puts the cursor into the target.
    pub just_opened: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyConfirmAction {
    None,
    Confirmed {
        target: String,
        background: bool,
        delete_source: bool,
        save_settings: bool,
    },
}

pub fn show_copy_confirm_dialog(
    ctx: &egui::Context,
    state: &mut CopyConfirmState,
    transfer_options: &TransferOptions,
    txt: &UiText,
) -> CopyConfirmAction {
    if !state.open {
        return CopyConfirmAction::None;
    }

    let mut action = CopyConfirmAction::None;
    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_copy_confirm_dialog_v2");
    let title = match (state.is_move, state.is_upload) {
        (true, true) => txt.copy_move_upload_title,
        (true, false) => txt.copy_move_download_title,
        (false, true) => txt.copy_upload_title,
        (false, false) => txt.copy_download_title,
    };
    let dir_icon = if state.is_move {
        IconKind::Move
    } else if state.is_upload {
        IconKind::Upload
    } else {
        IconKind::Download
    };

    egui::Window::new(title)
        .id(egui::Id::new("winscp_copy_confirm_dialog_v2"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 510.0, 265.0))
        .default_width(510.0)
        .min_width(510.0)
        .max_width(520.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(ui, dir_icon, &state.source_summary, Some(txt.copy_target_label));

            if state.is_move {
                info_callout(ui, txt.copy_move_warn);
                ui.add_space(4.0);
            }

            let mut enter = keys.enter;
            let just_opened = std::mem::take(&mut state.just_opened);
            if !state.is_upload {
                ui.horizontal(|ui| {
                    let input_w = (ui.available_width() - 96.0).max(200.0);
                    let resp = ui.add(
                        TextEdit::singleline(&mut state.target).desired_width(input_w),
                    );
                    enter |= resp.lost_focus() && keys.enter_in_text;
                    if just_opened {
                        start_typing_in(ui, &resp, &state.target);
                    }
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::FolderOpen),
                        txt.btn_browse,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                    {
                        if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                            state.target = folder.to_string_lossy().into_owned();
                        }
                    }
                });
            } else {
                let resp = ui.add(
                    TextEdit::singleline(&mut state.target).desired_width(f32::INFINITY),
                );
                enter |= resp.lost_focus() && keys.enter_in_text;
                if just_opened {
                    start_typing_in(ui, &resp, &state.target);
                }
            }

            ui.add_space(6.0);
            let summary = transfer_summary_text(transfer_options, txt);
            white_box(ui, |ui| {
                ui.set_min_width(468.0);
                ui.horizontal(|ui| {
                    // The button keeps its place however long the summary is.
                    let text_w = (ui.available_width() - 180.0).max(200.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(text_w, 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(text_w);
                            ui.add(egui::Label::new(RichText::new(&summary).small()).wrap());
                        },
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if icons::dialog_button(
                            ui,
                            Some(IconKind::TransferSettings),
                            txt.copy_transfer_settings,
                            DialogBtnStyle::Standard,
                            true,
                        )
                        .clicked()
                        {
                            state.open_transfer_settings = true;
                        }
                    });
                });
            });

            ui.checkbox(&mut state.save_settings, txt.copy_save_settings);

            ui.add_space(5.0);
            ui.checkbox(&mut state.background, txt.copy_background);
            ui.checkbox(&mut state.is_move, txt.copy_delete_source);

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_cancel, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }
                if icons::dialog_button(
                    ui,
                    Some(dir_icon),
                    txt.btn_ok,
                    DialogBtnStyle::Primary,
                    true,
                )
                .clicked()
                    || enter
                {
                    action = CopyConfirmAction::Confirmed {
                        target: state.target.trim().to_string(),
                        background: state.background,
                        delete_source: state.is_move,
                        save_settings: state.save_settings,
                    };
                    close_requested = true;
                }
            });
        });

    close_requested |= keys.escape;
    state.open = open && !close_requested;
    action
}

#[derive(Default)]
#[allow(dead_code)]
pub struct DeleteConfirmState {
    pub open: bool,
    pub is_remote: bool,
    /// What is really going to happen to local files, not what the preferences say: Shift+F8 does
    /// the opposite.
    pub use_trash: bool,
    /// The recycle bin of the server that gets the items, unless they are deleted for good.
    pub bin: Option<DeleteToBin>,
    pub item_names: Vec<String>,
}

/// See [`DeleteConfirmState::bin`].
pub struct DeleteToBin {
    pub dir: String,
    /// Whether it is known where the bin is, and so which items are exempt from it.
    pub is_located: bool,
    /// Positions of the items that are in the bin, and so are deleted for good.
    pub exempt: HashSet<usize>,
    /// Positions of those that stay: the bin itself, and directories that have it in them.
    pub refused: HashSet<usize>,
}

impl DeleteConfirmState {
    /// Whether the dialog can do anything with the items.
    fn can_delete(&self) -> bool {
        self.bin.as_ref().is_none_or(|bin| bin.refused.len() < self.item_names.len())
    }

    /// What is going to happen.
    fn warning(&self, txt: &UiText) -> Cow<'static, str> {
        match &self.bin {
            Some(bin) => {
                let (exempt, refused) = (bin.exempt.len(), bin.refused.len());
                let mut lines = Vec::new();
                if exempt + refused < self.item_names.len() {
                    lines.push(format!("{} {}", txt.delete_warn_bin, shown_name(&bin.dir)));
                }
                if !bin.is_located {
                    lines.push(txt.delete_bin_unknown.into());
                }
                if exempt == self.item_names.len() {
                    lines.push(txt.delete_bin_all_exempt.into());
                } else if exempt > 0 {
                    lines.push(txt.delete_bin_exempt.into());
                }
                if refused > 0 {
                    lines.push(txt.delete_bin_refused.into());
                }
                lines.join("\n").into()
            }
            None if self.is_remote => txt.delete_warn_remote.into(),
            None if self.use_trash => txt.delete_warn_recycle.into(),
            None => txt.delete_warn_local.into(),
        }
    }
}

pub fn show_delete_confirm_dialog(
    ctx: &egui::Context,
    state: &mut DeleteConfirmState,
    txt: &UiText,
) -> Option<bool> {
    if !state.open {
        return None;
    }

    let mut result: Option<bool> = None;
    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_delete_confirm_dialog_v2");

    egui::Window::new(txt.delete_title)
        .id(egui::Id::new("winscp_delete_confirm_dialog_v2"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 460.0, 320.0))
        .default_width(460.0)
        .min_width(460.0)
        .max_width(460.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            let header_title = format!("{} ({})", txt.delete_prompt, state.item_names.len());
            let warning = state.warning(txt);
            dialog_header(ui, IconKind::Warning, &header_title, Some(&warning));

            white_box(ui, |ui| {
                ui.set_min_width(420.0);
                ScrollArea::vertical()
                    .id_salt("delete_items_scroll")
                    .max_height(184.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        let stripe_fill = ui.visuals().faint_bg_color;
                        let text_color = ui.visuals().text_color();
                        for (idx, name) in state.item_names.iter().enumerate() {
                            let row_fill = if idx % 2 == 1 {
                                stripe_fill
                            } else {
                                Color32::TRANSPARENT
                            };
                            egui::Frame::new()
                                .fill(row_fill)
                                .inner_margin(egui::Margin::symmetric(4, 2))
                                .show(ui, |ui| {
                                    ui.set_min_width(406.0);
                                    ui.horizontal(|ui| {
                                        icons::draw_icon(ui, IconKind::FileGeneric, 14.0);
                                        let mark = state.bin.as_ref().and_then(|bin| {
                                            if bin.refused.contains(&idx) {
                                                return Some(txt.delete_mark_refused);
                                            }
                                            let is_exempt = bin.exempt.contains(&idx);
                                            is_exempt.then_some(txt.delete_mark_exempt)
                                        });
                                        if let Some(mark) = mark {
                                            let color = ui.visuals().warn_fg_color;
                                            ui.label(RichText::new(mark).small().color(color));
                                        }
                                        ui.label(
                                            RichText::new(shown_name(name)).monospace().color(text_color),
                                        );
                                    });
                                });
                        }
                    });
            });

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_cancel, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    result = Some(false);
                    close_requested = true;
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Delete),
                    txt.act_delete,
                    DialogBtnStyle::Danger,
                    state.can_delete(),
                )
                .clicked()
                    || (keys.enter && state.can_delete())
                {
                    result = Some(true);
                    close_requested = true;
                }
            });
        });

    if (!open || keys.escape) && result.is_none() {
        result = Some(false);
        close_requested = true;
    }
    state.open = open && !close_requested;
    result
}

#[derive(Debug, Clone)]
pub enum FindDialogAction {
    None,
    GoTo {
        dir: String,
        /// Name of the file there.
        file: Option<String>,
    },
    Download(Vec<RemoteEntry>),
    Edit(RemoteEntry),
    Delete(Vec<RemoteEntry>),
}

impl FindDialogAction {
    fn go_to(entry: &RemoteEntry) -> Self {
        if entry.is_dir() {
            Self::GoTo {
                dir: entry.full_path.clone(),
                file: None,
            }
        } else {
            Self::GoTo {
                dir: parent_remote_path(&entry.full_path),
                file: Some(entry.name.clone()),
            }
        }
    }
}

pub struct FindDialogState {
    pub open: bool,
    pub just_opened: bool,
    pub owner_tab_id: Option<Uuid>,
    /// Where `results` were found.
    pub server: Option<ServerIdentity>,
    pub mask: String,
    pub search_path: String,
    pub min_size_kb: String,
    pub max_size_kb: String,
    pub recursive: bool,
    pub text_query: String,
    pub case_sensitive: bool,
    pub searching: bool,
    pub results: Vec<RemoteEntry>,
    pub selected_idx: Option<usize>,
    pub selected_indices: HashSet<usize>,
}

impl Default for FindDialogState {
    fn default() -> Self {
        Self {
            open: false,
            just_opened: false,
            owner_tab_id: None,
            server: None,
            mask: "*".to_string(),
            search_path: "/".to_string(),
            min_size_kb: String::new(),
            max_size_kb: String::new(),
            recursive: true,
            text_query: String::new(),
            case_sensitive: false,
            searching: false,
            results: Vec::new(),
            selected_idx: None,
            selected_indices: HashSet::new(),
        }
    }
}

pub fn show_find_dialog(
    ctx: &egui::Context,
    state: &mut FindDialogState,
    tab_id: Uuid,
    server: Option<ServerIdentity>,
    cmd_tx: &mpsc::UnboundedSender<UiCommand>,
    txt: &UiText,
) -> FindDialogAction {
    if !state.open {
        return FindDialogAction::None;
    }

    let mut action = FindDialogAction::None;
    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_find_dialog_v2");
    let target_tab = state.owner_tab_id.unwrap_or(tab_id);

    egui::Window::new(txt.find_title)
        .id(egui::Id::new("winscp_find_dialog_v2"))
        .open(&mut open)
        .default_pos(side_window_pos(ctx, 640.0, 470.0, -245.0))
        .default_size([640.0, 470.0])
        .min_size([560.0, 420.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Find, txt.find_title, None);

            let mut trigger_search = false;
            egui::Grid::new("find_form_grid")
                .num_columns(2)
                .spacing([8.0, 5.0])
                .show(ui, |ui| {
                    ui.label(txt.find_file_mask);
                    let r = ui.add(TextEdit::singleline(&mut state.mask).desired_width(380.0));
                    if std::mem::take(&mut state.just_opened) {
                        start_typing_in(ui, &r, &state.mask);
                    }
                    ui.end_row();

                    ui.label(txt.find_search_path);
                    ui.add(TextEdit::singleline(&mut state.search_path).desired_width(380.0));
                    ui.end_row();

                    ui.label(txt.find_text_inside);
                    ui.horizontal(|ui| {
                        ui.add(TextEdit::singleline(&mut state.text_query).desired_width(245.0));
                        ui.checkbox(&mut state.case_sensitive, txt.find_case_sensitive);
                    });
                    ui.end_row();

                    ui.label(txt.find_size_range);
                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut state.min_size_kb)
                                .hint_text(txt.find_min_kb)
                                .desired_width(80.0),
                        );
                        ui.label("—");
                        ui.add(
                            TextEdit::singleline(&mut state.max_size_kb)
                                .hint_text(txt.find_max_kb)
                                .desired_width(80.0),
                        );
                        ui.checkbox(&mut state.recursive, txt.find_recursive);
                    });
                    ui.end_row();
                });

            // With a result selected, the default button is the one that goes there.
            let has_result = state.selected_idx.is_some() || !state.selected_indices.is_empty();
            let goes_there = keys.enter && has_result;
            trigger_search |= keys.confirms(ctx) && !goes_there && !state.searching;

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Find),
                    txt.find_start,
                    DialogBtnStyle::Primary,
                    !state.searching,
                )
                .clicked()
                {
                    trigger_search = true;
                }
                if state.searching {
                    ui.spinner();
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Stop),
                        txt.act_stop,
                        DialogBtnStyle::Danger,
                        true,
                    )
                    .clicked()
                    {
                        let _ = cmd_tx.send(UiCommand::CancelFind { tab_id: target_tab });
                        state.searching = false;
                    }
                } else {
                    ui.label(
                        RichText::new(format!("{}: {}", txt.find_results, state.results.len()))
                            .small()
                            .weak(),
                    );
                }
            });

            if trigger_search {
                let min_size = state
                    .min_size_kb
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .map(|kb| kb * 1024);
                let max_size = state
                    .max_size_kb
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .map(|kb| kb * 1024);
                let options = FindOptions {
                    mask: FileMask::parse(&state.mask),
                    min_size,
                    max_size,
                    recursive: state.recursive,
                    text_query: (!state.text_query.trim().is_empty())
                        .then(|| state.text_query.trim().to_string()),
                    case_sensitive: state.case_sensitive,
                };
                state.owner_tab_id = Some(target_tab);
                state.server.clone_from(&server);
                state.searching = true;
                state.results.clear();
                state.selected_idx = None;
                state.selected_indices.clear();
                let _ = cmd_tx.send(UiCommand::FindFiles {
                    tab_id: target_tab,
                    server: server.clone(),
                    root: state.search_path.trim().to_string(),
                    options,
                });
            }

            // Prune out-of-bounds indices if results changed
            let res_len = state.results.len();
            state.selected_indices.retain(|&i| i < res_len);
            if state.selected_idx.is_some_and(|i| i >= res_len) {
                state.selected_idx = None;
            }

            let modifiers = ui.input(|i| i.modifiers);
            let mut ctx_action: Option<FindDialogAction> = None;
            let mut copy_requested = false;

            ui.add_space(6.0);
            white_box(ui, |ui| {
                let box_w = ui.available_width().max(520.0);
                ui.set_min_width(box_w);
                ScrollArea::vertical()
                    .id_salt("find_results_scroll")
                    .max_height(210.0)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        let row_w = (box_w - 14.0).max(500.0);
                        let results_snapshot = state.results.clone();
                        for (idx, entry) in results_snapshot.iter().enumerate() {
                            let selected = state.selected_indices.contains(&idx)
                                || state.selected_idx == Some(idx);
                            let size_label = format_size(entry.size);
                            let resp = selectable_icon_row(
                                ui,
                                icons::icon_for_entry(entry),
                                &shown_name(&entry.full_path),
                                Some(&size_label),
                                selected,
                                idx % 2 == 1,
                                false,
                                22.0,
                                row_w,
                            );
                            if resp.clicked() {
                                if modifiers.ctrl || modifiers.command {
                                    if state.selected_indices.contains(&idx) {
                                        state.selected_indices.remove(&idx);
                                        if state.selected_idx == Some(idx) {
                                            state.selected_idx =
                                                state.selected_indices.iter().copied().min();
                                        }
                                    } else {
                                        state.selected_indices.insert(idx);
                                        state.selected_idx = Some(idx);
                                    }
                                } else if modifiers.shift {
                                    let anchor = state.selected_idx.unwrap_or(idx);
                                    let (lo, hi) =
                                        if anchor <= idx { (anchor, idx) } else { (idx, anchor) };
                                    for i in lo..=hi {
                                        state.selected_indices.insert(i);
                                    }
                                    state.selected_idx = Some(idx);
                                } else {
                                    state.selected_indices.clear();
                                    state.selected_indices.insert(idx);
                                    state.selected_idx = Some(idx);
                                }
                            }
                            if resp.secondary_clicked() && !selected {
                                state.selected_indices.clear();
                                state.selected_indices.insert(idx);
                                state.selected_idx = Some(idx);
                            }
                            if resp.double_clicked() {
                                action = FindDialogAction::go_to(entry);
                                close_requested = true;
                            }
                            resp.context_menu(|ui| {
                                ui.set_min_width(210.0);
                                let cur_sel: Vec<RemoteEntry> = results_snapshot
                                    .iter()
                                    .enumerate()
                                    .filter(|(i, _)| {
                                        state.selected_indices.contains(i)
                                            || state.selected_idx == Some(*i)
                                    })
                                    .map(|(_, e)| e.clone())
                                    .collect();
                                let edit_target =
                                    cur_sel.iter().find(|e| !e.is_dir()).cloned();
                                if icons::menu_item(
                                    ui,
                                    IconKind::FolderOpen,
                                    txt.find_go_to,
                                    "",
                                    true,
                                )
                                .clicked()
                                {
                                    ctx_action = Some(FindDialogAction::go_to(entry));
                                    close_requested = true;
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::Download,
                                    txt.find_download,
                                    "",
                                    !cur_sel.is_empty(),
                                )
                                .clicked()
                                {
                                    ctx_action = Some(FindDialogAction::Download(cur_sel.clone()));
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::Edit,
                                    txt.find_edit,
                                    "",
                                    edit_target.is_some(),
                                )
                                .clicked()
                                {
                                    if let Some(target) = edit_target {
                                        ctx_action = Some(FindDialogAction::Edit(target));
                                    }
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::Delete,
                                    txt.find_delete,
                                    "",
                                    !cur_sel.is_empty(),
                                )
                                .clicked()
                                {
                                    ctx_action = Some(FindDialogAction::Delete(cur_sel.clone()));
                                    ui.close();
                                }
                                ui.separator();
                                if icons::menu_item(
                                    ui,
                                    IconKind::Clipboard,
                                    txt.find_copy_results,
                                    "",
                                    true,
                                )
                                .clicked()
                                {
                                    copy_requested = true;
                                    ui.close();
                                }
                            });
                        }
                    });
            });

            if let Some(ca) = ctx_action {
                action = ca;
            }

            let selected_entries: Vec<RemoteEntry> = state
                .results
                .iter()
                .enumerate()
                .filter(|(i, _)| {
                    state.selected_indices.contains(i) || state.selected_idx == Some(*i)
                })
                .map(|(_, e)| e.clone())
                .collect();
            let has_selection = !selected_entries.is_empty();
            let first_selected = selected_entries.first().cloned();
            let first_file_selected = selected_entries.iter().find(|e| !e.is_dir()).cloned();

            if copy_requested {
                let paths: Vec<&str> = if has_selection {
                    selected_entries.iter().map(|e| e.full_path.as_str()).collect()
                } else {
                    state.results.iter().map(|e| e.full_path.as_str()).collect()
                };
                ctx.copy_text(paths.join("\n"));
            }

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(5.0, 4.0);
                if icons::dialog_button(
                    ui,
                    Some(IconKind::FolderOpen),
                    txt.find_go_to,
                    DialogBtnStyle::Primary,
                    first_selected.is_some(),
                )
                .clicked()
                    || goes_there
                {
                    if let Some(entry) = first_selected {
                        action = FindDialogAction::go_to(&entry);
                        close_requested = true;
                    }
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Download),
                    txt.find_download,
                    DialogBtnStyle::Standard,
                    has_selection,
                )
                .clicked()
                {
                    action = FindDialogAction::Download(selected_entries.clone());
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Edit),
                    txt.find_edit,
                    DialogBtnStyle::Standard,
                    first_file_selected.is_some(),
                )
                .clicked()
                {
                    if let Some(entry) = first_file_selected {
                        action = FindDialogAction::Edit(entry);
                    }
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Delete),
                    txt.find_delete,
                    DialogBtnStyle::Danger,
                    has_selection,
                )
                .clicked()
                {
                    action = FindDialogAction::Delete(selected_entries.clone());
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Clipboard),
                    txt.find_copy_results,
                    DialogBtnStyle::Standard,
                    !state.results.is_empty(),
                )
                .clicked()
                {
                    let paths: Vec<&str> = if has_selection {
                        selected_entries.iter().map(|e| e.full_path.as_str()).collect()
                    } else {
                        state.results.iter().map(|e| e.full_path.as_str()).collect()
                    };
                    ctx.copy_text(paths.join("\n"));
                }
            });

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_close, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }
            });
        });

    if keys.escape && !state.searching {
        close_requested = true;
    }
    state.open = open && !close_requested;
    if state.searching && (keys.escape || !state.open) {
        // As in the original, Escape stops the search first, and it does not go on unseen.
        let _ = cmd_tx.send(UiCommand::CancelFind { tab_id: target_tab });
        state.searching = false;
    }
    action
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BookmarkAction {
    None,
    NavigateRemote(String),
    NavigatePair { local: String, remote: String },
}

#[derive(Default)]
pub struct BookmarksDialogState {
    pub open: bool,
    pub show_profiles_tab: bool,
    pub use_shared: bool,
    /// By value, as another window may change the list.
    pub selected: Option<String>,
    pub selected_profile: Option<String>,
    /// The sites have to be saved.
    pub changed: bool,
    pub manual_path: String,
    pub profile_name_input: String,
}

pub fn show_bookmarks_dialog(
    ctx: &egui::Context,
    state: &mut BookmarksDialogState,
    site_id: Option<Uuid>,
    current_local_dir: &Path,
    current_remote_dir: &str,
    site_store: &mut SiteStore,
    txt: &UiText,
) -> BookmarkAction {
    if !state.open {
        return BookmarkAction::None;
    }

    let mut action = BookmarkAction::None;
    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_bookmarks_dialog_v2");
    // Another window may have deleted the site.
    let site_id = site_id.filter(|id| find_site(site_store, *id).is_some());
    let showing_shared = state.use_shared || site_id.is_none();

    egui::Window::new(txt.bm_title)
        .id(egui::Id::new("winscp_bookmarks_dialog_v2"))
        .open(&mut open)
        .default_pos(side_window_pos(ctx, 540.0, 420.0, -275.0))
        .default_size([540.0, 420.0])
        .min_size([500.0, 380.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Bookmark, txt.bm_title, Some(current_remote_dir));

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if icons::icon_toggle_button(
                    ui,
                    IconKind::Bookmark,
                    txt.bm_tab_bookmarks,
                    "",
                    !state.show_profiles_tab,
                )
                .clicked()
                {
                    state.show_profiles_tab = false;
                }
                if icons::icon_toggle_button(
                    ui,
                    IconKind::SyncBrowse,
                    txt.bm_tab_profiles,
                    "",
                    state.show_profiles_tab,
                )
                .clicked()
                {
                    state.show_profiles_tab = true;
                }
                ui.separator();
                let mut shared_flag = showing_shared;
                let shared_resp = ui.add_enabled(
                    site_id.is_some(),
                    egui::Checkbox::new(&mut shared_flag, txt.bm_shared_section),
                );
                if shared_resp.changed() {
                    state.use_shared = shared_flag;
                    state.selected = None;
                    state.selected_profile = None;
                }
            });
            ui.add_space(6.0);

            if !state.show_profiles_tab {
                ui.horizontal(|ui| {
                    let input_w = (ui.available_width() - 98.0).max(160.0);
                    let resp = ui.add(
                        TextEdit::singleline(&mut state.manual_path)
                            .hint_text(current_remote_dir)
                            .desired_width(input_w),
                    );
                    let has_path = !state.manual_path.trim().is_empty();
                    let open_clicked = icons::dialog_button(
                        ui,
                        Some(IconKind::FolderOpen),
                        txt.bm_open,
                        DialogBtnStyle::Primary,
                        has_path,
                    )
                    .clicked();
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if (open_clicked || enter || keys.enter) && has_path {
                        action = BookmarkAction::NavigateRemote(
                            state.manual_path.trim().to_string(),
                        );
                        close_requested = true;
                    }
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Bookmark),
                        txt.bm_add_current,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                    {
                        if showing_shared {
                            site_store.add_shared_bookmark(current_remote_dir.to_string());
                            state.changed = true;
                        } else if let Some(id) = site_id {
                            state.changed |=
                                site_store.add_bookmark(id, current_remote_dir.to_string());
                        }
                    }
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Delete),
                        txt.bm_remove,
                        DialogBtnStyle::Danger,
                        state.selected.is_some(),
                    )
                    .clicked()
                    {
                        if let Some(path) = state.selected.take() {
                            if showing_shared {
                                let shared = site_store.shared_bookmarks();
                                let idx = shared.iter().position(|b| *b == path);
                                state.changed |=
                                    idx.is_some_and(|i| site_store.remove_shared_bookmark(i));
                            } else if let Some(id) = site_id {
                                state.changed |= site_store.remove_bookmark(id, &path);
                            }
                        }
                    }
                });

                ui.add_space(6.0);
                let bookmarks: Vec<String> = if showing_shared {
                    site_store.shared_bookmarks().to_vec()
                } else {
                    site_id
                        .and_then(|id| site_store.list().iter().find(|s| s.id == id))
                        .map(|s| s.bookmarks.clone())
                        .unwrap_or_default()
                };

                white_box(ui, |ui| {
                    ui.set_min_width(480.0);
                    ScrollArea::vertical()
                        .id_salt("bookmarks_list_scroll")
                        .max_height(195.0)
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            if bookmarks.is_empty() {
                                ui.label(RichText::new(txt.bm_empty).italics().weak());
                            }
                            for (idx, path) in bookmarks.iter().enumerate() {
                                let selected = state.selected.as_ref() == Some(path);
                                let resp = selectable_icon_row(
                                    ui,
                                    IconKind::Bookmark,
                                    path,
                                    None,
                                    selected,
                                    idx % 2 == 1,
                                    true,
                                    22.0,
                                    470.0,
                                );
                                if resp.clicked() {
                                    state.selected = Some(path.clone());
                                    state.manual_path = path.clone();
                                }
                                if resp.double_clicked() {
                                    action = BookmarkAction::NavigateRemote(path.clone());
                                    close_requested = true;
                                }
                            }
                        });
                });
            } else {
                let local_str = current_local_dir.to_string_lossy().into_owned();
                let mut add_pair_now = false;
                ui.horizontal(|ui| {
                    ui.label(txt.bm_profile_name);
                    let resp = ui.add(
                        TextEdit::singleline(&mut state.profile_name_input)
                            .hint_text(format!(
                                "{} <-> {current_remote_dir}",
                                current_local_dir
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or(&local_str)
                            ))
                            .desired_width(f32::INFINITY),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        add_pair_now = true;
                    }
                });

                ui.add_space(6.0);
                let profiles: Vec<LocationProfile> = if showing_shared {
                    site_store.shared_location_profiles().to_vec()
                } else {
                    site_id
                        .and_then(|id| site_store.list().iter().find(|s| s.id == id))
                        .map(|s| s.location_profiles.clone())
                        .unwrap_or_default()
                };

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::SyncBrowse),
                        txt.bm_profile_add,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                    {
                        add_pair_now = true;
                    }
                    let selected_idx = state
                        .selected_profile
                        .as_ref()
                        .and_then(|name| profiles.iter().position(|p| p.name == *name));
                    let selected_prof = selected_idx.map(|idx| profiles[idx].clone());
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::FolderOpen),
                        txt.bm_open,
                        DialogBtnStyle::Primary,
                        selected_prof.is_some(),
                    )
                    .clicked()
                    {
                        if let Some(prof) = selected_prof {
                            action = BookmarkAction::NavigatePair {
                                local: prof.local_dir,
                                remote: prof.remote_dir,
                            };
                            close_requested = true;
                        }
                    }
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Delete),
                        txt.bm_remove,
                        DialogBtnStyle::Danger,
                        selected_idx.is_some(),
                    )
                    .clicked()
                    {
                        if let Some(idx) = selected_idx {
                            state.selected_profile = None;
                            if showing_shared {
                                state.changed |= site_store.remove_shared_location_profile(idx);
                            } else if let Some(id) = site_id {
                                state.changed |= site_store.remove_location_profile(id, idx);
                            }
                        }
                    }
                });

                if add_pair_now {
                    let name = if state.profile_name_input.trim().is_empty() {
                        format!(
                            "{} <-> {current_remote_dir}",
                            current_local_dir
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(&local_str)
                        )
                    } else {
                        state.profile_name_input.trim().to_string()
                    };
                    let profile = LocationProfile {
                        name,
                        local_dir: local_str.clone(),
                        remote_dir: current_remote_dir.to_string(),
                    };
                    if showing_shared {
                        site_store.add_shared_location_profile(profile);
                        state.changed = true;
                        state.profile_name_input.clear();
                    } else if let Some(id) = site_id {
                        if site_store.add_location_profile(id, profile) {
                            state.changed = true;
                            state.profile_name_input.clear();
                        }
                    }
                }

                ui.add_space(6.0);
                white_box(ui, |ui| {
                    ui.set_min_width(480.0);
                    ScrollArea::vertical()
                        .id_salt("location_profiles_scroll")
                        .max_height(195.0)
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            if profiles.is_empty() {
                                ui.label(RichText::new(txt.bm_profile_empty).italics().weak());
                            }
                            let dark = ui.visuals().dark_mode;
                            let stripe_fill = ui.visuals().faint_bg_color;
                            for (idx, prof) in profiles.iter().enumerate() {
                                let selected = state.selected_profile.as_ref() == Some(&prof.name);
                                let fill = if selected {
                                    if dark {
                                        Color32::from_rgb(9, 71, 113)
                                    } else {
                                        Color32::from_rgb(204, 232, 255)
                                    }
                                } else if idx % 2 == 1 {
                                    stripe_fill
                                } else {
                                    Color32::TRANSPARENT
                                };
                                let stroke = if selected {
                                    egui::Stroke::new(1.0, Color32::from_rgb(0, 120, 215))
                                } else {
                                    egui::Stroke::NONE
                                };
                                let frame_resp = egui::Frame::new()
                                    .fill(fill)
                                    .stroke(stroke)
                                    .corner_radius(egui::CornerRadius::same(2))
                                    .inner_margin(egui::Margin::symmetric(6, 4))
                                    .show(ui, |ui| {
                                        ui.set_min_width(446.0);
                                        ui.horizontal(|ui| {
                                            icons::draw_icon(ui, IconKind::SyncBrowse, 14.0);
                                            ui.label(RichText::new(&prof.name).strong());
                                        });
                                        ui.label(
                                            RichText::new(format!(
                                                "{} <-> {}",
                                                prof.local_dir, prof.remote_dir
                                            ))
                                            .small()
                                            .monospace()
                                            .color(ui.visuals().weak_text_color()),
                                        );
                                    })
                                    .response;
                                let click_resp = ui.interact(
                                    frame_resp.rect,
                                    ui.make_persistent_id(("loc_profile_row", idx)),
                                    egui::Sense::click(),
                                );
                                if click_resp.clicked() {
                                    state.selected_profile = Some(prof.name.clone());
                                }
                                if click_resp.double_clicked() || (selected && keys.enter) {
                                    action = BookmarkAction::NavigatePair {
                                        local: prof.local_dir.clone(),
                                        remote: prof.remote_dir.clone(),
                                    };
                                    close_requested = true;
                                }
                            }
                        });
                });
            }

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_close, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }
            });
        });

    close_requested |= keys.escape;
    state.open = open && !close_requested;
    action
}

pub struct GenerateUrlDialogState {
    pub open: bool,
    pub config: Option<SessionConfig>,
    pub active_tab_code: bool,
    pub include_password: bool,
    pub include_username: bool,
    pub include_hostkey: bool,
    pub include_remote_dir: bool,
    pub include_advanced: bool,
    pub code_format: CodeGenFormat,
    pub session_url: String,
    pub script_snippet: String,
    pub copied_url: bool,
    pub copied_script: bool,
}

impl Default for GenerateUrlDialogState {
    fn default() -> Self {
        Self {
            open: false,
            config: None,
            active_tab_code: false,
            include_password: false,
            include_username: true,
            include_hostkey: true,
            include_remote_dir: true,
            include_advanced: true,
            code_format: CodeGenFormat::ScriptFile,
            session_url: String::new(),
            script_snippet: String::new(),
            copied_url: false,
            copied_script: false,
        }
    }
}

impl GenerateUrlDialogState {
    fn url_gen_options(&self) -> UrlGenOptions {
        UrlGenOptions {
            include_password: self.include_password,
            include_username: self.include_username,
            include_hostkey: self.include_hostkey,
            include_remote_dir: self.include_remote_dir,
            include_advanced: self.include_advanced,
        }
    }

    fn regenerate(&mut self) {
        if let Some(cfg) = &self.config {
            let opts = self.url_gen_options();
            self.session_url = generate_session_url_with_options(cfg, &opts);
            self.script_snippet = generate_code_snippet(cfg, self.code_format, &opts);
        }
    }

    pub fn open_for_config(&mut self, config: SessionConfig) {
        self.open = true;
        self.active_tab_code = false;
        self.include_password = false;
        self.include_username = true;
        self.include_hostkey = true;
        self.include_remote_dir = true;
        self.include_advanced = true;
        self.code_format = CodeGenFormat::ScriptFile;
        self.config = Some(config);
        self.regenerate();
        self.copied_url = false;
        self.copied_script = false;
    }

    #[allow(dead_code)]
    pub fn open_with(&mut self, session_url: String, script_snippet: String) {
        self.open = true;
        self.config = None;
        self.active_tab_code = false;
        self.include_password = false;
        self.session_url = session_url;
        self.script_snippet = script_snippet;
        self.copied_url = false;
        self.copied_script = false;
    }
}

pub fn show_generate_url_dialog(
    ctx: &egui::Context,
    state: &mut GenerateUrlDialogState,
    txt: &UiText,
) {
    if !state.open {
        return;
    }

    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_genurl_dialog_v2");

    egui::Window::new(txt.genurl_title)
        .id(egui::Id::new("winscp_genurl_dialog_v2"))
        .open(&mut open)
        .default_pos(side_window_pos(ctx, 620.0, 460.0, 260.0))
        .default_size([620.0, 460.0])
        .min_size([540.0, 390.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::GenerateUrl, txt.genurl_title, None);

            // 2 Tabs: URL | Code / Script
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if icons::icon_toggle_button(
                    ui,
                    IconKind::GenerateUrl,
                    txt.gen_tab_url,
                    "",
                    !state.active_tab_code,
                )
                .clicked()
                {
                    state.active_tab_code = false;
                }
                if icons::icon_toggle_button(
                    ui,
                    IconKind::FileCode,
                    txt.gen_tab_code,
                    "",
                    state.active_tab_code,
                )
                .clicked()
                {
                    state.active_tab_code = true;
                }
            });
            ui.add_space(6.0);

            if state.config.is_some() {
                white_box(ui, |ui| {
                    ui.set_min_width(ui.available_width().max(480.0));
                    let mut changed = false;
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(12.0, 4.0);
                        changed |= ui
                            .checkbox(&mut state.include_username, txt.gen_opt_user)
                            .changed();
                        changed |= ui
                            .checkbox(&mut state.include_password, txt.genurl_include_password)
                            .changed();
                        changed |= ui
                            .checkbox(&mut state.include_hostkey, txt.gen_opt_hostkey)
                            .changed();
                        changed |= ui
                            .checkbox(&mut state.include_remote_dir, txt.gen_opt_dir)
                            .changed();
                        changed |= ui
                            .checkbox(&mut state.include_advanced, txt.gen_opt_adv)
                            .changed();
                    });
                    if changed {
                        state.regenerate();
                        state.copied_url = false;
                        state.copied_script = false;
                    }
                });
                ui.add_space(8.0);
            }

            if !state.active_tab_code {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(txt.genurl_session_url).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (icon, lbl) = if state.copied_url {
                            (IconKind::Check, txt.btn_copied)
                        } else {
                            (IconKind::Clipboard, txt.btn_copy)
                        };
                        if icons::dialog_button(
                            ui,
                            Some(icon),
                            lbl,
                            DialogBtnStyle::Primary,
                            true,
                        )
                        .clicked()
                        {
                            ctx.copy_text(state.session_url.clone());
                            state.copied_url = true;
                            state.copied_script = false;
                        }
                    });
                });
                ui.add_space(4.0);
                white_box(ui, |ui| {
                    let mut url_ro = state.session_url.clone();
                    ui.add(
                        TextEdit::multiline(&mut url_ro)
                            .code_editor()
                            .frame(egui::Frame::NONE)
                            .desired_rows(4)
                            .desired_width(f32::INFINITY),
                    );
                });
            } else {
                let format_label = |fmt: CodeGenFormat| match fmt {
                    CodeGenFormat::ScriptFile => txt.gen_fmt_script,
                    CodeGenFormat::BatchFile => txt.gen_fmt_batch,
                    CodeGenFormat::CommandLine => txt.gen_fmt_cli,
                    CodeGenFormat::PowerShell => txt.gen_fmt_ps1,
                    CodeGenFormat::CSharpDotNet => txt.gen_fmt_csharp,
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(txt.genurl_script_code).strong());
                    let mut fmt_changed = false;
                    egui::ComboBox::from_id_salt("genurl_code_format_combo")
                        .width(190.0)
                        .selected_text(format_label(state.code_format))
                        .show_ui(ui, |ui| {
                            for fmt in [
                                CodeGenFormat::ScriptFile,
                                CodeGenFormat::BatchFile,
                                CodeGenFormat::CommandLine,
                                CodeGenFormat::PowerShell,
                                CodeGenFormat::CSharpDotNet,
                            ] {
                                if ui
                                    .selectable_value(
                                        &mut state.code_format,
                                        fmt,
                                        format_label(fmt),
                                    )
                                    .changed()
                                {
                                    fmt_changed = true;
                                }
                            }
                        });
                    if fmt_changed {
                        state.regenerate();
                        state.copied_script = false;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (icon, lbl) = if state.copied_script {
                            (IconKind::Check, txt.btn_copied)
                        } else {
                            (IconKind::Clipboard, txt.btn_copy)
                        };
                        if icons::dialog_button(
                            ui,
                            Some(icon),
                            lbl,
                            DialogBtnStyle::Primary,
                            true,
                        )
                        .clicked()
                        {
                            ctx.copy_text(state.script_snippet.clone());
                            state.copied_script = true;
                            state.copied_url = false;
                        }
                    });
                });
                ui.add_space(4.0);
                let script_h = (ui.available_height() - 56.0).max(160.0);
                white_box(ui, |ui| {
                    let mut script_ro = state.script_snippet.clone();
                    ScrollArea::both()
                        .id_salt("genurl_script_scroll")
                        .max_height(script_h)
                        .show(ui, |ui| {
                            ui.add(
                                TextEdit::multiline(&mut script_ro)
                                    .code_editor()
                                    .frame(egui::Frame::NONE)
                                    .desired_rows(11)
                                    .desired_width(f32::INFINITY),
                            );
                        });
                });
            }

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_close, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }
            });
        });

    close_requested |= keys.escape;
    state.open = open && !close_requested;
}

#[derive(Default)]
#[allow(dead_code)]
pub struct PreferencesDialogState {
    pub open: bool,
}

#[allow(dead_code)]
pub fn show_preferences_dialog(
    ctx: &egui::Context,
    state: &mut PreferencesDialogState,
    prefs: &mut AppPreferences,
    txt: &UiText,
) -> bool {
    if !state.open {
        return false;
    }

    let mut changed = false;
    let mut open = state.open;
    let mut close_requested = false;

    egui::Window::new(txt.pref_title)
        .id(egui::Id::new("winscp_preferences_dialog_v2"))
        .open(&mut open)
        .default_pos(side_window_pos(ctx, 470.0, 390.0, -245.0))
        .default_width(470.0)
        .min_width(470.0)
        .max_width(470.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Settings, txt.pref_title, None);

            white_box(ui, |ui| {
                ui.set_min_width(430.0);
                egui::Grid::new("prefs_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            icons::draw_icon(ui, IconKind::Commander, 14.0);
                            ui.label(RichText::new(txt.pref_interface).strong());
                        });
                        ui.horizontal(|ui| {
                            icons::draw_icon(ui, IconKind::Commander, 13.0);
                            changed |= ui
                                .radio_value(
                                    &mut prefs.view_mode,
                                    ViewMode::Commander,
                                    txt.act_commander_view,
                                )
                                .changed();
                            ui.add_space(6.0);
                            icons::draw_icon(ui, IconKind::Explorer, 13.0);
                            changed |= ui
                                .radio_value(
                                    &mut prefs.view_mode,
                                    ViewMode::Explorer,
                                    txt.act_explorer_view,
                                )
                                .changed();
                        });
                        ui.end_row();

                        ui.horizontal(|ui| {
                            icons::draw_icon(
                                ui,
                                if prefs.theme == UiTheme::WinScpLight {
                                    IconKind::ThemeLight
                                } else {
                                    IconKind::ThemeDark
                                },
                                14.0,
                            );
                            ui.label(RichText::new(txt.pref_theme).strong());
                        });
                        ui.horizontal(|ui| {
                            icons::draw_icon(ui, IconKind::ThemeLight, 13.0);
                            changed |= ui
                                .radio_value(
                                    &mut prefs.theme,
                                    UiTheme::WinScpLight,
                                    txt.pref_theme_light,
                                )
                                .changed();
                            ui.add_space(6.0);
                            icons::draw_icon(ui, IconKind::ThemeDark, 13.0);
                            changed |= ui
                                .radio_value(
                                    &mut prefs.theme,
                                    UiTheme::WindowsDark,
                                    txt.pref_theme_dark,
                                )
                                .changed();
                        });
                        ui.end_row();

                        ui.horizontal(|ui| {
                            icons::draw_icon(ui, IconKind::Language, 14.0);
                            ui.label(RichText::new(txt.pref_language).strong());
                        });
                        ui.horizontal(|ui| {
                            changed |= ui
                                .radio_value(&mut prefs.lang, Lang::En, "English")
                                .changed();
                            ui.add_space(6.0);
                            changed |= ui
                                .radio_value(&mut prefs.lang, Lang::Vi, "Tiếng Việt")
                                .changed();
                        });
                        ui.end_row();
                    });
            });

            ui.add_space(8.0);
            ui.label(RichText::new(txt.pref_section_behavior).strong());
            ui.add_space(3.0);
            white_box(ui, |ui| {
                ui.set_min_width(430.0);
                changed |= ui
                    .checkbox(&mut prefs.confirm_copy, txt.pref_confirm_copy)
                    .changed();
                changed |= ui
                    .checkbox(&mut prefs.confirm_delete, txt.pref_confirm_delete)
                    .changed();
                changed |= ui
                    .checkbox(&mut prefs.use_recycle_bin, txt.pref_use_recycle_bin)
                    .changed();
                changed |= ui
                    .checkbox(&mut prefs.show_hidden_files, txt.pref_show_hidden)
                    .changed();
                changed |= ui
                    .checkbox(&mut prefs.show_queue_panel, txt.pref_show_queue)
                    .changed();
                changed |= ui
                    .checkbox(&mut prefs.compare_by_time, txt.pref_compare_time)
                    .changed();
                changed |= ui
                    .checkbox(&mut prefs.compare_by_size, txt.pref_compare_size)
                    .changed();
            });

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_ok, DialogBtnStyle::Primary, true)
                    .clicked()
                {
                    close_requested = true;
                }
            });
        });

    state.open = open && !close_requested;
    changed
}

pub fn show_host_key_dialog(
    ctx: &egui::Context,
    pending: &mut Option<HostKeyPrompt>,
    txt: &UiText,
) {
    let Some(prompt) = pending.as_ref() else {
        return;
    };
    let info = prompt.info.clone();
    // `Some` means the key has CHANGED: warn like an error and make rejecting the default choice.
    let previous = prompt.previous_fingerprint.clone();
    let changed = previous.is_some();
    let mut choice: Option<HostKeyDecision> = None;
    // No key accepts a host key: that has to be read first.
    let question = (&info.host, info.port, &info.sha256_fingerprint);
    let keys = question_keys(ctx, "winscp_hostkey_dialog_v2", question);

    egui::Window::new(txt.hostkey_title)
        .id(egui::Id::new("winscp_hostkey_dialog_v2"))
        .default_pos(centered_window_pos(ctx, 510.0, 290.0))
        .default_width(510.0)
        .min_width(510.0)
        .max_width(510.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Warning, txt.hostkey_title, None);

            let dark = ui.visuals().dark_mode;
            let warn_fill = match (changed, dark) {
                (true, true) => Color32::from_rgb(78, 26, 24),
                (true, false) => Color32::from_rgb(252, 232, 230),
                (false, true) => Color32::from_rgb(66, 52, 18),
                (false, false) => Color32::from_rgb(255, 248, 225),
            };
            let warn_border = if changed {
                Color32::from_rgb(202, 46, 42)
            } else {
                Color32::from_rgb(214, 158, 46)
            };
            let warn_text = if changed {
                RichText::new(txt.hostkey_changed).strong().color(if dark {
                    Color32::from_rgb(255, 224, 222)
                } else {
                    Color32::from_rgb(165, 24, 20)
                })
            } else {
                RichText::new(txt.hostkey_warning).small()
            };
            egui::Frame::new()
                .fill(warn_fill)
                .stroke(egui::Stroke::new(1.0, warn_border))
                .corner_radius(egui::CornerRadius::same(2))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_width(468.0);
                    ui.horizontal_top(|ui| {
                        icons::draw_icon(ui, IconKind::Warning, 16.0);
                        ui.add_space(2.0);
                        ui.add(egui::Label::new(warn_text).wrap());
                    });
                });

            ui.add_space(6.0);
            white_box(ui, |ui| {
                ui.set_min_width(468.0);
                egui::Grid::new("hostkey_info_grid")
                    .num_columns(2)
                    .spacing([10.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new(txt.hostkey_host).strong());
                        ui.monospace(format!("{}:{}", info.host, info.port));
                        ui.end_row();

                        ui.label(RichText::new(txt.hostkey_algorithm).strong());
                        ui.monospace(&info.algorithm);
                        ui.end_row();

                        ui.label(RichText::new("SHA-256:").strong());
                        ui.add(
                            egui::Label::new(
                                RichText::new(&info.sha256_fingerprint).monospace().strong(),
                            )
                            .wrap(),
                        );
                        ui.end_row();

                        if let Some(previous) = &previous {
                            ui.label(RichText::new(txt.hostkey_previous).strong());
                            ui.add(egui::Label::new(RichText::new(previous).monospace()).wrap());
                            ui.end_row();
                        }
                    });

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let copied_id =
                            egui::Id::new(("hostkey_fp_copied", &info.sha256_fingerprint));
                        let is_copied =
                            ctx.data(|d| d.get_temp::<bool>(copied_id).unwrap_or(false));
                        let (icon, lbl) = if is_copied {
                            (IconKind::Check, txt.btn_copied)
                        } else {
                            (IconKind::Clipboard, txt.hostkey_copy_fp)
                        };
                        if icons::dialog_button(
                            ui,
                            Some(icon),
                            lbl,
                            DialogBtnStyle::Standard,
                            true,
                        )
                        .clicked()
                        {
                            ctx.copy_text(info.sha256_fingerprint.clone());
                            ctx.data_mut(|d| d.insert_temp(copied_id, true));
                        }
                    });
                });
            });

            dialog_footer(ui, |ui| {
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Disconnect),
                    txt.hostkey_reject,
                    if changed {
                        DialogBtnStyle::Primary
                    } else {
                        DialogBtnStyle::Danger
                    },
                    true,
                )
                .clicked()
                {
                    choice = Some(HostKeyDecision::Reject);
                }
                if icons::dialog_button(
                    ui,
                    None,
                    txt.hostkey_accept_once,
                    DialogBtnStyle::Standard,
                    true,
                )
                .clicked()
                {
                    choice = Some(HostKeyDecision::AcceptOnce);
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Lock),
                    txt.hostkey_accept_save,
                    if changed {
                        DialogBtnStyle::Standard
                    } else {
                        DialogBtnStyle::Primary
                    },
                    true,
                )
                .clicked()
                {
                    choice = Some(HostKeyDecision::AcceptAndSave);
                }
            });
        });

    if choice.is_none() && keys.escape {
        choice = Some(HostKeyDecision::Reject);
    }
    if let Some(dec) = choice {
        if let Some(p) = pending.take() {
            let _ = p.responder.send(dec);
        }
    }
}

/// What a comparison has found, or what an execution has not done. Executed only where and with what
/// it was made for.
pub struct SyncChecklist {
    /// Every list has another one.
    id: Uuid,
    pub scope: SyncScope,
    pub server: ServerIdentity,
    pub items: Vec<SyncChecklistItem>,
    /// Files that the comparison has left out of the list.
    incomplete: Vec<IncompleteFile>,
    /// Relative paths of items whose target may have been left incomplete by an execution.
    half_written: HashSet<String>,
    /// From the execution that has not done the items.
    rest: TransferRest,
    /// That execution has deleted local files to the Recycle Bin.
    use_trash: bool,
}

impl SyncChecklist {
    pub fn new(scope: SyncScope, server: ServerIdentity, items: Vec<SyncChecklistItem>) -> Self {
        Self {
            id: Uuid::new_v4(),
            scope,
            server,
            items,
            incomplete: Vec::new(),
            half_written: HashSet::new(),
            rest: TransferRest::default(),
            use_trash: false,
        }
    }
}

/// The side that a transfer writes to, so where it can leave an incomplete file.
pub(crate) fn written_side(kind: SyncActionKind) -> Option<IncompleteSide> {
    match kind {
        SyncActionKind::UploadNew | SyncActionKind::UploadUpdate => Some(IncompleteSide::Remote),
        SyncActionKind::DownloadNew | SyncActionKind::DownloadUpdate => Some(IncompleteSide::Local),
        _ => None,
    }
}

pub(crate) fn incomplete_text(side: IncompleteSide, txt: &UiText) -> &'static str {
    match side {
        IncompleteSide::Remote => txt.inc_remote,
        IncompleteSide::Local => txt.inc_local,
    }
}

/// A comparison or an execution that has not ended yet.
struct SyncWork {
    id: Uuid,
    scope: SyncScope,
    is_comparison: bool,
    /// Local files are deleted to the Recycle Bin.
    use_trash: bool,
    /// The profile that was chosen when it began.
    profile: Option<ChosenProfile>,
    /// The user has stopped it.
    is_stopping: bool,
    progress: SyncProgress,
}

pub struct SyncDialogState {
    pub open: bool,
    pub owner_tab_id: Option<Uuid>,
    pub direction: SyncDirection,
    pub criterion: SyncCriterion,
    pub delete_extraneous: bool,
    pub mirror: bool,
    pub timestamps_only: bool,
    pub existing_only: bool,
    pub recursive: bool,
    pub time_offset_input: String,
    pub mask: String,
    pub checklist: Option<SyncChecklist>,
    /// All work that has not ended yet, also that of other tabs.
    running: Vec<SyncWork>,
    /// The one of them that the dialog shows. What comes out of it replaces the checklist.
    shown: Option<Uuid>,
    /// The open dialog stays in the directories of an execution although the panels go elsewhere.
    stays: bool,
    pub status: Option<String>,
    pub profiles: ProfileRow,
}

impl Default for SyncDialogState {
    fn default() -> Self {
        Self {
            open: false,
            owner_tab_id: None,
            direction: SyncDirection::Remote,
            criterion: SyncCriterion::Both,
            delete_extraneous: false,
            mirror: false,
            timestamps_only: false,
            existing_only: false,
            recursive: true,
            time_offset_input: "0".to_string(),
            mask: String::new(),
            checklist: None,
            running: Vec::new(),
            shown: None,
            stays: false,
            status: None,
            profiles: ProfileRow::default(),
        }
    }
}

fn same_sync_options(a: &SyncOptions, b: &SyncOptions) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

impl SyncDialogState {
    /// With the settings that are shown. `transfer_options` are those of the program, which a
    /// profile does not use.
    pub fn options(&self, transfer_options: &TransferOptions) -> SyncOptions {
        let saved = self.profiles.chosen.as_ref().map(|profile| &profile.options);
        SyncOptions {
            direction: self.direction,
            criterion: self.criterion,
            delete_extraneous: self.delete_extraneous,
            mirror: self.mirror,
            mask: FileMask::parse(&self.mask),
            transfer_options: saved.map_or(transfer_options, |o| &o.transfer_options).clone(),
            time_offset_secs: self.time_offset_input.trim().parse::<i64>().unwrap_or(0),
            recursive: self.recursive,
            existing_only: self.existing_only,
            // The dialog does not show these.
            sync_on_start: saved.is_some_and(|o| o.sync_on_start),
            timestamps_only: self.timestamps_only,
            newer_only: saved.is_some_and(|o| o.newer_only),
            remote_bin: None,
        }
    }

    /// The opposite of [`Self::options`].
    fn show_options(&mut self, options: &SyncOptions) {
        self.direction = options.direction;
        self.criterion = options.criterion;
        self.delete_extraneous = options.delete_extraneous;
        self.mirror = options.mirror;
        self.mask.clone_from(&options.mask.raw);
        self.time_offset_input = options.time_offset_secs.to_string();
        self.recursive = options.recursive;
        self.existing_only = options.existing_only;
        self.timestamps_only = options.timestamps_only;
    }

    /// Shows the directories and the settings of the profile, or with `None` the directories of the
    /// panels. The command stops what is not needed any more.
    pub fn choose_profile(&mut self, profile: Option<ChosenProfile>) -> Option<UiCommand> {
        let command = self.clear();
        if let Some(profile) = &profile {
            self.show_options(&profile.options);
        }
        self.profiles.chosen = profile;
        command
    }

    /// The directories that the dialog is about when the panels are in these ones.
    pub fn shown_dirs(&self, local_dir: &Path, remote_dir: &str) -> (PathBuf, String) {
        if let Some(scope) = self.place() {
            return (scope.local_root.clone(), scope.remote_root.clone());
        }
        match &self.profiles.chosen {
            Some(profile) => (profile.local_dir.clone(), profile.remote_dir.clone()),
            None => (local_dir.to_path_buf(), remote_dir.to_string()),
        }
    }

    /// Forgets what is shown. The command stops a comparison that nobody waits for any more; an
    /// execution goes on.
    pub fn clear(&mut self) -> Option<UiCommand> {
        self.checklist = None;
        self.status = None;
        self.stays = false;
        let shown = self.shown_work().filter(|w| w.is_comparison).map(|w| w.id);
        self.shown = None;
        shown.map(|id| UiCommand::SyncStop { id })
    }

    fn shown_work(&self) -> Option<&SyncWork> {
        self.running.iter().find(|w| Some(w.id) == self.shown)
    }

    /// Opens the dialog for a tab and the directories of its panels, or for the execution that is
    /// running in the tab. The command stops what is not needed any more.
    pub fn open_for(
        &mut self,
        tab_id: Uuid,
        local_dir: &Path,
        remote_dir: &str,
    ) -> Option<UiCommand> {
        self.open = true;
        self.owner_tab_id = Some(tab_id);
        self.stays = false;
        self.profiles.chosen = None;
        self.show_for(tab_id, local_dir, remote_dir)
    }

    /// Forgets a checklist of other directories than those the dialog is shown for, together with
    /// a comparison that is still running there; the command stops it.
    ///
    /// An execution, and what it has left, stay in the open dialog also when the panels go
    /// elsewhere. The dialog names their directories.
    pub fn show_for(
        &mut self,
        tab_id: Uuid,
        local_dir: &Path,
        remote_dir: &str,
    ) -> Option<UiCommand> {
        let mut executions = self.running.iter().filter(|w| !w.is_comparison);
        if let Some(work) = executions.find(|w| w.scope.tab_id == tab_id) {
            let (id, options) = (work.id, work.scope.options.clone());
            self.profiles.chosen.clone_from(&work.profile);
            let command = if self.shown == Some(id) {
                None
            } else {
                // The dialog was used for something else, or this was started from the report.
                let command = self.clear();
                self.shown = Some(id);
                self.show_options(&options);
                command
            };
            self.stays = true;
            return command;
        }
        if self.stays && self.place().is_some_and(|scope| scope.tab_id == tab_id) {
            return None;
        }
        let is_elsewhere = |scope: &SyncScope| {
            scope.tab_id != tab_id
                || scope.local_root != local_dir
                || normalize_remote_path(&scope.remote_root) != normalize_remote_path(remote_dir)
        };
        let checklist = self.checklist.as_ref().map(|c| &c.scope);
        let work = self.shown_work().map(|w| &w.scope);
        if checklist.into_iter().chain(work).any(is_elsewhere) {
            self.clear()
        } else {
            None
        }
    }

    /// Directories that the dialog is about, unless they are simply those of the panels.
    fn place(&self) -> Option<&SyncScope> {
        let work = self.shown_work().map(|w| &w.scope);
        work.or(self.checklist.as_ref().map(|c| &c.scope))
    }

    /// Another session was opened in the tab of the dialog.
    pub fn session_opened(&mut self, server: &ServerIdentity) {
        let other_server = self.checklist.as_ref().is_some_and(|c| c.server != *server);
        // The comparison is of the previous session, and it is not known yet of which server.
        let comparing = self.shown_work().is_some_and(|w| w.is_comparison);
        self.profiles.chosen.take_if(|profile| profile.server != *server);
        if other_server || comparing {
            // Nothing has to be stopped, as this was done together with the session.
            self.clear();
        }
    }

    fn start_work(&mut self, scope: &SyncScope, is_comparison: bool) -> Uuid {
        let id = Uuid::new_v4();
        self.running.push(SyncWork {
            id,
            scope: scope.clone(),
            is_comparison,
            use_trash: false,
            profile: self.profiles.chosen.clone(),
            is_stopping: false,
            progress: SyncProgress::default(),
        });
        id
    }

    fn start_execution(&mut self, run: &SyncRun) -> Uuid {
        let id = self.start_work(&run.scope, false);
        if let Some(work) = self.running.last_mut() {
            work.use_trash = run.use_trash;
        }
        id
    }

    fn show_work(&mut self, id: Uuid, status: &str) {
        self.shown = Some(id);
        self.status = Some(status.to_string());
    }

    pub(crate) fn begin_comparison(&mut self, scope: SyncScope, txt: &UiText) -> UiCommand {
        self.checklist = None;
        let id = self.start_work(&scope, true);
        self.show_work(id, txt.sync_scanning);
        let server = self.profiles.chosen.as_ref().map(|profile| profile.server.clone());
        UiCommand::SyncPreview { id, scope, server }
    }

    /// Executions that have not ended yet, with their tabs. The dialog may show something else.
    pub fn executions(&self) -> impl Iterator<Item = (Uuid, Uuid)> + '_ {
        let executions = self.running.iter().filter(|w| !w.is_comparison);
        executions.map(|w| (w.id, w.scope.tab_id))
    }

    /// Whether anything is compared or synchronized, in any tab.
    pub fn is_working(&self) -> bool {
        !self.running.is_empty()
    }

    pub fn is_executing(&self, tab_id: Uuid) -> bool {
        self.executions().any(|(_, tab)| tab == tab_id)
    }

    /// `None` when there is nothing that can be executed now.
    pub(crate) fn begin_execution(&mut self, use_trash: bool, txt: &UiText) -> Option<UiCommand> {
        let list = self.checklist.as_ref().filter(|_| self.shown_work().is_none())?;
        if self.is_executing(list.scope.tab_id) {
            return None;
        }
        let run = SyncRun {
            scope: list.scope.clone(),
            server: list.server.clone(),
            use_trash: use_trash || list.use_trash,
        };
        let (items, rest) = (list.items.clone(), list.rest.clone());
        let id = self.start_execution(&run);
        self.show_work(id, txt.sync_running);
        Some(UiCommand::SyncExecute {
            id,
            run,
            items,
            rest,
        })
    }

    /// Executes again the `items` that `run` has not done. `rest` is what came with them.
    pub fn retry(
        &mut self,
        run: SyncRun,
        items: Vec<SyncChecklistItem>,
        rest: TransferRest,
        txt: &UiText,
    ) -> UiCommand {
        let id = self.start_execution(&run);
        let is_shown = self.shown.is_none()
            && self.checklist.as_ref().is_some_and(|list| {
                list.server == run.server
                    && list.scope.tab_id == run.scope.tab_id
                    && list.scope.local_root == run.scope.local_root
                    && list.scope.remote_root == run.scope.remote_root
                    && same_sync_options(&list.scope.options, &run.scope.options)
            });
        if is_shown {
            if let Some(list) = &mut self.checklist {
                list.items.clone_from(&items);
            }
            self.show_work(id, txt.sync_running);
        } else if let Some(work) = self.running.last_mut() {
            // It is not what the dialog is about.
            work.profile = None;
        }
        UiCommand::SyncExecute {
            id,
            run,
            items,
            rest,
        }
    }

    /// Stops what is shown. `None` when there is nothing, or when that was done already.
    fn stop(&mut self, txt: &UiText) -> Option<UiCommand> {
        let id = self.shown?;
        let mut works = self.running.iter_mut();
        works.find(|w| w.id == id && !w.is_stopping)?.is_stopping = true;
        self.status = Some(txt.sync_stopping.to_string());
        Some(UiCommand::SyncStop { id })
    }

    /// Forgets the work with this id. `None` when the dialog did not show it, or does not any more.
    fn finish_work(&mut self, id: Uuid) -> Option<SyncWork> {
        let at = self.running.iter().position(|w| w.id == id)?;
        let work = self.running.remove(at);
        self.shown.take_if(|shown| *shown == id).map(|_| work)
    }

    pub fn comparison_finished(
        &mut self,
        id: Uuid,
        server: ServerIdentity,
        found: SyncComparison,
        txt: &UiText,
    ) {
        let Some(work) = self.finish_work(id) else {
            return;
        };
        self.status = Some(format!(
            "{} {} {}",
            txt.sync_found_changes_prefix,
            found.checklist.len(),
            txt.sync_found_changes_suffix
        ));
        self.checklist = Some(SyncChecklist {
            incomplete: found.incomplete,
            ..SyncChecklist::new(work.scope, server, found.checklist)
        });
    }

    /// The checklist keeps exactly what was not done. What the comparison has left out stays known.
    pub fn execution_ended(
        &mut self,
        id: Uuid,
        server: ServerIdentity,
        undone: &[UndoneSyncItem],
        rest: TransferRest,
        status: String,
    ) {
        let Some(work) = self.finish_work(id) else {
            return;
        };
        self.status = Some(status);
        let incomplete = self.checklist.take().map(|list| list.incomplete).unwrap_or_default();
        let half_written = undone.iter().filter(|undone| undone.half_written);
        let half_written = half_written.map(|undone| undone.item.relative_path.clone()).collect();
        let items: Vec<_> = undone.iter().map(|undone| undone.item.clone()).collect();
        self.checklist = (!items.is_empty() || !incomplete.is_empty()).then(|| SyncChecklist {
            incomplete,
            half_written,
            rest,
            use_trash: work.use_trash,
            ..SyncChecklist::new(work.scope, server, items)
        });
        self.stays &= self.checklist.is_some();
    }

    pub fn progress_changed(&mut self, id: Uuid, progress: SyncProgress, txt: &UiText) {
        let Some(work) = self.running.iter_mut().find(|w| w.id == id) else {
            // It has ended in the meantime.
            return;
        };
        let status = match &progress.reconnecting {
            _ if work.is_stopping => txt.sync_stopping.to_string(),
            Some(reason) => format!("{} {reason}", txt.fg_reconnecting),
            None if work.is_comparison => txt.sync_scanning.to_string(),
            None => txt.sync_running.to_string(),
        };
        work.progress = progress;
        if self.shown == Some(id) {
            self.status = Some(status);
        }
    }

    /// Work of the visual audit, which never ends.
    pub fn show_audit_work(&mut self, is_comparison: bool, progress: SyncProgress, txt: &UiText) {
        self.running.clear();
        let Some(scope) = self.checklist.as_ref().map(|list| list.scope.clone()) else {
            return;
        };
        let id = self.start_work(&scope, is_comparison);
        self.show_work(id, txt.sync_running);
        self.progress_changed(id, progress, txt);
        if is_comparison {
            self.checklist = None;
            self.stop(txt);
        }
    }

    /// Returns whether the dialog was waiting for it.
    pub fn work_failed(&mut self, id: Uuid, message: String) -> bool {
        let is_known = self.finish_work(id).is_some();
        if is_known {
            self.status = Some(message);
        }
        is_known
    }
}

/// Files that are not in the list, because one of the two copies is incomplete.
fn show_left_out(ui: &mut egui::Ui, files: &[IncompleteFile], txt: &UiText) {
    info_callout(ui, txt.sync_left_out);
    ui.add_space(3.0);
    white_box(ui, |ui| {
        ui.set_min_width(ui.available_width());
        let line = ui.text_style_height(&egui::TextStyle::Small);
        ScrollArea::both()
            .id_salt("sync_left_out_scroll")
            .max_height(4.0 * (line + ui.spacing().item_spacing.y))
            .auto_shrink([false, true])
            .show_rows(ui, line, files.len(), |ui, rows| {
                for file in &files[rows] {
                    let direction = match file.side {
                        IncompleteSide::Remote => txt.sync_dir_remote,
                        IncompleteSide::Local => txt.sync_dir_local,
                    };
                    let text = format!(
                        "{}: {}. {} {direction}",
                        incomplete_text(file.side, txt),
                        file.relative_path,
                        txt.sync_direction
                    );
                    ui.add(egui::Label::new(RichText::new(text).small()).extend());
                }
            });
    });
}

/// What the work is doing just now.
fn show_sync_progress(ui: &mut egui::Ui, work: &SyncWork, txt: &UiText) {
    let one_line = |ui: &mut egui::Ui, path: &str| {
        ui.add(egui::Label::new(RichText::new(path).monospace().small()).truncate());
    };
    let progress = &work.progress;
    white_box(ui, |ui| {
        ui.set_min_width(ui.available_width());
        if work.is_comparison {
            let (side, path) = match &progress.dir {
                Some(ScannedDir::Local(path)) => (txt.menu_local, path.display().to_string()),
                Some(ScannedDir::Remote(path)) => (txt.menu_remote, path.clone()),
                None => (txt.sync_scanning, String::new()),
            };
            ui.label(RichText::new(side).strong());
            return one_line(ui, &path);
        }
        let Some(item) = &progress.item else {
            ui.label(RichText::new(txt.sync_running).strong());
            return one_line(ui, "");
        };
        ui.horizontal(|ui| {
            let count =
                format!("{} {} {} {}", txt.sync_item, item.number, txt.sync_of, item.total);
            ui.label(RichText::new(count).strong());
            let (icon, action, color) = sync_kind_meta(item.kind, txt);
            icons::draw_icon(ui, icon, 14.0);
            ui.label(RichText::new(action).small().monospace().color(color));
        });
        one_line(ui, &item.path);
        let (done, total) = progress.bytes.unwrap_or_default();
        let part = if total > 0 { done as f32 / total as f32 } else { 0.0 };
        let before = item.number.saturating_sub(1) as f32;
        let bytes = if total > 0 {
            format!("{}: {} / {}", txt.q_transferred, format_size(done), format_size(total))
        } else {
            String::new()
        };
        let fraction = (before + part.min(1.0)) / item.total.max(1) as f32;
        ui.add(egui::ProgressBar::new(fraction).text(bytes));
    });
}

#[allow(clippy::too_many_arguments)]
pub fn show_sync_dialog(
    ctx: &egui::Context,
    state: &mut SyncDialogState,
    tab_id: Uuid,
    local_dir: &Path,
    remote_dir: &str,
    transfer_options: &TransferOptions,
    use_trash: bool,
    cmd_tx: &mpsc::UnboundedSender<UiCommand>,
    txt: &UiText,
) {
    if !state.open {
        return;
    }
    // The panels can go elsewhere while the dialog is open.
    let own = state.profiles.chosen.as_ref();
    let own = own.map(|profile| (profile.local_dir.clone(), profile.remote_dir.clone()));
    let (local_dir, remote_dir) = match &own {
        Some((local_dir, remote_dir)) => (local_dir.as_path(), remote_dir.as_str()),
        None => (local_dir, remote_dir),
    };
    if let Some(command) = state.show_for(tab_id, local_dir, remote_dir) {
        let _ = cmd_tx.send(command);
    }
    let (local_dir, remote_dir) = state.shown_dirs(local_dir, remote_dir);
    let use_trash = use_trash || state.profiles.chosen.as_ref().is_some_and(|p| p.use_trash);

    let mut open = state.open;
    let mut close_requested = false;
    // What a new checklist does has to be seen first.
    let stage = (state.checklist.as_ref().map(|list| list.id), state.shown_work().is_some());
    let keys = question_keys(ctx, "winscp_sync_dialog_v2", stage);

    egui::Window::new(txt.sync_title)
        .id(egui::Id::new("winscp_sync_dialog_v2"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 840.0, 600.0))
        .default_size([840.0, 600.0])
        .min_size([740.0, 530.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            let sub = format!(
                "{}: {}  |  {}: {remote_dir}",
                txt.menu_local,
                local_dir.display(),
                txt.menu_remote
            );
            dialog_header(ui, IconKind::Sync, txt.sync_title, Some(&sub));

            let is_running = state.shown_work().is_some();
            egui::Frame::group(ui.style()).show(ui, |ui| {
                if is_running {
                    ui.disable();
                }
                ui.set_min_width(ui.available_width().max(680.0));
                let is_changed = state.profiles.chosen.as_ref().is_some_and(|profile| {
                    !same_sync_options(&profile.options, &state.options(transfer_options))
                });
                show_profile_row(ui, &mut state.profiles, is_changed, txt);
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(txt.sync_direction).strong());
                    ui.radio_value(&mut state.direction, SyncDirection::Remote, txt.sync_dir_remote);
                    ui.radio_value(&mut state.direction, SyncDirection::Local, txt.sync_dir_local);
                    ui.radio_value(&mut state.direction, SyncDirection::Both, txt.sync_dir_both);
                });

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(txt.sync_criterion).strong());
                    ui.radio_value(&mut state.criterion, SyncCriterion::Time, txt.sync_crit_time);
                    ui.radio_value(&mut state.criterion, SyncCriterion::Size, txt.sync_crit_size);
                    ui.radio_value(&mut state.criterion, SyncCriterion::Both, txt.sync_crit_both);
                });

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(12.0, 4.0);
                    ui.checkbox(&mut state.delete_extraneous, txt.sync_delete_extra);
                    ui.checkbox(&mut state.mirror, txt.sync_mirror);
                    ui.checkbox(&mut state.timestamps_only, txt.sync_timestamps_only);
                    ui.checkbox(&mut state.existing_only, txt.sync_existing_only);
                    ui.checkbox(&mut state.recursive, txt.sync_recursive);
                });

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(txt.sync_file_mask);
                    ui.add(TextEdit::singleline(&mut state.mask).desired_width(210.0));
                    ui.add_space(12.0);
                    ui.label(txt.sync_time_offset);
                    ui.add(
                        TextEdit::singleline(&mut state.time_offset_input).desired_width(60.0),
                    );
                });

                ui.add_space(4.0);
                let mut used = match state.shown_work() {
                    Some(work) => work.scope.options.transfer_options.clone(),
                    None => state.options(transfer_options).transfer_options,
                };
                // Files that are compared by time keep it.
                used.preserve_timestamp |= state.criterion != SyncCriterion::Size;
                let summary = transfer_summary_text(&used, txt);
                let of_profile = state.profiles.chosen.is_some();
                let title = if of_profile { txt.sp_transfer } else { txt.xfer_title };
                let summary = format!("{title}: {summary}");
                ui.add(egui::Label::new(RichText::new(summary).small()).wrap());
                if state.profiles.chosen.as_ref().is_some_and(|p| p.options.newer_only) {
                    ui.label(RichText::new(txt.sp_newer_only).small());
                }
            });

            let options = state.options(transfer_options);

            // The checklist would not do what the options above say.
            let is_outdated = state
                .checklist
                .as_ref()
                .is_some_and(|c| !same_sync_options(&c.scope.options, &options));
            let has_items = state.checklist.as_ref().is_some_and(|c| !c.items.is_empty());

            let can_execute = has_items && !is_outdated && !is_running;
            let confirms = keys.confirms(ctx);

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Find),
                    txt.sync_preview,
                    DialogBtnStyle::Standard,
                    !is_running,
                )
                .clicked()
                    || (confirms && !is_running && !can_execute)
                {
                    state.owner_tab_id = Some(tab_id);
                    let scope = SyncScope {
                        tab_id,
                        local_root: local_dir.clone(),
                        remote_root: remote_dir.clone(),
                        options,
                    };
                    let _ = cmd_tx.send(state.begin_comparison(scope, txt));
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Play),
                    txt.sync_execute,
                    DialogBtnStyle::Primary,
                    can_execute,
                )
                .clicked()
                    || (confirms && can_execute)
                {
                    if let Some(cmd) = state.begin_execution(use_trash, txt) {
                        let _ = cmd_tx.send(cmd);
                    }
                }
                if let Some(is_stopping) = state.shown_work().map(|w| w.is_stopping) {
                    let label = if is_stopping { txt.sync_stopping } else { txt.act_stop };
                    let (icon, style) = (Some(IconKind::Stop), DialogBtnStyle::Danger);
                    if icons::dialog_button(ui, icon, label, style, !is_stopping).clicked() {
                        if let Some(cmd) = state.stop(txt) {
                            let _ = cmd_tx.send(cmd);
                        }
                    }
                    ui.spinner();
                }
            });
            if let Some(work) = state.shown_work() {
                ui.add_space(4.0);
                show_sync_progress(ui, work, txt);
            } else if is_outdated {
                ui.add_space(3.0);
                info_callout(ui, txt.sync_options_changed);
            }
            if let Some(st) = &state.status {
                ui.add_space(3.0);
                ui.add(
                    egui::Label::new(RichText::new(st).small().color(Color32::from_rgb(30, 128, 52)))
                        .wrap(),
                );
            }

            let mut no_items = Vec::new();
            let no_names = HashSet::new();
            let (items, half_written) = match &mut state.checklist {
                Some(list) => {
                    if !list.incomplete.is_empty() {
                        ui.add_space(4.0);
                        show_left_out(ui, &list.incomplete, txt);
                    }
                    (&mut list.items, &list.half_written)
                }
                None => (&mut no_items, &no_names),
            };
            if !items.is_empty() {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if is_running {
                        ui.disable();
                    }
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if icons::icon_button(ui, IconKind::SelectAll, txt.act_select_all, "").clicked()
                    {
                        for item in items.iter_mut() {
                            item.selected = true;
                        }
                    }
                    if icons::icon_button(ui, IconKind::UnselectAll, txt.act_unselect_all, "")
                        .clicked()
                    {
                        for item in items.iter_mut() {
                            item.selected = false;
                        }
                    }
                });
            }

            ui.add_space(4.0);
            white_box(ui, |ui| {
                let box_w = ui.available_width().max(680.0);
                ui.set_min_width(box_w);
                ScrollArea::both()
                    .id_salt("sync_checklist_scroll")
                    .max_height((ui.available_height() - 56.0).max(200.0))
                    .show(ui, |ui| {
                        egui::Grid::new("sync_checklist_table")
                            .num_columns(6)
                            .spacing([10.0, 3.0])
                            .striped(true)
                            .show(ui, |ui| {
                                // Column header row
                                ui.label("");
                                ui.label(RichText::new(txt.q_operation).small().strong());
                                ui.label(RichText::new(txt.col_name).small().strong());
                                ui.label(RichText::new(txt.col_size).small().strong());
                                ui.label(
                                    RichText::new(format!(
                                        "{} ({})",
                                        txt.col_changed, txt.menu_local
                                    ))
                                    .small()
                                    .strong(),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{} ({})",
                                        txt.col_changed, txt.menu_remote
                                    ))
                                    .small()
                                    .strong(),
                                );
                                ui.end_row();

                                for item in items.iter_mut() {
                                    let (icon, badge, color) = sync_kind_meta(item.kind, txt);
                                    let size_info = match (item.local_size, item.remote_size) {
                                        (Some(l), Some(r)) => {
                                            format!("{} -> {}", format_size(l), format_size(r))
                                        }
                                        (Some(l), None) => format!("{} -> -", format_size(l)),
                                        (None, Some(r)) => format!("- -> {}", format_size(r)),
                                        (None, None) => "—".to_string(),
                                    };
                                    let local_ts = format_system_time_short(item.local_mtime);
                                    let remote_ts = format_system_time_short(item.remote_mtime);
                                    ui.add_enabled(
                                        !is_running,
                                        egui::Checkbox::without_text(&mut item.selected),
                                    );
                                    ui.horizontal(|ui| {
                                        icons::draw_icon(ui, icon, 14.0);
                                        ui.label(
                                            RichText::new(badge).small().monospace().color(color),
                                        );
                                    });
                                    let side = written_side(item.kind)
                                        .filter(|_| half_written.contains(&item.relative_path));
                                    ui.horizontal(|ui| {
                                        ui.label(shown_name(&item.relative_path));
                                        if let Some(side) = side {
                                            let color = ui.visuals().warn_fg_color;
                                            let mark = incomplete_text(side, txt);
                                            ui.label(RichText::new(mark).small().color(color));
                                        }
                                    });
                                    ui.label(
                                        RichText::new(size_info)
                                            .monospace()
                                            .small()
                                            .color(ui.visuals().weak_text_color()),
                                    );
                                    ui.label(
                                        RichText::new(local_ts)
                                            .monospace()
                                            .small()
                                            .color(ui.visuals().weak_text_color()),
                                    );
                                    ui.label(
                                        RichText::new(remote_ts)
                                            .monospace()
                                            .small()
                                            .color(ui.visuals().weak_text_color()),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
            });

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_close, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }
            });
        });

    close_requested |= keys.escape;
    state.open = open && !close_requested;
}

pub struct PropertiesDialogState {
    pub open: bool,
    pub owner_tab_id: Option<Uuid>,
    /// Server of the tab when the items were chosen.
    pub server: Option<ServerIdentity>,
    pub target_path: String,
    pub is_remote: bool,
    pub remote_path: String,
    pub paths: Vec<String>,
    /// Permissions of the items in `paths`, as far as the panel knows them.
    pub modes: Vec<Option<u32>>,
    pub item_count: usize,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_text: String,
    pub owner_group: String,
    pub owner_input: String,
    pub group_input: String,
    pub mtime_input: String,
    pub local_readonly: bool,
    pub symlink_target: Option<String>,
    /// What is done to the permissions. Every item keeps the bits that this leaves open.
    pub change: ModeChange,
    /// The bits that are the same in all items.
    pub initial: ModeChange,
    /// Empty while there are open bits.
    pub octal_input: String,
    pub octal_ok: bool,
    pub recursive: bool,
    pub add_x_to_dirs: bool,
    pub calculating_size: bool,
    pub calculated_summary: Option<DirSizeSummary>,
    pub selected_checksum_alg: ChecksumAlg,
    pub checksum_result: Option<String>,
    pub multi_checksums: Vec<(String, ChecksumAlg, String)>,
    pub checksum_copied: bool,
}

impl Default for PropertiesDialogState {
    fn default() -> Self {
        Self {
            open: false,
            owner_tab_id: None,
            server: None,
            target_path: String::new(),
            is_remote: true,
            remote_path: String::new(),
            paths: Vec::new(),
            modes: Vec::new(),
            item_count: 0,
            is_dir: false,
            size_bytes: 0,
            modified_text: String::new(),
            owner_group: String::new(),
            owner_input: String::new(),
            group_input: String::new(),
            mtime_input: String::new(),
            local_readonly: false,
            symlink_target: None,
            change: ModeChange::default(),
            initial: ModeChange::default(),
            octal_input: String::new(),
            octal_ok: true,
            recursive: false,
            add_x_to_dirs: false,
            calculating_size: false,
            calculated_summary: None,
            selected_checksum_alg: ChecksumAlg::Sha256,
            checksum_result: None,
            multi_checksums: Vec::new(),
            checksum_copied: false,
        }
    }
}

/// The bits that are set in all items, and those that are set in none of them.
fn common_mode(modes: &[Option<u32>]) -> ModeChange {
    let bits = modes.iter().map(|mode| mode.map_or_else(ModeChange::default, ModeChange::exact));
    let common = bits.reduce(|a, b| ModeChange {
        set: a.set & b.set,
        clear: a.clear & b.clear,
    });
    common.unwrap_or_default()
}

/// `change` as a listing shows permissions, with a question mark for what stays as it is.
fn mode_change_text(change: ModeChange) -> String {
    // The last letter of a group tells about a special bit, too.
    let bits = [0o400, 0o200, 0o4100, 0o040, 0o020, 0o2010, 0o004, 0o002, 0o1001];
    let known = change.set | change.clear;
    let letters = FilePermissions::new(change.set).to_rwx_string();
    let shown = letters.chars().zip(bits);
    shown.map(|(letter, bits)| if known & bits == bits { letter } else { '?' }).collect()
}

impl PropertiesDialogState {
    /// Whether it makes sense to leave a bit as it is.
    fn allows_open_bits(&self) -> bool {
        self.item_count > 1 || self.recursive || !self.initial.is_exact()
    }

    /// The box of a permission was clicked. The order is that of the original.
    fn cycle_bit(&mut self, bit: u32) {
        let is_open_next = self.change.clear & bit != 0 && self.allows_open_bits();
        let was_set = self.change.set & bit != 0;
        self.change.set &= !bit;
        self.change.clear &= !bit;
        if was_set {
            self.change.clear |= bit;
        } else if !is_open_next {
            self.change.set |= bit;
        }
        self.show_octal();
    }

    fn show_octal(&mut self) {
        self.octal_ok = true;
        self.octal_input = if self.change.is_exact() {
            FilePermissions::new(self.change.set).to_octal_string()
        } else {
            String::new()
        };
    }

    fn octal_typed(&mut self) {
        let mode = if self.octal_input.trim().is_empty() {
            Some(self.initial)
        } else {
            let typed = FilePermissions::parse_octal(&self.octal_input);
            typed.map(|mode| ModeChange::exact(mode.mode()))
        };
        self.octal_ok = mode.is_some();
        self.change = mode.unwrap_or(self.change);
    }

    /// A single item has no other permissions that could stay as they are.
    fn recursive_changed(&mut self) {
        if self.change.is_exact() || self.allows_open_bits() {
            return;
        }
        let open = !(self.change.set | self.change.clear);
        self.change.set |= self.initial.set & open;
        self.change.clear |= self.initial.clear & open;
        self.show_octal();
    }

    fn can_change_mode(&self) -> bool {
        self.octal_ok && self.change != ModeChange::default()
    }

    #[allow(dead_code)]
    pub fn open_for_local_entries(&mut self, entries: &[&RemoteEntry]) {
        self.open_for_entries(false, entries);
    }

    pub fn open_for_entries(&mut self, is_remote: bool, entries: &[&RemoteEntry]) {
        self.open = true;
        self.is_remote = is_remote;
        self.paths = entries.iter().map(|e| e.full_path.clone()).collect();
        self.modes = entries.iter().map(|e| e.permissions.map(FilePermissions::mode)).collect();
        self.item_count = entries.len();
        self.remote_path = if entries.len() == 1 {
            entries[0].full_path.clone()
        } else {
            format!("{}", entries.len())
        };
        self.target_path = if entries.len() == 1 {
            entries[0].full_path.clone()
        } else {
            String::new()
        };
        self.is_dir = entries.iter().any(|e| e.is_dir());
        self.size_bytes = entries
            .iter()
            .filter(|e| !e.is_dir())
            .map(|e| e.size)
            .fold(0u64, u64::saturating_add);
        self.modified_text = if entries.len() == 1 {
            entries[0]
                .modified
                .map(|t| {
                    let dt: DateTime<Local> = t.into();
                    dt.format("%Y-%m-%d %H:%M:%S").to_string()
                })
                .unwrap_or_default()
        } else {
            entries
                .first()
                .and_then(|e| e.modified)
                .map(|t| {
                    let dt: DateTime<Local> = t.into();
                    dt.format("%Y-%m-%d %H:%M:%S").to_string()
                })
                .unwrap_or_default()
        };
        self.mtime_input = self.modified_text.clone();
        self.owner_input = if entries.len() == 1 {
            entries[0].owner.clone().unwrap_or_default()
        } else {
            String::new()
        };
        self.group_input = if entries.len() == 1 {
            entries[0].group.clone().unwrap_or_default()
        } else {
            String::new()
        };
        self.owner_group = if entries.len() == 1 {
            match (&entries[0].owner, &entries[0].group) {
                (Some(o), Some(g)) if !o.is_empty() && !g.is_empty() => format!("{o}:{g}"),
                (Some(o), _) if !o.is_empty() => o.clone(),
                (_, Some(g)) if !g.is_empty() => g.clone(),
                _ => String::new(),
            }
        } else {
            String::new()
        };
        self.local_readonly = if !is_remote {
            entries
                .first()
                .and_then(|e| std::fs::metadata(&e.full_path).ok())
                .is_some_and(|m| m.permissions().readonly())
        } else {
            false
        };
        self.symlink_target = if entries.len() == 1 {
            entries[0].symlink_target.clone()
        } else {
            None
        };
        self.initial = common_mode(&self.modes);
        self.change = self.initial;
        self.show_octal();
        self.recursive = false;
        self.add_x_to_dirs = false;
        self.calculating_size = false;
        self.calculated_summary = None;
        self.checksum_result = None;
        self.multi_checksums.clear();
        self.checksum_copied = false;
    }
}

fn calculate_local_size(paths: &[String]) -> DirSizeSummary {
    let mut summary = DirSizeSummary::default();
    let mut stack: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    while let Some(path) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            summary.dir_count += 1;
            if let Ok(rd) = std::fs::read_dir(&path) {
                for entry in rd.flatten() {
                    stack.push(entry.path());
                }
            }
        } else {
            summary.file_count += 1;
            summary.total_bytes = summary.total_bytes.saturating_add(meta.len());
        }
    }
    summary
}

/// Returns work on files of the server that can take long, for the caller to start.
pub fn show_properties_dialog(
    ctx: &egui::Context,
    state: &mut PropertiesDialogState,
    tab_id: Uuid,
    cmd_tx: &mpsc::UnboundedSender<UiCommand>,
    txt: &UiText,
) -> Option<UiCommand> {
    if !state.open {
        return None;
    }

    let mut work = None;
    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_properties_dialog_v2");
    let target_tab = state.owner_tab_id.unwrap_or(tab_id);
    let single_path = if !state.target_path.is_empty() {
        state.target_path.clone()
    } else {
        state.remote_path.clone()
    };
    let header_sub = if state.item_count > 1 {
        format!("{} {}", state.item_count, txt.props_items_suffix)
    } else {
        shown_name(&single_path).into_owned()
    };

    egui::Window::new(txt.props_title)
        .id(egui::Id::new("winscp_properties_dialog_v2"))
        .open(&mut open)
        .default_pos(side_window_pos(ctx, 560.0, 540.0, 265.0))
        .default_width(560.0)
        .min_width(540.0)
        .max_width(600.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Properties, txt.props_title, Some(&header_sub));

            ScrollArea::vertical()
                .id_salt("props_body_scroll")
                .max_height(500.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    // Metadata & Editable Timestamp box
                    white_box(ui, |ui| {
                        ui.set_min_width(510.0);
                        egui::Grid::new("props_meta_grid")
                            .num_columns(2)
                            .spacing([10.0, 5.0])
                            .show(ui, |ui| {
                                if state.item_count > 1 {
                                    ui.label(RichText::new(txt.props_items_selected).strong());
                                    ui.label(format!(
                                        "{} {}",
                                        state.item_count, txt.props_items_suffix
                                    ));
                                } else {
                                    ui.label(RichText::new(txt.props_location_label).strong());
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(shown_name(&single_path)).monospace().small(),
                                        )
                                        .wrap(),
                                    );
                                }
                                ui.end_row();

                                ui.label(RichText::new(txt.props_size_label).strong());
                                ui.horizontal_wrapped(|ui| {
                                    if let Some(sum) = state.calculated_summary {
                                        ui.label(format!(
                                            "{} ({} {}, {} {})",
                                            format_size(sum.total_bytes),
                                            sum.file_count,
                                            txt.unit_files,
                                            sum.dir_count,
                                            txt.unit_folders
                                        ));
                                    } else {
                                        ui.label(format_size(state.size_bytes));
                                    }
                                    if state.is_dir || state.item_count > 1 {
                                        if state.calculating_size {
                                            ui.spinner();
                                            ui.label(
                                                RichText::new(txt.props_calculating)
                                                    .small()
                                                    .color(ui.visuals().weak_text_color()),
                                            );
                                        }
                                        if ui
                                            .add_enabled(
                                                !state.calculating_size,
                                                egui::Button::new(txt.props_calculate),
                                            )
                                            .clicked()
                                        {
                                            if state.is_remote {
                                                state.calculating_size = true;
                                                let _ = cmd_tx.send(
                                                    UiCommand::CalculateRemoteSize {
                                                        tab_id: target_tab,
                                                        server: state.server.clone(),
                                                        paths: state.paths.clone(),
                                                    },
                                                );
                                            } else {
                                                state.calculated_summary =
                                                    Some(calculate_local_size(&state.paths));
                                            }
                                        }
                                    }
                                });
                                ui.end_row();

                                // Editable Modified timestamp (Remote & Local)
                                ui.label(RichText::new(txt.prop_mtime).strong());
                                ui.horizontal_wrapped(|ui| {
                                    ui.add(
                                        TextEdit::singleline(&mut state.mtime_input)
                                            .hint_text("YYYY-MM-DD HH:MM:SS")
                                            .desired_width(165.0),
                                    );
                                    let parsed_mtime =
                                        parse_local_datetime_to_system_time(&state.mtime_input);
                                    if icons::dialog_button(
                                        ui,
                                        Some(IconKind::Save),
                                        txt.prop_apply_mtime,
                                        DialogBtnStyle::Standard,
                                        parsed_mtime.is_some() && !state.paths.is_empty(),
                                    )
                                    .clicked()
                                    {
                                        if let Some(mtime) = parsed_mtime {
                                            for p in &state.paths {
                                                let _ = cmd_tx.send(UiCommand::SetModifiedTime {
                                                    tab_id: target_tab,
                                                    server: state.server.clone(),
                                                    path: p.clone(),
                                                    is_remote: state.is_remote,
                                                    mtime,
                                                });
                                            }
                                            state.modified_text = state.mtime_input.trim().to_string();
                                        }
                                    }
                                });
                                ui.end_row();

                                if let Some(target) = &state.symlink_target {
                                    if !target.is_empty() {
                                        ui.label(
                                            RichText::new(format!("{}:", txt.type_symlink))
                                                .strong(),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(target).monospace().small(),
                                            )
                                            .wrap(),
                                        );
                                        ui.end_row();
                                    }
                                }
                            });
                    });

                    if state.is_remote {
                        // Remote Permissions (chmod)
                        ui.add_space(6.0);
                        white_box(ui, |ui| {
                            ui.set_min_width(510.0);
                            let mut bit_box = |ui: &mut egui::Ui, label: &str, bit: u32| {
                                let mut is_set = state.change.set & bit != 0;
                                let is_open = !is_set && state.change.clear & bit == 0;
                                let checkbox =
                                    egui::Checkbox::new(&mut is_set, label).indeterminate(is_open);
                                if ui.add(checkbox).changed() {
                                    state.cycle_bit(bit);
                                }
                            };

                            egui::Grid::new("chmod_grid")
                                .num_columns(4)
                                .spacing([12.0, 4.0])
                                .show(ui, |ui| {
                                    ui.label(txt.props_owner);
                                    bit_box(ui, "R", 0o400);
                                    bit_box(ui, "W", 0o200);
                                    bit_box(ui, "X", 0o100);
                                    ui.end_row();

                                    ui.label(txt.props_group);
                                    bit_box(ui, "R", 0o040);
                                    bit_box(ui, "W", 0o020);
                                    bit_box(ui, "X", 0o010);
                                    ui.end_row();

                                    ui.label(txt.props_others);
                                    bit_box(ui, "R", 0o004);
                                    bit_box(ui, "W", 0o002);
                                    bit_box(ui, "X", 0o001);
                                    ui.end_row();

                                    ui.label(txt.props_special);
                                    bit_box(ui, txt.props_setuid, 0o4000);
                                    bit_box(ui, txt.props_setgid, 0o2000);
                                    bit_box(ui, txt.props_sticky, 0o1000);
                                    ui.end_row();
                                });

                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(txt.props_octal);
                                if ui
                                    .add(
                                        TextEdit::singleline(&mut state.octal_input)
                                            .desired_width(60.0),
                                    )
                                    .changed()
                                {
                                    state.octal_typed();
                                }
                                if state.octal_ok {
                                    ui.monospace(mode_change_text(state.change));
                                } else {
                                    let color = ui.visuals().error_fg_color;
                                    ui.colored_label(color, txt.props_octal_invalid);
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Save),
                                            txt.props_apply_chmod,
                                            DialogBtnStyle::Primary,
                                            state.can_change_mode(),
                                        )
                                        .clicked()
                                        {
                                            let paths = state.paths.iter().cloned();
                                            let modes = state.modes.iter().copied();
                                            work = Some(UiCommand::ChmodRecursive {
                                                id: Uuid::new_v4(),
                                                tab_id: target_tab,
                                                server: state.server.clone(),
                                                items: paths.zip(modes).collect(),
                                                change: state.change,
                                                recursive: state.recursive,
                                                add_x_to_dirs: state.add_x_to_dirs,
                                            });
                                        }
                                    },
                                );
                            });

                            if state.is_dir || state.item_count > 1 {
                                ui.add_space(4.0);
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 3.0;
                                    if ui
                                        .checkbox(&mut state.recursive, txt.props_recursive)
                                        .changed()
                                    {
                                        state.recursive_changed();
                                    }
                                    ui.add_enabled(
                                        state.recursive || state.is_dir,
                                        egui::Checkbox::new(
                                            &mut state.add_x_to_dirs,
                                            txt.props_add_x,
                                        ),
                                    );
                                });
                            }
                        });

                        // Remote Owner / Group (chown)
                        ui.add_space(6.0);
                        white_box(ui, |ui| {
                            ui.set_min_width(510.0);
                            egui::Grid::new("chown_grid")
                                .num_columns(2)
                                .spacing([10.0, 5.0])
                                .show(ui, |ui| {
                                    ui.label(RichText::new(txt.prop_owner).strong());
                                    ui.add(
                                        TextEdit::singleline(&mut state.owner_input)
                                            .desired_width(180.0),
                                    );
                                    ui.end_row();

                                    ui.label(RichText::new(txt.prop_group).strong());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add(
                                            TextEdit::singleline(&mut state.group_input)
                                                .desired_width(180.0),
                                        );
                                        let can_chown = (!state.owner_input.trim().is_empty()
                                            || !state.group_input.trim().is_empty())
                                            && !state.paths.is_empty();
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Save),
                                            txt.prop_apply_owner,
                                            DialogBtnStyle::Standard,
                                            can_chown,
                                        )
                                        .clicked()
                                        {
                                            let owner = (!state.owner_input.trim().is_empty())
                                                .then(|| state.owner_input.trim().to_string());
                                            let group = (!state.group_input.trim().is_empty())
                                                .then(|| state.group_input.trim().to_string());
                                            work = Some(UiCommand::ChownRecursive {
                                                id: Uuid::new_v4(),
                                                tab_id: target_tab,
                                                server: state.server.clone(),
                                                paths: state.paths.clone(),
                                                owner,
                                                group,
                                                recursive: state.recursive,
                                            });
                                        }
                                    });
                                    ui.end_row();
                                });
                        });
                    } else {
                        // Local attributes (Read-only)
                        ui.add_space(6.0);
                        white_box(ui, |ui| {
                            ui.set_min_width(510.0);
                            ui.horizontal(|ui| {
                                ui.checkbox(&mut state.local_readonly, txt.prop_local_readonly);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Save),
                                            txt.btn_apply,
                                            DialogBtnStyle::Primary,
                                            !state.paths.is_empty(),
                                        )
                                        .clicked()
                                        {
                                            let _ = cmd_tx.send(UiCommand::SetLocalReadonly {
                                                tab_id: target_tab,
                                                paths: state
                                                    .paths
                                                    .iter()
                                                    .map(PathBuf::from)
                                                    .collect(),
                                                readonly: state.local_readonly,
                                            });
                                        }
                                    },
                                );
                            });
                        });
                    }

                    // Checksum section (Remote + Local + Multi-file)
                    if !state.paths.is_empty() && (!state.is_dir || state.item_count > 1) {
                        ui.add_space(6.0);
                        white_box(ui, |ui| {
                            ui.set_min_width(510.0);
                            ui.horizontal(|ui| {
                                icons::draw_icon(ui, IconKind::Checksum, 14.0);
                                ui.label(RichText::new(txt.props_checksum).strong());
                            });
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                for (label, alg) in [
                                    ("MD5", ChecksumAlg::Md5),
                                    ("SHA-1", ChecksumAlg::Sha1),
                                    ("SHA-256", ChecksumAlg::Sha256),
                                    ("SHA-512", ChecksumAlg::Sha512),
                                ] {
                                    ui.radio_value(&mut state.selected_checksum_alg, alg, label);
                                }
                                let calc_label = if state.item_count > 1 {
                                    txt.prop_checksum_all
                                } else {
                                    txt.props_calculate
                                };
                                if icons::dialog_button(
                                    ui,
                                    Some(IconKind::Checksum),
                                    calc_label,
                                    DialogBtnStyle::Standard,
                                    true,
                                )
                                .clicked()
                                {
                                    state.checksum_copied = false;
                                    state.checksum_result = None;
                                    state.multi_checksums.clear();
                                    let _ = cmd_tx.send(UiCommand::ComputeMultiChecksum {
                                        tab_id: target_tab,
                                        server: state.server.clone(),
                                        paths: state.paths.clone(),
                                        is_remote: state.is_remote,
                                        alg: state.selected_checksum_alg,
                                    });
                                }
                            });

                            if !state.multi_checksums.is_empty() {
                                ui.add_space(6.0);
                                let border = if ui.visuals().dark_mode {
                                    Color32::from_rgb(68, 72, 78)
                                } else {
                                    Color32::from_rgb(200, 206, 214)
                                };
                                egui::Frame::new()
                                    .fill(ui.visuals().faint_bg_color)
                                    .stroke(egui::Stroke::new(1.0, border))
                                    .corner_radius(egui::CornerRadius::same(2))
                                    .inner_margin(egui::Margin::same(6))
                                    .show(ui, |ui| {
                                        ui.set_min_width(490.0);
                                        ScrollArea::vertical()
                                            .id_salt("props_multi_checksum_scroll")
                                            .max_height(130.0)
                                            .show(ui, |ui| {
                                                for (path, alg, digest) in &state.multi_checksums {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(format!(
                                                                "[{}] {}  {}",
                                                                alg.as_str().to_uppercase(),
                                                                digest,
                                                                path
                                                            ))
                                                            .monospace()
                                                            .small(),
                                                        )
                                                        .wrap(),
                                                    );
                                                }
                                            });
                                        ui.add_space(4.0);
                                        ui.horizontal(|ui| {
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    let (icon, lbl) = if state.checksum_copied {
                                                        (IconKind::Check, txt.btn_copied)
                                                    } else {
                                                        (IconKind::Clipboard, txt.btn_copy)
                                                    };
                                                    if icons::dialog_button(
                                                        ui,
                                                        Some(icon),
                                                        lbl,
                                                        DialogBtnStyle::Standard,
                                                        true,
                                                    )
                                                    .clicked()
                                                    {
                                                        let all_text = state
                                                            .multi_checksums
                                                            .iter()
                                                            .map(|(p, a, d)| {
                                                                format!(
                                                                    "{}  {} ({})",
                                                                    d,
                                                                    p,
                                                                    a.as_str().to_uppercase()
                                                                )
                                                            })
                                                            .collect::<Vec<_>>()
                                                            .join("\n");
                                                        ctx.copy_text(all_text);
                                                        state.checksum_copied = true;
                                                    }
                                                },
                                            );
                                        });
                                    });
                            } else if let Some(ck) = state.checksum_result.clone() {
                                ui.add_space(6.0);
                                let border = if ui.visuals().dark_mode {
                                    Color32::from_rgb(68, 72, 78)
                                } else {
                                    Color32::from_rgb(200, 206, 214)
                                };
                                egui::Frame::new()
                                    .fill(ui.visuals().faint_bg_color)
                                    .stroke(egui::Stroke::new(1.0, border))
                                    .corner_radius(egui::CornerRadius::same(2))
                                    .inner_margin(egui::Margin::same(6))
                                    .show(ui, |ui| {
                                        ui.set_min_width(490.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&ck).monospace().small(),
                                            )
                                            .wrap(),
                                        );
                                        ui.add_space(4.0);
                                        ui.horizontal(|ui| {
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    let (icon, lbl) = if state.checksum_copied {
                                                        (IconKind::Check, txt.btn_copied)
                                                    } else {
                                                        (IconKind::Clipboard, txt.btn_copy)
                                                    };
                                                    if icons::dialog_button(
                                                        ui,
                                                        Some(icon),
                                                        lbl,
                                                        DialogBtnStyle::Standard,
                                                        true,
                                                    )
                                                    .clicked()
                                                    {
                                                        ctx.copy_text(ck.clone());
                                                        state.checksum_copied = true;
                                                    }
                                                },
                                            );
                                        });
                                    });
                            }
                        });
                    }
                });

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_close, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }
            });
        });

    close_requested |= keys.escape;
    state.open = open && !close_requested;
    work
}

pub struct TransferOptionsDialogState {
    pub open: bool,
    /// Changes the settings of the transfer that is being confirmed, not the default ones.
    pub for_transfer: bool,
    pub speed_kb_input: String,
    pub mask_input: String,
    pub text_mask_input: String,
    pub upload_chmod_input: String,
    pub resume_kb_input: String,
    /// The settings are changed while they are edited, so this is what Cancel goes back to.
    before: Option<TransferOptions>,
}

impl Default for TransferOptionsDialogState {
    fn default() -> Self {
        Self {
            open: false,
            for_transfer: false,
            speed_kb_input: String::new(),
            mask_input: String::new(),
            text_mask_input: String::new(),
            upload_chmod_input: String::new(),
            resume_kb_input: "100".to_string(),
            before: None,
        }
    }
}

impl TransferOptionsDialogState {
    pub fn open_for(&mut self, opts: &TransferOptions, for_transfer: bool) {
        self.load(opts);
        // Asked for again, it is still the same dialog with its changes.
        if !self.open || self.for_transfer != for_transfer {
            self.before = Some(opts.clone());
        }
        self.for_transfer = for_transfer;
        self.open = true;
    }

    /// The default settings were changed elsewhere, which this dialog must not take back.
    pub fn defaults_changed(&mut self, opts: &TransferOptions) {
        if self.open && !self.for_transfer {
            self.load(opts);
            self.before = Some(opts.clone());
        }
    }

    /// What Cancel takes the default settings back to.
    pub fn taken_back_to(&self) -> Option<TransferOptions> {
        self.before.clone().filter(|_| self.open && !self.for_transfer)
    }

    /// Changes of another dialog were taken back. `before` is what [`Self::taken_back_to`] was when
    /// that one was opened.
    pub fn defaults_restored(&mut self, opts: &TransferOptions, before: Option<TransferOptions>) {
        self.defaults_changed(opts);
        if self.open && !self.for_transfer && before.is_some() {
            self.before = before;
        }
    }

    /// Fills in the texts that are edited, so that the dialog shows what is in effect.
    fn load(&mut self, opts: &TransferOptions) {
        self.speed_kb_input = opts
            .speed_limit_bps
            .map_or(0, |bps| bps.div_ceil(1024))
            .to_string();
        self.mask_input = opts.mask.raw.clone();
        self.text_mask_input = opts.text_mask.raw.clone();
        self.upload_chmod_input = opts
            .upload_chmod
            .map(|mode| format!("{mode:04o}"))
            .unwrap_or_default();
        self.resume_kb_input = match opts.resume {
            ResumeSupport::Smart(bytes) => (bytes / 1024).to_string(),
            _ => "100".to_string(),
        };
    }
}

/// Returns whether the settings were confirmed. They are changed at once, and Cancel takes that back.
pub fn show_transfer_options_dialog(
    ctx: &egui::Context,
    state: &mut TransferOptionsDialogState,
    opts: &mut TransferOptions,
    txt: &UiText,
) -> bool {
    if !state.open {
        return false;
    }

    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_transfer_options_dialog_v2");

    egui::Window::new(txt.xfer_title)
        .id(egui::Id::new("winscp_transfer_options_dialog_v2"))
        .open(&mut open)
        .default_pos(side_window_pos(ctx, 640.0, 520.0, 220.0))
        .default_width(640.0)
        .min_width(600.0)
        .max_width(680.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            let summary = transfer_summary_text(opts, txt);
            dialog_header(ui, IconKind::TransferSettings, txt.xfer_title, Some(&summary));

            ScrollArea::vertical()
                .id_salt("xfer_opts_scroll")
                .max_height(460.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    if state.for_transfer {
                        info_callout(ui, txt.xfer_this_transfer);
                        ui.add_space(4.0);
                    }
                    white_box(ui, |ui| {
                        ui.set_min_width(ui.available_width().max(570.0));

                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(txt.xfer_presets).strong());
                            if ui.small_button(txt.preset_default).clicked() {
                                *opts = TransferOptions::default();
                                state.load(opts);
                            }
                            if ui.small_button(txt.preset_text).clicked() {
                                opts.mode = TransferMode::Ascii;
                                opts.resume = ResumeSupport::Off;
                                opts.overwrite = OverwritePolicy::Overwrite;
                            }
                            if ui.small_button(txt.preset_binary).clicked() {
                                opts.mode = TransferMode::Binary;
                                opts.resume = ResumeSupport::On;
                                opts.overwrite = OverwritePolicy::Overwrite;
                            }
                            if ui.small_button(txt.preset_newer_only).clicked() {
                                opts.mode = TransferMode::Binary;
                                opts.resume = ResumeSupport::Smart(100 * 1024);
                                state.resume_kb_input = "100".to_string();
                                opts.overwrite = OverwritePolicy::NewerOnly;
                                opts.preserve_timestamp = true;
                            }
                        });
                        ui.add_space(4.0);
                        ui.separator();
                        ui.add_space(4.0);

                        egui::Grid::new("xfer_opts_grid")
                            .num_columns(2)
                            .spacing([10.0, 6.0])
                            .max_col_width(390.0)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(RichText::new(txt.xfer_mode).strong()).wrap(),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    ui.radio_value(
                                        &mut opts.mode,
                                        TransferMode::Binary,
                                        txt.mode_binary,
                                    );
                                    ui.radio_value(
                                        &mut opts.mode,
                                        TransferMode::Ascii,
                                        txt.mode_ascii,
                                    );
                                    ui.radio_value(
                                        &mut opts.mode,
                                        TransferMode::Automatic,
                                        txt.mode_automatic,
                                    );
                                });
                                ui.end_row();

                                ui.add(egui::Label::new(txt.xfer_text_mask).wrap());
                                if ui
                                    .add_enabled(
                                        opts.mode == TransferMode::Automatic,
                                        TextEdit::singleline(&mut state.text_mask_input)
                                            .hint_text("*.txt; *.rs; *.html; ...")
                                            .desired_width(260.0),
                                    )
                                    .changed()
                                {
                                    opts.text_mask = FileMask::parse(&state.text_mask_input);
                                }
                                ui.end_row();

                                ui.add(
                                    egui::Label::new(RichText::new(txt.xfer_resume).strong())
                                        .wrap(),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    let on = matches!(opts.resume, ResumeSupport::On);
                                    let smart = matches!(opts.resume, ResumeSupport::Smart(_));
                                    let off = matches!(opts.resume, ResumeSupport::Off);
                                    if ui.radio(on, txt.xfer_resume_on).clicked() {
                                        opts.resume = ResumeSupport::On;
                                    }
                                    if ui.radio(smart, txt.xfer_resume_smart).clicked() {
                                        let kb = state
                                            .resume_kb_input
                                            .trim()
                                            .parse::<u64>()
                                            .unwrap_or(100);
                                        opts.resume = ResumeSupport::Smart(kb * 1024);
                                    }
                                    if ui.radio(off, txt.xfer_resume_off).clicked() {
                                        opts.resume = ResumeSupport::Off;
                                    }
                                });
                                ui.end_row();

                                if let ResumeSupport::Smart(cur_bytes) = opts.resume {
                                    if state.resume_kb_input.trim().is_empty() {
                                        state.resume_kb_input = (cur_bytes / 1024).to_string();
                                    }
                                    ui.add(egui::Label::new(txt.xfer_resume_kb).wrap());
                                    if ui
                                        .add(
                                            TextEdit::singleline(&mut state.resume_kb_input)
                                                .desired_width(80.0),
                                        )
                                        .changed()
                                    {
                                        if let Ok(kb) = state.resume_kb_input.trim().parse::<u64>()
                                        {
                                            opts.resume = ResumeSupport::Smart(kb * 1024);
                                        }
                                    }
                                    ui.end_row();
                                }

                                ui.add(
                                    egui::Label::new(RichText::new(txt.xfer_overwrite).strong())
                                        .wrap(),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    ui.radio_value(
                                        &mut opts.overwrite,
                                        OverwritePolicy::Overwrite,
                                        txt.xfer_ow_overwrite,
                                    );
                                    ui.radio_value(
                                        &mut opts.overwrite,
                                        OverwritePolicy::Ask,
                                        txt.xfer_ow_ask,
                                    );
                                    ui.radio_value(
                                        &mut opts.overwrite,
                                        OverwritePolicy::Skip,
                                        txt.xfer_ow_skip,
                                    );
                                    ui.radio_value(
                                        &mut opts.overwrite,
                                        OverwritePolicy::Resume,
                                        txt.xfer_ow_resume,
                                    );
                                    ui.radio_value(
                                        &mut opts.overwrite,
                                        OverwritePolicy::NewerOnly,
                                        txt.xfer_ow_newer,
                                    );
                                    ui.radio_value(
                                        &mut opts.overwrite,
                                        OverwritePolicy::Rename,
                                        txt.xfer_ow_rename,
                                    );
                                });
                                ui.end_row();

                                let case_label = |m| filename_case_label(m, txt);
                                ui.add(egui::Label::new(txt.xfer_case_label).wrap());
                                egui::ComboBox::from_id_salt("xfer_case_mode_combo")
                                    .width(200.0)
                                    .selected_text(case_label(opts.filename_case))
                                    .show_ui(ui, |ui| {
                                        for m in [
                                            FilenameCaseMode::Unchanged,
                                            FilenameCaseMode::Lower,
                                            FilenameCaseMode::Upper,
                                            FilenameCaseMode::FirstUpper,
                                            FilenameCaseMode::Lower83,
                                        ] {
                                            ui.selectable_value(
                                                &mut opts.filename_case,
                                                m,
                                                case_label(m),
                                            );
                                        }
                                    });
                                ui.end_row();

                                ui.add(egui::Label::new(txt.xfer_speed_limit).wrap());
                                if ui
                                    .add(
                                        TextEdit::singleline(&mut state.speed_kb_input)
                                            .desired_width(90.0),
                                    )
                                    .changed()
                                {
                                    let kb =
                                        state.speed_kb_input.trim().parse::<u64>().unwrap_or(0);
                                    opts.speed_limit_bps = (kb > 0).then_some(kb * 1024);
                                }
                                ui.end_row();

                                ui.add(egui::Label::new(txt.xfer_file_mask).wrap());
                                if ui
                                    .add(
                                        TextEdit::singleline(&mut state.mask_input)
                                            .desired_width(260.0),
                                    )
                                    .changed()
                                {
                                    opts.mask = FileMask::parse(&state.mask_input);
                                }
                                ui.end_row();

                                ui.add(egui::Label::new(txt.xfer_upload_chmod).wrap());
                                if ui
                                    .add(
                                        TextEdit::singleline(&mut state.upload_chmod_input)
                                            .hint_text("0644")
                                            .desired_width(80.0),
                                    )
                                    .changed()
                                {
                                    let trimmed = state.upload_chmod_input.trim();
                                    if trimmed.is_empty() {
                                        opts.upload_chmod = None;
                                    } else if let Some(p) = FilePermissions::parse_octal(trimmed) {
                                        opts.upload_chmod = Some(p.mode());
                                    }
                                }
                                ui.end_row();
                            });

                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(4.0);
                        ui.label(RichText::new(txt.xfer_section_preserve).strong());
                        ui.add_space(2.0);
                        ui.checkbox(&mut opts.preserve_timestamp, txt.xfer_preserve_ts);
                        ui.checkbox(&mut opts.preserve_permissions, txt.xfer_preserve_perm);
                        ui.checkbox(&mut opts.exclude_hidden, txt.xfer_excl_hidden);
                        ui.checkbox(&mut opts.exclude_empty_dirs, txt.xfer_excl_empty);
                        ui.checkbox(&mut opts.remove_bom, txt.xfer_remove_bom);
                    });
                });

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_ok, DialogBtnStyle::Primary, true)
                    .clicked()
                {
                    close_requested = true;
                }
            });
        });

    let is_confirmed = close_requested || keys.confirms(ctx);
    let is_cancelled = !is_confirmed && (keys.escape || !open);
    if is_cancelled {
        if let Some(before) = state.before.take() {
            *opts = before;
        }
    }
    state.open = !is_confirmed && !is_cancelled;
    is_confirmed
}

// ── New Classic WinSCP Business Dialogs ──────────────────────────────────

#[derive(Default)]
pub struct SelectMaskDialogState {
    pub open: bool,
    pub is_select: bool,
    pub mask: String,
    pub include_dirs: bool,
    pub just_opened: bool,
}

pub fn show_select_mask_dialog(
    ctx: &egui::Context,
    state: &mut SelectMaskDialogState,
    txt: &UiText,
) -> Option<(String, bool, bool)> {
    if !state.open {
        return None;
    }

    let mut result: Option<(String, bool, bool)> = None;
    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_select_mask_dialog_v1");
    let title = if state.is_select {
        txt.select_mask_title_add
    } else {
        txt.select_mask_title_sub
    };

    egui::Window::new(title)
        .id(egui::Id::new("winscp_select_mask_dialog_v1"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 430.0, 205.0))
        .default_width(430.0)
        .min_width(430.0)
        .max_width(430.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::SelectMask, title, None);

            let mut enter_pressed = keys.enter;
            white_box(ui, |ui| {
                ui.set_min_width(390.0);
                ui.label(RichText::new(txt.select_mask_label).strong());
                ui.add_space(3.0);
                let resp = ui.add(
                    TextEdit::singleline(&mut state.mask).desired_width(f32::INFINITY),
                );
                enter_pressed |= resp.lost_focus() && keys.enter_in_text;
                if std::mem::take(&mut state.just_opened) {
                    start_typing_in(ui, &resp, &state.mask);
                }

                ui.add_space(5.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    for chip in ["*.*", "*.log", "*.tmp", "*.rs;*.toml", "*.zip;*.tar.gz"] {
                        if ui.small_button(chip).clicked() {
                            state.mask = chip.to_string();
                        }
                    }
                });

                ui.add_space(5.0);
                ui.checkbox(&mut state.include_dirs, txt.select_mask_include_dirs);
            });

            let can_ok = !state.mask.trim().is_empty();
            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_cancel, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::SelectMask),
                    txt.btn_ok,
                    DialogBtnStyle::Primary,
                    can_ok,
                )
                .clicked()
                    || (enter_pressed && can_ok)
                {
                    result = Some((
                        state.mask.trim().to_string(),
                        state.is_select,
                        state.include_dirs,
                    ));
                    close_requested = true;
                }
            });
        });

    close_requested |= keys.escape;
    state.open = open && !close_requested;
    result
}

/// What the user has to decide before something of the custom commands gets lost.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CommandsQuestion {
    Delete {
        id: Uuid,
        name: String,
    },
    Reset,
    /// The fields have changes. This command is wanted there, or an empty form.
    Leave(Option<Uuid>),
    /// The fields have changes, and this command is to be run.
    Run(Uuid),
}

pub struct CustomCommandsDialogState {
    pub open: bool,
    /// The commands have to be saved.
    pub changed: bool,
    pub selected_id: Option<Uuid>,
    pub edit_name: String,
    pub edit_command: String,
    pub edit_shortcut: String,
    pub edit_remote: bool,
    pub edit_apply_to_dirs: bool,
    pub edit_show_results: bool,
    /// Why the command that is being edited was not saved.
    pub error: Option<String>,
    /// The command that the fields had when they were filled. The rest was typed.
    shown: CustomCommand,
    question: Option<CommandsQuestion>,
}

/// What the fields have for a command that is to be added.
fn new_command() -> CustomCommand {
    CustomCommand {
        id: Uuid::nil(),
        name: String::new(),
        command: String::new(),
        shortcut: String::new(),
        remote: true,
        // As in the original: whoever wants a new command to touch directories says so.
        apply_to_dirs: false,
        show_results: true,
    }
}

/// What is wrong with a custom command.
pub(crate) fn custom_command_error_text(error: &CustomCommandError, txt: &UiText) -> String {
    match error {
        CustomCommandError::Unsupported(pattern) => {
            format!("{} '{pattern}' {}", txt.cc_err_pattern, txt.cc_err_unsupported)
        }
        CustomCommandError::Unterminated(pattern) => {
            format!("{} '{pattern}' {}", txt.cc_err_pattern, txt.cc_err_unterminated)
        }
        CustomCommandError::QuotedList => txt.cc_err_quoted_list.to_string(),
        CustomCommandError::Misplaced => txt.cc_err_misplaced.to_string(),
        CustomCommandError::InnerShell(name) => {
            format!("{} '{name}' {}", txt.cc_err_name, txt.cc_err_inner_shell)
        }
        CustomCommandError::NoFiles => txt.cc_needs_files.to_string(),
    }
}

impl Default for CustomCommandsDialogState {
    fn default() -> Self {
        let shown = new_command();
        Self {
            open: false,
            changed: false,
            selected_id: None,
            edit_name: String::new(),
            edit_command: String::new(),
            edit_shortcut: String::new(),
            edit_remote: shown.remote,
            edit_apply_to_dirs: shown.apply_to_dirs,
            edit_show_results: shown.show_results,
            error: None,
            shown,
            question: None,
        }
    }
}

impl CustomCommandsDialogState {
    /// The command as it is in the fields. A new one has no id yet.
    fn typed(&self) -> CustomCommand {
        CustomCommand {
            id: self.selected_id.unwrap_or_default(),
            name: self.edit_name.trim().to_string(),
            command: self.edit_command.trim().to_string(),
            shortcut: self.edit_shortcut.trim().to_string(),
            remote: self.edit_remote,
            apply_to_dirs: self.edit_apply_to_dirs,
            show_results: self.edit_show_results,
        }
    }

    fn can_save(&self) -> bool {
        !self.edit_name.trim().is_empty() && !self.edit_command.trim().is_empty()
    }

    /// Fills the fields with a stored command, or empties them for a new one.
    fn show(&mut self, wanted: Option<Uuid>, store: &CustomCommandStore) {
        let stored = store.list().iter().find(|cmd| Some(cmd.id) == wanted);
        self.selected_id = stored.map(|cmd| cmd.id);
        let cmd = stored.cloned().unwrap_or_else(new_command);
        self.edit_name = cmd.name;
        self.edit_command = cmd.command;
        self.edit_shortcut = cmd.shortcut;
        self.edit_remote = cmd.remote;
        self.edit_apply_to_dirs = cmd.apply_to_dirs;
        self.edit_show_results = cmd.show_results;
        self.error = None;
        self.shown = self.typed();
    }

    /// Like [`Self::show`], but asks first if changes in the fields would get lost.
    fn go_to(&mut self, wanted: Option<Uuid>, store: &CustomCommandStore) {
        if self.typed() == self.shown {
            self.show(wanted, store);
        } else if wanted.is_none() || wanted != self.selected_id {
            self.question = Some(CommandsQuestion::Leave(wanted));
        }
    }

    /// Returns the stored command if it can be run at once. Asks first if the fields have changes.
    fn run(&mut self, cmd: &CustomCommand) -> Option<CustomCommand> {
        if self.typed() == self.shown {
            return Some(cmd.clone());
        }
        self.question = Some(CommandsQuestion::Run(cmd.id));
        None
    }

    /// Returns whether the store has the command of the fields. Otherwise `error` tells why.
    fn save_typed(&mut self, store: &mut CustomCommandStore, txt: &UiText) -> bool {
        let mut cmd = self.typed();
        // Otherwise it would be found out only when the command is needed.
        if let Err(e) = rscp_core::validate_custom_command(&cmd.command, cmd.remote) {
            self.error = Some(custom_command_error_text(&e, txt));
            return false;
        }
        if cmd.id.is_nil() {
            cmd.id = Uuid::new_v4();
        }
        let id = cmd.id;
        store.upsert(cmd);
        self.changed = true;
        self.show(Some(id), store);
        true
    }
}

/// Asks before commands or changes of one get lost, and does what was chosen. Returns the command
/// that is to be run after that.
fn show_commands_question(
    ctx: &egui::Context,
    state: &mut CustomCommandsDialogState,
    store: &mut CustomCommandStore,
    txt: &UiText,
) -> Option<CustomCommand> {
    let question = state.question.clone()?;
    if is_on_top(ctx, "winscp_custom_commands_dialog_v1") {
        // That one waits for the answer.
        let window = egui::Id::new("winscp_confirm_commands_v1");
        ctx.move_to_top(egui::LayerId::new(egui::Order::Middle, window));
    }

    let mut open = true;
    let mut cancel = false;
    let mut go_on = false;
    let mut save = false;
    let keys = question_keys(ctx, "winscp_confirm_commands_v1", &question);
    egui::Window::new(txt.cc_title)
        .id(egui::Id::new("winscp_confirm_commands_v1"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 440.0, 160.0))
        .default_width(440.0)
        .min_width(440.0)
        .max_width(440.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            let (title, text) = match &question {
                CommandsQuestion::Delete { name, .. } => (txt.cc_ask_delete, name.as_str()),
                CommandsQuestion::Reset => (txt.cc_reset, txt.cc_ask_reset),
                CommandsQuestion::Leave(_) | CommandsQuestion::Run(_) => {
                    (txt.cc_ask_leave, state.edit_name.trim())
                }
            };
            dialog_header(ui, IconKind::Warning, title, (!text.is_empty()).then_some(text));
            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_cancel, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    cancel = true;
                }
                match &question {
                    CommandsQuestion::Delete { .. } => {
                        let delete = icons::dialog_button(
                            ui,
                            Some(IconKind::Delete),
                            txt.btn_delete,
                            DialogBtnStyle::Danger,
                            true,
                        );
                        go_on = delete.clicked() || keys.enter;
                    }
                    // Enter does not give up all the commands.
                    CommandsQuestion::Reset => {
                        go_on = icons::dialog_button(
                            ui,
                            Some(IconKind::Refresh),
                            txt.cc_reset,
                            DialogBtnStyle::Danger,
                            true,
                        )
                        .clicked();
                    }
                    CommandsQuestion::Leave(_) | CommandsQuestion::Run(_) => {
                        go_on = icons::dialog_button(
                            ui,
                            None,
                            txt.btn_dont_save,
                            DialogBtnStyle::Standard,
                            true,
                        )
                        .clicked();
                        let can_save = state.can_save();
                        let button = icons::dialog_button(
                            ui,
                            Some(IconKind::Save),
                            txt.btn_save,
                            DialogBtnStyle::Primary,
                            can_save,
                        );
                        save = button.clicked() || (can_save && keys.enter);
                    }
                }
            });
        });

    if cancel || !open || keys.escape {
        state.question = None;
        return None;
    }
    if !go_on && !save {
        return None;
    }
    state.question = None;
    match question {
        CommandsQuestion::Delete { id, .. } => {
            state.changed |= store.remove(id);
            state.show(None, store);
        }
        CommandsQuestion::Reset => {
            store.reset_defaults();
            state.changed = true;
            state.show(None, store);
        }
        CommandsQuestion::Leave(wanted) => {
            if !save || state.save_typed(store, txt) {
                state.show(wanted, store);
            }
        }
        CommandsQuestion::Run(id) => {
            if !save || state.save_typed(store, txt) {
                state.show(Some(id), store);
                return store.list().iter().find(|cmd| cmd.id == id).cloned();
            }
        }
    }
    None
}

pub fn show_custom_commands_dialog(
    ctx: &egui::Context,
    state: &mut CustomCommandsDialogState,
    store: &mut CustomCommandStore,
    connected: bool,
    txt: &UiText,
) -> Option<CustomCommand> {
    if !state.open {
        state.question = None;
        return None;
    }

    let mut execute_cmd: Option<CustomCommand> = None;
    let mut open = state.open;
    let mut always_open = true;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_custom_commands_dialog_v1");
    let is_asking = state.question.is_some();

    egui::Window::new(txt.cc_title)
        .id(egui::Id::new("winscp_custom_commands_dialog_v1"))
        .open(if is_asking { &mut always_open } else { &mut open })
        .default_pos(centered_window_pos(ctx, 700.0, 540.0))
        .default_size([700.0, 540.0])
        .min_size([650.0, 490.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            if is_asking {
                ui.disable();
            }
            dialog_header(ui, IconKind::CustomCmd, txt.cc_title, None);

            let commands: Vec<CustomCommand> = store.list().to_vec();
            let selected_pos = state
                .selected_id
                .and_then(|id| commands.iter().position(|c| c.id == id));

            white_box(ui, |ui| {
                let box_w = ui.available_width().max(240.0);
                ui.set_min_width(box_w);
                ScrollArea::vertical()
                    .id_salt("custom_commands_list_scroll")
                    .max_height(150.0)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        let row_w = (box_w - 16.0).max(220.0);
                        for (idx, cmd) in commands.iter().enumerate() {
                            let selected = state.selected_id == Some(cmd.id);
                            let right_txt = if cmd.shortcut.is_empty() {
                                cmd.command.clone()
                            } else {
                                format!("{}  [{}]", cmd.command, cmd.shortcut)
                            };
                            let resp = selectable_icon_row(
                                ui,
                                IconKind::CustomCmd,
                                &cmd.name,
                                Some(&right_txt),
                                selected,
                                idx % 2 == 1,
                                false,
                                22.0,
                                row_w,
                            );
                            if resp.clicked() {
                                state.go_to(Some(cmd.id), store);
                            }
                            if resp.double_clicked() && (connected || !cmd.remote) {
                                execute_cmd = state.run(cmd);
                            }
                        }
                    });
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let can_up = selected_pos.is_some_and(|p| p > 0);
                let can_down = selected_pos.is_some_and(|p| p + 1 < commands.len());
                if icons::dialog_button(
                    ui,
                    Some(IconKind::ArrowUp),
                    txt.act_move_up,
                    DialogBtnStyle::Standard,
                    can_up,
                )
                .clicked()
                {
                    if let Some(id) = state.selected_id {
                        state.changed |= store.move_up(id);
                    }
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::ArrowDown),
                    txt.act_move_down,
                    DialogBtnStyle::Standard,
                    can_down,
                )
                .clicked()
                {
                    if let Some(id) = state.selected_id {
                        state.changed |= store.move_down(id);
                    }
                }
            });

            ui.add_space(6.0);
            white_box(ui, |ui| {
                let box_w = ui.available_width().max(240.0);
                ui.set_min_width(box_w);
                let field_w = (box_w - 155.0).max(200.0);
                egui::Grid::new("custom_cmd_edit_grid")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new(txt.cc_name).strong());
                        ui.add(
                            TextEdit::singleline(&mut state.edit_name).desired_width(field_w),
                        );
                        ui.end_row();

                        ui.label(RichText::new(txt.cc_command).strong());
                        let resp = ui.add(
                            TextEdit::singleline(&mut state.edit_command)
                                .code_editor()
                                .desired_width(field_w),
                        );
                        if resp.changed() {
                            state.error = None;
                        }
                        ui.end_row();

                        ui.label(RichText::new(txt.cc_shortcut).strong());
                        ui.add(
                            TextEdit::singleline(&mut state.edit_shortcut)
                                .hint_text("Ctrl+Alt+1")
                                .desired_width(160.0),
                        );
                        ui.end_row();
                    });

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(12.0, 4.0);
                    let remote = ui.radio_value(&mut state.edit_remote, true, txt.cc_remote_cmd);
                    let local = ui.radio_value(&mut state.edit_remote, false, txt.cc_local_cmd);
                    if remote.changed() || local.changed() {
                        state.error = None;
                    }
                });
                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(12.0, 4.0);
                    ui.checkbox(&mut state.edit_apply_to_dirs, txt.cc_apply_dirs);
                    ui.checkbox(&mut state.edit_show_results, txt.custom_cmd_show_results);
                });

                ui.add_space(5.0);
                info_callout(ui, txt.cc_patterns_hint);
                if let Some(error) = &state.error {
                    ui.add_space(4.0);
                    let text = RichText::new(error).color(ui.visuals().error_fg_color);
                    ui.add(egui::Label::new(text).wrap());
                }

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let can_save = state.can_save();
                    let add = icons::dialog_button(
                        ui,
                        Some(IconKind::NewFile),
                        txt.cc_new,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked();
                    // What was typed for a new command is that command.
                    let adds_typed = add && state.selected_id.is_none() && can_save;
                    if add && !adds_typed {
                        state.go_to(None, store);
                    }
                    let save = icons::dialog_button(
                        ui,
                        Some(IconKind::Save),
                        txt.btn_save,
                        DialogBtnStyle::Standard,
                        can_save,
                    )
                    .clicked();
                    if save || adds_typed {
                        state.save_typed(store, txt);
                    }
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Delete),
                        txt.btn_delete,
                        DialogBtnStyle::Danger,
                        selected_pos.is_some(),
                    )
                    .clicked()
                    {
                        let selected = selected_pos.map(|pos| &commands[pos]);
                        state.question = selected.map(|cmd| CommandsQuestion::Delete {
                            id: cmd.id,
                            name: cmd.name.clone(),
                        });
                    }
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Refresh),
                        txt.cc_reset,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                    {
                        state.question = Some(CommandsQuestion::Reset);
                    }
                });
            });

            let selected_cmd = state
                .selected_id
                .and_then(|id| store.list().iter().find(|c| c.id == id).cloned());
            let can_run = selected_cmd
                .as_ref()
                .is_some_and(|c| connected || !c.remote);

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_close, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Play),
                    txt.cc_run,
                    DialogBtnStyle::Primary,
                    can_run,
                )
                .clicked()
                {
                    execute_cmd = selected_cmd.and_then(|cmd| state.run(&cmd));
                }
            });
        });

    close_requested |= keys.escape && !is_asking;
    if let Some(cmd) = show_commands_question(ctx, state, store, txt) {
        // It may have become one for the server with the changes.
        execute_cmd = Some(cmd).filter(|cmd| connected || !cmd.remote);
    }
    state.open = open && !close_requested && execute_cmd.is_none();
    execute_cmd
}

#[derive(Default)]
pub struct CustomCmdPromptState {
    pub open: bool,
    pub just_opened: bool,
    pub command_name: String,
    pub template: String,
    /// Directory of the panel when the command was chosen.
    pub dir: String,
    pub selected_names: Vec<String>,
    /// Selected directories that the command is not meant for.
    pub left_out: Vec<String>,
    /// How many items were selected but not shown by the panel. They are left out as well.
    pub hidden: usize,
    pub prompts: Vec<CustomCommandPrompt>,
    pub answers: Vec<String>,
}

/// Returns whether the user has given the answers.
pub fn show_custom_cmd_prompt_dialog(
    ctx: &egui::Context,
    state: &mut CustomCmdPromptState,
    txt: &UiText,
) -> bool {
    if !state.open {
        return false;
    }

    if state.answers.len() < state.prompts.len() {
        for p in &state.prompts[state.answers.len()..] {
            state.answers.push(p.default_value.clone());
        }
    }

    let mut confirmed = false;
    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_custom_cmd_prompt_dialog_v1");

    egui::Window::new(txt.cc_prompt_title)
        .id(egui::Id::new("winscp_custom_cmd_prompt_dialog_v1"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 460.0, 240.0))
        .default_width(460.0)
        .min_width(460.0)
        .max_width(460.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            let sub = (!state.command_name.is_empty()).then_some(state.command_name.as_str());
            dialog_header(ui, IconKind::CustomCmd, txt.cc_prompt_title, sub);

            let mut enter_pressed = keys.enter;
            white_box(ui, |ui| {
                ui.set_min_width(420.0);
                egui::Grid::new("custom_cmd_prompt_grid")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
                    .show(ui, |ui| {
                        for (idx, p) in state.prompts.iter().enumerate() {
                            ui.label(RichText::new(&p.prompt).strong());
                            let resp = ui.add(
                                TextEdit::singleline(&mut state.answers[idx])
                                    .hint_text(&p.default_value)
                                    .desired_width(260.0),
                            );
                            if resp.lost_focus() && keys.enter_in_text {
                                enter_pressed = true;
                            }
                            if std::mem::take(&mut state.just_opened) {
                                start_typing_in(ui, &resp, &state.answers[idx]);
                            }
                            ui.end_row();
                        }
                    });
            });

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_cancel, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Play),
                    txt.btn_ok,
                    DialogBtnStyle::Primary,
                    true,
                )
                .clicked()
                    || enter_pressed
                {
                    confirmed = true;
                    close_requested = true;
                }
            });
        });

    close_requested |= keys.escape;
    state.open = open && !close_requested;
    confirmed
}

pub struct ServerInfoDialogState {
    pub open: bool,
    pub owner_tab_id: Option<Uuid>,
    pub loading: bool,
    pub protocol: String,
    pub host: String,
    pub pwd: String,
    pub capabilities: FsCapabilities,
    pub known_hosts_count: usize,
    pub copied: bool,
}

impl Default for ServerInfoDialogState {
    fn default() -> Self {
        Self {
            open: false,
            owner_tab_id: None,
            loading: false,
            protocol: String::new(),
            host: String::new(),
            pwd: String::new(),
            capabilities: FsCapabilities::empty(),
            known_hosts_count: 0,
            copied: false,
        }
    }
}

pub fn show_server_info_dialog(
    ctx: &egui::Context,
    state: &mut ServerInfoDialogState,
    txt: &UiText,
) {
    if !state.open {
        return;
    }

    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_server_info_dialog_v1");

    let caps_list: [(FsCapabilities, &str); 10] = [
        (
            FsCapabilities::RESUME | FsCapabilities::RESUME_DOWNLOAD,
            txt.cap_resume,
        ),
        (FsCapabilities::RENAME, txt.cap_rename),
        (FsCapabilities::CHMOD, txt.cap_chmod),
        (FsCapabilities::SYMLINK, txt.cap_symlink),
        (FsCapabilities::REMOTE_COPY, txt.cap_remote_copy),
        (FsCapabilities::EXEC_COMMAND, txt.cap_exec),
        (FsCapabilities::CHECKSUM, txt.cap_checksum),
        (FsCapabilities::PARALLEL_TRANSFERS, txt.cap_parallel),
        (FsCapabilities::PRESERVE_TIMESTAMP, txt.cap_preserve_ts),
        (FsCapabilities::TEXT_MODE, txt.cap_text_mode),
    ];

    egui::Window::new(txt.srvinfo_title)
        .id(egui::Id::new("winscp_server_info_dialog_v1"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 540.0, 410.0))
        .default_width(540.0)
        .min_width(540.0)
        .max_width(560.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::ServerInfo, txt.srvinfo_title, None);

            if state.loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(txt.loading_text).small().weak());
                });
                ui.add_space(4.0);
            }

            white_box(ui, |ui| {
                ui.set_min_width(500.0);
                egui::Grid::new("srvinfo_meta_grid")
                    .num_columns(2)
                    .spacing([12.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new(txt.login_file_protocol).strong());
                        ui.label(&state.protocol);
                        ui.end_row();

                        ui.label(RichText::new(txt.login_host_name).strong());
                        ui.monospace(&state.host);
                        ui.end_row();

                        ui.label(RichText::new(txt.adv_remote_dir).strong());
                        ui.monospace(&state.pwd);
                        ui.end_row();

                        ui.label(RichText::new(txt.srvinfo_known_hosts).strong());
                        ui.label(format!("{}", state.known_hosts_count));
                        ui.end_row();
                    });
            });

            ui.add_space(6.0);
            white_box(ui, |ui| {
                ui.set_min_width(500.0);
                ui.label(RichText::new(txt.srvinfo_caps).strong());
                ui.add_space(4.0);
                egui::Grid::new("srvinfo_caps_grid")
                    .num_columns(2)
                    .spacing([20.0, 4.0])
                    .show(ui, |ui| {
                        for pair in caps_list.chunks(2) {
                            for &(flag, label) in pair {
                                let supported = state.capabilities.intersects(flag);
                                ui.horizontal(|ui| {
                                    if supported {
                                        icons::draw_icon(ui, IconKind::Check, 13.0);
                                        ui.label(label);
                                    } else {
                                        ui.label(
                                            RichText::new("—")
                                                .color(ui.visuals().weak_text_color()),
                                        );
                                        ui.label(
                                            RichText::new(label)
                                                .color(ui.visuals().weak_text_color()),
                                        );
                                    }
                                });
                            }
                            ui.end_row();
                        }
                    });
            });

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_close, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }
                let (icon, lbl) = if state.copied {
                    (IconKind::Check, txt.btn_copied)
                } else {
                    (IconKind::Clipboard, txt.btn_copy)
                };
                if icons::dialog_button(ui, Some(icon), lbl, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    let mut lines = vec![
                        format!("{}: {}", txt.srv_copy_protocol, state.protocol),
                        format!("{}: {}", txt.srv_copy_host, state.host),
                        format!("{}: {}", txt.srv_copy_dir, state.pwd),
                        format!("{}: {}", txt.srv_copy_known_hosts, state.known_hosts_count),
                        format!("{}:", txt.srv_copy_caps),
                    ];
                    for (flag, label) in caps_list {
                        let mark = if state.capabilities.intersects(flag) {
                            txt.yes_text
                        } else {
                            txt.no_text
                        };
                        lines.push(format!("  - {label}: {mark}"));
                    }
                    ctx.copy_text(lines.join("\n"));
                    state.copied = true;
                }
            });
        });

    close_requested |= keys.enter || keys.escape;
    state.open = open && !close_requested;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupRequest {
    pub clear_known_hosts: bool,
    pub clear_temp_files: bool,
    pub clear_session_log: bool,
}

pub struct CleanupDialogState {
    pub open: bool,
    pub clear_known_hosts: bool,
    pub clear_temp_files: bool,
    pub clear_session_log: bool,
}

impl Default for CleanupDialogState {
    fn default() -> Self {
        Self {
            open: false,
            clear_known_hosts: false,
            clear_temp_files: true,
            clear_session_log: false,
        }
    }
}

pub fn show_cleanup_dialog(
    ctx: &egui::Context,
    state: &mut CleanupDialogState,
    txt: &UiText,
) -> Option<CleanupRequest> {
    if !state.open {
        return None;
    }

    let mut request: Option<CleanupRequest> = None;
    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_cleanup_dialog_v1");

    egui::Window::new(txt.cleanup_title)
        .id(egui::Id::new("winscp_cleanup_dialog_v1"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 470.0, 250.0))
        .default_width(470.0)
        .min_width(470.0)
        .max_width(470.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Cleanup, txt.cleanup_title, Some(txt.cleanup_desc));

            white_box(ui, |ui| {
                ui.set_min_width(430.0);
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.checkbox(&mut state.clear_known_hosts, txt.cleanup_known_hosts);
                ui.checkbox(&mut state.clear_temp_files, txt.cleanup_temp_files);
                ui.checkbox(&mut state.clear_session_log, txt.cleanup_session_log);
            });

            let any_checked =
                state.clear_known_hosts || state.clear_temp_files || state.clear_session_log;
            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_cancel, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Cleanup),
                    txt.cleanup_run,
                    DialogBtnStyle::Danger,
                    any_checked,
                )
                .clicked()
                    || (any_checked && keys.enter)
                {
                    request = Some(CleanupRequest {
                        clear_known_hosts: state.clear_known_hosts,
                        clear_temp_files: state.clear_temp_files,
                        clear_session_log: state.clear_session_log,
                    });
                    close_requested = true;
                }
            });
        });

    close_requested |= keys.escape;
    state.open = open && !close_requested;
    request
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscp_storage::WorkspaceTabEntry;

    /// Empty store on a file in a directory of its own.
    fn temp_store() -> (tempfile::TempDir, SiteStore) {
        crate::isolate_tests();
        let dir = tempfile::tempdir().unwrap();
        let store = SiteStore::load(dir.path().join("sites.json")).unwrap();
        (dir, store)
    }

    fn add_site(store: &mut SiteStore, vault: &Vault, name: &str, auth: AuthMethod) -> SiteEntry {
        let cfg = SessionConfig {
            name: name.into(),
            host: "web.local".into(),
            username: "deploy".into(),
            auth,
            proxy: ProxyConfig::Socks5 {
                host: "proxy.local".into(),
                port: 1080,
                username: Some("puser".into()),
                password: Some("proxy-secret".into()),
            },
            ssh_tunnel: Some(SshTunnelConfig {
                enabled: true,
                host: "bastion".into(),
                port: 22,
                username: "jump".into(),
                auth: AuthMethod::Password("tunnel-secret".into()),
            }),
            ..Default::default()
        };
        let entry = SiteEntry::from_config(&cfg, "Prod", vault).unwrap();
        store.upsert(entry.clone()).unwrap();
        entry
    }

    fn assert_secrets(store: &SiteStore, name: &str, vault: &Vault, password: &str) {
        let site = store.list().iter().find(|s| s.name == name).unwrap();
        let cfg = site.to_session_config(vault).unwrap();
        match cfg.auth {
            AuthMethod::Password(pw) => assert_eq!(pw, password),
            AuthMethod::PrivateKey { path, passphrase } => {
                assert_eq!(path, PathBuf::from("C:/keys/id"));
                assert_eq!(passphrase.as_deref(), Some(password));
            }
            other => panic!("unexpected auth {other:?}"),
        }
        assert!(matches!(
            cfg.proxy,
            ProxyConfig::Socks5 { password: Some(pw), .. } if pw == "proxy-secret"
        ));
        assert!(matches!(
            cfg.ssh_tunnel.unwrap().auth,
            AuthMethod::Password(pw) if pw == "tunnel-secret"
        ));
    }

    #[test]
    fn login_form_keeps_secrets_it_cannot_decrypt() {
        let txt = UiText::for_lang(Lang::En);
        let mut vault = Vault::from_master_password("key of the computer");
        let (_dir, mut store) = temp_store();
        let key = AuthMethod::PrivateKey {
            path: "C:/keys/id".into(),
            passphrase: Some("key-secret".into()),
        };
        add_site(&mut store, &vault, "Web", key);
        store.change_master_password(&mut vault, "", "master").unwrap();
        let mut locked = store.initial_vault();
        assert!(!locked.is_unlocked());

        let mut form = LoginFormState::new_open();
        form.load_site(&store.list()[0].clone(), &locked);
        assert_eq!(form.private_key_path, "C:/keys/id");
        run_login_task(LoginTask::Connect, &mut form, &mut store, &mut locked, txt);
        assert_eq!(form.vault_request.take(), Some((VaultReason::Locked, LoginTask::Connect)));
        assert!(form.open);

        // Renaming, moving and copying need no secret, so nothing is asked.
        let save = LoginTask::Save;
        form.name = "Renamed".into();
        form.folder = "Other".into();
        assert!(save_form_site(&mut form, &mut store, &mut locked, &save, txt));
        assert!(!form.status_is_error, "{:?}", form.status_msg);
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.list()[0].folder, "Other");
        let save_as = LoginTask::SaveAs("Copy".into());
        run_login_task(save_as, &mut form, &mut store, &mut locked, txt);
        let id = store.list()[0].id;
        duplicate_site(&mut form, &mut store, &mut locked, id, txt);
        assert!(form.vault_request.is_none() && !form.status_is_error);
        assert_eq!(store.list().len(), 3);
        for name in ["Renamed", "Copy", "Renamed (Copy)"] {
            assert_secrets(&store, name, &vault, "key-secret");
        }

        // Unlocking fills in the secrets and keeps unsaved edits.
        form.note = "unsaved".into();
        form.open_locked_secrets(&vault);
        assert_eq!(form.passphrase, "key-secret");
        assert_eq!(form.note, "unsaved");
        assert!(form.locked_secrets.is_empty());
        assert!(form.config_to_open(&mut store, &mut vault, &LoginTask::Connect, txt).is_some());
    }

    #[test]
    fn login_form_retyped_password_replaces_only_the_locked_one() {
        let txt = UiText::for_lang(Lang::En);
        let old = Vault::from_master_password("old");
        let mut new = Vault::from_master_password("new");
        let (_dir, mut store) = temp_store();
        let site = add_site(&mut store, &old, "Web", AuthMethod::Password("old-pw".into()));

        let mut form = LoginFormState::new_open();
        form.load_site(&site, &new);
        // The vault is open, so the Master Password would not help.
        run_login_task(LoginTask::Connect, &mut form, &mut store, &mut new, txt);
        assert_eq!(form.vault_request.take(), Some((VaultReason::OtherKey, LoginTask::Connect)));

        // Without a user name an empty password must not turn into an anonymous login.
        form.username.clear();
        assert!(matches!(form.build_config().auth, AuthMethod::Password(_)));

        form.password = "new-pw".into();
        assert!(save_form_site(&mut form, &mut store, &mut new, &LoginTask::Save, txt));
        let saved = store.list()[0].clone();
        assert_eq!(new.decrypt(&saved.encrypted_password.unwrap()).unwrap(), "new-pw");
        assert!(old.decrypt(&saved.encrypted_proxy_password.unwrap()).is_ok());
        assert!(old.decrypt(&saved.encrypted_tunnel_secret.unwrap()).is_ok());
        // The replaced password does not come back when the field is emptied later on.
        assert!(form.locked_secrets.password.is_none());

        form.reset_new_site();
        assert!(form.locked_secrets.is_empty());
    }

    #[test]
    fn opening_several_sites_leaves_out_the_locked_ones() {
        let vault = Vault::from_master_password("master");
        let locked = Vault::new_locked();
        let (_dir, mut store) = temp_store();
        let site = add_site(&mut store, &vault, "Web", AuthMethod::Password("pw".into()));
        let open_cfg = SessionConfig {
            name: "Agent".into(),
            host: "agent.local".into(),
            username: "deploy".into(),
            auth: AuthMethod::Agent,
            ..Default::default()
        };
        store
            .upsert(SiteEntry::from_config(&open_cfg, "Prod", &locked).unwrap())
            .unwrap();

        let (ready, unreadable) = site_configs_to_open(store.list(), &locked);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].1.name, "Agent");
        assert_eq!(unreadable, ["Web"]);

        let tab = |site_id: Option<Uuid>, name: &str| WorkspaceTabEntry {
            needs_route: false,
            site_id,
            site_name: name.into(),
            session_url: Some("sftp://deploy@web.local/".into()),
            local_dir: None,
            remote_dir: None,
        };
        let mut ws = WorkspaceEntry {
            id: Uuid::new_v4(),
            name: "Work".into(),
            folder: String::new(),
            tabs: vec![tab(Some(site.id), "Web"), tab(None, "Agent"), tab(None, "Unsaved")],
            created_at: chrono::Utc::now(),
        };
        assert_eq!(take_locked_workspace_tabs(&mut ws, &store, &locked), ["Web"]);
        assert_eq!(ws.tabs.len(), 2);
        assert!(take_locked_workspace_tabs(&mut ws, &store, &vault).is_empty());
    }

    #[test]
    fn editing_a_site_keeps_what_another_window_changes_in_it() {
        let txt = UiText::for_lang(Lang::En);
        let mut vault = Vault::from_master_password("key");
        let (_dir, mut here) = temp_store();
        let password = |pw: &str| SessionConfig {
            name: "Web".into(),
            host: "web.local".into(),
            username: "deploy".into(),
            auth: AuthMethod::Password(pw.into()),
            ..Default::default()
        };
        let site = SiteEntry::from_config(&password("first"), "", &vault).unwrap();
        here.upsert(site.clone()).unwrap();
        here.save().unwrap();
        let mut there = SiteStore::load(here.path()).unwrap();
        let mut change_there = |pw: &str, bookmark: &str| {
            there.reload().unwrap();
            let blob = vault.encrypt(pw).unwrap();
            let entry = SiteEntry {
                encrypted_password: Some(blob),
                ..there.list()[0].clone()
            };
            there.upsert(entry).unwrap();
            there.add_bookmark(site.id, bookmark.into());
            there.save().unwrap();
        };
        let mut form = LoginFormState::new_open();
        form.load_site(&site, &vault);
        form.editing_saved_site = true;
        form.note = "typed here".into();
        change_there("second", "/a");
        // While the form is being edited, its content stays.
        here.reload().unwrap();
        form.follow_store(&here, &vault);
        assert_eq!((form.note.as_str(), form.password.as_str()), ("typed here", "first"));
        change_there("third", "/b");

        assert!(save_form_site(&mut form, &mut here, &mut vault, &LoginTask::Save, txt));
        let saved = SiteStore::load(here.path()).unwrap().list()[0].clone();
        assert_eq!(saved.note, "typed here");
        assert_eq!(saved.bookmarks, ["/a", "/b"]);
        let blob = saved.encrypted_password.unwrap();
        assert_eq!(vault.decrypt(&blob).unwrap(), "third", "the password of the other window");
        form.follow_store(&here, &vault);
        assert_eq!((form.note.as_str(), form.password.as_str()), ("typed here", "third"));

        // Settings of a site that was deleted meanwhile can be saved as a new one.
        here.remove_by_id(site.id);
        form.follow_store(&here, &vault);
        assert!(form.selected_site_id.is_none() && form.password == "third");
    }

    #[test]
    fn login_form_leaves_the_s3_region_to_the_profile() {
        let mut form = LoginFormState::new_open();
        assert_eq!(form.build_config().s3_region, None);

        let vault = Vault::from_master_password("master");
        let cfg = SessionConfig {
            name: "Bucket".into(),
            protocol: Protocol::S3,
            auth: AuthMethod::AwsCredentials {
                access_key: String::new(),
                secret_key: String::new(),
                session_token: None,
            },
            s3_region: None,
            aws_profile: Some("work".into()),
            ..Default::default()
        };
        form.load_site(&SiteEntry::from_config(&cfg, "", &vault).unwrap(), &vault);
        let built = form.build_config();
        assert_eq!(built.s3_region, None);
        assert_eq!(built.aws_profile.as_deref(), Some("work"));
    }

    #[test]
    fn defaults_without_a_user_name_leave_the_login_fields_open() {
        let vault = Vault::from_master_password("key");
        let (_dir, mut store) = temp_store();
        // What older versions have stored for the same.
        let anonymous = SessionConfig {
            name: "Old".into(),
            auth: AuthMethod::Anonymous,
            ..Default::default()
        };
        for defaults in [LoginFormState::new_open().template_config(), anonymous.clone()] {
            store.set_default_site_template(Some(defaults));
            let mut form = LoginFormState::new_open();
            form.reset_new_site_with_store(&store);
            assert!(!form.is_anonymous() && !form.has_unsaved_edit());
            form.username = "me".into();
            form.password = "pw".into();
            let cfg = form.build_config();
            assert_eq!(cfg.username, "me");
            assert!(matches!(cfg.auth, AuthMethod::Password(pw) if pw == "pw"));
        }

        let mut form = LoginFormState::new_open();
        form.load_site(&SiteEntry::from_config(&anonymous, "", &vault).unwrap(), &vault);
        assert!(!form.is_anonymous());
        form.load_from_session_config(&parse_session_url("sftp://host/").unwrap());
        assert!(!form.is_anonymous());

        // There it is a way to log in, but not one that was chosen for all new sites.
        form.reset_new_site();
        form.protocol = Protocol::Ftp;
        assert!(matches!(form.build_config().auth, AuthMethod::Anonymous));
        store.set_default_site_template(Some(form.template_config()));
        form.reset_new_site_with_store(&store);
        assert!(form.protocol == Protocol::Ftp && !form.is_anonymous());
        form.anonymous = true;
        store.set_default_site_template(Some(form.template_config()));
        form.reset_new_site_with_store(&store);
        assert!(form.is_anonymous());
    }

    #[test]
    fn anonymous_of_ftp_does_not_follow_to_sftp() {
        let mut form = LoginFormState::new_open();
        form.protocol = Protocol::Ftp;
        form.username = "me".into();
        form.anonymous = true;
        assert!(matches!(form.build_config().auth, AuthMethod::Anonymous));
        form.protocol = Protocol::Sftp;
        assert!(!form.is_anonymous());
        let cfg = form.build_config();
        assert!(cfg.username == "me" && matches!(cfg.auth, AuthMethod::Password(_)));
        form.protocol = Protocol::Ftp;
        assert!(form.is_anonymous() && form.build_config().username.is_empty());
    }

    #[test]
    fn aws_environment_leaves_the_typed_keys_out() {
        let txt = UiText::for_lang(EN);
        let mut vault = Vault::from_master_password("key");
        let (_dir, mut store) = temp_store();
        let config = SessionConfig {
            name: "Bucket".into(),
            protocol: Protocol::S3,
            host: "s3.local".into(),
            username: "AKIA".into(),
            auth: AuthMethod::AwsCredentials {
                access_key: "AKIA".into(),
                secret_key: "secret".into(),
                session_token: Some("token".into()),
            },
            ..Default::default()
        };
        let site = SiteEntry::from_config(&config, "", &vault).unwrap();
        store.upsert(site.clone()).unwrap();
        // The user name, both keys and the token.
        let keys = |cfg: &SessionConfig| match &cfg.auth {
            AuthMethod::AwsCredentials {
                access_key,
                secret_key,
                session_token,
            } => {
                let token = session_token.clone().unwrap_or_default();
                [cfg.username.clone(), access_key.clone(), secret_key.clone(), token]
            }
            other => panic!("unexpected auth {other:?}"),
        };

        let mut form = LoginFormState::new_open();
        form.load_site(&site, &vault);
        form.use_aws_env = true;
        let cfg = form.build_config();
        assert_eq!((keys(&cfg), cfg.aws_profile.as_deref()), (Default::default(), Some("env")));
        // The fields still have them, also the name of a profile that is not wanted any more.
        form.aws_profile = "work".into();
        form.use_aws_env = false;
        let cfg = form.build_config();
        assert_eq!(keys(&cfg), ["AKIA", "AKIA", "secret", "token"]);
        assert_eq!(cfg.aws_profile, None);

        // Older versions have stored both.
        let both = SiteEntry {
            aws_profile: Some("work".into()),
            ..site
        };
        store.upsert(both.clone()).unwrap();
        let mut locked = Vault::new_locked();
        form.load_site(&both, &locked);
        let action = run_login_task(LoginTask::Connect, &mut form, &mut store, &mut locked, txt);
        assert!(form.vault_request.is_none());
        let LoginAction::Connect(cfg) = action else {
            panic!("the keys are not needed");
        };
        assert_eq!((keys(&cfg), cfg.aws_profile.as_deref()), (Default::default(), Some("work")));

        // Another change of the site leaves them alone.
        form.load_site(&both, &vault);
        form.editing_saved_site = true;
        form.note = "typed".into();
        assert!(save_form_site(&mut form, &mut store, &mut vault, &LoginTask::Save, txt));
        assert_eq!(store.list()[0].note, "typed");
        assert_eq!(store.list()[0].encrypted_s3_secret, both.encrypted_s3_secret);

        store.upsert(SiteEntry { aws_profile: None, ..both }).unwrap();
        form.load_site(&store.list()[0].clone(), &vault);
        form.editing_saved_site = true;
        form.use_aws_env = true;
        assert!(save_form_site(&mut form, &mut store, &mut vault, &LoginTask::Save, txt));
        let saved = &store.list()[0];
        assert_eq!(saved.aws_profile.as_deref(), Some("env"));
        assert!(saved.encrypted_s3_secret.is_none() && saved.username.is_empty());
        assert!(saved.encrypted_s3_session_token.is_none());
    }

    #[test]
    fn locked_keys_next_to_a_profile_outlive_two_changes() {
        let txt = UiText::for_lang(EN);
        let mut vault = Vault::from_master_password("key of the computer");
        let (_dir, mut store) = temp_store();
        let config = SessionConfig {
            name: "Bucket".into(),
            protocol: Protocol::S3,
            host: "s3.local".into(),
            username: "AKIA".into(),
            auth: AuthMethod::AwsCredentials {
                access_key: "AKIA".into(),
                secret_key: "secret".into(),
                session_token: Some("token".into()),
            },
            ..Default::default()
        };
        // Older versions have stored both.
        let both = SiteEntry {
            aws_profile: Some("work".into()),
            ..SiteEntry::from_config(&config, "", &vault).unwrap()
        };
        store.upsert(both).unwrap();
        store.change_master_password(&mut vault, "", "master").unwrap();
        let mut locked = store.initial_vault();
        assert!(!locked.is_unlocked());

        let mut form = LoginFormState::new_open();
        form.load_site(&store.list()[0].clone(), &locked);
        // First the note, and then the profile is given up.
        for use_aws_env in [true, false] {
            form.editing_saved_site = true;
            form.note = "typed".into();
            form.use_aws_env = use_aws_env;
            assert!(save_form_site(&mut form, &mut store, &mut locked, &LoginTask::Save, txt));
            form.follow_store(&store, &locked);
            assert!(form.vault_request.is_none(), "{use_aws_env}");
            let saved = &store.list()[0];
            assert_eq!((saved.note.as_str(), saved.aws_profile.is_some()), ("typed", use_aws_env));
            let secrets = [&saved.encrypted_s3_secret, &saved.encrypted_s3_session_token]
                .map(|blob| vault.decrypt(blob.as_ref().expect("still stored")).unwrap());
            assert_eq!(secrets, ["secret", "token"], "{use_aws_env}");
        }
    }

    #[test]
    fn ticking_agent_or_key_keeps_the_saved_password() {
        let txt = UiText::for_lang(EN);
        type Tick = fn(&mut LoginFormState);
        let ticks: [Tick; 2] = [
            |form| form.use_agent = true,
            |form| {
                form.use_private_key = true;
                form.private_key_path = "C:/keys/id".into();
            },
        ];
        let key = Vault::from_master_password("key");
        for tick in ticks {
            for mut vault in [Vault::from_master_password("key"), Vault::new_locked()] {
                let is_locked = !vault.is_unlocked();
                let (_dir, mut store) = temp_store();
                let site = add_site(&mut store, &key, "Web", AuthMethod::Password("pw".into()));
                let mut form = LoginFormState::new_open();
                form.load_site(&site, &vault);
                form.editing_saved_site = true;
                tick(&mut form);
                assert!(save_form_site(&mut form, &mut store, &mut vault, &LoginTask::Save, txt));
                assert!(form.vault_request.is_none());

                let saved = store.list()[0].clone();
                let password = saved.encrypted_password.clone().expect("the password is kept");
                assert_eq!(key.decrypt(&password).unwrap(), "pw");
                assert!(!is_locked || Some(password) == site.encrypted_password);
                form.load_site(&saved, &key);
                assert_eq!(form.password, "pw");
                let ways = [form.use_agent, form.use_private_key];
                tick(&mut form);
                assert_eq!([form.use_agent, form.use_private_key], ways, "it was stored");
                assert_eq!(form.build_config().login_password(), Some("pw"));
            }
        }
    }

    /// A site with a private key and a password for servers that do not take the key.
    fn key_site(password: &str, vault: &Vault) -> SiteEntry {
        let config = SessionConfig {
            name: "Web".into(),
            host: "web.local".into(),
            username: "deploy".into(),
            auth: AuthMethod::PrivateKey {
                path: "C:/keys/id".into(),
                passphrase: None,
            },
            extra_password: Some(password.into()),
            ..Default::default()
        };
        SiteEntry::from_config(&config, "", vault).unwrap()
    }

    #[test]
    fn password_next_to_a_key_can_be_changed_and_removed() {
        let txt = UiText::for_lang(EN);
        let mut vault = Vault::from_master_password("key");
        let (_dir, mut store) = temp_store();
        let site = key_site("old", &vault);
        store.upsert(site.clone()).unwrap();
        let mut form = LoginFormState::new_open();
        form.load_site(&site, &vault);
        assert_eq!(form.password, "old");
        for typed in ["new", ""] {
            form.editing_saved_site = true;
            form.password = typed.into();
            assert!(form.has_unsaved_edit());
            assert!(save_form_site(&mut form, &mut store, &mut vault, &LoginTask::Save, txt));
            let stored = store.list()[0].encrypted_password.as_ref();
            let stored = stored.map(|blob| vault.decrypt(blob).unwrap()).unwrap_or_default();
            assert_eq!(stored, typed);
        }

        // The key belongs to SSH, so the password is the only way there.
        form.password = "ftp-pw".into();
        form.protocol = Protocol::Ftp;
        let cfg = form.build_config();
        assert!(matches!(cfg.auth, AuthMethod::Password(pw) if pw == "ftp-pw"));
        assert_eq!(cfg.extra_password, None);
        // So does the agent, and neither is stored with the site.
        form.use_agent = true;
        assert!(matches!(form.build_config().auth, AuthMethod::Password(pw) if pw == "ftp-pw"));
        form.editing_saved_site = true;
        assert!(save_form_site(&mut form, &mut store, &mut vault, &LoginTask::Save, txt));
        let saved = &store.list()[0];
        assert_eq!(saved.auth_kind, rscp_storage::sites::StoredAuthKind::Password);
        assert_eq!((saved.use_agent, saved.private_key_path.as_ref()), (false, None));
    }

    #[test]
    fn unreadable_extra_password_does_not_block_the_key() {
        let txt = UiText::for_lang(EN);
        let mut vault = Vault::from_master_password("key");
        let (_dir, mut store) = temp_store();
        let site = key_site("pw", &Vault::from_master_password("another"));
        store.upsert(site.clone()).unwrap();
        let mut form = LoginFormState::new_open();
        form.load_site(&site, &vault);
        let action = run_login_task(LoginTask::Connect, &mut form, &mut store, &mut vault, txt);
        assert!(form.vault_request.is_none());
        let LoginAction::Connect(cfg) = action else {
            panic!("the key may do");
        };
        assert!(matches!(cfg.auth, AuthMethod::PrivateKey { .. }));
        assert_eq!(cfg.extra_password, None);
        assert!(form.locked_secrets.password.is_some(), "it is not lost");
    }

    #[test]
    fn shortcut_opens_the_site_it_was_made_for() {
        let vault = Vault::from_master_password("key");
        let (_dir, mut store) = temp_store();
        for (name, folder) in
            [("Web", "Prod"), ("Web", "Staging/EU"), ("The \"old\" one", "Prod"), ("web", "")]
        {
            let config = SessionConfig {
                name: name.into(),
                host: "web.local".into(),
                ..Default::default()
            };
            store.upsert(SiteEntry::from_config(&config, folder, &vault).unwrap()).unwrap();
        }
        let expected = [
            ("Web (Prod)", r#"--site "Prod/Web""#),
            ("Web (Staging/EU)", r#"--site "Staging/EU/Web""#),
            (r#"The "old" one"#, r#"--site "Prod/The \"old\" one""#),
            ("web", r#"--site "web""#),
        ];
        for (site, (name, args)) in store.list().iter().zip(expected) {
            let shortcut = site_shortcut(site, store.list());
            assert_eq!((shortcut.0.as_str(), shortcut.1.as_str()), (name, args));
            assert_eq!(shortcut.2, format!("RustSCP - {}", site.full_name()));
            assert_eq!(store.find_by_name(&site.full_name()).unwrap().id, site.id);
        }
        let names: BTreeSet<_> = store
            .list()
            .iter()
            .map(|site| site_shortcut(site, store.list()).0)
            .map(|name| rscp_win_shell::sanitize_shortcut_name(&name).to_lowercase())
            .collect();
        assert_eq!(names.len(), 4, "each has a file of its own");
    }

    /// Saved sites `One` and `Two`, and a form where the host of the first one was changed.
    fn edited_form(vault: &Vault) -> (tempfile::TempDir, SiteStore, LoginFormState) {
        let (dir, mut store) = temp_store();
        for name in ["One", "Two"] {
            let config = SessionConfig {
                name: name.into(),
                host: format!("{name}.local"),
                username: "me".into(),
                auth: AuthMethod::Password("pw".into()),
                ..Default::default()
            };
            store.upsert(SiteEntry::from_config(&config, "", vault).unwrap()).unwrap();
        }
        store.save().unwrap();
        let mut form = LoginFormState::new_open();
        form.load_site(&store.list()[0].clone(), vault);
        form.editing_saved_site = true;
        assert!(!form.has_unsaved_edit());
        form.host = "typed".into();
        (dir, store, form)
    }

    #[test]
    fn nothing_takes_the_place_of_changes_without_a_decision() {
        let txt = UiText::for_lang(EN);
        let mut vault = Vault::from_master_password("key");
        type Step = fn(Uuid) -> SiteStep;
        // What the form shows afterwards, unless there is another decision.
        let steps: [(Step, &str); 9] = [
            (SiteStep::Show, "Two.local"),
            (SiteStep::Login, "Two.local"),
            (SiteStep::Edit, "Two.local"),
            (SiteStep::Duplicate, "Two.local"),
            (SiteStep::CloneNew, "Two.local"),
            (|_| SiteStep::NewSite { folder: "Prod".into() }, ""),
            (
                |_| {
                    let config = parse_session_url("sftp://me@pasted/").unwrap();
                    SiteStep::Fill(Box::new(config), None)
                },
                "pasted",
            ),
            (|_| SiteStep::Close, "One.local"),
            // Changes that were made to the same site.
            (SiteStep::Duplicate, "typed"),
        ];
        for (index, (step, host)) in steps.into_iter().enumerate() {
            for save in [true, false] {
                let (_dir, mut store, mut form) = edited_form(&vault);
                let (one, two) = (store.list()[0].id, store.list()[1].id);
                let stored_host =
                    |store: &SiteStore| find_site(store, one).map(|site| site.host.clone());
                let step = step(if host == "typed" { one } else { two });
                let next = go_to(step, &mut form, &mut store, &mut vault, txt);
                assert!(next.is_none() && form.leaving.is_some(), "{index}");
                assert!(form.host == "typed" && form.editing_saved_site && form.open, "{index}");
                assert_eq!(store.list().len(), 2, "{index}");

                let next = leave_site(save, &mut form, &mut store, &mut vault, txt);
                let connects = index == 1;
                assert_eq!(next, connects.then_some(LoginTask::Connect), "{index}");
                assert!(form.leaving.is_none() && !form.status_is_error, "{index}");
                let expected = if save { "typed" } else { "One.local" };
                assert_eq!(stored_host(&store).as_deref(), Some(expected), "{index}");
                let is_closed = index == 7;
                assert_eq!(form.open, !is_closed, "{index}");
                let host = if is_closed || host == "typed" { expected } else { host };
                assert_eq!(form.host, host, "{index}");
                assert_eq!(form.editing_saved_site, index == 2, "{index}");
                // Pasted settings are not stored anywhere yet.
                assert_eq!(form.has_unsaved_edit(), index == 6, "{index}");
            }
        }

        // The site is already there.
        let (_dir, mut store, mut form) = edited_form(&vault);
        let one = store.list()[0].id;
        for step in [SiteStep::Show(one), SiteStep::Edit(one)] {
            assert!(go_to(step, &mut form, &mut store, &mut vault, txt).is_none());
            assert!(form.leaving.is_none() && form.editing_saved_site && form.host == "typed");
        }
    }

    #[test]
    fn new_site_that_is_typed_counts_as_a_change() {
        let txt = UiText::for_lang(EN);
        let mut vault = Vault::from_master_password("key");
        let (_dir, mut store, _) = edited_form(&vault);
        let (one, two) = (store.list()[0].id, store.list()[1].id);
        store.set_default_site_template(Some(SessionConfig {
            keepalive_secs: 77,
            ..Default::default()
        }));

        // The defaults, the folder and a copy come from the program.
        let mut form = LoginFormState::new_open();
        assert!(!form.has_unsaved_edit());
        let new_site = SiteStep::NewSite { folder: "Prod".into() };
        for step in [new_site, SiteStep::CloneNew(one), SiteStep::Show(two)] {
            assert!(go_to(step, &mut form, &mut store, &mut vault, txt).is_none());
            assert!(form.leaving.is_none() && !form.has_unsaved_edit());
        }
        assert_eq!(form.selected_site_id, Some(two));

        form.reset_new_site_with_store(&store);
        form.host = "typed".into();
        go_to(SiteStep::Show(two), &mut form, &mut store, &mut vault, txt);
        assert!(form.leaving.take().is_some() && form.host == "typed");
        // The form keeps it until the dialog is opened again.
        let folder = LoginTask::FolderConnect("Prod".into());
        let next = go_to(SiteStep::Task(folder.clone()), &mut form, &mut store, &mut vault, txt);
        assert!(next == Some(folder) && form.leaving.is_none() && form.host == "typed");
        go_to(SiteStep::Close, &mut form, &mut store, &mut vault, txt);
        assert!(form.leaving.is_none() && !form.open && form.host == "typed");
        // Once it was used for a login, the tab has it.
        let action = run_login_task(LoginTask::Connect, &mut form, &mut store, &mut vault, txt);
        assert!(matches!(action, LoginAction::Connect(_)) && !form.has_unsaved_edit());
        form.password = "another one".into();
        assert!(form.has_unsaved_edit());

        // A copy of what is being edited has the changes.
        let (_dir, mut store, mut form) = edited_form(&vault);
        form.clone_to_new_site();
        assert_eq!((form.name.as_str(), form.host.as_str()), ("One (Copy)", "typed"));
        go_to(SiteStep::Show(two), &mut form, &mut store, &mut vault, txt);
        assert!(form.leaving.is_some());

        // Renamed and moved in the list while it is edited: that is not typed in the form.
        let (_dir, _, mut form) = edited_form(&vault);
        form.host = "One.local".into();
        form.fill_in(|form| form.name = "Renamed".into());
        assert!(!form.has_unsaved_edit());
    }

    #[test]
    fn changes_stay_when_they_cannot_be_saved() {
        let txt = UiText::for_lang(EN);
        let mut vault = Vault::from_master_password("key");
        let (_dir, mut store, mut form) = edited_form(&vault);
        let (one, two) = (store.list()[0].id, store.list()[1].id);
        // Another site has this name.
        form.name = "Two".into();
        go_to(SiteStep::Show(two), &mut form, &mut store, &mut vault, txt);
        assert!(leave_site(true, &mut form, &mut store, &mut vault, txt).is_none());
        assert!(form.status_is_error && form.leaving.is_none());
        assert!(form.editing_saved_site && form.selected_site_id == Some(one));
        assert_eq!((form.name.as_str(), form.host.as_str()), ("Two", "typed"));

        // The site that was wanted is deleted meanwhile, as in another window.
        form.name = "One".into();
        go_to(SiteStep::Show(two), &mut form, &mut store, &mut vault, txt);
        store.remove_by_id(two);
        assert!(leave_site(true, &mut form, &mut store, &mut vault, txt).is_none());
        assert_eq!(form.status_msg.as_deref(), Some(txt.err_site_gone));
        assert_eq!(find_site(&store, one).unwrap().host, "typed");
        assert_eq!(form.selected_site_id, Some(one));
    }

    fn file_with_mode(name: &str, mode: Option<u32>) -> RemoteEntry {
        RemoteEntry {
            name: name.into(),
            full_path: format!("/{name}"),
            kind: rscp_core::EntryKind::File,
            size: 1,
            modified: None,
            permissions: mode.map(FilePermissions::new),
            owner: None,
            group: None,
            symlink_target: None,
            time_precision: Default::default(),
        }
    }

    #[test]
    fn properties_of_several_files_show_only_what_is_common() {
        let mut state = PropertiesDialogState::default();
        let (private, public) =
            (file_with_mode("a", Some(0o600)), file_with_mode("b", Some(0o644)));
        state.open_for_entries(true, &[&private, &public]);
        let common = ModeChange {
            set: 0o600,
            clear: 0o7133,
        };
        assert_eq!(state.change, common);
        assert_eq!(state.modes, [Some(0o600), Some(0o644)]);
        assert_eq!(mode_change_text(state.change), "rw-?--?--");
        assert!(state.octal_input.is_empty() && !state.add_x_to_dirs && state.can_change_mode());

        // Nothing is made up for a file whose permissions are not known.
        state.open_for_entries(true, &[&public, &file_with_mode("c", None)]);
        assert_eq!(state.change, ModeChange::default());
        assert!(mode_change_text(state.change) == "?????????" && !state.can_change_mode());

        state.open_for_entries(true, &[&public]);
        assert_eq!((state.change, state.octal_input.as_str()), (ModeChange::exact(0o644), "0644"));
        assert_eq!(mode_change_text(state.change), "rw-r--r--");
    }

    #[test]
    fn permission_can_be_left_open_where_items_can_differ() {
        let mut state = PropertiesDialogState::default();
        let (private, public) =
            (file_with_mode("a", Some(0o600)), file_with_mode("b", Some(0o644)));
        let group_reads = |state: &PropertiesDialogState| {
            (state.change.set & 0o040 != 0, state.change.clear & 0o040 != 0)
        };
        state.open_for_entries(true, &[&private, &public]);
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.push(group_reads(&state));
            state.cycle_bit(0o040);
        }
        assert_eq!(seen, [(false, false), (true, false), (false, true), (false, false)]);

        state.open_for_entries(true, &[&public]);
        state.cycle_bit(0o040);
        assert_eq!((group_reads(&state), state.octal_input.as_str()), ((false, true), "0604"));
        state.cycle_bit(0o040);
        assert_eq!((group_reads(&state), state.octal_input.as_str()), ((true, false), "0644"));

        // With the content of a directory there are other items.
        state.recursive = true;
        state.recursive_changed();
        state.cycle_bit(0o040);
        state.cycle_bit(0o040);
        assert!(group_reads(&state) == (false, false) && state.octal_input.is_empty());
        state.recursive = false;
        state.recursive_changed();
        assert_eq!((group_reads(&state), state.octal_input.as_str()), ((true, false), "0644"));

        for (typed, expected) in [
            ("08", None),
            ("99999", None),
            ("640", Some(ModeChange::exact(0o640))),
            ("", Some(state.initial)),
        ] {
            state.octal_input = typed.into();
            state.octal_typed();
            assert_eq!(state.can_change_mode().then_some(state.change), expected, "{typed}");
        }
    }

    const EN: Lang = Lang::En;

    fn server(host: &str) -> ServerIdentity {
        let config = SessionConfig {
            host: host.into(),
            ..Default::default()
        };
        ServerIdentity::new(&config, None)
    }

    fn scope(tab_id: Uuid, local: &str, remote: &str) -> SyncScope {
        SyncScope {
            tab_id,
            local_root: local.into(),
            remote_root: remote.into(),
            options: SyncOptions::default(),
        }
    }

    fn left(
        state: &mut SyncDialogState,
        id: Uuid,
        undone: Vec<SyncChecklistItem>,
        status: &str,
    ) {
        let undone = undone.into_iter().map(|item| UndoneSyncItem {
            path: item.relative_path.clone(),
            item,
            reason: rscp_core::UndoneReason::NotReached,
            half_written: false,
        });
        let undone: Vec<_> = undone.collect();
        state.execution_ended(id, server("s"), &undone, TransferRest::default(), status.into());
    }

    fn found(checklist: Vec<SyncChecklistItem>) -> SyncComparison {
        SyncComparison {
            checklist,
            incomplete: Vec::new(),
        }
    }

    fn compare(state: &mut SyncDialogState, scope: SyncScope) -> Uuid {
        let UiCommand::SyncPreview { id, .. } = state.begin_comparison(scope, UiText::for_lang(EN))
        else {
            panic!("comparison expected");
        };
        id
    }

    fn execute(state: &mut SyncDialogState) -> Option<(Uuid, SyncScope, ServerIdentity)> {
        match state.begin_execution(true, UiText::for_lang(EN))? {
            UiCommand::SyncExecute { id, run, .. } => {
                assert!(run.use_trash);
                Some((id, run.scope, run.server))
            }
            _ => panic!("execution expected"),
        }
    }

    #[test]
    fn checklist_is_executed_only_where_it_was_made() {
        let txt = UiText::for_lang(EN);
        let tab = Uuid::new_v4();
        let mut state = SyncDialogState::default();
        assert!(execute(&mut state).is_none());

        // An answer to an older request says nothing about the last one.
        let old = compare(&mut state, scope(tab, "a", "/a"));
        let new = compare(&mut state, scope(tab, "b", "/b"));
        state.comparison_finished(old, server("s"), found(Vec::new()), txt);
        assert!(state.checklist.is_none() && execute(&mut state).is_none());
        state.comparison_finished(new, server("s"), found(Vec::new()), txt);

        // Opened again in the same place.
        state.show_for(tab, Path::new("b"), "/b/");
        let (id, used, on) = execute(&mut state).unwrap();
        assert_eq!((used.local_root, used.remote_root), (PathBuf::from("b"), "/b".to_string()));
        assert_eq!(on, server("s"));
        assert!(execute(&mut state).is_none(), "not twice at once");
        assert!(state.work_failed(id, "failed".into()));
        assert!(execute(&mut state).is_some(), "can be tried again");

        for (tab_id, local, remote) in [
            (tab, "b", "/other"),
            (tab, "other", "/b"),
            (Uuid::new_v4(), "b", "/b"),
        ] {
            state.clear();
            let id = compare(&mut state, scope(tab, "b", "/b"));
            state.comparison_finished(id, server("s"), found(Vec::new()), txt);
            let late = compare(&mut state, scope(tab, "b", "/b"));
            assert!(state.checklist.is_none(), "a new comparison replaces the old list");
            state.show_for(tab_id, Path::new(local), remote);
            state.comparison_finished(late, server("s"), found(Vec::new()), txt);
            assert!(state.checklist.is_none() && execute(&mut state).is_none());
        }
    }

    #[test]
    fn checklist_keeps_only_what_was_not_done() {
        let txt = UiText::for_lang(EN);
        let tab = Uuid::new_v4();
        let mut state = SyncDialogState::default();
        let item = |name: &str| SyncChecklistItem {
            relative_path: name.into(),
            is_dir: false,
            kind: SyncActionKind::UploadNew,
            local_size: None,
            remote_size: None,
            local_mtime: None,
            remote_mtime: None,
            selected: true,
        };
        let names = |state: &SyncDialogState| -> Vec<String> {
            let list = state.checklist.iter().flat_map(|list| &list.items);
            list.map(|item| item.relative_path.clone()).collect()
        };
        let id = compare(&mut state, scope(tab, "a", "/a"));
        let mut items = vec![item("done"), item("locked"), item("not wanted")];
        items[2].selected = false;
        state.comparison_finished(id, server("s"), found(items), txt);
        let (id, scope, on) = execute(&mut state).unwrap();
        assert!(state.is_executing(tab));
        let lost = SyncProgress {
            reconnecting: Some("gone".into()),
            ..Default::default()
        };
        state.progress_changed(id, lost, txt);
        assert!(state.status.as_ref().unwrap().contains("gone"));
        left(&mut state, id, vec![item("locked")], "1 left");
        assert!(!state.is_executing(tab));
        assert_eq!(names(&state), ["locked"]);

        // From the message about it. The list shows that it is running.
        let run = SyncRun {
            scope,
            server: on,
            use_trash: true,
        };
        let rest = TransferRest::default();
        let UiCommand::SyncExecute { id, items, .. } =
            state.retry(run.clone(), vec![item("locked")], rest.clone(), txt)
        else {
            panic!("execution expected");
        };
        assert_eq!(items.len(), 1);
        assert!(execute(&mut state).is_none(), "not twice at once");
        left(&mut state, id, Vec::new(), "done");
        assert!(state.checklist.is_none() && !state.is_executing(tab));

        // The dialog may have been used for other directories meanwhile.
        state.retry(run, vec![item("locked")], rest, txt);
        assert!(state.is_executing(tab) && state.checklist.is_none());
        state.clear();
        assert!(state.is_executing(tab), "it runs although it is not shown");
    }

    #[test]
    fn files_that_were_left_out_are_known_until_the_next_comparison() {
        let txt = UiText::for_lang(EN);
        let tab = Uuid::new_v4();
        let mut state = SyncDialogState::default();
        let comparison = |checklist| SyncComparison {
            checklist,
            incomplete: vec![IncompleteFile {
                relative_path: "cut".into(),
                side: IncompleteSide::Remote,
            }],
        };
        let item = SyncChecklistItem {
            relative_path: "x".into(),
            is_dir: false,
            kind: SyncActionKind::DownloadNew,
            local_size: None,
            remote_size: None,
            local_mtime: None,
            remote_mtime: None,
            selected: true,
        };
        let left_out = |state: &SyncDialogState| {
            state.checklist.as_ref().map_or(0, |list| list.incomplete.len())
        };
        let id = compare(&mut state, scope(tab, "a", "/a"));
        state.comparison_finished(id, server("s"), comparison(vec![item.clone()]), txt);
        assert_eq!(left_out(&state), 1);
        let (id, ..) = execute(&mut state).unwrap();
        left(&mut state, id, vec![item], "1 left");
        assert_eq!(left_out(&state), 1);

        // They are still incomplete when everything else is done, whatever the panels show.
        let (id, ..) = execute(&mut state).unwrap();
        state.open_for(tab, Path::new("b"), "/b");
        left(&mut state, id, Vec::new(), "done");
        assert!(state.show_for(tab, Path::new("b"), "/b").is_none());
        assert_eq!(state.status.as_deref(), Some("done"));
        assert_eq!(left_out(&state), 1);
        let id = compare(&mut state, scope(tab, "a", "/a"));
        state.comparison_finished(id, server("s"), found(Vec::new()), txt);
        assert_eq!(left_out(&state), 0);
    }

    #[test]
    fn dialog_stays_with_an_execution_until_it_is_opened_again() {
        let txt = UiText::for_lang(EN);
        let (tab, other_tab) = (Uuid::new_v4(), Uuid::new_v4());
        let mut state = SyncDialogState::default();
        let item = SyncChecklistItem {
            relative_path: "x".into(),
            is_dir: false,
            kind: SyncActionKind::UploadNew,
            local_size: None,
            remote_size: None,
            local_mtime: None,
            remote_mtime: None,
            selected: true,
        };
        let elsewhere = |state: &mut SyncDialogState| {
            state.show_for(tab, Path::new("b"), "/b").map(|command| match command {
                UiCommand::SyncStop { id } => id,
                _ => panic!("nothing else is sent"),
            })
        };
        let place = |state: &SyncDialogState| state.place().map(|s| s.remote_root.clone());
        let in_a = || SyncScope {
            options: SyncOptions {
                mirror: true,
                ..Default::default()
            },
            ..scope(tab, "a", "/a")
        };
        let id = compare(&mut state, in_a());
        assert_eq!(elsewhere(&mut state), Some(id), "not needed any more");
        assert!(state.shown_work().is_none());

        let id = compare(&mut state, in_a());
        state.comparison_finished(id, server("s"), found(vec![item.clone()]), txt);
        let (id, ..) = execute(&mut state).unwrap();
        assert_eq!(elsewhere(&mut state), None);
        // It is found again after the dialog was used for something else.
        state.open_for(other_tab, Path::new("c"), "/c");
        assert!(state.shown_work().is_none() && place(&state).is_none());
        state.mirror = false;
        assert!(state.open_for(tab, Path::new("b"), "/b").is_none());
        assert_eq!(place(&state).as_deref(), Some("/a"));
        assert!(state.mirror, "the options are those of the execution");
        assert!(matches!(state.stop(txt), Some(UiCommand::SyncStop { id: of }) if of == id));
        assert!(state.stop(txt).is_none());

        // What is left can be executed, and compared again, where it belongs.
        left(&mut state, id, vec![item.clone()], "1 left");
        assert_eq!(elsewhere(&mut state), None);
        assert_eq!(state.checklist.as_ref().map(|list| list.items.len()), Some(1));
        let id = compare(&mut state, in_a());
        assert_eq!(elsewhere(&mut state), None);
        state.comparison_finished(id, server("s"), found(vec![item]), txt);
        assert_eq!(elsewhere(&mut state), None);
        assert_eq!(place(&state).as_deref(), Some("/a"));
        assert!(state.open_for(tab, Path::new("b"), "/b").is_none());
        assert!(state.checklist.is_none());
    }

    #[test]
    fn checklist_does_not_survive_a_login_elsewhere() {
        let txt = UiText::for_lang(EN);
        let tab = Uuid::new_v4();
        let mut state = SyncDialogState::default();
        let id = compare(&mut state, scope(tab, "a", "/a"));
        state.comparison_finished(id, server("s"), found(Vec::new()), txt);
        state.session_opened(&server("s"));
        assert!(state.checklist.is_some());
        state.session_opened(&server("other"));
        assert!(state.checklist.is_none());

        // It is not known on which of the two servers this comparison runs.
        let id = compare(&mut state, scope(tab, "a", "/a"));
        state.session_opened(&server("other"));
        state.comparison_finished(id, server("s"), found(Vec::new()), txt);
        assert!(state.checklist.is_none());
    }

    #[test]
    fn changed_options_make_a_checklist_outdated() {
        let transfer = TransferOptions::default();
        let mut state = SyncDialogState::default();
        let made_with = state.options(&transfer);
        assert!(same_sync_options(&made_with, &state.options(&transfer)));
        state.mirror = true;
        assert!(!same_sync_options(&made_with, &state.options(&transfer)));
        state.mirror = false;
        state.mask = "*.txt".into();
        assert!(!same_sync_options(&made_with, &state.options(&transfer)));
        state.mask.clear();
        let text_mode = TransferOptions {
            mode: TransferMode::Ascii,
            ..Default::default()
        };
        assert!(!same_sync_options(&made_with, &state.options(&text_mode)));
        assert!(same_sync_options(&made_with, &state.options(&transfer)));
    }

    #[test]
    fn summary_names_every_setting_that_differs_from_the_default() {
        type Change = fn(&mut TransferOptions);
        let changes: [(Change, &str); 15] = [
            (|o| o.mode = TransferMode::Ascii, "Text (ASCII)"),
            (|o| o.resume = ResumeSupport::Off, "Off"),
            (|o| o.resume = ResumeSupport::Smart(512 * 1024), "512 KB"),
            (|o| o.overwrite = OverwritePolicy::Skip, "Skip"),
            (|o| o.speed_limit_bps = Some(50 * 1024), "Speed limit (KB/s): 50"),
            (|o| o.preserve_timestamp = false, "Timestamp not preserved"),
            (|o| o.preserve_permissions = true, "Preserve permissions"),
            (|o| o.mask = FileMask::parse("*.txt | tmp/"), "\"*.txt | tmp/\""),
            (|o| o.filename_case = FilenameCaseMode::Lower, "Lower case"),
            (|o| o.exclude_hidden = true, "Exclude hidden files"),
            (|o| o.exclude_empty_dirs = true, "Exclude empty directories"),
            (|o| o.upload_chmod = Some(0o640), "0640"),
            (|o| o.remove_bom = true, "Remove UTF-8 BOM"),
            (
                |o| {
                    o.mode = TransferMode::Automatic;
                    o.text_mask = FileMask::parse("*.log");
                },
                "\"*.log\"",
            ),
            (|o| o.mask = FileMask::parse(&"x".repeat(500)), "x\u{2026}\""),
        ];
        let default = transfer_summary_text(&TransferOptions::default(), UiText::for_lang(EN));
        assert_eq!(default, "Binary | Automatic (>= 100 KB) | Preserve timestamp");
        for (change, expected) in changes {
            let mut options = TransferOptions::default();
            change(&mut options);
            let summary = transfer_summary_text(&options, UiText::for_lang(EN));
            assert!(summary.contains(expected) && !default.contains(expected), "{summary}");
        }
        // The number is put into the translated text.
        let options = TransferOptions {
            resume: ResumeSupport::Smart(512 * 1024),
            ..Default::default()
        };
        let summary = transfer_summary_text(&options, UiText::for_lang(Lang::Vi));
        assert!(summary.contains("512 KB") && !summary.contains("100 KB"), "{summary}");
    }

    #[test]
    fn transfer_settings_show_what_is_in_effect() {
        let mut options = TransferOptions {
            resume: ResumeSupport::Smart(512 * 1024),
            speed_limit_bps: Some(50 * 1024),
            mask: FileMask::parse("*.txt"),
            text_mask: FileMask::parse("*.log"),
            upload_chmod: Some(0o640),
            ..Default::default()
        };
        let mut state = TransferOptionsDialogState::default();
        let shown = |state: &TransferOptionsDialogState| {
            [
                &state.resume_kb_input,
                &state.speed_kb_input,
                &state.mask_input,
                &state.text_mask_input,
                &state.upload_chmod_input,
            ]
            .map(String::clone)
        };
        state.open_for(&options, true);
        assert!(state.open && state.for_transfer);
        assert_eq!(shown(&state), ["512", "50", "*.txt", "*.log", "0640"]);

        // Nothing of another transfer stays in the fields.
        options = TransferOptions::default();
        state.open_for(&options, false);
        assert!(!state.for_transfer);
        assert_eq!(shown(&state), ["100", "0", "", &options.text_mask.raw, ""]);
    }
}
