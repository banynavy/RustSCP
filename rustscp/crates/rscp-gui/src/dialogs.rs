use crate::i18n::{Lang, UiText};
use crate::icons::{self, DialogBtnStyle, IconKind};
use crate::messages::{AppPreferences, HostKeyPrompt, UiCommand, ViewMode};
use crate::theme::UiTheme;
use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use egui::{Color32, RichText, ScrollArea, Sense, TextEdit};
use rscp_core::{
    expand_custom_command, format_size, parent_remote_path, AuthMethod, ChecksumAlg,
    CustomCommand, CustomCommandPrompt, DirSizeSummary, FileMask, FilePermissions,
    FilenameCaseMode, FindOptions, FsCapabilities, HostKeyDecision, OverwritePolicy, Protocol,
    ProxyConfig, RemoteEntry, ResumeSupport, SessionConfig, SshTunnelConfig, SyncActionKind,
    SyncChecklistItem, SyncCriterion, SyncDirection, SyncOptions, TransferMode, TransferOptions,
};
use rscp_script::{
    generate_code_snippet, generate_session_url, generate_session_url_with_options,
    parse_session_url, CodeGenFormat, UrlGenOptions,
};
use rscp_storage::{
    import_filezilla_xml, import_putty_reg, import_putty_windows_registry, import_ssh_config,
    import_winscp_ini, CustomCommandStore, EncryptedBlob, FullConfigBackup, LocationProfile,
    LockedSecrets, SiteEntry, SiteStore, StorageError, Vault, WorkspaceEntry,
};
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

fn side_window_pos(ctx: &egui::Context, width: f32, height: f32, dx: f32) -> egui::Pos2 {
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

fn dialog_header(ui: &mut egui::Ui, icon: IconKind, title: &str, subtitle: Option<&str>) {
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

fn white_box<R>(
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

fn dialog_footer(ui: &mut egui::Ui, add_buttons: impl FnOnce(&mut egui::Ui)) {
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

fn transfer_summary_text(opts: &TransferOptions, txt: &UiText) -> String {
    let mode = match opts.mode {
        TransferMode::Binary => txt.mode_binary,
        TransferMode::Ascii => txt.mode_ascii,
        TransferMode::Automatic => txt.mode_automatic,
    };
    let resume = match opts.resume {
        ResumeSupport::On => txt.xfer_resume_on,
        ResumeSupport::Smart(_) => txt.xfer_resume_smart,
        ResumeSupport::Off => txt.xfer_resume_off,
    };
    let mut parts = vec![mode, resume];
    if opts.preserve_timestamp {
        parts.push(txt.xfer_preserve_ts);
    }
    if opts.overwrite != OverwritePolicy::Overwrite {
        let ow = match opts.overwrite {
            OverwritePolicy::Overwrite => txt.xfer_ow_overwrite,
            OverwritePolicy::Skip => txt.xfer_ow_skip,
            OverwritePolicy::Resume => txt.xfer_ow_resume,
            OverwritePolicy::NewerOnly => txt.xfer_ow_newer,
            OverwritePolicy::Rename => txt.xfer_ow_rename,
            OverwritePolicy::Ask => txt.xfer_ow_ask,
        };
        parts.push(ow);
    }
    parts.join(" | ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AdvancedCategory {
    #[default]
    Environment,
    Directories,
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
            master_password_input: String::new(),
            status_msg: None,
            status_is_error: false,
            site_search: String::new(),
            focus_site_search: false,
            extra_folders: Vec::new(),
            tree_prompt: LoginTreePrompt::None,
            tree_prompt_input: String::new(),
            prompt_needs_focus: false,
        }
    }
}

impl LoginFormState {
    fn set_status_ok(&mut self, msg: impl Into<String>) {
        self.status_msg = Some(msg.into());
        self.status_is_error = false;
    }

    fn set_status_err(&mut self, msg: impl Into<String>) {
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
        Self {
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
        }
    }

    pub fn reset_new_site(&mut self) {
        self.selected_site_id = None;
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
        self.close_tree_prompt();
    }

    fn reset_new_site_with_store(&mut self, site_store: &SiteStore) {
        self.reset_new_site();
        if let Some(tpl) = site_store.default_site_template() {
            self.load_from_session_config(tpl);
            self.name.clear();
        }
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

    fn apply_auth_method(&mut self, auth: &AuthMethod) {
        self.anonymous = false;
        self.use_private_key = false;
        self.use_agent = false;
        self.password.clear();
        self.private_key_path.clear();
        self.passphrase.clear();
        self.s3_session_token.clear();
        match auth {
            AuthMethod::Anonymous => {
                self.anonymous = true;
            }
            AuthMethod::Password(pw) => {
                self.password = pw.clone();
            }
            AuthMethod::PrivateKey { path, passphrase } => {
                self.use_private_key = true;
                self.private_key_path = path.to_string_lossy().into_owned();
                self.passphrase = passphrase.clone().unwrap_or_default();
            }
            AuthMethod::Agent => {
                self.use_agent = true;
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
        self.apply_auth_method(&cfg.auth);
        self.locked_secrets = LockedSecrets::default();
    }

    pub fn load_site(&mut self, entry: &SiteEntry, vault: &Vault) {
        self.selected_site_id = Some(entry.id);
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
        self.apply_auth_method(&cfg.auth);
        self.locked_secrets = locked;
    }

    /// Fill in the locked secrets that `vault` can decrypt by now. Values typed meanwhile win.
    fn open_locked_secrets(&mut self, vault: &Vault) {
        let open = |blob: &mut Option<EncryptedBlob>, field: &mut String| {
            if let Some(plain) = blob.as_ref().and_then(|b| vault.decrypt(b).ok()) {
                if field.is_empty() {
                    *field = plain;
                }
                *blob = None;
            }
        };
        let locked = &mut self.locked_secrets;
        open(&mut locked.password, &mut self.password);
        open(&mut locked.passphrase, &mut self.passphrase);
        open(&mut locked.s3_session_token, &mut self.s3_session_token);
        open(&mut locked.proxy_password, &mut self.proxy_pass);
        open(&mut locked.tunnel_secret, &mut self.tunnel_password);
    }

    /// Tell the user that stored secrets need the vault to be unlocked; `sites` names the sites
    /// left out, if there were several.
    fn set_status_locked(&mut self, vault: &Vault, txt: &UiText, sites: &[String]) {
        let mut msg = if vault.is_unlocked() {
            format!("{} ({})", txt.vault_locked_hint, StorageError::DecryptionFailed)
        } else {
            txt.vault_locked_hint.to_string()
        };
        if !sites.is_empty() {
            let shown = sites.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
            let more = if sites.len() > 5 { ", ..." } else { "" };
            msg.push_str(&format!(" ({}: {shown}{more})", sites.len()));
        }
        self.set_status_err(msg);
    }

    /// Config to open a session with. While it needs a stored secret that cannot be decrypted, asks
    /// the user to unlock the vault and returns `None`, so that no empty password is sent.
    fn config_to_open(&mut self, vault: &Vault, txt: &UiText) -> Option<Box<SessionConfig>> {
        self.open_locked_secrets(vault);
        let cfg = self.build_config();
        if !self.locked_secrets.missing_in(&cfg).is_empty() {
            self.set_status_locked(vault, txt, &[]);
            return None;
        }
        Some(Box::new(cfg))
    }

    pub fn build_config(&self) -> SessionConfig {
        let port = self
            .port
            .trim()
            .parse::<u16>()
            .unwrap_or_else(|_| self.protocol.default_port());

        let auth = if self.protocol == Protocol::S3 {
            AuthMethod::AwsCredentials {
                access_key: self.username.trim().to_string(),
                secret_key: self.password.clone(),
                session_token: (!self.s3_session_token.trim().is_empty())
                    .then(|| self.s3_session_token.trim().to_string()),
            }
        } else if self.anonymous {
            AuthMethod::Anonymous
        } else if self.use_private_key && !self.private_key_path.trim().is_empty() {
            AuthMethod::PrivateKey {
                path: PathBuf::from(self.private_key_path.trim()),
                passphrase: (!self.passphrase.is_empty()).then(|| self.passphrase.clone()),
            }
        } else if self.use_agent {
            AuthMethod::Agent
        } else if self.username.trim().is_empty()
            && self.password.is_empty()
            && self.locked_secrets.password.is_none()
        {
            AuthMethod::Anonymous
        } else {
            AuthMethod::Password(self.password.clone())
        };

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

        let aws_profile = {
            let trimmed = self.aws_profile.trim();
            if !trimmed.is_empty() {
                Some(trimmed.to_string())
            } else if self.use_aws_env {
                Some("env".to_string())
            } else {
                None
            }
        };

        SessionConfig {
            name: self.name.trim().to_string(),
            protocol: self.protocol,
            host: self.host.trim().to_string(),
            port,
            username: if self.anonymous {
                String::new()
            } else {
                self.username.trim().to_string()
            },
            auth,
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
    ExportFullBackup,
    ImportFullBackup(FullConfigBackup),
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
    SiteDesktopShortcut(String),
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

fn save_form_site(
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &Vault,
    txt: &UiText,
) {
    let cfg = form.build_config();
    let folder = form.folder.trim().trim_matches('/').to_string();
    form.folder = folder.clone();
    match SiteEntry::from_config_keeping(&cfg, &folder, vault, &form.locked_secrets) {
        Ok(mut entry) => {
            if let Some(id) = form.selected_site_id {
                if let Some(prev) = site_store.list().iter().find(|s| s.id == id) {
                    entry.bookmarks = prev.bookmarks.clone();
                    entry.location_profiles = prev.location_profiles.clone();
                }
                entry.id = id;
            }
            let entry_id = entry.id;
            let entry_name = entry.name.clone();
            match site_store.upsert(entry) {
                Ok(()) => {
                    // A retyped secret has replaced its locked value for good.
                    form.locked_secrets = form.locked_secrets.missing_in(&cfg);
                    form.selected_site_id = Some(entry_id);
                    form.editing_saved_site = false;
                    form.name = entry_name;
                    match site_store.save() {
                        Ok(()) => form.set_status_ok(txt.login_msg_saved),
                        Err(e) => form.set_status_err(format!("{} {e}", txt.err_save_prefix)),
                    }
                }
                Err(e) => form.set_status_err(format!("{} {e}", txt.err_save_prefix)),
            }
        }
        Err(e) => form.set_status_err(format!("{} {e}", txt.err_save_prefix)),
    }
}

/// Configs of the sites that can be opened. Sites with a secret that cannot be decrypted are left
/// out and named in the status of the form.
fn site_configs_to_open(
    sites: &[SiteEntry],
    form: &mut LoginFormState,
    vault: &Vault,
    txt: &UiText,
) -> Vec<(Option<Uuid>, SessionConfig)> {
    let mut ready = Vec::new();
    let mut locked = Vec::new();
    for site in sites {
        match site.to_session_config(vault) {
            Ok(cfg) => ready.push((Some(site.id), cfg)),
            Err(_) => locked.push(site.name.clone()),
        }
    }
    if !locked.is_empty() {
        form.set_status_locked(vault, txt, &locked);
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

/// Placeholder that shows a secret is stored although the field is empty.
fn locked_secret_hint(secret: &Option<EncryptedBlob>) -> &'static str {
    if secret.is_some() {
        "••••••••"
    } else {
        ""
    }
}

fn create_site_desktop_shortcut(site_name: &str, form: &mut LoginFormState, txt: &UiText) {
    match std::env::current_exe() {
        Ok(exe) => {
            let args = format!(
                "--site {}",
                rscp_win_shell::quote_windows_cmdline_arg(site_name)
            );
            let desc = format!("RustSCP - {site_name}");
            match rscp_win_shell::create_desktop_shortcut(site_name, &exe, &args, &desc) {
                Ok(_) => form.set_status_ok(txt.site_msg_shortcut_created),
                Err(e) => form.set_status_err(format!("{} {e}", txt.err_shortcut_prefix)),
            }
        }
        Err(e) => form.set_status_err(format!("{} {e}", txt.err_shortcut_prefix)),
    }
}

fn trigger_paste_session_url(form: &mut LoginFormState, txt: &UiText) {
    let clip = rscp_win_shell::read_clipboard_text().unwrap_or_default();
    let parsed = (!clip.trim().is_empty())
        .then(|| parse_session_url(&clip).ok())
        .flatten();
    if let Some(cfg) = parsed {
        form.load_from_session_config(&cfg);
        form.set_status_ok(txt.site_msg_url_pasted);
        return;
    }
    form.open_tree_prompt(LoginTreePrompt::PasteSessionUrl, clip);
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
        act = Some(SiteTreeCtxAction::SiteDesktopShortcut(site.name.clone()));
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

fn import_sites_batch(
    sites: Vec<SiteEntry>,
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    txt: &UiText,
) {
    let n = sites.len();
    for s in sites {
        site_store.upsert_importing(s);
    }
    match site_store.save() {
        Ok(()) => form.set_status_ok(format!("{} ({n})", txt.msg_imported_sites)),
        Err(e) => form.set_status_err(format!("{} {e}", txt.err_save_prefix)),
    }
}

pub fn show_login_dialog(
    ctx: &egui::Context,
    form: &mut LoginFormState,
    site_store: &mut SiteStore,
    vault: &mut Vault,
    txt: &UiText,
) -> LoginAction {
    if !form.open {
        return LoginAction::None;
    }

    let mut action = LoginAction::None;
    let mut open = form.open;
    let mut close_requested = false;

    egui::Window::new(txt.login_title)
        .id(egui::Id::new("winscp_login_dialog_v2"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 810.0, 565.0))
        .default_size([810.0, 565.0])
        .min_size([760.0, 515.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            let is_top_window = ctx.top_layer_id() == Some(ui.layer_id());
            let can_connect_now = form.protocol == Protocol::Local
                || !form.host.trim().is_empty()
                || (form.protocol == Protocol::S3
                    && (!form.s3_bucket.trim().is_empty() || form.use_aws_env));
            let can_ssh_now = matches!(form.protocol, Protocol::Sftp | Protocol::Scp)
                && !form.host.trim().is_empty();
            let is_form_editable = form.selected_site_id.is_none() || form.editing_saved_site;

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
                        if let Some(cfg) = form.config_to_open(vault, txt) {
                            action = LoginAction::OpenSshTerminal(cfg);
                        }
                    }
                } else if ctx.input(|i| i.key_pressed(egui::Key::Enter)) {
                    if can_connect_now {
                        if let Some(cfg) = form.config_to_open(vault, txt) {
                            action = LoginAction::Connect(cfg);
                            close_requested = true;
                        }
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
                                    form.reset_new_site_with_store(site_store);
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
                            match site_store.save() {
                                Ok(()) => {
                                    if form.selected_site_id == Some(site_id) {
                                        form.folder = target_folder;
                                    }
                                    form.set_status_ok(txt.site_msg_moved);
                                }
                                Err(e) => {
                                    form.set_status_err(format!("{} {e}", txt.err_save_prefix))
                                }
                            }
                        }
                    }

                    // Execute deferred site tree interactions & context menu actions
                    if let Some(s) = double_clicked_site {
                        form.load_site(&s, vault);
                        if let Some(cfg) = form.config_to_open(vault, txt) {
                            action = LoginAction::Connect(cfg);
                            close_requested = true;
                        }
                    } else if let Some(s) = clicked_site {
                        form.load_site(&s, vault);
                    }

                    if let Some(ctx_act) = ctx_action {
                        match ctx_act {
                            SiteTreeCtxAction::SiteLogin(site) => {
                                form.load_site(&site, vault);
                                if let Some(cfg) = form.config_to_open(vault, txt) {
                                    action = LoginAction::Connect(cfg);
                                    close_requested = true;
                                }
                            }
                            SiteTreeCtxAction::SiteOpenSsh(site) => {
                                match site.to_session_config(vault) {
                                    Ok(cfg) => {
                                        action = LoginAction::OpenSshTerminal(Box::new(cfg));
                                    }
                                    Err(e) => form.set_status_err(format!("{e}")),
                                }
                            }
                            SiteTreeCtxAction::SiteEdit(site) => {
                                form.load_site(&site, vault);
                                form.editing_saved_site = true;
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
                                if let Some(copy) = site_store.duplicate_site(id) {
                                    match site_store.save() {
                                        Ok(()) => {
                                            form.load_site(&copy, vault);
                                            form.set_status_ok(txt.site_msg_duplicated);
                                        }
                                        Err(e) => form
                                            .set_status_err(format!("{} {e}", txt.err_save_prefix)),
                                    }
                                }
                            }
                            SiteTreeCtxAction::SiteCloneNew(site) => {
                                form.load_site(&site, vault);
                                form.selected_site_id = None;
                                if !form.name.is_empty() {
                                    form.name = format!("{} (Copy)", form.name);
                                }
                            }
                            SiteTreeCtxAction::SiteMoveFolder { id, folder } => {
                                form.open_tree_prompt(
                                    LoginTreePrompt::MoveSiteToFolder(id),
                                    folder,
                                );
                            }
                            SiteTreeCtxAction::SiteGenerateUrl(site) => {
                                match site.to_session_config(vault) {
                                    Ok(cfg) => {
                                        action = LoginAction::OpenGenerateUrl(Box::new(cfg));
                                    }
                                    Err(e) => form.set_status_err(format!("{e}")),
                                }
                            }
                            SiteTreeCtxAction::SiteCopyUrl(site) => {
                                match site.to_session_config(vault) {
                                    Ok(cfg) => {
                                        ctx.copy_text(generate_session_url(&cfg, false));
                                        form.set_status_ok(txt.site_msg_url_copied);
                                    }
                                    Err(e) => form.set_status_err(format!("{e}")),
                                }
                            }
                            SiteTreeCtxAction::SiteDesktopShortcut(name) => {
                                create_site_desktop_shortcut(&name, form, txt);
                            }
                            SiteTreeCtxAction::FolderLoginAll(folder) => {
                                let sites = site_store.sites_in_folder(&folder);
                                let batch = site_configs_to_open(&sites, form, vault, txt);
                                if !batch.is_empty() {
                                    // Stay open to show which sites were left out.
                                    close_requested = batch.len() == sites.len();
                                    action = LoginAction::ConnectMultiple(batch);
                                }
                            }
                            SiteTreeCtxAction::FolderOpenSshAll(folder) => {
                                let mut sites = site_store.sites_in_folder(&folder);
                                sites.retain(|s| {
                                    matches!(s.protocol, Protocol::Sftp | Protocol::Scp)
                                });
                                let ssh_cfgs: Vec<SessionConfig> =
                                    site_configs_to_open(&sites, form, vault, txt)
                                        .into_iter()
                                        .map(|(_, cfg)| cfg)
                                        .collect();
                                if !ssh_cfgs.is_empty() {
                                    action = LoginAction::OpenSshTerminalMultiple(ssh_cfgs);
                                }
                            }
                            SiteTreeCtxAction::FolderNewSite(folder) => {
                                form.reset_new_site_with_store(site_store);
                                form.folder = folder;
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
                                    if let Some(cfg) = form.config_to_open(vault, txt) {
                                        action = LoginAction::Connect(cfg);
                                        close_requested = true;
                                    }
                                }
                            }
                            SiteTreeCtxAction::NewSiteOpenSsh => {
                                if can_ssh_now {
                                    if let Some(cfg) = form.config_to_open(vault, txt) {
                                        action = LoginAction::OpenSshTerminal(cfg);
                                    }
                                }
                            }
                            SiteTreeCtxAction::NewSiteSave => {
                                save_form_site(form, site_store, vault, txt);
                            }
                            SiteTreeCtxAction::NewSiteReset => {
                                form.reset_new_site_with_store(site_store);
                            }
                            SiteTreeCtxAction::NewSitePasteUrl => {
                                trigger_paste_session_url(form, txt);
                            }
                            SiteTreeCtxAction::NewSiteGenerateUrl => {
                                if let Some(cfg) = form.config_to_open(vault, txt) {
                                    action = LoginAction::OpenGenerateUrl(cfg);
                                }
                            }
                            SiteTreeCtxAction::WorkspaceOpen(mut ws) => {
                                let locked = take_locked_workspace_tabs(&mut ws, site_store, vault);
                                if !locked.is_empty() {
                                    form.set_status_locked(vault, txt, &locked);
                                }
                                if locked.is_empty() || !ws.tabs.is_empty() {
                                    action = LoginAction::OpenWorkspace(ws);
                                    close_requested = locked.is_empty();
                                }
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
                            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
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
                                                match site_store.save() {
                                                    Ok(()) => {
                                                        if form.selected_site_id == Some(id) {
                                                            form.name = new_name;
                                                        }
                                                        form.set_status_ok(txt.login_msg_saved);
                                                    }
                                                    Err(e) => form.set_status_err(format!(
                                                        "{} {e}",
                                                        txt.err_save_prefix
                                                    )),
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
                                            if form.folder == old_folder {
                                                form.folder = new_clean.clone();
                                            } else if let Some(rest) =
                                                form.folder.strip_prefix(&old_prefix)
                                            {
                                                form.folder = format!("{new_clean}/{rest}");
                                            }
                                            match site_store.save() {
                                                Ok(()) => form
                                                    .set_status_ok(txt.site_msg_folder_renamed),
                                                Err(e) => form.set_status_err(format!(
                                                    "{} {e}",
                                                    txt.err_save_prefix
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
                                                match site_store.save() {
                                                    Ok(()) => {
                                                        if form.selected_site_id == Some(id) {
                                                            form.folder = dest;
                                                        }
                                                        form.set_status_ok(txt.site_msg_moved);
                                                    }
                                                    Err(e) => form.set_status_err(format!(
                                                        "{} {e}",
                                                        txt.err_save_prefix
                                                    )),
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
                                                form.folder = folder_clean;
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
                                        {
                                            if site_store.remove_by_id(id) {
                                                match site_store.save() {
                                                    Ok(()) => {
                                                        if form.selected_site_id == Some(id) {
                                                            form.reset_new_site_with_store(
                                                                site_store,
                                                            );
                                                        }
                                                        form.set_status_ok(txt.login_msg_deleted);
                                                    }
                                                    Err(e) => form.set_status_err(format!(
                                                        "{} {e}",
                                                        txt.err_save_prefix
                                                    )),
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
                                LoginTreePrompt::DeleteFolderConfirm { folder, count } => {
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
                                            form.folder.clear();
                                        }
                                        match site_store.save() {
                                            Ok(()) => {
                                                form.set_status_ok(txt.site_msg_folder_deleted)
                                            }
                                            Err(e) => form.set_status_err(format!(
                                                "{} {e}",
                                                txt.err_save_prefix
                                            )),
                                        }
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
                                            form.folder.clear();
                                        }
                                        match site_store.save() {
                                            Ok(()) => {
                                                form.set_status_ok(txt.site_msg_folder_deleted)
                                            }
                                            Err(e) => form.set_status_err(format!(
                                                "{} {e}",
                                                txt.err_save_prefix
                                            )),
                                        }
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
                                                Ok(cfg) => {
                                                    form.load_from_session_config(&cfg);
                                                    form.set_status_ok(txt.site_msg_url_pasted);
                                                    form.close_tree_prompt();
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
                                            form.name = form.tree_prompt_input.trim().to_string();
                                            form.selected_site_id = None;
                                            save_form_site(form, site_store, vault, txt);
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
                                                Ok(()) => match site_store.save() {
                                                    Ok(()) => {
                                                        form.set_status_ok(txt.login_msg_saved);
                                                    }
                                                    Err(e) => form.set_status_err(format!(
                                                        "{} {e}",
                                                        txt.err_save_prefix
                                                    )),
                                                },
                                                Err(e) => form.set_status_err(format!(
                                                    "{} {e}",
                                                    txt.err_save_prefix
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
                                        {
                                            if site_store.remove_workspace(id) {
                                                match site_store.save() {
                                                    Ok(()) => {
                                                        form.set_status_ok(txt.login_msg_deleted);
                                                    }
                                                    Err(e) => form.set_status_err(format!(
                                                        "{} {e}",
                                                        txt.err_save_prefix
                                                    )),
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
                                if let Some(copy) =
                                    selected_id.and_then(|id| site_store.duplicate_site(id))
                                {
                                    match site_store.save() {
                                        Ok(()) => {
                                            form.load_site(&copy, vault);
                                            form.set_status_ok(txt.site_msg_duplicated);
                                        }
                                        Err(e) => form
                                            .set_status_err(format!("{} {e}", txt.err_save_prefix)),
                                    }
                                }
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
                                form.selected_site_id = None;
                                if !form.name.is_empty() {
                                    form.name = format!("{} (Copy)", form.name);
                                }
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
                                if let Some(cfg) = form.config_to_open(vault, txt) {
                                    action = LoginAction::OpenGenerateUrl(cfg);
                                }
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
                                let site_name = form.name.clone();
                                create_site_desktop_shortcut(&site_name, form, txt);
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
                                ui.close();
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("WinSCP INI", &["ini"])
                                    .pick_file()
                                {
                                    match std::fs::read_to_string(&path) {
                                        Ok(text) => match import_winscp_ini(&text, vault) {
                                            Ok(sites) => {
                                                let n = sites.len();
                                                for s in sites {
                                                    site_store.upsert_importing(s);
                                                }
                                                match site_store.save() {
                                                    Ok(()) => form.set_status_ok(format!(
                                                        "{} ({n})",
                                                        txt.msg_imported_sites
                                                    )),
                                                    Err(e) => form.set_status_err(format!(
                                                        "{} {e}",
                                                        txt.err_save_prefix
                                                    )),
                                                }
                                            }
                                            Err(e) => form.set_status_err(format!(
                                                "{} {e}",
                                                txt.err_import_prefix
                                            )),
                                        },
                                        Err(e) => form.set_status_err(format!(
                                            "{} {e}",
                                            txt.err_import_prefix
                                        )),
                                    }
                                }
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
                                ui.close();
                                if let Some(path) = rfd::FileDialog::new().pick_file() {
                                    match std::fs::read_to_string(&path) {
                                        Ok(text) => match import_ssh_config(&text, vault) {
                                            Ok(sites) => {
                                                let n = sites.len();
                                                for s in sites {
                                                    site_store.upsert_importing(s);
                                                }
                                                match site_store.save() {
                                                    Ok(()) => form.set_status_ok(format!(
                                                        "{} ({n})",
                                                        txt.msg_imported_sites
                                                    )),
                                                    Err(e) => form.set_status_err(format!(
                                                        "{} {e}",
                                                        txt.err_save_prefix
                                                    )),
                                                }
                                            }
                                            Err(e) => form.set_status_err(format!(
                                                "{} {e}",
                                                txt.err_import_prefix
                                            )),
                                        },
                                        Err(e) => form.set_status_err(format!(
                                            "{} {e}",
                                            txt.err_import_prefix
                                        )),
                                    }
                                }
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
                                ui.close();
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("JSON", &["json"])
                                    .set_file_name("rustscp_sites.json")
                                    .save_file()
                                {
                                    match site_store.export_json() {
                                        Ok(json) => match std::fs::write(&path, json) {
                                            Ok(()) => {
                                                form.set_status_ok(format!(
                                                    "{} ({})",
                                                    txt.msg_exported_sites,
                                                    site_store.list().len()
                                                ));
                                            }
                                            Err(e) => form.set_status_err(format!(
                                                "{} {e}",
                                                txt.err_export_prefix
                                            )),
                                        },
                                        Err(e) => form.set_status_err(format!(
                                            "{} {e}",
                                            txt.err_export_prefix
                                        )),
                                    }
                                }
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
                                ui.close();
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("JSON", &["json"])
                                    .pick_file()
                                {
                                    match std::fs::read_to_string(&path) {
                                        Ok(text) => match site_store.import_json(&text) {
                                            Ok(n) => match site_store.save() {
                                                Ok(()) => form.set_status_ok(format!(
                                                    "{} ({n})",
                                                    txt.msg_imported_sites
                                                )),
                                                Err(e) => form.set_status_err(format!(
                                                    "{} {e}",
                                                    txt.err_save_prefix
                                                )),
                                            },
                                            Err(e) => form.set_status_err(format!(
                                                "{} {e}",
                                                txt.err_import_prefix
                                            )),
                                        },
                                        Err(e) => form.set_status_err(format!(
                                            "{} {e}",
                                            txt.err_import_prefix
                                        )),
                                    }
                                }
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
                                ui.close();
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("WinSCP INI", &["ini"])
                                    .pick_file()
                                {
                                    match std::fs::read_to_string(&path) {
                                        Ok(text) => match import_winscp_ini(&text, vault) {
                                            Ok(sites) => {
                                                import_sites_batch(sites, form, site_store, txt);
                                            }
                                            Err(e) => form.set_status_err(format!(
                                                "{} {e}",
                                                txt.err_import_prefix
                                            )),
                                        },
                                        Err(e) => form.set_status_err(format!(
                                            "{} {e}",
                                            txt.err_import_prefix
                                        )),
                                    }
                                }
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
                                ui.close();
                                if let Some(path) = rfd::FileDialog::new().pick_file() {
                                    match std::fs::read_to_string(&path) {
                                        Ok(text) => match import_ssh_config(&text, vault) {
                                            Ok(sites) => {
                                                import_sites_batch(sites, form, site_store, txt);
                                            }
                                            Err(e) => form.set_status_err(format!(
                                                "{} {e}",
                                                txt.err_import_prefix
                                            )),
                                        },
                                        Err(e) => form.set_status_err(format!(
                                            "{} {e}",
                                            txt.err_import_prefix
                                        )),
                                    }
                                }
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
                                ui.close();
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("FileZilla XML", &["xml"])
                                    .pick_file()
                                {
                                    match std::fs::read_to_string(&path) {
                                        Ok(text) => match import_filezilla_xml(&text, vault) {
                                            Ok(sites) => {
                                                import_sites_batch(sites, form, site_store, txt);
                                            }
                                            Err(e) => form.set_status_err(format!(
                                                "{} {e}",
                                                txt.err_import_prefix
                                            )),
                                        },
                                        Err(e) => form.set_status_err(format!(
                                            "{} {e}",
                                            txt.err_import_prefix
                                        )),
                                    }
                                }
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
                                ui.close();
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("Registry", &["reg"])
                                    .pick_file()
                                {
                                    match std::fs::read_to_string(&path) {
                                        Ok(text) => match import_putty_reg(&text, vault) {
                                            Ok(sites) => {
                                                import_sites_batch(sites, form, site_store, txt);
                                            }
                                            Err(e) => form.set_status_err(format!(
                                                "{} {e}",
                                                txt.err_import_prefix
                                            )),
                                        },
                                        Err(e) => form.set_status_err(format!(
                                            "{} {e}",
                                            txt.err_import_prefix
                                        )),
                                    }
                                }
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
                                ui.close();
                                match import_putty_windows_registry(vault) {
                                    Ok(sites) => {
                                        import_sites_batch(sites, form, site_store, txt);
                                    }
                                    Err(e) => form.set_status_err(format!(
                                        "{} {e}",
                                        txt.err_import_prefix
                                    )),
                                }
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
                                action = LoginAction::ExportFullBackup;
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
                                ui.close();
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("JSON", &["json"])
                                    .pick_file()
                                {
                                    match std::fs::read_to_string(&path) {
                                        Ok(text) => match SiteStore::parse_full_backup_json(&text) {
                                            Ok(backup) => {
                                                form.set_status_ok(format!(
                                                    "{} ({})",
                                                    txt.msg_imported_sites,
                                                    backup.sites.len()
                                                ));
                                                action = LoginAction::ImportFullBackup(backup);
                                            }
                                            Err(e) => form.set_status_err(format!(
                                                "{} {e}",
                                                txt.err_import_prefix
                                            )),
                                        },
                                        Err(e) => form.set_status_err(format!(
                                            "{} {e}",
                                            txt.err_import_prefix
                                        )),
                                    }
                                }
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

                    ui.add_space(5.0);
                    ui.horizontal(|ui| {
                        icons::draw_icon(ui, IconKind::Lock, 14.0);
                        ui.add(
                            TextEdit::singleline(&mut form.master_password_input)
                                .password(true)
                                .hint_text(txt.login_master_password)
                                .desired_width(135.0),
                        );
                        if icons::dialog_button(
                            ui,
                            Some(IconKind::Key),
                            txt.login_unlock_vault,
                            DialogBtnStyle::Standard,
                            true,
                        )
                        .clicked()
                            && !form.master_password_input.is_empty()
                        {
                            if site_store.has_master_password()
                                && !site_store.verify_master_password(&form.master_password_input)
                            {
                                form.set_status_err(txt.prefs_mp_mismatch);
                            } else {
                                vault.unlock(form.master_password_input.clone());
                                form.open_locked_secrets(vault);
                                form.set_status_ok(txt.login_msg_vault_updated);
                            }
                        }
                    });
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
                                                if ui
                                                    .selectable_value(
                                                        &mut form.protocol,
                                                        p,
                                                        p.display_name(),
                                                    )
                                                    .changed()
                                                {
                                                    form.port = p.default_port().to_string();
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
                                            !form.anonymous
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

                                    if matches!(
                                        form.protocol,
                                        Protocol::Ftp
                                            | Protocol::FtpsExplicit
                                            | Protocol::FtpsImplicit
                                            | Protocol::WebDav
                                            | Protocol::WebDavs
                                    ) {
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
                            if form.use_private_key && !form.private_key_path.is_empty() {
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
                && can_connect_now
            {
                if let Some(cfg) = form.config_to_open(vault, txt) {
                    action = LoginAction::Connect(cfg);
                    close_requested = true;
                }
            }

            let can_connect = can_connect_now;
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
                            DialogBtnStyle::Primary,
                            can_connect,
                        )
                        .clicked()
                        {
                            if let Some(cfg) = form.config_to_open(vault, txt) {
                                action = LoginAction::Connect(cfg);
                                close_requested = true;
                            }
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
                                if let Some(cfg) = form.config_to_open(vault, txt) {
                                    action = LoginAction::Connect(cfg);
                                    close_requested = true;
                                }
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
                                if let Some(cfg) = form.config_to_open(vault, txt) {
                                    action = LoginAction::OpenSshTerminal(cfg);
                                }
                                ui.close();
                            }
                        });
                    });

                    // Read-only lock: Edit vs Save split button + Cancel Edit
                    if form.selected_site_id.is_some() && !form.editing_saved_site {
                        if icons::dialog_button(
                            ui,
                            Some(IconKind::Edit),
                            txt.site_edit_btn,
                            DialogBtnStyle::Standard,
                            true,
                        )
                        .clicked()
                        {
                            form.editing_saved_site = true;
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
                            if let Some(id) = form.selected_site_id {
                                if let Some(orig) =
                                    site_store.list().iter().find(|s| s.id == id).cloned()
                                {
                                    form.load_site(&orig, vault);
                                } else {
                                    form.editing_saved_site = false;
                                }
                            }
                        }

                        // Save split button
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 1.0;
                            if icons::dialog_button(
                                ui,
                                Some(IconKind::Save),
                                txt.btn_save,
                                DialogBtnStyle::Standard,
                                true,
                            )
                            .clicked()
                            {
                                save_form_site(form, site_store, vault, txt);
                            }
                            ui.menu_button("▼", |ui| {
                                if icons::menu_item(ui, IconKind::Save, txt.btn_save, "", true)
                                    .clicked()
                                {
                                    save_form_site(form, site_store, vault, txt);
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
                                    site_store.set_default_site_template(Some(form.build_config()));
                                    match site_store.save() {
                                        Ok(()) => form.set_status_ok(txt.login_msg_saved),
                                        Err(e) => form.set_status_err(format!(
                                            "{} {e}",
                                            txt.err_save_prefix
                                        )),
                                    }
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
                                    match site_store.save() {
                                        Ok(()) => form.set_status_ok(txt.login_msg_saved),
                                        Err(e) => form.set_status_err(format!(
                                            "{} {e}",
                                            txt.err_save_prefix
                                        )),
                                    }
                                    ui.close();
                                }
                            });
                        });
                    }
                });
            });
        });

    form.open = open && !close_requested;
    action
}

pub fn show_advanced_site_dialog(ctx: &egui::Context, form: &mut LoginFormState, txt: &UiText) {
    if !form.advanced_open {
        return;
    }

    let mut open = form.advanced_open;
    let mut close_requested = false;
    let editable = form.selected_site_id.is_none() || form.editing_saved_site;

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
                // Left 12-category list (matching SiteAdvanced.dfm)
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

                                        ui.label(txt.adv_expected_hostkey);
                                        ui.add(
                                            TextEdit::singleline(&mut form.expected_hostkey)
                                                .desired_width(240.0),
                                        );
                                        ui.end_row();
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
                                        ui.add(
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
                if icons::dialog_button(ui, None, txt.btn_ok, DialogBtnStyle::Primary, true)
                    .clicked()
                {
                    close_requested = true;
                }
            });
        });

    form.advanced_open = open && !close_requested;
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyConfirmAction {
    None,
    Confirmed {
        target: String,
        background: bool,
        delete_source: bool,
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

            let mut enter = false;
            if !state.is_upload {
                ui.horizontal(|ui| {
                    let input_w = (ui.available_width() - 96.0).max(200.0);
                    let resp = ui.add(
                        TextEdit::singleline(&mut state.target).desired_width(input_w),
                    );
                    enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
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
                enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            }

            ui.add_space(6.0);
            let summary = transfer_summary_text(transfer_options, txt);
            white_box(ui, |ui| {
                ui.set_min_width(468.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&summary).small());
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
                    };
                    close_requested = true;
                }
            });
        });

    state.open = open && !close_requested;
    action
}

#[derive(Default)]
#[allow(dead_code)]
pub struct DeleteConfirmState {
    pub open: bool,
    pub is_remote: bool,
    pub item_names: Vec<String>,
}

pub fn show_delete_confirm_dialog(
    ctx: &egui::Context,
    state: &mut DeleteConfirmState,
    use_recycle_bin: bool,
    txt: &UiText,
) -> Option<bool> {
    if !state.open {
        return None;
    }

    let mut result: Option<bool> = None;
    let mut open = state.open;
    let mut close_requested = false;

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
            let subtitle = if state.is_remote {
                txt.delete_warn_remote
            } else if use_recycle_bin {
                txt.delete_warn_recycle
            } else {
                txt.delete_warn_local
            };
            dialog_header(ui, IconKind::Warning, &header_title, Some(subtitle));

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
                                        ui.label(
                                            RichText::new(name).monospace().color(text_color),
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
                    true,
                )
                .clicked()
                {
                    result = Some(true);
                    close_requested = true;
                }
            });
        });

    if !open && result.is_none() {
        result = Some(false);
    }
    state.open = open && !close_requested;
    result
}

#[derive(Debug, Clone)]
pub enum FindDialogAction {
    None,
    GoTo(String),
    Download(Vec<RemoteEntry>),
    Edit(RemoteEntry),
    Delete(Vec<RemoteEntry>),
}

pub struct FindDialogState {
    pub open: bool,
    pub owner_tab_id: Option<Uuid>,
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
            owner_tab_id: None,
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
    cmd_tx: &mpsc::UnboundedSender<UiCommand>,
    txt: &UiText,
) -> FindDialogAction {
    if !state.open {
        return FindDialogAction::None;
    }

    let mut action = FindDialogAction::None;
    let mut open = state.open;
    let mut close_requested = false;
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
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        trigger_search = true;
                    }
                    ui.end_row();

                    ui.label(txt.find_search_path);
                    ui.add(TextEdit::singleline(&mut state.search_path).desired_width(380.0));
                    ui.end_row();

                    ui.label(txt.find_text_inside);
                    ui.horizontal(|ui| {
                        let r = ui.add(
                            TextEdit::singleline(&mut state.text_query).desired_width(245.0),
                        );
                        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            trigger_search = true;
                        }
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
                state.searching = true;
                state.results.clear();
                state.selected_idx = None;
                state.selected_indices.clear();
                let _ = cmd_tx.send(UiCommand::FindFiles {
                    tab_id: target_tab,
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
                                &entry.full_path,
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
                                action = FindDialogAction::GoTo(if entry.is_dir() {
                                    entry.full_path.clone()
                                } else {
                                    parent_remote_path(&entry.full_path)
                                });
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
                                    ctx_action = Some(FindDialogAction::GoTo(if entry.is_dir() {
                                        entry.full_path.clone()
                                    } else {
                                        parent_remote_path(&entry.full_path)
                                    }));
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
                {
                    if let Some(entry) = first_selected {
                        action = FindDialogAction::GoTo(if entry.is_dir() {
                            entry.full_path
                        } else {
                            parent_remote_path(&entry.full_path)
                        });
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

    state.open = open && !close_requested;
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
    pub selected_idx: Option<usize>,
    pub selected_profile_idx: Option<usize>,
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
                    state.selected_idx = None;
                    state.selected_profile_idx = None;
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
                    if (open_clicked || enter) && has_path {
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
                            let _ = site_store.save();
                        } else if let Some(id) = site_id {
                            if site_store.add_bookmark(id, current_remote_dir.to_string()) {
                                let _ = site_store.save();
                            }
                        }
                    }
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Delete),
                        txt.bm_remove,
                        DialogBtnStyle::Danger,
                        state.selected_idx.is_some(),
                    )
                    .clicked()
                    {
                        if let Some(idx) = state.selected_idx {
                            if showing_shared {
                                if site_store.remove_shared_bookmark(idx) {
                                    let _ = site_store.save();
                                    state.selected_idx = None;
                                }
                            } else if let Some(id) = site_id {
                                let target = site_store
                                    .list()
                                    .iter()
                                    .find(|s| s.id == id)
                                    .and_then(|s| s.bookmarks.get(idx))
                                    .cloned();
                                if let Some(path) = target {
                                    if site_store.remove_bookmark(id, &path) {
                                        let _ = site_store.save();
                                        state.selected_idx = None;
                                    }
                                }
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
                                let selected = state.selected_idx == Some(idx);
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
                                    state.selected_idx = Some(idx);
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
                    let selected_prof = state
                        .selected_profile_idx
                        .and_then(|idx| profiles.get(idx))
                        .cloned();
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
                        state.selected_profile_idx.is_some(),
                    )
                    .clicked()
                    {
                        if let Some(idx) = state.selected_profile_idx {
                            if showing_shared {
                                if site_store.remove_shared_location_profile(idx) {
                                    let _ = site_store.save();
                                    state.selected_profile_idx = None;
                                }
                            } else if let Some(id) = site_id {
                                if site_store.remove_location_profile(id, idx) {
                                    let _ = site_store.save();
                                    state.selected_profile_idx = None;
                                }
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
                        let _ = site_store.save();
                        state.profile_name_input.clear();
                    } else if let Some(id) = site_id {
                        if site_store.add_location_profile(id, profile) {
                            let _ = site_store.save();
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
                                let selected = state.selected_profile_idx == Some(idx);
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
                                    state.selected_profile_idx = Some(idx);
                                }
                                if click_resp.double_clicked() {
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

    if let Some(dec) = choice {
        if let Some(p) = pending.take() {
            let _ = p.responder.send(dec);
        }
    }
}

pub struct SyncDialogState {
    pub open: bool,
    pub owner_tab_id: Option<Uuid>,
    pub preview_local_root: PathBuf,
    pub preview_remote_root: String,
    pub direction: SyncDirection,
    pub criterion: SyncCriterion,
    pub delete_extraneous: bool,
    pub mirror: bool,
    pub timestamps_only: bool,
    pub existing_only: bool,
    pub recursive: bool,
    pub time_offset_input: String,
    pub mask: String,
    pub checklist: Vec<SyncChecklistItem>,
    pub status: Option<String>,
}

impl Default for SyncDialogState {
    fn default() -> Self {
        Self {
            open: false,
            owner_tab_id: None,
            preview_local_root: PathBuf::new(),
            preview_remote_root: String::new(),
            direction: SyncDirection::Remote,
            criterion: SyncCriterion::Both,
            delete_extraneous: false,
            mirror: false,
            timestamps_only: false,
            existing_only: false,
            recursive: true,
            time_offset_input: "0".to_string(),
            mask: String::new(),
            checklist: Vec::new(),
            status: None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn show_sync_dialog(
    ctx: &egui::Context,
    state: &mut SyncDialogState,
    tab_id: Uuid,
    local_dir: &Path,
    remote_dir: &str,
    transfer_options: &TransferOptions,
    cmd_tx: &mpsc::UnboundedSender<UiCommand>,
    txt: &UiText,
) {
    if !state.open {
        return;
    }

    let mut open = state.open;
    let mut close_requested = false;

    egui::Window::new(txt.sync_title)
        .id(egui::Id::new("winscp_sync_dialog_v2"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 840.0, 560.0))
        .default_size([840.0, 560.0])
        .min_size([740.0, 490.0])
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

            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_min_width(ui.available_width().max(680.0));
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
            });

            let build_opts = || SyncOptions {
                direction: state.direction,
                criterion: state.criterion,
                delete_extraneous: state.delete_extraneous,
                mirror: state.mirror,
                mask: FileMask::parse(&state.mask),
                transfer_options: transfer_options.clone(),
                time_offset_secs: state.time_offset_input.trim().parse::<i64>().unwrap_or(0),
                recursive: state.recursive,
                existing_only: state.existing_only,
                sync_on_start: false,
                timestamps_only: state.timestamps_only,
            };

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Find),
                    txt.sync_preview,
                    DialogBtnStyle::Standard,
                    true,
                )
                .clicked()
                {
                    state.owner_tab_id = Some(tab_id);
                    state.preview_local_root = local_dir.to_path_buf();
                    state.preview_remote_root = remote_dir.to_string();
                    state.status = Some(txt.sync_scanning.to_string());
                    let _ = cmd_tx.send(UiCommand::SyncPreview {
                        tab_id,
                        local_root: state.preview_local_root.clone(),
                        remote_root: state.preview_remote_root.clone(),
                        options: build_opts(),
                    });
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Play),
                    txt.sync_execute,
                    DialogBtnStyle::Primary,
                    !state.checklist.is_empty(),
                )
                .clicked()
                {
                    let target_tab = state.owner_tab_id.unwrap_or(tab_id);
                    let exec_local = if state.preview_local_root.as_os_str().is_empty() {
                        local_dir.to_path_buf()
                    } else {
                        state.preview_local_root.clone()
                    };
                    let exec_remote = if state.preview_remote_root.is_empty() {
                        remote_dir.to_string()
                    } else {
                        state.preview_remote_root.clone()
                    };
                    state.status = Some(txt.sync_running.to_string());
                    let _ = cmd_tx.send(UiCommand::SyncExecute {
                        tab_id: target_tab,
                        local_root: exec_local,
                        remote_root: exec_remote,
                        items: state.checklist.clone(),
                        options: build_opts(),
                    });
                }
            });
            if let Some(st) = &state.status {
                ui.add_space(3.0);
                ui.add(
                    egui::Label::new(RichText::new(st).small().color(Color32::from_rgb(30, 128, 52)))
                        .wrap(),
                );
            }

            if !state.checklist.is_empty() {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if icons::icon_button(ui, IconKind::SelectAll, txt.act_select_all, "").clicked()
                    {
                        for item in &mut state.checklist {
                            item.selected = true;
                        }
                    }
                    if icons::icon_button(ui, IconKind::UnselectAll, txt.act_unselect_all, "")
                        .clicked()
                    {
                        for item in &mut state.checklist {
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

                                for item in state.checklist.iter_mut() {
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
                                    ui.checkbox(&mut item.selected, "");
                                    ui.horizontal(|ui| {
                                        icons::draw_icon(ui, icon, 14.0);
                                        ui.label(
                                            RichText::new(badge).small().monospace().color(color),
                                        );
                                    });
                                    ui.label(&item.relative_path);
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

    state.open = open && !close_requested;
}

#[allow(dead_code)]
fn find_next_match(haystack: &str, needle: &str, start_byte: usize) -> Option<(usize, usize)> {
    if needle.is_empty() || haystack.is_empty() {
        return None;
    }
    let mut from = start_byte.min(haystack.len());
    while from > 0 && !haystack.is_char_boundary(from) {
        from -= 1;
    }
    if let Some(rel) = haystack[from..].find(needle) {
        let pos = from + rel;
        return Some((pos, pos + needle.len()));
    }
    if from > 0 {
        if let Some(pos) = haystack.find(needle) {
            return Some((pos, pos + needle.len()));
        }
    }
    None
}

#[derive(Default)]
#[allow(dead_code)]
pub struct EditorDialogState {
    pub open: bool,
    pub owner_tab_id: Option<Uuid>,
    pub is_local: bool,
    pub local_path: Option<PathBuf>,
    pub remote_path: String,
    pub content: String,
    pub original_content: String,
    pub find_open: bool,
    pub find_query: String,
    pub replace_query: String,
    pub find_cursor: usize,
    pub confirm_discard: bool,
    pub use_crlf: bool,
}

#[allow(dead_code)]
pub fn show_editor_dialog(
    ctx: &egui::Context,
    state: &mut EditorDialogState,
    tab_id: Uuid,
    cmd_tx: &mpsc::UnboundedSender<UiCommand>,
    txt: &UiText,
) {
    if !state.open {
        return;
    }

    let mut open = state.open;
    let mut force_close = false;
    let target_tab = state.owner_tab_id.unwrap_or(tab_id);
    let display_path = if state.is_local {
        state
            .local_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| state.remote_path.clone())
    } else {
        state.remote_path.clone()
    };

    egui::Window::new(format!("{} — {display_path}", txt.editor_title))
        .id(egui::Id::new("winscp_editor_dialog_v2"))
        .open(&mut open)
        .default_pos(side_window_pos(ctx, 640.0, 480.0, 280.0))
        .default_size([640.0, 480.0])
        .min_size([520.0, 360.0])
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Edit, txt.editor_title, Some(&display_path));

            let editor_is_top = ctx.top_layer_id() == Some(ui.layer_id());
            let mut save_now =
                editor_is_top && ui.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::S));
            if editor_is_top && ui.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::F)) {
                state.find_open = !state.find_open;
            }

            ui.horizontal_wrapped(|ui| {
                let save_label = if state.is_local {
                    txt.btn_save
                } else {
                    txt.editor_save_remote
                };
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Save),
                    save_label,
                    DialogBtnStyle::Primary,
                    true,
                )
                .clicked()
                {
                    save_now = true;
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::ExternalOpen),
                    txt.editor_open_external,
                    DialogBtnStyle::Standard,
                    true,
                )
                .clicked()
                {
                    if state.is_local {
                        let path = state
                            .local_path
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(&state.remote_path));
                        let _ = rscp_win_shell::open_path_with_default_app(&path);
                    } else {
                        let _ = cmd_tx.send(UiCommand::OpenExternalEditor {
                            tab_id: target_tab,
                            remote_path: state.remote_path.clone(),
                        });
                    }
                }
                if icons::icon_toggle_button(
                    ui,
                    IconKind::Find,
                    txt.ed_find_placeholder,
                    "Ctrl+F",
                    state.find_open,
                )
                .clicked()
                {
                    state.find_open = !state.find_open;
                }
                if state.is_local {
                    badge_pill(ui, IconKind::FolderOpen, txt.ed_local_badge);
                }
            });

            if save_now {
                if state.is_local {
                    let local_path = state
                        .local_path
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(&state.remote_path));
                    let _ = cmd_tx.send(UiCommand::WriteLocalText {
                        tab_id: target_tab,
                        local_path,
                        content: state.content.clone(),
                    });
                } else {
                    let _ = cmd_tx.send(UiCommand::WriteRemoteText {
                        tab_id: target_tab,
                        remote_path: state.remote_path.clone(),
                        content: state.content.clone(),
                    });
                }
                state.original_content = state.content.clone();
                state.confirm_discard = false;
            }

            let dirty_now = state.content != state.original_content;
            if state.confirm_discard && dirty_now {
                ui.add_space(4.0);
                let dark = ui.visuals().dark_mode;
                let warn_fill = if dark {
                    Color32::from_rgb(66, 52, 18)
                } else {
                    Color32::from_rgb(255, 248, 225)
                };
                egui::Frame::new()
                    .fill(warn_fill)
                    .stroke(egui::Stroke::new(1.0, Color32::from_rgb(214, 158, 46)))
                    .corner_radius(egui::CornerRadius::same(2))
                    .inner_margin(egui::Margin::same(6))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            icons::draw_icon(ui, IconKind::Warning, 16.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(txt.ed_unsaved_confirm).small().strong(),
                                )
                                .wrap(),
                            );
                            if icons::dialog_button(
                                ui,
                                Some(IconKind::Delete),
                                txt.ed_discard,
                                DialogBtnStyle::Danger,
                                true,
                            )
                            .clicked()
                            {
                                state.confirm_discard = false;
                                force_close = true;
                            }
                            if icons::dialog_button(
                                ui,
                                None,
                                txt.ed_keep_editing,
                                DialogBtnStyle::Standard,
                                true,
                            )
                            .clicked()
                            {
                                state.confirm_discard = false;
                            }
                        });
                    });
            }

            if state.find_open {
                ui.add_space(4.0);
                white_box(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let find_resp = ui.add(
                            TextEdit::singleline(&mut state.find_query)
                                .hint_text(txt.ed_find_placeholder)
                                .desired_width(135.0),
                        );
                        if find_resp.changed() {
                            state.find_cursor = 0;
                        }
                        let find_enter = find_resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));

                        let match_starts: Vec<usize> = if state.find_query.is_empty() {
                            Vec::new()
                        } else {
                            state
                                .content
                                .match_indices(&state.find_query)
                                .map(|(i, _)| i)
                                .collect()
                        };
                        let match_count = match_starts.len();
                        let has_matches = !state.find_query.is_empty() && match_count > 0;

                        if ui
                            .add_enabled(has_matches, egui::Button::new(txt.ed_find_next))
                            .clicked()
                            || (find_enter && has_matches)
                        {
                            if let Some((_, end)) = find_next_match(
                                &state.content,
                                &state.find_query,
                                state.find_cursor,
                            ) {
                                state.find_cursor = end;
                            }
                        }

                        let match_status = if match_count == 0 {
                            "0".to_string()
                        } else if let Some(pos_idx) = match_starts
                            .iter()
                            .position(|&s| s + state.find_query.len() == state.find_cursor)
                        {
                            let line_no = state.content[..match_starts[pos_idx]]
                                .bytes()
                                .filter(|&b| b == b'\n')
                                .count()
                                + 1;
                            format!("{}/{} (L{line_no})", pos_idx + 1, match_count)
                        } else {
                            format!("{match_count}")
                        };
                        ui.label(
                            RichText::new(match_status)
                                .small()
                                .monospace()
                                .color(ui.visuals().weak_text_color()),
                        );

                        ui.add(
                            TextEdit::singleline(&mut state.replace_query)
                                .hint_text(txt.ed_replace_placeholder)
                                .desired_width(135.0),
                        );
                        if ui
                            .add_enabled(has_matches, egui::Button::new(txt.ed_replace))
                            .clicked()
                        {
                            let qlen = state.find_query.len();
                            let target_range = if state.find_cursor >= qlen
                                && state.find_cursor <= state.content.len()
                                && state.content.is_char_boundary(state.find_cursor)
                                && state.content.is_char_boundary(state.find_cursor - qlen)
                                && state.content[state.find_cursor - qlen..state.find_cursor]
                                    == state.find_query
                            {
                                Some((state.find_cursor - qlen, state.find_cursor))
                            } else {
                                find_next_match(
                                    &state.content,
                                    &state.find_query,
                                    state.find_cursor,
                                )
                            };
                            if let Some((start, end)) = target_range {
                                state.content.replace_range(start..end, &state.replace_query);
                                let after = start + state.replace_query.len();
                                state.find_cursor =
                                    find_next_match(&state.content, &state.find_query, after)
                                        .map(|(_, next_end)| next_end)
                                        .unwrap_or(after);
                            }
                        }
                        if ui
                            .add_enabled(has_matches, egui::Button::new(txt.ed_replace_all))
                            .clicked()
                        {
                            state.content =
                                state
                                    .content
                                    .replace(&state.find_query, &state.replace_query);
                            state.find_cursor = 0;
                        }
                    });
                });
            }

            ui.add_space(6.0);
            let scroll_h = (ui.available_height() - 62.0).max(140.0);
            white_box(ui, |ui| {
                ScrollArea::both()
                    .id_salt("editor_content_scroll")
                    .max_height(scroll_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add(
                            TextEdit::multiline(&mut state.content)
                                .code_editor()
                                .frame(egui::Frame::NONE)
                                .desired_width(f32::INFINITY)
                                .desired_rows(20),
                        );
                    });
            });

            let dirty = state.content != state.original_content;
            let line_count = state.content.lines().count().max(1);
            let char_count = state.content.chars().count();

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{}: {}  |  {}: {}  |  UTF-8",
                        txt.editor_lines, line_count, txt.editor_chars, char_count
                    ))
                    .small()
                    .color(ui.visuals().weak_text_color()),
                );
                let eol_label = if state.use_crlf { "CRLF" } else { "LF" };
                if ui
                    .small_button(format!("{} {eol_label}", txt.ed_line_ending))
                    .clicked()
                {
                    state.use_crlf = !state.use_crlf;
                    let normalized = state.content.replace("\r\n", "\n");
                    state.content = if state.use_crlf {
                        normalized.replace('\n', "\r\n")
                    } else {
                        normalized
                    };
                }
                if dirty {
                    ui.add_space(4.0);
                    let dark = ui.visuals().dark_mode;
                    let fill = if dark {
                        Color32::from_rgb(66, 52, 18)
                    } else {
                        Color32::from_rgb(255, 248, 225)
                    };
                    let fg = if dark {
                        Color32::from_rgb(246, 198, 72)
                    } else {
                        Color32::from_rgb(162, 104, 0)
                    };
                    egui::Frame::new()
                        .fill(fill)
                        .stroke(egui::Stroke::new(1.0, Color32::from_rgb(214, 158, 46)))
                        .corner_radius(egui::CornerRadius::same(2))
                        .inner_margin(egui::Margin::symmetric(5, 1))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("● {}", txt.editor_modified))
                                    .small()
                                    .strong()
                                    .color(fg),
                            );
                        });
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icons::dialog_button(ui, None, txt.btn_close, DialogBtnStyle::Standard, true)
                        .clicked()
                    {
                        if dirty {
                            state.confirm_discard = true;
                        } else {
                            force_close = true;
                        }
                    }
                });
            });
        });

    let dirty_after = state.content != state.original_content;
    if force_close {
        state.confirm_discard = false;
        state.open = false;
    } else if !open {
        if dirty_after {
            state.confirm_discard = true;
            state.open = true;
        } else {
            state.confirm_discard = false;
            state.open = false;
        }
    } else if !dirty_after {
        state.confirm_discard = false;
    }
}

pub struct PropertiesDialogState {
    pub open: bool,
    pub owner_tab_id: Option<Uuid>,
    pub target_path: String,
    pub is_remote: bool,
    pub remote_path: String,
    pub paths: Vec<String>,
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
    pub mode: u32,
    pub octal_input: String,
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
            target_path: String::new(),
            is_remote: true,
            remote_path: String::new(),
            paths: Vec::new(),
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
            mode: 0o644,
            octal_input: "0644".to_string(),
            recursive: false,
            add_x_to_dirs: true,
            calculating_size: false,
            calculated_summary: None,
            selected_checksum_alg: ChecksumAlg::Sha256,
            checksum_result: None,
            multi_checksums: Vec::new(),
            checksum_copied: false,
        }
    }
}

impl PropertiesDialogState {
    #[allow(dead_code)]
    pub fn open_for(&mut self, path: String, current_mode: u32) {
        self.open = true;
        self.is_remote = true;
        self.target_path = path.clone();
        self.remote_path = path.clone();
        self.paths = vec![path];
        self.item_count = 1;
        self.is_dir = false;
        self.size_bytes = 0;
        self.modified_text.clear();
        self.owner_group.clear();
        self.owner_input.clear();
        self.group_input.clear();
        self.mtime_input.clear();
        self.local_readonly = false;
        self.symlink_target = None;
        self.mode = current_mode & 0o7777;
        self.octal_input = format!("{:04o}", self.mode);
        self.recursive = false;
        self.add_x_to_dirs = true;
        self.calculating_size = false;
        self.calculated_summary = None;
        self.checksum_result = None;
        self.multi_checksums.clear();
        self.checksum_copied = false;
    }

    #[allow(dead_code)]
    pub fn open_for_local_entries(&mut self, entries: &[&RemoteEntry]) {
        self.open_for_entries(false, entries);
    }

    pub fn open_for_entries(&mut self, is_remote: bool, entries: &[&RemoteEntry]) {
        self.open = true;
        self.is_remote = is_remote;
        self.paths = entries.iter().map(|e| e.full_path.clone()).collect();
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
        self.mode = entries
            .first()
            .and_then(|e| e.permissions)
            .map(|p| p.mode())
            .unwrap_or(0o644);
        self.octal_input = format!("{:04o}", self.mode);
        self.recursive = false;
        self.add_x_to_dirs = true;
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

pub fn show_properties_dialog(
    ctx: &egui::Context,
    state: &mut PropertiesDialogState,
    tab_id: Uuid,
    cmd_tx: &mpsc::UnboundedSender<UiCommand>,
    txt: &UiText,
) {
    if !state.open {
        return;
    }

    let mut open = state.open;
    let mut close_requested = false;
    let target_tab = state.owner_tab_id.unwrap_or(tab_id);
    let single_path = if !state.target_path.is_empty() {
        state.target_path.clone()
    } else {
        state.remote_path.clone()
    };
    let header_sub = if state.item_count > 1 {
        format!("{} {}", state.item_count, txt.props_items_suffix)
    } else {
        single_path.clone()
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
                                            RichText::new(&single_path).monospace().small(),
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
                                let mut set = (state.mode & bit) != 0;
                                if ui.checkbox(&mut set, label).changed() {
                                    if set {
                                        state.mode |= bit;
                                    } else {
                                        state.mode &= !bit;
                                    }
                                    state.octal_input = format!("{:04o}", state.mode);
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
                                    if let Some(p) =
                                        FilePermissions::parse_octal(&state.octal_input)
                                    {
                                        state.mode = p.mode();
                                    }
                                }
                                ui.monospace(FilePermissions::new(state.mode).to_rwx_string());
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if icons::dialog_button(
                                            ui,
                                            Some(IconKind::Save),
                                            txt.props_apply_chmod,
                                            DialogBtnStyle::Primary,
                                            true,
                                        )
                                        .clicked()
                                        {
                                            let _ = cmd_tx.send(UiCommand::ChmodRecursive {
                                                tab_id: target_tab,
                                                paths: state.paths.clone(),
                                                mode: state.mode,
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
                                    ui.checkbox(&mut state.recursive, txt.props_recursive);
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
                                            let _ = cmd_tx.send(UiCommand::ChownRecursive {
                                                tab_id: target_tab,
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

    state.open = open && !close_requested;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleDialogAction {
    None,
    OpenSshTerminal,
}

#[derive(Default)]
pub struct ConsoleDialogState {
    pub open: bool,
    pub owner_tab_id: Option<Uuid>,
    pub command_input: String,
    pub history: Vec<String>,
    pub cmd_history: Vec<String>,
    pub history_cursor: Option<usize>,
    pub running: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn show_console_dialog(
    ctx: &egui::Context,
    state: &mut ConsoleDialogState,
    tab_id: Uuid,
    remote_dir: &str,
    ssh_config: Option<&SessionConfig>,
    cmd_tx: &mpsc::UnboundedSender<UiCommand>,
    txt: &UiText,
) -> ConsoleDialogAction {
    if !state.open {
        return ConsoleDialogAction::None;
    }

    let mut action = ConsoleDialogAction::None;
    let mut open = state.open;
    let mut close_requested = false;
    let target_tab = state.owner_tab_id.unwrap_or(tab_id);
    let can_open_ssh = ssh_config
        .is_some_and(|c| matches!(c.protocol, Protocol::Sftp | Protocol::Scp) && !c.host.is_empty());

    egui::Window::new(txt.console_title)
        .id(egui::Id::new("winscp_console_dialog_v2"))
        .open(&mut open)
        .default_pos(side_window_pos(ctx, 620.0, 460.0, -290.0))
        .default_size([620.0, 460.0])
        .min_size([560.0, 380.0])
        .collapsible(false)
        .show(ctx, |ui| {
            let subtitle = format!(
                "{} {remote_dir} — {}",
                txt.console_cwd_hint, txt.console_non_interactive_note
            );
            dialog_header(ui, IconKind::Console, txt.console_title, Some(&subtitle));

            let mut cmd_to_run: Option<String> = None;

            ui.horizontal(|ui| {
                let btn_reserve = if state.running { 210.0 } else { 102.0 };
                let input_w = (ui.available_width() - btn_reserve).max(180.0);
                let resp = ui.add(
                    TextEdit::singleline(&mut state.command_input)
                        .hint_text(txt.console_hint)
                        .desired_width(input_w),
                );
                if resp.has_focus() && !state.cmd_history.is_empty() {
                    if ui.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
                        let next = match state.history_cursor {
                            None => state.cmd_history.len().saturating_sub(1),
                            Some(cur) => cur.saturating_sub(1),
                        };
                        state.history_cursor = Some(next);
                        state.command_input = state.cmd_history[next].clone();
                    } else if ui.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
                        if let Some(cur) = state.history_cursor {
                            if cur + 1 < state.cmd_history.len() {
                                let next = cur + 1;
                                state.history_cursor = Some(next);
                                state.command_input = state.cmd_history[next].clone();
                            } else {
                                state.history_cursor = None;
                                state.command_input.clear();
                            }
                        }
                    }
                }
                let run = icons::dialog_button(
                    ui,
                    Some(IconKind::Play),
                    txt.console_execute,
                    DialogBtnStyle::Primary,
                    !state.running,
                )
                .clicked()
                    || (!state.running
                        && resp.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                if run && !state.command_input.trim().is_empty() {
                    cmd_to_run = Some(state.command_input.trim().to_string());
                    state.command_input.clear();
                }
                if state.running {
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
                        let _ = cmd_tx.send(UiCommand::CancelConsoleCommand {
                            tab_id: target_tab,
                        });
                    }
                }
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(txt.console_quick)
                        .small()
                        .color(ui.visuals().weak_text_color()),
                );
                for quick_cmd in ["ls -la", "df -h", "du -sh *", "ps aux"] {
                    if ui
                        .add_enabled_ui(!state.running, |ui| ui.small_button(quick_cmd))
                        .inner
                        .clicked()
                    {
                        cmd_to_run = Some(quick_cmd.to_string());
                    }
                }
            });

            if let Some(cmd) = cmd_to_run {
                if state.cmd_history.last().map(String::as_str) != Some(cmd.as_str()) {
                    state.cmd_history.push(cmd.clone());
                }
                state.history_cursor = None;
                state.history.push(format!("$ {cmd}"));
                let _ = cmd_tx.send(UiCommand::ExecCommand {
                    tab_id: target_tab,
                    command: cmd,
                });
            }

            ui.add_space(6.0);
            let out_h = (ui.available_height() - 86.0).max(140.0);
            egui::Frame::new()
                .fill(Color32::from_rgb(24, 26, 30))
                .stroke(egui::Stroke::new(1.0, Color32::from_rgb(56, 62, 72)))
                .corner_radius(egui::CornerRadius::same(2))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width().max(240.0));
                    ui.set_min_height(out_h);
                    ScrollArea::vertical()
                        .id_salt("console_output_scroll")
                        .stick_to_bottom(true)
                        .max_height(out_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for line in &state.history {
                                if line.starts_with("$ ") {
                                    ui.label(
                                        RichText::new(line)
                                            .monospace()
                                            .strong()
                                            .color(Color32::from_rgb(86, 182, 242)),
                                    );
                                } else if line.starts_with("[stderr]")
                                    || line.starts_with("[exit code:")
                                {
                                    ui.label(
                                        RichText::new(line)
                                            .monospace()
                                            .color(Color32::from_rgb(244, 135, 113)),
                                    );
                                } else if line.starts_with("[hint]") {
                                    ui.label(
                                        RichText::new(line)
                                            .monospace()
                                            .color(Color32::from_rgb(242, 204, 96)),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(line)
                                            .monospace()
                                            .color(Color32::from_rgb(220, 224, 230)),
                                    );
                                }
                            }
                        });
                });

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let has_output = !state.history.is_empty();
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Clipboard),
                    txt.console_copy,
                    DialogBtnStyle::Standard,
                    has_output,
                )
                .clicked()
                {
                    ctx.copy_text(state.history.join("\n"));
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Delete),
                    txt.console_clear,
                    DialogBtnStyle::Standard,
                    has_output,
                )
                .clicked()
                {
                    state.history.clear();
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::TerminalSsh),
                    txt.act_open_ssh_terminal,
                    DialogBtnStyle::Standard,
                    can_open_ssh,
                )
                .clicked()
                {
                    action = ConsoleDialogAction::OpenSshTerminal;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icons::dialog_button(ui, None, txt.btn_close, DialogBtnStyle::Standard, true)
                        .clicked()
                    {
                        close_requested = true;
                    }
                });
            });
        });

    state.open = open && !close_requested;
    action
}

pub struct TransferOptionsDialogState {
    pub open: bool,
    pub speed_kb_input: String,
    pub mask_input: String,
    pub text_mask_input: String,
    pub upload_chmod_input: String,
    pub resume_kb_input: String,
}

impl Default for TransferOptionsDialogState {
    fn default() -> Self {
        Self {
            open: false,
            speed_kb_input: String::new(),
            mask_input: String::new(),
            text_mask_input: String::new(),
            upload_chmod_input: String::new(),
            resume_kb_input: "100".to_string(),
        }
    }
}

pub fn show_transfer_options_dialog(
    ctx: &egui::Context,
    state: &mut TransferOptionsDialogState,
    opts: &mut TransferOptions,
    txt: &UiText,
) {
    if !state.open {
        return;
    }

    let mut open = state.open;
    let mut close_requested = false;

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
                    white_box(ui, |ui| {
                        ui.set_min_width(ui.available_width().max(570.0));

                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(txt.xfer_presets).strong());
                            if ui.small_button(txt.preset_default).clicked() {
                                opts.mode = TransferMode::Binary;
                                opts.resume = ResumeSupport::Smart(100 * 1024);
                                state.resume_kb_input = "100".to_string();
                                opts.overwrite = OverwritePolicy::Overwrite;
                                opts.preserve_timestamp = true;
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

                                let case_label = |m: FilenameCaseMode| match m {
                                    FilenameCaseMode::Unchanged => txt.xfer_case_unchanged,
                                    FilenameCaseMode::Lower => txt.xfer_case_lower,
                                    FilenameCaseMode::Upper => txt.xfer_case_upper,
                                    FilenameCaseMode::FirstUpper => txt.xfer_case_first,
                                    FilenameCaseMode::Lower83 => txt.xfer_case_83,
                                };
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

    state.open = open && !close_requested;
}

// ── New Classic WinSCP Business Dialogs ──────────────────────────────────

#[derive(Default)]
pub struct SelectMaskDialogState {
    pub open: bool,
    pub is_select: bool,
    pub mask: String,
    pub include_dirs: bool,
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

            let mut enter_pressed = false;
            white_box(ui, |ui| {
                ui.set_min_width(390.0);
                ui.label(RichText::new(txt.select_mask_label).strong());
                ui.add_space(3.0);
                let resp = ui.add(
                    TextEdit::singleline(&mut state.mask).desired_width(f32::INFINITY),
                );
                enter_pressed =
                    resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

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

    state.open = open && !close_requested;
    result
}

pub struct CustomCommandsDialogState {
    pub open: bool,
    pub selected_id: Option<Uuid>,
    pub edit_name: String,
    pub edit_command: String,
    pub edit_shortcut: String,
    pub edit_remote: bool,
    pub edit_apply_to_dirs: bool,
    pub edit_show_results: bool,
}

impl Default for CustomCommandsDialogState {
    fn default() -> Self {
        Self {
            open: false,
            selected_id: None,
            edit_name: String::new(),
            edit_command: String::new(),
            edit_shortcut: String::new(),
            edit_remote: true,
            edit_apply_to_dirs: true,
            edit_show_results: true,
        }
    }
}

pub fn show_custom_commands_dialog(
    ctx: &egui::Context,
    state: &mut CustomCommandsDialogState,
    store: &mut CustomCommandStore,
    connected: bool,
    txt: &UiText,
) -> Option<CustomCommand> {
    if !state.open {
        return None;
    }

    let mut execute_cmd: Option<CustomCommand> = None;
    let mut open = state.open;
    let mut close_requested = false;

    egui::Window::new(txt.cc_title)
        .id(egui::Id::new("winscp_custom_commands_dialog_v1"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 700.0, 540.0))
        .default_size([700.0, 540.0])
        .min_size([650.0, 490.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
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
                                state.selected_id = Some(cmd.id);
                                state.edit_name = cmd.name.clone();
                                state.edit_command = cmd.command.clone();
                                state.edit_shortcut = cmd.shortcut.clone();
                                state.edit_remote = cmd.remote;
                                state.edit_apply_to_dirs = cmd.apply_to_dirs;
                                state.edit_show_results = cmd.show_results;
                            }
                            if resp.double_clicked() && (connected || !cmd.remote) {
                                execute_cmd = Some(cmd.clone());
                                close_requested = true;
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
                        if store.move_up(id) {
                            let _ = store.save();
                        }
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
                        if store.move_down(id) {
                            let _ = store.save();
                        }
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
                        ui.add(
                            TextEdit::singleline(&mut state.edit_command)
                                .code_editor()
                                .desired_width(field_w),
                        );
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
                    ui.radio_value(&mut state.edit_remote, true, txt.cc_remote_cmd);
                    ui.radio_value(&mut state.edit_remote, false, txt.cc_local_cmd);
                });
                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(12.0, 4.0);
                    ui.checkbox(&mut state.edit_apply_to_dirs, txt.cc_apply_dirs);
                    ui.checkbox(&mut state.edit_show_results, txt.custom_cmd_show_results);
                });

                ui.add_space(5.0);
                info_callout(ui, txt.cc_patterns_hint);

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::NewFile),
                        txt.cc_new,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                    {
                        state.selected_id = None;
                        state.edit_name.clear();
                        state.edit_command.clear();
                        state.edit_shortcut.clear();
                        state.edit_remote = true;
                        state.edit_apply_to_dirs = true;
                        state.edit_show_results = true;
                    }
                    let can_save = !state.edit_name.trim().is_empty()
                        && !state.edit_command.trim().is_empty();
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Save),
                        txt.btn_save,
                        DialogBtnStyle::Standard,
                        can_save,
                    )
                    .clicked()
                    {
                        let id = state.selected_id.unwrap_or_else(Uuid::new_v4);
                        let cmd = CustomCommand {
                            id,
                            name: state.edit_name.trim().to_string(),
                            command: state.edit_command.trim().to_string(),
                            shortcut: state.edit_shortcut.trim().to_string(),
                            remote: state.edit_remote,
                            apply_to_dirs: state.edit_apply_to_dirs,
                            show_results: state.edit_show_results,
                        };
                        store.upsert(cmd);
                        let _ = store.save();
                        state.selected_id = Some(id);
                    }
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Delete),
                        txt.btn_delete,
                        DialogBtnStyle::Danger,
                        state.selected_id.is_some(),
                    )
                    .clicked()
                    {
                        if let Some(id) = state.selected_id.take() {
                            store.remove(id);
                            let _ = store.save();
                            state.edit_name.clear();
                            state.edit_command.clear();
                            state.edit_shortcut.clear();
                        }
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
                        store.reset_defaults();
                        let _ = store.save();
                        state.selected_id = None;
                        state.edit_name.clear();
                        state.edit_command.clear();
                        state.edit_shortcut.clear();
                        state.edit_remote = true;
                        state.edit_apply_to_dirs = true;
                        state.edit_show_results = true;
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
                    if let Some(cmd) = selected_cmd {
                        execute_cmd = Some(cmd);
                        close_requested = true;
                    }
                }
            });
        });

    state.open = open && !close_requested;
    execute_cmd
}

#[derive(Default)]
pub struct CustomCmdPromptState {
    pub open: bool,
    pub command_name: String,
    pub template: String,
    pub remote_dir: String,
    pub selected_names: Vec<String>,
    pub prompts: Vec<CustomCommandPrompt>,
    pub answers: Vec<String>,
}

pub fn show_custom_cmd_prompt_dialog(
    ctx: &egui::Context,
    state: &mut CustomCmdPromptState,
    txt: &UiText,
) -> Option<String> {
    if !state.open {
        return None;
    }

    if state.answers.len() < state.prompts.len() {
        for p in &state.prompts[state.answers.len()..] {
            state.answers.push(p.default_value.clone());
        }
    }

    let mut expanded_result: Option<String> = None;
    let mut open = state.open;
    let mut close_requested = false;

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

            let mut enter_pressed = false;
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
                            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                enter_pressed = true;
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
                    expanded_result = Some(expand_custom_command(
                        &state.template,
                        &state.remote_dir,
                        &state.selected_names,
                        &state.answers,
                    ));
                    close_requested = true;
                }
            });
        });

    state.open = open && !close_requested;
    expanded_result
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

    state.open = open && !close_requested;
    request
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscp_storage::WorkspaceTabEntry;

    /// Empty store on a file of its own; the caller removes the file.
    fn temp_store() -> SiteStore {
        let name = format!("rustscp_login_form_{}.json", Uuid::new_v4());
        SiteStore::load(std::env::temp_dir().join(name)).unwrap()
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
        let vault = Vault::from_master_password("master");
        let locked = Vault::new_locked();
        let mut store = temp_store();
        let key = AuthMethod::PrivateKey {
            path: "C:/keys/id".into(),
            passphrase: Some("key-secret".into()),
        };
        let site = add_site(&mut store, &vault, "Web", key);

        let mut form = LoginFormState::new_open();
        form.load_site(&site, &locked);
        assert_eq!(form.private_key_path, "C:/keys/id");
        assert!(form.config_to_open(&locked, txt).is_none());
        assert!(form.status_is_error);

        // Rename and move through the form.
        form.name = "Renamed".into();
        form.folder = "Other".into();
        save_form_site(&mut form, &mut store, &locked, txt);
        assert!(!form.status_is_error, "{:?}", form.status_msg);
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.list()[0].folder, "Other");
        assert_secrets(&store, "Renamed", &vault, "key-secret");

        // Save as / clone.
        form.selected_site_id = None;
        form.name = "Copy".into();
        save_form_site(&mut form, &mut store, &locked, txt);
        assert_eq!(store.list().len(), 2);
        assert_secrets(&store, "Copy", &vault, "key-secret");

        // Unlocking fills in the secrets and keeps unsaved edits.
        form.note = "unsaved".into();
        form.open_locked_secrets(&vault);
        assert_eq!(form.passphrase, "key-secret");
        assert_eq!(form.note, "unsaved");
        assert!(form.locked_secrets.is_empty());
        assert!(form.config_to_open(&vault, txt).is_some());

        let _ = std::fs::remove_file(store.path());
    }

    #[test]
    fn login_form_retyped_password_replaces_only_the_locked_one() {
        let txt = UiText::for_lang(Lang::En);
        let old = Vault::from_master_password("old");
        let new = Vault::from_master_password("new");
        let mut store = temp_store();
        let site = add_site(&mut store, &old, "Web", AuthMethod::Password("old-pw".into()));

        let mut form = LoginFormState::new_open();
        form.load_site(&site, &new);
        // Without a user name an empty password must not turn into an anonymous login.
        form.username.clear();
        assert!(matches!(form.build_config().auth, AuthMethod::Password(_)));

        form.password = "new-pw".into();
        save_form_site(&mut form, &mut store, &new, txt);
        let saved = store.list()[0].clone();
        assert_eq!(new.decrypt(&saved.encrypted_password.unwrap()).unwrap(), "new-pw");
        assert!(old.decrypt(&saved.encrypted_proxy_password.unwrap()).is_ok());
        assert!(old.decrypt(&saved.encrypted_tunnel_secret.unwrap()).is_ok());
        // The replaced password does not come back when the field is emptied later on.
        assert!(form.locked_secrets.password.is_none());

        form.reset_new_site();
        assert!(form.locked_secrets.is_empty());
        let _ = std::fs::remove_file(store.path());
    }

    #[test]
    fn opening_several_sites_leaves_out_the_locked_ones() {
        let txt = UiText::for_lang(Lang::En);
        let vault = Vault::from_master_password("master");
        let locked = Vault::new_locked();
        let mut store = temp_store();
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

        let mut form = LoginFormState::new_open();
        let sites = store.list().to_vec();
        let ready = site_configs_to_open(&sites, &mut form, &locked, txt);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].1.name, "Agent");
        assert!(form.status_is_error);
        assert!(form.status_msg.as_deref().unwrap().contains("Web"));

        let tab = |site_id: Option<Uuid>, name: &str| WorkspaceTabEntry {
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
}
