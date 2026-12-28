use crate::auth_dialog::{show_auth_dialog, show_error_dialog};
use crate::backend::{spawn_backend, SavedQueues};
use crate::console::{CommandRun, ConsoleDialogState, TabConsole};
use crate::dialog_keys::{dialog_keys, first_press, KeyboardRouter};
use crate::dialogs::{
    centered_window_pos, show_advanced_site_dialog, show_bookmarks_dialog, show_cleanup_dialog,
    show_copy_confirm_dialog, show_custom_cmd_prompt_dialog,
    show_custom_commands_dialog, show_delete_confirm_dialog, show_find_dialog,
    show_generate_url_dialog, show_host_key_dialog, show_login_dialog, show_properties_dialog,
    show_select_mask_dialog, show_server_info_dialog, show_sync_dialog,
    show_transfer_options_dialog, AdvancedCategory, BookmarkAction, BookmarksDialogState,
    CleanupDialogState, CleanupRequest, CopyConfirmAction,
    CopyConfirmState, CustomCmdPromptState, CustomCommandsDialogState, DeleteConfirmState,
    FindDialogAction, FindDialogState, GenerateUrlDialogState, LoginAction, LoginFormState,
    LoginTask, PropertiesDialogState, ProxyKind, SelectMaskDialogState, ServerInfoDialogState,
    SyncChecklist, SyncDialogState, TransferOptionsDialogState,
};
use crate::edited_files::{EditedFiles, FailedEdit, PendingEdit};
use crate::editor_window::{
    show_multi_editor_window, unencodable_text, MultiEditorAction, MultiEditorState, Reopening,
};
use crate::i18n::{Lang, UiText};
use crate::icons::{self, DialogBtnStyle, IconKind};
use crate::messages::{
    ActivePane, AppEvent, AppPreferences, AuthPrompt, DocOrigin, DoubleClickAction,
    EditorEncoding, EditorFailure, EditorFile, EditorSave, HostKeyPrompt, LogEntry, LogLevel,
    NoSession, QueueOnceEmptyAction, RelocateFailure, RelocateOp, ServerIdentity, SessionBin,
    SortColumn, SyncFailure, SyncProgress, SyncScope, UiCommand, ViewMode,
};
use crate::prefs_dialog::{
    show_preferences_dialog, PreferencesAction, PreferencesDialogState, PrefsPage,
};
use crate::prefs_file::PrefsFile;
use crate::progress_dialog::{
    once_empty_combo, show_foreground_progress_dialog, show_keep_up_to_date_dialog,
    show_overwrite_prompt_dialog,
    ForegroundProgressAction, ForegroundProgressState, KeepUpToDateDialogAction,
    KeepUpToDateDialogState, OverwritePromptState,
};
use crate::site_dialogs::join_names;
use crate::theme::{self, ThemeColors, UiTheme};
use chrono::{DateTime, Local, Utc};
use egui::{
    vec2, Color32, CornerRadius, Frame, Key, Margin, RichText, ScrollArea, Sense, Stroke,
    StrokeKind, TextEdit,
};
use egui_extras::{Column, TableBuilder};
use rscp_core::sync::{ScannedDir, SyncItemStart};
use rscp_core::{
    encode_name, expand_local_path, format_size, format_size_with_mode, has_raw_bytes,
    join_remote_path, list_windows_drives,
    normalize_remote_path, open_with_configured_editor, parent_remote_path,
    sanitize_windows_filename, AuthMethod, CustomCommand, DirSizeSummary, EditedFile,
    EditedFileState, EntryKind, FileMask,
    FilePermissions, OverwritePolicy, Protocol, QueueItemSnapshot, ReconnectingFileSystem,
    RemoteEntry, SessionConfig,
    SizeFormatMode, SshTunnelConfig, SyncActionKind, SyncChecklistItem, SyncOptions, TransferBatch,
    TransferDirection, TransferOptions, TransferStatus,
};
use rscp_storage::{
    CustomCommandStore, SiteEntry, SiteStore, Vault, WorkspaceEntry, WorkspaceTabEntry,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::mpsc;
use uuid::Uuid;

mod command_runs;
mod commands;
#[cfg(test)]
mod dialog_key_tests;
mod edits;
mod ending;
mod notices;
mod recycle;
mod remote_work;
mod reports;
mod reveal;
mod saved_queue;
mod sites;
mod ssh_terminal;
mod sync_profiles;

use commands::{natural_cmp, DragOut, PaneGeometry, RawKeys, WatchErrors};
use ending::{EndAction, Ending};
use notices::{Notices, PowerPlan};
use remote_work::RemoteWork;
use reports::{ForegroundRun, PendingForegroundItem, QueueRun, Report};
use reveal::{local_child_towards, remote_child_towards, Reveal};
use saved_queue::SavedQueueDialogs;
use sites::{OtherWindows, SiteDialogs};
use ssh_terminal::needs_route;
use sync_profiles::SyncProfiles;

const TAB_COLOR_PRESETS: [(&str, &str); 7] = [
    ("Red", "#D13438"),
    ("Orange", "#CA5010"),
    ("Yellow", "#C19C00"),
    ("Green", "#107C10"),
    ("Blue", "#0078D4"),
    ("Purple", "#8764B8"),
    ("Gray", "#69797E"),
];

fn parse_hex_color(hex: &str) -> Option<Color32> {
    let s = hex.trim().strip_prefix('#').unwrap_or(hex.trim());
    if s.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&s[0..2], 16).ok()?;
    let g = u8::from_str_radix(&s[2..4], 16).ok()?;
    let b = u8::from_str_radix(&s[4..6], 16).ok()?;
    Some(Color32::from_rgb(r, g, b))
}

fn format_hms(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

struct SessionTab {
    id: Uuid,
    site_id: Option<Uuid>,
    config: Option<SessionConfig>,
    last_config: Option<SessionConfig>,
    /// Settings of all servers that the tab was connected to, the last one at the end.
    known_configs: Vec<SessionConfig>,
    title: String,
    custom_title: Option<String>,
    color_hex: Option<String>,
    protocol_label: String,
    host_display: String,
    username: String,
    /// Server of the last session.
    server: Option<ServerIdentity>,
    /// The one of that session.
    recycle_bin: Option<SessionBin>,
    connected: bool,
    /// A session is being opened.
    connecting: bool,
    /// Set once a connection was established; tells a lost session from one still being opened.
    was_connected: bool,
    connected_at: Option<Instant>,
    security_info: Option<String>,
    last_auto_refresh: Instant,
    // Local pane
    local_dir: PathBuf,
    local_path_input: String,
    local_entries: Vec<RemoteEntry>,
    local_selected: HashSet<usize>,
    local_anchor: Option<usize>,
    /// Paths that were selected before the filter was typed. Half of a mask can hide everything.
    local_before_filter: Option<HashSet<String>>,
    local_reveal: Reveal,
    local_filter: String,
    local_back: Vec<PathBuf>,
    local_forward: Vec<PathBuf>,
    local_sort_col: SortColumn,
    local_sort_asc: bool,
    local_tree_cache: HashMap<PathBuf, Vec<RemoteEntry>>,
    local_tree_expanded: HashSet<PathBuf>,
    // Remote pane
    remote_dir: String,
    remote_path_input: String,
    remote_entries: Vec<RemoteEntry>,
    remote_selected: HashSet<usize>,
    remote_anchor: Option<usize>,
    remote_before_filter: Option<HashSet<String>>,
    remote_reveal: Reveal,
    remote_filter: String,
    remote_back: Vec<String>,
    remote_forward: Vec<String>,
    remote_sort_col: SortColumn,
    remote_sort_asc: bool,
    remote_tree: HashMap<String, Vec<RemoteEntry>>,
    remote_tree_expanded: HashSet<String>,
    // Queue & watcher
    queue_items: Vec<QueueItemSnapshot>,
    queue_run: QueueRun,
    queue_paused: bool,
    keep_up_to_date: bool,
    sync_browsing: bool,
    /// All transfers have ended, and the session is to be closed after what else is being done.
    disconnects_when_idle: bool,
    console: TabConsole,
}

impl SessionTab {
    fn new(title: String, protocol_label: String) -> Self {
        let local_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let local_path_input = local_dir.to_string_lossy().into_owned();
        let mut expanded = HashSet::new();
        expanded.insert("/".to_string());
        Self {
            id: Uuid::new_v4(),
            site_id: None,
            config: None,
            last_config: None,
            known_configs: Vec::new(),
            title,
            custom_title: None,
            color_hex: None,
            protocol_label,
            host_display: String::new(),
            username: String::new(),
            server: None,
            recycle_bin: None,
            connected: false,
            connecting: false,
            was_connected: false,
            connected_at: None,
            security_info: None,
            last_auto_refresh: Instant::now(),
            local_dir,
            local_path_input,
            local_entries: Vec::new(),
            local_selected: HashSet::new(),
            local_anchor: None,
            local_before_filter: None,
            local_reveal: Reveal::default(),
            local_filter: String::new(),
            local_back: Vec::new(),
            local_forward: Vec::new(),
            local_sort_col: SortColumn::Name,
            local_sort_asc: true,
            local_tree_cache: HashMap::new(),
            local_tree_expanded: HashSet::new(),
            remote_dir: "/".into(),
            remote_path_input: "/".into(),
            remote_entries: Vec::new(),
            remote_selected: HashSet::new(),
            remote_anchor: None,
            remote_before_filter: None,
            remote_reveal: Reveal::default(),
            remote_filter: String::new(),
            remote_back: Vec::new(),
            remote_forward: Vec::new(),
            remote_sort_col: SortColumn::Name,
            remote_sort_asc: true,
            remote_tree: HashMap::new(),
            remote_tree_expanded: expanded,
            queue_items: Vec::new(),
            queue_run: QueueRun::default(),
            queue_paused: false,
            keep_up_to_date: false,
            sync_browsing: false,
            disconnects_when_idle: false,
            console: TabConsole::default(),
        }
    }

    /// Also an attempt to connect can be given up.
    fn can_disconnect(&self) -> bool {
        self.connected || self.connecting
    }

    fn display_title(&self) -> &str {
        self.custom_title
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.title)
    }

    /// As in the original, what the filter or the setting for hidden files takes out of a panel is
    /// not selected any more, and is not selected again when it comes back.
    fn forget_hidden_selection(&mut self, show_hidden: bool) {
        let panels = [
            (
                &self.local_entries,
                &self.local_filter,
                &mut self.local_selected,
                &mut self.local_anchor,
            ),
            (
                &self.remote_entries,
                &self.remote_filter,
                &mut self.remote_selected,
                &mut self.remote_anchor,
            ),
        ];
        for (entries, filter, selected, anchor) in panels {
            if selected.is_empty() && anchor.is_none() {
                continue;
            }
            let shown = ShownEntries::new(filter, show_hidden);
            let is_shown = |i: &usize| entries.get(*i).is_some_and(|entry| shown.shows(entry));
            selected.retain(is_shown);
            *anchor = anchor.filter(is_shown);
        }
    }
}

fn editor_failure_text(what: &str, path: &str, failure: &EditorFailure, txt: &UiText) -> String {
    let reason = match failure {
        EditorFailure::NotConnected => txt.err_not_connected.to_string(),
        EditorFailure::OtherServer { document, session } => format!(
            "{} {document}, {} {session}. {}",
            txt.ed_err_doc_server, txt.ed_err_session_server, txt.ed_err_reconnect_hint
        ),
        EditorFailure::Truncated => txt.ed_err_truncated.to_string(),
        EditorFailure::TargetIsDirectory => txt.rl_target_is_dir.to_string(),
        EditorFailure::Declined => txt.ed_err_declined.to_string(),
        EditorFailure::NotEncodable(ch) => unencodable_text(*ch, None, txt),
        EditorFailure::Other(e) => format!("{e}."),
    };
    format!("{what} '{path}': {reason}")
}

fn no_session_text(failure: &NoSession, txt: &UiText) -> String {
    match failure {
        NoSession::NotConnected => txt.err_not_connected.to_string(),
        NoSession::OtherServer { expected, session } => format!(
            "{} {expected}, {} {session}.",
            txt.srv_refused_for, txt.ed_err_session_server
        ),
    }
}

fn sync_failure_text(failure: &SyncFailure, txt: &UiText) -> String {
    match failure {
        SyncFailure::NotConnected => txt.err_not_connected.to_string(),
        SyncFailure::OtherServer { checklist, session } => format!(
            "{} {checklist}, {} {session}. {}",
            txt.sync_err_list_server, txt.ed_err_session_server, txt.sync_err_preview_again
        ),
        SyncFailure::Stopped => txt.sync_compare_stopped.to_string(),
        SyncFailure::Aborted => {
            format!("{} {}", txt.sync_err_aborted, txt.sync_err_preview_again)
        }
        SyncFailure::NoLocalDir(dir) => {
            format!("{} {}", txt.sync_err_no_local_dir, dir.display())
        }
        SyncFailure::Other(e) => format!("{} {e}.", txt.sync_err_failed),
    }
}

fn relocate_failure_text(
    op: RelocateOp,
    from: &str,
    to: &str,
    failure: &RelocateFailure,
    txt: &UiText,
) -> String {
    let what = match op {
        RelocateOp::Rename => txt.rl_failed_rename,
        RelocateOp::Duplicate => txt.rl_failed_duplicate,
    };
    let reason = match failure {
        RelocateFailure::NotConnected => txt.err_not_connected.to_string(),
        RelocateFailure::TargetIsDirectory => txt.rl_target_is_dir.to_string(),
        RelocateFailure::SameFile => txt.rl_same_file.to_string(),
        RelocateFailure::ConnectionLost(e) | RelocateFailure::Other(e) => format!("{e}."),
    };
    format!("{what} '{from}' -> '{to}': {reason}")
}

#[derive(Default)]
struct PromptInputDialog {
    open: bool,
    just_opened: bool,
    tab_id: Uuid,
    /// Server of the tab when the dialog was opened.
    server: Option<ServerIdentity>,
    title: String,
    label: String,
    value: String,
    secondary_label: Option<String>,
    secondary_value: String,
    kind: PromptKind,
}

#[derive(Default, Clone, PartialEq, Eq)]
enum PromptKind {
    #[default]
    None,
    MkdirLocal,
    MkdirRemote,
    NewFileLocal,
    NewFileRemote,
    RenameLocal(PathBuf),
    RenameRemote(String),
    MoveRemoteTo(Vec<String>),
    DuplicateRemote(String),
    CreateSymlink,
    EditSymlink(String),
    RenameTab(Uuid),
    SaveWorkspace,
}

impl PromptKind {
    fn is_remote(&self) -> bool {
        match self {
            Self::MkdirRemote
            | Self::NewFileRemote
            | Self::RenameRemote(_)
            | Self::MoveRemoteTo(_)
            | Self::DuplicateRemote(_)
            | Self::CreateSymlink
            | Self::EditSymlink(_) => true,
            Self::None
            | Self::MkdirLocal
            | Self::NewFileLocal
            | Self::RenameLocal(_)
            | Self::RenameTab(_)
            | Self::SaveWorkspace => false,
        }
    }
}

struct PendingDelete {
    tab_id: Uuid,
    /// Server of the tab when the items were chosen.
    server: Option<ServerIdentity>,
    is_remote: bool,
    /// Of this computer.
    use_trash: bool,
    /// Whether the user wants files of the server not to be kept in its recycle bin.
    for_good: bool,
    /// The bin that the user was told about.
    bin: Option<SessionBin>,
    items: Vec<(String, bool)>,
}

struct TransferSource {
    path: String,
    name: String,
    /// Also a local link that leads to a directory.
    is_dir: bool,
    /// A link on the server, which may lead to a directory.
    is_link: bool,
}

struct PendingTransfer {
    tab_id: Uuid,
    /// Server of the tab when the items were chosen.
    server: Option<ServerIdentity>,
    is_upload: bool,
    is_move: bool,
    items: Vec<TransferSource>,
    /// Can be changed for this transfer only.
    options: TransferOptions,
}

struct AuditRunner {
    dir: PathBuf,
    step: usize,
    frames_in_step: u8,
    waiting_screenshot: bool,
    configured_step: Option<usize>,
}

const AUDIT_FILES: [&str; 43] = [
    "01_login_dialog.png",
    "02_advanced_site_settings.png",
    "03_commander_dual_pane.png",
    "04_explorer_tree_mode.png",
    "05_copy_confirm_dialog.png",
    "06_synchronize_checklist.png",
    "07_properties_and_find.png",
    "08_dark_theme_vi.png",
    "09_context_menu_icons.png",
    "10_delete_confirm_dialog.png",
    "11_preferences_and_transfer.png",
    "12_bookmarks_and_genurl.png",
    "13_console_and_editor.png",
    "14_hostkey_warning.png",
    "15_input_about_and_log.png",
    "16_auth_prompt_and_command_line.png",
    "17_changed_hostkey_and_trees.png",
    "18_edited_file_not_uploaded.png",
    "19_changes_not_uploaded.png",
    "20_master_password.png",
    "21_import_sites.png",
    "22_import_result.png",
    "23_export_sites.png",
    "24_unfinished_transfers.png",
    "25_quit_with_everything_open.png",
    "26_discard_damaged_file.png",
    "27_waiting_for_uploads.png",
    "28_transfer_report.png",
    "29_reconnecting.png",
    "30_overwrite_unknown_target.png",
    "31_character_not_in_encoding.png",
    "32_master_password_copies.png",
    "33_synchronization_running.png",
    "34_comparison_stopping.png",
    "35_console_running.png",
    "36_synchronization_stopped.png",
    "37_unfinished_queue.png",
    "38_unfinished_queues_at_start.png",
    "39_shutdown_countdown.png",
    "40_recycle_bin_settings.png",
    "41_delete_to_recycle_bin.png",
    "42_synchronization_profile.png",
    "43_name_of_a_profile.png",
];

/// Transfers of the visual audit and of tests.
fn demo_queue_items() -> Vec<QueueItemSnapshot> {
    vec![
        QueueItemSnapshot {
            id: Uuid::new_v4(),
            label: "release-v2.4.tar.gz".into(),
            direction: "Upload".into(),
            source: r"C:\Projects\rustscp-web\release-v2.4.tar.gz".into(),
            destination: "/var/www/production/releases/release-v2.4.tar.gz".into(),
            bytes_transferred: 19_327_352,
            total_bytes: 30_198_988,
            speed_bps: 13_002_342, // ~12.4 MB/s
            eta_secs: Some(1),
            status: TransferStatus::Running,
            error: None,
            priority: 0,
            paused: false,
            speed_limit_bps: None,
            reconnecting: None,
        },
        QueueItemSnapshot {
            id: Uuid::new_v4(),
            label: "backup-2026.tar.gz".into(),
            direction: "Download".into(),
            source: "/var/www/production/backup-2026.tar.gz".into(),
            destination: r"C:\Backups\backup-2026.tar.gz".into(),
            bytes_transferred: 0,
            total_bytes: 154_618_822,
            speed_bps: 0,
            eta_secs: None,
            status: TransferStatus::Pending,
            error: None,
            priority: 0,
            paused: false,
            speed_limit_bps: None,
            reconnecting: None,
        },
        QueueItemSnapshot {
            id: Uuid::new_v4(),
            label: "server.rs".into(),
            direction: "Upload".into(),
            source: r"C:\Projects\rustscp-web\server.rs".into(),
            destination: "/var/www/production/server.rs".into(),
            bytes_transferred: 48_920,
            total_bytes: 48_920,
            speed_bps: 8_420_000,
            eta_secs: Some(0),
            status: TransferStatus::Completed,
            error: None,
            priority: 0,
            paused: false,
            speed_limit_bps: None,
            reconnecting: None,
        },
    ]
}

enum TableContextAction {
    Transfer,
    View,
    Edit,
    ExternalEdit(String),
    OpenLocal(PathBuf),
    OpenLocalDefault(PathBuf),
    Rename(usize),
    Move(usize),
    MoveRemoteTo(usize),
    Duplicate(usize),
    EditSymlink(usize),
    NewFolder,
    NewFile,
    NewSymlink,
    Delete,
    Properties(usize),
    CopyPath(String),
    CopyFileNames,
    CopyFullPaths,
    CopySessionUrl,
    CopyRemoteClipboard,
    CopyLocalClipboard,
    PasteClipboard,
    FocusFilter,
    ToggleHidden,
    OpenDirectory,
    GoParent,
    GoRoot,
    GoHome,
    GoBack,
    GoForward,
    AddBookmark,
    CustomCommand(Uuid),
    OpenCustomCommands,
    Refresh,
}

/// Whether "Back" and "Forward" of a panel lead anywhere.
#[derive(Clone, Copy)]
struct PaneHistory {
    back: bool,
    forward: bool,
}

struct TableResult {
    clicked_any: bool,
    double_clicked_parent: bool,
    double_clicked_entry: Option<usize>,
    started_drag: bool,
    context_action: Option<TableContextAction>,
    prefs_changed: bool,
    dir_rows: Vec<(egui::Rect, String)>,
    page_rows: usize,
}

fn preferences_path() -> PathBuf {
    SiteStore::default_config_dir().join("preferences.json")
}

fn stored_transfer_options(prefs: &AppPreferences) -> TransferOptions {
    prefs
        .transfer_options
        .clone()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default()
}

/// The Login dialog as the program starts with it, with the settings for new sites.
fn first_login_form(prefs: &AppPreferences, sites: &SiteStore) -> LoginFormState {
    let mut form = LoginFormState::new_open();
    form.reset_new_site_with_store(sites);
    form.show_login_on_startup = prefs.show_login_on_startup;
    form.open = prefs.show_login_on_startup;
    form
}

/// How long transfers wait for a lost connection.
fn transfer_wait(prefs: &AppPreferences) -> Duration {
    match prefs.transfer_reconnect_secs {
        // Zero would not wait at all.
        0 => Duration::MAX,
        secs => Duration::from_secs(secs),
    }
}

/// For the sessions that are opened from now on, in the whole program.
fn set_reconnect_defaults(prefs: &AppPreferences) {
    ReconnectingFileSystem::set_default_max_retries(prefs.reconnect_max_retries);
    ReconnectingFileSystem::set_default_transfer_limit(Some(transfer_wait(prefs)));
}

/// What Cancel in the Preferences dialog goes back to.
struct PrefsSnapshot {
    prefs: AppPreferences,
    transfer_options: TransferOptions,
    /// The dialog with the transfer settings was open already, with changes of its own.
    transfer_options_before: Option<TransferOptions>,
}

pub struct RustScpApp {
    _rt: tokio::runtime::Runtime,
    cmd_tx: mpsc::UnboundedSender<UiCommand>,
    ev_rx: mpsc::UnboundedReceiver<AppEvent>,
    site_store: SiteStore,
    custom_cmd_store: CustomCommandStore,
    vault: Vault,
    site_dialogs: SiteDialogs,
    other_windows: OtherWindows,
    prefs: AppPreferences,
    prefs_file: PrefsFile,
    applied_theme: UiTheme,
    tabs: Vec<SessionTab>,
    active_tab: usize,
    active_pane: ActivePane,
    bottom_tab_queue: bool,
    log_level_filter: Option<LogLevel>,
    commander_split_ratio: f32,
    local_tree_width: f32,
    remote_tree_width: f32,
    transfer_options: TransferOptions,
    logs: Vec<LogEntry>,
    drives: Vec<String>,
    // Focus & quick-search helpers
    typeahead_open: bool,
    typeahead_query: String,
    typeahead_just_opened: bool,
    focus_local_path: bool,
    focus_remote_path: bool,
    focus_local_filter: bool,
    focus_remote_filter: bool,
    // Drag-and-drop state
    dragging_from: Option<ActivePane>,
    drag_out: DragOut,
    // Dialog states
    login_form: LoginFormState,
    pending_hostkeys: VecDeque<HostKeyPrompt>,
    pending_auth: VecDeque<AuthPrompt>,
    /// Failures not yet acknowledged in the message box.
    error_messages: Vec<String>,
    watch_errors: WatchErrors,
    edited: EditedFiles,
    /// Uploads from external editors that failed, shown in a message box of their own.
    failed_edits: Vec<FailedEdit>,
    /// Those that wait for the connection, with their path on the server. The status bar shows them.
    waiting_edits: BTreeMap<PathBuf, String>,
    /// Sessions, tabs or the program about to be closed, see [`ending`].
    endings: Vec<Ending>,
    /// Local copies that the user has decided to keep.
    kept_edits: HashSet<PathBuf>,
    quit_confirmed: bool,
    raw_keys: RawKeys,
    keyboard: KeyboardRouter,
    local_geometry: PaneGeometry,
    remote_geometry: PaneGeometry,
    command_line: String,
    command_line_history: Vec<String>,
    command_line_cursor: Option<usize>,
    focus_command_line: bool,
    /// State before the Preferences dialog opened, restored by Cancel.
    prefs_snapshot: Option<Box<PrefsSnapshot>>,
    copy_confirm: CopyConfirmState,
    pending_transfer: Option<PendingTransfer>,
    fg_runs: Vec<ForegroundRun>,
    reports: Vec<Report>,
    /// Shared with the backend.
    saved_queues: SavedQueues,
    saved_dialogs: SavedQueueDialogs,
    notices: Notices,
    power: PowerPlan,
    overwrite_prompt: OverwritePromptState,
    fg_progress: ForegroundProgressState,
    kutd_dialog: KeepUpToDateDialogState,
    delete_confirm: DeleteConfirmState,
    pending_delete: Option<PendingDelete>,
    find_dialog: FindDialogState,
    bookmarks_dialog: BookmarksDialogState,
    genurl_dialog: GenerateUrlDialogState,
    prefs_dialog: PreferencesDialogState,
    sync_dialog: SyncDialogState,
    multi_editor: MultiEditorState,
    props_dialog: PropertiesDialogState,
    console_dialog: ConsoleDialogState,
    /// Commands that are running, in all tabs.
    command_runs: Vec<CommandRun>,
    /// Work on files of the servers that has not ended yet, in all tabs.
    remote_work: Vec<RemoteWork>,
    /// How much other work is going on, see [`AppEvent::OtherWorkBegun`].
    other_work: usize,
    sync_profiles: SyncProfiles,
    transfer_opts_dialog: TransferOptionsDialogState,
    select_mask_dialog: SelectMaskDialogState,
    custom_cmds_dialog: CustomCommandsDialogState,
    custom_cmd_prompt: CustomCmdPromptState,
    custom_cmd_prompt_tab_id: Option<Uuid>,
    /// Server of that tab when the dialog was opened.
    custom_cmd_prompt_server: Option<ServerIdentity>,
    custom_cmd_prompt_show_results: bool,
    custom_cmd_prompt_remote: bool,
    server_info_dialog: ServerInfoDialogState,
    cleanup_dialog: CleanupDialogState,
    input_dialog: PromptInputDialog,
    about_open: bool,
    force_close_confirmed: bool,
    // Visual audit runner
    audit: Option<AuditRunner>,
    audit_context_menu_showcase: bool,
    /// Shown by the audit in place of files in external editors.
    audit_edits: Vec<PendingEdit>,
}

impl RustScpApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        audit_dir: Option<PathBuf>,
        auto_site: Option<String>,
    ) -> Self {
        theme::install_fonts(&cc.egui_ctx);

        let is_audit = audit_dir.is_some();
        let (prefs_file, prefs) = match &audit_dir {
            // Never written, see `persist_prefs`.
            Some(dir) => {
                let prefs = AppPreferences::default();
                (PrefsFile::new(dir.join("preferences.json"), &prefs), prefs)
            }
            None => PrefsFile::load(preferences_path()),
        };
        theme::apply_theme(&cc.egui_ctx, prefs.theme);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_stack_size(8 * 1024 * 1024)
            .build()
            .expect("Tokio runtime init failed");
        if !is_audit {
            set_reconnect_defaults(&prefs);
        }
        let edited = EditedFiles::default();
        let queue_dir = (!is_audit).then(rscp_storage::default_queue_dir);
        let saved_queues = SavedQueues::new(queue_dir, prefs.save_queue);
        let (cmd_tx, ev_rx) =
            spawn_backend(&rt, cc.egui_ctx.clone(), edited.clone(), saved_queues.clone());

        let (site_store, sites_error) = SiteStore::load_or_empty(match &audit_dir {
            Some(dir) => dir.join("audit_sites.json"),
            None => SiteStore::default_path(),
        });
        // The audit has made-up sites and leaves the key of the user alone.
        let vault = if is_audit {
            Vault::from_master_password(Uuid::new_v4().to_string())
        } else {
            site_store.initial_vault()
        };
        let (custom_cmd_store, commands_error) =
            CustomCommandStore::load_or_empty(match &audit_dir {
                Some(dir) => dir.join("audit_custom_commands.json"),
                None => CustomCommandStore::default_path(),
            });

        let init_txt = UiText::for_lang(prefs.lang);
        let first_tab = SessionTab::new(
            init_txt.new_session_title.into(),
            init_txt.status_disconnected.into(),
        );
        if !is_audit {
            let _ = cmd_tx.send(UiCommand::ListLocal {
                tab_id: first_tab.id,
                path: first_tab.local_dir.clone(),
            });
        }

        let mut login_form = first_login_form(&prefs, &site_store);
        login_form.open |= is_audit;

        let multi_editor = MultiEditorState {
            word_wrap: prefs.editor_word_wrap,
            show_line_numbers: prefs.editor_line_numbers,
            font_size: prefs.editor_font_size,
            ..Default::default()
        };

        let mut app = Self {
            _rt: rt,
            cmd_tx,
            ev_rx,
            other_windows: OtherWindows::new(
                &site_store,
                &custom_cmd_store,
                sites_error.is_none(),
                commands_error.is_none(),
            ),
            site_store,
            custom_cmd_store,
            vault,
            site_dialogs: SiteDialogs::default(),
            prefs_file,
            applied_theme: prefs.theme,
            tabs: vec![first_tab],
            active_tab: 0,
            active_pane: match prefs.view_mode {
                ViewMode::Commander => ActivePane::Local,
                ViewMode::Explorer => ActivePane::Remote,
            },
            bottom_tab_queue: true,
            log_level_filter: None,
            commander_split_ratio: 0.5,
            local_tree_width: 190.0,
            remote_tree_width: 190.0,
            transfer_options: stored_transfer_options(&prefs),
            prefs,
            logs: vec![LogEntry {
                time: Local::now(),
                level: LogLevel::Info,
                message: "RustSCP ready. Select a saved site or open New Session to connect."
                    .into(),
            }],
            drives: list_windows_drives(),
            typeahead_open: false,
            typeahead_query: String::new(),
            typeahead_just_opened: false,
            focus_local_path: false,
            focus_remote_path: false,
            focus_local_filter: false,
            focus_remote_filter: false,
            dragging_from: None,
            drag_out: DragOut::default(),
            login_form,
            pending_hostkeys: VecDeque::new(),
            pending_auth: VecDeque::new(),
            error_messages: Vec::new(),
            watch_errors: WatchErrors::default(),
            edited,
            failed_edits: Vec::new(),
            waiting_edits: BTreeMap::new(),
            endings: Vec::new(),
            kept_edits: HashSet::new(),
            quit_confirmed: false,
            raw_keys: RawKeys::default(),
            keyboard: KeyboardRouter::default(),
            local_geometry: PaneGeometry::default(),
            remote_geometry: PaneGeometry::default(),
            command_line: String::new(),
            command_line_history: Vec::new(),
            command_line_cursor: None,
            focus_command_line: false,
            prefs_snapshot: None,
            copy_confirm: CopyConfirmState::default(),
            pending_transfer: None,
            fg_runs: Vec::new(),
            reports: Vec::new(),
            saved_queues,
            saved_dialogs: SavedQueueDialogs::default(),
            notices: Notices::new(),
            power: PowerPlan::new(
                &audit_dir.clone().unwrap_or_else(SiteStore::default_config_dir),
                is_audit,
            ),
            overwrite_prompt: OverwritePromptState::default(),
            fg_progress: ForegroundProgressState::default(),
            kutd_dialog: KeepUpToDateDialogState::default(),
            delete_confirm: DeleteConfirmState::default(),
            pending_delete: None,
            find_dialog: FindDialogState::default(),
            bookmarks_dialog: BookmarksDialogState::default(),
            genurl_dialog: GenerateUrlDialogState::default(),
            prefs_dialog: PreferencesDialogState::default(),
            sync_dialog: SyncDialogState::default(),
            multi_editor,
            props_dialog: PropertiesDialogState::default(),
            console_dialog: ConsoleDialogState::default(),
            command_runs: Vec::new(),
            remote_work: Vec::new(),
            other_work: 0,
            sync_profiles: SyncProfiles::new(match &audit_dir {
                Some(dir) => dir.join("audit_sync_profiles.json"),
                None => rscp_storage::SyncProfileStore::default_path(),
            }),
            transfer_opts_dialog: TransferOptionsDialogState::default(),
            select_mask_dialog: SelectMaskDialogState::default(),
            custom_cmds_dialog: CustomCommandsDialogState::default(),
            custom_cmd_prompt: CustomCmdPromptState::default(),
            custom_cmd_prompt_tab_id: None,
            custom_cmd_prompt_server: None,
            custom_cmd_prompt_show_results: true,
            custom_cmd_prompt_remote: true,
            server_info_dialog: ServerInfoDialogState::default(),
            cleanup_dialog: CleanupDialogState::default(),
            input_dialog: PromptInputDialog::default(),
            about_open: false,
            force_close_confirmed: false,
            audit: audit_dir.map(|dir| AuditRunner {
                dir,
                step: 0,
                frames_in_step: 0,
                waiting_screenshot: false,
                configured_step: None,
            }),
            audit_context_menu_showcase: false,
            audit_edits: Vec::new(),
        };

        let knows_sites = sites_error.is_none();
        for (what, error) in [
            (init_txt.err_sites_unreadable, sites_error),
            (init_txt.err_commands_unreadable, commands_error),
        ] {
            if let Some(error) = error {
                app.tell_unreadable_file(what, &error);
            }
        }
        if is_audit {
            app.seed_audit_demo_data();
        } else {
            app.send_configure_logging();
            app.tell_errors_of_last_run();
            if auto_site.is_none() {
                let _ = app.cmd_tx.send(UiCommand::FindSavedQueues);
            }
            if let Some(site_name) = auto_site.filter(|_| knows_sites) {
                app.open_requested_site(&site_name);
            }
        }

        app
    }

    /// Logs in to the site of `--site`, which desktop shortcuts have.
    fn open_requested_site(&mut self, name: &str) {
        let Some(entry) = self.site_store.find_by_name(name).cloned() else {
            let txt = UiText::for_lang(self.prefs.lang);
            let message = format!("{} {name}", txt.err_site_not_found);
            self.push_log(LogLevel::Warn, message.clone());
            self.login_form.open = true;
            self.login_form.set_status_err(message);
            return;
        };
        let is_named_so = |site: &&SiteEntry| site.name.to_lowercase() == name.trim().to_lowercase();
        let same: Vec<_> = self.site_store.list().iter().filter(is_named_so).collect();
        if same.len() > 1 {
            // Shortcuts of older versions do not have the folder.
            let names: Vec<_> = same.iter().map(|site| site.full_name()).collect();
            let message = format!(
                "More than one site is named '{name}': {}. Opening '{}'.",
                names.join(", "),
                entry.full_name()
            );
            self.push_log(LogLevel::Warn, message);
        }
        self.login_form.load_site(&entry, &self.vault);
        self.login_form.open = false;
        match entry.to_session_config(&self.vault) {
            Ok(cfg) => self.open_session(Some(entry.id), cfg, None),
            Err(_) => self.run_login_task(LoginTask::Connect),
        }
    }

    fn seed_audit_demo_data(&mut self) {
        let now = SystemTime::now();
        let ago = |secs: u64| Some(now.checked_sub(Duration::from_secs(secs)).unwrap_or(now));

        // 4 realistic sites under Production & Staging
        let prod_web_cfg = SessionConfig {
            name: "prod-eu-01 (Web)".into(),
            protocol: Protocol::Sftp,
            host: "prod-eu-01.example.com".into(),
            port: 22,
            username: "deploy".into(),
            auth: AuthMethod::Password("demo-password".into()),
            initial_remote_dir: Some("/var/www/production".into()),
            initial_local_dir: Some(PathBuf::from(r"C:\Projects\rustscp-web")),
            ssh_tunnel: Some(SshTunnelConfig {
                enabled: true,
                host: "bastion.example.com".into(),
                port: 2222,
                username: "jumpuser".into(),
                auth: AuthMethod::Agent,
            }),
            note: "Primary European production node behind SSH bastion.".into(),
            ..Default::default()
        };
        let prod_s3_cfg = SessionConfig {
            name: "prod-assets-s3".into(),
            protocol: Protocol::S3,
            host: "s3.eu-central-1.amazonaws.com".into(),
            port: 443,
            username: "AKIAIOSFODNN7EXAMPLE".into(),
            s3_region: Some("eu-central-1".into()),
            s3_bucket: Some("company-prod-assets".into()),
            ..Default::default()
        };
        let staging_api_cfg = SessionConfig {
            name: "staging-api-02".into(),
            protocol: Protocol::Sftp,
            host: "10.24.8.15".into(),
            port: 22,
            username: "ubuntu".into(),
            ..Default::default()
        };
        let staging_ftp_cfg = SessionConfig {
            name: "staging-cdn-ftps".into(),
            protocol: Protocol::FtpsExplicit,
            host: "cdn-staging.example.com".into(),
            port: 21,
            username: "cdnuser".into(),
            ..Default::default()
        };

        let mut prod_web_site =
            SiteEntry::from_config(&prod_web_cfg, "Production", &self.vault).unwrap();
        prod_web_site.bookmarks = vec![
            "/var/www/production".into(),
            "/var/www/production/releases".into(),
            "/etc/nginx/sites-enabled".into(),
            "/var/log/nginx".into(),
        ];
        let prod_site_id = prod_web_site.id;

        let _ = self.site_store.upsert(prod_web_site.clone());
        for (cfg, folder) in [
            (&prod_s3_cfg, "Production"),
            (&staging_api_cfg, "Staging"),
            (&staging_ftp_cfg, "Staging"),
        ] {
            if let Ok(entry) = SiteEntry::from_config(cfg, folder, &self.vault) {
                let _ = self.site_store.upsert(entry);
            }
        }

        // Preload Login form with the primary production site
        self.login_form.load_site(&prod_web_site, &self.vault);
        self.login_form.proxy_kind = ProxyKind::None;
        self.login_form.open = true;

        // Seed connected primary tab
        let tab = &mut self.tabs[0];
        tab.site_id = Some(prod_site_id);
        tab.config = Some(prod_web_cfg.clone());
        tab.last_config = Some(prod_web_cfg);
        tab.title = "deploy@prod-eu-01.example.com".into();
        tab.protocol_label = "SFTP".into();
        tab.host_display = "prod-eu-01.example.com:22".into();
        tab.username = "deploy".into();
        tab.connected = true;
        tab.was_connected = true;
        tab.connected_at = Some(Instant::now());
        tab.security_info = Some("SSH-2.0 (ssh-ed25519 / chacha20-poly1305)".into());

        // Realistic Local entries
        tab.local_dir = PathBuf::from(r"C:\Projects\rustscp-web");
        tab.local_path_input = r"C:\Projects\rustscp-web".into();
        tab.local_entries = vec![
            RemoteEntry {
                name: "assets".into(),
                full_path: r"C:\Projects\rustscp-web\assets".into(),
                kind: EntryKind::Directory,
                size: 0,
                modified: ago(3_600),
                permissions: Some(FilePermissions::new(0o755)),
                owner: Some("Admin".into()),
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "src".into(),
                full_path: r"C:\Projects\rustscp-web\src".into(),
                kind: EntryKind::Directory,
                size: 0,
                modified: ago(1_800),
                permissions: Some(FilePermissions::new(0o755)),
                owner: Some("Admin".into()),
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "Cargo.toml".into(),
                full_path: r"C:\Projects\rustscp-web\Cargo.toml".into(),
                kind: EntryKind::File,
                size: 2_480,
                modified: ago(900),
                permissions: Some(FilePermissions::new(0o644)),
                owner: Some("Admin".into()),
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "server.rs".into(),
                full_path: r"C:\Projects\rustscp-web\server.rs".into(),
                kind: EntryKind::File,
                size: 48_920,
                modified: ago(420),
                permissions: Some(FilePermissions::new(0o644)),
                owner: Some("Admin".into()),
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "deploy.sh".into(),
                full_path: r"C:\Projects\rustscp-web\deploy.sh".into(),
                kind: EntryKind::File,
                size: 3_140,
                modified: ago(7_200),
                permissions: Some(FilePermissions::new(0o755)),
                owner: Some("Admin".into()),
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "release-v2.4.tar.gz".into(),
                full_path: r"C:\Projects\rustscp-web\release-v2.4.tar.gz".into(),
                kind: EntryKind::File,
                size: 30_198_988,
                modified: ago(180),
                permissions: Some(FilePermissions::new(0o644)),
                owner: Some("Admin".into()),
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "hero-banner.png".into(),
                full_path: r"C:\Projects\rustscp-web\hero-banner.png".into(),
                kind: EntryKind::File,
                size: 842_150,
                modified: ago(86_400),
                permissions: Some(FilePermissions::new(0o644)),
                owner: Some("Admin".into()),
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "README.md".into(),
                full_path: r"C:\Projects\rustscp-web\README.md".into(),
                kind: EntryKind::File,
                size: 6_410,
                modified: ago(172_800),
                permissions: Some(FilePermissions::new(0o644)),
                owner: Some("Admin".into()),
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            },
        ];
        tab.local_selected.insert(3); // server.rs

        // Realistic Remote entries at /var/www/production
        tab.remote_dir = "/var/www/production".into();
        tab.remote_path_input = "/var/www/production".into();
        tab.remote_entries = vec![
            RemoteEntry {
                name: "config".into(),
                full_path: "/var/www/production/config".into(),
                kind: EntryKind::Directory,
                size: 0,
                modified: ago(14_400),
                permissions: Some(FilePermissions::new(0o755)),
                owner: Some("deploy".into()),
                group: Some("www-data".into()),
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "releases".into(),
                full_path: "/var/www/production/releases".into(),
                kind: EntryKind::Directory,
                size: 0,
                modified: ago(3_600),
                permissions: Some(FilePermissions::new(0o755)),
                owner: Some("deploy".into()),
                group: Some("www-data".into()),
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "uploads".into(),
                full_path: "/var/www/production/uploads".into(),
                kind: EntryKind::Directory,
                size: 0,
                modified: ago(600),
                permissions: Some(FilePermissions::new(0o775)),
                owner: Some("www-data".into()),
                group: Some("www-data".into()),
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "current".into(),
                full_path: "/var/www/production/current".into(),
                kind: EntryKind::Symlink,
                size: 13,
                modified: ago(3_600),
                permissions: Some(FilePermissions::new(0o777)),
                owner: Some("deploy".into()),
                group: Some("www-data".into()),
                symlink_target: Some("releases/v2.4".into()),
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "Cargo.toml".into(),
                full_path: "/var/www/production/Cargo.toml".into(),
                kind: EntryKind::File,
                size: 2_412,
                modified: ago(5_400),
                permissions: Some(FilePermissions::new(0o644)),
                owner: Some("deploy".into()),
                group: Some("www-data".into()),
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "server.rs".into(),
                full_path: "/var/www/production/server.rs".into(),
                kind: EntryKind::File,
                size: 47_616,
                modified: ago(2_400),
                permissions: Some(FilePermissions::new(0o644)),
                owner: Some("deploy".into()),
                group: Some("www-data".into()),
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "backup-2026.tar.gz".into(),
                full_path: "/var/www/production/backup-2026.tar.gz".into(),
                kind: EntryKind::File,
                size: 154_618_822,
                modified: ago(43_200),
                permissions: Some(FilePermissions::new(0o640)),
                owner: Some("deploy".into()),
                group: Some("www-data".into()),
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "banner.png".into(),
                full_path: "/var/www/production/banner.png".into(),
                kind: EntryKind::File,
                size: 628_940,
                modified: ago(86_400),
                permissions: Some(FilePermissions::new(0o644)),
                owner: Some("www-data".into()),
                group: Some("www-data".into()),
                symlink_target: None,
                time_precision: Default::default(),
            },
        ];
        tab.remote_selected.insert(5); // server.rs

        // Remote Explorer tree nodes
        let mk_dir = |name: &str, full_path: &str| RemoteEntry {
            name: name.into(),
            full_path: full_path.into(),
            kind: EntryKind::Directory,
            size: 0,
            modified: ago(3_600),
            permissions: Some(FilePermissions::new(0o755)),
            owner: Some("root".into()),
            group: Some("root".into()),
            symlink_target: None,
            time_precision: Default::default(),
        };
        tab.remote_tree.insert(
            "/".into(),
            vec![
                mk_dir("etc", "/etc"),
                mk_dir("home", "/home"),
                mk_dir("var", "/var"),
            ],
        );
        tab.remote_tree.insert(
            "/etc".into(),
            vec![mk_dir("nginx", "/etc/nginx"), mk_dir("systemd", "/etc/systemd")],
        );
        tab.remote_tree
            .insert("/home".into(), vec![mk_dir("deploy", "/home/deploy")]);
        tab.remote_tree.insert(
            "/var".into(),
            vec![mk_dir("log", "/var/log"), mk_dir("www", "/var/www")],
        );
        tab.remote_tree.insert(
            "/var/www".into(),
            vec![
                mk_dir("production", "/var/www/production"),
                mk_dir("staging", "/var/www/staging"),
            ],
        );
        tab.remote_tree.insert(
            "/var/www/production".into(),
            vec![
                mk_dir("config", "/var/www/production/config"),
                mk_dir("releases", "/var/www/production/releases"),
                mk_dir("uploads", "/var/www/production/uploads"),
            ],
        );
        for p in ["/", "/var", "/var/www", "/var/www/production"] {
            tab.remote_tree_expanded.insert(p.to_string());
        }

        // Realistic 3 Transfer Queue items
        tab.queue_items = demo_queue_items();

        // Add a second tab so the Session Tab Bar looks realistic
        let mut second_tab = SessionTab::new("staging-api-02".into(), "SFTP".into());
        second_tab.host_display = "10.24.8.15:22".into();
        second_tab.username = "ubuntu".into();
        second_tab.connected = true;
        second_tab.remote_dir = "/srv/api".into();
        second_tab.remote_path_input = "/srv/api".into();
        self.tabs.push(second_tab);

        // Realistic Session Logs
        self.logs = vec![
            LogEntry {
                time: Local::now(),
                level: LogLevel::Info,
                message: "Connecting to SFTP (prod-eu-01.example.com:22) via bastion.example.com:2222..."
                    .into(),
            },
            LogEntry {
                time: Local::now(),
                level: LogLevel::Success,
                message: "Host key verified (ssh-ed25519 SHA256:9xK3mP2vR7qW8nL4tB6yC1dF5hJ0aE).".into(),
            },
            LogEntry {
                time: Local::now(),
                level: LogLevel::Success,
                message: "Connected to prod-eu-01.example.com:22. Remote directory: /var/www/production".into(),
            },
            LogEntry {
                time: Local::now(),
                level: LogLevel::Info,
                message: "Uploading release-v2.4.tar.gz (resume .filepart enabled, 12.4 MB/s)...".into(),
            },
            LogEntry {
                time: Local::now(),
                level: LogLevel::Warn,
                message: "Server latency spike detected (480 ms); keepalive probe active.".into(),
            },
            LogEntry {
                time: Local::now(),
                level: LogLevel::Error,
                message: "Permission denied reading /var/www/production/.env (skipped).".into(),
            },
        ];

        // Sample Sync Checklist items
        let checklist = vec![
            SyncChecklistItem {
                relative_path: "server.rs".into(),
                is_dir: false,
                kind: SyncActionKind::UploadUpdate,
                local_size: Some(48_920),
                remote_size: Some(47_616),
                local_mtime: ago(420),
                remote_mtime: ago(2_400),
                selected: true,
            },
            SyncChecklistItem {
                relative_path: "Cargo.toml".into(),
                is_dir: false,
                kind: SyncActionKind::UploadUpdate,
                local_size: Some(2_480),
                remote_size: Some(2_412),
                local_mtime: ago(900),
                remote_mtime: ago(5_400),
                selected: true,
            },
            SyncChecklistItem {
                relative_path: "deploy.sh".into(),
                is_dir: false,
                kind: SyncActionKind::UploadNew,
                local_size: Some(3_140),
                remote_size: None,
                local_mtime: ago(7_200),
                remote_mtime: None,
                selected: true,
            },
            SyncChecklistItem {
                relative_path: "config/nginx-legacy.conf".into(),
                is_dir: false,
                kind: SyncActionKind::DeleteRemote,
                local_size: None,
                remote_size: Some(1_840),
                local_mtime: None,
                remote_mtime: ago(86_400),
                selected: false,
            },
        ];
        let tab = &self.tabs[0];
        self.sync_dialog.owner_tab_id = Some(tab.id);
        self.sync_dialog.checklist = Some(SyncChecklist::new(
            SyncScope {
                tab_id: tab.id,
                local_root: tab.local_dir.clone(),
                remote_root: tab.remote_dir.clone(),
                options: self.sync_dialog.options(&self.transfer_options),
            },
            ServerIdentity::new(&tab.config.clone().unwrap_or_default(), None),
            checklist,
        ));
        self.sync_dialog.status = Some("Found 4 differences between local and remote.".into());

        // Sample Find Files results
        self.find_dialog.mask = "*.rs; *.toml".into();
        self.find_dialog.search_path = "/var/www/production".into();
        self.find_dialog.results = vec![
            RemoteEntry {
                name: "server.rs".into(),
                full_path: "/var/www/production/server.rs".into(),
                kind: EntryKind::File,
                size: 47_616,
                modified: ago(2_400),
                permissions: Some(FilePermissions::new(0o644)),
                owner: Some("deploy".into()),
                group: Some("www-data".into()),
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "Cargo.toml".into(),
                full_path: "/var/www/production/Cargo.toml".into(),
                kind: EntryKind::File,
                size: 2_412,
                modified: ago(5_400),
                permissions: Some(FilePermissions::new(0o644)),
                owner: Some("deploy".into()),
                group: Some("www-data".into()),
                symlink_target: None,
                time_precision: Default::default(),
            },
            RemoteEntry {
                name: "routes.rs".into(),
                full_path: "/var/www/production/releases/v2.4/src/routes.rs".into(),
                kind: EntryKind::File,
                size: 18_304,
                modified: ago(3_600),
                permissions: Some(FilePermissions::new(0o644)),
                owner: Some("deploy".into()),
                group: Some("www-data".into()),
                symlink_target: None,
                time_precision: Default::default(),
            },
        ];
        self.find_dialog.selected_idx = Some(0);
    }

    fn configure_audit_step(&mut self, step: usize) {
        // Reset transient dialogs first
        self.login_form.open = false;
        self.login_form.advanced_open = false;
        self.pending_hostkeys.clear();
        self.pending_auth.clear();
        self.prefs.show_command_line = false;
        self.prefs.show_local_tree = false;
        self.prefs.show_remote_tree_commander = false;
        self.copy_confirm.open = false;
        self.delete_confirm.open = false;
        self.sync_dialog.open = false;
        self.reset_audit_profile();
        self.props_dialog.open = false;
        self.find_dialog.open = false;
        self.bookmarks_dialog.open = false;
        self.genurl_dialog.open = false;
        self.prefs_dialog.open = false;
        self.site_dialogs = SiteDialogs::default();
        self.multi_editor.open = false;
        self.fg_progress.open = false;
        self.kutd_dialog.open = false;
        self.fg_progress.progress = None;
        self.overwrite_prompt.queue.clear();
        self.console_dialog.open = false;
        self.command_runs.clear();
        self.remote_work.clear();
        self.transfer_opts_dialog.open = false;
        self.select_mask_dialog.open = false;
        self.custom_cmds_dialog.open = false;
        self.custom_cmd_prompt.open = false;
        self.server_info_dialog.open = false;
        self.cleanup_dialog.open = false;
        self.input_dialog.open = false;
        self.about_open = false;
        self.audit_context_menu_showcase = false;
        self.failed_edits.clear();
        self.endings.clear();
        self.reports.clear();
        self.saved_dialogs = SavedQueueDialogs::default();
        self.power.reset();
        self.audit_edits.clear();
        self.active_tab = 0;
        if let Some(tab) = self.tabs.first_mut() {
            tab.connected = true;
            tab.recycle_bin = None;
            tab.console = TabConsole::default();
            for item in &mut tab.queue_items {
                item.reconnecting = None;
            }
        }
        self.bottom_tab_queue = true;
        self.prefs.show_queue_panel = true;

        match step {
            0 => {
                // 01_login_dialog.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                self.login_form.open = true;
            }
            1 => {
                // 02_advanced_site_settings.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                self.login_form.open = true;
                self.login_form.advanced_open = true;
                self.login_form.advanced_category = AdvancedCategory::Tunnel;
            }
            2 => {
                // 03_commander_dual_pane.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                self.active_pane = ActivePane::Remote;
            }
            3 => {
                // 04_explorer_tree_mode.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Explorer;
                self.active_pane = ActivePane::Remote;
            }
            4 => {
                // 05_copy_confirm_dialog.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                self.active_pane = ActivePane::Local;
                self.pending_transfer = Some(PendingTransfer {
                    tab_id: self.tabs.first().map_or_else(Uuid::nil, |t| t.id),
                    server: None,
                    is_upload: true,
                    is_move: false,
                    items: Vec::new(),
                    options: TransferOptions {
                        speed_limit_bps: Some(500 * 1024),
                        mask: FileMask::parse("*.rs; *.toml | target/"),
                        ..Default::default()
                    },
                });
                self.copy_confirm = CopyConfirmState {
                    open: true,
                    is_upload: true,
                    is_move: false,
                    source_summary: "Upload 'server.rs' (47.8 KB) to remote directory:".into(),
                    target: "/var/www/production/*.*".into(),
                    background: true,
                    open_transfer_settings: false,
                    save_settings: false,
                    just_opened: false,
                };
            }
            5 => {
                // 06_synchronize_checklist.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                self.sync_dialog.open = true;
            }
            6 => {
                // 07_properties_and_find.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                if let Some(entry) = self.tabs.first().and_then(|t| t.remote_entries.get(5)) {
                    self.props_dialog.open_for_entries(true, &[entry]);
                }
                self.props_dialog.checksum_result = Some(
                    "SHA256: 7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"
                        .into(),
                );
                self.find_dialog.open = true;
            }
            7 => {
                // 08_dark_theme_vi.png
                self.prefs.theme = UiTheme::WindowsDark;
                self.prefs.lang = Lang::Vi;
                self.prefs.view_mode = ViewMode::Commander;
                self.active_pane = ActivePane::Remote;
            }
            8 => {
                // 09_context_menu_icons.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                self.active_pane = ActivePane::Remote;
                self.audit_context_menu_showcase = true;
            }
            9 => {
                // 10_delete_confirm_dialog.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                self.active_pane = ActivePane::Remote;
                self.delete_confirm = DeleteConfirmState {
                    open: true,
                    is_remote: true,
                    use_trash: false,
                    bin: None,
                    item_names: vec![
                        "/home/gateway/core.104509".into(),
                        "/home/gateway/core.104531".into(),
                        "/home/gateway/core.104558".into(),
                        "/home/gateway/core.104584".into(),
                        "/home/gateway/core.104607".into(),
                        "/home/gateway/core.104632".into(),
                        "/home/gateway/core.104659".into(),
                    ],
                };
            }
            10 => {
                // 11_preferences_and_transfer.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                self.prefs_dialog.open = true;
                self.open_transfer_options();
            }
            11 => {
                // 12_bookmarks_and_genurl.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                self.bookmarks_dialog.open = true;
                self.bookmarks_dialog.manual_path = "/var/www/production".into();
                self.bookmarks_dialog.selected = Some("/var/www/production".into());
                self.genurl_dialog.open_with(
                    "sftp://deploy@prod-eu-01.example.com:22/var/www/production/".into(),
                    "open sftp://deploy@prod-eu-01.example.com:22/\ncd /var/www/production\nput -resume release-v2.4.tar.gz\nexit".into(),
                );
            }
            12 => {
                // 13_console_and_editor.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                self.show_audit_commands(false);
                let orig_code = concat!(
                    "use std::net::SocketAddr;\n",
                    "use tokio::net::TcpListener;\n",
                    "\n",
                    "#[tokio::main]\n",
                    "async fn main() -> anyhow::Result<()> {\n",
                    "    let addr: SocketAddr = \"0.0.0.0:8080\".parse()?;\n",
                    "    let listener = TcpListener::bind(addr).await?;\n",
                    "    tracing::info!(\"listening on {}\", addr);\n",
                    "    loop {\n",
                    "        let (_socket, peer) = listener.accept().await?;\n",
                    "        tracing::debug!(\"accepted connection from {}\", peer);\n",
                    "    }\n",
                    "}\n",
                );
                let first_tab_id = self.tabs.first().map(|t| t.id).unwrap_or_else(Uuid::nil);
                self.multi_editor.docs.clear();
                self.multi_editor.open_or_focus_doc(EditorFile {
                    tab_id: first_tab_id,
                    reload: None,
                    origin: DocOrigin::Remote(ServerIdentity {
                        protocol: Protocol::Sftp,
                        host: "prod-eu-01.example.com".into(),
                        port: 22,
                        username: "deploy".into(),
                        scope: String::new(),
                    }),
                    path: "/var/www/production/server.rs".into(),
                    content: orig_code.into(),
                    encoding: EditorEncoding::Utf8,
                    use_crlf: false,
                    truncated: false,
                });
                if let Some(doc) = self.multi_editor.docs.first_mut() {
                    doc.content = orig_code.replace("8080", "8443");
                    doc.dirty = true;
                }
            }
            13 => {
                // 14_hostkey_warning.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                let (tx, rx) = tokio::sync::oneshot::channel();
                // See below.
                std::mem::forget(rx);
                self.pending_hostkeys.push_back(HostKeyPrompt {
                    info: rscp_core::HostKeyInfo {
                        host: "prod-eu-01.example.com".into(),
                        port: 22,
                        algorithm: "ssh-ed25519".into(),
                        sha256_fingerprint:
                            "SHA256:4x8K9mP2vQ7nL1cR5tY0wZ3jB6hF8dG2aS9eM4uN1pQ".into(),
                        key_base64:
                            "AAAAC3NzaC1lZDI1NTE5AAAAIMockAuditPublicKeyDataForRustSCP".into(),
                    },
                    previous_fingerprint: None,
                    responder: tx,
                });
            }
            14 => {
                // 15_input_about_and_log.png
                self.prefs.theme = UiTheme::WinScpLight;
                self.prefs.lang = Lang::En;
                self.prefs.view_mode = ViewMode::Commander;
                self.active_pane = ActivePane::Remote;
                let first_tab_id = self.tabs.first().map(|t| t.id).unwrap_or_else(Uuid::nil);
                if let Some(tab) = self.tabs.first_mut() {
                    tab.connected = false;
                }
                self.bottom_tab_queue = false;
                let txt = UiText::for_lang(self.prefs.lang);
                self.input_dialog = PromptInputDialog {
                    open: true,
                    just_opened: false,
                    tab_id: first_tab_id,
                    server: None,
                    title: txt.act_new_directory.to_string(),
                    label: format!("{}:", txt.act_new_directory),
                    value: "release-v2.5".into(),
                    secondary_label: None,
                    secondary_value: String::new(),
                    kind: PromptKind::MkdirRemote,
                };
                self.about_open = true;
            }
            15 => {
                // 16_auth_prompt_and_command_line.png
                self.active_pane = ActivePane::Remote;
                self.prefs.show_command_line = true;
                self.command_line = "tar xzf backup-2026.tar.gz".into();
                let (tx, rx) = tokio::sync::oneshot::channel();
                // Nobody answers in the audit; a closed channel would drop the prompt.
                std::mem::forget(rx);
                self.pending_auth.push_back(AuthPrompt {
                    request: rscp_core::AuthPromptRequest {
                        kind: rscp_core::AuthPromptKind::KeyboardInteractive,
                        host: "prod-eu-01.example.com".into(),
                        port: 22,
                        username: "deploy".into(),
                        instructions: "Two-factor authentication is required.".into(),
                        fields: vec![rscp_core::AuthPromptField {
                            label: "Verification code:".into(),
                            echo: true,
                        }],
                        attempt: 1,
                    },
                    answers: vec!["482913".into()],
                    just_opened: false,
                    responder: tx,
                });
            }
            16 => {
                // 17_changed_hostkey_and_trees.png
                self.prefs.show_local_tree = true;
                self.prefs.show_remote_tree_commander = true;
                let (tx, rx) = tokio::sync::oneshot::channel();
                // See below.
                std::mem::forget(rx);
                self.pending_hostkeys.push_back(HostKeyPrompt {
                    info: rscp_core::HostKeyInfo {
                        host: "prod-eu-01.example.com".into(),
                        port: 22,
                        algorithm: "ssh-ed25519".into(),
                        sha256_fingerprint:
                            "SHA256:4x8K9mP2vQ7nL1cR5tY0wZ3jB6hF8dG2aS9eM4uN1pQ".into(),
                        key_base64: String::new(),
                    },
                    previous_fingerprint: Some(
                        "SHA256:9xK3mP2vR7qW8nL4tB6yC1dF5hJ0aEoT3sU7iG2kM5w".into(),
                    ),
                    responder: tx,
                });
            }
            17 => {
                // 18_edited_file_not_uploaded.png
                self.audit_edits = self.sample_edits();
                self.failed_edits = self
                    .sample_edits()
                    .into_iter()
                    .map(|edit| FailedEdit {
                        server: edit.server,
                        remote_path: edit.file.remote_path,
                        local_path: edit.file.local_path,
                        error: "Permission denied: open for writing".into(),
                        damaged: edit.file.server_copy_damaged,
                    })
                    .collect();
            }
            18 => {
                // 19_changes_not_uploaded.png
                self.prefs.theme = UiTheme::WindowsDark;
                self.prefs.lang = Lang::Vi;
                self.audit_edits = self.sample_edits();
                self.show_audit_ending(EndAction::Quit, false);
            }
            19..=22 => {
                // 20_master_password.png to 23_export_sites.png
                let vietnamese = step % 2 == 0;
                self.prefs.theme =
                    if vietnamese { UiTheme::WindowsDark } else { UiTheme::WinScpLight };
                self.prefs.lang = if vietnamese { Lang::Vi } else { Lang::En };
                self.login_form.open = true;
                self.show_audit_site_dialog(step - 19);
            }
            23..=42 => self.show_audit_transfer_dialog(step - 23),
            _ => {}
        }
    }

    /// 24_unfinished_transfers.png to 43_name_of_a_profile.png
    fn show_audit_transfer_dialog(&mut self, which: usize) {
        let vietnamese = which % 2 == 1;
        self.prefs.theme = if vietnamese { UiTheme::WindowsDark } else { UiTheme::WinScpLight };
        self.prefs.lang = if vietnamese { Lang::Vi } else { Lang::En };
        self.multi_editor.docs.clear();
        let tab_id = self.tabs[0].id;
        let sample = |document: &str, encoding| EditorFile {
            tab_id,
            reload: None,
            origin: DocOrigin::Local,
            path: r"C:\Projects\rustscp-web\notes.txt".into(),
            content: document.into(),
            encoding,
            use_crlf: false,
            truncated: false,
        };
        match which {
            0 => {
                self.show_audit_remote_work();
                self.show_audit_ending(EndAction::Disconnect(tab_id), false);
            }
            1 => {
                self.show_audit_remote_work();
                self.multi_editor.open_or_focus_doc(sample("old", EditorEncoding::Utf8));
                self.multi_editor.docs[0].content = "new".into();
                self.multi_editor.docs[0].dirty = true;
                self.multi_editor.open = false;
                self.show_audit_ending(EndAction::Quit, false);
            }
            2 => {
                self.audit_edits = self.sample_edits();
                self.show_audit_ending(EndAction::CloseTabs(vec![tab_id]), true);
            }
            3 => self.show_audit_upload_wait(EndAction::Quit),
            4 => self.show_audit_report(),
            5 => {
                let reason = "Connection lost: the server has not responded for 15 seconds";
                let item = &mut self.tabs[0].queue_items[0];
                item.reconnecting = Some(reason.into());
                self.fg_progress = ForegroundProgressState {
                    open: true,
                    tab_id: Some(tab_id),
                    item_id: Some(item.id),
                    started_at: Some(Instant::now()),
                    position: 3,
                    count: 50,
                    run_bytes: 1_284_505_600,
                    progress: Some(rscp_core::TransferProgress {
                        item_id: item.id,
                        direction: TransferDirection::Upload,
                        source: item.source.clone(),
                        destination: item.destination.clone(),
                        bytes_transferred: item.bytes_transferred,
                        total_bytes: item.total_bytes,
                        speed_bps: 0,
                        eta_secs: None,
                        status: TransferStatus::Running,
                        error: None,
                        reconnecting: Some(reason.into()),
                    }),
                    ..Default::default()
                };
            }
            6 => {
                let (tx, rx) = tokio::sync::oneshot::channel();
                // A closed channel would take the question away.
                std::mem::forget(rx);
                self.overwrite_prompt.queue.push_back(crate::messages::OverwritePromptRequest {
                    tab_id,
                    kind: crate::messages::OverwritePromptKind::Transfer,
                    query: rscp_core::OverwriteQuery {
                        direction: TransferDirection::Upload,
                        source_path: r"C:\Projects\rustscp-web\server.rs".into(),
                        dest_path: "/backup-bucket/server.rs".into(),
                        source_size: 48_920,
                        dest_size: 0,
                        source_mtime: Some(SystemTime::now()),
                        dest_mtime: None,
                        dest_unknown: true,
                    },
                    responder: tx,
                });
            }
            7 => {
                let text = "caf\u{e9}\n";
                self.multi_editor.open_or_focus_doc(sample(text, EditorEncoding::Windows1252));
                self.multi_editor.docs[0].content += "Tiếng Việt\n";
                let refused = self.multi_editor.save_active();
                debug_assert!(refused.is_none());
            }
            9 | 10 => self.show_audit_synchronization(which == 10),
            11 => self.show_audit_commands(true),
            12 => self.show_audit_stopped_synchronization(),
            13 | 14 => self.show_audit_saved_queues(which == 14),
            15 => self.show_audit_countdown(),
            16 => {
                self.login_form.open = true;
                self.login_form.advanced_open = true;
                self.login_form.advanced_category = AdvancedCategory::RecycleBin;
                self.login_form.recycle_bin_path = "/home/deploy/.recycle-bin".into();
                self.login_form.recycle_deleted = true;
            }
            17 => self.show_audit_deletion(),
            18 | 19 => self.show_audit_profile(which == 19),
            _ => {
                self.prefs_dialog.open = true;
                self.prefs_dialog.page = PrefsPage::SecurityStorage;
                self.show_audit_unprotected_copies();
            }
        }
    }

    fn show_audit_synchronization(&mut self, is_comparison: bool) {
        let progress = if is_comparison {
            let dir = "/var/www/production/releases/v2.4/assets".into();
            SyncProgress {
                dir: Some(ScannedDir::Remote(dir)),
                ..Default::default()
            }
        } else {
            SyncProgress {
                item: Some(SyncItemStart {
                    number: 2,
                    total: 3,
                    kind: SyncActionKind::UploadUpdate,
                    is_dir: false,
                    path: r"C:\Projects\rustscp-web\server.rs".into(),
                }),
                bytes: Some((31_744, 48_920)),
                ..Default::default()
            }
        };
        self.sync_dialog.open = true;
        let txt = UiText::for_lang(self.prefs.lang);
        self.sync_dialog.show_audit_work(is_comparison, progress, txt);
    }

    fn sample_edits(&self) -> Vec<PendingEdit> {
        let config = self.tabs[0].config.clone().unwrap_or_default();
        let dir = r"C:\Users\deploy\AppData\Local\Temp\rustscp-edit-Xy12Zq\5f0c7d1e-93ab-4c62-8d57-0a1b2c3d4e5f";
        [
            ("nginx.conf", EditedFileState::Failed("Permission denied".into()), true),
            ("server.rs", EditedFileState::Uploading, false),
        ]
        .map(|(name, state, server_copy_damaged)| PendingEdit {
            server: ServerIdentity::new(&config, None),
            connected: true,
            file: EditedFile {
                local_path: Path::new(dir).join(name),
                remote_path: format!("/var/www/production/{name}"),
                state,
                server_copy_damaged,
            },
        })
        .into()
    }

    fn process_audit_pre_frame(&mut self, ctx: &egui::Context) -> bool {
        let Some(audit) = self.audit.as_mut() else {
            return false;
        };

        if audit.waiting_screenshot {
            let captured = ctx.input(|i| {
                i.events.iter().find_map(|ev| match ev {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                })
            });

            if let Some(color_image) = captured {
                let _ = std::fs::create_dir_all(&audit.dir);
                let filename = AUDIT_FILES.get(audit.step).copied().unwrap_or("audit.png");
                let [w, h] = color_image.size;
                let rgba_bytes: Vec<u8> = color_image
                    .pixels
                    .iter()
                    .flat_map(|c| c.to_array())
                    .collect();
                if let Some(img) = image::RgbaImage::from_raw(w as u32, h as u32, rgba_bytes) {
                    let _ = img.save(audit.dir.join(filename));
                }
                audit.waiting_screenshot = false;
                audit.step += 1;
                audit.frames_in_step = 0;

                if audit.step >= AUDIT_FILES.len() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    return true;
                }
            }
        }

        let step = audit.step;
        let need_configure = audit.configured_step != Some(step);
        if need_configure && step < AUDIT_FILES.len() {
            audit.configured_step = Some(step);
            audit.frames_in_step = 0;
            self.configure_audit_step(step);
        }

        false
    }

    fn process_audit_post_frame(&mut self, ctx: &egui::Context) {
        let Some(audit) = self.audit.as_mut() else {
            return;
        };
        if audit.step >= AUDIT_FILES.len() {
            return;
        }
        if !audit.waiting_screenshot {
            audit.frames_in_step = audit.frames_in_step.saturating_add(1);
            if audit.frames_in_step == 3 {
                // It appears together with the window that would be there before.
                let report = egui::Id::new("winscp_transfer_report");
                ctx.move_to_top(egui::LayerId::new(egui::Order::Middle, report));
            }
            if audit.frames_in_step >= 10 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
                audit.waiting_screenshot = true;
            }
        }
        ctx.request_repaint();
    }

    fn persist_transfer_options(&mut self) {
        self.prefs.transfer_options = serde_json::to_value(&self.transfer_options).ok();
        if let Some(before) = &mut self.prefs_snapshot {
            // Decided in another dialog, so Cancel in the Preferences does not take it back.
            before.prefs.transfer_options.clone_from(&self.prefs.transfer_options);
            before.transfer_options.clone_from(&self.transfer_options);
            before.transfer_options_before = None;
        }
        self.persist_prefs();
    }

    fn send_configure_logging(&self) {
        let _ = self.cmd_tx.send(UiCommand::ConfigureLogging {
            enable_file_log: self.prefs.enable_file_log,
            log_file_path: self.prefs.log_file_path.clone(),
            append: self.prefs.log_file_append,
            enable_xml_log: self.prefs.enable_xml_log,
            xml_log_path: self.prefs.xml_log_path.clone(),
        });
    }

    fn sync_prefs_runtime(&mut self) {
        if self.audit.is_none() {
            set_reconnect_defaults(&self.prefs);
        }
        let max_c = self.prefs.max_concurrent_transfers.max(1);
        for tab in &self.tabs {
            let _ = self.cmd_tx.send(UiCommand::QueueSetMaxConcurrent {
                tab_id: tab.id,
                max_concurrent: max_c,
            });
        }
        self.send_configure_logging();
        self.saved_queues.set_wanted(self.prefs.save_queue);
        self.login_form.show_login_on_startup = self.prefs.show_login_on_startup;
        self.multi_editor.word_wrap = self.prefs.editor_word_wrap;
        self.multi_editor.show_line_numbers = self.prefs.editor_line_numbers;
        self.multi_editor.font_size = self.prefs.editor_font_size;
    }

    fn effective_transfer_options(&self) -> TransferOptions {
        self.confirmed_options(self.transfer_options.clone())
    }

    /// Asks before overwriting when the preferences say so.
    fn confirmed_options(&self, mut opts: TransferOptions) -> TransferOptions {
        if self.prefs.confirm_overwrite && opts.overwrite == OverwritePolicy::Overwrite {
            opts.overwrite = OverwritePolicy::Ask;
        }
        opts
    }

    fn match_external_editor_command(&self, path: &str) -> Option<String> {
        let filename = path
            .rsplit(['/', '\\'])
            .find(|s| !s.is_empty())
            .unwrap_or(path);
        for rule in &self.prefs.external_editors {
            if !rule.enabled || rule.command.trim().is_empty() {
                continue;
            }
            let mask_str = rule.mask.trim();
            if mask_str.is_empty() || mask_str == "*" || mask_str == "*.*" {
                return Some(rule.command.trim().to_string());
            }
            let mask = FileMask::parse(mask_str);
            if mask.matches(filename, false) {
                return Some(rule.command.trim().to_string());
            }
        }
        None
    }

    /// `server` is the one an open document came from; the panels mean the current session.
    fn open_external_editor_for_path(
        &mut self,
        tab_id: Uuid,
        path: String,
        is_local: bool,
        server: Option<ServerIdentity>,
    ) {
        let matched_cmd = self.match_external_editor_command(&path);
        if is_local {
            if let Err(e) = open_with_configured_editor(Path::new(&path), matched_cmd.as_deref()) {
                self.logs.push(LogEntry {
                    time: Local::now(),
                    level: LogLevel::Error,
                    message: format!("Failed to open external editor for {path}: {e}"),
                });
            }
        } else if server.is_some() || self.tab_by_id(tab_id).is_some_and(|t| t.connected) {
            let _ = self.cmd_tx.send(UiCommand::OpenExternalEditorCustom {
                tab_id,
                remote_path: path,
                editor_cmd: matched_cmd,
                server: server.or_else(|| self.server_of(tab_id)),
            });
        }
    }

    fn disconnect_tab_by_id(&mut self, tab_id: Uuid) {
        self.begin_ending(EndAction::Disconnect(tab_id));
    }

    fn disconnect_tab_now(&mut self, tab_id: Uuid) {
        self.give_up_foreground(tab_id);
        if let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) {
            self.remember_directories(idx);
        }
        self.show_as_disconnected(tab_id);
        if let Some(tab) = self.tab_by_id_mut(tab_id) {
            tab.connecting = false;
            tab.keep_up_to_date = false;
        }
        if self.kutd_dialog.owner_tab_id == Some(tab_id) {
            self.kutd_dialog.active = false;
        }
        let _ = self.cmd_tx.send(UiCommand::Disconnect { tab_id });
    }

    /// The session of the tab is being closed, also when another one is going to be opened.
    fn show_as_disconnected(&mut self, tab_id: Uuid) {
        let txt = UiText::for_lang(self.prefs.lang);
        if let Some(tab) = self.tab_by_id_mut(tab_id).filter(|tab| tab.connected) {
            tab.connected = false;
            tab.connected_at = None;
            tab.security_info = None;
            tab.protocol_label = txt.status_disconnected.into();
        }
    }

    fn reconnect_tab(&mut self, idx: usize) {
        let Some(tab) = self.tabs.get(idx) else {
            return;
        };
        let tab_id = tab.id;
        if tab.connected {
            self.begin_ending(EndAction::Reconnect(tab_id));
        } else {
            self.reconnect_tab_now(tab_id);
        }
    }

    fn reconnect_tab_now(&mut self, tab_id: Uuid) {
        self.give_up_foreground(tab_id);
        let config = self.tab_by_id(tab_id).and_then(|tab| self.reconnect_config(tab)).cloned();
        let Some(tab) = self.tab_by_id_mut(tab_id) else {
            return;
        };
        let Some(mut cfg) = config else {
            self.edited.release_uploads(Some(&[tab_id]));
            return;
        };
        // The directory of another server means nothing there.
        let is_same_server = tab.server.as_ref().is_none_or(|server| server.is_of(&cfg));
        if is_same_server && !tab.remote_dir.is_empty() && tab.remote_dir != "/" {
            cfg.initial_remote_dir = Some(tab.remote_dir.clone());
        }
        cfg.initial_local_dir = Some(tab.local_dir.clone());
        tab.config = Some(cfg.clone());
        tab.last_config = Some(cfg.clone());
        self.show_as_disconnected(tab_id);
        self.connect_tab(tab_id, cfg);
    }

    /// Where Reconnect goes: to the server of the last session. But when only other servers are
    /// waited for in a tab that is not connected, it goes to one of these, or nowhere if it is not
    /// known how to connect there.
    fn reconnect_config<'a>(&self, tab: &'a SessionTab) -> Option<&'a SessionConfig> {
        let last = tab.last_config.as_ref().or(tab.config.as_ref())?;
        if tab.connected {
            return Some(last);
        }
        let waiting = self.servers_waited_for(tab.id);
        let is_waited_for = |config: &&SessionConfig| waiting.iter().any(|s| s.is_of(config));
        if waiting.is_empty() || is_waited_for(&last) {
            return Some(last);
        }
        tab.known_configs.iter().rev().find(is_waited_for)
    }

    fn connect_tab(&mut self, tab_id: Uuid, config: SessionConfig) {
        let mut site_id = None;
        if let Some(tab) = self.tab_by_id_mut(tab_id) {
            tab.connecting = true;
            site_id = tab.site_id;
        }
        let _ = self.cmd_tx.send(UiCommand::Connect {
            tab_id,
            config,
            site_id,
        });
    }

    /// Opens a session in a tab that is free for it, otherwise in a new one. As in the original, a
    /// session that is open or just being opened is never replaced; only Reconnect does that.
    fn open_session(&mut self, site_id: Option<Uuid>, config: SessionConfig, title: Option<String>) {
        let (tab_id, new_dir) = match self.free_tab_for(&config) {
            Some(idx) => {
                self.active_tab = idx;
                (self.tabs[idx].id, None)
            }
            None => {
                let txt = UiText::for_lang(self.prefs.lang);
                let title = title.filter(|t| !t.is_empty()).unwrap_or_else(|| {
                    if config.name.is_empty() {
                        format!("{}@{}", config.username, config.host)
                    } else {
                        config.name.clone()
                    }
                });
                let tab = SessionTab::new(title, txt.status_disconnected.into());
                let new = (tab.id, Some(tab.local_dir.clone()));
                self.tabs.push(tab);
                self.active_tab = self.tabs.len() - 1;
                new
            }
        };
        self.session_is_opened(site_id, tab_id);
        if let Some(tab) = self.tab_by_id_mut(tab_id) {
            tab.site_id = site_id;
            tab.color_hex = config.color_hex.clone();
            tab.config = Some(config.clone());
            tab.last_config = Some(config.clone());
        }
        // A directory of a site can have variables. The settings keep them.
        let local_dir = config.initial_local_dir.as_deref().map(expand_local_path);
        if let Some(path) = local_dir.or(new_dir) {
            let _ = self.cmd_tx.send(UiCommand::ListLocal { tab_id, path });
        }
        self.connect_tab(tab_id, config);
    }

    /// The tab where something waits for this server, as it goes on with the new session, otherwise
    /// the active one if it is free.
    fn free_tab_for(&self, config: &SessionConfig) -> Option<usize> {
        let is_free = |idx: &usize| self.is_free_for(&self.tabs[*idx], config);
        let is_waiting = |idx: &usize| {
            let servers = self.servers_waited_for(self.tabs[*idx].id);
            is_free(idx) && servers.iter().any(|server| server.is_of(config))
        };
        let active = self.active_tab().and_then(|tab| self.tabs.iter().position(|t| t.id == tab.id));
        let waiting = active.into_iter().chain(0..self.tabs.len()).find(is_waiting);
        waiting.or_else(|| active.filter(is_free))
    }

    /// Whether a session can be opened in the tab without losing anything there.
    fn is_free_for(&self, tab: &SessionTab, config: &SessionConfig) -> bool {
        if tab.connected || tab.connecting {
            return false;
        }
        let is_last_server = tab.server.as_ref().is_some_and(|server| server.is_of(config));
        if !is_last_server && self.is_stopping_work(tab) {
            return false;
        }
        // Nothing goes to another server than its own. There can be work for two of them, e.g. when
        // another user name was typed during login. Then the tab is free for both, as otherwise none
        // of it could ever be finished.
        let waiting = self.servers_waited_for(tab.id);
        waiting.is_empty() || waiting.iter().any(|server| server.is_of(config))
    }

    /// Whether something that belongs to the last session of the tab has not ended yet.
    fn is_stopping_work(&self, tab: &SessionTab) -> bool {
        tab.queue_items.iter().any(|item| crate::backend::is_unfinished(item.status))
            || self.fg_runs.iter().any(|run| run.tab_id == tab.id)
            || self.sync_dialog.is_executing(tab.id)
            || self.command_runs.iter().any(|run| run.tab_id == tab.id && run.is_remote)
            || self.is_working_on_server(tab.id)
    }

    /// Servers that the tab has to be connected to again: remote files are open in an editor, and
    /// can be changed at any time, or something can be tried again there.
    fn servers_waited_for(&self, tab_id: Uuid) -> Vec<ServerIdentity> {
        let documents = self.multi_editor.servers_of(tab_id);
        let mut servers: Vec<_> =
            documents.chain(self.servers_of_reports(tab_id)).cloned().collect();
        servers.extend(self.edited.servers_of(tab_id));
        servers
    }

    fn server_of(&self, tab_id: Uuid) -> Option<ServerIdentity> {
        self.tab_by_id(tab_id).and_then(|tab| tab.server.clone())
    }

    /// Whether the tab still has a session of the `server` that the user has chosen something on.
    /// Tells the user if not: then nothing must be done, as the paths mean other files now.
    fn is_still_connected_to(&mut self, tab_id: Uuid, server: Option<&ServerIdentity>) -> bool {
        let session = self.tab_by_id(tab_id).filter(|t| t.connected).map(|t| t.server.as_ref());
        let failure = match (session, server) {
            (None, _) => NoSession::NotConnected,
            (Some(Some(session)), Some(expected)) if session != expected => {
                NoSession::OtherServer {
                    expected: expected.clone(),
                    session: session.clone(),
                }
            }
            _ => return true,
        };
        self.report_refusal(&failure);
        false
    }

    fn report_refusal(&mut self, failure: &NoSession) {
        let message = no_session_text(failure, UiText::for_lang(self.prefs.lang));
        // One action of the user can be many commands.
        if self.error_messages.last() != Some(&message) {
            self.log_error(message);
        }
    }

    fn open_keep_up_to_date_dialog(&mut self) {
        let Some(tab) = self.active_tab().filter(|t| t.connected) else {
            return;
        };
        let tab_id = tab.id;
        let local_str = tab.local_dir.to_string_lossy().into_owned();
        let remote_str = tab.remote_dir.clone();
        let active = tab.keep_up_to_date;
        if self.kutd_dialog.owner_tab_id != Some(tab_id) {
            self.kutd_dialog.logs.clear();
            self.kutd_dialog.time_offset_input = "0".into();
        }
        self.kutd_dialog.owner_tab_id = Some(tab_id);
        if !active {
            // The files got their times with it, so without it they would differ.
            let sync = &self.sync_dialog;
            let offset = sync.time_offset_input.trim();
            if sync.owner_tab_id == Some(tab_id) && offset.parse().is_ok_and(|secs: i64| secs != 0) {
                self.kutd_dialog.time_offset_input = offset.to_string();
            }
            self.kutd_dialog.local_dir = local_str;
            self.kutd_dialog.remote_dir = remote_str;
        }
        self.kutd_dialog.active = active;
        self.kutd_dialog.open = true;
    }

    fn start_foreground_transfer(&mut self, pending: PendingTransfer, target_dir: &str) {
        if !self.is_still_connected_to(pending.tab_id, pending.server.as_ref()) {
            return;
        }
        if let Some(items) = self.transfer_items(pending, target_dir) {
            self.start_foreground_items(items);
        }
    }

    /// What one action of the user transfers, with the settings of that action. The answer "all" to
    /// a question about overwriting holds for these items only.
    fn transfer_items(
        &self,
        pending: PendingTransfer,
        target_dir: &str,
    ) -> Option<Vec<PendingForegroundItem>> {
        let tab = self.tab_by_id(pending.tab_id).filter(|t| t.connected)?;
        let options = self.confirmed_options(pending.options);
        let batch = TransferBatch::new();
        let single_file = pending.items.len() == 1 && !pending.items[0].is_dir;
        let items = pending.items.into_iter().map(|item| {
            let TransferSource {
                path: source,
                name,
                is_dir,
                is_link,
            } = item;
            let (direction, destination) = if pending.is_upload {
                let remote = resolve_transfer_destination_remote(
                    target_dir,
                    &tab.remote_dir,
                    &name,
                    single_file,
                );
                (TransferDirection::Upload, remote)
            } else {
                let local = resolve_transfer_destination_local(
                    target_dir,
                    &tab.local_dir,
                    &name,
                    single_file,
                );
                (TransferDirection::Download, local.to_string_lossy().into_owned())
            };
            PendingForegroundItem {
                id: Uuid::new_v4(),
                tab_id: tab.id,
                server: pending.server.clone(),
                direction,
                source,
                destination,
                is_dir,
                is_link,
                delete_source: pending.is_move,
                options: options.clone(),
                batch: batch.clone(),
                rest: Default::default(),
                is_retry: false,
            }
        });
        Some(items.collect())
    }

    fn active_tab(&self) -> Option<&SessionTab> {
        self.tabs.get(self.active_tab).or_else(|| self.tabs.first())
    }

    fn active_tab_mut(&mut self) -> Option<&mut SessionTab> {
        if self.tabs.is_empty() {
            return None;
        }
        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
        self.tabs.get_mut(self.active_tab)
    }

    fn tab_by_id(&self, tab_id: Uuid) -> Option<&SessionTab> {
        self.tabs.iter().find(|t| t.id == tab_id)
    }

    fn tab_by_id_mut(&mut self, tab_id: Uuid) -> Option<&mut SessionTab> {
        self.tabs.iter_mut().find(|t| t.id == tab_id)
    }

    fn drain_events(&mut self) {
        let show_hidden = self.prefs.show_hidden_files;
        while let Ok(ev) = self.ev_rx.try_recv() {
            match ev {
                AppEvent::Connected {
                    tab_id,
                    server,
                    title,
                    protocol_label,
                    remote_pwd,
                    host_display,
                    username,
                    security_info,
                    recycle_bin,
                } => {
                    // The user may have given it up in the meantime, and then it is being closed.
                    if !self.tab_by_id(tab_id).is_some_and(SessionTab::can_disconnect) {
                        continue;
                    }
                    let max_c = self.prefs.max_concurrent_transfers.max(1);
                    if self.sync_dialog.owner_tab_id == Some(tab_id) {
                        self.sync_dialog.session_opened(&server);
                    }
                    self.end_watching_of_previous_session(tab_id, &server);
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        if tab.server.as_ref() != Some(&server) {
                            // Until the first listing comes, nothing may be chosen there.
                            tab.remote_entries.clear();
                            tab.remote_selected.clear();
                            tab.remote_anchor = None;
                        }
                        if let Some(config) = tab.last_config.clone().filter(|c| server.is_of(c)) {
                            tab.known_configs.retain(|known| !server.is_of(known));
                            tab.known_configs.push(config);
                        }
                        tab.disconnects_when_idle = false;
                        tab.server = Some(server);
                        tab.recycle_bin = recycle_bin;
                        tab.title = title;
                        tab.protocol_label = protocol_label;
                        tab.host_display = host_display;
                        tab.username = username;
                        tab.connecting = false;
                        tab.connected = true;
                        tab.was_connected = true;
                        tab.connected_at = Some(Instant::now());
                        // The queue of the session before was closed with it.
                        tab.queue_items.clear();
                        tab.queue_run = QueueRun::default();
                        tab.queue_paused = false;
                        tab.last_auto_refresh = Instant::now();
                        tab.security_info = security_info;
                        tab.remote_path_input = shown_name(&remote_pwd).into_owned();
                        tab.remote_dir = remote_pwd;
                        if tab.color_hex.is_none() {
                            tab.color_hex =
                                tab.last_config.as_ref().and_then(|c| c.color_hex.clone());
                        }
                        if tab
                            .last_config
                            .as_ref()
                            .is_some_and(|c| c.sync_browsing_on_connect)
                        {
                            tab.sync_browsing = true;
                        }
                        let _ = self.cmd_tx.send(UiCommand::QueueSetMaxConcurrent {
                            tab_id,
                            max_concurrent: max_c,
                        });
                    }
                    if self.sync_dialog.open && self.sync_dialog.owner_tab_id == Some(tab_id) {
                        self.list_sync_profiles();
                    }
                }
                AppEvent::ConnectFailed { tab_id, error } => {
                    if !self.tab_by_id(tab_id).is_some_and(SessionTab::can_disconnect) {
                        continue;
                    }
                    let txt = UiText::for_lang(self.prefs.lang);
                    let active_tab_id = self.active_tab().map(|t| t.id);
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.connecting = false;
                        tab.connected = false;
                        tab.connected_at = None;
                        tab.security_info = None;
                        // It has ended with the session before.
                        tab.keep_up_to_date = false;
                        tab.protocol_label = txt.status_conn_failed.into();
                    }
                    if self.kutd_dialog.owner_tab_id == Some(tab_id) {
                        self.kutd_dialog.active = false;
                    }
                    if active_tab_id == Some(tab_id) {
                        self.login_form.status_msg = Some(error);
                        self.login_form.status_is_error = true;
                        self.login_form.open = true;
                    }
                }
                AppEvent::LocalListing {
                    tab_id,
                    path,
                    entries,
                } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        let same_dir = tab.local_dir == path;
                        let prev_selected: HashSet<String> = if same_dir {
                            tab.local_selected
                                .iter()
                                .filter_map(|&i| {
                                    tab.local_entries.get(i).map(|e| e.full_path.clone())
                                })
                                .collect()
                        } else {
                            HashSet::new()
                        };
                        let prev_anchor_path = if same_dir {
                            tab.local_anchor
                                .and_then(|i| tab.local_entries.get(i).map(|e| e.full_path.clone()))
                        } else {
                            None
                        };
                        let came_from = local_child_towards(&path, &tab.local_dir);
                        tab.local_dir = path.clone();
                        tab.local_path_input = path.to_string_lossy().into_owned();
                        tab.local_entries = entries;
                        tab.local_selected.clear();
                        tab.local_anchor = None;
                        if same_dir && !prev_selected.is_empty() {
                            for (idx, entry) in tab.local_entries.iter().enumerate() {
                                if prev_selected.contains(&entry.full_path) {
                                    tab.local_selected.insert(idx);
                                }
                                if prev_anchor_path.as_deref() == Some(entry.full_path.as_str()) {
                                    tab.local_anchor = Some(idx);
                                }
                            }
                        }
                        let shown = ShownEntries::new(&tab.local_filter, show_hidden);
                        tab.local_reveal.arrive(
                            |dir| Path::new(dir) == path,
                            came_from,
                            &tab.local_entries,
                            &mut tab.local_selected,
                            &mut tab.local_anchor,
                            |entry| shown.shows(entry),
                        );
                    }
                }
                AppEvent::RemoteListing {
                    tab_id,
                    path,
                    entries,
                } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        let same_dir =
                            normalize_remote_path(&tab.remote_dir) == normalize_remote_path(&path);
                        let prev_selected: HashSet<String> = if same_dir {
                            tab.remote_selected
                                .iter()
                                .filter_map(|&i| {
                                    tab.remote_entries.get(i).map(|e| e.full_path.clone())
                                })
                                .collect()
                        } else {
                            HashSet::new()
                        };
                        let prev_anchor_path = if same_dir {
                            tab.remote_anchor.and_then(|i| {
                                tab.remote_entries.get(i).map(|e| e.full_path.clone())
                            })
                        } else {
                            None
                        };
                        let came_from = remote_child_towards(&path, &tab.remote_dir);
                        tab.remote_path_input = shown_name(&path).into_owned();
                        tab.remote_dir = path;
                        tab.remote_entries = entries;
                        tab.remote_selected.clear();
                        tab.remote_anchor = None;
                        if same_dir && !prev_selected.is_empty() {
                            for (idx, entry) in tab.remote_entries.iter().enumerate() {
                                if prev_selected.contains(&entry.full_path) {
                                    tab.remote_selected.insert(idx);
                                }
                                if prev_anchor_path.as_deref() == Some(entry.full_path.as_str()) {
                                    tab.remote_anchor = Some(idx);
                                }
                            }
                        }
                        let shown = ShownEntries::new(&tab.remote_filter, show_hidden);
                        let listed = normalize_remote_path(&tab.remote_dir);
                        tab.remote_reveal.arrive(
                            |dir| dir == listed,
                            came_from,
                            &tab.remote_entries,
                            &mut tab.remote_selected,
                            &mut tab.remote_anchor,
                            |entry| shown.shows(entry),
                        );
                    }
                }
                AppEvent::RemoteTreeLoaded {
                    tab_id,
                    parent,
                    subdirs,
                } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.remote_tree.insert(normalize_remote_path(&parent), subdirs);
                    }
                }
                AppEvent::FindResults {
                    tab_id,
                    server,
                    items,
                } => {
                    if self.find_dialog.owner_tab_id == Some(tab_id)
                        && self.find_dialog.server == server
                    {
                        self.find_dialog.searching = false;
                        self.find_dialog.results = items;
                        self.find_dialog.selected_idx =
                            (!self.find_dialog.results.is_empty()).then_some(0);
                    }
                }
                AppEvent::QueueUpdated { tab_id, items } => self.queue_updated(tab_id, items),
                AppEvent::QueueItemEnded {
                    tab_id,
                    item_id,
                    tally,
                } => self.queue_item_ended(tab_id, item_id, tally),
                AppEvent::TransferCompleted {
                    tab_id,
                    refresh_local,
                    ..
                } => {
                    if refresh_local {
                        if let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id) {
                            let _ = self.cmd_tx.send(UiCommand::ListLocal {
                                tab_id,
                                path: tab.local_dir.clone(),
                            });
                        }
                    }
                }
                AppEvent::RecycleBinLookedUp {
                    tab_id,
                    server,
                    path,
                    found,
                } => self.recycle_bin_looked_up(tab_id, &server, path, found),
                AppEvent::OtherWorkBegun => self.other_work += 1,
                AppEvent::OtherWorkEnded => self.other_work = self.other_work.saturating_sub(1),
                AppEvent::CommandBegun { id, index, output } => {
                    self.command_begun(id, index, output);
                }
                AppEvent::CommandEnded { id, index, end } => self.command_ended(id, index, end),
                AppEvent::CommandsOver { id } => self.commands_over(id),
                AppEvent::HostKeyRequest(prompt) => {
                    self.pending_hostkeys.push_back(prompt);
                }
                AppEvent::DragOutReady(contents) => {
                    if self.dragging_from == Some(ActivePane::Remote) {
                        self.drag_out.contents = Some(contents);
                    }
                }
                AppEvent::AuthRequest(prompt) => {
                    self.pending_auth.push_back(prompt);
                }
                AppEvent::RemoteLinkIsFile {
                    tab_id,
                    server,
                    path,
                } => self.open_remote_link_target(tab_id, &server, path),
                AppEvent::ChecksumResult {
                    tab_id,
                    path,
                    alg,
                    digest,
                } => {
                    if self.props_dialog.owner_tab_id == Some(tab_id)
                        && (self.props_dialog.target_path.is_empty()
                            || self.props_dialog.target_path == path)
                    {
                        self.props_dialog.checksum_result =
                            Some(format!("{}: {}", alg.as_str().to_uppercase(), digest));
                    }
                }
                AppEvent::SyncChecklistReady { id, server, found } => {
                    let txt = UiText::for_lang(self.prefs.lang);
                    self.sync_dialog.comparison_finished(id, server, found, txt);
                }
                AppEvent::SyncFinished {
                    id,
                    run,
                    summary,
                    undone,
                    end,
                    rest,
                } => {
                    self.synchronization_ended(id, run, summary, undone, end, rest);
                }
                AppEvent::SyncProgress { id, progress } => {
                    let txt = UiText::for_lang(self.prefs.lang);
                    self.sync_dialog.progress_changed(id, progress, txt);
                }
                AppEvent::SyncFailed { id, failure } => {
                    let message = sync_failure_text(&failure, UiText::for_lang(self.prefs.lang));
                    let execution = self.sync_dialog.executions().find(|(work, _)| *work == id);
                    if let Some((_, tab_id)) = execution.filter(|_| failure != SyncFailure::Stopped)
                    {
                        self.work_ended(tab_id, message.clone(), true);
                    }
                    let is_useless =
                        matches!(failure, SyncFailure::OtherServer { .. } | SyncFailure::Aborted);
                    if self.sync_dialog.work_failed(id, message.clone()) && is_useless {
                        self.sync_dialog.checklist = None;
                    }
                    if failure == SyncFailure::Stopped {
                        self.push_log(LogLevel::Info, message);
                    } else {
                        self.log_error(message);
                    }
                }
                AppEvent::CommandRefused { failure } => self.report_refusal(&failure),
                AppEvent::SavedQueuesFound { session, queues } => {
                    self.saved_queues_found(session, queues);
                }
                AppEvent::SavedQueuesTaken => self.saved_queues_taken(),
                AppEvent::KeepUpToDateState { tab_id, active } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.keep_up_to_date = active;
                    }
                    if self.kutd_dialog.owner_tab_id == Some(tab_id) {
                        self.kutd_dialog.active = active;
                    }
                }
                AppEvent::Log { level, message } => {
                    // A failed connection is already reported in the Login dialog.
                    if level == LogLevel::Error && !message.starts_with("Connection failed") {
                        self.error_messages.push(message.clone());
                    }
                    self.logs.push(LogEntry {
                        time: Local::now(),
                        level,
                        message,
                    });
                    if self.logs.len() > 500 {
                        self.logs.drain(0..100);
                    }
                }
                AppEvent::RemoteDirSizeResult {
                    tab_id,
                    total_bytes,
                    file_count,
                    dir_count,
                } => {
                    if self.props_dialog.owner_tab_id == Some(tab_id) {
                        self.props_dialog.calculating_size = false;
                        self.props_dialog.calculated_summary = Some(DirSizeSummary {
                            total_bytes,
                            file_count,
                            dir_count,
                        });
                    }
                }
                AppEvent::RemoteDirSizeFailed { tab_id, error } => {
                    if self.props_dialog.owner_tab_id == Some(tab_id) {
                        self.props_dialog.calculating_size = false;
                    }
                    self.logs.push(LogEntry {
                        time: Local::now(),
                        level: LogLevel::Error,
                        message: error,
                    });
                }
                AppEvent::ServerInfoLoaded {
                    tab_id,
                    protocol,
                    host,
                    pwd,
                    capabilities,
                    known_hosts_count,
                } => {
                    if self.server_info_dialog.owner_tab_id == Some(tab_id) {
                        self.server_info_dialog.loading = false;
                        self.server_info_dialog.protocol = protocol;
                        self.server_info_dialog.host = host;
                        self.server_info_dialog.pwd = pwd;
                        self.server_info_dialog.capabilities = capabilities;
                        self.server_info_dialog.known_hosts_count = known_hosts_count;
                        self.server_info_dialog.copied = false;
                    }
                }
                AppEvent::ServerInfoFailed { tab_id, error } => {
                    if self.server_info_dialog.owner_tab_id == Some(tab_id) {
                        self.server_info_dialog.loading = false;
                        self.server_info_dialog.protocol = error.clone();
                    }
                    self.logs.push(LogEntry {
                        time: Local::now(),
                        level: LogLevel::Error,
                        message: error,
                    });
                }
                AppEvent::CleanupFinished { .. } => {}
                AppEvent::LocalTreeLoaded {
                    tab_id,
                    parent,
                    subdirs,
                } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.local_tree_cache.insert(parent, subdirs);
                    }
                }
                AppEvent::OverwritePrompt(req) => {
                    self.overwrite_prompt.queue.push_back(req);
                }
                AppEvent::ForegroundProgress { item_id, progress } => {
                    self.foreground_progressed(item_id, progress);
                }
                AppEvent::ForegroundDone {
                    item_id,
                    tally,
                    end,
                } => self.foreground_ended(item_id, tally, end),
                AppEvent::ExternalEdit {
                    tab_id,
                    server,
                    event,
                } => self.handle_external_edit(tab_id, server, event),
                AppEvent::EditorFileLoaded(file) => self.multi_editor.open_or_focus_doc(file),
                AppEvent::EditorOpenFailed { path, failure } => {
                    let txt = UiText::for_lang(self.prefs.lang);
                    self.log_error(editor_failure_text(txt.ed_err_open, &path, &failure, txt));
                }
                AppEvent::EditorSaveFinished {
                    save_id,
                    path,
                    result,
                } => self.finish_editor_save(save_id, &path, result),
                AppEvent::RelocateFailed {
                    op,
                    from,
                    to,
                    failure,
                    not_processed,
                } => {
                    let txt = UiText::for_lang(self.prefs.lang);
                    let mut message = relocate_failure_text(op, &from, &to, &failure, txt);
                    if not_processed > 0 {
                        message += &format!(" {} {not_processed}.", txt.rl_not_processed);
                    }
                    self.log_error(message);
                }
                AppEvent::RemoteWorkProgress { id, done } => self.remote_work_went_on(id, done),
                AppEvent::RemoteWorkEnded { id, end } => self.remote_work_ended(id, end),
                AppEvent::MultiChecksumItem {
                    tab_id,
                    path,
                    alg,
                    digest,
                } => {
                    if self.props_dialog.owner_tab_id == Some(tab_id) {
                        self.props_dialog.multi_checksums.push((path, alg, digest));
                    }
                }
                AppEvent::KeepUpToDateLog { tab_id, line } => {
                    self.watch_errors.solve(tab_id, &line);
                    self.log_watch_line(tab_id, line);
                }
                AppEvent::KeepUpToDateError { tab_id, line } => {
                    self.log_watch_line(tab_id, line.clone());
                    self.report_watch_error(tab_id, line);
                }
            }
        }
    }

    /// Keep up to Date ends with the session it was started in.
    fn end_watching_of_previous_session(&mut self, tab_id: Uuid, server: &ServerIdentity) {
        let Some(tab) = self.tab_by_id_mut(tab_id) else {
            return;
        };
        let was_active = std::mem::take(&mut tab.keep_up_to_date);
        let other_server = tab.server.as_ref().is_some_and(|s| s != server);
        if self.kutd_dialog.owner_tab_id == Some(tab_id) {
            self.kutd_dialog.active = false;
            if other_server {
                // Its directories belong to the other server.
                self.kutd_dialog.open = false;
            }
        }
        if was_active {
            let txt = UiText::for_lang(self.prefs.lang);
            self.log_error(txt.kutd_stopped_by_login.into());
        }
    }

    fn log_watch_line(&mut self, tab_id: Uuid, line: String) {
        if self.kutd_dialog.owner_tab_id == Some(tab_id) || self.kutd_dialog.owner_tab_id.is_none()
        {
            self.kutd_dialog.logs.push(line);
            if self.kutd_dialog.logs.len() > 500 {
                self.kutd_dialog.logs.drain(0..100);
            }
        }
    }

    fn send_editor_save(&mut self, save: EditorSave) {
        let (save_id, path) = (save.save_id, save.path.clone());
        if self.cmd_tx.send(UiCommand::WriteFileFromEditor(save)).is_err() {
            self.finish_editor_save(save_id, &path, Err(EditorFailure::NotConnected));
        }
    }

    fn finish_editor_save(
        &mut self,
        save_id: Uuid,
        path: &str,
        result: Result<(), EditorFailure>,
    ) {
        if result == Err(EditorFailure::Declined) {
            if let Some(next) = self.multi_editor.decline_save(save_id) {
                self.send_editor_save(next);
            }
            return;
        }
        if let Err(failure) = &result {
            let txt = UiText::for_lang(self.prefs.lang);
            let mut message = editor_failure_text(txt.ed_err_save, path, failure, txt);
            if self.multi_editor.is_saving(save_id) {
                message += &format!(" {}", txt.ed_still_unsaved);
            }
            self.log_error(message);
        }
        if let Some(next) = self.multi_editor.finish_save(save_id, result.is_ok()) {
            self.send_editor_save(next);
        }
    }

    fn refresh_tab(&self, tab_id: Uuid) {
        if let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id) {
            let _ = self.cmd_tx.send(UiCommand::ListLocal {
                tab_id,
                path: tab.local_dir.clone(),
            });
            if tab.connected {
                let _ = self.cmd_tx.send(UiCommand::ListRemote {
                    tab_id,
                    path: tab.remote_dir.clone(),
                });
            }
        }
    }

    fn goto_local(&mut self, target: PathBuf, record_history: bool) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if record_history && tab.local_dir != target {
            tab.local_back.push(tab.local_dir.clone());
            tab.local_forward.clear();
        }
        tab.local_reveal.expect_nothing();
        let tab_id = tab.id;
        let _ = self.cmd_tx.send(UiCommand::ListLocal {
            tab_id,
            path: target,
        });
    }

    fn goto_remote(&mut self, target: String, record_history: bool) {
        let Some(tab_id) = self.active_tab().map(|t| t.id) else {
            return;
        };
        self.navigate_remote_for_tab(tab_id, target, record_history);
    }

    fn navigate_remote_for_tab(&mut self, tab_id: Uuid, target: String, record_history: bool) {
        let Some(tab) = self.tab_by_id_mut(tab_id) else {
            return;
        };
        if !tab.connected {
            return;
        }
        let norm = normalize_remote_path(&target);
        if record_history && tab.remote_dir != norm {
            tab.remote_back.push(tab.remote_dir.clone());
            tab.remote_forward.clear();
        }
        tab.remote_reveal.expect_nothing();
        let _ = self.cmd_tx.send(UiCommand::ListRemote {
            tab_id,
            path: norm,
        });
    }

    fn local_go_back(&mut self) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if let Some(prev) = tab.local_back.pop() {
            tab.local_forward.push(tab.local_dir.clone());
            self.navigate_local(prev, false);
        }
    }

    fn local_go_forward(&mut self) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if let Some(next) = tab.local_forward.pop() {
            tab.local_back.push(tab.local_dir.clone());
            self.navigate_local(next, false);
        }
    }

    fn remote_go_back(&mut self) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if !tab.connected {
            return;
        }
        if let Some(prev) = tab.remote_back.pop() {
            tab.remote_forward.push(tab.remote_dir.clone());
            self.navigate_remote(prev, false);
        }
    }

    fn remote_go_forward(&mut self) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if !tab.connected {
            return;
        }
        if let Some(next) = tab.remote_forward.pop() {
            tab.remote_back.push(tab.remote_dir.clone());
            self.navigate_remote(next, false);
        }
    }

    fn go_home_active(&mut self) {
        match self.active_pane {
            ActivePane::Local => {
                if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
                    self.navigate_local(PathBuf::from(home), true);
                }
            }
            ActivePane::Remote => {
                let Some(tab) = self.active_tab().filter(|t| t.connected) else {
                    return;
                };
                let home = tab
                    .last_config
                    .as_ref()
                    .and_then(|c| c.initial_remote_dir.clone())
                    .unwrap_or_else(|| "/".to_string());
                self.navigate_remote(home, true);
            }
        }
    }

    fn go_root_active(&mut self) {
        match self.active_pane {
            ActivePane::Local => {
                let root = self
                    .active_tab()
                    .and_then(|t| t.local_dir.ancestors().last().map(PathBuf::from))
                    .unwrap_or_else(|| PathBuf::from(if cfg!(windows) { r"C:\" } else { "/" }));
                self.navigate_local(root, true);
            }
            ActivePane::Remote => {
                if self.active_tab().is_some_and(|t| t.connected) {
                    self.navigate_remote("/".into(), true);
                }
            }
        }
    }

    fn go_parent_active(&mut self) {
        match self.active_pane {
            ActivePane::Local => {
                if let Some(parent) = self
                    .tabs
                    .get(self.active_tab)
                    .and_then(|t| t.local_dir.parent().map(PathBuf::from))
                {
                    self.navigate_local(parent, true);
                }
            }
            ActivePane::Remote => {
                if let Some(tab) = self.tabs.get(self.active_tab) {
                    if tab.connected {
                        let parent = parent_remote_path(&tab.remote_dir);
                        self.navigate_remote(parent, true);
                    }
                }
            }
        }
    }

    fn any_modal_open(&self) -> bool {
        self.login_form.open
            || self.login_form.advanced_open
            || !self.pending_hostkeys.is_empty()
            || !self.pending_auth.is_empty()
            || !self.error_messages.is_empty()
            || !self.failed_edits.is_empty()
            || self.is_ending()
            || !self.reports.is_empty()
            || self.is_asking_about_saved_queues()
            || self.power.is_counting_down()
            || self.site_dialogs.any_open()
            || !self.overwrite_prompt.queue.is_empty()
            || self.fg_progress.open
            || self.kutd_dialog.open
            || self.copy_confirm.open
            || self.delete_confirm.open
            || self.find_dialog.open
            || self.bookmarks_dialog.open
            || self.genurl_dialog.open
            || self.prefs_dialog.open
            || self.sync_dialog.open
            || self.sync_profiles.is_asking()
            || self.multi_editor.open
            || self.props_dialog.open
            || self.console_dialog.open
            || self.transfer_opts_dialog.open
            || self.select_mask_dialog.open
            || self.custom_cmds_dialog.open
            || self.custom_cmd_prompt.open
            || self.server_info_dialog.open
            || self.cleanup_dialog.open
            || self.input_dialog.open
            || self.about_open
    }

    fn move_selection_active_pane(&mut self, delta: isize, extend: bool, txt: &UiText) {
        let show_hidden = self.prefs.show_hidden_files;
        let natural = self.prefs.natural_sort;
        let active_pane = self.active_pane;
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        if active_pane == ActivePane::Remote && !tab.connected {
            return;
        }
        let (entries, selected, anchor, reveal, filter, sort_col, sort_asc) = match active_pane {
            ActivePane::Local => (
                &tab.local_entries,
                &mut tab.local_selected,
                &mut tab.local_anchor,
                &mut tab.local_reveal,
                &tab.local_filter,
                tab.local_sort_col,
                tab.local_sort_asc,
            ),
            ActivePane::Remote => (
                &tab.remote_entries,
                &mut tab.remote_selected,
                &mut tab.remote_anchor,
                &mut tab.remote_reveal,
                &tab.remote_filter,
                tab.remote_sort_col,
                tab.remote_sort_asc,
            ),
        };
        let visible =
            sorted_visible_indices(entries, filter, show_hidden, sort_col, sort_asc, natural, txt);
        if visible.is_empty() {
            return;
        }
        let position = |index: usize| visible.iter().position(|&v| v == index);
        // The current item does not have to be selected, e.g. after Insert.
        let cur_pos = (*anchor)
            .and_then(position)
            .or_else(|| primary_selected_index(selected, *anchor).and_then(position));
        let next_pos = match cur_pos {
            Some(pos) => (pos as isize + delta).clamp(0, (visible.len() - 1) as isize) as usize,
            None => {
                if delta >= 0 {
                    0
                } else {
                    visible.len() - 1
                }
            }
        };
        if extend {
            // A page is more than one item.
            let start_pos = cur_pos.unwrap_or(next_pos);
            selected.extend(&visible[start_pos.min(next_pos)..=start_pos.max(next_pos)]);
        } else {
            selected.clear();
        }
        let next_idx = visible[next_pos];
        selected.insert(next_idx);
        *anchor = Some(next_idx);
        reveal.show(&entries[next_idx]);
    }

    fn jump_selection_boundary(&mut self, to_end: bool, extend: bool, txt: &UiText) {
        let show_hidden = self.prefs.show_hidden_files;
        let natural = self.prefs.natural_sort;
        let active_pane = self.active_pane;
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        if active_pane == ActivePane::Remote && !tab.connected {
            return;
        }
        let (entries, selected, anchor, reveal, filter, sort_col, sort_asc) = match active_pane {
            ActivePane::Local => (
                &tab.local_entries,
                &mut tab.local_selected,
                &mut tab.local_anchor,
                &mut tab.local_reveal,
                &tab.local_filter,
                tab.local_sort_col,
                tab.local_sort_asc,
            ),
            ActivePane::Remote => (
                &tab.remote_entries,
                &mut tab.remote_selected,
                &mut tab.remote_anchor,
                &mut tab.remote_reveal,
                &tab.remote_filter,
                tab.remote_sort_col,
                tab.remote_sort_asc,
            ),
        };
        let visible =
            sorted_visible_indices(entries, filter, show_hidden, sort_col, sort_asc, natural, txt);
        if visible.is_empty() {
            return;
        }
        let target_pos = if to_end { visible.len() - 1 } else { 0 };
        if extend {
            let start_pos = primary_selected_index(selected, *anchor)
                .and_then(|c| visible.iter().position(|&v| v == c))
                .unwrap_or(0);
            let lo = start_pos.min(target_pos);
            let hi = start_pos.max(target_pos);
            for &idx in &visible[lo..=hi] {
                selected.insert(idx);
            }
            *anchor = Some(visible[target_pos]);
        } else {
            let idx = visible[target_pos];
            selected.clear();
            selected.insert(idx);
            *anchor = Some(idx);
        }
        reveal.show(&entries[visible[target_pos]]);
    }

    fn toggle_insert_selection_active(&mut self, txt: &UiText) {
        let show_hidden = self.prefs.show_hidden_files;
        let natural = self.prefs.natural_sort;
        let active_pane = self.active_pane;
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        if active_pane == ActivePane::Remote && !tab.connected {
            return;
        }
        let (entries, selected, anchor, reveal, filter, sort_col, sort_asc) = match active_pane {
            ActivePane::Local => (
                &tab.local_entries,
                &mut tab.local_selected,
                &mut tab.local_anchor,
                &mut tab.local_reveal,
                &tab.local_filter,
                tab.local_sort_col,
                tab.local_sort_asc,
            ),
            ActivePane::Remote => (
                &tab.remote_entries,
                &mut tab.remote_selected,
                &mut tab.remote_anchor,
                &mut tab.remote_reveal,
                &tab.remote_filter,
                tab.remote_sort_col,
                tab.remote_sort_asc,
            ),
        };
        let visible =
            sorted_visible_indices(entries, filter, show_hidden, sort_col, sort_asc, natural, txt);
        if visible.is_empty() {
            return;
        }
        let cur_pos = (*anchor)
            .or_else(|| primary_selected_index(selected, *anchor))
            .and_then(|c| visible.iter().position(|&v| v == c))
            .unwrap_or(0);
        let cur_idx = visible[cur_pos];
        if !selected.remove(&cur_idx) {
            selected.insert(cur_idx);
        }
        let next_pos = (cur_pos + 1).min(visible.len() - 1);
        *anchor = Some(visible[next_pos]);
        reveal.show(&entries[visible[next_pos]]);
    }

    fn apply_typeahead_jump(&mut self, next_match: bool, txt: &UiText) {
        let query = self.typeahead_query.trim().to_ascii_lowercase();
        if query.is_empty() {
            return;
        }
        let show_hidden = self.prefs.show_hidden_files;
        let natural = self.prefs.natural_sort;
        let active_pane = self.active_pane;
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        if active_pane == ActivePane::Remote && !tab.connected {
            return;
        }
        let (entries, selected, anchor, reveal, filter, sort_col, sort_asc) = match active_pane {
            ActivePane::Local => (
                &tab.local_entries,
                &mut tab.local_selected,
                &mut tab.local_anchor,
                &mut tab.local_reveal,
                &tab.local_filter,
                tab.local_sort_col,
                tab.local_sort_asc,
            ),
            ActivePane::Remote => (
                &tab.remote_entries,
                &mut tab.remote_selected,
                &mut tab.remote_anchor,
                &mut tab.remote_reveal,
                &tab.remote_filter,
                tab.remote_sort_col,
                tab.remote_sort_asc,
            ),
        };
        let visible =
            sorted_visible_indices(entries, filter, show_hidden, sort_col, sort_asc, natural, txt);
        if visible.is_empty() {
            return;
        }
        let matches: Vec<usize> = visible
            .iter()
            .copied()
            .filter(|&i| shown_name(&entries[i].name).to_ascii_lowercase().starts_with(&query))
            .chain(visible.iter().copied().filter(|&i| {
                let low = shown_name(&entries[i].name).to_ascii_lowercase();
                !low.starts_with(&query) && low.contains(&query)
            }))
            .collect();
        if matches.is_empty() {
            return;
        }
        let target = if next_match {
            let cur = primary_selected_index(selected, *anchor);
            if let Some(pos) = cur.and_then(|c| matches.iter().position(|&m| m == c)) {
                matches[(pos + 1) % matches.len()]
            } else {
                matches[0]
            }
        } else {
            matches[0]
        };
        selected.clear();
        selected.insert(target);
        *anchor = Some(target);
        reveal.show(&entries[target]);
    }

    fn open_local_entry(&mut self, idx: usize) {
        let Some((tab_id, entry)) = self
            .active_tab()
            .and_then(|t| t.local_entries.get(idx).cloned().map(|e| (t.id, e)))
        else {
            return;
        };
        let path = PathBuf::from(&entry.full_path);
        if entry.is_dir() || (entry.kind == EntryKind::Symlink && path.is_dir()) {
            self.navigate_local(path, true);
        } else {
            match self.prefs.double_click_action {
                DoubleClickAction::Open => {
                    let _ = self.cmd_tx.send(UiCommand::OpenLocalWithDefaultApp { path });
                }
                DoubleClickAction::Edit => self.edit_file(tab_id, entry.full_path, true),
                DoubleClickAction::Copy => {
                    self.active_pane = ActivePane::Local;
                    if let Some(tab) = self.active_tab_mut() {
                        if !tab.local_selected.contains(&idx) {
                            tab.local_selected.clear();
                            tab.local_selected.insert(idx);
                            tab.local_anchor = Some(idx);
                        }
                    }
                    self.trigger_transfer_selected();
                }
            }
        }
    }

    fn open_remote_entry(&mut self, idx: usize) {
        let Some((tab_id, entry)) = self
            .active_tab()
            .filter(|t| t.connected)
            .and_then(|t| t.remote_entries.get(idx).cloned().map(|e| (t.id, e)))
        else {
            return;
        };
        if entry.is_dir() {
            self.navigate_remote(entry.full_path, true);
        } else if entry.kind == EntryKind::Symlink {
            let _ = self.cmd_tx.send(UiCommand::OpenRemoteSymlink {
                tab_id,
                path: entry.full_path,
            });
        } else {
            self.open_remote_file(tab_id, idx, entry.full_path);
        }
    }

    fn open_remote_file(&mut self, tab_id: Uuid, idx: usize, path: String) {
        match self.prefs.double_click_action {
            DoubleClickAction::Copy => {
                self.active_pane = ActivePane::Remote;
                if let Some(tab) = self.active_tab_mut() {
                    if !tab.remote_selected.contains(&idx) {
                        tab.remote_selected.clear();
                        tab.remote_selected.insert(idx);
                        tab.remote_anchor = Some(idx);
                    }
                }
                self.trigger_transfer_selected();
            }
            DoubleClickAction::Open | DoubleClickAction::Edit => {
                self.edit_file(tab_id, path, false);
            }
        }
    }

    /// A link that was opened leads to a file, so it is treated like one. The user may have gone
    /// elsewhere before the server answered.
    fn open_remote_link_target(&mut self, tab_id: Uuid, server: &ServerIdentity, path: String) {
        let idx = self
            .active_tab()
            .filter(|t| t.id == tab_id && t.connected && t.server.as_ref() == Some(server))
            .and_then(|t| t.remote_entries.iter().position(|e| e.full_path == path));
        if let Some(idx) = idx {
            self.open_remote_file(tab_id, idx, path);
        }
    }

    fn activate_selected_in_active_pane(&mut self) {
        match self.active_pane {
            ActivePane::Local => {
                if let Some(idx) = self
                    .active_tab()
                    .and_then(|t| primary_selected_index(&t.local_selected, t.local_anchor))
                {
                    self.open_local_entry(idx);
                }
            }
            ActivePane::Remote => {
                if let Some(idx) = self
                    .active_tab()
                    .filter(|t| t.connected)
                    .and_then(|t| primary_selected_index(&t.remote_selected, t.remote_anchor))
                {
                    self.open_remote_entry(idx);
                }
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context, txt: &UiText) {
        if self.any_modal_open() {
            return;
        }
        if self.typeahead_open && ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.typeahead_open = false;
            self.typeahead_query.clear();
            return;
        }
        if ctx.egui_wants_keyboard_input() {
            return;
        }
        let Some(tab) = self.active_tab() else {
            return;
        };
        let tab_id = tab.id;
        let connected = tab.connected;

        let no_mods = |m: egui::Modifiers| !m.alt && !m.ctrl && !m.shift;

        self.handle_raw_keys(ctx);
        if self.dispatch_custom_command_shortcut(ctx) {
            return;
        }
        self.handle_panel_shortcuts(ctx);

        // Alt+Left / Alt+Right: Back / Forward
        if ctx.input(|i| i.modifiers.alt && !i.modifiers.ctrl && !i.modifiers.shift && i.key_pressed(Key::ArrowLeft)) {
            match self.active_pane {
                ActivePane::Local => self.local_go_back(),
                ActivePane::Remote => self.remote_go_back(),
            }
        }
        if ctx.input(|i| i.modifiers.alt && !i.modifiers.ctrl && !i.modifiers.shift && i.key_pressed(Key::ArrowRight)) {
            match self.active_pane {
                ActivePane::Local => self.local_go_forward(),
                ActivePane::Remote => self.remote_go_forward(),
            }
        }

        // Ctrl+L / Alt+D: focus active path bar
        if ctx.input(|i| {
            (i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::L))
                || (i.modifiers.alt && !i.modifiers.ctrl && !i.modifiers.shift && i.key_pressed(Key::D))
        }) {
            match self.active_pane {
                ActivePane::Local => self.focus_local_path = true,
                ActivePane::Remote => self.focus_remote_path = true,
            }
        }

        // Ctrl+H: Home directory
        if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::H)) {
            self.go_home_active();
        }

        // Ctrl+\: Root directory
        if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::Backslash)) {
            self.go_root_active();
        }

        // Ctrl+W / Ctrl+Shift+D: Close Tab
        if ctx.input(|i| {
            i.modifiers.ctrl
                && !i.modifiers.alt
                && ((!i.modifiers.shift && i.key_pressed(Key::W))
                    || (i.modifiers.shift && i.key_pressed(Key::D)))
        }) {
            self.close_tab(self.active_tab);
            return;
        }
        // Ctrl+T / Ctrl+N: New Tab
        if ctx.input(|i| {
            i.modifiers.ctrl
                && !i.modifiers.alt
                && !i.modifiers.shift
                && (i.key_pressed(Key::T) || i.key_pressed(Key::N))
        }) {
            self.create_new_tab(true);
            return;
        }
        // Ctrl+Shift+R: Reconnect
        if ctx.input(|i| i.modifiers.ctrl && i.modifiers.shift && !i.modifiers.alt && i.key_pressed(Key::R)) {
            self.reconnect_tab(self.active_tab);
        } else if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::R)) {
            self.refresh_tab(tab_id);
        }

        // Ctrl+A: Select All (visible only)
        if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::A)) {
            self.select_all_active(txt);
        }
        // Ctrl+Shift+L: Clear Selection
        if ctx.input(|i| i.modifiers.ctrl && i.modifiers.shift && !i.modifiers.alt && i.key_pressed(Key::L)) {
            self.unselect_all_active();
        }
        // Ctrl+F: Type-Ahead Quick Search
        if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::F)) {
            self.typeahead_open = true;
            self.typeahead_just_opened = true;
        }
        // Ctrl+Alt+F: Focus Filter
        if ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::F)) {
            match self.active_pane {
                ActivePane::Local => self.focus_local_filter = true,
                ActivePane::Remote => self.focus_remote_filter = true,
            }
        }
        // Ctrl+Alt+H: Toggle Hidden Files
        if ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::H)) {
            self.toggle_hidden_files();
        }
        // Ctrl+Alt+T: Toggle Local Tree
        if ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::T)) {
            self.prefs.show_local_tree = !self.prefs.show_local_tree;
            self.persist_prefs();
        }
        // Ctrl+Alt+P: Preferences
        if ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::P)) {
            self.prefs_dialog.open = true;
        } else if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::P))
            && connected
        {
            self.trigger_open_ssh_terminal();
        }

        // Ctrl+S: Synchronize
        if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::S))
            && connected
        {
            self.open_sync_dialog();
        }
        // Ctrl+U: KeepUpToDate Dialog
        if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::U))
            && connected
        {
            self.open_keep_up_to_date_dialog();
        }
        // Ctrl+Shift+T: Console
        if ctx.input(|i| i.modifiers.ctrl && i.modifiers.shift && !i.modifiers.alt && i.key_pressed(Key::T))
            && connected
        {
            self.open_console_dialog();
        }

        if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::O))
            && connected
        {
            self.open_bookmarks();
        }
        if ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::B))
            && connected
        {
            if let Some(tab) = self.active_tab_mut() {
                tab.sync_browsing = !tab.sync_browsing;
            }
        }
        // Alt+Plus / Alt+Minus: Select / Unselect Same Extension
        if ctx.input(|i| {
            i.modifiers.alt
                && !i.modifiers.ctrl
                && (i.key_pressed(Key::Plus) || i.key_pressed(Key::Equals))
        }) {
            self.select_same_ext_active(true);
        } else if ctx.input(|i| i.modifiers.alt && !i.modifiers.ctrl && i.key_pressed(Key::Minus)) {
            self.select_same_ext_active(false);
        } else if ctx.input(|i| {
            !i.modifiers.ctrl
                && !i.modifiers.alt
                && (i.key_pressed(Key::Plus) || (i.modifiers.shift && i.key_pressed(Key::Equals)))
        }) {
            self.open_select_mask_dialog(true);
        } else if ctx.input(|i| no_mods(i.modifiers) && i.key_pressed(Key::Minus)) {
            self.open_select_mask_dialog(false);
        }

        // `*`: Invert Selection
        if ctx.input(|i| {
            !i.modifiers.ctrl
                && !i.modifiers.alt
                && i.events
                    .iter()
                    .any(|e| matches!(e, egui::Event::Text(t) if t == "*"))
        }) {
            self.invert_selection_active(txt);
        }

        // Insert: toggle focused item
        if ctx.input(|i| no_mods(i.modifiers) && i.key_pressed(Key::Insert)) {
            self.toggle_insert_selection_active(txt);
        }

        // Function keys
        if ctx.input(|i| i.modifiers.alt && !i.modifiers.ctrl && !i.modifiers.shift && i.key_pressed(Key::F7)) {
            if connected {
                self.open_find_files();
            }
        } else if ctx.input(|i| no_mods(i.modifiers) && i.key_pressed(Key::F7)) {
            self.open_mkdir_prompt(self.active_pane);
        }
        if ctx.input(|i| i.modifiers.shift && !i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(Key::F2)) {
            if connected {
                self.compare_directories();
            }
        } else if ctx.input(|i| no_mods(i.modifiers) && i.key_pressed(Key::F2)) {
            self.trigger_rename_selected(self.active_pane);
        }
        if ctx.input(|i| no_mods(i.modifiers) && i.key_pressed(Key::F3)) {
            self.trigger_view_selected();
        }
        if ctx.input(|i| i.modifiers.shift && !i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(Key::F4)) {
            self.open_new_file_prompt(self.active_pane);
        } else if ctx.input(|i| no_mods(i.modifiers) && i.key_pressed(Key::F4)) {
            self.trigger_edit_selected();
        }
        if ctx.input(|i| i.modifiers.shift && !i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(Key::F5)) {
            if connected {
                if let Some(idx) = self
                    .active_tab()
                    .and_then(|t| primary_selected_index(&t.remote_selected, t.remote_anchor))
                {
                    self.trigger_duplicate_remote(idx);
                }
            }
        } else if ctx.input(|i| no_mods(i.modifiers) && i.key_pressed(Key::F5)) {
            self.trigger_transfer_selected();
        }
        if ctx.input(|i| i.modifiers.alt && !i.modifiers.ctrl && !i.modifiers.shift && i.key_pressed(Key::F6)) {
            if connected {
                let sym_idx = self.active_tab().and_then(|t| {
                    let idx = primary_selected_index(&t.remote_selected, t.remote_anchor)?;
                    (t.remote_entries.get(idx)?.kind == EntryKind::Symlink).then_some(idx)
                });
                if let Some(idx) = sym_idx {
                    self.open_edit_symlink_prompt(idx);
                } else {
                    self.open_symlink_prompt();
                }
            }
        } else if ctx.input(|i| i.modifiers.shift && !i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(Key::F6)) {
            if connected {
                if let Some(idx) = self
                    .active_tab()
                    .and_then(|t| primary_selected_index(&t.remote_selected, t.remote_anchor))
                {
                    self.open_move_remote_to_prompt(idx);
                }
            }
        } else if ctx.input(|i| no_mods(i.modifiers) && i.key_pressed(Key::F6)) {
            self.trigger_move_selected();
        }
        if ctx.input(|i| no_mods(i.modifiers) && (i.key_pressed(Key::F8) || i.key_pressed(Key::Delete))) {
            self.trigger_delete_selected(self.active_pane);
        }
        if ctx.input(|i| no_mods(i.modifiers) && i.key_pressed(Key::F9)) {
            self.trigger_properties_selected();
        }
        if ctx.input(|i| no_mods(i.modifiers) && i.key_pressed(Key::F10)) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if ctx.input(|i| no_mods(i.modifiers) && i.key_pressed(Key::Backspace)) {
            self.go_parent_active();
        }
        if first_press(ctx, Key::Enter) {
            self.activate_selected_in_active_pane();
        }
        if ctx.input(|i| !i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(Key::ArrowUp)) {
            let extend = ctx.input(|i| i.modifiers.shift);
            self.move_selection_active_pane(-1, extend, txt);
        }
        if ctx.input(|i| !i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(Key::ArrowDown)) {
            let extend = ctx.input(|i| i.modifiers.shift);
            self.move_selection_active_pane(1, extend, txt);
        }
        if ctx.input(|i| !i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(Key::Home)) {
            let extend = ctx.input(|i| i.modifiers.shift);
            self.jump_selection_boundary(false, extend, txt);
        }
        if ctx.input(|i| !i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(Key::End)) {
            let extend = ctx.input(|i| i.modifiers.shift);
            self.jump_selection_boundary(true, extend, txt);
        }
        for (key, down) in [(Key::PageUp, false), (Key::PageDown, true)] {
            if ctx.input(|i| !i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(key)) {
                let extend = ctx.input(|i| i.modifiers.shift);
                self.move_by_page(down, extend, txt);
            }
        }
    }

    fn select_all_active(&mut self, txt: &UiText) {
        let show_hidden = self.prefs.show_hidden_files;
        let natural = self.prefs.natural_sort;
        let active_pane = self.active_pane;
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        match active_pane {
            ActivePane::Local => {
                let vis = sorted_visible_indices(
                    &tab.local_entries,
                    &tab.local_filter,
                    show_hidden,
                    tab.local_sort_col,
                    tab.local_sort_asc,
                    natural,
                    txt,
                );
                tab.local_selected = vis.into_iter().collect();
            }
            ActivePane::Remote => {
                let vis = sorted_visible_indices(
                    &tab.remote_entries,
                    &tab.remote_filter,
                    show_hidden,
                    tab.remote_sort_col,
                    tab.remote_sort_asc,
                    natural,
                    txt,
                );
                tab.remote_selected = vis.into_iter().collect();
            }
        }
    }

    fn unselect_all_active(&mut self) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        match self.active_pane {
            ActivePane::Local => {
                tab.local_selected.clear();
                tab.local_anchor = None;
            }
            ActivePane::Remote => {
                tab.remote_selected.clear();
                tab.remote_anchor = None;
            }
        }
    }

    fn invert_selection_active(&mut self, txt: &UiText) {
        let show_hidden = self.prefs.show_hidden_files;
        let natural = self.prefs.natural_sort;
        let active_pane = self.active_pane;
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        match active_pane {
            ActivePane::Local => {
                let vis = sorted_visible_indices(
                    &tab.local_entries,
                    &tab.local_filter,
                    show_hidden,
                    tab.local_sort_col,
                    tab.local_sort_asc,
                    natural,
                    txt,
                );
                let mut next = HashSet::new();
                for i in vis {
                    if !tab.local_selected.contains(&i) {
                        next.insert(i);
                    }
                }
                tab.local_selected = next;
            }
            ActivePane::Remote => {
                let vis = sorted_visible_indices(
                    &tab.remote_entries,
                    &tab.remote_filter,
                    show_hidden,
                    tab.remote_sort_col,
                    tab.remote_sort_asc,
                    natural,
                    txt,
                );
                let mut next = HashSet::new();
                for i in vis {
                    if !tab.remote_selected.contains(&i) {
                        next.insert(i);
                    }
                }
                tab.remote_selected = next;
            }
        }
    }

    fn forget_hidden_selections(&mut self) {
        let show_hidden = self.prefs.show_hidden_files;
        for tab in &mut self.tabs {
            tab.forget_hidden_selection(show_hidden);
        }
    }

    fn toggle_hidden_files(&mut self) {
        self.prefs.show_hidden_files = !self.prefs.show_hidden_files;
        self.forget_hidden_selections();
        self.persist_prefs();
    }

    fn select_same_ext_active(&mut self, is_select: bool) {
        let show_hidden = self.prefs.show_hidden_files;
        let active_pane = self.active_pane;
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        let (entries, selected, anchor, filter) = match active_pane {
            ActivePane::Local => (
                &tab.local_entries,
                &mut tab.local_selected,
                tab.local_anchor,
                &tab.local_filter,
            ),
            ActivePane::Remote => (
                &tab.remote_entries,
                &mut tab.remote_selected,
                tab.remote_anchor,
                &tab.remote_filter,
            ),
        };
        let shown = ShownEntries::new(filter, show_hidden);
        let Some(primary) = primary_selected_index(selected, anchor) else {
            return;
        };
        let Some(target_entry) = entries.get(primary) else {
            return;
        };
        let target_is_dir = target_entry.is_dir();
        let target_ext = target_entry.extension().to_ascii_lowercase();
        for (i, entry) in entries.iter().enumerate() {
            if !shown.shows(entry) {
                continue;
            }
            let matches = if target_is_dir {
                entry.is_dir()
            } else {
                !entry.is_dir() && entry.extension().to_ascii_lowercase() == target_ext
            };
            if matches {
                if is_select {
                    selected.insert(i);
                } else {
                    selected.remove(&i);
                }
            }
        }
    }

    fn open_mkdir_prompt(&mut self, pane: ActivePane) {
        let txt = UiText::for_lang(self.prefs.lang);
        let Some((tab_id, connected)) = self.active_tab().map(|t| (t.id, t.connected)) else {
            return;
        };
        let kind = match pane {
            ActivePane::Local => PromptKind::MkdirLocal,
            ActivePane::Remote => {
                if !connected {
                    return;
                }
                PromptKind::MkdirRemote
            }
        };
        self.input_dialog = PromptInputDialog {
            open: true,
            just_opened: true,
            tab_id,
            server: self.server_of(tab_id),
            title: format!("{} (F7)", txt.act_new_directory),
            label: format!("{}:", txt.act_new_directory),
            value: String::new(),
            secondary_label: None,
            secondary_value: String::new(),
            kind,
        };
    }

    fn open_new_file_prompt(&mut self, pane: ActivePane) {
        let txt = UiText::for_lang(self.prefs.lang);
        let Some((tab_id, connected)) = self.active_tab().map(|t| (t.id, t.connected)) else {
            return;
        };
        let kind = match pane {
            ActivePane::Local => PromptKind::NewFileLocal,
            ActivePane::Remote => {
                if !connected {
                    return;
                }
                PromptKind::NewFileRemote
            }
        };
        self.input_dialog = PromptInputDialog {
            open: true,
            just_opened: true,
            tab_id,
            server: self.server_of(tab_id),
            title: txt.act_new_file.to_string(),
            label: format!("{}:", txt.act_new_file),
            value: String::new(),
            secondary_label: None,
            secondary_value: String::new(),
            kind,
        };
    }

    fn open_symlink_prompt(&mut self) {
        let txt = UiText::for_lang(self.prefs.lang);
        let Some(tab_id) = self.active_tab().filter(|t| t.connected).map(|t| t.id) else {
            return;
        };
        self.input_dialog = PromptInputDialog {
            open: true,
            just_opened: true,
            tab_id,
            server: self.server_of(tab_id),
            title: txt.act_new_symlink.to_string(),
            label: txt.symlink_name_label.into(),
            value: String::new(),
            secondary_label: Some(txt.symlink_target_label.into()),
            secondary_value: String::new(),
            kind: PromptKind::CreateSymlink,
        };
    }

    fn open_edit_symlink_prompt(&mut self, idx: usize) {
        let txt = UiText::for_lang(self.prefs.lang);
        let Some((tab_id, entry)) = self
            .active_tab()
            .filter(|t| t.connected)
            .and_then(|t| t.remote_entries.get(idx).cloned().map(|e| (t.id, e)))
        else {
            return;
        };
        self.input_dialog = PromptInputDialog {
            open: true,
            just_opened: true,
            tab_id,
            server: self.server_of(tab_id),
            title: txt.act_edit_link.to_string(),
            label: txt.symlink_name_label.into(),
            value: entry.name.clone(),
            secondary_label: Some(txt.symlink_target_label.into()),
            secondary_value: entry.symlink_target.unwrap_or_default(),
            kind: PromptKind::EditSymlink(entry.full_path),
        };
    }

    fn open_move_remote_to_prompt(&mut self, idx: usize) {
        let Some((selected, path, dir)) = self.active_tab().and_then(|t| {
            let entry = t.remote_entries.get(idx)?;
            Some((
                t.remote_selected.contains(&idx),
                entry.full_path.clone(),
                t.remote_dir.clone(),
            ))
        }) else {
            return;
        };
        let items = if selected {
            self.selected_remote_paths()
        } else {
            vec![path]
        };
        let target = match items.as_slice() {
            [one] => one.clone(),
            _ => join_remote_path(&dir, "*.*"),
        };
        self.open_move_remote_prompt(items, target);
    }

    fn open_rename_tab_prompt(&mut self, tab_id: Uuid) {
        let txt = UiText::for_lang(self.prefs.lang);
        let current = self
            .tab_by_id(tab_id)
            .map(|t| t.display_title().to_string())
            .unwrap_or_default();
        self.input_dialog = PromptInputDialog {
            open: true,
            just_opened: true,
            tab_id,
            server: self.server_of(tab_id),
            title: txt.tab_rename.to_string(),
            label: txt.prompt_new_name.into(),
            value: current,
            secondary_label: None,
            secondary_value: String::new(),
            kind: PromptKind::RenameTab(tab_id),
        };
    }

    fn open_save_workspace_prompt(&mut self) {
        let txt = UiText::for_lang(self.prefs.lang);
        let tab_id = self
            .active_tab()
            .map(|t| t.id)
            .unwrap_or_else(Uuid::nil);
        self.input_dialog = PromptInputDialog {
            open: true,
            just_opened: true,
            tab_id,
            server: self.server_of(tab_id),
            title: txt.ws_save_title.to_string(),
            label: txt.prompt_new_name.into(),
            value: format!("Workspace ({} tabs)", self.tabs.len()),
            secondary_label: None,
            secondary_value: String::new(),
            kind: PromptKind::SaveWorkspace,
        };
    }

    /// Not for changes in the dialog with the transfer settings, which can still take them back.
    fn set_transfer_options(&mut self, options: TransferOptions) {
        self.transfer_options = options;
        self.transfer_opts_dialog.defaults_changed(&self.transfer_options);
    }

    /// Default settings of all transfers.
    fn open_transfer_options(&mut self) {
        self.refresh_prefs();
        self.transfer_opts_dialog.open_for(&self.transfer_options, false);
    }

    /// Settings of the transfer that is being confirmed.
    fn open_options_of_pending_transfer(&mut self) {
        let Some(pending) = &self.pending_transfer else {
            return;
        };
        let defaults_were_open =
            self.transfer_opts_dialog.open && !self.transfer_opts_dialog.for_transfer;
        self.transfer_opts_dialog.open_for(&pending.options, true);
        if defaults_were_open {
            self.persist_transfer_options();
        }
    }

    fn open_bookmarks(&mut self) {
        if let Some(remote_dir) = self.active_tab().map(|t| t.remote_dir.clone()) {
            self.bookmarks_dialog.open = true;
            self.bookmarks_dialog.manual_path = remote_dir;
            self.bookmarks_dialog.selected = None;
        }
    }

    fn open_find_files(&mut self) {
        let Some((tab_id, search_path)) = self
            .active_tab()
            .filter(|t| t.connected)
            .map(|t| (t.id, t.remote_dir.clone()))
        else {
            return;
        };
        if self.find_dialog.owner_tab_id != Some(tab_id) {
            self.find_dialog.results.clear();
            self.find_dialog.selected_idx = None;
            self.find_dialog.searching = false;
        }
        self.find_dialog.open = true;
        self.find_dialog.just_opened = true;
        self.find_dialog.owner_tab_id = Some(tab_id);
        self.find_dialog.search_path = search_path;
    }

    fn open_sync_dialog(&mut self) {
        let Some((tab_id, local_root, remote_root)) = self
            .active_tab()
            .filter(|t| t.connected)
            .map(|t| (t.id, t.local_dir.clone(), t.remote_dir.clone()))
        else {
            return;
        };
        if let Some(command) = self.sync_dialog.open_for(tab_id, &local_root, &remote_root) {
            let _ = self.cmd_tx.send(command);
        }
        self.list_sync_profiles();
    }

    fn open_console_dialog(&mut self) {
        let Some(tab_id) = self.active_tab().filter(|t| t.connected).map(|t| t.id) else {
            return;
        };
        self.console_dialog.open = true;
        self.console_dialog.owner_tab_id = Some(tab_id);
    }

    fn open_generate_url(&mut self) {
        match self.active_tab().and_then(|t| t.config.clone()) {
            Some(cfg) => self.genurl_dialog.open_for_config(cfg),
            None => self.run_login_task(LoginTask::GenerateUrl),
        }
    }

    fn trigger_transfer_selected(&mut self) {
        self.trigger_transfer_or_move(false, false);
    }

    fn trigger_move_selected(&mut self) {
        let can_cross_move = self.prefs.view_mode == ViewMode::Commander
            && self.active_tab().is_some_and(|t| t.connected);
        if can_cross_move {
            self.trigger_transfer_or_move(true, false);
        } else {
            self.trigger_rename_selected(self.active_pane);
        }
    }

    fn trigger_transfer_or_move(&mut self, is_move: bool, force_confirm: bool) {
        self.trigger_transfer_into(is_move, force_confirm, None);
    }

    /// `target_dir` overrides the directory shown in the other panel.
    fn trigger_transfer_into(
        &mut self,
        is_move: bool,
        force_confirm: bool,
        target_dir: Option<String>,
    ) {
        let Some(tab) = self.active_tab() else {
            return;
        };
        if !tab.connected {
            return;
        }
        let tab_id = tab.id;
        let is_upload = self.active_pane == ActivePane::Local;
        let mut items = Vec::new();
        if is_upload {
            let mut sorted: Vec<usize> = tab.local_selected.iter().copied().collect();
            sorted.sort_unstable();
            for idx in sorted {
                if let Some(entry) = tab.local_entries.get(idx) {
                    items.push(TransferSource {
                        path: entry.full_path.clone(),
                        name: entry.name.clone(),
                        is_dir: command_runs::counts_as_directory(entry, true),
                        is_link: false,
                    });
                }
            }
        } else {
            let mut sorted: Vec<usize> = tab.remote_selected.iter().copied().collect();
            sorted.sort_unstable();
            for idx in sorted {
                if let Some(entry) = tab.remote_entries.get(idx) {
                    items.push(TransferSource {
                        path: entry.full_path.clone(),
                        name: entry.name.clone(),
                        is_dir: entry.is_dir(),
                        is_link: entry.kind == EntryKind::Symlink,
                    });
                }
            }
        }

        if items.is_empty() {
            return;
        }

        let default_target = if is_upload {
            join_remote_path(target_dir.as_deref().unwrap_or(&tab.remote_dir), "*.*")
        } else {
            target_dir
                .map_or_else(|| tab.local_dir.clone(), PathBuf::from)
                .join("*.*")
                .to_string_lossy()
                .into_owned()
        };

        let pending = PendingTransfer {
            tab_id,
            server: tab.server.clone(),
            is_upload,
            is_move,
            items,
            options: self.transfer_options.clone(),
        };
        if self.prefs.confirm_copy || is_move || force_confirm {
            let items = &pending.items;
            let txt = UiText::for_lang(self.prefs.lang);
            let verb = match (is_move, is_upload) {
                (true, true) => txt.xfer_op_move_up,
                (true, false) => txt.xfer_op_move_down,
                (false, true) => txt.xfer_op_upload,
                (false, false) => txt.xfer_op_download,
            };
            let dest_kind = if is_upload {
                txt.xfer_dir_remote
            } else {
                txt.xfer_dir_local
            };
            let summary = if items.len() == 1 {
                format!("{verb} '{}' {dest_kind}:", shown_name(&items[0].name))
            } else {
                format!(
                    "{verb} {} {} {dest_kind}:",
                    items.len(),
                    txt.props_items_suffix
                )
            };
            self.confirm_transfer(pending, summary, default_target);
        } else if self.prefs.transfer_in_background_default {
            self.execute_transfer(pending, &default_target);
        } else {
            self.start_foreground_transfer(pending, &default_target);
        }
    }

    fn confirm_transfer(&mut self, pending: PendingTransfer, summary: String, target: String) {
        self.copy_confirm = CopyConfirmState {
            open: true,
            is_upload: pending.is_upload,
            is_move: pending.is_move,
            source_summary: summary,
            target,
            background: self.prefs.transfer_in_background_default,
            open_transfer_settings: false,
            save_settings: false,
            just_opened: true,
        };
        self.pending_transfer = Some(pending);
        if self.transfer_opts_dialog.for_transfer {
            // It was about another transfer.
            self.transfer_opts_dialog.open = false;
        }
    }

    fn execute_transfer(&mut self, pending: PendingTransfer, target_dir: &str) {
        if !self.is_still_connected_to(pending.tab_id, pending.server.as_ref()) {
            return;
        }
        for item in self.transfer_items(pending, target_dir).into_iter().flatten() {
            let _ = self.cmd_tx.send(item.into_background());
        }
    }

    fn trigger_delete_selected(&mut self, pane: ActivePane) {
        self.trigger_delete_with(pane, false);
    }

    /// `is_alternative`: the user has pressed Shift.
    fn trigger_delete_with(&mut self, pane: ActivePane, is_alternative: bool) {
        let Some(tab) = self.active_tab() else {
            return;
        };
        let (tab_id, server) = (tab.id, tab.server.clone());
        let is_remote = pane == ActivePane::Remote;
        if is_remote && !tab.connected {
            return;
        }

        let mut items: Vec<(String, bool)> = Vec::new();
        if is_remote {
            let mut sorted: Vec<usize> = tab.remote_selected.iter().copied().collect();
            sorted.sort_unstable();
            for idx in sorted {
                if let Some(entry) = tab.remote_entries.get(idx) {
                    items.push((entry.full_path.clone(), entry.is_dir()));
                }
            }
        } else {
            let mut sorted: Vec<usize> = tab.local_selected.iter().copied().collect();
            sorted.sort_unstable();
            for idx in sorted {
                if let Some(entry) = tab.local_entries.get(idx) {
                    items.push((entry.full_path.clone(), entry.is_dir()));
                }
            }
        }

        if items.is_empty() {
            return;
        }

        self.delete_or_ask(PendingDelete {
            tab_id,
            server,
            is_remote,
            use_trash: self.prefs.use_recycle_bin != is_alternative,
            for_good: is_alternative,
            bin: None,
            items,
        });
    }

    fn delete_or_ask(&mut self, mut pending: PendingDelete) {
        if pending.is_remote {
            pending.bin = self.bin_for_deletion(pending.tab_id, pending.for_good);
        }
        if !self.prefs.confirm_delete {
            self.execute_delete(pending);
            return;
        }
        self.delete_confirm = DeleteConfirmState {
            open: true,
            is_remote: pending.is_remote,
            use_trash: pending.use_trash && !pending.is_remote,
            bin: pending.bin_notice(),
            item_names: pending
                .items
                .iter()
                .map(|(path, _)| shown_name(path).into_owned())
                .collect(),
        };
        self.pending_delete = Some(pending);
    }

    fn execute_delete(&mut self, pending: PendingDelete) {
        if pending.is_remote
            && !self.is_still_connected_to(pending.tab_id, pending.server.as_ref())
        {
            return;
        }
        let Some(tab_id) = self.tab_by_id(pending.tab_id).map(|tab| tab.id) else {
            return;
        };
        if pending.is_remote {
            if pending.bin != self.bin_for_deletion(tab_id, pending.for_good) {
                // The session was opened again with other settings, so the answer was about
                // something else.
                return self.delete_or_ask(pending);
            }
            return self.start_remote_work(UiCommand::DeleteRemote {
                id: Uuid::new_v4(),
                tab_id,
                deletion: pending.deletion(),
                server: pending.server,
                items: pending.items,
            });
        }
        let items = pending.items.into_iter().map(|(path, is_dir)| (path.into(), is_dir));
        let _ = self.cmd_tx.send(UiCommand::DeleteLocal {
            tab_id,
            items: items.collect(),
            use_trash: pending.use_trash,
        });
    }

    fn trigger_rename_selected(&mut self, pane: ActivePane) {
        let txt = UiText::for_lang(self.prefs.lang);
        let target: Option<(Uuid, String, PromptKind)> = self.active_tab().and_then(|tab| {
            let tab_id = tab.id;
            match pane {
                ActivePane::Local => {
                    let idx = primary_selected_index(&tab.local_selected, tab.local_anchor)?;
                    let entry = tab.local_entries.get(idx)?;
                    Some((
                        tab_id,
                        entry.name.clone(),
                        PromptKind::RenameLocal(PathBuf::from(&entry.full_path)),
                    ))
                }
                ActivePane::Remote => {
                    if !tab.connected {
                        return None;
                    }
                    let idx = primary_selected_index(&tab.remote_selected, tab.remote_anchor)?;
                    let entry = tab.remote_entries.get(idx)?;
                    Some((
                        tab_id,
                        entry.name.clone(),
                        PromptKind::RenameRemote(entry.full_path.clone()),
                    ))
                }
            }
        });
        if let Some((tab_id, value, kind)) = target {
            self.input_dialog = PromptInputDialog {
                open: true,
                just_opened: true,
                tab_id,
                server: self.server_of(tab_id),
                title: format!("{} (F2)", txt.act_rename),
                label: txt.prompt_new_name.into(),
                value,
                secondary_label: None,
                secondary_value: String::new(),
                kind,
            };
        }
    }

    fn trigger_duplicate_remote(&mut self, idx: usize) {
        let txt = UiText::for_lang(self.prefs.lang);
        let target: Option<(Uuid, String, String)> = self
            .active_tab()
            .filter(|t| t.connected)
            .and_then(|tab| {
                let entry = tab.remote_entries.get(idx)?;
                Some((tab.id, entry.name.clone(), entry.full_path.clone()))
            });
        if let Some((tab_id, name, full_path)) = target {
            self.input_dialog = PromptInputDialog {
                open: true,
                just_opened: true,
                tab_id,
                server: self.server_of(tab_id),
                title: txt.act_duplicate.to_string(),
                label: txt.prompt_target_path.into(),
                value: format!("{name}_copy"),
                secondary_label: None,
                secondary_value: String::new(),
                kind: PromptKind::DuplicateRemote(full_path),
            };
        }
    }

    /// Focused file of the active panel: tab, full path, `true` when local.
    fn focused_file(&self) -> Option<(Uuid, String, bool)> {
        let tab = self.active_tab()?;
        match self.active_pane {
            ActivePane::Local => {
                let idx = primary_selected_index(&tab.local_selected, tab.local_anchor)?;
                let entry = tab.local_entries.get(idx)?;
                (!Path::new(&entry.full_path).is_dir())
                    .then(|| (tab.id, entry.full_path.clone(), true))
            }
            ActivePane::Remote if tab.connected => {
                let idx = primary_selected_index(&tab.remote_selected, tab.remote_anchor)?;
                let entry = tab.remote_entries.get(idx)?;
                (!entry.is_dir()).then(|| (tab.id, entry.full_path.clone(), false))
            }
            ActivePane::Remote => None,
        }
    }

    fn trigger_view_selected(&mut self) {
        if let Some((tab_id, path, is_local)) = self.focused_file() {
            self.open_in_internal_editor(tab_id, path, is_local);
        }
    }

    fn trigger_edit_selected(&mut self) {
        if let Some((tab_id, path, is_local)) = self.focused_file() {
            self.edit_file(tab_id, path, is_local);
        }
    }

    fn trigger_properties_selected(&mut self) {
        let is_remote = self.active_pane == ActivePane::Remote;
        let extracted: Option<(Uuid, Vec<RemoteEntry>)> = self.active_tab().and_then(|tab| {
            if is_remote && !tab.connected {
                return None;
            }
            let entries: Vec<RemoteEntry> = if is_remote {
                let mut sorted: Vec<usize> = tab.remote_selected.iter().copied().collect();
                sorted.sort_unstable();
                sorted
                    .into_iter()
                    .filter_map(|i| tab.remote_entries.get(i).cloned())
                    .collect()
            } else {
                let mut sorted: Vec<usize> = tab.local_selected.iter().copied().collect();
                sorted.sort_unstable();
                sorted
                    .into_iter()
                    .filter_map(|i| tab.local_entries.get(i).cloned())
                    .collect()
            };
            (!entries.is_empty()).then_some((tab.id, entries))
        });
        if let Some((tab_id, selected_entries)) = extracted {
            let target_path = if selected_entries.len() == 1 {
                selected_entries[0].full_path.clone()
            } else {
                String::new()
            };
            let entry_refs: Vec<&RemoteEntry> = selected_entries.iter().collect();
            self.props_dialog.open_for_entries(is_remote, &entry_refs);
            self.props_dialog.owner_tab_id = Some(tab_id);
            self.props_dialog.server = self.server_of(tab_id);
            self.props_dialog.target_path = target_path;
        }
    }

    fn compare_directories(&mut self) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if !tab.connected {
            return;
        }
        let by_time = self.prefs.compare_by_time;
        let by_size = self.prefs.compare_by_size;
        let show_hidden = self.prefs.show_hidden_files;

        // Also of files that are not shown: one that the filter leaves out on a single side is not
        // missing there.
        let mut local_map: HashMap<String, usize> = HashMap::new();
        for (i, entry) in tab.local_entries.iter().enumerate() {
            if entry.name == "." || entry.name == ".." || entry.is_dir() {
                continue;
            }
            let key = if cfg!(windows) {
                entry.name.to_lowercase()
            } else {
                entry.name.clone()
            };
            local_map.insert(key, i);
        }

        let mut remote_map: HashMap<String, usize> = HashMap::new();
        for (i, entry) in tab.remote_entries.iter().enumerate() {
            if entry.name == "." || entry.name == ".." || entry.is_dir() {
                continue;
            }
            let key = if cfg!(windows) {
                entry.name.to_lowercase()
            } else {
                entry.name.clone()
            };
            remote_map.insert(key, i);
        }

        tab.local_selected.clear();
        tab.local_anchor = None;
        tab.remote_selected.clear();
        tab.remote_anchor = None;

        for (key, &l_idx) in &local_map {
            let l_entry = &tab.local_entries[l_idx];
            match remote_map.get(key) {
                None => {
                    tab.local_selected.insert(l_idx);
                }
                Some(&r_idx) => {
                    let r_entry = &tab.remote_entries[r_idx];
                    let secs = |t: Option<SystemTime>| {
                        t.and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs() as i64)
                    };
                    let order = match (secs(l_entry.modified), secs(r_entry.modified)) {
                        (Some(l), Some(r)) => r_entry.time_precision.compare(l, r),
                        _ => std::cmp::Ordering::Equal,
                    };
                    let local_newer = order.is_gt();
                    let remote_newer = order.is_lt();
                    let size_diff = l_entry.size != r_entry.size;
                    if (by_time && local_newer) || (by_size && size_diff && !remote_newer) {
                        tab.local_selected.insert(l_idx);
                    }
                    if (by_time && remote_newer) || (by_size && size_diff && !local_newer) {
                        tab.remote_selected.insert(r_idx);
                    }
                }
            }
        }

        for (key, &r_idx) in &remote_map {
            if !local_map.contains_key(key) {
                tab.remote_selected.insert(r_idx);
            }
        }

        let found = tab.local_selected.len() + tab.remote_selected.len();
        tab.forget_hidden_selection(show_hidden);
        let l_sel = tab.local_selected.len();
        let r_sel = tab.remote_selected.len();
        let not_shown = found - l_sel - r_sel;
        let mut message = if found == 0 {
            "Directories are identical.".to_string()
        } else {
            format!(
                "Compare Directories: {l_sel} local, {r_sel} remote newer/different item(s) selected."
            )
        };
        if not_shown > 0 {
            message += &format!(" {not_shown} more are not shown, so they were not selected.");
        }
        self.logs.push(LogEntry {
            time: Local::now(),
            level: LogLevel::Info,
            message,
        });
    }

    fn open_select_mask_dialog(&mut self, is_select: bool) {
        self.select_mask_dialog.open = true;
        self.select_mask_dialog.just_opened = true;
        self.select_mask_dialog.is_select = is_select;
        if self.select_mask_dialog.mask.trim().is_empty() {
            self.select_mask_dialog.mask = "*.*".to_string();
        }
    }

    fn apply_select_mask(&mut self, mask_str: &str, is_select: bool, include_dirs: bool) {
        if let Err(e) = FileMask::validate(mask_str) {
            self.log_error(e);
            return;
        }
        let mask = FileMask::parse(mask_str);
        let show_hidden = self.prefs.show_hidden_files;
        let active_pane = self.active_pane;
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        let (entries, selected, filter) = match active_pane {
            ActivePane::Local => (&tab.local_entries, &mut tab.local_selected, &tab.local_filter),
            ActivePane::Remote => {
                (&tab.remote_entries, &mut tab.remote_selected, &tab.remote_filter)
            }
        };
        let shown = ShownEntries::new(filter, show_hidden);
        for (idx, entry) in entries.iter().enumerate() {
            if !shown.shows(entry) {
                continue;
            }
            let is_dir = entry.is_dir();
            if is_dir && !include_dirs {
                continue;
            }
            if mask.matches_entry(&entry.name, is_dir, Some(entry.size), entry.modified) {
                if is_select {
                    selected.insert(idx);
                } else {
                    selected.remove(&idx);
                }
            }
        }
    }

    /// Terminal program from Preferences; `None` means the system terminal.
    fn terminal_program(&self) -> Option<PathBuf> {
        Some(self.prefs.custom_terminal_path.trim())
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
    }

    fn trigger_open_ssh_terminal(&mut self) {
        if let Some(tab_id) = self.active_tab().map(|tab| tab.id) {
            self.trigger_open_ssh_terminal_for_tab(tab_id);
        }
    }

    fn trigger_open_ssh_terminal_for_tab(&mut self, tab_id: Uuid) {
        let site = self
            .tab_by_id(tab_id)
            .filter(|tab| tab.connected)
            .and_then(|tab| Some((tab.config.clone()?, tab.remote_dir.clone())));
        self.open_ssh_terminals(site);
    }

    fn duplicate_active_session(&mut self) {
        self.duplicate_tab_at(self.active_tab);
    }

    fn duplicate_tab_at(&mut self, idx: usize) {
        let Some((mut cfg, site_id, local_dir, remote_dir, color_hex)) =
            self.tabs.get(idx).and_then(|t| {
                t.last_config
                    .clone()
                    .or_else(|| t.config.clone())
                    .map(|c| {
                        (
                            c,
                            t.site_id,
                            t.local_dir.clone(),
                            t.remote_dir.clone(),
                            t.color_hex.clone(),
                        )
                    })
            })
        else {
            return;
        };
        cfg.initial_remote_dir = Some(remote_dir);
        cfg.initial_local_dir = Some(local_dir.clone());
        self.create_new_tab(false);
        let opened = self.tabs.get_mut(self.active_tab).map(|tab| {
            tab.site_id = site_id;
            tab.color_hex = color_hex;
            tab.config = Some(cfg.clone());
            tab.last_config = Some(cfg.clone());
            tab.local_dir = local_dir.clone();
            tab.local_path_input = local_dir.to_string_lossy().into_owned();
            let _ = self.cmd_tx.send(UiCommand::ListLocal {
                tab_id: tab.id,
                path: local_dir,
            });
            tab.id
        });
        if let Some(tab_id) = opened {
            self.connect_tab(tab_id, cfg);
        }
    }

    fn copy_selected_file_names(&self, ctx: &egui::Context) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let names: Vec<String> = match self.active_pane {
            ActivePane::Local => {
                let mut sorted: Vec<usize> = tab.local_selected.iter().copied().collect();
                sorted.sort_unstable();
                sorted
                    .into_iter()
                    .filter_map(|i| tab.local_entries.get(i).map(|e| e.name.clone()))
                    .collect()
            }
            ActivePane::Remote => {
                let mut sorted: Vec<usize> = tab.remote_selected.iter().copied().collect();
                sorted.sort_unstable();
                sorted
                    .into_iter()
                    .filter_map(|i| tab.remote_entries.get(i).map(|e| e.name.clone()))
                    .collect()
            }
        };
        if !names.is_empty() {
            ctx.copy_text(names.join("\r\n"));
        }
    }

    fn copy_selected_session_urls(&self, ctx: &egui::Context) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        if !tab.connected {
            return;
        }
        let Some(cfg) = &tab.config else {
            return;
        };
        let mut sorted: Vec<usize> = tab.remote_selected.iter().copied().collect();
        sorted.sort_unstable();
        let urls: Vec<String> = sorted
            .into_iter()
            .filter_map(|i| tab.remote_entries.get(i))
            .map(|entry| {
                let mut entry_cfg = cfg.clone();
                entry_cfg.initial_remote_dir = Some(entry.full_path.clone());
                rscp_script::generate_session_url(&entry_cfg, false)
            })
            .collect();
        if !urls.is_empty() {
            ctx.copy_text(urls.join("\r\n"));
        } else {
            let mut dir_cfg = cfg.clone();
            dir_cfg.initial_remote_dir = Some(tab.remote_dir.clone());
            ctx.copy_text(rscp_script::generate_session_url(&dir_cfg, false));
        }
    }

    fn trigger_copy_remote_to_clipboard(&self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        if !tab.connected {
            return;
        }
        let paths: Vec<String> = tab
            .remote_selected
            .iter()
            .filter_map(|&idx| tab.remote_entries.get(idx).map(|e| e.full_path.clone()))
            .collect();
        if !paths.is_empty() {
            let _ = self.cmd_tx.send(UiCommand::CopyRemoteToClipboard {
                tab_id: tab.id,
                remote_paths: paths,
            });
        }
    }

    fn create_new_tab(&mut self, open_login: bool) {
        let txt = UiText::for_lang(self.prefs.lang);
        let new_tab = SessionTab::new(
            txt.new_session_title.into(),
            txt.status_disconnected.into(),
        );
        let _ = self.cmd_tx.send(UiCommand::ListLocal {
            tab_id: new_tab.id,
            path: new_tab.local_dir.clone(),
        });
        self.tabs.push(new_tab);
        self.active_tab = self.tabs.len() - 1;
        if open_login {
            self.login_form.open = true;
        }
    }

    fn copy_selected_full_paths(&self, ctx: &egui::Context) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let paths: Vec<String> = match self.active_pane {
            ActivePane::Local => {
                let mut sorted: Vec<usize> = tab.local_selected.iter().copied().collect();
                sorted.sort_unstable();
                sorted
                    .into_iter()
                    .filter_map(|i| tab.local_entries.get(i).map(|e| e.full_path.clone()))
                    .collect()
            }
            ActivePane::Remote => {
                let mut sorted: Vec<usize> = tab.remote_selected.iter().copied().collect();
                sorted.sort_unstable();
                sorted
                    .into_iter()
                    .filter_map(|i| tab.remote_entries.get(i).map(|e| e.full_path.clone()))
                    .collect()
            }
        };
        if !paths.is_empty() {
            ctx.copy_text(paths.join("\r\n"));
        } else {
            let fallback = match self.active_pane {
                ActivePane::Local => tab.local_dir.to_string_lossy().into_owned(),
                ActivePane::Remote => tab.remote_dir.clone(),
            };
            ctx.copy_text(fallback);
        }
    }

    fn copy_local_selected_to_clipboard(&self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let mut sorted: Vec<usize> = tab.local_selected.iter().copied().collect();
        sorted.sort_unstable();
        let paths: Vec<PathBuf> = sorted
            .into_iter()
            .filter_map(|i| {
                tab.local_entries
                    .get(i)
                    .map(|e| PathBuf::from(&e.full_path))
            })
            .collect();
        if !paths.is_empty() {
            let _ = self
                .cmd_tx
                .send(UiCommand::CopyLocalFilesToClipboard { paths });
        }
    }

    fn close_other_tabs(&mut self, keep_idx: usize) {
        if keep_idx >= self.tabs.len() || self.tabs.len() <= 1 {
            return;
        }
        let keep_id = self.tabs[keep_idx].id;
        let others = self.tabs.iter().map(|t| t.id).filter(|id| *id != keep_id);
        self.close_tabs(others.collect());
        if let Some(pos) = self.tabs.iter().position(|t| t.id == keep_id) {
            self.active_tab = pos;
        }
    }

    fn close_tab(&mut self, idx: usize) {
        if self.tabs.len() > 1 && idx < self.tabs.len() {
            self.close_tabs(vec![self.tabs[idx].id]);
        }
    }

    /// Closes the tabs, except for those that something would be lost with: these ask first.
    fn close_tabs(&mut self, ids: Vec<Uuid>) {
        let (ask, free): (Vec<_>, Vec<_>) =
            ids.into_iter().partition(|id| self.asks_before_closing_tab(*id));
        for ids in [free, ask] {
            if !ids.is_empty() {
                self.begin_ending(EndAction::CloseTabs(ids));
            }
        }
    }

    fn close_tab_now(&mut self, tab_id: Uuid) {
        let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        // A document may have been changed while there was another question.
        if self.tabs.len() <= 1 || self.multi_editor.hold_unsaved_for_tab(tab_id) {
            self.edited.release_uploads(Some(&[tab_id]));
            return;
        }
        self.give_up_foreground(tab_id);
        self.give_up_commands(tab_id);
        if self.fg_progress.tab_id == Some(tab_id) {
            self.fg_progress.open = false;
        }
        self.remember_directories(idx);
        let removed = self.tabs.remove(idx);
        let _ = self
            .cmd_tx
            .send(UiCommand::Disconnect { tab_id: removed.id });
        self.edited.close(Some(&[removed.id]));
        if self.sync_dialog.owner_tab_id == Some(removed.id) {
            self.sync_dialog.open = false;
            self.sync_dialog.owner_tab_id = None;
            self.sync_dialog.clear();
        }
        if self.find_dialog.owner_tab_id == Some(removed.id) {
            self.find_dialog.open = false;
            self.find_dialog.owner_tab_id = None;
        }
        if self.props_dialog.owner_tab_id == Some(removed.id) {
            self.props_dialog.open = false;
            self.props_dialog.owner_tab_id = None;
        }
        if self.console_dialog.owner_tab_id == Some(removed.id) {
            self.console_dialog.open = false;
            self.console_dialog.owner_tab_id = None;
        }
        if self.server_info_dialog.owner_tab_id == Some(removed.id) {
            self.server_info_dialog.open = false;
            self.server_info_dialog.owner_tab_id = None;
        }
        if self.kutd_dialog.owner_tab_id == Some(removed.id) {
            self.kutd_dialog.open = false;
            self.kutd_dialog.active = false;
            self.kutd_dialog.owner_tab_id = None;
        }
        self.multi_editor.close_docs_for_tab(removed.id);
        self.active_tab =
            next_active_tab_after_close(self.active_tab, idx, self.tabs.len());
    }

    fn render_menu_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, txt: &UiText) {
        let active_tab_id = self.tabs.get(self.active_tab).map(|t| t.id);
        let connected = self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.connected);
        let can_duplicate = self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.connected && t.config.is_some());
        let keep_active = self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.keep_up_to_date);
        let sync_browsing = self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.sync_browsing);

        egui::MenuBar::new().ui(ui, |ui| {
            // 1. Local
            ui.menu_button(txt.menu_local, |ui| {
                ui.set_min_width(215.0);
                if icons::menu_item(ui, IconKind::Refresh, txt.act_refresh, "Ctrl+R", true)
                    .clicked()
                {
                    if let Some(id) = active_tab_id {
                        if let Some(tab) = self.tabs.iter().find(|t| t.id == id) {
                            let _ = self.cmd_tx.send(UiCommand::ListLocal {
                                tab_id: id,
                                path: tab.local_dir.clone(),
                            });
                        }
                    }
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::NewFolder, txt.act_new_directory, "F7", true)
                    .clicked()
                {
                    self.open_mkdir_prompt(ActivePane::Local);
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::NewFile, txt.act_new_file, "", true).clicked() {
                    self.open_new_file_prompt(ActivePane::Local);
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::ExternalOpen,
                    txt.act_open_in_explorer,
                    "",
                    true,
                )
                .clicked()
                {
                    if let Some(tab) = self.tabs.get(self.active_tab) {
                        let _ = self.cmd_tx.send(UiCommand::OpenLocalInExplorer {
                            path: tab.local_dir.clone(),
                        });
                    }
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::Clipboard, txt.act_copy_path, "", true).clicked()
                {
                    if let Some(tab) = self.tabs.get(self.active_tab) {
                        ctx.copy_text(tab.local_dir.to_string_lossy().into_owned());
                    }
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(ui, IconKind::FolderUp, txt.act_parent_dir, "Backspace", true)
                    .clicked()
                {
                    self.active_pane = ActivePane::Local;
                    self.go_parent_active();
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::Home, txt.act_home_dir, "", true).clicked() {
                    if let Ok(home) =
                        std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"))
                    {
                        self.active_pane = ActivePane::Local;
                        self.navigate_local(PathBuf::from(home), true);
                    }
                    ui.close();
                }
            });

            // 2. Mark
            ui.menu_button(txt.menu_mark, |ui| {
                ui.set_min_width(215.0);
                if icons::menu_item(ui, IconKind::SelectMask, txt.act_select_mask, "+", true)
                    .clicked()
                {
                    self.open_select_mask_dialog(true);
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::SelectMask, txt.act_unselect_mask, "-", true)
                    .clicked()
                {
                    self.open_select_mask_dialog(false);
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(ui, IconKind::SelectAll, txt.act_select_all, "Ctrl+A", true)
                    .clicked()
                {
                    self.select_all_active(txt);
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::UnselectAll,
                    txt.act_unselect_all,
                    "Ctrl+Shift+L",
                    true,
                )
                .clicked()
                {
                    self.unselect_all_active();
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::InvertSelection,
                    txt.act_invert_selection,
                    "*",
                    true,
                )
                .clicked()
                {
                    self.invert_selection_active(txt);
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(ui, IconKind::SelectMask, txt.act_select_ext, "Alt++", true)
                    .clicked()
                {
                    self.select_same_ext_active(true);
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::SelectMask, txt.act_unselect_ext, "Alt+-", true)
                    .clicked()
                {
                    self.select_same_ext_active(false);
                    ui.close();
                }
                ui.separator();
                icons::submenu_item(ui, IconKind::Commander, txt.act_sort, |ui| {
                    ui.set_min_width(215.0);
                    for (col, label, key) in [
                        (SortColumn::Name, txt.col_name, "Ctrl+F3"),
                        (SortColumn::Ext, txt.col_ext, "Ctrl+F4"),
                        (SortColumn::Changed, txt.col_changed, "Ctrl+F5"),
                        (SortColumn::Size, txt.col_size, "Ctrl+F6"),
                        (SortColumn::Rights, txt.col_rights, "Ctrl+F7"),
                        (SortColumn::Owner, txt.col_owner, "Ctrl+F8"),
                        (SortColumn::Group, txt.col_group, "Ctrl+F9"),
                        (SortColumn::Type, txt.col_type, ""),
                    ] {
                        if icons::menu_item(ui, IconKind::Commander, label, key, true).clicked() {
                            self.sort_active_pane(col);
                            ui.close();
                        }
                    }
                });
            });

            // 3. Files
            ui.menu_button(txt.menu_files, |ui| {
                ui.set_min_width(235.0);
                let (xfer_icon, xfer_lbl) = if self.active_pane == ActivePane::Local {
                    (IconKind::Upload, txt.act_upload)
                } else {
                    (IconKind::Download, txt.act_download)
                };
                if icons::menu_item(ui, xfer_icon, xfer_lbl, "F5", connected).clicked() {
                    self.trigger_transfer_selected();
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::View, txt.act_view, "F3", true).clicked() {
                    self.trigger_view_selected();
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::Edit, txt.act_edit, "F4", true).clicked() {
                    self.trigger_edit_selected();
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(ui, IconKind::Rename, txt.act_rename, "F2", true).clicked() {
                    self.trigger_rename_selected(self.active_pane);
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::Move, txt.act_move, "F6", connected).clicked() {
                    self.trigger_move_selected();
                    ui.close();
                }
                let remote_active = connected && self.active_pane == ActivePane::Remote;
                if icons::menu_item(ui, IconKind::Move, txt.act_move_to, "Shift+F6", remote_active)
                    .clicked()
                {
                    if let Some(idx) = self
                        .active_tab()
                        .and_then(|t| primary_selected_index(&t.remote_selected, t.remote_anchor))
                    {
                        self.open_move_remote_to_prompt(idx);
                    }
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Duplicate,
                    txt.act_duplicate,
                    "Shift+F5",
                    remote_active,
                )
                .clicked()
                {
                    if let Some(idx) = self
                        .active_tab()
                        .and_then(|t| primary_selected_index(&t.remote_selected, t.remote_anchor))
                    {
                        self.trigger_duplicate_remote(idx);
                    }
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::NewFolder, txt.act_new_directory, "F7", true)
                    .clicked()
                {
                    self.open_mkdir_prompt(self.active_pane);
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::NewFile, txt.act_new_file, "Shift+F4", true)
                    .clicked()
                {
                    self.open_new_file_prompt(self.active_pane);
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::NewSymlink,
                    txt.act_new_symlink,
                    "Alt+F6",
                    connected,
                )
                .clicked()
                {
                    self.open_symlink_prompt();
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(ui, IconKind::Delete, txt.act_delete, "F8", true).clicked() {
                    self.trigger_delete_selected(self.active_pane);
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Properties,
                    txt.act_properties,
                    "F9",
                    self.active_pane == ActivePane::Local || connected,
                )
                .clicked()
                {
                    self.trigger_properties_selected();
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(
                    ui,
                    IconKind::Clipboard,
                    txt.act_copy_file_names,
                    "Ctrl+Shift+C",
                    true,
                )
                .clicked()
                {
                    self.copy_selected_file_names(ctx);
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Clipboard,
                    txt.act_copy_full_paths,
                    "Ctrl+Alt+C",
                    true,
                )
                .clicked()
                {
                    self.copy_selected_full_paths(ctx);
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::GenerateUrl,
                    txt.act_copy_urls,
                    "",
                    connected,
                )
                .clicked()
                {
                    self.copy_selected_session_urls(ctx);
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::ExternalOpen,
                    txt.act_copy_explorer_clipboard,
                    "",
                    connected,
                )
                .clicked()
                {
                    self.trigger_copy_remote_to_clipboard();
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::Clipboard, txt.act_paste_clip, "Ctrl+V", true)
                    .clicked()
                {
                    self.paste_clipboard_into_active_pane();
                    ui.close();
                }
            });

            // 4. Commands
            ui.menu_button(txt.menu_commands, |ui| {
                ui.set_min_width(260.0);
                if icons::menu_item(
                    ui,
                    IconKind::Compare,
                    txt.act_compare_dirs,
                    "Shift+F2",
                    connected,
                )
                .clicked()
                {
                    self.compare_directories();
                    ui.close();
                }
                let sync_browse_shortcut = if sync_browsing {
                    format!("{}  Ctrl+Alt+B", txt.badge_on_sync_browse)
                } else {
                    "Ctrl+Alt+B".to_string()
                };
                if icons::menu_item(
                    ui,
                    IconKind::SyncBrowse,
                    txt.act_sync_browsing,
                    &sync_browse_shortcut,
                    connected,
                )
                .clicked()
                {
                    if let Some(tab) = self.active_tab_mut() {
                        tab.sync_browsing = !tab.sync_browsing;
                    }
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::Sync, txt.act_synchronize, "Ctrl+S", connected)
                    .clicked()
                {
                    self.open_sync_dialog();
                    ui.close();
                }
                self.show_profiles_menu(ui, txt);
                let kutd_sc = if keep_active {
                    format!("{}  Ctrl+U", txt.badge_on)
                } else {
                    "Ctrl+U".to_string()
                };
                if icons::menu_item(
                    ui,
                    IconKind::KeepUpToDate,
                    txt.act_keep_up_to_date,
                    &kutd_sc,
                    connected,
                )
                .clicked()
                {
                    self.open_keep_up_to_date_dialog();
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(
                    ui,
                    IconKind::Console,
                    txt.act_command_line,
                    "Ctrl+Shift+M",
                    true,
                )
                .clicked()
                {
                    if self.prefs.show_command_line {
                        self.prefs.show_command_line = false;
                        self.persist_prefs();
                    } else {
                        self.show_command_line();
                    }
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::Find, txt.act_find_files, "Alt+F7", connected)
                    .clicked()
                {
                    self.open_find_files();
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Console,
                    txt.act_open_terminal,
                    "Ctrl+Shift+T",
                    connected,
                )
                .clicked()
                {
                    self.open_console_dialog();
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::TerminalSsh,
                    txt.act_open_ssh_terminal,
                    "Ctrl+P",
                    connected,
                )
                .clicked()
                {
                    self.trigger_open_ssh_terminal();
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Bookmark,
                    txt.act_bookmarks,
                    "Ctrl+O",
                    connected,
                )
                .clicked()
                {
                    self.open_bookmarks();
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(
                    ui,
                    IconKind::CustomCmd,
                    txt.act_custom_commands,
                    "",
                    true,
                )
                .clicked()
                {
                    self.custom_cmds_dialog.open = true;
                    ui.close();
                }
                let quick_cmds: Vec<CustomCommand> = self.custom_cmd_store.list().to_vec();
                for cmd in quick_cmds {
                    let enabled = !cmd.remote || connected;
                    if icons::menu_item(
                        ui,
                        IconKind::CustomCmd,
                        &cmd.name,
                        &cmd.shortcut,
                        enabled,
                    )
                    .clicked()
                    {
                        self.run_custom_command(cmd);
                        ui.close();
                    }
                }
            });

            // 5. Session
            ui.menu_button(txt.menu_session, |ui| {
                ui.set_min_width(245.0);
                if icons::menu_item(ui, IconKind::Connect, txt.act_new_session, "", true).clicked()
                {
                    self.login_form.open = true;
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Duplicate,
                    txt.act_duplicate_session,
                    "",
                    can_duplicate,
                )
                .clicked()
                {
                    self.duplicate_active_session();
                    ui.close();
                }
                let can_disconnect = self.active_tab().is_some_and(SessionTab::can_disconnect);
                if icons::menu_item(ui, IconKind::Disconnect, txt.act_disconnect, "", can_disconnect)
                    .clicked()
                {
                    if let Some(tab_id) = active_tab_id {
                        self.disconnect_tab_by_id(tab_id);
                    }
                    ui.close();
                }
                let can_reconnect = self
                    .tabs
                    .get(self.active_tab)
                    .is_some_and(|t| self.reconnect_config(t).is_some());
                if icons::menu_item(
                    ui,
                    IconKind::Refresh,
                    txt.tab_reconnect,
                    "Ctrl+Shift+R",
                    can_reconnect,
                )
                .clicked()
                {
                    self.reconnect_tab(self.active_tab);
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::Save, txt.tab_save_workspace, "", true).clicked()
                {
                    self.open_save_workspace_prompt();
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::GenerateUrl, txt.act_generate_url, "", true)
                    .clicked()
                {
                    self.open_generate_url();
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(
                    ui,
                    IconKind::ServerInfo,
                    txt.act_server_info,
                    "",
                    connected,
                )
                .clicked()
                {
                    if let Some(tab_id) = self.active_tab().map(|t| t.id) {
                        self.server_info_dialog.open = true;
                        self.server_info_dialog.owner_tab_id = Some(tab_id);
                        self.server_info_dialog.loading = true;
                        let _ = self
                            .cmd_tx
                            .send(UiCommand::GetServerInfo { tab_id });
                    }
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::Cleanup, txt.act_cleanup, "", true).clicked() {
                    self.cleanup_dialog.open = true;
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(ui, IconKind::Quit, txt.act_quit, "F10", true).clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    ui.close();
                }
            });

            // 6. Tabs
            ui.menu_button(txt.menu_tabs, |ui| {
                ui.set_min_width(230.0);
                if icons::menu_item(ui, IconKind::TabNew, txt.act_new_tab, "", true).clicked() {
                    self.create_new_tab(true);
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Duplicate,
                    txt.act_duplicate_session,
                    "",
                    can_duplicate,
                )
                .clicked()
                {
                    self.duplicate_active_session();
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::TabClose,
                    txt.act_close_tab,
                    "",
                    self.tabs.len() > 1,
                )
                .clicked()
                {
                    self.close_tab(self.active_tab);
                    ui.close();
                }
                ui.separator();
                let tab_items: Vec<(String, bool)> = self
                    .tabs
                    .iter()
                    .enumerate()
                    .map(|(i, t)| {
                        (
                            format!("{}. {} [{}]", i + 1, t.title, t.protocol_label),
                            t.connected,
                        )
                    })
                    .collect();
                for (i, (label, is_conn)) in tab_items.into_iter().enumerate() {
                    let kind = if is_conn {
                        IconKind::Lock
                    } else {
                        IconKind::Site
                    };
                    let badge = if i == self.active_tab { "●" } else { "" };
                    if icons::menu_item(ui, kind, &label, badge, true).clicked() {
                        self.active_tab = i;
                        ui.close();
                    }
                }
            });

            // 7. Options
            ui.menu_button(txt.menu_options, |ui| {
                ui.set_min_width(225.0);
                let mut changed = false;
                if icons::menu_item(
                    ui,
                    IconKind::Commander,
                    txt.act_commander_view,
                    if self.prefs.view_mode == ViewMode::Commander {
                        "✓"
                    } else {
                        ""
                    },
                    true,
                )
                .clicked()
                {
                    self.prefs.view_mode = ViewMode::Commander;
                    changed = true;
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Explorer,
                    txt.act_explorer_view,
                    if self.prefs.view_mode == ViewMode::Explorer {
                        "✓"
                    } else {
                        ""
                    },
                    true,
                )
                .clicked()
                {
                    self.prefs.view_mode = ViewMode::Explorer;
                    self.active_pane = ActivePane::Remote;
                    changed = true;
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(
                    ui,
                    IconKind::TransferSettings,
                    txt.act_transfer_settings,
                    "",
                    true,
                )
                .clicked()
                {
                    self.open_transfer_options();
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::Settings, txt.act_preferences, "", true)
                    .clicked()
                {
                    self.prefs_dialog.open = true;
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(
                    ui,
                    IconKind::ThemeLight,
                    txt.pref_theme_light,
                    if self.prefs.theme == UiTheme::WinScpLight {
                        "✓"
                    } else {
                        ""
                    },
                    true,
                )
                .clicked()
                {
                    self.prefs.theme = UiTheme::WinScpLight;
                    changed = true;
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::ThemeDark,
                    txt.pref_theme_dark,
                    if self.prefs.theme == UiTheme::WindowsDark {
                        "✓"
                    } else {
                        ""
                    },
                    true,
                )
                .clicked()
                {
                    self.prefs.theme = UiTheme::WindowsDark;
                    changed = true;
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(
                    ui,
                    IconKind::Language,
                    "English",
                    if self.prefs.lang == Lang::En { "✓" } else { "" },
                    true,
                )
                .clicked()
                {
                    self.prefs.lang = Lang::En;
                    changed = true;
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Language,
                    "Tiếng Việt",
                    if self.prefs.lang == Lang::Vi { "✓" } else { "" },
                    true,
                )
                .clicked()
                {
                    self.prefs.lang = Lang::Vi;
                    changed = true;
                    ui.close();
                }
                ui.separator();
                changed |= ui
                    .checkbox(&mut self.prefs.show_hidden_files, txt.pref_show_hidden)
                    .changed();
                changed |= ui
                    .checkbox(&mut self.prefs.show_queue_panel, txt.pref_show_queue)
                    .changed();
                changed |= ui
                    .checkbox(&mut self.prefs.show_local_tree, txt.prefs_show_local_tree)
                    .changed();
                changed |= ui
                    .checkbox(
                        &mut self.prefs.show_remote_tree_commander,
                        txt.prefs_show_remote_tree,
                    )
                    .changed();
                changed |= ui
                    .checkbox(&mut self.prefs.swap_panels, txt.prefs_swap_panels)
                    .changed();
                if changed {
                    self.persist_prefs();
                }
            });

            // 8. Remote
            ui.menu_button(txt.menu_remote, |ui| {
                ui.set_min_width(225.0);
                if icons::menu_item(ui, IconKind::Refresh, txt.act_refresh, "Ctrl+R", connected)
                    .clicked()
                {
                    if let Some(tab) = self.tabs.get(self.active_tab) {
                        let _ = self.cmd_tx.send(UiCommand::ListRemote {
                            tab_id: tab.id,
                            path: tab.remote_dir.clone(),
                        });
                    }
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::NewFolder,
                    txt.act_new_directory,
                    "F7",
                    connected,
                )
                .clicked()
                {
                    self.open_mkdir_prompt(ActivePane::Remote);
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::NewFile, txt.act_new_file, "", connected)
                    .clicked()
                {
                    self.open_new_file_prompt(ActivePane::Remote);
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::NewSymlink, txt.act_new_symlink, "", connected)
                    .clicked()
                {
                    self.open_symlink_prompt();
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Bookmark,
                    txt.act_bookmarks,
                    "Ctrl+O",
                    connected,
                )
                .clicked()
                {
                    self.open_bookmarks();
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Properties,
                    txt.act_properties,
                    "F9",
                    connected,
                )
                .clicked()
                {
                    self.trigger_properties_selected();
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Console,
                    txt.act_open_terminal,
                    "",
                    connected,
                )
                .clicked()
                {
                    self.open_console_dialog();
                    ui.close();
                }
                if icons::menu_item(
                    ui,
                    IconKind::Bookmark,
                    txt.act_add_bookmark,
                    "Ctrl+B",
                    connected,
                )
                .clicked()
                {
                    self.add_remote_bookmark();
                    ui.close();
                }
                if icons::menu_item(ui, IconKind::Clipboard, txt.act_copy_path, "Ctrl+]", connected)
                    .clicked()
                {
                    self.copy_pane_path(ctx, ActivePane::Remote);
                    ui.close();
                }
                ui.separator();
                if icons::menu_item(ui, IconKind::Home, txt.act_root_dir, "Ctrl+\\", connected)
                    .clicked()
                {
                    self.navigate_remote("/".into(), true);
                    ui.close();
                }
                let has_bin = self
                    .active_tab()
                    .is_some_and(|tab| tab.connected && tab.recycle_bin.is_some());
                let label = txt.act_open_recycle_bin;
                if icons::menu_item(ui, IconKind::Delete, label, "", has_bin).clicked() && has_bin {
                    self.open_recycle_bin();
                    ui.close();
                }
            });

            // 9. Help
            ui.menu_button(txt.menu_help, |ui| {
                ui.set_min_width(185.0);
                if icons::menu_item(ui, IconKind::Info, txt.act_about, "", true).clicked() {
                    self.about_open = true;
                    ui.close();
                }
            });
        });
    }

    fn render_main_toolbar(&mut self, ui: &mut egui::Ui, txt: &UiText) {
        let active_tab_id = self.tabs.get(self.active_tab).map(|t| t.id);
        let connected = self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.connected);
        let keep_active = self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.keep_up_to_date);
        let sync_browsing = self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.sync_browsing);

        let can_disconnect = self.active_tab().is_some_and(SessionTab::can_disconnect);

        ui.horizontal(|ui| {
            if icons::icon_button(ui, IconKind::Connect, txt.act_new_session, txt.act_new_session)
                .clicked()
            {
                self.login_form.open = true;
            }
            if ui
                .add_enabled_ui(can_disconnect, |ui| {
                    icons::icon_button(ui, IconKind::Disconnect, "", txt.act_disconnect)
                })
                .inner
                .clicked()
            {
                if let Some(tab_id) = active_tab_id {
                    self.disconnect_tab_by_id(tab_id);
                }
            }
            ui.separator();

            ui.add_enabled_ui(connected, |ui| {
                if icons::icon_button(ui, IconKind::Compare, "", txt.act_compare_dirs).clicked() {
                    self.compare_directories();
                }
                if icons::icon_toggle_button(
                    ui,
                    IconKind::SyncBrowse,
                    "",
                    txt.act_sync_browsing,
                    sync_browsing,
                )
                .clicked()
                {
                    if let Some(tab) = self.active_tab_mut() {
                        tab.sync_browsing = !tab.sync_browsing;
                    }
                }
                if icons::icon_button(ui, IconKind::Sync, txt.sync_title, txt.act_synchronize)
                    .clicked()
                {
                    self.open_sync_dialog();
                }
                let keep_lbl = if keep_active {
                    txt.toolbar_keep_up_to_date_on
                } else {
                    txt.toolbar_keep_up_to_date
                };
                if icons::icon_toggle_button(
                    ui,
                    IconKind::KeepUpToDate,
                    keep_lbl,
                    txt.act_keep_up_to_date,
                    keep_active,
                )
                .clicked()
                {
                    self.open_keep_up_to_date_dialog();
                }
                if icons::icon_button(ui, IconKind::Find, txt.find_title, txt.act_find_files)
                    .clicked()
                {
                    self.open_find_files();
                }
                if icons::icon_button(
                    ui,
                    IconKind::Console,
                    txt.console_title,
                    txt.act_open_terminal,
                )
                .clicked()
                {
                    self.open_console_dialog();
                }
                if icons::icon_button(ui, IconKind::TerminalSsh, "", txt.act_open_ssh_terminal)
                    .clicked()
                {
                    self.trigger_open_ssh_terminal();
                }
                if icons::icon_button(ui, IconKind::Bookmark, "", txt.act_bookmarks).clicked() {
                    self.open_bookmarks();
                }
            });

            ui.separator();

            if icons::icon_button(
                ui,
                IconKind::TransferSettings,
                "",
                txt.act_transfer_settings,
            )
            .clicked()
            {
                self.open_transfer_options();
            }
            if icons::icon_button(ui, IconKind::GenerateUrl, "", txt.act_generate_url).clicked() {
                self.open_generate_url();
            }
            if icons::icon_button(ui, IconKind::Settings, "", txt.act_preferences).clicked() {
                self.prefs_dialog.open = true;
            }

            ui.separator();

            if icons::icon_toggle_button(
                ui,
                IconKind::Commander,
                "",
                txt.act_commander_view,
                self.prefs.view_mode == ViewMode::Commander,
            )
            .clicked()
            {
                self.prefs.view_mode = ViewMode::Commander;
                self.persist_prefs();
            }
            if icons::icon_toggle_button(
                ui,
                IconKind::Explorer,
                "",
                txt.act_explorer_view,
                self.prefs.view_mode == ViewMode::Explorer,
            )
            .clicked()
            {
                self.prefs.view_mode = ViewMode::Explorer;
                self.active_pane = ActivePane::Remote;
                self.persist_prefs();
            }
            if icons::icon_toggle_button(
                ui,
                IconKind::FolderOpen,
                "",
                txt.act_local_tree,
                self.prefs.show_local_tree,
            )
            .clicked()
            {
                self.prefs.show_local_tree = !self.prefs.show_local_tree;
                self.persist_prefs();
            }
            let (theme_icon, theme_tip) = match self.prefs.theme {
                UiTheme::WinScpLight => (IconKind::ThemeDark, txt.pref_theme_dark),
                UiTheme::WindowsDark => (IconKind::ThemeLight, txt.pref_theme_light),
            };
            if icons::icon_button(ui, theme_icon, "", theme_tip).clicked() {
                self.prefs.theme = match self.prefs.theme {
                    UiTheme::WinScpLight => UiTheme::WindowsDark,
                    UiTheme::WindowsDark => UiTheme::WinScpLight,
                };
                self.persist_prefs();
            }
            if icons::icon_button(ui, IconKind::Refresh, "", txt.act_refresh).clicked() {
                if let Some(id) = active_tab_id {
                    self.refresh_tab(id);
                }
            }
        });
    }

    fn render_tab_bar(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        txt: &UiText,
        colors: ThemeColors,
    ) {
        enum TabPopupAction {
            Reconnect(usize),
            Duplicate(usize),
            Rename(Uuid),
            SetColor(usize, Option<String>),
            SaveAsSite(usize),
            SaveWorkspace,
            CopyUrl(usize),
            OpenSsh(Uuid),
            ServerInfo(Uuid),
            Disconnect(Uuid),
            Close(usize),
            CloseOthers(usize),
        }

        let mut close_idx: Option<usize> = None;
        let mut switch_idx: Option<usize> = None;
        let mut popup_act: Option<TabPopupAction> = None;
        let tab_count = self.tabs.len();

        ui.horizontal(|ui| {
            for (i, tab) in self.tabs.iter().enumerate() {
                let is_active = i == self.active_tab;
                let fill = if is_active {
                    colors.pane_bg
                } else {
                    colors.inactive_header_bg
                };
                let custom_color = tab.color_hex.as_deref().and_then(parse_hex_color);
                let stroke = Stroke::new(
                    1.0,
                    if is_active {
                        custom_color.unwrap_or(colors.active_header_bg)
                    } else {
                        colors.border
                    },
                );

                let tab_id = tab.id;
                let has_cfg = tab.last_config.is_some() || tab.config.is_some();
                let is_conn = tab.connected;
                let can_disconnect = tab.can_disconnect();
                let cur_color_hex = tab.color_hex.clone();

                let tab_resp = Frame::new()
                    .fill(fill)
                    .stroke(stroke)
                    .corner_radius(CornerRadius::same(2))
                    .inner_margin(Margin::symmetric(6, 2))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            icons::draw_icon(
                                ui,
                                if tab.connected {
                                    if tab.security_info.is_some() {
                                        IconKind::Lock
                                    } else {
                                        IconKind::Site
                                    }
                                } else {
                                    IconKind::Site
                                },
                                13.0,
                            );
                            let lbl = format!("{} [{}]", tab.display_title(), tab.protocol_label);
                            let resp = ui.add(
                                egui::Label::new(if is_active {
                                    RichText::new(lbl).strong()
                                } else {
                                    RichText::new(lbl)
                                })
                                .sense(Sense::click()),
                            );
                            if resp.clicked() {
                                switch_idx = Some(i);
                            }
                            if resp.middle_clicked() && tab_count > 1 {
                                close_idx = Some(i);
                            }
                            resp.context_menu(|ui| {
                                ui.set_min_width(235.0);
                                if icons::menu_item(
                                    ui,
                                    IconKind::Refresh,
                                    txt.tab_reconnect,
                                    "Ctrl+Shift+R",
                                    self.reconnect_config(tab).is_some(),
                                )
                                .clicked()
                                {
                                    popup_act = Some(TabPopupAction::Reconnect(i));
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::Duplicate,
                                    txt.act_duplicate_session,
                                    "",
                                    has_cfg,
                                )
                                .clicked()
                                {
                                    popup_act = Some(TabPopupAction::Duplicate(i));
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::Rename,
                                    txt.tab_rename,
                                    "",
                                    true,
                                )
                                .clicked()
                                {
                                    popup_act = Some(TabPopupAction::Rename(tab_id));
                                    ui.close();
                                }
                                ui.menu_button(txt.tab_color, |ui| {
                                    ui.set_min_width(150.0);
                                    if ui
                                        .selectable_label(
                                            cur_color_hex.is_none(),
                                            txt.site_color_none,
                                        )
                                        .clicked()
                                    {
                                        popup_act = Some(TabPopupAction::SetColor(i, None));
                                        ui.close();
                                    }
                                    ui.separator();
                                    for (cname, hex) in TAB_COLOR_PRESETS {
                                        let is_sel = cur_color_hex.as_deref() == Some(hex);
                                        ui.horizontal(|ui| {
                                            let (swatch, _) = ui.allocate_exact_size(
                                                vec2(12.0, 12.0),
                                                Sense::hover(),
                                            );
                                            if let Some(c) = parse_hex_color(hex) {
                                                ui.painter().rect_filled(
                                                    swatch,
                                                    CornerRadius::same(2),
                                                    c,
                                                );
                                            }
                                            if ui.selectable_label(is_sel, cname).clicked() {
                                                popup_act = Some(TabPopupAction::SetColor(
                                                    i,
                                                    Some(hex.to_string()),
                                                ));
                                                ui.close();
                                            }
                                        });
                                    }
                                });
                                if icons::menu_item(
                                    ui,
                                    IconKind::Save,
                                    txt.tab_save_site,
                                    "",
                                    has_cfg,
                                )
                                .clicked()
                                {
                                    popup_act = Some(TabPopupAction::SaveAsSite(i));
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::Save,
                                    txt.tab_save_workspace,
                                    "",
                                    true,
                                )
                                .clicked()
                                {
                                    popup_act = Some(TabPopupAction::SaveWorkspace);
                                    ui.close();
                                }
                                ui.separator();
                                if icons::menu_item(
                                    ui,
                                    IconKind::GenerateUrl,
                                    txt.act_copy_urls,
                                    "",
                                    has_cfg,
                                )
                                .clicked()
                                {
                                    popup_act = Some(TabPopupAction::CopyUrl(i));
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::TerminalSsh,
                                    txt.act_open_ssh_terminal,
                                    "Ctrl+P",
                                    is_conn,
                                )
                                .clicked()
                                {
                                    popup_act = Some(TabPopupAction::OpenSsh(tab_id));
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::ServerInfo,
                                    txt.act_server_info,
                                    "",
                                    is_conn,
                                )
                                .clicked()
                                {
                                    popup_act = Some(TabPopupAction::ServerInfo(tab_id));
                                    ui.close();
                                }
                                ui.separator();
                                if icons::menu_item(
                                    ui,
                                    IconKind::Disconnect,
                                    txt.act_disconnect,
                                    "",
                                    can_disconnect,
                                )
                                .clicked()
                                {
                                    popup_act = Some(TabPopupAction::Disconnect(tab_id));
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::TabClose,
                                    txt.act_close_tab,
                                    "Ctrl+W",
                                    tab_count > 1,
                                )
                                .clicked()
                                {
                                    popup_act = Some(TabPopupAction::Close(i));
                                    ui.close();
                                }
                                if icons::menu_item(
                                    ui,
                                    IconKind::TabClose,
                                    txt.tab_close_others,
                                    "",
                                    tab_count > 1,
                                )
                                .clicked()
                                {
                                    popup_act = Some(TabPopupAction::CloseOthers(i));
                                    ui.close();
                                }
                            });
                            if tab_count > 1
                                && icons::close_tab_button(ui, txt.act_close_tab).clicked()
                            {
                                close_idx = Some(i);
                            }
                        });
                    });

                let r = tab_resp.response.rect;
                if let Some(c) = custom_color {
                    let accent = egui::Rect::from_min_max(
                        r.min,
                        egui::pos2(r.max.x, (r.min.y + 3.0).min(r.max.y)),
                    );
                    ui.painter().rect_filled(accent, CornerRadius::ZERO, c);
                } else if is_active {
                    let accent = egui::Rect::from_min_max(
                        r.min,
                        egui::pos2(r.max.x, (r.min.y + 2.0).min(r.max.y)),
                    );
                    ui.painter()
                        .rect_filled(accent, CornerRadius::ZERO, colors.active_header_bg);
                }
            }

            if icons::icon_button(ui, IconKind::TabNew, txt.act_new_tab, txt.act_new_tab)
                .clicked()
            {
                self.create_new_tab(true);
            }
        });

        if let Some(i) = switch_idx {
            self.active_tab = i;
        }
        if let Some(ci) = close_idx {
            self.close_tab(ci);
        }
        if let Some(act) = popup_act {
            match act {
                TabPopupAction::Reconnect(i) => {
                    self.active_tab = i.min(self.tabs.len().saturating_sub(1));
                    self.reconnect_tab(i);
                }
                TabPopupAction::Duplicate(i) => {
                    self.duplicate_tab_at(i);
                }
                TabPopupAction::Rename(tab_id) => {
                    self.open_rename_tab_prompt(tab_id);
                }
                TabPopupAction::SetColor(i, hex) => {
                    if let Some(tab) = self.tabs.get_mut(i) {
                        tab.color_hex = hex;
                    }
                }
                TabPopupAction::SaveAsSite(i) => {
                    if let Some(cfg) = self
                        .tabs
                        .get(i)
                        .and_then(|t| t.last_config.clone().or_else(|| t.config.clone()))
                    {
                        self.login_form.open_with(cfg, None);
                    }
                }
                TabPopupAction::SaveWorkspace => {
                    self.open_save_workspace_prompt();
                }
                TabPopupAction::CopyUrl(i) => {
                    if let Some(tab) = self.tabs.get(i) {
                        if let Some(cfg) = tab.last_config.as_ref().or(tab.config.as_ref()) {
                            let mut c = cfg.clone();
                            c.initial_remote_dir = Some(tab.remote_dir.clone());
                            ctx.copy_text(rscp_script::generate_session_url(&c, false));
                        }
                    }
                }
                TabPopupAction::OpenSsh(tab_id) => {
                    self.trigger_open_ssh_terminal_for_tab(tab_id);
                }
                TabPopupAction::ServerInfo(tab_id) => {
                    self.server_info_dialog.open = true;
                    self.server_info_dialog.owner_tab_id = Some(tab_id);
                    self.server_info_dialog.loading = true;
                    let _ = self.cmd_tx.send(UiCommand::GetServerInfo { tab_id });
                }
                TabPopupAction::Disconnect(tab_id) => {
                    self.disconnect_tab_by_id(tab_id);
                }
                TabPopupAction::Close(i) => {
                    self.close_tab(i);
                }
                TabPopupAction::CloseOthers(i) => {
                    self.close_other_tabs(i);
                }
            }
        }

        // Sleek 1-line Reconnect Banner when active tab is disconnected and can be connected again
        let banner_info = self.active_tab().and_then(|t| {
            (!t.connected && t.was_connected)
                .then(|| self.reconnect_config(t).map(|c| format!("{}@{}:{}", c.username, c.host, c.port)))
                .flatten()
        });
        if let Some(target_label) = banner_info {
            let dark = ui.visuals().dark_mode;
            let fill = if dark {
                Color32::from_rgb(66, 52, 18)
            } else {
                Color32::from_rgb(255, 248, 225)
            };
            let stroke = Stroke::new(1.0, Color32::from_rgb(214, 158, 46));
            ui.add_space(2.0);
            let mut do_reconnect = false;
            Frame::new()
                .fill(fill)
                .stroke(stroke)
                .corner_radius(CornerRadius::same(2))
                .inner_margin(Margin::symmetric(8, 3))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        icons::draw_icon(ui, IconKind::Disconnect, 14.0);
                        ui.label(
                            RichText::new(format!("{} ({target_label})", txt.reconnect_banner_msg))
                                .small(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if icons::dialog_button(
                                ui,
                                Some(IconKind::Refresh),
                                txt.tab_reconnect,
                                DialogBtnStyle::Primary,
                                true,
                            )
                            .clicked()
                            {
                                do_reconnect = true;
                            }
                        });
                    });
                });
            if do_reconnect {
                self.reconnect_tab(self.active_tab);
            }
        }
    }

    fn render_typeahead_bar(&mut self, ui: &mut egui::Ui, txt: &UiText, colors: ThemeColors) {
        let mut jump_now = false;
        let mut next_match = false;
        let mut close_now = false;
        let is_behind_dialog = self.any_modal_open();

        Frame::new()
            .fill(colors.statusbar_bg)
            .stroke(Stroke::new(1.0, colors.active_header_bg))
            .inner_margin(Margin::symmetric(6, 2))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    icons::draw_icon(ui, IconKind::Find, 13.0);
                    let resp = ui.add(
                        TextEdit::singleline(&mut self.typeahead_query)
                            .hint_text(txt.act_typeahead_hint)
                            .desired_width((ui.available_width() - 32.0).max(80.0)),
                    );
                    if self.typeahead_just_opened {
                        resp.request_focus();
                        self.typeahead_just_opened = false;
                    }
                    if resp.changed() {
                        jump_now = true;
                    }
                    if resp.has_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        jump_now = true;
                        next_match = true;
                    }
                    if !is_behind_dialog && ui.input(|i| i.key_pressed(Key::Escape)) {
                        close_now = true;
                    }
                    if icons::clear_inline_button(ui, txt.btn_close).clicked() {
                        close_now = true;
                    }
                });
            });

        if close_now {
            self.typeahead_open = false;
            self.typeahead_query.clear();
        } else if jump_now {
            self.apply_typeahead_jump(next_match, txt);
        }
    }

    fn render_local_pane(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        txt: &UiText,
        colors: ThemeColors,
    ) -> egui::Rect {
        if self.tabs.is_empty() {
            return ui.available_rect_before_wrap();
        }
        self.active_tab = self.active_tab.min(self.tabs.len() - 1);
        let is_active = self.active_pane == ActivePane::Local;
        let pane_frame = Frame::new()
            .fill(colors.toolbar_bg)
            .stroke(Stroke::new(
                1.0,
                if is_active {
                    colors.active_header_bg
                } else {
                    colors.border
                },
            ))
            .inner_margin(Margin::same(0));

        let resp = pane_frame.show(ui, |ui| {
            let avail_w = ui.available_width();
            ui.set_width(avail_w);
            ui.spacing_mut().item_spacing = vec2(3.0, 2.0);

            // 1. Path Header Bar
            let header_bg = if is_active {
                colors.active_header_bg
            } else {
                colors.inactive_header_bg
            };
            let header_fg = if is_active {
                colors.active_header_fg
            } else {
                colors.inactive_header_fg
            };

            let mut nav_target: Option<PathBuf> = None;
            let mut go_parent_header = false;
            let mut activate = false;

            let header_resp = Frame::new()
                .fill(header_bg)
                .inner_margin(Margin::symmetric(5, 3))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let tab = &mut self.tabs[self.active_tab];
                        icons::draw_icon(ui, IconKind::Folder, 14.0);
                        ui.label(
                            RichText::new(txt.menu_local)
                                .color(header_fg)
                                .strong()
                                .small(),
                        );
                        // Drive dropdown
                        let current_drive = tab
                            .local_dir
                            .to_string_lossy()
                            .chars()
                            .take(3)
                            .collect::<String>();
                        egui::ComboBox::from_id_salt(("local_drive_combo", tab.id))
                            .width(46.0)
                            .selected_text(RichText::new(&current_drive).small())
                            .show_ui(ui, |ui| {
                                for d in &self.drives {
                                    if ui.selectable_label(current_drive == *d, d).clicked() {
                                        nav_target = Some(PathBuf::from(d));
                                    }
                                }
                            });

                        let path_w = (ui.available_width() - 56.0).max(80.0);
                        let path_edit = ui.add(
                            TextEdit::singleline(&mut tab.local_path_input)
                                .desired_width(path_w),
                        );
                        if self.focus_local_path {
                            path_edit.request_focus();
                            self.focus_local_path = false;
                        }
                        if path_edit.gained_focus() {
                            activate = true;
                        }
                        if path_edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                            nav_target = Some(PathBuf::from(tab.local_path_input.trim()));
                        }

                        if icons::header_icon_button(ui, IconKind::FolderUp, txt.act_up, is_active)
                            .clicked()
                        {
                            activate = true;
                            go_parent_header = true;
                        }
                        if icons::header_icon_button(
                            ui,
                            IconKind::Home,
                            txt.act_home_dir,
                            is_active,
                        )
                        .clicked()
                        {
                            activate = true;
                            if let Ok(home) = std::env::var("USERPROFILE")
                                .or_else(|_| std::env::var("HOME"))
                            {
                                nav_target = Some(PathBuf::from(home));
                            }
                        }
                    });
                });

            if header_resp.response.interact(Sense::click()).clicked() || activate {
                self.active_pane = ActivePane::Local;
            }
            if go_parent_header {
                self.go_parent_active();
            } else if let Some(p) = nav_target {
                self.navigate_local(p, true);
            }

            // 2. Per-Pane Mini Toolbar
            let connected = self.tabs[self.active_tab].connected;
            let mut do_upload = false;
            let mut do_view = false;
            let mut do_edit = false;
            let mut do_rename = false;
            let mut do_mkdir = false;
            let mut do_new_file = false;
            let mut do_delete = false;
            let mut do_props = false;
            let mut do_back = false;
            let mut do_fwd = false;
            let mut do_up = false;
            let mut do_refresh = false;
            let mut do_explorer = false;

            Frame::new()
                .fill(colors.toolbar_bg)
                .inner_margin(Margin::symmetric(4, 2))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled_ui(connected, |ui| {
                                icons::icon_button(
                                    ui,
                                    IconKind::Upload,
                                    txt.act_upload,
                                    &format!("{} (F5)", txt.act_upload),
                                )
                            })
                            .inner
                            .clicked()
                        {
                            self.active_pane = ActivePane::Local;
                            do_upload = true;
                        }
                        if icons::icon_button(ui, IconKind::View, "", txt.act_view).clicked() {
                            self.active_pane = ActivePane::Local;
                            do_view = true;
                        }
                        if icons::icon_button(ui, IconKind::Edit, "", txt.act_edit).clicked() {
                            self.active_pane = ActivePane::Local;
                            do_edit = true;
                        }
                        if icons::icon_button(ui, IconKind::Rename, "", txt.act_rename).clicked() {
                            self.active_pane = ActivePane::Local;
                            do_rename = true;
                        }
                        if icons::icon_button(ui, IconKind::NewFolder, "", txt.act_new_directory)
                            .clicked()
                        {
                            self.active_pane = ActivePane::Local;
                            do_mkdir = true;
                        }
                        if icons::icon_button(ui, IconKind::NewFile, "", txt.act_new_file).clicked()
                        {
                            self.active_pane = ActivePane::Local;
                            do_new_file = true;
                        }
                        if icons::icon_button(ui, IconKind::Delete, "", txt.act_delete).clicked() {
                            self.active_pane = ActivePane::Local;
                            do_delete = true;
                        }
                        if icons::icon_button(ui, IconKind::Properties, "", txt.act_properties)
                            .clicked()
                        {
                            self.active_pane = ActivePane::Local;
                            do_props = true;
                        }
                        if icons::icon_button(
                            ui,
                            IconKind::ExternalOpen,
                            "",
                            txt.act_open_in_explorer,
                        )
                        .clicked()
                        {
                            do_explorer = true;
                        }
                        ui.separator();
                        let tab = &mut self.tabs[self.active_tab];
                        if ui
                            .add_enabled_ui(!tab.local_back.is_empty(), |ui| {
                                icons::icon_button(ui, IconKind::Back, "", txt.act_back)
                            })
                            .inner
                            .clicked()
                        {
                            do_back = true;
                        }
                        if ui
                            .add_enabled_ui(!tab.local_forward.is_empty(), |ui| {
                                icons::icon_button(ui, IconKind::Forward, "", txt.act_forward)
                            })
                            .inner
                            .clicked()
                        {
                            do_fwd = true;
                        }
                        if icons::icon_button(ui, IconKind::FolderUp, "", txt.act_up).clicked() {
                            do_up = true;
                        }
                        if icons::icon_button(ui, IconKind::Refresh, "", txt.act_refresh).clicked()
                        {
                            do_refresh = true;
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !tab.local_filter.is_empty()
                                && icons::clear_inline_button(ui, txt.act_clear_filter).clicked()
                            {
                                tab.local_filter.clear();
                            }
                            let filter_w = ui.available_width().clamp(60.0, 120.0);
                            let filter_edit = ui.add(
                                TextEdit::singleline(&mut tab.local_filter)
                                    // Not from its position, which the button beside it changes.
                                    .id_salt("local_filter")
                                    .hint_text(txt.filter_hint)
                                    .desired_width(filter_w),
                            );
                            if self.focus_local_filter {
                                filter_edit.request_focus();
                                self.focus_local_filter = false;
                            }
                            follow_filter(
                                &filter_edit,
                                &tab.local_entries,
                                &mut tab.local_selected,
                                &mut tab.local_before_filter,
                            );
                        });
                    });
                });

            // The filter may have been changed in this frame.
            self.forget_hidden_selections();
            if do_upload {
                self.trigger_transfer_selected();
            }
            if do_view {
                self.trigger_view_selected();
            }
            if do_edit {
                self.trigger_edit_selected();
            }
            if do_rename {
                self.trigger_rename_selected(ActivePane::Local);
            }
            if do_mkdir {
                self.open_mkdir_prompt(ActivePane::Local);
            }
            if do_new_file {
                self.open_new_file_prompt(ActivePane::Local);
            }
            if do_delete {
                self.trigger_delete_selected(ActivePane::Local);
            }
            if do_props {
                self.trigger_properties_selected();
            }
            if do_back {
                self.local_go_back();
            }
            if do_fwd {
                self.local_go_forward();
            }
            if do_up {
                self.active_pane = ActivePane::Local;
                self.go_parent_active();
            }
            if do_refresh {
                let tab = &self.tabs[self.active_tab];
                let _ = self.cmd_tx.send(UiCommand::ListLocal {
                    tab_id: tab.id,
                    path: tab.local_dir.clone(),
                });
            }
            if do_explorer {
                let tab = &self.tabs[self.active_tab];
                let _ = self.cmd_tx.send(UiCommand::OpenLocalInExplorer {
                    path: tab.local_dir.clone(),
                });
            }

            // Optional inline Type-Ahead Quick Search bar on Local pane
            if self.typeahead_open && is_active {
                self.render_typeahead_bar(ui, txt, colors);
            }

            // 3. White-bordered File Table (+ optional resizable Local Directory Tree)
            let status_h = 22.0;
            let table_box_h = (ui.available_height() - status_h - 2.0).max(80.0);
            let show_local_tree = self.prefs.show_local_tree;
            let mut local_tree_clicked: Option<PathBuf> = None;
            let mut local_tree_toggle: Option<PathBuf> = None;
            let mut local_tree_load: Option<PathBuf> = None;
            let active_tab_id = self.tabs[self.active_tab].id;

            let table_res = if show_local_tree {
                let total_w = ui.available_width();
                let tree_w = self.local_tree_width.clamp(120.0, (total_w * 0.45).max(130.0));
                let split_w = 5.0;
                let right_w = (total_w - tree_w - split_w).max(140.0);
                let mut inner_res = TableResult {
                    clicked_any: false,
                    double_clicked_parent: false,
                    double_clicked_entry: None,
                    started_drag: false,
                    context_action: None,
                    prefs_changed: false,
                    dir_rows: Vec::new(),
                    page_rows: 0,
                };
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    // Left: Local Directory Tree
                    vertical_cell(ui, vec2(tree_w, table_box_h), |ui| {
                        Frame::new()
                            .fill(colors.pane_bg)
                            .stroke(Stroke::new(1.0, colors.border))
                            .inner_margin(Margin::same(3))
                            .show(ui, |ui| {
                                ui.set_width((tree_w - 8.0).max(80.0));
                                ui.set_min_height((table_box_h - 8.0).max(60.0));
                                ScrollArea::both()
                                    .id_salt(("local_tree_scroll", active_tab_id))
                                    .max_height((table_box_h - 8.0).max(60.0))
                                    .show(ui, |ui| {
                                        let tab = &self.tabs[self.active_tab];
                                        let current_dir = tab.local_dir.clone();
                                        let tree_snap = tab.local_tree_cache.clone();
                                        let expanded_snap = tab.local_tree_expanded.clone();
                                        let roots: Vec<PathBuf> = if self.drives.is_empty() {
                                            vec![PathBuf::from("/")]
                                        } else {
                                            self.drives.iter().map(PathBuf::from).collect()
                                        };
                                        for root in roots {
                                            let label = root.to_string_lossy().into_owned();
                                            render_local_tree_node(
                                                ui,
                                                &label,
                                                &root,
                                                0,
                                                &current_dir,
                                                &tree_snap,
                                                &expanded_snap,
                                                &mut local_tree_clicked,
                                                &mut local_tree_toggle,
                                                &mut local_tree_load,
                                            );
                                        }
                                    });
                            });
                    });

                    // Draggable Local Tree splitter
                    let (s_rect, s_resp) =
                        ui.allocate_exact_size(vec2(split_w, table_box_h), Sense::drag());
                    if s_resp.hovered() || s_resp.dragged() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
                        ui.painter().rect_filled(s_rect, CornerRadius::ZERO, colors.active_header_bg);
                    }
                    if s_resp.dragged() {
                        self.local_tree_width =
                            (self.local_tree_width + s_resp.drag_delta().x).clamp(120.0, 320.0);
                    }

                    // Right: Local File Table
                    vertical_cell(ui, vec2(right_w, table_box_h), |ui| {
                        inner_res = Frame::new()
                            .fill(colors.pane_bg)
                            .stroke(Stroke::new(1.0, colors.border))
                            .inner_margin(Margin::same(0))
                            .show(ui, |ui| {
                                let tab = &mut self.tabs[self.active_tab];
                                let current_dir = tab.local_dir.to_string_lossy().into_owned();
                                render_file_table(
                                    ui,
                                    ("local_table", tab.id),
                                    false,
                                    &current_dir,
                                    &tab.local_entries,
                                    &mut tab.local_selected,
                                    &mut tab.local_anchor,
                                    &mut tab.local_reveal,
                                    &tab.local_filter,
                                    &mut self.prefs,
                                    &mut tab.local_sort_col,
                                    &mut tab.local_sort_asc,
                                    table_box_h,
                                    self.custom_cmd_store.list(),
                                    PaneHistory {
                                        back: !tab.local_back.is_empty(),
                                        forward: !tab.local_forward.is_empty(),
                                    },
                                    txt,
                                    colors,
                                )
                            })
                            .inner;
                    });
                });
                inner_res
            } else {
                Frame::new()
                    .fill(colors.pane_bg)
                    .stroke(Stroke::new(1.0, colors.border))
                    .inner_margin(Margin::same(0))
                    .show(ui, |ui| {
                        let tab = &mut self.tabs[self.active_tab];
                        let current_dir = tab.local_dir.to_string_lossy().into_owned();
                        render_file_table(
                            ui,
                            ("local_table", tab.id),
                            false,
                            &current_dir,
                            &tab.local_entries,
                            &mut tab.local_selected,
                            &mut tab.local_anchor,
                            &mut tab.local_reveal,
                            &tab.local_filter,
                            &mut self.prefs,
                            &mut tab.local_sort_col,
                            &mut tab.local_sort_asc,
                            table_box_h,
                            self.custom_cmd_store.list(),
                            PaneHistory {
                                back: !tab.local_back.is_empty(),
                                forward: !tab.local_forward.is_empty(),
                            },
                            txt,
                            colors,
                        )
                    })
                    .inner
            };

            if let Some(p) = local_tree_toggle {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    if !tab.local_tree_expanded.remove(&p) {
                        tab.local_tree_expanded.insert(p.clone());
                        if !tab.local_tree_cache.contains_key(&p) {
                            local_tree_load = Some(p);
                        }
                    }
                }
            }
            if let Some(p) = local_tree_load {
                let _ = self.cmd_tx.send(UiCommand::ListLocalTree {
                    tab_id: active_tab_id,
                    path: p,
                });
            }
            if let Some(p) = local_tree_clicked {
                self.active_pane = ActivePane::Local;
                self.navigate_local(p, true);
            }

            if table_res.prefs_changed {
                self.persist_prefs();
            }
            self.local_geometry.dir_rows = table_res.dir_rows;
            self.local_geometry.page_rows = table_res.page_rows;
            if table_res.clicked_any {
                self.active_pane = ActivePane::Local;
                self.tabs[self.active_tab].local_reveal.expect_nothing();
            }
            if table_res.started_drag {
                self.active_pane = ActivePane::Local;
                self.dragging_from = Some(ActivePane::Local);
            }
            if table_res.double_clicked_parent {
                self.active_pane = ActivePane::Local;
                self.go_parent_active();
            }
            if let Some(idx) = table_res.double_clicked_entry {
                self.active_pane = ActivePane::Local;
                self.open_local_entry(idx);
            }
            if let Some(act) = table_res.context_action {
                self.active_pane = ActivePane::Local;
                self.handle_context_action(act, ActivePane::Local, ctx);
            }

            // 4. Per-Pane Status Bar with clickable Hidden & Filtered badges
            let (toggle_hidden, clear_filter) = {
                let tab = &self.tabs[self.active_tab];
                render_pane_status_bar(
                    ui,
                    &tab.local_entries,
                    &tab.local_selected,
                    &tab.local_filter,
                    self.prefs.show_hidden_files,
                    self.prefs.size_format,
                    txt,
                    colors,
                )
            };
            if toggle_hidden {
                self.toggle_hidden_files();
            }
            if clear_filter {
                self.tabs[self.active_tab].local_filter.clear();
            }
        });

        resp.response.rect
    }

    fn render_remote_pane(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        txt: &UiText,
        colors: ThemeColors,
    ) -> egui::Rect {
        if self.tabs.is_empty() {
            return ui.available_rect_before_wrap();
        }
        self.active_tab = self.active_tab.min(self.tabs.len() - 1);
        let is_active = self.active_pane == ActivePane::Remote;
        let pane_frame = Frame::new()
            .fill(colors.toolbar_bg)
            .stroke(Stroke::new(
                1.0,
                if is_active {
                    colors.active_header_bg
                } else {
                    colors.border
                },
            ))
            .inner_margin(Margin::same(0));

        let resp = pane_frame.show(ui, |ui| {
            let avail_w = ui.available_width();
            ui.set_width(avail_w);
            ui.spacing_mut().item_spacing = vec2(3.0, 2.0);

            // 1. Path Header Bar
            let header_bg = if is_active {
                colors.active_header_bg
            } else {
                colors.inactive_header_bg
            };
            let header_fg = if is_active {
                colors.active_header_fg
            } else {
                colors.inactive_header_fg
            };

            let mut nav_target: Option<String> = None;
            let mut go_parent_header = false;
            let mut activate = false;

            let header_resp = Frame::new()
                .fill(header_bg)
                .inner_margin(Margin::symmetric(5, 3))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let tab = &mut self.tabs[self.active_tab];
                        icons::draw_icon(
                            ui,
                            if tab.connected {
                                IconKind::Site
                            } else {
                                IconKind::Disconnect
                            },
                            14.0,
                        );
                        ui.label(
                            RichText::new(&tab.protocol_label)
                                .color(header_fg)
                                .strong()
                                .small(),
                        );

                        let path_w = (ui.available_width() - 56.0).max(80.0);
                        let path_edit = ui.add_enabled(
                            tab.connected,
                            TextEdit::singleline(&mut tab.remote_path_input)
                                .desired_width(path_w),
                        );
                        if self.focus_remote_path {
                            path_edit.request_focus();
                            self.focus_remote_path = false;
                        }
                        if path_edit.gained_focus() {
                            activate = true;
                        }
                        if path_edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                            let typed = tab.remote_path_input.trim();
                            nav_target = Some(typed_remote_path(typed, &tab.remote_dir));
                        }

                        if icons::header_icon_button(ui, IconKind::FolderUp, txt.act_up, is_active)
                            .clicked()
                        {
                            activate = true;
                            if tab.connected {
                                go_parent_header = true;
                            }
                        }
                        if icons::header_icon_button(
                            ui,
                            IconKind::Home,
                            txt.act_root_dir,
                            is_active,
                        )
                        .clicked()
                        {
                            activate = true;
                            if tab.connected {
                                nav_target = Some("/".into());
                            }
                        }
                    });
                });

            if header_resp.response.interact(Sense::click()).clicked() || activate {
                self.active_pane = ActivePane::Remote;
            }
            if go_parent_header {
                self.go_parent_active();
            } else if let Some(p) = nav_target {
                self.navigate_remote(p, true);
            }

            // 2. Per-Pane Mini Toolbar
            let connected = self.tabs[self.active_tab].connected;
            let mut do_download = false;
            let mut do_view = false;
            let mut do_edit = false;
            let mut do_rename = false;
            let mut do_mkdir = false;
            let mut do_new_file = false;
            let mut do_delete = false;
            let mut do_props = false;
            let mut do_back = false;
            let mut do_fwd = false;
            let mut do_up = false;
            let mut do_refresh = false;
            let mut do_bookmarks = false;

            Frame::new()
                .fill(colors.toolbar_bg)
                .inner_margin(Margin::symmetric(4, 2))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add_enabled_ui(connected, |ui| {
                            if icons::icon_button(
                                ui,
                                IconKind::Download,
                                txt.act_download,
                                &format!("{} (F5)", txt.act_download),
                            )
                            .clicked()
                            {
                                self.active_pane = ActivePane::Remote;
                                do_download = true;
                            }
                            if icons::icon_button(ui, IconKind::View, "", txt.act_view).clicked() {
                                self.active_pane = ActivePane::Remote;
                                do_view = true;
                            }
                            if icons::icon_button(ui, IconKind::Edit, "", txt.act_edit).clicked() {
                                self.active_pane = ActivePane::Remote;
                                do_edit = true;
                            }
                            if icons::icon_button(ui, IconKind::Rename, "", txt.act_rename)
                                .clicked()
                            {
                                self.active_pane = ActivePane::Remote;
                                do_rename = true;
                            }
                            if icons::icon_button(
                                ui,
                                IconKind::NewFolder,
                                "",
                                txt.act_new_directory,
                            )
                            .clicked()
                            {
                                self.active_pane = ActivePane::Remote;
                                do_mkdir = true;
                            }
                            if icons::icon_button(ui, IconKind::NewFile, "", txt.act_new_file)
                                .clicked()
                            {
                                self.active_pane = ActivePane::Remote;
                                do_new_file = true;
                            }
                            if icons::icon_button(ui, IconKind::Delete, "", txt.act_delete)
                                .clicked()
                            {
                                self.active_pane = ActivePane::Remote;
                                do_delete = true;
                            }
                            if icons::icon_button(ui, IconKind::Properties, "", txt.act_properties)
                                .clicked()
                            {
                                self.active_pane = ActivePane::Remote;
                                do_props = true;
                            }
                            ui.separator();
                            let tab = &mut self.tabs[self.active_tab];
                            if ui
                                .add_enabled_ui(!tab.remote_back.is_empty(), |ui| {
                                    icons::icon_button(ui, IconKind::Back, "", txt.act_back)
                                })
                                .inner
                                .clicked()
                            {
                                do_back = true;
                            }
                            if ui
                                .add_enabled_ui(!tab.remote_forward.is_empty(), |ui| {
                                    icons::icon_button(ui, IconKind::Forward, "", txt.act_forward)
                                })
                                .inner
                                .clicked()
                            {
                                do_fwd = true;
                            }
                            if icons::icon_button(ui, IconKind::FolderUp, "", txt.act_up).clicked()
                            {
                                do_up = true;
                            }
                            if icons::icon_button(ui, IconKind::Refresh, "", txt.act_refresh)
                                .clicked()
                            {
                                do_refresh = true;
                            }
                            if icons::icon_button(ui, IconKind::Bookmark, "", txt.act_bookmarks)
                                .clicked()
                            {
                                do_bookmarks = true;
                            }
                        });

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let tab = &mut self.tabs[self.active_tab];
                            if connected
                                && !tab.remote_filter.is_empty()
                                && icons::clear_inline_button(ui, txt.act_clear_filter).clicked()
                            {
                                tab.remote_filter.clear();
                            }
                            let filter_w = ui.available_width().clamp(60.0, 120.0);
                            let filter_edit = ui.add_enabled(
                                connected,
                                TextEdit::singleline(&mut tab.remote_filter)
                                    .id_salt("remote_filter")
                                    .hint_text(txt.filter_hint)
                                    .desired_width(filter_w),
                            );
                            if self.focus_remote_filter {
                                filter_edit.request_focus();
                                self.focus_remote_filter = false;
                            }
                            follow_filter(
                                &filter_edit,
                                &tab.remote_entries,
                                &mut tab.remote_selected,
                                &mut tab.remote_before_filter,
                            );
                        });
                    });
                });

            // The filter may have been changed in this frame.
            self.forget_hidden_selections();
            if do_download {
                self.trigger_transfer_selected();
            }
            if do_view {
                self.trigger_view_selected();
            }
            if do_edit {
                self.trigger_edit_selected();
            }
            if do_rename {
                self.trigger_rename_selected(ActivePane::Remote);
            }
            if do_mkdir {
                self.open_mkdir_prompt(ActivePane::Remote);
            }
            if do_new_file {
                self.open_new_file_prompt(ActivePane::Remote);
            }
            if do_delete {
                self.trigger_delete_selected(ActivePane::Remote);
            }
            if do_props {
                self.trigger_properties_selected();
            }
            if do_back {
                self.remote_go_back();
            }
            if do_fwd {
                self.remote_go_forward();
            }
            if do_up {
                self.active_pane = ActivePane::Remote;
                self.go_parent_active();
            }
            if do_refresh {
                let tab = &self.tabs[self.active_tab];
                let _ = self.cmd_tx.send(UiCommand::ListRemote {
                    tab_id: tab.id,
                    path: tab.remote_dir.clone(),
                });
            }
            if do_bookmarks {
                self.open_bookmarks();
            }

            // Optional inline Type-Ahead Quick Search bar on Remote pane
            if self.typeahead_open && is_active {
                self.render_typeahead_bar(ui, txt, colors);
            }

            // 3. White-bordered File Table (+ optional Commander Remote Directory Tree)
            let status_h = 22.0;
            let table_box_h = (ui.available_height() - status_h - 2.0).max(80.0);
            let mut open_login_cta = false;
            let show_commander_remote_tree = self.prefs.show_remote_tree_commander
                && self.prefs.view_mode == ViewMode::Commander
                && connected;
            let active_tab_id = self.tabs[self.active_tab].id;
            let mut remote_tree_clicked: Option<String> = None;
            let mut remote_tree_toggle: Option<String> = None;
            let mut remote_tree_load: Option<String> = None;

            let table_res = if !connected {
                Frame::new()
                    .fill(colors.pane_bg)
                    .stroke(Stroke::new(1.0, colors.border))
                    .inner_margin(Margin::same(0))
                    .show(ui, |ui| {
                        let cell_w = ui.available_width();
                        vertical_cell(ui, vec2(cell_w, table_box_h), |ui| {
                            let card_w = (ui.available_width() - 32.0).clamp(220.0, 360.0);
                            let top_pad = ((table_box_h - 156.0) * 0.44).max(14.0);
                            ui.add_space(top_pad);
                            ui.vertical_centered(|ui| {
                                Frame::group(ui.style())
                                    .fill(colors.toolbar_bg)
                                    .stroke(Stroke::new(1.0, colors.border))
                                    .corner_radius(CornerRadius::same(3))
                                    .inner_margin(Margin::symmetric(18, 14))
                                    .show(ui, |ui| {
                                        ui.set_width(card_w);
                                        ui.vertical_centered(|ui| {
                                            ui.spacing_mut().item_spacing.y = 8.0;
                                            icons::draw_icon(ui, IconKind::Connect, 28.0);
                                            ui.label(
                                                RichText::new(txt.status_not_connected)
                                                    .strong()
                                                    .size(14.0),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(txt.status_not_connected_hint)
                                                        .small()
                                                        .color(colors.muted_text),
                                                )
                                                .wrap(),
                                            );
                                            ui.add_space(2.0);
                                            if icons::dialog_button(
                                                ui,
                                                Some(IconKind::Connect),
                                                txt.act_new_session,
                                                DialogBtnStyle::Primary,
                                                true,
                                            )
                                            .clicked()
                                            {
                                                open_login_cta = true;
                                            }
                                        });
                                    });
                            });
                        });
                        TableResult {
                            clicked_any: false,
                            double_clicked_parent: false,
                            double_clicked_entry: None,
                            started_drag: false,
                            context_action: None,
                            prefs_changed: false,
                            dir_rows: Vec::new(),
                            page_rows: 0,
                        }
                    })
                    .inner
            } else if show_commander_remote_tree {
                let total_w = ui.available_width();
                let tree_w = self.remote_tree_width.clamp(120.0, (total_w * 0.45).max(130.0));
                let split_w = 5.0;
                let right_w = (total_w - tree_w - split_w).max(140.0);
                let mut inner_res = TableResult {
                    clicked_any: false,
                    double_clicked_parent: false,
                    double_clicked_entry: None,
                    started_drag: false,
                    context_action: None,
                    prefs_changed: false,
                    dir_rows: Vec::new(),
                    page_rows: 0,
                };
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    // Left: Remote Directory Tree
                    vertical_cell(ui, vec2(tree_w, table_box_h), |ui| {
                        Frame::new()
                            .fill(colors.pane_bg)
                            .stroke(Stroke::new(1.0, colors.border))
                            .inner_margin(Margin::same(3))
                            .show(ui, |ui| {
                                ui.set_width((tree_w - 8.0).max(80.0));
                                ui.set_min_height((table_box_h - 8.0).max(60.0));
                                ScrollArea::both()
                                    .id_salt(("commander_remote_tree_scroll", active_tab_id))
                                    .max_height((table_box_h - 8.0).max(60.0))
                                    .show(ui, |ui| {
                                        let tab = &self.tabs[self.active_tab];
                                        let current_dir = normalize_remote_path(&tab.remote_dir);
                                        let tree_snap = tab.remote_tree.clone();
                                        let expanded_snap = tab.remote_tree_expanded.clone();
                                        render_tree_node(
                                            ui,
                                            "/",
                                            "/",
                                            0,
                                            &current_dir,
                                            &tree_snap,
                                            &expanded_snap,
                                            &mut remote_tree_clicked,
                                            &mut remote_tree_toggle,
                                            &mut remote_tree_load,
                                        );
                                    });
                            });
                    });

                    let (s_rect, s_resp) =
                        ui.allocate_exact_size(vec2(split_w, table_box_h), Sense::drag());
                    if s_resp.hovered() || s_resp.dragged() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
                        ui.painter().rect_filled(s_rect, CornerRadius::ZERO, colors.active_header_bg);
                    }
                    if s_resp.dragged() {
                        self.remote_tree_width =
                            (self.remote_tree_width + s_resp.drag_delta().x).clamp(120.0, 320.0);
                    }

                    // Right: Remote File Table
                    vertical_cell(ui, vec2(right_w, table_box_h), |ui| {
                        inner_res = Frame::new()
                            .fill(colors.pane_bg)
                            .stroke(Stroke::new(1.0, colors.border))
                            .inner_margin(Margin::same(0))
                            .show(ui, |ui| {
                                let tab = &mut self.tabs[self.active_tab];
                                render_file_table(
                                    ui,
                                    ("remote_table", tab.id),
                                    true,
                                    &tab.remote_dir,
                                    &tab.remote_entries,
                                    &mut tab.remote_selected,
                                    &mut tab.remote_anchor,
                                    &mut tab.remote_reveal,
                                    &tab.remote_filter,
                                    &mut self.prefs,
                                    &mut tab.remote_sort_col,
                                    &mut tab.remote_sort_asc,
                                    table_box_h,
                                    self.custom_cmd_store.list(),
                                    PaneHistory {
                                        back: !tab.remote_back.is_empty(),
                                        forward: !tab.remote_forward.is_empty(),
                                    },
                                    txt,
                                    colors,
                                )
                            })
                            .inner;
                    });
                });
                inner_res
            } else {
                Frame::new()
                    .fill(colors.pane_bg)
                    .stroke(Stroke::new(1.0, colors.border))
                    .inner_margin(Margin::same(0))
                    .show(ui, |ui| {
                        let tab = &mut self.tabs[self.active_tab];
                        render_file_table(
                            ui,
                            ("remote_table", tab.id),
                            true,
                            &tab.remote_dir,
                            &tab.remote_entries,
                            &mut tab.remote_selected,
                            &mut tab.remote_anchor,
                            &mut tab.remote_reveal,
                            &tab.remote_filter,
                            &mut self.prefs,
                            &mut tab.remote_sort_col,
                            &mut tab.remote_sort_asc,
                            table_box_h,
                            self.custom_cmd_store.list(),
                            PaneHistory {
                                back: !tab.remote_back.is_empty(),
                                forward: !tab.remote_forward.is_empty(),
                            },
                            txt,
                            colors,
                        )
                    })
                    .inner
            };

            if let Some(p) = remote_tree_toggle {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    if !tab.remote_tree_expanded.remove(&p) {
                        tab.remote_tree_expanded.insert(p.clone());
                        if !tab.remote_tree.contains_key(&p) {
                            remote_tree_load = Some(p);
                        }
                    }
                }
            }
            if let Some(p) = remote_tree_load {
                let _ = self.cmd_tx.send(UiCommand::ListRemoteTree {
                    tab_id: active_tab_id,
                    path: p,
                });
            }
            if let Some(p) = remote_tree_clicked {
                self.active_pane = ActivePane::Remote;
                self.navigate_remote(p, true);
            }

            if open_login_cta {
                self.login_form.open = true;
            }
            if table_res.prefs_changed {
                self.persist_prefs();
            }
            self.remote_geometry.dir_rows = table_res.dir_rows;
            self.remote_geometry.page_rows = table_res.page_rows;
            if table_res.clicked_any {
                self.active_pane = ActivePane::Remote;
                self.tabs[self.active_tab].remote_reveal.expect_nothing();
            }
            if table_res.started_drag {
                self.active_pane = ActivePane::Remote;
                self.dragging_from = Some(ActivePane::Remote);
                self.prepare_drag_out();
            }
            if table_res.double_clicked_parent {
                self.active_pane = ActivePane::Remote;
                self.go_parent_active();
            }
            if let Some(idx) = table_res.double_clicked_entry {
                self.active_pane = ActivePane::Remote;
                self.open_remote_entry(idx);
            }
            if let Some(act) = table_res.context_action {
                self.active_pane = ActivePane::Remote;
                self.handle_context_action(act, ActivePane::Remote, ctx);
            }

            // 4. Per-Pane Status Bar with clickable Hidden & Filtered badges
            let (toggle_hidden, clear_filter) = {
                let tab = &self.tabs[self.active_tab];
                render_pane_status_bar(
                    ui,
                    &tab.remote_entries,
                    &tab.remote_selected,
                    &tab.remote_filter,
                    self.prefs.show_hidden_files,
                    self.prefs.size_format,
                    txt,
                    colors,
                )
            };
            if toggle_hidden {
                self.toggle_hidden_files();
            }
            if clear_filter {
                self.tabs[self.active_tab].remote_filter.clear();
            }
        });

        resp.response.rect
    }

    fn handle_context_action(
        &mut self,
        act: TableContextAction,
        pane: ActivePane,
        ctx: &egui::Context,
    ) {
        match act {
            TableContextAction::Transfer => self.trigger_transfer_selected(),
            TableContextAction::View => self.trigger_view_selected(),
            TableContextAction::Edit => self.trigger_edit_selected(),
            TableContextAction::ExternalEdit(remote_path) => {
                if let Some(tab_id) = self.tabs.get(self.active_tab).filter(|t| t.connected).map(|t| t.id) {
                    self.open_external_editor_for_path(tab_id, remote_path, false, None);
                }
            }
            TableContextAction::OpenLocal(p) => {
                let _ = self.cmd_tx.send(UiCommand::OpenLocalInExplorer { path: p });
            }
            TableContextAction::OpenLocalDefault(p) => {
                let _ = self.cmd_tx.send(UiCommand::OpenLocalWithDefaultApp { path: p });
            }
            TableContextAction::MoveRemoteTo(idx) => {
                self.open_move_remote_to_prompt(idx);
            }
            TableContextAction::EditSymlink(idx) => {
                self.open_edit_symlink_prompt(idx);
            }
            TableContextAction::Rename(idx) => {
                if let Some(tab) = self.active_tab_mut() {
                    match pane {
                        ActivePane::Local => {
                            tab.local_selected.clear();
                            tab.local_selected.insert(idx);
                            tab.local_anchor = Some(idx);
                        }
                        ActivePane::Remote => {
                            tab.remote_selected.clear();
                            tab.remote_selected.insert(idx);
                            tab.remote_anchor = Some(idx);
                        }
                    }
                }
                self.trigger_rename_selected(pane);
            }
            TableContextAction::Move(idx) => {
                self.active_pane = pane;
                if let Some(tab) = self.active_tab_mut() {
                    match pane {
                        ActivePane::Local => {
                            if !tab.local_selected.contains(&idx) {
                                tab.local_selected.clear();
                                tab.local_selected.insert(idx);
                                tab.local_anchor = Some(idx);
                            }
                        }
                        ActivePane::Remote => {
                            if !tab.remote_selected.contains(&idx) {
                                tab.remote_selected.clear();
                                tab.remote_selected.insert(idx);
                                tab.remote_anchor = Some(idx);
                            }
                        }
                    }
                }
                self.trigger_move_selected();
            }
            TableContextAction::Duplicate(idx) => self.trigger_duplicate_remote(idx),
            TableContextAction::NewFolder => self.open_mkdir_prompt(pane),
            TableContextAction::NewFile => self.open_new_file_prompt(pane),
            TableContextAction::NewSymlink => self.open_symlink_prompt(),
            TableContextAction::Delete => self.trigger_delete_selected(pane),
            TableContextAction::Properties(idx) => {
                if let Some(tab) = self.active_tab_mut() {
                    match pane {
                        ActivePane::Local => {
                            if !tab.local_selected.contains(&idx) {
                                tab.local_selected.clear();
                                tab.local_selected.insert(idx);
                                tab.local_anchor = Some(idx);
                            }
                        }
                        ActivePane::Remote => {
                            if !tab.remote_selected.contains(&idx) {
                                tab.remote_selected.clear();
                                tab.remote_selected.insert(idx);
                                tab.remote_anchor = Some(idx);
                            }
                        }
                    }
                }
                self.active_pane = pane;
                self.trigger_properties_selected();
            }
            TableContextAction::CopyPath(path) => ctx.copy_text(path),
            TableContextAction::CopyFileNames => {
                self.active_pane = pane;
                self.copy_selected_file_names(ctx);
            }
            TableContextAction::CopyFullPaths => {
                self.active_pane = pane;
                self.copy_selected_full_paths(ctx);
            }
            TableContextAction::CopySessionUrl => {
                self.active_pane = ActivePane::Remote;
                self.copy_selected_session_urls(ctx);
            }
            TableContextAction::CopyRemoteClipboard => self.trigger_copy_remote_to_clipboard(),
            TableContextAction::CopyLocalClipboard => self.copy_local_selected_to_clipboard(),
            TableContextAction::PasteClipboard => self.paste_clipboard_into_active_pane(),
            TableContextAction::FocusFilter => match pane {
                ActivePane::Local => self.focus_local_filter = true,
                ActivePane::Remote => self.focus_remote_filter = true,
            },
            TableContextAction::ToggleHidden => {
                self.toggle_hidden_files();
            }
            TableContextAction::OpenDirectory => match pane {
                ActivePane::Local => self.focus_local_path = true,
                ActivePane::Remote => self.open_bookmarks(),
            },
            TableContextAction::GoParent => self.go_parent_active(),
            TableContextAction::GoRoot => self.go_root_active(),
            TableContextAction::GoHome => self.go_home_active(),
            TableContextAction::GoBack => match pane {
                ActivePane::Local => self.local_go_back(),
                ActivePane::Remote => self.remote_go_back(),
            },
            TableContextAction::GoForward => match pane {
                ActivePane::Local => self.local_go_forward(),
                ActivePane::Remote => self.remote_go_forward(),
            },
            TableContextAction::AddBookmark => self.add_remote_bookmark(),
            TableContextAction::CustomCommand(cmd_id) => {
                if let Some(cmd) = self
                    .custom_cmd_store
                    .list()
                    .iter()
                    .find(|c| c.id == cmd_id)
                    .cloned()
                {
                    self.run_custom_command(cmd);
                }
            }
            TableContextAction::OpenCustomCommands => {
                self.custom_cmds_dialog.open = true;
            }
            TableContextAction::Refresh => {
                if let Some(tab) = self.tabs.get(self.active_tab) {
                    self.refresh_tab(tab.id);
                }
            }
        }
    }

    fn render_explorer_tree(&mut self, ui: &mut egui::Ui, txt: &UiText, colors: ThemeColors) {
        let Some((tab_id, connected, current_dir)) = self
            .active_tab()
            .map(|t| (t.id, t.connected, normalize_remote_path(&t.remote_dir)))
        else {
            return;
        };

        Frame::new()
            .fill(colors.active_header_bg)
            .inner_margin(Margin::symmetric(6, 4))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    icons::draw_icon(ui, IconKind::FolderOpen, 14.0);
                    ui.label(
                        RichText::new(txt.tree_title)
                            .color(colors.active_header_fg)
                            .strong()
                            .small(),
                    );
                });
            });

        let mut clicked_path: Option<String> = None;
        let mut toggle_path: Option<String> = None;
        let mut load_path: Option<String> = None;

        Frame::new()
            .fill(colors.pane_bg)
            .stroke(Stroke::new(1.0, colors.border))
            .inner_margin(Margin::same(4))
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                ScrollArea::both()
                    .id_salt(("explorer_tree_scroll", tab_id))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if !connected {
                            ui.label(
                                RichText::new(txt.status_not_connected)
                                    .italics()
                                    .color(colors.muted_text),
                            );
                            return;
                        }
                        let Some(tab) = self.active_tab() else {
                            return;
                        };
                        let tree_snapshot = tab.remote_tree.clone();
                        let expanded_snapshot = tab.remote_tree_expanded.clone();
                        render_tree_node(
                            ui,
                            "/",
                            "/",
                            0,
                            &current_dir,
                            &tree_snapshot,
                            &expanded_snapshot,
                            &mut clicked_path,
                            &mut toggle_path,
                            &mut load_path,
                        );
                    });
            });

        if let Some(p) = toggle_path {
            if let Some(tab) = self.active_tab_mut() {
                if !tab.remote_tree_expanded.remove(&p) {
                    tab.remote_tree_expanded.insert(p.clone());
                    if !tab.remote_tree.contains_key(&p) {
                        load_path = Some(p);
                    }
                }
            }
        }
        if let Some(p) = load_path {
            let _ = self.cmd_tx.send(UiCommand::ListRemoteTree {
                tab_id,
                path: p,
            });
        }
        if let Some(p) = clicked_path {
            self.active_pane = ActivePane::Remote;
            self.navigate_remote(p, true);
        }
    }

    fn render_bottom_queue_panel(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        txt: &UiText,
        colors: ThemeColors,
    ) {
        let queue_count = self
            .tabs
            .get(self.active_tab)
            .map_or(0, |t| t.queue_items.len());
        let log_count = self.logs.len();

        let q_tab_lbl = format!("{} ({queue_count})", txt.panel_queue);
        let log_tab_lbl = format!("{} ({log_count})", txt.panel_log);
        let resume_lbl = txt.queue_resume;
        let pause_lbl = txt.queue_pause;
        let clear_done_lbl = txt.queue_clear_completed;
        let clear_log_lbl = txt.log_clear;

        let mut prefs_changed = false;
        let mut do_save_log = false;
        let mut do_copy_log = false;

        ui.horizontal(|ui| {
            if icons::icon_toggle_button(
                ui,
                IconKind::Upload,
                &q_tab_lbl,
                "",
                self.bottom_tab_queue,
            )
            .clicked()
            {
                self.bottom_tab_queue = true;
            }
            if icons::icon_toggle_button(
                ui,
                IconKind::Console,
                &log_tab_lbl,
                "",
                !self.bottom_tab_queue,
            )
            .clicked()
            {
                self.bottom_tab_queue = false;
            }
            ui.separator();

            if self.bottom_tab_queue {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    let tab_id = tab.id;
                    let has_active = tab.queue_items.iter().any(|i| {
                        matches!(
                            i.status,
                            TransferStatus::Running | TransferStatus::Pending | TransferStatus::Paused
                        )
                    });
                    let (icon, lbl) = if tab.queue_paused {
                        (IconKind::Play, resume_lbl)
                    } else {
                        (IconKind::Pause, pause_lbl)
                    };
                    if icons::icon_button(ui, icon, lbl, lbl).clicked() {
                        tab.queue_paused = !tab.queue_paused;
                        let _ = self.cmd_tx.send(UiCommand::QueuePauseToggle {
                            tab_id,
                            paused: tab.queue_paused,
                        });
                    }
                    if icons::icon_button(ui, IconKind::Delete, clear_done_lbl, clear_done_lbl)
                        .clicked()
                    {
                        let _ = self.cmd_tx.send(UiCommand::QueueClearFinished { tab_id });
                    }
                    if ui
                        .add_enabled_ui(has_active, |ui| {
                            icons::icon_button(
                                ui,
                                IconKind::Stop,
                                txt.queue_cancel_all,
                                txt.queue_cancel_all,
                            )
                        })
                        .inner
                        .clicked()
                    {
                        let _ = self.cmd_tx.send(UiCommand::QueueCancelAll { tab_id });
                    }
                }
                ui.separator();
                ui.label(RichText::new(txt.queue_once_empty).small());
                let prev_once = self.prefs.queue_once_empty;
                let (stored, power) = (&mut self.prefs.queue_once_empty, &mut self.power.wanted);
                once_empty_combo(ui, "queue_once_empty_combo", 120.0, true, stored, power, txt);
                if self.prefs.queue_once_empty != prev_once {
                    prefs_changed = true;
                }
            } else {
                if icons::icon_button(ui, IconKind::Save, txt.log_save, txt.log_save).clicked() {
                    do_save_log = true;
                }
                if icons::icon_button(ui, IconKind::Clipboard, txt.log_copy, txt.log_copy)
                    .clicked()
                {
                    do_copy_log = true;
                }
                ui.separator();
                let filter_lbl = match self.log_level_filter {
                    None => txt.log_filter_all,
                    Some(LogLevel::Info) => "Info",
                    Some(LogLevel::Success) => "Success",
                    Some(LogLevel::Warn) => "Warn",
                    Some(LogLevel::Error) => "Error",
                };
                egui::ComboBox::from_id_salt("session_log_level_filter")
                    .width(88.0)
                    .selected_text(RichText::new(filter_lbl).small())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.log_level_filter, None, txt.log_filter_all);
                        ui.selectable_value(&mut self.log_level_filter, Some(LogLevel::Info), "Info");
                        ui.selectable_value(
                            &mut self.log_level_filter,
                            Some(LogLevel::Success),
                            "Success",
                        );
                        ui.selectable_value(&mut self.log_level_filter, Some(LogLevel::Warn), "Warn");
                        ui.selectable_value(
                            &mut self.log_level_filter,
                            Some(LogLevel::Error),
                            "Error",
                        );
                    });
                ui.separator();
                if icons::icon_button(ui, IconKind::Delete, clear_log_lbl, clear_log_lbl).clicked()
                {
                    self.logs.clear();
                }
            }
        });

        if prefs_changed {
            self.persist_prefs();
        }

        if do_copy_log || do_save_log {
            let level_filter = self.log_level_filter;
            let formatted: String = self
                .logs
                .iter()
                .filter(|e| level_filter.is_none_or(|lvl| e.level == lvl))
                .map(|e| {
                    let tag = match e.level {
                        LogLevel::Info => "INFO",
                        LogLevel::Success => "OK",
                        LogLevel::Warn => "WARN",
                        LogLevel::Error => "ERROR",
                    };
                    let message = shown_text(&e.message);
                    format!("[{}] [{tag}] {message}", e.time.format("%Y-%m-%d %H:%M:%S"))
                })
                .collect::<Vec<_>>()
                .join("\r\n");
            if do_copy_log {
                ctx.copy_text(formatted.clone());
            }
            if do_save_log {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("Log files", &["log", "txt"])
                    .set_file_name("rustscp_session.log")
                    .save_file()
                {
                    match std::fs::write(&path, formatted.as_bytes()) {
                        Ok(()) => self.logs.push(LogEntry {
                            time: Local::now(),
                            level: LogLevel::Success,
                            message: format!("Saved session log to {}", path.display()),
                        }),
                        Err(e) => self.logs.push(LogEntry {
                            time: Local::now(),
                            level: LogLevel::Error,
                            message: format!("Failed to save session log: {e}"),
                        }),
                    }
                }
            }
        }

        ui.separator();

        if self.bottom_tab_queue {
            enum QueuePopupAct {
                PauseToggle(Uuid, Uuid, bool),
                ExecuteNow(Uuid, Uuid),
                SetSpeed(Uuid, Uuid, Option<u64>),
                MoveTop(Uuid, Uuid),
                MoveUp(Uuid, Uuid),
                MoveDown(Uuid, Uuid),
                MoveBottom(Uuid, Uuid),
                Retry(Uuid, Uuid),
                Cancel(Uuid, Uuid),
                CancelAll(Uuid),
            }
            let mut q_act: Option<QueuePopupAct> = None;
            // Header row, spacing below it and the frame stroke. Asking for more than the panel
            // offers makes egui persist a taller panel on every repaint.
            let table_chrome_h = 20.0 + ui.spacing().item_spacing.y.max(4.0) + 6.0;
            let body_h = (ui.available_height() - table_chrome_h).max(44.0);
            let size_fmt = self.prefs.size_format;
            Frame::new()
                .fill(colors.pane_bg)
                .stroke(Stroke::new(1.0, colors.border))
                .inner_margin(Margin::same(0))
                .show(ui, |ui| {
                    if let Some(tab) = self.tabs.get(self.active_tab) {
                        TableBuilder::new(ui)
                            .id_salt(("queue_table", tab.id))
                            .striped(true)
                            .resizable(true)
                            .auto_shrink([false, false])
                            .min_scrolled_height(body_h)
                            .max_scroll_height(body_h)
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .column(Column::initial(95.0).at_least(75.0).clip(true))
                            .column(Column::remainder().at_least(150.0).clip(true))
                            .column(Column::remainder().at_least(150.0).clip(true))
                            .column(Column::initial(125.0).at_least(85.0).clip(true))
                            .column(Column::initial(64.0).at_least(48.0).clip(true))
                            .column(Column::initial(84.0).at_least(65.0).clip(true))
                            .column(Column::initial(175.0).at_least(140.0).clip(true))
                            .sense(Sense::click())
                            .header(20.0, |mut header| {
                                for h in [
                                    txt.q_operation,
                                    txt.q_source,
                                    txt.q_destination,
                                    txt.q_transferred,
                                    txt.q_time,
                                    txt.q_speed,
                                    txt.q_progress,
                                ] {
                                    header.col(|ui| {
                                        ui.label(RichText::new(h).strong().small());
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(20.0, tab.queue_items.len(), |mut row| {
                                    let item = &tab.queue_items[row.index()];
                                    let item_id = item.id;
                                    let tab_id = tab.id;
                                    let item_status = item.status;
                                    row.col(|ui| {
                                        let (kind, op_lbl) = if item.direction.starts_with("Upload")
                                        {
                                            (IconKind::Upload, txt.q_op_upload)
                                        } else if item.direction.starts_with("Download") {
                                            (IconKind::Download, txt.q_op_download)
                                        } else if item.direction.starts_with("Move") {
                                            (IconKind::Move, txt.act_move)
                                        } else {
                                            (IconKind::Delete, txt.q_op_delete)
                                        };
                                        icons::draw_icon(ui, kind, 13.0);
                                        ui.label(RichText::new(op_lbl).small());
                                    });
                                    row.col(|ui| {
                                        let source = shown_name(&item.source);
                                        ui.label(RichText::new(&*source).small())
                                            .on_hover_text(&*source);
                                    });
                                    row.col(|ui| {
                                        let destination = shown_name(&item.destination);
                                        ui.label(RichText::new(&*destination).small())
                                            .on_hover_text(&*destination);
                                    });
                                    row.col(|ui| {
                                        let txt_tr = if item.total_bytes > 0 {
                                            format!(
                                                "{} / {}",
                                                format_size_with_mode(item.bytes_transferred, size_fmt),
                                                format_size_with_mode(item.total_bytes, size_fmt)
                                            )
                                        } else {
                                            format_size_with_mode(item.bytes_transferred, size_fmt)
                                        };
                                        ui.label(RichText::new(txt_tr).small());
                                    });
                                    row.col(|ui| {
                                        let (t, err_color) = match item.status {
                                            TransferStatus::Completed => {
                                                (txt.q_status_done.to_string(), None)
                                            }
                                            TransferStatus::Failed => (
                                                txt.q_status_error.to_string(),
                                                Some(Color32::from_rgb(202, 46, 42)),
                                            ),
                                            TransferStatus::Cancelled => {
                                                (txt.q_status_stopped.to_string(), None)
                                            }
                                            TransferStatus::Pending => {
                                                (txt.q_status_queued.to_string(), None)
                                            }
                                            TransferStatus::Paused => {
                                                (txt.q_status_paused.to_string(), None)
                                            }
                                            TransferStatus::Running
                                                if item.reconnecting.is_some() =>
                                            {
                                                (
                                                    txt.q_status_reconnecting.to_string(),
                                                    Some(Color32::from_rgb(196, 120, 0)),
                                                )
                                            }
                                            TransferStatus::Running => (
                                                match item.eta_secs {
                                                    Some(s) => {
                                                        format!("{:02}:{:02}", s / 60, s % 60)
                                                    }
                                                    None => "--:--".to_string(),
                                                },
                                                None,
                                            ),
                                        };
                                        let mut rt = RichText::new(t).small();
                                        if let Some(c) = err_color {
                                            rt = rt.color(c);
                                        }
                                        let resp = ui.label(rt);
                                        if let Some(err) = item.reconnecting.as_ref().or(item.error.as_ref())
                                        {
                                            resp.on_hover_text(err);
                                        }
                                    });
                                    row.col(|ui| {
                                        let sp = if item.speed_bps > 0 {
                                            format!("{}/s", format_size(item.speed_bps))
                                        } else {
                                            "-".to_string()
                                        };
                                        ui.label(RichText::new(sp).small());
                                    });
                                    row.col(|ui| {
                                        let frac = if item.total_bytes > 0 {
                                            (item.bytes_transferred as f32
                                                / item.total_bytes as f32)
                                                .clamp(0.0, 1.0)
                                        } else if item.status == TransferStatus::Completed {
                                            1.0
                                        } else {
                                            0.0
                                        };
                                        ui.add(
                                            egui::ProgressBar::new(frac)
                                                .desired_width(82.0)
                                                .desired_height(14.0)
                                                .show_percentage(),
                                        );
                                        match item.status {
                                            TransferStatus::Pending => {
                                                if icons::icon_button(
                                                    ui,
                                                    IconKind::ArrowUp,
                                                    "",
                                                    txt.act_move_up,
                                                )
                                                .clicked()
                                                {
                                                    q_act = Some(QueuePopupAct::MoveUp(tab_id, item_id));
                                                }
                                                if icons::icon_button(
                                                    ui,
                                                    IconKind::ArrowDown,
                                                    "",
                                                    txt.act_move_down,
                                                )
                                                .clicked()
                                                {
                                                    q_act = Some(QueuePopupAct::MoveDown(tab_id, item_id));
                                                }
                                                if icons::icon_button(
                                                    ui,
                                                    IconKind::Stop,
                                                    "",
                                                    txt.act_cancel_transfer,
                                                )
                                                .clicked()
                                                {
                                                    q_act = Some(QueuePopupAct::Cancel(tab_id, item_id));
                                                }
                                            }
                                            TransferStatus::Running => {
                                                if icons::icon_button(
                                                    ui,
                                                    IconKind::Stop,
                                                    "",
                                                    txt.act_cancel_transfer,
                                                )
                                                .clicked()
                                                {
                                                    q_act = Some(QueuePopupAct::Cancel(tab_id, item_id));
                                                }
                                            }
                                            TransferStatus::Paused => {
                                                if icons::icon_button(
                                                    ui,
                                                    IconKind::Play,
                                                    "",
                                                    txt.queue_item_resume,
                                                )
                                                .clicked()
                                                {
                                                    q_act = Some(QueuePopupAct::PauseToggle(
                                                        tab_id, item_id, false,
                                                    ));
                                                }
                                                if icons::icon_button(
                                                    ui,
                                                    IconKind::Stop,
                                                    "",
                                                    txt.act_cancel_transfer,
                                                )
                                                .clicked()
                                                {
                                                    q_act = Some(QueuePopupAct::Cancel(tab_id, item_id));
                                                }
                                            }
                                            // Its queue is closed together with the session.
                                            TransferStatus::Failed | TransferStatus::Cancelled
                                                if tab.connected =>
                                            {
                                                if icons::icon_button(
                                                    ui,
                                                    IconKind::Retry,
                                                    "",
                                                    txt.act_retry,
                                                )
                                                .clicked()
                                                {
                                                    q_act = Some(QueuePopupAct::Retry(tab_id, item_id));
                                                }
                                            }
                                            _ => {}
                                        }
                                    });

                                    row.response().context_menu(|ui| {
                                        ui.set_min_width(210.0);
                                        let is_paused = item_status == TransferStatus::Paused;
                                        let can_pause_toggle = matches!(
                                            item_status,
                                            TransferStatus::Pending
                                                | TransferStatus::Running
                                                | TransferStatus::Paused
                                        );
                                        if icons::menu_item(
                                            ui,
                                            if is_paused {
                                                IconKind::Play
                                            } else {
                                                IconKind::Pause
                                            },
                                            if is_paused {
                                                txt.queue_item_resume
                                            } else {
                                                txt.queue_item_pause
                                            },
                                            "",
                                            can_pause_toggle,
                                        )
                                        .clicked()
                                        {
                                            q_act = Some(QueuePopupAct::PauseToggle(
                                                tab_id, item_id, !is_paused,
                                            ));
                                            ui.close();
                                        }
                                        if icons::menu_item(
                                            ui,
                                            IconKind::Play,
                                            txt.queue_item_now,
                                            "",
                                            matches!(
                                                item_status,
                                                TransferStatus::Pending | TransferStatus::Paused
                                            ),
                                        )
                                        .clicked()
                                        {
                                            q_act = Some(QueuePopupAct::ExecuteNow(tab_id, item_id));
                                            ui.close();
                                        }
                                        icons::submenu_item(ui, IconKind::TransferSettings, txt.queue_item_speed, |ui| {
                                            ui.set_min_width(140.0);
                                            for (lbl, bps) in [
                                                ("Unlimited", None),
                                                ("1024 KB/s", Some(1024 * 1024)),
                                                ("512 KB/s", Some(512 * 1024)),
                                                ("256 KB/s", Some(256 * 1024)),
                                                ("128 KB/s", Some(128 * 1024)),
                                                ("64 KB/s", Some(64 * 1024)),
                                            ] {
                                                if ui.button(lbl).clicked() {
                                                    q_act = Some(QueuePopupAct::SetSpeed(
                                                        tab_id, item_id, bps,
                                                    ));
                                                    ui.close();
                                                }
                                            }
                                        });
                                        ui.separator();
                                        let is_pending = item_status == TransferStatus::Pending;
                                        if icons::menu_item(
                                            ui,
                                            IconKind::ArrowUp,
                                            txt.queue_item_top,
                                            "",
                                            is_pending,
                                        )
                                        .clicked()
                                        {
                                            q_act = Some(QueuePopupAct::MoveTop(tab_id, item_id));
                                            ui.close();
                                        }
                                        if icons::menu_item(
                                            ui,
                                            IconKind::ArrowUp,
                                            txt.act_move_up,
                                            "",
                                            is_pending,
                                        )
                                        .clicked()
                                        {
                                            q_act = Some(QueuePopupAct::MoveUp(tab_id, item_id));
                                            ui.close();
                                        }
                                        if icons::menu_item(
                                            ui,
                                            IconKind::ArrowDown,
                                            txt.act_move_down,
                                            "",
                                            is_pending,
                                        )
                                        .clicked()
                                        {
                                            q_act = Some(QueuePopupAct::MoveDown(tab_id, item_id));
                                            ui.close();
                                        }
                                        if icons::menu_item(
                                            ui,
                                            IconKind::ArrowDown,
                                            txt.queue_item_bottom,
                                            "",
                                            is_pending,
                                        )
                                        .clicked()
                                        {
                                            q_act = Some(QueuePopupAct::MoveBottom(tab_id, item_id));
                                            ui.close();
                                        }
                                        ui.separator();
                                        if icons::menu_item(
                                            ui,
                                            IconKind::Retry,
                                            txt.act_retry,
                                            "",
                                            matches!(
                                                item_status,
                                                TransferStatus::Failed | TransferStatus::Cancelled
                                            ),
                                        )
                                        .clicked()
                                        {
                                            q_act = Some(QueuePopupAct::Retry(tab_id, item_id));
                                            ui.close();
                                        }
                                        if icons::menu_item(
                                            ui,
                                            IconKind::Stop,
                                            txt.act_cancel_transfer,
                                            "",
                                            can_pause_toggle,
                                        )
                                        .clicked()
                                        {
                                            q_act = Some(QueuePopupAct::Cancel(tab_id, item_id));
                                            ui.close();
                                        }
                                        if icons::menu_item(
                                            ui,
                                            IconKind::Stop,
                                            txt.queue_cancel_all,
                                            "",
                                            true,
                                        )
                                        .clicked()
                                        {
                                            q_act = Some(QueuePopupAct::CancelAll(tab_id));
                                            ui.close();
                                        }
                                    });
                                });
                            });
                    }
                });

            if let Some(act) = q_act {
                match act {
                    QueuePopupAct::PauseToggle(tab_id, item_id, paused) => {
                        let _ = self.cmd_tx.send(UiCommand::QueueItemPauseToggle {
                            tab_id,
                            item_id,
                            paused,
                        });
                    }
                    QueuePopupAct::ExecuteNow(tab_id, item_id) => {
                        let _ = self
                            .cmd_tx
                            .send(UiCommand::QueueItemExecuteNow { tab_id, item_id });
                    }
                    QueuePopupAct::SetSpeed(tab_id, item_id, speed_limit_bps) => {
                        let _ = self.cmd_tx.send(UiCommand::QueueItemSetSpeed {
                            tab_id,
                            item_id,
                            speed_limit_bps,
                        });
                    }
                    QueuePopupAct::MoveTop(tab_id, item_id) => {
                        let _ = self
                            .cmd_tx
                            .send(UiCommand::QueueItemMoveTop { tab_id, item_id });
                    }
                    QueuePopupAct::MoveUp(tab_id, item_id) => {
                        let _ = self
                            .cmd_tx
                            .send(UiCommand::QueueMoveUp { tab_id, item_id });
                    }
                    QueuePopupAct::MoveDown(tab_id, item_id) => {
                        let _ = self
                            .cmd_tx
                            .send(UiCommand::QueueMoveDown { tab_id, item_id });
                    }
                    QueuePopupAct::MoveBottom(tab_id, item_id) => {
                        let _ = self
                            .cmd_tx
                            .send(UiCommand::QueueItemMoveBottom { tab_id, item_id });
                    }
                    QueuePopupAct::Retry(tab_id, item_id) => {
                        let _ = self
                            .cmd_tx
                            .send(UiCommand::QueueRetryItem { tab_id, item_id });
                    }
                    QueuePopupAct::Cancel(tab_id, item_id) => {
                        let _ = self
                            .cmd_tx
                            .send(UiCommand::QueueCancelItem { tab_id, item_id });
                    }
                    QueuePopupAct::CancelAll(tab_id) => {
                        let _ = self.cmd_tx.send(UiCommand::QueueCancelAll { tab_id });
                    }
                }
            }
        } else {
            let log_h = ui.available_height().max(52.0);
            let level_filter = self.log_level_filter;
            Frame::new()
                .fill(colors.pane_bg)
                .stroke(Stroke::new(1.0, colors.border))
                .inner_margin(Margin::same(4))
                .show(ui, |ui| {
                    ScrollArea::vertical()
                        .id_salt("session_log_scroll")
                        .max_height(log_h)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let is_dark = self.prefs.theme == UiTheme::WindowsDark;
                            for entry in self
                                .logs
                                .iter()
                                .filter(|e| level_filter.is_none_or(|lvl| e.level == lvl))
                            {
                                let color = match (entry.level, is_dark) {
                                    (LogLevel::Info, true) => Color32::from_rgb(200, 200, 200),
                                    (LogLevel::Info, false) => Color32::from_rgb(40, 40, 40),
                                    (LogLevel::Success, true) => Color32::from_rgb(112, 224, 128),
                                    (LogLevel::Success, false) => Color32::from_rgb(24, 122, 46),
                                    (LogLevel::Warn, true) => Color32::from_rgb(245, 200, 72),
                                    (LogLevel::Warn, false) => Color32::from_rgb(168, 96, 0),
                                    (LogLevel::Error, true) => Color32::from_rgb(245, 112, 112),
                                    (LogLevel::Error, false) => Color32::from_rgb(192, 32, 32),
                                };
                                let level_icon = match entry.level {
                                    LogLevel::Info => IconKind::Info,
                                    LogLevel::Success => IconKind::Check,
                                    LogLevel::Warn => IconKind::Warning,
                                    LogLevel::Error => IconKind::Delete,
                                };
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    icons::draw_icon(ui, level_icon, 13.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "[{}] {}",
                                            entry.time.format("%H:%M:%S"),
                                            shown_text(&entry.message)
                                        ))
                                        .monospace()
                                        .small()
                                        .color(color),
                                    );
                                });
                            }
                        });
                });
        }
    }

    fn render_function_key_bar(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        txt: &UiText,
        colors: ThemeColors,
    ) {
        let connected = self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.connected);
        let f5_icon = if !connected {
            IconKind::Copy
        } else if self.active_pane == ActivePane::Local {
            IconKind::Upload
        } else {
            IconKind::Download
        };
        let keys = [
            ("F3", txt.f3_view, IconKind::View),
            ("F4", txt.f4_edit, IconKind::Edit),
            ("F5", txt.f5_copy, f5_icon),
            ("F6", txt.f6_move, IconKind::Move),
            ("F7", txt.f7_mkdir, IconKind::NewFolder),
            ("F8", txt.f8_delete, IconKind::Delete),
            ("F9", txt.f9_props, IconKind::Properties),
            ("F10", txt.f10_quit, IconKind::Quit),
        ];

        let mut triggered: Option<usize> = None;
        let spacing = 3.0;
        let total_w = ui.available_width();
        let btn_w = ((total_w - spacing * 7.0) / 8.0).max(56.0);
        let btn_h = 22.0;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = spacing;
            for (idx, (fkey, label, icon_kind)) in keys.iter().enumerate() {
                let (rect, response) = ui.allocate_exact_size(vec2(btn_w, btn_h), Sense::click());
                if ui.is_rect_visible(rect) {
                    let visuals = ui.style().interact(&response);
                    let fill = if response.hovered() || response.is_pointer_button_down_on() {
                        visuals.bg_fill
                    } else {
                        colors.keybar_bg
                    };
                    let stroke = if response.hovered() {
                        Stroke::new(1.0, colors.active_header_bg)
                    } else {
                        Stroke::new(1.0, colors.border)
                    };
                    ui.painter().rect(
                        rect,
                        CornerRadius::same(1),
                        fill,
                        stroke,
                        StrokeKind::Inside,
                    );

                    // Left key badge
                    let badge_w = 28.0;
                    let badge_rect =
                        egui::Rect::from_min_size(rect.min, vec2(badge_w, rect.height()));
                    ui.painter().rect_filled(
                        badge_rect.shrink(1.0),
                        CornerRadius::ZERO,
                        colors.keybar_key_bg,
                    );
                    ui.painter().text(
                        badge_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        fkey,
                        egui::FontId::proportional(11.5),
                        colors.active_header_bg,
                    );

                    // Crisp 13px icon beside key badge
                    let icon_size = 13.0;
                    let icon_x = (badge_rect.max.x + 4.0).round();
                    let icon_y = (rect.center().y - icon_size * 0.5).round();
                    let icon_rect = egui::Rect::from_min_size(
                        egui::pos2(icon_x, icon_y),
                        vec2(icon_size, icon_size),
                    );
                    icons::paint_icon(ui.painter(), icon_rect, *icon_kind);

                    // Action label
                    let text_pos = egui::pos2(icon_rect.max.x + 4.0, rect.center().y);
                    ui.painter().text(
                        text_pos,
                        egui::Align2::LEFT_CENTER,
                        label,
                        egui::FontId::proportional(12.0),
                        visuals.text_color(),
                    );
                }
                if response.clicked() {
                    triggered = Some(idx);
                }
            }
        });

        if let Some(idx) = triggered {
            match idx {
                0 => self.trigger_view_selected(),
                1 => self.trigger_edit_selected(),
                2 => self.trigger_transfer_selected(),
                3 => self.trigger_move_selected(),
                4 => self.open_mkdir_prompt(self.active_pane),
                5 => self.trigger_delete_selected(self.active_pane),
                6 => self.trigger_properties_selected(),
                7 => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                _ => {}
            }
        }
    }

    fn render_global_status_bar(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        txt: &UiText,
        colors: ThemeColors,
    ) {
        let mut toggle_lang = false;
        let mut toggle_theme = false;
        let mut open_server_info_tab: Option<Uuid> = None;

        ui.horizontal(|ui| {
            if let Some(tab) = self.tabs.get(self.active_tab) {
                let tab_id = tab.id;
                if tab.connected {
                    let is_encrypted = tab.security_info.is_some();
                    let (sec_icon, sec_label, sec_color) = if is_encrypted {
                        (
                            IconKind::Lock,
                            txt.status_encrypted,
                            if ui.visuals().dark_mode {
                                Color32::from_rgb(112, 224, 128)
                            } else {
                                Color32::from_rgb(24, 128, 48)
                            },
                        )
                    } else {
                        (
                            IconKind::Warning,
                            txt.status_unencrypted,
                            if ui.visuals().dark_mode {
                                Color32::from_rgb(245, 200, 72)
                            } else {
                                Color32::from_rgb(176, 108, 0)
                            },
                        )
                    };
                    let tip = tab
                        .security_info
                        .as_deref()
                        .unwrap_or(txt.status_unencrypted);
                    let sec_resp = ui
                        .horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 3.0;
                            icons::draw_icon(ui, sec_icon, 13.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(sec_label).small().strong().color(sec_color),
                                )
                                .sense(Sense::click()),
                            )
                        })
                        .inner
                        .on_hover_text(tip);
                    if sec_resp.double_clicked() {
                        open_server_info_tab = Some(tab.id);
                    }
                    ui.separator();
                } else {
                    icons::draw_icon(ui, IconKind::Disconnect, 13.0);
                }

                ui.label(RichText::new(&tab.protocol_label).strong().small());
                ui.separator();
                let target_lbl = if tab.connected {
                    if tab.username.is_empty() {
                        tab.host_display.clone()
                    } else {
                        format!("{}@{}", tab.username, tab.host_display)
                    }
                } else {
                    txt.status_not_connected.to_string()
                };
                ui.label(RichText::new(target_lbl).small());
                ui.separator();
                let conn_state = if tab.connected {
                    txt.status_connected
                } else {
                    txt.status_idle
                };
                ui.label(RichText::new(conn_state).small().color(colors.muted_text));

                if tab.connected {
                    if let Some(since) = tab.connected_at {
                        ui.separator();
                        let hms = format_hms(since.elapsed().as_secs());
                        ui.label(
                            RichText::new(hms)
                                .monospace()
                                .small()
                                .color(colors.muted_text),
                        );
                        if self.audit.is_none() {
                            ctx.request_repaint_after(Duration::from_secs(1));
                        }
                    }
                }
                self.show_unwatched_work(ui, tab_id, txt);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let lang_badge = match self.prefs.lang {
                    Lang::En => "EN",
                    Lang::Vi => "VI",
                };
                if icons::icon_button(ui, IconKind::Language, lang_badge, txt.tooltip_switch_lang)
                    .clicked()
                {
                    toggle_lang = true;
                }
                let (theme_icon, theme_badge) = match self.prefs.theme {
                    UiTheme::WinScpLight => (IconKind::ThemeLight, txt.pref_theme_light),
                    UiTheme::WindowsDark => (IconKind::ThemeDark, txt.pref_theme_dark),
                };
                if icons::icon_button(ui, theme_icon, theme_badge, txt.tooltip_switch_theme)
                    .clicked()
                {
                    toggle_theme = true;
                }
            });
        });

        if let Some(tab_id) = open_server_info_tab {
            self.server_info_dialog.open = true;
            self.server_info_dialog.owner_tab_id = Some(tab_id);
            self.server_info_dialog.loading = true;
            let _ = self.cmd_tx.send(UiCommand::GetServerInfo { tab_id });
        }

        if toggle_lang {
            self.prefs.lang = match self.prefs.lang {
                Lang::En => Lang::Vi,
                Lang::Vi => Lang::En,
            };
            self.persist_prefs();
        }
        if toggle_theme {
            self.prefs.theme = match self.prefs.theme {
                UiTheme::WinScpLight => UiTheme::WindowsDark,
                UiTheme::WindowsDark => UiTheme::WinScpLight,
            };
            self.persist_prefs();
        }
    }

    /// Sessions of a workspace that went through a proxy or a tunnel, which is not stored with them.
    /// They must not connect without it, so the user gets the first one in the Login dialog.
    fn ask_for_routes(&mut self, mut sessions: Vec<(String, SessionConfig)>) {
        if sessions.is_empty() {
            return;
        }
        let txt = UiText::for_lang(self.prefs.lang);
        let names: Vec<_> = sessions.iter().map(|(name, _)| name.clone()).collect();
        let message = format!("{}: {}", join_names(&names), txt.ws_needs_route);
        if sessions.len() > 1 {
            // The dialog has room for only one of them.
            self.log_error(message);
        } else {
            self.push_log(LogLevel::Warn, message);
        }
        let told = self.login_form.status_msg.take();
        if let Some(told) = told.filter(|_| self.login_form.open && self.login_form.status_is_error) {
            // Which sites of the workspace were left out for another reason.
            self.log_error(told);
        }
        let (_, config) = sessions.swap_remove(0);
        self.login_form.open_with(config, Some(txt.ws_needs_route));
    }

    fn handle_login_action(&mut self, action: LoginAction, txt: &UiText) {
        match action {
            LoginAction::None => {}
            LoginAction::OpenPreferences => {
                self.prefs_dialog.open = true;
            }
            LoginAction::OpenTransferSettings => {
                self.open_transfer_options();
            }
            LoginAction::OpenCleanup => {
                self.cleanup_dialog.open = true;
            }
            LoginAction::OpenGenerateUrl(cfg) => {
                self.genurl_dialog.open_for_config(*cfg);
            }
            LoginAction::OpenSshTerminal(cfg) => {
                let remote_dir = cfg.initial_remote_dir.clone().unwrap_or_default();
                self.open_ssh_terminals([(*cfg, remote_dir)]);
            }
            LoginAction::OpenSshTerminalMultiple(cfgs) => {
                let is_ssh =
                    |cfg: &SessionConfig| matches!(cfg.protocol, Protocol::Sftp | Protocol::Scp);
                self.open_ssh_terminals(cfgs.into_iter().filter(is_ssh).map(|cfg| {
                    let remote_dir = cfg.initial_remote_dir.clone().unwrap_or_default();
                    (cfg, remote_dir)
                }));
            }
            LoginAction::Connect(config) => {
                self.open_session(self.login_form.selected_site_id, *config, None);
            }
            LoginAction::ConnectMultiple(items) => {
                for (site_id, cfg) in items {
                    self.open_session(site_id, cfg, None);
                }
            }
            LoginAction::OpenWorkspace(ws) => {
                let mut without_route = Vec::new();
                for wt in ws.tabs {
                    let resolved: Option<(Option<Uuid>, SessionConfig)> = wt
                        .site_id
                        .and_then(|sid| self.site_store.list().iter().find(|s| s.id == sid))
                        .or_else(|| self.site_store.find_by_name(&wt.site_name))
                        .and_then(|entry| {
                            entry
                                .to_session_config(&self.vault)
                                .ok()
                                .map(|c| (Some(entry.id), c))
                        })
                        .or_else(|| {
                            wt.session_url
                                .as_deref()
                                .and_then(|u| rscp_script::parse_session_url(u).ok())
                                .map(|c| (None, c))
                        });
                    let Some((site_id, mut cfg)) = resolved else {
                        continue;
                    };
                    if let Some(l) = wt.local_dir.filter(|s| !s.trim().is_empty()) {
                        cfg.initial_local_dir = Some(PathBuf::from(l));
                    }
                    if let Some(r) = wt.remote_dir.filter(|s| !s.trim().is_empty()) {
                        cfg.initial_remote_dir = Some(r);
                    }
                    if wt.needs_route && site_id.is_none() {
                        without_route.push((wt.site_name, cfg));
                    } else {
                        self.open_session(site_id, cfg, Some(wt.site_name));
                    }
                }
                self.ask_for_routes(without_route);
            }
            LoginAction::OpenAbout => {
                self.about_open = true;
            }
            LoginAction::OpenLoggingPreferences => {
                self.prefs_dialog.page = PrefsPage::Logging;
                self.prefs_dialog.open = true;
            }
            LoginAction::Import(kind) => self.start_import(kind),
            LoginAction::Export(full) => self.start_export(full),
            LoginAction::Unlock(password) => self.unlock_from_login(&password, txt),
            LoginAction::SetShowLoginOnStartup(show) => {
                self.prefs.show_login_on_startup = show;
                self.login_form.show_login_on_startup = show;
                self.persist_prefs();
            }
        }
    }

    fn render_all_dialogs(&mut self, ctx: &egui::Context, txt: &UiText) {
        let active_tab_id = self
            .tabs
            .get(self.active_tab)
            .map(|t| t.id)
            .unwrap_or_else(Uuid::nil);

        // Login dialog
        self.login_form.blocked = self.site_dialogs.any_open();
        let action = show_login_dialog(
            ctx,
            &mut self.login_form,
            &mut self.site_store,
            &mut self.vault,
            txt,
        );
        self.take_vault_request();
        self.handle_login_action(action, txt);

        // Advanced Site Settings dialog
        show_advanced_site_dialog(ctx, &mut self.login_form, txt);

        // Host Key Verification dialog (FIFO queue for concurrent multi-site logins)
        self.pending_hostkeys.retain(|prompt| !prompt.responder.is_closed());
        if let Some(front) = self.pending_hostkeys.pop_front() {
            let mut slot = Some(front);
            show_host_key_dialog(ctx, &mut slot, txt);
            if let Some(remaining) = slot {
                self.pending_hostkeys.push_front(remaining);
            }
        }

        // The host key question of the same connection comes first.
        if self.pending_hostkeys.is_empty() {
            show_auth_dialog(ctx, &mut self.pending_auth, txt);
        }
        self.render_site_dialogs(ctx, txt);
        self.show_unsolved_watch_errors(ctx, txt);
        for message in &mut self.error_messages {
            if let Cow::Owned(shown) = shown_text(message) {
                *message = shown;
            }
        }
        show_error_dialog(ctx, &mut self.error_messages, txt);
        self.render_edit_dialogs(ctx, txt);

        // Interactive Overwrite Confirmation Prompt
        show_overwrite_prompt_dialog(ctx, &mut self.overwrite_prompt, txt);

        // Foreground Transfer Progress Modal
        let power = &mut self.power.wanted;
        match show_foreground_progress_dialog(ctx, &mut self.fg_progress, power, txt) {
            ForegroundProgressAction::None => {}
            ForegroundProgressAction::Cancel(item_id) => self.cancel_foreground(item_id),
            ForegroundProgressAction::SetSpeed(item_id, speed_limit_bps) => {
                self.set_foreground_speed(item_id, speed_limit_bps);
            }
            ForegroundProgressAction::ProceedInBackground => self.hide_foreground(),
        }
        self.render_reports(ctx, txt);
        self.render_saved_queues(ctx, txt);
        self.render_power_countdown(ctx, txt);

        // Keep Remote Directory Up to Date Dialog
        match show_keep_up_to_date_dialog(
            ctx,
            &mut self.kutd_dialog,
            active_tab_id,
            &self.transfer_options,
            txt,
        ) {
            KeepUpToDateDialogAction::None => {}
            KeepUpToDateDialogAction::Start {
                tab_id,
                local_root,
                remote_root,
                options,
            } => {
                self.kutd_dialog.active = true;
                let _ = self.cmd_tx.send(UiCommand::ToggleKeepUpToDate {
                    tab_id,
                    server: self.server_of(tab_id),
                    enable: true,
                    local_root,
                    remote_root,
                    options,
                });
            }
            KeepUpToDateDialogAction::Stop { tab_id } => {
                self.kutd_dialog.active = false;
                let _ = self.cmd_tx.send(UiCommand::ToggleKeepUpToDate {
                    tab_id,
                    server: None,
                    enable: false,
                    local_root: PathBuf::from(&self.kutd_dialog.local_dir),
                    remote_root: self.kutd_dialog.remote_dir.clone(),
                    options: SyncOptions::default(),
                });
            }
            KeepUpToDateDialogAction::Minimize => {}
        }

        // Copy / Transfer Confirmation dialog
        let options_of_transfer = self
            .pending_transfer
            .as_ref()
            .map_or(&self.transfer_options, |pending| &pending.options);
        let copy_act =
            show_copy_confirm_dialog(ctx, &mut self.copy_confirm, options_of_transfer, txt);
        if std::mem::take(&mut self.copy_confirm.open_transfer_settings) {
            self.open_options_of_pending_transfer();
        }
        if let CopyConfirmAction::Confirmed {
            target,
            background,
            delete_source,
            save_settings,
        } = copy_act
        {
            if let Some(mut pending) = self.pending_transfer.take() {
                pending.is_move = delete_source;
                if save_settings {
                    self.set_transfer_options(pending.options.clone());
                    self.persist_transfer_options();
                }
                if background {
                    self.execute_transfer(pending, &target);
                } else {
                    self.start_foreground_transfer(pending, &target);
                }
            }
        } else if !self.copy_confirm.open {
            self.pending_transfer = None;
        }

        // Delete Confirmation dialog
        if let Some(confirmed) = show_delete_confirm_dialog(ctx, &mut self.delete_confirm, txt) {
            if confirmed {
                if let Some(pending) = self.pending_delete.take() {
                    self.execute_delete(pending);
                }
            } else {
                self.pending_delete = None;
            }
        }

        // Find Files dialog
        let find_tab_id = self.find_dialog.owner_tab_id.unwrap_or(active_tab_id);
        let session = self.server_of(find_tab_id);
        let mut find_action =
            show_find_dialog(ctx, &mut self.find_dialog, find_tab_id, session, &self.cmd_tx, txt);
        // The results may be older than the session.
        let found_on = self.find_dialog.server.clone();
        if !matches!(find_action, FindDialogAction::None)
            && !self.is_still_connected_to(find_tab_id, found_on.as_ref())
        {
            find_action = FindDialogAction::None;
        }
        match find_action {
            FindDialogAction::None => {}
            FindDialogAction::GoTo { dir, file } => self.go_to_found(find_tab_id, dir, file),
            FindDialogAction::Download(entries) => {
                if let Some(local_dir) = self.tab_by_id(find_tab_id).map(|t| t.local_dir.clone()) {
                    let opts = self.effective_transfer_options();
                    let batch = TransferBatch::new();
                    for entry in entries {
                        let is_dir = entry.is_dir();
                        let is_link = entry.kind == EntryKind::Symlink;
                        let local = local_dir.join(sanitize_windows_filename(&entry.name));
                        let _ = self.cmd_tx.send(UiCommand::Download {
                            tab_id: find_tab_id,
                            server: found_on.clone(),
                            remote: entry.full_path,
                            local,
                            is_dir,
                            is_link,
                            options: opts.clone(),
                            batch: batch.clone(),
                        });
                    }
                }
            }
            FindDialogAction::Edit(entry) => {
                self.open_in_internal_editor(find_tab_id, entry.full_path, false);
            }
            FindDialogAction::Delete(entries) => {
                let items: Vec<(String, bool)> = entries
                    .iter()
                    .map(|e| (e.full_path.clone(), e.is_dir()))
                    .collect();
                if !items.is_empty() {
                    self.delete_or_ask(PendingDelete {
                        tab_id: find_tab_id,
                        server: found_on,
                        is_remote: true,
                        use_trash: false,
                        for_good: false,
                        bin: None,
                        items,
                    });
                }
            }
        }

        // Bookmarks & Location Profiles dialog
        let (site_id, current_local_dir, current_remote_dir) = self
            .active_tab()
            .map(|t| (t.site_id, t.local_dir.clone(), t.remote_dir.clone()))
            .unwrap_or_else(|| (None, PathBuf::from("."), "/".into()));
        match show_bookmarks_dialog(
            ctx,
            &mut self.bookmarks_dialog,
            site_id,
            &current_local_dir,
            &current_remote_dir,
            &mut self.site_store,
            txt,
        ) {
            BookmarkAction::None => {}
            BookmarkAction::NavigateRemote(dir) => {
                self.navigate_remote(dir, true);
            }
            BookmarkAction::NavigatePair { local, remote } => {
                self.navigate_local(PathBuf::from(local), true);
                self.navigate_remote(remote, true);
            }
        }
        if std::mem::take(&mut self.bookmarks_dialog.changed) {
            self.save_sites();
        }

        // Generate Session URL / Code dialog
        show_generate_url_dialog(ctx, &mut self.genurl_dialog, txt);

        // Multi-Page Preferences dialog
        let has_mp = self.site_store.has_master_password();
        if self.prefs_dialog.open && self.prefs_snapshot.is_none() {
            self.refresh_prefs();
            self.prefs_snapshot = Some(Box::new(PrefsSnapshot {
                prefs: self.prefs.clone(),
                transfer_options: self.transfer_options.clone(),
                transfer_options_before: self.transfer_opts_dialog.taken_back_to(),
            }));
        }
        let prefs_action = show_preferences_dialog(
            ctx,
            &mut self.prefs_dialog,
            &mut self.prefs,
            &mut self.transfer_options,
            has_mp,
            txt,
        );
        if !self.prefs_dialog.open {
            // Edits are applied live as a preview, so everything but OK has to undo them.
            if let Some(before) = self.prefs_snapshot.take() {
                if prefs_action != PreferencesAction::Applied {
                    self.prefs = before.prefs;
                    self.transfer_options = before.transfer_options;
                    self.transfer_opts_dialog
                        .defaults_restored(&self.transfer_options, before.transfer_options_before);
                }
            }
        }
        match prefs_action {
            PreferencesAction::None => {}
            PreferencesAction::Applied => {
                self.persist_transfer_options();
                self.transfer_opts_dialog.defaults_changed(&self.transfer_options);
                self.sync_prefs_runtime();
            }
            PreferencesAction::OpenCleanup => {
                self.cleanup_dialog.open = true;
            }
            PreferencesAction::MasterPasswordChange {
                current,
                new_password,
            } => {
                let changed = self.site_store.change_master_password(
                    &mut self.vault,
                    &current,
                    &new_password,
                );
                self.master_password_changed(changed, txt);
            }
            PreferencesAction::MasterPasswordRemove { current } => {
                let removed = self.site_store.remove_master_password(&mut self.vault, &current);
                self.master_password_changed(removed, txt);
            }
        }

        // Synchronize dialog
        let sync_tab_id = self.sync_dialog.owner_tab_id.unwrap_or(active_tab_id);
        if let Some((local_dir, remote_dir)) = self
            .tab_by_id(sync_tab_id)
            .map(|tab| (tab.local_dir.clone(), tab.remote_dir.clone()))
        {
            show_sync_dialog(
                ctx,
                &mut self.sync_dialog,
                sync_tab_id,
                &local_dir,
                &remote_dir,
                &self.transfer_options,
                self.prefs.use_recycle_bin,
                &self.cmd_tx,
                txt,
            );
        }
        self.follow_sync_dialog();
        self.render_profile_question(ctx, txt);

        // Multi-Tab Internal Editor window
        match show_multi_editor_window(ctx, &mut self.multi_editor, txt) {
            MultiEditorAction::None => {}
            MultiEditorAction::Save(save) => self.send_editor_save(save),
            MultiEditorAction::Reload {
                token,
                tab_id,
                path,
                origin,
                encoding,
            } => {
                let _ = self.cmd_tx.send(UiCommand::ReadFileForEditor {
                    tab_id,
                    server: None,
                    path,
                    is_local: origin == DocOrigin::Local,
                    preferred_encoding: encoding,
                    reload: Some((token, origin)),
                });
            }
            MultiEditorAction::OpenExternal {
                tab_id,
                path,
                origin,
            } => match origin {
                DocOrigin::Local => self.open_external_editor_for_path(tab_id, path, true, None),
                DocOrigin::Remote(server) => {
                    self.open_external_editor_for_path(tab_id, path, false, Some(server));
                }
            },
        }

        // Properties / Chmod dialog
        let props_tab_id = self.props_dialog.owner_tab_id.unwrap_or(active_tab_id);
        let (props, cmd_tx) = (&mut self.props_dialog, &self.cmd_tx);
        if let Some(work) = show_properties_dialog(ctx, props, props_tab_id, cmd_tx, txt) {
            self.start_remote_work(work);
        }

        // Console / Remote Terminal dialog
        self.render_console(ctx, active_tab_id, txt);

        // Transfer Options dialog
        let transfer_opts_were_open = self.transfer_opts_dialog.open;
        if self.transfer_opts_dialog.for_transfer {
            match &mut self.pending_transfer {
                Some(pending) => {
                    show_transfer_options_dialog(
                        ctx,
                        &mut self.transfer_opts_dialog,
                        &mut pending.options,
                        txt,
                    );
                }
                // The transfer has been started or cancelled.
                None => self.transfer_opts_dialog.open = false,
            }
        } else {
            let is_confirmed = show_transfer_options_dialog(
                ctx,
                &mut self.transfer_opts_dialog,
                &mut self.transfer_options,
                txt,
            );
            if is_confirmed {
                self.persist_transfer_options();
            } else if transfer_opts_were_open && !self.transfer_opts_dialog.open {
                // Changes from before the Preferences were opened do not come back with them.
                if let Some(snapshot) = &mut self.prefs_snapshot {
                    if snapshot.transfer_options_before.take().is_some() {
                        snapshot.transfer_options.clone_from(&self.transfer_options);
                    }
                }
            }
        }

        // Select / Unselect Files by Mask dialog
        if let Some((mask_str, is_select, include_dirs)) =
            show_select_mask_dialog(ctx, &mut self.select_mask_dialog, txt)
        {
            self.apply_select_mask(&mask_str, is_select, include_dirs);
        }

        // Custom Commands Manager dialog
        let connected = self.active_tab().is_some_and(|t| t.connected);
        if let Some(cmd) = show_custom_commands_dialog(
            ctx,
            &mut self.custom_cmds_dialog,
            &mut self.custom_cmd_store,
            connected,
            txt,
        ) {
            self.run_custom_command(cmd);
        }
        if std::mem::take(&mut self.custom_cmds_dialog.changed) {
            self.save_custom_commands();
        }

        // Custom Command Parameter Prompt dialog
        if show_custom_cmd_prompt_dialog(ctx, &mut self.custom_cmd_prompt, txt) {
            self.run_prompted_command();
        } else if !self.custom_cmd_prompt.open {
            self.custom_cmd_prompt_tab_id = None;
        }

        // Server / Protocol Information dialog
        show_server_info_dialog(ctx, &mut self.server_info_dialog, txt);

        // Cleanup & Maintenance dialog
        if let Some(CleanupRequest {
            clear_known_hosts,
            clear_temp_files,
            clear_session_log,
        }) = show_cleanup_dialog(ctx, &mut self.cleanup_dialog, txt)
        {
            if clear_session_log {
                self.logs.clear();
            }
            if clear_known_hosts || clear_temp_files {
                let _ = self.cmd_tx.send(UiCommand::CleanupStorage {
                    clear_known_hosts,
                    clear_temp_files,
                });
            }
        }

        // Simple Input modal (Mkdir / Rename / Move To / Duplicate / Symlink / RenameTab / SaveWorkspace)
        self.render_input_modal(ctx, txt);

        // About modal
        self.render_about_modal(ctx, txt);

        // Visual audit showcase: floating Remote Context Menu card
        if self.audit_context_menu_showcase {
            egui::Area::new(egui::Id::new("audit_context_menu_showcase"))
                .fixed_pos([720.0, 260.0])
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.set_width(248.0);
                        let _ = render_remote_context_menu_items(
                            ui,
                            txt,
                            5,
                            "/var/www/production/server.rs",
                            true,
                            false,
                            self.custom_cmd_store.list(),
                        );
                    });
                });
        }
    }

    fn render_about_modal(&mut self, ctx: &egui::Context, txt: &UiText) {
        if !self.about_open {
            return;
        }
        let mut open = self.about_open;
        let keys = dialog_keys(ctx, "rustscp_about_dialog_v2");
        let mut win = egui::Window::new(txt.about_title)
            .id(egui::Id::new("rustscp_about_dialog_v2"))
            .open(&mut open)
            .resizable(false)
            .collapsible(false)
            .default_width(410.0)
            .min_width(410.0)
            .max_width(410.0);
        win = if self.input_dialog.open {
            let rect = ctx.content_rect();
            win.default_pos([
                (rect.center().x + 15.0).max(20.0),
                (rect.center().y - 110.0).max(40.0),
            ])
        } else {
            win.default_pos(centered_window_pos(ctx, 410.0, 220.0))
        };

        win.show(ctx, |ui| {
            ui.horizontal(|ui| {
                icons::draw_icon(ui, IconKind::Info, 28.0);
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(
                        RichText::new(format!("RustSCP v{}", env!("CARGO_PKG_VERSION")))
                            .strong()
                            .size(16.0),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(txt.about_subtitle)
                                .small()
                                .color(ui.visuals().weak_text_color()),
                        )
                        .wrap(),
                    );
                });
            });

            ui.add_space(8.0);
            let border = if ui.visuals().dark_mode {
                Color32::from_rgb(69, 69, 69)
            } else {
                Color32::from_rgb(189, 189, 189)
            };
            Frame::group(ui.style())
                .fill(ui.visuals().extreme_bg_color)
                .stroke(Stroke::new(1.0, border))
                .corner_radius(CornerRadius::same(2))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_width(374.0);
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.horizontal(|ui| {
                        icons::draw_icon(ui, IconKind::Cloud, 14.0);
                        ui.add(egui::Label::new(RichText::new(txt.about_protocols).small()).wrap());
                    });
                    ui.horizontal(|ui| {
                        icons::draw_icon(ui, IconKind::Lock, 14.0);
                        ui.add(egui::Label::new(RichText::new(txt.about_security).small()).wrap());
                    });
                });

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icons::dialog_button(
                        ui,
                        None,
                        txt.btn_ok,
                        DialogBtnStyle::Primary,
                        true,
                    )
                    .clicked()
                    {
                        self.about_open = false;
                    }
                });
            });
        });
        self.about_open = self.about_open && open && !keys.enter && !keys.escape;
    }

    fn render_input_modal(&mut self, ctx: &egui::Context, txt: &UiText) {
        if !self.input_dialog.open {
            return;
        }
        let mut open = self.input_dialog.open;
        let mut submit = false;
        let keys = dialog_keys(ctx, "winscp_prompt_input_dialog_v2");
        let mut cancel = keys.escape;

        let header_icon = match self.input_dialog.kind {
            PromptKind::MkdirLocal | PromptKind::MkdirRemote => IconKind::NewFolder,
            PromptKind::NewFileLocal | PromptKind::NewFileRemote => IconKind::NewFile,
            PromptKind::RenameLocal(_)
            | PromptKind::RenameRemote(_)
            | PromptKind::RenameTab(_) => IconKind::Rename,
            PromptKind::MoveRemoteTo(_) => IconKind::Move,
            PromptKind::DuplicateRemote(_) => IconKind::Duplicate,
            PromptKind::CreateSymlink | PromptKind::EditSymlink(_) => IconKind::NewSymlink,
            PromptKind::SaveWorkspace => IconKind::Save,
            PromptKind::None => IconKind::Info,
        };

        let mut win = egui::Window::new(&self.input_dialog.title)
            .id(egui::Id::new("winscp_prompt_input_dialog_v2"))
            .open(&mut open)
            .resizable(false)
            .collapsible(false)
            .default_width(410.0)
            .min_width(410.0)
            .max_width(410.0);
        win = if self.about_open {
            let rect = ctx.content_rect();
            win.default_pos([
                (rect.center().x - 425.0).max(20.0),
                (rect.center().y - 110.0).max(40.0),
            ])
        } else {
            win.default_pos(centered_window_pos(ctx, 410.0, 175.0))
        };

        win.show(ctx, |ui| {
            ui.horizontal(|ui| {
                icons::draw_icon(ui, header_icon, 24.0);
                ui.add_space(4.0);
                ui.label(
                    RichText::new(&self.input_dialog.title)
                        .size(13.5)
                        .strong(),
                );
            });
            ui.add_space(6.0);

            let border = if ui.visuals().dark_mode {
                Color32::from_rgb(69, 69, 69)
            } else {
                Color32::from_rgb(189, 189, 189)
            };
            let mut enter_primary = keys.enter;
            let mut enter_secondary = false;

            Frame::group(ui.style())
                .fill(ui.visuals().extreme_bg_color)
                .stroke(Stroke::new(1.0, border))
                .corner_radius(CornerRadius::same(2))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_width(374.0);
                    ui.label(RichText::new(&self.input_dialog.label).strong());
                    ui.add_space(2.0);
                    let resp = ui.add(
                        TextEdit::singleline(&mut self.input_dialog.value)
                            .desired_width(f32::INFINITY),
                    );
                    if self.input_dialog.just_opened {
                        resp.request_focus();
                        self.input_dialog.just_opened = false;
                    }
                    enter_primary |= resp.lost_focus() && keys.enter_in_text;

                    if let Some(sec_lbl) = &self.input_dialog.secondary_label {
                        ui.add_space(6.0);
                        ui.label(RichText::new(sec_lbl).strong());
                        ui.add_space(2.0);
                        let r2 = ui.add(
                            TextEdit::singleline(&mut self.input_dialog.secondary_value)
                                .desired_width(f32::INFINITY),
                        );
                        enter_secondary = r2.lost_focus() && keys.enter_in_text;
                    }
                });

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(4.0);
            let can_submit = !self.input_dialog.value.trim().is_empty()
                && (self.input_dialog.secondary_label.is_none()
                    || !self.input_dialog.secondary_value.trim().is_empty());
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if icons::dialog_button(
                        ui,
                        None,
                        txt.btn_cancel,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                    {
                        cancel = true;
                    }
                    if icons::dialog_button(
                        ui,
                        Some(header_icon),
                        txt.btn_ok,
                        DialogBtnStyle::Primary,
                        can_submit,
                    )
                    .clicked()
                        || (can_submit && (enter_primary || enter_secondary))
                    {
                        submit = true;
                    }
                });
            });
        });

        if submit {
            let val = self.input_dialog.value.trim().to_string();
            let sec = self.input_dialog.secondary_value.trim().to_string();
            let kind = std::mem::take(&mut self.input_dialog.kind);
            let target_tab_id = self.input_dialog.tab_id;
            let server = self.input_dialog.server.take();
            if kind.is_remote() && !self.is_still_connected_to(target_tab_id, server.as_ref()) {
                self.input_dialog.open = false;
                return;
            }
            match kind {
                PromptKind::RenameTab(tid) => {
                    if let Some(tab) = self.tab_by_id_mut(tid) {
                        tab.custom_title = if val.is_empty() { None } else { Some(val) };
                    }
                }
                PromptKind::SaveWorkspace if !val.is_empty() => {
                    let ws_tabs: Vec<WorkspaceTabEntry> = self
                        .tabs
                        .iter()
                        .map(|t| {
                            let config = t.last_config.as_ref().or(t.config.as_ref());
                            WorkspaceTabEntry {
                                // Of a saved site as well, which can be deleted later on.
                                needs_route: config.is_some_and(needs_route),
                                site_id: t.site_id,
                                site_name: t.display_title().to_string(),
                                session_url: config
                                    .map(|c| rscp_script::generate_session_url(c, false)),
                                local_dir: Some(t.local_dir.to_string_lossy().into_owned()),
                                remote_dir: Some(t.remote_dir.clone()),
                            }
                        })
                        .collect();
                    let ws = WorkspaceEntry {
                        id: Uuid::new_v4(),
                        name: val.clone(),
                        folder: String::new(),
                        tabs: ws_tabs,
                        created_at: Utc::now(),
                    };
                    self.site_store.upsert_workspace(ws);
                    if self.save_sites() {
                        self.push_log(LogLevel::Success, format!("Saved workspace '{val}'."));
                    }
                }
                other_kind => {
                    if let Some((tab_id, local_dir, remote_dir)) = self
                        .tab_by_id(target_tab_id)
                        .map(|tab| (tab.id, tab.local_dir.clone(), tab.remote_dir.clone()))
                    {
                        match other_kind {
                            PromptKind::MkdirLocal if !val.is_empty() => {
                                let path = local_dir.join(val);
                                let new = path.to_string_lossy().into_owned();
                                self.expect_new_entry(tab_id, ActivePane::Local, &new);
                                let _ =
                                    self.cmd_tx.send(UiCommand::MkdirLocal { tab_id, path });
                            }
                            PromptKind::MkdirRemote if !val.is_empty() => {
                                let path = join_remote_path(&remote_dir, &val);
                                self.expect_new_entry(tab_id, ActivePane::Remote, &path);
                                let _ = self.cmd_tx.send(UiCommand::MkdirRemote {
                                    tab_id,
                                    server,
                                    path,
                                });
                            }
                            PromptKind::NewFileLocal if !val.is_empty() => {
                                let path = local_dir.join(sanitize_windows_filename(&val));
                                match std::fs::File::create_new(&path) {
                                    Ok(_) => {
                                        let new = path.to_string_lossy();
                                        self.expect_new_entry(tab_id, ActivePane::Local, &new);
                                        let _ = self.cmd_tx.send(UiCommand::ListLocal {
                                            tab_id,
                                            path: local_dir,
                                        });
                                    }
                                    Err(e) => {
                                        self.log_error(format!("Failed to create local file: {e}"));
                                    }
                                }
                            }
                            PromptKind::NewFileRemote if !val.is_empty() => {
                                let remote_path = join_remote_path(&remote_dir, &val);
                                let exists = self.tab_by_id(tab_id).is_some_and(|t| {
                                    val.contains('/')
                                        || t.remote_entries.iter().any(|e| e.name == val)
                                });
                                if exists {
                                    // Opening keeps the content; writing here would erase it.
                                    self.input_dialog.open = false;
                                    self.edit_file(tab_id, remote_path, false);
                                    return;
                                }
                                self.expect_new_entry(tab_id, ActivePane::Remote, &remote_path);
                                let _ = self.cmd_tx.send(UiCommand::CreateRemoteFile {
                                    tab_id,
                                    server,
                                    path: remote_path,
                                    encoding: self.prefs.editor_default_encoding,
                                });
                            }
                            PromptKind::RenameLocal(from) if !val.is_empty() => {
                                let to = from
                                    .parent()
                                    .unwrap_or(&local_dir)
                                    .join(sanitize_windows_filename(&val));
                                let new = to.to_string_lossy();
                                self.expect_new_entry(tab_id, ActivePane::Local, &new);
                                let _ = self
                                    .cmd_tx
                                    .send(UiCommand::RenameLocal { tab_id, from, to });
                            }
                            PromptKind::MoveRemoteTo(items) if !val.is_empty() => {
                                self.execute_move_remote(tab_id, server, items, &val);
                            }
                            PromptKind::RenameRemote(from)
                                if !val.is_empty() =>
                            {
                                let parent = parent_remote_path(&from);
                                let to = if val.starts_with('/') {
                                    normalize_remote_path(&val)
                                } else {
                                    join_remote_path(&parent, &val)
                                };
                                self.expect_new_entry(tab_id, ActivePane::Remote, &to);
                                self.start_remote_work(UiCommand::RenameRemote {
                                    id: Uuid::new_v4(),
                                    tab_id,
                                    server,
                                    items: vec![(from, to)],
                                });
                            }
                            PromptKind::DuplicateRemote(from) if !val.is_empty() => {
                                let parent = parent_remote_path(&from);
                                let to = if val.starts_with('/') {
                                    normalize_remote_path(&val)
                                } else {
                                    join_remote_path(&parent, &val)
                                };
                                self.expect_new_entry(tab_id, ActivePane::Remote, &to);
                                self.start_remote_work(UiCommand::DuplicateRemote {
                                    id: Uuid::new_v4(),
                                    tab_id,
                                    server,
                                    from,
                                    to,
                                });
                            }
                            PromptKind::CreateSymlink if !val.is_empty() && !sec.is_empty() => {
                                let link_path = join_remote_path(&remote_dir, &val);
                                self.expect_new_entry(tab_id, ActivePane::Remote, &link_path);
                                let _ = self.cmd_tx.send(UiCommand::CreateSymlink {
                                    tab_id,
                                    server,
                                    target: sec,
                                    link_path,
                                    replaces: None,
                                });
                            }
                            PromptKind::EditSymlink(old_link)
                                if !val.is_empty() && !sec.is_empty() =>
                            {
                                let parent = parent_remote_path(&old_link);
                                let new_link = if val.starts_with('/') {
                                    normalize_remote_path(&val)
                                } else {
                                    join_remote_path(&parent, &val)
                                };
                                self.expect_new_entry(tab_id, ActivePane::Remote, &new_link);
                                let _ = self.cmd_tx.send(UiCommand::CreateSymlink {
                                    tab_id,
                                    server,
                                    target: sec,
                                    link_path: new_link,
                                    replaces: Some(old_link),
                                });
                            }
                            _ => {}
                        }
                    }
                }
            }
            self.input_dialog.open = false;
        } else {
            self.input_dialog.open = open && !cancel;
        }
    }
}

impl eframe::App for RustScpApp {
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        self.filter_raw_input(ctx, raw_input);
        self.keyboard.route(ctx, raw_input, self.raw_keys.has_just_got_focus());
    }

    fn on_exit(&mut self) {
        if self.audit.is_none() {
            for idx in 0..self.tabs.len() {
                self.remember_directories(idx);
            }
            // Transfers stop in an orderly way, and leave no incomplete files where it can be helped.
            let (done, closed) = std::sync::mpsc::channel();
            if self.cmd_tx.send(UiCommand::Shutdown { done }).is_ok() {
                // A session takes up to 11 seconds when its server does not answer.
                let _ = closed.recv_timeout(Duration::from_secs(12));
            }
        }
        self.edited.close(None);
    }

    /// Comes before every `ui`, which is not called while the window is minimized. Work goes on and
    /// ends then, too.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if ctx.input(|input| input.viewport().visible()) == Some(false) {
            self.drain_events();
            self.follow_profile_wish();
            self.follow_work(ctx);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        if self.process_audit_pre_frame(&ctx) {
            return;
        }

        // Confirm closing application when open sessions or unsaved documents exist
        if self.audit.is_none()
            && ctx.input(|i| i.viewport().close_requested())
            && self.asks_before_closing()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }

        self.drain_events();
        self.follow_profile_wish();
        self.follow_work(&ctx);
        self.follow_other_windows(&ctx);
        if self.prefs.view_mode == ViewMode::Explorer {
            // Nothing may be done with files of the panel that is not there.
            self.active_pane = ActivePane::Remote;
        }
        self.forget_hidden_selections();

        // Periodic auto-refresh timer for active connected remote pane
        if self.audit.is_none() && self.prefs.auto_refresh_secs > 0 {
            let interval = Duration::from_secs(self.prefs.auto_refresh_secs);
            if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                if tab.connected {
                    let elapsed = tab.last_auto_refresh.elapsed();
                    if elapsed >= interval {
                        tab.last_auto_refresh = Instant::now();
                        let _ = self.cmd_tx.send(UiCommand::ListRemote {
                            tab_id: tab.id,
                            path: tab.remote_dir.clone(),
                        });
                    } else {
                        ctx.request_repaint_after(interval - elapsed);
                    }
                }
            }
        }

        if self.prefs.theme != self.applied_theme {
            theme::apply_theme(&ctx, self.prefs.theme);
            self.applied_theme = self.prefs.theme;
        }

        let txt = UiText::for_lang(self.prefs.lang);
        let colors = theme::colors(self.prefs.theme);

        self.handle_shortcuts(&ctx, txt);

        // 1. Top Menu Bar + Compact WinSCP Toolbar + Session Tab Bar
        egui::Panel::top("winscp_top_chrome")
            .frame(
                Frame::new()
                    .fill(colors.toolbar_bg)
                    .inner_margin(Margin::symmetric(4, 2)),
            )
            .show(ui, |ui| {
                self.render_menu_bar(ui, &ctx, txt);
                ui.separator();
                self.render_main_toolbar(ui, txt);
                ui.separator();
                self.render_tab_bar(ui, &ctx, txt, colors);
            });

        // 2. Very bottom: Global Status Bar
        egui::Panel::bottom("winscp_global_status_bar")
            .frame(
                Frame::new()
                    .fill(colors.statusbar_bg)
                    .stroke(Stroke::new(1.0, colors.border))
                    .inner_margin(Margin::symmetric(6, 3)),
            )
            .show(ui, |ui| {
                self.render_global_status_bar(ui, &ctx, txt, colors);
            });

        // 3. Above status bar: Classic 8-Button WinSCP Function Key Bar
        egui::Panel::bottom("winscp_function_key_bar")
            .frame(
                Frame::new()
                    .fill(colors.keybar_bg)
                    .inner_margin(Margin::symmetric(4, 3)),
            )
            .show(ui, |ui| {
                self.render_function_key_bar(ui, &ctx, txt, colors);
            });

        if self.prefs.show_command_line && self.prefs.view_mode == ViewMode::Commander {
            egui::Panel::bottom("winscp_command_line")
                .frame(
                    Frame::new()
                        .fill(colors.toolbar_bg)
                        .inner_margin(Margin::symmetric(6, 3)),
                )
                .show(ui, |ui| self.render_command_line(ui, txt));
        }

        // 4. Above Function Key Bar: Collapsible Transfer Queue & Session Log Panel
        if self.prefs.show_queue_panel {
            egui::Panel::bottom("winscp_queue_panel")
                .resizable(true)
                .default_size(145.0)
                .min_size(96.0)
                .max_size(320.0)
                .frame(
                    Frame::new()
                        .fill(colors.toolbar_bg)
                        .stroke(Stroke::new(1.0, colors.border))
                        .inner_margin(Margin::symmetric(4, 3)),
                )
                .show(ui, |ui| {
                    self.render_bottom_queue_panel(ui, &ctx, txt, colors);
                });
        }

        // 5. Explorer Mode left Directory Tree (when ViewMode::Explorer)
        if self.prefs.view_mode == ViewMode::Explorer {
            egui::Panel::left("winscp_explorer_tree")
                .resizable(true)
                .default_size(240.0)
                .min_size(160.0)
                .max_size(420.0)
                .frame(
                    Frame::new()
                        .fill(colors.toolbar_bg)
                        .inner_margin(Margin::same(3)),
                )
                .show(ui, |ui| {
                    self.render_explorer_tree(ui, txt, colors);
                });
        }

        // 6. Central Workspace: Draggable Commander Dual-Pane OR Explorer Remote Pane
        self.local_geometry = PaneGeometry::default();
        self.remote_geometry = PaneGeometry::default();

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(colors.toolbar_bg)
                    .inner_margin(Margin::same(3)),
            )
            .show(ui, |ui| match self.prefs.view_mode {
                ViewMode::Commander => {
                    // Each pane gets its own explicit rect, a top-down layout and a clip rect.
                    // `Ui::allocate_ui` must not be used for this: it inherits the layout of the
                    // surrounding row, which puts header, toolbar and table side by side.
                    let full = ui.available_rect_before_wrap();
                    let splitter_w = 6.0;
                    let usable_w = (full.width() - splitter_w).max(200.0);
                    let ratio = self.commander_split_ratio.clamp(0.2, 0.8);
                    let left_w = (usable_w * ratio).round();
                    let swap = self.prefs.swap_panels;

                    let left_rect =
                        egui::Rect::from_min_size(full.min, vec2(left_w, full.height()));
                    let split_rect = egui::Rect::from_min_size(
                        egui::pos2(left_rect.max.x, full.min.y),
                        vec2(splitter_w, full.height()),
                    );
                    let right_rect = egui::Rect::from_min_max(
                        egui::pos2(split_rect.max.x, full.min.y),
                        full.max,
                    );

                    for (salt, rect, is_local) in [
                        ("commander_left_pane", left_rect, !swap),
                        ("commander_right_pane", right_rect, swap),
                    ] {
                        ui.scope_builder(
                            egui::UiBuilder::new()
                                .id_salt(salt)
                                .max_rect(rect)
                                .layout(egui::Layout::top_down(egui::Align::Min)),
                            |ui| {
                                ui.set_clip_rect(rect.intersect(ui.clip_rect()));
                                if is_local {
                                    self.render_local_pane(ui, &ctx, txt, colors);
                                    self.local_geometry.rect = Some(rect);
                                } else {
                                    self.render_remote_pane(ui, &ctx, txt, colors);
                                    self.remote_geometry.rect = Some(rect);
                                }
                            },
                        );
                    }

                    // Draggable 6px vertical splitter
                    let split_resp = ui.interact(
                        split_rect,
                        ui.id().with("commander_splitter"),
                        Sense::click_and_drag(),
                    );
                    if split_resp.hovered() || split_resp.dragged() {
                        ctx.set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
                    }
                    if split_resp.dragged() {
                        let new_left = (left_w + split_resp.drag_delta().x)
                            .clamp(usable_w * 0.2, usable_w * 0.8);
                        self.commander_split_ratio = (new_left / usable_w).clamp(0.2, 0.8);
                    }
                    if split_resp.double_clicked() {
                        self.commander_split_ratio = 0.5;
                    }
                    let line_color = if split_resp.hovered() || split_resp.dragged() {
                        colors.active_header_bg
                    } else {
                        colors.border
                    };
                    let cx = split_rect.center().x.round();
                    ui.painter().line_segment(
                        [
                            egui::pos2(cx, split_rect.min.y + 4.0),
                            egui::pos2(cx, split_rect.max.y - 4.0),
                        ],
                        Stroke::new(if split_resp.dragged() { 2.0 } else { 1.0 }, line_color),
                    );
                    ui.advance_cursor_after_rect(full);
                }
                ViewMode::Explorer => {
                    let rect = self.render_remote_pane(ui, &ctx, txt, colors);
                    self.remote_geometry.rect = Some(rect);
                }
            });

        // A drag that leaves the window goes on as a drag between programs
        let left_window = self.update_drag_out(&ctx, frame);

        // Handle internal drag-and-drop indicator & drop completion
        if let Some(drag_src) = self.dragging_from.filter(|_| !left_window) {
            if let Some(pos) = ctx.input(|i| i.pointer.interact_pos()) {
                let count = self.active_tab().map_or(0, |tab| match drag_src {
                    ActivePane::Local => tab.local_selected.len(),
                    ActivePane::Remote => tab.remote_selected.len(),
                });
                let badge_text = match drag_src {
                    ActivePane::Local => format!("{} ({count})", txt.dnd_upload),
                    ActivePane::Remote => format!("{} ({count})", txt.dnd_download),
                };
                let painter = ctx.layer_painter(egui::LayerId::new(
                    egui::Order::Tooltip,
                    egui::Id::new("winscp_dnd_badge"),
                ));
                let galley = painter.layout_no_wrap(
                    badge_text,
                    egui::FontId::proportional(12.0),
                    colors.active_header_fg,
                );
                let rect = egui::Rect::from_min_size(
                    pos + vec2(12.0, 12.0),
                    galley.size() + vec2(12.0, 6.0),
                );
                painter.rect_filled(rect, CornerRadius::same(2), colors.active_header_bg);
                painter.galley(rect.min + vec2(6.0, 3.0), galley, colors.active_header_fg);

                if ctx.input(|i| i.pointer.any_released()) {
                    self.finish_internal_drag(drag_src, pos);
                    self.dragging_from = None;
                }
            } else if ctx.input(|i| i.pointer.any_released()) {
                self.dragging_from = None;
            }
        }

        self.handle_os_dropped_files(&ctx);

        // 7. All Dialogs
        self.render_all_dialogs(&ctx, txt);
        self.keyboard.end_frame(&ctx);

        // 8. Visual audit screenshot stepping
        self.process_audit_post_frame(&ctx);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileTableCol {
    Name,
    Ext,
    Size,
    Changed,
    Type,
    Rights,
    Owner,
    Group,
}

/// Fixed-size cell inside a horizontal row whose contents stack from top to bottom.
fn vertical_cell<R>(
    ui: &mut egui::Ui,
    size: egui::Vec2,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    ui.allocate_ui_with_layout(size, egui::Layout::top_down(egui::Align::Min), |ui| {
        ui.set_min_size(size);
        // The surrounding row sets this to zero to join its cells without a gap.
        ui.spacing_mut().item_spacing.x = 3.0;
        add_contents(ui)
    })
}

fn render_column_header_context_menu(
    ui: &mut egui::Ui,
    prefs: &mut AppPreferences,
    txt: &UiText,
    prefs_changed: &mut bool,
) {
    ui.set_min_width(185.0);
    ui.label(RichText::new(txt.col_menu_title).strong().small());
    ui.separator();
    *prefs_changed |= ui.checkbox(&mut prefs.col_show_ext, txt.col_ext).changed();
    *prefs_changed |= ui
        .checkbox(&mut prefs.col_show_size, txt.col_size)
        .changed();
    *prefs_changed |= ui
        .checkbox(&mut prefs.col_show_changed, txt.col_changed)
        .changed();
    *prefs_changed |= ui
        .checkbox(&mut prefs.col_show_rights, txt.col_rights)
        .changed();
    *prefs_changed |= ui
        .checkbox(&mut prefs.col_show_owner, txt.col_owner)
        .changed();
    *prefs_changed |= ui
        .checkbox(&mut prefs.col_show_group, txt.col_group)
        .changed();
    ui.separator();
    ui.label(RichText::new(txt.prefs_size_format).strong().small());
    let prev_fmt = prefs.size_format;
    ui.radio_value(
        &mut prefs.size_format,
        SizeFormatMode::Short,
        txt.prefs_size_short,
    );
    ui.radio_value(
        &mut prefs.size_format,
        SizeFormatMode::Kilobytes,
        txt.prefs_size_kb,
    );
    ui.radio_value(
        &mut prefs.size_format,
        SizeFormatMode::Bytes,
        txt.prefs_size_bytes,
    );
    if prefs.size_format != prev_fmt {
        *prefs_changed = true;
    }
}

fn render_empty_space_context_menu(
    ui: &mut egui::Ui,
    is_remote: bool,
    current_dir: &str,
    show_hidden: bool,
    history: PaneHistory,
    custom_cmds: &[CustomCommand],
    txt: &UiText,
) -> Option<TableContextAction> {
    ui.set_min_width(248.0);
    let mut act = None;
    icons::submenu_item(ui, IconKind::FolderOpen, txt.menu_go_to, |ui| {
        ui.set_min_width(235.0);
        // The local panel has no bookmarks; there a directory is typed into the path box.
        let open_key = if is_remote { "Ctrl+O" } else { "Ctrl+L" };
        let open_label = if is_remote { txt.act_bookmarks } else { txt.act_open_directory };
        if icons::menu_item(ui, IconKind::FolderOpen, open_label, open_key, true).clicked() {
            act = Some(TableContextAction::OpenDirectory);
        }
        ui.separator();
        if icons::menu_item(ui, IconKind::FolderUp, txt.act_parent_dir, "Backspace", true).clicked()
        {
            act = Some(TableContextAction::GoParent);
        }
        if icons::menu_item(ui, IconKind::Folder, txt.act_root_dir, "Ctrl+\\", true).clicked() {
            act = Some(TableContextAction::GoRoot);
        }
        if icons::menu_item(ui, IconKind::Home, txt.act_home_dir, "Ctrl+H", true).clicked() {
            act = Some(TableContextAction::GoHome);
        }
        ui.separator();
        if icons::menu_item(ui, IconKind::Back, txt.act_back, "Alt+Left", history.back).clicked() {
            act = Some(TableContextAction::GoBack);
        }
        if icons::menu_item(ui, IconKind::Forward, txt.act_forward, "Alt+Right", history.forward)
            .clicked()
        {
            act = Some(TableContextAction::GoForward);
        }
        if act.is_some() {
            ui.close();
        }
    });
    if icons::menu_item(ui, IconKind::Refresh, txt.act_refresh, "Ctrl+R", true).clicked() {
        act = Some(TableContextAction::Refresh);
    }
    if is_remote
        && icons::menu_item(ui, IconKind::Bookmark, txt.act_add_bookmark, "Ctrl+B", true).clicked()
    {
        act = Some(TableContextAction::AddBookmark);
    }
    if icons::menu_item(ui, IconKind::Find, txt.filter_hint, "Ctrl+Alt+F", true).clicked() {
        act = Some(TableContextAction::FocusFilter);
    }
    let path_key = if is_remote { "Ctrl+]" } else { "Ctrl+[" };
    if icons::menu_item(ui, IconKind::Clipboard, txt.act_copy_path, path_key, true).clicked() {
        act = Some(TableContextAction::CopyPath(current_dir.to_string()));
    }
    ui.separator();
    icons::submenu_item(ui, IconKind::NewFile, txt.menu_new, |ui| {
        ui.set_min_width(215.0);
        if icons::menu_item(ui, IconKind::NewFolder, txt.act_new_directory, "F7", true).clicked() {
            act = Some(TableContextAction::NewFolder);
            ui.close();
        }
        if icons::menu_item(ui, IconKind::NewFile, txt.act_new_file, "Shift+F4", true).clicked() {
            act = Some(TableContextAction::NewFile);
            ui.close();
        }
        if is_remote
            && icons::menu_item(ui, IconKind::NewSymlink, txt.act_new_symlink, "Alt+F6", true)
                .clicked()
        {
            act = Some(TableContextAction::NewSymlink);
            ui.close();
        }
    });
    if icons::menu_item(ui, IconKind::Clipboard, txt.act_paste_clip, "Ctrl+V", true).clicked() {
        act = Some(TableContextAction::PasteClipboard);
    }
    icons::submenu_item(ui, IconKind::CustomCmd, txt.act_static_commands, |ui| {
        ui.set_min_width(235.0);
        // Those that take no files, so they make sense without a selection.
        let mut any_cmd = false;
        for cmd in custom_cmds.iter().filter(|c| {
            c.remote == is_remote && !rscp_core::custom_command_needs_files(&c.command)
        }) {
            any_cmd = true;
            if icons::menu_item(ui, IconKind::CustomCmd, &cmd.name, &cmd.shortcut, true).clicked() {
                act = Some(TableContextAction::CustomCommand(cmd.id));
                ui.close();
            }
        }
        if any_cmd {
            ui.separator();
        }
        if icons::menu_item(ui, IconKind::Settings, txt.act_customize, "", true).clicked() {
            act = Some(TableContextAction::OpenCustomCommands);
            ui.close();
        }
    });
    ui.separator();
    if !is_remote
        && icons::menu_item(
            ui,
            IconKind::ExternalOpen,
            txt.act_open_in_explorer,
            "Ctrl+Alt+E",
            true,
        )
        .clicked()
    {
        act = Some(TableContextAction::OpenLocal(PathBuf::from(current_dir)));
    }
    let hidden_badge = if show_hidden { "✓  Ctrl+Alt+H" } else { "Ctrl+Alt+H" };
    if icons::menu_item(ui, IconKind::View, txt.pref_show_hidden, hidden_badge, true).clicked() {
        act = Some(TableContextAction::ToggleHidden);
    }
    act
}

#[allow(clippy::too_many_arguments)]
fn render_file_table(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug + Copy,
    is_remote: bool,
    current_dir: &str,
    entries: &[RemoteEntry],
    selected: &mut HashSet<usize>,
    anchor: &mut Option<usize>,
    reveal: &mut Reveal,
    filter: &str,
    prefs: &mut AppPreferences,
    sort_col: &mut SortColumn,
    sort_asc: &mut bool,
    total_height: f32,
    custom_cmds: &[CustomCommand],
    history: PaneHistory,
    txt: &UiText,
    colors: ThemeColors,
) -> TableResult {
    let show_hidden = prefs.show_hidden_files;
    let size_fmt = prefs.size_format;
    let visible =
        sorted_visible_indices(
        entries,
        filter,
        show_hidden,
        *sort_col,
        *sort_asc,
        prefs.natural_sort,
        txt,
    );

    let mut res = TableResult {
        clicked_any: false,
        double_clicked_parent: false,
        double_clicked_entry: None,
        started_drag: false,
        context_action: None,
        prefs_changed: false,
        dir_rows: Vec::new(),
        page_rows: 0,
    };
    let row_to_show = reveal.take_row(entries, &visible);

    let mut active_cols = vec![FileTableCol::Name];
    if prefs.col_show_ext {
        active_cols.push(FileTableCol::Ext);
    }
    if prefs.col_show_size {
        active_cols.push(FileTableCol::Size);
    }
    if prefs.col_show_changed {
        active_cols.push(FileTableCol::Changed);
    }
    active_cols.push(FileTableCol::Type);
    if prefs.col_show_rights {
        active_cols.push(FileTableCol::Rights);
    }
    if prefs.col_show_owner {
        active_cols.push(FileTableCol::Owner);
    }
    if prefs.col_show_group {
        active_cols.push(FileTableCol::Group);
    }

    let col_mask: u8 = (prefs.col_show_ext as u8)
        | ((prefs.col_show_size as u8) << 1)
        | ((prefs.col_show_changed as u8) << 2)
        | ((prefs.col_show_rights as u8) << 3)
        | ((prefs.col_show_owner as u8) << 4)
        | ((prefs.col_show_group as u8) << 5);

    let header_h = 20.0;
    let row_h = 20.0;
    // Frame stroke (2) and the gap under the header row (item spacing) also take height.
    let body_h = (total_height - header_h - ui.spacing().item_spacing.y - 4.0).max(60.0);
    // Otherwise the texts take clicks and drags for text selection away from their row.
    ui.style_mut().interaction.selectable_labels = false;
    let table_origin = ui.cursor().min;
    let table_avail_w = ui.available_width();

    // Too narrow for all columns: scroll sideways like a list view instead of cutting them off.
    let columns_w: f32 = active_cols
        .iter()
        .map(|col| match col {
            FileTableCol::Name => 170.0,
            FileTableCol::Ext => 54.0,
            FileTableCol::Size | FileTableCol::Type => 78.0,
            FileTableCol::Changed => 112.0,
            FileTableCol::Rights => 72.0,
            FileTableCol::Owner | FileTableCol::Group => 62.0,
        })
        .sum::<f32>()
        + ui.spacing().item_spacing.x * active_cols.len() as f32;
    ScrollArea::horizontal()
        .id_salt((id_salt, "hscroll"))
        .auto_shrink([false, true])
        .show(ui, |ui| {
    ui.set_min_width(columns_w.max(table_avail_w));
    let row_gap = ui.spacing().item_spacing.y;
    let mut builder = TableBuilder::new(ui)
        .id_salt((id_salt, col_mask))
        .striped(true)
        .resizable(true)
        .auto_shrink([false, false])
        .min_scrolled_height(body_h)
        .max_scroll_height(body_h)
        // Every key press would start from where the animation of the one before happens to be.
        .animate_scrolling(false)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
    if let Some(row) = row_to_show {
        // Not further than needed.
        builder = builder.scroll_to_row(row, None);
    }

    for &col in &active_cols {
        builder = match col {
            FileTableCol::Name => builder.column(Column::remainder().at_least(130.0).clip(true)),
            FileTableCol::Ext => builder.column(Column::initial(54.0).at_least(40.0).clip(true)),
            FileTableCol::Size => builder.column(Column::initial(78.0).at_least(54.0).clip(true)),
            FileTableCol::Changed => {
                builder.column(Column::initial(112.0).at_least(78.0).clip(true))
            }
            FileTableCol::Type => builder.column(Column::initial(78.0).at_least(52.0).clip(true)),
            FileTableCol::Rights => builder.column(Column::initial(72.0).at_least(56.0).clip(true)),
            FileTableCol::Owner | FileTableCol::Group => builder.column(Column::initial(62.0).at_least(46.0).clip(true)),
        };
    }

    let shown = builder
        .sense(Sense::click_and_drag())
        .header(header_h, |mut header| {
            for &col in &active_cols {
                let (sort_key, title) = match col {
                    FileTableCol::Name => (SortColumn::Name, txt.col_name),
                    FileTableCol::Ext => (SortColumn::Ext, txt.col_ext),
                    FileTableCol::Size => (SortColumn::Size, txt.col_size),
                    FileTableCol::Changed => (SortColumn::Changed, txt.col_changed),
                    FileTableCol::Type => (SortColumn::Type, txt.col_type),
                    FileTableCol::Rights => (SortColumn::Rights, txt.col_rights),
                    FileTableCol::Owner => (SortColumn::Owner, txt.col_owner),
                    FileTableCol::Group => (SortColumn::Group, txt.col_group),
                };
                header.col(|ui| {
                    let indicator = if *sort_col == sort_key {
                        if *sort_asc {
                            " ▲"
                        } else {
                            " ▼"
                        }
                    } else {
                        ""
                    };
                    let lbl = format!("{title}{indicator}");
                    let btn_resp = if col == FileTableCol::Size {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.add_space(6.0);
                            ui.add(
                                egui::Button::new(RichText::new(lbl).strong().small())
                                    .frame(false),
                            )
                        })
                        .inner
                    } else {
                        ui.add(
                            egui::Button::new(RichText::new(lbl).strong().small()).frame(false),
                        )
                    };
                    if btn_resp.clicked() {
                        if *sort_col == sort_key {
                            *sort_asc = !*sort_asc;
                        } else {
                            *sort_col = sort_key;
                            *sort_asc = true;
                        }
                    }
                    btn_resp.context_menu(|ui| {
                        render_column_header_context_menu(ui, prefs, txt, &mut res.prefs_changed);
                    });
                });
            }
        })
        .body(|body| {
            // Row 0 is ALWAYS ".." parent directory
            body.rows(row_h, visible.len() + 1, |mut row| {
                let row_idx = row.index();
                if row_idx == 0 {
                    for &col in &active_cols {
                        match col {
                            FileTableCol::Name => {
                                row.col(|ui| {
                                    icons::draw_icon(ui, IconKind::FolderUp, 14.0);
                                    ui.label(RichText::new("..").strong());
                                });
                            }
                            FileTableCol::Size => {
                                row.col(|ui| {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.add_space(6.0);
                                            ui.label(
                                                RichText::new("<DIR>")
                                                    .small()
                                                    .color(colors.muted_text),
                                            );
                                        },
                                    );
                                });
                            }
                            FileTableCol::Type => {
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(txt.type_parent)
                                            .small()
                                            .color(colors.muted_text),
                                    );
                                });
                            }
                            _ => {
                                row.col(|ui| {
                                    ui.label("");
                                });
                            }
                        }
                    }
                    let resp = row.response();
                    if resp.clicked() || resp.secondary_clicked() {
                        res.clicked_any = true;
                    }
                    if resp.double_clicked() {
                        res.double_clicked_parent = true;
                    }
                    resp.context_menu(|ui| {
                        if let Some(action) = render_empty_space_context_menu(
                            ui,
                            is_remote,
                            current_dir,
                            show_hidden,
                            history,
                            custom_cmds,
                            txt,
                        ) {
                            res.context_action = Some(action);
                            ui.close();
                        }
                    });
                    return;
                }

                let vis_pos = row_idx - 1;
                let orig_idx = visible[vis_pos];
                let entry = &entries[orig_idx];
                let is_sel = selected.contains(&orig_idx);
                row.set_selected(is_sel);

                for &col in &active_cols {
                    match col {
                        FileTableCol::Name => {
                            row.col(|ui| {
                                icons::draw_icon(ui, icons::icon_for_entry(entry), 14.0);
                                let name = shown_name(&entry.name);
                                let display_name = match &entry.symlink_target {
                                    Some(target) => format!("{name} -> {}", shown_name(target)),
                                    None => name.into_owned(),
                                };
                                ui.label(display_name);
                            });
                        }
                        FileTableCol::Ext => {
                            row.col(|ui| {
                                if entry.is_dir() {
                                    ui.label("");
                                } else {
                                    ui.label(
                                        RichText::new(shown_name(entry.extension()))
                                            .small()
                                            .color(colors.muted_text),
                                    );
                                }
                            });
                        }
                        FileTableCol::Size => {
                            row.col(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.add_space(6.0);
                                        if entry.is_dir() {
                                            ui.label(
                                                RichText::new("<DIR>")
                                                    .small()
                                                    .color(colors.muted_text),
                                            );
                                        } else {
                                            ui.label(
                                                RichText::new(format_size_with_mode(
                                                    entry.size, size_fmt,
                                                ))
                                                .small(),
                                            );
                                        }
                                    },
                                );
                            });
                        }
                        FileTableCol::Changed => {
                            row.col(|ui| {
                                if let Some(mt) = entry.modified {
                                    let dt: DateTime<Local> = mt.into();
                                    ui.label(
                                        RichText::new(dt.format("%Y-%m-%d %H:%M").to_string())
                                            .small(),
                                    );
                                } else {
                                    ui.label(RichText::new("-").small().color(colors.muted_text));
                                }
                            });
                        }
                        FileTableCol::Type => {
                            row.col(|ui| {
                                ui.label(
                                    RichText::new(entry_type_label(entry, txt))
                                        .small()
                                        .color(colors.muted_text),
                                );
                            });
                        }
                        FileTableCol::Rights => {
                            row.col(|ui| {
                                if let Some(p) = entry.permissions {
                                    ui.label(RichText::new(p.to_rwx_string()).monospace().small());
                                } else {
                                    ui.label(RichText::new("-").small().color(colors.muted_text));
                                }
                            });
                        }
                        FileTableCol::Owner => {
                            row.col(|ui| {
                                if let Some(owner) = &entry.owner {
                                    ui.label(RichText::new(owner).small());
                                } else {
                                    ui.label(RichText::new("-").small().color(colors.muted_text));
                                }
                            });
                        }
                        FileTableCol::Group => {
                            row.col(|ui| {
                                if let Some(group) = &entry.group {
                                    ui.label(RichText::new(group).small());
                                } else {
                                    ui.label(RichText::new("-").small().color(colors.muted_text));
                                }
                            });
                        }
                    }
                }

                let resp = row.response();
                if entry.is_dir() {
                    res.dir_rows.push((resp.rect, entry.full_path.clone()));
                }
                if resp.clicked() {
                    res.clicked_any = true;
                    let (ctrl, shift) =
                        resp.ctx.input(|i| (i.modifiers.ctrl, i.modifiers.shift));
                    if shift {
                        if let Some(anchor_orig) = *anchor {
                            if let Some(anchor_pos) =
                                visible.iter().position(|&idx| idx == anchor_orig)
                            {
                                let lo = anchor_pos.min(vis_pos);
                                let hi = anchor_pos.max(vis_pos);
                                if !ctrl {
                                    selected.clear();
                                }
                                for &idx in &visible[lo..=hi] {
                                    selected.insert(idx);
                                }
                            }
                        } else {
                            selected.clear();
                            selected.insert(orig_idx);
                            *anchor = Some(orig_idx);
                        }
                    } else if ctrl {
                        if is_sel {
                            selected.remove(&orig_idx);
                        } else {
                            selected.insert(orig_idx);
                        }
                        *anchor = Some(orig_idx);
                    } else {
                        selected.clear();
                        selected.insert(orig_idx);
                        *anchor = Some(orig_idx);
                    }
                }
                if resp.secondary_clicked() {
                    res.clicked_any = true;
                    if !is_sel {
                        selected.clear();
                        selected.insert(orig_idx);
                        *anchor = Some(orig_idx);
                    }
                }
                if resp.double_clicked() {
                    res.double_clicked_entry = Some(orig_idx);
                }
                if resp.drag_started() {
                    if !is_sel {
                        selected.clear();
                        selected.insert(orig_idx);
                        *anchor = Some(orig_idx);
                    }
                    res.started_drag = true;
                }

                let full_path = entry.full_path.clone();
                let can_view_edit = entry.is_file() || entry.kind == EntryKind::Symlink;
                let is_symlink = entry.kind == EntryKind::Symlink;
                resp.context_menu(|ui| {
                    ui.set_min_width(248.0);
                    let act = if is_remote {
                        render_remote_context_menu_items(
                            ui,
                            txt,
                            orig_idx,
                            &full_path,
                            can_view_edit,
                            is_symlink,
                            custom_cmds,
                        )
                    } else {
                        render_local_context_menu_items(
                            ui,
                            txt,
                            orig_idx,
                            &full_path,
                            can_view_edit,
                            custom_cmds,
                        )
                    };
                    if let Some(action) = act {
                        res.context_action = Some(action);
                        ui.close();
                    }
                });
            });
        });
    res.page_rows = ((shown.inner_rect.height() + row_gap) / (row_h + row_gap)) as usize;

        });

    // Empty-space context menu below the last row (never overlaps any populated row)
    let occupied_h = header_h + ((visible.len() + 1) as f32) * row_h + 2.0;
    if occupied_h + 6.0 < total_height {
        let empty_rect = egui::Rect::from_min_max(
            egui::pos2(table_origin.x, table_origin.y + occupied_h),
            egui::pos2(table_origin.x + table_avail_w, table_origin.y + total_height),
        );
        let empty_resp = ui.interact(
            empty_rect,
            ui.make_persistent_id((id_salt, "empty_space_ctx")),
            Sense::click(),
        );
        if empty_resp.clicked() {
            res.clicked_any = true;
            selected.clear();
            *anchor = None;
        }
        if empty_resp.secondary_clicked() {
            res.clicked_any = true;
        }
        empty_resp.context_menu(|ui| {
            if let Some(action) = render_empty_space_context_menu(
                ui,
                is_remote,
                current_dir,
                show_hidden,
                history,
                custom_cmds,
                txt,
            ) {
                res.context_action = Some(action);
                ui.close();
            }
        });
    }

    res
}

fn render_remote_context_menu_items(
    ui: &mut egui::Ui,
    txt: &UiText,
    orig_idx: usize,
    full_path: &str,
    is_file: bool,
    is_symlink: bool,
    custom_cmds: &[CustomCommand],
) -> Option<TableContextAction> {
    let mut act = None;
    if icons::menu_item(ui, IconKind::Download, txt.act_download, "F5", true).clicked() {
        act = Some(TableContextAction::Transfer);
    }
    if icons::menu_item(ui, IconKind::Move, txt.act_move, "F6", true).clicked() {
        act = Some(TableContextAction::Move(orig_idx));
    }
    if icons::menu_item(ui, IconKind::Move, txt.act_move_to, "Shift+F6", true).clicked() {
        act = Some(TableContextAction::MoveRemoteTo(orig_idx));
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::View, txt.act_view, "F3", is_file).clicked() {
        act = Some(TableContextAction::View);
    }
    if icons::menu_item(ui, IconKind::Edit, txt.act_edit, "F4", is_file).clicked() {
        act = Some(TableContextAction::Edit);
    }
    if icons::menu_item(
        ui,
        IconKind::ExternalOpen,
        txt.act_edit_external,
        "",
        is_file,
    )
    .clicked()
    {
        act = Some(TableContextAction::ExternalEdit(full_path.to_string()));
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::Rename, txt.act_rename, "F2", true).clicked() {
        act = Some(TableContextAction::Rename(orig_idx));
    }
    if icons::menu_item(ui, IconKind::Duplicate, txt.act_duplicate, "Shift+F5", true).clicked() {
        act = Some(TableContextAction::Duplicate(orig_idx));
    }
    if is_symlink
        && icons::menu_item(ui, IconKind::NewSymlink, txt.act_edit_link, "Alt+F6", true).clicked()
    {
        act = Some(TableContextAction::EditSymlink(orig_idx));
    }
    icons::submenu_item(ui, IconKind::CustomCmd, txt.act_custom_commands, |ui| {
        ui.set_min_width(235.0);
        let mut any_cmd = false;
        for cmd in custom_cmds.iter().filter(|c| c.remote) {
            any_cmd = true;
            if icons::menu_item(ui, IconKind::CustomCmd, &cmd.name, &cmd.shortcut, true).clicked() {
                act = Some(TableContextAction::CustomCommand(cmd.id));
                ui.close();
            }
        }
        if any_cmd {
            ui.separator();
        }
        if icons::menu_item(ui, IconKind::CustomCmd, txt.act_custom_commands, "", true).clicked() {
            act = Some(TableContextAction::OpenCustomCommands);
            ui.close();
        }
    });
    ui.separator();
    if icons::menu_item(ui, IconKind::NewFolder, txt.act_new_directory, "F7", true).clicked() {
        act = Some(TableContextAction::NewFolder);
    }
    if icons::menu_item(ui, IconKind::NewFile, txt.act_new_file, "Shift+F4", true).clicked() {
        act = Some(TableContextAction::NewFile);
    }
    if icons::menu_item(
        ui,
        IconKind::NewSymlink,
        txt.act_new_symlink,
        "Alt+F6",
        true,
    )
    .clicked()
    {
        act = Some(TableContextAction::NewSymlink);
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::Delete, txt.act_delete, "F8", true).clicked() {
        act = Some(TableContextAction::Delete);
    }
    if icons::menu_item(ui, IconKind::Properties, txt.act_properties, "F9", true).clicked() {
        act = Some(TableContextAction::Properties(orig_idx));
    }
    ui.separator();
    if icons::menu_item(
        ui,
        IconKind::Clipboard,
        txt.act_copy_file_names,
        "Ctrl+Shift+C",
        true,
    )
    .clicked()
    {
        act = Some(TableContextAction::CopyFileNames);
    }
    if icons::menu_item(
        ui,
        IconKind::Clipboard,
        txt.act_copy_full_paths,
        "Ctrl+Alt+C",
        true,
    )
    .clicked()
    {
        act = Some(TableContextAction::CopyFullPaths);
    }
    if icons::menu_item(ui, IconKind::GenerateUrl, txt.act_copy_urls, "", true).clicked() {
        act = Some(TableContextAction::CopySessionUrl);
    }
    if icons::menu_item(
        ui,
        IconKind::ExternalOpen,
        txt.act_copy_explorer_clipboard,
        "",
        true,
    )
    .clicked()
    {
        act = Some(TableContextAction::CopyRemoteClipboard);
    }
    if icons::menu_item(ui, IconKind::Refresh, txt.act_refresh, "Ctrl+R", true).clicked() {
        act = Some(TableContextAction::Refresh);
    }
    act
}

fn render_local_context_menu_items(
    ui: &mut egui::Ui,
    txt: &UiText,
    orig_idx: usize,
    full_path: &str,
    is_file: bool,
    custom_cmds: &[CustomCommand],
) -> Option<TableContextAction> {
    let mut act = None;
    if icons::menu_item(ui, IconKind::Upload, txt.act_upload, "F5", true).clicked() {
        act = Some(TableContextAction::Transfer);
    }
    if icons::menu_item(ui, IconKind::Move, txt.act_move, "F6", true).clicked() {
        act = Some(TableContextAction::Move(orig_idx));
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::ExternalOpen, txt.act_open_default, "", true).clicked() {
        act = Some(TableContextAction::OpenLocalDefault(PathBuf::from(full_path)));
    }
    if icons::menu_item(
        ui,
        IconKind::ExternalOpen,
        txt.act_open_in_explorer,
        "",
        true,
    )
    .clicked()
    {
        act = Some(TableContextAction::OpenLocal(PathBuf::from(full_path)));
    }
    if icons::menu_item(ui, IconKind::View, txt.act_view, "F3", is_file).clicked() {
        act = Some(TableContextAction::View);
    }
    if icons::menu_item(ui, IconKind::Edit, txt.act_edit, "F4", is_file).clicked() {
        act = Some(TableContextAction::Edit);
    }
    icons::submenu_item(ui, IconKind::CustomCmd, txt.act_custom_commands, |ui| {
        ui.set_min_width(235.0);
        let mut any_cmd = false;
        for cmd in custom_cmds.iter().filter(|c| !c.remote) {
            any_cmd = true;
            if icons::menu_item(ui, IconKind::CustomCmd, &cmd.name, &cmd.shortcut, true).clicked() {
                act = Some(TableContextAction::CustomCommand(cmd.id));
                ui.close();
            }
        }
        if any_cmd {
            ui.separator();
        }
        if icons::menu_item(ui, IconKind::CustomCmd, txt.act_custom_commands, "", true).clicked() {
            act = Some(TableContextAction::OpenCustomCommands);
            ui.close();
        }
    });
    ui.separator();
    if icons::menu_item(ui, IconKind::Rename, txt.act_rename, "F2", true).clicked() {
        act = Some(TableContextAction::Rename(orig_idx));
    }
    if icons::menu_item(ui, IconKind::NewFolder, txt.act_new_directory, "F7", true).clicked() {
        act = Some(TableContextAction::NewFolder);
    }
    if icons::menu_item(ui, IconKind::NewFile, txt.act_new_file, "Shift+F4", true).clicked() {
        act = Some(TableContextAction::NewFile);
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::Delete, txt.act_delete, "F8", true).clicked() {
        act = Some(TableContextAction::Delete);
    }
    if icons::menu_item(ui, IconKind::Properties, txt.act_properties, "F9", true).clicked() {
        act = Some(TableContextAction::Properties(orig_idx));
    }
    ui.separator();
    if icons::menu_item(ui, IconKind::Clipboard, txt.act_copy_clip, "Ctrl+C", true).clicked() {
        act = Some(TableContextAction::CopyLocalClipboard);
    }
    if icons::menu_item(ui, IconKind::Clipboard, txt.act_paste_clip, "Ctrl+V", true).clicked() {
        act = Some(TableContextAction::PasteClipboard);
    }
    if icons::menu_item(
        ui,
        IconKind::Clipboard,
        txt.act_copy_file_names,
        "Ctrl+Shift+C",
        true,
    )
    .clicked()
    {
        act = Some(TableContextAction::CopyFileNames);
    }
    if icons::menu_item(
        ui,
        IconKind::Clipboard,
        txt.act_copy_full_paths,
        "Ctrl+Alt+C",
        true,
    )
    .clicked()
    {
        act = Some(TableContextAction::CopyFullPaths);
    }
    if icons::menu_item(ui, IconKind::Refresh, txt.act_refresh, "Ctrl+R", true).clicked() {
        act = Some(TableContextAction::Refresh);
    }
    act
}

fn entry_type_label(entry: &RemoteEntry, txt: &UiText) -> String {
    match entry.kind {
        EntryKind::Directory => txt.type_folder.to_string(),
        EntryKind::Symlink => txt.type_symlink.to_string(),
        EntryKind::File | EntryKind::Other => {
            let ext = entry.extension();
            if ext.is_empty() {
                txt.type_file.to_string()
            } else {
                format!("{} {}", shown_name(ext).to_ascii_uppercase(), txt.type_file)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_pane_status_bar(
    ui: &mut egui::Ui,
    entries: &[RemoteEntry],
    selected: &HashSet<usize>,
    filter: &str,
    show_hidden: bool,
    size_fmt: SizeFormatMode,
    txt: &UiText,
    colors: ThemeColors,
) -> (bool, bool) {
    let total_files = entries.iter().filter(|e| !e.is_dir()).count();
    let total_dirs = entries.iter().filter(|e| e.is_dir()).count();
    let total_bytes: u64 = entries.iter().filter(|e| !e.is_dir()).map(|e| e.size).sum();

    let mut hidden_count = 0usize;
    let mut filtered_count = 0usize;
    let shown = ShownEntries::new(filter, show_hidden);
    for entry in entries {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        if shown.hides(entry) {
            hidden_count += 1;
        } else if !shown.shows(entry) {
            filtered_count += 1;
        }
    }

    let sel_count = selected.len();
    let sel_bytes: u64 = selected
        .iter()
        .filter_map(|&i| entries.get(i))
        .filter(|e| !e.is_dir())
        .map(|e| e.size)
        .sum();

    let summary = if sel_count > 0 {
        format!(
            "{} {} {} {} {} {}, {} {} ({}: {})",
            format_size_with_mode(sel_bytes, size_fmt),
            txt.unit_selected_in,
            sel_count,
            txt.unit_selected_of,
            total_files,
            txt.unit_files,
            total_dirs,
            txt.unit_folders,
            txt.unit_total,
            format_size_with_mode(total_bytes, size_fmt)
        )
    } else {
        format!(
            "{} {}, {} {} ({})",
            total_files,
            txt.unit_files,
            total_dirs,
            txt.unit_folders,
            format_size_with_mode(total_bytes, size_fmt)
        )
    };

    let mut toggle_hidden = false;
    let mut clear_filter = false;

    Frame::new()
        .fill(colors.statusbar_bg)
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(summary).small().color(colors.muted_text));
                if hidden_count > 0 || filtered_count > 0 {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if filtered_count > 0 {
                            let lbl = format!("{filtered_count} {}", txt.status_filtered_badge);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(lbl)
                                            .small()
                                            .strong()
                                            .color(colors.active_header_bg),
                                    )
                                    .frame(false),
                                )
                                .on_hover_text(txt.act_clear_filter)
                                .clicked()
                            {
                                clear_filter = true;
                            }
                        }
                        if hidden_count > 0 {
                            let lbl = format!("{hidden_count} {}", txt.status_hidden_badge);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(lbl)
                                            .small()
                                            .color(Color32::from_rgb(176, 118, 0)),
                                    )
                                    .frame(false),
                                )
                                .on_hover_text(txt.pref_show_hidden)
                                .clicked()
                            {
                                toggle_hidden = true;
                            }
                        }
                    });
                }
            });
        });

    (toggle_hidden, clear_filter)
}

#[allow(clippy::too_many_arguments)]
fn render_local_tree_node(
    ui: &mut egui::Ui,
    label: &str,
    path: &Path,
    depth: usize,
    current_dir: &Path,
    tree: &HashMap<PathBuf, Vec<RemoteEntry>>,
    expanded: &HashSet<PathBuf>,
    clicked_path: &mut Option<PathBuf>,
    toggle_path: &mut Option<PathBuf>,
    load_path: &mut Option<PathBuf>,
) {
    let is_expanded = expanded.contains(path);
    let is_current = current_dir == path;
    let children = tree.get(path);

    ui.horizontal(|ui| {
        ui.add_space((depth as f32) * 14.0);
        ui.spacing_mut().item_spacing.x = 3.0;

        let arrow = if is_expanded { "▼" } else { "▶" };
        if ui
            .add(egui::Button::new(RichText::new(arrow).small()).frame(false))
            .clicked()
        {
            *toggle_path = Some(path.to_path_buf());
        }

        icons::draw_icon(
            ui,
            if is_expanded || is_current {
                IconKind::FolderOpen
            } else {
                IconKind::Folder
            },
            14.0,
        );

        let text = if is_current {
            RichText::new(label).strong()
        } else {
            RichText::new(label)
        };
        if ui.selectable_label(is_current, text).clicked() {
            *clicked_path = Some(path.to_path_buf());
            if !tree.contains_key(path) {
                *load_path = Some(path.to_path_buf());
            }
        }
    });

    if is_expanded {
        if let Some(subdirs) = children {
            for child in subdirs {
                let child_path = PathBuf::from(&child.full_path);
                if child_path == path {
                    continue;
                }
                render_local_tree_node(
                    ui,
                    &shown_name(&child.name),
                    &child_path,
                    depth + 1,
                    current_dir,
                    tree,
                    expanded,
                    clicked_path,
                    toggle_path,
                    load_path,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_tree_node(
    ui: &mut egui::Ui,
    label: &str,
    path: &str,
    depth: usize,
    current_dir: &str,
    tree: &HashMap<String, Vec<RemoteEntry>>,
    expanded: &HashSet<String>,
    clicked_path: &mut Option<String>,
    toggle_path: &mut Option<String>,
    load_path: &mut Option<String>,
) {
    let norm = normalize_remote_path(path);
    let is_expanded = expanded.contains(&norm);
    let is_current = current_dir == norm;
    let children = tree.get(&norm);

    ui.horizontal(|ui| {
        ui.add_space((depth as f32) * 14.0);
        ui.spacing_mut().item_spacing.x = 3.0;

        let arrow = if is_expanded { "▼" } else { "▶" };
        if ui
            .add(egui::Button::new(RichText::new(arrow).small()).frame(false))
            .clicked()
        {
            *toggle_path = Some(norm.clone());
        }

        icons::draw_icon(
            ui,
            if is_expanded || is_current {
                IconKind::FolderOpen
            } else {
                IconKind::Folder
            },
            14.0,
        );

        let text = if is_current {
            RichText::new(label).strong()
        } else {
            RichText::new(label)
        };
        if ui.selectable_label(is_current, text).clicked() {
            *clicked_path = Some(norm.clone());
            if !tree.contains_key(&norm) {
                *load_path = Some(norm.clone());
            }
        }
    });

    if is_expanded {
        if let Some(subdirs) = children {
            for child in subdirs {
                let child_path = normalize_remote_path(&child.full_path);
                if child_path == norm {
                    continue;
                }
                render_tree_node(
                    ui,
                    &shown_name(&child.name),
                    &child_path,
                    depth + 1,
                    current_dir,
                    tree,
                    expanded,
                    clicked_path,
                    toggle_path,
                    load_path,
                );
            }
        }
    }
}

/// A name or path of a server as the user can read it. When it is not UTF-8, it is shown in the code
/// page of Windows, like in the original. Only for showing: it does not lead to the file.
pub(crate) fn shown_name(name: &str) -> Cow<'_, str> {
    show_raw_parts(name, |c| c == '/')
}

/// The same for a message, where only the names in it can be something else than UTF-8.
pub(crate) fn shown_text(text: &str) -> Cow<'_, str> {
    show_raw_parts(text, |c| c == '/' || c.is_whitespace() || matches!(c, '\'' | '"'))
}

fn show_raw_parts(text: &str, is_separator: impl Fn(char) -> bool) -> Cow<'_, str> {
    fn show(part: &str, shown: &mut String) {
        if has_raw_bytes(part) {
            shown.push_str(&rscp_win_shell::decode_ansi(&encode_name(part)));
        } else {
            shown.push_str(part);
        }
    }
    if !has_raw_bytes(text) {
        return Cow::Borrowed(text);
    }
    let mut shown = String::with_capacity(text.len());
    let (mut start, mut is_after_raw) = (0, false);
    for (at, c) in text.char_indices() {
        let end = at + c.len_utf8();
        // A backslash can also be the second byte of a character in the code page.
        if is_separator(c) || (c == '\\' && !is_after_raw) {
            show(&text[start..at], &mut shown);
            shown.push(c);
            start = end;
        }
        is_after_raw = has_raw_bytes(&text[at..end]);
    }
    show(&text[start..], &mut shown);
    Cow::Owned(shown)
}

/// The path that is meant by a text in the path bar, which shows `current` in a readable form.
fn typed_remote_path(typed: &str, current: &str) -> String {
    if !has_raw_bytes(current) {
        return typed.to_string();
    }
    let mut known = current.split('/');
    let mut is_same = true;
    let names = typed.split('/').map(|part| {
        let name = known.next().filter(|name| is_same && shown_name(name) == part);
        is_same = name.is_some();
        name.unwrap_or(part)
    });
    names.collect::<Vec<_>>().join("/")
}

fn primary_selected_index(selected: &HashSet<usize>, anchor: Option<usize>) -> Option<usize> {
    if let Some(a) = anchor {
        if selected.contains(&a) {
            return Some(a);
        }
    }
    selected.iter().copied().min()
}

/// Every letter that is typed into a filter starts from what was selected before the first one.
fn follow_filter(
    field: &egui::Response,
    entries: &[RemoteEntry],
    selected: &mut HashSet<usize>,
    before: &mut Option<HashSet<String>>,
) {
    if field.changed() {
        let paths = || {
            let selected = selected.iter().filter_map(|index| entries.get(*index));
            selected.map(|entry| entry.full_path.clone()).collect()
        };
        let before = before.get_or_insert_with(paths);
        let entries = entries.iter().enumerate();
        *selected = entries
            .filter(|(_, entry)| before.contains(&entry.full_path))
            .map(|(index, _)| index)
            .collect();
    } else if !field.has_focus() {
        *before = None;
    }
}

/// Which entries are shown in a panel.
struct ShownEntries {
    show_hidden: bool,
    /// The filter, when it is more than a part of a name.
    mask: Option<FileMask>,
    part_of_name: String,
}

impl ShownEntries {
    fn new(filter: &str, show_hidden: bool) -> Self {
        let filter = filter.trim();
        Self {
            show_hidden,
            mask: filter
                .contains(['*', '?', ';', '|', '<', '>'])
                .then(|| FileMask::parse(filter)),
            part_of_name: filter.to_ascii_lowercase(),
        }
    }

    /// Whether it is a hidden file, and these are not shown.
    fn hides(&self, entry: &RemoteEntry) -> bool {
        !self.show_hidden && entry.name.starts_with('.')
    }

    fn shows(&self, entry: &RemoteEntry) -> bool {
        if entry.name == "." || entry.name == ".." || self.hides(entry) {
            return false;
        }
        // The filter is typed for what can be read in the panel.
        let name = shown_name(&entry.name);
        match &self.mask {
            Some(mask) => {
                mask.matches_entry(&name, entry.is_dir(), Some(entry.size), entry.modified)
            }
            None => name.to_ascii_lowercase().contains(&self.part_of_name),
        }
    }
}

fn sorted_visible_indices(
    entries: &[RemoteEntry],
    filter: &str,
    show_hidden: bool,
    sort_col: SortColumn,
    sort_asc: bool,
    natural: bool,
    txt: &UiText,
) -> Vec<usize> {
    let shown = ShownEntries::new(filter, show_hidden);
    let mut visible: Vec<usize> =
        (0..entries.len()).filter(|&i| shown.shows(&entries[i])).collect();

    visible.sort_by(|&a, &b| {
        let ea = &entries[a];
        let eb = &entries[b];
        let dir_ord = ea.is_dir().cmp(&eb.is_dir()).reverse();
        let name_ord = if natural {
            natural_cmp(&ea.name, &eb.name)
        } else {
            ea.name.to_lowercase().cmp(&eb.name.to_lowercase())
        };
        let field_ord = match sort_col {
            SortColumn::Name => name_ord,
            SortColumn::Ext => ea
                .extension()
                .to_lowercase()
                .cmp(&eb.extension().to_lowercase()),
            SortColumn::Group => ea
                .group
                .as_deref()
                .unwrap_or("")
                .cmp(eb.group.as_deref().unwrap_or("")),
            SortColumn::Size => ea.size.cmp(&eb.size),
            SortColumn::Changed => ea.modified.cmp(&eb.modified),
            SortColumn::Type => entry_type_label(ea, txt).cmp(&entry_type_label(eb, txt)),
            SortColumn::Rights => {
                let ra = ea.permissions.map(|p| p.mode()).unwrap_or(0);
                let rb = eb.permissions.map(|p| p.mode()).unwrap_or(0);
                ra.cmp(&rb)
            }
            SortColumn::Owner => ea
                .owner
                .as_deref()
                .unwrap_or("")
                .cmp(eb.owner.as_deref().unwrap_or("")),
        };
        let ordered = if sort_asc {
            field_ord
        } else {
            field_ord.reverse()
        };
        dir_ord.then(ordered).then(name_ord)
    });

    visible
}

pub(crate) fn next_active_tab_after_close(
    active_tab: usize,
    closed_idx: usize,
    new_len: usize,
) -> usize {
    if new_len == 0 {
        return 0;
    }
    let shifted = if closed_idx < active_tab {
        active_tab - 1
    } else {
        active_tab
    };
    shifted.min(new_len - 1)
}

pub(crate) fn resolve_transfer_destination_remote(
    raw_target: &str,
    current_remote_dir: &str,
    item_name: &str,
    single_file: bool,
) -> String {
    let trimmed = raw_target.trim();
    let (rest, is_wildcard) = if let Some(prefix) = trimmed.strip_suffix("*.*") {
        (prefix.trim(), true)
    } else if let Some(prefix) = trimmed.strip_suffix('*') {
        (prefix.trim(), true)
    } else {
        (trimmed, false)
    };
    let ends_with_sep = rest.ends_with('/') || rest.ends_with('\\');
    let cur_norm = normalize_remote_path(current_remote_dir);
    if rest.is_empty() {
        return join_remote_path(&cur_norm, item_name);
    }
    let rest_unix = rest.replace('\\', "/");
    let cleaned = if rest_unix.starts_with('/') {
        normalize_remote_path(&rest_unix)
    } else {
        join_remote_path(&cur_norm, &rest_unix)
    };
    if single_file && !is_wildcard && !ends_with_sep && cleaned != cur_norm {
        cleaned
    } else {
        join_remote_path(&cleaned, item_name)
    }
}

pub(crate) fn resolve_transfer_destination_local(
    raw_target: &str,
    current_local_dir: &Path,
    item_name: &str,
    single_file: bool,
) -> PathBuf {
    let trimmed = raw_target.trim();
    let (rest, is_wildcard) = if let Some(prefix) = trimmed.strip_suffix("*.*") {
        (prefix.trim(), true)
    } else if let Some(prefix) = trimmed.strip_suffix('*') {
        (prefix.trim(), true)
    } else {
        (trimmed, false)
    };
    let ends_with_sep = rest.ends_with('/') || rest.ends_with('\\');
    if rest.is_empty() {
        return current_local_dir.join(sanitize_windows_filename(item_name));
    }
    let candidate = Path::new(rest);
    let cleaned_path = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        current_local_dir.join(candidate)
    };
    if single_file
        && !is_wildcard
        && !ends_with_sep
        && cleaned_path != current_local_dir
        && !cleaned_path.is_dir()
    {
        cleaned_path
    } else {
        cleaned_path.join(sanitize_windows_filename(item_name))
    }
}

#[cfg(test)]
mod tests {
    use super::commands::tests::{sent, Headless};
    use super::*;
    use rscp_core::{decode_name, HostKeyDecision, HostKeyInfo, ProxyConfig};
    use tokio::sync::oneshot;

    /// A name in GBK: the first two characters of it are not UTF-8.
    const GBK_NAME: &[u8] = b"\xCE\xE4\xC1\xD6.txt";

    fn file(dir: &str, name: &[u8]) -> RemoteEntry {
        let name = decode_name(name);
        RemoteEntry {
            full_path: join_remote_path(dir, &name),
            name,
            kind: EntryKind::File,
            size: 1,
            modified: None,
            permissions: None,
            owner: None,
            group: None,
            symlink_target: None,
            time_precision: Default::default(),
        }
    }

    /// Host and tab of the session that is opened next.
    fn connected_host(cmd: UiCommand) -> Option<String> {
        match cmd {
            UiCommand::Connect { config, .. } => Some(config.host),
            _ => None,
        }
    }

    #[test]
    fn names_that_are_not_utf8_are_shown_in_the_code_page() {
        let readable = rscp_win_shell::decode_ansi(GBK_NAME);
        let name = decode_name(GBK_NAME);
        assert_eq!(shown_name(&name), readable);
        assert!(!has_raw_bytes(&readable));
        let usual = "/Tài liệu/báo cáo.txt";
        assert!(matches!(shown_name(usual), Cow::Borrowed(text) if text == usual));

        // The other parts are UTF-8, and stay so.
        assert_eq!(shown_name(&format!("/Tài liệu/{name}")), format!("/Tài liệu/{readable}"));
        assert_eq!(shown_text(&format!("Lỗi: '/a/{name}'")), format!("Lỗi: '/a/{readable}'"));
        let local = format!("C:\\Tải về\\{name}");
        assert_eq!(shown_name(&local), format!("C:\\Tải về\\{readable}"));
        // The backslash belongs to the character before it.
        let tricky = decode_name(b"\x81\\x");
        assert_eq!(shown_name(&tricky), rscp_win_shell::decode_ansi(b"\x81\\x"));
    }

    #[test]
    fn path_bar_leads_back_to_the_name_of_the_server() {
        let dir = format!("/Tài liệu/{}", decode_name(b"\xCE\xE4"));
        let shown = shown_name(&dir).into_owned();
        assert_ne!(shown, dir);
        assert_eq!(typed_remote_path(&shown, &dir), dir);
        assert_eq!(typed_remote_path(&format!("{shown}/sub"), &dir), format!("{dir}/sub"));
        assert_eq!(typed_remote_path("/Tài liệu", &dir), "/Tài liệu");
        assert_eq!(typed_remote_path("/other/x", &dir), "/other/x");
        // Only at the same place.
        let name = shown.rsplit('/').next().unwrap();
        assert_eq!(typed_remote_path(&format!("/x/{name}"), &dir), format!("/x/{name}"));
        assert_eq!(typed_remote_path("/a/b", "/a"), "/a/b");
    }

    #[test]
    fn names_that_are_not_utf8_can_be_read_and_used() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let tab_id = ui.app.tabs[0].id;
        let dir = format!("/{}", decode_name(b"\xCE\xE4"));
        let entry = file(&dir, GBK_NAME);
        let readable = rscp_win_shell::decode_ansi(GBK_NAME);
        let _ = events.send(AppEvent::RemoteListing {
            tab_id,
            path: dir.clone(),
            entries: vec![entry.clone()],
        });
        let _ = events.send(AppEvent::Log {
            level: LogLevel::Error,
            message: format!("Cannot delete '{}'", entry.full_path),
        });
        ui.settle();
        assert!(ui.shows(&readable) && ui.shows(&shown_name(&dir)));
        let shown_path = shown_name(&entry.full_path);
        assert_eq!(ui.app.error_messages, [format!("Cannot delete '{shown_path}'")]);
        ui.app.bottom_tab_queue = false;
        ui.app.error_messages.clear();
        ui.settle();
        assert!(ui.shows_part(&format!("Cannot delete '{shown_path}'")), "session log");

        // What goes to the server is still the name that it has there.
        ui.app.tabs[0].remote_filter = readable.chars().take(1).collect();
        ui.app.active_pane = ActivePane::Remote;
        ui.press(egui::Modifiers::CTRL, Key::A);
        ui.app.prefs.confirm_copy = false;
        ui.press(egui::Modifiers::NONE, Key::F5);
        let source = sent(&mut commands, |cmd| match cmd {
            UiCommand::Download { remote, .. } => Some(remote),
            _ => None,
        });
        assert_eq!(source, Some(entry.full_path));
        ui.app.focus_remote_path = true;
        ui.settle();
        ui.press(egui::Modifiers::NONE, Key::Enter);
        let listed = sent(&mut commands, |cmd| match cmd {
            UiCommand::ListRemote { path, .. } => Some(path),
            _ => None,
        });
        assert_eq!(listed, Some(dir));
    }

    #[test]
    fn transfers_wait_as_long_as_the_preferences_say() {
        let mut prefs = AppPreferences::default();
        assert_eq!(transfer_wait(&prefs), Duration::from_secs(120));
        prefs.transfer_reconnect_secs = 0;
        assert_eq!(transfer_wait(&prefs), Duration::MAX, "no limit");
    }

    #[test]
    fn program_starts_with_the_settings_for_new_sites() {
        let dir = tempfile::tempdir().unwrap();
        let mut sites = SiteStore::load(dir.path().join("sites.json")).unwrap();
        sites.set_default_site_template(Some(SessionConfig {
            username: "deploy".into(),
            port: 2222,
            ..Default::default()
        }));
        let mut prefs = AppPreferences::default();
        for show in [true, false] {
            prefs.show_login_on_startup = show;
            let form = first_login_form(&prefs, &sites);
            assert_eq!((form.username.as_str(), form.port.as_str()), ("deploy", "2222"));
            assert_eq!(form.open, show);
        }
    }

    #[test]
    fn damaged_files_are_told_at_the_start_and_stay() {
        crate::isolate_tests();
        let dir = tempfile::tempdir().unwrap();
        let sites = dir.path().join("audit_sites.json");
        let commands = dir.path().join("audit_custom_commands.json");
        for path in [&sites, &commands] {
            std::fs::write(path, "{ damaged").unwrap();
        }
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let app = RustScpApp::new(&cc, Some(dir.path().to_path_buf()), None);
        // Not to a file elsewhere, which nobody would find.
        assert_eq!(app.site_store.path(), sites);
        assert_eq!(app.custom_cmd_store.path(), commands);
        assert_eq!(app.error_messages.len(), 2);
        for (message, path) in app.error_messages.iter().zip([&sites, &commands]) {
            assert!(message.contains(&path.display().to_string()), "{message}");
            assert_eq!(std::fs::read_to_string(path).unwrap(), "{ damaged");
        }
    }

    #[test]
    fn requested_site_is_opened_or_its_absence_is_told() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        for (folder, host) in [("Prod", "one"), ("Staging", "two")] {
            let config = SessionConfig {
                name: "Web".into(),
                host: host.into(),
                username: "me".into(),
                ..Default::default()
            };
            let site = SiteEntry::from_config(&config, folder, &ui.app.vault).unwrap();
            ui.app.site_store.upsert(site).unwrap();
        }
        ui.app.open_requested_site("Staging/Web");
        assert_eq!(sent(&mut commands, connected_host).as_deref(), Some("two"));
        let is_warned = |ui: &Headless| {
            let mut logs = ui.app.logs.iter();
            logs.any(|log| log.level == LogLevel::Warn && log.message.contains("Prod/Web, Staging/Web"))
        };
        assert!(!is_warned(&ui) && !ui.app.login_form.open);
        ui.app.open_requested_site("web");
        assert!(sent(&mut commands, connected_host).is_some() && is_warned(&ui));

        // Never another site of the same name.
        ui.app.open_requested_site("Old/Web");
        assert_eq!(sent(&mut commands, connected_host), None);
        assert!(ui.app.login_form.open && ui.app.login_form.status_is_error);
        let status = ui.app.login_form.status_msg.as_deref();
        assert_eq!(status, Some(format!("{} Old/Web", txt.err_site_not_found).as_str()));
    }

    #[test]
    fn workspace_does_not_go_around_the_proxy_of_a_session() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let session = |host: &str, proxy| SessionConfig {
            host: host.into(),
            username: "me".into(),
            proxy,
            ..Default::default()
        };
        let proxy = ProxyConfig::Socks5 {
            host: "proxy".into(),
            port: 1080,
            username: None,
            password: None,
        };
        ui.app.tabs.truncate(1);
        ui.app.active_tab = 0;
        let inner = [session("inner", proxy.clone()), session("other", proxy)];
        for config in inner.into_iter().chain([session("outer", ProxyConfig::None)]) {
            let mut tab = SessionTab::new(config.host.clone(), String::new());
            tab.last_config = Some(config);
            ui.app.tabs.push(tab);
        }
        ui.app.open_save_workspace_prompt();
        ui.app.input_dialog.value = "Work".into();
        ui.click_button(txt.btn_ok, txt.btn_cancel);
        let workspace = ui.app.site_store.workspaces().last().expect("workspace").clone();
        let needs: Vec<_> = workspace.tabs.iter().map(|tab| tab.needs_route).collect();
        // The first one goes through the tunnel of a saved site.
        assert_eq!(needs, [true, true, true, false]);

        let _ = sent(&mut commands, |_| None::<()>);
        ui.app.handle_login_action(LoginAction::OpenWorkspace(workspace), txt);
        let hosts: Vec<_> =
            std::iter::from_fn(|| sent(&mut commands, connected_host)).collect();
        assert_eq!(hosts, ["prod-eu-01.example.com", "outer"], "the site is still there");
        assert!(ui.app.login_form.open && ui.app.login_form.host == "inner");
        assert_eq!(ui.app.login_form.status_msg.as_deref(), Some(txt.ws_needs_route));
        assert_eq!(ui.app.error_messages, [format!("inner, other: {}", txt.ws_needs_route)]);
    }

    #[test]
    fn resolve_transfer_destination_remote_handles_custom_filename_wildcard_and_multi_file() {
        // Default wildcard preserves original filename in target dir
        assert_eq!(
            resolve_transfer_destination_remote("/var/www/*.*", "/var/www", "app.rs", true),
            "/var/www/app.rs"
        );
        // Root wildcard resolves to root directory
        assert_eq!(
            resolve_transfer_destination_remote("/*.*", "/var/www", "app.rs", true),
            "/app.rs"
        );
        // Single file with custom target filename renames on transfer
        assert_eq!(
            resolve_transfer_destination_remote(
                "/var/www/app_renamed.rs",
                "/var/www",
                "app.rs",
                true
            ),
            "/var/www/app_renamed.rs"
        );
        // Trailing slash explicitly denotes directory even for single file
        assert_eq!(
            resolve_transfer_destination_remote("/srv/deploy/", "/var/www", "app.rs", true),
            "/srv/deploy/app.rs"
        );
        // Target matching current remote directory appends item name
        assert_eq!(
            resolve_transfer_destination_remote("/var/www", "/var/www", "app.rs", true),
            "/var/www/app.rs"
        );
        // Multi-file transfer always treats target as directory
        assert_eq!(
            resolve_transfer_destination_remote("/srv/deploy", "/var/www", "app.rs", false),
            "/srv/deploy/app.rs"
        );
    }

    #[test]
    fn resolve_transfer_destination_local_handles_custom_filename_wildcard_and_multi_file() {
        let base = std::env::temp_dir().join("rustscp_dest_test_nonexistent_dir");
        let wildcard_target = base.join("*.*").to_string_lossy().into_owned();
        assert_eq!(
            resolve_transfer_destination_local(&wildcard_target, &base, "notes.txt", true),
            base.join("notes.txt")
        );

        let custom_file = base.join("renamed.txt");
        assert_eq!(
            resolve_transfer_destination_local(
                &custom_file.to_string_lossy(),
                &base,
                "notes.txt",
                true
            ),
            custom_file
        );

        // Multi-file always joins into directory
        let multi_dir = base.join("batch");
        assert_eq!(
            resolve_transfer_destination_local(
                &multi_dir.to_string_lossy(),
                &base,
                "notes.txt",
                false
            ),
            multi_dir.join("notes.txt")
        );

        // Existing local directory always receives file inside it
        let existing_dir = std::env::temp_dir();
        assert_eq!(
            resolve_transfer_destination_local(
                &existing_dir.to_string_lossy(),
                &base,
                "notes.txt",
                true
            ),
            existing_dir.join("notes.txt")
        );
    }

    #[test]
    fn close_tab_active_index_shift() {
        // Closing an earlier tab shifts active_tab left so focus stays on the same tab
        assert_eq!(next_active_tab_after_close(2, 0, 3), 1);
        assert_eq!(next_active_tab_after_close(2, 1, 3), 1);
        // Closing a later tab leaves active_tab unchanged
        assert_eq!(next_active_tab_after_close(1, 2, 3), 1);
        // Closing the active last tab clamps to the new last index
        assert_eq!(next_active_tab_after_close(2, 2, 2), 1);
        // Closing active middle tab keeps index pointing to next tab
        assert_eq!(next_active_tab_after_close(1, 1, 2), 1);
    }

    #[test]
    fn hostkey_prompt_queue_preserves_concurrent_prompts_in_fifo_order() {
        let mut queue: VecDeque<HostKeyPrompt> = VecDeque::new();
        let (tx1, mut rx1) = oneshot::channel();
        let (tx2, mut rx2) = oneshot::channel();

        let mk_info = |host: &str| HostKeyInfo {
            host: host.to_string(),
            port: 22,
            algorithm: "ssh-ed25519".to_string(),
            sha256_fingerprint: format!("SHA256:{host}"),
            key_base64: "AAAA".to_string(),
        };

        queue.push_back(HostKeyPrompt {
            info: mk_info("host-a.example.com"),
            previous_fingerprint: None,
            responder: tx1,
        });
        queue.push_back(HostKeyPrompt {
            info: mk_info("host-b.example.com"),
            previous_fingerprint: None,
            responder: tx2,
        });

        assert_eq!(queue.len(), 2);

        let first = queue.pop_front().expect("first prompt");
        assert_eq!(first.info.host, "host-a.example.com");
        first
            .responder
            .send(HostKeyDecision::AcceptAndSave)
            .expect("send decision 1");

        let second = queue.pop_front().expect("second prompt");
        assert_eq!(second.info.host, "host-b.example.com");
        second
            .responder
            .send(HostKeyDecision::Reject)
            .expect("send decision 2");

        assert!(queue.is_empty());
        assert_eq!(rx1.try_recv().unwrap(), HostKeyDecision::AcceptAndSave);
        assert_eq!(rx2.try_recv().unwrap(), HostKeyDecision::Reject);
    }
}
