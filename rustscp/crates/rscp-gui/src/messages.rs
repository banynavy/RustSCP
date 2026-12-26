use crate::i18n::Lang;
use crate::theme::UiTheme;
use chrono::{DateTime, Local};
use rscp_core::{
    AuthPromptRequest, ChecksumAlg, CommandOutput, FindOptions, HostKeyDecision, HostKeyInfo, OverwriteChoice,
    OverwriteQuery, QueueItemSnapshot, RemoteEntry, SessionConfig, SizeFormatMode,
    SyncChecklistItem, SyncOptions, TransferDirection, TransferOptions, TransferProgress,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::SystemTime;
use tokio::sync::oneshot;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DoubleClickAction {
    #[default]
    Open,
    Edit,
    Copy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum QueueOnceEmptyAction {
    #[default]
    StayIdle,
    Disconnect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum EditorEncoding {
    #[default]
    Utf8,
    Utf8Bom,
    Windows1252,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalEditorRule {
    pub mask: String,
    pub command: String,
    pub enabled: bool,
}

#[allow(dead_code)]
pub struct OverwritePromptRequest {
    pub tab_id: Uuid,
    pub query: OverwriteQuery,
    pub responder: oneshot::Sender<OverwriteChoice>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ViewMode {
    #[default]
    Commander,
    Explorer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivePane {
    #[default]
    Local,
    Remote,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortColumn {
    #[default]
    Name,
    Size,
    Changed,
    Type,
    Rights,
    Owner,
    Group,
    Ext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum LogLevel {
    Info,
    Success,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub time: DateTime<Local>,
    pub level: LogLevel,
    pub message: String,
}

fn default_true() -> bool {
    true
}

fn default_max_concurrent() -> usize {
    3
}

fn default_reconnect_retries() -> usize {
    2
}

fn default_editor_font_size() -> f32 {
    13.0
}

fn default_size_format() -> SizeFormatMode {
    SizeFormatMode::Short
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppPreferences {
    pub view_mode: ViewMode,
    pub theme: UiTheme,
    pub lang: Lang,
    pub confirm_copy: bool,
    pub confirm_delete: bool,
    pub show_hidden_files: bool,
    pub show_queue_panel: bool,
    #[serde(default = "default_true")]
    pub use_recycle_bin: bool,
    #[serde(default = "default_true")]
    pub compare_by_time: bool,
    #[serde(default = "default_true")]
    pub compare_by_size: bool,
    #[serde(default = "default_true")]
    pub confirm_overwrite: bool,
    #[serde(default = "default_true")]
    pub confirm_drag_drop: bool,
    #[serde(default = "default_true")]
    pub confirm_close_open_sessions: bool,
    #[serde(default = "default_true")]
    pub show_login_on_startup: bool,
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_transfers: usize,
    #[serde(default = "default_true")]
    pub transfer_in_background_default: bool,
    #[serde(default = "default_size_format")]
    pub size_format: SizeFormatMode,
    #[serde(default)]
    pub double_click_action: DoubleClickAction,
    #[serde(default)]
    pub auto_refresh_secs: u64,
    #[serde(default)]
    pub swap_panels: bool,
    #[serde(default)]
    pub show_local_tree: bool,
    #[serde(default)]
    pub show_remote_tree_commander: bool,
    #[serde(default = "default_reconnect_retries")]
    pub reconnect_max_retries: usize,
    #[serde(default)]
    pub external_editors: Vec<ExternalEditorRule>,
    #[serde(default)]
    pub editor_word_wrap: bool,
    #[serde(default = "default_true")]
    pub editor_line_numbers: bool,
    #[serde(default = "default_editor_font_size")]
    pub editor_font_size: f32,
    #[serde(default)]
    pub editor_default_encoding: EditorEncoding,
    #[serde(default)]
    pub custom_terminal_path: String,
    #[serde(default)]
    pub enable_file_log: bool,
    #[serde(default)]
    pub log_file_path: String,
    #[serde(default = "default_true")]
    pub log_file_append: bool,
    #[serde(default)]
    pub enable_xml_log: bool,
    #[serde(default)]
    pub xml_log_path: String,
    #[serde(default)]
    pub queue_once_empty: QueueOnceEmptyAction,
    #[serde(default = "default_true")]
    pub col_show_size: bool,
    #[serde(default = "default_true")]
    pub col_show_changed: bool,
    #[serde(default = "default_true")]
    pub col_show_rights: bool,
    #[serde(default = "default_true")]
    pub col_show_owner: bool,
    #[serde(default)]
    pub col_show_ext: bool,
    #[serde(default)]
    pub col_show_group: bool,
    /// `file2` sorts before `file10`.
    #[serde(default = "default_true")]
    pub natural_sort: bool,
    #[serde(default)]
    pub show_command_line: bool,
    /// Transfer settings of the last session as JSON; `None` until the user changes them.
    /// Kept untyped so that an outdated value cannot make the whole preferences file unreadable.
    #[serde(default)]
    pub transfer_options: Option<serde_json::Value>,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            view_mode: ViewMode::Commander,
            theme: UiTheme::WinScpLight,
            lang: Lang::En,
            confirm_copy: true,
            confirm_delete: true,
            show_hidden_files: true,
            show_queue_panel: true,
            use_recycle_bin: true,
            compare_by_time: true,
            compare_by_size: true,
            confirm_overwrite: true,
            confirm_drag_drop: true,
            confirm_close_open_sessions: true,
            show_login_on_startup: true,
            max_concurrent_transfers: 3,
            transfer_in_background_default: true,
            size_format: SizeFormatMode::Short,
            double_click_action: DoubleClickAction::Open,
            auto_refresh_secs: 0,
            swap_panels: false,
            show_local_tree: false,
            show_remote_tree_commander: false,
            reconnect_max_retries: 2,
            external_editors: Vec::new(),
            editor_word_wrap: false,
            editor_line_numbers: true,
            editor_font_size: 13.0,
            editor_default_encoding: EditorEncoding::Utf8,
            custom_terminal_path: String::new(),
            enable_file_log: false,
            log_file_path: String::new(),
            log_file_append: true,
            enable_xml_log: false,
            xml_log_path: String::new(),
            queue_once_empty: QueueOnceEmptyAction::StayIdle,
            col_show_size: true,
            col_show_changed: true,
            col_show_rights: true,
            col_show_owner: true,
            col_show_ext: false,
            col_show_group: false,
            natural_sort: true,
            show_command_line: false,
            transfer_options: None,
        }
    }
}

pub struct HostKeyPrompt {
    pub info: HostKeyInfo,
    /// Fingerprint trusted earlier for the same host; `Some` means the key has CHANGED.
    pub previous_fingerprint: Option<String>,
    pub responder: oneshot::Sender<HostKeyDecision>,
}

pub struct AuthPrompt {
    pub request: AuthPromptRequest,
    pub answers: Vec<String>,
    pub just_opened: bool,
    pub responder: oneshot::Sender<Option<Vec<String>>>,
}

#[allow(dead_code)]
pub enum UiCommand {
    Connect {
        tab_id: Uuid,
        config: SessionConfig,
    },
    Disconnect {
        tab_id: Uuid,
    },
    ListLocal {
        tab_id: Uuid,
        path: PathBuf,
    },
    ListRemote {
        tab_id: Uuid,
        path: String,
    },
    ListRemoteTree {
        tab_id: Uuid,
        path: String,
    },
    Upload {
        tab_id: Uuid,
        local: PathBuf,
        remote: String,
        is_dir: bool,
        options: TransferOptions,
    },
    Download {
        tab_id: Uuid,
        remote: String,
        local: PathBuf,
        is_dir: bool,
        options: TransferOptions,
    },
    MoveLocalToRemote {
        tab_id: Uuid,
        local: PathBuf,
        remote: String,
        is_dir: bool,
        options: TransferOptions,
    },
    MoveRemoteToLocal {
        tab_id: Uuid,
        remote: String,
        local: PathBuf,
        is_dir: bool,
        options: TransferOptions,
    },
    MkdirLocal {
        tab_id: Uuid,
        path: PathBuf,
    },
    MkdirRemote {
        tab_id: Uuid,
        path: String,
    },
    RenameLocal {
        tab_id: Uuid,
        from: PathBuf,
        to: PathBuf,
    },
    RenameRemote {
        tab_id: Uuid,
        from: String,
        to: String,
    },
    DuplicateRemote {
        tab_id: Uuid,
        from: String,
        to: String,
    },
    CreateSymlink {
        tab_id: Uuid,
        target: String,
        link_path: String,
        /// Existing link that the new one replaces.
        replaces: Option<String>,
    },
    DeleteLocal {
        tab_id: Uuid,
        path: PathBuf,
        is_dir: bool,
        use_trash: bool,
    },
    DeleteRemote {
        tab_id: Uuid,
        path: String,
        is_dir: bool,
    },
    ChmodRemote {
        tab_id: Uuid,
        path: String,
        mode: u32,
    },
    ComputeChecksum {
        tab_id: Uuid,
        path: String,
        alg: ChecksumAlg,
    },
    ExecCommand {
        tab_id: Uuid,
        command: String,
    },
    CancelConsoleCommand {
        tab_id: Uuid,
    },
    OpenSshTerminal {
        config: Box<SessionConfig>,
        remote_dir: String,
        /// Terminal program chosen in Preferences; `None` uses the system terminal.
        program: Option<PathBuf>,
    },
    ReadRemoteText {
        tab_id: Uuid,
        remote_path: String,
    },
    WriteRemoteText {
        tab_id: Uuid,
        remote_path: String,
        content: String,
    },
    OpenRemoteSymlink {
        tab_id: Uuid,
        path: String,
    },
    ReadLocalText {
        tab_id: Uuid,
        local_path: PathBuf,
    },
    WriteLocalText {
        tab_id: Uuid,
        local_path: PathBuf,
        content: String,
    },
    OpenExternalEditor {
        tab_id: Uuid,
        remote_path: String,
    },
    FindFiles {
        tab_id: Uuid,
        root: String,
        options: FindOptions,
    },
    CopyRemoteToClipboard {
        tab_id: Uuid,
        remote_paths: Vec<String>,
    },
    OpenLocalInExplorer {
        path: PathBuf,
    },
    SyncPreview {
        tab_id: Uuid,
        local_root: PathBuf,
        remote_root: String,
        options: SyncOptions,
    },
    SyncExecute {
        tab_id: Uuid,
        local_root: PathBuf,
        remote_root: String,
        items: Vec<SyncChecklistItem>,
        options: SyncOptions,
    },
    ToggleKeepUpToDate {
        tab_id: Uuid,
        enable: bool,
        local_root: PathBuf,
        remote_root: String,
        options: SyncOptions,
    },
    QueuePauseToggle {
        tab_id: Uuid,
        paused: bool,
    },
    QueueCancelItem {
        tab_id: Uuid,
        item_id: Uuid,
    },
    QueueMoveUp {
        tab_id: Uuid,
        item_id: Uuid,
    },
    QueueMoveDown {
        tab_id: Uuid,
        item_id: Uuid,
    },
    QueueClearFinished {
        tab_id: Uuid,
    },
    CancelFind {
        tab_id: Uuid,
    },
    ChmodRecursive {
        tab_id: Uuid,
        paths: Vec<String>,
        mode: u32,
        recursive: bool,
        add_x_to_dirs: bool,
    },
    CalculateRemoteSize {
        tab_id: Uuid,
        paths: Vec<String>,
    },
    QueueRetryItem {
        tab_id: Uuid,
        item_id: Uuid,
    },
    GetServerInfo {
        tab_id: Uuid,
    },
    CleanupStorage {
        clear_known_hosts: bool,
        clear_temp_files: bool,
    },
    ChownRecursive {
        tab_id: Uuid,
        paths: Vec<String>,
        owner: Option<String>,
        group: Option<String>,
        recursive: bool,
    },
    SetModifiedTime {
        tab_id: Uuid,
        path: String,
        is_remote: bool,
        mtime: SystemTime,
    },
    ComputeMultiChecksum {
        tab_id: Uuid,
        paths: Vec<String>,
        is_remote: bool,
        alg: ChecksumAlg,
    },
    ListLocalTree {
        tab_id: Uuid,
        path: PathBuf,
    },
    OpenLocalWithDefaultApp {
        path: PathBuf,
    },
    OpenExternalEditorCustom {
        tab_id: Uuid,
        remote_path: String,
        editor_cmd: Option<String>,
    },
    ReadFileForEditor {
        tab_id: Uuid,
        path: String,
        is_local: bool,
        preferred_encoding: EditorEncoding,
    },
    WriteFileFromEditor {
        tab_id: Uuid,
        path: String,
        is_local: bool,
        content: String,
        encoding: EditorEncoding,
    },
    QueueSetMaxConcurrent {
        tab_id: Uuid,
        max_concurrent: usize,
    },
    QueueItemPauseToggle {
        tab_id: Uuid,
        item_id: Uuid,
        paused: bool,
    },
    QueueItemSetSpeed {
        tab_id: Uuid,
        item_id: Uuid,
        speed_limit_bps: Option<u64>,
    },
    QueueItemMoveTop {
        tab_id: Uuid,
        item_id: Uuid,
    },
    QueueItemMoveBottom {
        tab_id: Uuid,
        item_id: Uuid,
    },
    QueueItemExecuteNow {
        tab_id: Uuid,
        item_id: Uuid,
    },
    QueueCancelAll {
        tab_id: Uuid,
    },
    ConfigureLogging {
        enable_file_log: bool,
        log_file_path: String,
        append: bool,
        enable_xml_log: bool,
        xml_log_path: String,
    },
    ForegroundTransfer {
        tab_id: Uuid,
        item_id: Uuid,
        direction: TransferDirection,
        source: String,
        destination: String,
        is_dir: bool,
        delete_source: bool,
        options: TransferOptions,
    },
    ForegroundTransferCancel {
        item_id: Uuid,
    },
    ForegroundTransferSetSpeed {
        item_id: Uuid,
        speed_limit_bps: Option<u64>,
    },
    CopyLocalFilesToClipboard {
        paths: Vec<PathBuf>,
    },
    /// Prepares remote files for a drag that may leave the window.
    PrepareDragOut {
        tab_id: Uuid,
        sources: Vec<RemoteEntry>,
        options: TransferOptions,
    },
    /// Copy or move local items into a local directory (paste or drop on the local panel).
    PasteIntoLocal {
        tab_id: Uuid,
        sources: Vec<PathBuf>,
        dest_dir: PathBuf,
        move_items: bool,
    },
    RunLocalCommand {
        tab_id: Uuid,
        command: String,
        cwd: PathBuf,
        show_results: bool,
    },
    SetLocalReadonly {
        tab_id: Uuid,
        paths: Vec<PathBuf>,
        readonly: bool,
    },
}

#[allow(dead_code)]
pub enum AppEvent {
    Connected {
        tab_id: Uuid,
        title: String,
        protocol_label: String,
        remote_pwd: String,
        host_display: String,
        username: String,
        security_info: Option<String>,
    },
    ConnectFailed {
        tab_id: Uuid,
        error: String,
    },
    LocalListing {
        tab_id: Uuid,
        path: PathBuf,
        entries: Vec<RemoteEntry>,
    },
    RemoteListing {
        tab_id: Uuid,
        path: String,
        entries: Vec<RemoteEntry>,
    },
    RemoteTreeLoaded {
        tab_id: Uuid,
        parent: String,
        subdirs: Vec<RemoteEntry>,
    },
    FindResults {
        tab_id: Uuid,
        items: Vec<RemoteEntry>,
    },
    QueueUpdated {
        tab_id: Uuid,
        items: Vec<QueueItemSnapshot>,
    },
    TransferCompleted {
        tab_id: Uuid,
        refresh_local: bool,
        refresh_remote: bool,
    },
    ConsoleRunning {
        tab_id: Uuid,
        running: bool,
    },
    HostKeyRequest(HostKeyPrompt),
    AuthRequest(AuthPrompt),
    DragOutReady(std::sync::Arc<crate::drag_contents::RemoteDragContents>),
    RemoteTextLoaded {
        tab_id: Uuid,
        remote_path: String,
        content: String,
    },
    LocalTextLoaded {
        tab_id: Uuid,
        local_path: PathBuf,
        content: String,
    },
    ChecksumResult {
        tab_id: Uuid,
        path: String,
        alg: ChecksumAlg,
        digest: String,
    },
    ConsoleOutput {
        tab_id: Uuid,
        command: String,
        output: CommandOutput,
    },
    SyncChecklistReady {
        tab_id: Uuid,
        items: Vec<SyncChecklistItem>,
    },
    SyncFinished {
        tab_id: Uuid,
        summary: String,
    },
    SyncFailed {
        tab_id: Uuid,
        error: String,
    },
    KeepUpToDateState {
        tab_id: Uuid,
        active: bool,
    },
    Log {
        level: LogLevel,
        message: String,
    },
    RemoteDirSizeResult {
        tab_id: Uuid,
        total_bytes: u64,
        file_count: u64,
        dir_count: u64,
    },
    RemoteDirSizeFailed {
        tab_id: Uuid,
        error: String,
    },
    ServerInfoLoaded {
        tab_id: Uuid,
        protocol: String,
        host: String,
        pwd: String,
        capabilities: rscp_core::FsCapabilities,
        known_hosts_count: usize,
    },
    ServerInfoFailed {
        tab_id: Uuid,
        error: String,
    },
    CleanupFinished {
        summary: String,
    },
    LocalTreeLoaded {
        tab_id: Uuid,
        parent: PathBuf,
        subdirs: Vec<RemoteEntry>,
    },
    OverwritePrompt(OverwritePromptRequest),
    ForegroundProgress {
        tab_id: Uuid,
        progress: TransferProgress,
    },
    ForegroundDone {
        tab_id: Uuid,
        item_id: Uuid,
        ok: bool,
        error: Option<String>,
    },
    EditorFileLoaded {
        tab_id: Uuid,
        path: String,
        is_local: bool,
        content: String,
        detected_encoding: EditorEncoding,
        detected_crlf: bool,
    },
    MultiChecksumItem {
        tab_id: Uuid,
        path: String,
        alg: ChecksumAlg,
        digest: String,
    },
    KeepUpToDateLog {
        tab_id: Uuid,
        line: String,
    },
}
