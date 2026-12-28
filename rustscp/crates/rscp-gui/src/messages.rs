use crate::console::CommandOutputLog;
use crate::i18n::Lang;
use crate::theme::UiTheme;
use chrono::{DateTime, Local};
use rscp_core::{
    AuthPromptRequest, ChecksumAlg, EditorEvent, FindOptions, HostKeyDecision, HostKeyInfo, ModeChange, OverwriteChoice,
    OverwriteQuery, Protocol, ProxyConfig, QueueItemSnapshot, RemoteEntry, SessionConfig, SizeFormatMode,
    SyncChecklistItem, SyncComparison, SyncOptions, SyncSummary, TransferBatch, TransferDirection,
    TransferOptions, TransferProgress, TransferRest,
};
use rscp_core::sync::{ScannedDir, SyncItemStart, UndoneSyncItem};
use rscp_storage::SavedQueue;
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

/// Operation that takes files to a new name on the same side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocateOp {
    /// Rename, or move when the directory changes.
    Rename,
    Duplicate,
}

/// What asks before overwriting; decides which answers are offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverwritePromptKind {
    Transfer,
    /// `many`: the same user action has more items, so an answer for all of them makes sense.
    Relocate { op: RelocateOp, many: bool },
    /// A document of the internal editor goes to another file.
    SaveAs,
}

#[allow(dead_code)]
pub struct OverwritePromptRequest {
    pub tab_id: Uuid,
    pub kind: OverwritePromptKind,
    pub query: OverwriteQuery,
    pub responder: oneshot::Sender<OverwriteChoice>,
}

/// Why an item was not renamed, moved or duplicated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelocateFailure {
    NotConnected,
    /// The new name belongs to a directory, which is never replaced.
    TargetIsDirectory,
    /// Source and target are one file, so overwriting would destroy it.
    SameFile,
    ConnectionLost(String),
    Other(String),
}

impl std::fmt::Display for RelocateFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotConnected => f.write_str("not connected"),
            Self::TargetIsDirectory => f.write_str("a directory with this name already exists"),
            Self::SameFile => f.write_str("source and target are the same file"),
            Self::ConnectionLost(e) | Self::Other(e) => f.write_str(e),
        }
    }
}

/// Server and account behind a session. Stays equal when the session is opened again, and
/// differs for any other server or user, even in the same tab. It is written to the disk with the
/// transfers that are kept, so another field makes those of older versions unusable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerIdentity {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// What else decides which files a path leads to: SSH tunnel, proxy, S3 endpoint and bucket,
    /// WebDAV root.
    pub scope: String,
}

impl ServerIdentity {
    /// `login_name` is the user name typed during login when the site has none.
    pub fn new(config: &SessionConfig, login_name: Option<&str>) -> Self {
        let mut scope: Vec<String> = Vec::new();
        if let Some(tunnel) = &config.ssh_tunnel {
            if tunnel.enabled && !tunnel.host.is_empty() {
                scope.push(format!("via {}:{}", tunnel.host.to_lowercase(), tunnel.port));
            }
        }
        // A private address means another machine in another network.
        let proxy = match &config.proxy {
            ProxyConfig::None => None,
            ProxyConfig::Socks5 { host, port, .. } => Some(("SOCKS5", host, port)),
            ProxyConfig::HttpConnect { host, port, .. } => Some(("HTTP", host, port)),
        };
        if let Some((kind, host, port)) = proxy.filter(|(_, host, _)| !host.trim().is_empty()) {
            scope.push(format!("via {kind} proxy {}:{port}", host.trim().to_lowercase()));
        }
        match config.protocol {
            Protocol::S3 => scope.extend(
                [&config.s3_endpoint, &config.s3_bucket, &config.aws_profile]
                    .into_iter()
                    .flatten()
                    .map(|part| part.trim().to_string()),
            ),
            Protocol::WebDav | Protocol::WebDavs => {
                scope.extend(config.webdav_base_path.as_ref().map(|p| p.trim().to_string()));
            }
            _ => {}
        }
        scope.retain(|part| !part.is_empty());
        let username = match config.username.trim() {
            "" => login_name.unwrap_or("").trim(),
            name => name,
        };
        Self {
            protocol: config.protocol,
            host: config.host.trim().to_lowercase(),
            port: config.port,
            username: username.to_string(),
            scope: scope.join(", "),
        }
    }

    /// Whether a session with these settings is one of this server. When they have no user name,
    /// the one that will be typed during login is taken for the same.
    pub fn is_of(&self, config: &SessionConfig) -> bool {
        *self == Self::new(config, Some(&self.username))
    }
}

impl std::fmt::Display for ServerIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.protocol.display_name())?;
        if !self.host.is_empty() {
            f.write_str(" ")?;
            if !self.username.is_empty() {
                write!(f, "{}@", self.username)?;
            }
            write!(f, "{}:{}", self.host, self.port)?;
        }
        if !self.scope.is_empty() {
            write!(f, " ({})", self.scope)?;
        }
        Ok(())
    }
}

/// Directory of the server that keeps what is deleted there, as a session has it in its settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBin {
    /// As the user has typed it.
    pub dir: String,
    /// `None` when `dir` is relative and the server does not tell the home directory.
    pub path: Option<String>,
    /// Whether files that the user deletes get there. Otherwise only the old versions of files that
    /// are overwritten do, or nothing.
    pub takes_deleted: bool,
}

/// What becomes of files that are deleted on the server, as the user was told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteDeletion {
    ForGood,
    /// They are moved to the recycle bin with this [`SessionBin::dir`]. What is in there is deleted
    /// for good, and the bin itself or a directory that has it in it stays. If the session has
    /// another bin by now, or none, nothing is deleted.
    ToBin(String),
}

/// Why the tab has no session that a command could use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoSession {
    NotConnected,
    /// The tab is now used for another server than the one the command is for.
    OtherServer {
        expected: ServerIdentity,
        session: ServerIdentity,
    },
}

impl std::fmt::Display for NoSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotConnected => f.write_str("not connected"),
            Self::OtherServer { expected, session } => write!(
                f,
                "this was for {expected}, but the session is connected to {session}"
            ),
        }
    }
}

/// Where a document of the internal editor lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocOrigin {
    Local,
    Remote(ServerIdentity),
}

/// Text read for the internal editor.
#[derive(Debug, Clone)]
pub struct EditorFile {
    pub tab_id: Uuid,
    /// Request of an open document that this is the answer to; `None` opens the file.
    pub reload: Option<Uuid>,
    pub origin: DocOrigin,
    pub path: String,
    pub content: String,
    pub encoding: EditorEncoding,
    pub use_crlf: bool,
    /// The file goes on after `content`, so writing `content` back would cut it.
    pub truncated: bool,
}

/// Request to write a document of the internal editor.
#[derive(Debug, Clone)]
pub struct EditorSave {
    /// Comes back with the result.
    pub save_id: Uuid,
    pub tab_id: Uuid,
    pub origin: DocOrigin,
    pub path: String,
    /// Set by Save As to the path of the document. A file that is at `path` then belongs to
    /// something else, so it is replaced only after a question.
    pub saved_as_from: Option<String>,
    pub content: String,
    pub encoding: EditorEncoding,
    pub truncated: bool,
}

/// Why the backend did not do what the internal editor asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditorFailure {
    NotConnected,
    /// The tab is now used for another server than the one the document came from.
    OtherServer {
        document: ServerIdentity,
        session: ServerIdentity,
    },
    /// Only the beginning of the file was loaded.
    Truncated,
    TargetIsDirectory,
    /// The user did not want to replace the file. Nothing was written.
    Declined,
    /// The encoding of the document does not have this character. Nothing was written.
    NotEncodable(char),
    Other(String),
}

impl From<NoSession> for EditorFailure {
    fn from(failure: NoSession) -> Self {
        match failure {
            NoSession::NotConnected => Self::NotConnected,
            NoSession::OtherServer { expected, session } => Self::OtherServer {
                document: expected,
                session,
            },
        }
    }
}

impl std::fmt::Display for EditorFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotConnected => f.write_str("not connected"),
            Self::OtherServer { document, session } => write!(
                f,
                "the document belongs to {document}, but the session is connected to {session}"
            ),
            Self::Truncated => f.write_str("only the beginning of the file is loaded"),
            Self::TargetIsDirectory => f.write_str("a directory with this name already exists"),
            Self::Declined => f.write_str("the existing file was kept"),
            Self::NotEncodable(ch) => write!(
                f,
                "the character U+{:04X} does not exist in the encoding of the document",
                u32::from(*ch)
            ),
            Self::Other(e) => f.write_str(e),
        }
    }
}

/// What directories are compared in, and how. A checklist is valid only for this.
#[derive(Debug, Clone)]
pub struct SyncScope {
    pub tab_id: Uuid,
    pub local_root: PathBuf,
    pub remote_root: String,
    pub options: SyncOptions,
}

/// One execution of a checklist.
#[derive(Debug, Clone)]
pub struct SyncRun {
    /// What the checklist was made for, together with the server.
    pub scope: SyncScope,
    pub server: ServerIdentity,
    /// Whether local files are deleted to the Recycle Bin.
    pub use_trash: bool,
}

/// How the execution of a checklist has ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEnd {
    /// Everything was tried.
    Finished,
    /// With an error after which the rest would have failed as well.
    Stopped(String),
    /// By the user, or because the session was closed.
    Cancelled,
}

/// How far a comparison or a synchronization has got.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncProgress {
    /// Directory that a comparison is reading.
    pub dir: Option<ScannedDir>,
    /// What a synchronization is doing.
    pub item: Option<SyncItemStart>,
    /// How much of the file of `item` was transferred, and its size.
    pub bytes: Option<(u64, u64)>,
    /// Why the connection was lost, while waiting until it is restored.
    pub reconnecting: Option<String>,
}

/// Where commands of the user are run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandPlace {
    /// In this directory of the server, wherever the panel goes in the meantime.
    Remote {
        server: Option<ServerIdentity>,
        dir: String,
    },
    Local { dir: PathBuf },
}

/// How a command has ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandEnd {
    /// With this exit code. A server does not tell any for a command that was killed.
    Exited(Option<i32>),
    /// By the user, or because the session was closed.
    Stopped,
    ConnectionLost(String),
    /// It was not run.
    Failed(String),
    /// By an error of the program.
    Aborted,
}

/// What transfers have done.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferTally {
    pub files: u64,
    /// Complete directories, about which it is not known how many files they have.
    pub folders: u64,
    /// There may be more files than `files`.
    pub at_least: bool,
    /// Path of the source and the reason, for everything that was not transferred.
    pub failed: Vec<(String, String)>,
}

impl TransferTally {
    pub fn add(&mut self, other: Self) {
        self.files += other.files;
        self.folders += other.folders;
        self.at_least |= other.at_least;
        self.failed.extend(other.failed);
    }
}

/// What the end of a transfer in the foreground means for the others of the same action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForegroundEnd {
    /// They go on, even when something has failed.
    Finished,
    /// They would fail as well, e.g. because the connection is lost.
    Hopeless,
    Cancelled,
    NotConnected,
    /// The tab is now used for another server. Nothing was done.
    OtherServer,
}

/// How work on files of the server has ended: deleting, moving, duplicating or changing them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteWorkEnd {
    /// Everything was tried, or nothing was begun. What has failed was told already.
    Finished,
    /// Before everything was done.
    Stopped {
        /// Items that may be done only in part.
        partly: Vec<String>,
        /// How many of the following ones were not begun.
        not_begun: usize,
        /// The error that has stopped it. `None` when the user has stopped it, or when the session
        /// was closed.
        reason: Option<String>,
    },
    /// The program has failed. It is not known how much was done.
    Aborted,
}

/// Why a synchronization was not done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncFailure {
    NotConnected,
    /// The tab is now used for another server than the one the checklist was made for.
    OtherServer {
        checklist: ServerIdentity,
        session: ServerIdentity,
    },
    /// The comparison was stopped by the user, or because the session was closed.
    Stopped,
    /// The program has failed. It is not known how much was done.
    Aborted,
    /// This directory of the computer does not exist. Nothing was compared.
    NoLocalDir(PathBuf),
    Other(String),
}

impl From<NoSession> for SyncFailure {
    fn from(failure: NoSession) -> Self {
        match failure {
            NoSession::NotConnected => Self::NotConnected,
            NoSession::OtherServer { expected, session } => Self::OtherServer {
                checklist: expected,
                session,
            },
        }
    }
}

impl std::fmt::Display for SyncFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotConnected => f.write_str("not connected"),
            Self::OtherServer { checklist, session } => write!(
                f,
                "the checklist was made for {checklist}, but the session is connected to {session}"
            ),
            Self::Stopped => f.write_str("stopped"),
            Self::Aborted => f.write_str("ended unexpectedly, a part of it may have been done"),
            Self::NoLocalDir(dir) => {
                write!(f, "the local directory does not exist: {}", dir.display())
            }
            Self::Other(e) => f.write_str(e),
        }
    }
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

fn default_transfer_reconnect_secs() -> u64 {
    120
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
    /// How long a transfer waits for the connection, in seconds. 0 = no limit.
    #[serde(default = "default_transfer_reconnect_secs")]
    pub transfer_reconnect_secs: u64,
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
    /// Transfers of the queue that were not completed are kept on the disk.
    #[serde(default = "default_true")]
    pub save_queue: bool,
    /// The system tells that transfers have ended while the user is in another program.
    #[serde(default = "default_true")]
    pub notify_when_done: bool,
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
            transfer_reconnect_secs: default_transfer_reconnect_secs(),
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
            save_queue: true,
            notify_when_done: true,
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

/// Where a command has a `server`, it is the one that the user has seen when choosing what to do. The
/// tab may have been connected to another one since then, e.g. while a question was open. Then
/// nothing is done, and [`AppEvent::CommandRefused`] tells about it. `None` means any server.
#[allow(dead_code)]
pub enum UiCommand {
    /// Closes the session that the tab has, like `Disconnect`, and opens another one.
    Connect {
        tab_id: Uuid,
        config: SessionConfig,
        /// The saved site that `config` comes from.
        site_id: Option<Uuid>,
    },
    /// Cancels everything that runs in the session, and closes it. Also an attempt to connect.
    Disconnect {
        tab_id: Uuid,
    },
    /// Closes all sessions. `done` gets an answer when it is over.
    Shutdown {
        done: std::sync::mpsc::Sender<()>,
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
    /// Like the other transfers, `batch` is common to everything started by one user action.
    Upload {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        local: PathBuf,
        remote: String,
        is_dir: bool,
        options: TransferOptions,
        batch: TransferBatch,
    },
    Download {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        remote: String,
        local: PathBuf,
        is_dir: bool,
        /// The source is a symbolic link, and only the server knows where it leads to.
        is_link: bool,
        options: TransferOptions,
        batch: TransferBatch,
    },
    MoveLocalToRemote {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        local: PathBuf,
        remote: String,
        is_dir: bool,
        options: TransferOptions,
        batch: TransferBatch,
    },
    MoveRemoteToLocal {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        remote: String,
        local: PathBuf,
        is_dir: bool,
        /// The source is a symbolic link, and only the server knows where it leads to.
        is_link: bool,
        options: TransferOptions,
        batch: TransferBatch,
    },
    MkdirLocal {
        tab_id: Uuid,
        path: PathBuf,
    },
    MkdirRemote {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        path: String,
    },
    RenameLocal {
        tab_id: Uuid,
        from: PathBuf,
        to: PathBuf,
    },
    /// Renames or moves the items of one user action, in this order. This and the other work on
    /// files of the server that can take long is always answered by [`AppEvent::RemoteWorkEnded`]
    /// with the same id.
    RenameRemote {
        id: Uuid,
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        /// Old and new full path of each item.
        items: Vec<(String, String)>,
    },
    /// Answered like `RenameRemote`.
    DuplicateRemote {
        id: Uuid,
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        from: String,
        to: String,
    },
    CreateSymlink {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        target: String,
        link_path: String,
        /// Existing link that the new one replaces.
        replaces: Option<String>,
    },
    /// Deletes the local items of one user action. The panel is listed again once at the end.
    DeleteLocal {
        tab_id: Uuid,
        /// Each item, and whether it is a directory.
        items: Vec<(PathBuf, bool)>,
        use_trash: bool,
    },
    /// Deletes the items of one user action. Answered like `RenameRemote`.
    DeleteRemote {
        id: Uuid,
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        /// Full path of each item, and whether it is a directory.
        items: Vec<(String, bool)>,
        deletion: RemoteDeletion,
    },
    /// Looks for the recycle bin of the session; answered by [`AppEvent::RecycleBinLookedUp`].
    OpenRecycleBin {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
    },
    /// Stops the work on the server with this id. It is still answered by `RemoteWorkEnded`.
    StopRemoteWork {
        id: Uuid,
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
    /// Runs the commands one after another, however long they take. One that fails does not stop
    /// the others, unless they would fail as well. Always answered by [`AppEvent::CommandsOver`]
    /// with the same id.
    RunCommands {
        id: Uuid,
        tab_id: Uuid,
        place: CommandPlace,
        commands: Vec<String>,
        /// Otherwise a local command can be a program with a window, which goes on when RustSCP
        /// ends.
        shows_results: bool,
    },
    StopCommands {
        id: Uuid,
        /// The command that is running goes on, but it is the last one.
        after_current: bool,
    },
    OpenSshTerminal {
        config: Box<SessionConfig>,
        remote_dir: String,
        /// Terminal program chosen in Preferences; `None` uses the system terminal.
        program: Option<PathBuf>,
    },
    /// Enters the directory that the link leads to; answered by [`AppEvent::RemoteLinkIsFile`]
    /// when it is not one.
    OpenRemoteSymlink {
        tab_id: Uuid,
        path: String,
    },
    FindFiles {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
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
    /// Always answered by [`AppEvent::SyncChecklistReady`] or [`AppEvent::SyncFailed`] with the same
    /// id. Until then there can be [`AppEvent::SyncProgress`].
    SyncPreview {
        id: Uuid,
        scope: SyncScope,
        /// Set when the directories mean something only on this server.
        server: Option<ServerIdentity>,
    },
    /// Always answered by [`AppEvent::SyncFinished`] or [`AppEvent::SyncFailed`] with the same id.
    /// Until then there can be [`AppEvent::SyncProgress`].
    SyncExecute {
        id: Uuid,
        run: SyncRun,
        items: Vec<SyncChecklistItem>,
        /// From the execution that has not done these items, otherwise an empty one.
        rest: TransferRest,
    },
    /// Stops a comparison or a synchronization, which is then answered as said there.
    SyncStop {
        id: Uuid,
    },
    /// Always answered by [`AppEvent::KeepUpToDateState`], unless the session is closed meanwhile or
    /// the opposite is wanted.
    ToggleKeepUpToDate {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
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
    /// Answered like `RenameRemote`.
    ChmodRecursive {
        id: Uuid,
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        /// Path of each item, and its permissions as far as they are known.
        items: Vec<(String, Option<u32>)>,
        change: ModeChange,
        recursive: bool,
        add_x_to_dirs: bool,
    },
    CalculateRemoteSize {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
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
    /// Answered like `RenameRemote`.
    ChownRecursive {
        id: Uuid,
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        paths: Vec<String>,
        owner: Option<String>,
        group: Option<String>,
        recursive: bool,
    },
    SetModifiedTime {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        path: String,
        is_remote: bool,
        mtime: SystemTime,
    },
    ComputeMultiChecksum {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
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
        server: Option<ServerIdentity>,
    },
    /// Uploads changes made in an external editor that are not on the server yet.
    RetryEditedFile {
        local_path: PathBuf,
    },
    ReadFileForEditor {
        tab_id: Uuid,
        /// Of a remote file. That of an open document is in `reload`.
        server: Option<ServerIdentity>,
        path: String,
        is_local: bool,
        preferred_encoding: EditorEncoding,
        /// Request of an open document and the place it came from; `None` opens the file.
        reload: Option<(Uuid, DocOrigin)>,
    },
    /// Creates an empty file and opens it in the internal editor. A file that exists is only
    /// opened.
    CreateRemoteFile {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        path: String,
        encoding: EditorEncoding,
    },
    /// Always answered by [`AppEvent::EditorSaveFinished`].
    WriteFileFromEditor(EditorSave),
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
    /// Looks for transfers that earlier sessions have not completed, on any server. Answered by
    /// [`AppEvent::SavedQueuesFound`] when there are some.
    FindSavedQueues,
    /// Goes on with the transfers in these files in the queue of the tab.
    ResumeSavedQueues {
        tab_id: Uuid,
        server: ServerIdentity,
        paths: Vec<PathBuf>,
    },
    DropSavedQueues {
        paths: Vec<PathBuf>,
    },
    ConfigureLogging {
        enable_file_log: bool,
        log_file_path: String,
        append: bool,
        enable_xml_log: bool,
        xml_log_path: String,
    },
    /// Always answered by [`AppEvent::ForegroundDone`].
    ForegroundTransfer {
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        item_id: Uuid,
        direction: TransferDirection,
        source: String,
        destination: String,
        is_dir: bool,
        /// See `Download`.
        is_link: bool,
        delete_source: bool,
        options: TransferOptions,
        batch: TransferBatch,
        /// What is left of an earlier run. The same one is passed again to try again.
        rest: TransferRest,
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
        server: ServerIdentity,
        title: String,
        protocol_label: String,
        remote_pwd: String,
        host_display: String,
        username: String,
        security_info: Option<String>,
        recycle_bin: Option<SessionBin>,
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
        /// As in the command.
        server: Option<ServerIdentity>,
        items: Vec<RemoteEntry>,
    },
    QueueUpdated {
        tab_id: Uuid,
        items: Vec<QueueItemSnapshot>,
    },
    /// An item was completed or has failed. Comes before the update that follows from it.
    QueueItemEnded {
        tab_id: Uuid,
        item_id: Uuid,
        tally: TransferTally,
    },
    TransferCompleted {
        tab_id: Uuid,
        refresh_local: bool,
        refresh_remote: bool,
    },
    /// Transfers that earlier sessions have not completed, and their files. They are there also
    /// without being asked for when a session was opened, and then only those of its server.
    SavedQueuesFound {
        session: Option<(Uuid, ServerIdentity)>,
        queues: Vec<(PathBuf, SavedQueue)>,
    },
    /// Another window goes on with some of the transfers that this one was told to go on with.
    SavedQueuesTaken,
    /// Where the recycle bin is, and whether it was created already.
    RecycleBinLookedUp {
        tab_id: Uuid,
        server: ServerIdentity,
        path: String,
        found: Result<bool, String>,
    },
    /// Work that no window shows and that has no id: local files are deleted or pasted, or files of
    /// the server are copied to the clipboard.
    OtherWorkBegun,
    /// Comes once for every [`Self::OtherWorkBegun`], however the work has ended.
    OtherWorkEnded,
    /// The command with this index has begun. `output` grows as long as it runs.
    CommandBegun {
        id: Uuid,
        index: usize,
        output: CommandOutputLog,
    },
    /// Comes for every command that has begun.
    CommandEnded {
        id: Uuid,
        index: usize,
        end: CommandEnd,
    },
    /// None of the commands is running any more, and those that have not begun are given up. Always
    /// comes last.
    CommandsOver {
        id: Uuid,
    },
    HostKeyRequest(HostKeyPrompt),
    AuthRequest(AuthPrompt),
    DragOutReady(std::sync::Arc<crate::drag_contents::RemoteDragContents>),
    /// A symbolic link that was opened does not lead to a directory.
    RemoteLinkIsFile {
        tab_id: Uuid,
        server: ServerIdentity,
        path: String,
    },
    ChecksumResult {
        tab_id: Uuid,
        path: String,
        alg: ChecksumAlg,
        digest: String,
    },
    SyncChecklistReady {
        id: Uuid,
        server: ServerIdentity,
        found: SyncComparison,
    },
    /// The checklist was executed, but maybe not completely.
    SyncFinished {
        id: Uuid,
        run: Box<SyncRun>,
        summary: SyncSummary,
        undone: Vec<UndoneSyncItem>,
        end: SyncEnd,
        /// For the execution of the undone items.
        rest: TransferRest,
    },
    SyncProgress {
        id: Uuid,
        progress: SyncProgress,
    },
    /// Nothing was done, unless it was [aborted](SyncFailure::Aborted).
    SyncFailed {
        id: Uuid,
        failure: SyncFailure,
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
        /// The transfer; in a directory every file has an id of its own in `progress`.
        item_id: Uuid,
        progress: TransferProgress,
    },
    ForegroundDone {
        item_id: Uuid,
        tally: TransferTally,
        end: ForegroundEnd,
    },
    /// About a file of `server` opened in an external editor.
    ExternalEdit {
        tab_id: Uuid,
        server: ServerIdentity,
        event: EditorEvent,
    },
    EditorFileLoaded(EditorFile),
    /// A file could not be opened or loaded again.
    EditorOpenFailed {
        path: String,
        failure: EditorFailure,
    },
    EditorSaveFinished {
        save_id: Uuid,
        path: String,
        result: Result<(), EditorFailure>,
    },
    /// A command was not done, see [`UiCommand`].
    CommandRefused {
        failure: NoSession,
    },
    RelocateFailed {
        op: RelocateOp,
        from: String,
        to: String,
        failure: RelocateFailure,
        /// Following items of the same action that were given up.
        not_processed: usize,
    },
    /// How many items were dealt with so far. Only while items are deleted.
    RemoteWorkProgress {
        id: Uuid,
        done: usize,
    },
    /// Always comes last.
    RemoteWorkEnded {
        id: Uuid,
        end: RemoteWorkEnd,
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
    /// Failure in a running Keep up to Date. Unlike other errors it can repeat for every file.
    KeepUpToDateError {
        tab_id: Uuid,
        line: String,
    },
}
