use crate::clipboard_files::ClipboardFiles;
use crate::edited_files::EditedFiles;
use crate::messages::{
    AppEvent, AuthPrompt, DocOrigin, EditorEncoding, EditorFailure, EditorFile, EditorSave,
    ForegroundEnd, HostKeyPrompt, LogLevel, NoSession, OverwritePromptKind,
    OverwritePromptRequest, RelocateFailure, RelocateOp, ServerIdentity, TransferTally, UiCommand,
};
use crate::relocate::{relocate, Relocated};
use async_trait::async_trait;
use rscp_core::{
    directory_behind_link, find_remote_files, normalize_remote_path, sanitize_windows_filename,
    AuthMethod, AuthPromptKind, AuthPromptRequest,
    CoreError, CoreResult, EditorEvent, HostKeyDecision,
    HostKeyInfo, HostKeyVerifier,
    KeepUpToDateWatcher, LocalFileSystem, OverwriteChoice, OverwritePromptFn, OverwriteQuery,
    Protocol, QueueItemSnapshot, QueueTaskKind, RecycleBin, RemoteEntry, RemoteFileSystem,
    SyncHooks, SyncOptions,
    TransferBatch, TransferDirection, TransferEngine, TransferHooks, TransferOptions,
    TransferProgress, TransferQueue, TransferStatus, WatchLog,
};
use rscp_script::connector::connect_session_with_known_hosts;
use rscp_script::XmlSessionLogger;
use rscp_storage::{HostKeyStatus, KnownHostsStore};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::Write as _;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_util::sync::CancellationToken;
use tokio_util::task::task_tracker::{TaskTracker, TaskTrackerToken};
use uuid::Uuid;

mod clipboard;
mod commands;
mod recycle;
mod remote_work;
mod saved_queue;
mod sync;

use commands::CommandRuns;
use recycle::SessionBins;
use remote_work::{Change, RemoteWorks, Target};
use saved_queue::QueueKeeper;
pub(crate) use saved_queue::SavedQueues;
use sync::SyncRuns;

/// How long a session that is being closed waits for its transfers to stop.
const STOP_LIMIT: Duration = Duration::from_secs(5);
/// How long the server may take to answer the last request of work that is being stopped. Shorter, so
/// that the session does not give up waiting before that.
pub(crate) const ANSWER_LIMIT: Duration = Duration::from_secs(4);
/// How long it waits for the server to say goodbye.
const CLOSE_LIMIT: Duration = Duration::from_secs(3);
/// How long the user may see nothing of work that has no window of its own.
const SILENCE_LIMIT: Duration = Duration::from_secs(1);

struct LoggingState {
    file_log: Option<std::fs::File>,
    xml_logger: Option<XmlSessionLogger>,
}

impl LoggingState {
    fn new() -> Self {
        Self {
            file_log: None,
            xml_logger: None,
        }
    }
}

#[cfg(not(test))]
fn logging_state() -> &'static StdMutex<LoggingState> {
    static LOGGING_STATE: OnceLock<StdMutex<LoggingState>> = OnceLock::new();
    LOGGING_STATE.get_or_init(|| StdMutex::new(LoggingState::new()))
}

/// Tests run at the same time, so each has its own.
#[cfg(test)]
fn logging_state() -> &'static StdMutex<LoggingState> {
    thread_local! {
        static LOGGING_STATE: OnceLock<&'static StdMutex<LoggingState>> = const { OnceLock::new() };
    }
    let new = || &*Box::leak(Box::new(StdMutex::new(LoggingState::new())));
    LOGGING_STATE.with(|state| *state.get_or_init(new))
}

fn expand_log_path(template: &str) -> PathBuf {
    let now = chrono::Local::now();
    let expanded = template
        .replace("!Y", &now.format("%Y").to_string())
        .replace("!M", &now.format("%m").to_string())
        .replace("!D", &now.format("%d").to_string());
    PathBuf::from(expanded)
}

pub(crate) fn write_file_log_line(level: LogLevel, msg: &str) {
    if let Ok(mut guard) = logging_state().lock() {
        if let Some(file) = guard.file_log.as_mut() {
            let level_tag = match level {
                LogLevel::Info => "INFO",
                LogLevel::Success => "OK",
                LogLevel::Warn => "WARN",
                LogLevel::Error => "ERROR",
            };
            let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
            let _ = writeln!(file, "[{ts}] [{level_tag}] {msg}");
            let _ = file.flush();
        }
    }
}

fn xml_log_action(
    action: &str,
    source: &str,
    destination: Option<&str>,
    success: bool,
    error: Option<&str>,
) {
    if let Ok(mut guard) = logging_state().lock() {
        if let Some(xml) = guard.xml_logger.as_mut() {
            let target = destination.unwrap_or("");
            let failure = (!success).then(|| error.unwrap_or_default());
            match action {
                "upload" => xml.record_upload(source, target, success, error),
                "download" => xml.record_download(source, target, success, error),
                "mv" | "cp" => xml.record_move(action, source, target, failure),
                "chmod" => {
                    let mode = u32::from_str_radix(target, 8).unwrap_or_default();
                    xml.record_chmod(source, mode, failure);
                }
                "call" => xml.record_call(source, destination.unwrap_or(""), success),
                other => xml.record_op(other, source, success, error),
            }
            let _ = xml.flush();
        }
    }
}

/// The same result of several items.
fn xml_log_all(action: &str, paths: &[String], error: Option<&str>) {
    if paths.is_empty() {
        return;
    }
    if let Ok(mut guard) = logging_state().lock() {
        if let Some(xml) = guard.xml_logger.as_mut() {
            for path in paths {
                xml.record_op(action, path, error.is_none(), error);
            }
            let _ = xml.flush();
        }
    }
}

fn make_overwrite_prompt(
    tab_id: Uuid,
    kind: OverwritePromptKind,
    ev_tx: mpsc::UnboundedSender<AppEvent>,
    ctx: egui::Context,
) -> OverwritePromptFn {
    Arc::new(move |query: OverwriteQuery| {
        let ev_tx = ev_tx.clone();
        let ctx = ctx.clone();
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            let _ = ev_tx.send(AppEvent::OverwritePrompt(OverwritePromptRequest {
                tab_id,
                kind,
                query,
                responder: tx,
            }));
            ctx.request_repaint();
            rx.await.unwrap_or(OverwriteChoice::Cancel)
        })
    })
}

const CP1252_80_9F: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

fn decode_windows_1252(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x80..=0x9F).contains(&b) {
            out.push(CP1252_80_9F[(b - 0x80) as usize]);
        } else {
            out.push(b as char);
        }
    }
    out
}

fn windows_1252_byte(ch: char) -> Option<u8> {
    let code = ch as u32;
    if code <= 0x7F || (0xA0..=0xFF).contains(&code) {
        return Some(code as u8);
    }
    let pos = CP1252_80_9F.iter().position(|&c| c == ch)?;
    Some(0x80 + pos as u8)
}

/// The first character that cannot be written in the encoding, and its line.
pub(crate) fn find_unencodable(text: &str, encoding: EditorEncoding) -> Option<(usize, char)> {
    if encoding != EditorEncoding::Windows1252 {
        return None;
    }
    let (at, ch) = text.char_indices().find(|(_, ch)| windows_1252_byte(*ch).is_none())?;
    Some((text[..at].matches('\n').count() + 1, ch))
}

/// Never replaces anything by other characters, as the text may be saved again. What is not valid
/// UTF-8 is read as Windows-1252, where every byte has a character.
fn decode_editor_bytes(bytes: &[u8], preferred: EditorEncoding) -> (String, EditorEncoding, bool) {
    let after_bom = bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .and_then(|rest| std::str::from_utf8(rest).ok());
    let (content, detected_encoding) = if let Some(text) = after_bom {
        (text.to_owned(), EditorEncoding::Utf8Bom)
    } else if preferred == EditorEncoding::Windows1252 {
        (decode_windows_1252(bytes), EditorEncoding::Windows1252)
    } else {
        match std::str::from_utf8(bytes) {
            Ok(s) => {
                let enc = if bytes.is_empty() && preferred == EditorEncoding::Utf8Bom {
                    EditorEncoding::Utf8Bom
                } else {
                    EditorEncoding::Utf8
                };
                (s.to_owned(), enc)
            }
            Err(_) => (decode_windows_1252(bytes), EditorEncoding::Windows1252),
        }
    };
    let detected_crlf = content.contains("\r\n");
    (content, detected_encoding, detected_crlf)
}

/// Fails instead of writing something else for a character that the encoding does not have.
fn encode_editor_text(content: &str, encoding: EditorEncoding) -> Result<Vec<u8>, EditorFailure> {
    Ok(match encoding {
        EditorEncoding::Utf8 => content.as_bytes().to_vec(),
        EditorEncoding::Utf8Bom => {
            let mut out = Vec::with_capacity(3 + content.len());
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            out.extend_from_slice(content.as_bytes());
            out
        }
        EditorEncoding::Windows1252 => content
            .chars()
            .map(|ch| windows_1252_byte(ch).ok_or(EditorFailure::NotEncodable(ch)))
            .collect::<Result<_, _>>()?,
    })
}

type ForegroundHandleMap = Arc<Mutex<HashMap<Uuid, (CancellationToken, Arc<AtomicU64>)>>>;

struct SessionRuntime {
    fs: Arc<dyn RemoteFileSystem>,
    queue: Arc<TransferQueue>,
    queued_dirs: QueuedDirs,
    watcher: Option<KeepUpToDateWatcher>,
    /// Counts how often the user has started or stopped `watcher`.
    watch_requests: u64,
    find_cancel: Arc<Mutex<Option<CancellationToken>>>,
    host_display: String,
    server: ServerIdentity,
    bins: SessionBins,
    /// `None` when the queues are never saved.
    keeper: Option<Arc<QueueKeeper>>,
    /// Cancels all work outside of the queue.
    cancel: CancellationToken,
    jobs: TaskTracker,
}

/// Work that ends together with its session.
struct SessionJob {
    fs: Arc<dyn RemoteFileSystem>,
    server: ServerIdentity,
    bins: SessionBins,
    cancel: CancellationToken,
    /// The connection is not closed before the work has stopped, within limits.
    _running: TaskTrackerToken,
}

impl SessionJob {
    /// For operations that may be interrupted halfway.
    async fn run<T>(&self, operation: impl Future<Output = CoreResult<T>>) -> CoreResult<T> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(CoreError::Cancelled),
            result = operation => result,
        }
    }

    /// For operations that should not be interrupted. When the session is being closed, they get a
    /// moment to end, but the server may not answer any more.
    async fn finish<T>(&self, operation: impl Future<Output = CoreResult<T>>) -> CoreResult<T> {
        let too_late = async {
            self.cancel.cancelled().await;
            tokio::time::sleep(ANSWER_LIMIT).await;
        };
        tokio::select! {
            biased;
            result = operation => result,
            _ = too_late => Err(CoreError::Cancelled),
        }
    }
}

impl SessionRuntime {
    fn new(
        fs: Arc<dyn RemoteFileSystem>,
        queue: Arc<TransferQueue>,
        queued_dirs: QueuedDirs,
        host_display: String,
        server: ServerIdentity,
    ) -> Self {
        Self {
            fs,
            queue,
            queued_dirs,
            watcher: None,
            watch_requests: 0,
            find_cancel: Arc::default(),
            host_display,
            server,
            bins: SessionBins::default(),
            keeper: None,
            cancel: CancellationToken::new(),
            jobs: TaskTracker::new(),
        }
    }

    /// Before anything is deleted or transferred.
    fn use_bins(&mut self, bins: SessionBins) {
        self.queue.set_recycle_overwritten(bins.overwritten.clone());
        self.bins = bins;
    }

    fn start_job(&self) -> SessionJob {
        SessionJob {
            fs: Arc::clone(&self.fs),
            server: self.server.clone(),
            bins: self.bins.clone(),
            cancel: self.cancel.child_token(),
            _running: self.jobs.token(),
        }
    }

    /// Cancels everything and then closes the connection. Nothing connects again after that.
    async fn close(self) {
        drop(self.watcher);
        self.cancel.cancel();
        if let Some(token) = self.find_cancel.lock().await.take() {
            token.cancel();
        }
        self.jobs.close();
        let _ = tokio::join!(
            self.queue.close_and_wait(STOP_LIMIT),
            tokio::time::timeout(STOP_LIMIT, self.jobs.wait()),
        );
        if let Some(keeper) = self.keeper {
            let last = tokio::spawn(async move { keeper.close(&self.queue).await });
            let _ = tokio::time::timeout(CLOSE_LIMIT, last).await;
        }
        let _ = tokio::time::timeout(CLOSE_LIMIT, self.fs.close()).await;
    }
}

#[derive(Default)]
struct Sessions {
    open: HashMap<Uuid, SessionRuntime>,
    /// Attempts to connect that are still running. Cancelled when the tab gives them up.
    connecting: HashMap<Uuid, CancellationToken>,
    sync_runs: SyncRuns,
    command_runs: CommandRuns,
    remote_works: RemoteWorks,
    clipboard: ClipboardFiles,
    saved_queues: SavedQueues,
}

impl Deref for Sessions {
    type Target = HashMap<Uuid, SessionRuntime>;

    fn deref(&self) -> &Self::Target {
        &self.open
    }
}

impl DerefMut for Sessions {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.open
    }
}

/// Every command needs it. While it is locked, nothing may wait for a server, the disk or the user,
/// not even by writing to the log or by dropping something that has files or connections: all other
/// tabs would wait as well.
type SessionMap = Arc<Mutex<Sessions>>;
/// Items of a queue that are directories.
type QueuedDirs = Arc<StdMutex<HashSet<Uuid>>>;
type UserNames = Arc<StdMutex<HashMap<(String, u16), String>>>;

struct GuiHostKeyVerifier {
    known_hosts: Arc<KnownHostsStore>,
    event_tx: mpsc::UnboundedSender<AppEvent>,
    ctx: egui::Context,
    /// User names typed during login, by host and port (a tunnel asks for its own).
    user_names: UserNames,
}

#[async_trait]
impl HostKeyVerifier for GuiHostKeyVerifier {
    async fn verify(&self, info: &HostKeyInfo) -> HostKeyDecision {
        let mut status = self.known_hosts.check(info);
        if status != HostKeyStatus::Trusted {
            // The key may have been accepted in another window meanwhile.
            if let Ok(saved) = KnownHostsStore::load(self.known_hosts.path()) {
                let saved = saved.check(info);
                if status == HostKeyStatus::Unknown || saved == HostKeyStatus::Trusted {
                    status = saved;
                }
            }
        }
        let previous_fingerprint = match status {
            HostKeyStatus::Trusted => return HostKeyDecision::AcceptOnce,
            HostKeyStatus::Mismatch {
                expected_fingerprint,
            } => Some(expected_fingerprint),
            HostKeyStatus::Unknown => None,
        };
        let (tx, rx) = oneshot::channel();
        let _ = self.event_tx.send(AppEvent::HostKeyRequest(HostKeyPrompt {
            info: info.clone(),
            previous_fingerprint,
            responder: tx,
        }));
        self.ctx.request_repaint();
        let decision = rx.await.unwrap_or(HostKeyDecision::Reject);
        if decision == HostKeyDecision::AcceptAndSave {
            if let Err(e) = self.known_hosts.trust(info) {
                let message =
                    format!("The host key of {} is not saved, it is trusted only now: {e}", info.host);
                send_log(&self.event_tx, &self.ctx, LogLevel::Error, message);
            }
        }
        decision
    }

    async fn prompt_credentials(&self, request: &AuthPromptRequest) -> Option<Vec<String>> {
        let (tx, rx) = oneshot::channel();
        let _ = self.event_tx.send(AppEvent::AuthRequest(AuthPrompt {
            answers: vec![String::new(); request.fields.len()],
            request: request.clone(),
            just_opened: true,
            responder: tx,
        }));
        self.ctx.request_repaint();
        let answers = rx.await.ok().flatten();
        if request.kind == AuthPromptKind::UserName {
            if let (Some([name]), Ok(mut names)) = (answers.as_deref(), self.user_names.lock()) {
                names.insert((request.host.clone(), request.port), name.clone());
            }
        }
        answers
    }
}

/// The file is used even when it cannot be read now: accepted keys are saved there, or it is told
/// that they are not.
fn open_known_hosts(path: PathBuf, ev_tx: &mpsc::UnboundedSender<AppEvent>) -> KnownHostsStore {
    let (known_hosts, failure) = KnownHostsStore::load_or_empty(path);
    if let Some(e) = failure {
        let message = format!(
            "The trusted host keys could not be loaded, so you will be asked about the keys of all \
             servers again. {e}"
        );
        write_file_log_line(LogLevel::Error, &message);
        let _ = ev_tx.send(AppEvent::Log {
            level: LogLevel::Error,
            message,
        });
    }
    known_hosts
}

pub fn spawn_backend(
    rt: &tokio::runtime::Runtime,
    ctx: egui::Context,
    edited: EditedFiles,
    saved_queues: SavedQueues,
) -> (
    mpsc::UnboundedSender<UiCommand>,
    mpsc::UnboundedReceiver<AppEvent>,
) {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<UiCommand>();
    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<AppEvent>();

    let known_hosts = Arc::new(open_known_hosts(KnownHostsStore::default_path(), &ev_tx));

    let sessions = Sessions {
        saved_queues,
        ..Default::default()
    };
    let sessions: SessionMap = Arc::new(Mutex::new(sessions));
    let fg_transfers: ForegroundHandleMap = Arc::new(Mutex::new(HashMap::new()));

    rt.spawn(async move {
        // At the first command, because the visual audit gives none, and has to leave the files of
        // the user alone.
        let mut cleans_up = !cfg!(test);
        while let Some(cmd) = cmd_rx.recv().await {
            if std::mem::take(&mut cleans_up) {
                let clipboard = sessions.lock().await.clipboard.clone();
                tokio::task::spawn_blocking(move || clipboard.remove_left_behind());
            }
            let sessions_c = sessions.clone();
            let fg_c = fg_transfers.clone();
            let ev_tx_c = ev_tx.clone();
            let ctx_c = ctx.clone();
            let kh_c = known_hosts.clone();
            let ed_c = edited.clone();

            tokio::spawn(async move {
                handle_command(cmd, sessions_c, fg_c, kh_c, ed_c, ev_tx_c.clone(), ctx_c.clone())
                    .await;
                ctx_c.request_repaint();
            });
        }
    });

    (cmd_tx, ev_rx)
}

pub(crate) fn send_log(
    tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
    level: LogLevel,
    msg: impl Into<String>,
) {
    let message = msg.into();
    write_file_log_line(level, &message);
    let _ = tx.send(AppEvent::Log { level, message });
    ctx.request_repaint();
}

/// Tells what is waited for when `work` takes long.
async fn tell_if_slow<T>(
    work: impl Future<Output = T>,
    message: String,
    tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) -> T {
    let mut work = std::pin::pin!(work);
    tokio::select! {
        biased;
        result = &mut work => return result,
        _ = tokio::time::sleep(SILENCE_LIMIT) => send_log(tx, ctx, LogLevel::Info, message),
    }
    work.await
}

fn filter_subdirs(entries: &[RemoteEntry]) -> Vec<RemoteEntry> {
    let mut subdirs: Vec<RemoteEntry> = entries
        .iter()
        .filter(|e| e.is_dir() && e.name != "." && e.name != "..")
        .cloned()
        .collect();
    subdirs.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    subdirs
}

const MAX_EDITOR_TEXT_BYTES: usize = 16 * 1024 * 1024;

/// Reads the text of a file for the internal editor. The flag tells that the file goes on after it.
async fn read_editor_bytes<R: AsyncRead + Unpin + Send>(
    reader: R,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    reader
        .take((MAX_EDITOR_TEXT_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .await?;
    let truncated = buf.len() > MAX_EDITOR_TEXT_BYTES;
    if truncated {
        buf.truncate(MAX_EDITOR_TEXT_BYTES);
        // Half a character at the cut would make UTF-8 look like another encoding.
        if let Err(e) = std::str::from_utf8(&buf) {
            if e.error_len().is_none() {
                buf.truncate(e.valid_up_to());
            }
        }
    }
    Ok((buf, truncated))
}

fn log_truncated(tx: &mpsc::UnboundedSender<AppEvent>, ctx: &egui::Context, path: &str) {
    send_log(
        tx,
        ctx,
        LogLevel::Warn,
        format!("File {path} exceeds 16 MB; opened truncated preview, read-only."),
    );
}

/// Session now open in the tab. With `expected`, only when it is a session of that server: the
/// tab may have been used for another one since a document was opened or the user was asked.
fn find_session<'a>(
    sessions: &'a HashMap<Uuid, SessionRuntime>,
    tab_id: Uuid,
    expected: Option<&ServerIdentity>,
) -> Result<&'a SessionRuntime, NoSession> {
    let session = sessions.get(&tab_id).ok_or(NoSession::NotConnected)?;
    match expected {
        Some(expected) if *expected != session.server => Err(NoSession::OtherServer {
            expected: expected.clone(),
            session: session.server.clone(),
        }),
        _ => Ok(session),
    }
}

/// Tells that a command was not done.
fn refuse(tx: &mpsc::UnboundedSender<AppEvent>, ctx: &egui::Context, failure: NoSession) {
    write_file_log_line(LogLevel::Error, &format!("Nothing was done: {failure}"));
    let _ = tx.send(AppEvent::CommandRefused { failure });
    ctx.request_repaint();
}

async fn editor_session(
    sessions: &SessionMap,
    tab_id: Uuid,
    expected: Option<&ServerIdentity>,
) -> Result<(Arc<dyn RemoteFileSystem>, ServerIdentity), NoSession> {
    let guard = sessions.lock().await;
    let session = find_session(&guard, tab_id, expected)?;
    Ok((session.fs.clone(), session.server.clone()))
}

/// Like [`editor_session`], for work that the session waits for when it is closed.
async fn session_job(
    sessions: &SessionMap,
    tab_id: Uuid,
    expected: Option<&ServerIdentity>,
) -> Result<SessionJob, NoSession> {
    let guard = sessions.lock().await;
    find_session(&guard, tab_id, expected).map(SessionRuntime::start_job)
}

/// Like [`session_job`], but tells when there is none for the command.
async fn job_or_refuse(
    sessions: &SessionMap,
    tab_id: Uuid,
    expected: Option<&ServerIdentity>,
    tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) -> Option<SessionJob> {
    let job = session_job(sessions, tab_id, expected).await;
    job.map_err(|failure| refuse(tx, ctx, failure)).ok()
}

/// Gives up what the tab has: a session or an attempt to connect. Returns whether there was a
/// session. `next` is a new attempt to connect.
async fn close_session(
    sessions: &SessionMap,
    edited: &EditedFiles,
    tab_id: Uuid,
    next: Option<CancellationToken>,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
) -> bool {
    let closed = {
        let mut guard = sessions.lock().await;
        let previous = match next {
            Some(attempt) => guard.connecting.insert(tab_id, attempt),
            None => guard.connecting.remove(&tab_id),
        };
        if let Some(attempt) = previous {
            attempt.cancel();
        }
        // First, so that a file saved now does not open the session again.
        edited.session_closed(tab_id);
        guard.remove(&tab_id)
    };
    edited.forget_unused(tab_id);
    let Some(session) = closed else {
        return false;
    };
    let queue = Arc::clone(&session.queue);
    session.close().await;
    let guard = sessions.lock().await;
    if !guard.contains_key(&tab_id) {
        let mut items = queue.snapshot();
        for item in &mut items {
            // It could not be stopped in time, but nothing can become of it any more.
            if is_unfinished(item.status) {
                item.status = TransferStatus::Cancelled;
            }
            item.reconnecting = None;
        }
        let _ = ev_tx.send(AppEvent::QueueUpdated { tab_id, items });
    }
    true
}

async fn close_all_sessions(
    sessions: &SessionMap,
    edited: &EditedFiles,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
) {
    let tabs: Vec<Uuid> = {
        let guard = sessions.lock().await;
        guard.keys().chain(guard.connecting.keys()).copied().collect()
    };
    let mut closing = tokio::task::JoinSet::new();
    for tab_id in tabs {
        let (sessions, edited, ev_tx) = (sessions.clone(), edited.clone(), ev_tx.clone());
        closing.spawn(async move {
            close_session(&sessions, &edited, tab_id, None, &ev_tx).await;
        });
    }
    closing.join_all().await;
}

pub(crate) fn is_unfinished(status: TransferStatus) -> bool {
    matches!(
        status,
        TransferStatus::Pending | TransferStatus::Running | TransferStatus::Paused
    )
}

/// Queue of a session, with its directories, that reports to the window.
fn open_queue(
    sessions: &SessionMap,
    fs: &Arc<dyn RemoteFileSystem>,
    tab_id: Uuid,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) -> (Arc<TransferQueue>, QueuedDirs) {
    let (events, received) = mpsc::unbounded_channel();
    let queue = Arc::new(TransferQueue::new(3, Some(events)));
    queue.set_overwrite_prompt(Some(make_overwrite_prompt(
        tab_id,
        OverwritePromptKind::Transfer,
        ev_tx.clone(),
        ctx.clone(),
    )));
    let (notice_tx, notice_ctx) = (ev_tx.clone(), ctx.clone());
    queue.set_session_notice(Some(Arc::new(move |notice| {
        send_log(&notice_tx, &notice_ctx, LogLevel::Warn, notice);
    })));
    let dirs = QueuedDirs::default();
    let forward = QueueEvents {
        queue: Arc::downgrade(&queue),
        dirs: Arc::clone(&dirs),
        fs: Arc::downgrade(fs),
        sessions: sessions.clone(),
        tab_id,
        ev_tx: ev_tx.clone(),
        ctx: ctx.clone(),
    };
    tokio::spawn(forward.run(received));
    (queue, dirs)
}

/// Passes events of a queue to the window. Keeps neither the queue nor the connection.
struct QueueEvents {
    queue: Weak<TransferQueue>,
    dirs: QueuedDirs,
    fs: Weak<dyn RemoteFileSystem>,
    sessions: SessionMap,
    tab_id: Uuid,
    ev_tx: mpsc::UnboundedSender<AppEvent>,
    ctx: egui::Context,
}

impl QueueEvents {
    async fn run(self, mut received: mpsc::UnboundedReceiver<QueueItemSnapshot>) {
        while let Some(item) = received.recv().await {
            let Some(queue) = self.queue.upgrade() else {
                break;
            };
            self.show(&queue, &item).await;
            if self.has_no_files(&queue, &item) {
                let is_dir = self.is_dir(&item);
                log_skipped(&item.source, is_dir, &self.ev_tx, &self.ctx);
                if !is_dir {
                    // Nothing has changed.
                    continue;
                }
            }
            let is_over = matches!(
                item.status,
                TransferStatus::Completed | TransferStatus::Failed | TransferStatus::Cancelled
            );
            // Also what has failed may have changed something before that.
            if item.status == TransferStatus::Completed || (is_over && item.bytes_transferred > 0) {
                drop(queue);
                self.refresh(&item).await;
            }
            self.ctx.request_repaint();
        }
    }

    async fn show(&self, queue: &Arc<TransferQueue>, item: &QueueItemSnapshot) {
        let tally = self.tally(queue, item);
        let guard = self.sessions.lock().await;
        let shown = guard.get(&self.tab_id);
        if shown.is_some_and(|session| !Arc::ptr_eq(&session.queue, queue)) {
            // The tab has another session by now.
            return;
        }
        if let Some(keeper) = shown.and_then(|session| session.keeper.as_ref()) {
            keeper.item_changed(item);
        }
        if let Some(tally) = tally {
            let _ = self.ev_tx.send(AppEvent::QueueItemEnded {
                tab_id: self.tab_id,
                item_id: item.id,
                tally,
            });
        }
        let _ = self.ev_tx.send(AppEvent::QueueUpdated {
            tab_id: self.tab_id,
            items: queue.snapshot(),
        });
    }

    fn is_dir(&self, item: &QueueItemSnapshot) -> bool {
        self.dirs.lock().is_ok_and(|dirs| dirs.contains(&item.id))
    }

    /// Whether nothing was transferred, because of the mask or because it exists already. A
    /// directory can also be empty.
    fn has_no_files(&self, queue: &TransferQueue, item: &QueueItemSnapshot) -> bool {
        item.status == TransferStatus::Completed && queue.files_transferred(item.id) == Some(0)
    }

    /// `None` unless the item has just been completed or has failed.
    fn tally(&self, queue: &TransferQueue, item: &QueueItemSnapshot) -> Option<TransferTally> {
        let is_dir = self.is_dir(item);
        if item.status == TransferStatus::Completed {
            return Some(TransferTally {
                files: u64::from(!is_dir && !self.has_no_files(queue, item)),
                folders: u64::from(is_dir),
                ..Default::default()
            });
        }
        if item.status != TransferStatus::Failed {
            return None;
        }
        let error = item.error.clone().unwrap_or_default();
        let mut failed = queue.failed_files(item.id);
        let files = queue.files_transferred(item.id);
        if failed.is_empty() {
            failed.push((item.source.clone(), error));
        }
        log_failed_files(&failed);
        Some(TransferTally {
            files: files.unwrap_or(0),
            folders: 0,
            at_least: is_dir && files.is_none(),
            failed,
        })
    }

    async fn refresh(&self, item: &QueueItemSnapshot) {
        let is = |start: &str| item.direction.starts_with(start);
        let refresh_remote = is("Upload") || is("Move") || is("Delete Remote");
        let refresh_local = is("Download") || is("Move") || is("Delete Local");
        if item.status == TransferStatus::Completed {
            if is("Upload") {
                xml_log_action("upload", &item.source, Some(&item.destination), true, None);
            } else if is("Download") {
                xml_log_action("download", &item.source, Some(&item.destination), true, None);
            }
        }
        if let Some(fs) = self.fs.upgrade().filter(|_| refresh_remote) {
            refresh_if_still_open(&self.sessions, &fs, self.tab_id, &self.ev_tx).await;
        }
        if refresh_local || refresh_remote {
            let _ = self.ev_tx.send(AppEvent::TransferCompleted {
                tab_id: self.tab_id,
                refresh_local,
                refresh_remote,
            });
        }
    }
}

/// A transfer that the user has cancelled ends without an error. If it could not put everything back
/// as it was, the user has to know that nevertheless.
fn tell_what_was_left(
    progress: &TransferProgress,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    if let Some(note) = progress.error.as_ref().filter(|_| progress.status == TransferStatus::Cancelled) {
        let message = format!("{} was cancelled. {note}", progress.source);
        send_log(ev_tx, ctx, LogLevel::Error, message);
    }
}

fn log_failed_files(failed: &[(String, String)]) {
    for (path, reason) in failed {
        write_file_log_line(LogLevel::Error, &format!("Not transferred: {path}: {reason}"));
    }
}

/// Tells that no file was transferred. Otherwise it would look as if the program had ignored what the
/// user has chosen.
fn log_skipped(
    source: &str,
    is_dir: bool,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let message = if is_dir {
        format!("No files were transferred from {source}")
    } else {
        format!("Skipped {source}")
    };
    send_log(ev_tx, ctx, LogLevel::Info, message);
}

/// What a transfer reads.
struct TransferSource {
    path: String,
    is_dir: bool,
    /// What the user has chosen, if it is a link that leads to this directory.
    link: Option<String>,
}

impl TransferSource {
    /// Asks the server where a link leads to. One that leads nowhere is taken for a file, so that
    /// the transfer tells about it.
    async fn on_server(job: &SessionJob, path: String, is_dir: bool, is_link: bool) -> Self {
        let behind = if is_link {
            job.run(directory_behind_link(job.fs.as_ref(), &path)).await.ok().flatten()
        } else {
            None
        };
        match behind {
            Some(dir) => Self {
                path: dir,
                is_dir: true,
                link: Some(path),
            },
            None => Self {
                path,
                is_dir: is_dir && !is_link,
                link: None,
            },
        }
    }

    /// Like [`on_server`](Self::on_server), for a transfer that gets into the queue after that. The
    /// connection may be in use for long until then. `None` when the session was closed meanwhile.
    async fn for_queue(
        job: &SessionJob,
        path: String,
        is_dir: bool,
        is_link: bool,
        ev_tx: &mpsc::UnboundedSender<AppEvent>,
        ctx: &egui::Context,
    ) -> Option<Self> {
        let message = format!(
            "Waiting for the server to tell where {path} leads to. The transfer gets into the queue \
             after that."
        );
        let asked = Box::pin(Self::on_server(job, path, is_dir, is_link));
        let source = tell_if_slow(asked, message, ev_tx, ctx).await;
        (!job.cancel.is_cancelled()).then_some(source)
    }

    async fn on_this_computer(path: &Path, is_dir: bool) -> Self {
        let is_link = |meta: std::fs::Metadata| meta.is_symlink();
        let is_dir_link = is_dir && tokio::fs::symlink_metadata(path).await.is_ok_and(is_link);
        let path = path.to_string_lossy().into_owned();
        Self {
            link: is_dir_link.then(|| path.clone()),
            path,
            is_dir,
        }
    }

    /// Moving a link to a directory would delete the files in that directory, which others may use.
    /// So they are only copied, and the user is told.
    fn may_be_moved(&self, ev_tx: &mpsc::UnboundedSender<AppEvent>, ctx: &egui::Context) -> bool {
        if let Some(link) = &self.link {
            let message = format!("{link} is a link to a directory, so it is copied and not moved.");
            send_log(ev_tx, ctx, LogLevel::Warn, message);
        }
        self.link.is_none()
    }
}

fn is_dir_task(task: &QueueTaskKind) -> bool {
    matches!(
        task,
        QueueTaskKind::UploadDir { .. }
            | QueueTaskKind::DownloadDir { .. }
            | QueueTaskKind::MoveLocalToRemote { is_dir: true, .. }
            | QueueTaskKind::MoveRemoteToLocal { is_dir: true, .. }
    )
}

/// Adds a transfer to the queue of the tab.
async fn enqueue(
    sessions: &SessionMap,
    (tab_id, server): (Uuid, Option<ServerIdentity>),
    task: QueueTaskKind,
    options: TransferOptions,
    batch: &TransferBatch,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
) -> Result<(), NoSession> {
    let is_dir = is_dir_task(&task);
    let guard = sessions.lock().await;
    let session = find_session(&guard, tab_id, server.as_ref())?;
    {
        // Locked, so that the end of the item is not told before it is known what it is.
        let mut dirs = session.queued_dirs.lock().expect("queued directories lock");
        let fs = Arc::clone(&session.fs);
        let id = session.queue.enqueue_in_batch(fs, task, options, batch);
        if is_dir {
            dirs.insert(id);
        }
    }
    let _ = ev_tx.send(AppEvent::QueueUpdated {
        tab_id,
        items: session.queue.snapshot(),
    });
    Ok(())
}

fn send_open_failed(
    tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
    path: String,
    failure: impl Into<EditorFailure>,
) {
    let failure = failure.into();
    write_file_log_line(LogLevel::Error, &format!("Cannot open {path}: {failure}"));
    let _ = tx.send(AppEvent::EditorOpenFailed { path, failure });
    ctx.request_repaint();
}

async fn write_whole_file(
    fs: &dyn RemoteFileSystem,
    path: &str,
    bytes: &[u8],
) -> Result<(), EditorFailure> {
    let mut writer = fs
        .open_write_sized(path, 0, true, bytes.len() as u64)
        .await
        .map_err(|e| EditorFailure::Other(e.to_string()))?;
    async {
        writer.write_all(bytes).await?;
        writer.flush().await?;
        writer.shutdown().await
    }
    .await
    .map_err(|e: std::io::Error| EditorFailure::Other(e.to_string()))
}

struct SaveTarget {
    is_dir: bool,
    size: u64,
    modified: Option<SystemTime>,
}

/// What is at the path of a document saved under another name. Only a clear answer means that
/// nothing is there.
async fn save_target(
    fs: Option<&dyn RemoteFileSystem>,
    path: &str,
) -> Result<Option<SaveTarget>, EditorFailure> {
    let Some(fs) = fs else {
        return match tokio::fs::metadata(path).await {
            Ok(meta) => Ok(Some(SaveTarget {
                is_dir: meta.is_dir(),
                size: meta.len(),
                modified: meta.modified().ok(),
            })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(EditorFailure::Other(e.to_string())),
        };
    };
    match fs.stat(path).await {
        Ok(entry) => Ok(Some(SaveTarget {
            is_dir: entry.is_dir(),
            size: entry.size,
            modified: entry.modified,
        })),
        Err(CoreError::NotFound(_)) => Ok(None),
        Err(e) => Err(EditorFailure::Other(e.to_string())),
    }
}

/// Asks before Save As replaces a file.
async fn confirm_save_target(
    fs: Option<&dyn RemoteFileSystem>,
    save: &EditorSave,
    size: usize,
    ask: &OverwritePromptFn,
) -> Result<(), EditorFailure> {
    let Some(source) = &save.saved_as_from else {
        return Ok(());
    };
    let Some(target) = save_target(fs, &save.path).await? else {
        return Ok(());
    };
    if target.is_dir {
        return Err(EditorFailure::TargetIsDirectory);
    }
    let query = OverwriteQuery {
        direction: TransferDirection::Upload,
        source_path: source.clone(),
        dest_path: save.path.clone(),
        source_size: size as u64,
        dest_size: target.size,
        source_mtime: None,
        dest_mtime: target.modified,
        dest_unknown: false,
    };
    match ask(query).await {
        OverwriteChoice::Overwrite | OverwriteChoice::OverwriteAll => Ok(()),
        _ => Err(EditorFailure::Declined),
    }
}

/// Returns the file system of a remote document. The target is not opened before everything that
/// speaks against writing has been checked.
async fn save_editor_document(
    sessions: &SessionMap,
    save: &EditorSave,
    ask: &OverwritePromptFn,
) -> Result<Option<Arc<dyn RemoteFileSystem>>, EditorFailure> {
    if save.truncated {
        return Err(EditorFailure::Truncated);
    }
    let bytes = encode_editor_text(&save.content, save.encoding)?;
    match &save.origin {
        DocOrigin::Local => {
            confirm_save_target(None, save, bytes.len(), ask).await?;
            tokio::fs::write(&save.path, &bytes)
                .await
                .map_err(|e| EditorFailure::Other(e.to_string()))?;
            Ok(None)
        }
        DocOrigin::Remote(server) => {
            // Not cancelled when the session is closed, as that would leave a part of the file.
            let job = session_job(sessions, save.tab_id, Some(server)).await?;
            tokio::select! {
                biased;
                _ = job.cancel.cancelled() => return Err(EditorFailure::NotConnected),
                asked = confirm_save_target(Some(job.fs.as_ref()), save, bytes.len(), ask) => asked?,
            }
            if let Some(bin) = &job.bins.overwritten {
                Box::pin(bin.keep(job.fs.as_ref(), &save.path)).await.map_err(|e| {
                    EditorFailure::Other(format!(
                        "the old version could not be put into the recycle bin, so the file was not \
                         written: {e}"
                    ))
                })?;
            }
            write_whole_file(job.fs.as_ref(), &save.path, &bytes).await?;
            Ok(Some(Arc::clone(&job.fs)))
        }
    }
}

/// Reads a file for the internal editor. `expected` is the server of a document that is loaded
/// again, `reload` its id.
async fn read_editor_file(
    sessions: &SessionMap,
    tab_id: Uuid,
    path: &str,
    is_local: bool,
    preferred_encoding: EditorEncoding,
    expected: Option<&ServerIdentity>,
    reload: Option<Uuid>,
) -> Result<EditorFile, EditorFailure> {
    let (reader, origin): (Box<dyn AsyncRead + Unpin + Send>, DocOrigin) = if is_local {
        let file = tokio::fs::File::open(path)
            .await
            .map_err(|e| EditorFailure::Other(e.to_string()))?;
        (Box::new(file), DocOrigin::Local)
    } else {
        let (fs, server) = editor_session(sessions, tab_id, expected).await?;
        let reader = fs
            .open_read(path, 0)
            .await
            .map_err(|e| EditorFailure::Other(e.to_string()))?;
        (reader, DocOrigin::Remote(server))
    };
    let (buf, truncated) = read_editor_bytes(reader)
        .await
        .map_err(|e| EditorFailure::Other(e.to_string()))?;
    let (content, encoding, use_crlf) = decode_editor_bytes(&buf, preferred_encoding);
    Ok(EditorFile {
        tab_id,
        reload,
        origin,
        path: path.to_string(),
        content,
        encoding,
        use_crlf,
        truncated,
    })
}

fn deliver_editor_file(
    tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
    path: String,
    result: Result<EditorFile, EditorFailure>,
) {
    match result {
        Ok(file) => {
            if file.truncated {
                log_truncated(tx, ctx, &path);
            }
            let _ = tx.send(AppEvent::EditorFileLoaded(file));
        }
        Err(e) => send_open_failed(tx, ctx, path, e),
    }
}

/// Passes messages about files in external editors to the window. Does not keep the connection.
fn forward_editor_events(
    sessions: &SessionMap,
    fs: &Arc<dyn RemoteFileSystem>,
    tab_id: Uuid,
    server: &ServerIdentity,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) -> mpsc::UnboundedSender<EditorEvent> {
    let (tx, mut rx) = mpsc::unbounded_channel::<EditorEvent>();
    let (sessions, server, fs) = (sessions.clone(), server.clone(), Arc::downgrade(fs));
    let (ev_tx, ctx) = (ev_tx.clone(), ctx.clone());
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            let level = match &event {
                EditorEvent::UploadWaiting { .. } => LogLevel::Warn,
                event if event.is_error() => LogLevel::Error,
                _ => LogLevel::Info,
            };
            write_file_log_line(level, &event.to_string());
            let uploaded = matches!(event, EditorEvent::Uploaded { .. });
            let _ = ev_tx.send(AppEvent::ExternalEdit {
                tab_id,
                server: server.clone(),
                event,
            });
            ctx.request_repaint();
            if let Some(fs) = fs.upgrade().filter(|_| uploaded) {
                refresh_if_still_open(&sessions, &fs, tab_id, &ev_tx).await;
                ctx.request_repaint();
            }
        }
    });
    tx
}

/// Passes messages of Keep up to Date to the window. A burst of changes loads the listing once.
async fn forward_watch_log(
    mut log: mpsc::UnboundedReceiver<WatchLog>,
    sessions: SessionMap,
    fs: Arc<dyn RemoteFileSystem>,
    tab_id: Uuid,
    ev_tx: mpsc::UnboundedSender<AppEvent>,
    ctx: egui::Context,
) {
    use tokio::time::Instant;
    const QUIET: Duration = Duration::from_millis(500);
    const LONGEST: Duration = Duration::from_secs(5);
    // The first and the last change that the listing does not show yet.
    let mut unseen: Option<(Instant, Instant)> = None;
    loop {
        let refresh_at = unseen.map(|(first, last)| (last + QUIET).min(first + LONGEST));
        let entry = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(refresh_at.unwrap_or_else(Instant::now)),
                if refresh_at.is_some() =>
            {
                unseen = None;
                refresh_if_still_open(&sessions, &fs, tab_id, &ev_tx).await;
                ctx.request_repaint();
                continue;
            }
            entry = log.recv() => entry,
        };
        let line = match entry {
            Some(WatchLog::Error(line)) => {
                write_file_log_line(LogLevel::Error, &line);
                let _ = ev_tx.send(AppEvent::KeepUpToDateError { tab_id, line });
                ctx.request_repaint();
                continue;
            }
            Some(WatchLog::Changed(line)) => {
                let now = Instant::now();
                unseen = Some((unseen.map_or(now, |(first, _)| first), now));
                line
            }
            Some(WatchLog::Info(line)) => line,
            None => break,
        };
        let _ = ev_tx.send(AppEvent::KeepUpToDateLog {
            tab_id,
            line: line.clone(),
        });
        send_log(&ev_tx, &ctx, LogLevel::Info, line);
    }
    if unseen.is_some() {
        refresh_if_still_open(&sessions, &fs, tab_id, &ev_tx).await;
        ctx.request_repaint();
    }
}

/// What Keep up to Date is going to watch.
struct WatchedDirs {
    local_root: PathBuf,
    remote_root: String,
    options: SyncOptions,
}

/// Starts to keep a remote directory up to date, or stops it when nothing is `wanted`.
async fn toggle_watcher(
    sessions: &SessionMap,
    tab_id: Uuid,
    server: Option<&ServerIdentity>,
    wanted: Option<WatchedDirs>,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let report = |level, message: String| {
        let line = message.clone();
        let _ = ev_tx.send(AppEvent::KeepUpToDateLog { tab_id, line });
        send_log(ev_tx, ctx, level, message);
    };
    // With the sessions locked, so that the last message is about the last change.
    let tell = |active| {
        let _ = ev_tx.send(AppEvent::KeepUpToDateState { tab_id, active });
    };
    let begun = {
        let mut guard = sessions.lock().await;
        let job = find_session(&guard, tab_id, server).map(SessionRuntime::start_job);
        if job.is_err() {
            tell(guard.get(&tab_id).is_some_and(|session| session.watcher.is_some()));
        } else if wanted.is_none() {
            tell(false);
        }
        job.map(|job| {
            let previous = guard.get_mut(&tab_id).map(|session| {
                session.watch_requests += 1;
                (session.watch_requests, session.watcher.take())
            });
            (job, previous.unwrap_or_default())
        })
    };
    let (job, (request, previous)) = match begun {
        Ok(begun) => begun,
        // There is nothing to stop.
        Err(_) if wanted.is_none() => return,
        Err(e) => return refuse(ev_tx, ctx, e),
    };
    drop(previous);
    let Some(wanted) = wanted else {
        return report(LogLevel::Info, "Stopped Keep Remote Directory up to Date.".into());
    };

    let (log, received) = mpsc::unbounded_channel::<WatchLog>();
    let fs = Arc::clone(&job.fs);
    tokio::spawn(forward_watch_log(
        received,
        sessions.clone(),
        Arc::clone(&fs),
        tab_id,
        ev_tx.clone(),
        ctx.clone(),
    ));
    let hooks = SyncHooks {
        recycle_deleted: job.bins.deleted.clone(),
        recycle_overwritten: job.bins.overwritten.clone(),
        ..Default::default()
    };
    let bin = job.bins.any();
    // Opens the directory, which can take long when it is in the network.
    let start = tokio::task::spawn_blocking(move || {
        let WatchedDirs {
            local_root,
            remote_root,
            mut options,
        } = wanted;
        options.remote_bin = bin;
        KeepUpToDateWatcher::start_with_hooks(
            fs,
            local_root,
            remote_root,
            options,
            Some(log),
            hooks,
        )
    });
    let started = job.run(async {
        let started = start.await;
        started.unwrap_or_else(|e| Err(CoreError::Io(std::io::Error::other(e))))
    });
    let started = started.await;

    let mut guard = sessions.lock().await;
    let session = guard.get_mut(&tab_id).filter(|session| {
        Arc::ptr_eq(&session.fs, &job.fs) && session.watch_requests == request
    });
    let Some(session) = session else {
        // Closed, stopped or started again meanwhile. The watcher is dropped after this.
        drop(guard);
        return;
    };
    let result = started.map(|watcher| session.watcher = Some(watcher));
    tell(result.is_ok());
    drop(guard);
    match result {
        Ok(()) => report(LogLevel::Success, "Enabled Keep Remote Directory up to Date.".into()),
        Err(e) => report(LogLevel::Error, format!("Failed to start watcher: {e}")),
    }
}

/// A transfer that the user watches.
struct ForegroundJob {
    item_id: Uuid,
    direction: TransferDirection,
    source: String,
    destination: String,
    is_dir: bool,
    delete_source: bool,
    options: TransferOptions,
}

impl ForegroundJob {
    /// Returns the number of transferred files.
    async fn run(
        &self,
        job: &SessionJob,
        progress: &mpsc::UnboundedSender<TransferProgress>,
        hooks: TransferHooks,
    ) -> CoreResult<u64> {
        let (fs, tx, cancel) = (&job.fs, Some(progress), job.cancel.clone());
        let options = &self.options;
        if let Some(left) = hooks.rest.as_ref().and_then(|rest| rest.take_remaining()) {
            let fs = Arc::clone(fs);
            return TransferEngine::continue_transfer(
                fs,
                left,
                options,
                self.item_id,
                tx,
                cancel,
                hooks,
            )
            .await
            .map(|summary| {
                // Of a file that was moved, perhaps only the source was left to be deleted.
                let is_moved = !self.is_dir && summary.skipped == 0;
                summary.files_transferred.max(u64::from(is_moved))
            });
        }
        if self.is_dir {
            let fs = Arc::clone(fs);
            let (source, target) = (self.source.as_str(), self.destination.as_str());
            let (local_source, local_target) = (Path::new(source), Path::new(target));
            let summary = match (self.direction, self.delete_source) {
                (TransferDirection::Upload, true) => {
                    TransferEngine::move_dir_local_to_remote_with_hooks(
                        fs,
                        local_source,
                        target,
                        options,
                        tx,
                        cancel,
                        hooks,
                    )
                    .await
                }
                (TransferDirection::Upload, false) => {
                    TransferEngine::upload_dir_recursive_with_hooks(
                        fs,
                        local_source,
                        target,
                        options,
                        tx,
                        cancel,
                        hooks,
                    )
                    .await
                }
                (TransferDirection::Download, true) => {
                    TransferEngine::move_dir_remote_to_local_with_hooks(
                        fs,
                        source,
                        local_target,
                        options,
                        tx,
                        cancel,
                        hooks,
                    )
                    .await
                }
                (TransferDirection::Download, false) => {
                    TransferEngine::download_dir_recursive_with_hooks(
                        fs,
                        source,
                        local_target,
                        options,
                        tx,
                        cancel,
                        hooks,
                    )
                    .await
                }
            };
            return summary.map(|summary| summary.files_transferred);
        }
        let (fs, id) = (fs.as_ref(), self.item_id);
        let (source, target) = (self.source.as_str(), self.destination.as_str());
        let outcome = match (self.direction, self.delete_source) {
            (TransferDirection::Upload, true) => {
                TransferEngine::move_file_local_to_remote_with_hooks(
                    fs,
                    Path::new(source),
                    target,
                    options,
                    id,
                    tx,
                    cancel,
                    hooks,
                )
                .await
            }
            (TransferDirection::Upload, false) => {
                TransferEngine::upload_file_with_hooks(
                    fs,
                    Path::new(source),
                    target,
                    options,
                    id,
                    tx,
                    cancel,
                    hooks,
                )
                .await
            }
            (TransferDirection::Download, true) => {
                TransferEngine::move_file_remote_to_local_with_hooks(
                    fs,
                    source,
                    Path::new(target),
                    options,
                    id,
                    tx,
                    cancel,
                    hooks,
                )
                .await
            }
            (TransferDirection::Download, false) => {
                TransferEngine::download_file_with_hooks(
                    fs,
                    source,
                    Path::new(target),
                    options,
                    id,
                    tx,
                    cancel,
                    hooks,
                )
                .await
            }
        };
        let is_done = |o| matches!(o, rscp_core::FileTransferOutcome::Transferred(_));
        outcome.map(|outcome| u64::from(is_done(outcome)))
    }

    fn tally(&self, result: CoreResult<u64>) -> (TransferTally, ForegroundEnd) {
        let mut tally = TransferTally::default();
        let end = match result {
            Ok(files) => {
                tally.files = files;
                ForegroundEnd::Finished
            }
            Err(CoreError::Cancelled) => ForegroundEnd::Cancelled,
            Err(CoreError::SomeFilesFailed {
                transferred,
                failed,
            }) => {
                tally.files = transferred;
                tally.failed = failed;
                ForegroundEnd::Finished
            }
            Err(e) => {
                tally.at_least = self.is_dir;
                tally.failed.push((self.source.clone(), e.to_string()));
                if e.ends_transfer() {
                    ForegroundEnd::Hopeless
                } else {
                    ForegroundEnd::Finished
                }
            }
        };
        (tally, end)
    }
}

/// While a transfer waits for the connection between two files, its progress is about none of them.
/// Then the last file stays, so that it does not look as if everything began again.
fn keep_file(last: Option<&TransferProgress>, next: TransferProgress) -> TransferProgress {
    match last {
        Some(last) if next.item_id.is_nil() => TransferProgress {
            item_id: last.item_id,
            source: last.source.clone(),
            destination: last.destination.clone(),
            bytes_transferred: last.bytes_transferred,
            total_bytes: last.total_bytes,
            ..next
        },
        _ => next,
    }
}

/// Work that the window only has to know about as long as it goes on. However it ends, also by a
/// panic, the window gets to know it.
struct OtherWork<'a> {
    ev_tx: &'a mpsc::UnboundedSender<AppEvent>,
    ctx: &'a egui::Context,
}

impl<'a> OtherWork<'a> {
    fn begin(ev_tx: &'a mpsc::UnboundedSender<AppEvent>, ctx: &'a egui::Context) -> Self {
        let _ = ev_tx.send(AppEvent::OtherWorkBegun);
        ctx.request_repaint();
        Self { ev_tx, ctx }
    }
}

impl Drop for OtherWork<'_> {
    fn drop(&mut self) {
        let _ = self.ev_tx.send(AppEvent::OtherWorkEnded);
        self.ctx.request_repaint();
    }
}

/// Whether nothing is there any more, e.g. as it was deleted twice. When a drive was removed,
/// everything on it seems to be missing, so the directory has to be there.
async fn is_gone(path: &Path) -> bool {
    let is_missing = |e: std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let Some(dir) = path.parent() else {
        return false;
    };
    tokio::fs::symlink_metadata(path).await.is_err_and(is_missing)
        && tokio::fs::metadata(dir).await.is_ok()
}

/// Deletes the items one after another, and shows from time to time what is left. The user may be in
/// another directory by then, so the window lists the one that it shows.
async fn delete_local(
    tab_id: Uuid,
    items: Vec<(PathBuf, bool)>,
    use_trash: bool,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let _work = OtherWork::begin(ev_tx, ctx);
    let refresh = || {
        let _ = ev_tx.send(AppEvent::TransferCompleted {
            tab_id,
            refresh_local: true,
            refresh_remote: false,
        });
        ctx.request_repaint();
    };
    let mut shown = Instant::now();
    if items.len() > 1 {
        let message = format!("Deleting {} local items", items.len());
        send_log(ev_tx, ctx, LogLevel::Info, message);
    }
    for (path, is_dir) in items {
        if shown.elapsed() >= SILENCE_LIMIT {
            refresh();
            shown = Instant::now();
        }
        let result: Result<(), String> = if use_trash {
            let path = path.clone();
            tokio::task::spawn_blocking(move || rscp_win_shell::move_to_trash(&path))
                .await
                .map_err(|e| format!("Trash task failed: {e}"))
                .and_then(|r| r.map_err(|e| e.to_string()))
        } else if is_dir {
            tokio::fs::remove_dir_all(&path).await.map_err(|e| e.to_string())
        } else {
            tokio::fs::remove_file(&path).await.map_err(|e| e.to_string())
        };
        if let Err(e) = result {
            if !is_gone(&path).await {
                let message = format!("Delete local failed: {}: {e}", path.display());
                send_log(ev_tx, ctx, LogLevel::Error, message);
            }
        }
    }
    refresh();
}

/// Name in the XML log.
fn relocate_action(op: RelocateOp) -> &'static str {
    match op {
        RelocateOp::Rename => "mv",
        RelocateOp::Duplicate => "cp",
    }
}

/// Runs one user action that renames, moves or duplicates files.
#[allow(clippy::too_many_arguments)]
async fn relocate_and_report(
    fs: &dyn RemoteFileSystem,
    cancel: &CancellationToken,
    op: RelocateOp,
    tab_id: Uuid,
    items: &[(String, String)],
    is_remote: bool,
    bin: Option<&RecycleBin>,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) -> Relocated {
    let kind = OverwritePromptKind::Relocate {
        op,
        many: items.len() > 1,
    };
    let prompt = make_overwrite_prompt(tab_id, kind, ev_tx.clone(), ctx.clone());
    let mut report = |from: &str, to: &str, result: Result<(), RelocateFailure>, rest: usize| {
        if is_remote {
            let error = result.as_ref().err().map(|e| e.to_string());
            let action = relocate_action(op);
            xml_log_action(action, from, Some(to), result.is_ok(), error.as_deref());
        }
        match result {
            Ok(()) if op == RelocateOp::Duplicate => send_log(
                ev_tx,
                ctx,
                LogLevel::Success,
                format!("Duplicated {from} -> {to}"),
            ),
            Ok(()) => {}
            Err(failure) => {
                write_file_log_line(LogLevel::Error, &format!("{op:?} {from} -> {to}: {failure}"));
                let _ = ev_tx.send(AppEvent::RelocateFailed {
                    op,
                    from: from.to_string(),
                    to: to.to_string(),
                    failure,
                    not_processed: rest,
                });
                ctx.request_repaint();
            }
        }
    };
    let relocated = relocate(fs, op, items, &prompt, bin, cancel, &mut report).await;
    for (old, new) in &relocated.recycled {
        xml_log_action("mv", old, Some(new), true, None);
        send_log(ev_tx, ctx, LogLevel::Info, format!("Moved {old} to {new}"));
    }
    relocated
}

fn is_open(sessions: &Sessions, tab_id: Uuid, fs: &Arc<dyn RemoteFileSystem>) -> bool {
    sessions.get(&tab_id).is_some_and(|s| Arc::ptr_eq(&s.fs, fs))
}

/// Shows the listing in the tab, unless it has another session by now: what the user does with these
/// files would be done on the wrong server.
async fn show_listing(
    sessions: &SessionMap,
    fs: &Arc<dyn RemoteFileSystem>,
    tab_id: Uuid,
    path: String,
    entries: Vec<RemoteEntry>,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
) {
    let guard = sessions.lock().await;
    if !is_open(&guard, tab_id, fs) {
        return;
    }
    let _ = ev_tx.send(AppEvent::RemoteTreeLoaded {
        tab_id,
        parent: path.clone(),
        subdirs: filter_subdirs(&entries),
    });
    let _ = ev_tx.send(AppEvent::RemoteListing {
        tab_id,
        path,
        entries,
    });
}

/// For work that can take long: the tab may show another server by now, and its panel must not get
/// the listing of this one.
async fn refresh_if_still_open(
    sessions: &SessionMap,
    fs: &Arc<dyn RemoteFileSystem>,
    tab_id: Uuid,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
) {
    let still_open = {
        let guard = sessions.lock().await;
        is_open(&guard, tab_id, fs)
    };
    if !still_open {
        return;
    }
    let cwd = fs.pwd().await.unwrap_or_else(|_| "/".into());
    if let Ok(entries) = fs.list_dir(&cwd).await {
        show_listing(sessions, fs, tab_id, cwd, entries, ev_tx).await;
    }
}

/// Creates `link_path`. When it replaces an existing link, the old one is removed only once the
/// new one exists, so a failure never leaves the user without a link.
async fn replace_symlink(
    fs: &dyn RemoteFileSystem,
    target: &str,
    link_path: &str,
    replaces: Option<&str>,
) -> rscp_core::CoreResult<()> {
    let Some(old) = replaces else {
        return fs.symlink(target, link_path).await;
    };
    if old != link_path {
        fs.symlink(target, link_path).await?;
        return fs.remove_file(old).await;
    }
    let tmp = format!("{link_path}.{}.rscplink", Uuid::new_v4().simple());
    fs.symlink(target, &tmp).await?;
    if let Err(e) = fs.remove_file(old).await {
        let _ = fs.remove_file(&tmp).await;
        return Err(e);
    }
    fs.rename(&tmp, link_path, false).await
}

/// Tells that the tab could not be connected, unless it does something else by now.
async fn report_failed_login(
    sessions: &SessionMap,
    tab_id: Uuid,
    attempt: &CancellationToken,
    error: String,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
) {
    let mut guard = sessions.lock().await;
    if !attempt.is_cancelled() {
        guard.connecting.remove(&tab_id);
        let _ = ev_tx.send(AppEvent::ConnectFailed { tab_id, error });
    }
}

async fn handle_command(
    cmd: UiCommand,
    sessions: SessionMap,
    fg_transfers: ForegroundHandleMap,
    known_hosts: Arc<KnownHostsStore>,
    edited: EditedFiles,
    ev_tx: mpsc::UnboundedSender<AppEvent>,
    ctx: egui::Context,
) {
    match cmd {
        UiCommand::Connect {
            tab_id,
            config,
            site_id,
        } => {
            let host_display = if config.protocol == Protocol::Local {
                config.host.clone()
            } else {
                format!("{}:{}", config.host, config.port)
            };
            send_log(
                &ev_tx,
                &ctx,
                LogLevel::Info,
                format!("Connecting to {} ({host_display})...", config.protocol),
            );
            let attempt = CancellationToken::new();
            let next = Some(attempt.clone());
            close_session(&sessions, &edited, tab_id, next, &ev_tx).await;
            let user_names = UserNames::default();
            let verifier: Arc<dyn HostKeyVerifier> = Arc::new(GuiHostKeyVerifier {
                known_hosts: Arc::clone(&known_hosts),
                event_tx: ev_tx.clone(),
                ctx: ctx.clone(),
                user_names: user_names.clone(),
            });
            let connected = tokio::select! {
                biased;
                _ = attempt.cancelled() => return,
                connected =
                    connect_session_with_known_hosts(&config, verifier, Some(known_hosts)) => connected,
            };
            match connected {
                Ok(fs) => {
                    let bins = SessionBins::of(&config);
                    let first = async {
                        let pwd = fs.pwd().await.unwrap_or_else(|_| "/".to_string());
                        let security_info = fs.security_info().await;
                        let entries = fs.list_dir(&pwd).await;
                        let has_failed = entries.is_err() && config.protocol == Protocol::S3;
                        let root_entries = if normalize_remote_path(&pwd) == "/" || has_failed {
                            entries.as_ref().map(Vec::clone).unwrap_or_default()
                        } else {
                            fs.list_dir("/").await.unwrap_or_default()
                        };
                        let recycle_bin = bins.describe(fs.as_ref()).await;
                        (pwd, security_info, entries, root_entries, recycle_bin)
                    };
                    let first = tokio::select! {
                        biased;
                        _ = attempt.cancelled() => None,
                        first = first => Some(first),
                    };
                    let Some((pwd, security_info, entries, root_entries, recycle_bin)) = first
                    else {
                        // Not even a server that does not answer keeps the connection open.
                        let _ = tokio::time::timeout(CLOSE_LIMIT, fs.close()).await;
                        return;
                    };
                    let (queue, queued_dirs) = open_queue(&sessions, &fs, tab_id, &ev_tx, &ctx);
                    let entries = match entries {
                        Ok(entries) => entries,
                        Err(e) => {
                            // An empty panel would look like an empty directory.
                            let msg = format!("Cannot list {pwd}: {e}");
                            send_log(&ev_tx, &ctx, LogLevel::Error, msg.clone());
                            if config.protocol == Protocol::S3 {
                                // S3 makes its first request here, so this is a failed login.
                                let _ = tokio::time::timeout(CLOSE_LIMIT, fs.close()).await;
                                report_failed_login(&sessions, tab_id, &attempt, msg, &ev_tx).await;
                                return;
                            }
                            Vec::new()
                        }
                    };

                    let title = if !config.name.is_empty() {
                        config.name.clone()
                    } else if !config.username.is_empty() {
                        format!("{}@{}", config.username, config.host)
                    } else if !config.host.is_empty() {
                        config.host.clone()
                    } else {
                        config.protocol.display_name().to_string()
                    };

                    let login_name = user_names
                        .lock()
                        .ok()
                        .and_then(|names| names.get(&(config.host.clone(), config.port)).cloned());
                    let server = ServerIdentity::new(&config, login_name.as_deref());
                    let ed_tx =
                        forward_editor_events(&sessions, &fs, tab_id, &server, &ev_tx, &ctx);
                    let prepared = edited.prepare_session(tab_id, &server, &fs, &ed_tx);
                    let (owner, origin) = (server.clone(), (title.clone(), site_id));
                    let replaced = {
                        let mut guard = sessions.lock().await;
                        if attempt.is_cancelled() {
                            drop(guard);
                            let _ = tokio::time::timeout(CLOSE_LIMIT, fs.close()).await;
                            return;
                        }
                        guard.connecting.remove(&tab_id);
                        if let Ok(prepared) = &prepared {
                            // First, as what was changed meanwhile is uploaded at once.
                            prepared.set_recycle_overwritten(bins.overwritten.clone());
                            let manager =
                                edited.session_opened(tab_id, &server, fs.clone(), ed_tx, prepared);
                            manager.set_recycle_overwritten(bins.overwritten.clone());
                            let (notice_tx, notice_ctx) = (ev_tx.clone(), ctx.clone());
                            manager.set_waiting_notice(Some(Arc::new(move |notice| {
                                send_log(&notice_tx, &notice_ctx, LogLevel::Warn, notice);
                            })));
                        }
                        let (host, server) = (host_display.clone(), server.clone());
                        let mut session = SessionRuntime::new(fs, queue, queued_dirs, host, server);
                        session.use_bins(bins);
                        session.keep_queue(&guard.saved_queues, tab_id, origin, &ev_tx, &ctx);
                        guard.insert(tab_id, session)
                    };
                    let editor = prepared.map(|_| edited.manager(tab_id, &server));
                    edited.forget_unused(tab_id);
                    if let Ok(mut guard) = logging_state().lock() {
                        if let Some(xml) = guard.xml_logger.as_mut() {
                            xml.set_session_name(&title);
                        }
                    }

                    let _ = ev_tx.send(AppEvent::Connected {
                        tab_id,
                        server,
                        title,
                        protocol_label: config.protocol.display_name().to_string(),
                        remote_pwd: pwd.clone(),
                        host_display: host_display.clone(),
                        username: config.username.clone(),
                        security_info,
                        recycle_bin,
                    });
                    let _ = ev_tx.send(AppEvent::RemoteTreeLoaded {
                        tab_id,
                        parent: "/".to_string(),
                        subdirs: filter_subdirs(&root_entries),
                    });
                    if normalize_remote_path(&pwd) != "/" {
                        let _ = ev_tx.send(AppEvent::RemoteTreeLoaded {
                            tab_id,
                            parent: pwd.clone(),
                            subdirs: filter_subdirs(&entries),
                        });
                    }
                    let _ = ev_tx.send(AppEvent::RemoteListing {
                        tab_id,
                        path: pwd,
                        entries,
                    });
                    send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Success,
                        format!("Connected to {host_display}."),
                    );
                    if let Some(replaced) = replaced {
                        // It was closed before connecting, so there should not be any.
                        replaced.close().await;
                    }
                    let looking = saved_queue::find_for_session(
                        sessions.clone(),
                        (tab_id, owner),
                        ev_tx.clone(),
                        ctx.clone(),
                    );
                    tokio::spawn(looking);
                    match editor {
                        // What was changed while the session was closed.
                        Ok(editor) => {
                            if let Some(editor) = editor {
                                editor.retry_all().await;
                            }
                        }
                        Err(e) => send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Warn,
                            format!("Files cannot be opened in external editors: {e}"),
                        ),
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    send_log(&ev_tx, &ctx, LogLevel::Error, format!("Connection failed: {msg}"));
                    report_failed_login(&sessions, tab_id, &attempt, msg, &ev_tx).await;
                }
            }
        }
        UiCommand::Disconnect { tab_id } => {
            if close_session(&sessions, &edited, tab_id, None, &ev_tx).await {
                send_log(&ev_tx, &ctx, LogLevel::Info, "Session disconnected.");
            }
        }
        UiCommand::Shutdown { done } => {
            let (commands, clipboard) = {
                let guard = sessions.lock().await;
                (guard.command_runs.clone(), guard.clipboard.clone())
            };
            // At once, because the window does not wait until every server has answered.
            let _ = tokio::join!(
                close_all_sessions(&sessions, &edited, &ev_tx),
                commands.shut_down(),
                tokio::task::spawn_blocking(move || clipboard.close())
            );
            let _ = done.send(());
        }
        UiCommand::ListLocal { tab_id, path } => {
            let lfs = LocalFileSystem::new(&path);
            match lfs.list_dir(&path.to_string_lossy()).await {
                Ok(entries) => {
                    let _ = ev_tx.send(AppEvent::LocalListing {
                        tab_id,
                        path,
                        entries,
                    });
                }
                Err(e) => {
                    send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Failed to list local directory: {e}"),
                    );
                }
            }
        }
        UiCommand::ListRemote { tab_id, path } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                let target = if path.is_empty() {
                    fs.pwd().await.unwrap_or_else(|_| "/".into())
                } else {
                    match fs.cd(&path).await {
                        Ok(p) => p,
                        Err(_) => path,
                    }
                };
                match fs.list_dir(&target).await {
                    Ok(entries) => {
                        show_listing(&sessions, &fs, tab_id, target, entries, &ev_tx).await;
                    }
                    Err(e) => {
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Failed to list remote directory: {e}"),
                        );
                    }
                }
            }
        }
        UiCommand::ListRemoteTree { tab_id, path } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match fs.list_dir(&path).await {
                    Ok(entries) => {
                        let subdirs = filter_subdirs(&entries);
                        let _ = ev_tx.send(AppEvent::RemoteTreeLoaded {
                            tab_id,
                            parent: path,
                            subdirs,
                        });
                    }
                    Err(e) => {
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Failed to read remote directory tree {path}: {e}"),
                        );
                    }
                }
            }
        }
        UiCommand::Upload {
            tab_id,
            server,
            local,
            remote,
            is_dir,
            options,
            batch,
        } => {
            let task = if is_dir {
                QueueTaskKind::UploadDir { local, remote }
            } else {
                QueueTaskKind::UploadFile { local, remote }
            };
            let target = (tab_id, server);
            if let Err(e) = enqueue(&sessions, target, task, options, &batch, &ev_tx).await {
                refuse(&ev_tx, &ctx, e);
            }
        }
        UiCommand::Download {
            tab_id,
            server,
            remote,
            local,
            is_dir,
            is_link,
            options,
            batch,
        } => {
            let expected = server.as_ref();
            let Some(job) = job_or_refuse(&sessions, tab_id, expected, &ev_tx, &ctx).await else {
                return;
            };
            let source = TransferSource::for_queue(&job, remote, is_dir, is_link, &ev_tx, &ctx);
            let Some(source) = source.await else {
                return;
            };
            drop(job);
            let remote = source.path;
            let task = if source.is_dir {
                QueueTaskKind::DownloadDir { remote, local }
            } else {
                QueueTaskKind::DownloadFile { remote, local }
            };
            let target = (tab_id, server);
            if let Err(e) = enqueue(&sessions, target, task, options, &batch, &ev_tx).await {
                refuse(&ev_tx, &ctx, e);
            }
        }
        UiCommand::MoveLocalToRemote {
            tab_id,
            server,
            local,
            remote,
            is_dir,
            options,
            batch,
        } => {
            let source = TransferSource::on_this_computer(&local, is_dir).await;
            let task = if source.may_be_moved(&ev_tx, &ctx) {
                QueueTaskKind::MoveLocalToRemote {
                    local,
                    remote,
                    is_dir,
                }
            } else {
                QueueTaskKind::UploadDir { local, remote }
            };
            let target = (tab_id, server);
            if let Err(e) = enqueue(&sessions, target, task, options, &batch, &ev_tx).await {
                refuse(&ev_tx, &ctx, e);
            }
        }
        UiCommand::MoveRemoteToLocal {
            tab_id,
            server,
            remote,
            local,
            is_dir,
            is_link,
            options,
            batch,
        } => {
            let expected = server.as_ref();
            let Some(job) = job_or_refuse(&sessions, tab_id, expected, &ev_tx, &ctx).await else {
                return;
            };
            let source = TransferSource::for_queue(&job, remote, is_dir, is_link, &ev_tx, &ctx);
            let Some(source) = source.await else {
                return;
            };
            drop(job);
            let is_moved = source.may_be_moved(&ev_tx, &ctx);
            let (remote, is_dir) = (source.path, source.is_dir);
            let task = if is_moved {
                QueueTaskKind::MoveRemoteToLocal {
                    remote,
                    local,
                    is_dir,
                }
            } else {
                QueueTaskKind::DownloadDir { remote, local }
            };
            let target = (tab_id, server);
            if let Err(e) = enqueue(&sessions, target, task, options, &batch, &ev_tx).await {
                refuse(&ev_tx, &ctx, e);
            }
        }
        UiCommand::MkdirLocal { tab_id, path } => match tokio::fs::create_dir_all(&path).await {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    let lfs = LocalFileSystem::new(parent);
                    if let Ok(entries) = lfs.list_dir(&parent.to_string_lossy()).await {
                        let _ = ev_tx.send(AppEvent::LocalListing {
                            tab_id,
                            path: parent.to_path_buf(),
                            entries,
                        });
                    }
                }
            }
            Err(e) => send_log(&ev_tx, &ctx, LogLevel::Error, format!("MkDir failed: {e}")),
        },
        UiCommand::MkdirRemote {
            tab_id,
            server,
            path,
        } => {
            let expected = server.as_ref();
            let job = job_or_refuse(&sessions, tab_id, expected, &ev_tx, &ctx).await;
            if let Some(SessionJob { fs, .. }) = &job {
                match fs.mkdir(&path).await {
                    Ok(()) => {
                        xml_log_action("mkdir", &path, None, true, None);
                        refresh_if_still_open(&sessions, fs, tab_id, &ev_tx).await;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        xml_log_action("mkdir", &path, None, false, Some(&msg));
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Remote MkDir failed: {msg}"),
                        );
                    }
                }
            }
        }
        UiCommand::RenameLocal { tab_id, from, to } => {
            let lfs = LocalFileSystem::new(to.parent().unwrap_or(Path::new(".")));
            let items = [(
                from.to_string_lossy().into_owned(),
                to.to_string_lossy().into_owned(),
            )];
            let (op, cancel) = (RelocateOp::Rename, CancellationToken::new());
            let relocated =
                relocate_and_report(&lfs, &cancel, op, tab_id, &items, false, None, &ev_tx, &ctx)
                    .await;
            if relocated.changed {
                // Lists the directory shown now: the user may have moved on before answering.
                let _ = ev_tx.send(AppEvent::TransferCompleted {
                    tab_id,
                    refresh_local: true,
                    refresh_remote: false,
                });
            }
        }
        UiCommand::RenameRemote {
            id,
            tab_id,
            server,
            items,
        } => {
            let (op, target) = (RelocateOp::Rename, Target { id, tab_id, server });
            let work = remote_work::relocate(&sessions, target, op, items, &ev_tx, &ctx);
            Box::pin(work).await;
        }
        UiCommand::DuplicateRemote {
            id,
            tab_id,
            server,
            from,
            to,
        } => {
            let (op, target) = (RelocateOp::Duplicate, Target { id, tab_id, server });
            let items = vec![(from, to)];
            let work = remote_work::relocate(&sessions, target, op, items, &ev_tx, &ctx);
            Box::pin(work).await;
        }
        UiCommand::CreateSymlink {
            tab_id,
            server,
            target,
            link_path,
            replaces,
        } => {
            let expected = server.as_ref();
            let job = job_or_refuse(&sessions, tab_id, expected, &ev_tx, &ctx).await;
            if let Some(SessionJob { fs, .. }) = &job {
                match replace_symlink(fs.as_ref(), &target, &link_path, replaces.as_deref()).await {
                    Ok(()) => {
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Success,
                            format!("Created symlink {link_path} -> {target}"),
                        );
                        refresh_if_still_open(&sessions, fs, tab_id, &ev_tx).await;
                    }
                    Err(e) => send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Create symlink failed: {e}"),
                    ),
                }
            }
        }
        UiCommand::DeleteLocal {
            tab_id,
            items,
            use_trash,
        } => delete_local(tab_id, items, use_trash, &ev_tx, &ctx).await,
        UiCommand::DeleteRemote {
            id,
            tab_id,
            server,
            items,
            deletion,
        } => {
            let target = Target { id, tab_id, server };
            let work = remote_work::delete(&sessions, target, items, deletion, &ev_tx, &ctx);
            Box::pin(work).await;
        }
        UiCommand::OpenRecycleBin { tab_id, server } => {
            Box::pin(recycle::look_up(&sessions, tab_id, server, &ev_tx, &ctx)).await;
        }
        UiCommand::StopRemoteWork { id } => {
            let works = sessions.lock().await.remote_works.clone();
            works.stop(id);
        }
        UiCommand::ChmodRemote { tab_id, path, mode } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                let mode_str = format!("{mode:04o}");
                match fs.chmod(&path, mode).await {
                    Ok(()) => {
                        xml_log_action("chmod", &path, Some(&mode_str), true, None);
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Success,
                            format!("Changed permissions on {path} -> {mode_str}"),
                        );
                        refresh_if_still_open(&sessions, &fs, tab_id, &ev_tx).await;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        xml_log_action("chmod", &path, Some(&mode_str), false, Some(&msg));
                        send_log(&ev_tx, &ctx, LogLevel::Error, format!("Chmod failed: {msg}"));
                    }
                }
            }
        }
        UiCommand::ComputeChecksum { tab_id, path, alg } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match fs.checksum(&path, alg).await {
                    Ok(digest) => {
                        let _ = ev_tx.send(AppEvent::ChecksumResult {
                            tab_id,
                            path,
                            alg,
                            digest,
                        });
                    }
                    Err(e) => send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Checksum failed: {e}"),
                    ),
                }
            }
        }
        UiCommand::RunCommands {
            id,
            tab_id,
            place,
            commands,
            shows_results,
        } => {
            let request = commands::Request {
                id,
                tab_id,
                place,
                commands,
                shows_results,
            };
            Box::pin(commands::run(&sessions, request, &ev_tx, &ctx)).await;
        }
        UiCommand::StopCommands { id, after_current } => {
            let runs = sessions.lock().await.command_runs.clone();
            runs.stop(id, after_current);
        }
        UiCommand::OpenSshTerminal {
            config,
            remote_dir,
            program,
        } => {
            if !matches!(config.protocol, Protocol::Sftp | Protocol::Scp) {
                send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Warn,
                    "External SSH terminal is only available for SFTP/SCP sessions.",
                );
                return;
            }
            let key_path = match &config.auth {
                AuthMethod::PrivateKey { path, .. } => Some(path.clone()),
                _ => None,
            };
            let jump = config
                .ssh_tunnel
                .as_ref()
                .filter(|t| t.enabled && !t.host.is_empty())
                .map(|t| (t.host.clone(), t.port, t.username.clone()));
            let host = config.host.clone();
            let port = config.port;
            let user = config.username.clone();
            let dir = (!remote_dir.trim().is_empty()).then_some(remote_dir);
            let res = tokio::task::spawn_blocking(move || {
                let jump_ref = jump
                    .as_ref()
                    .map(|(h, p, u)| (h.as_str(), *p, u.as_str()));
                match program {
                    Some(program) => rscp_win_shell::open_custom_terminal(
                        &program,
                        &host,
                        port,
                        &user,
                        key_path.as_deref(),
                        jump_ref,
                        dir.as_deref(),
                    ),
                    None => rscp_win_shell::open_ssh_terminal(
                        &host,
                        port,
                        &user,
                        key_path.as_deref(),
                        jump_ref,
                        dir.as_deref(),
                    ),
                }
            })
            .await;
            match res {
                Ok(Ok(())) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Info,
                    format!("Launched external SSH terminal for {}:{}.", config.host, config.port),
                ),
                Ok(Err(e)) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    format!("Failed to open external SSH terminal: {e}"),
                ),
                Err(e) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    format!("Failed to launch SSH terminal task: {e}"),
                ),
            }
        }
        UiCommand::OpenRemoteSymlink { tab_id, path } => {
            let (fs, server) = match editor_session(&sessions, tab_id, None).await {
                Ok(session) => session,
                Err(e) => return send_open_failed(&ev_tx, &ctx, path, e),
            };
            let Err(e) = fs.cd(&path).await else {
                return refresh_if_still_open(&sessions, &fs, tab_id, &ev_tx).await;
            };
            let no_answer = matches!(
                e,
                CoreError::ConnectionLost(_)
                    | CoreError::AuthFailed(_)
                    | CoreError::HostKeyMismatch { .. }
                    | CoreError::Cancelled
            );
            // A directory that cannot be entered is not a file.
            if no_answer || fs.stat(&path).await.is_ok_and(|entry| entry.is_dir()) {
                return send_open_failed(&ev_tx, &ctx, path, EditorFailure::Other(e.to_string()));
            }
            let _ = ev_tx.send(AppEvent::RemoteLinkIsFile {
                tab_id,
                server,
                path,
            });
        }
        UiCommand::FindFiles {
            tab_id,
            server,
            root,
            options,
        } => {
            let session = {
                let guard = sessions.lock().await;
                find_session(&guard, tab_id, server.as_ref())
                    .map(|s| (s.fs.clone(), s.find_cancel.clone()))
            };
            if let Err(e) = &session {
                refuse(&ev_tx, &ctx, e.clone());
            }
            if let Ok((fs, find_cancel)) = session {
                let token = CancellationToken::new();
                {
                    let mut guard = find_cancel.lock().await;
                    if let Some(prev) = guard.replace(token.clone()) {
                        prev.cancel();
                    }
                }
                let res = find_remote_files(fs.as_ref(), &root, &options, token.clone()).await;
                {
                    let mut guard = find_cancel.lock().await;
                    if guard
                        .as_ref()
                        .is_some_and(|t| t.is_cancelled() == token.is_cancelled())
                    {
                        *guard = None;
                    }
                }
                match res {
                    Ok(items) => {
                        let _ = ev_tx.send(AppEvent::FindResults {
                            tab_id,
                            server,
                            items,
                        });
                    }
                    Err(CoreError::Cancelled) => {
                        send_log(&ev_tx, &ctx, LogLevel::Info, "Find cancelled.");
                        let _ = ev_tx.send(AppEvent::FindResults {
                            tab_id,
                            server,
                            items: Vec::new(),
                        });
                    }
                    Err(e) => {
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Find files failed: {e}"),
                        );
                        let _ = ev_tx.send(AppEvent::FindResults {
                            tab_id,
                            server,
                            items: Vec::new(),
                        });
                    }
                }
            } else {
                let _ = ev_tx.send(AppEvent::FindResults {
                    tab_id,
                    server,
                    items: Vec::new(),
                });
            }
        }
        UiCommand::CancelFind { tab_id } => {
            let cancel_arc = {
                sessions
                    .lock()
                    .await
                    .get(&tab_id)
                    .map(|s| s.find_cancel.clone())
            };
            if let Some(arc) = cancel_arc {
                if let Some(tok) = arc.lock().await.take() {
                    tok.cancel();
                }
            }
        }
        UiCommand::CopyRemoteToClipboard {
            tab_id,
            remote_paths,
        } => {
            let put = rscp_win_shell::copy_files_to_clipboard_hdrop;
            let work = clipboard::copy(&sessions, tab_id, remote_paths, put, &ev_tx, &ctx);
            Box::pin(work).await;
        }
        UiCommand::OpenLocalInExplorer { path } => {
            if let Err(e) = rscp_win_shell::open_in_explorer(&path) {
                send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    format!("Open in Explorer failed: {e}"),
                );
            }
        }
        UiCommand::SyncPreview { id, scope, server } => {
            Box::pin(sync::compare(&sessions, id, scope, server, &ev_tx, &ctx)).await;
        }
        UiCommand::SyncExecute {
            id,
            run,
            items,
            rest,
        } => {
            Box::pin(sync::synchronize(&sessions, id, run, items, rest, &ev_tx, &ctx)).await;
        }
        UiCommand::SyncStop { id } => {
            let runs = sessions.lock().await.sync_runs.clone();
            runs.stop(id);
        }
        UiCommand::ToggleKeepUpToDate {
            tab_id,
            server,
            enable,
            local_root,
            remote_root,
            options,
        } => {
            let wanted = WatchedDirs {
                local_root,
                remote_root,
                options,
            };
            let wanted = enable.then_some(wanted);
            Box::pin(toggle_watcher(&sessions, tab_id, server.as_ref(), wanted, &ev_tx, &ctx)).await;
        }
        UiCommand::QueuePauseToggle { tab_id, paused } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                rt.queue.set_paused(paused);
            }
        }
        UiCommand::QueueCancelItem { tab_id, item_id } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                rt.queue.cancel_item(item_id);
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: rt.queue.snapshot(),
                });
            }
        }
        UiCommand::QueueMoveUp { tab_id, item_id } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                if rt.queue.move_item_up(item_id) {
                    let _ = ev_tx.send(AppEvent::QueueUpdated {
                        tab_id,
                        items: rt.queue.snapshot(),
                    });
                }
            }
        }
        UiCommand::QueueMoveDown { tab_id, item_id } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                if rt.queue.move_item_down(item_id) {
                    let _ = ev_tx.send(AppEvent::QueueUpdated {
                        tab_id,
                        items: rt.queue.snapshot(),
                    });
                }
            }
        }
        UiCommand::QueueClearFinished { tab_id } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                rt.queue.clear_finished();
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: rt.queue.snapshot(),
                });
            }
        }
        UiCommand::QueueRetryItem { tab_id, item_id } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                let _ = rt.queue.retry_item(item_id);
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: rt.queue.snapshot(),
                });
            }
        }
        UiCommand::ChmodRecursive {
            id,
            tab_id,
            server,
            items,
            change,
            recursive,
            add_x_to_dirs,
        } => {
            let target = Target { id, tab_id, server };
            let change = Change::Mode {
                items,
                change,
                add_x_to_dirs,
            };
            let work = remote_work::change(&sessions, target, recursive, change, &ev_tx, &ctx);
            Box::pin(work).await;
        }
        UiCommand::CalculateRemoteSize {
            tab_id,
            server,
            paths,
        } => {
            let expected = server.as_ref();
            let job = job_or_refuse(&sessions, tab_id, expected, &ev_tx, &ctx).await;
            if let Some(SessionJob { fs, cancel, .. }) = &job {
                match rscp_core::calculate_remote_dir_size(
                    fs.as_ref(),
                    &paths,
                    cancel.clone(),
                )
                .await
                {
                    Ok(summary) => {
                        let _ = ev_tx.send(AppEvent::RemoteDirSizeResult {
                            tab_id,
                            total_bytes: summary.total_bytes,
                            file_count: summary.file_count,
                            dir_count: summary.dir_count,
                        });
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Failed to calculate remote size: {msg}"),
                        );
                        let _ = ev_tx.send(AppEvent::RemoteDirSizeFailed {
                            tab_id,
                            error: msg,
                        });
                    }
                }
            } else {
                let _ = ev_tx.send(AppEvent::RemoteDirSizeFailed {
                    tab_id,
                    error: "Not connected".into(),
                });
            }
        }
        UiCommand::GetServerInfo { tab_id } => {
            let info = {
                sessions
                    .lock()
                    .await
                    .get(&tab_id)
                    .map(|s| (s.fs.clone(), s.host_display.clone()))
            };
            if let Some((fs, host)) = info {
                let protocol = fs.protocol().display_name().to_string();
                let pwd = fs.pwd().await.unwrap_or_else(|_| "/".into());
                let capabilities = fs.capabilities();
                let known_hosts_count = known_hosts.len();
                let _ = ev_tx.send(AppEvent::ServerInfoLoaded {
                    tab_id,
                    protocol,
                    host,
                    pwd,
                    capabilities,
                    known_hosts_count,
                });
            } else {
                let _ = ev_tx.send(AppEvent::ServerInfoFailed {
                    tab_id,
                    error: "Not connected".into(),
                });
            }
        }
        UiCommand::CleanupStorage {
            clear_known_hosts,
            clear_temp_files,
        } => {
            let mut parts: Vec<String> = Vec::new();
            if clear_known_hosts {
                match known_hosts.clear() {
                    Ok(n) => parts.push(format!("cleared {n} cached host key(s)")),
                    Err(e) => send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Failed to clear known hosts: {e}"),
                    ),
                }
            }
            let mut kept: Vec<String> = Vec::new();
            if clear_temp_files {
                let clipboard = sessions.lock().await.clipboard.clone();
                let work = tokio::task::spawn_blocking(move || clipboard.clean_up());
                let cleaned = work.await.unwrap_or_default();
                for (path, e) in &cleaned.failed {
                    let message = format!("Could not remove temp dir {}: {e}", path.display());
                    send_log(&ev_tx, &ctx, LogLevel::Warn, message);
                }
                parts.push(format!("cleaned {} temp folder(s)", cleaned.removed));
                kept.extend(cleaned.of_editors.iter().map(|dir| dir.display().to_string()));
            }
            let mut summary = if parts.is_empty() {
                "Cleanup complete (nothing to remove).".to_string()
            } else {
                format!("Cleanup complete: {}.", parts.join(", "))
            };
            if !kept.is_empty() {
                summary += &format!(
                    " Files that were opened in external editors are not deleted, because changes in \
                     them may not be on the server. They are in: {}",
                    kept.join(", ")
                );
            }
            send_log(&ev_tx, &ctx, LogLevel::Success, summary.clone());
            let _ = ev_tx.send(AppEvent::CleanupFinished { summary });
        }
        UiCommand::ChownRecursive {
            id,
            tab_id,
            server,
            paths,
            owner,
            group,
            recursive,
        } => {
            let target = Target { id, tab_id, server };
            let change = Change::Owner {
                paths,
                owner,
                group,
            };
            let work = remote_work::change(&sessions, target, recursive, change, &ev_tx, &ctx);
            Box::pin(work).await;
        }
        UiCommand::SetModifiedTime {
            tab_id,
            server,
            path,
            is_remote,
            mtime,
        } => {
            if is_remote {
                let expected = server.as_ref();
                let job = job_or_refuse(&sessions, tab_id, expected, &ev_tx, &ctx).await;
                if let Some(SessionJob { fs, .. }) = &job {
                    match fs.set_modified(&path, mtime).await {
                        Ok(()) => {
                            send_log(
                                &ev_tx,
                                &ctx,
                                LogLevel::Success,
                                format!("Updated modification time on {path}."),
                            );
                            refresh_if_still_open(&sessions, fs, tab_id, &ev_tx).await;
                        }
                        Err(e) => send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Failed to set remote modification time: {e}"),
                        ),
                    }
                }
            } else {
                let p = PathBuf::from(&path);
                let p_clone = p.clone();
                let res = tokio::task::spawn_blocking(move || {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(&p_clone)
                        .and_then(|f| f.set_modified(mtime))
                })
                .await;
                match res {
                    Ok(Ok(())) => {
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Success,
                            format!("Updated modification time on {}.", p.display()),
                        );
                        if let Some(parent) = p.parent() {
                            let lfs = LocalFileSystem::new(parent);
                            if let Ok(entries) = lfs.list_dir(&parent.to_string_lossy()).await {
                                let _ = ev_tx.send(AppEvent::LocalListing {
                                    tab_id,
                                    path: parent.to_path_buf(),
                                    entries,
                                });
                            }
                        }
                    }
                    Ok(Err(e)) => send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Failed to set local modification time: {e}"),
                    ),
                    Err(e) => send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Failed to run set_modified task: {e}"),
                    ),
                }
            }
        }
        UiCommand::ComputeMultiChecksum {
            tab_id,
            server,
            paths,
            is_remote,
            alg,
        } => {
            if is_remote {
                let expected = server.as_ref();
                let job = job_or_refuse(&sessions, tab_id, expected, &ev_tx, &ctx).await;
                if let Some(SessionJob { fs, .. }) = &job {
                    for path in paths {
                        if job.as_ref().is_some_and(|job| job.cancel.is_cancelled()) {
                            break;
                        }
                        match fs.checksum(&path, alg).await {
                            Ok(digest) => {
                                let _ = ev_tx.send(AppEvent::MultiChecksumItem {
                                    tab_id,
                                    path,
                                    alg,
                                    digest,
                                });
                                ctx.request_repaint();
                            }
                            Err(e) => send_log(
                                &ev_tx,
                                &ctx,
                                LogLevel::Error,
                                format!("Checksum failed for {path}: {e}"),
                            ),
                        }
                    }
                }
            } else {
                for path in paths {
                    let parent = Path::new(&path)
                        .parent()
                        .unwrap_or_else(|| Path::new("."));
                    let lfs = LocalFileSystem::new(parent);
                    match lfs.checksum(&path, alg).await {
                        Ok(digest) => {
                            let _ = ev_tx.send(AppEvent::MultiChecksumItem {
                                tab_id,
                                path,
                                alg,
                                digest,
                            });
                            ctx.request_repaint();
                        }
                        Err(e) => send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Local checksum failed for {path}: {e}"),
                        ),
                    }
                }
            }
        }
        UiCommand::ListLocalTree { tab_id, path } => {
            let lfs = LocalFileSystem::new(&path);
            match lfs.list_dir(&path.to_string_lossy()).await {
                Ok(entries) => {
                    let subdirs = filter_subdirs(&entries);
                    let _ = ev_tx.send(AppEvent::LocalTreeLoaded {
                        tab_id,
                        parent: path,
                        subdirs,
                    });
                }
                Err(e) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    format!(
                        "Failed to read local directory tree {}: {e}",
                        path.display()
                    ),
                ),
            }
        }
        UiCommand::OpenLocalWithDefaultApp { path } => {
            // Windows may ask the user something first.
            let res = tokio::task::spawn_blocking(move || {
                rscp_win_shell::open_path_with_default_app(&path)
            })
            .await;
            match res {
                Ok(Ok(())) => {}
                // It names the file.
                Ok(Err(e)) => send_log(&ev_tx, &ctx, LogLevel::Error, e.to_string()),
                Err(e) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    format!("Failed to launch default application task: {e}"),
                ),
            }
        }
        UiCommand::OpenExternalEditorCustom {
            tab_id,
            remote_path,
            editor_cmd,
            server,
        } => {
            let job = match session_job(&sessions, tab_id, server.as_ref()).await {
                Ok(job) => job,
                Err(e) => return send_open_failed(&ev_tx, &ctx, remote_path, e),
            };
            if let Some(ed) = edited.manager(tab_id, &job.server) {
                let message = format!(
                    "{remote_path} is still being downloaded. The external editor opens after that, \
                     even if the connection has to be restored first."
                );
                let work = job.run(ed.checkout_for_edit(job.fs.as_ref(), &remote_path));
                match tell_if_slow(Box::pin(work), message, &ev_tx, &ctx).await {
                    Ok(rec) => {
                        let open_res = rscp_core::open_with_configured_editor(
                            &rec.local_temp_path,
                            editor_cmd.as_deref(),
                        );
                        if let Err(e) = open_res {
                            send_log(
                                &ev_tx,
                                &ctx,
                                LogLevel::Error,
                                format!("Failed to launch external editor: {e}"),
                            );
                        } else {
                            send_log(
                                &ev_tx,
                                &ctx,
                                LogLevel::Info,
                                format!(
                                    "Opened {remote_path} in external editor (auto-uploads on save)."
                                ),
                            );
                        }
                    }
                    Err(CoreError::Cancelled) => {}
                    Err(e) => send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Failed to checkout file for editing: {e}"),
                    ),
                }
            } else {
                send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    "Cannot edit externally: no temporary directory for edited files.",
                );
            }
        }
        UiCommand::RetryEditedFile { local_path } => {
            if let Err(e) = edited.retry(&local_path).await {
                // A failed upload comes as an event, but not that there is nothing to upload.
                if tokio::fs::metadata(&local_path).await.is_err() {
                    let path = local_path.display();
                    let message = format!("Cannot read {path}: {e}");
                    send_log(&ev_tx, &ctx, LogLevel::Error, message);
                }
            }
        }
        UiCommand::ReadFileForEditor {
            tab_id,
            server,
            path,
            is_local,
            preferred_encoding,
            reload,
        } => {
            let (reload, origin) = reload.unzip();
            let expected = match &origin {
                Some(DocOrigin::Remote(server)) => Some(server),
                Some(DocOrigin::Local) => None,
                None => server.as_ref(),
            };
            let result = read_editor_file(
                &sessions,
                tab_id,
                &path,
                is_local,
                preferred_encoding,
                expected,
                reload,
            )
            .await;
            deliver_editor_file(&ev_tx, &ctx, path, result);
        }
        UiCommand::CreateRemoteFile {
            tab_id,
            server,
            path,
            encoding,
        } => {
            let (fs, server) = match editor_session(&sessions, tab_id, server.as_ref()).await {
                Ok(session) => session,
                Err(e) => return send_open_failed(&ev_tx, &ctx, path, e),
            };
            // The panel may not know yet about a file that someone else has created.
            let created = match fs.lstat(&path).await {
                Ok(_) => Ok(()),
                Err(CoreError::NotFound(_)) => {
                    match encode_editor_text("", encoding) {
                        Ok(empty) => write_whole_file(fs.as_ref(), &path, &empty).await,
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(EditorFailure::Other(e.to_string())),
            };
            if let Err(e) = created {
                return send_open_failed(&ev_tx, &ctx, path, e);
            }
            let result =
                read_editor_file(&sessions, tab_id, &path, false, encoding, Some(&server), None)
                    .await;
            deliver_editor_file(&ev_tx, &ctx, path, result);
            refresh_if_still_open(&sessions, &fs, tab_id, &ev_tx).await;
        }
        UiCommand::WriteFileFromEditor(save) => {
            let ask = make_overwrite_prompt(
                save.tab_id,
                OverwritePromptKind::SaveAs,
                ev_tx.clone(),
                ctx.clone(),
            );
            let result = save_editor_document(&sessions, &save, &ask).await;
            let EditorSave {
                save_id,
                tab_id,
                path,
                ..
            } = save;
            if let Err(e) = &result {
                write_file_log_line(LogLevel::Error, &format!("Cannot save {path}: {e}"));
            }
            let (written_to, result) = match result {
                Ok(fs) => (Some(fs), Ok(())),
                Err(e) => (None, Err(e)),
            };
            let _ = ev_tx.send(AppEvent::EditorSaveFinished {
                save_id,
                path: path.clone(),
                result,
            });
            ctx.request_repaint();
            let Some(fs) = written_to else {
                return;
            };
            send_log(&ev_tx, &ctx, LogLevel::Success, format!("Saved {path}."));
            if let Some(fs) = fs {
                refresh_if_still_open(&sessions, &fs, tab_id, &ev_tx).await;
            } else if let Some(parent) = Path::new(&path).parent() {
                let lfs = LocalFileSystem::new(parent);
                if let Ok(entries) = lfs.list_dir(&parent.to_string_lossy()).await {
                    let _ = ev_tx.send(AppEvent::LocalListing {
                        tab_id,
                        path: parent.to_path_buf(),
                        entries,
                    });
                }
            }
        }
        UiCommand::QueueSetMaxConcurrent {
            tab_id,
            max_concurrent,
        } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                rt.queue.set_max_concurrent(max_concurrent.max(1));
            }
        }
        UiCommand::QueueItemPauseToggle {
            tab_id,
            item_id,
            paused,
        } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                rt.queue.set_item_paused(item_id, paused);
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: rt.queue.snapshot(),
                });
            }
        }
        UiCommand::QueueItemSetSpeed {
            tab_id,
            item_id,
            speed_limit_bps,
        } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                rt.queue.set_item_speed_limit(item_id, speed_limit_bps);
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: rt.queue.snapshot(),
                });
            }
        }
        UiCommand::QueueItemMoveTop { tab_id, item_id } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                let _ = rt.queue.move_item_to_top(item_id);
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: rt.queue.snapshot(),
                });
            }
        }
        UiCommand::QueueItemMoveBottom { tab_id, item_id } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                let _ = rt.queue.move_item_to_bottom(item_id);
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: rt.queue.snapshot(),
                });
            }
        }
        UiCommand::QueueItemExecuteNow { tab_id, item_id } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                let _ = rt.queue.execute_item_now(item_id);
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: rt.queue.snapshot(),
                });
            }
        }
        UiCommand::QueueCancelAll { tab_id } => {
            if let Some(rt) = sessions.lock().await.get(&tab_id) {
                rt.queue.cancel_all();
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: rt.queue.snapshot(),
                });
            }
        }
        UiCommand::FindSavedQueues => saved_queue::find_all(&sessions, &ev_tx).await,
        UiCommand::ResumeSavedQueues {
            tab_id,
            server,
            paths,
        } => {
            Box::pin(saved_queue::resume(&sessions, (tab_id, server), paths, &ev_tx, &ctx)).await;
        }
        UiCommand::DropSavedQueues { paths } => saved_queue::forget(paths, &ev_tx, &ctx).await,
        UiCommand::ConfigureLogging {
            enable_file_log,
            log_file_path,
            append,
            enable_xml_log,
            xml_log_path,
        } => {
            let mut file_err: Option<String> = None;
            let mut xml_err: Option<String> = None;
            if let Ok(mut guard) = logging_state().lock() {
                if enable_file_log && !log_file_path.trim().is_empty() {
                    let target = expand_log_path(log_file_path.trim());
                    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    match std::fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .append(append)
                        .truncate(!append)
                        .open(&target)
                    {
                        Ok(f) => guard.file_log = Some(f),
                        Err(e) => {
                            guard.file_log = None;
                            file_err = Some(format!(
                                "Failed to open session log file {}: {e}",
                                target.display()
                            ));
                        }
                    }
                } else {
                    guard.file_log = None;
                }

                if enable_xml_log && !xml_log_path.trim().is_empty() {
                    let target = expand_log_path(xml_log_path.trim());
                    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let logger = XmlSessionLogger::new(Some(target.clone()));
                    if let Err(e) = logger.flush() {
                        guard.xml_logger = None;
                        xml_err = Some(format!(
                            "Failed to initialize XML log {}: {e}",
                            target.display()
                        ));
                    } else {
                        guard.xml_logger = Some(logger);
                    }
                } else if let Some(prev) = guard.xml_logger.take() {
                    let _ = prev.flush();
                }
            }
            if let Some(err) = file_err {
                send_log(&ev_tx, &ctx, LogLevel::Error, err);
            }
            if let Some(err) = xml_err {
                send_log(&ev_tx, &ctx, LogLevel::Error, err);
            }
        }
        UiCommand::ForegroundTransfer {
            tab_id,
            server,
            item_id,
            direction,
            source,
            destination,
            is_dir,
            is_link,
            delete_source,
            options,
            batch,
            rest,
        } => {
            let job = match session_job(&sessions, tab_id, server.as_ref()).await {
                Ok(job) => job,
                Err(e) => {
                    let _ = ev_tx.send(AppEvent::ForegroundDone {
                        item_id,
                        tally: TransferTally::default(),
                        end: match e {
                            NoSession::NotConnected => ForegroundEnd::NotConnected,
                            NoSession::OtherServer { .. } => ForegroundEnd::OtherServer,
                        },
                    });
                    return;
                }
            };

            let speed_limit = Arc::new(AtomicU64::new(options.speed_limit_bps.unwrap_or(0)));
            fg_transfers
                .lock()
                .await
                .insert(item_id, (job.cancel.clone(), speed_limit.clone()));

            let (ptx, mut prx) = mpsc::unbounded_channel();
            let ev_p = ev_tx.clone();
            let ctx_p = ctx.clone();
            let progress_task = tokio::spawn(async move {
                let mut last = None;
                while let Some(progress) = prx.recv().await {
                    tell_what_was_left(&progress, &ev_p, &ctx_p);
                    let progress = keep_file(last.as_ref(), progress);
                    last = Some(progress.clone());
                    let _ = ev_p.send(AppEvent::ForegroundProgress { item_id, progress });
                    ctx_p.request_repaint();
                }
            });

            let hooks = TransferHooks {
                overwrite_prompt: Some(make_overwrite_prompt(
                    tab_id,
                    OverwritePromptKind::Transfer,
                    ev_tx.clone(),
                    ctx.clone(),
                )),
                speed_limit_override: Some(speed_limit),
                rest: Some(rest),
                recycle_overwritten: job.bins.overwritten.clone(),
                ..batch.hooks()
            };
            let source = match direction {
                TransferDirection::Upload => {
                    TransferSource::on_this_computer(Path::new(&source), is_dir).await
                }
                TransferDirection::Download => {
                    TransferSource::on_server(&job, source, is_dir, is_link).await
                }
            };
            let delete_source = delete_source && source.may_be_moved(&ev_tx, &ctx);
            let transfer = ForegroundJob {
                item_id,
                direction,
                source: source.path,
                destination,
                is_dir: source.is_dir,
                delete_source,
                options,
            };
            let result = transfer.run(&job, &ptx, hooks).await;

            drop(ptx);
            let _ = progress_task.await;
            fg_transfers.lock().await.remove(&item_id);
            let SessionJob { fs, .. } = job;

            let xml_op = match direction {
                TransferDirection::Upload => "upload",
                TransferDirection::Download => "download",
            };
            let error = result.as_ref().err().map(|e| e.to_string());
            let (from, to) = (&transfer.source, &transfer.destination);
            let has_no_files = matches!(result, Ok(0));
            if has_no_files {
                log_skipped(from, transfer.is_dir, &ev_tx, &ctx);
            }
            let is_skipped = has_no_files && !transfer.is_dir;
            if !is_skipped {
                xml_log_action(xml_op, from, Some(to), error.is_none(), error.as_deref());
            }
            let (tally, end) = transfer.tally(result);
            log_failed_files(&tally.failed);

            // Some files may have been transferred before the error.
            let refresh_remote = direction == TransferDirection::Upload || delete_source;
            let refresh_local = direction == TransferDirection::Download || delete_source;
            if refresh_remote && !is_skipped {
                refresh_if_still_open(&sessions, &fs, tab_id, &ev_tx).await;
            }
            if !is_skipped {
                let _ = ev_tx.send(AppEvent::TransferCompleted {
                    tab_id,
                    refresh_local,
                    refresh_remote,
                });
            }
            let _ = ev_tx.send(AppEvent::ForegroundDone {
                item_id,
                tally,
                end,
            });
        }
        UiCommand::ForegroundTransferCancel { item_id } => {
            if let Some((tok, _)) = fg_transfers.lock().await.get(&item_id) {
                tok.cancel();
            }
        }
        UiCommand::ForegroundTransferSetSpeed {
            item_id,
            speed_limit_bps,
        } => {
            if let Some((_, speed)) = fg_transfers.lock().await.get(&item_id) {
                speed.store(speed_limit_bps.unwrap_or(0), Ordering::Relaxed);
            }
        }
        UiCommand::PrepareDragOut {
            tab_id,
            sources,
            options,
        } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                let contents = crate::drag_contents::RemoteDragContents::new(
                    fs,
                    sources,
                    options,
                    ev_tx.clone(),
                    ctx.clone(),
                );
                let _ = ev_tx.send(AppEvent::DragOutReady(Arc::new(contents)));
            }
        }
        UiCommand::PasteIntoLocal {
            tab_id,
            sources,
            dest_dir,
            move_items,
        } => {
            let _work = OtherWork::begin(&ev_tx, &ctx);
            let count = sources.len();
            let target = dest_dir.clone();
            let res = tokio::task::spawn_blocking(move || {
                rscp_win_shell::shell_copy_into(&sources, &target, move_items)
            })
            .await;
            let (level, message) = match res {
                Ok(Ok(true)) => (
                    LogLevel::Success,
                    format!("Pasted {count} item(s) into {}.", dest_dir.display()),
                ),
                Ok(Ok(false)) => (LogLevel::Warn, "Paste cancelled.".to_string()),
                Ok(Err(e)) => (LogLevel::Error, format!("Paste failed: {e}")),
                Err(e) => (LogLevel::Error, format!("Paste failed: {e}")),
            };
            send_log(&ev_tx, &ctx, level, message);
            let _ = ev_tx.send(AppEvent::TransferCompleted {
                tab_id,
                refresh_local: true,
                refresh_remote: false,
            });
        }
        UiCommand::CopyLocalFilesToClipboard { paths } => {
            if paths.is_empty() {
                return;
            }
            match rscp_win_shell::copy_files_to_clipboard_hdrop(&paths) {
                Ok(()) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Success,
                    format!(
                        "Copied {} local item(s) to Explorer clipboard (Ctrl+V to paste).",
                        paths.len()
                    ),
                ),
                Err(e) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    format!("Clipboard copy failed: {e}"),
                ),
            }
        }
        UiCommand::SetLocalReadonly {
            tab_id,
            paths,
            readonly,
        } => {
            let mut updated = 0usize;
            let mut parent_to_refresh: Option<PathBuf> = None;
            for path in &paths {
                if parent_to_refresh.is_none() {
                    parent_to_refresh = path.parent().map(PathBuf::from);
                }
                match tokio::fs::metadata(path).await {
                    Ok(meta) => {
                        let mut perms = meta.permissions();
                        perms.set_readonly(readonly);
                        match tokio::fs::set_permissions(path, perms).await {
                            Ok(()) => updated += 1,
                            Err(e) => send_log(
                                &ev_tx,
                                &ctx,
                                LogLevel::Error,
                                format!("Failed to update read-only flag on {}: {e}", path.display()),
                            ),
                        }
                    }
                    Err(e) => send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Failed to read metadata for {}: {e}", path.display()),
                    ),
                }
            }
            if updated > 0 {
                send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Success,
                    format!(
                        "Updated read-only attribute ({}) on {updated} local item(s).",
                        if readonly { "on" } else { "off" }
                    ),
                );
                if let Some(p) = parent_to_refresh {
                    let lfs = LocalFileSystem::new(&p);
                    if let Ok(entries) = lfs.list_dir(&p.to_string_lossy()).await {
                        let _ = ev_tx.send(AppEvent::LocalListing {
                            tab_id,
                            path: p,
                            entries,
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::relocate::tests::FakeServer;
    use crate::dialogs::SyncDialogState;
    use crate::i18n::{Lang, UiText};
    use crate::messages::{
        CommandEnd, CommandPlace, RemoteDeletion, RemoteWorkEnd, SyncEnd, SyncFailure, SyncProgress, SyncRun,
        SyncScope,
    };
    use rscp_core::sync::ScannedDir;
    use rscp_core::{
        AuthPromptField, OverwritePolicy, ProxyConfig, SessionConfig, SshTunnelConfig,
        SyncActionKind, SyncChecklistItem, SyncCriterion, SyncDirection, TransferRest,
    };
    use rscp_core::{EntryKind, FileMask, FsCapabilities, ModeChange, RepeatPolicy};
    use std::collections::BTreeMap;

    /// The backend with one tab, without a window.
    pub(super) struct Harness {
        pub(super) tab_id: Uuid,
        pub(super) sessions: SessionMap,
        foreground: ForegroundHandleMap,
        known_hosts: Arc<KnownHostsStore>,
        edited: EditedFiles,
        ev_tx: mpsc::UnboundedSender<AppEvent>,
        ev_rx: mpsc::UnboundedReceiver<AppEvent>,
        pub(super) dir: tempfile::TempDir,
    }

    pub(super) fn identity(host: &str) -> ServerIdentity {
        let config = SessionConfig {
            host: host.into(),
            username: "me".into(),
            ..Default::default()
        };
        ServerIdentity::new(&config, None)
    }

    impl Harness {
        pub(super) fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let (ev_tx, ev_rx) = mpsc::unbounded_channel();
            let sessions = Sessions {
                clipboard: ClipboardFiles::in_dir(dir.path()),
                ..Default::default()
            };
            Self {
                tab_id: Uuid::new_v4(),
                sessions: Arc::new(Mutex::new(sessions)),
                foreground: Arc::default(),
                known_hosts: Arc::new(KnownHostsStore::load(dir.path().join("hosts")).unwrap()),
                edited: EditedFiles::default(),
                ev_tx,
                ev_rx,
                dir,
            }
        }

        /// Opens a session of `host` in the tab, in place of the one before.
        pub(super) async fn connect(&self, host: &str, fs: &Arc<FakeServer>) {
            self.connect_tab(self.tab_id, host, fs).await;
        }

        async fn connect_tab(&self, tab_id: Uuid, host: &str, fs: &Arc<FakeServer>) {
            self.connect_any(tab_id, host, fs.clone()).await;
        }

        async fn connect_any(&self, tab_id: Uuid, host: &str, shared: Arc<dyn RemoteFileSystem>) {
            let server = identity(host);
            let ctx = egui::Context::default();
            let (sessions, ev_tx) = (&self.sessions, &self.ev_tx);
            let (queue, dirs) = open_queue(sessions, &shared, tab_id, ev_tx, &ctx);
            let events = forward_editor_events(sessions, &shared, tab_id, &server, ev_tx, &ctx);
            self.edited.open_session(tab_id, &server, shared.clone(), events);
            let mut runtime = SessionRuntime::new(shared, queue, dirs, host.into(), server);
            let mut guard = sessions.lock().await;
            let origin = (host.to_string(), None);
            runtime.keep_queue(&guard.saved_queues, tab_id, origin, ev_tx, &ctx);
            guard.insert(tab_id, runtime);
        }

        pub(super) async fn queue(&self) -> Arc<TransferQueue> {
            self.sessions.lock().await[&self.tab_id].queue.clone()
        }

        pub(super) fn start(&self, cmd: UiCommand) -> impl std::future::Future<Output = ()> {
            handle_command(
                cmd,
                self.sessions.clone(),
                self.foreground.clone(),
                self.known_hosts.clone(),
                self.edited.clone(),
                self.ev_tx.clone(),
                egui::Context::default(),
            )
        }

        pub(super) fn ev_tx(&self) -> mpsc::UnboundedSender<AppEvent> {
            self.ev_tx.clone()
        }

        pub(super) fn events(&mut self) -> Vec<AppEvent> {
            std::iter::from_fn(|| self.ev_rx.try_recv().ok()).collect()
        }

        pub(super) async fn run(&mut self, cmd: UiCommand) -> Vec<AppEvent> {
            self.start(cmd).await;
            self.events()
        }

        /// Waits for something that happens after the command has ended.
        pub(super) async fn next<T>(&mut self, pick: impl Fn(AppEvent) -> Option<T>) -> T {
            let found = async {
                loop {
                    if let Some(found) = pick(self.ev_rx.recv().await.unwrap()) {
                        return found;
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(20), found)
                .await
                .expect("event expected")
        }

        pub(super) async fn wait_for_queue(&self) {
            let queue = self.queue().await;
            let is_done = |status| {
                !matches!(status, TransferStatus::Pending | TransferStatus::Running)
            };
            let done = async {
                while !queue.snapshot().iter().all(|item| is_done(item.status)) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), done)
                .await
                .expect("transfers have to end");
        }

        /// Runs a command that asks before overwriting; returns the later events and how many
        /// questions there were.
        pub(super) async fn run_answering(
            &mut self,
            cmd: UiCommand,
            answers: &[OverwriteChoice],
        ) -> (Vec<AppEvent>, usize) {
            let work = tokio::spawn(self.start(cmd));
            let mut events = Vec::new();
            let mut asked = 0;
            for answer in answers {
                loop {
                    match self.ev_rx.recv().await.unwrap() {
                        AppEvent::OverwritePrompt(question) => {
                            asked += 1;
                            let _ = question.responder.send(*answer);
                            break;
                        }
                        other => events.push(other),
                    }
                }
            }
            work.await.unwrap();
            events.extend(self.events());
            asked += count(&events, |e| matches!(e, AppEvent::OverwritePrompt(_)));
            (events, asked)
        }

        pub(super) fn save(&self, origin: DocOrigin, path: &str, content: &str) -> EditorSave {
            EditorSave {
                save_id: Uuid::new_v4(),
                tab_id: self.tab_id,
                origin,
                path: path.into(),
                saved_as_from: None,
                content: content.into(),
                encoding: EditorEncoding::Utf8,
                truncated: false,
            }
        }

        /// Runs a save and returns its only result.
        pub(super) async fn save_result(&mut self, save: EditorSave) -> Result<(), EditorFailure> {
            let id = save.save_id;
            let events = self.run(UiCommand::WriteFileFromEditor(save)).await;
            let mut results = events.into_iter().filter_map(|e| match e {
                AppEvent::EditorSaveFinished { save_id, result, .. } if save_id == id => {
                    Some(result)
                }
                _ => None,
            });
            let result = results.next().expect("every save is answered");
            assert!(results.next().is_none());
            result
        }
    }

    pub(super) fn count(events: &[AppEvent], pick: impl Fn(&AppEvent) -> bool) -> usize {
        events.iter().filter(|e| pick(e)).count()
    }

    fn open_failure(events: &[AppEvent]) -> Option<&EditorFailure> {
        events.iter().find_map(|e| match e {
            AppEvent::EditorOpenFailed { failure, .. } => Some(failure),
            _ => None,
        })
    }

    fn opened(events: &[AppEvent]) -> Option<&EditorFile> {
        events.iter().find_map(|e| match e {
            AppEvent::EditorFileLoaded(file) => Some(file),
            _ => None,
        })
    }

    #[tokio::test]
    async fn moving_onto_existing_files_asks_once_and_refreshes_once() {
        let mut h = Harness::new();
        let files = [("/a", "1"), ("/b", "2"), ("/c", "3"), ("/d/a", "old"), ("/d/b", "old")];
        let fs = Arc::new(FakeServer::new(&files));
        h.connect("a", &fs).await;
        let items = ["a", "b", "c"].map(|n| (format!("/{n}"), format!("/d/{n}")));
        let cmd = UiCommand::RenameRemote {
            id: Uuid::new_v4(),
            tab_id: h.tab_id,
            server: None,
            items: items.to_vec(),
        };
        let (events, asked) = h.run_answering(cmd, &[OverwriteChoice::OverwriteAll]).await;
        assert_eq!(asked, 1);
        assert_eq!(fs.text("/d/a").as_deref(), Some("1"));
        assert_eq!(fs.text("/d/b").as_deref(), Some("2"));
        assert_eq!(fs.text("/d/c").as_deref(), Some("3"));
        assert_eq!(count(&events, |e| matches!(e, AppEvent::RemoteListing { .. })), 1);
    }

    #[tokio::test]
    async fn refused_overwriting_leaves_everything_and_does_not_refresh() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/a", "new"), ("/b", "old")]));
        h.connect("a", &fs).await;
        let tab_id = h.tab_id;
        let (from, to) = ("/a".to_string(), "/b".to_string());
        for cmd in [
            UiCommand::RenameRemote {
                id: Uuid::new_v4(),
                tab_id,
                server: None,
                items: vec![(from.clone(), to.clone())],
            },
            UiCommand::DuplicateRemote {
                id: Uuid::new_v4(),
                tab_id,
                server: None,
                from,
                to,
            },
        ] {
            let (_, asked) = h.run_answering(cmd, &[OverwriteChoice::Cancel]).await;
            assert_eq!(asked, 1);
            assert_eq!(fs.text("/a").as_deref(), Some("new"));
            assert_eq!(fs.text("/b").as_deref(), Some("old"));
        }
        assert_eq!(fs.count("list"), 0);
        assert_eq!(fs.count("copy"), 0);
    }

    #[tokio::test]
    async fn late_answer_does_not_put_the_old_listing_into_a_new_session() {
        let mut h = Harness::new();
        let old = Arc::new(FakeServer::new(&[("/a", "new"), ("/b", "old")]));
        h.connect("a", &old).await;
        let cmd = UiCommand::RenameRemote {
            id: Uuid::new_v4(),
            tab_id: h.tab_id,
            server: None,
            items: vec![("/a".into(), "/b".into())],
        };
        let work = tokio::spawn(h.start(cmd));
        let Some(AppEvent::OverwritePrompt(question)) = h.ev_rx.recv().await else {
            panic!("question expected");
        };
        let new = Arc::new(FakeServer::new(&[("/a", "other"), ("/b", "other")]));
        h.connect("b", &new).await;
        let _ = question.responder.send(OverwriteChoice::Overwrite);
        work.await.unwrap();
        assert_eq!(old.text("/b").as_deref(), Some("new"));
        assert_eq!(new.text("/b").as_deref(), Some("other"));
        let listing = |e: &AppEvent| matches!(e, AppEvent::RemoteListing { .. });
        assert_eq!(count(&h.events(), listing), 0);
    }

    #[tokio::test]
    async fn local_rename_asks_too() {
        let mut h = Harness::new();
        let path = |name: &str| h.dir.path().join(name);
        let (from, to) = (path("a.txt"), path("b.txt"));
        std::fs::write(&from, "new").unwrap();
        std::fs::write(&to, "old").unwrap();
        let cmd = || UiCommand::RenameLocal {
            tab_id: Uuid::nil(),
            from: from.clone(),
            to: to.clone(),
        };
        h.run_answering(cmd(), &[OverwriteChoice::Skip]).await;
        assert_eq!(std::fs::read_to_string(&to).unwrap(), "old");
        assert!(from.exists());
        h.run_answering(cmd(), &[OverwriteChoice::Overwrite]).await;
        assert_eq!(std::fs::read_to_string(&to).unwrap(), "new");
        assert!(!from.exists());
    }

    #[tokio::test]
    async fn document_is_not_written_to_another_server() {
        let mut h = Harness::new();
        let first = Arc::new(FakeServer::new(&[("/etc/hosts", "a")]));
        let second = Arc::new(FakeServer::new(&[("/etc/hosts", "b")]));
        h.connect("a", &first).await;
        let read = |reload| UiCommand::ReadFileForEditor {
            tab_id: Uuid::nil(),
            server: None,
            path: "/etc/hosts".into(),
            is_local: false,
            preferred_encoding: EditorEncoding::Utf8,
            reload,
        };
        let on_tab = |mut cmd, id| {
            if let UiCommand::ReadFileForEditor { tab_id, .. } = &mut cmd {
                *tab_id = id;
            }
            cmd
        };
        let tab_id = h.tab_id;
        let origin = opened(&h.run(on_tab(read(None), tab_id)).await)
            .unwrap()
            .origin
            .clone();
        assert_eq!(origin, DocOrigin::Remote(identity("a")));

        h.connect("b", &second).await;
        let expected = EditorFailure::OtherServer {
            document: identity("a"),
            session: identity("b"),
        };
        for path in ["/etc/hosts", "/etc/copy"] {
            let save = h.save(origin.clone(), path, "changed a");
            assert_eq!(h.save_result(save).await.as_ref(), Err(&expected));
        }
        assert_eq!(second.count("write"), 0);
        assert_eq!(second.text("/etc/hosts").as_deref(), Some("b"));

        let reload = read(Some((Uuid::new_v4(), origin.clone())));
        let events = h.run(on_tab(reload, tab_id)).await;
        assert_eq!(open_failure(&events), Some(&expected));
        assert!(opened(&events).is_none());
        let external = UiCommand::OpenExternalEditorCustom {
            tab_id,
            remote_path: "/etc/hosts".into(),
            editor_cmd: None,
            server: Some(identity("a")),
        };
        assert_eq!(open_failure(&h.run(external).await), Some(&expected));

        // The same server opened again takes it.
        h.connect("a", &first).await;
        let save = h.save(origin, "/etc/hosts", "changed a");
        assert_eq!(h.save_result(save).await, Ok(()));
        assert_eq!(first.text("/etc/hosts").as_deref(), Some("changed a"));
    }

    #[tokio::test]
    async fn every_save_that_fails_is_reported() {
        let mut h = Harness::new();
        let remote = DocOrigin::Remote(identity("a"));
        let save = h.save(remote.clone(), "/f", "text");
        assert_eq!(h.save_result(save).await, Err(EditorFailure::NotConnected));

        let mut server = FakeServer::new(&[("/f", "old")]);
        server.read_only = true;
        h.connect("a", &Arc::new(server)).await;
        let save = h.save(remote, "/f", "text");
        assert!(matches!(h.save_result(save).await, Err(EditorFailure::Other(_))));

        let missing = h.dir.path().join("no such dir").join("f");
        let save = h.save(DocOrigin::Local, &missing.to_string_lossy(), "text");
        assert!(matches!(h.save_result(save).await, Err(EditorFailure::Other(_))));

        let target = h.dir.path().join("f");
        let save = h.save(DocOrigin::Local, &target.to_string_lossy(), "text");
        assert_eq!(h.save_result(save).await, Ok(()));
        assert_eq!(std::fs::read_to_string(target).unwrap(), "text");
    }

    #[tokio::test]
    async fn result_of_a_save_comes_only_after_writing() {
        let mut h = Harness::new();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let mut server = FakeServer::new(&[("/f", "old")]);
        server.write_gate = Some(gate.clone());
        h.connect("a", &Arc::new(server)).await;
        let save = h.save(DocOrigin::Remote(identity("a")), "/f", "text");
        let work = tokio::spawn(h.start(UiCommand::WriteFileFromEditor(save)));
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        let finished = |e: &AppEvent| matches!(e, AppEvent::EditorSaveFinished { .. });
        assert_eq!(count(&h.events(), finished), 0);
        gate.add_permits(1);
        work.await.unwrap();
        assert_eq!(count(&h.events(), finished), 1);
    }

    #[tokio::test]
    async fn truncated_document_is_never_written() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/big", "whole")]));
        h.connect("a", &fs).await;
        let local = h.dir.path().join("big");
        std::fs::write(&local, "whole").unwrap();
        for (origin, path) in [
            (DocOrigin::Remote(identity("a")), "/big".to_string()),
            (DocOrigin::Local, local.to_string_lossy().into_owned()),
        ] {
            let mut save = h.save(origin, &path, "who");
            save.truncated = true;
            assert_eq!(h.save_result(save).await, Err(EditorFailure::Truncated));
        }
        assert_eq!(fs.text("/big").as_deref(), Some("whole"));
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "whole");
    }

    #[tokio::test]
    async fn every_way_to_read_a_large_file_marks_it_as_truncated() {
        let mut h = Harness::new();
        // The limit falls into the middle of the last letter.
        let text = "x".repeat(MAX_EDITOR_TEXT_BYTES - 1) + "\u{1EC7}";
        let fs = Arc::new(FakeServer::new(&[("/big", &text)]));
        h.connect("a", &fs).await;
        let local = h.dir.path().join("big");
        std::fs::write(&local, &text).unwrap();
        let tab_id = h.tab_id;

        for (path, is_local) in [
            ("/big".to_string(), false),
            (local.to_string_lossy().into_owned(), true),
        ] {
            let read = UiCommand::ReadFileForEditor {
                tab_id,
                server: None,
                path,
                is_local,
                preferred_encoding: EditorEncoding::Utf8,
                reload: None,
            };
            let events = h.run(read).await;
            let file = opened(&events).unwrap();
            assert!(file.truncated);
            assert_eq!(file.encoding, EditorEncoding::Utf8);
            assert_eq!(file.content.len(), MAX_EDITOR_TEXT_BYTES - 1);
        }

        let whole = vec![b'x'; MAX_EDITOR_TEXT_BYTES];
        let (bytes, truncated) = read_editor_bytes(&whole[..]).await.unwrap();
        assert!(!truncated && bytes.len() == MAX_EDITOR_TEXT_BYTES);
    }

    #[test]
    fn decoded_text_can_be_saved_without_a_loss() {
        let every_byte: Vec<u8> = (0..=255).collect();
        let with_bom = |rest: &[u8]| [&[0xEF, 0xBB, 0xBF], rest].concat();
        for bytes in [
            every_byte.clone(),
            with_bom(&every_byte),
            with_bom("Ti\u{1EBF}ng".as_bytes()),
            "Ti\u{1EBF}ng".as_bytes().to_vec(),
            // GBK
            vec![0xD6, 0xD0, 0xCE, 0xC4],
            with_bom(&[]),
        ] {
            for preferred in [
                EditorEncoding::Utf8,
                EditorEncoding::Utf8Bom,
                EditorEncoding::Windows1252,
            ] {
                let (text, encoding, _) = decode_editor_bytes(&bytes, preferred);
                assert_eq!(encode_editor_text(&text, encoding), Ok(bytes.clone()), "{preferred:?}");
            }
        }
    }

    #[tokio::test]
    async fn characters_that_the_encoding_does_not_have_are_never_replaced() {
        let ansi = EditorEncoding::Windows1252;
        assert_eq!(find_unencodable("a\nb\u{20AC}\u{E9}\n", ansi), None);
        // Bytes 0x80 to 0x9F mean other characters than these control characters.
        assert_eq!(find_unencodable("a\r\nb\u{85}", ansi), Some((2, '\u{85}')));
        let text = "one\nTi\u{1EBF}ng Vi\u{1EC7}t";
        assert_eq!(find_unencodable(text, ansi), Some((2, '\u{1EBF}')));
        assert_eq!(find_unencodable(text, EditorEncoding::Utf8), None);

        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/f", "old")]));
        h.connect("a", &fs).await;
        let local = h.dir.path().join("f");
        std::fs::write(&local, "old").unwrap();
        for (origin, path) in [
            (DocOrigin::Remote(identity("a")), "/f".to_string()),
            (DocOrigin::Local, local.to_string_lossy().into_owned()),
        ] {
            let mut save = h.save(origin, &path, text);
            save.encoding = ansi;
            let refused = Err(EditorFailure::NotEncodable('\u{1EBF}'));
            assert_eq!(h.save_result(save).await, refused);
        }
        assert_eq!((fs.count("write"), fs.text("/f").as_deref()), (0, Some("old")));
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "old");
    }

    #[tokio::test]
    async fn opened_link_enters_a_directory_or_is_treated_as_a_file() {
        let mut h = Harness::new();
        let server = FakeServer::new(&[("/dir/", ""), ("/file", "text")]);
        h.connect("a", &Arc::new(server)).await;
        let tab_id = h.tab_id;
        let open = |path: &str| UiCommand::OpenRemoteSymlink {
            tab_id,
            path: path.into(),
        };
        let is_file = |e: &AppEvent| match e {
            AppEvent::RemoteLinkIsFile { path, server, .. } => {
                path == "/file" && *server == identity("a")
            }
            _ => false,
        };
        let is_listing = |e: &AppEvent| matches!(e, AppEvent::RemoteListing { .. });
        let events = h.run(open("/file")).await;
        assert_eq!((count(&events, is_file), count(&events, is_listing)), (1, 0));
        // Its text is not read here, because an external editor may be configured for it.
        assert!(opened(&events).is_none());

        let events = h.run(open("/dir")).await;
        assert_eq!((count(&events, is_file), count(&events, is_listing)), (0, 1));

        // A lost connection says nothing about the link.
        let mut server = FakeServer::new(&[("/file", "text")]);
        server.unreachable = Some("/file".into());
        h.connect("a", &Arc::new(server)).await;
        let events = h.run(open("/file")).await;
        assert!(matches!(open_failure(&events), Some(EditorFailure::Other(_))));
        assert_eq!(count(&events, is_file), 0);
    }

    #[tokio::test]
    async fn save_as_asks_before_replacing_a_file() {
        let mut h = Harness::new();
        let mut server = FakeServer::new(&[("/f", "f"), ("/g", "g"), ("/dir/", ""), ("/lost", "")]);
        server.unreachable = Some("/lost".into());
        let fs = Arc::new(server);
        h.connect("a", &fs).await;
        for name in ["f", "g"] {
            std::fs::write(h.dir.path().join(name), name).unwrap();
        }
        let local = |name: &str| h.dir.path().join(name).to_string_lossy().into_owned();
        let paths = [
            (DocOrigin::Remote(identity("a")), ["/f", "/g", "/new"].map(String::from)),
            (DocOrigin::Local, [local("f"), local("g"), local("new")]),
        ];
        let text = |fs: &FakeServer, origin: &DocOrigin, path: &str| match origin {
            DocOrigin::Local => std::fs::read_to_string(path).ok(),
            DocOrigin::Remote(_) => fs.text(path),
        };
        for (origin, [source, existing, free]) in paths {
            let mut save = h.save(origin.clone(), &existing, "text");
            save.saved_as_from = Some(source.clone());
            let result = |events: &[AppEvent]| {
                events.iter().find_map(|e| match e {
                    AppEvent::EditorSaveFinished { result, .. } => Some(result.clone()),
                    _ => None,
                })
            };
            let cmd = || UiCommand::WriteFileFromEditor(save.clone());
            let (events, asked) = h.run_answering(cmd(), &[OverwriteChoice::Cancel]).await;
            assert_eq!((asked, result(&events)), (1, Some(Err(EditorFailure::Declined))));
            assert_eq!(text(&fs, &origin, &existing).as_deref(), Some("g"));

            let (events, asked) = h.run_answering(cmd(), &[OverwriteChoice::Overwrite]).await;
            assert_eq!((asked, result(&events)), (1, Some(Ok(()))));
            assert_eq!(text(&fs, &origin, &existing).as_deref(), Some("text"));

            // Nothing to ask about.
            save.path = free.clone();
            let cmd = UiCommand::WriteFileFromEditor(save.clone());
            let (events, asked) = h.run_answering(cmd, &[]).await;
            assert_eq!((asked, result(&events)), (0, Some(Ok(()))));
            assert_eq!(text(&fs, &origin, &free).as_deref(), Some("text"));
        }

        let writes = fs.count("write");
        for (path, expected) in [("/dir", Some(EditorFailure::TargetIsDirectory)), ("/lost", None)] {
            let mut save = h.save(DocOrigin::Remote(identity("a")), path, "text");
            save.saved_as_from = Some("/f".into());
            let failure = h.save_result(save).await.unwrap_err();
            assert!(expected.is_none_or(|e| e == failure), "{path}: {failure}");
        }
        assert_eq!(fs.count("write"), writes);
    }

    #[tokio::test]
    async fn answer_for_all_holds_for_one_user_action() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/a", "old"), ("/b", "old")]));
        h.connect("a", &fs).await;
        for name in ["a", "b"] {
            std::fs::write(h.dir.path().join(name), "new").unwrap();
        }
        let (tab_id, dir) = (h.tab_id, h.dir.path().to_path_buf());
        let options = TransferOptions {
            overwrite: OverwritePolicy::Ask,
            ..Default::default()
        };
        let foreground = |name: &str, batch: &TransferBatch| UiCommand::ForegroundTransfer {
            tab_id,
            server: None,
            item_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source: dir.join(name).to_string_lossy().into_owned(),
            destination: format!("/{name}"),
            is_dir: false,
            is_link: false,
            delete_source: false,
            options: options.clone(),
            batch: batch.clone(),
            rest: TransferRest::default(),
        };
        let background = |name: &str, batch: &TransferBatch| UiCommand::Upload {
            tab_id,
            server: None,
            local: dir.join(name),
            remote: format!("/{name}"),
            is_dir: false,
            options: options.clone(),
            batch: batch.clone(),
        };
        let is_question = |e: &AppEvent| matches!(e, AppEvent::OverwritePrompt(_));

        // The rest of an action can go on in the background.
        let action = TransferBatch::new();
        let answer = [OverwriteChoice::OverwriteAll];
        let (_, asked) = h.run_answering(foreground("a", &action), &answer).await;
        assert_eq!(asked, 1);
        h.start(background("b", &action)).await;
        h.wait_for_queue().await;
        assert_eq!(count(&h.events(), is_question), 0);
        assert_eq!(fs.text("/a").as_deref(), Some("new"));
        assert_eq!(fs.text("/b").as_deref(), Some("new"));

        // The next one asks again, in both ways.
        fs.put("/b", "old");
        let (_, asked) = h
            .run_answering(foreground("b", &TransferBatch::new()), &[OverwriteChoice::Skip])
            .await;
        assert_eq!(asked, 1);
        h.start(background("b", &TransferBatch::new())).await;
        let question = h
            .next(|e| match e {
                AppEvent::OverwritePrompt(question) => Some(question),
                _ => None,
            })
            .await;
        let _ = question.responder.send(OverwriteChoice::Skip);
        h.wait_for_queue().await;
        assert_eq!(fs.text("/b").as_deref(), Some("old"));
    }

    #[tokio::test]
    async fn checklist_is_executed_only_on_the_server_it_was_made_for() {
        let mut h = Harness::new();
        let first = Arc::new(FakeServer::new(&[("/r/", "")]));
        let second = Arc::new(FakeServer::new(&[("/r/", "")]));
        h.connect("a", &first).await;
        let local_root = h.dir.path().join("local");
        std::fs::create_dir(&local_root).unwrap();
        std::fs::write(local_root.join("x"), "text").unwrap();
        let scope = SyncScope {
            tab_id: h.tab_id,
            local_root,
            remote_root: "/r".into(),
            options: SyncOptions::default(),
        };
        let preview_id = Uuid::new_v4();
        let events = h
            .run(UiCommand::SyncPreview {
                id: preview_id,
                scope: scope.clone(),
                server: None,
            })
            .await;
        let (server, items) = events
            .into_iter()
            .find_map(|e| match e {
                AppEvent::SyncChecklistReady { id, server, found } if id == preview_id => {
                    Some((server, found.checklist))
                }
                _ => None,
            })
            .expect("checklist");
        assert_eq!((server.clone(), items.len()), (identity("a"), 1));

        let run = SyncRun {
            scope: scope.clone(),
            server: server.clone(),
            use_trash: false,
        };
        let execute = |id| UiCommand::SyncExecute {
            id,
            run: run.clone(),
            items: items.clone(),
            rest: TransferRest::default(),
        };
        h.connect("b", &second).await;
        let refused = Uuid::new_v4();
        let events = h.run(execute(refused)).await;
        let is_refusal = |e: &AppEvent| match e {
            AppEvent::SyncFailed { id, failure } => {
                *id == refused && matches!(failure, SyncFailure::OtherServer { .. })
            }
            _ => false,
        };
        assert_eq!(count(&events, is_refusal), 1);
        assert!(second.text("/r/x").is_none() && second.count("write") == 0);

        h.connect("a", &first).await;
        let events = h.run(execute(Uuid::new_v4())).await;
        assert_eq!(count(&events, |e| matches!(e, AppEvent::SyncFinished { .. })), 1);
        assert_eq!(first.text("/r/x").as_deref(), Some("text"));
    }

    #[tokio::test]
    async fn synchronization_deletes_local_files_the_way_it_was_told() {
        assert!(sync::hooks(true).delete_local.is_some());
        assert!(sync::hooks(false).delete_local.is_none());

        let h = Harness::new();
        h.connect("a", &Arc::new(FakeServer::new(&[("/r/", "")]))).await;
        let local_root = h.dir.path().join("local");
        std::fs::create_dir(&local_root).unwrap();
        let extra = local_root.join("extra");
        std::fs::write(&extra, "text").unwrap();
        let scope = SyncScope {
            tab_id: h.tab_id,
            local_root,
            remote_root: "/r".into(),
            options: SyncOptions {
                direction: SyncDirection::Local,
                criterion: SyncCriterion::Both,
                delete_extraneous: true,
                ..Default::default()
            },
        };
        let items = [SyncChecklistItem {
            relative_path: "extra".into(),
            is_dir: false,
            kind: SyncActionKind::DeleteLocal,
            local_size: Some(4),
            remote_size: None,
            local_mtime: None,
            remote_mtime: None,
            selected: true,
        }];
        let full = SyncHooks {
            delete_local: Some(Arc::new(|_: &Path| Err(std::io::Error::other("bin is full")))),
            ..sync::hooks(false)
        };
        let run = SyncRun {
            scope,
            server: identity("a"),
            use_trash: true,
        };
        let (progress, _received) = mpsc::unbounded_channel();
        let job = session_job(&h.sessions, h.tab_id, Some(&run.server)).await;
        let Ok(job) = job else {
            panic!("the session is open");
        };
        let outcome = sync::execute(&job, &run, &items, full, &progress).await;
        let [undone] = &outcome.undone[..] else {
            panic!("the failure has to be reported");
        };
        let message = undone.reason.to_string();
        assert!(message.contains("bin is full"), "{message}");
        assert!(extra.exists(), "never deleted in another way");
    }

    #[tokio::test]
    async fn failed_upload_from_an_external_editor_is_reported_and_kept() {
        let mut h = Harness::new();
        let mut server = FakeServer::new(&[("/f", "old")]);
        server.read_only = true;
        let fs = Arc::new(server);
        h.connect("a", &fs).await;
        let manager = h.edited.manager(h.tab_id, &identity("a")).unwrap();
        let record = manager.checkout_for_edit(fs.as_ref(), "/f").await.unwrap();
        drop(manager);
        let local_path = record.local_temp_path;
        std::fs::write(&local_path, "changed").unwrap();
        h.start(UiCommand::RetryEditedFile {
            local_path: local_path.clone(),
        })
        .await;
        let (server, event) = h
            .next(|e| match e {
                AppEvent::ExternalEdit { server, event, .. } => Some((server, event)),
                _ => None,
            })
            .await;
        assert_eq!(server, identity("a"));
        assert!(matches!(&event, EditorEvent::UploadFailed { local_path: l, remote_path, .. }
            if *l == local_path && remote_path == "/f"));

        // The file outlives the session.
        let tab_id = h.tab_id;
        h.run(UiCommand::Disconnect { tab_id }).await;
        let pending = h.edited.pending(Some(&[tab_id]));
        assert!(pending.len() == 1 && !pending[0].connected);
        assert_eq!(std::fs::read_to_string(&local_path).unwrap(), "changed");
        let _ = h.edited.discard(&local_path, true);
    }

    #[tokio::test]
    async fn file_that_opens_late_in_an_external_editor_is_announced() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/f", "text")]));
        h.connect("a", &fs).await;
        fs.silent.store(true, Ordering::SeqCst);
        let tab_id = h.tab_id;
        let work = tokio::spawn(h.start(UiCommand::OpenExternalEditorCustom {
            tab_id,
            remote_path: "/f".into(),
            editor_cmd: None,
            server: None,
        }));
        let is_told = |e| has_log(&[e], LogLevel::Info, &["/f is still", "external editor"]);
        h.next(|e| is_told(e).then_some(())).await;
        fs.silent.store(false, Ordering::SeqCst);
        h.start(UiCommand::Disconnect { tab_id }).await;
        work.await.unwrap();
    }

    /// Uploads of `count` local files with the names `f0`, `f1`...
    pub(super) fn upload_commands(h: &Harness, count: usize) -> Vec<UiCommand> {
        let upload = |n: usize| {
            let local = h.dir.path().join(format!("f{n}"));
            std::fs::write(&local, "text").unwrap();
            UiCommand::Upload {
                tab_id: h.tab_id,
                server: None,
                local,
                remote: format!("/f{n}"),
                is_dir: false,
                options: TransferOptions::default(),
                batch: TransferBatch::new(),
            }
        };
        (0..count).map(upload).collect()
    }

    fn foreground_upload(h: &Harness, local: &Path, remote: &str, rest: &TransferRest) -> UiCommand {
        UiCommand::ForegroundTransfer {
            tab_id: h.tab_id,
            server: None,
            item_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source: local.to_string_lossy().into_owned(),
            destination: remote.into(),
            is_dir: local.is_dir(),
            is_link: false,
            delete_source: false,
            options: TransferOptions::default(),
            batch: TransferBatch::new(),
            rest: rest.clone(),
        }
    }

    fn foreground_result(events: &[AppEvent]) -> Option<(&TransferTally, ForegroundEnd)> {
        events.iter().find_map(|e| match e {
            AppEvent::ForegroundDone { tally, end, .. } => Some((tally, *end)),
            _ => None,
        })
    }

    pub(super) async fn wait_until(what: &str, is_true: impl Fn() -> bool) {
        let waiting = async {
            while !is_true() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(20), waiting).await;
        waited.unwrap_or_else(|_| panic!("{what}"));
    }

    #[tokio::test]
    async fn nothing_goes_on_after_a_session_was_closed() {
        let mut h = Harness::new();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let mut server = FakeServer::new(&[]);
        server.write_gate = Some(gate.clone());
        let fs = Arc::new(server);
        h.connect("a", &fs).await;
        let queue = Arc::downgrade(&h.queue().await);
        for cmd in upload_commands(&h, 5) {
            h.start(cmd).await;
        }
        let watched = h.dir.path().join("watched");
        std::fs::write(&watched, "text").unwrap();
        let cmd = foreground_upload(&h, &watched, "/watched", &TransferRest::default());
        let foreground = tokio::spawn(h.start(cmd));
        // Three items of the queue at once, and the one in the foreground.
        wait_until("transfers run", || fs.count("write") == 4).await;

        let tab_id = h.tab_id;
        h.run(UiCommand::Disconnect { tab_id }).await;
        assert_eq!(fs.count("close"), 1);
        foreground.await.unwrap();
        gate.add_permits(100);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fs.count("write"), 4, "the other items must not start");
        for n in 0..5 {
            assert_ne!(fs.text(&format!("/f{n}")).as_deref(), Some("text"));
        }
        wait_until("the queue is given up", || queue.upgrade().is_none()).await;
        assert_eq!(Arc::strong_count(&fs), 1, "nobody keeps the connection");

        // A transfer that is asked for now finds no session.
        let events = h.run(foreground_upload(&h, &watched, "/late", &TransferRest::default())).await;
        assert_eq!(foreground_result(&events).unwrap().1, ForegroundEnd::NotConnected);
    }

    #[tokio::test]
    async fn closed_session_shows_its_transfers_as_stopped() {
        let mut h = Harness::new();
        let mut server = FakeServer::new(&[]);
        server.write_gate = Some(Arc::new(tokio::sync::Semaphore::new(0)));
        h.connect("a", &Arc::new(server)).await;
        for cmd in upload_commands(&h, 4) {
            h.start(cmd).await;
        }
        let tab_id = h.tab_id;
        let events = h.run(UiCommand::Disconnect { tab_id }).await;
        let last = events.iter().rev().find_map(|e| match e {
            AppEvent::QueueUpdated { items, .. } => Some(items),
            _ => None,
        });
        let items = last.unwrap();
        assert_eq!(items.len(), 4);
        assert!(items.iter().all(|i| i.status == TransferStatus::Cancelled));
    }

    #[tokio::test]
    async fn closed_session_does_not_log_in_again() {
        use std::sync::atomic::AtomicUsize;
        let h = Harness::new();
        let logins = Arc::new(AtomicUsize::new(0));
        let mut server = FakeServer::new(&[("/dir/", "")]);
        server.write_gate = Some(Arc::new(tokio::sync::Semaphore::new(0)));
        let server = Arc::new(server);
        let (counted, connection) = (logins.clone(), server.clone());
        let factory: rscp_core::reconnect::FsFactory = Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            let fs: Arc<dyn RemoteFileSystem> = connection.clone();
            Box::pin(async move { Ok(fs) })
        });
        let fs = rscp_core::ReconnectingFileSystem::connect(factory).await.unwrap();
        let fs: Arc<dyn RemoteFileSystem> = Arc::new(fs);
        let ctx = egui::Context::default();
        let (queue, dirs) = open_queue(&h.sessions, &fs, h.tab_id, &h.ev_tx, &ctx);
        let session = SessionRuntime::new(fs.clone(), queue, dirs, "a".into(), identity("a"));
        h.sessions.lock().await.insert(h.tab_id, session);
        for cmd in upload_commands(&h, 5) {
            h.start(cmd).await;
        }
        wait_until("transfers run", || server.count("write") == 3).await;
        h.start(UiCommand::Disconnect { tab_id: h.tab_id }).await;
        assert!(matches!(fs.list_dir("/dir").await, Err(CoreError::ConnectionLost(_))));
        assert_eq!((logins.load(Ordering::SeqCst), server.count("write")), (1, 3));
    }

    pub(super) fn local_site(dir: &Path) -> SessionConfig {
        SessionConfig {
            protocol: Protocol::Local,
            host: dir.to_string_lossy().into_owned(),
            initial_remote_dir: Some(dir.to_string_lossy().into_owned()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn connecting_elsewhere_closes_the_session_that_the_tab_has() {
        let mut h = Harness::new();
        let mut server = FakeServer::new(&[]);
        server.write_gate = Some(Arc::new(tokio::sync::Semaphore::new(0)));
        let fs = Arc::new(server);
        h.connect("a", &fs).await;
        for cmd in upload_commands(&h, 5) {
            h.start(cmd).await;
        }
        let (tab_id, config) = (h.tab_id, local_site(h.dir.path()));
        let events = h.run(UiCommand::Connect { tab_id, config, site_id: None }).await;
        assert_eq!(fs.count("close"), 1);
        assert_eq!(count(&events, |e| matches!(e, AppEvent::Connected { .. })), 1);
        assert_eq!(h.queue().await.unfinished_count(), 0);

        // Nothing of the queue before is shown for the new session.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(count(&h.events(), |e| matches!(e, AppEvent::QueueUpdated { .. })), 0);
    }

    #[tokio::test]
    async fn attempt_to_connect_ends_with_its_tab() {
        let mut h = Harness::new();
        // Accepts connections, but never says anything.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let config = SessionConfig {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            username: "me".into(),
            auth: AuthMethod::Password("x".into()),
            ..Default::default()
        };
        let tab_id = h.tab_id;
        for closes_all in [false, true] {
            let config = config.clone();
            let attempt = tokio::spawn(h.start(UiCommand::Connect { tab_id, config, site_id: None }));
            let started = async {
                while h.sessions.lock().await.connecting.is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), started).await.unwrap();
            let (done, closed) = std::sync::mpsc::channel();
            let end = if closes_all {
                UiCommand::Shutdown { done }
            } else {
                UiCommand::Disconnect { tab_id }
            };
            h.start(end).await;
            assert_eq!(closed.try_recv().is_ok(), closes_all);
            tokio::time::timeout(Duration::from_secs(5), attempt).await.expect("given up").unwrap();
            assert!(h.sessions.lock().await.is_empty());
            let answered = |e: &AppEvent| {
                matches!(e, AppEvent::Connected { .. } | AppEvent::ConnectFailed { .. })
            };
            assert_eq!(count(&h.events(), answered), 0);
        }
    }

    /// A local directory `tree` with the files `a`, `b` and `c`.
    fn tree(h: &Harness) -> PathBuf {
        let tree = h.dir.path().join("tree");
        std::fs::create_dir(&tree).unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(tree.join(name), "text").unwrap();
        }
        tree
    }

    #[tokio::test]
    async fn file_that_fails_does_not_stop_a_directory_and_can_be_tried_again() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[]));
        h.connect("a", &fs).await;
        let tree = tree(&h);
        let refused = |path: &str| fs.refused.lock().unwrap().push(path.to_string());
        let is_about = |tally: &TransferTally, name: &str| match &tally.failed[..] {
            [(path, reason)] => {
                Path::new(path).ends_with(name) && reason.contains("Permission denied")
            }
            _ => false,
        };

        refused("/fg/a");
        let rest = TransferRest::default();
        let events = h.run(foreground_upload(&h, &tree, "/fg", &rest)).await;
        let (tally, end) = foreground_result(&events).unwrap();
        assert_eq!((tally.files, tally.at_least, end), (2, false, ForegroundEnd::Finished));
        assert!(is_about(tally, "a"), "{tally:?}");
        assert_eq!(fs.text("/fg/c").as_deref(), Some("text"));

        // Only the one that has failed is transferred again.
        fs.refused.lock().unwrap().clear();
        let before = fs.count("write");
        let events = h.run(foreground_upload(&h, &tree, "/fg", &rest)).await;
        let expected = TransferTally {
            files: 1,
            ..Default::default()
        };
        assert_eq!(foreground_result(&events).unwrap(), (&expected, ForegroundEnd::Finished));
        assert_eq!(fs.count("write"), before + 1);
        assert_eq!(fs.text("/fg/a").as_deref(), Some("text"));

        // The same in the queue.
        refused("/bg/a");
        let tab_id = h.tab_id;
        h.start(UiCommand::Upload {
            tab_id,
            server: None,
            local: tree.clone(),
            remote: "/bg".into(),
            is_dir: true,
            options: TransferOptions::default(),
            batch: TransferBatch::new(),
        })
        .await;
        let ended = |e| match e {
            AppEvent::QueueItemEnded { item_id, tally, .. } => Some((item_id, tally)),
            _ => None,
        };
        let (item_id, tally) = h.next(ended).await;
        assert_eq!((tally.files, tally.at_least), (2, false));
        assert!(is_about(&tally, "a"), "{tally:?}");
        fs.refused.lock().unwrap().clear();
        let before = fs.count("write");
        h.start(UiCommand::QueueRetryItem { tab_id, item_id }).await;
        let (_, tally) = h.next(ended).await;
        assert!(tally.failed.is_empty() && tally.folders == 1);
        assert_eq!(fs.count("write"), before + 1);
    }

    #[tokio::test]
    async fn lost_connection_ends_what_would_fail_as_well() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[]));
        h.connect("a", &fs).await;
        let tree = tree(&h);
        fs.closed.store(true, Ordering::SeqCst);
        let rest = TransferRest::default();
        let events = h.run(foreground_upload(&h, &tree.join("a"), "/a", &rest)).await;
        let (tally, end) = foreground_result(&events).unwrap();
        assert_eq!((end, tally.failed.len()), (ForegroundEnd::Hopeless, 1));
        assert!(!tally.at_least);
        let events = h.run(foreground_upload(&h, &tree, "/tree", &rest)).await;
        let (tally, end) = foreground_result(&events).unwrap();
        assert_eq!((end, tally.at_least), (ForegroundEnd::Hopeless, true));
    }

    #[tokio::test]
    async fn synchronization_goes_on_and_tells_what_is_left() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/r/", "")]));
        h.connect("a", &fs).await;
        fs.refused.lock().unwrap().push("/r/a".into());
        let item = |name: &str| SyncChecklistItem {
            relative_path: name.into(),
            is_dir: false,
            kind: SyncActionKind::UploadNew,
            local_size: Some(4),
            remote_size: None,
            local_mtime: None,
            remote_mtime: None,
            selected: true,
        };
        let run = SyncRun {
            scope: SyncScope {
                tab_id: h.tab_id,
                local_root: tree(&h),
                remote_root: "/r".into(),
                options: SyncOptions::default(),
            },
            server: identity("a"),
            use_trash: false,
        };
        let execute = |items| UiCommand::SyncExecute {
            id: Uuid::new_v4(),
            run: run.clone(),
            items,
            rest: TransferRest::default(),
        };
        let finished = |events: Vec<AppEvent>| {
            let found = events.into_iter().find_map(|e| match e {
                AppEvent::SyncFinished {
                    summary,
                    undone,
                    end,
                    ..
                } => Some((summary.uploaded, undone, end)),
                _ => None,
            });
            found.expect("result")
        };
        let events = h.run(execute(["a", "b", "c"].map(item).to_vec())).await;
        let (uploaded, undone, end) = finished(events);
        assert_eq!((uploaded, undone.len(), end), (2, 1, SyncEnd::Finished));
        assert_eq!(undone[0].item.relative_path, "a");

        fs.refused.lock().unwrap().clear();
        let left = undone.into_iter().map(|undone| undone.item).collect();
        let (uploaded, undone, _) = finished(h.run(execute(left)).await);
        assert_eq!((uploaded, undone.len()), (1, 0));
        assert_eq!(fs.text("/r/a").as_deref(), Some("text"));
    }

    fn upload_item(name: &str) -> SyncChecklistItem {
        SyncChecklistItem {
            relative_path: name.into(),
            is_dir: false,
            kind: SyncActionKind::UploadNew,
            local_size: Some(4),
            remote_size: None,
            local_mtime: None,
            remote_mtime: None,
            selected: true,
        }
    }

    pub(super) fn sync_scope(h: &Harness, local_root: PathBuf) -> SyncScope {
        SyncScope {
            tab_id: h.tab_id,
            local_root,
            remote_root: "/r".into(),
            options: SyncOptions::default(),
        }
    }

    /// What the end of an execution tells.
    struct SyncResult {
        uploaded: u64,
        left: Vec<SyncChecklistItem>,
        undone: Vec<rscp_core::UndoneSyncItem>,
        end: SyncEnd,
        rest: TransferRest,
    }

    fn sync_result(event: AppEvent) -> Option<SyncResult> {
        match event {
            AppEvent::SyncFinished {
                summary,
                undone,
                end,
                rest,
                ..
            } => Some(SyncResult {
                uploaded: summary.uploaded,
                left: undone.iter().map(|undone| undone.item.clone()).collect(),
                undone,
                end,
                rest,
            }),
            _ => None,
        }
    }

    pub(super) fn sync_failure(event: AppEvent) -> Option<(Uuid, SyncFailure)> {
        match event {
            AppEvent::SyncFailed { id, failure } => Some((id, failure)),
            _ => None,
        }
    }

    #[tokio::test]
    async fn synchronization_tells_how_far_it_is_and_can_be_stopped() {
        let mut h = Harness::new();
        let gate = Arc::new(tokio::sync::Semaphore::new(1));
        let mut server = FakeServer::new(&[("/r/", "")]);
        server.write_gate = Some(gate.clone());
        let fs = Arc::new(server);
        h.connect("a", &fs).await;
        let run = SyncRun {
            scope: sync_scope(&h, tree(&h)),
            server: identity("a"),
            use_trash: false,
        };
        let execute = |id, items, rest| UiCommand::SyncExecute {
            id,
            run: run.clone(),
            items,
            rest,
        };
        let all = ["a", "b", "c"].map(upload_item).to_vec();

        let id = Uuid::new_v4();
        let work = tokio::spawn(h.start(execute(id, all, TransferRest::default())));
        // The server takes one file and lets the next one wait.
        let second = h
            .next(|e| match e {
                AppEvent::SyncProgress { id: of, progress } if of == id => {
                    progress.item.filter(|item| item.number == 2)
                }
                _ => None,
            })
            .await;
        assert_eq!((second.total, second.kind), (3, SyncActionKind::UploadNew));
        assert!(Path::new(&second.path).ends_with("b"), "{}", second.path);
        h.start(UiCommand::SyncStop { id }).await;
        let result = h.next(sync_result).await;
        work.await.unwrap();
        assert_eq!((result.uploaded, result.end), (1, SyncEnd::Cancelled));
        let left: Vec<_> = result.left.iter().map(|item| &item.relative_path).collect();
        assert_eq!(left, ["b", "c"], "exactly what was not done");

        // The rest can be done later.
        gate.add_permits(10);
        h.start(execute(Uuid::new_v4(), result.left, result.rest)).await;
        let result = h.next(sync_result).await;
        assert_eq!((result.uploaded, result.end), (2, SyncEnd::Finished));
        for name in ["a", "b", "c"] {
            assert_eq!(fs.text(&format!("/r/{name}")).as_deref(), Some("text"));
        }

        // Commands do not have to come in the order they were given.
        let (id, writes) = (Uuid::new_v4(), fs.count("write"));
        h.start(UiCommand::SyncStop { id }).await;
        h.start(execute(id, vec![upload_item("a")], TransferRest::default())).await;
        let result = h.next(sync_result).await;
        assert_eq!((result.left.len(), result.end), (1, SyncEnd::Cancelled));
        assert_eq!(fs.count("write"), writes);
    }

    #[tokio::test]
    async fn comparison_ends_when_it_is_stopped_or_its_session_is_closed() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/r/", "")]));
        h.connect("a", &fs).await;
        fs.silent.store(true, Ordering::SeqCst);
        let scope = sync_scope(&h, tree(&h));
        let tab_id = h.tab_id;
        for closes in [false, true] {
            let id = Uuid::new_v4();
            let scope = scope.clone();
            let work = tokio::spawn(h.start(UiCommand::SyncPreview { id, scope, server: None }));
            let reading = |e| match e {
                AppEvent::SyncProgress {
                    id: of,
                    progress: SyncProgress { dir, .. },
                } if of == id => dir,
                _ => None,
            };
            while !matches!(h.next(reading).await, ScannedDir::Remote(dir) if dir == "/r") {}
            let end = if closes {
                UiCommand::Disconnect { tab_id }
            } else {
                UiCommand::SyncStop { id }
            };
            tokio::spawn(h.start(end));
            assert_eq!(h.next(sync_failure).await, (id, SyncFailure::Stopped));
            work.await.unwrap();
        }
    }

    #[tokio::test]
    async fn end_of_a_synchronization_is_told_in_every_case() {
        let mut h = Harness::new();
        let scope = sync_scope(&h, tree(&h));
        let id = Uuid::new_v4();
        let preview = || UiCommand::SyncPreview {
            id,
            scope: scope.clone(),
            server: None,
        };
        h.start(preview()).await;
        assert_eq!(h.next(sync_failure).await, (id, SyncFailure::NotConnected));

        let mut server = FakeServer::new(&[("/r/", "")]);
        server.panics = true;
        h.connect("a", &Arc::new(server)).await;
        let work = tokio::spawn(h.start(preview()));
        assert_eq!(h.next(sync_failure).await, (id, SyncFailure::Aborted));
        assert!(work.await.unwrap_err().is_panic());
    }

    pub(super) fn work_end(event: AppEvent) -> Option<(Uuid, RemoteWorkEnd)> {
        match event {
            AppEvent::RemoteWorkEnded { id, end } => Some((id, end)),
            _ => None,
        }
    }

    fn stopped(partly: &[&str], not_begun: usize) -> RemoteWorkEnd {
        RemoteWorkEnd::Stopped {
            partly: partly.iter().map(|path| path.to_string()).collect(),
            not_begun,
            reason: None,
        }
    }

    /// Work of every kind on `/f`, `/dir` and `/a`, in the tab of the harness.
    fn all_kinds_of_work(tab_id: Uuid) -> [(&'static str, UiCommand); 5] {
        let id = Uuid::new_v4;
        [
            (
                "delete",
                UiCommand::DeleteRemote {
                    id: id(),
                    tab_id,
                    server: None,
                    items: vec![("/f".into(), false)],
                    deletion: RemoteDeletion::ForGood,
                },
            ),
            (
                "move",
                UiCommand::RenameRemote {
                    id: id(),
                    tab_id,
                    server: None,
                    items: vec![("/a".into(), "/z/a".into()), ("/b".into(), "/z/b".into())],
                },
            ),
            (
                "duplicate",
                UiCommand::DuplicateRemote {
                    id: id(),
                    tab_id,
                    server: None,
                    from: "/c".into(),
                    to: "/copy".into(),
                },
            ),
            (
                "chmod",
                UiCommand::ChmodRecursive {
                    id: id(),
                    tab_id,
                    server: None,
                    items: vec![("/dir".into(), None)],
                    change: ModeChange::exact(0o640),
                    recursive: true,
                    add_x_to_dirs: true,
                },
            ),
            (
                "chown",
                UiCommand::ChownRecursive {
                    id: id(),
                    tab_id,
                    server: None,
                    paths: vec!["/dir".into()],
                    owner: Some("root".into()),
                    group: None,
                    recursive: true,
                },
            ),
        ]
    }

    const WORK_FILES: [(&str, &str); 6] =
        [("/a", "a"), ("/b", "b"), ("/c", "c"), ("/f", "f"), ("/dir/", ""), ("/dir/g", "g")];

    #[tokio::test]
    async fn work_that_the_closed_session_stops_is_told() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&WORK_FILES));
        h.connect("a", &fs).await;
        fs.silent.store(true, Ordering::SeqCst);
        let tab_id = h.tab_id;
        let id_of_trees = Uuid::new_v4();
        let trees = UiCommand::DeleteRemote {
            id: id_of_trees,
            tab_id,
            server: None,
            items: (0..20).map(|n| (format!("/tree{n}"), true)).collect(),
            deletion: RemoteDeletion::ForGood,
        };
        let mut names = HashMap::new();
        let mut work = vec![tokio::spawn(h.start(trees))];
        for (name, command) in all_kinds_of_work(tab_id) {
            let (UiCommand::DeleteRemote { id, .. }
            | UiCommand::RenameRemote { id, .. }
            | UiCommand::DuplicateRemote { id, .. }
            | UiCommand::ChmodRecursive { id, .. }
            | UiCommand::ChownRecursive { id, .. }) = &command
            else {
                unreachable!();
            };
            names.insert(*id, name);
            work.push(tokio::spawn(h.start(command)));
        }
        // 16 of the directories at once, and the others.
        wait_until("the server is asked", || fs.count("no answer") == 21).await;
        fs.silent.store(false, Ordering::SeqCst);
        let closing = tokio::spawn(h.start(UiCommand::Disconnect { tab_id }));

        let (id, end) = h.next(work_end).await;
        assert_eq!(id, id_of_trees, "directories are not waited for");
        let RemoteWorkEnd::Stopped {
            partly,
            not_begun: 4,
            reason: None,
        } = end
        else {
            panic!("{end:?}");
        };
        let expected: HashSet<_> = (0..16).map(|n| format!("/tree{n}")).collect();
        assert_eq!(partly.into_iter().collect::<HashSet<_>>(), expected);
        for _ in 0..5 {
            let (id, end) = h.next(work_end).await;
            let name = names.remove(&id).expect("told once");
            let expected = match name {
                "delete" => stopped(&["/f"], 0),
                "move" => stopped(&["/a"], 1),
                // It was only looked whether there is something in the way.
                "duplicate" => stopped(&[], 1),
                _ => stopped(&["/dir"], 0),
            };
            assert_eq!(end, expected, "{name}");
        }
        closing.await.unwrap();
        for work in work {
            work.await.unwrap();
        }
    }

    #[tokio::test]
    async fn end_of_work_on_the_server_is_told_in_every_case() {
        let mut h = Harness::new();
        let tab_id = h.tab_id;
        let ends = |events: Vec<AppEvent>| -> Vec<RemoteWorkEnd> {
            events.into_iter().filter_map(work_end).map(|(_, end)| end).collect()
        };
        let is_failure = |e: &AppEvent| {
            matches!(e, AppEvent::CommandRefused { .. } | AppEvent::RelocateFailed { .. })
        };
        for (name, command) in all_kinds_of_work(tab_id) {
            let events = h.run(command).await;
            assert_eq!(count(&events, is_failure), 1, "{name}");
            assert_eq!(ends(events), [RemoteWorkEnd::Finished], "{name}");
        }

        let fs = Arc::new(FakeServer::new(&WORK_FILES));
        h.connect("a", &fs).await;
        for (name, command) in all_kinds_of_work(tab_id) {
            let events = h.run(command).await;
            assert_eq!(count(&events, is_failure), 0, "{name}");
            assert_eq!(ends(events), [RemoteWorkEnd::Finished], "{name}");
        }
        assert!(fs.text("/f").is_none() && fs.text("/z/b").is_some() && fs.text("/copy").is_some());
        assert_eq!(fs.count("chmod /dir/g 640"), 1);
        assert_eq!(fs.count("chown /dir"), 2);

        // An error of the program.
        let mut server = FakeServer::new(&WORK_FILES);
        server.panics = true;
        h.connect("a", &Arc::new(server)).await;
        for (name, command) in all_kinds_of_work(tab_id) {
            if !["delete", "chmod", "chown"].contains(&name) {
                continue;
            }
            let work = tokio::spawn(h.start(command));
            assert!(work.await.unwrap_err().is_panic(), "{name}");
            assert_eq!(ends(h.events()), [RemoteWorkEnd::Aborted], "{name}");
        }
    }

    #[tokio::test]
    async fn lost_connection_ends_a_deletion_and_tells_what_is_left() {
        let mut h = Harness::new();
        let names: Vec<_> = (0..40).map(|n| format!("/f{n}")).collect();
        let files: Vec<_> = names.iter().map(|name| (name.as_str(), "text")).collect();
        let mut server = FakeServer::new(&files);
        server.unreachable = Some("/f0".into());
        let fs = Arc::new(server);
        h.connect("a", &fs).await;
        let events = h
            .run(UiCommand::DeleteRemote {
                id: Uuid::new_v4(),
                tab_id: h.tab_id,
                server: None,
                items: names.iter().map(|name| (name.clone(), false)).collect(),
                deletion: RemoteDeletion::ForGood,
            })
            .await;
        let end = events.into_iter().find_map(work_end).expect("end").1;
        let RemoteWorkEnd::Stopped {
            partly,
            not_begun,
            reason: Some(reason),
        } = end
        else {
            panic!("{end:?}");
        };
        assert!(partly == ["/f0"] && reason.contains("simulated"), "{partly:?} {reason}");
        assert!(not_begun > 0);
        assert_eq!(fs.files.lock().unwrap().len(), not_begun + 1);
    }

    #[tokio::test]
    async fn stopped_work_is_a_failure_in_the_xml_log() {
        let mut h = Harness::new();
        let log = h.dir.path().join("log.xml");
        h.run(UiCommand::ConfigureLogging {
            enable_file_log: false,
            log_file_path: String::new(),
            append: false,
            enable_xml_log: true,
            xml_log_path: log.to_string_lossy().into_owned(),
        })
        .await;
        let fs = Arc::new(FakeServer::new(&[]));
        h.connect("a", &fs).await;
        let tab_id = h.tab_id;
        let delete = |paths: &[&str]| UiCommand::DeleteRemote {
            id: Uuid::new_v4(),
            tab_id,
            server: None,
            items: paths.iter().map(|path| (path.to_string(), true)).collect(),
            deletion: RemoteDeletion::ForGood,
        };
        h.run(delete(&["/done"])).await;
        fs.silent.store(true, Ordering::SeqCst);
        let work = tokio::spawn(h.start(delete(&["/halfway"])));
        wait_until("the server is asked", || fs.count("no answer") == 1).await;
        fs.silent.store(false, Ordering::SeqCst);
        h.run(UiCommand::Disconnect { tab_id }).await;
        work.await.unwrap();

        let written = std::fs::read_to_string(&log).unwrap();
        for (path, success) in [("/done", true), ("/halfway", false)] {
            let name = format!("<filename value=\"{path}\" />");
            let (_, rest) = written.split_once(&name).unwrap_or_else(|| panic!("{path}: {written}"));
            let result = format!("<result success=\"{success}\"");
            assert!(rest.trim_start().starts_with(&result), "{path}: {written}");
        }
    }

    #[tokio::test]
    async fn incomplete_file_is_completed_by_what_the_dialog_has_kept() {
        let txt = UiText::for_lang(Lang::En);
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/r/", "")]));
        *fs.breaks_after.lock().unwrap() = Some(2);
        h.connect("a", &fs).await;
        let mut dialog = SyncDialogState::default();
        let scope = sync_scope(&h, tree(&h));
        let preview = dialog.begin_comparison(scope.clone(), txt);
        let UiCommand::SyncPreview { id, .. } = preview else {
            panic!("comparison expected");
        };
        let found = rscp_core::SyncComparison {
            checklist: vec![upload_item("a")],
            ..Default::default()
        };
        dialog.comparison_finished(id, identity("a"), found, txt);

        let begin = |dialog: &mut SyncDialogState| {
            let command = dialog.begin_execution(false, txt).expect("execution");
            let UiCommand::SyncExecute { id, rest, .. } = &command else {
                panic!("execution expected");
            };
            (*id, format!("{rest:?}"), command)
        };
        let (id, rest, command) = begin(&mut dialog);
        assert!(!rest.contains("/r/a"));
        h.start(command).await;
        let result = h.next(sync_result).await;
        assert!(matches!(result.end, SyncEnd::Stopped(_)), "{:?}", result.end);
        assert_eq!(fs.text("/r/a").as_deref(), Some("te"));
        assert!(matches!(&result.undone[..], [undone] if undone.half_written));
        dialog.execution_ended(id, identity("a"), &result.undone, result.rest, String::new());

        *fs.breaks_after.lock().unwrap() = None;
        // In the other direction the incomplete file would replace the good one.
        let mut other = scope;
        other.options.direction = SyncDirection::Local;
        let id = Uuid::new_v4();
        h.start(UiCommand::SyncPreview { id, scope: other, server: None }).await;
        let found = h
            .next(|e| match e {
                AppEvent::SyncChecklistReady { found, .. } => Some(found),
                _ => None,
            })
            .await;
        let left_out = rscp_core::IncompleteFile {
            relative_path: "a".into(),
            side: rscp_core::IncompleteSide::Remote,
        };
        assert!(found.checklist.is_empty() && found.incomplete == [left_out], "{found:?}");

        let (_, rest, command) = begin(&mut dialog);
        assert!(rest.contains("/r/a"), "{rest}");
        h.start(command).await;
        let result = h.next(sync_result).await;
        assert_eq!((result.uploaded, result.left.len()), (1, 0));
        assert_eq!(fs.text("/r/a").as_deref(), Some("text"));
    }

    #[tokio::test]
    async fn server_that_does_not_answer_does_not_stop_the_other_tabs() {
        let mut h = Harness::new();
        let silent = Arc::new(FakeServer::new(&[("/f", "text"), ("/r/", "")]));
        h.connect("a", &silent).await;
        silent.silent.store(true, Ordering::SeqCst);
        let (tab_id, other_tab) = (h.tab_id, Uuid::new_v4());
        h.connect_tab(other_tab, "b", &Arc::new(FakeServer::new(&[("/dir/", "")]))).await;
        let scope = sync_scope(&h, tree(&h));
        let toggle = |enable| UiCommand::ToggleKeepUpToDate {
            tab_id,
            server: Some(identity("a")),
            enable,
            local_root: scope.local_root.clone(),
            remote_root: scope.remote_root.clone(),
            options: SyncOptions {
                sync_on_start: true,
                ..Default::default()
            },
        };
        let mut works = tokio::task::JoinSet::new();
        let commands = [
            UiCommand::OpenExternalEditorCustom {
                tab_id,
                remote_path: "/f".into(),
                editor_cmd: None,
                server: None,
            },
            UiCommand::SyncPreview {
                id: Uuid::new_v4(),
                scope: scope.clone(),
                server: None,
            },
            toggle(true),
            toggle(false),
            UiCommand::Disconnect { tab_id },
        ];
        for (n, command) in commands.into_iter().enumerate() {
            let waits_for = if n == 4 { "close" } else { "no answer" };
            let before = silent.count(waits_for);
            works.spawn(h.start(command));
            if n != 3 {
                wait_until("the server is asked", || silent.count(waits_for) > before).await;
            }
            let list = UiCommand::ListRemote {
                tab_id: other_tab,
                path: "/dir".into(),
            };
            let listed = tokio::time::timeout(Duration::from_secs(20), h.start(list)).await;
            listed.expect("another tab");
            let is_listing = |e: AppEvent| match e {
                AppEvent::RemoteListing { tab_id, .. } => (tab_id == other_tab).then_some(()),
                _ => None,
            };
            h.next(is_listing).await;
        }
        // Everything ends with the session, which is given up after a while.
        let ended = async { while works.join_next().await.is_some() {} };
        tokio::time::timeout(Duration::from_secs(30), ended).await.expect("limited");
        assert_eq!(h.sessions.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn watcher_belongs_to_the_session_and_the_last_wish() {
        let mut h = Harness::new();
        let [fs, other] = [(); 2].map(|()| Arc::new(FakeServer::new(&[("/r/", "")])));
        let (tab_id, good) = (h.tab_id, tree(&h));
        let missing = h.dir.path().join("missing");
        let toggle = |host: &str, enable, dir: &Path| UiCommand::ToggleKeepUpToDate {
            tab_id,
            server: Some(identity(host)),
            enable,
            local_root: dir.to_path_buf(),
            remote_root: "/r".into(),
            options: SyncOptions::default(),
        };
        let last_state = |events: &[AppEvent]| {
            events.iter().rev().find_map(|e| match e {
                AppEvent::KeepUpToDateState { active, .. } => Some(*active),
                _ => None,
            })
        };
        let is_refusal = |e: &AppEvent| matches!(e, AppEvent::CommandRefused { .. });

        let events = h.run(toggle("a", true, &good)).await;
        assert_eq!((last_state(&events), count(&events, is_refusal)), (Some(false), 1));

        h.connect("a", &fs).await;
        for (host, dir, active) in [("a", &good, true), ("b", &good, true), ("a", &missing, false)] {
            let events = h.run(toggle(host, true, dir)).await;
            assert_eq!(last_state(&events), Some(active), "{host} {dir:?}");
        }
        assert!(h.sessions.lock().await[&tab_id].watcher.is_none());

        // The start takes a while, and the user does not want it any more, or has gone elsewhere.
        for changes_session in [false, true] {
            let start = tokio::spawn(h.start(toggle("a", true, &good)));
            tokio::task::yield_now().await;
            if changes_session {
                h.connect("b", &other).await;
            } else {
                h.start(toggle("a", false, &good)).await;
            }
            start.await.unwrap();
            assert!(h.sessions.lock().await[&tab_id].watcher.is_none());
            if !changes_session {
                assert_eq!(last_state(&h.events()), Some(false));
            }
        }
    }

    fn remote_commands(h: &Harness, id: Uuid, commands: &[&str]) -> UiCommand {
        UiCommand::RunCommands {
            id,
            tab_id: h.tab_id,
            place: CommandPlace::Remote {
                server: Some(identity("a")),
                dir: "/it's".into(),
            },
            commands: commands.iter().map(|command| command.to_string()).collect(),
            shows_results: true,
        }
    }

    fn local_commands(h: &Harness, id: Uuid, commands: &[&str], shows_results: bool) -> UiCommand {
        UiCommand::RunCommands {
            id,
            tab_id: h.tab_id,
            place: CommandPlace::Local {
                dir: h.dir.path().to_path_buf(),
            },
            commands: commands.iter().map(|command| command.to_string()).collect(),
            shows_results,
        }
    }

    /// Outputs and ends of the commands. Checks the order of what the window is told.
    fn ended_commands(events: Vec<AppEvent>) -> (Vec<String>, Vec<CommandEnd>) {
        let (mut outputs, mut ends, mut over) = (Vec::new(), Vec::new(), false);
        for event in events {
            match event {
                AppEvent::CommandBegun { index, output, .. } => {
                    assert!(!over && index == ends.len());
                    outputs.push(output.text());
                }
                AppEvent::CommandEnded { index, end, .. } => {
                    assert!(!over && index == ends.len());
                    ends.push(end);
                }
                AppEvent::CommandsOver { .. } => {
                    assert!(!over, "told once");
                    over = true;
                }
                _ => {}
            }
        }
        assert!(over, "always told");
        (outputs, ends)
    }

    #[tokio::test]
    async fn commands_are_run_one_after_another_in_their_directory() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[]));
        h.connect("a", &fs).await;
        // The panel has gone somewhere else in the meantime.
        let all = ["say one", "fail two", "killed", "flood", "say five"];
        let events = h.run(remote_commands(&h, Uuid::new_v4(), &all)).await;
        let (outputs, ends) = ended_commands(events);
        let codes = [Some(0), Some(3), None, Some(0), Some(0)];
        assert_eq!(ends, codes.map(CommandEnd::Exited));
        assert_eq!([&outputs[0], &outputs[1], &outputs[4]], ["one\n", "two: refused\n", "five\n"]);
        let long = &outputs[3];
        assert!(long.len() < 300 * 1024 && long.contains("\n4999 x"), "the end is kept");
        let calls = fs.calls.lock().unwrap();
        for (call, command) in calls.iter().zip(all) {
            assert_eq!(*call, format!("exec cd '/it'\\''s' || exit 1\n{command}"));
        }
        assert_eq!(calls.len(), all.len());
    }

    #[tokio::test]
    async fn commands_that_cannot_succeed_either_are_not_run() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[]));
        h.connect("a", &fs).await;
        let events = h.run(remote_commands(&h, Uuid::new_v4(), &["lose", "say two"])).await;
        let (outputs, ends) = ended_commands(events);
        assert_eq!(outputs, ["a part\n"]);
        assert_eq!(ends, [CommandEnd::ConnectionLost("simulated".into())]);
        let events = h.run(remote_commands(&h, Uuid::new_v4(), &["unknown", "say two"])).await;
        let (_, ends) = ended_commands(events);
        assert!(matches!(&ends[..], [CommandEnd::Failed(_)]), "{ends:?}");
        assert_eq!(fs.count("exec"), 2);

        // An error of the program is told as well.
        let work = tokio::spawn(h.start(remote_commands(&h, Uuid::new_v4(), &["boom", "say two"])));
        assert!(work.await.unwrap_err().is_panic());
        let (_, ends) = ended_commands(h.events());
        assert_eq!(ends, [CommandEnd::Aborted]);

        h.start(UiCommand::Disconnect { tab_id: h.tab_id }).await;
        let events = h.run(remote_commands(&h, Uuid::new_v4(), &["say one"])).await;
        let is_refusal = |e: &AppEvent| matches!(e, AppEvent::CommandRefused { .. });
        assert_eq!(count(&events, is_refusal), 1);
        assert!(ended_commands(events).1.is_empty());
    }

    #[tokio::test]
    async fn stopped_command_keeps_its_output_and_the_others_are_not_run() {
        for way in ["stop", "last", "disconnect"] {
            let mut h = Harness::new();
            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            let mut server = FakeServer::new(&[]);
            server.command_gate = Some(gate.clone());
            let fs = Arc::new(server);
            h.connect("a", &fs).await;
            let id = Uuid::new_v4();
            let work = tokio::spawn(h.start(remote_commands(&h, id, &["wait", "say two"])));
            let output = h
                .next(|e| match e {
                    AppEvent::CommandBegun { output, .. } => Some(output),
                    _ => None,
                })
                .await;
            wait_until("output before the end", || output.text() == "begun\n").await;
            let request = match way {
                "disconnect" => UiCommand::Disconnect { tab_id: h.tab_id },
                _ => UiCommand::StopCommands {
                    id,
                    after_current: way == "last",
                },
            };
            h.start(request).await;
            let expected = if way == "last" {
                gate.add_permits(1);
                CommandEnd::Exited(Some(0))
            } else {
                CommandEnd::Stopped
            };
            work.await.unwrap();
            let ends: Vec<_> = h
                .events()
                .into_iter()
                .filter_map(|e| match e {
                    AppEvent::CommandEnded { end, .. } => Some(end),
                    AppEvent::CommandBegun { .. } => panic!("{way}: the rest is not run"),
                    _ => None,
                })
                .collect();
            assert_eq!(ends, [expected], "{way}");
            assert_eq!((output.text().as_str(), fs.count("exec")), ("begun\n", 1));
        }

        // Requests do not have to come in the order they were given.
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[]));
        h.connect("a", &fs).await;
        let id = Uuid::new_v4();
        h.start(UiCommand::StopCommands {
            id,
            after_current: false,
        })
        .await;
        let events = h.run(remote_commands(&h, id, &["say one"])).await;
        assert!(ended_commands(events).0.is_empty() && fs.count("exec") == 0);
    }

    #[tokio::test]
    async fn typed_cd_goes_there_with_the_panel() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/it's/file", "text")]));
        h.connect("a", &fs).await;
        for (command, code, text) in [
            ("cd \"sub dir\"", 0, "/it's/sub dir\n"),
            ("cd", 0, " /\n"),
            ("cd file", 1, "Not a directory"),
        ] {
            let events = h.run(remote_commands(&h, Uuid::new_v4(), &[command])).await;
            let is_listing = |e: &AppEvent| matches!(e, AppEvent::RemoteListing { .. });
            assert_eq!(count(&events, is_listing), usize::from(code == 0), "{command}");
            let (outputs, ends) = ended_commands(events);
            assert_eq!(ends, [CommandEnd::Exited(Some(code))]);
            assert!(outputs[0].contains(text), "{}", outputs[0]);
        }
        assert_eq!(fs.count("exec"), 0);
    }

    #[tokio::test]
    async fn local_commands_run_in_the_directory_of_the_panel() {
        let mut h = Harness::new();
        for shows_results in [true, false] {
            let made = h.dir.path().join("made");
            let all = ["echo one", "exit 4", "echo x>made"];
            let request = local_commands(&h, Uuid::new_v4(), &all, shows_results);
            let events = h.run(request).await;
            let is_refresh =
                |e: &AppEvent| matches!(e, AppEvent::TransferCompleted { refresh_local: true, .. });
            assert_eq!(count(&events, is_refresh), all.len());
            let (outputs, ends) = ended_commands(events);
            assert_eq!(ends, [0, 4, 0].map(|code| CommandEnd::Exited(Some(code))));
            assert_eq!(outputs[0].trim(), if shows_results { "one" } else { "" });
            std::fs::remove_file(made).expect("the command has made it there");
        }
    }

    #[tokio::test]
    async fn only_commands_without_results_outlive_the_program() {
        let mut h = Harness::new();
        // Goes on until the file `go` exists.
        let wait = |name: &str| {
            if cfg!(windows) {
                let wait = "@if exist go (exit 5) else ping -n 2 127.0.0.1 >nul";
                format!("echo x>{name}& for /L %i in (1,1,60) do {wait}")
            } else {
                format!("echo x>{name}; while [ ! -e go ]; do sleep 0.1; done; exit 5")
            }
        };
        let (shown, window) = (Uuid::new_v4(), Uuid::new_v4());
        for (id, name, shows_results) in [(shown, "shown", true), (window, "window", false)] {
            let line = wait(name);
            let all = [line.as_str(), "echo x>never"];
            tokio::spawn(h.start(local_commands(&h, id, &all, shows_results)));
            let begun = h.dir.path().join(name);
            wait_until("both run", || begun.exists()).await;
        }
        let (done, closed) = std::sync::mpsc::channel();
        h.start(UiCommand::Shutdown { done }).await;
        assert!(closed.try_recv().is_ok());
        let ended = |e| match e {
            AppEvent::CommandEnded { id, end, .. } => Some((id, end)),
            _ => None,
        };
        assert_eq!(h.next(ended).await, (shown, CommandEnd::Stopped));
        std::fs::write(h.dir.path().join("go"), "").unwrap();
        assert_eq!(h.next(ended).await, (window, CommandEnd::Exited(Some(5))));
        let over = |e| match e {
            AppEvent::CommandsOver { id } if id == window => Some(()),
            _ => None,
        };
        h.next(over).await;
        assert!(!h.dir.path().join("never").exists());
    }

    /// Directory of the test that has started this one in a process of its own.
    const HELPER_DIR: &str = "RSCP_TEST_HELPER_DIR";

    /// Command line that runs one test of this program.
    fn test_command_line(name: &str) -> String {
        let program = std::env::current_exe().unwrap();
        format!("\"{}\" --exact backend::tests::{name} --nocapture", program.display())
    }

    /// Waits on a thread, for processes without an async runtime.
    fn wait_for_file(path: &Path, mut meanwhile: impl FnMut()) {
        let started = std::time::Instant::now();
        while !path.exists() {
            assert!(started.elapsed() < Duration::from_secs(60), "{}", path.display());
            meanwhile();
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Helper of the test below: a program that prints all the time, as a backup does.
    #[test]
    fn helper_prints_until_it_may_end() {
        let Some(dir) = std::env::var_os(HELPER_DIR).map(PathBuf::from) else {
            return;
        };
        std::fs::write(dir.join("begun"), "").unwrap();
        wait_for_file(&dir.join("go"), || println!("still working"));
        println!("{}", "a lot of output\n".repeat(20_000));
        std::fs::write(dir.join("done"), "").unwrap();
    }

    /// Helper of the test below: RustSCP, which runs that program and ends before it.
    #[test]
    fn helper_ends_while_its_command_runs() {
        let Some(dir) = std::env::var_os(HELPER_DIR).map(PathBuf::from) else {
            return;
        };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let h = Harness::new();
        let request = UiCommand::RunCommands {
            id: Uuid::new_v4(),
            tab_id: h.tab_id,
            place: CommandPlace::Local {
                dir: std::env::current_dir().unwrap(),
            },
            commands: vec![test_command_line("helper_prints_until_it_may_end")],
            shows_results: false,
        };
        runtime.spawn(h.start(request));
        wait_for_file(&dir.join("begun"), || {});
        drop(h);
        std::process::exit(0);
    }

    #[test]
    fn command_without_results_goes_on_after_the_program_has_ended() {
        let dir = tempfile::tempdir().unwrap();
        let line = test_command_line("helper_ends_while_its_command_runs");
        let mut program = rscp_win_shell::local_shell_command(&line);
        program.env(HELPER_DIR, dir.path()).stdin(std::process::Stdio::null());
        // Not waited for until the end of the pipes, which the command would inherit.
        program.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        assert!(program.status().unwrap().success());
        assert!(!dir.path().join("done").exists());
        // Nobody reads any more what it prints.
        std::fs::write(dir.path().join("go"), "").unwrap();
        wait_for_file(&dir.path().join("done"), || {});
    }

    #[tokio::test]
    async fn session_in_a_local_directory_runs_commands_there() {
        let mut h = Harness::new();
        let sub = h.dir.path().join("it's a dir");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("text"), "content").unwrap();
        let (tab_id, config) = (h.tab_id, local_site(h.dir.path()));
        let server = ServerIdentity::new(&config, None);
        h.run(UiCommand::Connect { tab_id, config, site_id: None }).await;
        let request = |dir: &Path, commands: &[&str]| UiCommand::RunCommands {
            id: Uuid::new_v4(),
            tab_id,
            place: CommandPlace::Remote {
                server: Some(server.clone()),
                dir: dir.to_string_lossy().into_owned(),
            },
            commands: commands.iter().map(|command| command.to_string()).collect(),
            shows_results: true,
        };
        let print = if cfg!(windows) { "type text" } else { "cat text" };
        let events = h.run(request(&sub, &[print, "echo x>made", "exit 3"])).await;
        let (outputs, ends) = ended_commands(events);
        assert_eq!(ends, [0, 0, 3].map(|code| CommandEnd::Exited(Some(code))), "{outputs:?}");
        assert_eq!(outputs[0], "content");
        assert!(sub.join("made").exists());

        // Nothing is run elsewhere instead.
        let events = h.run(request(&h.dir.path().join("gone"), &["echo x>never"])).await;
        let (_, ends) = ended_commands(events);
        assert!(matches!(&ends[..], [CommandEnd::Failed(_)]), "{ends:?}");
        assert!(!h.dir.path().join("never").exists());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn file_name_is_never_a_command_line() {
        let mut h = Harness::new();
        let missing = h.dir.path().join("R&D.txt");
        let events = h.run(UiCommand::OpenLocalWithDefaultApp { path: missing }).await;
        let names_it = |e: &AppEvent| match e {
            AppEvent::Log { level, message } => {
                *level == LogLevel::Error && message.contains("R&D.txt")
            }
            _ => false,
        };
        assert_eq!(count(&events, names_it), 1);
    }

    #[tokio::test]
    async fn command_for_another_server_does_nothing() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/f", "text"), ("/d/", ""), ("/d/g", "text")]));
        h.connect("b", &fs).await;
        let local = h.dir.path().join("local");
        std::fs::write(&local, "text").unwrap();
        let before = fs.files.lock().unwrap().clone();
        let tab_id = h.tab_id;
        let server = || Some(identity("a"));
        let options = TransferOptions::default;
        let paths = || vec!["/f".to_string()];
        let commands = [
            UiCommand::Upload {
                tab_id,
                server: server(),
                local: local.clone(),
                remote: "/new".into(),
                is_dir: false,
                options: options(),
                batch: TransferBatch::new(),
            },
            UiCommand::Download {
                tab_id,
                server: server(),
                remote: "/f".into(),
                local: h.dir.path().join("new"),
                is_dir: false,
                is_link: true,
                options: options(),
                batch: TransferBatch::new(),
            },
            UiCommand::MoveLocalToRemote {
                tab_id,
                server: server(),
                local: local.clone(),
                remote: "/new".into(),
                is_dir: false,
                options: options(),
                batch: TransferBatch::new(),
            },
            UiCommand::MoveRemoteToLocal {
                tab_id,
                server: server(),
                remote: "/f".into(),
                local: h.dir.path().join("new"),
                is_dir: false,
                is_link: false,
                options: options(),
                batch: TransferBatch::new(),
            },
            UiCommand::MkdirRemote {
                tab_id,
                server: server(),
                path: "/new".into(),
            },
            UiCommand::RenameRemote {
                id: Uuid::new_v4(),
                tab_id,
                server: server(),
                items: vec![("/f".into(), "/new".into())],
            },
            UiCommand::DuplicateRemote {
                id: Uuid::new_v4(),
                tab_id,
                server: server(),
                from: "/f".into(),
                to: "/new".into(),
            },
            UiCommand::CreateSymlink {
                tab_id,
                server: server(),
                target: "/f".into(),
                link_path: "/new".into(),
                replaces: Some("/f".into()),
            },
            UiCommand::DeleteRemote {
                id: Uuid::new_v4(),
                tab_id,
                server: server(),
                items: vec![("/d".into(), true)],
                deletion: RemoteDeletion::ForGood,
            },
            UiCommand::RunCommands {
                id: Uuid::new_v4(),
                tab_id,
                place: CommandPlace::Remote {
                    server: server(),
                    dir: "/".into(),
                },
                commands: vec!["rm -rf /f".into()],
                shows_results: true,
            },
            UiCommand::FindFiles {
                tab_id,
                server: server(),
                root: "/".into(),
                options: Default::default(),
            },
            UiCommand::ChmodRecursive {
                id: Uuid::new_v4(),
                tab_id,
                server: server(),
                items: vec![("/f".into(), Some(0o644))],
                change: ModeChange::exact(0o600),
                recursive: true,
                add_x_to_dirs: false,
            },
            UiCommand::ChownRecursive {
                id: Uuid::new_v4(),
                tab_id,
                server: server(),
                paths: paths(),
                owner: Some("root".into()),
                group: None,
                recursive: true,
            },
            UiCommand::CalculateRemoteSize {
                tab_id,
                server: server(),
                paths: paths(),
            },
            UiCommand::SetModifiedTime {
                tab_id,
                server: server(),
                path: "/f".into(),
                is_remote: true,
                mtime: SystemTime::now(),
            },
            UiCommand::ComputeMultiChecksum {
                tab_id,
                server: server(),
                paths: paths(),
                is_remote: true,
                alg: rscp_core::ChecksumAlg::Md5,
            },
        ];
        let is_refusal = |e: &AppEvent| match e {
            AppEvent::CommandRefused {
                failure: NoSession::OtherServer { expected, session },
            } => *expected == identity("a") && *session == identity("b"),
            _ => false,
        };
        let mut ended = 0;
        for (n, command) in commands.into_iter().enumerate() {
            let events = h.run(command).await;
            assert_eq!(count(&events, is_refusal), 1, "command {n}");
            ended += count(&events, |e| matches!(e, AppEvent::RemoteWorkEnded { .. }));
        }
        assert_eq!(ended, 5, "work that the window waits for");

        // These have answers of their own.
        let create = UiCommand::CreateRemoteFile {
            tab_id,
            server: server(),
            path: "/new".into(),
            encoding: EditorEncoding::Utf8,
        };
        let read = UiCommand::ReadFileForEditor {
            tab_id,
            server: server(),
            path: "/f".into(),
            is_local: false,
            preferred_encoding: EditorEncoding::Utf8,
            reload: None,
        };
        for command in [create, read] {
            let events = h.run(command).await;
            assert!(matches!(open_failure(&events), Some(EditorFailure::OtherServer { .. })));
        }
        let mut transfer = foreground_upload(&h, &local, "/new", &TransferRest::default());
        if let UiCommand::ForegroundTransfer {
            server: expected,
            delete_source,
            ..
        } = &mut transfer
        {
            (*expected, *delete_source) = (server(), true);
        }
        let events = h.run(transfer).await;
        assert_eq!(foreground_result(&events).unwrap().1, ForegroundEnd::OtherServer);

        assert!(h.queue().await.snapshot().is_empty());
        assert_eq!(*fs.files.lock().unwrap(), before);
        assert!(fs.calls.lock().unwrap().is_empty() && local.exists());
        assert!(!h.dir.path().join("new").exists());
    }


    #[tokio::test]
    async fn burst_of_watched_changes_loads_the_listing_once() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/a", "a")]));
        h.connect("a", &fs).await;
        let (log, log_rx) = mpsc::unbounded_channel();
        tokio::spawn(forward_watch_log(
            log_rx,
            h.sessions.clone(),
            fs.clone(),
            h.tab_id,
            h.ev_tx.clone(),
            egui::Context::default(),
        ));
        let wait = || tokio::time::sleep(Duration::from_millis(1200));
        let _ = log.send(WatchLog::Info("Uploading is going to start".into()));
        let _ = log.send(WatchLog::Error("Error uploading a: refused".into()));
        wait().await;
        assert_eq!(fs.count("list"), 0, "nothing was changed on the server");
        assert_eq!(
            count(&h.events(), |e| matches!(e, AppEvent::KeepUpToDateError { .. })),
            1
        );
        for n in 0..20 {
            let _ = log.send(WatchLog::Changed(format!("Uploaded {n}")));
        }
        wait().await;
        assert_eq!(fs.count("list"), 1);
        assert_eq!(
            count(&h.events(), |e| matches!(e, AppEvent::KeepUpToDateLog { .. })),
            20
        );
        // The last changes are not forgotten when watching ends.
        let _ = log.send(WatchLog::Changed("Deleted remote a".into()));
        drop(log);
        wait().await;
        assert_eq!(fs.count("list"), 2);
    }

    #[tokio::test]
    async fn new_remote_file_never_empties_an_existing_one() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/there", "text")]));
        h.connect("a", &fs).await;
        let tab_id = h.tab_id;
        let create = |path: &str| UiCommand::CreateRemoteFile {
            tab_id,
            server: None,
            path: path.into(),
            encoding: EditorEncoding::Utf8,
        };
        let events = h.run(create("/there")).await;
        assert_eq!(opened(&events).unwrap().content, "text");
        assert_eq!(fs.count("write"), 0);

        let events = h.run(create("/new")).await;
        assert_eq!(opened(&events).unwrap().origin, DocOrigin::Remote(identity("a")));
        assert_eq!(fs.text("/new").as_deref(), Some(""));
    }

    #[test]
    fn server_identity_is_stable_and_tells_servers_apart() {
        let config = SessionConfig {
            name: "Site".into(),
            host: "Example.com".into(),
            username: "bob".into(),
            ..Default::default()
        };
        let id = ServerIdentity::new(&config, None);
        let change = |edit: fn(&mut SessionConfig)| {
            let mut other = config.clone();
            edit(&mut other);
            ServerIdentity::new(&other, None)
        };
        // Reconnecting changes the start directory, editing a site changes its name.
        assert_eq!(id, change(|c| c.initial_remote_dir = Some("/srv".into())));
        assert_eq!(id, change(|c| c.name = "Renamed".into()));
        assert_eq!(id, change(|c| c.host = "example.COM".into()));

        assert_ne!(id, change(|c| c.host = "example.org".into()));
        assert_ne!(id, change(|c| c.port = 2222));
        assert_ne!(id, change(|c| c.username = "eve".into()));
        assert_ne!(id, change(|c| c.protocol = Protocol::Scp));
        // The same private address behind another gateway, or in the network of a proxy.
        let proxied = change(|c| {
            c.proxy = ProxyConfig::Socks5 {
                host: "Proxy".into(),
                port: 1080,
                username: Some("p".into()),
                password: None,
            };
        });
        assert_ne!(id, proxied);
        assert_ne!(id.to_string(), proxied.to_string());
        for (host, port) in [("other", 1080), ("proxy", 1081)] {
            let mut other = config.clone();
            other.proxy = ProxyConfig::Socks5 {
                host: host.into(),
                port,
                username: None,
                password: None,
            };
            assert_ne!(ServerIdentity::new(&other, None), proxied);
        }
        let mut other = config.clone();
        other.proxy = ProxyConfig::HttpConnect {
            host: "proxy".into(),
            port: 1080,
            username: None,
            password: None,
        };
        assert_ne!(ServerIdentity::new(&other, None), proxied);
        let tunnelled = change(|c| {
            c.ssh_tunnel = Some(SshTunnelConfig {
                enabled: true,
                host: "gate".into(),
                port: 22,
                username: "jump".into(),
                auth: AuthMethod::Agent,
            });
        });
        assert_ne!(id, tunnelled);
        assert_ne!(id.to_string(), tunnelled.to_string());

        let bucket = |name: &str| {
            let mut other = config.clone();
            other.protocol = Protocol::S3;
            other.s3_bucket = Some(name.into());
            ServerIdentity::new(&other, None)
        };
        assert_ne!(bucket("one"), bucket("two"));
    }

    #[tokio::test]
    async fn host_key_accepted_in_another_window_is_not_asked_for_again() {
        let h = Harness::new();
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let verifier = GuiHostKeyVerifier {
            known_hosts: h.known_hosts.clone(),
            event_tx,
            ctx: egui::Context::default(),
            user_names: UserNames::default(),
        };
        let key = |fingerprint: &str| HostKeyInfo {
            host: "a".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: fingerprint.into(),
            key_base64: String::new(),
        };
        let other_window = KnownHostsStore::load(h.known_hosts.path()).unwrap();
        other_window.trust(&key("SHA256:first")).unwrap();
        assert_eq!(verifier.verify(&key("SHA256:first")).await, HostKeyDecision::AcceptOnce);
        assert!(event_rx.try_recv().is_err());

        // Another key is still a warning, with the key that the other window has saved.
        let user = async {
            let Some(AppEvent::HostKeyRequest(prompt)) = event_rx.recv().await else {
                panic!("prompt expected");
            };
            assert_eq!(prompt.previous_fingerprint.as_deref(), Some("SHA256:first"));
            let _ = prompt.responder.send(HostKeyDecision::Reject);
        };
        let changed = key("SHA256:second");
        let (decision, ()) = tokio::join!(verifier.verify(&changed), user);
        assert_eq!(decision, HostKeyDecision::Reject);
    }

    #[tokio::test]
    async fn user_name_typed_during_login_belongs_to_the_identity() {
        let h = Harness::new();
        let user_names = UserNames::default();
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let verifier = GuiHostKeyVerifier {
            known_hosts: h.known_hosts.clone(),
            event_tx,
            ctx: egui::Context::default(),
            user_names: user_names.clone(),
        };
        let request = AuthPromptRequest {
            kind: AuthPromptKind::UserName,
            host: "a".into(),
            port: 22,
            username: String::new(),
            instructions: String::new(),
            fields: vec![AuthPromptField {
                label: "User name".into(),
                echo: true,
            }],
            attempt: 0,
        };
        let user = async {
            let Some(AppEvent::AuthRequest(prompt)) = event_rx.recv().await else {
                panic!("prompt expected");
            };
            let _ = prompt.responder.send(Some(vec!["bob".into()]));
        };
        let (answers, ()) = tokio::join!(verifier.prompt_credentials(&request), user);
        assert_eq!(answers, Some(vec!["bob".to_string()]));
        let names = user_names.lock().unwrap();
        let typed = names.get(&("a".to_string(), 22)).map(String::as_str);
        let config = SessionConfig {
            host: "a".into(),
            ..Default::default()
        };
        assert_eq!(ServerIdentity::new(&config, typed).username, "bob");
    }

    /// [`FakeServer`] with symbolic links, and with the protocol that a test needs.
    struct LinkingServer {
        inner: FakeServer,
        protocol: Protocol,
        /// Path of each link, and where it leads to.
        links: StdMutex<BTreeMap<String, String>>,
        /// Sizes that were announced for written files.
        sizes: StdMutex<Vec<u64>>,
        repeat_policy: RepeatPolicy,
        /// `lstat` waits until a permit is available, as for a connection that is in use.
        lstat_gate: Option<Arc<tokio::sync::Semaphore>>,
    }

    impl LinkingServer {
        fn new(files: &[(&str, &str)], links: &[(&str, &str)]) -> Self {
            let links = links.iter().map(|(from, to)| (from.to_string(), to.to_string()));
            Self {
                inner: FakeServer::new(files),
                protocol: Protocol::Sftp,
                links: StdMutex::new(links.collect()),
                sizes: StdMutex::default(),
                repeat_policy: RepeatPolicy::Never,
                lstat_gate: None,
            }
        }

        fn real(&self, path: &str) -> String {
            let links = self.links.lock().unwrap();
            links.get(path).cloned().unwrap_or_else(|| path.to_string())
        }

        fn link(&self, path: &str) -> Option<RemoteEntry> {
            let target = self.links.lock().unwrap().get(path).cloned()?;
            Some(RemoteEntry {
                name: path.rsplit('/').next().unwrap_or("").to_string(),
                full_path: path.to_string(),
                kind: EntryKind::Symlink,
                size: 0,
                modified: None,
                permissions: None,
                owner: None,
                group: None,
                symlink_target: Some(target),
                time_precision: Default::default(),
            })
        }
    }

    #[async_trait]
    impl RemoteFileSystem for LinkingServer {
        fn protocol(&self) -> Protocol {
            self.protocol
        }

        fn capabilities(&self) -> FsCapabilities {
            self.inner.capabilities()
        }

        fn repeat_policy(&self) -> RepeatPolicy {
            self.repeat_policy
        }

        async fn pwd(&self) -> CoreResult<String> {
            self.inner.pwd().await
        }

        async fn cd(&self, path: &str) -> CoreResult<String> {
            self.inner.cd(path).await
        }

        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            let path = self.real(path);
            let mut entries = self.inner.list_dir(&path).await?;
            let links: Vec<String> = self.links.lock().unwrap().keys().cloned().collect();
            let here = links.iter().filter(|link| rscp_core::parent_remote_path(link) == path);
            entries.extend(here.filter_map(|link| self.link(link)));
            Ok(entries)
        }

        async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.inner.stat(&self.real(path)).await
        }

        async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
            if let Some(gate) = &self.lstat_gate {
                gate.acquire().await.unwrap().forget();
            }
            match self.link(path) {
                Some(link) => Ok(link),
                None => self.inner.stat(path).await,
            }
        }

        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            self.inner.mkdir(path).await
        }

        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            if self.links.lock().unwrap().remove(path).is_some() {
                return Ok(());
            }
            self.inner.remove_file(path).await
        }

        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
            self.inner.remove_dir(path, recursive).await
        }

        async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
            self.inner.rename(from, to, overwrite).await
        }

        async fn open_read(
            &self,
            path: &str,
            offset: u64,
        ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
            self.inner.open_read(&self.real(path), offset).await
        }

        async fn open_write(
            &self,
            path: &str,
            offset: u64,
            truncate: bool,
        ) -> CoreResult<Box<dyn tokio::io::AsyncWrite + Unpin + Send>> {
            self.inner.open_write(path, offset, truncate).await
        }

        async fn open_write_sized(
            &self,
            path: &str,
            offset: u64,
            truncate: bool,
            total_size: u64,
        ) -> CoreResult<Box<dyn tokio::io::AsyncWrite + Unpin + Send>> {
            self.sizes.lock().unwrap().push(total_size);
            self.inner.open_write(path, offset, truncate).await
        }

        async fn close(&self) -> CoreResult<()> {
            self.inner.close().await
        }
    }

    fn has_log(events: &[AppEvent], wanted: LogLevel, parts: &[&str]) -> bool {
        events.iter().any(|e| match e {
            AppEvent::Log { level, message } => {
                *level == wanted && parts.iter().all(|part| message.contains(part))
            }
            _ => false,
        })
    }

    #[tokio::test]
    async fn saved_document_announces_its_size() {
        let mut h = Harness::new();
        let fs = Arc::new(LinkingServer::new(&[("/f", "old")], &[]));
        h.connect_any(h.tab_id, "a", fs.clone()).await;
        let save = h.save(DocOrigin::Remote(identity("a")), "/f", "Ti\u{1EBF}ng");
        assert_eq!(h.save_result(save).await, Ok(()));
        assert_eq!(*fs.sizes.lock().unwrap(), [7]);
        assert_eq!(fs.inner.text("/f").as_deref(), Some("Ti\u{1EBF}ng"));
    }

    #[tokio::test]
    async fn file_left_out_by_the_mask_is_told_and_not_counted() {
        let mut h = Harness::new();
        let log = h.dir.path().join("log.xml");
        h.run(UiCommand::ConfigureLogging {
            enable_file_log: false,
            log_file_path: String::new(),
            append: false,
            enable_xml_log: true,
            xml_log_path: log.to_string_lossy().into_owned(),
        })
        .await;
        let fs = Arc::new(FakeServer::new(&[]));
        h.connect("a", &fs).await;
        let local = |name: &str| {
            let path = h.dir.path().join(name);
            std::fs::write(&path, "text").unwrap();
            path
        };
        let (text, page) = (local("a.txt"), local("a.php"));
        let options = TransferOptions {
            mask: FileMask::parse("*.php"),
            ..Default::default()
        };
        for (path, moves, files) in [(&text, false, 0), (&text, true, 0), (&page, false, 1)] {
            let name = path.file_name().unwrap().to_string_lossy();
            let mut transfer = foreground_upload(&h, path, &format!("/fg/{name}"), &Default::default());
            if let UiCommand::ForegroundTransfer {
                options: of_transfer,
                delete_source,
                ..
            } = &mut transfer
            {
                (*of_transfer, *delete_source) = (options.clone(), moves);
            }
            let events = h.run(transfer).await;
            let (tally, end) = foreground_result(&events).unwrap();
            assert_eq!((tally.files, tally.failed.len(), end), (files, 0, ForegroundEnd::Finished));
            assert_eq!(has_log(&events, LogLevel::Info, &["Skipped", &name]), files == 0, "{name}");

            let (tab_id, batch) = (h.tab_id, TransferBatch::new());
            let (local, remote) = (path.clone(), format!("/bg/{name}"));
            let options = options.clone();
            let command = if moves {
                UiCommand::MoveLocalToRemote {
                    tab_id,
                    server: None,
                    local,
                    remote,
                    is_dir: false,
                    options,
                    batch,
                }
            } else {
                UiCommand::Upload {
                    tab_id,
                    server: None,
                    local,
                    remote,
                    is_dir: false,
                    options,
                    batch,
                }
            };
            h.start(command).await;
            let tally = h
                .next(|e| match e {
                    AppEvent::QueueItemEnded { tally, .. } => Some(tally),
                    _ => None,
                })
                .await;
            assert_eq!((tally.files, tally.folders, tally.failed.len()), (files, 0, 0));
            // Either that it was skipped, or that there is something new to see.
            let is_skipped = h
                .next(|e| match e {
                    AppEvent::Log { message, .. } if message.starts_with("Skipped") => Some(true),
                    AppEvent::TransferCompleted { .. } => Some(false),
                    _ => None,
                })
                .await;
            assert_eq!(is_skipped, files == 0, "{name}");
        }

        // The same for a whole directory.
        let tree = tree(&h);
        let mut transfer = foreground_upload(&h, &tree, "/tree", &TransferRest::default());
        if let UiCommand::ForegroundTransfer { options, .. } = &mut transfer {
            options.mask = FileMask::parse("|tree/");
        }
        let events = h.run(transfer).await;
        assert!(has_log(&events, LogLevel::Info, &["No files", "tree"]));
        assert!(!fs.files.lock().unwrap().keys().any(|path| path.starts_with("/tree")));

        assert!(fs.text("/fg/a.php").is_some() && fs.text("/bg/a.php").is_some());
        assert_eq!(fs.count("write"), 2);
        assert!(text.exists(), "what was not moved stays");
        let written = std::fs::read_to_string(&log).unwrap();
        assert!(written.contains("a.php") && !written.contains("a.txt"), "{written}");
    }

    #[tokio::test]
    async fn user_is_told_when_background_transfers_share_the_connection() {
        let mut h = Harness::new();
        let server = Arc::new(FakeServer::new(&[]));
        let connection = server.clone();
        let factory: rscp_core::reconnect::FsFactory = Arc::new(move || {
            let fs: Arc<dyn RemoteFileSystem> = connection.clone();
            Box::pin(async move { Ok(fs) })
        });
        let no_more: rscp_core::reconnect::FsFactory = Arc::new(|| {
            Box::pin(async { Err(CoreError::AuthFailed("too many connections".into())) })
        });
        let fs = rscp_core::ReconnectingFileSystem::connect(factory).await.unwrap();
        h.connect_any(h.tab_id, "a", Arc::new(fs.with_separate_sessions(no_more))).await;
        for command in upload_commands(&h, 3) {
            h.start(command).await;
        }
        h.wait_for_queue().await;
        let events = h.events();
        assert!(has_log(&events, LogLevel::Warn, &["share the connection", "too many"]));
        assert_eq!(server.text("/f2").as_deref(), Some("text"));
    }

    const LINKED_FILES: [(&str, &str); 4] =
        [("/real/", ""), ("/real/a", "a"), ("/real/sub/", ""), ("/real/sub/b", "b")];

    /// Puts `remote`, which the panel shows as a link, into the queue.
    fn queue_link(h: &Harness, remote: &str, local: PathBuf, moves: bool) -> UiCommand {
        let (tab_id, server) = (h.tab_id, Some(identity("a")));
        let (options, batch) = (TransferOptions::default(), TransferBatch::new());
        if moves {
            UiCommand::MoveRemoteToLocal {
                tab_id,
                server,
                remote: remote.into(),
                local,
                is_dir: false,
                is_link: true,
                options,
                batch,
            }
        } else {
            UiCommand::Download {
                tab_id,
                server,
                remote: remote.into(),
                local,
                is_dir: false,
                is_link: true,
                options,
                batch,
            }
        }
    }

    /// Downloads `remote`, which the panel shows as a link, in the background and in the foreground.
    /// Returns the events and where the results are.
    async fn download_link(h: &mut Harness, remote: &str, moves: bool) -> [(Vec<AppEvent>, PathBuf); 2] {
        let name = remote.trim_start_matches('/');
        let [background, foreground] = ["bg", "fg"].map(|dir| {
            let dir = h.dir.path().join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            dir.join(name)
        });
        let tab_id = h.tab_id;
        h.start(queue_link(h, remote, background.clone(), moves)).await;
        let mut in_background = Vec::new();
        while count(&in_background, |e| matches!(e, AppEvent::QueueItemEnded { .. })) == 0 {
            in_background.push(h.next(Some).await);
        }
        h.wait_for_queue().await;
        let in_foreground = h
            .run(UiCommand::ForegroundTransfer {
                tab_id,
                server: Some(identity("a")),
                item_id: Uuid::new_v4(),
                direction: TransferDirection::Download,
                source: remote.into(),
                destination: foreground.to_string_lossy().into_owned(),
                is_dir: false,
                is_link: true,
                delete_source: moves,
                options: TransferOptions::default(),
                batch: TransferBatch::new(),
                rest: TransferRest::default(),
            })
            .await;
        [(in_background, background), (in_foreground, foreground)]
    }

    #[tokio::test]
    async fn link_to_a_directory_is_downloaded_with_its_contents() {
        let mut h = Harness::new();
        let fs = Arc::new(LinkingServer::new(&LINKED_FILES, &[("/current", "/real")]));
        h.connect_any(h.tab_id, "a", fs.clone()).await;
        let results = download_link(&mut h, "/current", false).await;
        let tally = foreground_result(&results[1].0).unwrap().0;
        assert_eq!((tally.files, tally.failed.len()), (2, 0));
        for (_, dir) in results {
            assert!(dir.ends_with("current"), "it has the name of the link");
            assert_eq!(std::fs::read_to_string(dir.join("a")).unwrap(), "a");
            assert_eq!(std::fs::read_to_string(dir.join("sub").join("b")).unwrap(), "b");
        }
    }

    #[tokio::test]
    async fn moving_a_link_to_a_directory_deletes_nothing_behind_it() {
        let mut h = Harness::new();
        let fs = Arc::new(LinkingServer::new(
            &[&LINKED_FILES[..], &[("/file", "text")]].concat(),
            &[("/current", "/real"), ("/to-file", "/file")],
        ));
        h.connect_any(h.tab_id, "a", fs.clone()).await;
        let before = fs.inner.files.lock().unwrap().clone();
        for (events, dir) in download_link(&mut h, "/current", true).await {
            assert_eq!(std::fs::read_to_string(dir.join("sub").join("b")).unwrap(), "b");
            assert!(has_log(&events, LogLevel::Warn, &["/current", "copied and not moved"]));
        }
        assert_eq!(*fs.inner.files.lock().unwrap(), before);
        assert!(fs.link("/current").is_some());

        // Of a link to a file, only the link is deleted, as always. The second one finds none.
        let [(events, file), _] = download_link(&mut h, "/to-file", true).await;
        assert_eq!(std::fs::read_to_string(file).unwrap(), "text");
        assert!(!has_log(&events, LogLevel::Warn, &["copied and not moved"]));
        assert_eq!(*fs.inner.files.lock().unwrap(), before);
        assert!(fs.link("/to-file").is_none());
    }

    #[tokio::test]
    async fn link_that_waits_for_the_connection_is_told() {
        for moves in [false, true] {
            let mut h = Harness::new();
            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            let mut server = LinkingServer::new(&LINKED_FILES, &[("/current", "/real")]);
            server.lstat_gate = Some(gate.clone());
            h.connect_any(h.tab_id, "a", Arc::new(server)).await;
            let waits = |e: AppEvent| {
                has_log(&[e], LogLevel::Info, &["/current", "into the queue"]).then_some(())
            };
            let target = h.dir.path().join("target");
            let work = tokio::spawn(h.start(queue_link(&h, "/current", target.clone(), moves)));
            h.next(waits).await;
            assert!(h.queue().await.snapshot().is_empty());
            gate.add_permits(1);
            work.await.unwrap();
            h.wait_for_queue().await;
            assert_eq!(std::fs::read_to_string(target.join("a")).unwrap(), "a", "{moves}");

            // Closing the session ends it without another message.
            let work = tokio::spawn(h.start(queue_link(&h, "/current", target, moves)));
            h.next(waits).await;
            let tab_id = h.tab_id;
            h.start(UiCommand::Disconnect { tab_id }).await;
            work.await.unwrap();
            let is_told = |e: &AppEvent| match e {
                AppEvent::CommandRefused { .. } => true,
                AppEvent::Log { message, .. } => message.contains("/current"),
                _ => false,
            };
            assert_eq!(count(&h.events(), is_told), 0, "{moves}");
        }
    }

    #[tokio::test]
    async fn broken_link_is_a_failure_of_its_own() {
        let mut h = Harness::new();
        let fs = Arc::new(LinkingServer::new(&[], &[("/broken", "/nowhere")]));
        h.connect_any(h.tab_id, "a", fs).await;
        for (events, target) in download_link(&mut h, "/broken", false).await {
            let failed = events.iter().find_map(|e| match e {
                AppEvent::QueueItemEnded { tally, .. } | AppEvent::ForegroundDone { tally, .. } => {
                    Some(&tally.failed)
                }
                _ => None,
            });
            let failed = failed.expect("result");
            assert!(matches!(&failed[..], [(path, _)] if path == "/broken"), "{failed:?}");
            assert!(!target.exists());
        }
    }

    /// Link to a directory. `false` when that is not possible here.
    fn link_dir(link: &Path, target: &Path) -> bool {
        let line = if cfg!(windows) {
            format!("mklink /J \"{}\" \"{}\"", link.display(), target.display())
        } else {
            format!("ln -s '{}' '{}'", target.display(), link.display())
        };
        let mut command = rscp_win_shell::local_shell_command(&line);
        command.stdout(std::process::Stdio::null());
        command.status().is_ok_and(|status| status.success())
    }

    #[tokio::test]
    async fn moving_a_local_link_to_a_directory_deletes_nothing_behind_it() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[]));
        h.connect("a", &fs).await;
        let (tree, link) = (tree(&h), h.dir.path().join("link"));
        if !link_dir(&link, &tree) {
            return;
        }
        let tab_id = h.tab_id;
        h.start(UiCommand::MoveLocalToRemote {
            tab_id,
            server: None,
            local: link.clone(),
            remote: "/bg".into(),
            is_dir: true,
            options: TransferOptions::default(),
            batch: TransferBatch::new(),
        })
        .await;
        h.wait_for_queue().await;
        let in_background = h.events();
        let mut transfer = foreground_upload(&h, &link, "/fg", &TransferRest::default());
        if let UiCommand::ForegroundTransfer { delete_source, .. } = &mut transfer {
            *delete_source = true;
        }
        let in_foreground = h.run(transfer).await;
        for (events, dir) in [(in_background, "/bg"), (in_foreground, "/fg")] {
            let shown = link.display().to_string();
            assert!(has_log(&events, LogLevel::Warn, &[&shown, "copied and not moved"]), "{dir}");
            assert_eq!(fs.text(&format!("{dir}/c")).as_deref(), Some("text"));
        }
        for name in ["a", "b", "c"] {
            assert!(tree.join(name).exists() && link.join(name).exists(), "{name}");
        }
        // One that is not a link is moved.
        h.start(UiCommand::MoveLocalToRemote {
            tab_id,
            server: None,
            local: tree.clone(),
            remote: "/moved".into(),
            is_dir: true,
            options: TransferOptions::default(),
            batch: TransferBatch::new(),
        })
        .await;
        h.wait_for_queue().await;
        assert!(fs.text("/moved/c").is_some() && !tree.join("c").exists());
    }

    fn delete_dirs(h: &Harness, id: Uuid, count: usize) -> UiCommand {
        UiCommand::DeleteRemote {
            id,
            tab_id: h.tab_id,
            server: None,
            items: (0..count).map(|n| (format!("/tree{n}"), true)).collect(),
            deletion: RemoteDeletion::ForGood,
        }
    }

    #[tokio::test]
    async fn deletion_can_be_stopped_and_the_session_goes_on() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/f", "text")]));
        h.connect("a", &fs).await;
        fs.silent.store(true, Ordering::SeqCst);
        let id = Uuid::new_v4();
        let work = tokio::spawn(h.start(delete_dirs(&h, id, 40)));
        wait_until("the server is asked", || fs.count("no answer") == AT_ONCE).await;
        fs.silent.store(false, Ordering::SeqCst);
        h.start(UiCommand::StopRemoteWork { id }).await;
        let (of, end) = h.next(work_end).await;
        let RemoteWorkEnd::Stopped {
            partly,
            not_begun,
            reason: None,
        } = end
        else {
            panic!("{end:?}");
        };
        assert_eq!((of, partly.len(), not_begun), (id, AT_ONCE, 40 - AT_ONCE));
        work.await.unwrap();

        // What is gone of the directories is seen, and everything else still works.
        let is_listing = |e: &AppEvent| matches!(e, AppEvent::RemoteListing { .. });
        assert_eq!(count(&h.events(), is_listing), 1);
        let (tab_id, path) = (h.tab_id, "/".to_string());
        assert_eq!(count(&h.run(UiCommand::ListRemote { tab_id, path }).await, is_listing), 1);
        let events = h.run(delete_dirs(&h, Uuid::new_v4(), 2)).await;
        assert_eq!(events.into_iter().find_map(work_end).unwrap().1, RemoteWorkEnd::Finished);
    }

    /// As in `remote_work`.
    const AT_ONCE: usize = 16;

    #[tokio::test]
    async fn stop_that_comes_first_is_not_lost() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&WORK_FILES));
        h.connect("a", &fs).await;
        let before = fs.files.lock().unwrap().clone();
        for (name, command) in all_kinds_of_work(h.tab_id) {
            let (UiCommand::DeleteRemote { id, .. }
            | UiCommand::RenameRemote { id, .. }
            | UiCommand::DuplicateRemote { id, .. }
            | UiCommand::ChmodRecursive { id, .. }
            | UiCommand::ChownRecursive { id, .. }) = &command
            else {
                unreachable!();
            };
            h.start(UiCommand::StopRemoteWork { id: *id }).await;
            let events = h.run(command).await;
            let (_, end) = events.into_iter().find_map(work_end).expect("end");
            assert_eq!(end, stopped(&[], if name == "move" { 2 } else { 1 }), "{name}");
        }
        assert_eq!(*fs.files.lock().unwrap(), before);
        assert_eq!(fs.count("ch"), 0);
    }

    #[tokio::test]
    async fn deletion_of_directories_lists_only_once() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[]));
        h.connect("a", &fs).await;
        let id = Uuid::new_v4();
        let events = h.run(delete_dirs(&h, id, 40)).await;
        assert_eq!(count(&events, |e| matches!(e, AppEvent::RemoteListing { .. })), 1);
        assert_eq!(fs.count("list"), 1);

        // How far it is, is told all the time.
        let told = events.iter().filter_map(|e| match e {
            AppEvent::RemoteWorkProgress { id: of, done } if *of == id => Some(*done),
            _ => None,
        });
        assert_eq!(told.collect::<Vec<_>>(), (1..=40).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn ftp_deletes_one_after_another() {
        let mut h = Harness::new();
        let mut server = LinkingServer::new(&[], &[]);
        server.protocol = Protocol::Ftp;
        let fs = Arc::new(server);
        h.connect_any(h.tab_id, "a", fs.clone()).await;
        fs.inner.silent.store(true, Ordering::SeqCst);
        let id = Uuid::new_v4();
        let work = tokio::spawn(h.start(delete_dirs(&h, id, 5)));
        wait_until("the server is asked", || fs.inner.count("no answer") == 1).await;
        fs.inner.silent.store(false, Ordering::SeqCst);
        h.start(UiCommand::StopRemoteWork { id }).await;
        assert_eq!(h.next(work_end).await, (id, stopped(&["/tree0"], 4)));
        work.await.unwrap();
    }

    #[tokio::test]
    async fn change_of_some_permissions_keeps_the_others() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/a", "a"), ("/b", "b"), ("/c", "c")]));
        h.connect("a", &fs).await;
        let tab_id = h.tab_id;
        let chmod = |items: &[(&str, Option<u32>)], change| UiCommand::ChmodRecursive {
            id: Uuid::new_v4(),
            tab_id,
            server: None,
            items: items.iter().map(|(path, mode)| (path.to_string(), *mode)).collect(),
            change,
            recursive: false,
            add_x_to_dirs: false,
        };
        let some = ModeChange {
            set: 0o020,
            clear: 0o004,
        };
        let events = h.run(chmod(&[("/a", Some(0o600)), ("/b", Some(0o755))], some)).await;
        assert!(has_log(&events, LogLevel::Success, &["2 item(s)", "0020 set, 0004 removed"]));
        assert_eq!((fs.count("chmod /a 620"), fs.count("chmod /b 771")), (1, 1));

        // Nothing is guessed.
        let events = h.run(chmod(&[("/c", None)], some)).await;
        assert!(has_log(&events, LogLevel::Error, &["/c"]));
        assert_eq!(fs.count("chmod /c"), 0);
        let events = h.run(chmod(&[("/c", None)], ModeChange::exact(0o640))).await;
        assert!(has_log(&events, LogLevel::Success, &["1 item(s) -> 0640"]));
        assert_eq!(fs.count("chmod /c 640"), 1);
    }

    #[tokio::test]
    async fn local_items_are_deleted_together() {
        let mut h = Harness::new();
        let dir = tree(&h);
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("d"), "text").unwrap();
        let kept = dir.join("kept");
        std::fs::create_dir(&kept).unwrap();
        let names = ["a", "missing", "b", "kept"];
        let mut items: Vec<_> = names.map(|name| (dir.join(name), false)).to_vec();
        items.push((sub.clone(), true));
        // As on a drive that was removed.
        items.push((dir.join("unplugged").join("e"), false));
        let tab_id = h.tab_id;
        let delete = |items, use_trash| UiCommand::DeleteLocal {
            tab_id,
            items,
            use_trash,
        };
        let without_marks = |mut events: Vec<AppEvent>| {
            events.retain(|e| !matches!(e, AppEvent::OtherWorkBegun | AppEvent::OtherWorkEnded));
            events
        };
        let events = without_marks(h.run(delete(items, false)).await);
        assert!(!dir.join("a").exists() && !dir.join("b").exists() && !sub.exists());
        assert!(dir.join("c").exists() && kept.exists());
        assert!(has_log(&events, LogLevel::Info, &["Deleting 6"]));
        let is_error = |e: &AppEvent| matches!(e, AppEvent::Log { level: LogLevel::Error, .. });
        assert_eq!(count(&events, is_error), 2);
        assert!(has_log(&events, LogLevel::Error, &["kept"]));
        assert!(has_log(&events, LogLevel::Error, &["unplugged"]));
        assert!(is_local_refresh(events.last().unwrap()));
        assert!(count(&events, is_local_refresh) < 4, "not after each of them");

        // Deleted already by the same command before.
        for use_trash in [false, true] {
            let events = h.run(delete(vec![(dir.join("a"), false)], use_trash)).await;
            let events = without_marks(events);
            assert!(matches!(&events[..], [e] if is_local_refresh(e)), "{}", events.len());
        }
    }

    fn is_local_refresh(event: &AppEvent) -> bool {
        matches!(event, AppEvent::TransferCompleted { refresh_local: true, .. })
    }

    #[test]
    fn long_deletion_of_local_items_shows_what_is_left() {
        // There is only one thread for everything that is done with files.
        let mut builder = tokio::runtime::Builder::new_current_thread();
        let runtime = builder.enable_all().max_blocking_threads(1).build().unwrap();
        runtime.block_on(async {
            let mut h = Harness::new();
            let dir = tree(&h);
            let (go_on, gate) = std::sync::mpsc::channel::<()>();
            tokio::task::spawn_blocking(move || gate.recv());
            let work = tokio::spawn(h.start(UiCommand::DeleteLocal {
                tab_id: h.tab_id,
                items: ["a", "b"].map(|name| (dir.join(name), false)).to_vec(),
                use_trash: false,
            }));
            let is_begun = |e| has_log(&[e], LogLevel::Info, &["Deleting 2"]);
            h.next(|e| is_begun(e).then_some(())).await;
            tokio::time::sleep(SILENCE_LIMIT).await;
            go_on.send(()).unwrap();
            work.await.unwrap();
            assert_eq!(count(&h.events(), is_local_refresh), 2);
            assert!(!dir.join("a").exists() && !dir.join("b").exists());
        });
    }

    #[test]
    fn unreadable_host_keys_are_reported_and_never_kept_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts.json");
        std::fs::write(&path, "{ damaged").unwrap();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let known_hosts = open_known_hosts(path.clone(), &ev_tx);
        let events: Vec<_> = std::iter::from_fn(|| ev_rx.try_recv().ok()).collect();
        let shown = path.display().to_string();
        assert!(events.len() == 1 && has_log(&events, LogLevel::Error, &[&shown]));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ damaged");

        let key = HostKeyInfo {
            host: "a".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: "SHA256:first".into(),
            key_base64: String::new(),
        };
        known_hosts.trust(&key).unwrap();
        let read_again = open_known_hosts(path, &ev_tx);
        assert_eq!(read_again.check(&key), HostKeyStatus::Trusted);
        assert!(ev_rx.try_recv().is_err());
    }

    /// Files of copies to the clipboard that are on the disk.
    fn staged_files(h: &Harness) -> Vec<PathBuf> {
        let Ok(dirs) = std::fs::read_dir(h.dir.path().join("rustscp_clipboard")) else {
            return Vec::new();
        };
        let dirs = dirs.flatten().map(|entry| entry.path()).filter(|path| path.is_dir());
        let files = dirs.flat_map(|dir| std::fs::read_dir(dir).unwrap().flatten());
        files.map(|entry| entry.path()).collect()
    }

    #[tokio::test]
    async fn only_the_last_copy_to_the_clipboard_is_on_the_disk() {
        let mut h = Harness::new();
        let links = [("/current", "/real"), ("/broken", "/nowhere")];
        let fs = Arc::new(LinkingServer::new(&LINKED_FILES, &links));
        h.connect_any(h.tab_id, "a", fs.clone()).await;
        let clipboard: Arc<StdMutex<Vec<PathBuf>>> = Arc::default();
        let copy = |paths: &[&str], works: bool| {
            let (sessions, tab_id) = (h.sessions.clone(), h.tab_id);
            let (ev_tx, clipboard) = (h.ev_tx.clone(), clipboard.clone());
            let paths = paths.iter().map(|path| path.to_string()).collect();
            let put = move |files: &[PathBuf]| {
                if !works {
                    return Err(rscp_win_shell::WinShellError::Clipboard("busy".into()));
                }
                *clipboard.lock().unwrap() = files.to_vec();
                Ok(())
            };
            async move {
                let ctx = egui::Context::default();
                clipboard::copy(&sessions, tab_id, paths, put, &ev_tx, &ctx).await;
            }
        };
        let on_clipboard = || clipboard.lock().unwrap().clone();

        copy(&["/real/a", "/current"], true).await;
        let [file, dir] = &on_clipboard()[..] else {
            panic!("{:?}", on_clipboard());
        };
        assert_eq!(std::fs::read_to_string(file).unwrap(), "a");
        assert_eq!(std::fs::read_to_string(dir.join("sub").join("b")).unwrap(), "b");
        copy(&["/real/a"], true).await;
        assert!(!file.exists());
        assert_eq!(staged_files(&h), on_clipboard());

        // What is on the clipboard can still be pasted when another copy fails.
        copy(&["/current"], false).await;
        copy(&["/broken"], true).await;
        fs.inner.silent.store(true, Ordering::SeqCst);
        let stopped = tokio::spawn(copy(&["/current"], true));
        wait_until("the server is asked", || fs.inner.count("no answer") == 1).await;
        fs.inner.silent.store(false, Ordering::SeqCst);
        h.start(UiCommand::Disconnect { tab_id: h.tab_id }).await;
        stopped.await.unwrap();
        assert_eq!(staged_files(&h), on_clipboard());
        assert_eq!(std::fs::read_to_string(&on_clipboard()[0]).unwrap(), "a");
        let events = h.events();
        assert!(has_log(&events, LogLevel::Error, &["busy"]));
        assert!(has_log(&events, LogLevel::Error, &["/broken"]));

        let (done, _closed) = std::sync::mpsc::channel();
        h.start(UiCommand::Shutdown { done }).await;
        assert!(staged_files(&h).is_empty());
    }

    #[tokio::test]
    async fn copy_to_the_clipboard_ends_with_the_connection() {
        let mut h = Harness::new();
        let mut server = LinkingServer::new(&[("/a", "a"), ("/b", "b"), ("/c", "c")], &[]);
        server.inner.unreachable = Some("/b".into());
        server.repeat_policy = RepeatPolicy::Times(2);
        h.connect_any(h.tab_id, "a", Arc::new(server)).await;
        let clipboard: Arc<StdMutex<Vec<PathBuf>>> = Arc::default();
        let copied = clipboard.clone();
        let put = move |files: &[PathBuf]| {
            *copied.lock().unwrap() = files.to_vec();
            Ok(())
        };
        let paths = ["/a", "/b", "/c"].map(String::from).to_vec();
        let ctx = egui::Context::default();
        clipboard::copy(&h.sessions, h.tab_id, paths, put, &h.ev_tx, &ctx).await;
        let copied = clipboard.lock().unwrap().clone();
        assert!(matches!(&copied[..], [file] if file.ends_with("a")), "{copied:?}");
        let events = h.events();
        let waits = |e: &AppEvent| matches!(e, AppEvent::Log { level: LogLevel::Warn, .. });
        assert_eq!(count(&events, waits), 1, "once for each file");
        assert!(has_log(&events, LogLevel::Warn, &["connection was lost", "/b"]));
        assert!(has_log(&events, LogLevel::Error, &["/b", "2 of 3"]));
    }

    #[tokio::test]
    async fn cleanup_never_deletes_edited_files() {
        let mut h = Harness::new();
        let edited = h.dir.path().join("rustscp-edit-x");
        let file = edited.join("1").join("changed.txt");
        std::fs::create_dir_all(edited.join("1")).unwrap();
        std::fs::write(&file, "only copy").unwrap();
        // As every open session has one.
        let unused = h.dir.path().join("rustscp-edit-unused");
        std::fs::create_dir(&unused).unwrap();
        let abandoned = h.dir.path().join("rustscp_clipboard").join("old");
        std::fs::create_dir_all(&abandoned).unwrap();
        let events = h
            .run(UiCommand::CleanupStorage {
                clear_known_hosts: false,
                clear_temp_files: true,
            })
            .await;
        let summary = events.iter().find_map(|e| match e {
            AppEvent::CleanupFinished { summary } => Some(summary),
            _ => None,
        });
        let summary = summary.expect("result");
        assert!(summary.contains("cleaned 1 temp folder(s)"), "{summary}");
        assert!(summary.contains(&edited.display().to_string()), "{summary}");
        assert!(!summary.contains("rustscp-edit-unused"), "{summary}");
        assert!(has_log(&events, LogLevel::Success, &[summary]));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "only copy");
        assert!(!abandoned.exists() && unused.exists());
    }
}
