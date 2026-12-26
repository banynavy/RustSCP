use crate::messages::{
    AppEvent, AuthPrompt, EditorEncoding, HostKeyPrompt, LogLevel, OverwritePromptRequest, UiCommand,
};
use async_trait::async_trait;
use rscp_core::{
    find_remote_files, normalize_remote_path, sanitize_windows_filename, AuthMethod,
    AuthPromptRequest,
    CommandOutput, CoreError, EditorManager, HostKeyDecision, HostKeyInfo, HostKeyVerifier,
    KeepUpToDateWatcher, LocalFileSystem, OverwriteChoice, OverwritePromptFn, OverwriteQuery,
    Protocol, QueueTaskKind, RemoteEntry, RemoteFileSystem, SyncEngine, TransferDirection,
    TransferEngine, TransferHooks, TransferOptions, TransferQueue, TransferStatus,
};
use rscp_script::{connect_session, XmlSessionLogger};
use rscp_storage::{HostKeyStatus, KnownHostsStore};
use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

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

static LOGGING_STATE: OnceLock<StdMutex<LoggingState>> = OnceLock::new();

fn logging_state() -> &'static StdMutex<LoggingState> {
    LOGGING_STATE.get_or_init(|| StdMutex::new(LoggingState::new()))
}

fn expand_log_path(template: &str) -> PathBuf {
    let now = chrono::Local::now();
    let expanded = template
        .replace("!Y", &now.format("%Y").to_string())
        .replace("!M", &now.format("%m").to_string())
        .replace("!D", &now.format("%d").to_string());
    PathBuf::from(expanded)
}

fn write_file_log_line(level: LogLevel, msg: &str) {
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
            match action {
                "upload" => xml.record_upload(source, destination.unwrap_or(""), success, error),
                "download" => xml.record_download(source, destination.unwrap_or(""), success, error),
                "mkdir" | "rm" | "mv" | "chmod" => xml.record_op(action, source, success, error),
                "call" => xml.record_call(source, destination.unwrap_or(""), success),
                other => xml.record_op(other, source, success, error),
            }
            let _ = xml.flush();
        }
    }
}

fn make_overwrite_prompt(
    tab_id: Uuid,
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

fn encode_windows_1252(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        if code <= 0x7F || (0xA0..=0xFF).contains(&code) {
            out.push(code as u8);
        } else if let Some(pos) = CP1252_80_9F.iter().position(|&c| c == ch) {
            out.push(0x80 + pos as u8);
        } else {
            out.push(b'?');
        }
    }
    out
}

fn decode_editor_bytes(bytes: &[u8], preferred: EditorEncoding) -> (String, EditorEncoding, bool) {
    let (content, detected_encoding) = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (
            String::from_utf8_lossy(&bytes[3..]).into_owned(),
            EditorEncoding::Utf8Bom,
        )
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

fn encode_editor_text(content: &str, encoding: EditorEncoding) -> Vec<u8> {
    match encoding {
        EditorEncoding::Utf8 => content.as_bytes().to_vec(),
        EditorEncoding::Utf8Bom => {
            let mut out = Vec::with_capacity(3 + content.len());
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            out.extend_from_slice(content.as_bytes());
            out
        }
        EditorEncoding::Windows1252 => encode_windows_1252(content),
    }
}

type ForegroundHandleMap = Arc<Mutex<HashMap<Uuid, (CancellationToken, Arc<AtomicU64>)>>>;

struct SessionRuntime {
    fs: Arc<dyn RemoteFileSystem>,
    queue: Arc<TransferQueue>,
    editor: Option<EditorManager>,
    watcher: Option<KeepUpToDateWatcher>,
    console_cancel: Arc<Mutex<Option<CancellationToken>>>,
    find_cancel: Arc<Mutex<Option<CancellationToken>>>,
    host_display: String,
}

struct GuiHostKeyVerifier {
    known_hosts: Arc<KnownHostsStore>,
    event_tx: mpsc::UnboundedSender<AppEvent>,
    ctx: egui::Context,
}

#[async_trait]
impl HostKeyVerifier for GuiHostKeyVerifier {
    async fn verify(&self, info: &HostKeyInfo) -> HostKeyDecision {
        let previous_fingerprint = match self.known_hosts.check(info) {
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
            let _ = self.known_hosts.trust(info);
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
        rx.await.ok().flatten()
    }
}

pub fn spawn_backend(
    rt: &tokio::runtime::Runtime,
    ctx: egui::Context,
) -> (
    mpsc::UnboundedSender<UiCommand>,
    mpsc::UnboundedReceiver<AppEvent>,
) {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<UiCommand>();
    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<AppEvent>();

    let known_hosts = Arc::new(KnownHostsStore::load_default().unwrap_or_else(|e| {
        let _ = ev_tx.send(AppEvent::Log {
            level: LogLevel::Error,
            message: format!(
                "Cannot read the list of trusted host keys ({e}). Keys accepted now are kept only temporarily."
            ),
        });
        KnownHostsStore::load(std::env::temp_dir().join("rustscp_known_hosts.json"))
            .expect("temp known hosts store")
    }));

    let sessions: Arc<Mutex<HashMap<Uuid, SessionRuntime>>> = Arc::new(Mutex::new(HashMap::new()));
    let fg_transfers: ForegroundHandleMap = Arc::new(Mutex::new(HashMap::new()));

    rt.spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            let sessions_c = sessions.clone();
            let fg_c = fg_transfers.clone();
            let ev_tx_c = ev_tx.clone();
            let ctx_c = ctx.clone();
            let kh_c = known_hosts.clone();

            tokio::spawn(async move {
                handle_command(cmd, sessions_c, fg_c, kh_c, ev_tx_c.clone(), ctx_c.clone()).await;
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

async fn read_remote_text_and_emit(
    fs: &Arc<dyn RemoteFileSystem>,
    tab_id: Uuid,
    remote_path: String,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    match fs.open_read(&remote_path, 0).await {
        Ok(reader) => {
            let mut buf = Vec::new();
            let mut limited = reader.take((MAX_EDITOR_TEXT_BYTES + 1) as u64);
            match limited.read_to_end(&mut buf).await {
                Ok(_) => {
                    if buf.len() > MAX_EDITOR_TEXT_BYTES {
                        buf.truncate(MAX_EDITOR_TEXT_BYTES);
                        send_log(
                            ev_tx,
                            ctx,
                            LogLevel::Warn,
                            format!("File {remote_path} exceeds 16 MB; opened truncated preview."),
                        );
                    }
                    let content = String::from_utf8_lossy(&buf).into_owned();
                    let _ = ev_tx.send(AppEvent::RemoteTextLoaded {
                        tab_id,
                        remote_path,
                        content,
                    });
                }
                Err(e) => send_log(
                    ev_tx,
                    ctx,
                    LogLevel::Error,
                    format!("Failed to read remote file: {e}"),
                ),
            }
        }
        Err(e) => send_log(
            ev_tx,
            ctx,
            LogLevel::Error,
            format!("Failed to open remote file: {e}"),
        ),
    }
}

async fn refresh_remote_dir(
    fs: &Arc<dyn RemoteFileSystem>,
    tab_id: Uuid,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
) {
    let cwd = fs.pwd().await.unwrap_or_else(|_| "/".into());
    if let Ok(entries) = fs.list_dir(&cwd).await {
        let subdirs = filter_subdirs(&entries);
        let _ = ev_tx.send(AppEvent::RemoteTreeLoaded {
            tab_id,
            parent: cwd.clone(),
            subdirs,
        });
        let _ = ev_tx.send(AppEvent::RemoteListing {
            tab_id,
            path: cwd,
            entries,
        });
    }
}

/// Console programs write UTF-8 or the legacy console code page. Without a code page table the
/// second case still shows its ASCII part.
fn decode_local_output(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace("\r\n", "\n")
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

async fn handle_command(
    cmd: UiCommand,
    sessions: Arc<Mutex<HashMap<Uuid, SessionRuntime>>>,
    fg_transfers: ForegroundHandleMap,
    known_hosts: Arc<KnownHostsStore>,
    ev_tx: mpsc::UnboundedSender<AppEvent>,
    ctx: egui::Context,
) {
    match cmd {
        UiCommand::Connect { tab_id, config } => {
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
            let verifier: Arc<dyn HostKeyVerifier> = Arc::new(GuiHostKeyVerifier {
                known_hosts,
                event_tx: ev_tx.clone(),
                ctx: ctx.clone(),
            });
            match connect_session(&config, verifier).await {
                Ok(fs) => {
                    let pwd = fs.pwd().await.unwrap_or_else(|_| "/".to_string());
                    let security_info = fs.security_info().await;
                    let (qtx, mut qrx) = mpsc::unbounded_channel();
                    let queue = Arc::new(TransferQueue::new(3, Some(qtx)));
                    queue.set_overwrite_prompt(Some(make_overwrite_prompt(
                        tab_id,
                        ev_tx.clone(),
                        ctx.clone(),
                    )));
                    let q_ref = queue.clone();
                    let fs_q = fs.clone();
                    let ev_q = ev_tx.clone();
                    let ctx_q = ctx.clone();
                    tokio::spawn(async move {
                        while let Some(ev) = qrx.recv().await {
                            let snap = q_ref.snapshot();
                            let _ = ev_q.send(AppEvent::QueueUpdated {
                                tab_id,
                                items: snap,
                            });
                            if ev.status == TransferStatus::Completed {
                                let refresh_remote = ev.direction.starts_with("Upload")
                                    || ev.direction.starts_with("Move")
                                    || ev.direction.starts_with("Delete Remote");
                                let refresh_local = ev.direction.starts_with("Download")
                                    || ev.direction.starts_with("Move")
                                    || ev.direction.starts_with("Delete Local");
                                if ev.direction.starts_with("Upload") {
                                    xml_log_action("upload", &ev.direction, None, true, None);
                                } else if ev.direction.starts_with("Download") {
                                    xml_log_action("download", &ev.direction, None, true, None);
                                }
                                if refresh_remote {
                                    refresh_remote_dir(&fs_q, tab_id, &ev_q).await;
                                }
                                if refresh_local || refresh_remote {
                                    let _ = ev_q.send(AppEvent::TransferCompleted {
                                        tab_id,
                                        refresh_local,
                                        refresh_remote,
                                    });
                                }
                            }
                            ctx_q.request_repaint();
                        }
                    });

                    let (ed_tx, mut ed_rx) = mpsc::unbounded_channel::<String>();
                    let ev_ed = ev_tx.clone();
                    let ctx_ed = ctx.clone();
                    let fs_ed = fs.clone();
                    tokio::spawn(async move {
                        while let Some(msg) = ed_rx.recv().await {
                            let lower = msg.to_ascii_lowercase();
                            let should_refresh = (lower.contains("upload") || lower.contains("saved"))
                                && !lower.contains("failed")
                                && !lower.contains("error");
                            send_log(&ev_ed, &ctx_ed, LogLevel::Info, msg);
                            if should_refresh {
                                refresh_remote_dir(&fs_ed, tab_id, &ev_ed).await;
                                ctx_ed.request_repaint();
                            }
                        }
                    });
                    let editor = EditorManager::new(fs.clone(), Some(ed_tx)).ok();

                    let entries = match fs.list_dir(&pwd).await {
                        Ok(entries) => entries,
                        Err(e) => {
                            // An empty panel would look like an empty directory.
                            let msg = format!("Cannot list {pwd}: {e}");
                            send_log(&ev_tx, &ctx, LogLevel::Error, msg.clone());
                            if config.protocol == Protocol::S3 {
                                // S3 makes its first request here, so this is a failed login.
                                let _ = fs.close().await;
                                let _ = ev_tx.send(AppEvent::ConnectFailed { tab_id, error: msg });
                                return;
                            }
                            Vec::new()
                        }
                    };
                    let root_entries = if normalize_remote_path(&pwd) == "/" {
                        entries.clone()
                    } else {
                        fs.list_dir("/").await.unwrap_or_default()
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

                    sessions.lock().await.insert(
                        tab_id,
                        SessionRuntime {
                            fs,
                            queue,
                            editor,
                            watcher: None,
                            console_cancel: Arc::new(Mutex::new(None)),
                            find_cancel: Arc::new(Mutex::new(None)),
                            host_display: host_display.clone(),
                        },
                    );

                    let _ = ev_tx.send(AppEvent::Connected {
                        tab_id,
                        title,
                        protocol_label: config.protocol.display_name().to_string(),
                        remote_pwd: pwd.clone(),
                        host_display: host_display.clone(),
                        username: config.username.clone(),
                        security_info,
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
                }
                Err(e) => {
                    let msg = e.to_string();
                    send_log(&ev_tx, &ctx, LogLevel::Error, format!("Connection failed: {msg}"));
                    let _ = ev_tx.send(AppEvent::ConnectFailed { tab_id, error: msg });
                }
            }
        }
        UiCommand::Disconnect { tab_id } => {
            if let Some(rt) = sessions.lock().await.remove(&tab_id) {
                let _ = rt.fs.close().await;
                send_log(&ev_tx, &ctx, LogLevel::Info, "Session disconnected.");
            }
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
                        let subdirs = filter_subdirs(&entries);
                        let _ = ev_tx.send(AppEvent::RemoteTreeLoaded {
                            tab_id,
                            parent: target.clone(),
                            subdirs,
                        });
                        let _ = ev_tx.send(AppEvent::RemoteListing {
                            tab_id,
                            path: target,
                            entries,
                        });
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
            local,
            remote,
            is_dir,
            options,
        } => {
            let pair = {
                sessions
                    .lock()
                    .await
                    .get(&tab_id)
                    .map(|s| (s.fs.clone(), s.queue.clone()))
            };
            if let Some((fs, queue)) = pair {
                let task = if is_dir {
                    QueueTaskKind::UploadDir { local, remote }
                } else {
                    QueueTaskKind::UploadFile { local, remote }
                };
                queue.enqueue(fs, task, options);
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: queue.snapshot(),
                });
            }
        }
        UiCommand::Download {
            tab_id,
            remote,
            local,
            is_dir,
            options,
        } => {
            let pair = {
                sessions
                    .lock()
                    .await
                    .get(&tab_id)
                    .map(|s| (s.fs.clone(), s.queue.clone()))
            };
            if let Some((fs, queue)) = pair {
                let task = if is_dir {
                    QueueTaskKind::DownloadDir { remote, local }
                } else {
                    QueueTaskKind::DownloadFile { remote, local }
                };
                queue.enqueue(fs, task, options);
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: queue.snapshot(),
                });
            }
        }
        UiCommand::MoveLocalToRemote {
            tab_id,
            local,
            remote,
            is_dir,
            options,
        } => {
            let pair = {
                sessions
                    .lock()
                    .await
                    .get(&tab_id)
                    .map(|s| (s.fs.clone(), s.queue.clone()))
            };
            if let Some((fs, queue)) = pair {
                queue.enqueue(
                    fs,
                    QueueTaskKind::MoveLocalToRemote {
                        local,
                        remote,
                        is_dir,
                    },
                    options,
                );
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: queue.snapshot(),
                });
            }
        }
        UiCommand::MoveRemoteToLocal {
            tab_id,
            remote,
            local,
            is_dir,
            options,
        } => {
            let pair = {
                sessions
                    .lock()
                    .await
                    .get(&tab_id)
                    .map(|s| (s.fs.clone(), s.queue.clone()))
            };
            if let Some((fs, queue)) = pair {
                queue.enqueue(
                    fs,
                    QueueTaskKind::MoveRemoteToLocal {
                        remote,
                        local,
                        is_dir,
                    },
                    options,
                );
                let _ = ev_tx.send(AppEvent::QueueUpdated {
                    tab_id,
                    items: queue.snapshot(),
                });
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
        UiCommand::MkdirRemote { tab_id, path } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match fs.mkdir(&path).await {
                    Ok(()) => {
                        xml_log_action("mkdir", &path, None, true, None);
                        refresh_remote_dir(&fs, tab_id, &ev_tx).await;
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
            match tokio::fs::rename(&from, &to).await {
                Ok(()) => {
                    if let Some(parent) = to.parent() {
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
                Err(e) => send_log(&ev_tx, &ctx, LogLevel::Error, format!("Rename failed: {e}")),
            }
        }
        UiCommand::RenameRemote { tab_id, from, to } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match fs.rename(&from, &to, true).await {
                    Ok(()) => {
                        xml_log_action("mv", &from, Some(&to), true, None);
                        refresh_remote_dir(&fs, tab_id, &ev_tx).await;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        xml_log_action("mv", &from, Some(&to), false, Some(&msg));
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Remote rename failed: {msg}"),
                        );
                    }
                }
            }
        }
        UiCommand::DuplicateRemote { tab_id, from, to } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match fs.copy_remote(&from, &to).await {
                    Ok(()) => {
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Success,
                            format!("Duplicated {from} -> {to}"),
                        );
                        refresh_remote_dir(&fs, tab_id, &ev_tx).await;
                    }
                    Err(e) => send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Remote duplicate failed: {e}"),
                    ),
                }
            }
        }
        UiCommand::CreateSymlink {
            tab_id,
            target,
            link_path,
            replaces,
        } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match replace_symlink(fs.as_ref(), &target, &link_path, replaces.as_deref()).await {
                    Ok(()) => {
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Success,
                            format!("Created symlink {link_path} -> {target}"),
                        );
                        refresh_remote_dir(&fs, tab_id, &ev_tx).await;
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
            path,
            is_dir,
            use_trash,
        } => {
            let parent = path.parent().map(PathBuf::from);
            let res: Result<(), String> = if use_trash {
                let p = path.clone();
                tokio::task::spawn_blocking(move || rscp_win_shell::move_to_trash(&p))
                    .await
                    .map_err(|e| format!("Trash task failed: {e}"))
                    .and_then(|r| r.map_err(|e| e.to_string()))
            } else if is_dir {
                tokio::fs::remove_dir_all(&path)
                    .await
                    .map_err(|e| e.to_string())
            } else {
                tokio::fs::remove_file(&path)
                    .await
                    .map_err(|e| e.to_string())
            };
            match res {
                Ok(()) => {
                    if let Some(p) = parent {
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
                Err(e) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    format!("Delete local failed: {e}"),
                ),
            }
        }
        UiCommand::DeleteRemote {
            tab_id,
            path,
            is_dir,
        } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                let res = if is_dir {
                    fs.remove_dir(&path, true).await
                } else {
                    fs.remove_file(&path).await
                };
                match res {
                    Ok(()) => {
                        xml_log_action("rm", &path, None, true, None);
                        refresh_remote_dir(&fs, tab_id, &ev_tx).await;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        xml_log_action("rm", &path, None, false, Some(&msg));
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Delete remote failed: {msg}"),
                        );
                    }
                }
            }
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
                        refresh_remote_dir(&fs, tab_id, &ev_tx).await;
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
        UiCommand::ExecCommand { tab_id, command } => {
            let pair = {
                sessions
                    .lock()
                    .await
                    .get(&tab_id)
                    .map(|s| (s.fs.clone(), s.console_cancel.clone()))
            };
            if let Some((fs, console_cancel)) = pair {
                let trimmed = command.trim();
                let is_simple_cd = (trimmed == "cd" || trimmed.starts_with("cd "))
                    && !trimmed.contains([';', '&', '|', '\n', '`', '$']);
                if is_simple_cd {
                    let target = trimmed
                        .strip_prefix("cd")
                        .unwrap_or("")
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'');
                    let dest = if target.is_empty() || target == "~" {
                        "/"
                    } else {
                        target
                    };
                    match fs.cd(dest).await {
                        Ok(new_cwd) => {
                            refresh_remote_dir(&fs, tab_id, &ev_tx).await;
                            let _ = ev_tx.send(AppEvent::ConsoleOutput {
                                tab_id,
                                command,
                                output: CommandOutput {
                                    stdout: format!("Changed directory to {new_cwd}\n"),
                                    stderr: String::new(),
                                    exit_code: Some(0),
                                },
                            });
                        }
                        Err(e) => {
                            let _ = ev_tx.send(AppEvent::ConsoleOutput {
                                tab_id,
                                command,
                                output: CommandOutput {
                                    stdout: String::new(),
                                    stderr: format!("cd: {e}\n"),
                                    exit_code: Some(1),
                                },
                            });
                        }
                    }
                    return;
                }

                let token = CancellationToken::new();
                {
                    let mut guard = console_cancel.lock().await;
                    if let Some(prev) = guard.replace(token.clone()) {
                        prev.cancel();
                    }
                }
                let _ = ev_tx.send(AppEvent::ConsoleRunning {
                    tab_id,
                    running: true,
                });
                ctx.request_repaint();

                let exec_res = tokio::time::timeout(
                    std::time::Duration::from_secs(60),
                    fs.exec_cancellable(&command, token.clone()),
                )
                .await;

                {
                    let mut guard = console_cancel.lock().await;
                    if guard.as_ref().is_some_and(|t| t.is_cancelled() == token.is_cancelled()) {
                        *guard = None;
                    }
                }
                let _ = ev_tx.send(AppEvent::ConsoleRunning {
                    tab_id,
                    running: false,
                });

                match exec_res {
                    Ok(Ok(output)) => {
                        xml_log_action(
                            "call",
                            &command,
                            None,
                            output.exit_code.unwrap_or(0) == 0,
                            if output.stderr.is_empty() {
                                None
                            } else {
                                Some(output.stderr.as_str())
                            },
                        );
                        let _ = ev_tx.send(AppEvent::ConsoleOutput {
                            tab_id,
                            command,
                            output,
                        });
                    }
                    Ok(Err(CoreError::Cancelled)) => {
                        let _ = ev_tx.send(AppEvent::ConsoleOutput {
                            tab_id,
                            command,
                            output: CommandOutput {
                                stdout: String::new(),
                                stderr: "Command cancelled by user.\n".into(),
                                exit_code: Some(130),
                            },
                        });
                    }
                    Ok(Err(e)) => {
                        let msg = e.to_string();
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Command execution failed: {msg}"),
                        );
                        let _ = ev_tx.send(AppEvent::ConsoleOutput {
                            tab_id,
                            command,
                            output: CommandOutput {
                                stdout: String::new(),
                                stderr: msg,
                                exit_code: Some(1),
                            },
                        });
                        let _ = ev_tx.send(AppEvent::ConsoleRunning {
                            tab_id,
                            running: false,
                        });
                    }
                    Err(_) => {
                        token.cancel();
                        let _ = ev_tx.send(AppEvent::ConsoleOutput {
                            tab_id,
                            command,
                            output: CommandOutput {
                                stdout: String::new(),
                                stderr: "Command timed out after 60s (interactive commands like `top` or `tail -f` should be run via Open SSH Terminal).\n".into(),
                                exit_code: Some(124),
                            },
                        });
                    }
                }
            } else {
                let _ = ev_tx.send(AppEvent::ConsoleOutput {
                    tab_id,
                    command,
                    output: CommandOutput {
                        stdout: String::new(),
                        stderr: "Not connected.\n".into(),
                        exit_code: Some(1),
                    },
                });
                let _ = ev_tx.send(AppEvent::ConsoleRunning {
                    tab_id,
                    running: false,
                });
            }
        }
        UiCommand::CancelConsoleCommand { tab_id } => {
            let cancel_arc = {
                sessions
                    .lock()
                    .await
                    .get(&tab_id)
                    .map(|s| s.console_cancel.clone())
            };
            if let Some(arc) = cancel_arc {
                if let Some(tok) = arc.lock().await.take() {
                    tok.cancel();
                }
            }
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
        UiCommand::ReadRemoteText {
            tab_id,
            remote_path,
        } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                read_remote_text_and_emit(&fs, tab_id, remote_path, &ev_tx, &ctx).await;
            }
        }
        UiCommand::WriteRemoteText {
            tab_id,
            remote_path,
            content,
        } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match fs.open_write(&remote_path, 0, true).await {
                    Ok(mut writer) => {
                        let res = async {
                            writer.write_all(content.as_bytes()).await?;
                            writer.flush().await?;
                            writer.shutdown().await?;
                            Ok::<(), std::io::Error>(())
                        }
                        .await;
                        match res {
                            Ok(()) => {
                                send_log(
                                    &ev_tx,
                                    &ctx,
                                    LogLevel::Success,
                                    format!("Saved {remote_path}."),
                                );
                                refresh_remote_dir(&fs, tab_id, &ev_tx).await;
                            }
                            Err(e) => send_log(
                                &ev_tx,
                                &ctx,
                                LogLevel::Error,
                                format!("Failed to write file: {e}"),
                            ),
                        }
                    }
                    Err(e) => send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Failed to open file for writing: {e}"),
                    ),
                }
            }
        }
        UiCommand::OpenRemoteSymlink { tab_id, path } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match fs.cd(&path).await {
                    Ok(_) => {
                        refresh_remote_dir(&fs, tab_id, &ev_tx).await;
                    }
                    Err(_) => {
                        read_remote_text_and_emit(&fs, tab_id, path, &ev_tx, &ctx).await;
                    }
                }
            }
        }
        UiCommand::ReadLocalText { tab_id, local_path } => {
            match tokio::fs::File::open(&local_path).await {
                Ok(file) => {
                    let mut buf = Vec::new();
                    let mut limited = file.take((MAX_EDITOR_TEXT_BYTES + 1) as u64);
                    match limited.read_to_end(&mut buf).await {
                        Ok(_) => {
                            if buf.len() > MAX_EDITOR_TEXT_BYTES {
                                buf.truncate(MAX_EDITOR_TEXT_BYTES);
                                send_log(
                                    &ev_tx,
                                    &ctx,
                                    LogLevel::Warn,
                                    format!(
                                        "File {} exceeds 16 MB; opened truncated preview.",
                                        local_path.display()
                                    ),
                                );
                            }
                            let content = String::from_utf8_lossy(&buf).into_owned();
                            let _ = ev_tx.send(AppEvent::LocalTextLoaded {
                                tab_id,
                                local_path,
                                content,
                            });
                        }
                        Err(e) => send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Failed to read local file: {e}"),
                        ),
                    }
                }
                Err(e) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    format!("Failed to open local file: {e}"),
                ),
            }
        }
        UiCommand::WriteLocalText {
            tab_id,
            local_path,
            content,
        } => match tokio::fs::write(&local_path, content.as_bytes()).await {
            Ok(()) => {
                send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Success,
                    format!("Saved {}.", local_path.display()),
                );
                if let Some(parent) = local_path.parent() {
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
            Err(e) => send_log(
                &ev_tx,
                &ctx,
                LogLevel::Error,
                format!("Failed to write local file: {e}"),
            ),
        },
        UiCommand::OpenExternalEditor {
            tab_id,
            remote_path,
        } => {
            let mut guard = sessions.lock().await;
            if let Some(rt) = guard.get_mut(&tab_id) {
                let fs = rt.fs.clone();
                if let Some(ed) = &rt.editor {
                    match ed.checkout_for_edit(fs.as_ref(), &remote_path).await {
                        Ok(rec) => {
                            if let Err(e) = ed.open_with_system_editor(&rec.local_temp_path) {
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
                        Err(e) => send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Failed to checkout file for editing: {e}"),
                        ),
                    }
                }
            }
        }
        UiCommand::FindFiles {
            tab_id,
            root,
            options,
        } => {
            let pair = {
                sessions
                    .lock()
                    .await
                    .get(&tab_id)
                    .map(|s| (s.fs.clone(), s.find_cancel.clone()))
            };
            if let Some((fs, find_cancel)) = pair {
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
                        let _ = ev_tx.send(AppEvent::FindResults { tab_id, items });
                    }
                    Err(CoreError::Cancelled) => {
                        send_log(&ev_tx, &ctx, LogLevel::Info, "Find cancelled.");
                        let _ = ev_tx.send(AppEvent::FindResults {
                            tab_id,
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
                            items: Vec::new(),
                        });
                    }
                }
            } else {
                let _ = ev_tx.send(AppEvent::FindResults {
                    tab_id,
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
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                if remote_paths.is_empty() {
                    return;
                }
                let staging_dir = std::env::temp_dir()
                    .join("rustscp_clipboard")
                    .join(Uuid::new_v4().to_string());
                if let Err(e) = tokio::fs::create_dir_all(&staging_dir).await {
                    send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Failed to prepare clipboard staging dir: {e}"),
                    );
                    return;
                }

                let opts = TransferOptions::default();
                let mut local_paths = Vec::with_capacity(remote_paths.len());
                for remote_path in &remote_paths {
                    let raw_name = remote_path
                        .trim_end_matches('/')
                        .rsplit('/')
                        .next()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("file");
                    let local_target = staging_dir.join(sanitize_windows_filename(raw_name));
                    let is_dir = match fs.stat(remote_path).await {
                        Ok(e) if e.is_dir() => true,
                        Ok(e) if format!("{:?}", e.kind) == "Symlink" => {
                            fs.list_dir(remote_path).await.is_ok()
                        }
                        Ok(_) => false,
                        Err(_) => false,
                    };
                    let dl_res = if is_dir {
                        TransferEngine::download_dir_recursive(
                            fs.clone(),
                            remote_path,
                            &local_target,
                            &opts,
                            None,
                            CancellationToken::new(),
                        )
                        .await
                        .map(|_| ())
                    } else {
                        TransferEngine::download_file(
                            fs.as_ref(),
                            remote_path,
                            &local_target,
                            &opts,
                            Uuid::new_v4(),
                            None,
                            CancellationToken::new(),
                        )
                        .await
                        .map(|_| ())
                    };

                    match dl_res {
                        Ok(()) => local_paths.push(local_target),
                        Err(e) => {
                            send_log(
                                &ev_tx,
                                &ctx,
                                LogLevel::Error,
                                format!("Failed to stage {remote_path} for clipboard: {e}"),
                            );
                        }
                    }
                }

                if !local_paths.is_empty() {
                    match rscp_win_shell::copy_files_to_clipboard_hdrop(&local_paths) {
                        Ok(()) => send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Success,
                            format!(
                                "Copied {} item(s) to Explorer clipboard (Ctrl+V to paste).",
                                local_paths.len()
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
            }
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
        UiCommand::SyncPreview {
            tab_id,
            local_root,
            remote_root,
            options,
        } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match SyncEngine::compute_checklist(fs.as_ref(), &local_root, &remote_root, &options)
                    .await
                {
                    Ok(items) => {
                        let _ = ev_tx.send(AppEvent::SyncChecklistReady { tab_id, items });
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Sync preview failed: {msg}"),
                        );
                        let _ = ev_tx.send(AppEvent::SyncFailed {
                            tab_id,
                            error: msg,
                        });
                    }
                }
            } else {
                let _ = ev_tx.send(AppEvent::SyncFailed {
                    tab_id,
                    error: "Not connected".into(),
                });
            }
        }
        UiCommand::SyncExecute {
            tab_id,
            local_root,
            remote_root,
            items,
            options,
        } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match SyncEngine::execute_checklist(
                    fs.as_ref(),
                    &local_root,
                    &remote_root,
                    &items,
                    &options,
                    None,
                    CancellationToken::new(),
                )
                .await
                {
                    Ok(s) => {
                        let summary = format!(
                            "Sync complete: {} uploaded, {} downloaded, {} deleted remote, {} deleted local",
                            s.uploaded, s.downloaded, s.deleted_remote, s.deleted_local
                        );
                        send_log(&ev_tx, &ctx, LogLevel::Success, summary.clone());
                        refresh_remote_dir(&fs, tab_id, &ev_tx).await;
                        let _ = ev_tx.send(AppEvent::SyncFinished { tab_id, summary });
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        send_log(&ev_tx, &ctx, LogLevel::Error, format!("Sync failed: {msg}"));
                        let _ = ev_tx.send(AppEvent::SyncFailed {
                            tab_id,
                            error: msg,
                        });
                    }
                }
            } else {
                let _ = ev_tx.send(AppEvent::SyncFailed {
                    tab_id,
                    error: "Not connected".into(),
                });
            }
        }
        UiCommand::ToggleKeepUpToDate {
            tab_id,
            enable,
            local_root,
            remote_root,
            options,
        } => {
            let mut guard = sessions.lock().await;
            if let Some(rt) = guard.get_mut(&tab_id) {
                if enable {
                    let (ltx, mut lrx) = mpsc::unbounded_channel::<String>();
                    let ev_l = ev_tx.clone();
                    let ctx_l = ctx.clone();
                    let fs_l = rt.fs.clone();
                    tokio::spawn(async move {
                        while let Some(msg) = lrx.recv().await {
                            let lower = msg.to_ascii_lowercase();
                            let should_refresh = lower.contains("upload")
                                || lower.contains("delete")
                                || lower.contains("removed")
                                || lower.contains("synced")
                                || lower.contains("created");
                            let _ = ev_l.send(AppEvent::KeepUpToDateLog {
                                tab_id,
                                line: msg.clone(),
                            });
                            send_log(&ev_l, &ctx_l, LogLevel::Info, msg);
                            if should_refresh {
                                refresh_remote_dir(&fs_l, tab_id, &ev_l).await;
                                ctx_l.request_repaint();
                            }
                        }
                    });
                    match KeepUpToDateWatcher::start(
                        rt.fs.clone(),
                        local_root,
                        remote_root,
                        options,
                        Some(ltx),
                    ) {
                        Ok(w) => {
                            rt.watcher = Some(w);
                            let _ = ev_tx.send(AppEvent::KeepUpToDateState {
                                tab_id,
                                active: true,
                            });
                            let msg = "Enabled Keep Remote Directory up to Date.".to_string();
                            let _ = ev_tx.send(AppEvent::KeepUpToDateLog {
                                tab_id,
                                line: msg.clone(),
                            });
                            send_log(&ev_tx, &ctx, LogLevel::Success, msg);
                        }
                        Err(e) => {
                            let msg = format!("Failed to start watcher: {e}");
                            let _ = ev_tx.send(AppEvent::KeepUpToDateLog {
                                tab_id,
                                line: msg.clone(),
                            });
                            send_log(&ev_tx, &ctx, LogLevel::Error, msg);
                        }
                    }
                } else {
                    rt.watcher = None;
                    let _ = ev_tx.send(AppEvent::KeepUpToDateState {
                        tab_id,
                        active: false,
                    });
                    let msg = "Stopped Keep Remote Directory up to Date.".to_string();
                    let _ = ev_tx.send(AppEvent::KeepUpToDateLog {
                        tab_id,
                        line: msg.clone(),
                    });
                    send_log(&ev_tx, &ctx, LogLevel::Info, msg);
                }
            }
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
            tab_id,
            paths,
            mode,
            recursive,
            add_x_to_dirs,
        } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match rscp_core::chmod_recursive(
                    fs.as_ref(),
                    &paths,
                    mode,
                    recursive,
                    add_x_to_dirs,
                    CancellationToken::new(),
                )
                .await
                {
                    Ok(n) => {
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Success,
                            format!("Updated permissions on {n} item(s) -> {mode:04o}"),
                        );
                        refresh_remote_dir(&fs, tab_id, &ev_tx).await;
                    }
                    Err(e) => send_log(&ev_tx, &ctx, LogLevel::Error, format!("Chmod failed: {e}")),
                }
            }
        }
        UiCommand::CalculateRemoteSize { tab_id, paths } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match rscp_core::calculate_remote_dir_size(
                    fs.as_ref(),
                    &paths,
                    CancellationToken::new(),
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
            if clear_temp_files {
                let mut removed_dirs = 0usize;
                for dir_name in ["rustscp_clipboard", "rustscp_edit"] {
                    let path = std::env::temp_dir().join(dir_name);
                    match tokio::fs::remove_dir_all(&path).await {
                        Ok(()) => removed_dirs += 1,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Warn,
                            format!("Could not remove temp dir {}: {e}", path.display()),
                        ),
                    }
                }
                parts.push(format!("cleaned {removed_dirs} temp folder(s)"));
            }
            let summary = if parts.is_empty() {
                "Cleanup complete (nothing to remove).".to_string()
            } else {
                format!("Cleanup complete: {}.", parts.join(", "))
            };
            send_log(&ev_tx, &ctx, LogLevel::Success, summary.clone());
            let _ = ev_tx.send(AppEvent::CleanupFinished { summary });
        }
        UiCommand::ChownRecursive {
            tab_id,
            paths,
            owner,
            group,
            recursive,
        } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            if let Some(fs) = fs {
                match rscp_core::chown_recursive(
                    fs.as_ref(),
                    &paths,
                    owner.as_deref(),
                    group.as_deref(),
                    recursive,
                    CancellationToken::new(),
                )
                .await
                {
                    Ok(n) => {
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Success,
                            format!("Updated ownership on {n} item(s)."),
                        );
                        refresh_remote_dir(&fs, tab_id, &ev_tx).await;
                    }
                    Err(e) => send_log(&ev_tx, &ctx, LogLevel::Error, format!("Chown failed: {e}")),
                }
            }
        }
        UiCommand::SetModifiedTime {
            tab_id,
            path,
            is_remote,
            mtime,
        } => {
            if is_remote {
                let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
                if let Some(fs) = fs {
                    match fs.set_modified(&path, mtime).await {
                        Ok(()) => {
                            send_log(
                                &ev_tx,
                                &ctx,
                                LogLevel::Success,
                                format!("Updated modification time on {path}."),
                            );
                            refresh_remote_dir(&fs, tab_id, &ev_tx).await;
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
            paths,
            is_remote,
            alg,
        } => {
            if is_remote {
                let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
                if let Some(fs) = fs {
                    for path in paths {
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
            let p = path.clone();
            let res = tokio::task::spawn_blocking(move || {
                #[cfg(target_os = "windows")]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    std::process::Command::new("cmd")
                        .args(["/C", "start", ""])
                        .arg(&p)
                        .creation_flags(CREATE_NO_WINDOW)
                        .spawn()
                        .map(|_| ())
                }
                #[cfg(target_os = "macos")]
                {
                    std::process::Command::new("open")
                        .arg(&p)
                        .spawn()
                        .map(|_| ())
                }
                #[cfg(all(unix, not(target_os = "macos")))]
                {
                    std::process::Command::new("xdg-open")
                        .arg(&p)
                        .spawn()
                        .map(|_| ())
                }
            })
            .await;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    format!("Failed to open {}: {e}", path.display()),
                ),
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
        } => {
            let mut guard = sessions.lock().await;
            if let Some(rt) = guard.get_mut(&tab_id) {
                let fs = rt.fs.clone();
                if let Some(ed) = &rt.editor {
                    match ed.checkout_for_edit(fs.as_ref(), &remote_path).await {
                        Ok(rec) => {
                            let open_res = match editor_cmd
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                Some(cmd) => {
                                    rscp_core::open_with_configured_editor(
                                        &rec.local_temp_path,
                                        Some(cmd),
                                    )
                                }
                                None => ed.open_with_system_editor(&rec.local_temp_path),
                            };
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
                        Err(e) => send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Failed to checkout file for editing: {e}"),
                        ),
                    }
                }
            }
        }
        UiCommand::ReadFileForEditor {
            tab_id,
            path,
            is_local,
            preferred_encoding,
        } => {
            if is_local {
                match tokio::fs::File::open(&path).await {
                    Ok(file) => {
                        let mut buf = Vec::new();
                        let mut limited = file.take((MAX_EDITOR_TEXT_BYTES + 1) as u64);
                        match limited.read_to_end(&mut buf).await {
                            Ok(_) => {
                                if buf.len() > MAX_EDITOR_TEXT_BYTES {
                                    buf.truncate(MAX_EDITOR_TEXT_BYTES);
                                    send_log(
                                        &ev_tx,
                                        &ctx,
                                        LogLevel::Warn,
                                        format!(
                                            "File {path} exceeds 16 MB; opened truncated preview."
                                        ),
                                    );
                                }
                                let (content, detected_encoding, detected_crlf) =
                                    decode_editor_bytes(&buf, preferred_encoding);
                                let _ = ev_tx.send(AppEvent::EditorFileLoaded {
                                    tab_id,
                                    path,
                                    is_local: true,
                                    content,
                                    detected_encoding,
                                    detected_crlf,
                                });
                            }
                            Err(e) => send_log(
                                &ev_tx,
                                &ctx,
                                LogLevel::Error,
                                format!("Failed to read local file: {e}"),
                            ),
                        }
                    }
                    Err(e) => send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Failed to open local file: {e}"),
                    ),
                }
            } else {
                let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
                if let Some(fs) = fs {
                    match fs.open_read(&path, 0).await {
                        Ok(reader) => {
                            let mut buf = Vec::new();
                            let mut limited = reader.take((MAX_EDITOR_TEXT_BYTES + 1) as u64);
                            match limited.read_to_end(&mut buf).await {
                                Ok(_) => {
                                    if buf.len() > MAX_EDITOR_TEXT_BYTES {
                                        buf.truncate(MAX_EDITOR_TEXT_BYTES);
                                        send_log(
                                            &ev_tx,
                                            &ctx,
                                            LogLevel::Warn,
                                            format!(
                                                "File {path} exceeds 16 MB; opened truncated preview."
                                            ),
                                        );
                                    }
                                    let (content, detected_encoding, detected_crlf) =
                                        decode_editor_bytes(&buf, preferred_encoding);
                                    let _ = ev_tx.send(AppEvent::EditorFileLoaded {
                                        tab_id,
                                        path,
                                        is_local: false,
                                        content,
                                        detected_encoding,
                                        detected_crlf,
                                    });
                                }
                                Err(e) => send_log(
                                    &ev_tx,
                                    &ctx,
                                    LogLevel::Error,
                                    format!("Failed to read remote file: {e}"),
                                ),
                            }
                        }
                        Err(e) => send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Failed to open remote file: {e}"),
                        ),
                    }
                }
            }
        }
        UiCommand::WriteFileFromEditor {
            tab_id,
            path,
            is_local,
            content,
            encoding,
        } => {
            let bytes = encode_editor_text(&content, encoding);
            if is_local {
                let p = PathBuf::from(&path);
                match tokio::fs::write(&p, &bytes).await {
                    Ok(()) => {
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Success,
                            format!("Saved {}.", p.display()),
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
                    Err(e) => send_log(
                        &ev_tx,
                        &ctx,
                        LogLevel::Error,
                        format!("Failed to write local file: {e}"),
                    ),
                }
            } else {
                let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
                if let Some(fs) = fs {
                    match fs.open_write(&path, 0, true).await {
                        Ok(mut writer) => {
                            let res = async {
                                writer.write_all(&bytes).await?;
                                writer.flush().await?;
                                writer.shutdown().await?;
                                Ok::<(), std::io::Error>(())
                            }
                            .await;
                            match res {
                                Ok(()) => {
                                    send_log(
                                        &ev_tx,
                                        &ctx,
                                        LogLevel::Success,
                                        format!("Saved {path}."),
                                    );
                                    refresh_remote_dir(&fs, tab_id, &ev_tx).await;
                                }
                                Err(e) => send_log(
                                    &ev_tx,
                                    &ctx,
                                    LogLevel::Error,
                                    format!("Failed to write remote file: {e}"),
                                ),
                            }
                        }
                        Err(e) => send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Failed to open remote file for writing: {e}"),
                        ),
                    }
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
            item_id,
            direction,
            source,
            destination,
            is_dir,
            delete_source,
            options,
        } => {
            let fs = { sessions.lock().await.get(&tab_id).map(|s| s.fs.clone()) };
            let Some(fs) = fs else {
                let _ = ev_tx.send(AppEvent::ForegroundDone {
                    tab_id,
                    item_id,
                    ok: false,
                    error: Some("Not connected".into()),
                });
                return;
            };

            let cancel = CancellationToken::new();
            let speed_limit = Arc::new(AtomicU64::new(options.speed_limit_bps.unwrap_or(0)));
            fg_transfers
                .lock()
                .await
                .insert(item_id, (cancel.clone(), speed_limit.clone()));

            let (ptx, mut prx) = mpsc::unbounded_channel();
            let ev_p = ev_tx.clone();
            let ctx_p = ctx.clone();
            let progress_task = tokio::spawn(async move {
                while let Some(progress) = prx.recv().await {
                    let _ = ev_p.send(AppEvent::ForegroundProgress { tab_id, progress });
                    ctx_p.request_repaint();
                }
            });

            let hooks = TransferHooks {
                overwrite_prompt: Some(make_overwrite_prompt(tab_id, ev_tx.clone(), ctx.clone())),
                speed_limit_override: Some(speed_limit.clone()),
                ..TransferHooks::default()
            };

            let res: Result<(), CoreError> = match direction {
                TransferDirection::Upload => {
                    if is_dir {
                        if delete_source {
                            TransferEngine::move_dir_local_to_remote_with_hooks(
                                fs.clone(),
                                Path::new(&source),
                                &destination,
                                &options,
                                Some(&ptx),
                                cancel.clone(),
                                hooks,
                            )
                            .await
                            .map(|_| ())
                        } else {
                            TransferEngine::upload_dir_recursive_with_hooks(
                                fs.clone(),
                                Path::new(&source),
                                &destination,
                                &options,
                                Some(&ptx),
                                cancel.clone(),
                                hooks,
                            )
                            .await
                            .map(|_| ())
                        }
                    } else {
                        let r = TransferEngine::upload_file_with_hooks(
                            fs.as_ref(),
                            Path::new(&source),
                            &destination,
                            &options,
                            item_id,
                            Some(&ptx),
                            cancel.clone(),
                            hooks,
                        )
                        .await;
                        match r {
                            Ok(rscp_core::FileTransferOutcome::Transferred(_))
                                if delete_source =>
                            {
                                tokio::fs::remove_file(&source)
                                    .await
                                    .map_err(CoreError::Io)
                            }
                            Ok(_) => Ok(()),
                            Err(e) => Err(e),
                        }
                    }
                }
                TransferDirection::Download => {
                    if is_dir {
                        if delete_source {
                            TransferEngine::move_dir_remote_to_local_with_hooks(
                                fs.clone(),
                                &source,
                                Path::new(&destination),
                                &options,
                                Some(&ptx),
                                cancel.clone(),
                                hooks,
                            )
                            .await
                            .map(|_| ())
                        } else {
                            TransferEngine::download_dir_recursive_with_hooks(
                                fs.clone(),
                                &source,
                                Path::new(&destination),
                                &options,
                                Some(&ptx),
                                cancel.clone(),
                                hooks,
                            )
                            .await
                            .map(|_| ())
                        }
                    } else {
                        let r = TransferEngine::download_file_with_hooks(
                            fs.as_ref(),
                            &source,
                            Path::new(&destination),
                            &options,
                            item_id,
                            Some(&ptx),
                            cancel.clone(),
                            hooks,
                        )
                        .await;
                        match r {
                            Ok(rscp_core::FileTransferOutcome::Transferred(_))
                                if delete_source =>
                            {
                                fs.remove_file(&source).await
                            }
                            Ok(_) => Ok(()),
                            Err(e) => Err(e),
                        }
                    }
                }
            };

            drop(ptx);
            let _ = progress_task.await;
            fg_transfers.lock().await.remove(&item_id);

            let xml_op = match direction {
                TransferDirection::Upload => "upload",
                TransferDirection::Download => "download",
                #[allow(unreachable_patterns)]
                _ => "call",
            };

            match res {
                Ok(()) => {
                    xml_log_action(xml_op, &source, Some(&destination), true, None);
                    let refresh_remote = matches!(direction, TransferDirection::Upload) || delete_source;
                    let refresh_local = matches!(direction, TransferDirection::Download) || delete_source;
                    if refresh_remote {
                        refresh_remote_dir(&fs, tab_id, &ev_tx).await;
                    }
                    let _ = ev_tx.send(AppEvent::TransferCompleted {
                        tab_id,
                        refresh_local,
                        refresh_remote,
                    });
                    let _ = ev_tx.send(AppEvent::ForegroundDone {
                        tab_id,
                        item_id,
                        ok: true,
                        error: None,
                    });
                }
                Err(e) => {
                    let msg = e.to_string();
                    xml_log_action(xml_op, &source, Some(&destination), false, Some(&msg));
                    if !matches!(e, CoreError::Cancelled) {
                        send_log(
                            &ev_tx,
                            &ctx,
                            LogLevel::Error,
                            format!("Foreground transfer failed: {msg}"),
                        );
                    }
                    let _ = ev_tx.send(AppEvent::ForegroundDone {
                        tab_id,
                        item_id,
                        ok: false,
                        error: Some(msg),
                    });
                }
            }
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
        UiCommand::RunLocalCommand {
            tab_id,
            command,
            cwd,
            show_results,
        } => {
            let line = command.clone();
            let res = tokio::task::spawn_blocking(move || {
                let mut cmd = rscp_win_shell::local_shell_command(&line);
                cmd.current_dir(&cwd).stdin(std::process::Stdio::null());
                if show_results {
                    cmd.output().map(Some)
                } else {
                    // Often a GUI program: do not wait for it.
                    cmd.spawn().map(|_| None)
                }
            })
            .await;
            match res {
                Ok(Ok(Some(out))) => {
                    let _ = ev_tx.send(AppEvent::ConsoleOutput {
                        tab_id,
                        command,
                        output: CommandOutput {
                            stdout: decode_local_output(&out.stdout),
                            stderr: decode_local_output(&out.stderr),
                            exit_code: out.status.code(),
                        },
                    });
                }
                Ok(Ok(None)) => {}
                Ok(Err(e)) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    format!("Local command failed to start: {e}"),
                ),
                Err(e) => send_log(
                    &ev_tx,
                    &ctx,
                    LogLevel::Error,
                    format!("Local command failed: {e}"),
                ),
            }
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
