use crate::error::{CoreError, CoreResult};
use crate::fs::RemoteFileSystem;
use crate::local::sanitize_windows_filename;
use crate::recycle::RecycleBin;
use crate::transfer::{
    FilenameCaseMode, OverwritePolicy, ResumeSupport, TransferEngine, TransferHooks,
    TransferOptions, TransferProgress,
};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;
use tokio::sync::{mpsc, watch, Notify};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// A saved file is uploaded once it has not changed for this long, so that the editor can finish.
const SETTLE_TIME: Duration = Duration::from_millis(300);
/// It does not wait longer than this for an editor that keeps writing to the file or locks it.
const MAX_SETTLE_TIME: Duration = Duration::from_secs(10);
/// As in the original, files are checked also by time. Notifications of the system can get lost.
const CHECK_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct EditedFileRecord {
    pub local_temp_path: PathBuf,
    pub remote_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditedFileState {
    /// The last saved content is on the server.
    Saved,
    /// Saved in the editor and going to be uploaded.
    Changed,
    Uploading,
    /// Why the last upload failed. See also [`EditedFile::server_copy_damaged`].
    Failed(String),
}

/// A remote file that was opened in an external editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditedFile {
    /// Identifies the file in [`EditorManager`].
    pub local_path: PathBuf,
    pub remote_path: String,
    pub state: EditedFileState,
    /// The file on the server may be incomplete, because an upload has begun to write to it and has
    /// not been completed yet. Until it is, `local_path` may be the only good copy.
    pub server_copy_damaged: bool,
}

impl EditedFile {
    /// Whether the last saved content exists only in `local_path`.
    pub fn is_pending(&self) -> bool {
        self.state != EditedFileState::Saved
    }
}

/// Result of [`EditorManager::discard`].
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardResult {
    Discarded,
    /// The file is not known, e.g. as it was discarded already.
    Unknown,
    /// The local copy may be the only good one: the file is just being uploaded, or
    /// [`EditedFile::server_copy_damaged`].
    Refused,
}

/// Message of [`EditorManager`] for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditorEvent {
    Uploaded {
        local_path: PathBuf,
        remote_path: String,
        bytes: u64,
    },
    /// The upload has lost the connection and goes on once it is restored. Another event follows.
    UploadWaiting {
        local_path: PathBuf,
        remote_path: String,
        reason: String,
    },
    /// The changes stay in the local file until it is saved again or [`EditorManager::retry`].
    UploadFailed {
        local_path: PathBuf,
        remote_path: String,
        error: String,
        /// The upload had begun to write to the file on the server, so that one may be incomplete.
        server_copy_damaged: bool,
    },
    /// The manager was closed before the changes got to the server.
    LeftOnDisk {
        local_path: PathBuf,
        remote_path: String,
    },
}

impl EditorEvent {
    /// Whether changes are not on the server and the user has to know it.
    pub fn is_error(&self) -> bool {
        !matches!(self, Self::Uploaded { .. } | Self::UploadWaiting { .. })
    }

    pub fn local_path(&self) -> &Path {
        match self {
            Self::Uploaded { local_path, .. }
            | Self::UploadWaiting { local_path, .. }
            | Self::UploadFailed { local_path, .. }
            | Self::LeftOnDisk { local_path, .. } => local_path,
        }
    }

    pub fn remote_path(&self) -> &str {
        match self {
            Self::Uploaded { remote_path, .. }
            | Self::UploadWaiting { remote_path, .. }
            | Self::UploadFailed { remote_path, .. }
            | Self::LeftOnDisk { remote_path, .. } => remote_path,
        }
    }
}

impl std::fmt::Display for EditorEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Uploaded {
                remote_path, bytes, ..
            } => write!(f, "[Editor] Auto-uploaded {remote_path} ({bytes} bytes)"),
            Self::UploadWaiting {
                remote_path,
                reason,
                ..
            } => write!(
                f,
                "[Editor] The connection was lost. The changes of {remote_path} are not on the \
                 server yet, they are uploaded once it is restored: {reason}"
            ),
            Self::UploadFailed {
                remote_path,
                error,
                server_copy_damaged,
                ..
            } => {
                write!(f, "[Editor] Failed to upload {remote_path}: {error}")?;
                if *server_copy_damaged {
                    write!(f, ". The file on the server may be incomplete")?;
                }
                Ok(())
            }
            Self::LeftOnDisk {
                local_path,
                remote_path,
            } => write!(
                f,
                "[Editor] Changes of {remote_path} are not on the server, they were left in {}",
                local_path.display()
            ),
        }
    }
}

fn canonicalize_editor_path(path: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        let s = canon.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    canon
}

type FileStamp = (SystemTime, u64);

fn file_stamp(path: &Path) -> std::io::Result<FileStamp> {
    let meta = std::fs::metadata(path)?;
    Ok((meta.modified()?, meta.len()))
}

/// `false` as long as an editor locks the file.
fn is_readable(path: &Path) -> bool {
    std::fs::File::open(path).is_ok()
}

/// Every file is in a directory of its own, together with what the editor puts there.
fn remove_with_directory(path: &Path) {
    if let Some(dir) = path.parent() {
        if let Err(e) = std::fs::remove_dir_all(dir) {
            if e.kind() != ErrorKind::NotFound {
                tracing::warn!(path = %dir.display(), error = %e, "Cannot delete an edited file");
            }
        }
    }
}

struct FailedUpload {
    stamp: FileStamp,
    error: String,
    /// The local file could not be read, so it makes sense to try again without the user.
    locked: bool,
}

/// A change that was noticed, but might not be complete.
struct NewChange {
    stamp: FileStamp,
    since: Instant,
    noticed: Instant,
}

struct TrackedFile {
    remote_path: String,
    options: TransferOptions,
    /// The local file whose content is on the server. `None` after a failed upload, because then it
    /// is not known what is there.
    on_server: Option<FileStamp>,
    failure: Option<FailedUpload>,
    uploading: bool,
    /// Set by uploads, see [`EditedFile::server_copy_damaged`].
    damaged: Arc<AtomicBool>,
    change: Option<NewChange>,
    /// Held during an upload. Common to all local copies of one remote file.
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl TrackedFile {
    fn is_damaged(&self) -> bool {
        self.damaged.load(Ordering::SeqCst)
    }

    fn state(&self, path: &Path) -> EditedFileState {
        if self.uploading {
            return EditedFileState::Uploading;
        }
        let saved = match file_stamp(path) {
            Ok(stamp) => self.on_server == Some(stamp),
            // Either deleted by the user, or an editor is just replacing it by a new version.
            Err(e) if e.kind() == ErrorKind::NotFound => path
                .parent()
                .and_then(|dir| std::fs::read_dir(dir).ok())
                .is_none_or(|mut items| items.next().is_none()),
            Err(_) => false,
        };
        match &self.failure {
            _ if saved => EditedFileState::Saved,
            Some(failure) => EditedFileState::Failed(failure.error.clone()),
            None => EditedFileState::Changed,
        }
    }
}

/// Gets a whole sentence for the user.
pub type WaitingNoticeFn = Arc<dyn Fn(String) + Send + Sync>;

/// What a transfer needs to report its progress. `tell` gets the reason of the first loss of the
/// connection, the others are not told.
fn tell_waiting(
    tell: impl FnOnce(String) + Send + 'static,
) -> mpsc::UnboundedSender<TransferProgress> {
    let (tx, mut rx) = mpsc::unbounded_channel::<TransferProgress>();
    tokio::spawn(async move {
        while let Some(progress) = rx.recv().await {
            if let Some(reason) = progress.reconnecting {
                return tell(reason);
            }
        }
    });
    tx
}

struct EditorLink {
    fs: Option<Arc<dyn RemoteFileSystem>>,
    events: Option<mpsc::UnboundedSender<EditorEvent>>,
}

struct UploadJob {
    stamp: FileStamp,
    remote_path: String,
    options: TransferOptions,
    damaged: Arc<AtomicBool>,
}

/// Counts running uploads, including those that wait for their turn.
struct RunningUpload(watch::Sender<usize>);

impl RunningUpload {
    fn new(count: &watch::Sender<usize>) -> Self {
        count.send_modify(|n| *n += 1);
        Self(count.clone())
    }
}

impl Drop for RunningUpload {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

/// Part of [`EditorManager`] used by its tasks.
struct EditorShared {
    link: Mutex<EditorLink>,
    waiting_notice: Mutex<Option<WaitingNoticeFn>>,
    recycle_overwritten: Mutex<Option<RecycleBin>>,
    tracked: Mutex<HashMap<PathBuf, TrackedFile>>,
    /// Something could have changed.
    wake: Notify,
    running: watch::Sender<usize>,
    closed: CancellationToken,
}

impl EditorShared {
    fn link(&self) -> MutexGuard<'_, EditorLink> {
        self.link.lock().expect("editor link lock")
    }

    fn tracked(&self) -> MutexGuard<'_, HashMap<PathBuf, TrackedFile>> {
        self.tracked.lock().expect("tracked lock")
    }

    fn waiting_notice(&self) -> Option<WaitingNoticeFn> {
        self.waiting_notice.lock().expect("waiting notice lock").clone()
    }

    fn send(&self, event: EditorEvent) {
        if event.is_error() {
            tracing::warn!("{event}");
        }
        if let Some(events) = &self.link().events {
            let _ = events.send(event);
        }
    }

    async fn watch(self: Arc<Self>) {
        loop {
            let pause = if self.check_files() {
                SETTLE_TIME
            } else {
                CHECK_INTERVAL
            };
            tokio::select! {
                biased;
                _ = self.closed.cancelled() => return,
                // One save causes more notifications.
                _ = self.wake.notified() => tokio::time::sleep(Duration::from_millis(50)).await,
                _ = tokio::time::sleep(pause) => {}
            }
        }
    }

    /// Starts to upload what was changed. Returns whether there are changes to wait for.
    ///
    /// Compares the files instead of following notifications, because editors save in many ways: to
    /// the file itself, or to another one that replaces it.
    fn check_files(self: &Arc<Self>) -> bool {
        let mut unsettled = false;
        for (path, file) in self.tracked().iter_mut() {
            if file.uploading {
                continue;
            }
            let Ok(stamp) = file_stamp(path) else {
                file.change = None;
                continue;
            };
            let failed = file.failure.as_ref().is_some_and(|failure| {
                failure.stamp == stamp && !(failure.locked && is_readable(path))
            });
            if failed || file.on_server == Some(stamp) {
                file.change = None;
                continue;
            }
            let now = Instant::now();
            let change = file.change.get_or_insert(NewChange {
                stamp,
                since: now,
                noticed: now,
            });
            if change.stamp != stamp {
                (change.stamp, change.since) = (stamp, now);
            }
            let settled = now - change.since >= SETTLE_TIME && is_readable(path);
            if settled || now - change.noticed >= MAX_SETTLE_TIME {
                file.change = None;
                file.uploading = true;
                let (shared, path) = (Arc::clone(self), path.clone());
                let running = RunningUpload::new(&self.running);
                tokio::spawn(async move { shared.upload(&path, running).await });
            } else {
                unsettled = true;
            }
        }
        unsettled
    }

    /// Uploads the file, unless its content is on the server already. Must run to its end.
    async fn upload(&self, path: &Path, _running: RunningUpload) -> CoreResult<()> {
        let turn = self.tracked().get(path).map(|file| Arc::clone(&file.turn));
        let Some(turn) = turn else {
            return Ok(());
        };
        let _turn = turn.lock().await;
        let Some(job) = self.next_upload(path) else {
            return Ok(());
        };
        let fs = self.link().fs.clone();
        let result = match fs {
            Some(fs) => {
                let hooks = TransferHooks {
                    guarded_target: Some(Arc::clone(&job.damaged)),
                    recycle_overwritten: self.recycle_overwritten.lock().expect("recycle lock").clone(),
                    ..Default::default()
                };
                let events = self.link().events.clone();
                let (local_path, remote_path) = (path.to_path_buf(), job.remote_path.clone());
                let progress = tell_waiting(move |reason| {
                    if let Some(events) = events {
                        let _ = events.send(EditorEvent::UploadWaiting {
                            local_path,
                            remote_path,
                            reason,
                        });
                    }
                });
                TransferEngine::upload_file_with_hooks(
                    fs.as_ref(),
                    path,
                    &job.remote_path,
                    &job.options,
                    Uuid::new_v4(),
                    Some(&progress),
                    // Never cancelled, as that could leave the server without the file.
                    CancellationToken::new(),
                    hooks,
                )
                .await
                .map(|outcome| outcome.bytes())
            }
            None => Err(CoreError::ConnectionLost("the session is closed".into())),
        };
        self.finish_upload(path, job, result)
    }

    fn next_upload(&self, path: &Path) -> Option<UploadJob> {
        let mut tracked = self.tracked();
        let file = tracked.get_mut(path)?;
        file.uploading = false;
        // Taken before the upload, so that whatever changes during it is uploaded again.
        let stamp = file_stamp(path).ok()?;
        if file.on_server == Some(stamp) {
            return None;
        }
        file.uploading = true;
        Some(UploadJob {
            stamp,
            remote_path: file.remote_path.clone(),
            options: TransferOptions {
                // Whatever the size is, so that a failure does not damage the file on the server.
                resume: ResumeSupport::On,
                ..file.options.clone()
            },
            damaged: Arc::clone(&file.damaged),
        })
    }

    fn finish_upload(&self, path: &Path, job: UploadJob, result: CoreResult<u64>) -> CoreResult<()> {
        if let Some(file) = self.tracked().get_mut(path) {
            file.uploading = false;
            (file.on_server, file.failure) = match &result {
                Ok(_) => (Some(job.stamp), None),
                Err(e) => {
                    let failure = FailedUpload {
                        stamp: job.stamp,
                        error: e.to_string(),
                        locked: !is_readable(path),
                    };
                    (None, Some(failure))
                }
            };
        }
        self.wake.notify_one();
        let is_complete = result.is_ok() && file_stamp(path).is_ok_and(|now| now == job.stamp);
        if self.closed.is_cancelled() && is_complete {
            // It was left on the disk because of this upload.
            remove_with_directory(path);
            if let Some(root) = path.parent().and_then(Path::parent) {
                // Fails when there are other files.
                let _ = std::fs::remove_dir(root);
            }
        }
        let (local_path, remote_path) = (path.to_path_buf(), job.remote_path);
        self.send(match &result {
            Ok(bytes) => EditorEvent::Uploaded {
                local_path,
                remote_path,
                bytes: *bytes,
            },
            Err(e) => EditorEvent::UploadFailed {
                local_path,
                remote_path,
                error: e.to_string(),
                server_copy_damaged: job.damaged.load(Ordering::SeqCst),
            },
        });
        result.map(|_| ())
    }
}

/// Manages editing remote files via external editors: downloads into a session temp dir,
/// watches for saves (debounced), and automatically re-uploads to the remote host.
///
/// A file whose last saved content is not on the server is never deleted, except by
/// [`discard`](Self::discard).
pub struct EditorManager {
    watcher: Mutex<Option<RecommendedWatcher>>,
    /// `None` when closed.
    temp_dir: Mutex<Option<TempDir>>,
    temp_root_canonical: PathBuf,
    shared: Arc<EditorShared>,
}

impl EditorManager {
    pub fn new(
        fs: Arc<dyn RemoteFileSystem>,
        events: Option<mpsc::UnboundedSender<EditorEvent>>,
    ) -> CoreResult<Self> {
        // The name helps to find files that were left there.
        let temp_dir = tempfile::Builder::new().prefix("rustscp-edit-").tempdir()?;
        let temp_root_canonical = canonicalize_editor_path(temp_dir.path());
        let shared = Arc::new(EditorShared {
            link: Mutex::new(EditorLink {
                fs: Some(fs),
                events,
            }),
            waiting_notice: Mutex::default(),
            recycle_overwritten: Mutex::default(),
            tracked: Mutex::default(),
            wake: Notify::new(),
            running: watch::Sender::new(0),
            closed: CancellationToken::new(),
        });

        let notified = Arc::clone(&shared);
        let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            // Reading the files is reported by some systems, too.
            if !res.is_ok_and(|event| matches!(event.kind, EventKind::Access(_))) {
                notified.wake.notify_one();
            }
        })
        .map_err(|e| CoreError::Protocol(format!("Editor watcher failed: {e}")))?;

        watcher
            .watch(&temp_root_canonical, RecursiveMode::Recursive)
            .map_err(|e| CoreError::Protocol(format!("Editor watch failed: {e}")))?;

        tokio::spawn(Arc::clone(&shared).watch());

        Ok(Self {
            watcher: Mutex::new(Some(watcher)),
            temp_dir: Mutex::new(Some(temp_dir)),
            temp_root_canonical,
            shared,
        })
    }

    /// `notice` is told once for every file whose opening has lost the connection and waits until it
    /// is restored, as no window shows that. Uploads send [`EditorEvent::UploadWaiting`].
    pub fn set_waiting_notice(&self, notice: Option<WaitingNoticeFn>) {
        *self.shared.waiting_notice.lock().expect("waiting notice lock") = notice;
    }

    /// See [`TransferHooks::recycle_overwritten`]. Holds for the uploads that start after that.
    pub fn set_recycle_overwritten(&self, bin: Option<RecycleBin>) {
        *self.shared.recycle_overwritten.lock().expect("recycle lock") = bin;
    }

    pub async fn checkout_for_edit(
        &self,
        fs: &dyn RemoteFileSystem,
        remote_path: &str,
    ) -> CoreResult<EditedFileRecord> {
        self.checkout_for_edit_with_options(fs, remote_path, &TransferOptions::default())
            .await
    }

    /// Downloads the file for an editor. If there is a local copy with changes that are not on the
    /// server yet, that one is returned instead.
    pub async fn checkout_for_edit_with_options(
        &self,
        fs: &dyn RemoteFileSystem,
        remote_path: &str,
        options: &TransferOptions,
    ) -> CoreResult<EditedFileRecord> {
        let closed = || CoreError::InvalidPath("Editing of remote files was closed".into());
        if self.shared.closed.is_cancelled() {
            return Err(closed());
        }
        let mut pending = self.pending_files().into_iter();
        if let Some(file) = pending.find(|file| file.remote_path == remote_path) {
            return Ok(EditedFileRecord {
                local_temp_path: file.local_path,
                remote_path: file.remote_path,
            });
        }
        // The changes have to go to the same file again, whatever is there, and it keeps the
        // permissions that it has.
        let options = TransferOptions {
            overwrite: OverwritePolicy::Overwrite,
            filename_case: FilenameCaseMode::Unchanged,
            preserve_permissions: false,
            upload_chmod: None,
            ..options.clone()
        };
        let filename = remote_path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("file.txt");
        let safe = sanitize_windows_filename(filename);
        let sub = self.temp_root_canonical.join(Uuid::new_v4().to_string());
        tokio::fs::create_dir_all(&sub).await?;
        let local_temp_path = sub.join(safe);
        let progress = self.shared.waiting_notice().map(|notice| {
            let message = format!("{remote_path} is opened in the editor once it is restored");
            tell_waiting(move |reason| {
                notice(format!("The connection was lost. {message}: {reason}"));
            })
        });

        TransferEngine::download_file(
            fs,
            remote_path,
            &local_temp_path,
            &options,
            Uuid::new_v4(),
            progress.as_ref(),
            CancellationToken::new(),
        )
        .await?;

        let canonical_file = canonicalize_editor_path(&local_temp_path);
        let on_server = Some(file_stamp(&canonical_file)?);
        {
            let mut tracked = self.shared.tracked();
            if self.shared.closed.is_cancelled() {
                remove_with_directory(&canonical_file);
                return Err(closed());
            }
            // Local copies of one remote file share what they know about it.
            let (turn, damaged) = tracked
                .values()
                .find(|file| file.remote_path == remote_path)
                .map(|file| (Arc::clone(&file.turn), Arc::clone(&file.damaged)))
                .unwrap_or_default();
            tracked.insert(
                canonical_file.clone(),
                TrackedFile {
                    remote_path: remote_path.to_string(),
                    options,
                    on_server,
                    failure: None,
                    uploading: false,
                    damaged,
                    change: None,
                    turn,
                },
            );
        }

        Ok(EditedFileRecord {
            local_temp_path: canonical_file,
            remote_path: remote_path.to_string(),
        })
    }

    /// All files opened so far, except for the discarded ones. It is not known whether they are
    /// still open in an editor.
    pub fn files(&self) -> Vec<EditedFile> {
        let mut files: Vec<EditedFile> = self
            .shared
            .tracked()
            .iter()
            .map(|(path, file)| EditedFile {
                local_path: path.clone(),
                remote_path: file.remote_path.clone(),
                state: file.state(path),
                server_copy_damaged: file.is_damaged(),
            })
            .collect();
        files.sort_by(|a, b| {
            (&a.remote_path, &a.local_path).cmp(&(&b.remote_path, &b.local_path))
        });
        files
    }

    /// Files whose last saved content is not on the server, be it only because the upload has not
    /// finished yet.
    pub fn pending_files(&self) -> Vec<EditedFile> {
        let mut files = self.files();
        files.retain(EditedFile::is_pending);
        files
    }

    /// Uploads the file now if its last saved content is not on the server. Waits for an upload of
    /// it that is running already. A failure is reported also by an event.
    pub async fn retry(&self, local_path: &Path) -> CoreResult<()> {
        if !self.shared.tracked().contains_key(local_path) {
            return Err(CoreError::NotFound(local_path.display().to_string()));
        }
        file_stamp(local_path)?;
        let (shared, path) = (Arc::clone(&self.shared), local_path.to_path_buf());
        let running = RunningUpload::new(&self.shared.running);
        // In a task of its own, so that nothing is interrupted when the caller stops waiting.
        tokio::spawn(async move { shared.upload(&path, running).await })
            .await
            .map_err(|e| CoreError::Io(std::io::Error::other(e)))?
    }

    /// Uploads all pending files, e.g. before the session is closed or after [`rebind`]. Returns
    /// those that are still pending.
    ///
    /// [`rebind`]: Self::rebind
    pub async fn retry_all(&self) -> Vec<EditedFile> {
        let pending = self.pending_files();
        futures::future::join_all(pending.iter().map(|file| self.retry(&file.local_path))).await;
        self.pending_files()
    }

    /// Waits until no upload is running, but not longer than `limit`. Returns whether they have all
    /// ended.
    ///
    /// To be called after [`unbind`](Self::unbind), which lets running uploads go on, but no other
    /// one start, and before the connection is closed.
    pub async fn wait_for_uploads(&self, limit: Duration) -> bool {
        let mut running = self.shared.running.subscribe();
        let ended = tokio::time::timeout(limit, running.wait_for(|n| *n == 0)).await;
        matches!(ended, Ok(Ok(_)))
    }

    /// The session is closed, but may be opened again. Until [`rebind`](Self::rebind), files are
    /// still watched, but every upload fails.
    pub fn unbind(&self) {
        self.shared.link().fs = None;
    }

    /// Continues with a new connection to the same server, and with a new receiver of events. The
    /// caller has to verify that it is the same server and user. Uploads that failed before are not
    /// repeated until [`retry_all`](Self::retry_all).
    pub fn rebind(
        &self,
        fs: Arc<dyn RemoteFileSystem>,
        events: Option<mpsc::UnboundedSender<EditorEvent>>,
    ) {
        *self.shared.link() = EditorLink {
            fs: Some(fs),
            events,
        };
    }

    /// Forgets the file and deletes the local copy, even with changes that are not on the server.
    ///
    /// Refused while the file is being uploaded or [damaged](EditedFile::server_copy_damaged) on the
    /// server, unless `even_if_damaged`, which the user has to decide knowing it. An upload that is
    /// running is not interrupted.
    pub fn discard(&self, local_path: &Path, even_if_damaged: bool) -> DiscardResult {
        let mut tracked = self.shared.tracked();
        let Some(file) = tracked.get(local_path) else {
            return DiscardResult::Unknown;
        };
        if (file.uploading || file.is_damaged()) && !even_if_damaged {
            return DiscardResult::Refused;
        }
        let Some(file) = tracked.remove(local_path) else {
            return DiscardResult::Unknown;
        };
        drop(tracked);
        // Otherwise it is deleted when the manager is closed.
        if file.turn.try_lock().is_ok() {
            remove_with_directory(local_path);
        }
        DiscardResult::Discarded
    }

    /// Stops watching the files and deletes them, except for the pending ones. These are left on
    /// the disk, returned, and reported as [`EditorEvent::LeftOnDisk`]. Dropping does the same.
    pub fn close(&self) -> Vec<EditedFile> {
        let Some(mut temp_dir) = self.temp_dir.lock().expect("temp dir lock").take() else {
            return Vec::new();
        };
        self.shared.closed.cancel();
        // On Windows, the directory cannot be deleted while it is watched.
        self.watcher.lock().expect("watcher lock").take();

        let left = self.pending_files();
        if left.is_empty() {
            return left;
        }
        temp_dir.disable_cleanup(true);
        let kept: Vec<_> = left
            .iter()
            .filter_map(|file| file.local_path.parent()?.file_name())
            .collect();
        for item in std::fs::read_dir(temp_dir.path()).into_iter().flatten().flatten() {
            if !kept.contains(&item.file_name().as_os_str()) {
                let _ = std::fs::remove_dir_all(item.path());
            }
        }
        for file in &left {
            self.shared.send(EditorEvent::LeftOnDisk {
                local_path: file.local_path.clone(),
                remote_path: file.remote_path.clone(),
            });
        }
        left
    }

    pub fn open_with_system_editor(&self, local_path: &std::path::Path) -> CoreResult<()> {
        open_system_editor(local_path)
    }
}

fn open_system_editor(local_path: &Path) -> CoreResult<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;

        let verb: Vec<u16> = std::ffi::OsStr::new("open")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let file: Vec<u16> = local_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        const SW_SHOWNORMAL: i32 = 1;
        let rc = unsafe {
            ShellExecuteW(
                std::mem::zeroed(),
                verb.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        } as isize;
        if rc <= 32 {
            return Err(CoreError::Io(std::io::Error::other(format!(
                "ShellExecuteW failed with code {rc}"
            ))));
        }
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(local_path).spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(local_path)
            .spawn()?;
    }
    Ok(())
}

fn parse_editor_command_line(cmd: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut has_token = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' if !in_single => {
                in_double = !in_double;
                has_token = true;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                has_token = true;
            }
            '\\' if in_double && chars.peek() == Some(&'"') => {
                current.push('"');
                let _ = chars.next();
                has_token = true;
            }
            c if c.is_whitespace() && !in_double && !in_single => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        tokens.push(current);
    }
    tokens
}

/// Open `local_path` in the configured external editor command (or the OS default editor if
/// `editor_cmd` is `None`/blank). Supports WinSCP's `!^!` file path placeholder; if absent,
/// appends `local_path` as the final argument. Spawns directly without `cmd.exe` or `sh`.
pub fn open_with_configured_editor(local_path: &Path, editor_cmd: Option<&str>) -> CoreResult<()> {
    let Some(cmd_str) = editor_cmd.map(str::trim).filter(|s| !s.is_empty()) else {
        return open_system_editor(local_path);
    };

    let tokens = parse_editor_command_line(cmd_str);
    let Some((exe, raw_args)) = tokens.split_first() else {
        return open_system_editor(local_path);
    };

    let path_str = local_path.to_string_lossy();
    let mut substituted = false;
    let mut cmd = std::process::Command::new(exe);
    for arg in raw_args {
        if arg.contains("!^!") {
            substituted = true;
            cmd.arg(arg.replace("!^!", &path_str));
        } else {
            cmd.arg(arg);
        }
    }
    if !substituted {
        cmd.arg(local_path);
    }
    cmd.spawn()?;
    Ok(())
}

impl Drop for EditorManager {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::RepeatPolicy;
    use crate::transfer::hooked::HookedFs;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn parse_editor_command_handles_quoted_windows_paths_and_placeholder() {
        let tokens = parse_editor_command_line(
            r#""C:\Program Files\Notepad++\notepad++.exe" -multiInst "!^!""#,
        );
        assert_eq!(
            tokens,
            vec![
                r"C:\Program Files\Notepad++\notepad++.exe",
                "-multiInst",
                "!^!",
            ]
        );
    }

    /// Controls a server.
    #[derive(Default)]
    struct Control {
        /// Files cannot be opened for writing.
        refuses: AtomicBool,
        /// Only temporary files cannot be.
        refuses_parts: AtomicBool,
        /// Permissions cannot be changed.
        refuses_chmod: AtomicBool,
        /// The connection is lost whenever a file is looked up.
        is_away: AtomicBool,
        /// Uploads stop when their content was written already.
        holds: AtomicBool,
        held: AtomicUsize,
        most_held: AtomicUsize,
        uploads: AtomicUsize,
    }

    fn server() -> (Arc<HookedFs>, Arc<Control>) {
        let control = Arc::new(Control::default());
        let c = Arc::clone(&control);
        let fs = HookedFs::new(move |operation, path| {
            let c = Arc::clone(&c);
            let is_part = path.ends_with(".filepart");
            Box::pin(async move {
                if operation == "open_write" {
                    // The temporary file, which every upload starts with.
                    if is_part {
                        c.uploads.fetch_add(1, Ordering::SeqCst);
                    }
                    if c.refuses.load(Ordering::SeqCst)
                        || (is_part && c.refuses_parts.load(Ordering::SeqCst))
                    {
                        return Err(CoreError::PermissionDenied("simulated".into()));
                    }
                }
                if operation == "stat" && c.is_away.load(Ordering::SeqCst) {
                    return Err(CoreError::ConnectionLost("simulated drop".into()));
                }
                if operation == "chmod" && c.refuses_chmod.load(Ordering::SeqCst) {
                    return Err(CoreError::PermissionDenied("simulated".into()));
                }
                if operation == "set_modified" {
                    let held = c.held.fetch_add(1, Ordering::SeqCst) + 1;
                    c.most_held.fetch_max(held, Ordering::SeqCst);
                    while c.holds.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    c.held.fetch_sub(1, Ordering::SeqCst);
                }
                Ok(())
            })
        });
        (Arc::new(fs), control)
    }

    struct Editing {
        server: Arc<HookedFs>,
        control: Arc<Control>,
        manager: Arc<EditorManager>,
        events: mpsc::UnboundedReceiver<EditorEvent>,
    }

    impl Editing {
        fn new() -> Self {
            Self::with_server(server())
        }

        fn over(protocol: crate::model::Protocol) -> Self {
            let (server, control) = server();
            let mut server = Arc::into_inner(server).unwrap();
            server.fs.protocol = protocol;
            Self::with_server((Arc::new(server), control))
        }

        fn with_server((server, control): (Arc<HookedFs>, Arc<Control>)) -> Self {
            let (tx, events) = mpsc::unbounded_channel();
            Self {
                manager: Arc::new(EditorManager::new(server.clone(), Some(tx)).unwrap()),
                server,
                control,
                events,
            }
        }

        async fn open(&self, remote_path: &str) -> PathBuf {
            if !self.server.fs.exists(remote_path) {
                self.server.fs.file(remote_path, b"original");
            }
            let fs = self.server.as_ref();
            let record = self.manager.checkout_for_edit(fs, remote_path).await.unwrap();
            assert_eq!(record.remote_path, remote_path);
            record.local_temp_path
        }

        async fn event(&mut self) -> EditorEvent {
            next_event(&mut self.events).await
        }

        fn remote(&self, path: &str) -> String {
            String::from_utf8(self.server.fs.data(path).unwrap()).unwrap()
        }

        fn state(&self, path: &Path) -> EditedFileState {
            let files = self.manager.files();
            files.into_iter().find(|f| f.local_path == path).unwrap().state
        }
    }

    async fn next_event<T>(events: &mut mpsc::UnboundedReceiver<T>) -> T {
        tokio::time::timeout(Duration::from_secs(20), events.recv())
            .await
            .expect("an event in time")
            .unwrap()
    }

    async fn until(condition: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(20), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the condition in time");
    }

    #[tokio::test]
    async fn change_during_an_upload_is_uploaded_as_well() {
        let mut e = Editing::new();
        let path = e.open("/a.txt").await;
        assert_eq!(e.state(&path), EditedFileState::Saved);
        e.control.holds.store(true, Ordering::SeqCst);
        std::fs::write(&path, "first").unwrap();
        until(|| e.control.held.load(Ordering::SeqCst) == 1).await;
        assert_eq!(e.remote("/a.txt"), "first");
        std::fs::write(&path, "second one").unwrap();
        assert_eq!(e.state(&path), EditedFileState::Uploading);

        // Uploads of one file never overlap, whoever starts them.
        let (manager, retried) = (Arc::clone(&e.manager), path.clone());
        let retry = tokio::spawn(async move { manager.retry(&retried).await });
        tokio::time::sleep(SETTLE_TIME * 2).await;
        e.control.holds.store(false, Ordering::SeqCst);
        retry.await.unwrap().unwrap();
        until(|| e.remote("/a.txt") == "second one").await;
        until(|| e.manager.pending_files().is_empty()).await;
        assert_eq!(e.control.most_held.load(Ordering::SeqCst), 1);
        assert_eq!(e.control.uploads.load(Ordering::SeqCst), 2);
        for bytes in [5, 10] {
            let expected = EditorEvent::Uploaded {
                local_path: path.clone(),
                remote_path: "/a.txt".into(),
                bytes,
            };
            assert_eq!(e.event().await, expected);
        }
    }

    #[tokio::test]
    async fn every_way_of_saving_is_recognized() {
        let mut e = Editing::new();
        let path = e.open("/a.txt").await;
        let other = |name: &str| path.with_file_name(name);
        let saves: [(&str, &dyn Fn(&str)); 4] = [
            ("in place", &|text| std::fs::write(&path, text).unwrap()),
            ("a new file replaces it", &|text| {
                std::fs::write(other("a.tmp"), text).unwrap();
                std::fs::rename(other("a.tmp"), &path).unwrap();
            }),
            ("it is deleted first", &|text| {
                std::fs::write(other("a.tmp"), text).unwrap();
                std::fs::remove_file(&path).unwrap();
                std::fs::rename(other("a.tmp"), &path).unwrap();
            }),
            ("it becomes a backup", &|text| {
                std::fs::rename(&path, other("a.bak")).unwrap();
                std::fs::write(&path, text).unwrap();
            }),
        ];
        for (text, save) in saves {
            save(text);
            assert!(!e.manager.pending_files().is_empty(), "{text}");
            let event = e.event().await;
            assert!(!event.is_error(), "{event}");
            assert_eq!(e.remote("/a.txt"), text);
        }
        // Nothing but the opened file is uploaded.
        assert!(!e.server.fs.exists("/a.tmp") && !e.server.fs.exists("/a.bak"));
        assert_eq!(e.control.uploads.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn failed_upload_is_kept_and_tried_again() {
        let mut e = Editing::new();
        let path = e.open("/a.txt").await;
        e.control.refuses.store(true, Ordering::SeqCst);
        std::fs::write(&path, "mine").unwrap();
        let event = e.event().await;
        assert!(event.is_error(), "{event}");
        assert_eq!((event.local_path(), event.remote_path()), (path.as_path(), "/a.txt"));
        assert!(matches!(&event, EditorEvent::UploadFailed { error, .. } if error.contains("simulated")));
        assert!(matches!(e.state(&path), EditedFileState::Failed(_)));
        assert_eq!(e.manager.pending_files().len(), 1);

        // Not without a reason.
        tokio::time::sleep(CHECK_INTERVAL + SETTLE_TIME * 2).await;
        assert_eq!(e.control.uploads.load(Ordering::SeqCst), 1);
        // Opened again, it is the version of the user and not the one of the server.
        assert_eq!(e.open("/a.txt").await, path);

        assert!(e.manager.retry(&path).await.is_err());
        assert!(e.event().await.is_error());
        e.control.refuses.store(false, Ordering::SeqCst);
        e.manager.retry(&path).await.unwrap();
        assert_eq!(e.remote("/a.txt"), "mine");
        assert_eq!(e.state(&path), EditedFileState::Saved);
        assert!(!e.event().await.is_error());

        e.control.refuses.store(true, Ordering::SeqCst);
        std::fs::write(&path, "mine again").unwrap();
        assert!(e.event().await.is_error());
        e.control.refuses.store(false, Ordering::SeqCst);
        std::fs::write(&path, "saved once more").unwrap();
        assert!(!e.event().await.is_error());
        assert_eq!(e.remote("/a.txt"), "saved once more");
        assert!(e.manager.pending_files().is_empty());

        let unknown = path.with_file_name("unknown");
        assert!(matches!(e.manager.retry(&unknown).await, Err(CoreError::NotFound(_))));
    }

    #[tokio::test]
    async fn closing_leaves_only_files_that_are_not_on_the_server() {
        let mut e = Editing::new();
        let (saved, failed) = (e.open("/saved.txt").await, e.open("/failed.txt").await);
        let root = saved.parent().unwrap().parent().unwrap().to_path_buf();
        e.control.refuses.store(true, Ordering::SeqCst);
        std::fs::write(&failed, "mine").unwrap();
        assert!(e.event().await.is_error());

        let left = e.manager.close();
        assert_eq!(left.len(), 1);
        assert_eq!((&left[0].local_path, &left[0].remote_path[..]), (&failed, "/failed.txt"));
        assert_eq!(std::fs::read(&failed).unwrap(), b"mine");
        assert!(!saved.parent().unwrap().exists());
        let expected = EditorEvent::LeftOnDisk {
            local_path: failed.clone(),
            remote_path: "/failed.txt".into(),
        };
        assert_eq!(e.event().await, expected);
        let fs = e.server.as_ref();
        assert!(e.manager.checkout_for_edit(fs, "/saved.txt").await.is_err());
        drop(e);
        assert!(failed.exists());
        std::fs::remove_dir_all(root).unwrap();

        let e = Editing::new();
        let path = e.open("/saved.txt").await;
        drop(e);
        assert!(!path.parent().unwrap().parent().unwrap().exists());
    }

    #[tokio::test]
    async fn dropping_does_not_break_a_running_upload() {
        let mut e = Editing::new();
        let path = e.open("/a.txt").await;
        e.control.holds.store(true, Ordering::SeqCst);
        std::fs::write(&path, "mine").unwrap();
        until(|| e.control.held.load(Ordering::SeqCst) == 1).await;
        assert_eq!(e.manager.close().len(), 1);
        assert!(path.exists());
        assert!(matches!(e.event().await, EditorEvent::LeftOnDisk { .. }));
        e.control.holds.store(false, Ordering::SeqCst);
        assert!(matches!(e.event().await, EditorEvent::Uploaded { .. }));
        assert_eq!(e.remote("/a.txt"), "mine");
        assert!(!path.parent().unwrap().parent().unwrap().exists());
    }

    #[tokio::test]
    async fn files_survive_a_new_connection() {
        let mut e = Editing::new();
        let path = e.open("/a.txt").await;
        e.manager.unbind();
        std::fs::write(&path, "mine").unwrap();
        assert!(e.event().await.is_error());
        assert_eq!(e.remote("/a.txt"), "original");
        assert_eq!(e.manager.retry_all().await.len(), 1);

        let (fresh, _control) = server();
        fresh.fs.file("/a.txt", b"original");
        let (tx, mut events) = mpsc::unbounded_channel();
        e.manager.rebind(fresh.clone(), Some(tx));
        assert_eq!(e.manager.retry_all().await, []);
        assert_eq!(fresh.fs.data("/a.txt").unwrap(), b"mine");
        assert!(!next_event(&mut events).await.is_error());
        std::fs::write(&path, "mine again").unwrap();
        assert!(!next_event(&mut events).await.is_error());
        assert_eq!(fresh.fs.data("/a.txt").unwrap(), b"mine again");
        assert_eq!(e.remote("/a.txt"), "original");
    }

    #[tokio::test]
    async fn discarded_file_is_forgotten() {
        let mut e = Editing::new();
        let path = e.open("/a.txt").await;
        e.control.refuses.store(true, Ordering::SeqCst);
        std::fs::write(&path, "mine").unwrap();
        assert!(e.event().await.is_error());
        assert_eq!(e.manager.discard(&path, false), DiscardResult::Discarded);
        assert_eq!(e.manager.discard(&path, false), DiscardResult::Unknown);
        assert!(!path.exists() && e.manager.files().is_empty());
        // The server has the current version now.
        let again = e.open("/a.txt").await;
        assert_eq!(std::fs::read(again).unwrap(), b"original");
        assert_eq!(e.manager.close(), []);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn upload_waits_until_the_editor_unlocks_the_file() {
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;
        let mut e = Editing::new();
        let path = e.open("/a.txt").await;
        let mut options = std::fs::OpenOptions::new();
        let mut locked = options.write(true).truncate(true).share_mode(0).open(&path).unwrap();
        locked.write_all(b"written slowly").unwrap();
        tokio::time::sleep(SETTLE_TIME * 4).await;
        assert!(e.events.try_recv().is_err());
        assert_eq!(e.state(&path), EditedFileState::Changed);
        drop(locked);
        assert!(!e.event().await.is_error());
        assert_eq!(e.remote("/a.txt"), "written slowly");
    }

    #[tokio::test]
    async fn changes_go_to_the_opened_file_whatever_the_options_are() {
        let mut e = Editing::new();
        e.server.fs.file("/A.TXT", b"original");
        let options = TransferOptions {
            overwrite: OverwritePolicy::Skip,
            filename_case: FilenameCaseMode::Lower,
            ..Default::default()
        };
        let fs = e.server.as_ref();
        let opened = e.manager.checkout_for_edit_with_options(fs, "/A.TXT", &options);
        let path = opened.await.unwrap().local_temp_path;
        std::fs::write(&path, "mine").unwrap();
        assert!(!e.event().await.is_error());
        assert_eq!(e.remote("/A.TXT"), "mine");
        assert!(!e.server.fs.exists("/a.txt"));
    }

    #[tokio::test]
    async fn saving_does_not_depend_on_the_filters_and_permissions_of_the_options() {
        let mut e = Editing::new();
        e.server.fs.file("/.env", b"original");
        e.server.fs.set_mode("/.env", 0o640);
        let options = TransferOptions {
            mask: crate::FileMask::parse("*.php"),
            exclude_hidden: true,
            preserve_permissions: true,
            upload_chmod: Some(0o600),
            ..Default::default()
        };
        let fs = e.server.as_ref();
        let opened = e.manager.checkout_for_edit_with_options(fs, "/.env", &options);
        let path = opened.await.unwrap().local_temp_path;
        std::fs::write(&path, "first").unwrap();
        assert!(matches!(e.event().await, EditorEvent::Uploaded { .. }));
        assert_eq!((e.remote("/.env").as_str(), e.server.fs.mode("/.env")), ("first", 0o640));

        e.control.refuses_chmod.store(true, Ordering::SeqCst);
        std::fs::write(&path, "second one").unwrap();
        assert!(matches!(e.event().await, EditorEvent::Uploaded { .. }));
        assert_eq!(e.remote("/.env"), "second one");
    }

    fn is_damaged(event: &EditorEvent) -> bool {
        match event {
            EditorEvent::UploadFailed {
                server_copy_damaged,
                ..
            } => *server_copy_damaged,
            event => panic!("{event}"),
        }
    }

    #[tokio::test]
    async fn every_upload_leaves_the_old_version_in_the_recycle_bin() {
        let mut e = Editing::new();
        let path = e.open("/a.txt").await;
        e.manager.set_recycle_overwritten(RecycleBin::new("/trash"));
        for text in ["first", "second"] {
            std::fs::write(&path, text).unwrap();
            let event = e.event().await;
            assert!(!event.is_error(), "{event}");
            assert_eq!(e.remote("/a.txt"), text);
        }
        let trash = e.server.fs.list_dir("/trash").await.unwrap();
        let mut old: Vec<_> = trash.iter().map(|entry| e.remote(&entry.full_path)).collect();
        old.sort();
        assert_eq!(old, ["first", "original"]);

        // It cannot be kept, so nothing is written.
        e.manager.set_recycle_overwritten(RecycleBin::new("/a.txt/trash"));
        std::fs::write(&path, "third").unwrap();
        assert!(e.event().await.is_error());
        assert_eq!(e.remote("/a.txt"), "second");
    }

    #[tokio::test]
    async fn failed_upload_of_a_small_file_leaves_the_one_on_the_server() {
        let mut e = Editing::new();
        let path = e.open("/a.txt").await;
        e.server.fs.lose_connection_after(Some(2), None);
        std::fs::write(&path, "mine").unwrap();
        assert!(!is_damaged(&e.event().await));
        assert_eq!(e.remote("/a.txt"), "original");
        assert!(!e.manager.files()[0].server_copy_damaged);
        e.server.fs.lose_connection_after(None, None);
        e.manager.retry(&path).await.unwrap();
        assert_eq!(e.remote("/a.txt"), "mine");
        assert!(!e.server.fs.exists("/a.txt.filepart"));

        // It can be written even where nothing can be created.
        assert!(!e.event().await.is_error());
        e.control.refuses_parts.store(true, Ordering::SeqCst);
        std::fs::write(&path, "mine again").unwrap();
        let event = e.event().await;
        assert!(!event.is_error(), "{event}");
        assert_eq!(e.remote("/a.txt"), "mine again");
    }

    #[tokio::test]
    async fn damaged_file_on_the_server_is_reported_and_not_forgotten() {
        let mut e = Editing::over(crate::model::Protocol::Ftp);
        let path = e.open("/a.txt").await;
        // Nothing was written yet.
        e.control.refuses.store(true, Ordering::SeqCst);
        std::fs::write(&path, "mine").unwrap();
        assert!(!is_damaged(&e.event().await));
        e.control.refuses.store(false, Ordering::SeqCst);

        e.server.fs.lose_connection_after(Some(2), None);
        assert!(e.manager.retry(&path).await.is_err());
        let event = e.event().await;
        assert!(is_damaged(&event) && event.to_string().contains("incomplete"), "{event}");
        assert_eq!(e.remote("/a.txt"), "mi");
        assert!(e.manager.pending_files()[0].server_copy_damaged);
        // It is damaged still when the next attempt fails earlier.
        e.control.refuses.store(true, Ordering::SeqCst);
        assert!(e.manager.retry(&path).await.is_err());
        assert!(is_damaged(&e.event().await));
        assert_eq!(e.manager.discard(&path, false), DiscardResult::Refused);
        assert_eq!(std::fs::read(&path).unwrap(), b"mine");

        e.control.refuses.store(false, Ordering::SeqCst);
        e.server.fs.lose_connection_after(None, None);
        assert_eq!(e.manager.retry_all().await, []);
        assert_eq!(e.remote("/a.txt"), "mine");
        assert!(!e.manager.files()[0].server_copy_damaged);

        e.server.fs.lose_connection_after(Some(2), None);
        std::fs::write(&path, "mine again").unwrap();
        assert!(!e.event().await.is_error());
        assert!(is_damaged(&e.event().await));
        assert_eq!(e.manager.discard(&path, true), DiscardResult::Discarded);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn waiting_for_the_connection_is_told_once() {
        let (server, control) = server();
        let mut server = Arc::into_inner(server).unwrap();
        server.fs.file("/a.txt", b"original");
        server.fs.repeat_policy = RepeatPolicy::Within(Duration::from_secs(3600));
        let mut e = Editing::with_server((Arc::new(server), control));
        let (tx, mut told) = mpsc::unbounded_channel();
        let notice: WaitingNoticeFn = Arc::new(move |text| tx.send(text).unwrap());
        e.manager.set_waiting_notice(Some(notice));
        let is_about = |text: &str| text.contains("/a.txt") && text.contains("simulated drop");

        // The connection comes back only after the user was told.
        e.control.is_away.store(true, Ordering::SeqCst);
        let (path, ()) = tokio::join!(e.open("/a.txt"), async {
            let text = next_event(&mut told).await;
            assert!(is_about(&text) && text.contains("opened"), "{text}");
            tokio::time::sleep(Duration::from_secs(1)).await;
            e.control.is_away.store(false, Ordering::SeqCst);
        });
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        assert!(told.try_recv().is_err());

        e.control.is_away.store(true, Ordering::SeqCst);
        std::fs::write(&path, "mine").unwrap();
        let waiting = e.event().await;
        assert!(matches!(waiting, EditorEvent::UploadWaiting { .. }), "{waiting}");
        assert!(is_about(&waiting.to_string()) && !waiting.is_error(), "{waiting}");
        assert_eq!(e.state(&path), EditedFileState::Uploading);
        e.control.is_away.store(false, Ordering::SeqCst);
        let uploaded = e.event().await;
        assert!(matches!(uploaded, EditorEvent::Uploaded { .. }), "{uploaded}");
        assert_eq!(e.remote("/a.txt"), "mine");

        // Nothing is told without a reason.
        std::fs::write(&path, "mine again").unwrap();
        let uploaded = e.event().await;
        assert!(matches!(uploaded, EditorEvent::Uploaded { .. }), "{uploaded}");
        assert!(told.try_recv().is_err());
    }

    #[tokio::test]
    async fn running_uploads_can_be_waited_for() {
        let mut e = Editing::new();
        let path = e.open("/a.txt").await;
        assert!(e.manager.wait_for_uploads(Duration::ZERO).await);
        e.control.holds.store(true, Ordering::SeqCst);
        std::fs::write(&path, "mine").unwrap();
        until(|| e.control.held.load(Ordering::SeqCst) == 1).await;
        // The running upload goes on, but no other one starts.
        e.manager.unbind();
        assert!(!e.manager.wait_for_uploads(Duration::from_millis(50)).await);
        assert_eq!(e.manager.discard(&path, false), DiscardResult::Refused);
        let control = Arc::clone(&e.control);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            control.holds.store(false, Ordering::SeqCst);
        });
        assert!(e.manager.wait_for_uploads(Duration::from_secs(20)).await);
        assert!(!e.event().await.is_error());
        assert_eq!(e.state(&path), EditedFileState::Saved);
    }
}
