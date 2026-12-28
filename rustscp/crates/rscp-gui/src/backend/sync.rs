//! Comparisons and synchronizations of the dialog. Each has an id, by which it can be stopped, and
//! by which the window is told how far it is and, always, that it has ended.

use super::*;
use crate::messages::{SyncEnd, SyncFailure, SyncProgress, SyncRun, SyncScope};
use rscp_core::sync::{ScannedDir, SyncItemStart, SyncOutcome};
use rscp_core::{
    FileErrorPolicy, IncompleteSide, SyncChecklistItem, SyncEngine, TransferRest,
};
use std::sync::{MutexGuard, PoisonError};

/// Tokens of those that are running. They are children of the tokens of the sessions.
#[derive(Clone, Default)]
pub(super) struct SyncRuns(Arc<StdMutex<HashMap<Uuid, CancellationToken>>>);

impl SyncRuns {
    fn tokens(&self) -> MutexGuard<'_, HashMap<Uuid, CancellationToken>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn stop(&self, id: Uuid) {
        // Commands are carried out at once, so this one may come before the run has begun. Then it
        // finds this token.
        let token = self.tokens().entry(id).or_default().clone();
        token.cancel();
    }
}

/// One of them. However it ends, also by a panic, the window gets to know it.
struct Running<'a> {
    id: Uuid,
    runs: SyncRuns,
    ev_tx: &'a mpsc::UnboundedSender<AppEvent>,
    ctx: &'a egui::Context,
    is_told: bool,
}

impl<'a> Running<'a> {
    async fn new(
        sessions: &SessionMap,
        id: Uuid,
        ev_tx: &'a mpsc::UnboundedSender<AppEvent>,
        ctx: &'a egui::Context,
    ) -> Self {
        let runs = sessions.lock().await.sync_runs.clone();
        Self {
            id,
            runs,
            ev_tx,
            ctx,
            is_told: false,
        }
    }

    /// From now on the work can be stopped.
    fn begin(&self, job: &SessionJob) {
        let stopped = self.runs.tokens().insert(self.id, job.cancel.clone());
        if stopped.is_some() {
            job.cancel.cancel();
        }
    }

    fn end(mut self, event: AppEvent) {
        self.is_told = true;
        let _ = self.ev_tx.send(event);
    }

    fn fail(self, what: &str, failure: SyncFailure) {
        let (level, line) = if failure == SyncFailure::Stopped {
            (LogLevel::Info, format!("{what} stopped."))
        } else {
            (LogLevel::Error, format!("{what} failed: {failure}"))
        };
        write_file_log_line(level, &line);
        let id = self.id;
        self.end(AppEvent::SyncFailed { id, failure });
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.runs.tokens().remove(&self.id);
        if !self.is_told {
            let _ = self.ev_tx.send(AppEvent::SyncFailed {
                id: self.id,
                failure: SyncFailure::Aborted,
            });
        }
        self.ctx.request_repaint();
    }
}

/// What the core tells while it works.
struct News {
    dirs: mpsc::UnboundedReceiver<ScannedDir>,
    items: mpsc::UnboundedReceiver<SyncItemStart>,
    files: mpsc::UnboundedReceiver<TransferProgress>,
}

struct NewsSenders {
    dirs: mpsc::UnboundedSender<ScannedDir>,
    items: mpsc::UnboundedSender<SyncItemStart>,
    files: mpsc::UnboundedSender<TransferProgress>,
}

/// The last of what has come through a channel.
fn latest<T>(received: &mut mpsc::UnboundedReceiver<T>, into: &mut Option<T>) {
    while let Ok(next) = received.try_recv() {
        *into = Some(next);
    }
}

impl News {
    fn channels() -> (NewsSenders, Self) {
        let (dirs_tx, dirs) = mpsc::unbounded_channel();
        let (items_tx, items) = mpsc::unbounded_channel();
        let (files_tx, files) = mpsc::unbounded_channel();
        let senders = NewsSenders {
            dirs: dirs_tx,
            items: items_tx,
            files: files_tx,
        };
        (senders, Self { dirs, items, files })
    }

    /// Passes them to the window, but not more often than somebody can read them.
    async fn forward(
        mut self,
        id: Uuid,
        ev_tx: mpsc::UnboundedSender<AppEvent>,
        ctx: egui::Context,
    ) {
        const PAUSE: Duration = Duration::from_millis(100);
        let (mut dir, mut item, mut file) = (None, None, None);
        let mut shown = SyncProgress::default();
        let keep = |last: Option<&TransferProgress>, next: TransferProgress| {
            tell_what_was_left(&next, &ev_tx, &ctx);
            keep_file(last, next)
        };
        loop {
            tokio::select! {
                Some(next) = self.dirs.recv() => dir = Some(next),
                Some(next) = self.items.recv() => item = Some(next),
                Some(next) = self.files.recv() => file = Some(keep(file.as_ref(), next)),
                else => break,
            }
            latest(&mut self.dirs, &mut dir);
            latest(&mut self.items, &mut item);
            while let Ok(next) = self.files.try_recv() {
                file = Some(keep(file.as_ref(), next));
            }
            let progress = SyncProgress {
                dir: dir.clone(),
                bytes: transferred(item.as_ref(), file.as_ref()),
                reconnecting: file.as_ref().and_then(|f| f.reconnecting.clone()),
                item: item.clone(),
            };
            if progress != shown {
                shown.clone_from(&progress);
                let _ = ev_tx.send(AppEvent::SyncProgress { id, progress });
                ctx.request_repaint();
            }
            tokio::time::sleep(PAUSE).await;
        }
    }
}

/// How far the file of the item is. The last news about files may still be about the one before.
fn transferred(
    item: Option<&SyncItemStart>,
    file: Option<&TransferProgress>,
) -> Option<(u64, u64)> {
    let (item, file) = (item?, file.filter(|file| !file.item_id.is_nil())?);
    // The case of a local name may be spelled as on the disk.
    let is_same = file.source.to_lowercase() == item.path.to_lowercase();
    is_same.then_some((file.bytes_transferred, file.total_bytes))
}

pub(super) async fn compare(
    sessions: &SessionMap,
    id: Uuid,
    scope: SyncScope,
    server: Option<ServerIdentity>,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    const WHAT: &str = "Sync preview";
    let running = Running::new(sessions, id, ev_tx, ctx).await;
    let job = match session_job(sessions, scope.tab_id, server.as_ref()).await {
        Ok(job) => job,
        Err(e) => return running.fail(WHAT, e.into()),
    };
    running.begin(&job);
    // An empty side would mean that everything on the other one is deleted.
    let local_dir = job.run(async { Ok(tokio::fs::metadata(&scope.local_root).await) }).await;
    if matches!(local_dir, Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound) {
        return running.fail(WHAT, SyncFailure::NoLocalDir(scope.local_root));
    }
    let (senders, news) = News::channels();
    tokio::spawn(news.forward(id, ev_tx.clone(), ctx.clone()));
    let options = options_for(&job, &scope);
    let result = SyncEngine::compare_directories(
        job.fs.as_ref(),
        &scope.local_root,
        &scope.remote_root,
        &options,
        &job.cancel,
        Some(&senders.dirs),
    );
    match Box::pin(result).await {
        Ok(found) => {
            for file in &found.incomplete {
                let side = match file.side {
                    IncompleteSide::Local => "this computer",
                    IncompleteSide::Remote => "the server",
                };
                let path = &file.relative_path;
                let line = format!("Not in the checklist, as it is incomplete on {side}: {path}");
                write_file_log_line(LogLevel::Warn, &line);
            }
            running.end(AppEvent::SyncChecklistReady {
                id,
                server: job.server.clone(),
                found,
            });
        }
        Err(CoreError::Cancelled) => running.fail(WHAT, SyncFailure::Stopped),
        Err(e) => running.fail(WHAT, SyncFailure::Other(e.to_string())),
    }
}

/// Local files are deleted as the user has chosen. One that cannot be moved to the Recycle Bin
/// stays. An item that fails does not stop the others.
pub(super) fn hooks(use_trash: bool) -> SyncHooks {
    SyncHooks {
        delete_local: use_trash.then(|| -> rscp_core::DeleteLocalFn {
            Arc::new(|path: &Path| {
                rscp_win_shell::move_to_trash(path)
                    .map_err(|e| std::io::Error::other(e.to_string()))
            })
        }),
        on_file_error: FileErrorPolicy::GoOn,
        ..Default::default()
    }
}

/// The window does not know the recycle bin of the session for sure, so it is not asked.
fn options_for(job: &SessionJob, scope: &SyncScope) -> SyncOptions {
    SyncOptions {
        remote_bin: job.bins.any(),
        ..scope.options.clone()
    }
}

/// Runs a checklist in the directories it was made for. `job` has to be of its server.
pub(super) async fn execute(
    job: &SessionJob,
    run: &SyncRun,
    items: &[SyncChecklistItem],
    hooks: SyncHooks,
    progress_tx: &mpsc::UnboundedSender<TransferProgress>,
) -> SyncOutcome {
    let options = options_for(job, &run.scope);
    let hooks = SyncHooks {
        recycle_deleted: job.bins.deleted.clone(),
        recycle_overwritten: job.bins.overwritten.clone(),
        ..hooks
    };
    let outcome = SyncEngine::run_checklist(
        job.fs.as_ref(),
        &run.scope.local_root,
        &run.scope.remote_root,
        items,
        &options,
        Some(progress_tx),
        job.cancel.clone(),
        hooks,
    );
    Box::pin(outcome).await
}

/// Runs a checklist, but only on the server it was made for. The window refreshes the panels when it
/// gets to know the end.
pub(super) async fn synchronize(
    sessions: &SessionMap,
    id: Uuid,
    run: SyncRun,
    items: Vec<SyncChecklistItem>,
    rest: TransferRest,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let running = Running::new(sessions, id, ev_tx, ctx).await;
    let job = match session_job(sessions, run.scope.tab_id, Some(&run.server)).await {
        Ok(job) => job,
        Err(e) => return running.fail("Sync", e.into()),
    };
    running.begin(&job);
    let (senders, news) = News::channels();
    tokio::spawn(news.forward(id, ev_tx.clone(), ctx.clone()));
    let hooks = SyncHooks {
        rest: Some(rest),
        on_item: Some(senders.items.clone()),
        ..hooks(run.use_trash)
    };
    let SyncOutcome {
        summary,
        undone,
        error,
        rest,
    } = execute(&job, &run, &items, hooks, &senders.files).await;
    // Closing the session does not have to wait for the log.
    drop(job);
    let (what, end) = match error {
        None | Some(CoreError::SomeFilesFailed { .. }) => ("Sync", SyncEnd::Finished),
        Some(CoreError::Cancelled) => ("Sync stopped", SyncEnd::Cancelled),
        Some(e) => ("Sync ended early", SyncEnd::Stopped(e.to_string())),
    };
    let level = if undone.is_empty() {
        LogLevel::Success
    } else {
        LogLevel::Warn
    };
    let done = format!(
        "{what}: {} uploaded, {} downloaded, {} deleted remote, {} deleted local, {} not done",
        summary.uploaded,
        summary.downloaded,
        summary.deleted_remote,
        summary.deleted_local,
        undone.len()
    );
    send_log(ev_tx, ctx, level, done);
    for item in &undone {
        let mark = if item.half_written { " (the copy of it may be incomplete)" } else { "" };
        let line = format!("Not synchronized: {}: {}{mark}", item.path, item.reason);
        write_file_log_line(LogLevel::Error, &line);
    }
    running.end(AppEvent::SyncFinished {
        id,
        run: Box::new(run),
        summary,
        undone,
        end,
        rest,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscp_core::SyncActionKind;

    #[test]
    fn bytes_are_shown_only_with_the_item_they_belong_to() {
        let item = SyncItemStart {
            number: 2,
            total: 3,
            kind: SyncActionKind::UploadNew,
            is_dir: false,
            path: r"C:\Data\b.txt".into(),
        };
        let file = |source: &str| TransferProgress {
            item_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source: source.into(),
            destination: "/b.txt".into(),
            bytes_transferred: 1,
            total_bytes: 4,
            speed_bps: 0,
            eta_secs: None,
            status: TransferStatus::Running,
            error: None,
            reconnecting: None,
        };
        // Spelled as on the disk.
        let same = file(r"C:\Data\B.txt");
        assert_eq!(transferred(Some(&item), Some(&same)), Some((1, 4)));
        let before = file(r"C:\Data\a.txt");
        assert_eq!(transferred(Some(&item), Some(&before)), None);
        assert_eq!(transferred(None, Some(&same)), None);

        // Waiting for the connection does not start the file again.
        let waiting = |reason: Option<&str>| TransferProgress {
            item_id: Uuid::nil(),
            bytes_transferred: 0,
            total_bytes: 0,
            reconnecting: reason.map(str::to_string),
            ..same.clone()
        };
        let kept = keep_file(Some(&same), waiting(Some("lost")));
        assert_eq!(transferred(Some(&item), Some(&kept)), Some((1, 4)));
        assert_eq!(kept.reconnecting.as_deref(), Some("lost"));
        assert_eq!(keep_file(Some(&kept), waiting(None)).reconnecting, None);
        // An item without a file, as when a directory is created.
        let no_file = keep_file(None, waiting(Some("lost")));
        assert_eq!(transferred(Some(&item), Some(&no_file)), None);
    }
}
