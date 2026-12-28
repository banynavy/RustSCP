//! Work on files of the server that can take long: deleting, moving, duplicating and changing them.
//! Each has an id, by which it can be stopped, and by which the window is always told that it has
//! ended, and what may be done only in part.

use super::*;
use crate::messages::{RemoteDeletion, RemoteWorkEnd};
use crate::relocate::StoppedAt;
use rscp_core::ModeChange;
use std::sync::{MutexGuard, PoisonError};
use tokio::task::JoinSet;

/// How many items are deleted at once. The others are not begun when it is stopped.
const AT_ONCE: usize = 16;

#[derive(Clone, Default)]
struct Control {
    /// A child of the token of the session.
    cancel: CancellationToken,
    is_stopped_by_user: bool,
}

/// Those that are running.
#[derive(Clone, Default)]
pub(super) struct RemoteWorks(Arc<StdMutex<HashMap<Uuid, Control>>>);

impl RemoteWorks {
    fn controls(&self) -> MutexGuard<'_, HashMap<Uuid, Control>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn stop(&self, id: Uuid) {
        // Requests are carried out at once, so this one may come before the work has begun. Then
        // the work finds this.
        let cancel = {
            let mut controls = self.controls();
            let control = controls.entry(id).or_default();
            control.is_stopped_by_user = true;
            control.cancel.clone()
        };
        cancel.cancel();
    }

    /// From now on it can be stopped, by this token.
    fn begin(&self, id: Uuid, cancel: &CancellationToken) {
        let mut controls = self.controls();
        let control = controls.entry(id).or_default();
        control.cancel = cancel.clone();
        if control.is_stopped_by_user {
            cancel.cancel();
        }
    }
}

/// Where it is done, and the id of it.
pub(super) struct Target {
    pub id: Uuid,
    pub tab_id: Uuid,
    pub server: Option<ServerIdentity>,
}

/// One of them. However it ends, also by a panic, the window gets to know it.
struct Running<'a> {
    id: Uuid,
    works: RemoteWorks,
    /// As in the XML log.
    action: &'static str,
    paths: Vec<String>,
    ev_tx: &'a mpsc::UnboundedSender<AppEvent>,
    ctx: &'a egui::Context,
    is_told: bool,
}

impl<'a> Running<'a> {
    async fn new(
        sessions: &SessionMap,
        id: Uuid,
        action: &'static str,
        paths: Vec<String>,
        ev_tx: &'a mpsc::UnboundedSender<AppEvent>,
        ctx: &'a egui::Context,
    ) -> Self {
        let works = sessions.lock().await.remote_works.clone();
        Self {
            id,
            works,
            action,
            paths,
            ev_tx,
            ctx,
            is_told: false,
        }
    }

    fn begin(&self, job: &SessionJob) {
        self.works.begin(self.id, &job.cancel);
    }

    fn tell_progress(&self, done: usize) {
        let _ = self.ev_tx.send(AppEvent::RemoteWorkProgress { id: self.id, done });
        self.ctx.request_repaint();
    }

    fn end(mut self, end: RemoteWorkEnd) {
        self.is_told = true;
        let _ = self.ev_tx.send(AppEvent::RemoteWorkEnded { id: self.id, end });
    }

    /// These items were not done, or maybe not completely. Without a `reason` it is because the
    /// user has stopped it, or because the session was closed.
    fn stop(self, partly: Vec<String>, not_begun: Vec<String>, reason: Option<String>) {
        let action = self.action;
        let by_user =
            self.works.controls().get(&self.id).is_some_and(|control| control.is_stopped_by_user);
        let (level, why) = match &reason {
            Some(reason) => (LogLevel::Error, reason.as_str()),
            None if by_user => (LogLevel::Warn, "the user did not want it any more"),
            None => (LogLevel::Error, "the session was closed"),
        };
        let line = format!(
            "{action} stopped: {why}. May be done only in part: [{}]. Not begun: [{}]",
            partly.join(", "),
            not_begun.join(", ")
        );
        write_file_log_line(level, &line);
        xml_log_all(action, &partly, Some(&format!("Stopped, may be done only in part: {why}")));
        xml_log_all(action, &not_begun, Some(&format!("Not begun: {why}")));
        self.end(RemoteWorkEnd::Stopped {
            partly,
            not_begun: not_begun.len(),
            reason,
        });
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.works.controls().remove(&self.id);
        if !self.is_told {
            let why = "Ended by an error of the program, may be done only in part";
            let line = format!("{}: {why}: [{}]", self.action, self.paths.join(", "));
            write_file_log_line(LogLevel::Error, &line);
            xml_log_all(self.action, &self.paths, Some(why));
            let _ = self.ev_tx.send(AppEvent::RemoteWorkEnded {
                id: self.id,
                end: RemoteWorkEnd::Aborted,
            });
        }
        self.ctx.request_repaint();
    }
}

/// Deletes the item for good, or moves it to the `bin`. Returns where it is then.
async fn remove(
    job: &SessionJob,
    path: &str,
    is_dir: bool,
    bin: Option<&RecycleBin>,
) -> CoreResult<Option<String>> {
    if let Some(bin) = bin {
        // When that fails, the item stays: the user was told that it is kept.
        return job.finish(bin.take(job.fs.as_ref(), path)).await.map(Some);
    }
    if is_dir {
        job.run(job.fs.remove_dir(path, true)).await?;
    } else {
        job.finish(job.fs.remove_file(path)).await?;
    }
    Ok(None)
}

/// An item that is to be deleted.
struct Doomed {
    path: String,
    is_dir: bool,
    is_recycled: bool,
}

/// The items in the order in which they have to be deleted.
#[derive(Default)]
struct Order {
    items: Vec<Doomed>,
    /// Those that stay, as it is not known whether they are in the bin.
    unknown: Vec<(String, CoreError)>,
    /// Then nothing may be done, and all items are in `items`.
    lost: Option<String>,
}

/// Asks which items are in the bin already, and so are deleted for good. They come first, so that
/// nothing that has just been moved there can be deleted with them.
async fn put_in_order(job: &SessionJob, items: Vec<(String, bool)>, bin: &RecycleBin) -> Order {
    let mut order = Order::default();
    let mut items = items.into_iter();
    while let Some((path, is_dir)) = items.next() {
        let exempt = job.run(bin.is_exempt(job.fs.as_ref(), &path)).await;
        let stops = match &exempt {
            Ok(_) => false,
            Err(CoreError::Cancelled) => true,
            Err(e @ CoreError::ConnectionLost(_)) => {
                order.lost = Some(e.to_string());
                true
            }
            Err(_) => false,
        };
        match exempt {
            Err(e) if !stops => order.unknown.push((path, e)),
            exempt => order.items.push(Doomed {
                path,
                is_dir,
                is_recycled: !matches!(exempt, Ok(true)),
            }),
        }
        if stops {
            order.items.extend(items.by_ref().map(|(path, is_dir)| Doomed {
                path,
                is_dir,
                is_recycled: true,
            }));
        }
    }
    order.items.sort_by_key(|item| item.is_recycled);
    order
}

/// Deletes files, and directories with all that is in them, as the user was told. An item that fails
/// does not stop the others, unless the connection is lost.
pub(super) async fn delete(
    sessions: &SessionMap,
    target: Target,
    items: Vec<(String, bool)>,
    deletion: RemoteDeletion,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    const ACTION: &str = "rm";
    const MOVE: &str = "mv";
    let Target { id, tab_id, server } = target;
    let paths = items.iter().map(|(path, _)| path.clone()).collect();
    let running = Running::new(sessions, id, ACTION, paths, ev_tx, ctx).await;
    let job = job_or_refuse(sessions, tab_id, server.as_ref(), ev_tx, ctx).await;
    let Some(job) = job.map(Arc::new) else {
        return running.end(RemoteWorkEnd::Finished);
    };
    running.begin(&job);
    let bin = match (deletion, &job.bins.deleted) {
        (RemoteDeletion::ForGood, _) => None,
        (RemoteDeletion::ToBin(dir), Some(bin)) if bin.dir() == dir.trim() => Some(bin.clone()),
        (RemoteDeletion::ToBin(dir), _) => {
            let message = format!(
                "Nothing was deleted, because the session does not have the recycle bin '{dir}' \
                 any more."
            );
            xml_log_all(ACTION, &running.paths, Some(&message));
            send_log(ev_tx, ctx, LogLevel::Error, message);
            return running.end(RemoteWorkEnd::Finished);
        }
    };
    let failed = |action: &str, path: &str, target: Option<&str>, e: &CoreError| {
        let msg = e.to_string();
        xml_log_action(action, path, target, false, Some(&msg));
        // The core does not name the file in every case.
        let of = if msg.contains(path) { String::new() } else { format!("{path}: ") };
        send_log(ev_tx, ctx, LogLevel::Error, format!("Delete remote failed: {of}{msg}"));
    };
    let at_once = match job.fs.protocol() {
        // There is only one connection, and more directories would be left half deleted.
        Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit => 1,
        _ => AT_ONCE,
    };
    let order = match &bin {
        Some(bin) => put_in_order(&job, items, bin).await,
        None => Order {
            items: items
                .into_iter()
                .map(|(path, is_dir)| Doomed {
                    path,
                    is_dir,
                    is_recycled: false,
                })
                .collect(),
            ..Default::default()
        },
    };
    let mut done = 0;
    for (path, e) in &order.unknown {
        done += 1;
        running.tell_progress(done);
        failed(ACTION, path, None, e);
    }
    let mut waiting = order.items.into_iter().peekable();
    let mut begun = JoinSet::new();
    // How many of those that were begun are deleted for good.
    let mut deleting = 0;
    let (mut partly, mut lost, mut is_changed) = (Vec::new(), order.lost, false);
    loop {
        while begun.len() < at_once && lost.is_none() && !job.cancel.is_cancelled() {
            // Nothing gets to the bin before what is deleted there is gone.
            let Some(item) = waiting.next_if(|item| !item.is_recycled || deleting == 0) else {
                break;
            };
            deleting += usize::from(!item.is_recycled);
            let (job, bin) = (Arc::clone(&job), bin.clone().filter(|_| item.is_recycled));
            begun.spawn(async move {
                let result = remove(&job, &item.path, item.is_dir, bin.as_ref()).await;
                (item, result)
            });
        }
        let Some(ended) = begun.join_next().await else {
            break;
        };
        let (Doomed { path, is_recycled, .. }, result) = match ended.map_err(|e| e.try_into_panic()) {
            Ok(ended) => ended,
            Err(Ok(panic)) => std::panic::resume_unwind(panic),
            // The program ends.
            Err(Err(_)) => return,
        };
        done += 1;
        running.tell_progress(done);
        deleting -= usize::from(!is_recycled);
        match result {
            Ok(None) => {
                is_changed = true;
                xml_log_action(ACTION, &path, None, true, None);
            }
            Ok(Some(new_path)) => {
                is_changed = true;
                xml_log_action(MOVE, &path, Some(&new_path), true, None);
                send_log(ev_tx, ctx, LogLevel::Info, format!("Moved {path} to {new_path}"));
            }
            Err(CoreError::Cancelled) => partly.push(path),
            Err(e @ CoreError::ConnectionLost(_)) => {
                lost.get_or_insert_with(|| e.to_string());
                partly.push(path);
            }
            Err(e) if is_recycled => failed(MOVE, &path, bin.as_ref().map(RecycleBin::dir), &e),
            Err(e) => failed(ACTION, &path, None, &e),
        }
    }
    let not_begun: Vec<String> = waiting.map(|item| item.path).collect();
    // Only a part of a directory may be gone.
    is_changed |= !partly.is_empty() && lost.is_none();
    if partly.is_empty() && not_begun.is_empty() {
        running.end(RemoteWorkEnd::Finished);
    } else {
        // Closing the session can look like a lost connection.
        let reason = lost.filter(|_| !job.cancel.is_cancelled());
        running.stop(partly, not_begun, reason);
    }
    // Closing the session does not have to wait for the listing.
    let fs = Arc::clone(&job.fs);
    drop(job);
    if is_changed {
        refresh_if_still_open(sessions, &fs, tab_id, ev_tx).await;
    }
}

/// Renames, moves or duplicates `items`: old and new full path of each.
pub(super) async fn relocate(
    sessions: &SessionMap,
    target: Target,
    op: RelocateOp,
    items: Vec<(String, String)>,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let Target { id, tab_id, server } = target;
    let paths = items.iter().map(|(from, _)| from.clone()).collect();
    let running = Running::new(sessions, id, relocate_action(op), paths, ev_tx, ctx).await;
    let job = match session_job(sessions, tab_id, server.as_ref()).await {
        Ok(job) => job,
        Err(e @ NoSession::OtherServer { .. }) => {
            refuse(ev_tx, ctx, e);
            return running.end(RemoteWorkEnd::Finished);
        }
        Err(NoSession::NotConnected) => {
            if let Some((from, to)) = items.first() {
                let _ = ev_tx.send(AppEvent::RelocateFailed {
                    op,
                    from: from.clone(),
                    to: to.clone(),
                    failure: RelocateFailure::NotConnected,
                    not_processed: items.len() - 1,
                });
            }
            return running.end(RemoteWorkEnd::Finished);
        }
    };
    running.begin(&job);
    let fs = job.fs.as_ref();
    let bin = job.bins.overwritten.as_ref();
    let work = relocate_and_report(fs, &job.cancel, op, tab_id, &items, true, bin, ev_tx, ctx);
    let relocated = Box::pin(work).await;
    match relocated.stopped {
        None => running.end(RemoteWorkEnd::Finished),
        Some(StoppedAt { index, is_begun }) => {
            let mut left = items.iter().skip(index).map(|(from, _)| from.clone());
            let partly = left.by_ref().take(usize::from(is_begun)).collect();
            running.stop(partly, left.collect(), None);
        }
    }
    let fs = Arc::clone(&job.fs);
    drop(job);
    if relocated.changed {
        refresh_if_still_open(sessions, &fs, tab_id, ev_tx).await;
    }
}

/// What is changed about which files.
pub(super) enum Change {
    Mode {
        /// With the permissions as far as they are known.
        items: Vec<(String, Option<u32>)>,
        change: ModeChange,
        add_x_to_dirs: bool,
    },
    Owner {
        paths: Vec<String>,
        owner: Option<String>,
        group: Option<String>,
    },
}

impl Change {
    fn paths(&self) -> Vec<String> {
        match self {
            Self::Mode { items, .. } => items.iter().map(|(path, _)| path.clone()).collect(),
            Self::Owner { paths, .. } => paths.clone(),
        }
    }
}

/// In octal digits, as far as the change decides about the permissions.
fn mode_text(change: ModeChange) -> String {
    let ModeChange { set, clear } = change;
    if change.is_exact() {
        return format!("{set:04o}");
    }
    let parts = [(set, "set"), (clear, "removed")].into_iter().filter(|(bits, _)| *bits != 0);
    parts.map(|(bits, what)| format!("{bits:04o} {what}")).collect::<Vec<_>>().join(", ")
}

/// Changes files, and with `recursive` all that is in directories. The first error ends it.
pub(super) async fn change(
    sessions: &SessionMap,
    target: Target,
    recursive: bool,
    change: Change,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let Target { id, tab_id, server } = target;
    let (action, name) = match &change {
        Change::Mode { .. } => ("chmod", "Chmod"),
        Change::Owner { .. } => ("chown", "Chown"),
    };
    let paths = change.paths();
    let running = Running::new(sessions, id, action, paths.clone(), ev_tx, ctx).await;
    let job = job_or_refuse(sessions, tab_id, server.as_ref(), ev_tx, ctx).await;
    let Some(job) = job else {
        return running.end(RemoteWorkEnd::Finished);
    };
    running.begin(&job);
    let cancel = job.cancel.clone();
    if cancel.is_cancelled() {
        return running.stop(Vec::new(), paths, None);
    }
    let fs = Arc::clone(&job.fs);
    let result = match &change {
        Change::Mode {
            items,
            change,
            add_x_to_dirs,
        } => {
            let (fs, add_x) = (fs.as_ref(), *add_x_to_dirs);
            let work = rscp_core::chmod_recursive(fs, items, *change, recursive, add_x, cancel);
            job.finish(Box::pin(work)).await
        }
        Change::Owner { owner, group, .. } => {
            let (fs, owner, group) = (fs.as_ref(), owner.as_deref(), group.as_deref());
            let work = rscp_core::chown_recursive(fs, &paths, owner, group, recursive, cancel);
            job.finish(Box::pin(work)).await
        }
    };
    let is_lost = matches!(result, Err(CoreError::ConnectionLost(_)));
    match result {
        Ok(n) => {
            xml_log_all(action, &paths, None);
            let done = match change {
                Change::Mode { change, .. } => {
                    format!("Updated permissions on {n} item(s) -> {}", mode_text(change))
                }
                Change::Owner { .. } => format!("Updated ownership on {n} item(s)."),
            };
            send_log(ev_tx, ctx, LogLevel::Success, done);
            running.end(RemoteWorkEnd::Finished);
        }
        Err(e @ (CoreError::Cancelled | CoreError::ConnectionLost(_))) => {
            let reason = (!job.cancel.is_cancelled()).then(|| e.to_string());
            running.stop(paths, Vec::new(), reason);
        }
        Err(e) => {
            let msg = e.to_string();
            xml_log_all(action, &paths, Some(&msg));
            send_log(ev_tx, ctx, LogLevel::Error, format!("{name} failed: {msg}"));
            running.end(RemoteWorkEnd::Finished);
        }
    }
    drop(job);
    // Some may be changed even if the others are not.
    if !is_lost {
        refresh_if_still_open(sessions, &fs, tab_id, ev_tx).await;
    }
}
