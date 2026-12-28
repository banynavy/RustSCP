//! Transfers that a queue has not completed are kept on the disk, so that they can go on in a later
//! session, also when the program did not get to an orderly end.

use super::*;
use rscp_storage::{list_saved_queues, ClaimedQueue, QueueFile, SavedQueue};
use tokio::sync::{watch, Notify};
use tokio_util::sync::DropGuard;

/// What changes within this time is written at once.
const GATHER_TIME: Duration = Duration::from_millis(700);
/// Writing a long queue again and again must not keep the computer busy: the next time comes after
/// this many times as long as the last one took.
const REST_AFTER_WRITING: u32 = 20;
/// How many transfers of one queue can run at once, as the core limits it.
const MAX_AT_ONCE: usize = 16;

/// Where queues are kept, and whether the user wants that. Shared by the window and the backend.
#[derive(Clone, Default)]
pub struct SavedQueues(Arc<Shared>);

#[derive(Default)]
struct Shared {
    /// `None` keeps nothing, e.g. for the visual audit.
    dir: Option<PathBuf>,
    is_wanted: watch::Sender<bool>,
    /// Tabs whose queues could not be written.
    failing: StdMutex<HashSet<Uuid>>,
    /// Files are locked for a moment while they are listed. Two tabs that are opened together would
    /// not see them otherwise.
    listing: Mutex<()>,
}

impl SavedQueues {
    pub fn new(dir: Option<PathBuf>, is_wanted: bool) -> Self {
        Self(Arc::new(Shared {
            dir,
            is_wanted: watch::Sender::new(is_wanted),
            ..Default::default()
        }))
    }

    pub fn set_wanted(&self, is_wanted: bool) {
        self.0.is_wanted.send_if_modified(|now| std::mem::replace(now, is_wanted) != is_wanted);
    }

    /// Whether the transfers in the queue of the tab will still be there after its session.
    pub fn keeps(&self, tab_id: Uuid) -> bool {
        self.dir_in_use().is_some()
            && !self.0.failing.lock().expect("failing queues lock").contains(&tab_id)
    }

    fn dir_in_use(&self) -> Option<PathBuf> {
        self.0.dir.clone().filter(|_| *self.0.is_wanted.borrow())
    }

    fn set_failing(&self, tab_id: Uuid, is_failing: bool) {
        let mut failing = self.0.failing.lock().expect("failing queues lock");
        if is_failing {
            failing.insert(tab_id);
        } else {
            failing.remove(&tab_id);
        }
    }

    async fn list(&self) -> Vec<(PathBuf, SavedQueue)> {
        let Some(dir) = self.dir_in_use() else {
            return Vec::new();
        };
        let _turn = self.0.listing.lock().await;
        let mut found =
            tokio::task::spawn_blocking(move || list_saved_queues(&dir)).await.unwrap_or_default();
        found.retain(|(_, queue)| !queue.items.is_empty());
        found
    }
}

/// Compared with that of a saved queue, to go on only on the same server as the same user.
pub(crate) fn server_key(server: &ServerIdentity) -> String {
    serde_json::to_string(server).unwrap_or_default()
}

/// What of an item is written. Its progress is not.
#[derive(PartialEq)]
struct KeptState {
    status: TransferStatus,
    paused: bool,
    priority: i32,
    speed_limit_bps: Option<u64>,
}

/// Writes the queue of one session whenever it has changed.
pub(super) struct QueueKeeper {
    store: SavedQueues,
    tab_id: Uuid,
    server_key: String,
    title: String,
    site_id: Option<Uuid>,
    states: StdMutex<HashMap<Uuid, KeptState>>,
    changed: Arc<Notify>,
    /// Locked while it is written.
    kept: Mutex<Kept>,
    ev_tx: mpsc::UnboundedSender<AppEvent>,
    ctx: egui::Context,
    _watching: DropGuard,
}

#[derive(Default)]
struct Kept {
    file: Option<QueueFile>,
    /// The items in the file as JSON, empty without any.
    items: String,
    /// Files of earlier sessions whose items are in this queue by now. They are deleted once those
    /// are in the own file.
    taken_over: Vec<ClaimedQueue>,
    has_failed: bool,
    is_closed: bool,
}

impl Kept {
    /// Blocks. After an error, everything that was on the disk is still there.
    fn write(&mut self, dir: &Path, queue: &SavedQueue) -> Result<(), String> {
        let items = if queue.items.is_empty() {
            String::new()
        } else {
            let content = (&queue.items, queue.was_closed);
            serde_json::to_string(&content).map_err(|e| e.to_string())?
        };
        if items != self.items {
            let file = self.file.get_or_insert_with(|| QueueFile::new(dir));
            file.save(queue).map_err(|e| e.to_string())?;
            self.items = items;
        }
        for taken in self.taken_over.drain(..) {
            if let Err(e) = taken.remove() {
                let line = format!("The file of transfers that were taken over is left: {e}");
                write_file_log_line(LogLevel::Warn, &line);
            }
        }
        Ok(())
    }
}

impl QueueKeeper {
    /// To be called for every event of the queue, most of which are only about the progress.
    pub(super) fn item_changed(&self, item: &QueueItemSnapshot) {
        let state = KeptState {
            status: item.status,
            paused: item.paused,
            priority: item.priority,
            speed_limit_bps: item.speed_limit_bps,
        };
        let mut states = self.states.lock().expect("kept states lock");
        if states.get(&item.id) != Some(&state) {
            states.insert(item.id, state);
            self.changed.notify_one();
        }
    }

    /// Writes the queue if it has changed. Returns whether it is on the disk as far as it has to be.
    async fn save(&self, queue: &TransferQueue) -> bool {
        let mut kept = self.kept.lock().await;
        if kept.is_closed {
            // The last word was said while this has waited. Another file would have it all twice.
            return !kept.has_failed;
        }
        self.write(&mut kept, queue, false).await
    }

    async fn write(&self, kept: &mut Kept, queue: &TransferQueue, was_closed: bool) -> bool {
        let Some(dir) = self.store.0.dir.clone() else {
            return false;
        };
        let is_wanted = self.store.dir_in_use().is_some();
        let saved = SavedQueue {
            saved_at: chrono::Utc::now(),
            server_key: self.server_key.clone(),
            title: self.title.clone(),
            site_id: self.site_id,
            was_closed,
            items: if is_wanted { queue.items_to_save() } else { Vec::new() },
        };
        let mut writing = std::mem::take(kept);
        let written = tokio::task::spawn_blocking(move || {
            let result = writing.write(&dir, &saved);
            (writing, result)
        });
        let result = match written.await {
            Ok((written, result)) => {
                *kept = written;
                result
            }
            Err(e) => Err(e.to_string()),
        };
        let had_failed = std::mem::replace(&mut kept.has_failed, result.is_err());
        self.store.set_failing(self.tab_id, result.is_err());
        let Err(e) = result else {
            return true;
        };
        if !had_failed {
            let message = format!(
                "The transfers of {} cannot be kept on the disk, so they are lost when the session \
                 ends: {e}",
                self.title
            );
            send_log(&self.ev_tx, &self.ctx, LogLevel::Warn, message);
        }
        false
    }

    /// For the last time, after the queue was closed. Then another session can have the file.
    pub(super) async fn close(&self, queue: &TransferQueue) {
        let mut kept = self.kept.lock().await;
        let is_saved = self.write(&mut kept, queue, true).await;
        let has_items = !kept.items.is_empty();
        *kept = Kept {
            has_failed: !is_saved,
            is_closed: true,
            ..Default::default()
        };
        self.store.set_failing(self.tab_id, false);
        if is_saved && has_items {
            let message = format!("The unfinished transfers of {} are kept.", self.title);
            send_log(&self.ev_tx, &self.ctx, LogLevel::Info, message);
        }
    }

    /// The items of these files are in the queue. If the program ends before they are written, they
    /// are rather done twice than lost.
    async fn take_over(&self, files: Vec<ClaimedQueue>, queue: &TransferQueue) {
        let mut kept = self.kept.lock().await;
        if !kept.is_closed {
            kept.taken_over.extend(files);
            self.write(&mut kept, queue, false).await;
        } else if !kept.has_failed {
            // The queue was written with them when it was closed.
            delete(files, &self.ev_tx, &self.ctx).await;
        }
    }

    fn start_watching(self: &Arc<Self>, queue: Weak<TransferQueue>, stop: CancellationToken) {
        let (keeper, changed) = (Arc::downgrade(self), Arc::clone(&self.changed));
        let mut is_wanted = self.store.0.is_wanted.subscribe();
        tokio::spawn(async move {
            let mut pause = GATHER_TIME;
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return,
                    _ = changed.notified() => {}
                    _ = is_wanted.changed() => {}
                }
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return,
                    _ = tokio::time::sleep(pause) => {}
                }
                let (Some(keeper), Some(queue)) = (keeper.upgrade(), queue.upgrade()) else {
                    return;
                };
                let start = std::time::Instant::now();
                keeper.save(&queue).await;
                pause = GATHER_TIME.max(start.elapsed() * REST_AFTER_WRITING);
            }
        });
    }
}

impl SessionRuntime {
    /// From now on, what the queue has not completed is kept. `title` and `site_id` tell later on
    /// where it belongs to.
    pub(super) fn keep_queue(
        &mut self,
        store: &SavedQueues,
        tab_id: Uuid,
        (title, site_id): (String, Option<Uuid>),
        ev_tx: &mpsc::UnboundedSender<AppEvent>,
        ctx: &egui::Context,
    ) {
        if store.0.dir.is_none() {
            return;
        }
        let stop = CancellationToken::new();
        let keeper = Arc::new(QueueKeeper {
            store: store.clone(),
            tab_id,
            server_key: server_key(&self.server),
            title,
            site_id,
            states: StdMutex::default(),
            changed: Arc::default(),
            kept: Mutex::default(),
            ev_tx: ev_tx.clone(),
            ctx: ctx.clone(),
            _watching: stop.clone().drop_guard(),
        });
        keeper.start_watching(Arc::downgrade(&self.queue), stop);
        self.keeper = Some(keeper);
    }
}

/// Tells about transfers that other sessions of the same server have not completed.
pub(super) async fn find_for_session(
    sessions: SessionMap,
    (tab_id, server): (Uuid, ServerIdentity),
    ev_tx: mpsc::UnboundedSender<AppEvent>,
    ctx: egui::Context,
) {
    let store = sessions.lock().await.saved_queues.clone();
    let mut queues = store.list().await;
    let key = server_key(&server);
    queues.retain(|(_, queue)| queue.server_key == key);
    if queues.is_empty() {
        return;
    }
    let guard = sessions.lock().await;
    if find_session(&guard, tab_id, Some(&server)).is_ok() {
        let session = Some((tab_id, server));
        let _ = ev_tx.send(AppEvent::SavedQueuesFound { session, queues });
        ctx.request_repaint();
    }
}

/// Tells about the transfers of all sessions that are not open any more.
pub(super) async fn find_all(sessions: &SessionMap, ev_tx: &mpsc::UnboundedSender<AppEvent>) {
    let store = sessions.lock().await.saved_queues.clone();
    let queues = store.list().await;
    if !queues.is_empty() {
        let session = None;
        let _ = ev_tx.send(AppEvent::SavedQueuesFound { session, queues });
    }
}

/// Those of the files that no other window has, and whether there are others.
async fn claim(
    paths: Vec<PathBuf>,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) -> (Vec<ClaimedQueue>, bool) {
    let mut claimed = Vec::new();
    let mut is_taken = false;
    for path in paths {
        let result = tokio::task::spawn_blocking(move || ClaimedQueue::claim(&path)).await;
        match result.map_err(|e| e.to_string()).and_then(|r| r.map_err(|e| e.to_string())) {
            Ok(Some(file)) => claimed.push(file),
            Ok(None) => is_taken = true,
            Err(e) => {
                let message = format!("Unfinished transfers cannot be read: {e}");
                send_log(ev_tx, ctx, LogLevel::Error, message);
            }
        }
    }
    (claimed, is_taken)
}

async fn delete(
    files: Vec<ClaimedQueue>,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let deleting = tokio::task::spawn_blocking(move || {
        files.into_iter().filter_map(|file| file.remove().err()).collect::<Vec<_>>()
    });
    for e in deleting.await.unwrap_or_default() {
        let message = format!("The file with unfinished transfers cannot be deleted: {e}");
        send_log(ev_tx, ctx, LogLevel::Error, message);
    }
}

/// The user does not want these transfers any more.
pub(super) async fn forget(
    paths: Vec<PathBuf>,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let (files, _) = claim(paths, ev_tx, ctx).await;
    delete(files, ev_tx, ctx).await;
}

/// Goes on with the transfers in the queue of the tab. The files stay until that one is written.
pub(super) async fn resume(
    sessions: &SessionMap,
    (tab_id, server): (Uuid, ServerIdentity),
    paths: Vec<PathBuf>,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let (mut files, is_taken) = claim(paths, ev_tx, ctx).await;
    if is_taken {
        let _ = ev_tx.send(AppEvent::SavedQueuesTaken);
    }
    let key = server_key(&server);
    files.retain(|file| file.queue.server_key == key);
    if files.is_empty() {
        return;
    }
    for file in files.iter_mut().filter(|file| !file.queue.was_closed) {
        // The program did not get to its end, so the next ones may have begun after the last writing.
        // An incomplete file must not be taken for the one of somebody else and be skipped.
        let waiting = file.queue.items.iter_mut().filter(|item| !item.begun);
        for item in waiting.take(MAX_AT_ONCE) {
            item.begun = true;
        }
    }
    let added = {
        let guard = sessions.lock().await;
        find_session(&guard, tab_id, Some(&server)).map(|session| {
            let batch = TransferBatch::new();
            let mut dirs = session.queued_dirs.lock().expect("queued directories lock");
            // When the program ended just after it had taken items over, two files have them.
            let mut added = HashSet::new();
            for item in files.iter().flat_map(|file| &file.queue.items) {
                use QueueTaskKind::{DeleteLocal, DeleteRemote};
                if !added.insert(serde_json::to_string(&item.task).unwrap_or_default()) {
                    continue;
                }
                if matches!(item.task, DeleteLocal { .. } | DeleteRemote { .. }) {
                    // Never written, and there may be something else at that place by now.
                    continue;
                }
                let is_dir = is_dir_task(&item.task);
                let fs = Arc::clone(&session.fs);
                let id = session.queue.enqueue_saved(fs, item.clone(), &batch);
                if is_dir {
                    dirs.insert(id);
                }
            }
            let _ = ev_tx.send(AppEvent::QueueUpdated {
                tab_id,
                items: session.queue.snapshot(),
            });
            (session.keeper.clone(), Arc::clone(&session.queue))
        })
    };
    match added {
        Ok((Some(keeper), queue)) => keeper.take_over(files, &queue).await,
        Ok((None, _)) => {}
        Err(failure) => refuse(ev_tx, ctx, failure),
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{identity, local_site, upload_commands, wait_until, Harness};
    use super::*;
    use crate::relocate::tests::FakeServer;
    use tokio::sync::Semaphore;

    /// The backend with a directory of its own for the queues.
    async fn harness() -> (Harness, PathBuf) {
        let h = Harness::new();
        let dir = h.dir.path().join("queue");
        h.sessions.lock().await.saved_queues = SavedQueues::new(Some(dir.clone()), true);
        (h, dir)
    }

    /// Nothing is written there before the gate has a permit.
    fn slow_server() -> (Arc<FakeServer>, Arc<Semaphore>) {
        let gate = Arc::new(Semaphore::new(0));
        let mut server = FakeServer::new(&[]);
        server.write_gate = Some(gate.clone());
        (Arc::new(server), gate)
    }

    fn files_in(dir: &Path) -> Vec<PathBuf> {
        let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
        let mut paths: Vec<_> = entries.map(|entry| entry.path()).collect();
        paths.retain(|path| path.extension().is_some_and(|extension| extension == "json"));
        paths
    }

    fn count_in(dir: &Path) -> usize {
        let items = |path: &PathBuf| {
            let text = std::fs::read_to_string(path).ok()?;
            let queue: SavedQueue = serde_json::from_str(&text).ok()?;
            Some(queue.items.len())
        };
        files_in(dir).iter().filter_map(items).sum()
    }

    fn found(event: AppEvent) -> Option<Vec<(PathBuf, SavedQueue)>> {
        match event {
            AppEvent::SavedQueuesFound { queues, .. } => Some(queues),
            _ => None,
        }
    }

    fn warnings(events: &[AppEvent]) -> usize {
        let is_warning = |event: &&AppEvent| {
            matches!(event, AppEvent::Log { level: LogLevel::Warn, message }
                if message.contains("cannot be kept"))
        };
        events.iter().filter(is_warning).count()
    }

    #[tokio::test]
    async fn queues_are_kept_only_with_a_directory_and_when_it_is_wanted() {
        let tab_id = Uuid::new_v4();
        let nowhere = SavedQueues::new(None, true);
        assert!(!nowhere.keeps(tab_id) && !SavedQueues::default().keeps(tab_id));
        let store = SavedQueues::new(Some("queue".into()), true);
        assert!(store.keeps(tab_id));
        store.set_failing(tab_id, true);
        assert!(!store.keeps(tab_id) && store.keeps(Uuid::new_v4()));
        store.set_failing(tab_id, false);
        store.set_wanted(false);
        assert!(!store.keeps(tab_id));
    }

    #[tokio::test]
    async fn files_that_another_window_has_are_told_and_nothing_else_happens() {
        let (mut h, dir) = harness().await;
        let (fs, _gate) = slow_server();
        h.connect("a", &fs).await;
        let (tab_id, server) = (h.tab_id, identity("a"));
        let paths = vec![dir.join("gone.json")];
        let cmd = UiCommand::ResumeSavedQueues {
            tab_id,
            server,
            paths: paths.clone(),
        };
        let events = h.run(cmd).await;
        assert!(matches!(events[..], [AppEvent::SavedQueuesTaken]), "{}", events.len());
        assert!(h.queue().await.snapshot().is_empty());
        assert!(h.run(UiCommand::DropSavedQueues { paths }).await.is_empty());
    }

    #[tokio::test]
    async fn unfinished_transfers_go_on_in_the_next_session() {
        let (mut h, dir) = harness().await;
        let (fs, _gate) = slow_server();
        h.connect("a", &fs).await;
        for cmd in upload_commands(&h, 5) {
            h.start(cmd).await;
        }
        let tab_id = h.tab_id;
        h.run(UiCommand::Disconnect { tab_id }).await;
        assert_eq!((files_in(&dir).len(), count_in(&dir)), (1, 5));

        // Not on another server.
        let other = Arc::new(FakeServer::new(&[]));
        h.connect("b", &other).await;
        let look = |h: &Harness, host: &str| {
            let (sessions, events) = (h.sessions.clone(), h.ev_tx());
            find_for_session(sessions, (tab_id, identity(host)), events, egui::Context::default())
        };
        look(&h, "b").await;
        assert!(h.events().into_iter().find_map(found).is_none());
        let paths = files_in(&dir);
        let resume = |host: &str| UiCommand::ResumeSavedQueues {
            tab_id,
            server: identity(host),
            paths: paths.clone(),
        };
        h.start(resume("b")).await;
        h.start(resume("a")).await;
        assert!(h.queue().await.snapshot().is_empty());
        assert_eq!(count_in(&dir), 5, "still there for the right server");
        h.run(UiCommand::Disconnect { tab_id }).await;

        let fs = Arc::new(FakeServer::new(&[]));
        h.connect("a", &fs).await;
        look(&h, "a").await;
        let queues = h.next(found).await;
        assert_eq!((queues.len(), queues[0].1.items.len()), (1, 5));
        assert_eq!(queues[0].1.title, "a");
        h.start(resume("a")).await;
        h.wait_for_queue().await;
        for n in 0..5 {
            assert_eq!(fs.text(&format!("/f{n}")).as_deref(), Some("text"));
        }
        wait_until("nothing is left", || files_in(&dir).is_empty()).await;
    }

    #[tokio::test]
    async fn old_file_is_deleted_only_after_the_new_one_is_written() {
        let (mut h, dir) = harness().await;
        let (fs, _gate) = slow_server();
        h.connect("a", &fs).await;
        for cmd in upload_commands(&h, 2) {
            h.start(cmd).await;
        }
        let tab_id = h.tab_id;
        h.run(UiCommand::Disconnect { tab_id }).await;
        let old = files_in(&dir);
        let (fs, _gate) = slow_server();
        h.connect("a", &fs).await;
        let keeper = h.sessions.lock().await[&tab_id].keeper.clone().unwrap();
        // As if the disk was slow.
        let writing = keeper.kept.lock().await;
        let server = identity("a");
        let cmd = UiCommand::ResumeSavedQueues {
            tab_id,
            server,
            paths: old.clone(),
        };
        let resuming = tokio::spawn(h.start(cmd));
        wait_until("transfers run", || fs.count("write") == 2).await;
        assert_eq!(files_in(&dir), old);
        drop(writing);
        resuming.await.unwrap();
        assert_ne!(files_in(&dir), old);
        assert_eq!((files_in(&dir).len(), count_in(&dir)), (1, 2));
    }

    #[tokio::test]
    async fn transfers_may_have_begun_when_the_program_did_not_get_to_its_end() {
        for was_closed in [true, false] {
            let (mut h, dir) = harness().await;
            let (fs, _gate) = slow_server();
            h.connect("a", &fs).await;
            for cmd in upload_commands(&h, 5) {
                h.start(cmd).await;
            }
            let tab_id = h.tab_id;
            h.run(UiCommand::Disconnect { tab_id }).await;
            let path = files_in(&dir).remove(0);
            let mut queue: SavedQueue =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert!(queue.was_closed);
            queue.was_closed = was_closed;
            for item in &mut queue.items {
                item.begun = false;
            }
            std::fs::write(&path, serde_json::to_vec(&queue).unwrap()).unwrap();

            // What the interrupted upload has left there.
            let fs = Arc::new(FakeServer::new(&[("/f0", "te")]));
            h.connect("a", &fs).await;
            let mut skipping = queue.items[0].options.clone();
            skipping.overwrite = rscp_core::OverwritePolicy::Skip;
            queue.items[0].options = skipping;
            std::fs::write(&path, serde_json::to_vec(&queue).unwrap()).unwrap();
            let cmd = UiCommand::ResumeSavedQueues {
                tab_id,
                server: identity("a"),
                paths: vec![path],
            };
            h.start(cmd).await;
            h.wait_for_queue().await;
            let left = if was_closed { "te" } else { "text" };
            assert_eq!(fs.text("/f0").as_deref(), Some(left), "{was_closed}");
        }
    }

    #[tokio::test]
    async fn closed_session_never_leaves_its_transfers_twice() {
        let (mut h, dir) = harness().await;
        let (fs, _gate) = slow_server();
        h.connect("a", &fs).await;
        for cmd in upload_commands(&h, 2) {
            h.start(cmd).await;
        }
        let tab_id = h.tab_id;
        let (keeper, queue) = {
            let guard = h.sessions.lock().await;
            (guard[&tab_id].keeper.clone().unwrap(), Arc::clone(&guard[&tab_id].queue))
        };
        h.run(UiCommand::Disconnect { tab_id }).await;
        // As when a change was about to be written while the session was closed.
        assert!(keeper.save(&queue).await);
        assert_eq!((files_in(&dir).len(), count_in(&dir)), (1, 2));

        // As when the program had ended between writing the new file and deleting the old one.
        let old = files_in(&dir).remove(0);
        std::fs::copy(&old, dir.join("twin.json")).unwrap();
        let (fs, _gate) = slow_server();
        h.connect("a", &fs).await;
        let cmd = UiCommand::ResumeSavedQueues {
            tab_id,
            server: identity("a"),
            paths: files_in(&dir),
        };
        h.start(cmd).await;
        assert_eq!(h.queue().await.snapshot().len(), 2);
        wait_until("both files are replaced", || files_in(&dir).len() == 1).await;
        assert_eq!(count_in(&dir), 2);
    }

    #[tokio::test]
    async fn queue_is_written_when_it_has_changed_and_not_for_its_progress() {
        let (mut h, dir) = harness().await;
        let (fs, gate) = slow_server();
        h.connect("a", &fs).await;
        for cmd in upload_commands(&h, 3) {
            h.start(cmd).await;
        }
        // Without any end of the session, as when the program crashes.
        wait_until("the queue is saved", || count_in(&dir) == 3).await;
        let content = || std::fs::read(&files_in(&dir)[0]).unwrap();
        let before = content();
        let queue = h.queue().await;
        let keeper = h.sessions.lock().await[&h.tab_id].keeper.clone().unwrap();
        for mut item in queue.snapshot() {
            item.bytes_transferred += 1;
            keeper.item_changed(&item);
        }
        tokio::time::sleep(2 * GATHER_TIME).await;
        assert_eq!(content(), before);

        // What the user pauses or cancels.
        let ids: Vec<_> = queue.snapshot().iter().map(|item| item.id).collect();
        assert!(queue.set_item_paused(ids[1], true));
        wait_until("the pause is saved", || content() != before).await;
        queue.cancel_item(ids[0]);
        wait_until("a cancelled one is not kept", || count_in(&dir) == 2).await;
        let tab_id = h.tab_id;
        h.start(UiCommand::QueueCancelAll { tab_id }).await;
        gate.add_permits(100);
        h.run(UiCommand::Disconnect { tab_id }).await;
        assert!(files_in(&dir).is_empty());
    }

    #[tokio::test]
    async fn nothing_is_kept_when_the_user_does_not_want_it() {
        let (mut h, dir) = harness().await;
        let (fs, _gate) = slow_server();
        h.connect("a", &fs).await;
        for cmd in upload_commands(&h, 2) {
            h.start(cmd).await;
        }
        wait_until("the queue is saved", || count_in(&dir) == 2).await;
        let store = h.sessions.lock().await.saved_queues.clone();
        store.set_wanted(false);
        wait_until("the file is deleted", || files_in(&dir).is_empty()).await;
        store.set_wanted(true);
        wait_until("it is written again", || count_in(&dir) == 2).await;
        let tab_id = h.tab_id;
        h.run(UiCommand::Disconnect { tab_id }).await;
        store.set_wanted(false);
        assert!(h.run(UiCommand::FindSavedQueues).await.is_empty(), "nobody is asked");
        store.set_wanted(true);
        h.start(UiCommand::FindSavedQueues).await;
        assert_eq!(h.next(found).await.len(), 1);
        let paths = files_in(&dir);
        h.run(UiCommand::DropSavedQueues { paths }).await;
        assert!(files_in(&dir).is_empty());
    }

    #[tokio::test]
    async fn queue_that_cannot_be_written_is_told_once() {
        let (mut h, dir) = harness().await;
        std::fs::write(&dir, "not a directory").unwrap();
        let (fs, _gate) = slow_server();
        h.connect("a", &fs).await;
        let store = h.sessions.lock().await.saved_queues.clone();
        let tab_id = h.tab_id;
        let mut told = 0;
        for cmd in upload_commands(&h, 3) {
            h.start(cmd).await;
            tokio::time::sleep(GATHER_TIME + Duration::from_millis(300)).await;
            told += warnings(&h.events());
        }
        assert!(!store.keeps(tab_id), "the user is told that they will be lost");
        std::fs::remove_file(&dir).unwrap();
        let queue = h.queue().await;
        queue.set_item_paused(queue.snapshot()[0].id, true);
        wait_until("it is saved after all", || count_in(&dir) == 3).await;
        wait_until("and that is known", || store.keeps(tab_id)).await;
        assert_eq!(told + warnings(&h.events()), 1);
    }

    #[tokio::test]
    async fn session_tells_what_earlier_ones_have_left() {
        let (mut h, dir) = harness().await;
        let config = local_site(h.dir.path());
        let (tab_id, site_id) = (h.tab_id, Some(Uuid::new_v4()));
        let connect = || UiCommand::Connect {
            tab_id,
            config: config.clone(),
            site_id,
        };
        h.run(connect()).await;
        h.queue().await.set_paused(true);
        for cmd in upload_commands(&h, 2) {
            h.start(cmd).await;
        }
        // Closes the session first.
        h.run(connect()).await;
        let queues = h.next(found).await;
        assert_eq!((queues.len(), queues[0].1.items.len()), (1, 2));
        assert_eq!(queues[0].1.site_id, site_id);
        assert_eq!(count_in(&dir), 2);
    }
}
