use crate::error::{CoreError, CoreResult};
use crate::fs::RemoteFileSystem;
use crate::recycle::RecycleBin;
use crate::transfer::{
    FileErrorPolicy, FileTransferOutcome, OverwritePolicy, OverwritePromptFn, TransferDirection,
    TransferEngine, TransferHooks, TransferOptions, TransferProgress, TransferRest, TransferStatus,
};
use crate::transfer_sessions::TransferSessions;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum QueueTaskKind {
    UploadFile {
        local: PathBuf,
        remote: String,
    },
    DownloadFile {
        remote: String,
        local: PathBuf,
    },
    UploadDir {
        local: PathBuf,
        remote: String,
    },
    DownloadDir {
        remote: String,
        local: PathBuf,
    },
    MoveLocalToRemote {
        local: PathBuf,
        remote: String,
        is_dir: bool,
    },
    MoveRemoteToLocal {
        remote: String,
        local: PathBuf,
        is_dir: bool,
    },
    DeleteRemote {
        remote: String,
        is_dir: bool,
    },
    DeleteLocal {
        local: PathBuf,
        is_dir: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueItemSnapshot {
    pub id: Uuid,
    pub label: String,
    pub direction: String,
    pub source: String,
    pub destination: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub eta_secs: Option<u64>,
    pub status: TransferStatus,
    pub error: Option<String>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub speed_limit_bps: Option<u64>,
    /// Why the connection was lost, while the item waits until it is restored to go on.
    #[serde(default)]
    pub reconnecting: Option<String>,
}

fn is_finished(status: TransferStatus) -> bool {
    matches!(
        status,
        TransferStatus::Completed | TransferStatus::Failed | TransferStatus::Cancelled
    )
}

/// An item that a queue has not completed, without its connection. It can go on in a queue with
/// another connection to the same server.
#[derive(Debug, Clone)]
pub struct UnfinishedItem {
    /// As it was shown last.
    pub snapshot: QueueItemSnapshot,
    pub task: QueueTaskKind,
    pub options: TransferOptions,
    /// What it has done already.
    rest: TransferRest,
    /// See [`SavedQueueItem::begun`].
    begun: bool,
}

/// An item as it is written to the disk, to go on with it after the program was started again.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedQueueItem {
    pub task: QueueTaskKind,
    pub options: TransferOptions,
    /// The user has paused this item.
    #[serde(default)]
    pub paused: bool,
    /// It was started once, by this run of the program or by an earlier one, so that a part of it
    /// may be done.
    #[serde(default)]
    pub begun: bool,
}

/// Transfers started by one action of the user. "Overwrite all" or "Skip all" answered for one of
/// them holds for all of them, and for nothing else. Clones mean the same batch.
#[derive(Debug, Clone, Default)]
pub struct TransferBatch {
    sticky_overwrite: Arc<Mutex<Option<OverwritePolicy>>>,
    prompt_turn: Arc<tokio::sync::Mutex<()>>,
}

impl TransferBatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hooks for a transfer of this batch, also for one that does not go through a queue. A file
    /// that fails does not stop the rest of its directory. The caller has to go on with the other
    /// transfers of the batch, unless [`CoreError::ends_transfer`]. What the user has chosen is
    /// skipped when the filters of the options exclude it.
    pub fn hooks(&self) -> TransferHooks {
        TransferHooks {
            sticky_overwrite: Some(Arc::clone(&self.sticky_overwrite)),
            prompt_turn: Some(Arc::clone(&self.prompt_turn)),
            on_file_error: FileErrorPolicy::GoOn,
            filters_source: true,
            ..Default::default()
        }
    }
}

#[derive(Clone)]
struct PendingJob {
    fs: Arc<dyn RemoteFileSystem>,
    task: QueueTaskKind,
    options: TransferOptions,
    batch: TransferBatch,
    /// Common to all runs of the item, so that a retry goes on with what was not done.
    rest: TransferRest,
}

struct QueueItemState {
    snapshot: QueueItemSnapshot,
    cancel: CancellationToken,
    item_paused: Arc<AtomicBool>,
    item_speed_limit_bps: Arc<AtomicU64>,
    pending_job: Option<PendingJob>,
    retry_job: Option<PendingJob>,
    /// Set when the queue was closed before the item was completed.
    unfinished: Option<UnfinishedItem>,
    failed_files: Vec<(String, String)>,
    files_transferred: Option<u64>,
    /// See [`SavedQueueItem::begun`].
    begun: bool,
}

impl QueueItemState {
    fn as_unfinished(&self) -> Option<UnfinishedItem> {
        if let Some(item) = &self.unfinished {
            return Some(item.clone());
        }
        // One that the user has cancelled may still have to end.
        let is_wanted = !is_finished(self.snapshot.status) && !self.cancel.is_cancelled();
        let job = self.retry_job.as_ref();
        job.filter(|_| is_wanted)
            .map(|job| UnfinishedItem {
                snapshot: self.snapshot.clone(),
                task: job.task.clone(),
                options: job.options.clone(),
                rest: job.rest.clone(),
                begun: self.begun,
            })
    }
}

struct QueueShared {
    max_concurrent: AtomicUsize,
    active_count: AtomicUsize,
    items: Mutex<Vec<QueueItemState>>,
    index: Mutex<HashMap<Uuid, usize>>,
    paused: Arc<AtomicBool>,
    overwrite_prompt: Mutex<Option<OverwritePromptFn>>,
    recycle_overwritten: Mutex<Option<RecycleBin>>,
    notify: Notify,
    /// Nothing may start any more. Changed only with `items` locked.
    closed: AtomicBool,
    /// A job has ended.
    job_done: Notify,
    sessions: Arc<TransferSessions>,
    event_tx: Option<mpsc::UnboundedSender<QueueItemSnapshot>>,
}

/// Is told once when the server does not allow more connections, so that the items use the one that
/// they were added with. Gets a whole sentence for the log.
pub type SessionNoticeFn = Arc<dyn Fn(String) + Send + Sync>;

pub struct TransferQueue {
    shared: Arc<QueueShared>,
    shutdown: CancellationToken,
}

impl Drop for TransferQueue {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Ok(items) = self.shared.items.lock() {
            for st in items.iter() {
                if !matches!(
                    st.snapshot.status,
                    TransferStatus::Completed
                        | TransferStatus::Failed
                        | TransferStatus::Cancelled
                ) {
                    st.cancel.cancel();
                }
            }
        }
        self.shared.sessions.close();
        self.shared.notify.notify_waiters();
    }
}

impl TransferQueue {
    pub fn new(
        max_concurrent: usize,
        event_tx: Option<mpsc::UnboundedSender<QueueItemSnapshot>>,
    ) -> Self {
        let shared = Arc::new(QueueShared {
            max_concurrent: AtomicUsize::new(max_concurrent.clamp(1, 16)),
            active_count: AtomicUsize::new(0),
            items: Mutex::new(Vec::new()),
            index: Mutex::new(HashMap::new()),
            paused: Arc::new(AtomicBool::new(false)),
            overwrite_prompt: Mutex::new(None),
            recycle_overwritten: Mutex::new(None),
            notify: Notify::new(),
            closed: AtomicBool::new(false),
            job_done: Notify::new(),
            sessions: Arc::default(),
            event_tx,
        });
        let shutdown = CancellationToken::new();

        let shared_bg = Arc::clone(&shared);
        let shutdown_bg = shutdown.clone();
        tokio::spawn(async move {
            scheduler_loop(shared_bg, shutdown_bg).await;
        });

        Self { shared, shutdown }
    }

    pub fn set_max_concurrent(&self, n: usize) {
        self.shared
            .max_concurrent
            .store(n.clamp(1, 16), Ordering::SeqCst);
        self.shared.notify.notify_one();
    }

    pub fn max_concurrent(&self) -> usize {
        self.shared.max_concurrent.load(Ordering::SeqCst)
    }

    pub fn set_overwrite_prompt(&self, prompt: Option<OverwritePromptFn>) {
        *self
            .shared
            .overwrite_prompt
            .lock()
            .expect("overwrite_prompt lock") = prompt;
    }

    /// See [`TransferHooks::recycle_overwritten`]. Holds for the items that start after that.
    pub fn set_recycle_overwritten(&self, bin: Option<RecycleBin>) {
        *self.shared.recycle_overwritten.lock().expect("recycle lock") = bin;
    }

    pub fn set_session_notice(&self, notice: Option<SessionNoticeFn>) {
        self.shared.sessions.set_notice(notice);
    }

    pub fn set_paused(&self, paused: bool) {
        self.shared.paused.store(paused, Ordering::SeqCst);
        if !paused {
            self.shared.notify.notify_one();
        }
    }

    pub fn is_paused(&self) -> bool {
        self.shared.paused.load(Ordering::SeqCst)
    }

    pub fn set_item_paused(&self, id: Uuid, paused: bool) -> bool {
        let snapshot = {
            let mut items = self.shared.items.lock().expect("items lock");
            let Some(i) = self
                .shared
                .index
                .lock()
                .expect("index lock")
                .get(&id)
                .copied()
            else {
                return false;
            };
            let Some(st) = items.get_mut(i) else {
                return false;
            };
            if matches!(
                st.snapshot.status,
                TransferStatus::Completed | TransferStatus::Failed | TransferStatus::Cancelled
            ) {
                return false;
            }
            st.item_paused.store(paused, Ordering::SeqCst);
            st.snapshot.paused = paused;
            st.snapshot.clone()
        };
        if let Some(tx) = &self.shared.event_tx {
            let _ = tx.send(snapshot);
        }
        if !paused {
            self.shared.notify.notify_one();
        }
        true
    }

    pub fn set_item_speed_limit(&self, id: Uuid, bps: Option<u64>) -> bool {
        let snapshot = {
            let mut items = self.shared.items.lock().expect("items lock");
            let Some(i) = self
                .shared
                .index
                .lock()
                .expect("index lock")
                .get(&id)
                .copied()
            else {
                return false;
            };
            let Some(st) = items.get_mut(i) else {
                return false;
            };
            let normalized = bps.filter(|&v| v > 0);
            st.item_speed_limit_bps
                .store(normalized.unwrap_or(0), Ordering::Relaxed);
            st.snapshot.speed_limit_bps = normalized;
            st.snapshot.clone()
        };
        if let Some(tx) = &self.shared.event_tx {
            let _ = tx.send(snapshot);
        }
        true
    }

    pub fn move_item_to_top(&self, id: Uuid) -> bool {
        let updated = {
            let mut items = self.shared.items.lock().expect("items lock");
            let mut index = self.shared.index.lock().expect("index lock");
            let Some(&pos) = index.get(&id) else {
                return false;
            };
            if items[pos].snapshot.status != TransferStatus::Pending {
                return false;
            }
            let Some(first_pending) = items
                .iter()
                .position(|st| st.snapshot.status == TransferStatus::Pending)
            else {
                return false;
            };
            if first_pending == pos {
                return false;
            }
            let item = items.remove(pos);
            items.insert(first_pending, item);
            rebuild_index(&items, &mut index);
            sync_pending_priorities(&mut items);
            items[first_pending..=pos]
                .iter()
                .map(|st| st.snapshot.clone())
                .collect::<Vec<_>>()
        };
        if let Some(tx) = &self.shared.event_tx {
            for snap in updated {
                let _ = tx.send(snap);
            }
        }
        true
    }

    pub fn move_item_to_bottom(&self, id: Uuid) -> bool {
        let updated = {
            let mut items = self.shared.items.lock().expect("items lock");
            let mut index = self.shared.index.lock().expect("index lock");
            let Some(&pos) = index.get(&id) else {
                return false;
            };
            if items[pos].snapshot.status != TransferStatus::Pending {
                return false;
            }
            let Some(last_pending) = items
                .iter()
                .rposition(|st| st.snapshot.status == TransferStatus::Pending)
            else {
                return false;
            };
            if last_pending == pos {
                return false;
            }
            let item = items.remove(pos);
            items.insert(last_pending, item);
            rebuild_index(&items, &mut index);
            sync_pending_priorities(&mut items);
            items[pos..=last_pending]
                .iter()
                .map(|st| st.snapshot.clone())
                .collect::<Vec<_>>()
        };
        if let Some(tx) = &self.shared.event_tx {
            for snap in updated {
                let _ = tx.send(snap);
            }
        }
        true
    }

    /// Immediately start a `Pending` item, bypassing `max_concurrent` and global queue pause.
    pub fn execute_item_now(&self, id: Uuid) -> bool {
        let launch = {
            let mut items = self.shared.items.lock().expect("items lock");
            let Some(pos) = self
                .shared
                .index
                .lock()
                .expect("index lock")
                .get(&id)
                .copied()
            else {
                return false;
            };
            let Some(st) = items.get_mut(pos) else {
                return false;
            };
            if st.snapshot.status != TransferStatus::Pending || st.cancel.is_cancelled() {
                return false;
            }
            let Some(job) = st.pending_job.take() else {
                return false;
            };
            st.item_paused.store(false, Ordering::SeqCst);
            st.snapshot.paused = false;
            st.snapshot.status = TransferStatus::Running;
            st.begun = true;
            let cancel = st.cancel.clone();
            let item_paused = Arc::clone(&st.item_paused);
            let item_speed = Arc::clone(&st.item_speed_limit_bps);
            let snap = st.snapshot.clone();
            sync_pending_priorities(&mut items);
            self.shared.active_count.fetch_add(1, Ordering::SeqCst);
            (cancel, item_paused, item_speed, job, snap)
        };

        let (cancel, item_paused, item_speed, job, snap) = launch;
        if let Some(tx) = &self.shared.event_tx {
            let _ = tx.send(snap);
        }
        let shared_worker = Arc::clone(&self.shared);
        tokio::spawn(async move {
            run_job(shared_worker, id, cancel, item_paused, item_speed, job, true).await;
        });
        true
    }

    pub fn cancel_all(&self) {
        let cancelled = {
            let mut items = self.shared.items.lock().expect("items lock");
            let mut snaps = Vec::new();
            for st in items.iter_mut() {
                if !matches!(
                    st.snapshot.status,
                    TransferStatus::Completed | TransferStatus::Failed | TransferStatus::Cancelled
                ) {
                    st.cancel.cancel();
                    if st.snapshot.status == TransferStatus::Pending {
                        st.pending_job = None;
                        st.snapshot.status = TransferStatus::Cancelled;
                        snaps.push(st.snapshot.clone());
                    }
                }
            }
            sync_pending_priorities(&mut items);
            snaps
        };
        if let Some(tx) = &self.shared.event_tx {
            for snap in cancelled {
                let _ = tx.send(snap);
            }
        }
    }

    /// Cancels everything, whether it waits, runs, is paused, or waits for an answer or for a
    /// connection, and lets nothing start any more. Does not wait, see
    /// [`close_and_wait`](Self::close_and_wait). The items give up their connection.
    ///
    /// To be called before the connection is closed. Partial files stay, so that the
    /// [`unfinished_items`](Self::unfinished_items) can go on later.
    pub fn close(&self) {
        let cancelled = {
            let mut items = self.shared.items.lock().expect("items lock");
            self.shared.closed.store(true, Ordering::SeqCst);
            let mut snaps = Vec::new();
            for st in items.iter_mut() {
                st.unfinished = st.as_unfinished();
                st.pending_job = None;
                st.retry_job = None;
                if is_finished(st.snapshot.status) {
                    continue;
                }
                st.cancel.cancel();
                if st.snapshot.status == TransferStatus::Pending {
                    st.snapshot.status = TransferStatus::Cancelled;
                    snaps.push(st.snapshot.clone());
                }
            }
            snaps
        };
        self.shared.sessions.close();
        self.shutdown.cancel();
        if let Some(tx) = &self.shared.event_tx {
            for snap in cancelled {
                let _ = tx.send(snap);
            }
        }
    }

    /// [`close`](Self::close), and waits until the running items have ended, but not longer than
    /// `limit`. Then it closes the sessions that were opened only for the queue, which can take a
    /// few seconds more. Returns what was not completed.
    pub async fn close_and_wait(&self, limit: Duration) -> Vec<UnfinishedItem> {
        self.close();
        let _ = tokio::time::timeout(limit, async {
            loop {
                let done = self.shared.job_done.notified();
                tokio::pin!(done);
                done.as_mut().enable();
                if self.shared.active_count.load(Ordering::SeqCst) == 0 {
                    break;
                }
                done.await;
            }
        })
        .await;
        self.shared.sessions.close_all().await;
        self.unfinished_items()
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst)
    }

    /// Number of items that wait, run or are paused.
    pub fn unfinished_count(&self) -> usize {
        let items = self.shared.items.lock().expect("items lock");
        items
            .iter()
            .filter(|st| !is_finished(st.snapshot.status))
            .count()
    }

    /// Items that wait, run or are paused. After [`close`](Self::close) those that it has stopped.
    pub fn unfinished_items(&self) -> Vec<UnfinishedItem> {
        let items = self.shared.items.lock().expect("items lock");
        items
            .iter()
            .filter_map(QueueItemState::as_unfinished)
            .collect()
    }

    /// Transfers that wait, run or are paused, in their order, and after [`close`](Self::close) those
    /// that it has stopped. Without deletions, which are never repeated.
    pub fn items_to_save(&self) -> Vec<SavedQueueItem> {
        let is_deletion = |task: &QueueTaskKind| {
            matches!(task, QueueTaskKind::DeleteRemote { .. } | QueueTaskKind::DeleteLocal { .. })
        };
        let items = self.unfinished_items().into_iter().filter(|item| !is_deletion(&item.task));
        items
            .map(|item| SavedQueueItem {
                task: item.task,
                options: TransferOptions {
                    // The user may have changed it meanwhile.
                    speed_limit_bps: item.snapshot.speed_limit_bps,
                    ..item.options
                },
                paused: item.snapshot.paused,
                begun: item.begun,
            })
            .collect()
    }

    /// Goes on with an item that was saved by an earlier run of the program. If it was begun, what is
    /// done already is found out, see [`TransferRest::of_earlier_run`]. Otherwise it is an item like
    /// any other, whose targets are not its own. `fs` has to be connected to the same server as the same user.
    pub fn enqueue_saved(
        &self,
        fs: Arc<dyn RemoteFileSystem>,
        item: SavedQueueItem,
        batch: &TransferBatch,
    ) -> Uuid {
        let job = PendingJob {
            fs,
            task: item.task,
            options: item.options,
            batch: batch.clone(),
            rest: if item.begun {
                TransferRest::of_earlier_run()
            } else {
                TransferRest::default()
            },
        };
        self.add(job, item.paused, item.begun)
    }

    /// All files that a directory transfer has not transferred when it failed, with the reasons. The
    /// error of the item names only the first ones.
    pub fn failed_files(&self, id: Uuid) -> Vec<(String, String)> {
        let items = self.shared.items.lock().expect("items lock");
        let index = self.shared.index.lock().expect("index lock").get(&id).copied();
        index
            .and_then(|i| items.get(i))
            .map(|st| st.failed_files.clone())
            .unwrap_or_default()
    }

    /// How many files the item has transferred since it was last started. A file that was skipped
    /// does not count, and neither does a deletion. `None` as long as the item has not ended, and
    /// when it is not known because of the error that it has ended with.
    pub fn files_transferred(&self, id: Uuid) -> Option<u64> {
        let items = self.shared.items.lock().expect("items lock");
        let index = self.shared.index.lock().expect("index lock").get(&id).copied();
        index.and_then(|i| items.get(i))?.files_transferred
    }

    /// Goes on with an item of a queue that was closed. `fs` has to be connected to the same server
    /// as the same user.
    pub fn enqueue_unfinished(
        &self,
        fs: Arc<dyn RemoteFileSystem>,
        item: UnfinishedItem,
        batch: &TransferBatch,
    ) -> Uuid {
        let job = PendingJob {
            fs,
            task: item.task,
            options: item.options,
            batch: batch.clone(),
            rest: item.rest,
        };
        self.add(job, false, item.begun)
    }

    pub fn snapshot(&self) -> Vec<QueueItemSnapshot> {
        self.shared
            .items
            .lock()
            .expect("items lock")
            .iter()
            .map(|i| i.snapshot.clone())
            .collect()
    }

    pub fn cancel_item(&self, id: Uuid) {
        let mut items = self.shared.items.lock().expect("items lock");
        let idx = self
            .shared
            .index
            .lock()
            .expect("index lock")
            .get(&id)
            .copied();
        if let Some(st) = idx.and_then(|i| items.get_mut(i)) {
            st.cancel.cancel();
            if st.snapshot.status == TransferStatus::Pending {
                st.pending_job = None;
                st.snapshot.status = TransferStatus::Cancelled;
                if let Some(tx) = &self.shared.event_tx {
                    let _ = tx.send(st.snapshot.clone());
                }
            }
        }
    }

    /// Tries again what has failed or was cancelled. Of a directory only what was not transferred,
    /// so that nothing is asked about files that are done.
    pub fn retry_item(&self, id: Uuid) -> bool {
        let snapshot = {
            let mut items = self.shared.items.lock().expect("items lock");
            let Some(i) = self
                .shared
                .index
                .lock()
                .expect("index lock")
                .get(&id)
                .copied()
            else {
                return false;
            };
            let Some(st) = items.get_mut(i) else {
                return false;
            };
            if !matches!(
                st.snapshot.status,
                TransferStatus::Failed | TransferStatus::Cancelled
            ) {
                return false;
            }
            let Some(job) = st.retry_job.clone() else {
                return false;
            };
            st.snapshot.status = TransferStatus::Pending;
            st.snapshot.bytes_transferred = 0;
            st.snapshot.speed_bps = 0;
            st.snapshot.eta_secs = None;
            st.snapshot.error = None;
            st.snapshot.reconnecting = None;
            st.failed_files.clear();
            st.files_transferred = None;
            st.snapshot.paused = false;
            st.item_paused.store(false, Ordering::SeqCst);
            st.cancel = CancellationToken::new();
            let mut job = job;
            job.batch = TransferBatch::new();
            st.pending_job = Some(job);
            sync_pending_priorities(&mut items);
            items[i].snapshot.clone()
        };

        if let Some(tx) = &self.shared.event_tx {
            let _ = tx.send(snapshot);
        }
        self.shared.notify.notify_one();
        true
    }

    pub fn move_item_up(&self, id: Uuid) -> bool {
        let updated = {
            let mut items = self.shared.items.lock().expect("items lock");
            let mut index = self.shared.index.lock().expect("index lock");
            let Some(&pos) = index.get(&id) else {
                return false;
            };
            if pos == 0 || items[pos].snapshot.status != TransferStatus::Pending {
                return false;
            }
            // Find nearest earlier pending item to swap with
            let Some(prev_pos) = (0..pos)
                .rev()
                .find(|&i| items[i].snapshot.status == TransferStatus::Pending)
            else {
                return false;
            };
            items.swap(prev_pos, pos);
            rebuild_index(&items, &mut index);
            sync_pending_priorities(&mut items);
            vec![items[prev_pos].snapshot.clone(), items[pos].snapshot.clone()]
        };
        if let Some(tx) = &self.shared.event_tx {
            for snap in updated {
                let _ = tx.send(snap);
            }
        }
        true
    }

    pub fn move_item_down(&self, id: Uuid) -> bool {
        let updated = {
            let mut items = self.shared.items.lock().expect("items lock");
            let mut index = self.shared.index.lock().expect("index lock");
            let Some(&pos) = index.get(&id) else {
                return false;
            };
            if items[pos].snapshot.status != TransferStatus::Pending {
                return false;
            }
            let Some(next_pos) = ((pos + 1)..items.len())
                .find(|&i| items[i].snapshot.status == TransferStatus::Pending)
            else {
                return false;
            };
            items.swap(pos, next_pos);
            rebuild_index(&items, &mut index);
            sync_pending_priorities(&mut items);
            vec![items[pos].snapshot.clone(), items[next_pos].snapshot.clone()]
        };
        if let Some(tx) = &self.shared.event_tx {
            for snap in updated {
                let _ = tx.send(snap);
            }
        }
        true
    }

    pub fn clear_finished(&self) {
        let mut items = self.shared.items.lock().expect("items lock");
        let mut index = self.shared.index.lock().expect("index lock");
        items.retain(|st| {
            matches!(
                st.snapshot.status,
                TransferStatus::Pending | TransferStatus::Running | TransferStatus::Paused
            )
        });
        rebuild_index(&items, &mut index);
        sync_pending_priorities(&mut items);
    }

    /// Adds an item that stands alone, see [`enqueue_in_batch`](Self::enqueue_in_batch).
    pub fn enqueue(
        &self,
        fs: Arc<dyn RemoteFileSystem>,
        task: QueueTaskKind,
        options: TransferOptions,
    ) -> Uuid {
        self.enqueue_in_batch(fs, task, options, &TransferBatch::new())
    }

    /// Adds one of more items that the user started at once. An item that is retried later leaves
    /// the batch, so it asks again.
    pub fn enqueue_in_batch(
        &self,
        fs: Arc<dyn RemoteFileSystem>,
        task: QueueTaskKind,
        options: TransferOptions,
        batch: &TransferBatch,
    ) -> Uuid {
        let job = PendingJob {
            fs,
            task,
            options,
            batch: batch.clone(),
            rest: TransferRest::default(),
        };
        self.add(job, false, false)
    }

    /// A `paused` item does not start before the user lets it go on.
    fn add(&self, job: PendingJob, paused: bool, begun: bool) -> Uuid {
        let id = Uuid::new_v4();
        let (direction, source, destination, label) = match &job.task {
            QueueTaskKind::UploadFile { local, remote } => (
                "Upload".to_string(),
                local.to_string_lossy().into_owned(),
                remote.clone(),
                local
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| remote.clone()),
            ),
            QueueTaskKind::DownloadFile { remote, local } => (
                "Download".to_string(),
                remote.clone(),
                local.to_string_lossy().into_owned(),
                local
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| remote.clone()),
            ),
            QueueTaskKind::UploadDir { local, remote } => (
                "Upload Dir".to_string(),
                local.to_string_lossy().into_owned(),
                remote.clone(),
                local
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| remote.clone()),
            ),
            QueueTaskKind::DownloadDir { remote, local } => (
                "Download Dir".to_string(),
                remote.clone(),
                local.to_string_lossy().into_owned(),
                local
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| remote.clone()),
            ),
            QueueTaskKind::MoveLocalToRemote { local, remote, .. } => (
                "Move Local->Remote".to_string(),
                local.to_string_lossy().into_owned(),
                remote.clone(),
                local
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| remote.clone()),
            ),
            QueueTaskKind::MoveRemoteToLocal { remote, local, .. } => (
                "Move Remote->Local".to_string(),
                remote.clone(),
                local.to_string_lossy().into_owned(),
                local
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| remote.clone()),
            ),
            QueueTaskKind::DeleteRemote { remote, .. } => (
                "Delete Remote".to_string(),
                remote.clone(),
                String::new(),
                remote.clone(),
            ),
            QueueTaskKind::DeleteLocal { local, .. } => (
                "Delete Local".to_string(),
                local.to_string_lossy().into_owned(),
                String::new(),
                local.to_string_lossy().into_owned(),
            ),
        };

        let cancel = CancellationToken::new();
        let initial_speed = job.options.speed_limit_bps.filter(|&v| v > 0);
        let snap = QueueItemSnapshot {
            id,
            label,
            direction,
            source,
            destination,
            bytes_transferred: 0,
            total_bytes: 0,
            speed_bps: 0,
            eta_secs: None,
            status: TransferStatus::Pending,
            error: None,
            priority: 0,
            paused,
            speed_limit_bps: initial_speed,
            reconnecting: None,
        };

        let refused = {
            let mut items = self.shared.items.lock().expect("items lock");
            let mut index = self.shared.index.lock().expect("index lock");
            let pos = items.len();
            let mut st = QueueItemState {
                snapshot: snap,
                cancel,
                item_paused: Arc::new(AtomicBool::new(paused)),
                item_speed_limit_bps: Arc::new(AtomicU64::new(initial_speed.unwrap_or(0))),
                pending_job: Some(job.clone()),
                retry_job: Some(job),
                unfinished: None,
                failed_files: Vec::new(),
                files_transferred: None,
                begun,
            };
            let closed = self.shared.closed.load(Ordering::SeqCst);
            if closed {
                st.unfinished = st.as_unfinished();
                st.pending_job = None;
                st.retry_job = None;
                st.snapshot.status = TransferStatus::Cancelled;
                st.snapshot.error = Some("the session was closed".into());
            }
            let refused = closed.then(|| st.snapshot.clone());
            items.push(st);
            index.insert(id, pos);
            sync_pending_priorities(&mut items);
            refused
        };
        if let (Some(tx), Some(snap)) = (&self.shared.event_tx, refused) {
            let _ = tx.send(snap);
        }

        self.shared.notify.notify_one();
        id
    }
}

fn rebuild_index(items: &[QueueItemState], index: &mut HashMap<Uuid, usize>) {
    index.clear();
    for (i, st) in items.iter().enumerate() {
        index.insert(st.snapshot.id, i);
    }
}

/// Keep pending item priorities strictly descending in Vec order so visual order
/// always matches execution order.
fn sync_pending_priorities(items: &mut [QueueItemState]) {
    let pending_count = items
        .iter()
        .filter(|st| st.snapshot.status == TransferStatus::Pending)
        .count();
    let mut next_prio = pending_count as i32;
    for st in items.iter_mut() {
        if st.snapshot.status == TransferStatus::Pending {
            st.snapshot.priority = next_prio;
            next_prio -= 1;
        }
    }
}

#[allow(clippy::type_complexity)]
fn pick_next_pending(
    shared: &QueueShared,
) -> Option<(
    Uuid,
    CancellationToken,
    Arc<AtomicBool>,
    Arc<AtomicU64>,
    PendingJob,
)> {
    if shared.paused.load(Ordering::SeqCst) {
        return None;
    }
    let mut items = shared.items.lock().expect("items lock");
    let idx = items.iter().position(|st| {
        st.snapshot.status == TransferStatus::Pending
            && st.pending_job.is_some()
            && !st.cancel.is_cancelled()
            && !st.item_paused.load(Ordering::SeqCst)
    })?;
    let st = &mut items[idx];
    let job = st.pending_job.take()?;
    st.snapshot.status = TransferStatus::Running;
    st.begun = true;
    let id = st.snapshot.id;
    let cancel = st.cancel.clone();
    let item_paused = Arc::clone(&st.item_paused);
    let item_speed = Arc::clone(&st.item_speed_limit_bps);
    let snap = st.snapshot.clone();
    sync_pending_priorities(&mut items);
    // While still locked, so that `close_and_wait` does not miss it.
    shared.active_count.fetch_add(1, Ordering::SeqCst);
    drop(items);
    if let Some(tx) = &shared.event_tx {
        let _ = tx.send(snap);
    }
    Some((id, cancel, item_paused, item_speed, job))
}

async fn scheduler_loop(shared: Arc<QueueShared>, shutdown: CancellationToken) {
    loop {
        while !shared.paused.load(Ordering::SeqCst)
            && shared.active_count.load(Ordering::SeqCst)
                < shared.max_concurrent.load(Ordering::SeqCst)
        {
            let Some((id, cancel, item_paused, item_speed, job)) = pick_next_pending(&shared)
            else {
                break;
            };
            let shared_worker = Arc::clone(&shared);
            tokio::spawn(async move {
                run_job(
                    shared_worker,
                    id,
                    cancel,
                    item_paused,
                    item_speed,
                    job,
                    false,
                )
                .await;
            });
        }

        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = shared.notify.notified() => {}
            _ = shared.sessions.close_unneeded() => {}
        }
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

async fn run_job(
    shared: Arc<QueueShared>,
    id: Uuid,
    cancel: CancellationToken,
    item_paused: Arc<AtomicBool>,
    item_speed_limit_bps: Arc<AtomicU64>,
    job: PendingJob,
    bypass_global_pause: bool,
) {
    let PendingJob {
        fs,
        task,
        options,
        batch,
        rest,
    } = job;
    let overwrite_prompt = shared
        .overwrite_prompt
        .lock()
        .expect("overwrite_prompt lock")
        .clone();
    let recycle_overwritten = shared.recycle_overwritten.lock().expect("recycle lock").clone();
    let hooks = TransferHooks {
        pause: if bypass_global_pause {
            None
        } else {
            Some(Arc::clone(&shared.paused))
        },
        secondary_pause: Some(Arc::clone(&item_paused)),
        speed_limit_override: Some(Arc::clone(&item_speed_limit_bps)),
        overwrite_prompt,
        rest: Some(rest),
        recycle_overwritten,
        ..batch.hooks()
    };
    let is_dir_task = is_dir_task(&task);

    let (ptx, mut prx) = mpsc::unbounded_channel::<TransferProgress>();
    let shared_p = Arc::clone(&shared);
    let progress_task = tokio::spawn(async move {
        let mut per_file_bytes: HashMap<Uuid, u64> = HashMap::new();
        let mut per_file_totals: HashMap<Uuid, u64> = HashMap::new();
        let mut aggregate_bytes: u64 = 0;
        let mut aggregate_total: u64 = 0;

        while let Some(p) = prx.recv().await {
            let (bytes_transferred, total_bytes) = if is_dir_task {
                // Both can become smaller when a file is started again.
                let prev_b = per_file_bytes.insert(p.item_id, p.bytes_transferred);
                aggregate_bytes =
                    (aggregate_bytes - prev_b.unwrap_or(0)).saturating_add(p.bytes_transferred);
                let prev_t = per_file_totals.insert(p.item_id, p.total_bytes);
                aggregate_total =
                    (aggregate_total - prev_t.unwrap_or(0)).saturating_add(p.total_bytes);
                (aggregate_bytes, aggregate_total.max(aggregate_bytes))
            } else {
                (p.bytes_transferred, p.total_bytes)
            };

            let updated = {
                let mut guard = shared_p.items.lock().expect("items lock");
                let idx = shared_p.index.lock().expect("index lock").get(&id).copied();
                if let Some(st) = idx.and_then(|i| guard.get_mut(i)) {
                    st.snapshot.bytes_transferred = bytes_transferred;
                    st.snapshot.total_bytes = total_bytes;
                    st.snapshot.speed_bps = p.speed_bps;
                    st.snapshot.eta_secs = p.eta_secs;
                    st.snapshot.reconnecting.clone_from(&p.reconnecting);
                    // Keep terminal status transitions owned by `run_job` so post-transfer steps
                    // (e.g. Move source deletion) finish before `Completed` is emitted once.
                    if matches!(p.status, TransferStatus::Running | TransferStatus::Paused) {
                        st.snapshot.status = p.status;
                    }
                    if p.error.is_some() {
                        st.snapshot.error = p.error.clone();
                    }
                    Some(st.snapshot.clone())
                } else {
                    None
                }
            };
            if let (Some(tx), Some(s)) = (&shared_p.event_tx, updated) {
                let _ = tx.send(s);
            }
        }
    });

    let result = if cancel.is_cancelled() {
        // Before it could start, so what was left before is left still.
        Err(CoreError::Cancelled)
    } else {
        run_task(&shared.sessions, &fs, &task, &options, id, &ptx, &cancel, hooks).await
    };
    // The connection must not be kept by an item that has ended.
    drop(fs);

    drop(ptx);
    let _ = progress_task.await;

    {
        let mut items = shared.items.lock().expect("items lock");
        let idx = shared.index.lock().expect("index lock").get(&id).copied();
        if let Some(st) = idx.and_then(|i| items.get_mut(i)) {
            match &result {
                Ok(files) => st.files_transferred = Some(*files),
                Err(CoreError::SomeFilesFailed {
                    transferred,
                    failed,
                }) => {
                    st.files_transferred = Some(*transferred);
                    st.failed_files.clone_from(failed);
                }
                Err(_) => {}
            }
        }
    }
    match result {
        Ok(_) => update_status(&shared, id, TransferStatus::Completed, None),
        Err(CoreError::Cancelled) => {
            // It may have told what the user has to know nevertheless.
            let note = shared.items.lock().expect("items lock").iter().find_map(|st| {
                let is_it = st.snapshot.id == id;
                is_it.then(|| st.snapshot.error.clone()).flatten()
            });
            update_status(&shared, id, TransferStatus::Cancelled, note);
        }
        Err(e) => update_status(&shared, id, TransferStatus::Failed, Some(e.to_string())),
    }

    shared.active_count.fetch_sub(1, Ordering::SeqCst);
    shared.job_done.notify_waiters();
    shared.notify.notify_one();
}

/// Performs the task over a session of its own if `fs` can do only one thing at a time, so that
/// `fs` can be used meanwhile. Returns the number of transferred files.
#[allow(clippy::too_many_arguments)]
async fn run_task(
    sessions: &Arc<TransferSessions>,
    fs: &Arc<dyn RemoteFileSystem>,
    task: &QueueTaskKind,
    options: &TransferOptions,
    id: Uuid,
    ptx: &mpsc::UnboundedSender<TransferProgress>,
    cancel: &CancellationToken,
    hooks: TransferHooks,
) -> CoreResult<u64> {
    // Boxed, because it is large and the stack of a thread may be small.
    if let QueueTaskKind::DeleteLocal { .. } = task {
        let work = perform_task(fs, task.clone(), options, id, ptx, cancel, hooks);
        return Box::pin(work).await;
    }
    loop {
        let mut lease = sessions.lease(fs, cancel).await?;
        let hooks = hooks.clone();
        let work = perform_task(lease.session(), task.clone(), options, id, ptx, cancel, hooks);
        let result = Box::pin(work).await;
        match result {
            // The memory of the item lets it go on from where it was.
            Err(error) if lease.give_up_if_lost(&error) => {}
            result => return result,
        }
    }
}

async fn perform_task(
    fs: &Arc<dyn RemoteFileSystem>,
    task: QueueTaskKind,
    options: &TransferOptions,
    id: Uuid,
    ptx: &mpsc::UnboundedSender<TransferProgress>,
    cancel: &CancellationToken,
    hooks: TransferHooks,
) -> CoreResult<u64> {
    let (tx, token) = (Some(ptx), cancel.clone());
    let rest = hooks.rest.as_ref();
    if let Some(remaining) = rest.and_then(TransferRest::take_remaining) {
        let fs = Arc::clone(fs);
        let summary =
            TransferEngine::continue_transfer(fs, remaining, options, id, tx, token, hooks).await?;
        // Of a file that was moved, perhaps only the source was left to be deleted.
        let is_moved = !is_dir_task(&task) && summary.skipped == 0;
        return Ok(summary.files_transferred.max(u64::from(is_moved)));
    }
    let count = |outcome| u64::from(outcome != FileTransferOutcome::Skipped);
    let files = match task {
        QueueTaskKind::UploadFile { local, remote } => {
            TransferEngine::upload_file_with_hooks(
                fs.as_ref(),
                &local,
                &remote,
                options,
                id,
                tx,
                token,
                hooks,
            )
            .await
            .map(count)?
        }
        QueueTaskKind::DownloadFile { remote, local } => {
            TransferEngine::download_file_with_hooks(
                fs.as_ref(),
                &remote,
                &local,
                options,
                id,
                tx,
                token,
                hooks,
            )
            .await
            .map(count)?
        }
        QueueTaskKind::UploadDir { local, remote } => {
            TransferEngine::upload_dir_recursive_with_hooks(
                fs.clone(),
                &local,
                &remote,
                options,
                tx,
                token,
                hooks,
            )
            .await?
            .files_transferred
        }
        QueueTaskKind::DownloadDir { remote, local } => {
            TransferEngine::download_dir_recursive_with_hooks(
                fs.clone(),
                &remote,
                &local,
                options,
                tx,
                token,
                hooks,
            )
            .await?
            .files_transferred
        }
        QueueTaskKind::MoveLocalToRemote {
            local,
            remote,
            is_dir: true,
        } => {
            TransferEngine::move_dir_local_to_remote_with_hooks(
                fs.clone(),
                &local,
                &remote,
                options,
                tx,
                token,
                hooks,
            )
            .await?
            .files_transferred
        }
        QueueTaskKind::MoveLocalToRemote { local, remote, .. } => {
            TransferEngine::move_file_local_to_remote_with_hooks(
                fs.as_ref(),
                &local,
                &remote,
                options,
                id,
                tx,
                token,
                hooks,
            )
            .await
            .map(count)?
        }
        QueueTaskKind::MoveRemoteToLocal {
            remote,
            local,
            is_dir: true,
        } => {
            TransferEngine::move_dir_remote_to_local_with_hooks(
                fs.clone(),
                &remote,
                &local,
                options,
                tx,
                token,
                hooks,
            )
            .await?
            .files_transferred
        }
        QueueTaskKind::MoveRemoteToLocal { remote, local, .. } => {
            TransferEngine::move_file_remote_to_local_with_hooks(
                fs.as_ref(),
                &remote,
                &local,
                options,
                id,
                tx,
                token,
                hooks,
            )
            .await
            .map(count)?
        }
        QueueTaskKind::DeleteRemote { remote, is_dir } => {
            let deletion = if is_dir {
                fs.remove_dir(&remote, true)
            } else {
                fs.remove_file(&remote)
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(CoreError::Cancelled),
                result = deletion => result?,
            }
            0
        }
        QueueTaskKind::DeleteLocal { local, is_dir } => {
            if is_dir {
                tokio::fs::remove_dir_all(&local).await?;
            } else {
                tokio::fs::remove_file(&local).await?;
            }
            0
        }
    };
    Ok(files)
}

fn update_status(
    shared: &QueueShared,
    id: Uuid,
    status: TransferStatus,
    error: Option<String>,
) {
    let updated = {
        let mut guard = shared.items.lock().expect("items lock");
        let idx = shared.index.lock().expect("index lock").get(&id).copied();
        if let Some(st) = idx.and_then(|i| guard.get_mut(i)) {
            st.snapshot.status = status;
            st.snapshot.error = error;
            st.snapshot.reconnecting = None;
            if status == TransferStatus::Completed {
                st.retry_job = None;
                st.unfinished = None;
            }
            Some(st.snapshot.clone())
        } else {
            None
        }
    };
    if let (Some(tx), Some(s)) = (&shared.event_tx, updated) {
        let _ = tx.send(s);
    }
}

#[allow(dead_code)]
fn _direction_label(d: TransferDirection) -> &'static str {
    match d {
        TransferDirection::Upload => "Upload",
        TransferDirection::Download => "Download",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::LocalFileSystem;

    #[tokio::test]
    async fn queue_executes_upload_and_completes() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.txt");
        let dst = dir.path().join("b.txt");
        std::fs::write(&src, b"queued payload").unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let queue = TransferQueue::new(2, Some(tx));
        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(dir.path()));

        let id = queue.enqueue(
            fs,
            QueueTaskKind::UploadFile {
                local: src,
                remote: dst.to_string_lossy().into_owned(),
            },
            TransferOptions::default(),
        );

        let mut done = false;
        while let Some(ev) = rx.recv().await {
            if ev.id == id && ev.status == TransferStatus::Completed {
                done = true;
                break;
            }
        }
        assert!(done);
        assert_eq!(std::fs::read(&dst).unwrap(), b"queued payload");
    }

    #[tokio::test]
    async fn queue_move_local_to_remote_and_back_deletes_source() {
        let dir = tempfile::tempdir().unwrap();
        let local_src = dir.path().join("move_me.txt");
        let remote_dst = dir.path().join("moved_remote.txt");
        let local_back = dir.path().join("moved_back.txt");
        std::fs::write(&local_src, b"move payload").unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let queue = TransferQueue::new(1, Some(tx));
        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(dir.path()));

        let id1 = queue.enqueue(
            fs.clone(),
            QueueTaskKind::MoveLocalToRemote {
                local: local_src.clone(),
                remote: remote_dst.to_string_lossy().into_owned(),
                is_dir: false,
            },
            TransferOptions::default(),
        );
        while let Some(ev) = rx.recv().await {
            if ev.id == id1 && ev.status == TransferStatus::Completed {
                break;
            }
        }
        assert!(!local_src.exists());
        assert_eq!(std::fs::read(&remote_dst).unwrap(), b"move payload");

        let id2 = queue.enqueue(
            fs,
            QueueTaskKind::MoveRemoteToLocal {
                remote: remote_dst.to_string_lossy().into_owned(),
                local: local_back.clone(),
                is_dir: false,
            },
            TransferOptions::default(),
        );
        while let Some(ev) = rx.recv().await {
            if ev.id == id2 && ev.status == TransferStatus::Completed {
                break;
            }
        }
        assert!(!remote_dst.exists());
        assert_eq!(std::fs::read(&local_back).unwrap(), b"move payload");
    }

    #[tokio::test]
    async fn queue_priority_reorder_runs_promoted_item_first() {
        let dir = tempfile::tempdir().unwrap();
        let f1 = dir.path().join("first.txt");
        let f2 = dir.path().join("second.txt");
        std::fs::write(&f1, b"1").unwrap();
        std::fs::write(&f2, b"2").unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let queue = TransferQueue::new(1, Some(tx));
        queue.set_paused(true);
        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(dir.path()));

        let id1 = queue.enqueue(
            fs.clone(),
            QueueTaskKind::UploadFile {
                local: f1,
                remote: dir.path().join("out1.txt").to_string_lossy().into_owned(),
            },
            TransferOptions::default(),
        );
        let id2 = queue.enqueue(
            fs,
            QueueTaskKind::UploadFile {
                local: f2,
                remote: dir.path().join("out2.txt").to_string_lossy().into_owned(),
            },
            TransferOptions::default(),
        );

        assert!(queue.move_item_up(id2));
        let snap = queue.snapshot();
        assert_eq!(snap[0].id, id2);
        assert_eq!(snap[1].id, id1);

        queue.set_paused(false);
        let mut completed_order = Vec::new();
        while let Some(ev) = rx.recv().await {
            if ev.status == TransferStatus::Completed {
                completed_order.push(ev.id);
                if completed_order.len() == 2 {
                    break;
                }
            }
        }
        assert_eq!(completed_order, vec![id2, id1]);
    }

    #[tokio::test]
    async fn queue_retries_cancelled_item() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("retry_src.txt");
        let dst = dir.path().join("retry_dst.txt");
        std::fs::write(&src, b"retry payload").unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let queue = TransferQueue::new(1, Some(tx));
        queue.set_paused(true);
        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(dir.path()));

        let id = queue.enqueue(
            fs,
            QueueTaskKind::UploadFile {
                local: src,
                remote: dst.to_string_lossy().into_owned(),
            },
            TransferOptions::default(),
        );

        queue.cancel_item(id);
        let snap = queue.snapshot();
        assert_eq!(snap[0].status, TransferStatus::Cancelled);
        assert!(!dst.exists());

        assert!(queue.retry_item(id));
        assert!(!queue.retry_item(id)); // already Pending
        let snap = queue.snapshot();
        assert_eq!(snap[0].status, TransferStatus::Pending);

        queue.set_paused(false);
        let mut completed = false;
        while let Some(ev) = rx.recv().await {
            if ev.id == id && ev.status == TransferStatus::Completed {
                completed = true;
                break;
            }
        }
        assert!(completed);
        assert_eq!(std::fs::read(&dst).unwrap(), b"retry payload");
        assert!(!queue.retry_item(id)); // retry_job cleared on Completed
    }

    #[tokio::test]
    async fn queue_move_skip_preserves_source_file() {
        use crate::transfer::OverwritePolicy;

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.txt");
        let dst = dir.path().join("dst.txt");
        std::fs::write(&src, b"source-keep").unwrap();
        std::fs::write(&dst, b"existing-dst").unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let queue = TransferQueue::new(1, Some(tx));
        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(dir.path()));

        let opts = TransferOptions {
            overwrite: OverwritePolicy::Skip,
            ..Default::default()
        };
        let id = queue.enqueue(
            fs,
            QueueTaskKind::MoveLocalToRemote {
                local: src.clone(),
                remote: dst.to_string_lossy().into_owned(),
                is_dir: false,
            },
            opts,
        );

        while let Some(ev) = rx.recv().await {
            if ev.id == id && ev.status == TransferStatus::Completed {
                break;
            }
        }
        // Because the file was skipped, source MUST NOT be deleted!
        assert!(src.exists());
        assert_eq!(std::fs::read(&src).unwrap(), b"source-keep");
        assert_eq!(std::fs::read(&dst).unwrap(), b"existing-dst");
    }

    /// Queue whose items all replace existing files, and which answers every question by `choice`
    /// after a while.
    struct Asking {
        dir: tempfile::TempDir,
        queue: TransferQueue,
        asked: Arc<Mutex<Vec<String>>>,
        fs: Arc<dyn RemoteFileSystem>,
    }

    impl Asking {
        fn new(choice: crate::transfer::OverwriteChoice) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let queue = TransferQueue::new(3, None);
            queue.set_paused(true);
            let asked: Arc<Mutex<Vec<String>>> = Arc::default();
            let list = Arc::clone(&asked);
            queue.set_overwrite_prompt(Some(Arc::new(move |query| {
                list.lock().unwrap().push(query.source_path);
                Box::pin(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    choice
                })
            })));
            let fs = Arc::new(LocalFileSystem::new(dir.path()));
            Self {
                dir,
                queue,
                asked,
                fs,
            }
        }

        fn add(&self, name: &str, batch: Option<&TransferBatch>) -> Uuid {
            let (local, remote) = (self.dir.path().join(name), self.target(name));
            std::fs::write(&local, b"new").unwrap();
            std::fs::write(&remote, b"old").unwrap();
            let task = QueueTaskKind::UploadFile {
                local,
                remote: remote.to_string_lossy().into_owned(),
            };
            let options = TransferOptions {
                overwrite: OverwritePolicy::Ask,
                ..Default::default()
            };
            match batch {
                Some(batch) => {
                    self.queue
                        .enqueue_in_batch(Arc::clone(&self.fs), task, options, batch)
                }
                None => self.queue.enqueue(Arc::clone(&self.fs), task, options),
            }
        }

        fn target(&self, name: &str) -> PathBuf {
            self.dir.path().join(format!("{name}.target"))
        }

        /// How many questions there were until everything is done.
        async fn questions(&self) -> usize {
            self.queue.set_paused(false);
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                while self
                    .queue
                    .snapshot()
                    .iter()
                    .any(|item| item.status != TransferStatus::Completed)
                {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            self.queue.set_paused(true);
            std::mem::take(&mut *self.asked.lock().unwrap()).len()
        }
    }

    #[tokio::test]
    async fn answer_for_all_holds_only_for_its_batch() {
        use crate::transfer::OverwriteChoice;
        for (choice, expected) in [
            (OverwriteChoice::OverwriteAll, "new"),
            (OverwriteChoice::SkipAll, "old"),
        ] {
            let queue = Asking::new(choice);
            let (first, second) = (TransferBatch::new(), TransferBatch::new());
            // They run at once, but only one of them asks.
            for name in ["a", "b", "c", "d"] {
                queue.add(name, Some(&first));
            }
            assert_eq!(queue.questions().await, 1);
            for name in ["a", "b", "c", "d"] {
                let target = std::fs::read(queue.target(name)).unwrap();
                assert_eq!(target, expected.as_bytes());
            }

            // Everything else is asked about, although the queue is not empty.
            queue.add("e", Some(&first));
            queue.add("f", Some(&second));
            queue.add("g", Some(&second));
            queue.add("h", None);
            queue.add("i", None);
            assert_eq!(queue.questions().await, 3);
        }

        // Without "all", every item is asked about.
        let queue = Asking::new(OverwriteChoice::Overwrite);
        let batch = TransferBatch::new();
        queue.add("a", Some(&batch));
        queue.add("b", Some(&batch));
        assert_eq!(queue.questions().await, 2);
    }

    #[tokio::test]
    async fn cancelled_item_does_not_ask_when_its_turn_comes() {
        use crate::transfer::OverwriteChoice;
        let queue = Asking::new(OverwriteChoice::Overwrite);
        let batch = TransferBatch::new();
        let ids = [queue.add("a", Some(&batch)), queue.add("b", Some(&batch))];
        queue.queue.set_paused(false);
        let done = |item: &QueueItemSnapshot| {
            matches!(item.status, TransferStatus::Completed | TransferStatus::Cancelled)
        };
        let waiting = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            let wait = std::time::Duration::from_millis(5);
            while queue.asked.lock().unwrap().is_empty() {
                tokio::time::sleep(wait).await;
            }
            let waiting = usize::from(queue.asked.lock().unwrap()[0].ends_with('a'));
            queue.queue.cancel_item(ids[waiting]);
            while !queue.queue.snapshot().iter().all(done) {
                tokio::time::sleep(wait).await;
            }
            waiting
        })
        .await
        .unwrap();
        assert_eq!(queue.queue.snapshot()[waiting].status, TransferStatus::Cancelled);
        assert_eq!(queue.asked.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn queue_reorder_three_items_matches_visual_order() {
        let dir = tempfile::tempdir().unwrap();
        let f1 = dir.path().join("a.txt");
        let f2 = dir.path().join("b.txt");
        let f3 = dir.path().join("c.txt");
        std::fs::write(&f1, b"1").unwrap();
        std::fs::write(&f2, b"2").unwrap();
        std::fs::write(&f3, b"3").unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let queue = TransferQueue::new(1, Some(tx));
        queue.set_paused(true);
        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(dir.path()));

        let id1 = queue.enqueue(
            fs.clone(),
            QueueTaskKind::UploadFile {
                local: f1,
                remote: dir.path().join("out_a.txt").to_string_lossy().into_owned(),
            },
            TransferOptions::default(),
        );
        let id2 = queue.enqueue(
            fs.clone(),
            QueueTaskKind::UploadFile {
                local: f2,
                remote: dir.path().join("out_b.txt").to_string_lossy().into_owned(),
            },
            TransferOptions::default(),
        );
        let id3 = queue.enqueue(
            fs,
            QueueTaskKind::UploadFile {
                local: f3,
                remote: dir.path().join("out_c.txt").to_string_lossy().into_owned(),
            },
            TransferOptions::default(),
        );

        // Move item 3 up once: visual order is [id1, id3, id2]
        assert!(queue.move_item_up(id3));
        let snap = queue.snapshot();
        assert_eq!(
            snap.iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![id1, id3, id2]
        );

        queue.set_paused(false);
        let mut completed_order = Vec::new();
        while let Some(ev) = rx.recv().await {
            if ev.status == TransferStatus::Completed {
                completed_order.push(ev.id);
                if completed_order.len() == 3 {
                    break;
                }
            }
        }
        assert_eq!(completed_order, vec![id1, id3, id2]);
    }

    #[tokio::test]
    async fn queue_per_item_pause_speed_top_bottom_and_execute_now() {
        let dir = tempfile::tempdir().unwrap();
        let f1 = dir.path().join("q1.txt");
        let f2 = dir.path().join("q2.txt");
        let f3 = dir.path().join("q3.txt");
        std::fs::write(&f1, b"one").unwrap();
        std::fs::write(&f2, b"two").unwrap();
        std::fs::write(&f3, b"three").unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let queue = TransferQueue::new(1, Some(tx));
        queue.set_max_concurrent(32);
        assert_eq!(queue.max_concurrent(), 16);
        queue.set_max_concurrent(0);
        assert_eq!(queue.max_concurrent(), 1);
        queue.set_paused(true);

        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(dir.path()));
        let id1 = queue.enqueue(
            fs.clone(),
            QueueTaskKind::UploadFile {
                local: f1,
                remote: dir.path().join("o1.txt").to_string_lossy().into_owned(),
            },
            TransferOptions::default(),
        );
        let id2 = queue.enqueue(
            fs.clone(),
            QueueTaskKind::UploadFile {
                local: f2,
                remote: dir.path().join("o2.txt").to_string_lossy().into_owned(),
            },
            TransferOptions::default(),
        );
        let id3 = queue.enqueue(
            fs,
            QueueTaskKind::UploadFile {
                local: f3,
                remote: dir.path().join("o3.txt").to_string_lossy().into_owned(),
            },
            TransferOptions::default(),
        );

        // Top / bottom ordering
        assert!(queue.move_item_to_top(id3));
        assert_eq!(
            queue.snapshot().iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![id3, id1, id2]
        );
        assert!(queue.move_item_to_bottom(id3));
        assert_eq!(
            queue.snapshot().iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![id1, id2, id3]
        );

        // Per-item speed limit & per-item pause
        assert!(queue.set_item_speed_limit(id2, Some(64 * 1024)));
        assert!(queue.set_item_paused(id1, true));
        let snap = queue.snapshot();
        assert!(snap.iter().find(|s| s.id == id1).unwrap().paused);
        assert_eq!(
            snap.iter().find(|s| s.id == id2).unwrap().speed_limit_bps,
            Some(64 * 1024)
        );

        // Execute id3 immediately even while global queue is paused
        assert!(queue.execute_item_now(id3));
        while let Some(ev) = rx.recv().await {
            if ev.id == id3 && ev.status == TransferStatus::Completed {
                break;
            }
        }
        assert_eq!(std::fs::read(dir.path().join("o3.txt")).unwrap(), b"three");

        // Unpause global queue: id2 runs while id1 remains individually paused
        queue.set_paused(false);
        while let Some(ev) = rx.recv().await {
            if ev.id == id2 && ev.status == TransferStatus::Completed {
                break;
            }
        }
        assert!(!dir.path().join("o1.txt").exists());

        // Unpause id1 and let it finish
        assert!(queue.set_item_paused(id1, false));
        while let Some(ev) = rx.recv().await {
            if ev.id == id1 && ev.status == TransferStatus::Completed {
                break;
            }
        }
        assert_eq!(std::fs::read(dir.path().join("o1.txt")).unwrap(), b"one");
    }

    use crate::fs::mem::MemFs;
    use crate::fs::RepeatPolicy;
    use crate::transfer::hooked::HookedFs;
    use crate::transfer::OverwriteChoice;

    const LIMIT: Duration = Duration::from_secs(20);

    async fn until(condition: impl Fn() -> bool) {
        tokio::time::timeout(LIMIT, async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the condition in time");
    }

    fn upload_dir(local: &std::path::Path, remote: &str) -> QueueTaskKind {
        QueueTaskKind::UploadDir {
            local: local.to_path_buf(),
            remote: remote.into(),
        }
    }

    #[tokio::test]
    async fn retry_takes_only_the_files_that_failed() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        let refuses = Arc::new(AtomicBool::new(true));
        let r = Arc::clone(&refuses);
        let fs = Arc::new(HookedFs::new(move |operation, path| {
            let refused = r.load(Ordering::SeqCst) && (operation, path) == ("open_write", "/dst/b");
            Box::pin(std::future::ready(if refused {
                Err(CoreError::PermissionDenied("simulated".into()))
            } else {
                Ok(())
            }))
        }));
        let queue = TransferQueue::new(1, None);
        queue.set_overwrite_prompt(Some(Arc::new(|query| panic!("{query:?}"))));
        let options = TransferOptions {
            overwrite: OverwritePolicy::Ask,
            ..Default::default()
        };
        let id = queue.enqueue(fs.clone(), upload_dir(dir.path(), "/dst"), options);
        let status = || queue.snapshot()[0].status;
        until(|| is_finished(status())).await;
        assert_eq!(status(), TransferStatus::Failed);
        let error = queue.snapshot()[0].error.clone().unwrap();
        assert!(error.contains("1 item(s) failed, 2 file(s)") && error.contains("simulated"), "{error}");
        assert_eq!(queue.unfinished_count(), 0);
        let failed = queue.failed_files(id);
        assert!(failed.len() == 1 && failed[0].0.ends_with('b'), "{failed:?}");

        fs.fs.take_writes();
        refuses.store(false, Ordering::SeqCst);
        assert!(queue.retry_item(id));
        until(|| is_finished(status())).await;
        assert_eq!(status(), TransferStatus::Completed);
        assert_eq!(fs.fs.take_writes(), [("/dst/b".to_string(), 0)]);
        assert!(queue.snapshot()[0].error.is_none());
    }

    #[tokio::test]
    async fn closed_queue_stops_everything_and_gives_up_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let content = vec![7u8; 400_000];
        for name in ["asks", "waits", "paused"] {
            std::fs::write(dir.path().join(name), &content).unwrap();
        }
        let mut fs = MemFs::new();
        fs.repeat_policy = RepeatPolicy::Times(1000);
        fs.file("/asks", b"theirs");
        // The second transfer never gets its connection back.
        fs.lose_connection_after(Some(150_000), None);
        let fs = Arc::new(fs);
        let queue = TransferQueue::new(2, None);
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        queue.set_overwrite_prompt(Some(Arc::new(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        })));
        let add = |name: &str| {
            let task = QueueTaskKind::UploadFile {
                local: dir.path().join(name),
                remote: format!("/{name}"),
            };
            let options = TransferOptions {
                overwrite: OverwritePolicy::Ask,
                ..Default::default()
            };
            queue.enqueue(fs.clone(), task, options)
        };
        let ids = [add("asks"), add("waits"), add("paused")];
        assert!(queue.set_item_paused(ids[2], true));
        until(|| {
            asked.load(Ordering::SeqCst) == 1 && queue.snapshot()[1].reconnecting.is_some()
        })
        .await;
        assert_eq!(queue.unfinished_count(), 3);
        assert_eq!(queue.unfinished_items().len(), 3);

        let left = queue.close_and_wait(LIMIT).await;
        assert!(queue.is_closed());
        let names: Vec<_> = left.iter().map(|item| item.snapshot.destination.as_str()).collect();
        assert_eq!(names, ["/asks", "/waits", "/paused"]);
        let cancelled = |item: &QueueItemSnapshot| item.status == TransferStatus::Cancelled;
        assert!(queue.snapshot().iter().all(cancelled));
        assert_eq!(queue.unfinished_count(), 0);
        // Nobody needs the connection any more.
        assert_eq!(Arc::strong_count(&fs), 1);

        // Nothing starts again, whatever is asked for.
        fs.lose_connection_after(None, None);
        fs.take_writes();
        assert!(!queue.retry_item(ids[1]));
        assert!(!queue.execute_item_now(ids[2]));
        assert!(!queue.set_item_paused(ids[2], false));
        add("waits");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(fs.take_writes().is_empty());
        assert!(queue.snapshot().iter().all(cancelled));
        assert_eq!(queue.unfinished_items().len(), 4);

        // They go on over another connection from where they were.
        let queue = TransferQueue::new(1, None);
        queue.set_overwrite_prompt(Some(Arc::new(|_| {
            Box::pin(std::future::ready(OverwriteChoice::Overwrite))
        })));
        let batch = TransferBatch::new();
        for item in left {
            queue.enqueue_unfinished(fs.clone(), item, &batch);
        }
        let done = |item: &QueueItemSnapshot| item.status == TransferStatus::Completed;
        until(|| queue.snapshot().iter().all(done)).await;
        let part = |name: &str, offset| (format!("/{name}.filepart"), offset);
        assert_eq!(
            fs.take_writes(),
            [part("asks", 0), part("waits", 150_000), part("paused", 0)]
        );
        for name in ["/asks", "/waits", "/paused"] {
            assert_eq!(fs.data(name).unwrap(), content);
        }
    }

    #[tokio::test]
    async fn unfinished_directory_goes_on_with_what_is_left() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(dir.path().join(name), vec![7u8; 200_000]).unwrap();
        }
        let mut fs = MemFs::new();
        fs.repeat_policy = RepeatPolicy::Times(1000);
        // In the middle of the second file.
        fs.lose_connection_after(Some(300_000), None);
        let fs = Arc::new(fs);
        let queue = TransferQueue::new(1, None);
        let options = TransferOptions::default();
        queue.enqueue(fs.clone(), upload_dir(dir.path(), "/dst"), options);
        until(|| queue.snapshot()[0].reconnecting.is_some()).await;
        let left = queue.close_and_wait(LIMIT).await;
        assert_eq!(left.len(), 1);

        fs.lose_connection_after(None, None);
        // Not every file system lists the names in their order.
        let begun: Vec<String> = fs.take_writes().into_iter().map(|(path, _)| path).collect();
        let second = begun.last().unwrap().clone();
        let names = ["a", "b", "c"].map(|name| format!("/dst/{name}.filepart"));
        let third = names.iter().find(|name| !begun.contains(name)).unwrap().clone();
        let queue = TransferQueue::new(1, None);
        for item in left {
            queue.enqueue_unfinished(fs.clone(), item, &TransferBatch::new());
        }
        until(|| is_finished(queue.snapshot()[0].status)).await;
        assert_eq!(queue.snapshot()[0].status, TransferStatus::Completed);
        assert_eq!(fs.take_writes(), [(second, 100_000), (third, 0)]);
    }

    use crate::masks::FileMask;
    use crate::transfer_sessions::host::{ready, Host};

    async fn sleep_until(condition: impl Fn() -> bool) -> CoreResult<()> {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok(())
    }

    impl TransferQueue {
        fn status(&self, id: Uuid) -> TransferStatus {
            let items = self.snapshot();
            items.iter().find(|item| item.id == id).unwrap().status
        }

        fn add_uploads(&self, host: &Host, dir: &std::path::Path, names: &[&str]) -> Vec<Uuid> {
            let add = |name: &&str| {
                std::fs::write(dir.join(name), name).unwrap();
                let task = QueueTaskKind::UploadFile {
                    local: dir.join(name),
                    remote: format!("/{name}"),
                };
                self.enqueue(Arc::clone(&host.main), task, TransferOptions::default())
            };
            names.iter().map(add).collect()
        }

        async fn until_completed(&self) {
            until(|| self.unfinished_count() == 0).await;
            for item in self.snapshot() {
                assert_eq!(item.status, TransferStatus::Completed, "{item:?}");
            }
        }
    }

    #[tokio::test]
    async fn transfers_use_sessions_of_their_own() {
        let dir = tempfile::tempdir().unwrap();
        // The panel is busy all the time.
        let host = Host::new(|session, _, _| match session {
            0 => Box::pin(std::future::pending()),
            _ => ready(Ok(())),
        });
        host.server.file("/theirs", b"content");
        let queue = TransferQueue::new(1, None);
        queue.add_uploads(&host, dir.path(), &["a", "b"]);
        let task = QueueTaskKind::DownloadFile {
            remote: "/theirs".into(),
            local: dir.path().join("mine"),
        };
        queue.enqueue(Arc::clone(&host.main), task, TransferOptions::default());
        queue.until_completed().await;
        assert_eq!(host.server.data("/b").unwrap(), b"b");
        assert_eq!(std::fs::read(dir.path().join("mine")).unwrap(), b"content");
        assert_eq!(host.logins(), 1);
        assert!(!host.is_main_used());
    }

    #[tokio::test]
    async fn refused_sessions_are_not_asked_for_again() {
        let dir = tempfile::tempdir().unwrap();
        let refused = Arc::new(AtomicBool::new(false));
        let host = Host::new(move |session, operation, _| match (session, operation) {
            (2, "login") => {
                refused.store(true, Ordering::SeqCst);
                ready(Err(CoreError::AuthFailed("too many connections".into())))
            }
            (1, "open_write") => {
                let refused = Arc::clone(&refused);
                Box::pin(sleep_until(move || refused.load(Ordering::SeqCst)))
            }
            _ => ready(Ok(())),
        });
        let queue = TransferQueue::new(2, None);
        queue.add_uploads(&host, dir.path(), &["a", "b", "c", "d", "e"]);
        queue.until_completed().await;
        assert_eq!(host.logins(), 2);
        assert!(!host.is_main_used());
    }

    #[tokio::test]
    async fn server_with_one_connection_shares_it() {
        let refusals: [fn(String) -> CoreError; 2] =
            [CoreError::AuthFailed, CoreError::ConnectionLost];
        for refusal in refusals {
            let dir = tempfile::tempdir().unwrap();
            let host = Host::new(move |_, operation, _| {
                ready(match operation {
                    "login" => Err(refusal("only one per user".into())),
                    _ => Ok(()),
                })
            });
            let queue = TransferQueue::new(2, None);
            let notices: Arc<Mutex<Vec<String>>> = Arc::default();
            let list = Arc::clone(&notices);
            queue.set_session_notice(Some(Arc::new(move |text| list.lock().unwrap().push(text))));
            queue.add_uploads(&host, dir.path(), &["a", "b", "c", "d"]);
            queue.until_completed().await;
            assert_eq!(host.server.data("/d").unwrap(), b"d");
            assert_eq!(host.logins(), 1);
            assert!(host.is_main_used());
            let notices = notices.lock().unwrap();
            assert!(notices.len() == 1 && notices[0].contains("only one per user"), "{notices:?}");
        }
    }

    #[tokio::test]
    async fn cancel_while_waiting_for_a_session() {
        // While another item has the only one, and during the login.
        for is_hanging in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let host = Host::new(move |session, operation, _| match (session, operation) {
                (2, "login") if !is_hanging => {
                    ready(Err(CoreError::AuthFailed("too many connections".into())))
                }
                (2, "login") | (1, "open_write") => Box::pin(std::future::pending()),
                _ => ready(Ok(())),
            });
            let queue = TransferQueue::new(2, None);
            let ids = queue.add_uploads(&host, dir.path(), &["a", "b"]);
            until(|| host.logins() == 2 && !host.sessions_with("open_write").is_empty()).await;
            let waiting = ids[usize::from(host.has_begun("open_write", "/a"))];
            assert_eq!(queue.status(waiting), TransferStatus::Running);
            queue.cancel_item(waiting);
            until(|| queue.status(waiting) == TransferStatus::Cancelled).await;
            assert_eq!(queue.unfinished_count(), 1);
            assert_eq!(host.sessions_with("open_write"), [1]);

            // The next one waits as well, or can have a session.
            let next = queue.add_uploads(&host, dir.path(), &["c"])[0];
            if is_hanging {
                until(|| queue.status(next) == TransferStatus::Completed).await;
                assert_eq!(host.sessions_with("open_write"), [1, 3]);
            }
            queue.close_and_wait(LIMIT).await;
            assert!(!host.is_main_used());
        }
    }

    #[tokio::test]
    async fn closing_closes_all_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let begun = Arc::new(AtomicUsize::new(0));
        let host = Host::new(move |_, operation, path| {
            if operation != "open_write" {
                return ready(Ok(()));
            }
            begun.fetch_add(1, Ordering::SeqCst);
            if path == "/stuck" {
                return Box::pin(std::future::pending());
            }
            let begun = Arc::clone(&begun);
            Box::pin(sleep_until(move || begun.load(Ordering::SeqCst) == 2))
        });
        let queue = TransferQueue::new(2, None);
        let ids = queue.add_uploads(&host, dir.path(), &["a", "stuck", "b"]);
        assert!(queue.set_item_paused(ids[2], true));
        until(|| queue.status(ids[0]) == TransferStatus::Completed).await;
        assert_eq!(host.sessions_with("close"), []);

        let left = queue.close_and_wait(LIMIT).await;
        assert_eq!(left.len(), 2);
        assert_eq!(host.sessions_with("close"), [1, 2]);
        assert!(!queue.set_item_paused(ids[2], false));
        queue.add_uploads(&host, dir.path(), &["late"]);
        assert_eq!(queue.unfinished_count(), 0);
        assert_eq!(host.logins(), 2);
        assert_eq!(Arc::strong_count(&host.main), 1);
        assert!(!host.is_main_used());
    }

    #[tokio::test]
    async fn item_goes_on_over_another_session_when_its_own_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let content: Vec<u8> = (0..400_000u32).map(|i| (i % 251) as u8).collect();
        let source = dir.path().join("big");
        std::fs::write(&source, &content).unwrap();
        // The second one is how FTP servers refuse it when they still count the lost sessions.
        let refusals: [fn() -> CoreError; 2] = [
            || CoreError::AuthFailed("too many connections".into()),
            || CoreError::ConnectionLost("[421] Too many connections from this IP".into()),
        ];
        for refusal in refusals {
            let host = Host::new(move |session, operation, _| {
                ready(match (session, operation) {
                    (2.., "login") => Err(refusal()),
                    _ => Ok(()),
                })
            });
            host.server.drop_connections(&[150_000], &[]);
            let queue = TransferQueue::new(1, None);
            let task = QueueTaskKind::UploadFile {
                local: source.clone(),
                remote: "/big".into(),
            };
            let id = queue.enqueue(Arc::clone(&host.main), task, TransferOptions::default());
            queue.until_completed().await;
            assert_eq!(host.server.data("/big").unwrap(), content);
            assert_eq!(queue.files_transferred(id), Some(1));
            assert_eq!(host.logins(), 2);
            assert!(host.is_main_used());
            let writes = host.server.take_writes();
            let offsets: Vec<_> = writes.iter().map(|(_, offset)| *offset).collect();
            assert_eq!(offsets, [0, 150_000]);
        }
    }

    #[tokio::test]
    async fn next_item_does_not_get_a_lost_session() {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::new(|session, operation, _| {
            ready(match (session, operation) {
                (2.., "login") => Err(CoreError::ConnectionLost("no route".into())),
                _ => Ok(()),
            })
        });
        host.server.drop_connections(&[1], &[]);
        let queue = TransferQueue::new(1, None);
        let ids = queue.add_uploads(&host, dir.path(), &["first", "second"]);
        until(|| queue.unfinished_count() == 0).await;
        assert_eq!(queue.status(ids[0]), TransferStatus::Failed);
        assert_eq!(queue.status(ids[1]), TransferStatus::Completed);
        assert_eq!(host.server.data("/second").unwrap(), b"second");
        until(|| host.sessions_with("close") == [1]).await;
    }

    #[tokio::test]
    async fn queue_applies_the_mask_to_chosen_files() {
        let dir = tempfile::tempdir().unwrap();
        let local = |name: &str| dir.path().join(name);
        for name in ["notes.txt", "moved.txt", "page.php"] {
            std::fs::write(local(name), name).unwrap();
        }
        let fs = Arc::new(MemFs::new());
        fs.file("/theirs.txt", b"theirs");
        let queue = TransferQueue::new(1, None);
        let options = TransferOptions {
            mask: FileMask::parse("*.php"),
            ..Default::default()
        };
        let add = |task| queue.enqueue(fs.clone(), task, options.clone());
        let skipped = [
            add(QueueTaskKind::UploadFile {
                local: local("notes.txt"),
                remote: "/notes.txt".into(),
            }),
            add(QueueTaskKind::DownloadFile {
                remote: "/theirs.txt".into(),
                local: local("theirs.txt"),
            }),
            add(QueueTaskKind::MoveLocalToRemote {
                local: local("moved.txt"),
                remote: "/moved.txt".into(),
                is_dir: false,
            }),
        ];
        let page = add(QueueTaskKind::UploadFile {
            local: local("page.php"),
            remote: "/page.php".into(),
        });
        queue.until_completed().await;
        for id in skipped {
            assert_eq!(queue.files_transferred(id), Some(0));
        }
        assert_eq!(queue.files_transferred(page), Some(1));
        assert_eq!(fs.data("/page.php").unwrap(), b"page.php");
        assert!(!fs.exists("/notes.txt") && !fs.exists("/moved.txt"));
        assert!(local("moved.txt").exists() && !local("theirs.txt").exists());
    }

    #[tokio::test]
    async fn cancelled_item_resumes_when_retried() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("big"), vec![7u8; 400_000]).unwrap();
        let mut fs = HookedFs::without_hooks();
        fs.stalls_after = Some(150_000);
        let fs = Arc::new(fs);
        let queue = TransferQueue::new(1, None);
        let task = QueueTaskKind::UploadFile {
            local: dir.path().join("big"),
            remote: "/big".into(),
        };
        let id = queue.enqueue(fs.clone(), task, TransferOptions::default());
        let written = || fs.fs.data("/big.filepart").map_or(0, |data| data.len());
        until(|| written() == 150_000).await;
        assert_eq!(queue.files_transferred(id), None);
        queue.cancel_item(id);
        until(|| queue.status(id) == TransferStatus::Cancelled).await;

        assert_eq!(fs.fs.take_writes(), [("/big.filepart".to_string(), 0)]);
        assert!(queue.retry_item(id));
        until(|| written() > 150_000).await;
        let writes = fs.fs.take_writes();
        assert!(writes.len() == 1 && writes[0].1 > 0, "{writes:?}");
        queue.close_and_wait(LIMIT).await;
    }

    /// What `items_to_save` gives, shortly.
    fn saved(queue: &TransferQueue) -> Vec<(String, bool, Option<u64>)> {
        let target = |task: &QueueTaskKind| match task {
            QueueTaskKind::UploadFile { remote, .. } => remote.clone(),
            task => format!("{task:?}"),
        };
        let items = queue.items_to_save().into_iter();
        items.map(|i| (target(&i.task), i.paused, i.options.speed_limit_bps)).collect()
    }

    #[tokio::test]
    async fn items_to_save_are_those_that_are_not_done() {
        let dir = tempfile::tempdir().unwrap();
        let mut fs = HookedFs::new(|operation, path| {
            let path = path.to_string();
            Box::pin(async move {
                match (operation, path.as_str()) {
                    // They run until the end of the test, also after a cancel.
                    ("open_write", "/runs" | "/cancelled") => std::future::pending().await,
                    ("open_write", "/fails") => Err(CoreError::PermissionDenied("no".into())),
                    _ => Ok(()),
                }
            })
        });
        fs.fs.repeat_policy = RepeatPolicy::Never;
        let fs: Arc<HookedFs> = Arc::new(fs);
        let queue = TransferQueue::new(2, None);
        let add = |name: &str, speed_limit_bps| {
            std::fs::write(dir.path().join(name), name).unwrap();
            let task = QueueTaskKind::UploadFile {
                local: dir.path().join(name),
                remote: format!("/{name}"),
            };
            let options = TransferOptions {
                speed_limit_bps,
                ..Default::default()
            };
            queue.enqueue(fs.clone(), task, options)
        };
        let status = |id| queue.snapshot().iter().find(|i| i.id == id).unwrap().status;
        for name in ["done", "fails"] {
            let id = add(name, None);
            until(|| is_finished(status(id))).await;
        }
        let ids = ["runs", "cancelled", "paused", "limited", "unlimited", "gone", "first"]
            .map(|name| add(name, Some(1000)));
        let [runs, cancelled, paused, limited, unlimited, gone, first] = ids;
        until(|| fs_writes(&queue, &[runs, cancelled])).await;
        for task in [
            QueueTaskKind::DeleteRemote {
                remote: "/done".into(),
                is_dir: false,
            },
            QueueTaskKind::DeleteLocal {
                local: dir.path().join("done"),
                is_dir: false,
            },
        ] {
            queue.enqueue(fs.clone(), task, TransferOptions::default());
        }
        assert!(queue.set_item_paused(paused, true) && queue.set_item_paused(runs, true));
        assert!(queue.set_item_speed_limit(limited, Some(5)));
        assert!(queue.set_item_speed_limit(unlimited, None));
        assert!(queue.move_item_to_top(first));
        queue.cancel_item(gone);
        queue.cancel_item(cancelled);
        let expected = [
            ("/runs".to_string(), true, Some(1000)),
            ("/first".to_string(), false, Some(1000)),
            ("/paused".to_string(), true, Some(1000)),
            ("/limited".to_string(), false, Some(5)),
            ("/unlimited".to_string(), false, None),
        ];
        assert_eq!(saved(&queue), expected);
        queue.close();
        assert_eq!(saved(&queue), expected);
        queue.close_and_wait(Duration::from_millis(1500)).await;
        assert_eq!(saved(&queue), expected);
    }

    fn fs_writes(queue: &TransferQueue, ids: &[Uuid]) -> bool {
        let items = queue.snapshot();
        items.iter().filter(|i| ids.contains(&i.id)).all(|i| i.status == TransferStatus::Running)
    }

    #[tokio::test]
    async fn saved_items_go_on_in_another_queue_as_they_were() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Arc::new(MemFs::new());
        let content = vec![7u8; 50_000];
        let task = |name: &str| QueueTaskKind::MoveLocalToRemote {
            local: dir.path().join(name),
            remote: format!("/{name}"),
            is_dir: false,
        };
        let options = TransferOptions {
            overwrite: OverwritePolicy::Ask,
            ..Default::default()
        };
        let mut items = Vec::new();
        for (name, arrived) in [("whole", 50_000), ("half", 20_000), ("paused", 10)] {
            std::fs::write(dir.path().join(name), &content).unwrap();
            fs.file(&format!("/{name}"), &content[..arrived]);
            items.push(SavedQueueItem {
                task: task(name),
                options: options.clone(),
                paused: name == "paused",
                begun: true,
            });
        }
        std::fs::write(dir.path().join("theirs"), &content).unwrap();
        fs.file("/theirs", b"other content");
        items.push(SavedQueueItem {
            task: task("theirs"),
            options,
            paused: false,
            begun: true,
        });

        let queue = TransferQueue::new(4, None);
        queue.set_recycle_overwritten(RecycleBin::new("/trash"));
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        queue.set_overwrite_prompt(Some(Arc::new(move |query| {
            assert_eq!(query.dest_path, "/theirs");
            count.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(OverwriteChoice::Overwrite))
        })));
        let batch = TransferBatch::new();
        let ids: Vec<_> =
            items.into_iter().map(|item| queue.enqueue_saved(fs.clone(), item, &batch)).collect();
        until(|| queue.unfinished_count() == 1).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let snapshot = queue.snapshot();
        assert!(snapshot[2].paused && snapshot[2].status == TransferStatus::Pending);
        assert_eq!(fs.data("/paused").unwrap().len(), 10);
        assert!(dir.path().join("paused").exists());
        assert_eq!(queue.items_to_save().len(), 1);

        assert!(queue.set_item_paused(ids[2], false));
        queue.until_completed().await;
        for name in ["whole", "half", "paused", "theirs"] {
            assert!(fs.data(&format!("/{name}")).unwrap() == content, "{name}");
            assert!(!dir.path().join(name).exists(), "{name}");
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        // Only what was not a part of the new content.
        let old = crate::transfer::hooked::in_dir(&fs, "/trash").await;
        assert!(old.len() == 1 && old[0].1 == b"other content", "{old:?}");
        assert!(queue.items_to_save().is_empty());
    }

    #[tokio::test]
    async fn only_a_begun_item_takes_a_target_for_its_own_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["runs", "waits"] {
            std::fs::write(dir.path().join(name), b"new content").unwrap();
        }
        let fs = Arc::new(HookedFs::new(|operation, _| {
            Box::pin(async move {
                if operation == "open_write" {
                    std::future::pending::<()>().await;
                }
                Ok(())
            })
        }));
        let options = TransferOptions {
            overwrite: OverwritePolicy::Ask,
            ..Default::default()
        };
        let queue = TransferQueue::new(1, None);
        let ids = ["runs", "waits"].map(|name| {
            let task = QueueTaskKind::UploadFile {
                local: dir.path().join(name),
                remote: format!("/{name}"),
            };
            queue.enqueue(fs.clone(), task, options.clone())
        });
        until(|| queue.status(ids[0]) == TransferStatus::Running).await;
        let begun = |queue: &TransferQueue| -> Vec<bool> {
            queue.items_to_save().iter().map(|item| item.begun).collect()
        };
        assert_eq!(begun(&queue), [true, false]);
        queue.close_and_wait(Duration::from_millis(1500)).await;
        assert_eq!(begun(&queue), [true, false]);
        let items = queue.items_to_save();

        // Saved again before anything of it has started, it stays as it was.
        let server = Arc::new(MemFs::new());
        let batch = TransferBatch::new();
        let queue = TransferQueue::new(1, None);
        queue.set_paused(true);
        for item in &items {
            queue.enqueue_saved(server.clone(), item.clone(), &batch);
        }
        assert_eq!(begun(&queue), [true, false]);

        // The same file is on the server, but only one of them can be what was sent.
        for name in ["/runs", "/waits"] {
            server.file(name, b"new");
        }
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let list = Arc::clone(&asked);
        queue.set_overwrite_prompt(Some(Arc::new(move |query| {
            list.lock().unwrap().push(query.dest_path);
            Box::pin(std::future::ready(OverwriteChoice::Skip))
        })));
        queue.set_paused(false);
        queue.until_completed().await;
        assert_eq!(*asked.lock().unwrap(), ["/waits"]);
        assert_eq!(server.data("/runs").unwrap(), b"new content");
        assert_eq!(server.data("/waits").unwrap(), b"new");
    }

    #[tokio::test]
    async fn cancelled_item_tells_where_the_old_version_is() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), vec![7u8; 90_000]).unwrap();
        // The incomplete file cannot be deleted.
        let mut fs = HookedFs::failing("remove_file", "/a", CoreError::PermissionDenied);
        fs.fs.protocol = crate::model::Protocol::Ftp;
        fs.fs.file("/a", b"old");
        let fs = Arc::new(fs);
        let queue = TransferQueue::new(1, None);
        queue.set_recycle_overwritten(RecycleBin::new("/trash"));
        let task = QueueTaskKind::UploadFile {
            local: dir.path().join("a"),
            remote: "/a".into(),
        };
        let options = TransferOptions {
            speed_limit_bps: Some(20_000),
            ..Default::default()
        };
        let id = queue.enqueue(fs.clone(), task, options);
        until(|| fs.fs.data("/a").is_some_and(|data| data.len() > 3)).await;
        queue.cancel_item(id);
        until(|| queue.status(id) == TransferStatus::Cancelled).await;
        let error = queue.snapshot()[0].error.clone().unwrap();
        let (name, old) = crate::transfer::hooked::in_dir(&fs.fs, "/trash").await.pop().unwrap();
        assert_eq!(old, b"old");
        assert!(error.contains(&format!("'/trash/{name}'")), "{error}");

        // The next run completes it, and recycles nothing else.
        assert!(queue.set_item_speed_limit(id, None) && queue.retry_item(id));
        queue.until_completed().await;
        assert_eq!(fs.fs.data("/a").unwrap(), vec![7u8; 90_000]);
        assert_eq!(crate::transfer::hooked::in_dir(&fs.fs, "/trash").await.len(), 1);
    }
}
