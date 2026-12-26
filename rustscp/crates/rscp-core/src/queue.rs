use crate::error::CoreError;
use crate::fs::RemoteFileSystem;
use crate::transfer::{
    FileTransferOutcome, OverwritePolicy, OverwritePromptFn, TransferDirection, TransferEngine,
    TransferHooks, TransferOptions, TransferProgress, TransferStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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
}

#[derive(Clone)]
struct PendingJob {
    fs: Arc<dyn RemoteFileSystem>,
    task: QueueTaskKind,
    options: TransferOptions,
    sticky_overwrite: Arc<Mutex<Option<OverwritePolicy>>>,
}

struct QueueItemState {
    snapshot: QueueItemSnapshot,
    cancel: CancellationToken,
    item_paused: Arc<AtomicBool>,
    item_speed_limit_bps: Arc<AtomicU64>,
    pending_job: Option<PendingJob>,
    retry_job: Option<PendingJob>,
}

struct QueueShared {
    max_concurrent: AtomicUsize,
    active_count: AtomicUsize,
    items: Mutex<Vec<QueueItemState>>,
    index: Mutex<HashMap<Uuid, usize>>,
    paused: Arc<AtomicBool>,
    overwrite_prompt: Mutex<Option<OverwritePromptFn>>,
    batch_sticky_overwrite: Mutex<Arc<Mutex<Option<OverwritePolicy>>>>,
    notify: Notify,
    event_tx: Option<mpsc::UnboundedSender<QueueItemSnapshot>>,
}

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
            batch_sticky_overwrite: Mutex::new(Arc::new(Mutex::new(None))),
            notify: Notify::new(),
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
            let cancel = st.cancel.clone();
            let item_paused = Arc::clone(&st.item_paused);
            let item_speed = Arc::clone(&st.item_speed_limit_bps);
            let snap = st.snapshot.clone();
            sync_pending_priorities(&mut items);
            (cancel, item_paused, item_speed, job, snap)
        };

        let (cancel, item_paused, item_speed, job, snap) = launch;
        if let Some(tx) = &self.shared.event_tx {
            let _ = tx.send(snap);
        }
        self.shared.active_count.fetch_add(1, Ordering::SeqCst);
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
            st.snapshot.paused = false;
            st.item_paused.store(false, Ordering::SeqCst);
            st.cancel = CancellationToken::new();
            let mut job = job;
            job.sticky_overwrite = Arc::new(Mutex::new(None));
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

    pub fn enqueue(
        &self,
        fs: Arc<dyn RemoteFileSystem>,
        task: QueueTaskKind,
        options: TransferOptions,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let (direction, source, destination, label) = match &task {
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
        let initial_speed = options.speed_limit_bps.filter(|&v| v > 0);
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
            paused: false,
            speed_limit_bps: initial_speed,
        };

        {
            let mut items = self.shared.items.lock().expect("items lock");
            let mut index = self.shared.index.lock().expect("index lock");
            let has_live_items = self.shared.active_count.load(Ordering::SeqCst) > 0
                || items.iter().any(|st| {
                    matches!(
                        st.snapshot.status,
                        TransferStatus::Pending | TransferStatus::Running | TransferStatus::Paused
                    )
                });
            let sticky_overwrite = {
                let mut batch = self
                    .shared
                    .batch_sticky_overwrite
                    .lock()
                    .expect("batch_sticky_overwrite lock");
                if !has_live_items {
                    *batch = Arc::new(Mutex::new(None));
                }
                Arc::clone(&batch)
            };
            let pos = items.len();
            let job = PendingJob {
                fs,
                task,
                options,
                sticky_overwrite,
            };
            items.push(QueueItemState {
                snapshot: snap,
                cancel,
                item_paused: Arc::new(AtomicBool::new(false)),
                item_speed_limit_bps: Arc::new(AtomicU64::new(initial_speed.unwrap_or(0))),
                pending_job: Some(job.clone()),
                retry_job: Some(job),
            });
            index.insert(id, pos);
            sync_pending_priorities(&mut items);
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
    let id = st.snapshot.id;
    let cancel = st.cancel.clone();
    let item_paused = Arc::clone(&st.item_paused);
    let item_speed = Arc::clone(&st.item_speed_limit_bps);
    let snap = st.snapshot.clone();
    sync_pending_priorities(&mut items);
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
            shared.active_count.fetch_add(1, Ordering::SeqCst);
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
        }
    }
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
        sticky_overwrite,
    } = job;
    let overwrite_prompt = shared
        .overwrite_prompt
        .lock()
        .expect("overwrite_prompt lock")
        .clone();
    let hooks = TransferHooks {
        pause: if bypass_global_pause {
            None
        } else {
            Some(Arc::clone(&shared.paused))
        },
        secondary_pause: Some(Arc::clone(&item_paused)),
        speed_limit_override: Some(Arc::clone(&item_speed_limit_bps)),
        overwrite_prompt,
        sticky_overwrite: Some(sticky_overwrite),
    };
    let is_dir_task = matches!(
        task,
        QueueTaskKind::UploadDir { .. }
            | QueueTaskKind::DownloadDir { .. }
            | QueueTaskKind::MoveLocalToRemote { is_dir: true, .. }
            | QueueTaskKind::MoveRemoteToLocal { is_dir: true, .. }
    );

    let (ptx, mut prx) = mpsc::unbounded_channel::<TransferProgress>();
    let shared_p = Arc::clone(&shared);
    let progress_task = tokio::spawn(async move {
        let mut per_file_bytes: HashMap<Uuid, u64> = HashMap::new();
        let mut per_file_totals: HashMap<Uuid, u64> = HashMap::new();
        let mut aggregate_bytes: u64 = 0;
        let mut aggregate_total: u64 = 0;

        while let Some(p) = prx.recv().await {
            let (bytes_transferred, total_bytes) = if is_dir_task {
                let prev_b = per_file_bytes.entry(p.item_id).or_insert(0);
                if p.bytes_transferred > *prev_b {
                    aggregate_bytes =
                        aggregate_bytes.saturating_add(p.bytes_transferred - *prev_b);
                    *prev_b = p.bytes_transferred;
                }
                let prev_t = per_file_totals.entry(p.item_id).or_insert(0);
                if p.total_bytes > *prev_t {
                    aggregate_total = aggregate_total.saturating_add(p.total_bytes - *prev_t);
                    *prev_t = p.total_bytes;
                }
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

    let result: Result<(), CoreError> = match task {
        QueueTaskKind::UploadFile { local, remote } => TransferEngine::upload_file_with_hooks(
            fs.as_ref(),
            &local,
            &remote,
            &options,
            id,
            Some(&ptx),
            cancel.clone(),
            hooks,
        )
        .await
        .map(|_| ()),
        QueueTaskKind::DownloadFile { remote, local } => TransferEngine::download_file_with_hooks(
            fs.as_ref(),
            &remote,
            &local,
            &options,
            id,
            Some(&ptx),
            cancel.clone(),
            hooks,
        )
        .await
        .map(|_| ()),
        QueueTaskKind::UploadDir { local, remote } => {
            TransferEngine::upload_dir_recursive_with_hooks(
                fs.clone(),
                &local,
                &remote,
                &options,
                Some(&ptx),
                cancel.clone(),
                hooks,
            )
            .await
            .map(|_| ())
        }
        QueueTaskKind::DownloadDir { remote, local } => {
            TransferEngine::download_dir_recursive_with_hooks(
                fs.clone(),
                &remote,
                &local,
                &options,
                Some(&ptx),
                cancel.clone(),
                hooks,
            )
            .await
            .map(|_| ())
        }
        QueueTaskKind::MoveLocalToRemote {
            local,
            remote,
            is_dir,
        } => {
            if is_dir {
                TransferEngine::move_dir_local_to_remote_with_hooks(
                    fs.clone(),
                    &local,
                    &remote,
                    &options,
                    Some(&ptx),
                    cancel.clone(),
                    hooks,
                )
                .await
                .map(|_| ())
            } else {
                match TransferEngine::upload_file_with_hooks(
                    fs.as_ref(),
                    &local,
                    &remote,
                    &options,
                    id,
                    Some(&ptx),
                    cancel.clone(),
                    hooks,
                )
                .await
                {
                    Ok(FileTransferOutcome::Transferred(_)) => {
                        tokio::fs::remove_file(&local).await.map_err(CoreError::Io)
                    }
                    Ok(FileTransferOutcome::Skipped) => Ok(()),
                    Err(e) => Err(e),
                }
            }
        }
        QueueTaskKind::MoveRemoteToLocal {
            remote,
            local,
            is_dir,
        } => {
            if is_dir {
                TransferEngine::move_dir_remote_to_local_with_hooks(
                    fs.clone(),
                    &remote,
                    &local,
                    &options,
                    Some(&ptx),
                    cancel.clone(),
                    hooks,
                )
                .await
                .map(|_| ())
            } else {
                match TransferEngine::download_file_with_hooks(
                    fs.as_ref(),
                    &remote,
                    &local,
                    &options,
                    id,
                    Some(&ptx),
                    cancel.clone(),
                    hooks,
                )
                .await
                {
                    Ok(FileTransferOutcome::Transferred(_)) => fs.remove_file(&remote).await,
                    Ok(FileTransferOutcome::Skipped) => Ok(()),
                    Err(e) => Err(e),
                }
            }
        }
        QueueTaskKind::DeleteRemote { remote, is_dir } => {
            if is_dir {
                fs.remove_dir(&remote, true).await
            } else {
                fs.remove_file(&remote).await
            }
        }
        QueueTaskKind::DeleteLocal { local, is_dir } => {
            let res = if is_dir {
                tokio::fs::remove_dir_all(&local).await
            } else {
                tokio::fs::remove_file(&local).await
            };
            res.map_err(CoreError::Io)
        }
    };

    drop(ptx);
    let _ = progress_task.await;

    match result {
        Ok(()) => update_status(&shared, id, TransferStatus::Completed, None),
        Err(CoreError::Cancelled) => update_status(&shared, id, TransferStatus::Cancelled, None),
        Err(e) => update_status(&shared, id, TransferStatus::Failed, Some(e.to_string())),
    }

    shared.active_count.fetch_sub(1, Ordering::SeqCst);
    shared.notify.notify_one();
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
            if status == TransferStatus::Completed {
                st.retry_job = None;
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
}
