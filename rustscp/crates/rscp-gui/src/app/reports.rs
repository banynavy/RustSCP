//! Transfers in the foreground, and what is told when transfers have ended and something was not
//! transferred.

use super::*;
use crate::backend::is_unfinished;
use crate::dialogs::{incomplete_text, written_side};
use crate::messages::{ForegroundEnd, SyncEnd, SyncRun, TransferTally};
use crate::transfer_report::{
    copied_text, show_transfer_report, tally_text, ReportAction, ReportView,
};
use rscp_core::sync::{UndoneReason, UndoneSyncItem};
use rscp_core::{IncompleteSide, SyncSummary, TransferProgress, TransferRest};

#[derive(Clone)]
pub(super) struct PendingForegroundItem {
    pub id: Uuid,
    pub tab_id: Uuid,
    /// The files belong to this server, whatever the tab is connected to later on.
    pub server: Option<ServerIdentity>,
    pub direction: TransferDirection,
    pub source: String,
    pub destination: String,
    pub is_dir: bool,
    /// See `UiCommand::Download`.
    pub is_link: bool,
    pub delete_source: bool,
    pub options: TransferOptions,
    pub batch: TransferBatch,
    /// What is left when it has failed.
    pub rest: TransferRest,
    /// Only what is in `rest`, which the queue cannot take over.
    pub is_retry: bool,
}

impl PendingForegroundItem {
    /// The same transfer as an item of the queue.
    pub fn into_background(self) -> UiCommand {
        let Self {
            tab_id,
            server,
            direction,
            source,
            destination,
            is_dir,
            is_link,
            delete_source,
            options,
            batch,
            ..
        } = self;
        match (direction, delete_source) {
            (TransferDirection::Upload, true) => UiCommand::MoveLocalToRemote {
                tab_id,
                server,
                local: PathBuf::from(source),
                remote: destination,
                is_dir,
                options,
                batch,
            },
            (TransferDirection::Upload, false) => UiCommand::Upload {
                tab_id,
                server,
                local: PathBuf::from(source),
                remote: destination,
                is_dir,
                options,
                batch,
            },
            (TransferDirection::Download, true) => UiCommand::MoveRemoteToLocal {
                tab_id,
                server,
                remote: source,
                local: PathBuf::from(destination),
                is_dir,
                is_link,
                options,
                batch,
            },
            (TransferDirection::Download, false) => UiCommand::Download {
                tab_id,
                server,
                remote: source,
                local: PathBuf::from(destination),
                is_dir,
                is_link,
                options,
                batch,
            },
        }
    }
}

/// Transfers of one user action that run one after another.
pub(super) struct ForegroundRun {
    pub tab_id: Uuid,
    pending: VecDeque<PendingForegroundItem>,
    running: Option<PendingForegroundItem>,
    tally: TransferTally,
    failed: Vec<PendingForegroundItem>,
    stopped: Option<String>,
    cancelled: bool,
    /// Its session was closed by the user, so there is nothing to tell.
    given_up: bool,
    /// The user does not want to watch it any more.
    hidden: bool,
    once_finished: QueueOnceEmptyAction,
    started_at: Instant,
    /// How many items there are, and which of them is running, from 1.
    count: usize,
    position: usize,
    progress: Option<TransferProgress>,
    bytes: TransferredBytes,
}

/// How much a run has transferred.
#[derive(Default)]
struct TransferredBytes {
    total: u64,
    /// In a directory every file has an id of its own.
    of_files: HashMap<Uuid, u64>,
    before_item: u64,
}

impl TransferredBytes {
    fn begin_item(&mut self) {
        self.before_item = self.total;
        self.of_files.clear();
    }

    fn add(&mut self, progress: &TransferProgress) {
        let bytes = progress.bytes_transferred;
        // A file can go back when it is tried again.
        let before = self.of_files.insert(progress.item_id, bytes).unwrap_or(0);
        self.total = self.total.saturating_sub(before) + bytes;
    }

    /// The progress of a file that was skipped looks like that of a complete one.
    fn item_was_skipped(&mut self) {
        self.total = self.before_item;
    }
}

impl ForegroundRun {
    fn new(items: Vec<PendingForegroundItem>, once_finished: QueueOnceEmptyAction) -> Option<Self> {
        Some(Self {
            tab_id: items.first()?.tab_id,
            count: items.len(),
            pending: items.into(),
            running: None,
            tally: TransferTally::default(),
            failed: Vec::new(),
            stopped: None,
            cancelled: false,
            given_up: false,
            hidden: false,
            once_finished,
            started_at: Instant::now(),
            position: 0,
            progress: None,
            bytes: TransferredBytes::default(),
        })
    }

    fn is_running(&self, item_id: Uuid) -> bool {
        self.running.as_ref().is_some_and(|item| item.id == item_id)
    }

    /// Whether it goes on in this tab without its window, which can be opened again.
    fn is_unwatched(&self, tab_id: Uuid) -> bool {
        self.hidden && !self.given_up && self.tab_id == tab_id
    }

    /// The window that shows it.
    fn window(&self) -> ForegroundProgressState {
        let item = self.running.as_ref();
        let limit = item.and_then(|item| item.options.speed_limit_bps);
        ForegroundProgressState {
            open: true,
            tab_id: Some(self.tab_id),
            item_id: item.map(|item| item.id),
            progress: self.progress.clone(),
            speed_limit_kb: limit.map_or(0, |bps| bps / 1024),
            once_finished: self.once_finished,
            started_at: Some(self.started_at),
            position: self.position,
            count: self.count,
            run_bytes: self.bytes.total,
            error: None,
            finished: false,
        }
    }

    fn went_on(&mut self, progress: TransferProgress) {
        if !progress.item_id.is_nil() {
            self.bytes.add(&progress);
            self.progress = Some(progress);
            return;
        }
        // It is about a directory, between two files.
        match &mut self.progress {
            Some(last) => {
                last.reconnecting = progress.reconnecting;
                last.status = progress.status;
                last.speed_bps = 0;
                last.eta_secs = None;
            }
            None => self.progress = Some(progress),
        }
    }

    pub fn unfinished(&self) -> Vec<Uuid> {
        self.running.iter().chain(&self.pending).map(|item| item.id).collect()
    }

    /// What was not started will not be, because of `reason`.
    fn stop(&mut self, reason: String, txt: &UiText) {
        if !self.pending.is_empty() {
            self.stopped = Some(reason);
        }
        for item in self.pending.drain(..) {
            let row = (item.source.clone(), txt.rp_not_reached.to_string());
            self.tally.failed.push(row);
            self.failed.push(item);
        }
    }
}

/// What the queue of a tab has done since it was idle.
#[derive(Default)]
pub(super) struct QueueRun {
    tally: TransferTally,
    failed: Vec<Uuid>,
    /// Items whose results are known.
    ended: HashSet<Uuid>,
    was_active: bool,
    /// Something has ended by itself, also when it had nothing to transfer.
    has_results: bool,
}

enum ReportSource {
    Queue {
        tab_id: Uuid,
        items: Vec<Uuid>,
    },
    Foreground {
        tab_id: Uuid,
        items: Vec<PendingForegroundItem>,
    },
    Synchronization {
        run: Box<SyncRun>,
        items: Vec<SyncChecklistItem>,
        rest: TransferRest,
    },
}

/// A message about what was not transferred, with what is needed to try just that again.
pub(super) struct Report {
    source: ReportSource,
    tally: TransferTally,
    stopped: Option<String>,
    /// What else there is to say about it.
    notes: Vec<String>,
    /// Trying again does also what was not begun, which the message does not list.
    runs_rest: bool,
}

impl Report {
    fn view(&self, waiting: usize, can_retry: bool) -> ReportView<'_> {
        ReportView {
            tally: &self.tally,
            stopped: self.stopped.as_deref(),
            notes: &self.notes,
            runs_rest: self.runs_rest,
            waiting,
            can_retry,
        }
    }
}

fn undone_reason_text(reason: &UndoneReason, txt: &UiText) -> String {
    match reason {
        UndoneReason::Failed(error) => error.clone(),
        UndoneReason::NoDirectory(dir) => format!("{} {dir}", txt.rp_no_directory),
        UndoneReason::NotTransferred(path) => format!("{} {path}", txt.rp_kept_not_transferred),
        UndoneReason::NotEmptied(path) => format!("{} {path}", txt.rp_kept_not_emptied),
        UndoneReason::NotReached => txt.rp_not_reached.to_string(),
    }
}

/// The file that an interrupted transfer of the item may have left incomplete.
fn half_written_file(undone: &UndoneSyncItem, scope: &SyncScope) -> Option<(IncompleteSide, String)> {
    let side = written_side(undone.item.kind).filter(|_| undone.half_written)?;
    let name = &undone.item.relative_path;
    let path = match side {
        IncompleteSide::Remote => join_remote_path(&scope.remote_root, name),
        IncompleteSide::Local => {
            let mut path = scope.local_root.clone();
            let names = name.split('/').filter(|name| !name.is_empty());
            path.extend(names.map(sanitize_windows_filename));
            path.display().to_string()
        }
    };
    Some((side, path))
}

/// What there is to say about the item. `None` when it was simply not begun.
fn undone_text(undone: &UndoneSyncItem, scope: &SyncScope, txt: &UiText) -> Option<String> {
    let failure = (undone.reason != UndoneReason::NotReached)
        .then(|| undone_reason_text(&undone.reason, txt));
    let Some((side, path)) = half_written_file(undone, scope) else {
        return failure;
    };
    let incomplete = format!("{}: {path}", incomplete_text(side, txt));
    Some(match failure {
        Some(failure) => format!("{incomplete}. {failure}"),
        None => incomplete,
    })
}

fn sync_summary_text(
    summary: &SyncSummary,
    undone: usize,
    end: &SyncEnd,
    txt: &UiText,
) -> String {
    let mut text = format!(
        "{} {} {}, {} {}, {} {}.",
        match end {
            _ if undone == 0 => txt.sync_done,
            SyncEnd::Cancelled => txt.sync_stopped,
            SyncEnd::Finished | SyncEnd::Stopped(_) => txt.sync_not_done,
        },
        txt.sync_uploaded,
        summary.uploaded,
        txt.sync_downloaded,
        summary.downloaded,
        txt.sync_deleted,
        summary.deleted_remote + summary.deleted_local,
    );
    if undone > 0 {
        text += &format!(" {} {undone}.", txt.sync_left);
    }
    text
}

/// The message about what a synchronization has not done. `None` when the user has stopped it and
/// nothing is wrong.
fn undone_report(
    run: Box<SyncRun>,
    summary: &SyncSummary,
    undone: Vec<UndoneSyncItem>,
    end: SyncEnd,
    rest: TransferRest,
    txt: &UiText,
) -> Option<Report> {
    let is_stopped_by_user = end == SyncEnd::Cancelled;
    let items = undone.iter().map(|undone| undone.item.clone()).collect();
    // What may be damaged comes first.
    let (incomplete, others): (Vec<_>, Vec<_>) =
        undone.into_iter().partition(|undone| undone.half_written);
    let is_incomplete = !incomplete.is_empty();
    let mut failed = Vec::new();
    let mut not_begun = 0;
    for undone in incomplete.into_iter().chain(others) {
        match undone_text(&undone, &run.scope, txt) {
            Some(text) => failed.push((undone.path, text)),
            // This was the wish of the user, who does not need a list of it.
            None if is_stopped_by_user => not_begun += 1,
            None => failed.push((undone.path, txt.rp_not_reached.to_string())),
        }
    }
    if failed.is_empty() {
        return None;
    }
    let mut notes = Vec::new();
    if is_stopped_by_user {
        notes.push(format!("{} {} {not_begun}.", txt.sync_stopped, txt.rp_not_begun));
    }
    if is_incomplete {
        notes.push(txt.inc_hint.to_string());
    }
    Some(Report {
        source: ReportSource::Synchronization { run, items, rest },
        tally: TransferTally {
            files: summary.uploaded + summary.downloaded,
            failed,
            ..Default::default()
        },
        stopped: match end {
            SyncEnd::Stopped(reason) => Some(reason),
            SyncEnd::Finished | SyncEnd::Cancelled => None,
        },
        notes,
        runs_rest: not_begun > 0,
    })
}

impl RustScpApp {
    /// Transfers in front of the user, one after another. While there are others already, these go
    /// to the queue, where they can be watched and cancelled as well.
    pub(super) fn start_foreground_items(&mut self, items: Vec<PendingForegroundItem>) {
        if self.fg_progress.open && !self.fg_progress.finished {
            self.send_to_queue(items);
        } else if let Some(run) = ForegroundRun::new(items, self.prefs.queue_once_empty) {
            self.dispatch_foreground(run);
        }
    }

    pub(super) fn send_to_queue(&mut self, items: Vec<PendingForegroundItem>) {
        self.prefs.show_queue_panel = true;
        self.bottom_tab_queue = true;
        for item in items {
            let _ = self.cmd_tx.send(item.into_background());
        }
    }

    fn dispatch_foreground(&mut self, mut run: ForegroundRun) {
        let Some(item) = run.pending.pop_front() else {
            return;
        };
        let sent = item.clone();
        let _ = self.cmd_tx.send(UiCommand::ForegroundTransfer {
            tab_id: sent.tab_id,
            server: sent.server,
            item_id: sent.id,
            direction: sent.direction,
            source: sent.source,
            destination: sent.destination,
            is_dir: sent.is_dir,
            is_link: sent.is_link,
            delete_source: sent.delete_source,
            options: sent.options,
            batch: sent.batch,
            rest: sent.rest,
        });
        run.running = Some(item);
        run.position += 1;
        run.progress = None;
        run.bytes.begin_item();
        if !run.hidden {
            self.fg_progress = run.window();
        }
        self.fg_runs.push(run);
    }

    pub(super) fn foreground_progressed(&mut self, item_id: Uuid, progress: TransferProgress) {
        let Some(run) = self.fg_runs.iter_mut().find(|run| run.is_running(item_id)) else {
            return;
        };
        run.went_on(progress);
        if self.fg_progress.item_id == Some(item_id) {
            self.fg_progress.progress.clone_from(&run.progress);
            self.fg_progress.run_bytes = run.bytes.total;
        }
    }

    /// The limit is for everything that belongs to the same action. `None` means no limit.
    pub(super) fn set_foreground_speed(&mut self, item_id: Uuid, bps: Option<u64>) {
        if let Some(run) = self.fg_runs.iter_mut().find(|run| run.is_running(item_id)) {
            for item in run.running.iter_mut().chain(&mut run.pending).chain(&mut run.failed) {
                item.options.speed_limit_bps = bps;
            }
        }
        let _ = self.cmd_tx.send(UiCommand::ForegroundTransferSetSpeed {
            item_id,
            speed_limit_bps: bps,
        });
    }

    /// The end of one item: the next one of the same action starts, or the user gets to know what
    /// was not transferred.
    pub(super) fn foreground_ended(
        &mut self,
        item_id: Uuid,
        tally: TransferTally,
        end: ForegroundEnd,
    ) {
        let Some(at) = self.fg_runs.iter().position(|run| run.is_running(item_id)) else {
            return;
        };
        let txt = UiText::for_lang(self.prefs.lang);
        let mut run = self.fg_runs.remove(at);
        let Some(item) = run.running.take() else {
            return;
        };
        let is_shown = self.fg_progress.item_id == Some(item_id);
        if end == ForegroundEnd::Finished && tally == TransferTally::default() {
            run.bytes.item_was_skipped();
        }
        if is_shown {
            self.fg_progress.run_bytes = run.bytes.total;
            run.once_finished = self.fg_progress.once_finished;
        }
        let reason = tally.failed.last().map(|(_, reason)| reason.clone());
        run.tally.add(tally);
        match end {
            ForegroundEnd::Finished if reason.is_none() => {}
            ForegroundEnd::Finished => run.failed.push(item),
            ForegroundEnd::Hopeless => {
                run.failed.push(item);
                run.stop(reason.unwrap_or_default(), txt);
            }
            ForegroundEnd::NotConnected | ForegroundEnd::OtherServer => {
                let is_connected = end == ForegroundEnd::OtherServer;
                let reason = if is_connected { txt.srv_other } else { txt.err_not_connected };
                let reason = reason.to_string();
                run.tally.failed.push((item.source.clone(), reason.clone()));
                run.failed.push(item);
                run.stop(reason, txt);
            }
            ForegroundEnd::Cancelled => {
                run.pending.clear();
                run.cancelled = true;
            }
        }
        if !run.pending.is_empty() {
            return self.dispatch_foreground(run);
        }

        if is_shown {
            self.fg_progress.finished = true;
            if run.cancelled || run.given_up {
                self.fg_progress.error = Some(txt.fg_cancelled.into());
            }
        }
        if run.given_up {
            return;
        }
        if !run.cancelled {
            let has_failed = !run.tally.failed.is_empty();
            self.work_ended(run.tab_id, tally_text(&run.tally, txt), has_failed);
        }
        if !run.tally.failed.is_empty() {
            if is_shown {
                // One message is enough.
                self.fg_progress.open = false;
            }
            self.push_report(Report {
                source: ReportSource::Foreground {
                    tab_id: run.tab_id,
                    items: run.failed,
                },
                tally: run.tally,
                stopped: run.stopped,
                notes: Vec::new(),
                runs_rest: false,
            });
        } else if is_shown
            && !run.cancelled
            && run.once_finished == QueueOnceEmptyAction::Disconnect
        {
            self.disconnect_when_idle(run.tab_id);
        }
    }

    pub(super) fn cancel_foreground(&mut self, item_id: Uuid) {
        if let Some(run) = self.fg_runs.iter_mut().find(|run| run.is_running(item_id)) {
            run.pending.clear();
        }
        let _ = self.cmd_tx.send(UiCommand::ForegroundTransferCancel { item_id });
    }

    /// The transfer that is shown goes on without its window, and what was not started yet goes to
    /// the queue.
    pub(super) fn hide_foreground(&mut self) {
        let shown = self.fg_progress.item_id;
        let is_shown = |run: &&mut ForegroundRun| run.running.as_ref().map(|i| i.id) == shown;
        let Some(run) = self.fg_runs.iter_mut().find(is_shown) else {
            return;
        };
        run.hidden = true;
        run.once_finished = self.fg_progress.once_finished;
        let (retried, others): (Vec<_>, Vec<_>) =
            run.pending.drain(..).partition(|item| item.is_retry);
        run.pending = retried.into();
        run.count = run.position + run.pending.len();
        self.send_to_queue(others);
    }

    /// In the status bar: a transfer of the tab that goes on without its window, and a button that
    /// opens the window again.
    pub(super) fn show_hidden_transfer(
        &mut self,
        ui: &mut egui::Ui,
        tab_id: Uuid,
        width: f32,
        txt: &UiText,
    ) {
        let is_other_shown = self.fg_progress.open && !self.fg_progress.finished;
        let Some(run) = self.fg_runs.iter_mut().find(|run| run.is_unwatched(tab_id)) else {
            return;
        };
        let source = run.running.as_ref().map_or("", |item| item.source.as_str());
        let text = format!("{} {}", txt.fg_running_hidden, shown_name(source));
        ui.separator();
        ui.scope(|ui| {
            ui.set_max_width(width);
            let button = ui.add_enabled_ui(!is_other_shown, |ui| {
                icons::icon_button(ui, IconKind::View, txt.fg_show, &text)
            });
            let label = egui::Label::new(RichText::new(&text).small()).truncate();
            ui.add(label).on_hover_text(&text);
            if button.inner.clicked() {
                run.hidden = false;
                self.fg_progress = run.window();
            }
        });
    }

    pub(super) fn has_hidden_transfer(&self, tab_id: Uuid) -> bool {
        self.fg_runs.iter().any(|run| run.is_unwatched(tab_id))
    }

    /// The user has agreed to lose the transfers of the tab together with its session.
    pub(super) fn give_up_foreground(&mut self, tab_id: Uuid) {
        for run in self.fg_runs.iter_mut().filter(|run| run.tab_id == tab_id) {
            run.pending.clear();
            run.given_up = true;
        }
    }

    pub(super) fn queue_item_ended(&mut self, tab_id: Uuid, item_id: Uuid, tally: TransferTally) {
        if let Some(tab) = self.tab_by_id_mut(tab_id) {
            let run = &mut tab.queue_run;
            run.ended.insert(item_id);
            run.has_results = true;
            if !tally.failed.is_empty() {
                run.failed.push(item_id);
            }
            run.tally.add(tally);
        }
    }

    pub(super) fn queue_updated(&mut self, tab_id: Uuid, items: Vec<QueueItemSnapshot>) {
        let Some(tab) = self.tab_by_id_mut(tab_id) else {
            return;
        };
        tab.queue_items = items;
        let (items, run) = (&tab.queue_items, &mut tab.queue_run);
        for item in items.iter().filter(|item| is_unfinished(item.status)) {
            run.ended.remove(&item.id);
            run.was_active = true;
        }
        let is_paused = tab.queue_paused;
        let goes_on = |item: &QueueItemSnapshot| {
            matches!(item.status, TransferStatus::Running | TransferStatus::Pending)
                && !item.paused
                && !is_paused
        };
        // The result of an item comes after an update that shows its end already.
        let is_known = |item: &QueueItemSnapshot| {
            !matches!(item.status, TransferStatus::Completed | TransferStatus::Failed)
                || run.ended.contains(&item.id)
        };
        if items.iter().any(goes_on) || !items.iter().all(is_known) {
            return;
        }
        let is_empty = !items.iter().any(|item| is_unfinished(item.status));
        if run.failed.is_empty() && !is_empty {
            // Paused, and there is nothing to tell yet.
            return;
        }
        let tally = std::mem::take(&mut run.tally);
        let failed = std::mem::take(&mut run.failed);
        let was_active = run.was_active && is_empty;
        run.was_active &= !is_empty;
        let connected = tab.connected;
        // The user has closed a session that has not failed.
        let is_told = is_empty
            && std::mem::take(&mut run.has_results)
            && (connected || !failed.is_empty());
        if is_told {
            let text = tally_text(&tally, UiText::for_lang(self.prefs.lang));
            self.work_ended(tab_id, text, !failed.is_empty());
        }
        if !failed.is_empty() {
            self.push_report(Report {
                source: ReportSource::Queue {
                    tab_id,
                    items: failed,
                },
                tally,
                stopped: None,
                notes: Vec::new(),
                runs_rest: false,
            });
        } else if was_active
            && connected
            && self.prefs.queue_once_empty == QueueOnceEmptyAction::Disconnect
        {
            self.disconnect_when_idle(tab_id);
        }
    }

    pub(super) fn synchronization_ended(
        &mut self,
        id: Uuid,
        run: Box<SyncRun>,
        summary: SyncSummary,
        undone: Vec<UndoneSyncItem>,
        end: SyncEnd,
        rest: TransferRest,
    ) {
        let txt = UiText::for_lang(self.prefs.lang);
        let tab_id = run.scope.tab_id;
        let status = sync_summary_text(&summary, undone.len(), &end, txt);
        if end != SyncEnd::Cancelled {
            let has_failed = !undone.is_empty() || end != SyncEnd::Finished;
            self.work_ended(tab_id, status.clone(), has_failed);
        }
        let server = run.server.clone();
        self.sync_dialog.execution_ended(id, server, &undone, rest.clone(), status);
        let session = self.server_of(tab_id);
        let list = self.sync_dialog.checklist.as_ref().filter(|c| c.scope.tab_id == tab_id);
        if session.is_some() && list.is_some_and(|list| session.as_ref() != Some(&list.server)) {
            // The tab was connected to another server before this one could be stopped.
            self.sync_dialog.checklist = None;
        }
        self.refresh_tab(tab_id);
        // A list from before is out of date. One of other directories still tells what is wrong
        // there.
        self.reports.retain(|report| match &report.source {
            ReportSource::Synchronization { run: before, .. } => {
                before.scope.tab_id != tab_id
                    || before.server != run.server
                    || before.scope.local_root != run.scope.local_root
                    || before.scope.remote_root != run.scope.remote_root
            }
            _ => true,
        });
        if undone.is_empty() {
            if let SyncEnd::Stopped(reason) = end {
                self.log_error(format!("{} {reason}.", txt.sync_err_failed));
            }
            return;
        }
        for undone in undone.iter().filter(|undone| undone.half_written) {
            if let Some(text) = undone_text(undone, &run.scope, txt) {
                self.push_log(LogLevel::Warn, format!("{}: {text}", undone.path));
            }
        }
        if let Some(report) = undone_report(run, &summary, undone, end, rest, txt) {
            self.push_report(report);
        }
    }

    fn push_report(&mut self, mut report: Report) {
        let txt = UiText::for_lang(self.prefs.lang);
        for (path, reason) in &mut report.tally.failed {
            *path = shown_name(path).into_owned();
            *reason = shown_text(reason).into_owned();
        }
        report.stopped = report.stopped.map(|reason| shown_text(&reason).into_owned());
        let summary = tally_text(&report.tally, txt);
        self.push_log(LogLevel::Error, format!("{}: {summary}", txt.rp_title));
        if let ReportSource::Queue { tab_id, items } = &report.source {
            // More have failed before the user has closed the message.
            for open in &mut self.reports {
                if let ReportSource::Queue { tab_id: tab, items: known } = &mut open.source {
                    if tab == tab_id {
                        known.extend(items);
                        open.tally.add(report.tally);
                        return;
                    }
                }
            }
        }
        self.reports.push(report);
    }

    /// Servers of the reports that offer to try again as soon as the tab is connected there.
    pub(super) fn servers_of_reports(&self, tab_id: Uuid) -> impl Iterator<Item = &ServerIdentity> {
        self.reports.iter().filter_map(move |report| match &report.source {
            // The queue does not outlive its session.
            ReportSource::Queue { .. } => None,
            ReportSource::Foreground { tab_id: tab, items } => {
                items.first().filter(|_| *tab == tab_id)?.server.as_ref()
            }
            ReportSource::Synchronization { run, .. } => {
                (run.scope.tab_id == tab_id).then_some(&run.server)
            }
        })
    }

    fn can_retry(&self, source: &ReportSource) -> bool {
        let is_connected =
            |tab_id: Uuid| self.tab_by_id(tab_id).filter(|tab| tab.connected);
        match source {
            ReportSource::Queue { tab_id, items } => is_connected(*tab_id).is_some_and(|tab| {
                let mut queued = tab.queue_items.iter();
                queued.any(|i| i.status == TransferStatus::Failed && items.contains(&i.id))
            }),
            ReportSource::Foreground { tab_id, items } => is_connected(*tab_id)
                .is_some_and(|tab| items.iter().all(|item| item.server == tab.server)),
            ReportSource::Synchronization { run, .. } => {
                let tab_id = run.scope.tab_id;
                is_connected(tab_id).is_some_and(|tab| tab.server.as_ref() == Some(&run.server))
                    && !self.sync_dialog.is_executing(tab_id)
            }
        }
    }

    fn retry_report(&mut self, report: Report) {
        match report.source {
            ReportSource::Queue { tab_id, items } => {
                for item_id in items {
                    let _ = self.cmd_tx.send(UiCommand::QueueRetryItem { tab_id, item_id });
                }
            }
            ReportSource::Foreground { mut items, .. } => {
                // The answers for all files were about the first run.
                let batch = TransferBatch::new();
                for item in &mut items {
                    item.id = Uuid::new_v4();
                    item.batch = batch.clone();
                    item.is_retry = true;
                }
                if let Some(mut run) = ForegroundRun::new(items, self.prefs.queue_once_empty) {
                    run.hidden = self.fg_progress.open && !self.fg_progress.finished;
                    self.dispatch_foreground(run);
                }
            }
            ReportSource::Synchronization { run, items, rest } => {
                let txt = UiText::for_lang(self.prefs.lang);
                let _ = self.cmd_tx.send(self.sync_dialog.retry(*run, items, rest, txt));
            }
        }
    }

    pub(super) fn render_reports(&mut self, ctx: &egui::Context, txt: &UiText) {
        let Some(report) = self.reports.first() else {
            return;
        };
        let view = report.view(self.reports.len() - 1, self.can_retry(&report.source));
        match show_transfer_report(ctx, &view, txt) {
            ReportAction::None => {}
            ReportAction::Close => {
                self.reports.remove(0);
            }
            ReportAction::Retry => {
                let report = self.reports.remove(0);
                self.retry_report(report);
            }
        }
    }

    /// Everything that the user has not read yet about what has gone wrong.
    pub(super) fn report_texts(&self, txt: &UiText) -> Vec<String> {
        let reports = self.reports.iter().map(|report| copied_text(&report.view(0, false), txt));
        reports.chain(self.error_messages.iter().cloned()).collect()
    }

    /// Report of the visual audit.
    pub(super) fn show_audit_report(&mut self) {
        let mut failed: Vec<(String, String)> = vec![
            (
                r"C:\Projects\rustscp-web\data\customers.accdb".into(),
                "The process cannot access the file because it is being used by another process. (os error 32)".into(),
            ),
            (
                r"C:\Projects\rustscp-web\Tài liệu\Hướng dẫn cài đặt.docx".into(),
                "Permission denied: /var/www/production/Tài liệu/Hướng dẫn cài đặt.docx".into(),
            ),
        ];
        failed.extend((1..=40).map(|n| {
            let path = format!(r"C:\Projects\rustscp-web\cache\session-{n:03}.lock");
            (path, "Permission denied".to_string())
        }));
        let item = PendingForegroundItem {
            id: Uuid::new_v4(),
            tab_id: self.tabs[0].id,
            server: None,
            direction: TransferDirection::Upload,
            source: r"C:\Projects\rustscp-web".into(),
            destination: "/var/www/production".into(),
            is_dir: true,
            is_link: false,
            delete_source: false,
            options: TransferOptions::default(),
            batch: TransferBatch::new(),
            rest: TransferRest::default(),
            is_retry: false,
        };
        self.reports.push(Report {
            source: ReportSource::Foreground {
                tab_id: item.tab_id,
                items: vec![item],
            },
            tally: TransferTally {
                files: 1284,
                failed,
                ..Default::default()
            },
            stopped: None,
            notes: Vec::new(),
            runs_rest: false,
        });
    }

    /// End of the synchronization that the visual audit shows, after the user has stopped it.
    pub(super) fn show_audit_stopped_synchronization(&mut self) {
        let tab = &self.tabs[0];
        let run = SyncRun {
            scope: SyncScope {
                tab_id: tab.id,
                local_root: tab.local_dir.clone(),
                remote_root: tab.remote_dir.clone(),
                options: self.sync_dialog.options(&self.transfer_options),
            },
            server: ServerIdentity::new(&tab.config.clone().unwrap_or_default(), None),
            use_trash: true,
        };
        let refused = "Permission denied: /var/www/production/Cargo.toml";
        let undone = [
            ("server.rs", UndoneReason::NotReached, true),
            ("Cargo.toml", UndoneReason::Failed(refused.into()), false),
            ("deploy.sh", UndoneReason::NotReached, false),
        ]
        .map(|(name, reason, half_written)| UndoneSyncItem {
            item: SyncChecklistItem {
                relative_path: name.into(),
                is_dir: false,
                kind: SyncActionKind::UploadUpdate,
                local_size: Some(48_920),
                remote_size: Some(47_616),
                local_mtime: Some(SystemTime::now()),
                remote_mtime: Some(SystemTime::UNIX_EPOCH),
                selected: true,
            },
            path: run.scope.local_root.join(name).display().to_string(),
            reason,
            half_written,
        });
        let undone: Vec<_> = undone.into();
        let items = undone.iter().map(|undone| undone.item.clone()).collect();
        let list = SyncChecklist::new(run.scope.clone(), run.server.clone(), items);
        self.sync_dialog.checklist = Some(list);
        self.show_audit_synchronization(false);
        let Some((id, _)) = self.sync_dialog.executions().next() else {
            return;
        };
        let summary = SyncSummary {
            uploaded: 12,
            ..Default::default()
        };
        let txt = UiText::for_lang(self.prefs.lang);
        let (end, rest) = (SyncEnd::Cancelled, TransferRest::default());
        let status = sync_summary_text(&summary, undone.len(), &end, txt);
        let server = run.server.clone();
        self.sync_dialog.execution_ended(id, server, &undone, rest.clone(), status);
        self.reports.extend(undone_report(Box::new(run), &summary, undone, end, rest, txt));
    }
}

#[cfg(test)]
mod tests {
    use super::super::commands::tests::{connected, identity, sent, Headless};
    use super::*;
    use crate::messages::SyncScope;

    fn en() -> &'static UiText {
        UiText::for_lang(Lang::En)
    }

    fn item(status: TransferStatus) -> QueueItemSnapshot {
        QueueItemSnapshot {
            id: Uuid::new_v4(),
            status,
            ..demo_queue_items().remove(0)
        }
    }

    fn failure(files: u64, rows: &[(&str, &str)]) -> TransferTally {
        TransferTally {
            files,
            failed: rows.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
            ..Default::default()
        }
    }

    fn retried(cmd: UiCommand) -> Option<Uuid> {
        match cmd {
            UiCommand::QueueRetryItem { item_id, .. } => Some(item_id),
            _ => None,
        }
    }

    #[test]
    fn end_of_the_queue_is_told_once_with_everything_that_failed() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        let send = |event| events.send(event).unwrap();
        let mut items: Vec<_> = [(); 4].map(|()| item(TransferStatus::Running)).into();
        let update = |items: &[QueueItemSnapshot]| AppEvent::QueueUpdated {
            tab_id,
            items: items.to_vec(),
        };
        let ended = |item: &QueueItemSnapshot, tally| AppEvent::QueueItemEnded {
            tab_id,
            item_id: item.id,
            tally,
        };
        send(update(&items));
        send(ended(&items[0], failure(3, &[("/tree/a", "locked"), ("/tree/b", "refused")])));
        items[0].status = TransferStatus::Failed;
        send(update(&items));
        send(ended(&items[1], failure(1, &[])));
        items[1].status = TransferStatus::Completed;
        send(update(&items));
        ui.settle();
        assert!(ui.app.reports.is_empty(), "the queue goes on");

        // The last update can come before the result that belongs to it.
        items[2].status = TransferStatus::Failed;
        items[3].status = TransferStatus::Cancelled;
        send(update(&items));
        ui.settle();
        assert!(ui.app.reports.is_empty());
        send(ended(&items[2], failure(0, &[("/c", "no space")])));
        send(update(&items));
        ui.settle();
        assert!(ui.app.any_modal_open() && ui.app.reports.len() == 1);
        assert!(ui.shows(&format!("{} 4. {} 3.", txt.rp_files, txt.rp_failed)));
        for text in ["/tree/a", "locked", "/tree/b", "refused", "/c", "no space"] {
            assert!(ui.shows(text), "{text}");
        }
        send(update(&items));
        ui.settle();
        assert_eq!(ui.app.reports.len(), 1, "told once");

        // Only the failed items are tried again, and the next message is about that.
        ui.click_button(txt.rp_retry, txt.rp_copy);
        ui.settle();
        assert_eq!(sent(&mut commands, retried), Some(items[0].id));
        assert_eq!(sent(&mut commands, retried), Some(items[2].id));
        assert_eq!(sent(&mut commands, retried), None);
        assert!(ui.app.reports.is_empty());
        for item in [0, 2] {
            items[item].status = TransferStatus::Running;
        }
        send(update(&items));
        for (item, tally) in [(0, failure(1, &[])), (2, failure(0, &[("/c", "no space")]))] {
            send(ended(&items[item], tally));
        }
        items[0].status = TransferStatus::Completed;
        items[2].status = TransferStatus::Failed;
        send(update(&items));
        ui.settle();
        assert!(ui.shows(&format!("{} 1. {} 1.", txt.rp_files, txt.rp_failed)));

        // There is no queue any more after the session was closed.
        ui.app.tabs[0].connected = false;
        ui.settle();
        assert!(!ui.shows(txt.rp_retry) && ui.shows(txt.rp_no_retry));
        // It gets no keys until it can have been seen.
        ui.wait_until_seen();
        ui.press(egui::Modifiers::NONE, Key::Enter);
        assert!(ui.app.reports.is_empty());
    }

    #[test]
    fn queue_that_ends_with_failures_does_not_disconnect() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        ui.app.prefs.queue_once_empty = QueueOnceEmptyAction::Disconnect;
        let tab_id = ui.app.tabs[0].id;
        let is_disconnect = |cmd| matches!(cmd, UiCommand::Disconnect { .. }).then_some(());
        for fails in [true, false] {
            let mut one = item(TransferStatus::Running);
            let update = |item: &QueueItemSnapshot| AppEvent::QueueUpdated {
                tab_id,
                items: vec![item.clone()],
            };
            let _ = events.send(update(&one));
            let rows: &[(&str, &str)] = if fails { &[("/a", "refused")] } else { &[] };
            let _ = events.send(AppEvent::QueueItemEnded {
                tab_id,
                item_id: one.id,
                tally: failure(1, rows),
            });
            one.status = if fails { TransferStatus::Failed } else { TransferStatus::Completed };
            let _ = events.send(update(&one));
            ui.settle();
            assert_eq!(sent(&mut commands, is_disconnect).is_none(), fails);
            assert_eq!(ui.app.reports.len(), usize::from(fails));
            ui.app.reports.clear();
        }
    }

    #[test]
    fn new_session_does_not_show_the_queue_of_the_one_before() {
        let mut ui = Headless::new();
        let (events, _commands) = ui.detach_backend();
        let tab_id = ui.app.tabs[0].id;
        ui.app.tabs[0].queue_paused = true;
        assert!(!ui.app.tabs[0].queue_items.is_empty());
        let _ = events.send(connected(tab_id, identity("a")));
        ui.step(Vec::new());
        assert!(ui.app.tabs[0].queue_items.is_empty() && !ui.app.tabs[0].queue_paused);
    }

    #[test]
    fn waiting_for_a_connection_is_shown_and_can_be_cancelled() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        let mut waiting = item(TransferStatus::Running);
        waiting.reconnecting = Some("no answer".into());
        let item_id = waiting.id;
        let _ = events.send(AppEvent::QueueUpdated {
            tab_id,
            items: vec![waiting.clone()],
        });
        ui.settle();
        assert!(ui.shows(txt.q_status_reconnecting));
        assert_eq!(ui.app.unfinished_transfers(None).0, [item_id]);
        waiting.reconnecting = None;
        let items = vec![waiting];
        let _ = events.send(AppEvent::QueueUpdated { tab_id, items });
        ui.settle();
        assert!(!ui.shows(txt.q_status_reconnecting));

        let fg = start_two(&mut ui, &mut commands);
        let progress = |reconnecting: Option<&str>| AppEvent::ForegroundProgress {
            item_id: fg.0,
            progress: rscp_core::TransferProgress {
                // In a directory every file has its own.
                item_id: Uuid::new_v4(),
                direction: TransferDirection::Download,
                source: "/dir/file".into(),
                destination: "file".into(),
                bytes_transferred: 1,
                total_bytes: 2,
                speed_bps: 0,
                eta_secs: None,
                status: TransferStatus::Running,
                error: None,
                reconnecting: reconnecting.map(str::to_string),
            },
        };
        let _ = events.send(progress(Some("cable cut")));
        ui.settle();
        assert!(ui.shows(txt.q_status_reconnecting) && ui.shows_part("cable cut"));
        ui.click_button(txt.btn_cancel, txt.fg_proceed_bg);
        let cancelled = sent(&mut commands, |cmd| match cmd {
            UiCommand::ForegroundTransferCancel { item_id } => Some(item_id),
            _ => None,
        });
        assert_eq!(cancelled, Some(fg.0));
        let _ = events.send(progress(None));
        ui.settle();
        assert!(!ui.shows(txt.q_status_reconnecting));

        // The second file does not start.
        let _ = events.send(done(fg.0, TransferTally::default(), ForegroundEnd::Cancelled));
        ui.settle();
        assert!(ui.shows(txt.fg_cancelled) && ui.app.fg_runs.is_empty());
        assert!(sent(&mut commands, foreground).is_none() && ui.app.reports.is_empty());
    }

    fn foreground(cmd: UiCommand) -> Option<(Uuid, String, TransferRest)> {
        match cmd {
            UiCommand::ForegroundTransfer {
                item_id,
                source,
                rest,
                ..
            } => Some((item_id, source, rest)),
            _ => None,
        }
    }

    fn done(item_id: Uuid, tally: TransferTally, end: ForegroundEnd) -> AppEvent {
        AppEvent::ForegroundDone {
            item_id,
            tally,
            end,
        }
    }

    /// Starts to download two files in the foreground. Returns the first one.
    fn start_two(
        ui: &mut Headless,
        commands: &mut mpsc::UnboundedReceiver<UiCommand>,
    ) -> (Uuid, String, TransferRest) {
        ui.app.prefs.confirm_copy = false;
        ui.app.prefs.transfer_in_background_default = false;
        ui.app.active_pane = ActivePane::Remote;
        ui.app.tabs[0].remote_selected = HashSet::from([4, 5]);
        ui.app.trigger_transfer_selected();
        let first = sent(commands, foreground).expect("first file");
        assert!(sent(commands, foreground).is_none(), "one after another");
        first
    }

    /// `file` is the number of a file in the item.
    fn progressed(item_id: Uuid, file: u128, bytes: u64, status: TransferStatus) -> AppEvent {
        AppEvent::ForegroundProgress {
            item_id,
            progress: TransferProgress {
                item_id: Uuid::from_u128(file),
                direction: TransferDirection::Download,
                source: format!("/dir/{file}"),
                destination: file.to_string(),
                bytes_transferred: bytes,
                total_bytes: 3 << 20,
                speed_bps: 0,
                eta_secs: None,
                status,
                error: None,
                reconnecting: None,
            },
        }
    }

    #[test]
    fn speed_chosen_for_one_file_holds_for_the_rest() {
        let limits = |cmd| match cmd {
            UiCommand::ForegroundTransfer { options, .. } => Some(options.speed_limit_bps),
            UiCommand::Download { options, .. } => Some(options.speed_limit_bps),
            _ => None,
        };
        let live = |cmd| match cmd {
            UiCommand::ForegroundTransferSetSpeed {
                item_id,
                speed_limit_bps,
            } => Some((item_id, speed_limit_bps)),
            _ => None,
        };
        let slow = Some(64 * 1024);
        for chosen in [slow, None] {
            let mut ui = Headless::new();
            let (events, mut commands) = ui.detach_backend();
            ui.app.transfer_options.speed_limit_bps = Some(512 * 1024);
            let (first, ..) = start_two(&mut ui, &mut commands);
            for bps in [slow, chosen] {
                ui.app.set_foreground_speed(first, bps);
                assert_eq!(sent(&mut commands, live), Some((first, bps)));
            }
            let _ = events.send(done(first, failure(1, &[]), ForegroundEnd::Finished));
            ui.settle();
            assert_eq!(sent(&mut commands, limits), Some(chosen));
            let kb = chosen.map_or(0, |bps| bps / 1024);
            assert_eq!(ui.app.fg_progress.speed_limit_kb, kb);

            ui.app.fg_progress.finished = true;
            let (first, ..) = start_two(&mut ui, &mut commands);
            ui.app.set_foreground_speed(first, chosen);
            ui.click_button(en().fg_proceed_bg, en().btn_cancel);
            assert_eq!(sent(&mut commands, limits), Some(chosen), "in the queue");
        }
    }

    #[test]
    fn progress_counts_the_items_and_all_bytes() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let mb = |count: u64| count << 20;
        let (first, ..) = start_two(&mut ui, &mut commands);
        let started_at = ui.app.fg_progress.started_at;
        let running = TransferStatus::Running;
        for event in [
            progressed(first, 1, mb(1), running),
            progressed(first, 1, mb(3), running),
            // One that has to be transferred again.
            progressed(first, 2, mb(2), running),
            progressed(first, 2, mb(1), running),
        ] {
            let _ = events.send(event);
        }
        ui.settle();
        assert!(ui.shows("1/2") && ui.shows(&rscp_core::format_size(mb(4))));

        // The connection is lost between two files, which is neither a file nor a new beginning.
        let mut waiting = progressed(first, 0, 0, running);
        if let AppEvent::ForegroundProgress { progress, .. } = &mut waiting {
            (progress.total_bytes, progress.reconnecting) = (0, Some("cable cut".into()));
        }
        let _ = events.send(waiting);
        ui.settle();
        assert!(ui.shows(en().q_status_reconnecting) && ui.shows_part("cable cut"));
        let shown = ui.app.fg_progress.progress.as_ref().unwrap();
        assert_eq!((shown.bytes_transferred, shown.total_bytes), (mb(1), mb(3)));
        assert_eq!(ui.app.fg_progress.run_bytes, mb(4));
        let _ = events.send(progressed(first, 0, 0, running));
        ui.settle();
        assert!(!ui.shows(en().q_status_reconnecting));

        let _ = events.send(done(first, failure(2, &[]), ForegroundEnd::Finished));
        ui.settle();
        let (second, ..) = sent(&mut commands, foreground).expect("second file");
        // The user does not want to replace the target, and the program tells it like a success.
        let _ = events.send(progressed(second, 1, mb(3), TransferStatus::Completed));
        ui.settle();
        assert!(ui.shows("2/2") && ui.app.fg_progress.run_bytes == mb(7));
        assert_eq!(ui.app.fg_progress.started_at, started_at, "one clock for all of them");
        let _ = events.send(done(second, failure(0, &[]), ForegroundEnd::Finished));
        ui.settle();
        assert!(ui.app.fg_progress.finished && ui.app.fg_progress.run_bytes == mb(4));
    }

    #[test]
    fn hidden_transfer_can_be_shown_and_cancelled_again() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = en();
        let (first, path, _) = start_two(&mut ui, &mut commands);
        ui.app.fg_progress.once_finished = QueueOnceEmptyAction::Disconnect;
        ui.click_button(txt.fg_proceed_bg, txt.btn_cancel);
        let _ = events.send(progressed(first, 1, 5, TransferStatus::Running));
        ui.settle();
        let status = format!("{} {path}", txt.fg_running_hidden);
        assert!(!ui.app.fg_progress.open && ui.shows(&status));

        // One window is enough.
        ui.app.trigger_transfer_selected();
        let (other, ..) = sent(&mut commands, foreground).expect("another action");
        ui.click_button(txt.fg_show, &status);
        assert_eq!(ui.app.fg_progress.item_id, Some(other));
        let _ = events.send(done(other, TransferTally::default(), ForegroundEnd::Cancelled));
        ui.settle();

        ui.click_button(txt.fg_show, &status);
        ui.settle();
        let shown = &ui.app.fg_progress;
        assert!(shown.open && !shown.finished && shown.item_id == Some(first));
        assert_eq!((shown.position, shown.count, shown.run_bytes), (1, 1, 5));
        assert_eq!(shown.once_finished, QueueOnceEmptyAction::Disconnect);
        assert!(!ui.shows(&status));
        ui.click_button(txt.btn_cancel, txt.fg_proceed_bg);
        let cancelled = sent(&mut commands, |cmd| match cmd {
            UiCommand::ForegroundTransferCancel { item_id } => Some(item_id),
            _ => None,
        });
        assert_eq!(cancelled, Some(first));

        // Nothing is left of it in the status bar once its session is given up.
        ui.click_button(txt.fg_proceed_bg, txt.btn_cancel);
        ui.settle();
        assert!(ui.shows(&status));
        ui.app.give_up_foreground(ui.app.tabs[0].id);
        ui.settle();
        assert!(!ui.shows(&status));
    }

    #[test]
    fn foreground_goes_on_after_a_failure_and_tries_only_that_again() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = en();
        let (first, path, _) = start_two(&mut ui, &mut commands);
        let refused = failure(0, &[(path.as_str(), "refused")]);
        let _ = events.send(done(first, refused.clone(), ForegroundEnd::Finished));
        ui.settle();
        assert!(ui.app.reports.is_empty() && ui.app.fg_progress.open, "not before the end");
        let (second, other, _) = sent(&mut commands, foreground).expect("second file");
        assert_ne!(path, other);
        let _ = events.send(done(second, failure(1, &[]), ForegroundEnd::Finished));
        ui.settle();
        assert!(!ui.app.fg_progress.open && ui.app.error_messages.is_empty(), "one message");
        assert!(ui.shows(&path) && ui.shows("refused"));
        assert!(ui.shows(&format!("{} 1. {} 1.", txt.rp_files, txt.rp_failed)));

        ui.click_button(txt.rp_retry, txt.rp_copy);
        ui.settle();
        let (again, source, _) = sent(&mut commands, foreground).expect("the failed file");
        assert!(source == path && again != first && ui.app.fg_progress.open);
        let _ = events.send(done(again, failure(1, &[]), ForegroundEnd::Finished));
        ui.settle();
        assert!(sent(&mut commands, foreground).is_none());
        assert!(ui.app.reports.is_empty() && ui.app.fg_progress.finished);
    }

    #[test]
    fn lost_connection_ends_the_foreground_and_tells_what_was_not_started() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = en();
        let (first, path, _) = start_two(&mut ui, &mut commands);
        let lost = failure(0, &[(path.as_str(), "cable cut")]);
        let _ = events.send(done(first, lost, ForegroundEnd::Hopeless));
        ui.settle();
        assert!(sent(&mut commands, foreground).is_none());
        assert!(ui.shows(&format!("{} cable cut", txt.rp_stopped)) && ui.shows(txt.rp_not_reached));
        ui.click_button(txt.rp_retry, txt.rp_copy);
        ui.settle();
        let (id, source, _) = sent(&mut commands, foreground).expect("both again");
        assert_eq!(source, path);

        // Both are given up with the session, without a message about it.
        ui.app.tabs[0].queue_items.clear();
        ui.app.give_up_foreground(ui.app.tabs[0].id);
        let _ = events.send(done(id, TransferTally::default(), ForegroundEnd::Cancelled));
        ui.settle();
        assert!(ui.app.reports.is_empty() && ui.app.fg_runs.is_empty());
        assert!(sent(&mut commands, foreground).is_none());
    }

    #[test]
    fn failed_files_are_tried_again_only_on_their_server() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        ui.app.tabs[0].server = Some(identity("a"));
        let (first, path, _) = start_two(&mut ui, &mut commands);
        let lost = failure(0, &[(path.as_str(), "cable cut")]);
        let _ = events.send(done(first, lost, ForegroundEnd::Hopeless));
        ui.settle();
        assert!(ui.shows(txt.rp_retry));

        // The same tab, but the files would go to another server.
        let _ = events.send(connected(tab_id, identity("b")));
        ui.settle();
        assert!(!ui.shows(txt.rp_retry) && ui.shows(txt.rp_no_retry));
        let _ = events.send(connected(tab_id, identity("a")));
        ui.settle();
        ui.click_button(txt.rp_retry, txt.rp_copy);
        let started = |cmd| match cmd {
            UiCommand::ForegroundTransfer {
                item_id,
                server,
                source,
                ..
            } => Some((item_id, server, source)),
            _ => None,
        };
        let (id, server, source) = sent(&mut commands, started).expect("again");
        assert_eq!((server, source), (Some(identity("a")), path));

        // The backend has got another session a moment before that.
        let _ = events.send(done(id, TransferTally::default(), ForegroundEnd::OtherServer));
        ui.settle();
        assert!(ui.shows(&format!("{} {}", txt.rp_stopped, txt.srv_other)));
        assert!(sent(&mut commands, started).is_none(), "the second file does not start");
    }

    #[test]
    fn transfers_that_cannot_be_watched_go_to_the_queue() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let queued = |cmd| match cmd {
            UiCommand::Download { remote, .. } => Some(remote),
            _ => None,
        };
        let (first, path, _) = start_two(&mut ui, &mut commands);
        // Another action while the first one is shown does not replace it.
        ui.app.trigger_transfer_selected();
        assert!(sent(&mut commands, queued).is_some() && sent(&mut commands, queued).is_some());
        assert_eq!(ui.app.fg_progress.item_id, Some(first));

        ui.click_button(en().fg_proceed_bg, en().btn_cancel);
        ui.settle();
        let other = sent(&mut commands, queued).expect("the file that was not started");
        assert!(other != path && sent(&mut commands, queued).is_none());
        // The running one is still known, and its failure is told.
        assert_eq!(ui.app.fg_runs.len(), 1);
        let refused = failure(0, &[(path.as_str(), "refused")]);
        let _ = events.send(done(first, refused, ForegroundEnd::Finished));
        ui.settle();
        assert!(ui.shows("refused") && ui.app.reports.len() == 1);
    }

    #[test]
    fn synchronization_tells_what_was_not_done_and_repeats_only_that() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = en();
        let tab = &mut ui.app.tabs[0];
        tab.server = Some(identity("a"));
        let run = SyncRun {
            scope: SyncScope {
                tab_id: tab.id,
                local_root: tab.local_dir.clone(),
                remote_root: tab.remote_dir.clone(),
                options: SyncOptions::default(),
            },
            server: identity("a"),
            use_trash: false,
        };
        let list = ui.app.sync_dialog.checklist.take().unwrap().items;
        let undone = |item: usize, reason| UndoneSyncItem {
            item: list[item].clone(),
            path: format!("/{}", list[item].relative_path),
            reason,
            half_written: false,
        };
        let finished = |id, undone, end| AppEvent::SyncFinished {
            id,
            run: Box::new(run.clone()),
            summary: SyncSummary {
                uploaded: 5,
                ..Default::default()
            },
            undone,
            end,
            rest: TransferRest::default(),
        };
        let failed = vec![
            undone(0, UndoneReason::Failed("in use".into())),
            undone(3, UndoneReason::NotTransferred("/server.rs".into())),
        ];
        let _ = events.send(finished(Uuid::new_v4(), failed, SyncEnd::Finished));
        ui.settle();
        assert!(ui.shows(&format!("{} 5. {} 2.", txt.rp_files, txt.rp_failed)));
        assert!(ui.shows("in use"));
        assert!(ui.shows(&format!("{} /server.rs", txt.rp_kept_not_transferred)));

        ui.click_button(txt.rp_retry, txt.rp_copy);
        let execute = |cmd| match cmd {
            UiCommand::SyncExecute { id, items, .. } => Some((id, items)),
            _ => None,
        };
        let (id, items) = sent(&mut commands, execute).expect("again");
        let paths: Vec<_> = items.iter().map(|item| &item.relative_path).collect();
        assert_eq!(paths, [&list[0].relative_path, &list[3].relative_path]);
        assert_eq!(ui.app.unfinished_transfers(None).1, [id]);
        let _ = events.send(finished(id, Vec::new(), SyncEnd::Finished));
        ui.settle();
        assert!(ui.app.reports.is_empty() && ui.app.unfinished_transfers(None).1.is_empty());

        // Closing the session was the wish of the user.
        let left = vec![undone(0, UndoneReason::NotReached)];
        let _ = events.send(finished(Uuid::new_v4(), left, SyncEnd::Cancelled));
        ui.settle();
        assert!(ui.app.reports.is_empty() && ui.app.error_messages.is_empty());

        // The items belong to the first server.
        let left = vec![undone(0, UndoneReason::NotReached)];
        let _ = events.send(finished(Uuid::new_v4(), left, SyncEnd::Stopped("cut".into())));
        ui.app.tabs[0].server = Some(identity("b"));
        ui.settle();
        assert!(ui.shows(&format!("{} cut", txt.rp_stopped)) && !ui.shows(txt.rp_retry));
    }

    #[test]
    fn stopped_synchronization_tells_what_is_damaged_and_what_has_failed() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = en();
        let tab = &mut ui.app.tabs[0];
        tab.server = Some(identity("a"));
        let in_dir = |local: &str, remote: &str| SyncRun {
            scope: SyncScope {
                tab_id: tab.id,
                local_root: local.into(),
                remote_root: remote.into(),
                options: SyncOptions::default(),
            },
            server: identity("a"),
            use_trash: false,
        };
        let (here, elsewhere) = (in_dir("data", "/r"), in_dir("other", "/other"));
        let sample = ui.app.sync_dialog.checklist.take().unwrap().items.remove(0);
        let undone = |kind, name: &str, reason, half_written| UndoneSyncItem {
            item: SyncChecklistItem {
                relative_path: name.into(),
                kind,
                ..sample.clone()
            },
            path: format!("source of {name}"),
            reason,
            half_written,
        };
        let failed = |reason: &str| UndoneReason::Failed(reason.into());
        let ended = |id, run: &SyncRun, undone, end| AppEvent::SyncFinished {
            id,
            run: Box::new(run.clone()),
            summary: SyncSummary {
                uploaded: 5,
                ..Default::default()
            },
            undone,
            end,
            rest: TransferRest::default(),
        };
        let (up, down) = (SyncActionKind::UploadUpdate, SyncActionKind::DownloadNew);
        let left = vec![
            undone(up, "in use", failed("locked"), false),
            undone(up, "sub/half", UndoneReason::NotReached, true),
            undone(up, "later", UndoneReason::NotReached, false),
            undone(up, "last", UndoneReason::NotReached, false),
            undone(down, "sub/here", failed("disk full"), true),
        ];
        let _ = events.send(ended(Uuid::new_v4(), &here, left, SyncEnd::Cancelled));
        ui.settle();
        let local = Path::new("data").join("sub").join("here");
        let texts = [
            format!("{}: /r/sub/half", txt.inc_remote),
            format!("{}: {}. disk full", txt.inc_local, local.display()),
            "locked".to_string(),
        ];
        for text in &texts {
            assert!(ui.shows(text), "{text}");
        }
        let rows = &ui.app.reports[0].tally.failed;
        let reasons: Vec<_> = rows.iter().map(|(_, reason)| reason).collect();
        assert_eq!(reasons, texts.iter().collect::<Vec<_>>(), "what is damaged comes first");
        assert!(ui.shows(&format!("{} 5. {} 3.", txt.rp_files, txt.rp_failed)));
        assert!(ui.shows(&format!("{} {} 2.", txt.sync_stopped, txt.rp_not_begun)));
        assert!(ui.shows(txt.inc_hint) && !ui.shows("source of later"));
        assert!(ui.app.logs.iter().any(|log| log.message.contains(&texts[0])));

        // The report is still needed after something else was synchronized.
        let _ = events.send(ended(Uuid::new_v4(), &elsewhere, Vec::new(), SyncEnd::Finished));
        ui.settle();
        assert!(ui.shows(&texts[0]) && !ui.shows(txt.rp_retry));
        ui.click_button(txt.rp_run_rest, txt.rp_copy);
        let begun = sent(&mut commands, |cmd| match cmd {
            UiCommand::SyncExecute { id, items, .. } => Some((id, items)),
            _ => None,
        });
        let (id, items) = begun.expect("the rest");
        assert_eq!(items.len(), 5, "also what is not listed");
        assert!(ui.app.reports.is_empty());

        // An error can leave an incomplete file behind as well.
        let left = vec![
            undone(up, "cut", failed("cable cut"), true),
            undone(up, "later", UndoneReason::NotReached, false),
        ];
        let _ = events.send(ended(id, &here, left, SyncEnd::Stopped("cable cut".into())));
        ui.settle();
        assert!(ui.shows(&format!("{}: /r/cut. cable cut", txt.inc_remote)));
        assert!(ui.shows(txt.inc_hint) && ui.shows(txt.rp_not_reached) && ui.shows(txt.rp_retry));

        // Failures without damage have no such hint.
        let left = vec![undone(up, "in use", failed("locked"), false)];
        let _ = events.send(ended(Uuid::new_v4(), &here, left, SyncEnd::Cancelled));
        ui.settle();
        assert!(ui.app.reports.len() == 1 && ui.shows("locked") && !ui.shows(txt.inc_hint));
    }

    #[test]
    fn audit_shows_the_report_after_a_stop() {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        ui.app.show_audit_synchronization(true);
        ui.settle();
        ui.app.show_audit_stopped_synchronization();
        ui.settle();
        assert!(ui.app.sync_dialog.executions().next().is_none());
        assert!(ui.shows(en().inc_hint) && ui.shows(en().inc_remote));
    }

    fn wait(ui: &mut Headless, what: &str, is_true: &dyn Fn(&RustScpApp) -> bool) {
        let started = Instant::now();
        while !is_true(&ui.app) {
            assert!(started.elapsed() < Duration::from_secs(20), "{what}");
            std::thread::sleep(Duration::from_millis(5));
            ui.step(Vec::new());
        }
        ui.settle();
    }

    /// Connects the first tab with the real backend, and a local directory in place of a server.
    fn connect_to_directory(ui: &mut Headless, dir: &Path) {
        let place = dir.to_string_lossy().into_owned();
        let config = SessionConfig {
            protocol: Protocol::Local,
            host: place.clone(),
            initial_remote_dir: Some(place),
            ..Default::default()
        };
        ui.app.connect_tab(ui.app.tabs[0].id, config);
        ui.app.tabs[0].connected = false;
        wait(ui, "connected", &|app| app.tabs[0].connected);
    }

    #[test]
    fn moving_a_local_link_to_a_directory_keeps_what_is_behind_it() {
        for is_background in [true, false] {
            let mut ui = Headless::new();
            let base = ui.dir.path().to_path_buf();
            let (data, link, target) = (base.join("data"), base.join("link"), base.join("server"));
            std::fs::create_dir(&target).unwrap();
            std::fs::create_dir(&data).unwrap();
            std::fs::write(data.join("file"), "text").unwrap();
            super::super::commands::tests::link_dir(&data, &link);
            connect_to_directory(&mut ui, &target);
            let tab = &ui.app.tabs[0];
            let items = vec![PendingForegroundItem {
                id: Uuid::new_v4(),
                tab_id: tab.id,
                server: tab.server.clone(),
                direction: TransferDirection::Upload,
                source: link.to_string_lossy().into_owned(),
                destination: format!("{}/link", target.to_string_lossy().replace('\\', "/")),
                is_dir: true,
                is_link: false,
                delete_source: true,
                options: TransferOptions::default(),
                batch: TransferBatch::new(),
                rest: TransferRest::default(),
                is_retry: false,
            }];
            if is_background {
                ui.app.send_to_queue(items);
                let is_done = |app: &RustScpApp| {
                    let items = &app.tabs[0].queue_items;
                    !items.is_empty() && !items.iter().any(|item| is_unfinished(item.status))
                };
                wait(&mut ui, "the queue", &is_done);
            } else {
                ui.app.start_foreground_items(items);
                wait(&mut ui, "the transfer", &|app| app.fg_runs.is_empty());
            }
            assert!(ui.app.reports.is_empty());
            let copy = std::fs::read_to_string(target.join("link").join("file"));
            assert_eq!(copy.unwrap(), "text");
            assert_eq!(std::fs::read_to_string(link.join("file")).unwrap(), "text");
        }
    }

    #[cfg(windows)]
    #[test]
    fn file_in_use_is_transferred_by_trying_again() {
        use std::os::windows::fs::OpenOptionsExt;
        let mut ui = Headless::new();
        let txt = en();
        let (tree, target) = (ui.dir.path().join("tree"), ui.dir.path().join("server"));
        std::fs::create_dir(&target).unwrap();
        std::fs::create_dir(&tree).unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(tree.join(name), "text").unwrap();
        }
        let tab_id = ui.app.tabs[0].id;
        connect_to_directory(&mut ui, &target);

        let in_use = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(tree.join("a"))
            .unwrap();
        ui.app.start_foreground_items(vec![PendingForegroundItem {
            id: Uuid::new_v4(),
            tab_id,
            server: ui.app.server_of(tab_id),
            direction: TransferDirection::Upload,
            source: tree.to_string_lossy().into_owned(),
            destination: format!("{}/tree", target.to_string_lossy().replace('\\', "/")),
            is_dir: true,
            is_link: false,
            delete_source: false,
            options: TransferOptions::default(),
            batch: TransferBatch::new(),
            rest: TransferRest::default(),
            is_retry: false,
        }]);
        wait(&mut ui, "report", &|app| !app.reports.is_empty());
        assert!(ui.shows(&format!("{} 2. {} 1.", txt.rp_files, txt.rp_failed)));
        let copy = target.join("tree");
        assert!(copy.join("b").exists() && copy.join("c").exists() && !copy.join("a").exists());

        // What was transferred is neither asked about nor transferred again.
        std::fs::write(copy.join("b"), "changed there").unwrap();
        drop(in_use);
        ui.click_button(txt.rp_retry, txt.rp_copy);
        wait(&mut ui, "the end", &|app| app.fg_runs.is_empty());
        assert!(ui.app.reports.is_empty() && ui.app.overwrite_prompt.queue.is_empty());
        assert_eq!(std::fs::read_to_string(copy.join("a")).unwrap(), "text");
        assert_eq!(std::fs::read_to_string(copy.join("b")).unwrap(), "changed there");
    }
}
