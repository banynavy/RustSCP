//! Ending sessions, tabs and the program. The user is asked about everything that would be lost, and
//! running uploads of edited files are waited for, before anything is closed.

use super::*;
use crate::backend::is_unfinished;
use crate::dialog_keys::question_keys;
use crate::dialogs::dialog_footer;
use crate::edited_files::{
    show_pending_edits_dialog, show_upload_wait_dialog, PendingEditsAction, PendingEditsQuestion,
};
use rscp_core::DiscardResult;
use tokio::task::JoinHandle;

/// How long running uploads of edited files are waited for.
const UPLOAD_LIMIT: Duration = Duration::from_secs(60);

/// What closes connections.
pub(super) enum EndAction {
    Disconnect(Uuid),
    /// Closes the session and opens it again.
    Reconnect(Uuid),
    CloseTabs(Vec<Uuid>),
    Quit,
}

impl EndAction {
    /// `None` means all tabs.
    fn tabs(&self) -> Option<Vec<Uuid>> {
        match self {
            Self::Disconnect(id) | Self::Reconnect(id) => Some(vec![*id]),
            Self::CloseTabs(ids) => Some(ids.clone()),
            Self::Quit => None,
        }
    }

    /// Whether files that are not on the server are still watched afterwards.
    pub(super) fn keeps_files_open(&self) -> bool {
        !matches!(self, Self::CloseTabs(_) | Self::Quit)
    }
}

/// Waiting for uploads that were running when everything else was settled.
struct UploadWait {
    task: JoinHandle<()>,
    until: Instant,
}

/// An action on its way. Every answer is kept with what it was about, so something that comes up
/// later is asked about as well.
pub(super) struct Ending {
    action: EndAction,
    /// Local copies that stay although their changes are not on the server.
    kept: HashSet<PathBuf>,
    /// Transfers, synchronizations, commands and other work that may be cancelled.
    cancelled: HashSet<Uuid>,
    drops_documents: bool,
    drops_site_edit: bool,
    closes_sessions: bool,
    /// The user wants to discard changes, some of which may be the only good copy.
    discards_damaged: bool,
    wait: Option<UploadWait>,
    /// No upload can start any more.
    held: bool,
}

/// What would be lost, besides changes made in external editors.
#[derive(Debug, Default, PartialEq, Eq)]
struct Losses {
    transfers: Vec<Uuid>,
    /// Transfers of queues that are kept for the next session. They stop as well.
    kept_transfers: Vec<Uuid>,
    synchronizations: Vec<Uuid>,
    commands: Vec<Uuid>,
    remote_work: Vec<Uuid>,
    documents: bool,
    /// The Login dialog has changes of a saved site.
    site_edit: bool,
    sessions: bool,
}

enum Question {
    Edits(Vec<PendingEdit>),
    Losses(Losses),
}

impl Ending {
    pub(super) fn new(action: EndAction) -> Self {
        Self {
            action,
            kept: HashSet::new(),
            cancelled: HashSet::new(),
            drops_documents: false,
            drops_site_edit: false,
            closes_sessions: false,
            discards_damaged: false,
            wait: None,
            held: false,
        }
    }

    pub(super) fn is_quit(&self) -> bool {
        matches!(self.action, EndAction::Quit)
    }
}

impl RustScpApp {
    /// Does it at once, or after the user has answered questions about it.
    pub(super) fn begin_ending(&mut self, action: EndAction) {
        // The question about quitting is about everything.
        if self.endings.iter().any(Ending::is_quit) {
            return;
        }
        // Another wish replaces one that still waits for an answer.
        self.endings.retain(|ending| ending.held);
        if let Some(ending) = self.advance_ending(Ending::new(action)) {
            self.endings.push(ending);
        }
    }

    /// For what the program does on its own. Never replaces a question.
    pub(super) fn begin_ending_if_free(&mut self, action: EndAction) {
        if self.endings.is_empty() {
            self.begin_ending(action);
        }
    }

    pub(super) fn is_ending(&self) -> bool {
        !self.endings.is_empty()
    }

    /// Transfers and synchronizations that the user would lose with the sessions of these tabs, or
    /// of all of them.
    pub(super) fn unfinished_transfers(&self, tabs: Option<&[Uuid]>) -> (Vec<Uuid>, Vec<Uuid>) {
        let is_meant = |id: Uuid| {
            tabs.is_none_or(|tabs| tabs.contains(&id))
                && self.tab_by_id(id).is_some_and(|t| t.connected)
        };
        let queued = self.tabs.iter().filter(|t| is_meant(t.id)).flat_map(|t| {
            let items = t.queue_items.iter().filter(|i| is_unfinished(i.status));
            items.map(|i| i.id)
        });
        let watched = self.fg_runs.iter().filter(|run| is_meant(run.tab_id));
        let transfers = queued.chain(watched.flat_map(ForegroundRun::unfinished)).collect();
        let running = self.sync_dialog.executions();
        let synchronizations = running.filter(|(_, tab)| is_meant(*tab)).map(|(id, _)| id);
        (transfers, synchronizations.collect())
    }

    pub(super) fn asks_before_closing_tab(&self, tab_id: Uuid) -> bool {
        self.next_question(&Ending::new(EndAction::CloseTabs(vec![tab_id]))).is_some()
    }

    fn losses(&self, ending: &Ending) -> Losses {
        let tabs = ending.action.tabs();
        let (mut transfers, mut synchronizations) = self.unfinished_transfers(tabs.as_deref());
        let closes_tabs = !matches!(ending.action, EndAction::Disconnect(_) | EndAction::Reconnect(_));
        let mut commands = self.unfinished_commands(tabs.as_deref(), closes_tabs);
        let mut remote_work = self.unfinished_remote_work(tabs.as_deref());
        for ids in [&mut transfers, &mut synchronizations, &mut commands, &mut remote_work] {
            ids.retain(|id| !ending.cancelled.contains(id));
        }
        let kept: HashSet<Uuid> = self
            .tabs
            .iter()
            .filter(|tab| self.saved_queues.keeps(tab.id))
            .flat_map(|tab| tab.queue_items.iter().map(|item| item.id))
            .collect();
        let (kept_transfers, transfers) = transfers.into_iter().partition(|id| kept.contains(id));
        Losses {
            transfers,
            kept_transfers,
            synchronizations,
            commands,
            remote_work,
            documents: ending.is_quit()
                && !ending.drops_documents
                && self.multi_editor.has_unsaved(),
            site_edit: ending.is_quit()
                && !ending.drops_site_edit
                && self.login_form.editing_saved_site
                && self.login_form.has_unsaved_edit(),
            sessions: ending.is_quit()
                && !ending.closes_sessions
                && self.prefs.confirm_close_open_sessions
                && self.tabs.iter().any(|t| t.connected),
        }
    }

    fn next_question(&self, ending: &Ending) -> Option<Question> {
        let mut pending = if self.audit_edits.is_empty() {
            self.edited.pending(ending.action.tabs().as_deref())
        } else {
            self.audit_edits.clone()
        };
        pending.retain(|edit| !ending.kept.contains(&edit.file.local_path));
        if !pending.is_empty() {
            return Some(Question::Edits(pending));
        }
        let losses = self.losses(ending);
        (losses != Losses::default()).then_some(Question::Losses(losses))
    }

    /// Goes on as far as possible without an answer. `None` when the action was done.
    fn advance_ending(&mut self, mut ending: Ending) -> Option<Ending> {
        if let Some(wait) = &ending.wait {
            if !wait.task.is_finished() {
                return Some(ending);
            }
            ending.wait = None;
        }
        if let EndAction::CloseTabs(ids) = &mut ending.action {
            // Tabs with documents that are not saved stay, with a question in the editor.
            let (editor, edited) = (&mut self.multi_editor, &self.edited);
            ids.retain(|id| {
                let stays = editor.hold_unsaved_for_tab(*id);
                if stays && ending.held {
                    edited.release_uploads(Some(&[*id]));
                }
                !stays
            });
            if ids.is_empty() {
                return None;
            }
        }
        if self.next_question(&ending).is_some() {
            return Some(ending);
        }
        if !ending.held {
            ending.held = true;
            let uploads = self.edited.hold_uploads(ending.action.tabs().as_deref());
            if !self._rt.block_on(uploads.wait(Duration::ZERO)) {
                let task = self._rt.spawn(async move {
                    uploads.wait(UPLOAD_LIMIT).await;
                });
                ending.wait = Some(UploadWait {
                    task,
                    until: Instant::now() + UPLOAD_LIMIT,
                });
                return Some(ending);
            }
        }
        self.end_now(ending);
        None
    }

    fn end_now(&mut self, ending: Ending) {
        match ending.action {
            EndAction::Disconnect(tab_id) => self.disconnect_tab_now(tab_id),
            EndAction::Reconnect(tab_id) => self.reconnect_tab_now(tab_id),
            EndAction::CloseTabs(ids) => {
                self.kept_edits.extend(ending.kept);
                for id in ids {
                    self.close_tab_now(id);
                }
            }
            EndAction::Quit => self.quit_confirmed = true,
        }
    }

    /// The user goes back: nothing is closed.
    fn drop_ending(&mut self, ending: &Ending) {
        if ending.held {
            self.edited.release_uploads(ending.action.tabs().as_deref());
        }
    }

    /// Asks at most one question at a time.
    pub(super) fn render_endings(&mut self, ctx: &egui::Context, txt: &UiText) {
        let mut asked = false;
        for ending in std::mem::take(&mut self.endings) {
            let Some(mut ending) = self.advance_ending(ending) else {
                continue;
            };
            let goes_on = if ending.wait.is_some() || asked {
                true
            } else {
                asked = true;
                self.ask_about_ending(ctx, &mut ending, txt)
            };
            if goes_on {
                self.endings.push(ending);
            } else {
                self.drop_ending(&ending);
            }
        }
        let waits = self.endings.iter().filter_map(|ending| ending.wait.as_ref());
        if let Some(until) = waits.map(|wait| wait.until).max() {
            if show_upload_wait_dialog(ctx, until.saturating_duration_since(Instant::now()), txt) {
                for wait in self.endings.iter().filter_map(|ending| ending.wait.as_ref()) {
                    wait.task.abort();
                }
            }
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        if std::mem::take(&mut self.quit_confirmed) {
            self.force_close_confirmed = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    /// Shows the next question. Returns whether to go on with it.
    fn ask_about_ending(&mut self, ctx: &egui::Context, ending: &mut Ending, txt: &UiText) -> bool {
        // The state of files and transfers can change without an event.
        ctx.request_repaint_after(Duration::from_millis(500));
        match self.next_question(ending) {
            None => true,
            Some(Question::Edits(pending)) => {
                self.ask_about_edits(ctx, ending, pending, txt)
            }
            Some(Question::Losses(losses)) => {
                let lines = self.losses_text(&losses, txt);
                let answer = show_losses_dialog(ctx, &ending.action, &lines, &losses, txt);
                if answer == Some(true) {
                    ending.cancelled.extend(losses.transfers);
                    ending.cancelled.extend(losses.kept_transfers);
                    ending.cancelled.extend(losses.synchronizations);
                    ending.cancelled.extend(losses.commands);
                    ending.cancelled.extend(losses.remote_work);
                    ending.drops_documents |= losses.documents;
                    ending.drops_site_edit |= losses.site_edit;
                    ending.closes_sessions |= losses.sessions;
                    ctx.request_repaint();
                }
                answer != Some(false)
            }
        }
    }

    fn ask_about_edits(
        &mut self,
        ctx: &egui::Context,
        ending: &mut Ending,
        mut pending: Vec<PendingEdit>,
        txt: &UiText,
    ) -> bool {
        let question = if ending.discards_damaged && pending.iter().any(PendingEdit::is_risky) {
            pending.retain(PendingEdit::is_risky);
            PendingEditsQuestion::DiscardDamaged
        } else if ending.action.keeps_files_open() {
            PendingEditsQuestion::Disconnect
        } else {
            PendingEditsQuestion::Close
        };
        let is_second = question == PendingEditsQuestion::DiscardDamaged;
        let action = show_pending_edits_dialog(ctx, &pending, question, txt);
        if action != PendingEditsAction::None {
            ctx.request_repaint();
        }
        match action {
            PendingEditsAction::None => {}
            PendingEditsAction::GoBack if is_second => {
                ending.discards_damaged = false;
            }
            PendingEditsAction::GoBack => return false,
            PendingEditsAction::Upload => {
                self.retry_edits(pending.into_iter().map(|p| p.file.local_path));
            }
            PendingEditsAction::Keep => {
                self.forget_failures(&pending);
                for PendingEdit { file, .. } in pending {
                    // When the files are given up, it is reported at that time.
                    if ending.action.keeps_files_open() {
                        let message = left_on_disk_text(&file.remote_path, &file.local_path, txt);
                        self.push_log(LogLevel::Warn, message);
                    }
                    ending.kept.insert(file.local_path);
                }
                // What is left was to be discarded.
                self.discard_edits(ending, false);
            }
            PendingEditsAction::Discard if !is_second && pending.iter().any(PendingEdit::is_risky) => {
                // Nothing is deleted before this is confirmed as well.
                ending.discards_damaged = true;
            }
            PendingEditsAction::Discard => {
                ending.discards_damaged = true;
                self.discard_edits(ending, is_second);
            }
        }
        true
    }

    /// Discards the changes that nothing was decided about, if the user has said so.
    fn discard_edits(&mut self, ending: &mut Ending, even_if_damaged: bool) {
        if !std::mem::take(&mut ending.discards_damaged) {
            return;
        }
        let mut pending = self.edited.pending(ending.action.tabs().as_deref());
        pending.retain(|edit| !ending.kept.contains(&edit.file.local_path));
        for edit in &pending {
            let result = self.edited.discard(&edit.file.local_path, even_if_damaged);
            if result == DiscardResult::Refused {
                // Its upload has just started: asks about it again.
                ending.discards_damaged = true;
            } else {
                self.forget_failures(std::slice::from_ref(edit));
            }
        }
    }

    fn losses_text(&self, losses: &Losses, txt: &UiText) -> Vec<String> {
        let mut lines = Vec::new();
        if !losses.transfers.is_empty() {
            lines.push(format!("{} {}.", txt.end_transfers, losses.transfers.len()));
        }
        if !losses.synchronizations.is_empty() {
            lines.push(txt.end_sync.to_string());
        }
        if !losses.commands.is_empty() {
            lines.push(format!("{} {}.", txt.end_commands, losses.commands.len()));
        }
        if !losses.remote_work.is_empty() {
            let work = self.remote_work_text(|work| losses.remote_work.contains(&work.id), txt);
            lines.push(format!("{} {work}.", txt.end_remote_work));
        }
        if !lines.is_empty() {
            lines.push(txt.end_will_cancel.to_string());
        }
        // After that, because it is not true for these.
        if !losses.kept_transfers.is_empty() {
            let count = losses.kept_transfers.len();
            lines.push(format!("{} {count}. {}", txt.end_kept_transfers, txt.end_kept));
        }
        if losses.documents {
            lines.push(txt.confirm_close_unsaved_msg.to_string());
        }
        if losses.site_edit {
            lines.push(txt.end_site_edit.to_string());
        }
        if losses.sessions {
            lines.push(txt.confirm_close_sessions_msg.to_string());
        }
        lines
    }

    /// Opens the questions that have to be answered before the window can be closed, if there are
    /// any.
    pub(super) fn asks_before_closing(&mut self) -> bool {
        if self.force_close_confirmed {
            return false;
        }
        self.begin_ending(EndAction::Quit);
        self.force_close_confirmed = std::mem::take(&mut self.quit_confirmed);
        !self.force_close_confirmed
    }

    /// Question of the visual audit.
    pub(super) fn show_audit_ending(&mut self, action: EndAction, discards_damaged: bool) {
        self.endings.push(Ending {
            discards_damaged,
            ..Ending::new(action)
        });
    }

    /// Waiting for an upload, for the visual audit.
    pub(super) fn show_audit_upload_wait(&mut self, action: EndAction) {
        self.endings.push(Ending {
            wait: Some(UploadWait {
                task: self._rt.spawn(std::future::pending()),
                until: Instant::now() + UPLOAD_LIMIT,
            }),
            held: true,
            ..Ending::new(action)
        });
    }
}

pub(super) fn left_on_disk_text(remote_path: &str, local_path: &Path, txt: &UiText) -> String {
    let (changes, left_in) = (txt.xe_left_changes, txt.xe_left_in);
    format!("{changes} '{remote_path}' {left_in} {}", local_path.display())
}

/// Returns the answer once there is one.
fn show_losses_dialog(
    ctx: &egui::Context,
    action: &EndAction,
    lines: &[String],
    losses: &Losses,
    txt: &UiText,
) -> Option<bool> {
    let (title, question) = match action {
        EndAction::Quit => (txt.act_quit, txt.end_ask_quit),
        EndAction::CloseTabs(_) => (txt.act_close_tab, txt.end_ask_close),
        EndAction::Disconnect(_) => (txt.act_disconnect, txt.end_ask_disconnect),
        EndAction::Reconnect(_) => (txt.tab_reconnect, txt.end_ask_disconnect),
    };
    let mut open = true;
    let mut answer = None;
    // It stays the same question while more and more of it is done.
    let kinds = [
        losses.transfers.is_empty(),
        losses.kept_transfers.is_empty(),
        losses.synchronizations.is_empty(),
        losses.commands.is_empty(),
        losses.remote_work.is_empty(),
        losses.documents,
        losses.site_edit,
        losses.sessions,
    ];
    let keys = question_keys(ctx, "winscp_confirm_ending", (title, action.tabs(), kinds));
    egui::Window::new(title)
        .id(egui::Id::new("winscp_confirm_ending"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 460.0, 190.0))
        .default_width(460.0)
        .max_width(500.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.horizontal_top(|ui| {
                icons::draw_icon(ui, IconKind::Warning, 24.0);
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    for line in lines {
                        ui.add(egui::Label::new(line).wrap());
                    }
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(question).strong()).wrap());
                });
            });
            dialog_footer(ui, |ui| {
                let standard = DialogBtnStyle::Standard;
                if icons::dialog_button(ui, None, txt.btn_no, standard, true).clicked() {
                    answer = Some(false);
                }
                let (icon, style) = (Some(IconKind::Check), DialogBtnStyle::Danger);
                if icons::dialog_button(ui, icon, txt.btn_yes, style, true).clicked() {
                    answer = Some(true);
                }
            });
        });
    if answer.is_none() {
        if !open || keys.escape {
            answer = Some(false);
        } else if keys.enter && !losses.documents && !losses.site_edit {
            // Changes would be gone, and no other question about them follows as in the
            // original.
            answer = Some(true);
        }
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::super::commands::tests::{identity, sent, Headless};
    use super::*;
    use crate::relocate::tests::FakeServer;
    use std::sync::Arc;

    fn en() -> &'static UiText {
        UiText::for_lang(Lang::En)
    }

    /// Changes that are not on the server would stay on the disk after the test.
    fn clean_up(ui: &Headless, local: &Path) {
        let _ = ui.app.edited.discard(local, true);
    }

    /// Commands that end or replace a session.
    fn closes(cmd: UiCommand) -> Option<&'static str> {
        match cmd {
            UiCommand::Disconnect { .. } => Some("disconnect"),
            UiCommand::Connect { .. } => Some("connect"),
            _ => None,
        }
    }

    #[test]
    fn unfinished_transfers_are_cancelled_only_after_a_question() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        // One of the three items of the demo is completed.
        let line = format!("{} 2.", txt.end_transfers);
        type Action<'a> = (&'a str, &'a dyn Fn(&mut Headless), &'a str);
        let actions: [Action; 3] = [
            ("disconnect", &|ui| ui.app.disconnect_tab_by_id(tab_id), txt.end_ask_disconnect),
            ("connect", &|ui| ui.app.reconnect_tab(0), txt.end_ask_disconnect),
            ("disconnect", &|ui| ui.app.close_tab(0), txt.end_ask_close),
        ];
        for (command, action, question) in actions {
            action(&mut ui);
            ui.settle();
            assert!(ui.shows(&line) && ui.shows(txt.end_will_cancel) && ui.app.any_modal_open());
            assert_eq!(sent(&mut commands, closes), None, "asks first");
            ui.click_button(txt.btn_no, question);
            ui.settle();
            assert!(!ui.app.is_ending() && ui.app.tabs[0].connected);
            assert_eq!(sent(&mut commands, closes), None);

            action(&mut ui);
            ui.click_button(txt.btn_yes, question);
            ui.settle();
            assert_eq!(sent(&mut commands, closes), Some(command));
            assert!(!ui.app.is_ending());
            if let Some(tab) = ui.app.tab_by_id_mut(tab_id) {
                tab.connected = true;
            }
        }
        assert!(ui.app.tab_by_id(tab_id).is_none(), "the tab was closed");

        // Goes on by itself when the transfers end before the answer.
        ui.app.create_new_tab(false);
        ui.app.active_tab = 1;
        let tab = &mut ui.app.tabs[1];
        let tab_id = tab.id;
        tab.connected = true;
        tab.queue_items = demo_queue_items();
        ui.app.disconnect_tab_by_id(tab_id);
        ui.settle();
        assert!(ui.shows(&line));
        let _ = events.send(AppEvent::QueueUpdated {
            tab_id,
            items: Vec::new(),
        });
        ui.settle();
        assert_eq!(sent(&mut commands, closes), Some("disconnect"));
    }

    #[test]
    fn transfers_in_the_foreground_and_synchronizations_are_asked_about_too() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = en();
        ui.app.tabs[0].queue_items.clear();
        let tab_id = ui.app.tabs[0].id;
        ui.app.prefs.confirm_copy = false;
        ui.app.prefs.transfer_in_background_default = false;
        ui.app.tabs[0].remote_selected = HashSet::from([4, 5]);
        ui.app.trigger_transfer_selected();
        ui.app.open_sync_dialog();
        ui.app.sync_dialog.begin_execution(false, txt).expect("the checklist of the demo");
        ui.app.sync_dialog.open = false;
        // Its window does not have to be open.
        ui.app.fg_progress.open = false;
        ui.app.disconnect_tab_by_id(tab_id);
        ui.settle();
        assert!(ui.shows(&format!("{} 2.", txt.end_transfers)) && ui.shows(txt.end_sync));
        ui.click_button(txt.btn_yes, txt.end_ask_disconnect);
        ui.settle();
        assert_eq!(sent(&mut commands, closes), Some("disconnect"));

        // The second file does not start when the first one is cancelled.
        assert_eq!(ui.app.fg_runs.len(), 1);
        assert_eq!(ui.app.fg_runs[0].unfinished().len(), 1);

        // Those of another tab are not lost.
        let other = ui.app.tabs[1].id;
        ui.app.disconnect_tab_by_id(other);
        assert!(!ui.app.is_ending());
        assert_eq!(sent(&mut commands, closes), Some("disconnect"));
    }

    #[test]
    fn user_is_told_which_transfers_are_kept_and_which_are_lost() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        let kept = format!("{} 2. {}", txt.end_kept_transfers, txt.end_kept);
        ui.app.saved_queues = SavedQueues::new(Some(ui.dir.path().join("queue")), true);
        ui.app.disconnect_tab_by_id(tab_id);
        ui.settle();
        assert!(ui.shows(&kept) && !ui.shows(txt.end_will_cancel));
        ui.click_button(txt.btn_no, txt.end_ask_disconnect);

        // One in the foreground is not kept.
        ui.app.prefs.confirm_copy = false;
        ui.app.prefs.transfer_in_background_default = false;
        ui.app.active_pane = ActivePane::Remote;
        ui.app.tabs[0].remote_selected = HashSet::from([5]);
        ui.app.trigger_transfer_selected();
        ui.app.fg_progress.open = false;
        assert!(ui.app.asks_before_closing());
        ui.settle();
        assert!(ui.shows(&kept) && ui.shows(txt.end_will_cancel));
        assert!(ui.shows(&format!("{} 1.", txt.end_transfers)));

        // Nor is anything when the user does not want that.
        ui.app.saved_queues.set_wanted(false);
        ui.settle();
        assert!(!ui.shows(&kept) && ui.shows(&format!("{} 3.", txt.end_transfers)));
        ui.click_button(txt.btn_no, txt.end_ask_quit);
        ui.app.saved_queues.set_wanted(true);
        ui.app.disconnect_tab_by_id(tab_id);
        ui.click_button(txt.btn_yes, txt.end_ask_disconnect);
        ui.settle();
        assert_eq!(sent(&mut commands, closes), Some("disconnect"));
    }

    #[test]
    fn transfer_that_starts_during_a_question_is_asked_about() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        let local = ui.edit_offline();
        ui.app.tabs[0].queue_items.clear();
        ui.app.disconnect_tab_by_id(tab_id);
        ui.settle();
        assert!(ui.shows(txt.xe_pending_title));
        ui.app.tabs[0].queue_items = demo_queue_items();
        ui.click_button(txt.xe_keep, txt.xe_go_back);
        ui.settle();
        assert_eq!(sent(&mut commands, closes), None);
        assert!(ui.shows(&format!("{} 2.", txt.end_transfers)));
        ui.click_button(txt.btn_yes, txt.end_ask_disconnect);
        ui.settle();
        assert_eq!(sent(&mut commands, closes), Some("disconnect"));
        clean_up(&ui, &local);
    }

    #[test]
    fn ending_a_session_asks_about_changes_that_are_not_uploaded() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = en();
        ui.app.tabs[0].queue_items.clear();
        let tab_id = ui.app.tabs[0].id;
        let local = ui.edit_offline();

        ui.app.disconnect_tab_by_id(tab_id);
        ui.settle();
        assert!(ui.shows_part(&local.display().to_string()), "tells where the copy is");
        ui.click_button(txt.xe_go_back, txt.xe_keep);
        assert!(!ui.app.is_ending() && ui.app.tabs[0].connected);
        assert_eq!(sent(&mut commands, closes), None);

        ui.app.reconnect_tab(0);
        assert_eq!(sent(&mut commands, closes), None, "asks first");
        ui.click_button(txt.xe_keep, txt.xe_go_back);
        ui.settle();
        assert_eq!(sent(&mut commands, closes), Some("connect"));
        assert!(local.exists() && !ui.app.edited.pending(None).is_empty());

        // The key that has opened the question does not answer it, the next one keeps the copy.
        ui.app.disconnect_tab_by_id(tab_id);
        ui.press(egui::Modifiers::NONE, Key::Enter);
        assert!(ui.app.is_ending());
        ui.wait_until_seen();
        ui.press(egui::Modifiers::NONE, Key::Enter);
        ui.settle();
        assert_eq!(sent(&mut commands, closes), Some("disconnect"));
        assert!(local.exists());
        ui.app.tabs[0].connected = true;

        // Goes on by itself when there is nothing to ask about any more.
        ui.app.disconnect_tab_by_id(tab_id);
        ui.settle();
        assert!(ui.app.is_ending());
        clean_up(&ui, &local);
        ui.settle();
        assert!(!ui.app.is_ending());
        assert_eq!(sent(&mut commands, closes), Some("disconnect"));
    }

    #[test]
    fn quitting_asks_about_everything_that_is_open() {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        let txt = en();
        let local = ui.edit_offline();
        ui.open_document("hello", false);
        ui.app.multi_editor.docs[0].content = "changed".into();
        ui.step(Vec::new());
        ui.app.multi_editor.open = false;

        assert!(ui.app.asks_before_closing());
        ui.click_button(txt.xe_go_back, txt.xe_keep);
        assert!(!ui.app.force_close_confirmed && !ui.app.is_ending());

        assert!(ui.app.asks_before_closing());
        ui.settle();
        assert!(!ui.shows(txt.end_ask_quit), "one question at a time");
        ui.click_button(txt.xe_keep, txt.xe_go_back);
        ui.settle();
        // The answer was about files in external editors and nothing else.
        assert!(!ui.app.force_close_confirmed);
        for line in [
            format!("{} 2.", txt.end_transfers).as_str(),
            txt.confirm_close_unsaved_msg,
            txt.confirm_close_sessions_msg,
        ] {
            assert!(ui.shows(line), "{line}");
        }
        ui.click_button(txt.btn_no, txt.end_ask_quit);
        ui.settle();
        assert!(!ui.app.is_ending() && !ui.app.force_close_confirmed);

        // Everything is asked about again, as it was not left.
        assert!(ui.app.asks_before_closing());
        ui.click_button(txt.xe_keep, txt.xe_go_back);
        ui.click_button(txt.btn_yes, txt.end_ask_quit);
        ui.settle();
        assert!(ui.app.force_close_confirmed && !ui.app.asks_before_closing());
        assert!(local.exists());
        clean_up(&ui, &local);
    }

    #[test]
    fn quitting_asks_about_open_sessions_only_when_the_user_wants_it() {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        ui.app.tabs[0].queue_items.clear();
        assert!(ui.app.asks_before_closing());
        ui.wait_until_seen();
        assert!(ui.shows(en().confirm_close_sessions_msg) && !ui.shows(en().end_will_cancel));
        ui.press(egui::Modifiers::NONE, Key::Escape);
        assert!(!ui.app.is_ending());
        ui.app.prefs.confirm_close_open_sessions = false;
        assert!(!ui.app.asks_before_closing());
    }

    #[test]
    fn closing_a_tab_asks_about_changes_that_are_not_uploaded() {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        let txt = en();
        ui.app.tabs[0].queue_items.clear();
        let local = ui.edit_offline();
        let tabs = ui.app.tabs.len();
        ui.app.close_tab(0);
        assert_eq!(ui.app.tabs.len(), tabs, "asks first");
        ui.click_button(txt.xe_discard, txt.xe_go_back);
        // It waits for an upload that has just seen the change.
        let started = Instant::now();
        while ui.app.is_ending() {
            assert!(started.elapsed() < Duration::from_secs(20));
            ui.step(Vec::new());
        }
        assert_eq!(ui.app.tabs.len(), tabs - 1);
        assert!(!local.exists() && ui.app.edited.pending(None).is_empty());
    }

    /// A file of server `a` that is just being uploaded in the first tab. The upload ends with the
    /// returned permit.
    fn start_upload(ui: &mut Headless) -> (PathBuf, Arc<tokio::sync::Semaphore>, Arc<FakeServer>) {
        let tab_id = ui.app.tabs[0].id;
        ui.app.tabs[0].queue_items.clear();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let mut server = FakeServer::new(&[("/etc/motd", "old")]);
        server.write_gate = Some(gate.clone());
        let fs = Arc::new(server);
        let edited = ui.app.edited.clone();
        let (events, _) = mpsc::unbounded_channel();
        let local = ui.app._rt.block_on(async {
            let manager = edited.open_session(tab_id, &identity("a"), fs.clone(), events);
            let checkout = manager.checkout_for_edit(fs.as_ref(), "/etc/motd").await.unwrap();
            std::fs::write(&checkout.local_temp_path, "changed").unwrap();
            checkout.local_temp_path
        });
        let path = local.clone();
        ui.app._rt.spawn(async move { edited.retry(&path).await });
        let started = Instant::now();
        while fs.count("write") == 0 {
            assert!(started.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(5));
        }
        (local, gate, fs)
    }

    #[test]
    fn running_upload_of_an_edited_file_is_waited_for() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        let (local, gate, fs) = start_upload(&mut ui);
        ui.app.disconnect_tab_by_id(tab_id);
        ui.settle();
        assert!(ui.shows(txt.xe_state_uploading));
        ui.click_button(txt.xe_keep, txt.xe_go_back);
        ui.settle();
        assert!(ui.shows(txt.xe_wait_title) && ui.app.any_modal_open());
        assert_eq!(sent(&mut commands, closes), None, "the connection is still needed");
        assert!(ui.app.edited.manager(tab_id, &identity("a")).is_none(), "nothing else starts");

        gate.add_permits(1);
        let started = Instant::now();
        while ui.app.is_ending() {
            assert!(started.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(5));
            ui.step(Vec::new());
        }
        assert_eq!(sent(&mut commands, closes), Some("disconnect"));
        assert_eq!(fs.text("/etc/motd").as_deref(), Some("changed"));

        // Not for ever, if the user does not want to.
        ui.app.tabs[0].connected = true;
        ui.app.edited.close(None);
        assert!(!local.exists());
        let (local, _gate, _fs) = start_upload(&mut ui);
        ui.app.disconnect_tab_by_id(tab_id);
        ui.click_button(txt.xe_keep, txt.xe_go_back);
        ui.click_button(txt.xe_wait_stop, txt.xe_wait_hint);
        let started = Instant::now();
        while ui.app.is_ending() {
            assert!(started.elapsed() < Duration::from_secs(20));
            ui.step(Vec::new());
        }
        assert_eq!(sent(&mut commands, closes), Some("disconnect"));
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "changed");
        clean_up(&ui, &local);
    }

    #[test]
    fn only_good_copy_is_discarded_only_after_a_second_question() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        let (local, _gate, _fs) = start_upload(&mut ui);
        ui.app.disconnect_tab_by_id(tab_id);
        ui.click_button(txt.xe_discard, txt.xe_go_back);
        ui.settle();
        assert!(ui.shows(txt.xe_discard_title) && local.exists());
        ui.click_button(txt.xe_go_back, txt.xe_discard_anyway);
        ui.settle();
        assert!(ui.shows(txt.xe_pending_title) && local.exists(), "back to the first question");

        // Enter keeps it here as well.
        ui.click_button(txt.xe_discard, txt.xe_go_back);
        ui.wait_until_seen();
        ui.press(egui::Modifiers::NONE, Key::Enter);
        ui.settle();
        assert!(ui.shows(txt.xe_wait_title) && local.exists());
        assert_eq!(ui.app.edited.pending(None).len(), 1);
        for ending in std::mem::take(&mut ui.app.endings) {
            ui.app.drop_ending(&ending);
        }
        assert!(ui.app.edited.pending(None)[0].connected, "goes on when nothing was closed");

        ui.app.disconnect_tab_by_id(tab_id);
        ui.click_button(txt.xe_discard, txt.xe_go_back);
        ui.click_button(txt.xe_discard_anyway, txt.xe_go_back);
        ui.settle();
        assert!(ui.app.edited.pending(None).is_empty());
        assert!(ui.shows(txt.xe_wait_title), "the server gets the whole file");
        assert_eq!(sent(&mut commands, closes), None);
    }
}
