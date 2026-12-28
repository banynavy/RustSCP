//! What happens when all work is done while the user is elsewhere: a message of the system, and, if
//! the user has asked for it, the computer goes to sleep or is shut down.

use super::*;
use crate::backend::{is_unfinished, write_file_log_line};
use crate::dialog_keys::question_keys;
use crate::dialogs::{dialog_footer, dialog_header};
use rscp_storage::BusyWindow;
use rscp_win_shell::{PowerAction, WinShellResult};
use std::io::Write as _;

/// Work that ends within this time is told about at once. For so long nothing may be running, either,
/// before the computer is said to have nothing to do.
const GATHER_TIME: Duration = Duration::from_secs(1);
/// How long the user can still object to what the computer is going to do.
const COUNTDOWN: Duration = Duration::from_secs(60);
/// When the countdown was not shown for so long, the computer was asleep or a file dialog was open.
const NOT_SHOWN: Duration = Duration::from_secs(10);
/// How often other windows are told whether this one is at work, and looked at while waiting for them.
const MARK_TIME: Duration = Duration::from_millis(500);
const OTHERS_TIME: Duration = Duration::from_secs(3);

type NotifyFn = fn(&str, &str, bool, Option<Box<dyn FnOnce() + Send>>) -> WinShellResult<()>;
type PowerFn = fn(PowerAction) -> WinShellResult<()>;

/// Tests must neither show messages on the computer where they run nor shut it down.
#[cfg(not(test))]
const SYSTEM: (NotifyFn, PowerFn) =
    (rscp_win_shell::show_notification, rscp_win_shell::start_power_action);
#[cfg(test)]
const SYSTEM: (NotifyFn, PowerFn) = (tests::notify, tests::start_power);

struct EndedWork {
    title: String,
    text: String,
    is_error: bool,
}

pub(super) struct Notices {
    notify: NotifyFn,
    ended: Vec<EndedWork>,
    since: Option<Instant>,
    /// Told only once.
    has_failed: bool,
}

struct Countdown {
    until: Instant,
    last_shown: Instant,
}

/// Sleeping or shutting down when all work is done. Never saved, as it holds only once.
pub(super) struct PowerPlan {
    start: PowerFn,
    /// What the user has chosen, see `once_empty_combo`.
    pub wanted: Option<PowerAction>,
    /// The choice of the last frame.
    known: Option<PowerAction>,
    /// Something has run since it was chosen.
    has_worked: bool,
    idle_since: Option<Instant>,
    countdown: Option<Countdown>,
    /// Tells other windows about the work of this one. `None` in the visual audit and in tests.
    busy: Option<BusyWindow>,
    marked: Option<Instant>,
    /// It was told that other windows are waited for.
    waits_for_others: bool,
    /// Gets what was not transferred before the computer is shut down.
    errors_file: PathBuf,
    /// The visual audit shows the countdown, which must not go on.
    is_sample: bool,
}

impl Notices {
    pub fn new() -> Self {
        Self {
            notify: SYSTEM.0,
            ended: Vec::new(),
            since: None,
            has_failed: false,
        }
    }
}

impl PowerPlan {
    pub fn new(config_dir: &Path, is_audit: bool) -> Self {
        Self {
            // The audit of the released program must not do anything to the computer, either.
            start: if is_audit && !cfg!(test) { |_| Ok(()) } else { SYSTEM.1 },
            wanted: None,
            known: None,
            has_worked: false,
            idle_since: None,
            countdown: None,
            busy: (!is_audit && !cfg!(test)).then(|| BusyWindow::new(&config_dir.join("busy"))),
            marked: None,
            waits_for_others: false,
            errors_file: config_dir.join("transfer-errors.new.txt"),
            is_sample: false,
        }
    }

    pub fn is_counting_down(&self) -> bool {
        self.countdown.is_some()
    }

    /// Nothing is planned any more.
    pub fn reset(&mut self) {
        self.wanted = None;
        self.known = None;
        self.has_worked = false;
        self.idle_since = None;
        self.countdown = None;
        self.waits_for_others = false;
        self.is_sample = false;
    }
}

fn bring_to_front(ctx: &egui::Context) {
    use egui::{ViewportCommand, ViewportId};
    ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Focus);
}

fn is_user_elsewhere(ctx: &egui::Context) -> bool {
    ctx.input(|input| !input.focused || input.viewport().minimized == Some(true))
}

impl RustScpApp {
    /// To be called when a queue, a transfer in the foreground or a synchronization has ended by
    /// itself. `text` tells how much was done.
    pub(super) fn work_ended(&mut self, tab_id: Uuid, text: String, is_error: bool) {
        self.power.has_worked |= self.power.wanted.is_some();
        if !self.prefs.notify_when_done {
            return;
        }
        let title = self.tab_by_id(tab_id).map_or("RustSCP", SessionTab::display_title);
        self.notices.ended.push(EndedWork {
            title: title.to_string(),
            text,
            is_error,
        });
        self.notices.since.get_or_insert_with(Instant::now);
    }

    /// To be called in every frame, and also while the window is minimized.
    pub(super) fn follow_work(&mut self, ctx: &egui::Context) {
        self.tell_ended_work(ctx);
        self.mark_busy(ctx);
        self.follow_power_plan(ctx);
    }

    /// Another window must not shut the computer down while there is something to lose here.
    fn mark_busy(&mut self, ctx: &egui::Context) {
        if self.power.busy.is_none() {
            return;
        }
        let rest = self.power.marked.map(|at| MARK_TIME.saturating_sub(at.elapsed()));
        if let Some(rest) = rest.filter(|rest| !rest.is_zero()) {
            // Only once after the last frame, so that the end of the work is not missed.
            return ctx.request_repaint_after(rest);
        }
        let txt = UiText::for_lang(self.prefs.lang);
        let is_busy = self.is_working() || !self.unsaved_work(txt).is_empty();
        self.power.marked = None;
        if self.edited.has_files() {
            // Their uploads begin without a word, also when the window is not drawn.
            ctx.request_repaint_after(OTHERS_TIME);
        }
        if let Some(busy) = &mut self.power.busy {
            busy.set(is_busy);
        }
        if is_busy {
            self.power.marked = Some(Instant::now());
        }
    }

    /// Whether the plan has to wait for another window. The user is told once.
    fn has_to_wait_for_others(&mut self, ctx: &egui::Context) -> bool {
        if !self.power.busy.as_ref().is_some_and(BusyWindow::are_others_busy) {
            self.power.waits_for_others = false;
            return false;
        }
        self.power.countdown = None;
        if !std::mem::replace(&mut self.power.waits_for_others, true) {
            let txt = UiText::for_lang(self.prefs.lang);
            self.push_log(LogLevel::Info, txt.po_other_window.to_string());
        }
        self.power.idle_since = Some(Instant::now());
        ctx.request_repaint_after(OTHERS_TIME);
        true
    }

    fn tell_ended_work(&mut self, ctx: &egui::Context) {
        let Some(since) = self.notices.since else {
            return;
        };
        let rest = GATHER_TIME.saturating_sub(since.elapsed());
        if !rest.is_zero() {
            return ctx.request_repaint_after(rest);
        }
        self.notices.since = None;
        let ended = std::mem::take(&mut self.notices.ended);
        if !is_user_elsewhere(ctx) {
            return;
        }
        let is_error = ended.iter().any(|work| work.is_error);
        let (title, text) = match ended.as_slice() {
            [] => return,
            [work] => (work.title.clone(), work.text.clone()),
            many => {
                let lines: Vec<_> =
                    many.iter().map(|work| format!("{}: {}", work.title, work.text)).collect();
                ("RustSCP".to_string(), lines.join("\n"))
            }
        };
        let attention = egui::UserAttentionType::Informational;
        ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(attention));
        let window = ctx.clone();
        let on_click = Box::new(move || bring_to_front(&window));
        if let Err(e) = (self.notices.notify)(&title, &text, is_error, Some(on_click)) {
            if !std::mem::replace(&mut self.notices.has_failed, true) {
                let txt = UiText::for_lang(self.prefs.lang);
                self.push_log(LogLevel::Warn, format!("{} {e}", txt.nt_failed));
            }
        }
    }

    /// Whether anything is still being done in any tab. Paused transfers are not done, either.
    fn is_working(&self) -> bool {
        let is_uploading = |edit: &PendingEdit| {
            edit.connected
                && matches!(edit.file.state, EditedFileState::Changed | EditedFileState::Uploading)
        };
        self.tabs.iter().any(|tab| tab.queue_items.iter().any(|item| is_unfinished(item.status)))
            || !self.fg_runs.is_empty()
            || self.sync_dialog.is_working()
            || !self.remote_work.is_empty()
            || !self.command_runs.is_empty()
            || self.other_work > 0
            || self.multi_editor.is_saving_any()
            || self.is_ending()
            || self.edited.pending(None).iter().any(is_uploading)
    }

    fn follow_power_plan(&mut self, ctx: &egui::Context) {
        if self.power.is_sample {
            return;
        }
        let wanted = self.power.wanted;
        if wanted != self.power.known {
            // Changing sleep to shutdown does not need new work, but gives the whole time again.
            self.power.has_worked &= wanted.is_some();
            self.power.known = wanted;
            self.power.countdown = None;
            self.power.idle_since = None;
        }
        let Some(action) = wanted else {
            return;
        };
        if self.is_working() {
            self.power.has_worked = true;
            self.power.idle_since = None;
            self.power.countdown = None;
            return;
        }
        if !self.power.has_worked {
            return;
        }
        let now = Instant::now();
        let idle = now - *self.power.idle_since.get_or_insert(now);
        let pause = if self.power.waits_for_others { OTHERS_TIME } else { GATHER_TIME };
        if idle < pause {
            return ctx.request_repaint_after(pause - idle);
        }
        let is_due = self.power.countdown.as_ref().is_none_or(|countdown| now >= countdown.until);
        if is_due && self.has_to_wait_for_others(ctx) {
            return;
        }
        let Some(countdown) = &mut self.power.countdown else {
            if !self.is_refusing_power(action) {
                self.power.countdown = Some(Countdown {
                    until: now + COUNTDOWN,
                    last_shown: now,
                });
                bring_to_front(ctx);
            }
            return ctx.request_repaint();
        };
        if now - countdown.last_shown > NOT_SHOWN {
            countdown.until = now + COUNTDOWN;
        }
        countdown.last_shown = now;
        if now >= countdown.until {
            self.start_power_action(action);
        } else {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }

    /// What would be lost if the computer was shut down now.
    fn unsaved_work(&self, txt: &UiText) -> Vec<String> {
        let mut lines = Vec::new();
        if self.multi_editor.has_unsaved() {
            lines.push(txt.po_documents.to_string());
        }
        let edits = self.edited.pending(None);
        if !edits.is_empty() {
            let paths: Vec<_> = edits.into_iter().map(|edit| edit.file.remote_path).collect();
            lines.push(format!("{} {}", txt.po_edits, join_names(&paths)));
        }
        if self.login_form.editing_saved_site && self.login_form.has_unsaved_edit() {
            lines.push(txt.po_site_edit.to_string());
        }
        lines
    }

    /// Gives up the plan and tells why when it is not possible.
    fn is_refusing_power(&mut self, action: PowerAction) -> bool {
        if action != PowerAction::ShutDown {
            return false;
        }
        let txt = UiText::for_lang(self.prefs.lang);
        let mut lines = self.unsaved_work(txt);
        if lines.is_empty() {
            return false;
        }
        lines.insert(0, txt.po_not_shut_down.to_string());
        self.power.reset();
        self.log_error(lines.join("\n"));
        true
    }

    fn start_power_action(&mut self, action: PowerAction) {
        if self.is_refusing_power(action) {
            return;
        }
        self.power.reset();
        let txt = UiText::for_lang(self.prefs.lang);
        if action == PowerAction::ShutDown {
            if let Err(e) = self.write_errors(txt) {
                let message = format!("{} {} {e}", txt.po_not_shut_down, txt.po_no_report);
                return self.log_error(message);
            }
            // The program does not get to its orderly end.
            for idx in 0..self.tabs.len() {
                self.remember_directories(idx);
            }
        }
        if let Err(e) = (self.power.start)(action) {
            self.log_error(format!("{} {e}", txt.po_failed));
        }
    }

    /// The messages about what was not transferred would be gone with the program.
    fn write_errors(&self, txt: &UiText) -> std::io::Result<()> {
        let texts = self.report_texts(txt);
        if texts.is_empty() {
            return Ok(());
        }
        for line in texts.iter().flat_map(|text| text.lines()) {
            write_file_log_line(LogLevel::Error, line);
        }
        if let Some(dir) = self.power.errors_file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.power.errors_file)?;
        let now = Local::now().format("%Y-%m-%d %H:%M:%S");
        for text in texts {
            write!(file, "[{now}] {text}\r\n\r\n")?;
        }
        file.sync_all()
    }

    /// At the start: what [`write_errors`](Self::write_errors) has left. Told only once.
    pub(super) fn tell_errors_of_last_run(&mut self) {
        let new = self.power.errors_file.clone();
        if !new.is_file() {
            return;
        }
        let told = new.with_file_name("transfer-errors.txt");
        let path = if std::fs::rename(&new, &told).is_ok() { told } else { new };
        let txt = UiText::for_lang(self.prefs.lang);
        self.log_error(format!("{}\n{}", txt.po_last_errors, path.display()));
    }

    pub(super) fn render_power_countdown(&mut self, ctx: &egui::Context, txt: &UiText) {
        let (Some(action), Some(countdown)) = (self.power.wanted, &self.power.countdown) else {
            return;
        };
        let left = countdown.until.saturating_duration_since(Instant::now()).as_secs_f32().ceil();
        let what = match action {
            PowerAction::Suspend => txt.po_sleep_in,
            PowerAction::ShutDown => txt.po_shut_down_in,
        };
        let mut open = true;
        let mut cancel = false;
        let mut begin = false;
        // Nobody has asked for Enter, which could have been pressed for something else.
        let keys = question_keys(ctx, "winscp_power_countdown", what);
        egui::Window::new(txt.po_title)
            .id(egui::Id::new("winscp_power_countdown"))
            .open(&mut open)
            .default_pos(centered_window_pos(ctx, 420.0, 130.0))
            .default_width(420.0)
            .min_width(420.0)
            .max_width(420.0)
            .resizable(false)
            .collapsible(false)
            .show(ctx, |ui| {
                let text = format!("{what} {left} {}", txt.po_seconds);
                dialog_header(ui, IconKind::Warning, &text, None);
                dialog_footer(ui, |ui| {
                    let standard = DialogBtnStyle::Standard;
                    cancel = icons::dialog_button(ui, None, txt.btn_cancel, standard, true).clicked();
                    begin = icons::dialog_button(ui, None, txt.po_now, standard, true).clicked();
                });
            });
        if cancel || !open || keys.escape {
            self.power.reset();
        } else if begin {
            self.start_power_action(action);
        }
    }

    /// For the visual audit.
    pub(super) fn show_audit_countdown(&mut self) {
        let now = Instant::now();
        self.power.wanted = Some(PowerAction::ShutDown);
        self.power.is_sample = true;
        self.power.countdown = Some(Countdown {
            until: now + COUNTDOWN,
            last_shown: now,
        });
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::commands::tests::{identity, sent, Headless};
    use super::*;
    use crate::messages::{ForegroundEnd, TransferTally};
    use rscp_win_shell::WinShellError;
    use std::cell::{Cell, RefCell};

    thread_local! {
        /// Messages that would have been shown: title, text, and whether something is wrong.
        static SHOWN: RefCell<Vec<(String, String, bool)>> = const { RefCell::new(Vec::new()) };
        static STARTED: RefCell<Vec<PowerAction>> = const { RefCell::new(Vec::new()) };
        static IS_BROKEN: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn notify(
        title: &str,
        text: &str,
        is_error: bool,
        _on_click: Option<Box<dyn FnOnce() + Send>>,
    ) -> WinShellResult<()> {
        SHOWN.with_borrow_mut(|shown| shown.push((title.into(), text.into(), is_error)));
        if IS_BROKEN.get() {
            return Err(WinShellError::UnsupportedPlatform("notifications".into()));
        }
        Ok(())
    }

    pub(super) fn start_power(action: PowerAction) -> WinShellResult<()> {
        STARTED.with_borrow_mut(|started| started.push(action));
        if IS_BROKEN.get() {
            return Err(WinShellError::UnsupportedPlatform("power".into()));
        }
        Ok(())
    }

    fn en() -> &'static UiText {
        UiText::for_lang(Lang::En)
    }

    type Events = mpsc::UnboundedSender<AppEvent>;
    type Commands = mpsc::UnboundedReceiver<UiCommand>;

    /// Two connected tabs that do nothing.
    fn idle() -> (Headless, Events, Commands) {
        let mut ui = Headless::new();
        let (events, commands) = ui.detach_backend();
        for tab in &mut ui.app.tabs {
            tab.queue_items.clear();
        }
        (ui, events, commands)
    }

    fn update(events: &Events, tab_id: Uuid, id: Uuid, status: TransferStatus, paused: bool) {
        let item = QueueItemSnapshot {
            id,
            status,
            paused,
            ..demo_queue_items().remove(0)
        };
        let items = vec![item];
        events.send(AppEvent::QueueUpdated { tab_id, items }).unwrap();
    }

    fn begin(events: &Events, tab_id: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        update(events, tab_id, id, TransferStatus::Running, false);
        id
    }

    /// `errors` are the files of the item that were not transferred.
    fn end(events: &Events, tab_id: Uuid, item_id: Uuid, errors: &[&str]) {
        let tally = TransferTally {
            files: 1,
            failed: errors.iter().map(|path| (path.to_string(), "refused".into())).collect(),
            ..Default::default()
        };
        events.send(AppEvent::QueueItemEnded { tab_id, item_id, tally }).unwrap();
        let is_failed = !errors.is_empty();
        let status = if is_failed { TransferStatus::Failed } else { TransferStatus::Completed };
        update(events, tab_id, item_id, status, false);
    }

    fn earlier(time: Duration) -> Instant {
        Instant::now().checked_sub(time).expect("the computer runs for longer")
    }

    /// Lets the time pass that is waited after the end of work.
    fn pass_gathering(ui: &mut Headless) {
        ui.settle();
        if ui.app.notices.since.is_some() {
            ui.app.notices.since = Some(earlier(GATHER_TIME));
        }
        if ui.app.power.idle_since.is_some() {
            ui.app.power.idle_since = Some(earlier(GATHER_TIME));
        }
        ui.settle();
    }

    fn shown() -> Vec<(String, String, bool)> {
        SHOWN.take()
    }

    #[test]
    fn end_of_the_queue_is_told_only_to_a_user_who_is_elsewhere() {
        let (mut ui, events, _commands) = idle();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        let title = ui.app.tabs[0].display_title().to_string();
        let transfer = |ui: &mut Headless, errors: &[&str]| {
            let id = begin(&events, tab_id);
            end(&events, tab_id, id, errors);
            pass_gathering(ui);
            shown()
        };
        assert_eq!(transfer(&mut ui, &[]), []);
        ui.focused = false;
        let done = format!("{} 1.", txt.rp_files);
        assert_eq!(transfer(&mut ui, &[]), [(title.clone(), done.clone(), false)]);
        let failed = format!("{done} {} 2.", txt.rp_failed);
        assert_eq!(transfer(&mut ui, &["/a", "/b"]), [(title, failed, true)]);
        ui.app.prefs.notify_when_done = false;
        assert_eq!(transfer(&mut ui, &[]), []);
        ui.app.prefs.notify_when_done = true;

        // What the user has cancelled, or closed.
        let id = begin(&events, tab_id);
        update(&events, tab_id, id, TransferStatus::Cancelled, false);
        pass_gathering(&mut ui);
        assert_eq!(shown(), []);
        let id = begin(&events, tab_id);
        ui.settle();
        ui.app.tabs[0].connected = false;
        end(&events, tab_id, id, &[]);
        pass_gathering(&mut ui);
        assert_eq!(shown(), []);
    }

    #[test]
    fn tabs_that_end_together_are_told_about_at_once() {
        let (mut ui, events, _commands) = idle();
        ui.focused = false;
        let tabs = [ui.app.tabs[0].id, ui.app.tabs[1].id];
        let ids = tabs.map(|tab| begin(&events, tab));
        end(&events, tabs[0], ids[0], &[]);
        ui.settle();
        assert_eq!(shown(), [], "waits a moment for others");
        end(&events, tabs[1], ids[1], &["/a"]);
        pass_gathering(&mut ui);
        let shown = shown();
        assert_eq!(shown.len(), 1);
        let (_, text, is_error) = &shown[0];
        assert!(*is_error && text.lines().count() == 2, "{text}");
        for tab in &ui.app.tabs {
            assert!(text.contains(tab.display_title()), "{text}");
        }
    }

    #[test]
    fn transfers_in_the_foreground_and_synchronizations_are_told_about_too() {
        let (mut ui, events, mut commands) = idle();
        let txt = en();
        ui.focused = false;
        ui.app.prefs.confirm_copy = false;
        ui.app.prefs.transfer_in_background_default = false;
        for end in [ForegroundEnd::Finished, ForegroundEnd::Cancelled] {
            ui.app.active_pane = ActivePane::Remote;
            ui.app.tabs[0].remote_selected = HashSet::from([5]);
            ui.app.trigger_transfer_selected();
            let foreground = |cmd| match cmd {
                UiCommand::ForegroundTransfer { item_id, .. } => Some(item_id),
                _ => None,
            };
            let item_id = sent(&mut commands, foreground).unwrap();
            let tally = TransferTally {
                files: 1,
                ..Default::default()
            };
            let _ = events.send(AppEvent::ForegroundDone { item_id, tally, end });
            pass_gathering(&mut ui);
            let told = shown();
            assert_eq!(told.len(), usize::from(end == ForegroundEnd::Finished));
            assert!(told.iter().all(|(_, text, _)| *text == format!("{} 1.", txt.rp_files)));
            ui.app.fg_progress.open = false;
        }

        ui.app.open_sync_dialog();
        ui.app.sync_dialog.begin_execution(false, txt).expect("the checklist of the demo");
        let (id, _) = ui.app.sync_dialog.executions().next().unwrap();
        let failure = SyncFailure::NotConnected;
        let _ = events.send(AppEvent::SyncFailed { id, failure });
        pass_gathering(&mut ui);
        let told = shown();
        assert!(told.len() == 1 && told[0].2 && told[0].1 == txt.err_not_connected);
    }

    #[test]
    fn notifications_that_do_not_work_are_told_once() {
        let (mut ui, events, _commands) = idle();
        IS_BROKEN.set(true);
        ui.focused = false;
        let tab_id = ui.app.tabs[0].id;
        for _ in 0..3 {
            let id = begin(&events, tab_id);
            end(&events, tab_id, id, &[]);
            pass_gathering(&mut ui);
        }
        assert_eq!(shown().len(), 3);
        let told = ui.app.logs.iter().filter(|log| log.message.starts_with(en().nt_failed));
        assert_eq!(told.count(), 1);
        assert!(ui.app.error_messages.is_empty());
    }

    #[test]
    fn work_that_ends_while_the_window_is_minimized_is_told() {
        let (mut ui, events, _commands) = idle();
        let tab_id = ui.app.tabs[0].id;
        ui.focused = false;
        ui.settle();
        ui.app.power.wanted = Some(PowerAction::Suspend);
        let id = begin(&events, tab_id);
        ui.step_minimized();
        end(&events, tab_id, id, &[]);
        ui.step_minimized();
        ui.app.notices.since = Some(earlier(GATHER_TIME));
        ui.app.power.idle_since = Some(earlier(GATHER_TIME));
        assert!(ui.step_minimized(), "the countdown has to be seen");
        assert_eq!(shown().len(), 1);
        assert!(ui.app.power.is_counting_down());
    }

    fn choose(ui: &mut Headless, before: &str, entry: &str) {
        ui.click_button(before, en().queue_once_empty);
        ui.click_text(entry);
        ui.settle();
    }

    #[test]
    fn choice_for_the_computer_holds_once_and_is_never_written() {
        let (mut ui, _events, _commands) = idle();
        let txt = en();
        choose(&mut ui, txt.fg_stay_idle, txt.fg_disconnect);
        assert_eq!(ui.app.prefs.queue_once_empty, QueueOnceEmptyAction::Disconnect);
        choose(&mut ui, txt.fg_disconnect, txt.po_shut_down);
        assert_eq!(ui.app.power.wanted, Some(PowerAction::ShutDown));
        assert!(ui.shows(txt.po_shut_down));
        let written = serde_json::to_value(&ui.app.prefs).unwrap();
        assert_eq!(written["queue_once_empty"], "Disconnect");
        assert!(!written.to_string().to_lowercase().contains("shut"));

        // Nothing is running, so nothing has ended.
        pass_gathering(&mut ui);
        assert!(!ui.app.power.is_counting_down());
        choose(&mut ui, txt.po_shut_down, txt.fg_stay_idle);
        assert_eq!(ui.app.power.wanted, None);
        assert_eq!(ui.app.prefs.queue_once_empty, QueueOnceEmptyAction::StayIdle);

        // The Preferences have only what is stored.
        ui.app.prefs.show_queue_panel = false;
        ui.app.prefs_dialog.page = PrefsPage::TransferQueue;
        ui.app.prefs_dialog.open = true;
        ui.click_button(txt.fg_stay_idle, txt.queue_once_empty);
        ui.settle();
        assert!(ui.shows(txt.fg_disconnect) && !ui.shows(txt.po_shut_down));
    }

    #[test]
    fn window_of_a_transfer_offers_it_too() {
        let (mut ui, _events, mut commands) = idle();
        let txt = en();
        ui.app.prefs.confirm_copy = false;
        ui.app.prefs.transfer_in_background_default = false;
        ui.app.prefs.show_queue_panel = false;
        ui.app.active_pane = ActivePane::Remote;
        ui.app.tabs[0].remote_selected = HashSet::from([5]);
        ui.app.trigger_transfer_selected();
        assert!(sent(&mut commands, |_| Some(())).is_some());
        ui.click_button(txt.fg_stay_idle, txt.fg_once_finished);
        ui.click_text(txt.po_sleep);
        ui.settle();
        assert_eq!(ui.app.power.wanted, Some(PowerAction::Suspend));
        assert_eq!(ui.app.fg_progress.once_finished, QueueOnceEmptyAction::StayIdle);
    }

    /// The queue of the first tab ends, and the countdown begins.
    fn count_down(ui: &mut Headless, events: &Events, action: PowerAction) {
        let tab_id = ui.app.tabs[0].id;
        ui.app.power.wanted = Some(action);
        let id = begin(events, tab_id);
        ui.settle();
        end(events, tab_id, id, &[]);
        pass_gathering(ui);
        assert!(ui.app.power.is_counting_down());
    }

    #[test]
    fn computer_is_shut_down_when_nothing_is_running_in_any_tab() {
        let (mut ui, events, mut commands) = idle();
        let txt = en();
        let tabs = [ui.app.tabs[0].id, ui.app.tabs[1].id];
        ui.app.prefs.queue_once_empty = QueueOnceEmptyAction::Disconnect;
        ui.app.power.wanted = Some(PowerAction::ShutDown);
        let ids = tabs.map(|tab| begin(&events, tab));
        ui.settle();
        end(&events, tabs[0], ids[0], &[]);
        pass_gathering(&mut ui);
        assert!(!ui.app.power.is_counting_down(), "the other tab still works");
        update(&events, tabs[1], ids[1], TransferStatus::Pending, true);
        pass_gathering(&mut ui);
        assert!(!ui.app.power.is_counting_down(), "a paused transfer is not done");
        end(&events, tabs[1], ids[1], &[]);
        pass_gathering(&mut ui);
        assert!(ui.app.power.is_counting_down() && ui.app.any_modal_open());
        assert!(ui.shows_part(txt.po_shut_down_in));
        let closed = sent(&mut commands, |cmd| matches!(cmd, UiCommand::Disconnect { .. }).then_some(()));
        assert!(closed.is_none(), "this was chosen instead");

        // New work stops the countdown, which then has its whole time again.
        ui.app.power.countdown.as_mut().unwrap().until = Instant::now() + Duration::from_secs(5);
        let id = begin(&events, tabs[0]);
        ui.settle();
        assert!(!ui.app.power.is_counting_down() && !ui.shows_part(txt.po_shut_down_in));
        end(&events, tabs[0], id, &[]);
        pass_gathering(&mut ui);
        let left = ui.app.power.countdown.as_ref().unwrap().until - Instant::now();
        assert!(left > Duration::from_secs(40), "{left:?}");

        // The time does not run while the computer sleeps.
        let countdown = ui.app.power.countdown.as_mut().unwrap();
        (countdown.until, countdown.last_shown) = (Instant::now(), earlier(2 * NOT_SHOWN));
        ui.settle();
        assert!(ui.app.power.is_counting_down() && STARTED.take().is_empty());

        ui.app.power.countdown.as_mut().unwrap().until = Instant::now();
        ui.settle();
        assert_eq!(STARTED.take(), [PowerAction::ShutDown]);
        assert_eq!(ui.app.power.wanted, None);
        let id = begin(&events, tabs[0]);
        end(&events, tabs[0], id, &[]);
        pass_gathering(&mut ui);
        assert!(!ui.app.power.is_counting_down(), "only once");
    }

    #[test]
    fn other_work_is_waited_for_as_well() {
        let (mut ui, events, _commands) = idle();
        let txt = en();
        type Begin = fn(&mut RustScpApp);
        type End = fn(&mut RustScpApp);
        let works: [(&str, Begin, End); 4] = [
            ("work on the server", |app| app.show_audit_remote_work(), |app| app.remote_work.clear()),
            (
                "a command",
                |app| app.show_audit_commands(true),
                |app| app.command_runs.clear(),
            ),
            (
                "a synchronization",
                |app| {
                    let txt = UiText::for_lang(app.prefs.lang);
                    app.sync_dialog.begin_execution(false, txt).expect("the checklist of the demo");
                },
                |app| app.sync_dialog = SyncDialogState::default(),
            ),
            (
                "a question about the end of a session",
                |app| app.show_audit_ending(EndAction::Quit, false),
                |app| app.endings.clear(),
            ),
        ];
        for (what, begin, end) in works {
            count_down(&mut ui, &events, PowerAction::Suspend);
            begin(&mut ui.app);
            ui.settle();
            assert!(!ui.app.power.is_counting_down(), "{what}");
            end(&mut ui.app);
            pass_gathering(&mut ui);
            assert!(ui.app.power.is_counting_down(), "{what}");
            ui.app.console_dialog.open = false;
            ui.app.power.reset();
            ui.settle();
        }
        assert!(STARTED.take().is_empty() && !ui.shows_part(txt.po_sleep_in));
    }

    #[test]
    fn computer_stays_on_while_another_window_is_at_work() {
        let (mut ui, events, _commands) = idle();
        let dir = ui.dir.path().join("busy");
        let mut other = BusyWindow::new(&dir);
        other.set(true);
        ui.app.power.busy = Some(BusyWindow::new(&dir));
        ui.app.power.wanted = Some(PowerAction::ShutDown);
        let tab_id = ui.app.tabs[0].id;
        let id = begin(&events, tab_id);
        ui.settle();
        assert!(other.are_others_busy(), "this window is at work, too");
        end(&events, tab_id, id, &[]);
        for _ in 0..3 {
            pass_gathering(&mut ui);
            ui.app.power.idle_since = Some(earlier(OTHERS_TIME));
        }
        ui.settle();
        assert!(!ui.app.power.is_counting_down() && ui.app.power.wanted.is_some());
        let told = ui.app.logs.iter().filter(|log| log.message == en().po_other_window);
        assert_eq!(told.count(), 1);
        ui.app.power.marked = None;
        ui.settle();
        assert!(!other.are_others_busy(), "this one has ended");

        other.set(false);
        ui.app.power.idle_since = Some(earlier(OTHERS_TIME));
        ui.settle();
        assert!(ui.app.power.is_counting_down());
        // It has begun something in the meantime.
        other.set(true);
        ui.app.power.countdown.as_mut().unwrap().until = Instant::now();
        ui.settle();
        assert!(!ui.app.power.is_counting_down() && ui.app.power.wanted.is_some());
        assert_eq!(STARTED.take(), []);
    }

    #[test]
    fn countdown_can_be_cancelled_and_cut_short() {
        let (mut ui, events, _commands) = idle();
        let txt = en();
        count_down(&mut ui, &events, PowerAction::Suspend);
        ui.wait_until_seen();
        ui.press(egui::Modifiers::NONE, Key::Enter);
        assert!(ui.app.power.is_counting_down(), "Enter was meant for something else");
        ui.press(egui::Modifiers::NONE, Key::Escape);
        ui.settle();
        assert!(!ui.app.power.is_counting_down() && ui.app.power.wanted.is_none());
        count_down(&mut ui, &events, PowerAction::Suspend);
        ui.click_button(txt.btn_cancel, txt.po_now);
        ui.settle();
        assert!(STARTED.take().is_empty() && ui.app.power.wanted.is_none());

        count_down(&mut ui, &events, PowerAction::Suspend);
        ui.click_button(txt.po_now, txt.btn_cancel);
        ui.settle();
        assert_eq!(STARTED.take(), [PowerAction::Suspend]);
        assert!(ui.app.power.wanted.is_none() && ui.app.error_messages.is_empty());

        IS_BROKEN.set(true);
        count_down(&mut ui, &events, PowerAction::Suspend);
        ui.click_button(txt.po_now, txt.btn_cancel);
        ui.settle();
        assert!(ui.app.error_messages[0].starts_with(txt.po_failed));
    }

    #[test]
    fn computer_with_unsaved_work_is_not_shut_down() {
        let (mut ui, events, _commands) = idle();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        let refuses = |ui: &mut Headless, reason: &str| {
            ui.app.power.wanted = Some(PowerAction::ShutDown);
            let id = begin(&events, tab_id);
            end(&events, tab_id, id, &[]);
            pass_gathering(ui);
            assert!(!ui.app.power.is_counting_down() && ui.app.power.wanted.is_none(), "{reason}");
            let message = std::mem::take(&mut ui.app.error_messages).join("\n");
            assert!(message.contains(txt.po_not_shut_down) && message.contains(reason), "{message}");
        };
        let local = ui.edit_offline();
        refuses(&mut ui, "/etc/motd");
        let _ = ui.app.edited.discard(&local, true);

        // Something that is changed during the countdown.
        count_down(&mut ui, &events, PowerAction::ShutDown);
        ui.open_document("hello", false);
        ui.app.multi_editor.docs[0].content = "changed".into();
        ui.settle();
        ui.app.power.countdown.as_mut().unwrap().until = Instant::now();
        ui.settle();
        assert!(ui.app.error_messages[0].contains(txt.po_documents));
        assert!(STARTED.take().is_empty() && ui.app.power.wanted.is_none());
        ui.app.error_messages.clear();
        refuses(&mut ui, txt.po_documents);

        // Sleeping does not lose anything.
        count_down(&mut ui, &events, PowerAction::Suspend);
        ui.app.power.reset();
    }

    #[test]
    fn errors_can_still_be_read_after_the_computer_was_shut_down() {
        let (mut ui, events, _commands) = idle();
        let tab_id = ui.app.tabs[0].id;
        ui.app.tell_errors_of_last_run();
        assert!(ui.app.error_messages.is_empty());
        ui.app.power.wanted = Some(PowerAction::ShutDown);
        let id = begin(&events, tab_id);
        end(&events, tab_id, id, &["/data/one", "/data/two"]);
        pass_gathering(&mut ui);
        assert!(ui.app.power.is_counting_down(), "errors do not keep it from that");
        ui.app.power.countdown.as_mut().unwrap().until = Instant::now();
        ui.settle();
        assert_eq!(STARTED.take(), [PowerAction::ShutDown]);

        let file = ui.dir.path().join("transfer-errors.txt");
        ui.app.error_messages.clear();
        ui.app.tell_errors_of_last_run();
        assert!(ui.app.error_messages[0].contains(&file.display().to_string()));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("/data/one") && text.contains("/data/two"), "{text}");
        ui.app.error_messages.clear();
        ui.app.tell_errors_of_last_run();
        assert!(ui.app.error_messages.is_empty(), "told once");

        // It is not shut down when they would be lost.
        ui.app.power.errors_file = ui.dir.path().join("transfer-errors.txt").join("no-directory");
        ui.app.power.wanted = Some(PowerAction::ShutDown);
        ui.app.start_power_action(PowerAction::ShutDown);
        assert!(STARTED.take().is_empty() && ui.app.power.wanted.is_none());
        assert!(ui.app.error_messages[0].contains(en().po_no_report));
    }

    #[test]
    fn server_of_the_tab_is_named() {
        let (mut ui, _events, _commands) = idle();
        ui.focused = false;
        ui.app.tabs[0].server = Some(identity("a"));
        ui.app.tabs[0].custom_title = Some("My server".into());
        let tab_id = ui.app.tabs[0].id;
        ui.app.work_ended(tab_id, "done".into(), false);
        pass_gathering(&mut ui);
        assert_eq!(shown(), [("My server".to_string(), "done".to_string(), false)]);
    }

    #[test]
    fn work_without_a_window_keeps_the_computer_awake() {
        let (mut ui, events, _commands) = idle();
        ui.app.power.wanted = Some(PowerAction::Suspend);
        for event in [AppEvent::OtherWorkBegun, AppEvent::OtherWorkBegun, AppEvent::OtherWorkEnded] {
            events.send(event).unwrap();
        }
        pass_gathering(&mut ui);
        pass_gathering(&mut ui);
        assert!(!ui.app.power.is_counting_down(), "one of them is still running");
        events.send(AppEvent::OtherWorkEnded).unwrap();
        pass_gathering(&mut ui);
        pass_gathering(&mut ui);
        assert!(ui.app.power.is_counting_down());
    }
}
