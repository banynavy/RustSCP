//! Work on files of the server that can take long: deleting, moving, duplicating and changing them.
//! It has no window of its own, so the status bar shows it, and what is not done is told when it has
//! ended.

use super::*;
use crate::edited_files::EditLink;
use crate::messages::RemoteWorkEnd;
use crate::site_dialogs::join_names;

#[derive(Clone, Copy)]
enum WorkKind {
    Delete,
    Move,
    Duplicate,
    Chmod,
    Chown,
}

/// One user action that has not ended yet.
pub(super) struct RemoteWork {
    pub id: Uuid,
    pub tab_id: Uuid,
    kind: WorkKind,
    paths: Vec<String>,
    /// How many of them were dealt with. Only known while files are deleted.
    done: usize,
    /// The user does not want the rest of it to be done.
    is_stopped: bool,
}

impl RemoteWork {
    /// `None` when the command is something else.
    fn of(command: &UiCommand) -> Option<Self> {
        let (id, tab_id, kind, paths) = match command {
            UiCommand::DeleteRemote {
                id, tab_id, items, ..
            } => {
                let paths = items.iter().map(|(path, _)| path.clone()).collect();
                (id, tab_id, WorkKind::Delete, paths)
            }
            UiCommand::RenameRemote {
                id, tab_id, items, ..
            } => {
                let paths = items.iter().map(|(from, _)| from.clone()).collect();
                (id, tab_id, WorkKind::Move, paths)
            }
            UiCommand::DuplicateRemote {
                id, tab_id, from, ..
            } => (id, tab_id, WorkKind::Duplicate, vec![from.clone()]),
            UiCommand::ChmodRecursive {
                id, tab_id, items, ..
            } => {
                let paths = items.iter().map(|(path, _)| path.clone()).collect();
                (id, tab_id, WorkKind::Chmod, paths)
            }
            UiCommand::ChownRecursive {
                id, tab_id, paths, ..
            } => (id, tab_id, WorkKind::Chown, paths.clone()),
            _ => return None,
        };
        Some(Self {
            id: *id,
            tab_id: *tab_id,
            kind,
            paths,
            done: 0,
            is_stopped: false,
        })
    }

    /// What is done, and with which files.
    fn text(&self, txt: &UiText) -> String {
        let what = match self.kind {
            WorkKind::Delete => txt.rw_delete,
            WorkKind::Move => txt.rw_move,
            WorkKind::Duplicate => txt.rw_duplicate,
            WorkKind::Chmod => txt.rw_chmod,
            WorkKind::Chown => txt.rw_chown,
        };
        match &self.paths[..] {
            [] => what.to_string(),
            [path] => format!("{what} {}", shown_name(path)),
            [first, ..] => {
                let (first, count) = (shown_name(first), self.paths.len());
                format!("{what} {first}, ... ({count} {})", txt.props_items_suffix)
            }
        }
    }

    /// The same with how far it has got. That comes first, as the end may not fit.
    fn status_text(&self, txt: &UiText) -> String {
        let text = self.text(txt);
        match (self.kind, self.paths.len()) {
            (WorkKind::Delete, count @ 2..) => format!("({}/{count}) {text}", self.done),
            _ => text,
        }
    }

    /// What there is to tell. `None` when everything was tried, as failures are told on their own.
    fn end_text(&self, end: RemoteWorkEnd, txt: &UiText) -> Option<String> {
        let work = self.text(txt);
        let (partly, not_begun, reason) = match end {
            RemoteWorkEnd::Finished => return None,
            RemoteWorkEnd::Aborted => {
                return Some(format!("{} {work}. {}", txt.rw_aborted, txt.rw_partly));
            }
            RemoteWorkEnd::Stopped {
                partly,
                not_begun,
                reason,
            } => (partly, not_begun, reason),
        };
        let mut text = format!("{} {work}.", txt.rw_stopped);
        if not_begun < self.paths.len() {
            text += &format!(" {}", txt.rw_partly);
        }
        if let Some(reason) = reason {
            text += &format!(" {}.", reason.trim_end_matches('.'));
        }
        // Not when it would only repeat the path.
        if !partly.is_empty() && self.paths.len() > 1 {
            text += &format!(" {} {}.", txt.rw_partly_items, join_names(&partly));
        }
        if not_begun > 0 {
            text += &format!(" {} {not_begun}.", txt.rp_not_begun);
        }
        Some(text)
    }
}

impl RustScpApp {
    /// Sends a command for work on files of the server, and remembers that until it has ended.
    pub(super) fn start_remote_work(&mut self, command: UiCommand) {
        let work = RemoteWork::of(&command);
        if self.cmd_tx.send(command).is_ok() {
            self.remote_work.extend(work);
        }
    }

    pub(super) fn is_working_on_server(&self, tab_id: Uuid) -> bool {
        self.remote_work.iter().any(|work| work.tab_id == tab_id)
    }

    /// Work that would be stopped halfway with the sessions of these tabs, or of all of them.
    pub(super) fn unfinished_remote_work(&self, tabs: Option<&[Uuid]>) -> Vec<Uuid> {
        let is_lost = |work: &&RemoteWork| {
            tabs.is_none_or(|tabs| tabs.contains(&work.tab_id))
                && self.tab_by_id(work.tab_id).is_some_and(|tab| tab.connected)
        };
        self.remote_work.iter().filter(is_lost).map(|work| work.id).collect()
    }

    pub(super) fn remote_work_went_on(&mut self, id: Uuid, done: usize) {
        if let Some(work) = self.remote_work.iter_mut().find(|work| work.id == id) {
            work.done = done.min(work.paths.len());
        }
    }

    /// Nothing more is begun. What was done already stays so.
    fn stop_remote_work(&mut self, tab_id: Uuid) {
        let running = |work: &&mut RemoteWork| work.tab_id == tab_id && !work.is_stopped;
        for work in self.remote_work.iter_mut().filter(running) {
            work.is_stopped = true;
            let _ = self.cmd_tx.send(UiCommand::StopRemoteWork { id: work.id });
        }
    }

    pub(super) fn remote_work_text(
        &self,
        is_meant: impl Fn(&RemoteWork) -> bool,
        txt: &UiText,
    ) -> String {
        let meant = self.remote_work.iter().filter(|work| is_meant(work));
        join_names(&meant.map(|work| work.text(txt)).collect::<Vec<_>>())
    }

    /// The tab, and also the session, may be closed by now.
    pub(super) fn remote_work_ended(&mut self, id: Uuid, end: RemoteWorkEnd) {
        let Some(at) = self.remote_work.iter().position(|work| work.id == id) else {
            return;
        };
        let work = self.remote_work.remove(at);
        // As the user wanted it, unless something is damaged or has gone wrong.
        let is_expected = work.is_stopped
            && matches!(&end, RemoteWorkEnd::Stopped { partly, reason: None, .. } if partly.is_empty());
        match work.end_text(end, UiText::for_lang(self.prefs.lang)) {
            Some(message) if is_expected => self.push_log(LogLevel::Warn, message),
            Some(message) => self.log_error(message),
            None => {}
        }
        let tab_id = work.tab_id;
        if self.is_working_on_server(tab_id) {
            return;
        }
        let Some(tab) = self.tab_by_id_mut(tab_id) else {
            return;
        };
        if std::mem::take(&mut tab.disconnects_when_idle) && tab.connected {
            // Transfers that were started in the meantime disconnect when they have ended. The user
            // may have changed the setting as well.
            let is_idle = self.unfinished_transfers(Some(&[tab_id])).0.is_empty();
            let is_wanted = [self.prefs.queue_once_empty, self.fg_progress.once_finished]
                .contains(&QueueOnceEmptyAction::Disconnect);
            if is_idle && is_wanted {
                self.disconnect_when_idle(tab_id);
            }
        }
    }

    /// All transfers of the tab have ended, and the user wants to disconnect then. Other work on the
    /// server is waited for.
    pub(super) fn disconnect_when_idle(&mut self, tab_id: Uuid) {
        if self.power.wanted.is_some() {
            // The user has chosen that instead.
            return;
        }
        let is_working = self.is_working_on_server(tab_id);
        if let Some(tab) = self.tab_by_id_mut(tab_id) {
            tab.disconnects_when_idle = is_working;
        }
        if !is_working {
            self.begin_ending_if_free(EndAction::Disconnect(tab_id));
        }
    }

    /// In the status bar: what the active tab does without a window of its own.
    pub(super) fn show_unwatched_work(&mut self, ui: &mut egui::Ui, tab_id: Uuid, txt: &UiText) {
        /// For the buttons on the right.
        const RESERVED: f32 = 260.0;
        const SEPARATOR: f32 = 16.0;
        // Without its session, a file does not wait but is asked about.
        let mut waiting = std::mem::take(&mut self.waiting_edits);
        waiting.retain(|path, _| self.link_of(path) == EditLink::Connected);
        self.waiting_edits = waiting;
        let is_working = self.is_working_on_server(tab_id);
        let parts = u8::from(is_working)
            + u8::from(self.has_hidden_transfer(tab_id))
            + u8::from(!self.waiting_edits.is_empty());
        let width = (ui.available_width() - RESERVED) / f32::from(parts.max(1)) - SEPARATOR;
        let width = width.max(120.0);
        if !self.waiting_edits.is_empty() {
            self.show_waiting_edits(ui, width, txt);
        }
        if is_working {
            self.show_remote_work(ui, tab_id, width, txt);
        }
        self.show_hidden_transfer(ui, tab_id, width, txt);
    }

    /// Files of all tabs, as their editors are other programs that do not tell it.
    fn show_waiting_edits(&self, ui: &mut egui::Ui, width: f32, txt: &UiText) {
        let paths: Vec<_> = self.waiting_edits.values().cloned().collect();
        let text = format!("{} {}", txt.xe_waiting, join_names(&paths));
        ui.separator();
        ui.scope(|ui| {
            ui.set_max_width(width);
            icons::draw_icon(ui, IconKind::Warning, 13.0);
            let label = egui::Label::new(RichText::new(&text).small().strong()).truncate();
            ui.add(label).on_hover_text(format!("{}\n{}", txt.xe_waiting_hint, paths.join("\n")));
        });
    }

    fn show_remote_work(&mut self, ui: &mut egui::Ui, tab_id: Uuid, width: f32, txt: &UiText) {
        let works: Vec<_> = self.remote_work.iter().filter(|work| work.tab_id == tab_id).collect();
        let can_stop = works.iter().any(|work| !work.is_stopped);
        let texts: Vec<_> = works.iter().map(|work| work.status_text(txt)).collect();
        let text = format!("{} {}", txt.rw_running, join_names(&texts));
        let hint = format!("{}\n{}", txt.rw_stop_hint, texts.join("\n"));
        ui.separator();
        ui.scope(|ui| {
            ui.set_max_width(width);
            let button = ui.add_enabled_ui(can_stop, |ui| {
                icons::icon_button(ui, IconKind::Stop, txt.act_stop, &hint)
            });
            if button.inner.clicked() {
                self.stop_remote_work(tab_id);
            }
            let label = egui::Label::new(RichText::new(&text).small()).truncate();
            ui.add(label).on_hover_text(&text);
        });
    }

    /// Work of the visual audit, which never ends.
    pub(super) fn show_audit_remote_work(&mut self) {
        let tab = &self.tabs[0];
        self.remote_work.push(RemoteWork {
            id: Uuid::new_v4(),
            tab_id: tab.id,
            kind: WorkKind::Delete,
            paths: tab.remote_entries.iter().take(3).map(|entry| entry.full_path.clone()).collect(),
            done: 1,
            is_stopped: false,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::commands::tests::{identity, sent, Headless};
    use super::*;

    type Commands = mpsc::UnboundedReceiver<UiCommand>;
    type Events = mpsc::UnboundedSender<AppEvent>;

    fn en() -> &'static UiText {
        UiText::for_lang(Lang::En)
    }

    /// The first tab is connected to server `a` and does nothing. Its first directory is selected.
    fn idle() -> (Headless, Events, Commands) {
        let mut ui = Headless::new();
        let (events, commands) = ui.detach_backend();
        let tab = &mut ui.app.tabs[0];
        tab.server = Some(identity("a"));
        tab.queue_items.clear();
        tab.remote_selected = HashSet::from([0]);
        ui.app.active_pane = ActivePane::Remote;
        ui.app.prefs.confirm_delete = false;
        (ui, events, commands)
    }

    fn work_id(cmd: UiCommand) -> Option<Uuid> {
        RemoteWork::of(&cmd).map(|work| work.id)
    }

    /// Commands that end or replace a session.
    fn closes(cmd: UiCommand) -> Option<()> {
        matches!(cmd, UiCommand::Disconnect { .. } | UiCommand::Connect { .. }).then_some(())
    }

    fn stopped(partly: &[&str], not_begun: usize, reason: Option<&str>) -> RemoteWorkEnd {
        RemoteWorkEnd::Stopped {
            partly: partly.iter().map(|path| path.to_string()).collect(),
            not_begun,
            reason: reason.map(str::to_string),
        }
    }

    #[test]
    fn deletion_is_asked_about_before_its_session_ends_and_told_when_stopped() {
        let (mut ui, events, mut commands) = idle();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        let dir = ui.app.tabs[0].remote_entries[0].full_path.clone();
        type Action<'a> = (&'a dyn Fn(&mut Headless), &'a str);
        let actions: [Action; 3] = [
            (&|ui| ui.app.disconnect_tab_by_id(tab_id), txt.end_ask_disconnect),
            (&|ui| ui.app.reconnect_tab(0), txt.end_ask_disconnect),
            (&|ui| ui.app.close_tab(0), txt.end_ask_close),
        ];
        for (action, question) in actions {
            ui.app.trigger_delete_selected(ActivePane::Remote);
            let id = sent(&mut commands, work_id).expect("deletion");
            ui.settle();
            assert!(ui.shows(&format!("{} {} {dir}", txt.rw_running, txt.rw_delete)));

            action(&mut ui);
            ui.settle();
            let line = format!("{} {} {dir}.", txt.end_remote_work, txt.rw_delete);
            assert!(ui.shows(&line) && ui.shows(txt.end_will_cancel), "{line}");
            assert!(sent(&mut commands, closes).is_none(), "asks first");
            ui.click_button(txt.btn_yes, question);
            ui.settle();
            assert!(sent(&mut commands, closes).is_some());
            assert!(ui.app.error_messages.is_empty());

            // Also when the tab does not exist any more.
            let end = stopped(&[&dir], 0, None);
            let _ = events.send(AppEvent::RemoteWorkEnded { id, end });
            ui.settle();
            let message =
                format!("{} {} {dir}. {}", txt.rw_stopped, txt.rw_delete, txt.rw_partly);
            assert_eq!(ui.app.error_messages, [message.as_str()]);
            let is_logged =
                |log: &LogEntry| log.level == LogLevel::Error && log.message == message;
            assert!(ui.app.logs.iter().any(is_logged));
            assert!(ui.app.remote_work.is_empty());
            ui.app.error_messages.clear();
            ui.app.logs.clear();
            ui.settle();
            if let Some(tab) = ui.app.tab_by_id_mut(tab_id) {
                (tab.connected, tab.connecting) = (true, false);
            }
        }
        assert!(ui.app.tab_by_id(tab_id).is_none());
    }

    #[test]
    fn question_ends_by_itself_when_the_work_is_done() {
        let (mut ui, events, mut commands) = idle();
        let tab_id = ui.app.tabs[0].id;
        ui.app.trigger_delete_selected(ActivePane::Remote);
        let id = sent(&mut commands, work_id).expect("deletion");
        assert!(ui.app.asks_before_closing());
        ui.settle();
        assert!(ui.shows_part(en().end_remote_work));
        ui.click_button(en().btn_no, en().end_ask_quit);
        ui.app.disconnect_tab_by_id(tab_id);
        ui.settle();
        assert!(ui.app.is_ending() && sent(&mut commands, closes).is_none());
        let end = RemoteWorkEnd::Finished;
        let _ = events.send(AppEvent::RemoteWorkEnded { id, end });
        ui.settle();
        assert!(!ui.app.is_ending() && sent(&mut commands, closes).is_some());
        assert!(ui.app.error_messages.is_empty());
    }

    #[test]
    fn every_kind_of_work_is_known_until_it_has_ended() {
        let (mut ui, events, mut commands) = idle();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        let server = || Some(identity("a"));
        let two = || vec!["/x".to_string(), "/y".to_string()];
        type Action<'a> = (&'a str, &'a dyn Fn(&mut Headless));
        let actions: [Action; 6] = [
            ("delete", &|ui| ui.app.trigger_delete_selected(ActivePane::Remote)),
            ("move", &|ui| ui.app.execute_move_remote(tab_id, server(), two(), "/z/")),
            ("rename", &|ui| {
                ui.app.trigger_rename_selected(ActivePane::Remote);
                ui.app.input_dialog.value = "other".into();
                ui.click_button(txt.btn_ok, txt.btn_cancel);
            }),
            ("duplicate", &|ui| {
                ui.app.trigger_duplicate_remote(5);
                ui.click_button(txt.btn_ok, txt.btn_cancel);
            }),
            ("permissions", &|ui| {
                ui.app.trigger_properties_selected();
                ui.click_button(txt.props_apply_chmod, txt.props_octal);
                ui.app.props_dialog.open = false;
            }),
            ("owner", &|ui| {
                ui.app.start_remote_work(UiCommand::ChownRecursive {
                    id: Uuid::new_v4(),
                    tab_id,
                    server: server(),
                    paths: two(),
                    owner: Some("root".into()),
                    group: None,
                    recursive: true,
                });
            }),
        ];
        for (name, begin) in actions {
            begin(&mut ui);
            ui.settle();
            let id = sent(&mut commands, work_id).expect(name);
            assert_eq!(ui.app.unfinished_remote_work(None), [id], "{name}");
            assert_eq!(ui.app.unfinished_remote_work(Some(&[tab_id])), [id], "{name}");
            assert!(ui.app.unfinished_remote_work(Some(&[Uuid::new_v4()])).is_empty());
            assert!(ui.app.is_stopping_work(&ui.app.tabs[0]), "{name}");
            let end = RemoteWorkEnd::Finished;
            let _ = events.send(AppEvent::RemoteWorkEnded { id, end });
            ui.settle();
            assert!(ui.app.remote_work.is_empty() && ui.app.error_messages.is_empty(), "{name}");
            assert!(!ui.shows_part(txt.rw_running), "{name}");
        }
    }

    #[test]
    fn stop_button_stops_all_work_of_the_tab() {
        let (mut ui, events, mut commands) = idle();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        ui.app.tabs[0].remote_selected = HashSet::from([0, 1, 2]);
        ui.app.trigger_delete_selected(ActivePane::Remote);
        let id = sent(&mut commands, work_id).expect("deletion");
        ui.app.execute_move_remote(tab_id, None, vec!["/x".into()], "/y/");
        let other = sent(&mut commands, work_id).expect("move");
        let _ = events.send(AppEvent::RemoteWorkProgress { id, done: 1 });
        ui.settle();
        let works: Vec<_> = ui.app.remote_work.iter().map(|work| work.status_text(txt)).collect();
        assert!(works[0].starts_with(&format!("(1/3) {}", txt.rw_delete)), "{works:?}");
        let status = format!("{} {}", txt.rw_running, works.join(", "));
        assert!(ui.shows(&status), "{status}");

        ui.click_button(txt.act_stop, &status);
        let stops = |cmd| match cmd {
            UiCommand::StopRemoteWork { id } => Some(id),
            _ => None,
        };
        assert_eq!(sent(&mut commands, stops), Some(id));
        assert_eq!(sent(&mut commands, stops), Some(other));
        assert_eq!(ui.app.remote_work.len(), 2, "it has not ended yet");
        ui.settle();
        ui.click_button(txt.act_stop, &status);
        assert_eq!(sent(&mut commands, stops), None, "once is enough");
    }

    #[test]
    fn user_who_has_stopped_it_gets_no_message_box() {
        let (mut ui, events, mut commands) = idle();
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        for (end, is_told) in [
            (stopped(&[], 1, None), false),
            (stopped(&["/x"], 0, None), true),
            (stopped(&[], 1, Some("cable cut")), true),
            (RemoteWorkEnd::Aborted, true),
        ] {
            ui.app.trigger_delete_selected(ActivePane::Remote);
            let id = sent(&mut commands, work_id).expect("deletion");
            ui.app.stop_remote_work(tab_id);
            let _ = events.send(AppEvent::RemoteWorkEnded { id, end });
            ui.app.logs.clear();
            ui.settle();
            assert_eq!(ui.app.error_messages.len(), usize::from(is_told));
            let level = if is_told { LogLevel::Error } else { LogLevel::Warn };
            let is_logged = |log: &LogEntry| {
                log.level == level
                    && [txt.rw_stopped, txt.rw_aborted].iter().any(|text| log.message.contains(text))
            };
            assert!(ui.app.logs.iter().any(is_logged));
            assert!(ui.app.remote_work.is_empty());
            ui.app.error_messages.clear();
            ui.settle();
        }
    }

    #[test]
    fn end_names_the_files_and_what_may_be_done_only_in_part() {
        for lang in [Lang::En, Lang::Vi] {
            let txt = UiText::for_lang(lang);
            let work = |paths: &[&str]| RemoteWork {
                id: Uuid::nil(),
                tab_id: Uuid::nil(),
                kind: WorkKind::Move,
                paths: paths.iter().map(|path| path.to_string()).collect(),
                done: 0,
                is_stopped: false,
            };
            let (one, many) = (work(&["/a"]), work(&["/a", "/b", "/c", "/d"]));
            assert_eq!(one.end_text(RemoteWorkEnd::Finished, txt), None);
            let text = one.end_text(stopped(&["/a"], 0, None), txt).unwrap();
            assert_eq!(text, format!("{} {} /a. {}", txt.rw_stopped, txt.rw_move, txt.rw_partly));
            let text = one.end_text(RemoteWorkEnd::Aborted, txt).unwrap();
            assert_eq!(text, format!("{} {} /a. {}", txt.rw_aborted, txt.rw_move, txt.rw_partly));

            let end = stopped(&["/b"], 2, Some("the cable was cut."));
            let text = many.end_text(end, txt).unwrap();
            for part in [
                format!("{} /a, ... (4 {}).", txt.rw_move, txt.props_items_suffix),
                format!("{} the cable was cut. ", txt.rw_partly),
                format!("{} /b.", txt.rw_partly_items),
                format!("{} 2.", txt.rp_not_begun),
            ] {
                assert!(text.contains(&part), "'{part}' is not in '{text}'");
            }
            // It does not frighten when nothing was done.
            let text = many.end_text(stopped(&[], 4, None), txt).unwrap();
            assert!(!text.contains(txt.rw_partly), "{text}");
            assert!(text.contains(&format!("{} 4.", txt.rp_not_begun)), "{text}");
        }
    }

    #[test]
    fn disconnecting_after_the_queue_waits_for_other_work() {
        let (mut ui, events, mut commands) = idle();
        let tab_id = ui.app.tabs[0].id;
        ui.app.prefs.queue_once_empty = QueueOnceEmptyAction::Disconnect;
        let update = |id: Uuid, status| {
            let item = QueueItemSnapshot {
                id,
                status,
                ..demo_queue_items().remove(0)
            };
            let items = vec![item];
            let _ = events.send(AppEvent::QueueUpdated { tab_id, items });
        };
        let complete = |item_id: Uuid| {
            let _ = events.send(AppEvent::QueueItemEnded {
                tab_id,
                item_id,
                tally: Default::default(),
            });
            update(item_id, TransferStatus::Completed);
        };
        let transfer = || {
            let id = Uuid::new_v4();
            update(id, TransferStatus::Running);
            complete(id);
        };
        let done = |id| {
            let end = RemoteWorkEnd::Finished;
            let _ = events.send(AppEvent::RemoteWorkEnded { id, end });
        };
        let begin = |ui: &mut Headless, commands: &mut Commands| {
            ui.app.tabs[0].connected = true;
            ui.app.trigger_delete_selected(ActivePane::Remote);
            sent(commands, work_id).expect("deletion")
        };

        let first = begin(&mut ui, &mut commands);
        let second = begin(&mut ui, &mut commands);
        transfer();
        ui.settle();
        assert!(!ui.app.is_ending(), "nobody is asked about what the program does on its own");
        done(first);
        ui.settle();
        assert!(sent(&mut commands, closes).is_none(), "the other one still runs");
        done(second);
        ui.settle();
        assert!(sent(&mut commands, closes).is_some());

        // Transfers that were started in the meantime come first.
        let work = begin(&mut ui, &mut commands);
        transfer();
        let later = Uuid::new_v4();
        update(later, TransferStatus::Running);
        ui.settle();
        done(work);
        ui.settle();
        assert!(!ui.app.is_ending() && sent(&mut commands, closes).is_none());
        complete(later);
        ui.settle();
        assert!(sent(&mut commands, closes).is_some());

        // The user has changed the setting.
        let work = begin(&mut ui, &mut commands);
        transfer();
        ui.settle();
        ui.app.prefs.queue_once_empty = QueueOnceEmptyAction::StayIdle;
        done(work);
        ui.settle();
        assert!(!ui.app.is_ending() && sent(&mut commands, closes).is_none());

        // Without other work it is done at once, as before.
        ui.app.prefs.queue_once_empty = QueueOnceEmptyAction::Disconnect;
        transfer();
        ui.settle();
        assert!(sent(&mut commands, closes).is_some());
    }
}
