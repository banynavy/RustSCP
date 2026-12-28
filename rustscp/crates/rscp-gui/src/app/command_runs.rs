//! Commands that the user types, and custom commands for the selected files.

use super::*;
use crate::console::{
    command_end_text, show_console_dialog, CommandOutputLog, CommandRun, ConsoleDialogAction,
};
use crate::dialogs::custom_command_error_text;
use crate::messages::{CommandEnd, CommandPlace};
use crate::site_dialogs::join_names;

/// Whether the shell of this computer runs the commands, as it does also for a session that shows a
/// local directory in place of a server.
fn is_for_local_shell(is_remote: bool, server: Option<&ServerIdentity>) -> bool {
    !is_remote || server.is_some_and(|server| server.protocol == Protocol::Local)
}

/// As in the original, a link on a server counts as a file for custom commands, and one on this
/// computer as what it leads to.
pub(super) fn counts_as_directory(entry: &RemoteEntry, is_local: bool) -> bool {
    entry.is_dir()
        || (is_local && entry.kind == EntryKind::Symlink && Path::new(&entry.full_path).is_dir())
}

impl RustScpApp {
    /// What is selected in a panel of the tab and can be seen there, in the order of the panel, and
    /// how many other items are selected. A command could do anything to these without the user
    /// expecting it. In the original, an item that the filter hides is not selected any more.
    fn visible_selection<'a>(
        &self,
        tab: &'a SessionTab,
        pane: ActivePane,
        txt: &UiText,
    ) -> (Vec<&'a RemoteEntry>, usize) {
        let (entries, selected, filter, sort_col, sort_asc) = match pane {
            ActivePane::Local => (
                &tab.local_entries,
                &tab.local_selected,
                &tab.local_filter,
                tab.local_sort_col,
                tab.local_sort_asc,
            ),
            ActivePane::Remote => (
                &tab.remote_entries,
                &tab.remote_selected,
                &tab.remote_filter,
                tab.remote_sort_col,
                tab.remote_sort_asc,
            ),
        };
        let (show_hidden, natural) = (self.prefs.show_hidden_files, self.prefs.natural_sort);
        let mut order =
            sorted_visible_indices(entries, filter, show_hidden, sort_col, sort_asc, natural, txt);
        order.retain(|index| selected.contains(index));
        let known = selected.iter().filter(|&&index| index < entries.len()).count();
        let hidden = known - order.len();
        (order.into_iter().filter_map(|index| entries.get(index)).collect(), hidden)
    }

    /// Runs a custom command for the files that are selected now, after its questions if it has any.
    pub(super) fn run_custom_command(&mut self, cmd: CustomCommand) {
        let txt = UiText::for_lang(self.prefs.lang);
        let Some(tab) = self.active_tab() else {
            return;
        };
        if cmd.remote && !tab.connected {
            return;
        }
        let (tab_id, server) = (tab.id, tab.server.clone());
        let is_local = is_for_local_shell(cmd.remote, server.as_ref());
        let needs_files = rscp_core::custom_command_needs_files(&cmd.command);
        let pane = if cmd.remote { ActivePane::Remote } else { ActivePane::Local };
        let (selected, hidden) = self.visible_selection(tab, pane, txt);
        let hidden = if needs_files { hidden } else { 0 };
        let (left_out, entries): (Vec<_>, Vec<_>) = selected
            .into_iter()
            .partition(|e| needs_files && !cmd.apply_to_dirs && counts_as_directory(e, is_local));
        let left_out: Vec<String> = left_out.iter().map(|e| e.name.clone()).collect();
        let (dir, selected_names): (String, Vec<String>) = if cmd.remote {
            (tab.remote_dir.clone(), entries.iter().map(|e| e.name.clone()).collect())
        } else {
            let dir = tab.local_dir.to_string_lossy().into_owned();
            (dir, entries.iter().map(|e| e.full_path.clone()).collect())
        };
        if let Err(e) = rscp_core::validate_custom_command(&cmd.command, !is_local) {
            return self.refuse_custom_command(&cmd.name, &custom_command_error_text(&e, txt));
        }
        if selected_names.is_empty() && needs_files {
            // Nothing may take the place of the files, e.g. of `!` in `rm -rf !`.
            let reason = match (left_out.is_empty(), hidden) {
                (true, 0) => txt.cc_needs_files.to_string(),
                (true, _) => txt.cc_only_hidden.to_string(),
                (false, 0) => txt.cc_only_dirs.to_string(),
                (false, _) => {
                    format!("{} {} {hidden}.", txt.cc_only_dirs, txt.cc_hidden_left_out)
                }
            };
            return self.refuse_custom_command(&cmd.name, &reason);
        }
        if (cmd.remote || cmd.show_results) && self.is_running_command(tab_id, cmd.remote) {
            return self.refuse_custom_command(&cmd.name, txt.cmd_busy);
        }

        let prompts = rscp_core::extract_custom_prompts(&cmd.command);
        let asks = !prompts.is_empty();
        self.custom_cmd_prompt_tab_id = Some(tab_id);
        self.custom_cmd_prompt_server = server;
        self.custom_cmd_prompt_show_results = cmd.show_results;
        self.custom_cmd_prompt_remote = cmd.remote;
        self.custom_cmd_prompt = CustomCmdPromptState {
            open: asks,
            just_opened: asks,
            command_name: cmd.name,
            template: cmd.command,
            dir,
            selected_names,
            left_out,
            hidden,
            answers: prompts.iter().map(|p| p.default_value.clone()).collect(),
            prompts,
        };
        if !asks {
            self.run_prompted_command();
        }
    }

    fn refuse_custom_command(&mut self, name: &str, reason: &str) {
        let txt = UiText::for_lang(self.prefs.lang);
        self.log_error(format!("{} '{name}'. {reason}", txt.cc_not_run));
    }

    /// Runs the custom command whose questions are answered. The files, the directory and the server
    /// are still those that it was chosen for.
    pub(super) fn run_prompted_command(&mut self) {
        let Some(tab_id) = self.custom_cmd_prompt_tab_id.take() else {
            return;
        };
        let server = self.custom_cmd_prompt_server.take();
        let is_remote = self.custom_cmd_prompt_remote;
        let prompt = std::mem::take(&mut self.custom_cmd_prompt);
        if is_remote && !self.is_still_connected_to(tab_id, server.as_ref()) {
            return;
        }
        let commands = rscp_core::expand_custom_commands_for_target(
            &prompt.template,
            &prompt.dir,
            &prompt.selected_names,
            &prompt.answers,
            !is_for_local_shell(is_remote, server.as_ref()),
        );
        match commands {
            Ok(commands) => {
                let place = if is_remote {
                    CommandPlace::Remote {
                        server,
                        dir: prompt.dir,
                    }
                } else {
                    CommandPlace::Local {
                        dir: prompt.dir.into(),
                    }
                };
                let shows_results = self.custom_cmd_prompt_show_results;
                let name = Some(prompt.command_name);
                let is_run = self.start_commands(tab_id, name, place, commands, shows_results);
                let txt = UiText::for_lang(self.prefs.lang);
                let dirs = (!prompt.left_out.is_empty())
                    .then(|| format!("{} {}", txt.cc_dirs_left_out, join_names(&prompt.left_out)));
                let hidden = (prompt.hidden > 0)
                    .then(|| format!("{} {}", txt.cc_hidden_left_out, prompt.hidden));
                for note in dirs.into_iter().chain(hidden).filter(|_| is_run) {
                    if let Some(tab) = self.tab_by_id_mut(tab_id).filter(|_| shows_results) {
                        tab.console.note(note.clone(), false);
                    }
                    self.push_log(LogLevel::Warn, note);
                }
            }
            Err(e) => {
                let txt = UiText::for_lang(self.prefs.lang);
                let reason = custom_command_error_text(&e, txt);
                self.refuse_custom_command(&prompt.command_name, &reason);
            }
        }
    }

    /// Runs a command in the directory that the panel shows. `false` when another one is in the way.
    pub(super) fn run_typed_command(
        &mut self,
        tab_id: Uuid,
        is_remote: bool,
        command: String,
    ) -> bool {
        let Some(tab) = self.tab_by_id(tab_id) else {
            return false;
        };
        let place = if is_remote {
            CommandPlace::Remote {
                server: tab.server.clone(),
                dir: tab.remote_dir.clone(),
            }
        } else {
            CommandPlace::Local {
                dir: tab.local_dir.clone(),
            }
        };
        self.start_commands(tab_id, None, place, vec![command], true)
    }

    /// A command that others have to wait for. Two of them at once would be hard to tell apart.
    fn is_running_command(&self, tab_id: Uuid, is_remote: bool) -> bool {
        let mut runs = self.command_runs.iter().filter(|run| run.tab_id == tab_id);
        runs.any(|run| run.is_remote == is_remote && run.is_blocking())
    }

    fn start_commands(
        &mut self,
        tab_id: Uuid,
        name: Option<String>,
        place: CommandPlace,
        mut commands: Vec<String>,
        shows_results: bool,
    ) -> bool {
        commands.retain(|command| !command.trim().is_empty());
        if commands.is_empty() {
            return true;
        }
        let is_remote = matches!(place, CommandPlace::Remote { .. });
        let run = CommandRun::new(tab_id, name, is_remote, shows_results, commands);
        if run.is_blocking() && self.is_running_command(tab_id, is_remote) {
            let txt = UiText::for_lang(self.prefs.lang);
            self.log_error(txt.cmd_busy.into());
            return false;
        }
        if shows_results {
            self.console_dialog.owner_tab_id = Some(tab_id);
            self.console_dialog.open = true;
        }
        let _ = self.cmd_tx.send(UiCommand::RunCommands {
            id: run.id,
            tab_id,
            place,
            commands: run.commands.clone(),
            shows_results,
        });
        self.command_runs.push(run);
        true
    }

    fn stop_commands(&mut self, id: Uuid) {
        if let Some(run) = self.command_runs.iter_mut().find(|run| run.id == id) {
            run.is_stopping = true;
            let _ = self.cmd_tx.send(UiCommand::StopCommands {
                id,
                after_current: false,
            });
        }
    }

    /// The tab is being closed. Remote commands end with its session.
    pub(super) fn give_up_commands(&mut self, tab_id: Uuid) {
        let local = self.command_runs.iter().filter(|r| r.tab_id == tab_id && !r.is_remote);
        for run in local {
            // What nobody watches goes on, e.g. an editor with a document that is not saved.
            let after_current = !run.is_blocking();
            let _ = self.cmd_tx.send(UiCommand::StopCommands {
                id: run.id,
                after_current,
            });
        }
        // What goes on is still told about when it fails.
        self.command_runs.retain(|run| run.tab_id != tab_id || !run.is_blocking());
    }

    /// Commands that would be stopped, or not be run any more.
    pub(super) fn unfinished_commands(&self, tabs: Option<&[Uuid]>, closes_tabs: bool) -> Vec<Uuid> {
        let is_lost = |run: &&CommandRun| {
            let is_meant = tabs.is_none_or(|tabs| tabs.contains(&run.tab_id)) && !run.is_stopping;
            is_meant
                && if run.is_remote {
                    self.tab_by_id(run.tab_id).is_some_and(|tab| tab.connected)
                } else {
                    closes_tabs && (run.is_blocking() || run.has_more())
                }
        };
        self.command_runs.iter().filter(is_lost).map(|run| run.id).collect()
    }

    pub(super) fn command_begun(&mut self, id: Uuid, index: usize, output: CommandOutputLog) {
        let Some(run) = self.command_runs.iter_mut().find(|run| run.id == id) else {
            return;
        };
        run.begin(index, output.clone());
        if let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == run.tab_id) {
            tab.console.begin(run, index, output);
        }
        if !run.shows_results || !run.is_remote {
            let txt = UiText::for_lang(self.prefs.lang);
            let command = run.commands.get(index).map_or("", String::as_str);
            let message = format!("{} {command}", txt.cmd_started);
            self.push_log(LogLevel::Info, message);
        }
    }

    pub(super) fn command_ended(&mut self, id: Uuid, index: usize, end: CommandEnd) {
        const LONGEST: usize = 2000;
        let txt = UiText::for_lang(self.prefs.lang);
        let Some(run) = self.command_runs.iter_mut().find(|run| run.id == id) else {
            return;
        };
        let (tab_id, shows_results) = (run.tab_id, run.shows_results);
        let (command, output) = run.end(&end, txt);
        if !shows_results {
            let (level, mut message) = match command_end_text(&end, txt) {
                None => (LogLevel::Success, format!("{} {command}", txt.cmd_finished)),
                Some(reason) if end == CommandEnd::Stopped => {
                    (LogLevel::Warn, format!("{command}: {reason}"))
                }
                Some(reason) => (LogLevel::Error, format!("{command}: {reason}")),
            };
            let printed = output.tail(LONGEST);
            if !printed.is_empty() {
                message += &format!("\n{printed}");
            }
            self.push_log(level, message);
        }
        if let Some(tab) = self.tab_by_id_mut(tab_id) {
            tab.console.end(id, index, end);
        }
    }

    pub(super) fn commands_over(&mut self, id: Uuid) {
        let txt = UiText::for_lang(self.prefs.lang);
        let Some(at) = self.command_runs.iter().position(|run| run.id == id) else {
            return;
        };
        let run = self.command_runs.remove(at);
        let is_seen =
            self.console_dialog.open && self.console_dialog.owner_tab_id == Some(run.tab_id);
        if let (Some(tab), Some(tally)) = (self.tab_by_id_mut(run.tab_id), run.tally(txt)) {
            tab.console.note(tally, run.has_failed() || run.has_more());
        }
        if run.has_failed() && !is_seen {
            let message = run.failure_text(txt);
            if run.shows_results {
                self.log_error(message);
            } else {
                // The session log has each of them already.
                self.error_messages.push(message);
            }
        }
    }

    pub(super) fn render_console(&mut self, ctx: &egui::Context, active_tab_id: Uuid, txt: &UiText) {
        let tab_id = self.console_dialog.owner_tab_id.unwrap_or(active_tab_id);
        let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == tab_id) else {
            return;
        };
        let runs: Vec<_> = self.command_runs.iter().filter(|run| run.tab_id == tab_id).collect();
        let can_open_ssh = tab.config.as_ref().is_some_and(|c| {
            matches!(c.protocol, Protocol::Sftp | Protocol::Scp) && !c.host.is_empty()
        });
        let action = show_console_dialog(
            ctx,
            &mut self.console_dialog,
            &mut tab.console,
            &runs,
            &tab.remote_dir,
            can_open_ssh,
            txt,
        );
        match action {
            ConsoleDialogAction::None => {}
            ConsoleDialogAction::Run(command) => {
                self.run_typed_command(tab_id, true, command);
            }
            ConsoleDialogAction::Stop(id) => self.stop_commands(id),
            ConsoleDialogAction::OpenSshTerminal => self.trigger_open_ssh_terminal_for_tab(tab_id),
        }
    }

    /// Commands of the visual audit: some that have ended, or one of several that is running.
    pub(super) fn show_audit_commands(&mut self, is_running: bool) {
        let tab_id = self.tabs[0].id;
        self.console_dialog.open = true;
        self.console_dialog.owner_tab_id = Some(tab_id);
        self.console_dialog.command_input.clear();
        let samples: &[(&str, &str, &str)] = if is_running {
            &[
                (
                    "tar -czvf 'images.tar.gz' 'images'",
                    "images/\nimages/header.webp\nimages/map.svg\n",
                    "tar: images/map.svg: file changed as we read it\n",
                ),
                ("tar -czvf 'videos.tar.gz' 'videos'", "videos/\nvideos/intro.mp4\n", ""),
                ("tar -czvf 'backup.tar.gz' 'backup'", "", ""),
            ]
        } else {
            &[
                (
                    "uname -a",
                    "Linux prod-eu-01 6.8.0-49-generic #49-Ubuntu SMP x86_64 GNU/Linux\n",
                    "",
                ),
                (
                    "systemctl is-active nginx",
                    "active\n",
                    "warning: nginx worker_rlimit_nofile is below recommended threshold\n",
                ),
            ]
        };
        let name = is_running.then(|| "Tar Gzip".to_string());
        let commands = samples.iter().map(|(command, ..)| command.to_string()).collect();
        let mut run = CommandRun::new(tab_id, name, true, true, commands);
        let console = &mut self.tabs[0].console;
        // The last one has not begun.
        let begun = if is_running { samples.len() - 1 } else { samples.len() };
        for (index, (_, printed, problem)) in samples.iter().enumerate().take(begun) {
            let output = CommandOutputLog::default();
            output.push(rscp_core::CommandChunk::Stdout(printed.to_string()));
            output.push(rscp_core::CommandChunk::Stderr(problem.to_string()));
            console.begin(&run, index, output.clone());
            if is_running && index + 1 == begun {
                run.show_audit_state(index, output, Duration::from_secs(83));
            } else {
                let code = i32::from(is_running);
                console.end(run.id, index, CommandEnd::Exited(Some(code)));
            }
        }
        if is_running {
            self.command_runs.push(run);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::commands::tests::{identity, sent, Headless};
    use super::*;
    use rscp_core::CommandChunk;

    type Commands = mpsc::UnboundedReceiver<UiCommand>;
    type Events = mpsc::UnboundedSender<AppEvent>;

    fn en() -> &'static UiText {
        UiText::for_lang(Lang::En)
    }

    fn custom(template: &str, remote: bool, show_results: bool) -> CustomCommand {
        CustomCommand {
            id: Uuid::new_v4(),
            name: "mine".into(),
            command: template.into(),
            shortcut: String::new(),
            remote,
            apply_to_dirs: true,
            show_results,
        }
    }

    /// The next commands that are to be run.
    fn requested(commands: &mut Commands) -> Option<(Uuid, CommandPlace, Vec<String>)> {
        sent(commands, |cmd| match cmd {
            UiCommand::RunCommands {
                id,
                place,
                commands,
                ..
            } => Some((id, place, commands)),
            _ => None,
        })
    }

    fn stopped(commands: &mut Commands) -> Option<(Uuid, bool)> {
        sent(commands, |cmd| match cmd {
            UiCommand::StopCommands { id, after_current } => Some((id, after_current)),
            _ => None,
        })
    }

    /// The first tab shows these files of server `a`, all but the last one selected, from Z to A.
    fn with_files(names: &[&str]) -> (Headless, Events, Commands) {
        let mut ui = Headless::new();
        let (events, commands) = ui.detach_backend();
        let tab = &mut ui.app.tabs[0];
        let sample = tab.remote_entries[5].clone();
        tab.server = Some(identity("a"));
        tab.queue_items.clear();
        tab.remote_dir = "/start".into();
        tab.remote_entries = names
            .iter()
            .map(|name| RemoteEntry {
                name: name.to_string(),
                full_path: format!("/start/{name}"),
                ..sample.clone()
            })
            .collect();
        tab.remote_selected = (0..names.len() - 1).collect();
        tab.remote_sort_col = SortColumn::Name;
        tab.remote_sort_asc = false;
        ui.app.active_pane = ActivePane::Remote;
        (ui, events, commands)
    }

    /// Lets a command begin that prints this.
    fn begin(events: &Events, id: Uuid, index: usize, printed: &str) -> CommandOutputLog {
        let output = CommandOutputLog::default();
        output.push(CommandChunk::Stdout(printed.into()));
        let _ = events.send(AppEvent::CommandBegun {
            id,
            index,
            output: output.clone(),
        });
        output
    }

    fn end(events: &Events, id: Uuid, index: usize, end: CommandEnd) {
        let _ = events.send(AppEvent::CommandEnded { id, index, end });
    }

    #[test]
    fn one_command_for_each_file_in_the_order_of_the_panel() {
        let (mut ui, _events, mut commands) = with_files(&["b", "a", "it's", "c"]);
        ui.app.run_custom_command(custom("touch \"!\"", true, true));
        let (_, place, lines) = requested(&mut commands).expect("commands");
        assert_eq!(lines, ["touch \"it's\"", "touch \"b\"", "touch \"a\""]);
        let expected = CommandPlace::Remote {
            server: Some(identity("a")),
            dir: "/start".into(),
        };
        assert_eq!(place, expected);
        ui.app.command_runs.clear();

        ui.app.run_custom_command(custom("tar -cf x.tar !&", true, true));
        let (_, _, lines) = requested(&mut commands).expect("one command");
        assert_eq!(lines, [r"tar -cf x.tar 'it'\''s' 'b' 'a'"]);
    }

    /// An entry that is made from another one.
    fn entry(sample: &RemoteEntry, path: &str, kind: EntryKind) -> RemoteEntry {
        RemoteEntry {
            name: path.rsplit(['/', '\\']).next().unwrap_or(path).into(),
            full_path: path.into(),
            kind,
            ..sample.clone()
        }
    }

    #[test]
    fn directories_are_left_out_unless_the_command_is_meant_for_them() {
        let (mut ui, _events, mut commands) = with_files(&["b", "a"]);
        let txt = en();
        // What the links lead to matters only on this computer.
        let real = ui.dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("file"), "text").unwrap();
        let sample = ui.app.tabs[0].remote_entries[0].clone();
        let entries = |dir: &str| {
            let (file, link) = (EntryKind::File, EntryKind::Symlink);
            let all = [("a", file), ("sub", EntryKind::Directory), ("real", link), ("real/file", link)];
            all.map(|(name, kind)| entry(&sample, &format!("{dir}/{name}"), kind)).to_vec()
        };
        let dir = ui.dir.path().to_string_lossy().replace('\\', "/");
        let tab = &mut ui.app.tabs[0];
        tab.remote_entries = entries(&dir);
        tab.local_entries = entries(&dir);
        tab.local_selected = HashSet::from([0, 1, 2, 3]);
        tab.remote_selected = tab.local_selected.clone();
        let mut run = |ui: &mut Headless, template: &str, remote: bool, dirs: bool| {
            let mut command = custom(template, remote, true);
            command.apply_to_dirs = dirs;
            ui.app.run_custom_command(command);
            ui.app.command_runs.clear();
            let mut lines = requested(&mut commands).map(|(.., lines)| lines)?;
            lines.sort();
            Some(lines)
        };
        let is_noted = |ui: &Headless, names: &str| {
            let note = format!("{} {names}", txt.cc_dirs_left_out);
            ui.app.logs.iter().any(|log| log.message == note)
                && ui.app.tabs[0].console.text(txt).contains(&note)
        };

        let lines = run(&mut ui, "rm -rf !", true, true).unwrap();
        assert_eq!(lines, ["rm -rf 'a'", "rm -rf 'file'", "rm -rf 'real'", "rm -rf 'sub'"]);
        assert!(ui.app.tabs[0].console.text(txt).is_empty());
        let lines = run(&mut ui, "rm -rf !", true, false).unwrap();
        assert_eq!(lines, ["rm -rf 'a'", "rm -rf 'file'", "rm -rf 'real'"]);
        assert!(is_noted(&ui, "sub"));
        let [line] = &run(&mut ui, "chmod -R 600 !&", true, false).unwrap()[..] else {
            panic!("one command expected");
        };
        assert!(line.contains("'a'") && line.contains("'real'") && !line.contains("'sub'"));

        assert_eq!(run(&mut ui, "del !", false, true).unwrap().len(), 4);
        ui.app.tabs[0].console = TabConsole::default();
        ui.app.logs.clear();
        let lines = run(&mut ui, "del !", false, false).unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("/a") && lines[1].contains("/real/file"), "{lines:?}");
        assert!(is_noted(&ui, "real, sub") || is_noted(&ui, "sub, real"));

        // Nothing is left of the selection, which matters only to a command for files.
        ui.app.logs.clear();
        ui.app.tabs[0].remote_selected = HashSet::from([1]);
        ui.app.tabs[0].local_selected = HashSet::from([1, 2]);
        for remote in [true, false] {
            for template in ["rm -rf !", "rm -rf !&", "rm !?Name?! !"] {
                assert!(run(&mut ui, template, remote, false).is_none(), "{template}");
                let [message] = &ui.app.error_messages[..] else {
                    panic!("{template}: one message expected");
                };
                assert!(message.contains(txt.cc_only_dirs) && message.contains("'mine'"));
                assert!(!ui.app.custom_cmd_prompt.open);
                ui.app.error_messages.clear();
            }
            assert!(run(&mut ui, "du -sh !/", remote, false).is_some());
            assert!(run(&mut ui, "du -sh !", remote, true).is_some());
        }
        assert!(!ui.app.logs.iter().any(|log| log.message.contains(txt.cc_dirs_left_out)));
        for lang in [Lang::En, Lang::Vi] {
            let txt = UiText::for_lang(lang);
            let names_the_box = |text: &str| text.contains(&format!("'{}'", txt.cc_apply_dirs));
            assert!(names_the_box(txt.cc_only_dirs) && names_the_box(txt.cc_dirs_left_out));
        }
    }

    #[test]
    fn selected_files_that_are_not_shown_are_left_out() {
        let (mut ui, _events, mut commands) =
            with_files(&["a.log", "config.php", ".hidden", "b.log", "c.log"]);
        let txt = en();
        ui.app.tabs[0].remote_filter = "*.log".into();
        let mut run = |ui: &mut Headless, template: &str, remote: bool| {
            ui.app.run_custom_command(custom(template, remote, true));
            ui.app.command_runs.clear();
            requested(&mut commands).map(|(.., lines)| lines)
        };
        // Tells it once, and forgets it.
        let is_noted = |ui: &mut Headless, count: usize| {
            let note = format!("{} {count}", txt.cc_hidden_left_out);
            let is_noted = ui.app.tabs[0].console.text(txt).contains(&note);
            ui.app.tabs[0].console = TabConsole::default();
            let logs = std::mem::take(&mut ui.app.logs);
            is_noted && logs.iter().any(|log| log.level == LogLevel::Warn && log.message == note)
        };
        let lines = run(&mut ui, "rm -f !", true).unwrap();
        assert_eq!(lines, ["rm -f 'b.log'", "rm -f 'a.log'"]);
        assert!(is_noted(&mut ui, 2));
        let lines = run(&mut ui, "tar -cf x.tar !&", true).unwrap();
        assert_eq!(lines, ["tar -cf x.tar 'b.log' 'a.log'"]);
        assert!(is_noted(&mut ui, 2));
        assert_eq!(run(&mut ui, "rm !.bak", true).unwrap().len(), 2);
        assert!(is_noted(&mut ui, 2));
        // It is only about commands that work with files.
        assert!(run(&mut ui, "ls !/", true).is_some());
        assert!(ui.app.logs.is_empty() && ui.app.tabs[0].console.text(txt).is_empty());

        // The setting for hidden files hides some as well.
        ui.app.tabs[0].remote_filter.clear();
        ui.app.prefs.show_hidden_files = false;
        let lines = run(&mut ui, "rm -f !", true).unwrap();
        assert_eq!(lines, ["rm -f 'config.php'", "rm -f 'b.log'", "rm -f 'a.log'"]);
        assert!(is_noted(&mut ui, 1));

        ui.app.tabs[0].remote_filter = "*.txt".into();
        assert!(run(&mut ui, "rm -f !", true).is_none());
        let message = ui.app.error_messages.join("");
        assert!(message.contains(txt.cc_only_hidden) && message.contains("'mine'"), "{message}");
        assert_eq!(ui.app.tabs[0].remote_selected.len(), 4, "they stay selected");

        // The same for the files of this computer.
        ui.app.error_messages.clear();
        ui.app.logs.clear();
        let tab = &mut ui.app.tabs[0];
        tab.local_entries = tab.remote_entries.clone();
        tab.local_selected = tab.remote_selected.clone();
        tab.local_filter = "a.".into();
        let lines = run(&mut ui, "del !", false).unwrap();
        assert!(lines.len() == 1 && lines[0].contains("a.log"), "{lines:?}");
        assert!(is_noted(&mut ui, 3));
    }

    #[test]
    fn commands_from_before_go_on_working_with_directories() {
        // Older versions saved the box without using it, or did not know it.
        let id = Uuid::new_v4();
        let old = format!(r#"{{"id":"{id}","name":"old","command":"du -sh !"}}"#);
        let old: CustomCommand = serde_json::from_str(&old).unwrap();
        assert!(old.apply_to_dirs);
        assert!(rscp_core::default_winscp_custom_commands().iter().all(|c| c.apply_to_dirs));
        // A new one is for files until the user says otherwise.
        assert!(!CustomCommandsDialogState::default().edit_apply_to_dirs);
    }

    #[test]
    fn session_in_a_local_directory_uses_the_shell_of_this_computer() {
        let (mut ui, _events, mut commands) = with_files(&["it's", "b"]);
        let mut server = identity("a");
        server.protocol = Protocol::Local;
        ui.app.tabs[0].server = Some(server);
        ui.app.run_custom_command(custom("type !", true, true));
        let (_, place, lines) = requested(&mut commands).expect("command");
        assert!(matches!(place, CommandPlace::Remote { dir, .. } if dir == "/start"));
        let name = if cfg!(windows) { r#"type "it's""# } else { r"type 'it'\''s'" };
        assert_eq!(lines, [name]);
        ui.app.command_runs.clear();

        // There a link leads to a directory of this computer as well.
        let sample = ui.app.tabs[0].remote_entries[0].clone();
        let dir = ui.dir.path().to_string_lossy().into_owned();
        ui.app.tabs[0].remote_entries = vec![entry(&sample, &dir, EntryKind::Symlink)];
        let mut command = custom("del /q !", true, true);
        command.apply_to_dirs = false;
        ui.app.run_custom_command(command);
        assert!(requested(&mut commands).is_none());
        assert!(ui.app.error_messages[0].contains(en().cc_only_dirs));
    }

    #[test]
    fn files_and_directory_are_those_the_command_was_chosen_for() {
        let (mut ui, events, mut commands) = with_files(&["b", "a", "c"]);
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        ui.app.run_custom_command(custom("cp ! !?Where?x!", true, true));
        ui.settle();
        assert!(ui.app.custom_cmd_prompt.open && requested(&mut commands).is_none());
        // A listing of another directory comes while the question is open.
        let mut other = ui.app.tabs[0].remote_entries[2].clone();
        other.full_path = "/elsewhere/c".into();
        let _ = events.send(AppEvent::RemoteListing {
            tab_id,
            path: "/elsewhere".into(),
            entries: vec![other],
        });
        ui.app.custom_cmd_prompt.answers[0] = "y".into();
        ui.click_button(txt.btn_ok, txt.btn_cancel);
        ui.settle();
        let (_, place, lines) = requested(&mut commands).expect("commands");
        assert_eq!(lines, ["cp 'b' y", "cp 'a' y"]);
        assert!(matches!(place, CommandPlace::Remote { dir, .. } if dir == "/start"));
        assert!(requested(&mut commands).is_none(), "only once");
    }

    #[test]
    fn template_with_an_error_is_neither_run_nor_saved() {
        let (mut ui, _events, mut commands) = with_files(&["a", "b"]);
        let txt = en();
        for (template, part) in [
            ("connect !u !?Name?x!", "'!u'"),
            ("echo !?Name", "'!?Name'"),
            ("tar \"!&\"", txt.cc_err_quoted_list),
        ] {
            ui.app.run_custom_command(custom(template, true, true));
            assert!(requested(&mut commands).is_none() && !ui.app.custom_cmd_prompt.open);
            let [message] = &ui.app.error_messages[..] else {
                panic!("{template}: one message expected");
            };
            assert!(message.contains(part) && message.contains("'mine'"), "{message}");
            ui.app.error_messages.clear();
        }

        let dialog = &mut ui.app.custom_cmds_dialog;
        dialog.open = true;
        dialog.edit_name = "new one".into();
        dialog.edit_command = "tar \"!&\"".into();
        ui.click_button(txt.btn_save, txt.cc_new);
        ui.settle();
        let is_saved = |ui: &Headless| {
            ui.app.custom_cmd_store.list().iter().any(|command| command.name == "new one")
        };
        assert!(!is_saved(&ui) && ui.shows(txt.cc_err_quoted_list));
        ui.app.custom_cmds_dialog.edit_command = "tar !&".into();
        ui.click_button(txt.btn_save, txt.cc_new);
        ui.settle();
        assert!(is_saved(&ui) && !ui.shows(txt.cc_err_quoted_list));
    }

    #[test]
    fn name_that_an_inner_shell_would_split_is_refused() {
        let (mut ui, _events, mut commands) = with_files(&["two words", "b"]);
        let template = r#"sh -c "cat dir/!""#;
        ui.app.run_custom_command(custom(template, true, true));
        assert!(requested(&mut commands).is_none());
        let message = &ui.app.error_messages[0];
        assert!(message.contains("'two words'") && message.contains(en().cc_err_inner_shell));
    }

    #[test]
    fn output_is_shown_while_the_command_runs_and_after_it_was_stopped() {
        let (mut ui, events, mut commands) = with_files(&["b", "a", "c"]);
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        ui.app.run_custom_command(custom("tar !", true, true));
        let (id, ..) = requested(&mut commands).expect("commands");
        let output = begin(&events, id, 0, "first line\n");
        ui.settle();
        assert!(ui.app.console_dialog.open);
        assert!(ui.shows("$ tar 'b'") && ui.shows("first line") && ui.shows(txt.cmd_running));
        output.push(CommandChunk::Stdout("second line\n".into()));
        output.push(CommandChunk::Stderr("a problem\n".into()));
        ui.settle();
        assert!(ui.shows("first line\nsecond line") && ui.shows("[stderr] a problem"));
        assert!(!ui.shows(txt.cmd_long_hint));

        // Nothing else takes its place, on the server.
        ui.app.run_custom_command(custom("ls", true, false));
        assert!(!ui.app.run_typed_command(tab_id, true, "ls".into()));
        assert_eq!(ui.app.error_messages.len(), 2);
        assert!(ui.app.error_messages.iter().all(|message| message.contains(txt.cmd_busy)));
        ui.app.error_messages.clear();
        assert!(requested(&mut commands).is_none());
        ui.settle();

        ui.click_button(txt.act_stop, txt.console_quick);
        assert_eq!(stopped(&mut commands), Some((id, false)));
        ui.settle();
        assert!(ui.shows(txt.sync_stopping) && !ui.shows(txt.act_stop));
        end(&events, id, 0, CommandEnd::Stopped);
        let _ = events.send(AppEvent::CommandsOver { id });
        ui.settle();
        assert!(ui.shows("first line\nsecond line"));
        assert!(ui.shows(&format!("[{}]", txt.cmd_stopped)));
        let tally = format!(
            "[{} 1, {} 0, {} 1.]",
            txt.cmd_tally_run, txt.cmd_tally_failed, txt.cmd_tally_not_run
        );
        assert!(ui.shows(&tally), "{tally}");
        assert!(ui.app.command_runs.is_empty() && ui.app.error_messages.is_empty());
        assert!(ui.app.run_typed_command(tab_id, true, "ls".into()));

        // An error of the server is told in the same place.
        let (id, _, lines) = requested(&mut commands).expect("typed command");
        assert_eq!(lines, ["ls"]);
        begin(&events, id, 0, "a part\n");
        end(&events, id, 0, CommandEnd::ConnectionLost("gone".into()));
        let _ = events.send(AppEvent::CommandsOver { id });
        ui.settle();
        assert!(ui.shows("a part") && ui.shows_part(txt.cmd_lost) && ui.shows_part("gone"));
    }

    #[test]
    fn command_without_results_tells_only_failures_and_logs_everything() {
        let (mut ui, events, mut commands) = with_files(&["b", "a", "c"]);
        let txt = en();
        ui.app.run_custom_command(custom("gzip !", true, false));
        let (id, ..) = requested(&mut commands).expect("commands");
        let output = begin(&events, id, 0, "");
        output.push(CommandChunk::Stderr("gzip: b: refused\n".into()));
        end(&events, id, 0, CommandEnd::Exited(Some(3)));
        begin(&events, id, 1, "all is well\n");
        end(&events, id, 1, CommandEnd::Exited(Some(0)));
        ui.settle();
        assert!(ui.app.error_messages.is_empty(), "the others are run first");
        let _ = events.send(AppEvent::CommandsOver { id });
        ui.settle();
        assert!(!ui.app.console_dialog.open);
        let [message] = &ui.app.error_messages[..] else {
            panic!("one message expected, {:?}", ui.app.error_messages);
        };
        let failure = format!("gzip 'b': {}: 3 - gzip: b: refused", txt.cmd_exit_code);
        for part in ["'mine'", &failure, &format!("{} 1,", txt.cmd_tally_failed)] {
            assert!(message.contains(part), "{part} is not in {message}");
        }
        assert!(!message.contains("gzip 'a'"));
        let is_logged = |text: &str| ui.app.logs.iter().any(|log| log.message.contains(text));
        assert!(is_logged("gzip: b: refused") && is_logged("all is well"));
        assert!(is_logged(&format!("{} gzip 'a'", txt.cmd_finished)));

        // It can be looked at later as well.
        ui.app.error_messages.clear();
        ui.app.open_console_dialog();
        ui.settle();
        assert!(ui.shows("$ gzip 'a'") && ui.shows("all is well"));
    }

    #[test]
    fn output_goes_to_the_console_of_its_tab_even_if_that_is_closed() {
        let (mut ui, events, mut commands) = with_files(&["a", "b"]);
        let txt = en();
        let [first, second] = [0, 1].map(|n| ui.app.tabs[n].id);
        ui.app.run_custom_command(custom("make", true, true));
        let (id, ..) = requested(&mut commands).expect("command");
        let output = begin(&events, id, 0, "begun\n");
        ui.settle();
        ui.app.console_dialog.owner_tab_id = Some(second);
        output.push(CommandChunk::Stdout("later\n".into()));
        ui.settle();
        assert!(!ui.shows_part("begun") && !ui.shows(txt.cmd_running));
        end(&events, id, 0, CommandEnd::Exited(Some(2)));
        let _ = events.send(AppEvent::CommandsOver { id });
        ui.settle();
        assert_eq!(ui.app.error_messages.len(), 1, "nobody would see it in the console");
        ui.app.error_messages.clear();
        ui.app.console_dialog.owner_tab_id = Some(first);
        ui.settle();
        assert!(ui.shows("begun\nlater"));
        assert!(ui.shows(&format!("[{}: 2]", txt.cmd_exit_code)));
    }

    #[test]
    fn command_that_runs_for_long_may_be_an_interactive_one() {
        let (mut ui, _events, mut commands) = with_files(&["a", "b"]);
        ui.app.show_audit_commands(true);
        ui.settle();
        assert!(ui.shows(en().cmd_long_hint) && ui.shows_part("00:01:2"));
        ui.click_button(en().act_stop, en().console_quick);
        assert!(stopped(&mut commands).is_some(), "nothing stops it but the user");
    }

    #[test]
    fn typed_command_runs_where_the_panel_is() {
        let (mut ui, _events, mut commands) = with_files(&["a", "b"]);
        let tab_id = ui.app.tabs[0].id;
        ui.app.run_from_command_line(tab_id, true, "rm -f *.tmp".into());
        let (_, place, lines) = requested(&mut commands).expect("command");
        assert_eq!(lines, ["rm -f *.tmp"]);
        assert!(matches!(place, CommandPlace::Remote { dir, .. } if dir == "/start"));
        ui.app.run_from_command_line(tab_id, true, "uptime".into());
        assert!(requested(&mut commands).is_none());
        assert_eq!(ui.app.command_line, "uptime", "to be run later");
    }

    /// Commands that end a session.
    fn disconnects(cmd: UiCommand) -> Option<()> {
        matches!(cmd, UiCommand::Disconnect { .. }).then_some(())
    }

    #[test]
    fn running_command_is_unfinished_work_of_its_session() {
        let (mut ui, events, mut commands) = with_files(&["a", "b"]);
        let txt = en();
        let tab_id = ui.app.tabs[0].id;
        let line = format!("{} 1.", txt.end_commands);
        ui.app.run_custom_command(custom("tar !", true, false));
        let (id, ..) = requested(&mut commands).expect("command");
        ui.app.disconnect_tab_by_id(tab_id);
        ui.settle();
        assert!(ui.shows(&line) && ui.shows(txt.end_will_cancel));
        assert!(sent(&mut commands, disconnects).is_none(), "asks first");
        ui.click_button(txt.btn_yes, txt.end_ask_disconnect);
        ui.settle();
        assert!(sent(&mut commands, disconnects).is_some());
        // Until it has ended, no other session takes the tab.
        let is_unfinished = |ui: &Headless| ui.app.is_stopping_work(&ui.app.tabs[0]);
        assert!(is_unfinished(&ui));
        begin(&events, id, 0, "");
        end(&events, id, 0, CommandEnd::Stopped);
        let _ = events.send(AppEvent::CommandsOver { id });
        ui.settle();
        assert!(!is_unfinished(&ui) && ui.app.error_messages.is_empty());

        // A local command does not need the session, but its tab.
        ui.app.tabs[0].connected = true;
        ui.app.run_custom_command(custom("nmake", false, true));
        let (id, ..) = requested(&mut commands).expect("local command");
        ui.app.disconnect_tab_by_id(tab_id);
        assert!(!ui.app.is_ending() && sent(&mut commands, disconnects).is_some());
        ui.app.console_dialog.open = false;
        ui.app.close_tab(0);
        ui.settle();
        assert!(ui.shows(&line));
        ui.click_button(txt.btn_yes, txt.end_ask_close);
        ui.settle();
        assert!(ui.app.tab_by_id(tab_id).is_none());
        assert_eq!(stopped(&mut commands), Some((id, false)));
        assert!(ui.app.command_runs.is_empty());
    }

    #[test]
    fn program_with_a_window_is_never_ended_with_its_tab() {
        let (mut ui, events, mut commands) = with_files(&["a", "b"]);
        let txt = en();
        let mut entry = ui.app.tabs[0].remote_entries[0].clone();
        // Several of them can be open.
        for _ in 0..2 {
            ui.app.run_custom_command(custom("notepad", false, false));
            assert!(ui.app.error_messages.is_empty());
        }
        let ids = [(); 2].map(|()| requested(&mut commands).expect("local command").0);
        for id in ids {
            begin(&events, id, 0, "");
        }
        ui.settle();
        ui.app.close_tab(0);
        assert!(!ui.app.is_ending(), "nothing is lost");
        for id in ids {
            assert_eq!(stopped(&mut commands), Some((id, true)));
        }
        end(&events, ids[0], 0, CommandEnd::Failed("no such program".into()));
        let _ = events.send(AppEvent::CommandsOver { id: ids[0] });
        ui.settle();
        assert!(ui.app.error_messages.iter().any(|m| m.contains("no such program")));
        ui.app.error_messages.clear();

        // Those for the other files would not be run.
        ui.app.create_new_tab(false);
        ui.app.active_tab = ui.app.tabs.len() - 1;
        let tab = ui.app.tabs.last_mut().unwrap();
        for name in ["x", "y"] {
            entry.full_path = format!("C:\\{name}");
            entry.name = name.into();
            tab.local_entries.push(entry.clone());
        }
        tab.local_selected = HashSet::from([0, 1]);
        let tab_id = tab.id;
        ui.app.active_pane = ActivePane::Local;
        ui.app.run_custom_command(custom("notepad !", false, false));
        let (id, _, lines) = requested(&mut commands).expect("local commands");
        assert_eq!(lines.len(), 2);
        begin(&events, id, 0, "");
        ui.settle();
        let index = ui.app.tabs.iter().position(|tab| tab.id == tab_id).unwrap();
        ui.app.close_tab(index);
        ui.click_button(txt.btn_yes, txt.end_ask_close);
        ui.settle();
        assert_eq!(stopped(&mut commands), Some((id, true)));
    }
}
