//! The console of a tab: commands of the user, what they print, and the dialog that shows it.

use crate::dialog_keys::dialog_keys;
use crate::dialogs::{dialog_header, side_window_pos};
use crate::i18n::UiText;
use crate::icons::{self, DialogBtnStyle, IconKind};
use crate::messages::CommandEnd;
use egui::{Color32, RichText, ScrollArea, TextEdit};
use rscp_core::CommandChunk;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// How much output of one command is kept.
const COMMAND_LIMIT: usize = 256 * 1024;
/// How much is kept of all commands of a tab.
const CONSOLE_LIMIT: usize = 2 * COMMAND_LIMIT;
const MOST_LINES: usize = 1000;
/// Output is painted and given up in parts of about this size, which end with a line.
const PART: usize = 4 * 1024;
/// Where a part ends within a line that is too long.
const LONGEST_PART: usize = 4 * PART;
/// After this time, a command may be one that waits for somebody to type.
const LONG: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Part {
    is_error: bool,
    text: String,
}

#[derive(Debug, Default)]
struct Printed {
    parts: VecDeque<Part>,
    size: usize,
    is_cut: bool,
}

impl Printed {
    fn push(&mut self, is_error: bool, mut text: &str) {
        while !text.is_empty() {
            let goes_on = self.parts.back().is_some_and(|last| {
                let is_full = last.text.len() >= PART && last.text.ends_with('\n');
                // With room for any character.
                last.is_error == is_error && !is_full && last.text.len() + 4 <= LONGEST_PART
            });
            if !goes_on {
                self.parts.push_back(Part {
                    is_error,
                    text: String::new(),
                });
            }
            let Some(last) = self.parts.back_mut() else {
                return;
            };
            let line = text.find('\n').map_or(text.len(), |at| at + 1);
            let mut end = line.min(LONGEST_PART - last.text.len());
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            let (now, later) = text.split_at(end);
            last.text.push_str(now);
            self.size += end;
            text = later;
        }
        while self.size > COMMAND_LIMIT {
            let Some(first) = self.parts.pop_front() else {
                return;
            };
            self.size -= first.text.len();
            self.is_cut = true;
        }
    }
}

/// What a command has printed, as far as it is kept: the end of it. The backend goes on writing it
/// while the window shows it.
#[derive(Debug, Clone, Default)]
pub struct CommandOutputLog(Arc<Mutex<Printed>>);

impl CommandOutputLog {
    fn printed(&self) -> MutexGuard<'_, Printed> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn push(&self, chunk: CommandChunk) {
        let (is_error, text) = match chunk {
            CommandChunk::Stdout(text) => (false, text),
            CommandChunk::Stderr(text) => (true, text),
        };
        self.printed().push(is_error, &text);
    }

    fn size(&self) -> usize {
        self.printed().size
    }

    fn clear(&self) {
        *self.printed() = Printed::default();
    }

    /// Everything that is kept.
    pub fn text(&self) -> String {
        self.printed().parts.iter().map(|part| part.text.as_str()).collect()
    }

    /// The last lines, not more than `most` bytes.
    pub fn tail(&self, most: usize) -> String {
        let text = self.text();
        let text = text.trim_end();
        let mut start = text.len().saturating_sub(most);
        if start > 0 {
            while !text.is_char_boundary(start) {
                start += 1;
            }
            // The first line would be a part of one.
            start += text[start..].find('\n').map_or(0, |at| at + 1);
        }
        text[start..].to_string()
    }

    /// The last line that says something, of the error output if there is any.
    pub fn last_line(&self) -> Option<String> {
        const LONGEST: usize = 300;
        let printed = self.printed();
        let last = |is_error: bool| {
            let parts = printed.parts.iter().rev().filter(|part| part.is_error == is_error);
            let mut lines = parts.flat_map(|part| part.text.lines().rev()).map(str::trim);
            let line = lines.find(|line| !line.is_empty())?;
            Some(line.chars().take(LONGEST).collect())
        };
        last(true).or_else(|| last(false))
    }

    fn asks_for_terminal(&self) -> bool {
        let printed = self.printed();
        let mut errors = printed.parts.iter().filter(|part| part.is_error);
        errors.any(|part| part.text.contains("TERM environment variable not set"))
    }
}

/// What there is to say about the end of a command. Nothing after a success.
pub fn command_end_text(end: &CommandEnd, txt: &UiText) -> Option<String> {
    Some(match end {
        CommandEnd::Exited(Some(0)) => return None,
        CommandEnd::Exited(Some(code)) => format!("{}: {code}", txt.cmd_exit_code),
        CommandEnd::Exited(None) => txt.cmd_no_exit_code.to_string(),
        CommandEnd::Stopped => txt.cmd_stopped.to_string(),
        CommandEnd::ConnectionLost(e) => format!("{} ({e})", txt.cmd_lost),
        CommandEnd::Failed(e) => format!("{} {e}", txt.cmd_not_run),
        CommandEnd::Aborted => txt.cmd_aborted.to_string(),
    })
}

/// Commands of one user action, which run one after another.
pub struct CommandRun {
    pub id: Uuid,
    pub tab_id: Uuid,
    /// Of the custom command.
    pub name: Option<String>,
    pub is_remote: bool,
    pub shows_results: bool,
    pub commands: Vec<String>,
    pub is_stopping: bool,
    /// How many have begun.
    begun: usize,
    /// Of the one that has begun last.
    output: CommandOutputLog,
    failures: Vec<String>,
    failed: usize,
    started: Instant,
    command_started: Instant,
}

impl CommandRun {
    const MOST_FAILURES: usize = 10;

    pub fn new(
        tab_id: Uuid,
        name: Option<String>,
        is_remote: bool,
        shows_results: bool,
        commands: Vec<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            tab_id,
            name,
            is_remote,
            shows_results,
            commands,
            is_stopping: false,
            begun: 0,
            output: CommandOutputLog::default(),
            failures: Vec::new(),
            failed: 0,
            started: Instant::now(),
            command_started: Instant::now(),
        }
    }

    /// Whether nothing else can be run at the same place of the tab. A local command without results
    /// is often a program with a window, such as an editor, that stays open for hours. It goes on
    /// undisturbed also when RustSCP ends, so nobody is asked about it then.
    pub fn is_blocking(&self) -> bool {
        self.is_remote || self.shows_results
    }

    pub fn has_more(&self) -> bool {
        self.begun < self.commands.len()
    }

    pub fn begin(&mut self, index: usize, output: CommandOutputLog) {
        self.begun = index + 1;
        self.output = output;
        self.command_started = Instant::now();
    }

    /// Notes how the command that has begun last has ended. Returns its text and its output.
    pub fn end(&mut self, end: &CommandEnd, txt: &UiText) -> (&str, &CommandOutputLog) {
        let command = self.begun.checked_sub(1).and_then(|index| self.commands.get(index));
        let command = command.map_or("", String::as_str);
        if let Some(reason) = command_end_text(end, txt).filter(|_| *end != CommandEnd::Stopped) {
            self.failed += 1;
            if self.failures.len() < Self::MOST_FAILURES {
                let said = self.output.last_line().map(|line| format!(" - {line}"));
                self.failures.push(format!("{command}: {reason}{}", said.unwrap_or_default()));
            }
        }
        (command, &self.output)
    }

    /// How many commands were run, if there are several.
    pub fn tally(&self, txt: &UiText) -> Option<String> {
        (self.commands.len() > 1).then(|| {
            format!(
                "{} {}, {} {}, {} {}.",
                txt.cmd_tally_run,
                self.begun,
                txt.cmd_tally_failed,
                self.failed,
                txt.cmd_tally_not_run,
                self.commands.len() - self.begun
            )
        })
    }

    pub fn has_failed(&self) -> bool {
        self.failed > 0
    }

    /// A line for each failure, and the count at the end.
    pub fn failure_text(&self, txt: &UiText) -> String {
        let name = self.name.as_ref().map(|name| format!(" '{name}'")).unwrap_or_default();
        let mut lines = vec![format!("{}{name}", txt.cmd_failed)];
        lines.extend(self.failures.iter().cloned());
        if self.failed > self.failures.len() {
            lines.push("...".into());
        }
        lines.extend(self.tally(txt));
        lines.join("\n")
    }

    fn may_wait_for_input(&self) -> bool {
        self.is_remote && self.command_started.elapsed() >= LONG
    }

    /// For the visual audit.
    pub fn show_audit_state(&mut self, index: usize, output: CommandOutputLog, running: Duration) {
        self.begin(index, output);
        let started = Instant::now().checked_sub(running).unwrap_or_else(Instant::now);
        (self.started, self.command_started) = (started, started);
    }
}

struct Entry {
    run: Uuid,
    index: usize,
    is_remote: bool,
    command: String,
    output: CommandOutputLog,
    /// `None` while it runs.
    end: Option<CommandEnd>,
    asks_for_terminal: bool,
}

impl Entry {
    fn title(&self) -> String {
        format!("{} {}", if self.is_remote { '$' } else { '>' }, self.command)
    }
}

enum Line {
    Command(Entry),
    Note { text: String, is_error: bool },
}

impl Line {
    fn size(&self) -> usize {
        match self {
            Self::Command(entry) => entry.output.size(),
            Self::Note { .. } => 0,
        }
    }

    fn is_running(&self) -> bool {
        matches!(self, Self::Command(entry) if entry.end.is_none())
    }
}

/// Commands that were run in a tab.
#[derive(Default)]
pub struct TabConsole {
    lines: VecDeque<Line>,
    is_cut: bool,
}

impl TabConsole {
    pub fn begin(&mut self, run: &CommandRun, index: usize, output: CommandOutputLog) {
        self.lines.push_back(Line::Command(Entry {
            run: run.id,
            index,
            is_remote: run.is_remote,
            command: run.commands.get(index).cloned().unwrap_or_default(),
            output,
            end: None,
            asks_for_terminal: false,
        }));
        self.trim();
    }

    pub fn end(&mut self, run: Uuid, index: usize, end: CommandEnd) {
        let mut entries = self.lines.iter_mut().rev().filter_map(|line| match line {
            Line::Command(entry) => Some(entry),
            Line::Note { .. } => None,
        });
        if let Some(entry) = entries.find(|entry| entry.run == run && entry.index == index) {
            entry.asks_for_terminal = entry.output.asks_for_terminal();
            entry.end = Some(end);
        }
        self.trim();
    }

    pub fn note(&mut self, text: String, is_error: bool) {
        self.lines.push_back(Line::Note { text, is_error });
        self.trim();
    }

    /// Gives up the oldest commands. Those that are running stay.
    fn trim(&mut self) {
        let mut size: usize = self.lines.iter().map(Line::size).sum();
        while size > CONSOLE_LIMIT || self.lines.len() > MOST_LINES {
            let oldest = self.lines.iter().position(|line| !line.is_running());
            let Some(line) = oldest.and_then(|at| self.lines.remove(at)) else {
                return;
            };
            size = size.saturating_sub(line.size());
            self.is_cut = true;
        }
    }

    fn clear(&mut self) {
        self.lines.retain(Line::is_running);
        for line in &self.lines {
            if let Line::Command(entry) = line {
                entry.output.clear();
            }
        }
        self.is_cut = false;
    }

    /// Everything as it is shown.
    pub fn text(&self, txt: &UiText) -> String {
        let mut text = String::new();
        self.each_piece(txt, |piece, _| {
            text += piece;
            if !text.ends_with('\n') {
                text.push('\n');
            }
        });
        text
    }

    /// Goes over what there is to be shown.
    fn each_piece(&self, txt: &UiText, mut show: impl FnMut(&str, Look)) {
        if self.is_cut {
            show(&format!("[{}]", txt.cmd_console_cut), Look::Hint);
        }
        for line in &self.lines {
            let entry = match line {
                Line::Command(entry) => entry,
                Line::Note { text, is_error } => {
                    let look = if *is_error { Look::Error } else { Look::Hint };
                    show(&format!("[{text}]"), look);
                    continue;
                }
            };
            show(&entry.title(), Look::Command);
            let printed = entry.output.printed();
            if printed.is_cut {
                show(&format!("[{}]", txt.cmd_output_cut), Look::Hint);
            }
            let mut after_error = false;
            for part in &printed.parts {
                if part.is_error && !after_error {
                    show(&format!("[stderr] {}", part.text), Look::Error);
                } else {
                    let look = if part.is_error { Look::Error } else { Look::Output };
                    show(&part.text, look);
                }
                after_error = part.is_error;
            }
            drop(printed);
            if entry.asks_for_terminal {
                show(&format!("[hint] {}", txt.console_term_hint), Look::Hint);
            }
            if let Some(end) = entry.end.as_ref().and_then(|end| command_end_text(end, txt)) {
                show(&format!("[{end}]"), Look::Error);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Look {
    Command,
    Output,
    Error,
    Hint,
}

impl Look {
    fn color(self) -> Color32 {
        match self {
            Self::Command => Color32::from_rgb(86, 182, 242),
            Self::Output => Color32::from_rgb(220, 224, 230),
            Self::Error => Color32::from_rgb(244, 135, 113),
            Self::Hint => Color32::from_rgb(242, 204, 96),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleDialogAction {
    None,
    /// The user has typed this command.
    Run(String),
    Stop(Uuid),
    OpenSshTerminal,
}

#[derive(Default)]
pub struct ConsoleDialogState {
    pub open: bool,
    pub owner_tab_id: Option<Uuid>,
    pub command_input: String,
    pub cmd_history: Vec<String>,
    pub history_cursor: Option<usize>,
}

/// Shows the console of a tab. `runs` are its commands that are running.
pub fn show_console_dialog(
    ctx: &egui::Context,
    state: &mut ConsoleDialogState,
    console: &mut TabConsole,
    runs: &[&CommandRun],
    remote_dir: &str,
    can_open_ssh: bool,
    txt: &UiText,
) -> ConsoleDialogAction {
    if !state.open {
        return ConsoleDialogAction::None;
    }

    let mut action = ConsoleDialogAction::None;
    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_console_dialog_v2");
    let is_busy = runs.iter().any(|run| run.is_remote);

    egui::Window::new(txt.console_title)
        .id(egui::Id::new("winscp_console_dialog_v2"))
        .open(&mut open)
        .default_pos(side_window_pos(ctx, 620.0, 460.0, -290.0))
        .default_size([620.0, 460.0])
        .min_size([560.0, 380.0])
        .collapsible(false)
        .show(ctx, |ui| {
            let subtitle = format!(
                "{} {remote_dir} — {}",
                txt.console_cwd_hint, txt.console_non_interactive_note
            );
            dialog_header(ui, IconKind::Console, txt.console_title, Some(&subtitle));

            let mut cmd_to_run: Option<String> = None;

            ui.horizontal(|ui| {
                let input_w = (ui.available_width() - 102.0).max(180.0);
                let resp = ui.add(
                    TextEdit::singleline(&mut state.command_input)
                        .hint_text(txt.console_hint)
                        .desired_width(input_w),
                );
                if resp.has_focus() && !state.cmd_history.is_empty() {
                    if ui.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
                        let next = match state.history_cursor {
                            None => state.cmd_history.len().saturating_sub(1),
                            Some(cur) => cur.saturating_sub(1),
                        };
                        state.history_cursor = Some(next);
                        state.command_input = state.cmd_history[next].clone();
                    } else if ui.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
                        if let Some(cur) = state.history_cursor {
                            if cur + 1 < state.cmd_history.len() {
                                let next = cur + 1;
                                state.history_cursor = Some(next);
                                state.command_input = state.cmd_history[next].clone();
                            } else {
                                state.history_cursor = None;
                                state.command_input.clear();
                            }
                        }
                    }
                }
                let run = icons::dialog_button(
                    ui,
                    Some(IconKind::Play),
                    txt.console_execute,
                    DialogBtnStyle::Primary,
                    !is_busy,
                )
                .clicked()
                    || (!is_busy
                        && resp.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                if run && !state.command_input.trim().is_empty() {
                    cmd_to_run = Some(state.command_input.trim().to_string());
                    state.command_input.clear();
                }
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(txt.console_quick)
                        .small()
                        .color(ui.visuals().weak_text_color()),
                );
                for quick_cmd in ["ls -la", "df -h", "du -sh *", "ps aux"] {
                    if ui
                        .add_enabled_ui(!is_busy, |ui| ui.small_button(quick_cmd))
                        .inner
                        .clicked()
                    {
                        cmd_to_run = Some(quick_cmd.to_string());
                    }
                }
            });

            if let Some(cmd) = cmd_to_run {
                if state.cmd_history.last().map(String::as_str) != Some(cmd.as_str()) {
                    state.cmd_history.push(cmd.clone());
                }
                state.history_cursor = None;
                action = ConsoleDialogAction::Run(cmd);
            }

            for run in runs {
                ui.add_space(4.0);
                if show_run(ui, run, txt) {
                    action = ConsoleDialogAction::Stop(run.id);
                }
            }

            ui.add_space(6.0);
            let out_h = (ui.available_height() - 86.0).max(140.0);
            egui::Frame::new()
                .fill(Color32::from_rgb(24, 26, 30))
                .stroke(egui::Stroke::new(1.0, Color32::from_rgb(56, 62, 72)))
                .corner_radius(egui::CornerRadius::same(2))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width().max(240.0));
                    ui.set_min_height(out_h);
                    ScrollArea::vertical()
                        .id_salt(("console_output_scroll", state.owner_tab_id))
                        .stick_to_bottom(true)
                        .max_height(out_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            console.each_piece(txt, |piece, look| {
                                let piece = piece.strip_suffix('\n').unwrap_or(piece);
                                let text = RichText::new(piece).monospace().color(look.color());
                                if matches!(look, Look::Command) {
                                    ui.add_space(3.0);
                                    ui.label(text.strong());
                                } else {
                                    ui.label(text);
                                }
                            });
                        });
                });

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let has_output = !console.lines.is_empty();
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Clipboard),
                    txt.console_copy,
                    DialogBtnStyle::Standard,
                    has_output,
                )
                .clicked()
                {
                    ctx.copy_text(console.text(txt));
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Delete),
                    txt.console_clear,
                    DialogBtnStyle::Standard,
                    has_output,
                )
                .clicked()
                {
                    console.clear();
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::TerminalSsh),
                    txt.act_open_ssh_terminal,
                    DialogBtnStyle::Standard,
                    can_open_ssh,
                )
                .clicked()
                {
                    action = ConsoleDialogAction::OpenSshTerminal;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icons::dialog_button(ui, None, txt.btn_close, DialogBtnStyle::Standard, true)
                        .clicked()
                    {
                        close_requested = true;
                    }
                });
            });
        });

    close_requested |= keys.escape;
    state.open = open && !close_requested;
    action
}

/// Returns whether the user wants to stop it.
fn show_run(ui: &mut egui::Ui, run: &CommandRun, txt: &UiText) -> bool {
    let mut stops = false;
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(RichText::new(txt.cmd_running).strong());
        if run.commands.len() > 1 {
            ui.label(format!("{} {} {}", run.begun.max(1), txt.sync_of, run.commands.len()));
        }
        let secs = run.started.elapsed().as_secs();
        let time = format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60);
        ui.label(RichText::new(time).monospace());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let label = if run.is_stopping { txt.sync_stopping } else { txt.act_stop };
            let (icon, style) = (Some(IconKind::Stop), DialogBtnStyle::Danger);
            stops = icons::dialog_button(ui, icon, label, style, !run.is_stopping).clicked();
            if let Some(name) = &run.name {
                ui.add(egui::Label::new(RichText::new(name).small()).truncate());
            }
        });
    });
    if run.may_wait_for_input() {
        let hint = RichText::new(txt.cmd_long_hint).small().color(ui.visuals().warn_fg_color);
        ui.add(egui::Label::new(hint).wrap());
    }
    stops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;

    fn out(text: &str) -> CommandChunk {
        CommandChunk::Stdout(text.into())
    }

    fn err(text: &str) -> CommandChunk {
        CommandChunk::Stderr(text.into())
    }

    #[test]
    fn end_of_a_long_output_is_kept() {
        let txt = UiText::for_lang(Lang::En);
        let output = CommandOutputLog::default();
        let run = CommandRun::new(Uuid::nil(), None, true, true, vec!["long".into()]);
        let mut console = TabConsole::default();
        console.begin(&run, 0, output.clone());
        for n in 0..100_000 {
            output.push(out(&format!("line {n}\n")));
        }
        let text = output.text();
        assert!(text.len() <= COMMAND_LIMIT && text.len() > COMMAND_LIMIT / 2);
        assert!(text.starts_with("line ") && text.ends_with("line 99999\n"));
        let shown = console.text(txt);
        assert!(shown.starts_with("$ long\n") && shown.contains(txt.cmd_output_cut));

        // Also when no line ever ends, and in the middle of characters.
        let output = CommandOutputLog::default();
        for _ in 0..200 {
            output.push(out(&"\u{1EC7}".repeat(1001)));
        }
        assert!(output.text().chars().all(|c| c == '\u{1EC7}'));
        assert!(output.printed().is_cut && output.size() <= COMMAND_LIMIT);
        assert!(output.printed().parts.iter().all(|part| part.text.len() <= LONGEST_PART));
    }

    #[test]
    fn short_output_is_complete_and_in_order() {
        let output = CommandOutputLog::default();
        for chunk in [out("a"), out("b\nc"), err("problem\n"), out("d\n"), err("\n")] {
            output.push(chunk);
        }
        assert_eq!(output.text(), "ab\ncproblem\nd\n\n");
        assert!(!output.printed().is_cut);
        assert_eq!(output.last_line().as_deref(), Some("problem"));
        assert_eq!(output.tail(4), "d");
        assert_eq!(output.tail(1000), "ab\ncproblem\nd");
    }

    #[test]
    fn oldest_commands_are_given_up_but_not_those_that_run() {
        let txt = UiText::for_lang(Lang::En);
        let mut console = TabConsole::default();
        let commands = (0..5).map(|n| format!("command {n}")).collect();
        let run = CommandRun::new(Uuid::nil(), None, true, true, commands);
        for index in 0..5 {
            let output = CommandOutputLog::default();
            console.begin(&run, index, output.clone());
            output.push(out(&"text\n".repeat(COMMAND_LIMIT / 5)));
            // The first one goes on.
            if index > 0 {
                console.end(run.id, index, CommandEnd::Exited(Some(0)));
            }
        }
        let text = console.text(txt);
        assert!(text.starts_with(&format!("[{}]", txt.cmd_console_cut)));
        assert!(text.contains("command 0") && text.contains("command 4"));
        assert!(!text.contains("command 1") && !text.contains("command 2"));

        // What is printed after that is not lost.
        console.clear();
        let Some(Line::Command(first)) = console.lines.front() else {
            panic!("the command that is running stays");
        };
        first.output.push(out("later\n"));
        assert_eq!(console.text(txt), "$ command 0\nlater\n");
    }

    #[test]
    fn every_end_but_a_success_is_told() {
        for lang in [Lang::En, Lang::Vi] {
            let txt = UiText::for_lang(lang);
            let text = |end| command_end_text(&end, txt);
            assert_eq!(text(CommandEnd::Exited(Some(0))), None);
            assert!(text(CommandEnd::Exited(Some(3))).unwrap().ends_with(": 3"));
            assert_eq!(text(CommandEnd::Exited(None)).as_deref(), Some(txt.cmd_no_exit_code));
            assert_eq!(text(CommandEnd::Stopped).as_deref(), Some(txt.cmd_stopped));
            assert!(text(CommandEnd::ConnectionLost("x".into())).unwrap().contains(txt.cmd_lost));
            assert!(text(CommandEnd::Failed("why".into())).unwrap().ends_with("why"));
            assert!(text(CommandEnd::Aborted).is_some());
        }
    }
}
