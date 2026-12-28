//! Panel commands: clipboard, drop targets, synchronized browsing, sorting, command line and
//! custom command shortcuts.

use super::*;
use crate::drag_contents::RemoteDragContents;
use crate::site_dialogs::storage_error_text;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use rscp_win_shell::{cursor_outside_window, drag_files_out, DragOutcome};
use std::cmp::Ordering;
use std::sync::Arc;

/// Screen areas of one panel in the current frame, used to resolve drop targets.
#[derive(Default)]
pub(super) struct PaneGeometry {
    pub rect: Option<egui::Rect>,
    /// Rows that show a directory: area and full path.
    pub dir_rows: Vec<(egui::Rect, String)>,
    /// How many rows fit into the table.
    pub page_rows: usize,
}

impl PaneGeometry {
    pub fn contains(&self, pos: egui::Pos2) -> bool {
        self.rect.is_some_and(|r| r.contains(pos))
    }

    pub fn dir_at(&self, pos: egui::Pos2) -> Option<&str> {
        self.contains(pos)
            .then(|| self.dir_rows.iter().find(|(r, _)| r.contains(pos)))
            .flatten()
            .map(|(_, path)| path.as_str())
    }
}

/// Dragging remote files out of the window.
#[derive(Default)]
pub(super) struct DragOut {
    pub contents: Option<Arc<RemoteDragContents>>,
    /// The previous frame was painted without the drag badge, which would otherwise stay on the
    /// screen while the system owns the drag.
    armed: bool,
}

enum DragOutStep {
    /// Not outside, not held any more, or the backend has not prepared the files yet.
    Inside,
    /// Outside; this frame is painted without the drag badge.
    Leaving,
    Start(Arc<RemoteDragContents>),
}

/// Keyboard events that egui handles on its own and that the panels need.
#[derive(Default)]
pub(super) struct RawKeys {
    /// The V key went down as a normal key, or its paste text was delivered.
    v_seen: bool,
    focus_gained: Option<Instant>,
    /// Ctrl+V was pressed while the clipboard holds no text (Explorer files).
    pub paste_without_text: bool,
    pub switch_pane: bool,
    /// `Some(true)` = next tab, `Some(false)` = previous tab.
    pub cycle_tab: Option<bool>,
    /// A drag between programs has ended. The system kept the release of the button to itself.
    pub release_button: bool,
    /// Shift+Delete was pressed in this frame.
    delete_alternative: bool,
}

impl RawKeys {
    /// Keys that were held down in the other program do not look like that here.
    pub fn has_just_got_focus(&self) -> bool {
        self.focus_gained.is_some_and(|t| t.elapsed() < Duration::from_millis(500))
    }
}

/// Failures of Keep up to Date. The same cause fails file after file, so the message box shows only
/// the first one, and after a while how many others are not solved.
#[derive(Default)]
pub(super) struct WatchErrors {
    /// When the message box was last used.
    shown: Option<Instant>,
    /// Not shown and not solved: tab and what has failed, such as `uploading a.txt`.
    waiting: Vec<(Uuid, String)>,
}

impl WatchErrors {
    const QUIET: Duration = Duration::from_secs(60);
    const PREFIX: &'static str = "[KeepUpToDate] ";
    /// How messages of the core begin, in front of the name.
    const UPLOADING: &'static str = "uploading ";
    const DELETING: &'static str = "deleting remote ";
    const CREATING: &'static str = "creating dir ";
    const READING: &'static str = "reading local directory ";
    const LISTING: &'static str = "listing remote directory ";

    /// How long the message box stays quiet yet.
    fn quiet_for(&self) -> Duration {
        self.shown
            .map_or(Duration::ZERO, |shown| Self::QUIET.saturating_sub(shown.elapsed()))
    }

    fn postpone(&mut self, tab_id: Uuid, line: &str) {
        let text = line.strip_prefix(Self::PREFIX).unwrap_or(line);
        let text = text.strip_prefix("Error ").unwrap_or(text);
        let failed = text.split_once(": ").map_or(text, |(what, _)| what);
        let item = (tab_id, failed.to_string());
        if !self.waiting.contains(&item) {
            self.waiting.push(item);
        }
    }

    /// Forgets failures that this message says are over.
    pub fn solve(&mut self, tab_id: Uuid, line: &str) {
        let line = line.strip_prefix(Self::PREFIX).unwrap_or(line);
        if self.waiting.is_empty() || line.starts_with("Tried again") {
            return;
        }
        // The rest of the message after its beginning and the name.
        let after = |start: &str, name: &str| line.strip_prefix(start)?.strip_prefix(name);
        let is_whole = |rest: Option<&str>| {
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(" after "))
        };
        let is_solved = |failed: &str| {
            if line.starts_with("Initial sync finished") {
                true
            } else if let Some(name) = failed.strip_prefix(Self::UPLOADING) {
                after("Uploaded ", name).is_some_and(|rest| rest.starts_with(" ("))
                    || is_whole(after("Changed time of remote ", name))
            } else if let Some(name) = failed.strip_prefix(Self::DELETING) {
                is_whole(after("Deleted remote ", name))
                    || after("Deleted files in remote ", name).is_some_and(|r| r.starts_with(','))
            } else if let Some(name) = failed.strip_prefix(Self::CREATING) {
                is_whole(after("Created remote directory ", name))
            } else if let Some(name) = failed.strip_prefix(Self::READING) {
                after("Local directory ", name) == Some(" is available again")
            } else {
                false
            }
        };
        self.waiting
            .retain(|(tab, failed)| *tab != tab_id || !is_solved(failed));
    }

    fn name_of(failed: &str) -> &str {
        [Self::UPLOADING, Self::DELETING, Self::CREATING, Self::READING, Self::LISTING]
            .iter()
            .find_map(|start| failed.strip_prefix(start))
            .unwrap_or(failed)
    }
}

/// Steps from `old` to `new`: how many levels up, then which names down.
/// `None` when they share no root (another drive).
fn relative_step(old: &[String], new: &[String], ignore_case: bool) -> Option<(usize, Vec<String>)> {
    let same = |a: &String, b: &String| {
        if ignore_case {
            a.to_lowercase() == b.to_lowercase()
        } else {
            a == b
        }
    };
    let common = old.iter().zip(new).take_while(|(a, b)| same(a, b)).count();
    (common > 0).then(|| (old.len() - common, new[common..].to_vec()))
}

fn local_components(path: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in path.components() {
        match c {
            // "C:" and "\" are two components of one root.
            std::path::Component::RootDir if !out.is_empty() => {}
            other => out.push(other.as_os_str().to_string_lossy().into_owned()),
        }
    }
    out
}

fn remote_components(path: &str) -> Vec<String> {
    let norm = normalize_remote_path(path);
    std::iter::once("/")
        .chain(norm.split('/').filter(|s| !s.is_empty()))
        .map(str::to_string)
        .collect()
}

/// Remote directory that matches a change of the local directory, as in the original:
/// the same number of levels up, then the same names down.
pub(super) fn remote_counterpart(old: &Path, new: &Path, remote_dir: &str) -> Option<String> {
    let (up, down) = relative_step(&local_components(old), &local_components(new), cfg!(windows))?;
    let mut parts = remote_components(remote_dir);
    if up >= parts.len() {
        return None;
    }
    parts.truncate(parts.len() - up);
    parts.extend(down);
    Some(normalize_remote_path(&format!("/{}", parts[1..].join("/"))))
}

pub(super) fn local_counterpart(old: &str, new: &str, local_dir: &Path) -> Option<PathBuf> {
    let (up, down) = relative_step(&remote_components(old), &remote_components(new), false)?;
    let mut target = local_dir.to_path_buf();
    for _ in 0..up {
        if !target.pop() {
            return None;
        }
    }
    for name in down {
        target.push(sanitize_windows_filename(&name));
    }
    Some(target)
}

/// Case-insensitive comparison in which digit runs compare by value: `file2` < `file10`.
pub(super) fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (la, lb) = (a.to_lowercase(), b.to_lowercase());
    let (mut ia, mut ib) = (la.chars().peekable(), lb.chars().peekable());
    loop {
        match (ia.peek().copied(), ib.peek().copied()) {
            (None, None) => return a.cmp(b),
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ca), Some(cb)) if ca.is_ascii_digit() && cb.is_ascii_digit() => {
                let take = |it: &mut std::iter::Peekable<std::str::Chars>| {
                    let mut run = String::new();
                    while let Some(d) = it.next_if(char::is_ascii_digit) {
                        run.push(d);
                    }
                    run.trim_start_matches('0').to_string()
                };
                let (na, nb) = (take(&mut ia), take(&mut ib));
                // Without leading zeros, more digits means a larger number.
                let ord = na.len().cmp(&nb.len()).then_with(|| na.cmp(&nb));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (Some(ca), Some(cb)) => {
                if ca != cb {
                    return ca.cmp(&cb);
                }
                ia.next();
                ib.next();
            }
        }
    }
}

/// Parses shortcut text such as `Ctrl+Alt+K`.
pub(super) fn parse_shortcut(text: &str) -> Option<(egui::Modifiers, Key)> {
    let mut mods = egui::Modifiers::NONE;
    let mut key = None;
    for part in text.split('+').map(str::trim).filter(|p| !p.is_empty()) {
        match part.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => mods.ctrl = true,
            "alt" => mods.alt = true,
            "shift" => mods.shift = true,
            _ if key.is_some() => return None,
            _ => {
                key = Key::from_name(part).or_else(|| Key::from_name(&part.to_ascii_uppercase()));
                key?;
            }
        }
    }
    // A plain letter would make type-ahead and panel keys unusable.
    let key = key?;
    let is_function_key = key.name().len() > 1 && key.name().starts_with('F');
    (mods.ctrl || mods.alt || is_function_key).then_some((mods, key))
}

fn quote_for_command_line(name: &str, remote: bool) -> String {
    if remote {
        if name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
        {
            name.to_string()
        } else {
            format!("'{}'", name.replace('\'', r"'\''"))
        }
    } else if name.contains([' ', '&', '(', ')', '^', '%', ';', ',']) {
        format!("\"{name}\"")
    } else {
        name.to_string()
    }
}

impl RustScpApp {
    /// Runs before egui sees the input, see [`RawKeys`].
    pub(super) fn filter_raw_input(&mut self, ctx: &egui::Context, raw: &mut egui::RawInput) {
        let panels_have_keyboard = !self.any_modal_open() && !ctx.egui_wants_keyboard_input();
        let commander = self.prefs.view_mode == ViewMode::Commander;
        let modifiers = raw.modifiers;
        let keys = &mut self.raw_keys;
        // Never carried over to a later frame, where something else may be selected.
        keys.delete_alternative = false;
        if std::mem::take(&mut keys.release_button) {
            let released = egui::Event::PointerButton {
                pos: egui::pos2(-1.0, -1.0),
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: raw.modifiers,
            };
            raw.events.splice(0..0, [released, egui::Event::PointerGone]);
        }
        raw.events.retain(|event| match event {
            egui::Event::WindowFocused(true) => {
                keys.focus_gained = Some(Instant::now());
                true
            }
            egui::Event::Paste(_) => {
                keys.v_seen = true;
                true
            }
            // On Windows this is all that egui-winit reports about Shift+Delete. Ctrl+X, which gives
            // the same event, means nothing in the panels.
            egui::Event::Cut if panels_have_keyboard => {
                keys.delete_alternative |= modifiers.shift && !modifiers.ctrl && !modifiers.alt;
                false
            }
            egui::Event::Key {
                key: Key::V,
                pressed,
                ..
            } => {
                if *pressed {
                    keys.v_seen = true;
                } else {
                    // egui-winit drops the key press of Ctrl+V when the clipboard has no text,
                    // so only the release arrives here.
                    let just_focused = keys.has_just_got_focus();
                    if !keys.v_seen && !just_focused && panels_have_keyboard {
                        keys.paste_without_text = true;
                    }
                    keys.v_seen = false;
                }
                true
            }
            // egui would use Tab to move its own widget focus.
            egui::Event::Key {
                key: Key::Tab,
                pressed,
                modifiers,
                ..
            } if panels_have_keyboard && (modifiers.ctrl || commander) => {
                if *pressed {
                    if modifiers.ctrl {
                        keys.cycle_tab = Some(!modifiers.shift);
                    } else {
                        keys.switch_pane = true;
                    }
                }
                false
            }
            _ => true,
        });
    }

    /// Keys taken over by [`Self::filter_raw_input`] and the clipboard events of egui.
    pub(super) fn handle_raw_keys(&mut self, ctx: &egui::Context) {
        if std::mem::take(&mut self.raw_keys.switch_pane) {
            self.active_pane = match self.active_pane {
                ActivePane::Local => ActivePane::Remote,
                ActivePane::Remote => ActivePane::Local,
            };
        }
        if let Some(forward) = self.raw_keys.cycle_tab.take() {
            let n = self.tabs.len();
            if n > 1 {
                self.active_tab = (self.active_tab + if forward { 1 } else { n - 1 }) % n;
            }
        }
        if std::mem::take(&mut self.raw_keys.paste_without_text) {
            self.paste_clipboard_into_active_pane();
        }
        if std::mem::take(&mut self.raw_keys.delete_alternative) {
            self.trigger_delete_alternative();
        }

        // egui-winit turns Ctrl+C and Ctrl+V (with any other modifier) into these events and
        // never reports the keys themselves.
        let (copy, paste, mods) = ctx.input(|i| {
            let paste = i.events.iter().find_map(|e| match e {
                egui::Event::Paste(text) => Some(text.clone()),
                _ => None,
            });
            let copy = i.events.iter().any(|e| matches!(e, egui::Event::Copy));
            (copy, paste, i.modifiers)
        });
        if copy {
            if mods.alt {
                self.copy_selected_full_paths(ctx);
            } else if mods.shift {
                self.copy_selected_file_names(ctx);
            } else {
                match self.active_pane {
                    ActivePane::Local => self.copy_local_selected_to_clipboard(),
                    ActivePane::Remote => self.trigger_copy_remote_to_clipboard(),
                }
            }
        }
        if let Some(text) = paste {
            self.paste_text(&text);
        }
    }

    pub(super) fn paste_clipboard_into_active_pane(&mut self) {
        match rscp_win_shell::read_clipboard_files() {
            Ok(files) if !files.paths.is_empty() => match self.active_pane {
                ActivePane::Remote => {
                    let confirm = self.prefs.confirm_drag_drop;
                    self.upload_local_paths(files.paths, None, confirm);
                }
                ActivePane::Local => self.paste_into_local(files.paths, None, files.is_cut),
            },
            Ok(_) => {
                let text = rscp_win_shell::read_clipboard_text().unwrap_or_default();
                self.paste_text(&text);
            }
            Err(e) => self.log_error(format!("Cannot read the clipboard: {e}")),
        }
    }

    /// A session URL opens the Login dialog, any other single line is taken as a directory.
    fn paste_text(&mut self, text: &str) {
        let text = text.trim();
        if text.is_empty() || text.contains('\n') {
            return;
        }
        if text.contains("://") {
            if let Ok(cfg) = rscp_script::parse_session_url(text) {
                self.login_form.open_with(cfg, None);
            }
            return;
        }
        match self.active_pane {
            ActivePane::Local => {
                let path = PathBuf::from(text);
                if path.is_absolute() && path.is_dir() {
                    self.navigate_local(path, true);
                }
            }
            ActivePane::Remote if text.starts_with('/') => {
                self.navigate_remote(text.to_string(), true);
            }
            ActivePane::Remote => {}
        }
    }

    fn paste_into_local(&mut self, sources: Vec<PathBuf>, dir: Option<PathBuf>, move_items: bool) {
        if let Some(tab) = self.active_tab() {
            let _ = self.cmd_tx.send(UiCommand::PasteIntoLocal {
                tab_id: tab.id,
                sources,
                dest_dir: dir.unwrap_or_else(|| tab.local_dir.clone()),
                move_items,
            });
        }
    }

    /// Uploads local files that do not come from the local panel (drop or paste).
    fn upload_local_paths(
        &mut self,
        paths: Vec<PathBuf>,
        remote_dir: Option<String>,
        confirm: bool,
    ) {
        let Some((tab_id, current_dir)) = self
            .active_tab()
            .filter(|t| t.connected)
            .map(|t| (t.id, t.remote_dir.clone()))
        else {
            return;
        };
        let items: Vec<TransferSource> = paths
            .into_iter()
            .map(|path| TransferSource {
                path: path.to_string_lossy().into_owned(),
                name: path
                    .file_name()
                    .map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned()),
                is_dir: path.is_dir(),
                is_link: false,
            })
            .collect();
        if items.is_empty() {
            return;
        }
        let target = join_remote_path(&remote_dir.unwrap_or(current_dir), "*.*");
        let txt = UiText::for_lang(self.prefs.lang);
        let summary = if items.len() == 1 {
            format!("{} '{}':", txt.confirm_dd_msg, items[0].name)
        } else {
            format!(
                "{} ({} {}):",
                txt.confirm_dd_msg,
                items.len(),
                txt.props_items_suffix
            )
        };
        let pending = PendingTransfer {
            tab_id,
            server: self.server_of(tab_id),
            is_upload: true,
            is_move: false,
            items,
            options: self.transfer_options.clone(),
        };
        if confirm {
            self.confirm_transfer(pending, summary, target);
        } else {
            self.execute_transfer(pending, &target);
        }
    }

    /// Files dropped from Explorer go to the panel, or the folder row, under the mouse.
    pub(super) fn handle_os_dropped_files(&mut self, ctx: &egui::Context) {
        let paths: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if paths.is_empty() || self.any_modal_open() {
            return;
        }
        // egui gets no pointer events while another program drags, so ask the system.
        let pos = rscp_win_shell::cursor_screen_pos().and_then(|(x, y)| {
            let ppp = ctx.pixels_per_point();
            let inner = ctx.input(|i| i.viewport().inner_rect)?;
            Some(egui::pos2(x as f32 / ppp, y as f32 / ppp) - inner.min.to_vec2())
        });
        if let Some(pos) = pos {
            if self.local_geometry.contains(pos) {
                let dir = self.local_geometry.dir_at(pos).map(PathBuf::from);
                self.active_pane = ActivePane::Local;
                self.paste_into_local(paths, dir, false);
                return;
            }
        }
        let dir = pos.and_then(|p| self.remote_geometry.dir_at(p).map(str::to_string));
        self.active_pane = ActivePane::Remote;
        let confirm = self.prefs.confirm_drag_drop;
        self.upload_local_paths(paths, dir, confirm);
    }

    /// Called when a drag starts in the remote panel. Nothing is requested from the server until
    /// the mouse leaves the window.
    pub(super) fn prepare_drag_out(&mut self) {
        self.drag_out = DragOut::default();
        if !cfg!(windows) {
            return;
        }
        let Some(tab) = self.active_tab().filter(|t| t.connected) else {
            return;
        };
        let mut selected: Vec<usize> = tab.remote_selected.iter().copied().collect();
        selected.sort_unstable();
        let _ = self.cmd_tx.send(UiCommand::PrepareDragOut {
            tab_id: tab.id,
            sources: selected
                .into_iter()
                .filter_map(|i| tab.remote_entries.get(i).cloned())
                .collect(),
            options: self.effective_transfer_options(),
        });
    }

    /// Hands a drag of remote files over to the system once the mouse has left the window.
    /// Returns `true` while the drag belongs, or is about to belong, to the system.
    pub(super) fn update_drag_out(&mut self, ctx: &egui::Context, frame: &eframe::Frame) -> bool {
        if self.dragging_from != Some(ActivePane::Remote) {
            self.drag_out = DragOut::default();
            return false;
        }
        // Without mouse events outside the window the position has to be polled.
        ctx.request_repaint_after(Duration::from_millis(30));
        let window = match frame.window_handle().map(|h| h.as_raw()) {
            Ok(RawWindowHandle::Win32(handle)) => handle.hwnd.get(),
            _ => return false,
        };
        match self.advance_drag_out(ctx, cursor_outside_window(window)) {
            DragOutStep::Inside => return false,
            DragOutStep::Leaving => {}
            DragOutStep::Start(contents) => match drag_files_out(window, contents) {
                Ok(DragOutcome::ReturnedToWindow) => {}
                Ok(DragOutcome::Dropped | DragOutcome::Cancelled) => self.end_drag_out(),
                Err(e) => {
                    self.end_drag_out();
                    self.log_error(e.to_string());
                }
            },
        }
        ctx.request_repaint();
        true
    }

    fn advance_drag_out(&mut self, ctx: &egui::Context, outside: bool) -> DragOutStep {
        let held = ctx.input(|i| i.pointer.primary_down());
        let was_armed = std::mem::take(&mut self.drag_out.armed);
        match &self.drag_out.contents {
            Some(contents) if held && outside => {
                if was_armed {
                    return DragOutStep::Start(Arc::clone(contents));
                }
                self.drag_out.armed = true;
                contents.start_listing();
                DragOutStep::Leaving
            }
            _ => DragOutStep::Inside,
        }
    }

    fn end_drag_out(&mut self) {
        self.dragging_from = None;
        self.drag_out = DragOut::default();
        self.raw_keys.release_button = true;
    }

    /// Completes a drag that started in one of the panels.
    pub(super) fn finish_internal_drag(&mut self, source: ActivePane, pos: egui::Pos2) {
        let confirm = self.prefs.confirm_drag_drop;
        self.active_pane = source;
        let (from, to) = match source {
            ActivePane::Local => (&self.local_geometry, &self.remote_geometry),
            ActivePane::Remote => (&self.remote_geometry, &self.local_geometry),
        };
        if to.contains(pos) {
            let dir = to.dir_at(pos).map(str::to_string);
            self.trigger_transfer_into(false, confirm, dir);
        } else if source == ActivePane::Remote {
            // Inside the remote panel a drop on a folder moves the files, after a confirmation.
            let Some(dir) = from.dir_at(pos).map(str::to_string) else {
                return;
            };
            let items = self.selected_remote_paths();
            if !items.is_empty() && !items.contains(&dir) {
                self.open_move_remote_prompt(items, format!("{}/", dir.trim_end_matches('/')));
            }
        }
    }

    pub(super) fn selected_remote_paths(&self) -> Vec<String> {
        let Some(tab) = self.active_tab().filter(|t| t.connected) else {
            return Vec::new();
        };
        let mut sorted: Vec<usize> = tab.remote_selected.iter().copied().collect();
        sorted.sort_unstable();
        sorted
            .into_iter()
            .filter_map(|i| tab.remote_entries.get(i).map(|e| e.full_path.clone()))
            .collect()
    }

    pub(super) fn open_move_remote_prompt(&mut self, items: Vec<String>, target: String) {
        let Some(tab_id) = self.active_tab().filter(|t| t.connected).map(|t| t.id) else {
            return;
        };
        let txt = UiText::for_lang(self.prefs.lang);
        self.input_dialog = PromptInputDialog {
            open: true,
            just_opened: true,
            tab_id,
            server: self.server_of(tab_id),
            title: match items.as_slice() {
                [one] => format!("{} '{}'", txt.act_move_to, shown_name(one)),
                many => format!("{} ({} {})", txt.act_move_to, many.len(), txt.props_items_suffix),
            },
            label: txt.prompt_target_path.into(),
            value: target,
            secondary_label: None,
            secondary_value: String::new(),
            kind: PromptKind::MoveRemoteTo(items),
        };
    }

    /// Target directory (`dir/`, `dir/*.*`, or several items) or a new full name (one item).
    pub(super) fn execute_move_remote(
        &mut self,
        tab_id: Uuid,
        server: Option<ServerIdentity>,
        items: Vec<String>,
        target: &str,
    ) {
        let as_dir = target
            .strip_suffix("*.*")
            .or_else(|| target.strip_suffix('*'))
            .or_else(|| target.strip_suffix('/'))
            .or((items.len() > 1).then_some(target));
        let mut pairs = Vec::with_capacity(items.len());
        for from in items {
            let parent = parent_remote_path(&from);
            let absolute = |p: &str| {
                if p.starts_with('/') {
                    normalize_remote_path(p)
                } else {
                    join_remote_path(&parent, p)
                }
            };
            let to = match as_dir {
                Some(dir) => {
                    let name = from.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                    let dir = if dir.is_empty() { "/" } else { dir };
                    join_remote_path(&absolute(dir), name)
                }
                None => absolute(target),
            };
            pairs.push((from, to));
        }
        // One command, so that an answer such as "Overwrite all" covers exactly these items.
        self.start_remote_work(UiCommand::RenameRemote {
            id: Uuid::new_v4(),
            tab_id,
            server,
            items: pairs,
        });
    }

    pub(super) fn navigate_local(&mut self, target: PathBuf, record_history: bool) {
        let synced = self
            .active_tab()
            .filter(|t| t.sync_browsing && t.connected && t.local_dir != target)
            .map(|t| remote_counterpart(&t.local_dir, &target, &t.remote_dir));
        self.goto_local(target, record_history);
        match synced {
            Some(Some(remote)) => self.goto_remote(remote, record_history),
            Some(None) => self.stop_sync_browsing(),
            None => {}
        }
    }

    pub(super) fn navigate_remote(&mut self, target: String, record_history: bool) {
        let synced = self
            .active_tab()
            .filter(|t| {
                t.sync_browsing
                    && t.connected
                    && normalize_remote_path(&t.remote_dir) != normalize_remote_path(&target)
            })
            .map(|t| {
                local_counterpart(&t.remote_dir, &target, &t.local_dir).filter(|p| p.is_dir())
            });
        self.goto_remote(target, record_history);
        match synced {
            Some(Some(local)) => self.goto_local(local, record_history),
            Some(None) => self.stop_sync_browsing(),
            None => {}
        }
    }

    fn stop_sync_browsing(&mut self) {
        let txt = UiText::for_lang(self.prefs.lang);
        if let Some(tab) = self.active_tab_mut() {
            tab.sync_browsing = false;
        }
        self.logs.push(LogEntry {
            time: Local::now(),
            level: LogLevel::Warn,
            message: txt.sync_browse_stopped.into(),
        });
    }

    pub(super) fn log_error(&mut self, message: String) {
        self.error_messages.push(message.clone());
        self.logs.push(LogEntry {
            time: Local::now(),
            level: LogLevel::Error,
            message,
        });
    }

    /// F4 / Edit: the external editor configured for the file type, else the internal one.
    pub(super) fn edit_file(&mut self, tab_id: Uuid, path: String, is_local: bool) {
        if self.match_external_editor_command(&path).is_some() {
            self.open_external_editor_for_path(tab_id, path, is_local, None);
        } else {
            self.open_in_internal_editor(tab_id, path, is_local);
        }
    }

    pub(super) fn open_in_internal_editor(&mut self, tab_id: Uuid, path: String, is_local: bool) {
        let server = self.server_of(tab_id).filter(|_| !is_local);
        let origin = if is_local {
            Some(DocOrigin::Local)
        } else {
            server.clone().map(DocOrigin::Remote)
        };
        let mut reload = None;
        if let Some(origin) = origin {
            match self.multi_editor.reopen(tab_id, &origin, &path) {
                Reopening::NotOpen => {}
                Reopening::Shown => return,
                Reopening::Reload(token) => reload = Some((token, origin)),
            }
        }
        let _ = self.cmd_tx.send(UiCommand::ReadFileForEditor {
            tab_id,
            server,
            path,
            is_local,
            preferred_encoding: self.prefs.editor_default_encoding,
            reload,
        });
    }

    pub(super) fn sort_active_pane(&mut self, col: SortColumn) {
        let pane = self.active_pane;
        if let Some(tab) = self.active_tab_mut() {
            let (cur, asc) = match pane {
                ActivePane::Local => (&mut tab.local_sort_col, &mut tab.local_sort_asc),
                ActivePane::Remote => (&mut tab.remote_sort_col, &mut tab.remote_sort_asc),
            };
            if *cur == col {
                *asc = !*asc;
            } else {
                *cur = col;
                *asc = true;
            }
        }
    }

    pub(super) fn copy_pane_path(&self, ctx: &egui::Context, pane: ActivePane) {
        if let Some(tab) = self.active_tab() {
            ctx.copy_text(match pane {
                ActivePane::Local => tab.local_dir.to_string_lossy().into_owned(),
                ActivePane::Remote => tab.remote_dir.clone(),
            });
        }
    }

    pub(super) fn add_remote_bookmark(&mut self) {
        let Some((site_id, dir)) = self
            .active_tab()
            .filter(|t| t.connected)
            .map(|t| (t.site_id, t.remote_dir.clone()))
        else {
            return;
        };
        let txt = UiText::for_lang(self.prefs.lang);
        // Another window may have deleted the site.
        match site_id.filter(|id| self.site_store.list().iter().any(|s| s.id == *id)) {
            Some(id) => {
                self.site_store.add_bookmark(id, dir.clone());
            }
            None => self.site_store.add_shared_bookmark(dir.clone()),
        }
        if self.save_sites() {
            self.push_log(LogLevel::Success, format!("{}: {dir}", txt.act_add_bookmark));
        }
    }

    /// Stores the current directories in the site when it has "Remember last used directory" on.
    pub(super) fn remember_directories(&mut self, tab_idx: usize) {
        let Some(tab) = self.tabs.get(tab_idx).filter(|t| t.connected) else {
            return;
        };
        let Some(mut site) = tab
            .site_id
            .and_then(|id| self.site_store.list().iter().find(|s| s.id == id))
            .filter(|s| s.remember_last_dir)
            .cloned()
        else {
            return;
        };
        let remote = Some(tab.remote_dir.clone());
        // A directory that is stored with variables stays so while it is the one in use.
        let local = match &site.initial_local_dir {
            Some(stored) if expand_local_path(stored) == tab.local_dir => Some(stored.clone()),
            _ => Some(tab.local_dir.clone()),
        };
        if site.initial_remote_dir == remote && site.initial_local_dir == local {
            return;
        }
        site.initial_remote_dir = remote;
        site.initial_local_dir = local;
        match self.site_store.upsert(site) {
            Ok(()) => {
                self.save_sites();
            }
            Err(e) => {
                let txt = UiText::for_lang(self.prefs.lang);
                let reason = storage_error_text(&e, txt);
                self.log_error(format!("{} {reason}", txt.err_save_prefix));
            }
        }
    }

    /// Runs a custom command whose shortcut was pressed.
    pub(super) fn dispatch_custom_command_shortcut(&mut self, ctx: &egui::Context) -> bool {
        let hit = self
            .custom_cmd_store
            .list()
            .iter()
            .find(|cmd| {
                parse_shortcut(&cmd.shortcut).is_some_and(|(mods, key)| {
                    ctx.input(|i| {
                        i.key_pressed(key)
                            && i.modifiers.ctrl == mods.ctrl
                            && i.modifiers.alt == mods.alt
                            && i.modifiers.shift == mods.shift
                    })
                })
            })
            .cloned();
        match hit {
            Some(cmd) => {
                self.run_custom_command(cmd);
                true
            }
            None => false,
        }
    }

    /// Shortcuts of the original that act on panels and are not part of `handle_shortcuts`.
    pub(super) fn handle_panel_shortcuts(&mut self, ctx: &egui::Context) {
        let pressed = |ctrl: bool, shift: bool, alt: bool, key: Key| {
            ctx.input(|i| {
                i.key_pressed(key)
                    && i.modifiers.ctrl == ctrl
                    && i.modifiers.shift == shift
                    && i.modifiers.alt == alt
            })
        };
        for (key, col) in [
            (Key::F3, SortColumn::Name),
            (Key::F4, SortColumn::Ext),
            (Key::F5, SortColumn::Changed),
            (Key::F6, SortColumn::Size),
            (Key::F7, SortColumn::Rights),
            (Key::F8, SortColumn::Owner),
            (Key::F9, SortColumn::Group),
        ] {
            if pressed(true, false, false, key) {
                self.sort_active_pane(col);
            }
        }
        if pressed(true, false, false, Key::OpenBracket) {
            self.copy_pane_path(ctx, ActivePane::Local);
        }
        if pressed(true, false, false, Key::CloseBracket) {
            self.copy_pane_path(ctx, ActivePane::Remote);
        }
        if pressed(true, false, false, Key::B) {
            self.add_remote_bookmark();
        }
        if pressed(true, false, false, Key::Q) {
            self.prefs.show_queue_panel = true;
            self.bottom_tab_queue = true;
        }
        if pressed(true, false, true, Key::E) {
            if let Some(tab) = self.active_tab() {
                let _ = self.cmd_tx.send(UiCommand::OpenLocalInExplorer {
                    path: tab.local_dir.clone(),
                });
            }
        }
        if pressed(true, false, true, Key::F4) {
            self.trigger_view_selected();
        }
        if pressed(false, true, false, Key::F8) || pressed(false, true, false, Key::Delete) {
            self.trigger_delete_alternative();
        }
        if pressed(true, true, false, Key::M) {
            self.show_command_line();
        }
        if pressed(true, false, false, Key::Enter) {
            self.insert_selection_into_command_line();
        }
    }

    /// Shift+F8 and Shift+Delete: on this computer the opposite of what the preferences say about the
    /// Recycle Bin, so permanently by default. On the server always permanently.
    fn trigger_delete_alternative(&mut self) {
        self.trigger_delete_with(self.active_pane, true);
    }

    pub(super) fn report_watch_error(&mut self, tab_id: Uuid, message: String) {
        if self.error_messages.is_empty() && self.watch_errors.quiet_for().is_zero() {
            self.watch_errors.shown = Some(Instant::now());
            self.log_error(message);
        } else {
            self.watch_errors.postpone(tab_id, &message);
            self.push_log(LogLevel::Error, message);
        }
    }

    /// Sums up failures of Keep up to Date that were not shown when they came.
    pub(super) fn show_unsolved_watch_errors(&mut self, ctx: &egui::Context, txt: &UiText) {
        const NAMES: usize = 5;
        if self.watch_errors.waiting.is_empty() {
            return;
        }
        let quiet_for = self.watch_errors.quiet_for();
        if !quiet_for.is_zero() {
            ctx.request_repaint_after(quiet_for);
            return;
        }
        if !self.error_messages.is_empty() {
            return;
        }
        let waiting = std::mem::take(&mut self.watch_errors.waiting);
        self.watch_errors.shown = Some(Instant::now());
        let first: Vec<&str> = waiting
            .iter()
            .take(NAMES)
            .map(|(_, failed)| WatchErrors::name_of(failed))
            .collect();
        let more = if waiting.len() > NAMES { ", ..." } else { "" };
        // The session log has each of them already.
        self.error_messages.push(format!(
            "{} {} ({}{more}). {}",
            txt.kutd_unsolved,
            waiting.len(),
            first.join(", "),
            txt.kutd_see_log
        ));
    }

    pub(super) fn show_command_line(&mut self) {
        if !self.prefs.show_command_line {
            self.prefs.show_command_line = true;
            self.persist_prefs();
        }
        self.focus_command_line = true;
    }

    fn insert_selection_into_command_line(&mut self) {
        let Some(tab) = self.active_tab() else {
            return;
        };
        let remote = self.active_pane == ActivePane::Remote;
        let (entries, selected) = if remote {
            (&tab.remote_entries, &tab.remote_selected)
        } else {
            (&tab.local_entries, &tab.local_selected)
        };
        let mut sorted: Vec<usize> = selected.iter().copied().collect();
        sorted.sort_unstable();
        let names: Vec<String> = sorted
            .into_iter()
            .filter_map(|i| entries.get(i))
            .map(|e| quote_for_command_line(&e.name, remote))
            .collect();
        if names.is_empty() {
            return;
        }
        if !self.command_line.is_empty() && !self.command_line.ends_with(' ') {
            self.command_line.push(' ');
        }
        self.command_line.push_str(&names.join(" "));
        self.show_command_line();
    }

    pub(super) fn render_command_line(&mut self, ui: &mut egui::Ui, txt: &UiText) {
        let remote = self.active_pane == ActivePane::Remote;
        let Some((tab_id, connected, dir)) = self.active_tab().map(|t| {
            let dir = if remote {
                format!("{}$", shown_name(&t.remote_dir))
            } else {
                format!("{}>", t.local_dir.display())
            };
            (t.id, t.connected, dir)
        }) else {
            return;
        };
        let enabled = !remote || connected;
        let mut run = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new(dir).monospace().small());
            let resp = ui.add_enabled(
                enabled,
                TextEdit::singleline(&mut self.command_line)
                    .id_salt("commander_command_line")
                    .hint_text(txt.act_command_line)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY),
            );
            if std::mem::take(&mut self.focus_command_line) {
                resp.request_focus();
            }
            if resp.has_focus() && !self.command_line_history.is_empty() {
                let step = ui.input(|i| {
                    i32::from(i.key_pressed(Key::ArrowDown)) - i32::from(i.key_pressed(Key::ArrowUp))
                });
                if step != 0 {
                    let len = self.command_line_history.len();
                    let cur = self.command_line_cursor.unwrap_or(len) as i32;
                    let next = (cur + step).clamp(0, len as i32) as usize;
                    self.command_line_cursor = Some(next);
                    self.command_line =
                        self.command_line_history.get(next).cloned().unwrap_or_default();
                }
            }
            run = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        });
        if !run || self.command_line.trim().is_empty() {
            return;
        }
        let command = std::mem::take(&mut self.command_line);
        self.command_line_history.retain(|c| *c != command);
        self.command_line_history.push(command.clone());
        self.command_line_cursor = None;
        if remote {
            self.run_from_command_line(tab_id, true, command);
        } else if let Some(dir) = command
            .trim()
            .strip_prefix("cd ")
            .map(|d| d.trim().trim_matches('"').to_string())
        {
            // `cd` in a child process would have no effect on the panel.
            let target = self
                .active_tab()
                .map(|t| t.local_dir.join(&dir))
                .and_then(|p| std::path::absolute(p).ok());
            match target.filter(|p| p.is_dir()) {
                Some(path) => self.navigate_local(path, true),
                None => self.log_error(format!("cd: {dir}")),
            }
        } else {
            self.run_from_command_line(tab_id, false, command);
        }
    }

    pub(super) fn run_from_command_line(&mut self, tab_id: Uuid, is_remote: bool, command: String) {
        if !self.run_typed_command(tab_id, is_remote, command.clone()) {
            // It can be run once the other one has ended.
            self.command_line = command;
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::messages::CommandPlace;
    use crate::relocate::tests::FakeServer;

    #[test]
    fn natural_order_compares_numbers_by_value() {
        let mut v = vec!["file10", "File2", "file1", "a007", "a7b", "file"];
        v.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(v, ["a007", "a7b", "file", "file1", "File2", "file10"]);
    }

    #[test]
    fn synchronized_browsing_follows_up_down_and_sideways() {
        let r = |old: &str, new: &str, other: &str| {
            local_counterpart(old, new, Path::new(other))
                .map(|p| p.to_string_lossy().replace('\\', "/"))
        };
        assert_eq!(r("/srv/www", "/srv/www/css", "/home/me/site").as_deref(), Some("/home/me/site/css"));
        assert_eq!(r("/srv/www/css", "/srv/www/js", "/site/css").as_deref(), Some("/site/js"));
        assert_eq!(r("/srv/www", "/srv", "/home/me").as_deref(), Some("/home"));

        let l = |old: &str, new: &str, other: &str| {
            remote_counterpart(Path::new(old), Path::new(new), other)
        };
        assert_eq!(l("/w/site", "/w/site/a/b", "/srv/www").as_deref(), Some("/srv/www/a/b"));
        assert_eq!(l("/w/site/a", "/w/site/b", "/srv/a").as_deref(), Some("/srv/b"));
        // The remote panel is already at the root and cannot follow.
        assert_eq!(l("/w/site", "/w", "/"), None);
    }

    #[cfg(windows)]
    #[test]
    fn synchronized_browsing_stops_on_another_drive() {
        let l = |old: &str, new: &str| remote_counterpart(Path::new(old), Path::new(new), "/srv/www");
        assert_eq!(l(r"C:\Site", r"C:\site\Css").as_deref(), Some("/srv/www/Css"));
        assert_eq!(l(r"C:\Site", r"D:\Site"), None);
    }

    /// The whole program without a window, fed with input events.
    pub(in crate::app) struct Headless {
        pub ctx: egui::Context,
        pub app: RustScpApp,
        frame: eframe::Frame,
        /// Texts painted in the last frame and where they are.
        texts: Vec<(String, egui::Rect)>,
        /// What can be seen of each of them.
        clips: Vec<egui::Rect>,
        /// Whether the user works in this program.
        pub focused: bool,
        pub dir: tempfile::TempDir,
    }

    fn collect_texts(shape: &egui::Shape, texts: &mut Vec<(String, egui::Rect)>) {
        match shape {
            egui::Shape::Text(text) => {
                let rect = text.galley.rect.translate(text.pos.to_vec2());
                texts.push((text.galley.text().to_string(), rect));
            }
            egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect_texts(s, texts)),
            _ => {}
        }
    }

    impl Headless {
        /// Connected Commander window with the demo files of the visual audit.
        pub fn new() -> Self {
            crate::isolate_tests();
            let dir = tempfile::tempdir().unwrap();
            let ctx = egui::Context::default();
            let cc = eframe::CreationContext::_new_kittest(ctx.clone());
            // The audit keeps the program away from the settings of the user.
            let mut app = RustScpApp::new(&cc, Some(dir.path().to_path_buf()), None);
            app.audit.as_mut().unwrap().configured_step = Some(2);
            app.audit.as_mut().unwrap().step = 2;
            app.configure_audit_step(2);
            let mut this = Self {
                ctx,
                app,
                frame: eframe::Frame::_new_kittest(),
                texts: Vec::new(),
                clips: Vec::new(),
                focused: true,
                dir,
            };
            for _ in 0..3 {
                this.step(Vec::new());
            }
            this
        }

        pub fn step(&mut self, events: Vec<egui::Event>) {
            self.step_with(egui::Modifiers::NONE, events);
        }

        fn step_with(&mut self, modifiers: egui::Modifiers, events: Vec<egui::Event>) {
            let mut input = egui::RawInput {
                modifiers,
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1280.0, 800.0),
                )),
                focused: self.focused,
                events,
                ..Default::default()
            };
            eframe::App::raw_input_hook(&mut self.app, &self.ctx, &mut input);
            let (app, frame) = (&mut self.app, &mut self.frame);
            let output = self.ctx.run_ui(input, |ui| eframe::App::ui(app, ui, frame));
            self.texts.clear();
            self.clips.clear();
            for clipped in &output.shapes {
                collect_texts(&clipped.shape, &mut self.texts);
                self.clips.resize(self.texts.len(), clipped.clip_rect);
            }
        }

        /// A frame while the window is minimized, when nothing is drawn. Returns whether the
        /// program has asked to be shown again.
        pub fn step_minimized(&mut self) -> bool {
            let mut input = egui::RawInput::default();
            let root = input.viewports.entry(egui::ViewportId::ROOT).or_default();
            (root.minimized, root.occluded) = (Some(true), Some(false));
            let (app, frame) = (&mut self.app, &mut self.frame);
            let output = self.ctx.run_ui(input, |ui| {
                eframe::App::logic(app, &ui.ctx().clone(), frame);
            });
            let commands = &output.viewport_output[&egui::ViewportId::ROOT].commands;
            commands.contains(&egui::ViewportCommand::Minimized(false))
        }

        /// A new dialog needs a few frames to get its size.
        pub fn settle(&mut self) {
            for _ in 0..4 {
                self.step(Vec::new());
            }
        }

        pub fn wait(&mut self, seconds: f64) {
            let end = self.ctx.input(|input| input.time) + seconds;
            while self.ctx.input(|input| input.time) < end {
                self.step(Vec::new());
            }
        }

        /// Until a question that has come up by itself can have been seen. It takes no keys before.
        pub fn wait_until_seen(&mut self) {
            self.wait(0.3);
        }

        /// Clicks the button that is the closest one to another text of the same dialog.
        pub fn click_button(&mut self, label: &str, anchor: &str) {
            self.settle();
            let places = |wanted: &str| -> Vec<egui::Pos2> {
                let found = self.texts.iter().filter(|(text, _)| text == wanted);
                found.map(|(_, rect)| rect.center()).collect()
            };
            let anchor_pos = *places(anchor)
                .first()
                .unwrap_or_else(|| panic!("'{anchor}' is not shown"));
            let button = places(label)
                .into_iter()
                .min_by(|a, b| a.distance(anchor_pos).total_cmp(&b.distance(anchor_pos)))
                .unwrap_or_else(|| panic!("'{label}' is not shown"));
            self.click(button);
        }

        pub fn places_of(&self, text: &str) -> Vec<egui::Pos2> {
            let shown = self.texts.iter().filter(|(shown, _)| shown == text);
            shown.map(|(_, rect)| rect.center()).collect()
        }

        /// Clicks a text that is shown.
        pub fn click_text(&mut self, text: &str) {
            self.settle();
            let (_, rect) = self.texts.iter().find(|(shown, _)| shown == text).expect(text);
            let pos = rect.center();
            self.click(pos);
        }

        pub fn click(&mut self, pos: egui::Pos2) {
            for pressed in [true, false] {
                self.step(vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    },
                ]);
            }
        }

        pub fn press(&mut self, modifiers: egui::Modifiers, key: Key) {
            let event = |pressed| egui::Event::Key {
                key,
                physical_key: None,
                pressed,
                repeat: false,
                modifiers,
            };
            self.step_with(modifiers, vec![event(true), event(false)]);
        }

        /// Takes the place of the backend.
        pub fn detach_backend(
            &mut self,
        ) -> (mpsc::UnboundedSender<AppEvent>, mpsc::UnboundedReceiver<UiCommand>) {
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let (ev_tx, ev_rx) = mpsc::unbounded_channel();
            self.app.cmd_tx = cmd_tx;
            self.app.ev_rx = ev_rx;
            (ev_tx, cmd_rx)
        }

        pub fn open_document(&mut self, content: &str, truncated: bool) {
            let tab_id = self.app.tabs[0].id;
            self.app.multi_editor.open_or_focus_doc(EditorFile {
                tab_id,
                reload: None,
                origin: DocOrigin::Remote(identity("a")),
                path: "/etc/motd".into(),
                content: content.into(),
                encoding: EditorEncoding::Utf8,
                use_crlf: false,
                truncated,
            });
            for _ in 0..4 {
                self.step(Vec::new());
            }
        }

        pub fn document(&self) -> &crate::editor_window::EditorTabDoc {
            &self.app.multi_editor.docs[0]
        }

        pub fn shows(&self, text: &str) -> bool {
            self.texts.iter().any(|(t, _)| t == text)
        }

        pub fn shows_part(&self, text: &str) -> bool {
            self.texts.iter().any(|(t, _)| t.contains(text))
        }

        /// Whether the text is painted in this area and nothing of its height is cut off.
        pub fn is_whole(&self, text: &str, area: egui::Rect) -> bool {
            self.texts.iter().zip(&self.clips).any(|((t, rect), clip)| {
                let seen = clip.intersect(area);
                t == text
                    && area.contains(rect.left_center())
                    && seen.top() <= rect.top()
                    && rect.bottom() <= seen.bottom()
            })
        }

        /// Opens `/etc/motd` of server `a` in the first tab as for an external editor, and closes
        /// the session. Returns the path of the local copy.
        pub fn open_externally(&mut self) -> PathBuf {
            let tab_id = self.app.tabs[0].id;
            let fs = Arc::new(FakeServer::new(&[("/etc/motd", "old")]));
            let _guard = self.app._rt.enter();
            let (events, _) = mpsc::unbounded_channel();
            let manager =
                self.app.edited.open_session(tab_id, &identity("a"), fs.clone(), events);
            let checkout = manager.checkout_for_edit(fs.as_ref(), "/etc/motd");
            let local = self.app._rt.block_on(checkout).unwrap().local_temp_path;
            drop(manager);
            self.app.edited.session_closed(tab_id);
            local
        }

        /// Like [`open_externally`](Self::open_externally), and then changes the local copy.
        pub fn edit_offline(&mut self) -> PathBuf {
            let local = self.open_externally();
            std::fs::write(&local, "changed").unwrap();
            local
        }

        /// Opens a session of server `a` in the tab again, for files in external editors.
        pub fn reconnect_editor(&mut self, tab_id: Uuid) -> Arc<FakeServer> {
            let _guard = self.app._rt.enter();
            let fs = Arc::new(FakeServer::new(&[("/etc/motd", "old")]));
            let (events, _) = mpsc::unbounded_channel();
            self.app.edited.open_session(tab_id, &identity("a"), fs.clone(), events);
            fs
        }

        fn button_held(&self) -> bool {
            self.ctx.input(|i| i.pointer.primary_down())
        }

        fn start_remote_drag(&mut self) {
            // Grabbed by the file name, as people do.
            let row = self.app.remote_geometry.dir_rows[0].0.left_center() + vec2(35.0, 0.0);
            self.step(vec![
                egui::Event::PointerMoved(row),
                egui::Event::PointerButton {
                    pos: row,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: Default::default(),
                },
            ]);
            self.step(vec![egui::Event::PointerMoved(row + vec2(40.0, 5.0))]);
            assert_eq!(self.app.dragging_from, Some(ActivePane::Remote));
            assert_eq!(
                self.app.selected_remote_paths(),
                [self.app.remote_geometry.dir_rows[0].1.clone()]
            );
        }

        /// What the backend answers to `PrepareDragOut`; the demo session has no server.
        fn deliver_contents(&mut self) {
            let _guard = self.app._rt.enter();
            let fs = rscp_core::LocalFileSystem::new(std::env::temp_dir());
            let (events, _) = mpsc::unbounded_channel();
            self.app.drag_out.contents = Some(Arc::new(RemoteDragContents::new(
                Arc::new(fs),
                Vec::new(),
                TransferOptions::default(),
                events,
                self.ctx.clone(),
            )));
        }
    }

    /// Areas of the windows that are open.
    fn windows(ui: &Headless) -> Vec<(&'static str, egui::Rect)> {
        const WINDOWS: &[&str] = &[
            "winscp_leave_site_dialog_v1",
            "winscp_confirm_commands_v1",
            "winscp_login_dialog_v2",
            "winscp_advanced_site_dialog_v2",
            "winscp_copy_confirm_dialog_v2",
            "winscp_find_dialog_v2",
            "winscp_genurl_dialog_v2",
            "winscp_sync_dialog_v2",
            "winscp_properties_dialog_v2",
            "winscp_transfer_options_dialog_v2",
            "winscp_custom_commands_dialog_v1",
            "winscp_console_dialog_v2",
            "winscp_multi_editor_window_v1",
            "winscp_preferences_dialog_v3",
            "winscp_keep_up_to_date_dialog_v1",
            "winscp_foreground_progress_dialog_v1",
            "winscp_overwrite_prompt_dialog_v1",
            "winscp_transfer_report",
            "winscp_saved_queue_question",
            "winscp_left_queues",
            "winscp_power_countdown",
        ];
        let rect = |name: &&'static str| {
            let area = ui.ctx.memory(|memory| memory.area_rect(egui::Id::new(*name)));
            area.map(|area| (*name, area))
        };
        WINDOWS.iter().filter_map(rect).collect()
    }

    #[test]
    fn windows_do_not_grow_by_themselves() {
        let mut growing = Vec::new();
        let mut check = |ui: &mut Headless, what: String| {
            ui.settle();
            ui.settle();
            let before = windows(ui);
            ui.settle();
            for ((name, old), (_, new)) in before.into_iter().zip(windows(ui)) {
                if (old.size() - new.size()).length() > 0.5 {
                    growing.push(format!("{what}, {name}: {:?} {:?}", old.size(), new.size()));
                }
            }
        };
        let mut ui = Headless::new();
        for step in 0..super::super::AUDIT_FILES.len() {
            ui.app.audit.as_mut().unwrap().configured_step = Some(step);
            ui.app.audit.as_mut().unwrap().step = step;
            ui.app.configure_audit_step(step);
            check(&mut ui, format!("picture {}", step + 1));
        }
        let mut ui = Headless::new();
        ui.app.prefs_dialog.open = true;
        for page in PrefsPage::ALL {
            ui.app.prefs_dialog.page = page;
            check(&mut ui, format!("{page:?}"));
        }
        assert!(growing.is_empty(), "{}", growing.join("\n"));
    }

    #[test]
    fn typed_command_is_added() {
        let mut ui = Headless::new();
        let known = ui.app.custom_cmd_store.list().len();
        ui.app.custom_cmds_dialog.open = true;
        ui.app.custom_cmds_dialog.edit_name = "Copy".into();
        ui.app.custom_cmds_dialog.edit_command = "cp ! !.bak".into();
        ui.click_button("Add", "Reset Defaults");
        let commands = ui.app.custom_cmd_store.list();
        assert_eq!(commands.len(), known + 1);
        assert_eq!(commands[known].command, "cp ! !.bak");
        // Now it is for the next one.
        ui.click_button("Add", "Reset Defaults");
        assert_eq!(ui.app.custom_cmd_store.list().len(), known + 1);
        assert!(ui.app.custom_cmds_dialog.edit_name.is_empty());
    }

    #[test]
    fn filter_keeps_the_focus_while_it_is_typed() {
        for is_local in [true, false] {
            let mut ui = Headless::new();
            ui.app.focus_local_filter = is_local;
            ui.app.focus_remote_filter = !is_local;
            ui.settle();
            for letter in ["*", ".", "l", "o", "g"] {
                ui.step(vec![egui::Event::Text(letter.into())]);
                ui.settle();
            }
            let tab = &ui.app.tabs[0];
            let filter = if is_local { &tab.local_filter } else { &tab.remote_filter };
            assert_eq!(filter, "*.log");
            // The clear button goes away with the last letter.
            for _ in 0..5 {
                ui.press(egui::Modifiers::NONE, Key::Backspace);
                ui.settle();
            }
            ui.step(vec![egui::Event::Text("x".into())]);
            let tab = &ui.app.tabs[0];
            let filter = if is_local { &tab.local_filter } else { &tab.remote_filter };
            assert_eq!(filter, "x");
        }
    }

    /// Right click on the ".." row of a panel, which has the menu of the directory.
    fn open_directory_menu(ui: &mut Headless, is_local: bool) {
        ui.settle();
        let mut rows = ui.places_of("..");
        rows.sort_by(|a, b| a.x.total_cmp(&b.x));
        let pos = if is_local { rows[0] } else { *rows.last().unwrap() };
        for pressed in [true, false] {
            ui.step(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Secondary,
                    pressed,
                    modifiers: Default::default(),
                },
            ]);
        }
        ui.settle();
    }

    /// A submenu opens when the pointer comes over its entry, before any click.
    fn hover_text(ui: &mut Headless, text: &str) {
        ui.settle();
        let pos = *ui.places_of(text).first().expect(text);
        ui.step(vec![egui::Event::PointerMoved(pos)]);
        ui.settle();
    }

    #[test]
    fn directory_menu_goes_to_the_root() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        open_directory_menu(&mut ui, false);
        hover_text(&mut ui, "Go To");
        ui.click_text("Root (/)");
        ui.settle();
        assert!(!ui.shows("Refresh"), "the menu stays open");
        let path = sent(&mut commands, |c| match c {
            UiCommand::ListRemote { path, .. } => Some(path),
            _ => None,
        });
        assert_eq!(path.as_deref(), Some("/"));
    }

    #[test]
    fn directory_menu_has_the_entries_of_the_original() {
        for is_local in [true, false] {
            let mut ui = Headless::new();
            open_directory_menu(&mut ui, is_local);
            for entry in [
                "Go To",
                "Refresh",
                "Filter...",
                "Copy Path to Clipboard",
                "New",
                "Paste from Clipboard",
                "Static Custom Commands",
            ] {
                assert!(ui.shows(entry), "{entry} is missing, local panel: {is_local}");
            }
            assert_eq!(ui.shows("Add Path to Bookmarks"), !is_local);
            hover_text(&mut ui, "New");
            ui.click_text("New Directory");
            assert!(ui.app.input_dialog.open);
        }
    }

    #[test]
    fn directory_menu_runs_only_commands_that_take_no_files() {
        let mut ui = Headless::new();
        let command = |name: &str, command: &str| CustomCommand {
            id: Uuid::new_v4(),
            name: name.into(),
            command: command.into(),
            shortcut: String::new(),
            remote: true,
            apply_to_dirs: true,
            show_results: true,
        };
        ui.app.custom_cmd_store.upsert(command("Disk space", "df -h"));
        ui.app.custom_cmd_store.upsert(command("Count lines", "wc -l !"));
        open_directory_menu(&mut ui, false);
        hover_text(&mut ui, "Static Custom Commands");
        assert!(ui.shows("Disk space"));
        assert!(!ui.shows("Count lines"));
    }

    pub(in crate::app) fn identity(host: &str) -> ServerIdentity {
        let config = SessionConfig {
            host: host.into(),
            username: "me".into(),
            ..Default::default()
        };
        ServerIdentity::new(&config, None)
    }

    /// First command of a kind that was sent since the last look; forgets the ones before it.
    pub(in crate::app) fn sent<T>(
        rx: &mut mpsc::UnboundedReceiver<UiCommand>,
        pick: impl Fn(UiCommand) -> Option<T>,
    ) -> Option<T> {
        while let Ok(cmd) = rx.try_recv() {
            if let Some(found) = pick(cmd) {
                return Some(found);
            }
        }
        None
    }

    pub(in crate::app) fn connected(tab_id: Uuid, server: ServerIdentity) -> AppEvent {
        AppEvent::Connected {
            tab_id,
            server,
            title: "title".into(),
            protocol_label: "SFTP".into(),
            remote_pwd: "/start".into(),
            host_display: "host".into(),
            username: "me".into(),
            security_info: None,
            recycle_bin: None,
        }
    }

    fn saves(rx: &mut mpsc::UnboundedReceiver<UiCommand>) -> Vec<EditorSave> {
        let mut found = Vec::new();
        while let Ok(cmd) = rx.try_recv() {
            if let UiCommand::WriteFileFromEditor(save) = cmd {
                found.push(save);
            }
        }
        found
    }

    const TEXT_AREA: egui::Pos2 = egui::pos2(640.0, 420.0);

    #[test]
    fn document_stays_modified_until_the_save_is_confirmed() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        ui.open_document("hello", false);
        ui.click(TEXT_AREA);
        ui.step(vec![egui::Event::Text("X".into())]);
        assert!(ui.document().dirty);

        ui.press(egui::Modifiers::CTRL, Key::S);
        let sent = saves(&mut commands);
        assert_eq!(sent.len(), 1);
        assert!(sent[0].content.contains('X'));
        assert_eq!(sent[0].origin, DocOrigin::Remote(identity("a")));
        ui.step(Vec::new());
        assert!(ui.document().dirty, "sent is not saved");

        // The tab is used for another server now.
        let refused = EditorFailure::OtherServer {
            document: identity("a"),
            session: identity("b"),
        };
        let answer = |save: &EditorSave, result| AppEvent::EditorSaveFinished {
            save_id: save.save_id,
            path: save.path.clone(),
            result,
        };
        let _ = events.send(answer(&sent[0], Err(refused)));
        ui.step(Vec::new());
        assert!(ui.document().dirty);
        let message = ui.app.error_messages.join("\n");
        assert!(message.contains("me@a:22") && message.contains("me@b:22"), "{message}");

        // Someone who goes on typing does not dismiss the message unread.
        ui.press(egui::Modifiers::NONE, Key::Enter);
        assert!(!ui.app.error_messages.is_empty());
        ui.app.error_messages.clear();
        ui.step(Vec::new());

        ui.click(TEXT_AREA);
        ui.press(egui::Modifiers::CTRL, Key::S);
        let sent = saves(&mut commands);
        assert_eq!(sent.len(), 1);
        let _ = events.send(answer(&sent[0], Ok(())));
        ui.step(Vec::new());
        assert!(!ui.document().dirty && ui.app.error_messages.is_empty());
    }

    #[test]
    fn truncated_document_ignores_typing_and_saving() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        ui.open_document("hello", true);
        assert!(ui.shows(UiText::for_lang(Lang::En).ed_truncated_bar));
        ui.click(TEXT_AREA);
        ui.step(vec![egui::Event::Text("X".into())]);
        ui.press(egui::Modifiers::NONE, Key::Backspace);
        ui.step(vec![egui::Event::Paste("Y".into())]);
        ui.press(egui::Modifiers::CTRL, Key::S);
        ui.step(Vec::new());
        assert_eq!(ui.document().content, "hello");
        assert!(!ui.document().dirty);
        assert!(saves(&mut commands).is_empty());
    }

    #[test]
    fn tab_with_unsaved_documents_is_not_closed() {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        ui.app.prefs.confirm_close_open_sessions = false;
        let tabs = ui.app.tabs.len();
        ui.open_document("hello", false);
        ui.app.multi_editor.docs[0].content = "changed".into();
        ui.step(Vec::new());
        ui.app.close_tab(0);
        assert_eq!(ui.app.tabs.len(), tabs);
        assert!(ui.document().confirm_discard);

        ui.app.multi_editor.docs[0].content = "hello".into();
        ui.step(Vec::new());
        ui.app.tabs[0].queue_items.clear();
        ui.app.close_tab(0);
        assert_eq!(ui.app.tabs.len(), tabs - 1);
        assert!(ui.app.multi_editor.docs.is_empty());
    }

    #[test]
    fn moving_several_items_is_one_command() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let tab_id = ui.app.tabs[0].id;
        let items = vec!["/a/x".to_string(), "/a/y".to_string()];
        ui.app.execute_move_remote(tab_id, None, items, "/b/");
        let Ok(UiCommand::RenameRemote { items, .. }) = commands.try_recv() else {
            panic!("RenameRemote expected");
        };
        let expected = [("/a/x", "/b/x"), ("/a/y", "/b/y")];
        assert_eq!(items, expected.map(|(a, b)| (a.to_string(), b.to_string())));
        assert!(commands.try_recv().is_err());
    }

    #[test]
    fn failures_of_keep_up_to_date_do_not_flood_the_message_box() {
        let mut ui = Headless::new();
        let (events, _commands) = ui.detach_backend();
        let tab_id = ui.app.tabs[0].id;
        let logged = ui.app.logs.len();
        let fail = |n: usize| AppEvent::KeepUpToDateError {
            tab_id,
            line: format!("upload {n} failed"),
        };
        for n in 0..20 {
            let _ = events.send(fail(n));
        }
        ui.step(Vec::new());
        assert_eq!(ui.app.error_messages, ["upload 0 failed"]);
        assert_eq!(ui.app.logs.len(), logged + 20);
        assert!(ui.app.logs[logged..].iter().all(|l| l.level == LogLevel::Error));

        // Not again right after the box was closed.
        ui.app.error_messages.clear();
        let _ = events.send(fail(20));
        ui.step(Vec::new());
        assert!(ui.app.error_messages.is_empty());
    }

    #[test]
    fn overwrite_question_offers_only_answers_that_make_sense() {
        use crate::messages::{OverwritePromptKind, OverwritePromptRequest};
        let mut ui = Headless::new();
        let (events, _commands) = ui.detach_backend();
        let mut offered = |kind, dest_unknown| {
            let (tx, mut rx) = tokio::sync::oneshot::channel();
            let _ = events.send(AppEvent::OverwritePrompt(OverwritePromptRequest {
                tab_id: ui.app.tabs[0].id,
                kind,
                query: rscp_core::OverwriteQuery {
                    direction: TransferDirection::Upload,
                    source_path: "/old name".into(),
                    dest_path: "/new name".into(),
                    source_size: 1,
                    dest_size: 2,
                    source_mtime: None,
                    dest_mtime: None,
                    dest_unknown,
                },
                responder: tx,
            }));
            for _ in 0..3 {
                ui.step(Vec::new());
            }
            assert!(rx.try_recv().is_err(), "nothing is overwritten without an answer");
            assert!(ui.shows("/old name") && ui.shows("/new name"));
            let txt = UiText::for_lang(Lang::En);
            assert_eq!(ui.shows(txt.ow_unknown_msg), dest_unknown);
            let answers = [
                txt.ow_btn_overwrite,
                txt.ow_btn_overwrite_all,
                txt.ow_btn_skip,
                txt.ow_btn_skip_all,
                txt.ow_btn_newer,
                txt.ow_btn_resume,
            ]
            .map(|label| ui.shows(label));
            // The transfer was cancelled: the question goes away without an answer.
            drop(rx);
            ui.settle();
            assert!(ui.app.overwrite_prompt.queue.is_empty() && !ui.shows("/old name"));
            answers
        };
        let rename = |many| OverwritePromptKind::Relocate {
            op: RelocateOp::Rename,
            many,
        };
        let transfer = OverwritePromptKind::Transfer;
        assert_eq!(offered(transfer, false), [true; 6]);
        // The core does all that needs nothing from the target.
        assert_eq!(offered(transfer, true), [true, true, true, true, false, false]);
        assert_eq!(offered(rename(true), false), [true, true, true, true, false, false]);
        assert_eq!(offered(rename(false), false), [true, false, true, false, false, false]);
        let save_as = OverwritePromptKind::SaveAs;
        assert_eq!(offered(save_as, false), [true, false, false, false, false, false]);
    }

    #[test]
    fn unsolved_failures_of_keep_up_to_date_are_summed_up_later() {
        let mut ui = Headless::new();
        let (events, _commands) = ui.detach_backend();
        let tab_id = ui.app.tabs[0].id;
        let fail = |name: &str| AppEvent::KeepUpToDateError {
            tab_id,
            line: format!("[KeepUpToDate] Error uploading {name}: refused"),
        };
        let inform = |text: &str| AppEvent::KeepUpToDateLog {
            tab_id,
            line: format!("[KeepUpToDate] {text}"),
        };
        let _ = events.send(fail("first"));
        ui.step(Vec::new());
        assert_eq!(ui.app.error_messages.len(), 1);
        ui.app.error_messages.clear();

        for n in 0..8 {
            let _ = events.send(fail(&format!("dir/f{n}")));
        }
        let _ = events.send(inform("Uploaded dir/f1 (3 bytes) after an earlier failure"));
        let _ = events.send(inform("Tried again, but there was still an error uploading dir/f2: no"));
        ui.step(Vec::new());
        assert!(ui.app.error_messages.is_empty());

        // The quiet time is over.
        ui.app.watch_errors.shown = None;
        ui.step(Vec::new());
        let [message] = &ui.app.error_messages[..] else {
            panic!("one message expected: {:?}", ui.app.error_messages);
        };
        let names = "7 (dir/f0, dir/f2, dir/f3, dir/f4, dir/f5, ...)";
        assert!(message.contains(names), "{message}");

        ui.app.error_messages.clear();
        ui.app.watch_errors.shown = None;
        ui.step(Vec::new());
        assert!(ui.app.error_messages.is_empty(), "told only once");
    }

    #[test]
    fn failure_of_keep_up_to_date_is_solved_only_by_its_own_success() {
        let (tab, other) = (Uuid::new_v4(), Uuid::new_v4());
        let solves = |failed: &str, tab_id: Uuid, line: &str| {
            let mut errors = WatchErrors::default();
            errors.postpone(tab, &format!("[KeepUpToDate] Error {failed}: Permission denied: x"));
            errors.solve(tab_id, &format!("[KeepUpToDate] {line}"));
            errors.waiting.is_empty()
        };
        for (failed, line) in [
            ("uploading a.txt", "Uploaded a.txt (3 bytes)"),
            ("uploading a.txt", "Changed time of remote a.txt"),
            ("uploading a.txt", "Initial sync finished: 1 uploaded, 0 deleted, 0 dirs created"),
            ("deleting remote a", "Deleted remote a"),
            ("creating dir a", "Created remote directory a"),
            (r"reading local directory C:\a", r"Local directory C:\a is available again"),
        ] {
            assert!(solves(failed, tab, line), "{line}");
            assert!(!solves(failed, other, line), "another session: {line}");
        }
        for (failed, line) in [
            ("uploading a.txt", "Uploaded data.txt (3 bytes)"),
            ("uploading a.txt", "Uploaded a.txt.bak (3 bytes)"),
            ("uploading a", "Deleted remote a"),
            ("deleting remote a", "Deleted remote a/b"),
            ("creating dir a", "Created remote directory a/b"),
            ("uploading a.txt", "Tried again, but there was still an error uploading a.txt: x"),
            ("uploading a.txt", "Initial sync is not complete: 1 uploaded"),
        ] {
            assert!(!solves(failed, tab, line), "{failed} / {line}");
        }
    }

    #[test]
    fn shift_delete_deletes_permanently_and_says_so() {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let shift_delete = |ui: &mut Headless| {
            ui.app.delete_confirm.open = false;
            ui.app.pending_delete = None;
            ui.step_with(egui::Modifiers::SHIFT, vec![egui::Event::Cut]);
            ui.settle();
        };
        ui.app.active_pane = ActivePane::Local;

        // Ctrl+X gives the same event.
        ui.step_with(egui::Modifiers::CTRL, vec![egui::Event::Cut]);
        assert!(!ui.app.delete_confirm.open);

        shift_delete(&mut ui);
        assert!(ui.app.pending_delete.as_ref().is_some_and(|p| !p.use_trash && !p.is_remote));
        assert!(ui.shows(txt.delete_warn_local) && !ui.shows(txt.delete_warn_recycle));

        ui.app.delete_confirm.open = false;
        ui.press(egui::Modifiers::NONE, Key::Delete);
        ui.settle();
        assert!(ui.app.pending_delete.as_ref().is_some_and(|p| p.use_trash));
        assert!(ui.shows(txt.delete_warn_recycle) && !ui.shows(txt.delete_warn_local));

        // Like Shift+F8 it does the opposite of the preferences.
        ui.app.prefs.use_recycle_bin = false;
        shift_delete(&mut ui);
        assert!(ui.shows(txt.delete_warn_recycle));

        ui.app.active_pane = ActivePane::Remote;
        shift_delete(&mut ui);
        assert!(ui.app.pending_delete.as_ref().is_some_and(|p| p.is_remote));
        assert!(ui.shows(txt.delete_warn_remote));

        // Not in a dialog, and not later either.
        ui.app.about_open = true;
        shift_delete(&mut ui);
        ui.app.about_open = false;
        ui.settle();
        assert!(!ui.app.delete_confirm.open && ui.app.pending_delete.is_none());
    }

    #[test]
    fn command_for_files_does_not_run_without_files() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let command = |template: &str, remote: bool| CustomCommand {
            id: Uuid::new_v4(),
            name: "mine".into(),
            command: template.into(),
            shortcut: "Ctrl+Alt+K".into(),
            remote,
            apply_to_dirs: true,
            show_results: false,
        };
        let run = |cmd| match cmd {
            UiCommand::RunCommands { commands, .. } => Some(commands.join("\n")),
            _ => None,
        };
        for remote in [true, false] {
            ui.app.run_custom_command(command("rm -rf !", remote));
            let line = sent(&mut commands, run).expect("a file is selected");
            assert!(line.contains("server.rs"), "{line}");
            ui.app.command_runs.clear();
        }
        ui.app.tabs[0].remote_selected.clear();
        ui.app.tabs[0].local_selected.clear();
        for remote in [true, false] {
            for template in ["rm -rf !", "rm -rf !&", "echo !!; rm !.bak", "x !?Name?! !"] {
                ui.app.run_custom_command(command(template, remote));
                assert!(sent(&mut commands, run).is_none(), "{template}");
                assert_eq!(ui.app.error_messages.len(), 1);
                assert!(!ui.app.custom_cmd_prompt.open);
                ui.app.error_messages.clear();
            }
            for template in ["ls !/", "echo !!", "uptime"] {
                ui.app.run_custom_command(command(template, remote));
                assert!(sent(&mut commands, run).is_some(), "{template}");
                assert!(ui.app.error_messages.is_empty());
                ui.app.command_runs.clear();
            }
        }

        ui.app.custom_cmd_store.upsert(command("rm -rf !&", true));
        ui.press(egui::Modifiers::CTRL | egui::Modifiers::ALT, Key::K);
        assert!(sent(&mut commands, run).is_none());
        assert_eq!(ui.app.error_messages.len(), 1);
    }

    #[test]
    fn settings_from_the_copy_dialog_are_for_that_transfer_only() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let options = |cmd| match cmd {
            UiCommand::Download { options, .. } => Some((true, options)),
            UiCommand::ForegroundTransfer { options, .. } => Some((false, options)),
            _ => None,
        };
        for (background, save) in [(true, false), (false, false), (true, true)] {
            ui.app.trigger_transfer_or_move(false, true);
            assert!(ui.app.pending_transfer.as_ref().unwrap().options.mask.is_empty());
            ui.app.copy_confirm.open_transfer_settings = true;
            ui.settle();
            let dialog = &ui.app.transfer_opts_dialog;
            assert!(dialog.open && dialog.for_transfer);
            let pending = ui.app.pending_transfer.as_mut().unwrap();
            pending.options.mask = FileMask::parse("*.zip");
            ui.app.copy_confirm.background = background;
            ui.app.copy_confirm.save_settings = save;
            ui.settle();
            assert!(ui.shows_part("*.zip"));
            ui.app.transfer_opts_dialog.open = false;
            ui.click_button(txt.btn_ok, txt.copy_save_settings);

            let (in_background, used) = sent(&mut commands, options).expect("transfer");
            assert_eq!(in_background, background);
            assert_eq!(used.mask.raw, "*.zip");
            assert_eq!(used.overwrite, OverwritePolicy::Ask, "as the preferences say");
            assert_eq!(ui.app.transfer_options.mask.is_empty(), !save);
            ui.app.fg_progress.open = false;
        }
    }

    /// Lets a panel of the first tab show these files, and makes it the active one.
    fn show_files(ui: &mut Headless, pane: ActivePane, names: &[&str]) {
        let entry = |name: &&str| RemoteEntry {
            name: name.to_string(),
            full_path: format!("/dir/{name}"),
            kind: EntryKind::File,
            size: 1,
            modified: None,
            permissions: None,
            owner: None,
            group: None,
            symlink_target: None,
            time_precision: Default::default(),
        };
        let entries = names.iter().map(entry).collect();
        let tab = &mut ui.app.tabs[0];
        match pane {
            ActivePane::Local => {
                tab.local_entries = entries;
                tab.local_selected.clear();
                tab.local_anchor = None;
            }
            ActivePane::Remote => {
                tab.remote_entries = entries;
                tab.remote_selected.clear();
                tab.remote_anchor = None;
            }
        }
        ui.app.active_pane = pane;
    }

    fn filter_of(ui: &mut Headless, pane: ActivePane) -> &mut String {
        let tab = &mut ui.app.tabs[0];
        match pane {
            ActivePane::Local => &mut tab.local_filter,
            ActivePane::Remote => &mut tab.remote_filter,
        }
    }

    fn selected_names(ui: &Headless, pane: ActivePane) -> Vec<&str> {
        let tab = &ui.app.tabs[0];
        let (entries, selected) = match pane {
            ActivePane::Local => (&tab.local_entries, &tab.local_selected),
            ActivePane::Remote => (&tab.remote_entries, &tab.remote_selected),
        };
        let mut sorted: Vec<usize> = selected.iter().copied().collect();
        sorted.sort_unstable();
        sorted.into_iter().map(|i| entries[i].name.as_str()).collect()
    }

    /// What the program asks about before deleting it.
    fn asked_to_delete(ui: &mut Headless) -> Vec<String> {
        ui.press(egui::Modifiers::NONE, Key::F8);
        ui.app.delete_confirm.open = false;
        let pending = ui.app.pending_delete.take();
        let items = pending.map(|pending| pending.items).unwrap_or_default();
        items.into_iter().map(|(path, _)| path).collect()
    }

    const PANES: [ActivePane; 2] = [ActivePane::Local, ActivePane::Remote];

    #[test]
    fn filter_takes_hidden_files_out_of_the_selection() {
        for pane in PANES {
            let mut ui = Headless::new();
            let _backend = ui.detach_backend();
            show_files(&mut ui, pane, &["a.log", "b.txt", "c.log"]);
            ui.press(egui::Modifiers::CTRL, Key::A);
            assert_eq!(selected_names(&ui, pane), ["a.log", "b.txt", "c.log"]);
            match pane {
                ActivePane::Local => ui.app.focus_local_filter = true,
                ActivePane::Remote => ui.app.focus_remote_filter = true,
            }
            ui.settle();
            for letter in ["*", ".", "l", "o", "g"] {
                ui.step(vec![egui::Event::Text(letter.into())]);
            }
            // Leaves the field.
            ui.press(egui::Modifiers::NONE, Key::Enter);
            ui.settle();
            assert_eq!(filter_of(&mut ui, pane), "*.log");
            assert_eq!(asked_to_delete(&mut ui), ["/dir/a.log", "/dir/c.log"]);

            filter_of(&mut ui, pane).clear();
            ui.settle();
            assert_eq!(selected_names(&ui, pane), ["a.log", "c.log"], "it does not come back");
        }
    }

    #[test]
    fn hiding_files_takes_them_out_of_the_selection() {
        for pane in PANES {
            let mut ui = Headless::new();
            let _backend = ui.detach_backend();
            show_files(&mut ui, pane, &[".secret", "b.txt"]);
            ui.press(egui::Modifiers::CTRL, Key::A);
            assert_eq!(selected_names(&ui, pane), [".secret", "b.txt"]);
            ui.press(egui::Modifiers::CTRL | egui::Modifiers::ALT, Key::H);
            assert!(!ui.app.prefs.show_hidden_files);
            ui.press(egui::Modifiers::NONE, Key::F5);
            let items = &ui.app.pending_transfer.as_ref().expect("transfer").items;
            let names: Vec<_> = items.iter().map(|item| item.name.as_str()).collect();
            assert_eq!(names, ["b.txt"]);
        }
    }

    #[test]
    fn mask_extension_and_comparison_select_only_what_is_shown() {
        for pane in PANES {
            let mut ui = Headless::new();
            let _backend = ui.detach_backend();
            ui.app.prefs.show_hidden_files = false;
            show_files(&mut ui, pane, &["a.log", ".b.log", "c.txt", "d.log", "old.log"]);
            *filter_of(&mut ui, pane) = "*.log | old*".into();
            ui.app.apply_select_mask("*.*", true, true);
            assert_eq!(selected_names(&ui, pane), ["a.log", "d.log"]);
            ui.app.apply_select_mask("d*", false, true);
            assert_eq!(selected_names(&ui, pane), ["a.log"]);
            ui.app.select_same_ext_active(true);
            assert_eq!(selected_names(&ui, pane), ["a.log", "d.log"]);
        }

        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        ui.app.prefs.show_hidden_files = false;
        show_files(&mut ui, ActivePane::Local, &["both.txt", "mine.log", "mine.txt", ".mine.log"]);
        show_files(&mut ui, ActivePane::Remote, &["both.txt", "theirs.log", "theirs.txt"]);
        ui.app.tabs[0].remote_filter = "*.log".into();
        ui.app.compare_directories();
        // The filter of the other side does not make a file a new one.
        assert_eq!(selected_names(&ui, ActivePane::Local), ["mine.log", "mine.txt"]);
        assert_eq!(selected_names(&ui, ActivePane::Remote), ["theirs.log"]);
        assert!(ui.app.logs.last().unwrap().message.contains("2 more are not shown"));
    }

    #[test]
    fn new_listing_does_not_bring_hidden_files_back() {
        for pane in PANES {
            let mut ui = Headless::new();
            let (events, _commands) = ui.detach_backend();
            show_files(&mut ui, pane, &["a.log", "b.log"]);
            *filter_of(&mut ui, pane) = "*<10".into();
            ui.settle();
            ui.press(egui::Modifiers::CTRL, Key::A);
            assert_eq!(selected_names(&ui, pane), ["a.log", "b.log"]);
            let tab = &ui.app.tabs[0];
            let tab_id = tab.id;
            let mut entries = match pane {
                ActivePane::Local => tab.local_entries.clone(),
                ActivePane::Remote => tab.remote_entries.clone(),
            };
            // It has grown, so the filter leaves it out from now on.
            entries[0].size = 100;
            let _ = events.send(match pane {
                ActivePane::Local => AppEvent::LocalListing {
                    tab_id,
                    path: tab.local_dir.clone(),
                    entries,
                },
                ActivePane::Remote => AppEvent::RemoteListing {
                    tab_id,
                    path: tab.remote_dir.clone(),
                    entries,
                },
            });
            assert_eq!(asked_to_delete(&mut ui), ["/dir/b.log"]);
        }
    }

    #[test]
    fn shift_click_works_after_the_anchor_was_filtered_out() {
        for pane in PANES {
            let mut ui = Headless::new();
            let _backend = ui.detach_backend();
            show_files(&mut ui, pane, &["first.log", "second.txt", "third.log"]);
            ui.click_text("second.txt");
            assert_eq!(selected_names(&ui, pane), ["second.txt"]);
            *filter_of(&mut ui, pane) = "*.log".into();
            ui.settle();
            assert!(selected_names(&ui, pane).is_empty());
            let pos = ui.places_of("first.log")[0];
            for pressed in [true, false] {
                let button = egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::SHIFT,
                };
                ui.step_with(
                    egui::Modifiers::SHIFT,
                    vec![egui::Event::PointerMoved(pos), button],
                );
            }
            assert_eq!(selected_names(&ui, pane), ["first.log"]);
        }
    }

    #[test]
    fn explorer_view_always_works_on_the_server() {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        let new_dir = |ui: &mut Headless| {
            ui.press(egui::Modifiers::NONE, Key::F7);
            let is_remote = ui.app.input_dialog.kind == PromptKind::MkdirRemote;
            assert!(ui.app.input_dialog.open && is_remote);
            ui.app.input_dialog.open = false;
            ui.settle();
        };
        // As it is read from the file, or chosen in the Preferences.
        ui.app.active_pane = ActivePane::Local;
        ui.app.prefs.view_mode = ViewMode::Explorer;
        new_dir(&mut ui);
        // As in the menu, which has commands for the local panel as well.
        ui.app.active_pane = ActivePane::Local;
        ui.app.go_parent_active();
        new_dir(&mut ui);
    }

    #[test]
    fn explorer_view_without_a_session_creates_nothing() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        ui.app.tabs[0].connected = false;
        ui.app.active_pane = ActivePane::Local;
        ui.app.prefs.view_mode = ViewMode::Explorer;
        ui.settle();
        ui.press(egui::Modifiers::NONE, Key::F7);
        assert!(!ui.app.input_dialog.open);
        let is_new = |cmd| {
            let is_new =
                matches!(cmd, UiCommand::MkdirLocal { .. } | UiCommand::MkdirRemote { .. });
            is_new.then_some(())
        };
        assert!(sent(&mut commands, is_new).is_none());
    }

    #[test]
    fn local_files_are_deleted_by_one_command() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        ui.app.prefs.confirm_delete = false;
        show_files(&mut ui, ActivePane::Local, &["a", "b", "c"]);
        ui.app.tabs[0].local_entries[1].kind = EntryKind::Directory;
        ui.press(egui::Modifiers::CTRL, Key::A);
        ui.press(egui::Modifiers::NONE, Key::F8);
        let deleted = |cmd| match cmd {
            UiCommand::DeleteLocal { items, .. } => Some(items),
            _ => None,
        };
        let expected = [("/dir/a", false), ("/dir/b", true), ("/dir/c", false)];
        let expected = expected.map(|(path, is_dir)| (PathBuf::from(path), is_dir));
        assert_eq!(sent(&mut commands, deleted), Some(expected.into()));
        assert_eq!(sent(&mut commands, deleted), None);
    }

    /// On Windows a junction, which does not need any privileges.
    pub(in crate::app) fn link_dir(target: &Path, link: &Path) {
        #[cfg(windows)]
        {
            let made = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .args([link, target])
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    #[test]
    fn link_is_transferred_as_what_it_leads_to() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        ui.app.prefs.confirm_copy = false;
        let (dir, link) = (ui.dir.path().join("data"), ui.dir.path().join("current"));
        std::fs::create_dir(&dir).unwrap();
        link_dir(&dir, &link);
        show_files(&mut ui, ActivePane::Local, &["current", "file"]);
        let entry = &mut ui.app.tabs[0].local_entries[0];
        entry.kind = EntryKind::Symlink;
        entry.full_path = link.to_string_lossy().into_owned();
        ui.app.select_all_active(UiText::for_lang(Lang::En));
        ui.app.trigger_transfer_selected();
        let uploaded = |cmd| match cmd {
            UiCommand::Upload { is_dir, .. } => Some(is_dir),
            _ => None,
        };
        assert_eq!(sent(&mut commands, uploaded), Some(true), "the directory");
        assert_eq!(sent(&mut commands, uploaded), Some(false), "the file");

        // Where a link of the server leads to is not known here.
        show_files(&mut ui, ActivePane::Remote, &["current", "file"]);
        ui.app.tabs[0].remote_entries[0].kind = EntryKind::Symlink;
        for is_background in [true, false] {
            ui.app.prefs.transfer_in_background_default = is_background;
            for (index, expected) in [(0, true), (1, false)] {
                ui.app.fg_progress.open = false;
                ui.app.tabs[0].remote_selected = HashSet::from([index]);
                ui.app.trigger_transfer_selected();
                let downloaded = |cmd| match cmd {
                    UiCommand::Download { is_link, is_dir, .. } if is_background => {
                        Some((is_link, is_dir))
                    }
                    UiCommand::ForegroundTransfer { is_link, is_dir, .. } if !is_background => {
                        Some((is_link, is_dir))
                    }
                    _ => None,
                };
                assert_eq!(sent(&mut commands, downloaded), Some((expected, false)));
            }
        }
        // Deleting is about the link itself.
        ui.app.prefs.confirm_delete = false;
        ui.app.tabs[0].remote_selected = HashSet::from([0]);
        ui.app.trigger_delete_selected(ActivePane::Remote);
        let deleted = sent(&mut commands, |cmd| match cmd {
            UiCommand::DeleteRemote { items, .. } => Some(items),
            _ => None,
        });
        assert_eq!(deleted, Some(vec![("/dir/current".to_string(), false)]));
    }

    #[test]
    fn one_action_is_one_batch() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        ui.app.tabs[0].remote_selected = HashSet::from([4, 5]);
        let mut batches = Vec::new();
        for _ in 0..2 {
            ui.app.prefs.confirm_copy = false;
            ui.app.trigger_transfer_selected();
            let batch = |cmd| match cmd {
                UiCommand::Download { batch, .. } => Some(batch),
                _ => None,
            };
            let (a, b) = (sent(&mut commands, batch), sent(&mut commands, batch));
            batches.push((a.expect("first file"), b.expect("second file")));
        }
        // What is answered for one is known to the other.
        let answer = |batch: &TransferBatch| batch.hooks().sticky_overwrite.unwrap();
        let [(a, b), (other, _)] = &batches[..] else {
            unreachable!();
        };
        *answer(a).lock().unwrap() = Some(OverwritePolicy::Overwrite);
        assert_eq!(*answer(b).lock().unwrap(), Some(OverwritePolicy::Overwrite));
        assert_eq!(*answer(other).lock().unwrap(), None);
    }

    #[test]
    fn checklist_is_forgotten_in_other_directories_and_on_another_server() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let tab_id = ui.app.tabs[0].id;
        ui.app.sync_dialog.clear();
        ui.app.open_sync_dialog();
        let mut preview = |ui: &mut Headless| {
            ui.click_button(txt.sync_preview, txt.sync_file_mask);
            let request = sent(&mut commands, |cmd| match cmd {
                UiCommand::SyncPreview { id, scope, .. } => Some((id, scope)),
                _ => None,
            });
            request.expect("comparison")
        };
        let ready = |id, host: &str| AppEvent::SyncChecklistReady {
            id,
            server: identity(host),
            found: Default::default(),
        };

        let (id, scope) = preview(&mut ui);
        assert_eq!(scope.local_root, ui.app.tabs[0].local_dir);
        assert_eq!(scope.remote_root, ui.app.tabs[0].remote_dir);
        // The panel goes elsewhere before the answer comes.
        ui.app.tabs[0].remote_dir = "/elsewhere".into();
        ui.step(Vec::new());
        let _ = events.send(ready(id, "a"));
        ui.step(Vec::new());
        assert!(ui.app.sync_dialog.checklist.is_none());

        let (id, _) = preview(&mut ui);
        let _ = events.send(ready(id, "a"));
        ui.step(Vec::new());
        let list = ui.app.sync_dialog.checklist.as_ref().unwrap();
        assert_eq!(list.scope.remote_root, "/elsewhere");
        ui.app.tabs[0].local_dir.push("sub");
        ui.step(Vec::new());
        assert!(ui.app.sync_dialog.checklist.is_none());

        // The other server starts in the same directory.
        ui.app.tabs[0].remote_dir = "/start".into();
        ui.step(Vec::new());
        let (id, _) = preview(&mut ui);
        let _ = events.send(ready(id, "a"));
        let _ = events.send(connected(tab_id, identity("a")));
        ui.step(Vec::new());
        assert!(ui.app.sync_dialog.checklist.is_some());
        let _ = events.send(connected(tab_id, identity("b")));
        ui.step(Vec::new());
        assert!(ui.app.sync_dialog.checklist.is_none());
    }

    #[test]
    fn running_synchronization_is_shown_and_can_be_stopped() {
        use crate::messages::SyncEnd;
        use rscp_core::sync::{UndoneReason, UndoneSyncItem};
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let tab_id = ui.app.tabs[0].id;
        let execute = |cmd| match cmd {
            UiCommand::SyncExecute { id, run, items, .. } => Some((id, run, items)),
            _ => None,
        };
        let stop = |cmd| match cmd {
            UiCommand::SyncStop { id } => Some(id),
            _ => None,
        };
        let is_preview = |cmd| matches!(cmd, UiCommand::SyncPreview { .. }).then_some(());

        ui.app.open_sync_dialog();
        ui.click_button(txt.sync_execute, txt.sync_preview);
        let (id, run, items) = sent(&mut commands, execute).expect("the checklist of the demo");
        ui.settle();
        assert!(ui.shows(txt.sync_running));
        // Nothing of it can be changed now.
        let direction = ui.app.sync_dialog.direction;
        ui.click_button(txt.sync_dir_local, txt.sync_direction);
        assert_eq!(ui.app.sync_dialog.direction, direction);
        for button in [txt.sync_preview, txt.sync_execute] {
            ui.click_button(button, txt.sync_preview);
        }
        while let Ok(cmd) = commands.try_recv() {
            assert!(is_preview(cmd).is_none());
        }
        let path = r"C:\Projects\rustscp-web\Cargo.toml";
        let progress = || SyncProgress {
            item: Some(SyncItemStart {
                number: 2,
                total: 3,
                kind: SyncActionKind::UploadUpdate,
                is_dir: false,
                path: path.into(),
            }),
            bytes: Some((1024, 4096)),
            ..Default::default()
        };
        let _ = events.send(AppEvent::SyncProgress {
            id,
            progress: progress(),
        });
        ui.settle();
        let count = format!("{} 2 {} 3", txt.sync_item, txt.sync_of);
        let bytes = format!("{} / {}", format_size(1024), format_size(4096));
        assert!(ui.shows(&count) && ui.shows(path) && ui.shows_part(&bytes));

        // Neither closing the dialog nor going elsewhere stops it.
        ui.app.sync_dialog.open = false;
        ui.settle();
        ui.app.tabs[0].remote_dir = "/elsewhere".into();
        ui.app.open_sync_dialog();
        ui.settle();
        let (local, remote) = (run.scope.local_root.display(), run.scope.remote_root.clone());
        let place = format!("{}: {local}  |  {}: {remote}", txt.menu_local, txt.menu_remote);
        assert!(ui.shows(&count) && ui.shows(&place));
        assert!(sent(&mut commands, stop).is_none());
        ui.app.disconnect_tab_by_id(tab_id);
        ui.settle();
        assert!(ui.shows(txt.end_sync), "asks first");
        ui.click_button(txt.btn_no, txt.end_ask_disconnect);

        ui.click_button(txt.act_stop, txt.sync_preview);
        assert_eq!(sent(&mut commands, stop), Some(id));
        let _ = events.send(AppEvent::SyncProgress {
            id,
            progress: progress(),
        });
        ui.settle();
        let places = ui.texts.iter().filter(|(text, _)| text == txt.sync_stopping);
        let places: Vec<_> = places.map(|(_, rect)| rect.center()).collect();
        assert_eq!(places.len(), 2, "the button and the status");
        for place in places {
            ui.click(place);
        }
        assert_eq!(sent(&mut commands, stop), None, "once is enough");

        let left = [(1, path, true), (2, "not begun", false)].map(|(n, path, half_written)| {
            UndoneSyncItem {
                item: items[n].clone(),
                path: path.into(),
                reason: UndoneReason::NotReached,
                half_written,
            }
        });
        let _ = events.send(AppEvent::SyncFinished {
            id,
            run: Box::new(run),
            summary: Default::default(),
            undone: left.into(),
            end: SyncEnd::Cancelled,
            rest: Default::default(),
        });
        ui.settle();
        assert!(ui.shows_part(txt.sync_stopped) && !ui.shows(txt.sync_stopping));
        // The file that was just being written is named, with its side and with what to do.
        let target = join_remote_path(&remote, &items[1].relative_path);
        assert!(ui.shows(path) && ui.shows(&format!("{}: {target}", txt.inc_remote)));
        assert!(ui.shows(txt.inc_hint) && !ui.shows("not begun"));
        assert!(ui.shows(&format!("{} {} 1.", txt.sync_stopped, txt.rp_not_begun)));
        assert!(ui.app.reports.len() == 1 && ui.app.error_messages.is_empty());
        ui.app.reports.clear();
        ui.settle();
        let marks = ui.texts.iter().filter(|(text, _)| text == txt.inc_remote).count();
        assert_eq!(marks, 1, "only that one is marked in the list");
        // What is left can be executed, still in its own directories.
        ui.click_button(txt.sync_execute, txt.sync_preview);
        let (_, run, left) = sent(&mut commands, execute).expect("the rest");
        assert_eq!(run.scope.remote_root, remote);
        let paths: Vec<_> = left.iter().map(|item| &item.relative_path).collect();
        assert_eq!(paths, [&items[1].relative_path, &items[2].relative_path]);
    }

    #[test]
    fn files_that_the_comparison_leaves_out_are_named() {
        use rscp_core::{IncompleteFile, IncompleteSide, SyncComparison};
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        ui.app.sync_dialog.clear();
        ui.app.open_sync_dialog();
        ui.click_button(txt.sync_preview, txt.sync_file_mask);
        let preview = |cmd| match cmd {
            UiCommand::SyncPreview { id, .. } => Some(id),
            _ => None,
        };
        let id = sent(&mut commands, preview).expect("comparison");
        assert!(!ui.shows(txt.sync_left_out));
        let file = |name: &str, side| IncompleteFile {
            relative_path: name.into(),
            side,
        };
        // There is nothing else to be done.
        let _ = events.send(AppEvent::SyncChecklistReady {
            id,
            server: identity("a"),
            found: SyncComparison {
                checklist: Vec::new(),
                incomplete: vec![
                    file("sub/up.bin", IncompleteSide::Remote),
                    file("down.bin", IncompleteSide::Local),
                ],
            },
        });
        ui.settle();
        assert!(ui.shows(txt.sync_left_out));
        for (side, name, direction) in [
            (txt.inc_remote, "sub/up.bin", txt.sync_dir_remote),
            (txt.inc_local, "down.bin", txt.sync_dir_local),
        ] {
            let line = format!("{side}: {name}. {} {direction}", txt.sync_direction);
            assert!(ui.shows(&line), "{line}");
        }
    }

    #[test]
    fn comparison_can_be_stopped() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let preview = |cmd| match cmd {
            UiCommand::SyncPreview { id, .. } => Some(id),
            _ => None,
        };
        let stop = |cmd| match cmd {
            UiCommand::SyncStop { id } => Some(id),
            _ => None,
        };
        ui.app.sync_dialog.clear();
        ui.app.open_sync_dialog();
        ui.click_button(txt.sync_preview, txt.sync_file_mask);
        let id = sent(&mut commands, preview).expect("comparison");
        let progress = SyncProgress {
            dir: Some(ScannedDir::Remote("/a/deep/directory".into())),
            ..Default::default()
        };
        let _ = events.send(AppEvent::SyncProgress { id, progress });
        ui.settle();
        assert!(ui.shows(txt.sync_scanning) && ui.shows("/a/deep/directory"));
        ui.click_button(txt.act_stop, txt.sync_preview);
        assert_eq!(sent(&mut commands, stop), Some(id));
        let _ = events.send(AppEvent::SyncFailed {
            id,
            failure: SyncFailure::Stopped,
        });
        ui.settle();
        assert!(ui.shows(txt.sync_compare_stopped) && !ui.shows("/a/deep/directory"));
        assert!(ui.app.sync_dialog.checklist.is_none() && ui.app.error_messages.is_empty());

        // Nobody needs the result once the panels are elsewhere.
        ui.click_button(txt.sync_preview, txt.sync_file_mask);
        let id = sent(&mut commands, preview).expect("comparison");
        ui.app.tabs[0].remote_dir = "/elsewhere".into();
        ui.settle();
        assert_eq!(sent(&mut commands, stop), Some(id));

        // An error of the program does not leave it running for ever.
        ui.click_button(txt.sync_preview, txt.sync_file_mask);
        let id = sent(&mut commands, preview).expect("comparison");
        let _ = events.send(AppEvent::SyncFailed {
            id,
            failure: SyncFailure::Aborted,
        });
        ui.settle();
        assert_eq!(ui.app.error_messages.len(), 1);
        ui.app.error_messages.clear();
        ui.click_button(txt.sync_preview, txt.sync_file_mask);
        assert!(sent(&mut commands, preview).is_some());
    }

    /// Server of a command that changes or copies something.
    fn server_of_change(cmd: UiCommand) -> Option<Option<ServerIdentity>> {
        match cmd {
            UiCommand::DeleteRemote { server, .. }
            | UiCommand::MkdirRemote { server, .. }
            | UiCommand::RenameRemote { server, .. }
            | UiCommand::DuplicateRemote { server, .. }
            | UiCommand::CreateSymlink { server, .. }
            | UiCommand::CreateRemoteFile { server, .. }
            | UiCommand::Download { server, .. }
            | UiCommand::RunCommands {
                place: CommandPlace::Remote { server, .. },
                ..
            }
            | UiCommand::ChmodRecursive { server, .. } => Some(server),
            _ => None,
        }
    }

    #[test]
    fn answer_after_a_login_elsewhere_does_nothing_there() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let tab_id = ui.app.tabs[0].id;
        let entries = ui.app.tabs[0].remote_entries.clone();
        let remote = ActivePane::Remote;
        let found = entries[5].clone();
        let command = CustomCommand {
            id: Uuid::new_v4(),
            name: "mine".into(),
            command: "echo !?Name?x!".into(),
            shortcut: String::new(),
            remote: true,
            apply_to_dirs: true,
            show_results: false,
        };
        let value = |ui: &mut Headless, text: &str| ui.app.input_dialog.value = text.into();
        let (ok, cancel) = (txt.btn_ok, txt.btn_cancel);
        type Question<'a> = (&'a str, &'a dyn Fn(&mut Headless), &'a str, &'a str);
        let questions: [Question; 10] = [
            ("delete", &|ui| ui.app.trigger_delete_selected(remote), txt.act_delete, cancel),
            (
                "new directory",
                &|ui| {
                    ui.app.open_mkdir_prompt(remote);
                    value(ui, "new");
                },
                ok,
                cancel,
            ),
            (
                "new file",
                &|ui| {
                    ui.app.open_new_file_prompt(remote);
                    value(ui, "new.txt");
                },
                ok,
                cancel,
            ),
            (
                "rename",
                &|ui| {
                    ui.app.trigger_rename_selected(remote);
                    value(ui, "other");
                },
                ok,
                cancel,
            ),
            (
                "move",
                &|ui| {
                    ui.app.open_move_remote_to_prompt(5);
                    value(ui, "/target/");
                },
                ok,
                cancel,
            ),
            ("duplicate", &|ui| ui.app.trigger_duplicate_remote(5), ok, cancel),
            (
                "link",
                &|ui| {
                    ui.app.open_symlink_prompt();
                    value(ui, "link");
                    ui.app.input_dialog.secondary_value = "target".into();
                },
                ok,
                cancel,
            ),
            ("transfer", &|ui| ui.app.trigger_transfer_or_move(false, true), ok, cancel),
            ("command", &|ui| ui.app.run_custom_command(command.clone()), ok, cancel),
            (
                "found file",
                &|ui| {
                    ui.app.open_find_files();
                    ui.app.find_dialog.server = Some(identity("a"));
                    ui.app.find_dialog.results = vec![found.clone()];
                    ui.app.find_dialog.selected_idx = Some(0);
                },
                txt.find_download,
                txt.find_copy_results,
            ),
        ];
        for (name, ask, button, anchor) in questions {
            for host in ["b", "a"] {
                let tab = &mut ui.app.tabs[0];
                tab.server = Some(identity("a"));
                tab.remote_entries.clone_from(&entries);
                tab.remote_selected = HashSet::from([5]);
                tab.remote_anchor = Some(5);
                ui.app.active_pane = remote;
                ask(&mut ui);
                ui.settle();
                let _ = events.send(connected(tab_id, identity(host)));
                ui.settle();
                while commands.try_recv().is_ok() {}
                ui.click_button(button, anchor);
                ui.settle();
                let server = sent(&mut commands, server_of_change);
                if host == "a" {
                    assert_eq!(server, Some(Some(identity("a"))), "{name}");
                    assert!(ui.app.error_messages.is_empty(), "{name}");
                } else {
                    assert_eq!(server, None, "{name}");
                    let [message] = &ui.app.error_messages[..] else {
                        panic!("{name}: one message expected, {:?}", ui.app.error_messages);
                    };
                    let names_both = message.contains("me@a:22") && message.contains("me@b:22");
                    assert!(names_both, "{name}: {message}");
                }
                ui.app.error_messages.clear();
                ui.app.find_dialog.open = false;
                ui.settle();
                assert!(!ui.app.any_modal_open(), "{name}");
            }
        }

        // The backend refuses what comes from a dialog that stays open.
        let tab = &mut ui.app.tabs[0];
        tab.server = Some(identity("a"));
        tab.remote_entries.clone_from(&entries);
        tab.remote_selected = HashSet::from([5]);
        ui.app.trigger_properties_selected();
        let _ = events.send(connected(tab_id, identity("b")));
        ui.click_button(txt.props_apply_chmod, txt.props_octal);
        let server = sent(&mut commands, server_of_change);
        assert_eq!(server, Some(Some(identity("a"))));
        for _ in 0..3 {
            let _ = events.send(AppEvent::CommandRefused {
                failure: NoSession::OtherServer {
                    expected: identity("a"),
                    session: identity("b"),
                },
            });
        }
        ui.settle();
        assert_eq!(ui.app.error_messages.len(), 1, "one action, one message");
    }

    #[test]
    fn link_to_a_file_opens_like_the_file() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let tab = &mut ui.app.tabs[0];
        tab.server = Some(identity("a"));
        let tab_id = tab.id;
        let link = tab.remote_entries[3].full_path.clone();
        ui.app.open_remote_entry(3);
        let is_request = |cmd| matches!(cmd, UiCommand::OpenRemoteSymlink { .. }).then_some(());
        assert!(sent(&mut commands, is_request).is_some());

        let answer = |host: &str| AppEvent::RemoteLinkIsFile {
            tab_id,
            server: identity(host),
            path: link.clone(),
        };
        let internal = |cmd| match cmd {
            UiCommand::ReadFileForEditor { path, is_local, reload: None, .. } => {
                Some((path, is_local))
            }
            _ => None,
        };
        let external = |cmd| match cmd {
            UiCommand::OpenExternalEditorCustom { remote_path, editor_cmd, .. } => {
                Some((remote_path, editor_cmd))
            }
            _ => None,
        };
        let _ = events.send(answer("a"));
        ui.step(Vec::new());
        assert_eq!(sent(&mut commands, internal), Some((link.clone(), false)));

        // The tab shows another server by now.
        let _ = events.send(answer("b"));
        ui.step(Vec::new());
        assert_eq!(sent(&mut commands, internal), None);

        ui.app.prefs.external_editors.push(crate::messages::ExternalEditorRule {
            mask: "*".into(),
            command: "my editor".into(),
            enabled: true,
        });
        let _ = events.send(answer("a"));
        ui.step(Vec::new());
        let expected = Some((link.clone(), Some("my editor".to_string())));
        assert_eq!(sent(&mut commands, external), expected);

        ui.app.prefs.double_click_action = DoubleClickAction::Copy;
        let _ = events.send(answer("a"));
        ui.step(Vec::new());
        let pending = ui.app.pending_transfer.as_ref().unwrap();
        assert!(!pending.is_upload && pending.items.len() == 1);
        assert_eq!(pending.items[0].path, link);
    }

    #[test]
    fn reload_asks_before_it_replaces_changes() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let request = |cmd| match cmd {
            UiCommand::ReadFileForEditor { reload: Some((token, _)), .. } => Some(token),
            _ => None,
        };
        ui.open_document("hello", false);
        ui.click(TEXT_AREA);
        ui.step(vec![egui::Event::Text("X".into())]);
        ui.press(egui::Modifiers::CTRL, Key::R);
        ui.settle();
        assert!(sent(&mut commands, request).is_none() && ui.shows(txt.ed_reload_confirm));
        ui.click_button(txt.ed_keep_editing, txt.ed_reload_confirm);
        ui.settle();
        assert!(!ui.shows(txt.ed_reload_confirm));
        assert!(sent(&mut commands, request).is_none() && ui.document().content.contains('X'));

        ui.press(egui::Modifiers::CTRL, Key::R);
        ui.click_button(txt.ed_reload, txt.ed_keep_editing);
        let token = sent(&mut commands, request).expect("the user has agreed");
        let answer = |token| {
            AppEvent::EditorFileLoaded(EditorFile {
                tab_id: Uuid::nil(),
                reload: Some(token),
                origin: DocOrigin::Remote(identity("a")),
                path: "/etc/motd".into(),
                content: "from the server".into(),
                encoding: EditorEncoding::Utf8,
                use_crlf: false,
                truncated: false,
            })
        };
        // Typed after that, while the file is being read.
        ui.settle();
        ui.click(TEXT_AREA);
        ui.step(vec![egui::Event::Text("Y".into())]);
        let _ = events.send(answer(token));
        ui.step(Vec::new());
        assert!(ui.document().content.contains('Y') && ui.document().dirty);

        // Without changes there is nothing to ask about.
        ui.app.multi_editor.docs[0].content = "hello".into();
        ui.step(Vec::new());
        ui.press(egui::Modifiers::CTRL, Key::R);
        let token = sent(&mut commands, request).expect("reload");
        let _ = events.send(answer(token));
        ui.step(Vec::new());
        assert_eq!(ui.document().content, "from the server");
        assert!(!ui.document().dirty);
    }

    #[test]
    fn failed_upload_from_an_external_editor_can_be_tried_again() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let tab_id = ui.app.tabs[0].id;
        ui.app.tabs[0].server = Some(identity("a"));
        let local_path = ui.edit_offline();
        ui.reconnect_editor(tab_id);
        let send = |event| {
            let server = identity("a");
            let _ = events.send(AppEvent::ExternalEdit { tab_id, server, event });
        };
        let failure = || rscp_core::EditorEvent::UploadFailed {
            local_path: local_path.clone(),
            remote_path: "/etc/motd".into(),
            error: "refused".into(),
            server_copy_damaged: true,
        };
        send(failure());
        send(failure());
        ui.settle();
        assert_eq!(ui.app.failed_edits.len(), 1, "one file, one line");
        assert!(ui.app.any_modal_open() && ui.app.error_messages.is_empty());
        assert!(ui.shows("/etc/motd") && ui.shows("refused") && ui.shows(txt.xe_damaged));
        ui.click_button(txt.xe_retry, txt.xe_failed_hint);
        let retried = sent(&mut commands, |cmd| match cmd {
            UiCommand::RetryEditedFile { local_path } => Some(local_path),
            _ => None,
        });
        assert_eq!(retried.as_ref(), Some(&local_path));
        assert!(ui.app.failed_edits.is_empty());

        // Waits for the connection, which only the program knows.
        let waiting = || rscp_core::EditorEvent::UploadWaiting {
            local_path: local_path.clone(),
            remote_path: "/etc/motd".into(),
            reason: "cable cut".into(),
        };
        send(waiting());
        ui.settle();
        assert!(ui.shows_part(txt.xe_waiting) && !ui.app.any_modal_open());
        send(failure());
        ui.settle();
        assert!(!ui.shows_part(txt.xe_waiting) && ui.app.failed_edits.len() == 1);
        send(waiting());
        ui.settle();
        assert!(ui.shows_part(txt.xe_waiting) && ui.app.failed_edits.is_empty());
        // The question about files without a session follows.
        ui.app.edited.session_closed(tab_id);
        ui.settle();
        assert!(!ui.shows_part(txt.xe_waiting));

        // Without a connection there is nothing to try, and without a tab there never will be.
        for (closes_tab, hint) in [(false, txt.xe_when_offline), (true, txt.xe_when_closed)] {
            if closes_tab {
                ui.app.edited.close(Some(&[tab_id]));
            } else {
                ui.app.edited.session_closed(tab_id);
            }
            send(failure());
            ui.settle();
            assert!(ui.shows(txt.xe_failed_hint_offline) && !ui.shows(txt.xe_retry));
            assert!(ui.shows_part(hint) && ui.shows_part(&local_path.display().to_string()));
            ui.click_button(txt.btn_close, txt.xe_failed_hint_offline);
            assert!(ui.app.failed_edits.is_empty());
        }

        // Saved again in the editor, this time with success.
        send(failure());
        send(rscp_core::EditorEvent::Uploaded {
            local_path: local_path.clone(),
            remote_path: "/etc/motd".into(),
            bytes: 1,
        });
        ui.step(Vec::new());
        assert!(ui.app.failed_edits.is_empty());

        // Left on the disk without the user knowing about it.
        send(rscp_core::EditorEvent::LeftOnDisk {
            local_path: local_path.clone(),
            remote_path: "/etc/motd".into(),
        });
        ui.step(Vec::new());
        assert!(ui.app.error_messages.join("").contains(&local_path.display().to_string()));
        let _ = std::fs::remove_dir_all(local_path.ancestors().nth(2).unwrap());
    }

    #[test]
    fn character_that_cannot_be_saved_is_named_and_utf8_is_offered() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        ui.open_document("hello", false);
        ui.click(TEXT_AREA);
        ui.app.multi_editor.docs[0].encoding = EditorEncoding::Windows1252;
        ui.app.multi_editor.docs[0].content = "one\nVi\u{1EC7}t".into();
        ui.step(Vec::new());
        let message = crate::editor_window::unencodable_text('\u{1EC7}', Some(2), txt);
        assert!(message.contains("'\u{1EC7}' (U+1EC7), line 2"), "{message}");

        ui.press(egui::Modifiers::CTRL, Key::S);
        ui.settle();
        assert!(ui.shows(&message) && saves(&mut commands).is_empty());
        ui.click_button(txt.ed_keep_editing, &message);
        ui.settle();
        assert!(!ui.shows(&message) && ui.document().dirty);
        assert_eq!(ui.document().encoding, EditorEncoding::Windows1252);

        ui.press(egui::Modifiers::CTRL, Key::S);
        ui.click_button(txt.ed_unenc_save_utf8, &message);
        let [save] = &saves(&mut commands)[..] else {
            panic!("one save expected");
        };
        assert_eq!(save.encoding, EditorEncoding::Utf8);
        assert!(save.content.contains("Vi\u{1EC7}t") && save.path == "/etc/motd");
    }

    #[test]
    fn remote_drag_goes_on_outside_the_window_and_ends_cleanly() {
        let mut ui = Headless::new();
        ui.start_remote_drag();
        let ctx = ui.ctx.clone();
        assert!(matches!(ui.app.advance_drag_out(&ctx, true), DragOutStep::Inside));
        ui.deliver_contents();
        assert!(matches!(ui.app.advance_drag_out(&ctx, false), DragOutStep::Inside));

        // Leaving the window looks like this to egui, although the button is still held.
        ui.step(vec![egui::Event::PointerGone]);
        ui.step(vec![egui::Event::PointerMoved(egui::pos2(1500.0, 300.0))]);
        assert!(ui.button_held());
        assert_eq!(ui.app.dragging_from, Some(ActivePane::Remote));
        assert!(matches!(ui.app.advance_drag_out(&ctx, true), DragOutStep::Leaving));
        assert!(matches!(ui.app.advance_drag_out(&ctx, true), DragOutStep::Start(_)));

        // Back over the window: the drag inside the program goes on, and can leave again.
        assert!(matches!(ui.app.advance_drag_out(&ctx, false), DragOutStep::Inside));
        assert_eq!(ui.app.dragging_from, Some(ActivePane::Remote));
        assert!(matches!(ui.app.advance_drag_out(&ctx, true), DragOutStep::Leaving));

        ui.app.end_drag_out();
        ui.step(Vec::new());
        assert!(!ui.button_held(), "the button would seem to be held for good");
        assert_eq!(ui.app.dragging_from, None);
        assert!(ui.app.pending_transfer.is_none() && !ui.app.input_dialog.open);
        ui.start_remote_drag();
    }

    #[test]
    fn remote_drag_to_the_local_panel_still_downloads() {
        let mut ui = Headless::new();
        ui.start_remote_drag();
        ui.deliver_contents();
        let target = ui.app.local_geometry.rect.unwrap().center();
        ui.step(vec![egui::Event::PointerMoved(target)]);
        ui.step(vec![egui::Event::PointerButton {
            pos: target,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: Default::default(),
        }]);
        assert_eq!(ui.app.dragging_from, None);
        assert!(ui.app.pending_transfer.as_ref().is_some_and(|t| !t.is_upload));
        ui.step(Vec::new());
        assert!(ui.app.drag_out.contents.is_none(), "the prepared files are given up");
    }

    #[test]
    fn shortcuts_need_a_modifier_or_function_key() {
        let (m, k) = parse_shortcut("Ctrl + Alt+k").unwrap();
        assert!(m.ctrl && m.alt && !m.shift);
        assert_eq!(k, Key::K);
        assert_eq!(parse_shortcut("F11").map(|(_, k)| k), Some(Key::F11));
        assert_eq!(parse_shortcut("K"), None);
        assert_eq!(parse_shortcut("Ctrl+"), None);
        assert_eq!(parse_shortcut(""), None);
        assert_eq!(parse_shortcut("Ctrl+Nope"), None);
    }

    #[test]
    fn command_line_names_are_quoted_for_the_right_shell() {
        assert_eq!(quote_for_command_line("a b's", true), r"'a b'\''s'");
        assert_eq!(quote_for_command_line("plain.txt", true), "plain.txt");
        assert_eq!(quote_for_command_line("a b.txt", false), "\"a b.txt\"");
    }

    #[cfg(windows)]
    #[test]
    fn local_directory_of_a_site_can_have_variables() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let stored = PathBuf::from(r"%USERPROFILE%\work");
        let used = PathBuf::from(std::env::var_os("USERPROFILE").unwrap()).join("work");
        let config = SessionConfig {
            name: "Web".into(),
            host: "web.local".into(),
            initial_local_dir: Some(stored.clone()),
            remember_last_dir: true,
            ..Default::default()
        };
        let site = SiteEntry::from_config(&config, "", &Vault::new_machine_default()).unwrap();
        let id = site.id;
        ui.app.site_store.upsert(site).unwrap();
        ui.app.open_session(Some(id), config, None);
        let listed = sent(&mut commands, |cmd| match cmd {
            UiCommand::ListLocal { path, .. } => Some(path),
            _ => None,
        });
        assert_eq!(listed, Some(used.clone()));
        let idx = ui.app.active_tab;
        let tab = &mut ui.app.tabs[idx];
        let kept = tab.config.as_ref().and_then(|config| config.initial_local_dir.clone());
        assert_eq!(kept, Some(stored.clone()));

        // What is remembered for the site is the text with the variable while the user stays there.
        tab.local_dir = used.clone();
        tab.connected = true;
        let of_site = |ui: &Headless| {
            let site = ui.app.site_store.list().iter().find(|site| site.id == id);
            site.and_then(|site| site.initial_local_dir.clone())
        };
        ui.app.remember_directories(idx);
        assert_eq!(of_site(&ui), Some(stored));
        ui.app.tabs[idx].local_dir = used.join("sub");
        ui.app.remember_directories(idx);
        assert_eq!(of_site(&ui), Some(used.join("sub")));
    }
}
