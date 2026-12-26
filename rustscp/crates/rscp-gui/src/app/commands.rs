//! Panel commands: clipboard, drop targets, synchronized browsing, sorting, command line and
//! custom command shortcuts.

use super::*;
use crate::drag_contents::RemoteDragContents;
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
        let keys = &mut self.raw_keys;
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
                    let just_focused = keys
                        .focus_gained
                        .is_some_and(|t| t.elapsed() < Duration::from_millis(500));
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
                self.login_form.load_from_session_config(&cfg);
                self.login_form.open = true;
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
        let items: Vec<(String, String, bool)> = paths
            .into_iter()
            .map(|path| {
                let name = path
                    .file_name()
                    .map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned());
                (path.to_string_lossy().into_owned(), name, path.is_dir())
            })
            .collect();
        if items.is_empty() {
            return;
        }
        let target = join_remote_path(&remote_dir.unwrap_or(current_dir), "*.*");
        let txt = UiText::for_lang(self.prefs.lang);
        let summary = if items.len() == 1 {
            format!("{} '{}':", txt.confirm_dd_msg, items[0].1)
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
            is_upload: true,
            is_move: false,
            items,
        };
        if confirm {
            self.pending_transfer = Some(pending);
            self.copy_confirm = CopyConfirmState {
                open: true,
                is_upload: true,
                is_move: false,
                source_summary: summary,
                target,
                background: self.prefs.transfer_in_background_default,
                open_transfer_settings: false,
            };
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
            title: match items.as_slice() {
                [one] => format!("{} '{}'", txt.act_move_to, one),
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
    pub(super) fn execute_move_remote(&self, tab_id: Uuid, items: Vec<String>, target: &str) {
        let as_dir = target
            .strip_suffix("*.*")
            .or_else(|| target.strip_suffix('*'))
            .or_else(|| target.strip_suffix('/'))
            .or((items.len() > 1).then_some(target));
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
            let _ = self
                .cmd_tx
                .send(UiCommand::RenameRemote { tab_id, from, to });
        }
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
            self.open_external_editor_for_path(tab_id, path, is_local);
        } else {
            self.open_in_internal_editor(tab_id, path, is_local);
        }
    }

    pub(super) fn open_in_internal_editor(&self, tab_id: Uuid, path: String, is_local: bool) {
        let _ = self.cmd_tx.send(UiCommand::ReadFileForEditor {
            tab_id,
            path,
            is_local,
            preferred_encoding: self.prefs.editor_default_encoding,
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
        match site_id {
            Some(id) => {
                self.site_store.add_bookmark(id, dir.clone());
            }
            None => self.site_store.add_shared_bookmark(dir.clone()),
        }
        match self.site_store.save() {
            Ok(()) => self.logs.push(LogEntry {
                time: Local::now(),
                level: LogLevel::Success,
                message: format!("{}: {dir}", txt.act_add_bookmark),
            }),
            Err(e) => self.log_error(format!("{} {e}", txt.err_save_prefix)),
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
        let local = Some(tab.local_dir.clone());
        if site.initial_remote_dir == remote && site.initial_local_dir == local {
            return;
        }
        site.initial_remote_dir = remote;
        site.initial_local_dir = local;
        if let Err(e) = self
            .site_store
            .upsert(site)
            .and_then(|()| self.site_store.save())
        {
            let txt = UiText::for_lang(self.prefs.lang);
            self.log_error(format!("{} {e}", txt.err_save_prefix));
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
            self.trigger_delete_with(self.active_pane, !self.prefs.use_recycle_bin);
        }
        if pressed(true, true, false, Key::M) {
            self.show_command_line();
        }
        if pressed(true, false, false, Key::Enter) {
            self.insert_selection_into_command_line();
        }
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
                format!("{}$", t.remote_dir)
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
            self.execute_expanded_custom_command(tab_id, command, true);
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
            self.execute_local_custom_command(tab_id, command, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    struct Headless {
        ctx: egui::Context,
        app: RustScpApp,
        frame: eframe::Frame,
        _dir: tempfile::TempDir,
    }

    impl Headless {
        /// Connected Commander window with the demo files of the visual audit.
        fn new() -> Self {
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
                _dir: dir,
            };
            for _ in 0..3 {
                this.step(Vec::new());
            }
            this
        }

        fn step(&mut self, events: Vec<egui::Event>) {
            let mut input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1280.0, 800.0),
                )),
                focused: true,
                events,
                ..Default::default()
            };
            eframe::App::raw_input_hook(&mut self.app, &self.ctx, &mut input);
            let (app, frame) = (&mut self.app, &mut self.frame);
            let _ = self.ctx.run_ui(input, |ui| eframe::App::ui(app, ui, frame));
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
}
