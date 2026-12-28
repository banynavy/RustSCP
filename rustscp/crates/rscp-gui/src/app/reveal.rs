//! Which entry of a file panel has to be seen: the table scrolls to what the keyboard or the program
//! selects.

use super::*;

/// What one panel of a tab has to show. It stays until the panel is drawn, which can be later, as
/// the panel can be hidden and the tab in the background.
#[derive(Default)]
pub(super) struct Reveal {
    /// Full path of an entry. Not its number, because the list can change until then.
    entry: Option<String>,
    /// Directory and name of an entry that a listing is going to have.
    awaited: Option<(String, String)>,
}

impl Reveal {
    /// The user has moved to this entry.
    pub fn show(&mut self, entry: &RemoteEntry) {
        self.entry = Some(entry.full_path.clone());
        self.awaited = None;
    }

    pub fn expect(&mut self, dir: String, name: String) {
        self.awaited = Some((dir, name));
    }

    /// The user has done something else in the meantime.
    pub fn expect_nothing(&mut self) {
        self.awaited = None;
    }

    /// Row of the table to scroll to. Told only once, so that the user can scroll away.
    pub fn take_row(&mut self, entries: &[RemoteEntry], visible: &[usize]) -> Option<usize> {
        let path = self.entry.take()?;
        let position = visible.iter().position(|&index| entries[index].full_path == path)?;
        // The row of ".." is above the first entry and is seen together with it.
        Some(if position == 0 { 0 } else { position + 1 })
    }

    /// After a new listing. Goes to the awaited entry or, when the user has gone up, to the
    /// directory that he has come from. A selection is kept.
    pub fn arrive(
        &mut self,
        is_listed: impl Fn(&str) -> bool,
        came_from: Option<String>,
        entries: &[RemoteEntry],
        selected: &mut HashSet<usize>,
        anchor: &mut Option<usize>,
        is_shown: impl Fn(&RemoteEntry) -> bool,
    ) {
        let find = |name: &String| entries.iter().position(|entry| entry.name == *name);
        let awaited = self.awaited.as_ref().filter(|(dir, _)| is_listed(dir));
        let awaited = awaited.and_then(|(_, name)| find(name));
        if awaited.is_some() {
            self.awaited = None;
        }
        let index = awaited.or_else(|| came_from.as_ref().and_then(find));
        let Some(index) = index.filter(|index| is_shown(&entries[*index])) else {
            return;
        };
        if selected.is_empty() {
            selected.insert(index);
            *anchor = Some(index);
        }
        self.entry = Some(entries[index].full_path.clone());
    }
}

/// Name of the directory in `new` that leads to `old`.
pub(super) fn local_child_towards(new: &Path, old: &Path) -> Option<String> {
    let rest = old.strip_prefix(new).ok()?;
    rest.components().next().map(|name| name.as_os_str().to_string_lossy().into_owned())
}

pub(super) fn remote_child_towards(new: &str, old: &str) -> Option<String> {
    let (new, old) = (normalize_remote_path(new), normalize_remote_path(old));
    let rest = old.strip_prefix(new.trim_end_matches('/'))?.strip_prefix('/')?;
    rest.split('/').next().filter(|name| !name.is_empty()).map(str::to_string)
}

impl RustScpApp {
    /// A command is going to create the entry, or to give it this name.
    pub(super) fn expect_new_entry(&mut self, tab_id: Uuid, pane: ActivePane, path: &str) {
        let Some(tab) = self.tab_by_id_mut(tab_id) else {
            return;
        };
        let (dir, name, entries, reveal) = match pane {
            ActivePane::Local => {
                let text = |part: &std::ffi::OsStr| part.to_string_lossy().into_owned();
                let path = Path::new(path);
                let dir = path.parent().map(|dir| text(dir.as_os_str())).unwrap_or_default();
                let name = path.file_name().map(text).unwrap_or_default();
                (dir, name, &tab.local_entries, &mut tab.local_reveal)
            }
            ActivePane::Remote => {
                let path = normalize_remote_path(path);
                let name = path.rsplit('/').next().unwrap_or("").to_string();
                (parent_remote_path(&path), name, &tab.remote_entries, &mut tab.remote_reveal)
            }
        };
        // One that is there already does not tell that the command was successful.
        if !entries.iter().any(|entry| entry.name == name) {
            reveal.expect(dir, name);
        }
    }

    /// Goes to a file that was found on the server.
    pub(super) fn go_to_found(&mut self, tab_id: Uuid, dir: String, file: Option<String>) {
        self.navigate_remote_for_tab(tab_id, dir.clone(), true);
        let (Some(tab), Some(name)) = (self.tab_by_id_mut(tab_id), file) else {
            return;
        };
        tab.remote_selected.clear();
        tab.remote_anchor = None;
        tab.remote_reveal.expect(normalize_remote_path(&dir), name);
    }

    /// One screenful of the active panel up or down.
    pub(super) fn move_by_page(&mut self, down: bool, extend: bool, txt: &UiText) {
        let geometry = match self.active_pane {
            ActivePane::Local => &self.local_geometry,
            ActivePane::Remote => &self.remote_geometry,
        };
        let rows = isize::try_from(geometry.page_rows.max(1)).unwrap_or(1);
        self.move_selection_active_pane(if down { rows } else { -rows }, extend, txt);
    }
}

#[cfg(test)]
mod tests {
    use super::super::commands::tests::Headless;
    use super::*;

    fn file(dir: &str, name: &str) -> RemoteEntry {
        RemoteEntry {
            name: name.into(),
            full_path: join_remote_path(dir, name),
            kind: EntryKind::File,
            size: 1,
            modified: None,
            permissions: None,
            owner: None,
            group: None,
            symlink_target: None,
            time_precision: Default::default(),
        }
    }

    fn files(dir: &str, count: usize) -> Vec<RemoteEntry> {
        (0..count).map(|n| file(dir, &format!("file-{n:03}.txt"))).collect()
    }

    fn directory(dir: &str, name: &str) -> RemoteEntry {
        RemoteEntry {
            kind: EntryKind::Directory,
            ..file(dir, name)
        }
    }

    /// Both panels have so many files.
    fn with_files(count: usize) -> Headless {
        let mut ui = Headless::new();
        let tab = &mut ui.app.tabs[0];
        tab.remote_dir = "/many".into();
        tab.remote_entries = files("/many", count);
        tab.local_entries = files("/many", count);
        tab.remote_selected.clear();
        tab.local_selected.clear();
        (tab.remote_anchor, tab.local_anchor) = (None, None);
        ui.app.active_pane = ActivePane::Remote;
        ui.settle();
        ui
    }

    fn area(ui: &Headless, pane: ActivePane) -> egui::Rect {
        let geometry = match pane {
            ActivePane::Local => &ui.app.local_geometry,
            ActivePane::Remote => &ui.app.remote_geometry,
        };
        geometry.rect.unwrap()
    }

    fn is_seen(ui: &Headless, pane: ActivePane, name: &str) -> bool {
        ui.is_whole(name, area(ui, pane))
    }

    fn current(ui: &Headless) -> String {
        let tab = &ui.app.tabs[ui.app.active_tab];
        let (entries, selected, anchor) = match ui.app.active_pane {
            ActivePane::Local => (&tab.local_entries, &tab.local_selected, tab.local_anchor),
            ActivePane::Remote => (&tab.remote_entries, &tab.remote_selected, tab.remote_anchor),
        };
        entries[primary_selected_index(selected, anchor).unwrap()].name.clone()
    }

    #[test]
    fn table_follows_the_keyboard() {
        let mut ui = with_files(500);
        let plain = egui::Modifiers::NONE;
        for pane in [ActivePane::Remote, ActivePane::Local] {
            ui.app.active_pane = pane;
            let press = |ui: &mut Headless, key: Key, expected: Option<&str>| {
                ui.press(plain, key);
                ui.settle();
                let name = current(ui);
                assert!(is_seen(ui, pane, &name), "{key:?} {pane:?}: {name}");
                assert!(expected.is_none_or(|expected| expected == name), "{key:?}: {name}");
            };
            press(&mut ui, Key::End, Some("file-499.txt"));
            press(&mut ui, Key::ArrowUp, Some("file-498.txt"));
            press(&mut ui, Key::PageUp, None);
            press(&mut ui, Key::Home, Some("file-000.txt"));
            assert!(is_seen(&ui, pane, ".."), "the row above the first file");
            for _ in 0..29 {
                ui.press(plain, Key::ArrowDown);
            }
            press(&mut ui, Key::ArrowDown, Some("file-030.txt"));
            assert!(!is_seen(&ui, pane, "file-000.txt"));
            for _ in 0..30 {
                ui.press(plain, Key::Insert);
            }
            ui.settle();
            let tab = &ui.app.tabs[0];
            let anchor = match pane {
                ActivePane::Local => tab.local_anchor,
                ActivePane::Remote => tab.remote_anchor,
            };
            assert_eq!(anchor, Some(60));
            assert!(is_seen(&ui, pane, "file-060.txt"), "the next one to be marked");
        }
    }

    #[test]
    fn page_keys_move_by_what_fits_and_extend_with_shift() {
        let mut ui = with_files(500);
        let rows = ui.app.remote_geometry.page_rows;
        assert!((5..100).contains(&rows), "{rows}");
        ui.press(egui::Modifiers::NONE, Key::Home);
        ui.press(egui::Modifiers::NONE, Key::PageDown);
        ui.settle();
        assert_eq!(current(&ui), format!("file-{rows:03}.txt"));
        assert_eq!(ui.app.tabs[0].remote_selected.len(), 1);
        ui.press(egui::Modifiers::SHIFT, Key::PageDown);
        ui.settle();
        let selected = &ui.app.tabs[0].remote_selected;
        assert!(selected.len() == rows + 1 && (rows..=2 * rows).all(|n| selected.contains(&n)));
        assert!(is_seen(&ui, ActivePane::Remote, &format!("file-{:03}.txt", 2 * rows)));
        for _ in 0..500 / rows + 1 {
            ui.press(egui::Modifiers::NONE, Key::PageDown);
        }
        ui.settle();
        assert_eq!(current(&ui), "file-499.txt");

        // Not behind a dialog.
        ui.app.about_open = true;
        ui.press(egui::Modifiers::NONE, Key::PageUp);
        assert_eq!(current(&ui), "file-499.txt");
    }

    #[test]
    fn found_name_is_scrolled_to_once() {
        let mut ui = with_files(500);
        let txt = UiText::for_lang(Lang::En);
        ui.app.typeahead_query = "file-3".into();
        ui.app.apply_typeahead_jump(false, txt);
        ui.settle();
        assert!(is_seen(&ui, ActivePane::Remote, "file-300.txt"));
        ui.app.apply_typeahead_jump(true, txt);
        ui.settle();
        assert_eq!(current(&ui), "file-301.txt");

        // The user can look somewhere else then.
        let over_table = area(&ui, ActivePane::Remote).center();
        for _ in 0..40 {
            ui.step(vec![
                egui::Event::PointerMoved(over_table),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: vec2(0.0, 400.0),
                    phase: egui::TouchPhase::Move,
                    modifiers: Default::default(),
                },
            ]);
        }
        ui.settle();
        assert!(is_seen(&ui, ActivePane::Remote, "file-000.txt"));
        assert_eq!(current(&ui), "file-301.txt");
    }

    #[test]
    fn panel_that_is_not_drawn_scrolls_later_and_the_list_can_change() {
        let mut ui = with_files(500);
        let txt = UiText::for_lang(Lang::En);
        let (events, _commands) = ui.detach_backend();
        ui.app.active_pane = ActivePane::Local;
        ui.app.prefs.view_mode = ViewMode::Explorer;
        ui.app.jump_selection_boundary(true, false, txt);
        ui.settle();
        ui.app.prefs.view_mode = ViewMode::Commander;
        ui.settle();
        assert!(is_seen(&ui, ActivePane::Local, "file-499.txt"));

        // In a tab in the background, where a new listing comes with more files in front.
        ui.app.active_pane = ActivePane::Remote;
        ui.app.typeahead_query = "file-250".into();
        ui.app.apply_typeahead_jump(false, txt);
        ui.app.create_new_tab(false);
        ui.app.active_tab = ui.app.tabs.len() - 1;
        ui.settle();
        let mut entries: Vec<_> = (0..100).map(|n| file("/many", &format!("a{n}"))).collect();
        entries.extend(files("/many", 500));
        let tab_id = ui.app.tabs[0].id;
        let listing = |path: &str, entries| AppEvent::RemoteListing {
            tab_id,
            path: path.into(),
            entries,
        };
        let _ = events.send(listing("/many", entries));
        ui.settle();
        ui.app.active_tab = 0;
        ui.settle();
        assert_eq!(current(&ui), "file-250.txt");
        assert!(is_seen(&ui, ActivePane::Remote, "file-250.txt"));

        // What is gone does not matter any more.
        ui.app.jump_selection_boundary(true, false, txt);
        let _ = events.send(listing("/many", files("/many", 3)));
        ui.settle();
        assert!(is_seen(&ui, ActivePane::Remote, "file-000.txt"));
        assert!(ui.app.tabs[0].remote_reveal.entry.is_none());
    }

    #[test]
    fn going_up_leads_to_the_directory_that_was_left() {
        let mut ui = with_files(500);
        let (events, mut commands) = ui.detach_backend();
        let tab_id = ui.app.tabs[0].id;
        let mut parent: Vec<_> = (0..300).map(|n| directory("/", &format!("dir-{n:03}"))).collect();
        parent[250] = directory("/", "many");
        ui.press(egui::Modifiers::NONE, Key::Backspace);
        let asked = super::super::commands::tests::sent(&mut commands, |cmd| match cmd {
            UiCommand::ListRemote { path, .. } => Some(path),
            _ => None,
        });
        assert_eq!(asked.as_deref(), Some("/"));
        let _ = events.send(AppEvent::RemoteListing {
            tab_id,
            path: "/".into(),
            entries: parent,
        });
        ui.settle();
        assert_eq!(current(&ui), "many");
        assert!(is_seen(&ui, ActivePane::Remote, "many"));

        // The same in the local panel, also over several levels.
        ui.app.active_pane = ActivePane::Local;
        let top = std::env::temp_dir();
        ui.app.tabs[0].local_dir = top.join("many").join("below");
        let mut entries: Vec<_> = (0..300).map(|n| directory("/", &format!("dir-{n:03}"))).collect();
        entries.push(directory("/", "many"));
        let _ = events.send(AppEvent::LocalListing {
            tab_id,
            path: top,
            entries,
        });
        ui.settle();
        assert_eq!(current(&ui), "many");
        assert!(is_seen(&ui, ActivePane::Local, "many"));
    }

    #[test]
    fn found_and_new_files_are_shown_without_losing_a_selection() {
        let mut ui = with_files(500);
        let (events, _commands) = ui.detach_backend();
        let tab_id = ui.app.tabs[0].id;
        let send = |path: &str, entries| {
            let _ = events.send(AppEvent::RemoteListing {
                tab_id,
                path: path.into(),
                entries,
            });
        };
        ui.app.go_to_found(tab_id, "/other".into(), Some("file-400.txt".into()));
        // A listing of the old directory may still come.
        send("/many", files("/many", 500));
        ui.settle();
        assert!(ui.app.tabs[0].remote_selected.is_empty());
        send("/other", files("/other", 500));
        ui.settle();
        assert_eq!(current(&ui), "file-400.txt");
        assert!(is_seen(&ui, ActivePane::Remote, "file-400.txt"));

        // The files that are selected are for the next command.
        ui.app.tabs[0].remote_selected = HashSet::from([1, 2]);
        ui.app.expect_new_entry(tab_id, ActivePane::Remote, "/other/zzz");
        let mut entries = files("/other", 500);
        entries.push(file("/other", "zzz"));
        send("/other", entries.clone());
        ui.settle();
        assert!(is_seen(&ui, ActivePane::Remote, "zzz"));
        assert_eq!(ui.app.tabs[0].remote_selected, HashSet::from([1, 2]));

        // A renamed file stays selected.
        ui.app.tabs[0].remote_selected = HashSet::from([500]);
        ui.app.expect_new_entry(tab_id, ActivePane::Remote, "/other/aaa");
        entries[500] = file("/other", "aaa");
        send("/other", entries);
        ui.settle();
        assert_eq!(current(&ui), "aaa");
        assert!(is_seen(&ui, ActivePane::Remote, "aaa"));
    }

    #[test]
    fn child_towards_the_old_directory_is_found() {
        let remote = |new, old| remote_child_towards(new, old);
        assert_eq!(remote("/", "/a/b").as_deref(), Some("a"));
        assert_eq!(remote("/a", "/a/b/c").as_deref(), Some("b"));
        for (new, old) in [("/a", "/a"), ("/a", "/ab"), ("/a/b", "/a"), ("/", "/")] {
            assert_eq!(remote(new, old), None, "{new} {old}");
        }
        let local = |new: &str, old: &str| local_child_towards(Path::new(new), Path::new(old));
        assert_eq!(local("/x", "/x/y/z").as_deref(), Some("y"));
        assert_eq!(local("/x", "/x"), None);
        assert_eq!(local("/x/y", "/x"), None);
    }
}
