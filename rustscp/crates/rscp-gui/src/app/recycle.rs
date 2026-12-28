//! Files on the server that are deleted: to the recycle bin of the session, or for good.

use super::*;
use crate::dialogs::DeleteToBin;
use crate::messages::{RemoteDeletion, SessionBin};

/// As the core compares them, so that nobody is told something else than what happens.
fn spelled(path: &str, is_local: bool) -> String {
    if is_local && cfg!(windows) {
        let path = path.replace('\\', "/");
        let path = path.strip_prefix("//?/").unwrap_or(&path);
        return normalize_remote_path(path).to_lowercase();
    }
    normalize_remote_path(path)
}

fn is_within(path: &str, dir: &str) -> bool {
    let rest = path.strip_prefix(dir.trim_end_matches('/'));
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Elsewhere,
    /// It is deleted for good.
    InBin,
    /// The bin itself, or a directory that has the bin in it. It cannot be moved there.
    AroundBin,
}

fn place_of(path: &str, bin: &str, is_local: bool) -> Place {
    let (path, bin) = (spelled(path, is_local), spelled(bin, is_local));
    if is_within(&bin, &path) {
        Place::AroundBin
    } else if is_within(&path, &bin) {
        Place::InBin
    } else {
        Place::Elsewhere
    }
}

impl PendingDelete {
    pub(super) fn deletion(&self) -> RemoteDeletion {
        match &self.bin {
            Some(bin) => RemoteDeletion::ToBin(bin.dir.clone()),
            None => RemoteDeletion::ForGood,
        }
    }

    /// What the user has to know about the bin before anything is deleted.
    pub(super) fn bin_notice(&self) -> Option<DeleteToBin> {
        let bin = self.bin.as_ref()?;
        let is_local = self.server.as_ref().is_some_and(|s| s.protocol == Protocol::Local);
        let positions = |wanted: Place| {
            let items = self.items.iter().enumerate();
            let found = items.filter(|(_, (path, _))| {
                bin.path.as_ref().is_some_and(|bin| place_of(path, bin, is_local) == wanted)
            });
            found.map(|(index, _)| index).collect()
        };
        Some(DeleteToBin {
            dir: bin.path.clone().unwrap_or_else(|| bin.dir.clone()),
            is_located: bin.path.is_some(),
            exempt: positions(Place::InBin),
            refused: positions(Place::AroundBin),
        })
    }
}

impl RustScpApp {
    /// The bin that takes what is deleted in the session of the tab, unless the user wants it to be
    /// deleted for good.
    pub(super) fn bin_for_deletion(&self, tab_id: Uuid, for_good: bool) -> Option<SessionBin> {
        let bin = self.tab_by_id(tab_id)?.recycle_bin.as_ref()?;
        (bin.takes_deleted && !for_good).then(|| bin.clone())
    }

    /// The server is asked first, as the bin is created only when something is put there.
    pub(super) fn open_recycle_bin(&mut self) {
        if let Some(tab) = self.active_tab().filter(|t| t.connected && t.recycle_bin.is_some()) {
            let _ = self.cmd_tx.send(UiCommand::OpenRecycleBin {
                tab_id: tab.id,
                server: tab.server.clone(),
            });
        }
    }

    pub(super) fn recycle_bin_looked_up(
        &mut self,
        tab_id: Uuid,
        server: &ServerIdentity,
        path: String,
        found: Result<bool, String>,
    ) {
        if self.server_of(tab_id).as_ref() != Some(server) {
            return;
        }
        let txt = UiText::for_lang(self.prefs.lang);
        match found {
            Ok(true) => self.navigate_remote_for_tab(tab_id, path, true),
            Ok(false) => self.log_error(format!("{} {}", txt.bin_not_yet, shown_name(&path))),
            Err(e) => {
                self.log_error(format!("{} {}: {e}.", txt.bin_cannot_open, shown_name(&path)));
            }
        }
    }

    /// The question before files are deleted to the recycle bin, for the visual audit.
    pub(super) fn show_audit_deletion(&mut self) {
        let dir = "/var/www/production/.recycle-bin";
        let names =
            ["robots.txt", "old", ".recycle-bin/index-20261228-135415.html", ".recycle-bin"];
        let pending = PendingDelete {
            tab_id: self.tabs[0].id,
            server: None,
            is_remote: true,
            use_trash: false,
            for_good: false,
            bin: None,
            items: names.map(|name| (format!("/var/www/production/{name}"), false)).into(),
        };
        self.tabs[0].recycle_bin = Some(SessionBin {
            dir: dir.into(),
            path: Some(dir.into()),
            takes_deleted: true,
        });
        self.delete_or_ask(pending);
    }
}

#[cfg(test)]
mod tests {
    use super::super::commands::tests::{connected, identity, sent, Headless};
    use super::*;
    use crate::relocate::tests::FakeServer;
    use rscp_core::RecycleBin;

    type Commands = mpsc::UnboundedReceiver<UiCommand>;
    type Events = mpsc::UnboundedSender<AppEvent>;

    const NONE: egui::Modifiers = egui::Modifiers::NONE;

    fn en() -> &'static UiText {
        UiText::for_lang(Lang::En)
    }

    fn bin(dir: &str, path: Option<&str>) -> SessionBin {
        SessionBin {
            dir: dir.into(),
            path: path.map(str::to_string),
            takes_deleted: true,
        }
    }

    /// The first tab is connected to server `a`. Files of the demo are selected.
    fn with_bin(bin: Option<SessionBin>) -> (Headless, Events, Commands) {
        let mut ui = Headless::new();
        let (events, commands) = ui.detach_backend();
        let tab = &mut ui.app.tabs[0];
        tab.server = Some(identity("a"));
        tab.recycle_bin = bin;
        tab.remote_selected = HashSet::from([0, 1]);
        ui.app.active_pane = ActivePane::Remote;
        (ui, events, commands)
    }

    fn deletion(cmd: UiCommand) -> Option<(RemoteDeletion, usize)> {
        match cmd {
            UiCommand::DeleteRemote { deletion, items, .. } => Some((deletion, items.len())),
            _ => None,
        }
    }

    fn delete(ui: &mut Headless, modifiers: egui::Modifiers) {
        ui.press(modifiers, Key::F8);
        ui.settle();
    }

    #[test]
    fn question_says_what_is_going_to_happen() {
        let to_bin = RemoteDeletion::ToBin("bin".into());
        let shift = egui::Modifiers::SHIFT;
        for (has_bin, takes_deleted, modifiers, expected) in [
            (true, true, NONE, to_bin),
            (true, true, shift, RemoteDeletion::ForGood),
            (true, false, NONE, RemoteDeletion::ForGood),
            (false, false, NONE, RemoteDeletion::ForGood),
            (false, false, shift, RemoteDeletion::ForGood),
        ] {
            for asks in [true, false] {
                let bin = has_bin.then(|| SessionBin {
                    takes_deleted,
                    ..bin("bin", Some("/home/me/bin"))
                });
                let (mut ui, _events, mut commands) = with_bin(bin);
                ui.app.prefs.confirm_delete = asks;
                delete(&mut ui, modifiers);
                if asks {
                    assert_eq!(sent(&mut commands, deletion), None);
                    let kept = format!("{} /home/me/bin", en().delete_warn_bin);
                    let is_kept = expected != RemoteDeletion::ForGood;
                    assert_eq!(ui.shows(&kept), is_kept, "{expected:?}");
                    assert_eq!(ui.shows(en().delete_warn_remote), !is_kept, "{expected:?}");
                    ui.click_button(en().act_delete, en().btn_cancel);
                }
                assert_eq!(sent(&mut commands, deletion), Some((expected.clone(), 2)));
            }
        }
    }

    #[test]
    fn items_that_cannot_be_kept_are_named() {
        let (mut ui, _events, mut commands) = with_bin(None);
        let txt = en();
        let path = |ui: &Headless, index: usize| ui.app.tabs[0].remote_entries[index].full_path.clone();
        let (first, second) = (path(&ui, 0), path(&ui, 1));
        let mut ask = |bin: SessionBin, selected: &[usize]| {
            ui.app.tabs[0].recycle_bin = Some(bin);
            ui.app.tabs[0].remote_selected = selected.iter().copied().collect();
            ui.app.active_pane = ActivePane::Remote;
            delete(&mut ui, NONE);
            let texts = [
                txt.delete_warn_bin,
                txt.delete_bin_exempt,
                txt.delete_bin_all_exempt,
                txt.delete_bin_refused,
                txt.delete_bin_unknown,
            ];
            let shown = texts.map(|text| ui.shows_part(text));
            let marks = [txt.delete_mark_exempt, txt.delete_mark_refused];
            let marks = marks.map(|mark| ui.places_of(mark).len());
            ui.wait_until_seen();
            ui.click_button(txt.act_delete, txt.btn_cancel);
            ui.settle();
            let is_done = sent(&mut commands, deletion).is_some();
            ui.app.delete_confirm.open = false;
            ui.settle();
            (marks, shown, is_done)
        };
        let at = |path: &str| bin(path, Some(path));
        let (yes, no) = (true, false);
        // The bin is the first item, or in it.
        let below = format!("{first}/bin");
        for dir in [&first, &below] {
            assert_eq!(ask(at(dir), &[0, 1]), ([0, 1], [yes, no, no, yes, no], true), "{dir}");
            assert_eq!(ask(at(dir), &[0]), ([0, 1], [no, no, no, yes, no], false), "{dir}");
        }
        assert_eq!(ask(at(&below), &[1]), ([0, 0], [yes, no, no, no, no], true));
        // Both are in the bin.
        let parent = parent_remote_path(&second);
        assert_eq!(ask(at(&parent), &[0, 1]), ([2, 0], [no, no, yes, no, no], true));
        assert_eq!(ask(bin("bin", None), &[0, 1]), ([0, 0], [yes, no, no, no, yes], true));
    }

    #[test]
    fn answer_holds_only_for_the_bin_it_was_about() {
        let (mut ui, events, mut commands) = with_bin(Some(bin("/bin", Some("/bin"))));
        delete(&mut ui, NONE);
        // Opened again after the site was changed.
        let tab_id = ui.app.tabs[0].id;
        events.send(connected(tab_id, identity("a"))).unwrap();
        ui.settle();
        ui.click_button(en().act_delete, en().btn_cancel);
        ui.settle();
        assert_eq!(sent(&mut commands, deletion), None);
        assert!(ui.shows(en().delete_warn_remote), "asks again");
        ui.click_button(en().act_delete, en().btn_cancel);
        assert_eq!(sent(&mut commands, deletion), Some((RemoteDeletion::ForGood, 2)));
    }

    #[tokio::test]
    async fn window_and_core_agree_about_what_is_in_the_bin() {
        let fs = FakeServer::new(&[]);
        for dir in ["/bin", "/a/b/", "/a/./b", "/A/b"] {
            let core = RecycleBin::new(dir).unwrap();
            for path in ["/", "/a", "/a/", "/a/b", "/a/b/c", "/a/bc", "/A", "/bin/x", "/binary"] {
                let is_in_bin = place_of(path, dir, false) == Place::InBin;
                assert_eq!(core.is_exempt(&fs, path).await.unwrap(), is_in_bin, "{path} {dir}");
            }
        }
        assert_eq!(place_of("/a", "/a/b", false), Place::AroundBin);
        assert_eq!(place_of("/", "/a/b", false), Place::AroundBin);
        assert_eq!(place_of("/a/b", "/a/b/", false), Place::AroundBin);
        let local = place_of(r"C:\Data\Bin\x", r"c:\data\bin", true);
        assert_eq!(local == Place::InBin, cfg!(windows));
        assert_eq!(place_of(r"C:\Data\Binary", r"C:\Data\Bin", true), Place::Elsewhere);
    }

    #[test]
    fn bin_is_opened_when_it_exists() {
        let (mut ui, events, mut commands) = with_bin(Some(bin("/bin", Some("/bin"))));
        let tab_id = ui.app.tabs[0].id;
        let looked_up = |cmd| matches!(cmd, UiCommand::OpenRecycleBin { .. }).then_some(());
        let listed = |cmd| match cmd {
            UiCommand::ListRemote { path, .. } => Some(path),
            _ => None,
        };
        let answer = |host: &str, found| AppEvent::RecycleBinLookedUp {
            tab_id,
            server: identity(host),
            path: "/bin".into(),
            found,
        };
        ui.click_text(en().menu_remote);
        ui.click_text(en().act_open_recycle_bin);
        assert!(sent(&mut commands, looked_up).is_some());
        events.send(answer("a", Ok(false))).unwrap();
        ui.settle();
        let message = format!("{} /bin", en().bin_not_yet);
        assert_eq!(ui.app.error_messages, [message.as_str()]);
        ui.app.error_messages.clear();
        events.send(answer("a", Err("no".into()))).unwrap();
        ui.settle();
        assert!(ui.app.error_messages[0].starts_with(en().bin_cannot_open));
        ui.app.error_messages.clear();
        events.send(answer("b", Ok(true))).unwrap();
        ui.settle();
        assert_eq!(sent(&mut commands, listed), None, "another server");
        events.send(answer("a", Ok(true))).unwrap();
        ui.settle();
        assert_eq!(sent(&mut commands, listed).as_deref(), Some("/bin"));

        ui.app.tabs[0].recycle_bin = None;
        ui.click_text(en().menu_remote);
        ui.click_text(en().act_open_recycle_bin);
        assert!(sent(&mut commands, looked_up).is_none());
    }

    /// The three settings of a site.
    type Bins = (bool, bool, String);

    fn bins_of(config: &SessionConfig) -> Bins {
        (config.recycle_deleted, config.recycle_overwritten, config.recycle_bin_path.clone())
    }

    fn add_site(ui: &mut Headless, name: &str, (deleted, overwritten, path): Bins) -> SiteEntry {
        let config = SessionConfig {
            name: name.into(),
            host: name.into(),
            username: "me".into(),
            recycle_deleted: deleted,
            recycle_overwritten: overwritten,
            recycle_bin_path: path,
            ..Default::default()
        };
        let site = SiteEntry::from_config(&config, "", &ui.app.vault).unwrap();
        ui.app.site_store.upsert(site.clone()).unwrap();
        site
    }

    fn stored(ui: &Headless, id: Uuid) -> Bins {
        let site = ui.app.site_store.list().iter().find(|site| site.id == id).unwrap();
        (site.recycle_deleted, site.recycle_overwritten, site.recycle_bin_path.clone())
    }

    #[test]
    fn site_keeps_its_bin_through_the_login_dialog() {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        for (index, bins) in [
            (true, true, "/bin".to_string()),
            (true, false, "bin".into()),
            (false, true, "/bin".into()),
            (false, false, "/bin".into()),
            // From WinSCP.ini: it does nothing, but is not the business of the dialog.
            (true, true, String::new()),
            (false, false, String::new()),
        ]
        .into_iter()
        .enumerate()
        {
            let site = add_site(&mut ui, &format!("site{index}"), bins.clone());
            let is_used = !bins.2.is_empty();
            let expected = if is_used { bins.clone() } else { Default::default() };
            let form = &mut ui.app.login_form;
            form.load_site(&site, &ui.app.vault);
            assert_eq!(bins_of(&form.build_config()), expected);
            form.editing_saved_site = true;
            assert!(!form.has_unsaved_edit(), "{bins:?}");
            form.host = "other".into();
            ui.app.run_login_task(LoginTask::Save);
            assert_eq!(stored(&ui, site.id), bins);

            // A change of one of them takes the others along.
            let form = &mut ui.app.login_form;
            form.editing_saved_site = true;
            form.recycle_bin_path = "/new".into();
            assert!(form.has_unsaved_edit());
            ui.app.run_login_task(LoginTask::Save);
            assert_eq!(stored(&ui, site.id), (expected.0, expected.1, "/new".into()));

            // As a template for new sites, and from a session.
            let form = &mut ui.app.login_form;
            let config = form.build_config();
            form.reset_new_site();
            assert_eq!(bins_of(&form.build_config()), Bins::default());
            form.load_from_session_config(&config);
            assert_eq!(bins_of(&form.build_config()), bins_of(&config));
        }
    }

    #[test]
    fn bin_that_another_window_has_set_is_not_lost() {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        let site = add_site(&mut ui, "site", Default::default());
        ui.app.login_form.load_site(&site, &ui.app.vault);
        ui.app.login_form.editing_saved_site = true;
        let changed = SiteEntry {
            recycle_deleted: true,
            recycle_overwritten: true,
            recycle_bin_path: "/bin".into(),
            ..site.clone()
        };
        ui.app.site_store.upsert(changed).unwrap();
        ui.app.login_form.host = "other".into();
        ui.app.run_login_task(LoginTask::Save);
        assert_eq!(stored(&ui, site.id), (true, true, "/bin".into()));
        let sites = ui.app.site_store.list();
        assert_eq!(sites.iter().find(|s| s.id == site.id).unwrap().host, "other");
    }

    #[test]
    fn nothing_can_be_kept_without_a_directory_for_it() {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        let txt = en();
        ui.app.login_form = LoginFormState::new_open();
        ui.app.login_form.advanced_open = true;
        ui.app.login_form.advanced_category = AdvancedCategory::RecycleBin;
        ui.click_text(txt.adv_bin_deleted);
        ui.settle();
        assert!(!ui.app.login_form.recycle_deleted);

        let field = ui.places_of(txt.adv_bin_path)[0] + vec2(0.0, 22.0);
        ui.click(field);
        for letter in ["/", "b"] {
            ui.step(vec![egui::Event::Text(letter.into())]);
        }
        assert_eq!(ui.app.login_form.recycle_bin_path, "/b");
        ui.click_text(txt.adv_bin_deleted);
        ui.click_text(txt.adv_bin_overwritten);
        ui.settle();
        let form = &ui.app.login_form;
        assert!(form.recycle_deleted && form.recycle_overwritten);
        ui.click(field);
        ui.press(NONE, Key::End);
        for _ in 0..2 {
            ui.press(NONE, Key::Backspace);
        }
        ui.settle();
        assert_eq!(bins_of(&ui.app.login_form.build_config()), Bins::default());
        // Another path is typed. What was checked still holds.
        ui.step(vec![egui::Event::Text("/c".into())]);
        ui.settle();
        assert_eq!(bins_of(&ui.app.login_form.build_config()), (true, true, "/c".into()));
    }

    #[test]
    fn whole_server_or_home_directory_cannot_be_the_bin() {
        let mut ui = Headless::new();
        let _backend = ui.detach_backend();
        let txt = en();
        ui.app.login_form = LoginFormState::new_open();
        ui.app.login_form.advanced_open = true;
        ui.settle();
        for path in ["/", " // ", ".", "./", "a/.."] {
            ui.app.login_form.advanced_category = AdvancedCategory::Environment;
            ui.app.login_form.recycle_bin_path = path.into();
            ui.click_button(txt.btn_ok, txt.btn_cancel);
            ui.settle();
            assert!(ui.app.login_form.advanced_open, "{path}");
            assert!(ui.shows(txt.adv_bin_unusable), "{path}");
        }
        ui.app.login_form.recycle_bin_path = "./.bin".into();
        ui.settle();
        assert!(!ui.shows(txt.adv_bin_unusable));
        ui.click_button(txt.btn_ok, txt.btn_cancel);
        ui.settle();
        assert!(!ui.app.login_form.advanced_open);
        assert_eq!(ui.app.login_form.recycle_bin_path, "./.bin");
    }
}
