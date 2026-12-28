//! Saved synchronization profiles: choosing, saving and deleting them in the Synchronize dialog, and
//! opening one from the menu, for which a session may have to be opened first.

use super::*;
use crate::dialogs::log_in_to_site;
use crate::site_dialogs::{storage_error_text, DialogAnswer};
use crate::sync_profile_dialog::{
    show_profile_question, ChosenProfile, ProfileQuestion, ProfileRequest,
};
use egui::containers::menu::{SubMenu, SubMenuButton};
use rscp_storage::{SyncProfile, SyncProfileStore};

/// How old the list in the menu can be.
const MENU_AGE: Duration = Duration::from_secs(1);

/// A profile that is shown as soon as the session for it is open.
struct ProfileWish {
    profile: SyncProfile,
    site_id: Uuid,
    /// `None` while the user is asked something before the login.
    tab_id: Option<Uuid>,
}

pub(super) struct SyncProfiles {
    path: PathBuf,
    /// As they were in the file the last time.
    list: Vec<SyncProfile>,
    read_at: Option<Instant>,
    /// The user was told that the file cannot be read.
    is_told: bool,
    question: Option<ProfileQuestion>,
    wish: Option<ProfileWish>,
}

impl SyncProfiles {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            list: Vec::new(),
            read_at: None,
            is_told: false,
            question: None,
            wish: None,
        }
    }

    pub fn is_asking(&self) -> bool {
        self.question.is_some()
    }
}

/// A profile of a later version or a file that was edited by hand can lack one of the directories.
fn has_directories(profile: &SyncProfile) -> bool {
    !profile.local_dir.as_os_str().is_empty() && !profile.remote_dir.trim().is_empty()
}

fn chosen(profile: SyncProfile, server: ServerIdentity) -> ChosenProfile {
    let local_dir = expand_local_path(&profile.local_dir);
    ChosenProfile {
        id: profile.id,
        name: profile.name,
        server,
        local_dir: std::path::absolute(&local_dir).unwrap_or(local_dir),
        saved_local_dir: profile.local_dir,
        remote_dir: profile.remote_dir,
        options: profile.options,
        use_trash: profile.use_trash,
    }
}

impl RustScpApp {
    /// Reads the file again, which other windows and `rscp` may have changed.
    fn read_sync_profiles(&mut self) -> SyncProfileStore {
        let (store, error) = SyncProfileStore::load_or_empty(&self.sync_profiles.path);
        self.sync_profiles.list = store.list().to_vec();
        self.sync_profiles.read_at = Some(Instant::now());
        let was_told = std::mem::replace(&mut self.sync_profiles.is_told, error.is_some());
        if let Some(e) = error.filter(|_| !was_told) {
            let txt = UiText::for_lang(self.prefs.lang);
            self.log_error(format!("{} {}", txt.sp_err_read, storage_error_text(&e, txt)));
        }
        store
    }

    /// The site of a profile, as `rscp sync` finds it.
    fn site_of_profile(&self, profile: &SyncProfile) -> Option<&SiteEntry> {
        let sites = self.site_store.list();
        let by_id = sites.iter().find(|site| Some(site.id) == profile.site_id);
        by_id.or_else(|| {
            // Only the full name: one with the same name in another folder can be another server.
            let name = profile.site_name.to_lowercase();
            sites.iter().find(|site| site.full_name().to_lowercase() == name)
        })
    }

    /// The saved site that the session of the tab is one of. `None` also when the site leads to
    /// another server by now.
    fn site_of_session(&self, tab_id: Uuid) -> Option<&SiteEntry> {
        let tab = self.tab_by_id(tab_id).filter(|tab| tab.connected)?;
        let site = self.site_store.list().iter().find(|site| Some(site.id) == tab.site_id)?;
        // The secrets do not matter, and opening each of them would take a while.
        let (config, _) = site.to_session_config_partial(&Vault::new_locked());
        tab.server.as_ref()?.is_of(&config).then_some(site)
    }

    fn is_for_session(&self, profile: &SyncProfile, tab_id: Uuid) -> bool {
        let site = self.site_of_session(tab_id).map(|site| site.id);
        site.is_some() && self.site_of_profile(profile).map(|site| site.id) == site
    }

    /// Lists the profiles of the session that the Synchronize dialog is for.
    pub(super) fn list_sync_profiles(&mut self) {
        self.read_sync_profiles();
        self.show_listed_profiles();
    }

    fn show_listed_profiles(&mut self) {
        let Some(tab_id) = self.sync_dialog.owner_tab_id else {
            return;
        };
        let profiles = self.sync_profiles.list.iter();
        let site = self.site_of_session(tab_id).map(|site| site.id);
        let listed = profiles.filter(|profile| {
            site.is_some() && self.site_of_profile(profile).map(|site| site.id) == site
        });
        let listed = listed.map(|profile| (profile.id, profile.name.clone())).collect();
        let has_site = site.is_some();
        self.sync_dialog.profiles.listed = listed;
        self.sync_dialog.profiles.has_site = has_site;
    }

    /// Lets the Synchronize dialog use the profile. Tells the user when that is not possible.
    fn choose_sync_profile(&mut self, profile: SyncProfile) -> bool {
        let txt = UiText::for_lang(self.prefs.lang);
        let tab_id = self.sync_dialog.owner_tab_id;
        let tab_id = tab_id.filter(|tab_id| self.is_for_session(&profile, *tab_id));
        let Some(server) = tab_id.and_then(|tab_id| self.server_of(tab_id)) else {
            let message = format!("{} {}: {}", txt.sp_other_server, profile.name, profile.site_name);
            self.log_error(message);
            return false;
        };
        if !has_directories(&profile) {
            self.log_error(format!("{} {}", txt.sp_no_dirs, profile.name));
            return false;
        }
        if let Some(command) = self.sync_dialog.choose_profile(Some(chosen(profile, server))) {
            let _ = self.cmd_tx.send(command);
        }
        true
    }

    /// Does what the user has clicked in the Synchronize dialog.
    pub(super) fn follow_sync_dialog(&mut self) {
        let Some(request) = self.sync_dialog.profiles.request.take() else {
            return;
        };
        let current = self.sync_dialog.profiles.chosen.as_ref();
        let current = current.map(|profile| (profile.id, profile.name.clone()));
        match (request, current) {
            (ProfileRequest::Choose(None), _) => {
                if let Some(command) = self.sync_dialog.choose_profile(None) {
                    let _ = self.cmd_tx.send(command);
                }
            }
            (ProfileRequest::Choose(Some(id)), _) => {
                self.list_sync_profiles();
                let found = self.sync_profiles.list.iter().find(|profile| profile.id == id);
                if let Some(profile) = found.cloned() {
                    self.choose_sync_profile(profile);
                }
            }
            (ProfileRequest::SaveAs, current) => {
                self.sync_profiles.question = Some(ProfileQuestion::Name {
                    input: current.map(|(_, name)| name).unwrap_or_default(),
                    is_new: true,
                });
            }
            (ProfileRequest::Update, Some((id, name))) => self.save_sync_profile(name, Some(id)),
            (ProfileRequest::Delete, Some((id, name))) => {
                self.sync_profiles.question = Some(ProfileQuestion::Delete { id, name });
            }
            (ProfileRequest::Update | ProfileRequest::Delete, None) => {}
        }
    }

    /// Saves what the Synchronize dialog shows. Another profile than `replaces` with this name is
    /// replaced only after a question.
    fn save_sync_profile(&mut self, name: String, replaces: Option<Uuid>) {
        let mut store = self.read_sync_profiles();
        let known = store.find_by_name(&name);
        if let Some(known) = known.filter(|known| Some(known.id) != replaces) {
            self.sync_profiles.question = Some(ProfileQuestion::Overwrite {
                name: known.name.clone(),
                site: known.site_name.clone(),
            });
            return;
        }
        self.store_sync_profile(&mut store, name);
    }

    fn store_sync_profile(&mut self, store: &mut SyncProfileStore, name: String) {
        let txt = UiText::for_lang(self.prefs.lang);
        let tab_id = self.sync_dialog.owner_tab_id.unwrap_or_default();
        let site = self.site_of_session(tab_id).map(|site| (site.id, site.full_name()));
        let tab = self.tab_by_id(tab_id);
        let panels = tab.map(|tab| (tab.local_dir.clone(), tab.remote_dir.clone()));
        let server = self.server_of(tab_id);
        let (Some((site_id, site_name)), Some(panels), Some(server)) = (site, panels, server) else {
            return self.log_error(txt.sp_needs_site.to_string());
        };
        let (local_dir, remote_dir) = self.sync_dialog.shown_dirs(&panels.0, &panels.1);
        // Variables in the saved directory stay there.
        let shown = self.sync_dialog.profiles.chosen.as_ref();
        let saved = shown.filter(|p| p.local_dir == local_dir).map(|p| p.saved_local_dir.clone());
        // As the dialog does it now. Otherwise saving would turn the Recycle Bin off unnoticed.
        let use_trash = self.prefs.use_recycle_bin || shown.is_some_and(|p| p.use_trash);
        let profile = SyncProfile {
            id: Uuid::new_v4(),
            name: name.clone(),
            site_id: Some(site_id),
            site_name,
            local_dir: saved.unwrap_or(local_dir),
            remote_dir,
            options: self.sync_dialog.options(&self.transfer_options),
            use_trash,
        };
        store.upsert(profile);
        if !self.write_sync_profiles(store) {
            return;
        }
        // The list of changes stays, as it was made with the same settings.
        let saved = self.sync_profiles.list.iter().find(|p| p.name == name.trim()).cloned();
        self.sync_dialog.profiles.chosen = saved.map(|profile| chosen(profile, server));
        self.push_log(LogLevel::Success, format!("{} {}", txt.sp_saved, name.trim()));
    }

    /// Returns whether the changes are in the file. Otherwise the user is told, and the lists show
    /// what is there.
    fn write_sync_profiles(&mut self, store: &mut SyncProfileStore) -> bool {
        let saved = store.save();
        if let Err(e) = &saved {
            let txt = UiText::for_lang(self.prefs.lang);
            self.log_error(format!("{} {}", txt.sp_err_save, storage_error_text(e, txt)));
        }
        self.list_sync_profiles();
        saved.is_ok()
    }

    fn delete_sync_profile(&mut self, id: Uuid) {
        let mut store = self.read_sync_profiles();
        store.remove(id);
        let is_shown = |profile: &ChosenProfile| profile.id == id;
        if self.write_sync_profiles(&mut store)
            && self.sync_dialog.profiles.chosen.as_ref().is_some_and(is_shown)
        {
            if let Some(command) = self.sync_dialog.choose_profile(None) {
                let _ = self.cmd_tx.send(command);
            }
        }
    }

    pub(super) fn render_profile_question(&mut self, ctx: &egui::Context, txt: &UiText) {
        if !self.sync_dialog.open {
            // It was about what that dialog has shown.
            self.sync_profiles.question = None;
        }
        let Some(mut question) = self.sync_profiles.question.take() else {
            return;
        };
        match show_profile_question(ctx, &mut question, txt) {
            DialogAnswer::None => self.sync_profiles.question = Some(question),
            DialogAnswer::Cancel => {}
            DialogAnswer::Submit => match question {
                ProfileQuestion::Name { input, .. } => {
                    self.save_sync_profile(input.trim().to_string(), None);
                }
                ProfileQuestion::Overwrite { name, .. } => {
                    let mut store = self.read_sync_profiles();
                    self.store_sync_profile(&mut store, name);
                }
                ProfileQuestion::Delete { id, .. } => self.delete_sync_profile(id),
            },
        }
    }

    /// In the Commands menu: the profiles of all sites.
    pub(super) fn show_profiles_menu(&mut self, ui: &mut egui::Ui, txt: &UiText) {
        let arrow = SubMenuButton::RIGHT_ARROW;
        let item = icons::menu_item(ui, IconKind::Sync, txt.sp_menu, arrow, true);
        let mut wanted = None;
        SubMenu::new().show(ui, &item, |ui| {
            if self.sync_profiles.read_at.is_none_or(|at| at.elapsed() >= MENU_AGE) {
                self.read_sync_profiles();
            }
            ui.set_min_width(236.0);
            if self.sync_profiles.list.is_empty() {
                icons::menu_item(ui, IconKind::Sync, txt.sp_menu_empty, "", false);
            }
            ScrollArea::vertical().max_height(480.0).show(ui, |ui| {
                for profile in &self.sync_profiles.list {
                    let item = icons::menu_item(ui, IconKind::Sync, &profile.name, "", true);
                    let hint = format!(
                        "{}\n{}\n{}",
                        profile.site_name,
                        profile.local_dir.display(),
                        shown_name(&profile.remote_dir)
                    );
                    if item.on_hover_text(hint).clicked() {
                        wanted = Some(profile.clone());
                        ui.close();
                    }
                }
            });
        });
        if let Some(profile) = wanted {
            self.open_sync_profile(profile);
        }
    }

    /// Shows what the profile would change, in a tab that is connected to its site already, or
    /// otherwise as soon as a new session is open.
    pub(super) fn open_sync_profile(&mut self, profile: SyncProfile) {
        let txt = UiText::for_lang(self.prefs.lang);
        self.sync_profiles.wish = None;
        let Some(site_id) = self.site_of_profile(&profile).map(|site| site.id) else {
            let message = format!("{} {}: {}", txt.sp_no_site, profile.name, profile.site_name);
            return self.log_error(message);
        };
        if !has_directories(&profile) {
            return self.log_error(format!("{} {}", txt.sp_no_dirs, profile.name));
        }
        let active = self.active_tab().map(|tab| tab.id);
        let mut tabs = active.into_iter().chain(self.tabs.iter().map(|tab| tab.id));
        if let Some(tab_id) = tabs.find(|tab_id| self.is_for_session(&profile, *tab_id)) {
            return self.compare_with_profile(tab_id, profile);
        }
        self.sync_profiles.wish = Some(ProfileWish {
            profile,
            site_id,
            tab_id: None,
        });
        let (sites, vault) = (&mut self.site_store, &mut self.vault);
        if let Some(task) = log_in_to_site(site_id, &mut self.login_form, sites, vault, txt) {
            self.run_login_task(task);
        }
    }

    /// A session is being opened in the tab.
    pub(super) fn session_is_opened(&mut self, site_id: Option<Uuid>, tab_id: Uuid) {
        if let Some(wish) = &mut self.sync_profiles.wish {
            if wish.tab_id.is_none() && site_id == Some(wish.site_id) {
                wish.tab_id = Some(tab_id);
            }
        }
    }

    /// Goes on with the profile when its session is open. It is forgotten when the user has
    /// cancelled the login, or when that has failed.
    pub(super) fn follow_profile_wish(&mut self) {
        let Some(wish) = &self.sync_profiles.wish else {
            return;
        };
        let Some(tab_id) = wish.tab_id else {
            let is_asked = self.login_form.is_leaving()
                || self.login_form.vault_request.is_some()
                || self.site_dialogs.vault_question.is_some();
            if !is_asked {
                self.sync_profiles.wish = None;
            }
            return;
        };
        match self.tab_by_id(tab_id) {
            Some(tab) if tab.connecting => {}
            Some(tab) if tab.connected => {
                if let Some(wish) = self.sync_profiles.wish.take() {
                    self.compare_with_profile(tab_id, wish.profile);
                }
            }
            _ => self.sync_profiles.wish = None,
        }
    }

    /// Only compares. What is changed is decided by the user, who has seen the list.
    fn compare_with_profile(&mut self, tab_id: Uuid, profile: SyncProfile) {
        let Some(index) = self.tabs.iter().position(|tab| tab.id == tab_id) else {
            return;
        };
        self.active_tab = index;
        self.open_sync_dialog();
        let txt = UiText::for_lang(self.prefs.lang);
        if self.sync_dialog.is_executing(tab_id) {
            return self.log_error(format!("{} {}", txt.sp_busy, profile.name));
        }
        if !self.choose_sync_profile(profile) {
            return;
        }
        let Some(profile) = &self.sync_dialog.profiles.chosen else {
            return;
        };
        let scope = SyncScope {
            tab_id,
            local_root: profile.local_dir.clone(),
            remote_root: profile.remote_dir.clone(),
            options: self.sync_dialog.options(&self.transfer_options),
        };
        let _ = self.cmd_tx.send(self.sync_dialog.begin_comparison(scope, txt));
    }

    /// The Synchronize dialog with a profile whose settings were changed, or the question for the
    /// name of a new one, for the visual audit.
    pub(super) fn show_audit_profile(&mut self, asks_for_name: bool) {
        let tab = &mut self.tabs[0];
        let server = ServerIdentity::new(&tab.config.clone().unwrap_or_default(), None);
        tab.server = Some(server.clone());
        let options = SyncOptions {
            delete_extraneous: true,
            mask: FileMask::parse("*.html; *.css | .git/"),
            transfer_options: TransferOptions {
                speed_limit_bps: Some(512 * 1024),
                ..Default::default()
            },
            ..Default::default()
        };
        let profile = SyncProfile {
            id: Uuid::new_v4(),
            name: "Deploy website".into(),
            site_id: tab.site_id,
            site_name: tab.title.clone(),
            local_dir: PathBuf::from(r"C:\Projects\website\dist"),
            remote_dir: "/var/www/production".into(),
            options,
            use_trash: true,
        };
        let (id, name) = (profile.id, profile.name.clone());
        let tab_id = tab.id;
        self.sync_dialog.open = true;
        self.sync_dialog.owner_tab_id = Some(tab_id);
        self.sync_dialog.choose_profile(Some(chosen(profile, server)));
        self.sync_dialog.delete_extraneous = false;
        self.sync_dialog.profiles.listed = vec![(id, name.clone())];
        self.sync_dialog.profiles.has_site = true;
        self.sync_profiles.question = asks_for_name.then(|| ProfileQuestion::Name {
            input: format!("{name} 2"),
            is_new: true,
        });
    }

    pub(super) fn reset_audit_profile(&mut self) {
        self.sync_dialog.profiles = Default::default();
        self.sync_profiles.question = None;
    }
}

#[cfg(test)]
mod tests {
    use super::super::commands::tests::{connected, identity, sent, Headless};
    use super::*;
    use rscp_core::SyncDirection;

    type Commands = mpsc::UnboundedReceiver<UiCommand>;
    type Events = mpsc::UnboundedSender<AppEvent>;

    const NONE: egui::Modifiers = egui::Modifiers::NONE;

    fn en() -> &'static UiText {
        UiText::for_lang(Lang::En)
    }

    fn site(name: &str, vault: &Vault) -> SiteEntry {
        let config = SessionConfig {
            name: name.into(),
            host: name.into(),
            username: "me".into(),
            auth: AuthMethod::Password("secret".into()),
            ..Default::default()
        };
        SiteEntry::from_config(&config, "", vault).unwrap()
    }

    /// Mirrors to `/www` of the site.
    fn profile(name: &str, site: &SiteEntry) -> SyncProfile {
        SyncProfile {
            id: Uuid::new_v4(),
            name: name.into(),
            site_id: Some(site.id),
            site_name: site.full_name(),
            local_dir: std::env::temp_dir().join("web"),
            remote_dir: "/www".into(),
            options: SyncOptions {
                delete_extraneous: true,
                newer_only: true,
                transfer_options: TransferOptions {
                    speed_limit_bps: Some(1234 * 1024),
                    ..Default::default()
                },
                ..Default::default()
            },
            use_trash: true,
        }
    }

    fn store(ui: &Headless) -> SyncProfileStore {
        SyncProfileStore::load(&ui.app.sync_profiles.path).unwrap()
    }

    fn save(ui: &Headless, profiles: &[SyncProfile]) {
        let mut store = store(ui);
        for profile in profiles {
            store.upsert(profile.clone());
        }
        store.save().unwrap();
    }

    /// Sites `a` and `b`, a profile for each, and no session.
    fn started() -> (Headless, Events, Commands, [SyncProfile; 2]) {
        let mut ui = Headless::new();
        let (events, commands) = ui.detach_backend();
        for tab in &mut ui.app.tabs {
            tab.connected = false;
            tab.queue_items.clear();
        }
        let profiles = ["a", "b"].map(|name| {
            let site = site(name, &ui.app.vault);
            ui.app.site_store.upsert(site.clone()).unwrap();
            profile(&format!("to {name}"), &site)
        });
        save(&ui, &profiles);
        ui.app.sync_dialog.choose_profile(None);
        (ui, events, commands, profiles)
    }

    /// The first tab has a session of site `a`, and the Synchronize dialog is open.
    fn opened() -> (Headless, Events, Commands, [SyncProfile; 2]) {
        let (mut ui, events, commands, profiles) = started();
        let tab = &mut ui.app.tabs[0];
        (tab.connected, tab.site_id, tab.server) = (true, profiles[0].site_id, Some(identity("a")));
        ui.app.active_tab = 0;
        ui.app.open_sync_dialog();
        ui.settle();
        (ui, events, commands, profiles)
    }

    fn login(cmd: UiCommand) -> Option<(Uuid, String)> {
        match cmd {
            UiCommand::Connect { tab_id, config, .. } => Some((tab_id, config.host)),
            _ => None,
        }
    }

    fn comparison(cmd: UiCommand) -> Option<(Uuid, SyncScope, Option<ServerIdentity>)> {
        match cmd {
            UiCommand::SyncPreview { id, scope, server } => Some((id, scope, server)),
            _ => None,
        }
    }

    fn execution(cmd: UiCommand) -> Option<crate::messages::SyncRun> {
        match cmd {
            UiCommand::SyncExecute { run, .. } => Some(run),
            _ => None,
        }
    }

    /// Chooses it in the list of the dialog.
    fn choose(ui: &mut Headless, name: &str) {
        let id = ui.app.sync_dialog.profiles.listed.iter().find(|(_, listed)| listed == name);
        let id = id.map(|(id, _)| *id).expect(name);
        ui.app.sync_dialog.profiles.request = Some(ProfileRequest::Choose(Some(id)));
        ui.settle();
    }

    #[test]
    fn profile_from_the_menu_connects_and_compares_but_changes_nothing() {
        let (mut ui, events, mut commands, [profile, _]) = started();
        let txt = en();
        ui.click_text(txt.menu_commands);
        ui.click_text(txt.sp_menu);
        ui.click_text("to a");
        ui.settle();
        let (tab_id, host) = sent(&mut commands, login).expect("login");
        assert_eq!(host, "a");
        ui.settle();
        assert!(sent(&mut commands, comparison).is_none() && !ui.app.sync_dialog.open);

        events.send(connected(tab_id, identity("a"))).unwrap();
        ui.settle();
        let (id, scope, server) = sent(&mut commands, comparison).expect("comparison");
        assert_eq!((scope.tab_id, server), (tab_id, Some(identity("a"))));
        assert_eq!((&scope.local_root, scope.remote_root.as_str()), (&profile.local_dir, "/www"));
        let json = |options: &SyncOptions| serde_json::to_value(options).unwrap();
        assert_eq!(json(&scope.options), json(&profile.options));
        assert!(ui.app.sync_dialog.open && ui.shows_part("Remote: /www"));
        assert!(ui.shows("to a") && !ui.shows(txt.sp_changed));

        let found = rscp_core::SyncComparison {
            checklist: vec![SyncChecklistItem {
                relative_path: "gone".into(),
                is_dir: false,
                kind: SyncActionKind::DeleteRemote,
                local_size: None,
                remote_size: Some(1),
                local_mtime: None,
                remote_mtime: None,
                selected: true,
            }],
            ..Default::default()
        };
        let server = identity("a");
        events.send(AppEvent::SyncChecklistReady { id, server, found }).unwrap();
        ui.settle();
        ui.wait_until_seen();
        assert!(ui.shows("gone"));
        assert!(sent(&mut commands, execution).is_none());

        ui.app.prefs.use_recycle_bin = false;
        ui.click_button(txt.sync_execute, txt.sync_preview);
        let run = sent(&mut commands, execution).expect("only by the user");
        assert!(run.use_trash, "as the profile says");
        assert_eq!(json(&run.scope.options), json(&profile.options));
    }

    #[test]
    fn profile_uses_only_a_session_of_its_own_server() {
        let (mut ui, events, mut commands, [profile, _]) = started();
        // The second tab is there already.
        let tab = &mut ui.app.tabs[1];
        (tab.connected, tab.site_id, tab.server) = (true, profile.site_id, Some(identity("a")));
        let tab_id = tab.id;
        ui.app.active_tab = 0;
        ui.app.open_sync_profile(profile.clone());
        let (_, scope, _) = sent(&mut commands, comparison).expect("comparison");
        assert_eq!((scope.tab_id, ui.app.active_tab), (tab_id, 1));
        ui.app.sync_dialog.open = false;

        // It was opened from the site, but that has led to another server then.
        ui.app.tabs[1].server = Some(identity("elsewhere"));
        ui.app.open_sync_profile(profile);
        let (other, _) = sent(&mut commands, login).expect("a session of its own");
        assert_ne!(other, tab_id);
        // And this one gets elsewhere, too.
        events.send(connected(other, identity("elsewhere"))).unwrap();
        ui.settle();
        assert!(sent(&mut commands, comparison).is_none());
        assert!(ui.app.error_messages[0].starts_with(en().sp_other_server));
        assert!(ui.app.sync_dialog.profiles.chosen.is_none());
    }

    #[test]
    fn profile_is_forgotten_when_the_login_fails_or_is_given_up() {
        for is_failure in [true, false] {
            let (mut ui, events, mut commands, [profile, _]) = started();
            ui.app.open_sync_profile(profile);
            ui.settle();
            let (tab_id, _) = sent(&mut commands, login).expect("login");
            assert!(ui.app.sync_profiles.wish.is_some());
            if is_failure {
                let error = "refused".into();
                events.send(AppEvent::ConnectFailed { tab_id, error }).unwrap();
            } else {
                ui.app.disconnect_tab_by_id(tab_id);
            }
            ui.settle();
            assert!(ui.app.sync_profiles.wish.is_none());
            // The user logs in later for something else.
            ui.app.tab_by_id_mut(tab_id).unwrap().connecting = true;
            events.send(connected(tab_id, identity("a"))).unwrap();
            ui.settle();
            assert!(sent(&mut commands, comparison).is_none());
            assert!(!ui.app.sync_dialog.open);
        }
    }

    #[test]
    fn profile_waits_for_the_master_password() {
        for is_given in [true, false] {
            let (mut ui, events, mut commands, _) = started();
            let path = ui.dir.path().join("locked").join("sites.json");
            let mut sites = SiteStore::load(&path).unwrap();
            let mut vault = Vault::new_machine_default();
            let site = site("a", &vault);
            let profile = profile("locked", &site);
            sites.upsert(site).unwrap();
            sites.save().unwrap();
            sites.change_master_password(&mut vault, "", "master").unwrap();
            ui.app.site_store = SiteStore::load(&path).unwrap();
            ui.app.vault = ui.app.site_store.initial_vault();
            ui.app.open_sync_profile(profile);
            ui.settle();
            assert!(ui.shows(en().vault_ask_locked) && sent(&mut commands, login).is_none());
            assert!(ui.app.sync_profiles.wish.is_some());
            if !is_given {
                ui.press(NONE, Key::Escape);
                ui.settle();
                assert!(ui.app.sync_profiles.wish.is_none());
                continue;
            }
            ui.step(vec![egui::Event::Text("master".into())]);
            ui.press(NONE, Key::Enter);
            ui.settle();
            let (tab_id, _) = sent(&mut commands, login).expect("login");
            events.send(connected(tab_id, identity("a"))).unwrap();
            ui.settle();
            assert!(sent(&mut commands, comparison).is_some());
        }
    }

    #[test]
    fn profile_that_cannot_be_used_is_told() {
        let (mut ui, _events, mut commands, [profile, _]) = started();
        let gone = SyncProfile {
            site_id: Some(Uuid::new_v4()),
            site_name: "Work/gone".into(),
            ..profile.clone()
        };
        let no_dir = SyncProfile {
            local_dir: PathBuf::new(),
            ..profile.clone()
        };
        for (profile, message, name) in [
            (gone, en().sp_no_site, "Work/gone"),
            (no_dir, en().sp_no_dirs, "to a"),
        ] {
            ui.app.open_sync_profile(profile);
            ui.settle();
            let told = std::mem::take(&mut ui.app.error_messages);
            assert!(told.len() == 1 && told[0].starts_with(message) && told[0].contains(name));
            assert!(commands.try_recv().is_err() && !ui.app.sync_dialog.open);
        }
        // The site was made anew, so it is found by its name.
        let renewed = SyncProfile {
            site_id: Some(Uuid::new_v4()),
            ..profile
        };
        ui.app.open_sync_profile(renewed);
        assert!(sent(&mut commands, login).is_some());
    }

    #[test]
    fn dialog_lists_and_uses_the_profiles_of_its_site() {
        let (mut ui, events, mut commands, [profile, _]) = opened();
        let txt = en();
        let listed = &ui.app.sync_dialog.profiles.listed;
        assert_eq!(listed[..], [(profile.id, "to a".to_string())]);
        choose(&mut ui, "to a");
        let summary = format!("{}: ", txt.sp_transfer);
        assert!(ui.shows_part(&summary) && ui.shows_part("1234") && ui.shows(txt.sp_newer_only));
        assert!(ui.shows_part("Remote: /www") && !ui.shows(txt.sp_changed));

        // The panels go elsewhere, but the dialog stays.
        ui.app.tabs[0].remote_dir = "/elsewhere".into();
        ui.settle();
        ui.click_text(txt.sync_delete_extra);
        ui.settle();
        assert!(ui.shows(txt.sp_changed));
        ui.click_text(txt.sync_preview);
        let (id, scope, _) = sent(&mut commands, comparison).expect("comparison");
        assert_eq!(scope.remote_root, "/www");
        assert!(!scope.options.delete_extraneous && scope.options.newer_only);
        let missing = scope.local_root.clone();
        let failure = SyncFailure::NoLocalDir(missing.clone());
        events.send(AppEvent::SyncFailed { id, failure }).unwrap();
        ui.settle();
        let message = format!("{} {}", txt.sync_err_no_local_dir, missing.display());
        assert_eq!(ui.app.error_messages, [message.as_str()]);
        ui.app.error_messages.clear();

        // Without the profile it is about the panels again, with the general settings.
        ui.app.sync_dialog.profiles.request = Some(ProfileRequest::Choose(None));
        ui.settle();
        assert!(ui.shows_part("Remote: /elsewhere") && !ui.shows_part(&summary));

        // The profile is not taken along to another server.
        choose(&mut ui, "to a");
        let tab_id = ui.app.tabs[0].id;
        events.send(connected(tab_id, identity("b"))).unwrap();
        ui.settle();
        assert!(ui.app.sync_dialog.profiles.chosen.is_none());
        assert!(ui.app.sync_dialog.profiles.listed.is_empty() && ui.shows(txt.sp_needs_site));
        ui.click_text(txt.sync_preview);
        let (_, scope, _) = sent(&mut commands, comparison).expect("comparison");
        assert_eq!(scope.remote_root, "/start");
    }

    #[test]
    fn profile_stays_with_its_execution() {
        let (mut ui, _events, mut commands, [profile, _]) = opened();
        choose(&mut ui, "to a");
        let scope = SyncScope {
            tab_id: ui.app.tabs[0].id,
            local_root: profile.local_dir.clone(),
            remote_root: profile.remote_dir.clone(),
            options: ui.app.sync_dialog.options(&TransferOptions::default()),
        };
        ui.app.sync_dialog.checklist = Some(SyncChecklist::new(scope, identity("a"), Vec::new()));
        assert!(ui.app.sync_dialog.begin_execution(false, en()).is_some());
        // Opened again while it is running.
        ui.app.open_sync_dialog();
        ui.settle();
        assert!(ui.app.sync_dialog.profiles.chosen.is_some() && ui.shows_part("Remote: /www"));
        ui.app.open_sync_profile(profile);
        assert!(ui.app.error_messages[0].starts_with(en().sp_busy));
        assert!(sent(&mut commands, comparison).is_none());
    }

    #[test]
    fn profile_is_saved_updated_and_deleted() {
        let (mut ui, _events, _commands, [first, second]) = opened();
        let txt = en();
        ui.app.transfer_options.speed_limit_bps = Some(77 * 1024);
        ui.app.sync_dialog.direction = SyncDirection::Both;
        ui.click_text(txt.sp_save_as);
        ui.settle();
        for letter in ["N", "e", "w"] {
            ui.step(vec![egui::Event::Text(letter.into())]);
        }
        ui.press(NONE, Key::Enter);
        ui.settle();
        let saved = store(&ui).find_by_name("new").cloned().expect("saved");
        assert_eq!((saved.name.as_str(), saved.site_id), ("New", first.site_id));
        assert_eq!(saved.site_name, "a");
        assert_eq!(saved.local_dir, ui.app.tabs[0].local_dir);
        assert_eq!(saved.remote_dir, ui.app.tabs[0].remote_dir);
        assert_eq!(saved.options.direction, SyncDirection::Both);
        assert_eq!(saved.options.transfer_options.speed_limit_bps, Some(77 * 1024));
        assert_eq!(saved.use_trash, ui.app.prefs.use_recycle_bin);
        let chosen_id = |ui: &Headless| ui.app.sync_dialog.profiles.chosen.as_ref().map(|p| p.id);
        assert_eq!(chosen_id(&ui), Some(saved.id));

        // It does not follow the general settings.
        assert!(saved.use_trash);
        ui.app.prefs.use_recycle_bin = false;
        ui.app.transfer_options.speed_limit_bps = None;
        ui.app.sync_dialog.recursive = false;
        ui.settle();
        assert!(ui.shows(txt.sp_changed));
        ui.click_text(txt.sp_update);
        ui.settle();
        assert!(!ui.shows(txt.sp_changed));
        let updated = store(&ui).find_by_name("new").cloned().unwrap();
        assert_eq!((updated.id, updated.options.recursive), (saved.id, false));
        assert!(updated.use_trash, "local files would be deleted for good from now on");
        assert_eq!(updated.options.transfer_options.speed_limit_bps, Some(77 * 1024));

        // The name of another one, whose site is told.
        ui.click_text(txt.sp_save_as);
        ui.settle();
        ui.step(vec![egui::Event::Text("TO B".into())]);
        ui.press(NONE, Key::Enter);
        ui.settle();
        ui.wait_until_seen();
        assert!(ui.shows(txt.sp_ask_overwrite) && ui.shows("to b (b)"));
        ui.press(NONE, Key::Escape);
        ui.settle();
        assert_eq!(store(&ui).find_by_name("to b").unwrap().site_id, second.site_id);
        assert!(ui.app.sync_dialog.open);
        ui.click_text(txt.sp_save_as);
        ui.settle();
        ui.step(vec![egui::Event::Text("to b".into())]);
        ui.press(NONE, Key::Enter);
        ui.settle();
        ui.click_text(txt.sp_overwrite);
        ui.settle();
        let replaced = store(&ui).find_by_name("to b").cloned().unwrap();
        assert_eq!((replaced.id, replaced.site_id), (second.id, first.site_id));

        ui.click_button(txt.btn_delete, txt.sp_update);
        ui.settle();
        assert!(ui.shows(txt.sp_ask_delete) && store(&ui).find_by_name("to b").is_some());
        ui.click_button(txt.btn_delete, txt.sp_ask_delete);
        ui.settle();
        assert!(store(&ui).find_by_name("to b").is_none() && chosen_id(&ui).is_none());
        assert_eq!(store(&ui).list().len(), 2);
    }

    #[test]
    fn profile_that_is_not_written_does_not_look_saved() {
        let (mut ui, _events, _commands, _) = opened();
        // The file cannot be written where a directory is.
        let path = ui.dir.path().join("taken");
        std::fs::create_dir(&path).unwrap();
        ui.app.sync_profiles.path = path;
        ui.app.save_sync_profile("New".into(), None);
        let told = &ui.app.error_messages;
        assert!(told.iter().any(|message| message.starts_with(en().sp_err_save)), "{told:?}");
        assert!(ui.app.sync_dialog.profiles.chosen.is_none());
        assert!(ui.app.sync_dialog.profiles.listed.is_empty());
    }

    #[test]
    fn session_without_a_site_has_no_profiles() {
        let (mut ui, _events, _commands, _) = opened();
        ui.app.tabs[0].site_id = None;
        ui.app.open_sync_dialog();
        ui.settle();
        assert!(ui.shows(en().sp_needs_site));
        ui.click_text(en().sp_save_as);
        ui.settle();
        assert!(!ui.app.sync_profiles.is_asking());
        assert_eq!(store(&ui).list().len(), 2);
    }

    #[cfg(windows)]
    #[test]
    fn variables_in_the_local_directory_stay_in_the_profile() {
        let (mut ui, _events, mut commands, [profile, _]) = started();
        std::env::set_var("RSCP_PROFILE_TEST", r"C:\Data");
        let typed = PathBuf::from(r"%RSCP_PROFILE_TEST%\web");
        let profile = SyncProfile {
            local_dir: typed.clone(),
            ..profile
        };
        save(&ui, std::slice::from_ref(&profile));
        let tab = &mut ui.app.tabs[0];
        (tab.connected, tab.site_id, tab.server) = (true, profile.site_id, Some(identity("a")));
        ui.app.active_tab = 0;
        ui.app.open_sync_profile(profile);
        let (_, scope, _) = sent(&mut commands, comparison).expect("comparison");
        assert_eq!(scope.local_root, Path::new(r"C:\Data\web"));
        ui.app.save_sync_profile("copy".into(), None);
        assert_eq!(store(&ui).find_by_name("copy").unwrap().local_dir, typed);
    }
}
