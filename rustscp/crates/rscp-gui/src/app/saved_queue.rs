//! Questions about transfers that earlier sessions have not completed.

use super::*;
use crate::dialog_keys::question_keys;
use crate::dialogs::{dialog_footer, dialog_header, log_in_to_site, white_box};
use crate::progress_dialog::direction_meta;
use rscp_core::{QueueTaskKind, SavedQueueItem};
use rscp_storage::SavedQueue;

type FoundQueues = Vec<(PathBuf, SavedQueue)>;

/// How many of the transfers are named.
const NAMED_ITEMS: usize = 5;

/// Frames after which a new window can be put behind another one. egui puts it on top in the first
/// one, whatever else is asked for.
const PLACED: u8 = 2;

/// For the session of a tab, just after it was opened.
struct SavedQuestion {
    tab_id: Uuid,
    server: ServerIdentity,
    queues: FoundQueues,
}

/// All that is left of one server when the program starts.
struct LeftServer {
    key: String,
    title: String,
    site_id: Option<Uuid>,
    count: usize,
    saved_at: DateTime<Utc>,
    paths: Vec<PathBuf>,
}

#[derive(Default)]
pub(super) struct SavedQueueDialogs {
    questions: Vec<SavedQuestion>,
    left: Vec<LeftServer>,
    /// How many frames the window with `left` was drawn, up to [`PLACED`].
    left_frames: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SavedAnswer {
    Resume,
    Drop,
    Later,
}

fn saved_text(count: usize, at: DateTime<Utc>, txt: &UiText) -> String {
    let at = at.with_timezone(&Local).format("%Y-%m-%d %H:%M");
    format!("{} {count}, {} {at}", txt.sq_count, txt.sq_saved_at)
}

/// Where the item comes from, and in which direction it goes. Deletions are never kept.
fn item_source(item: &SavedQueueItem) -> Option<(TransferDirection, String)> {
    match &item.task {
        QueueTaskKind::UploadFile { local, .. }
        | QueueTaskKind::UploadDir { local, .. }
        | QueueTaskKind::MoveLocalToRemote { local, .. } => {
            Some((TransferDirection::Upload, local.display().to_string()))
        }
        QueueTaskKind::DownloadFile { remote, .. }
        | QueueTaskKind::DownloadDir { remote, .. }
        | QueueTaskKind::MoveRemoteToLocal { remote, .. } => {
            Some((TransferDirection::Download, remote.clone()))
        }
        QueueTaskKind::DeleteRemote { .. } | QueueTaskKind::DeleteLocal { .. } => None,
    }
}

fn group_by_server(queues: FoundQueues) -> Vec<LeftServer> {
    let mut servers: Vec<LeftServer> = Vec::new();
    for (path, queue) in queues {
        let count = queue.items.len();
        match servers.iter_mut().find(|server| server.key == queue.server_key) {
            Some(server) => {
                // The last one knows best how the site is called now.
                server.title = queue.title;
                server.site_id = queue.site_id.or(server.site_id);
                server.saved_at = server.saved_at.max(queue.saved_at);
                server.count += count;
                server.paths.push(path);
            }
            None => servers.push(LeftServer {
                key: queue.server_key,
                title: queue.title,
                site_id: queue.site_id,
                count,
                saved_at: queue.saved_at,
                paths: vec![path],
            }),
        }
    }
    servers
}

impl RustScpApp {
    pub(super) fn saved_queues_found(
        &mut self,
        session: Option<(Uuid, ServerIdentity)>,
        queues: FoundQueues,
    ) {
        let Some((tab_id, server)) = session else {
            self.saved_dialogs.left = group_by_server(queues);
            self.saved_dialogs.left_frames = 0;
            return;
        };
        self.saved_dialogs.questions.retain(|question| question.tab_id != tab_id);
        self.saved_dialogs.questions.push(SavedQuestion {
            tab_id,
            server,
            queues,
        });
    }

    pub(super) fn saved_queues_taken(&mut self) {
        let message = UiText::for_lang(self.prefs.lang).sq_taken.to_string();
        self.push_log(LogLevel::Info, message);
    }

    /// The list of the start is only for a program that does nothing yet. Every session that is
    /// opened asks about its own server.
    fn shows_left_queues(&self) -> bool {
        !self.saved_dialogs.left.is_empty() && !self.tabs.iter().any(SessionTab::can_disconnect)
    }

    pub(super) fn is_asking_about_saved_queues(&self) -> bool {
        !self.saved_dialogs.questions.is_empty() || self.shows_left_queues()
    }

    pub(super) fn render_saved_queues(&mut self, ctx: &egui::Context, txt: &UiText) {
        if self.tabs.iter().any(|tab| tab.connected) {
            self.saved_dialogs.left.clear();
        }
        let tabs = &self.tabs;
        self.saved_dialogs.questions.retain(|question| {
            tabs.iter().any(|tab| {
                tab.id == question.tab_id
                    && tab.connected
                    && tab.server.as_ref() == Some(&question.server)
            })
        });
        if let Some(question) = self.saved_dialogs.questions.first() {
            if let Some(answer) = show_saved_question(ctx, question, txt) {
                let question = self.saved_dialogs.questions.remove(0);
                self.answer_saved_question(question, answer);
            }
        }
        if self.shows_left_queues() {
            self.show_left_queues(ctx, txt);
        }
    }

    fn answer_saved_question(&mut self, question: SavedQuestion, answer: SavedAnswer) {
        let paths: Vec<_> = question.queues.into_iter().map(|(path, _)| path).collect();
        if answer != SavedAnswer::Later {
            // Another tab of this server has the same question.
            for other in &mut self.saved_dialogs.questions {
                other.queues.retain(|(path, _)| !paths.contains(path));
            }
            self.saved_dialogs.questions.retain(|other| !other.queues.is_empty());
        }
        match answer {
            SavedAnswer::Later => {}
            SavedAnswer::Drop => {
                let _ = self.cmd_tx.send(UiCommand::DropSavedQueues { paths });
            }
            SavedAnswer::Resume => {
                self.prefs.show_queue_panel = true;
                self.bottom_tab_queue = true;
                let _ = self.cmd_tx.send(UiCommand::ResumeSavedQueues {
                    tab_id: question.tab_id,
                    server: question.server,
                    paths,
                });
            }
        }
    }

    /// The site that leads to the server of these transfers, unless it was deleted or is used for
    /// another server now.
    fn site_of(&self, left: &LeftServer) -> Option<Uuid> {
        let server: ServerIdentity = serde_json::from_str(&left.key).ok()?;
        let site = self.site_store.list().iter().find(|site| Some(site.id) == left.site_id)?;
        let is_same = site.protocol == server.protocol
            && site.host.trim().to_lowercase() == server.host
            && site.port == server.port;
        is_same.then_some(site.id)
    }

    fn show_left_queues(&mut self, ctx: &egui::Context, txt: &UiText) {
        const WIDTH: f32 = 440.0;
        const LIST_HEIGHT: f32 = 260.0;
        let mut open = true;
        let mut close = false;
        let mut connect = None;
        let mut dropped = None;
        let shown: Vec<_> = self.saved_dialogs.left.iter().map(|left| &left.key).collect();
        let keys = question_keys(ctx, "winscp_left_queues", shown);
        // In the corner, where it leaves most of the Login dialog free.
        let height = 135.0 + (80.0 * self.saved_dialogs.left.len() as f32).min(LIST_HEIGHT);
        let corner = ctx.content_rect().right_bottom() - vec2(WIDTH + 28.0, height);
        egui::Window::new(txt.sq_title)
            .id(egui::Id::new("winscp_left_queues"))
            .open(&mut open)
            .default_pos(corner.max(egui::pos2(16.0, 36.0)))
            .default_width(WIDTH)
            .min_width(WIDTH)
            .max_width(WIDTH)
            .resizable(false)
            .collapsible(false)
            .show(ctx, |ui| {
                ui.add(egui::Label::new(txt.sq_left).wrap());
                ui.add_space(4.0);
                white_box(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ScrollArea::vertical().max_height(LIST_HEIGHT).show(ui, |ui| {
                        for (at, left) in self.saved_dialogs.left.iter().enumerate() {
                            if at > 0 {
                                ui.separator();
                            }
                            let site = self.site_of(left);
                            ui.add(egui::Label::new(RichText::new(&left.title).strong()).wrap());
                            ui.label(RichText::new(saved_text(left.count, left.saved_at, txt)).small());
                            if site.is_none() {
                                let hint = RichText::new(txt.sq_no_site).small();
                                ui.add(egui::Label::new(hint).wrap());
                            }
                            ui.horizontal(|ui| {
                                let (standard, icon) = (DialogBtnStyle::Standard, IconKind::Connect);
                                if let Some(site) = site {
                                    let button =
                                        icons::dialog_button(ui, Some(icon), txt.sq_connect, standard, true);
                                    if button.clicked() {
                                        connect = Some(site);
                                    }
                                }
                                let label = txt.sq_drop_short;
                                if icons::dialog_button(ui, None, label, standard, true).clicked() {
                                    dropped = Some(at);
                                }
                            });
                        }
                    });
                });
                dialog_footer(ui, |ui| {
                    let standard = DialogBtnStyle::Standard;
                    close = icons::dialog_button(ui, None, txt.btn_close, standard, true).clicked();
                });
            });
        if self.saved_dialogs.left_frames < PLACED {
            self.saved_dialogs.left_frames += 1;
            if self.saved_dialogs.left_frames == PLACED && self.login_form.open {
                // It has come up by itself, so it must not get in the way of who logs in.
                let login = egui::Id::new("winscp_login_dialog_v2");
                ctx.move_to_top(egui::LayerId::new(egui::Order::Middle, login));
            }
            ctx.request_repaint();
        }
        if let Some(at) = dropped {
            let paths = self.saved_dialogs.left.remove(at).paths;
            let _ = self.cmd_tx.send(UiCommand::DropSavedQueues { paths });
        }
        if close || !open || keys.escape {
            self.saved_dialogs.left.clear();
        }
        if let Some(site) = connect {
            let (sites, vault) = (&mut self.site_store, &mut self.vault);
            if let Some(task) = log_in_to_site(site, &mut self.login_form, sites, vault, txt) {
                self.run_login_task(task);
            }
        }
    }

    /// The question about one server, or the list of the start, for the visual audit.
    pub(super) fn show_audit_saved_queues(&mut self, is_start: bool) {
        let options = TransferOptions::default();
        let item = |task| SavedQueueItem {
            task,
            options: options.clone(),
            paused: false,
            begun: false,
        };
        let mut items: Vec<_> = ["release-v2.4.tar.gz", "server.rs"]
            .map(|name| {
                item(QueueTaskKind::UploadFile {
                    local: Path::new(r"C:\Projects\rustscp-web").join(name),
                    remote: format!("/var/www/production/{name}"),
                })
            })
            .into();
        items.extend((1..=9).map(|n| {
            item(QueueTaskKind::DownloadFile {
                remote: format!("/var/log/nginx/access.log.{n}"),
                local: PathBuf::from(format!(r"C:\Backups\access.log.{n}")),
            })
        }));
        let tab = &mut self.tabs[0];
        let config = tab.config.clone().unwrap_or_default();
        let server = ServerIdentity::new(&config, None);
        let queue = SavedQueue {
            saved_at: Utc::now(),
            server_key: serde_json::to_string(&server).unwrap_or_default(),
            title: config.name,
            site_id: tab.site_id,
            was_closed: true,
            items,
        };
        if is_start {
            for tab in &mut self.tabs {
                tab.connected = false;
            }
            let other = SavedQueue {
                server_key: String::new(),
                title: "backup@nas.example.com".into(),
                site_id: None,
                ..queue.clone()
            };
            self.login_form.open = true;
            let queues = vec![("a".into(), queue), ("b".into(), other)];
            self.saved_queues_found(None, queues);
        } else {
            tab.server = Some(server.clone());
            let session = Some((tab.id, server));
            self.saved_queues_found(session, vec![("a".into(), queue)]);
        }
    }
}

fn show_saved_question(
    ctx: &egui::Context,
    question: &SavedQuestion,
    txt: &UiText,
) -> Option<SavedAnswer> {
    let mut open = true;
    let mut answer = None;
    let paths: Vec<_> = question.queues.iter().map(|(path, _)| path).collect();
    let keys = question_keys(ctx, "winscp_saved_queue_question", (question.tab_id, paths));
    egui::Window::new(txt.sq_title)
        .id(egui::Id::new("winscp_saved_queue_question"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 520.0, 260.0))
        .default_width(520.0)
        .min_width(520.0)
        .max_width(520.0)
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            let server = question.server.to_string();
            dialog_header(ui, IconKind::Retry, txt.sq_ask, Some(&server));
            for (_, queue) in &question.queues {
                ui.label(saved_text(queue.items.len(), queue.saved_at, txt));
            }
            ui.add_space(4.0);
            white_box(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let all = question.queues.iter().flat_map(|(_, queue)| &queue.items);
                let sources: Vec<_> = all.filter_map(item_source).collect();
                for (direction, path) in sources.iter().take(NAMED_ITEMS) {
                    let (icon, label, _) = direction_meta(*direction, txt);
                    ui.horizontal(|ui| {
                        icons::draw_icon(ui, icon, 14.0);
                        let text = format!("{label}: {}", shown_name(path));
                        ui.add(egui::Label::new(&text).truncate()).on_hover_text(&text);
                    });
                }
                if sources.len() > NAMED_ITEMS {
                    ui.label(format!("{} {}", txt.sq_more, sources.len() - NAMED_ITEMS));
                }
            });
            dialog_footer(ui, |ui| {
                let mut button = |icon, label, style, meaning| {
                    if icons::dialog_button(ui, icon, label, style, true).clicked() {
                        answer = Some(meaning);
                    }
                };
                button(None, txt.sq_later, DialogBtnStyle::Standard, SavedAnswer::Later);
                button(None, txt.sq_drop, DialogBtnStyle::Danger, SavedAnswer::Drop);
                let play = Some(IconKind::Play);
                button(play, txt.sq_resume, DialogBtnStyle::Primary, SavedAnswer::Resume);
            });
        });
    if answer.is_none() {
        if !open || keys.escape {
            answer = Some(SavedAnswer::Later);
        } else if keys.enter {
            answer = Some(SavedAnswer::Resume);
        }
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::super::commands::tests::{connected, identity, sent, Headless};
    use super::*;

    fn en() -> &'static UiText {
        UiText::for_lang(Lang::En)
    }

    type Events = mpsc::UnboundedSender<AppEvent>;
    type Commands = mpsc::UnboundedReceiver<UiCommand>;

    fn queue(host: &str, site_id: Option<Uuid>, names: &[&str]) -> SavedQueue {
        let item = |name: &&str| SavedQueueItem {
            task: QueueTaskKind::UploadFile {
                local: PathBuf::from(name),
                remote: format!("/{name}"),
            },
            options: TransferOptions::default(),
            paused: false,
            begun: false,
        };
        SavedQueue {
            saved_at: Utc::now(),
            server_key: serde_json::to_string(&identity(host)).unwrap(),
            title: format!("me@{host}"),
            site_id,
            was_closed: true,
            items: names.iter().map(item).collect(),
        }
    }

    /// The first tab has just been connected to server `a`, where transfers were left.
    fn asked() -> (Headless, Events, Commands) {
        let mut ui = Headless::new();
        let (events, commands) = ui.detach_backend();
        let tab_id = ui.app.tabs[0].id;
        events.send(connected(tab_id, identity("a"))).unwrap();
        events.send(found_for(tab_id, "a", "one.json")).unwrap();
        ui.settle();
        (ui, events, commands)
    }

    fn found_for(tab_id: Uuid, host: &str, file: &str) -> AppEvent {
        AppEvent::SavedQueuesFound {
            session: Some((tab_id, identity(host))),
            queues: vec![(file.into(), queue(host, None, &["1", "2", "3", "4", "5", "6", "7"]))],
        }
    }

    #[derive(Debug, PartialEq)]
    enum Told {
        Resume(Uuid, Vec<PathBuf>),
        Drop(Vec<PathBuf>),
    }

    fn told(cmd: UiCommand) -> Option<Told> {
        match cmd {
            UiCommand::ResumeSavedQueues { tab_id, paths, .. } => Some(Told::Resume(tab_id, paths)),
            UiCommand::DropSavedQueues { paths } => Some(Told::Drop(paths)),
            _ => None,
        }
    }

    #[test]
    fn user_is_asked_about_unfinished_transfers_of_the_server() {
        let txt = en();
        let paths = || vec![PathBuf::from("one.json")];
        for answer in ["enter", "escape", "drop", "later"] {
            let (mut ui, _events, mut commands) = asked();
            let tab_id = ui.app.tabs[0].id;
            assert!(ui.shows(txt.sq_ask) && ui.shows(&identity("a").to_string()));
            assert!(ui.shows_part(&format!("{} 7", txt.sq_count)));
            assert!(ui.shows(&format!("{}: 5", txt.q_op_upload)));
            assert!(!ui.shows(&format!("{}: 6", txt.q_op_upload)));
            assert!(ui.shows(&format!("{} 2", txt.sq_more)));
            // Nobody can have read it yet.
            ui.press(egui::Modifiers::NONE, Key::Enter);
            assert_eq!(sent(&mut commands, told), None);
            ui.wait_until_seen();
            let expected = match answer {
                "enter" => {
                    ui.app.prefs.show_queue_panel = false;
                    ui.press(egui::Modifiers::NONE, Key::Enter);
                    assert!(ui.app.prefs.show_queue_panel);
                    Some(Told::Resume(tab_id, paths()))
                }
                "escape" => {
                    ui.press(egui::Modifiers::NONE, Key::Escape);
                    None
                }
                "drop" => {
                    ui.click_button(txt.sq_drop, txt.sq_later);
                    Some(Told::Drop(paths()))
                }
                _ => {
                    ui.click_button(txt.sq_later, txt.sq_drop);
                    None
                }
            };
            ui.settle();
            assert_eq!(sent(&mut commands, told), expected, "{answer}");
            assert!(!ui.shows(txt.sq_ask) && !ui.app.any_modal_open());
        }
    }

    #[test]
    fn question_belongs_to_the_session() {
        let (mut ui, events, mut commands) = asked();
        let txt = en();
        ui.app.tabs[0].connected = false;
        ui.settle();
        assert!(!ui.shows(txt.sq_ask));
        ui.app.tabs[0].connected = true;
        ui.settle();
        assert!(!ui.shows(txt.sq_ask), "it is asked again only for a new session");

        // Two tabs of the same server have the same question.
        for tab in [0, 1] {
            let tab_id = ui.app.tabs[tab].id;
            events.send(connected(tab_id, identity("a"))).unwrap();
            events.send(found_for(tab_id, "a", "one.json")).unwrap();
        }
        ui.settle();
        ui.click_button(txt.sq_resume, txt.sq_later);
        ui.settle();
        assert!(!ui.shows(txt.sq_ask));
        assert!(sent(&mut commands, told).is_some() && sent(&mut commands, told).is_none());

        // Another program was faster.
        events.send(AppEvent::SavedQueuesTaken).unwrap();
        ui.settle();
        assert!(ui.app.logs.iter().any(|log| log.message == txt.sq_taken));
        assert!(ui.app.error_messages.is_empty());
    }

    fn add_site(ui: &mut Headless, host: &str) -> Uuid {
        let config = SessionConfig {
            name: host.into(),
            host: host.into(),
            username: "me".into(),
            auth: AuthMethod::Password("secret".into()),
            ..Default::default()
        };
        let site = SiteEntry::from_config(&config, "", &ui.app.vault).unwrap();
        let id = site.id;
        ui.app.site_store.upsert(site).unwrap();
        id
    }

    /// As after the start of the program, with transfers for the known site `a`, for a site that was
    /// deleted, and for one that leads elsewhere now.
    fn started() -> (Headless, Events, Commands, Uuid) {
        let mut ui = Headless::new();
        let (events, commands) = ui.detach_backend();
        for tab in &mut ui.app.tabs {
            tab.connected = false;
            tab.queue_items.clear();
        }
        let site = add_site(&mut ui, "a");
        let moved = add_site(&mut ui, "elsewhere");
        let queues = vec![
            ("1".into(), queue("a", Some(site), &["x"])),
            ("2".into(), queue("gone", Some(Uuid::new_v4()), &["y"])),
            ("3".into(), queue("a", None, &["z"])),
            ("4".into(), queue("c", Some(moved), &["z"])),
        ];
        events.send(AppEvent::SavedQueuesFound { session: None, queues }).unwrap();
        ui.settle();
        (ui, events, commands, site)
    }

    fn opened(cmd: UiCommand) -> Option<(String, Option<Uuid>)> {
        match cmd {
            UiCommand::Connect { config, site_id, .. } => Some((config.host, site_id)),
            _ => None,
        }
    }

    #[test]
    fn list_of_the_start_connects_only_to_known_sites() {
        let (mut ui, _events, mut commands, site) = started();
        let txt = en();
        assert!(ui.shows(txt.sq_left) && ui.app.any_modal_open());
        for title in ["me@a", "me@gone", "me@c"] {
            assert_eq!(ui.places_of(title).len(), 1, "{title}");
        }
        assert!(ui.shows_part(&format!("{} 2", txt.sq_count)), "two files of one server");
        assert_eq!(ui.places_of(txt.sq_connect).len(), 1);
        ui.click_text(txt.sq_connect);
        ui.settle();
        assert_eq!(sent(&mut commands, opened), Some(("a".into(), Some(site))));
        assert!(!ui.shows(txt.sq_left), "the session asks about its own ones");
    }

    #[test]
    fn list_of_the_start_can_be_emptied_or_closed() {
        let (mut ui, _events, mut commands, _) = started();
        let txt = en();
        ui.click_button(txt.sq_drop_short, "me@a");
        ui.settle();
        assert_eq!(sent(&mut commands, told), Some(Told::Drop(vec!["1".into(), "3".into()])));
        assert!(!ui.shows("me@a") && ui.shows("me@gone"));
        ui.wait_until_seen();
        ui.press(egui::Modifiers::NONE, Key::Escape);
        ui.settle();
        assert!(!ui.shows(txt.sq_left) && !ui.app.any_modal_open());
        assert_eq!(sent(&mut commands, told), None, "the others stay");
    }

    #[test]
    fn list_of_the_start_leaves_the_login_dialog_its_keys() {
        let mut ui = Headless::new();
        let (events, _commands) = ui.detach_backend();
        for tab in &mut ui.app.tabs {
            tab.connected = false;
        }
        ui.app.login_form = LoginFormState::new_open();
        ui.settle();
        let queues = vec![("1".into(), queue("a", None, &["x"]))];
        events.send(AppEvent::SavedQueuesFound { session: None, queues }).unwrap();
        ui.settle();
        ui.wait_until_seen();
        assert!(ui.shows(en().sq_left) && ui.app.login_form.open);
        ui.press(egui::Modifiers::NONE, Key::Escape);
        ui.settle();
        assert!(!ui.app.login_form.open && ui.shows(en().sq_left));
        ui.wait_until_seen();
        ui.press(egui::Modifiers::NONE, Key::Escape);
        ui.settle();
        assert!(!ui.shows(en().sq_left));
    }

    #[test]
    fn changes_in_the_login_dialog_are_not_lost_by_connecting_from_the_list() {
        let (mut ui, _events, mut commands, site) = started();
        let other = add_site(&mut ui, "b");
        let entry = ui.app.site_store.list().iter().find(|s| s.id == other).unwrap().clone();
        ui.app.login_form.load_site(&entry, &ui.app.vault);
        ui.app.login_form.editing_saved_site = true;
        ui.settle();
        ui.app.login_form.host = "typed".into();
        assert!(ui.app.login_form.has_unsaved_edit());
        ui.click_text(en().sq_connect);
        ui.settle();
        assert_eq!(sent(&mut commands, opened), None);
        assert!(ui.shows(en().site_leave_ask));
        ui.click_button(en().btn_dont_save, en().site_leave_ask);
        ui.settle();
        assert_eq!(sent(&mut commands, opened), Some(("a".into(), Some(site))));
    }

    #[test]
    fn list_of_the_start_asks_for_the_master_password() {
        let (mut ui, _events, mut commands, _) = started();
        let path = ui.dir.path().join("locked").join("sites.json");
        let mut store = SiteStore::load(&path).unwrap();
        let mut vault = Vault::new_machine_default();
        let config = SessionConfig {
            name: "a".into(),
            host: "a".into(),
            username: "me".into(),
            auth: AuthMethod::Password("secret".into()),
            ..Default::default()
        };
        let site = SiteEntry::from_config(&config, "", &vault).unwrap();
        ui.app.saved_dialogs.left[0].site_id = Some(site.id);
        store.upsert(site).unwrap();
        store.save().unwrap();
        store.change_master_password(&mut vault, "", "master").unwrap();
        ui.app.site_store = SiteStore::load(&path).unwrap();
        ui.app.vault = ui.app.site_store.initial_vault();
        ui.settle();
        ui.click_text(en().sq_connect);
        ui.settle();
        assert!(ui.shows(en().vault_ask_locked) && sent(&mut commands, opened).is_none());
        ui.step(vec![egui::Event::Text("master".into())]);
        ui.press(egui::Modifiers::NONE, Key::Enter);
        ui.settle();
        assert_eq!(sent(&mut commands, opened).map(|(host, _)| host).as_deref(), Some("a"));
    }

    #[test]
    fn option_reaches_the_backend_and_tests_keep_nothing() {
        let mut ui = Headless::new();
        let tab_id = ui.app.tabs[0].id;
        assert!(!ui.app.saved_queues.keeps(tab_id));
        ui.app.saved_queues = SavedQueues::new(Some(ui.dir.path().join("queue")), true);
        assert!(ui.app.saved_queues.keeps(tab_id));
        ui.app.prefs_dialog.page = PrefsPage::TransferQueue;
        ui.app.prefs_dialog.open = true;
        ui.click_text(en().prefs_save_queue);
        assert!(ui.app.saved_queues.keeps(tab_id), "not before OK");
        ui.click_button(en().btn_ok, en().btn_cancel);
        ui.settle();
        assert!(!ui.app.prefs.save_queue && !ui.app.saved_queues.keeps(tab_id));
        // Files of older versions do not have the options.
        let mut old = serde_json::to_value(AppPreferences::default()).unwrap();
        for option in ["save_queue", "notify_when_done"] {
            old.as_object_mut().unwrap().remove(option);
        }
        let old: AppPreferences = serde_json::from_value(old).unwrap();
        assert!(old.save_queue && old.notify_when_done);
    }
}
