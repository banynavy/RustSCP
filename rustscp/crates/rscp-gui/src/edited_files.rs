//! Remote files opened in external editors. They belong to a tab and a server and not to one
//! connection, so changes that could not be uploaded survive closing the session.

use crate::app::{shown_name, shown_text};
use crate::dialog_keys::{message_keys, question_keys, register_window};
use crate::dialogs::{centered_window_pos, dialog_footer, dialog_header, white_box};
use crate::i18n::UiText;
use crate::icons::{self, DialogBtnStyle, IconKind};
use crate::messages::ServerIdentity;
use egui::{Color32, RichText, ScrollArea};
use rscp_core::{
    CoreResult, DiscardResult, EditedFile, EditedFileState, EditorEvent, EditorManager,
    RemoteFileSystem,
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Clone)]
struct Entry {
    tab_id: Uuid,
    server: ServerIdentity,
    manager: Arc<EditorManager>,
    connected: bool,
    /// What the manager works with, as long as the session is open.
    link: Option<EditorLink>,
    /// How many sessions it has been used in.
    sessions: u64,
}

#[derive(Clone)]
struct EditorLink {
    fs: Arc<dyn RemoteFileSystem>,
    events: mpsc::UnboundedSender<EditorEvent>,
}

/// A file whose last saved changes are not on the server.
#[derive(Debug, Clone)]
pub struct PendingEdit {
    pub server: ServerIdentity,
    pub connected: bool,
    pub file: EditedFile,
}

impl PendingEdit {
    /// The local copy may be the only good one.
    pub fn is_risky(&self) -> bool {
        self.file.server_copy_damaged || self.file.state == EditedFileState::Uploading
    }
}

/// Whether changes that could not be uploaded can still get to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditLink {
    Connected,
    /// They are uploaded once the tab is connected to the same server again.
    Offline,
    /// The tab does not exist any more, so nobody will upload them.
    Closed,
}

/// Uploads of sessions that are going to be closed.
pub struct HeldUploads(Vec<Arc<EditorManager>>);

impl HeldUploads {
    /// Waits for those that are running, but not longer than `limit`. Returns whether they have all
    /// ended.
    pub async fn wait(&self, limit: Duration) -> bool {
        let started = Instant::now();
        for manager in &self.0 {
            if !manager.wait_for_uploads(limit.saturating_sub(started.elapsed())).await {
                return false;
            }
        }
        true
    }
}

/// Shared by the window and the backend.
///
/// The list is locked only for a moment and never while the disk is used, because others wait for it
/// with everything they have locked. What a manager says about its files needs the disk, and so does
/// giving up a manager.
#[derive(Clone, Default)]
pub struct EditedFiles(Arc<Mutex<Vec<Entry>>>);

impl EditedFiles {
    fn entries(&self) -> MutexGuard<'_, Vec<Entry>> {
        self.0.lock().expect("edited files lock")
    }

    /// Entries of the tabs, or of all of them, to work with after the list is unlocked again.
    fn entries_of(&self, tabs: Option<&[Uuid]>) -> Vec<Entry> {
        let is_meant = |e: &&Entry| tabs.is_none_or(|tabs| tabs.contains(&e.tab_id));
        self.entries().iter().filter(is_meant).cloned().collect()
    }

    /// Manager for the files of a session that is going to be [opened](Self::session_opened) in the
    /// tab: the one that has files of this server already, or a new one, which needs the disk.
    pub fn prepare_session(
        &self,
        tab_id: Uuid,
        server: &ServerIdentity,
        fs: &Arc<dyn RemoteFileSystem>,
        events: &mpsc::UnboundedSender<EditorEvent>,
    ) -> CoreResult<Arc<EditorManager>> {
        let known = self
            .entries()
            .iter()
            .find(|e| e.tab_id == tab_id && e.server == *server)
            .map(|e| Arc::clone(&e.manager));
        match known {
            Some(manager) => Ok(manager),
            None => EditorManager::new(Arc::clone(fs), Some(events.clone())).map(Arc::new),
        }
    }

    /// A session of `server` was opened in the tab. Files opened there before go on with it, but
    /// only when they are from the same server. Does not use the disk, except that the caller has
    /// to drop `prepared`, which may turn out not to be needed. Returns the manager that is used.
    pub fn session_opened(
        &self,
        tab_id: Uuid,
        server: &ServerIdentity,
        fs: Arc<dyn RemoteFileSystem>,
        events: mpsc::UnboundedSender<EditorEvent>,
        prepared: &Arc<EditorManager>,
    ) -> Arc<EditorManager> {
        self.session_closed(tab_id);
        let link = Some(EditorLink {
            fs: Arc::clone(&fs),
            events: events.clone(),
        });
        let mut entries = self.entries();
        let known = entries
            .iter_mut()
            .find(|e| e.tab_id == tab_id && e.server == *server);
        if let Some(entry) = known {
            entry.manager.rebind(fs, Some(events));
            entry.connected = true;
            entry.link = link;
            entry.sessions += 1;
            return Arc::clone(&entry.manager);
        }
        prepared.rebind(fs, Some(events));
        entries.push(Entry {
            tab_id,
            server: server.clone(),
            manager: Arc::clone(prepared),
            connected: true,
            link,
            sessions: 1,
        });
        Arc::clone(prepared)
    }

    /// All steps of opening a session at once.
    #[cfg(test)]
    pub fn open_session(
        &self,
        tab_id: Uuid,
        server: &ServerIdentity,
        fs: Arc<dyn RemoteFileSystem>,
        events: mpsc::UnboundedSender<EditorEvent>,
    ) -> Arc<EditorManager> {
        let prepared = self.prepare_session(tab_id, server, &fs, &events).unwrap();
        let manager = self.session_opened(tab_id, server, fs, events, &prepared);
        self.forget_unused(tab_id);
        manager
    }

    /// Lets no other upload start in the tabs, or in all of them, as their sessions are going to be
    /// closed. Those that are running go on and have to be waited for.
    pub fn hold_uploads(&self, tabs: Option<&[Uuid]>) -> HeldUploads {
        let mut held = Vec::new();
        for entry in self.entries().iter_mut() {
            if tabs.is_none_or(|tabs| tabs.contains(&entry.tab_id)) {
                entry.manager.unbind();
                entry.connected = false;
                held.push(Arc::clone(&entry.manager));
            }
        }
        HeldUploads(held)
    }

    /// The sessions stay open after all.
    pub fn release_uploads(&self, tabs: Option<&[Uuid]>) {
        for entry in self.entries().iter_mut() {
            let Some(link) = &entry.link else {
                continue;
            };
            if tabs.is_none_or(|tabs| tabs.contains(&entry.tab_id)) {
                entry.manager.rebind(Arc::clone(&link.fs), Some(link.events.clone()));
                entry.connected = true;
            }
        }
    }

    /// Files stay open, but nothing is uploaded until their server is connected again. Does not use
    /// the disk.
    pub fn session_closed(&self, tab_id: Uuid) {
        for entry in self.entries().iter_mut().filter(|e| e.tab_id == tab_id) {
            entry.manager.unbind();
            entry.connected = false;
            entry.link = None;
        }
    }

    /// Gives up managers of closed sessions that have no files.
    pub fn forget_unused(&self, tab_id: Uuid) {
        // Nobody else has it. Otherwise somebody may just be downloading a file for an editor.
        let is_free = |entry: &Entry, own: usize| {
            !entry.connected && Arc::strong_count(&entry.manager) == own
        };
        let closed: Vec<Entry> = {
            let entries = self.entries();
            let closed = entries.iter().filter(|e| e.tab_id == tab_id && is_free(e, 1));
            closed.cloned().collect()
        };
        let mut unused = Vec::new();
        for closed in closed.into_iter().filter(|e| e.manager.files().is_empty()) {
            let mut entries = self.entries();
            // Another session may have used it since then.
            let at = entries.iter().position(|e| {
                Arc::ptr_eq(&e.manager, &closed.manager)
                    && e.sessions == closed.sessions
                    && is_free(e, 2)
            });
            unused.extend(at.map(|at| entries.remove(at)));
        }
        // Dropped only here, as that deletes their directories.
        drop(unused);
    }

    /// Manager for files of the session now open in the tab.
    pub fn manager(&self, tab_id: Uuid, server: &ServerIdentity) -> Option<Arc<EditorManager>> {
        self.entries()
            .iter()
            .find(|e| e.tab_id == tab_id && e.server == *server && e.connected)
            .map(|e| Arc::clone(&e.manager))
    }

    fn entry_of(&self, local_path: &Path) -> Option<Entry> {
        let mut entries = self.entries_of(None).into_iter();
        entries.find(|e| e.manager.files().iter().any(|f| f.local_path == local_path))
    }

    /// Whether any file is open in an external editor, as far as that is known.
    pub fn has_files(&self) -> bool {
        self.entries_of(None).iter().any(|e| !e.manager.files().is_empty())
    }

    /// Changes that are not on the server, of the given tabs or of all of them.
    pub fn pending(&self, tabs: Option<&[Uuid]>) -> Vec<PendingEdit> {
        let entries = self.entries_of(tabs).into_iter();
        entries
            .flat_map(|e| {
                e.manager.pending_files().into_iter().map(move |file| PendingEdit {
                    server: e.server.clone(),
                    connected: e.connected,
                    file,
                })
            })
            .collect()
    }

    /// Servers of the files that were opened in the tab. An editor may still have any of them, also
    /// when it is not changed.
    pub fn servers_of(&self, tab_id: Uuid) -> Vec<ServerIdentity> {
        let mut entries = self.entries_of(Some(&[tab_id]));
        entries.retain(|e| !e.manager.files().is_empty());
        entries.into_iter().map(|e| e.server).collect()
    }

    /// Uploads the changes now. A failed upload is reported also by an event.
    pub async fn retry(&self, local_path: &Path) -> CoreResult<()> {
        match self.entry_of(local_path) {
            Some(entry) => entry.manager.retry(local_path).await,
            // Discarded in the meantime.
            None => Ok(()),
        }
    }

    /// See [`EditorManager::discard`].
    pub fn discard(&self, local_path: &Path, even_if_damaged: bool) -> DiscardResult {
        match self.entry_of(local_path) {
            Some(entry) => entry.manager.discard(local_path, even_if_damaged),
            None => DiscardResult::Unknown,
        }
    }

    /// What can become of the changes in this local copy.
    pub fn link_of(&self, local_path: &Path) -> EditLink {
        match self.entry_of(local_path) {
            Some(entry) if entry.connected => EditLink::Connected,
            Some(_) => EditLink::Offline,
            None => EditLink::Closed,
        }
    }

    /// Forgets the files of the tabs, or of all of them. Those with changes that are not on the
    /// server stay on the disk.
    pub fn close(&self, tabs: Option<&[Uuid]>) {
        let mut closed = Vec::new();
        self.entries().retain(|entry| {
            let keep = tabs.is_some_and(|tabs| !tabs.contains(&entry.tab_id));
            if !keep {
                closed.push(Arc::clone(&entry.manager));
            }
            keep
        });
        for manager in closed {
            manager.close();
        }
    }
}

/// An upload that failed and was not acknowledged yet.
#[derive(Debug, Clone)]
pub struct FailedEdit {
    pub server: ServerIdentity,
    pub remote_path: String,
    pub local_path: PathBuf,
    pub error: String,
    /// The file on the server may be incomplete.
    pub damaged: bool,
}

pub enum FailedEditsAction {
    None,
    Close,
    Retry,
}

fn edit_row(
    ui: &mut egui::Ui,
    server: &ServerIdentity,
    remote_path: &str,
    local_path: &Path,
    state: &str,
    warning: Option<&str>,
    txt: &UiText,
) {
    let wrapped = |ui: &mut egui::Ui, text: RichText| ui.add(egui::Label::new(text).wrap());
    wrapped(ui, RichText::new(shown_name(remote_path)).monospace().strong());
    wrapped(ui, RichText::new(server.to_string()).small().weak());
    wrapped(ui, RichText::new(shown_text(state)));
    if let Some(warning) = warning {
        let color = if ui.visuals().dark_mode {
            Color32::from_rgb(245, 112, 112)
        } else {
            Color32::from_rgb(192, 32, 32)
        };
        wrapped(ui, RichText::new(warning).strong().color(color));
    }
    // Selectable, so that the path can be copied.
    let local = format!("{} {}", txt.xe_local_copy, local_path.display());
    wrapped(ui, RichText::new(local).small());
    ui.add_space(6.0);
}

/// Message box about uploads from external editors that failed. `link_of` tells what can become of
/// a local copy; trying again is offered only when it can work.
pub fn show_failed_edits_dialog(
    ctx: &egui::Context,
    failed: &[FailedEdit],
    link_of: impl Fn(&Path) -> EditLink,
    txt: &UiText,
) -> FailedEditsAction {
    if failed.is_empty() {
        return FailedEditsAction::None;
    }
    let mut action = FailedEditsAction::None;
    let keys = message_keys(ctx, "winscp_failed_edits_dialog", failed.len());
    let links: Vec<EditLink> = failed.iter().map(|f| link_of(&f.local_path)).collect();
    let can_retry = links.contains(&EditLink::Connected);
    egui::Window::new(txt.xe_failed_title)
        .id(egui::Id::new("winscp_failed_edits_dialog"))
        .default_pos(centered_window_pos(ctx, 520.0, 260.0))
        .default_width(520.0)
        .max_width(560.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            let hint = if can_retry {
                txt.xe_failed_hint
            } else {
                txt.xe_failed_hint_offline
            };
            dialog_header(ui, IconKind::Warning, txt.xe_failed_title, Some(hint));
            white_box(ui, |ui| {
                ui.set_min_width(480.0);
                ScrollArea::vertical()
                    .id_salt("failed_edits_scroll")
                    .max_height(260.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (f, link) in failed.iter().zip(&links) {
                            let error = f.error.trim_end_matches('.');
                            let state = match link {
                                EditLink::Connected => f.error.clone(),
                                EditLink::Offline => format!("{error}. {}", txt.xe_when_offline),
                                EditLink::Closed => format!("{error}. {}", txt.xe_when_closed),
                            };
                            let warning = f.damaged.then_some(txt.xe_damaged);
                            let (server, local) = (&f.server, &f.local_path);
                            edit_row(ui, server, &f.remote_path, local, &state, warning, txt);
                        }
                    });
            });
            dialog_footer(ui, |ui| {
                let close = if can_retry {
                    DialogBtnStyle::Standard
                } else {
                    DialogBtnStyle::Primary
                };
                if icons::dialog_button(ui, None, txt.btn_close, close, true).clicked() {
                    action = FailedEditsAction::Close;
                }
                if can_retry
                    && icons::dialog_button(
                        ui,
                        Some(IconKind::Refresh),
                        txt.xe_retry,
                        DialogBtnStyle::Primary,
                        true,
                    )
                    .clicked()
                {
                    action = FailedEditsAction::Retry;
                }
            });
        });
    if matches!(action, FailedEditsAction::None) {
        if keys.enter && can_retry {
            action = FailedEditsAction::Retry;
        } else if keys.escape || keys.enter {
            action = FailedEditsAction::Close;
        }
    }
    action
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingEditsAction {
    None,
    GoBack,
    Upload,
    /// Goes on and leaves the local copies where they are.
    Keep,
    Discard,
}

/// Which question about changes is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingEditsQuestion {
    /// The local copies stay open, and are uploaded when the server is connected again.
    Disconnect,
    /// The files are not open any more afterwards.
    Close,
    /// The user wants to discard files that may be incomplete on the server.
    DiscardDamaged,
}

/// Asks what to do with changes that would lose their connection. Enter and Escape are the harmless
/// answers.
pub fn show_pending_edits_dialog(
    ctx: &egui::Context,
    pending: &[PendingEdit],
    question: PendingEditsQuestion,
    txt: &UiText,
) -> PendingEditsAction {
    let mut action = PendingEditsAction::None;
    let mut open = true;
    let (title, hint) = match question {
        PendingEditsQuestion::Disconnect => (txt.xe_pending_title, txt.xe_pending_hint_session),
        PendingEditsQuestion::Close => (txt.xe_pending_title, txt.xe_pending_hint_close),
        PendingEditsQuestion::DiscardDamaged => (txt.xe_discard_title, txt.xe_discard_hint),
    };
    let first = pending.first().map(|edit| &edit.file.local_path);
    let keys = question_keys(ctx, "winscp_pending_edits_dialog", (title, first));
    egui::Window::new(title)
        .id(egui::Id::new("winscp_pending_edits_dialog"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 600.0, 320.0))
        .default_width(600.0)
        .max_width(640.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Warning, title, Some(hint));
            white_box(ui, |ui| {
                ui.set_min_width(560.0);
                ScrollArea::vertical()
                    .id_salt("pending_edits_scroll")
                    .max_height(260.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for edit in pending {
                            let file = &edit.file;
                            let state = match &file.state {
                                EditedFileState::Uploading => txt.xe_state_uploading.to_string(),
                                EditedFileState::Failed(e) if edit.connected => {
                                    format!("{} {e}", txt.xe_state_failed)
                                }
                                _ if !edit.connected => txt.err_not_connected.to_string(),
                                _ => txt.xe_state_changed.to_string(),
                            };
                            let warning = file.server_copy_damaged.then_some(txt.xe_damaged);
                            let (server, local) = (&edit.server, &file.local_path);
                            edit_row(ui, server, &file.remote_path, local, &state, warning, txt);
                        }
                    });
            });
            dialog_footer(ui, |ui| {
                let mut button = |icon, label, style, enabled, chosen| {
                    if icons::dialog_button(ui, icon, label, style, enabled).clicked() {
                        action = chosen;
                    }
                };
                let standard = DialogBtnStyle::Standard;
                button(None, txt.xe_go_back, standard, true, PendingEditsAction::GoBack);
                let discard = if question == PendingEditsQuestion::DiscardDamaged {
                    txt.xe_discard_anyway
                } else {
                    txt.xe_discard
                };
                button(
                    Some(IconKind::Delete),
                    discard,
                    DialogBtnStyle::Danger,
                    true,
                    PendingEditsAction::Discard,
                );
                if question != PendingEditsQuestion::DiscardDamaged {
                    button(
                        Some(IconKind::Upload),
                        txt.xe_upload_now,
                        standard,
                        pending.iter().any(|edit| edit.connected),
                        PendingEditsAction::Upload,
                    );
                }
                button(None, txt.xe_keep, DialogBtnStyle::Primary, true, PendingEditsAction::Keep);
            });
        });
    if action == PendingEditsAction::None {
        if !open || keys.escape {
            action = PendingEditsAction::GoBack;
        } else if keys.enter {
            action = PendingEditsAction::Keep;
        }
    }
    action
}

/// Tells that running uploads are waited for, for `left` at most. Returns whether to stop waiting.
pub fn show_upload_wait_dialog(ctx: &egui::Context, left: Duration, txt: &UiText) -> bool {
    let mut stop = false;
    // Not closed by a key, but it covers others.
    register_window(ctx, "winscp_upload_wait_dialog");
    egui::Window::new(txt.xe_wait_title)
        .id(egui::Id::new("winscp_upload_wait_dialog"))
        .default_pos(centered_window_pos(ctx, 460.0, 150.0))
        .default_width(460.0)
        .max_width(500.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Upload, txt.xe_wait_title, Some(txt.xe_wait_hint));
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(14.0));
                ui.label(format!("{} {} s", txt.xe_wait_left, left.as_secs()));
            });
            dialog_footer(ui, |ui| {
                let style = DialogBtnStyle::Danger;
                if icons::dialog_button(ui, Some(IconKind::Stop), txt.xe_wait_stop, style, true)
                    .clicked()
                {
                    stop = true;
                }
            });
        });
    stop
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relocate::tests::FakeServer;
    use rscp_core::SessionConfig;

    fn server(host: &str) -> ServerIdentity {
        let config = SessionConfig {
            host: host.into(),
            username: "me".into(),
            ..Default::default()
        };
        ServerIdentity::new(&config, None)
    }

    fn open(edited: &EditedFiles, tab: Uuid, host: &str, fs: &Arc<FakeServer>) -> Arc<EditorManager> {
        let (events, _) = mpsc::unbounded_channel();
        edited.open_session(tab, &server(host), fs.clone(), events)
    }

    fn change(path: &Path, text: &str) {
        std::fs::write(path, text).unwrap();
    }

    #[tokio::test]
    async fn changes_wait_for_their_own_server() {
        let edited = EditedFiles::default();
        let tab = Uuid::new_v4();
        let first = Arc::new(FakeServer::new(&[("/f", "old")]));
        let second = Arc::new(FakeServer::new(&[("/f", "other")]));
        let manager = open(&edited, tab, "a", &first);
        let local = manager
            .checkout_for_edit(first.as_ref(), "/f")
            .await
            .unwrap()
            .local_temp_path;
        drop(manager);
        assert!(edited.pending(None).is_empty());

        edited.session_closed(tab);
        change(&local, "changed offline");
        let pending = edited.pending(Some(&[tab]));
        assert_eq!(pending.len(), 1);
        assert!(!pending[0].connected && pending[0].server == server("a"));
        assert!(edited.pending(Some(&[Uuid::new_v4()])).is_empty());
        assert!(edited.retry(&local).await.is_err());

        // Another server in the same tab gets nothing, and has files of its own.
        open(&edited, tab, "b", &second);
        assert!(edited.manager(tab, &server("a")).is_none());
        assert!(edited.retry(&local).await.is_err());
        assert_eq!(second.count("write"), 0);
        assert_eq!(second.text("/f").as_deref(), Some("other"));
        assert_eq!(edited.pending(Some(&[tab])).len(), 1);

        // The first one again.
        let manager = open(&edited, tab, "a", &first);
        assert!(manager.retry_all().await.is_empty());
        assert_eq!(first.text("/f").as_deref(), Some("changed offline"));
        assert!(edited.pending(None).is_empty());
        assert_eq!(edited.entries().len(), 1, "the unused manager is given up");
    }

    #[tokio::test]
    async fn manager_of_a_closed_session_stays_as_long_as_it_is_used() {
        let edited = EditedFiles::default();
        let tab = Uuid::new_v4();
        let fs = Arc::new(FakeServer::new(&[("/f", "old")]));
        let manager = open(&edited, tab, "a", &fs);
        edited.forget_unused(tab);
        assert_eq!(edited.entries().len(), 1, "the session is open");
        edited.session_closed(tab);
        // As if a file was just being downloaded.
        edited.forget_unused(tab);
        assert_eq!(edited.entries().len(), 1);
        let record = manager.checkout_for_edit(fs.as_ref(), "/f").await.unwrap();
        drop(manager);
        edited.forget_unused(tab);
        assert_eq!(edited.entries().len(), 1, "it has a file");
        assert_eq!(edited.discard(&record.local_temp_path, true), DiscardResult::Discarded);
        edited.forget_unused(tab);
        assert!(edited.entries().is_empty());
    }

    #[tokio::test]
    async fn closing_a_tab_leaves_only_changes_that_are_not_uploaded() {
        let edited = EditedFiles::default();
        let (tab, other) = (Uuid::new_v4(), Uuid::new_v4());
        let mut fs = FakeServer::new(&[("/a", "a"), ("/b", "b")]);
        fs.read_only = true;
        let fs = Arc::new(fs);
        let manager = open(&edited, tab, "a", &fs);
        let mut paths = Vec::new();
        for path in ["/a", "/b"] {
            let record = manager.checkout_for_edit(fs.as_ref(), path).await.unwrap();
            paths.push(record.local_temp_path);
        }
        drop(manager);
        open(&edited, other, "a", &fs);
        change(&paths[0], "changed");
        edited.close(Some(&[tab]));
        assert!(paths[0].exists() && !paths[1].exists());
        assert_eq!(edited.entries().len(), 1, "the other tab goes on");
        // Nobody deletes it any more, so the test has to.
        let _ = std::fs::remove_dir_all(paths[0].ancestors().nth(2).unwrap());
    }

    #[tokio::test]
    async fn discarded_changes_are_not_asked_about() {
        let edited = EditedFiles::default();
        let tab = Uuid::new_v4();
        let fs = Arc::new(FakeServer::new(&[("/f", "old")]));
        let manager = open(&edited, tab, "a", &fs);
        let record = manager.checkout_for_edit(fs.as_ref(), "/f").await.unwrap();
        drop(manager);
        edited.session_closed(tab);
        change(&record.local_temp_path, "changed");
        assert_eq!(edited.discard(&record.local_temp_path, false), DiscardResult::Discarded);
        assert!(edited.pending(None).is_empty() && !record.local_temp_path.exists());
        assert!(edited.retry(&record.local_temp_path).await.is_ok());
    }

    #[tokio::test]
    async fn uploads_that_are_running_are_waited_for_before_closing() {
        let edited = EditedFiles::default();
        let (tab, other) = (Uuid::new_v4(), Uuid::new_v4());
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let mut fs = FakeServer::new(&[("/f", "old"), ("/g", "old")]);
        fs.write_gate = Some(gate.clone());
        let fs = Arc::new(fs);
        let manager = open(&edited, tab, "a", &fs);
        open(&edited, other, "a", &fs);
        let mut paths = Vec::new();
        for path in ["/f", "/g"] {
            let record = manager.checkout_for_edit(fs.as_ref(), path).await.unwrap();
            paths.push(record.local_temp_path);
        }
        drop(manager);
        assert!(edited.hold_uploads(Some(&[tab])).wait(Duration::ZERO).await, "nothing runs");
        assert_eq!(edited.link_of(&paths[0]), EditLink::Offline);
        edited.release_uploads(Some(&[tab]));
        assert_eq!(edited.link_of(&paths[0]), EditLink::Connected);

        change(&paths[0], "changed");
        let (uploads, local) = (edited.clone(), paths[0].clone());
        let upload = tokio::spawn(async move { uploads.retry(&local).await });
        while fs.count("write") == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let held = edited.hold_uploads(Some(&[tab]));
        assert!(!held.wait(Duration::from_millis(50)).await);
        assert_eq!(edited.discard(&paths[0], false), DiscardResult::Refused);
        // Another one does not start any more.
        change(&paths[1], "changed");
        assert!(edited.retry(&paths[1]).await.is_err());
        assert!(edited.manager(other, &server("a")).is_some(), "the other tab goes on");

        gate.add_permits(1);
        assert!(held.wait(Duration::from_secs(20)).await);
        upload.await.unwrap().unwrap();
        assert_eq!(fs.text("/f").as_deref(), Some("changed"));
        assert_eq!(fs.text("/g").as_deref(), Some("old"));

        edited.close(Some(&[tab]));
        assert_eq!(edited.link_of(&paths[1]), EditLink::Closed);
        assert!(paths[1].exists());
        let _ = std::fs::remove_dir_all(paths[1].ancestors().nth(2).unwrap());
    }
}
