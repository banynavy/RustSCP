//! Messages about files in external editors. For what happens to them when their session is closed,
//! see [`super::ending`].

use super::*;
use crate::app::ending::left_on_disk_text;
use crate::edited_files::{show_failed_edits_dialog, EditLink, FailedEditsAction};
use rscp_core::EditorEvent;

impl RustScpApp {
    pub(super) fn push_log(&mut self, level: LogLevel, message: String) {
        self.logs.push(LogEntry {
            time: Local::now(),
            level,
            message,
        });
        if self.logs.len() > 500 {
            self.logs.drain(0..100);
        }
    }

    pub(super) fn handle_external_edit(
        &mut self,
        tab_id: Uuid,
        server: ServerIdentity,
        event: EditorEvent,
    ) {
        let txt = UiText::for_lang(self.prefs.lang);
        self.failed_edits.retain(|f| f.local_path != event.local_path());
        self.waiting_edits.remove(event.local_path());
        match event {
            EditorEvent::Uploaded { .. } => self.push_log(LogLevel::Info, event.to_string()),
            EditorEvent::UploadWaiting { .. } => {
                self.push_log(LogLevel::Warn, event.to_string());
                let (local_path, remote_path) = (event.local_path(), event.remote_path());
                self.waiting_edits.insert(local_path.to_path_buf(), remote_path.to_string());
            }
            EditorEvent::UploadFailed {
                local_path,
                remote_path,
                error,
                server_copy_damaged,
            } => {
                let connected = self
                    .tab_by_id(tab_id)
                    .is_some_and(|t| t.connected && t.server.as_ref() == Some(&server));
                let error = if connected {
                    error
                } else {
                    txt.err_not_connected.to_string()
                };
                let mut message = format!("{} '{remote_path}': {error}", txt.xe_err_upload);
                if server_copy_damaged {
                    message += &format!(" {}", txt.xe_damaged);
                }
                self.push_log(LogLevel::Error, message);
                self.failed_edits.push(FailedEdit {
                    server,
                    remote_path,
                    local_path,
                    error,
                    damaged: server_copy_damaged,
                });
            }
            EditorEvent::LeftOnDisk {
                local_path,
                remote_path,
            } => {
                let message = left_on_disk_text(&remote_path, &local_path, txt);
                if self.kept_edits.remove(&local_path) {
                    self.push_log(LogLevel::Warn, message);
                } else {
                    // Nobody was asked about it, e.g. as it was saved at the last moment.
                    self.log_error(message);
                }
            }
        }
    }

    pub(super) fn retry_edits(&self, local_paths: impl Iterator<Item = PathBuf>) {
        for local_path in local_paths {
            let _ = self.cmd_tx.send(UiCommand::RetryEditedFile { local_path });
        }
    }

    pub(super) fn render_edit_dialogs(&mut self, ctx: &egui::Context, txt: &UiText) {
        self.render_endings(ctx, txt);
        // The question shows failures itself.
        if self.is_ending() {
            return;
        }
        match show_failed_edits_dialog(ctx, &self.failed_edits, |path| self.link_of(path), txt) {
            FailedEditsAction::None => {}
            FailedEditsAction::Close => self.failed_edits.clear(),
            FailedEditsAction::Retry => {
                // The others stay in the message, there is nothing to try.
                let all = std::mem::take(&mut self.failed_edits).into_iter();
                let (retried, rest): (Vec<_>, Vec<_>) =
                    all.partition(|f| self.link_of(&f.local_path) == EditLink::Connected);
                self.failed_edits = rest;
                self.retry_edits(retried.into_iter().map(|f| f.local_path));
            }
        }
    }

    pub(super) fn link_of(&self, local_path: &Path) -> EditLink {
        // The files of the visual audit do not exist.
        if self.audit_edits.iter().any(|edit| edit.file.local_path == local_path) {
            return EditLink::Connected;
        }
        self.edited.link_of(local_path)
    }

    pub(super) fn forget_failures(&mut self, answered: &[PendingEdit]) {
        self.failed_edits
            .retain(|f| !answered.iter().any(|p| p.file.local_path == f.local_path));
    }
}
