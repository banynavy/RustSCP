//! Sites and their passwords in the running program: saving next to other windows, the Master
//! Password, import and export.

use super::*;
use crate::dialogs::run_login_task;
use crate::site_dialogs::{
    self, any_secrets, import_summary, join_names, open_vault, show_export_dialog,
    show_import_dialog, show_import_result, show_password_question, storage_error_text,
    DialogAnswer, ExportChoice, ExportDialogState, ImportData, ImportDialogState, ImportFile,
    ImportKind, PasswordQuestion, VaultReason,
};
use rscp_core::CoreError;
use rscp_script::decode_script;
use rscp_storage::{
    winscp_ini_is_protected, ExportedSites, FullConfigBackup, ImportConflict, ImportPassword,
    ImportReport, ImportSecrets, SecretReport, StorageError, StorageResult,
};

/// What the vault was needed for. It goes on once the vault is open.
pub(super) enum AfterUnlock {
    Login(LoginTask),
    /// Shows what is in the file, for which its passwords have to be encrypted.
    OpenImport(ImportFile),
    Import(Box<ImportDialogState>),
    Export(ExportDialogState),
    SaveSites,
}

pub(super) struct VaultQuestion {
    prompt: PasswordQuestion,
    then: Vec<AfterUnlock>,
}

#[derive(Default)]
pub(super) struct SiteDialogs {
    pub vault_question: Option<VaultQuestion>,
    import: Option<Box<ImportDialogState>>,
    import_result: Option<ImportReport>,
    export: Option<ExportDialogState>,
}

impl SiteDialogs {
    pub fn any_open(&self) -> bool {
        self.vault_question.is_some()
            || self.import.is_some()
            || self.import_result.is_some()
            || self.export.is_some()
    }
}

/// Names copies of the file with the sites that may still have passwords which open without the new
/// Master Password. `None` when there are none.
fn unprotected_text(copies: &[(PathBuf, StorageError)], txt: &UiText) -> Option<String> {
    if copies.is_empty() {
        return None;
    }
    let mut text = txt.vault_unprotected_copies.to_string();
    for (path, reason) in copies {
        text += &format!("\n{} ({})", path.display(), storage_error_text(reason, txt));
    }
    Some(text)
}

/// Tells that a file of the program could not be read, and with `old_sites` where else the sites of
/// the user may be.
fn unreadable_file_text(
    what: &str,
    error: &StorageError,
    old_sites: Option<&Path>,
    txt: &UiText,
) -> String {
    let mut text = format!("{what}\n{}", storage_error_text(error, txt));
    if let Some(path) = old_sites.filter(|path| path.is_file()) {
        text += &format!("\n{} {}", txt.err_old_sites_in_temp, path.display());
    }
    text
}

/// Text of a file to import. That of `regedit` is in UTF-16.
fn read_import_file(path: &Path) -> StorageResult<String> {
    let unreadable = |reason| StorageError::Unreadable {
        path: path.to_path_buf(),
        reason,
    };
    let bytes = std::fs::read(path).map_err(|e| unreadable(e.to_string()))?;
    decode_script(&bytes).map_err(|e| {
        unreadable(match e {
            CoreError::InvalidConfig(reason) => reason,
            e => e.to_string(),
        })
    })
}

/// How often shown sites and commands are compared with their files.
const CHECK_INTERVAL: Duration = Duration::from_secs(1);

type FileStamp = Option<(SystemTime, u64)>;

fn file_stamp(path: &Path) -> FileStamp {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

/// Whether no other program keeps the file from being read. Loading it would wait for that, and the
/// window with it.
fn is_free(path: &Path) -> bool {
    !matches!(std::fs::File::open(path), Err(e) if e.kind() != std::io::ErrorKind::NotFound)
}

/// Notices what other windows of the program save.
pub(super) struct OtherWindows {
    sites: FileStamp,
    commands: FileStamp,
    /// Changes of the custom commands could not be saved yet.
    commands_unsaved: bool,
    /// The same for the options; the user was told.
    prefs_unsaved: bool,
    checked: Option<Instant>,
    /// A dialog with the sites or commands was open in the last frame.
    shown: bool,
    focused: bool,
}

impl OtherWindows {
    /// `sites_read` and `commands_read` tell whether the files could be read. If not, that is tried
    /// again like after a change.
    pub fn new(
        sites: &SiteStore,
        commands: &CustomCommandStore,
        sites_read: bool,
        commands_read: bool,
    ) -> Self {
        Self {
            sites: file_stamp(sites.path()).filter(|_| sites_read),
            commands: file_stamp(commands.path()).filter(|_| commands_read),
            commands_unsaved: false,
            prefs_unsaved: false,
            checked: None,
            shown: false,
            focused: false,
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Answers the next file dialog, which tests must not show.
    static CHOSEN_FILE: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

fn choose_file(dialog: rfd::FileDialog, save: bool) -> Option<PathBuf> {
    #[cfg(test)]
    {
        let _ = (dialog, save);
        CHOSEN_FILE.take()
    }
    #[cfg(not(test))]
    if save {
        dialog.save_file()
    } else {
        dialog.pick_file()
    }
}

impl RustScpApp {
    /// Takes over what other windows have saved: when this window is activated, when a dialog that
    /// shows it is opened, and every now and then while it is open.
    pub(super) fn follow_other_windows(&mut self, ctx: &egui::Context) {
        let seen = &mut self.other_windows;
        let shown = self.login_form.open
            || self.bookmarks_dialog.open
            || self.custom_cmds_dialog.open;
        let focused = ctx.input(|i| i.focused);
        let due = (shown && !seen.shown)
            || (focused && !seen.focused)
            || (shown && seen.checked.is_none_or(|at| at.elapsed() >= CHECK_INTERVAL));
        (seen.shown, seen.focused) = (shown, focused);
        if shown {
            ctx.request_repaint_after(CHECK_INTERVAL);
        }
        if !due {
            return;
        }
        seen.checked = Some(Instant::now());

        let path = self.site_store.path();
        let sites = file_stamp(path);
        if sites != seen.sites && is_free(path) && self.site_store.reload().is_ok() {
            seen.sites = sites;
        }
        let path = self.custom_cmd_store.path();
        let commands = file_stamp(path);
        if commands != seen.commands && !seen.commands_unsaved && is_free(path) {
            if let Ok(store) = CustomCommandStore::load(path) {
                self.custom_cmd_store = store;
                seen.commands = commands;
            }
        }
    }

    /// Tells that the sites or the custom commands could not be loaded at the start. `what` says
    /// what that means for the user.
    pub(super) fn tell_unreadable_file(&mut self, what: &str, e: &StorageError) {
        // Up to version 0.1.1, the program went on with this file and did not tell anybody.
        let old_sites = std::env::temp_dir().join("rustscp_sites.json");
        let of_sites =
            matches!(e, StorageError::Unreadable { path, .. } if path == self.site_store.path());
        let txt = UiText::for_lang(self.prefs.lang);
        let old_sites = Some(old_sites.as_path()).filter(|_| of_sites);
        self.log_error(unreadable_file_text(what, e, old_sites, txt));
    }

    /// Why there are no sites, if there may be some in the file.
    fn unread_sites(&self) -> Option<StorageError> {
        // `reload` does not tell about a damaged file.
        let store = &self.site_store;
        store.list().is_empty().then(|| SiteStore::load(store.path()).err()).flatten()
    }

    /// Saves the sites after a change outside of the Login dialog. If another window has changed the
    /// Master Password, asks for it and saves afterwards.
    pub(super) fn save_sites(&mut self) -> bool {
        match site_dialogs::save_sites(&mut self.site_store, &mut self.vault) {
            Ok(()) => return true,
            Err(StorageError::MasterPasswordChanged) => {
                self.ask_password(VaultReason::Changed, AfterUnlock::SaveSites);
            }
            Err(e) => {
                let txt = UiText::for_lang(self.prefs.lang);
                let reason = storage_error_text(&e, txt);
                self.log_error(format!("{} {reason}", txt.err_save_prefix));
            }
        }
        false
    }

    pub(super) fn save_custom_commands(&mut self) {
        let saved = self.custom_cmd_store.save();
        self.other_windows.commands_unsaved = saved.is_err();
        if let Err(e) = saved {
            let txt = UiText::for_lang(self.prefs.lang);
            let reason = storage_error_text(&e, txt);
            self.log_error(format!("{} {reason}", txt.err_save_prefix));
        }
    }

    pub(super) fn persist_prefs(&mut self) {
        if self.audit.is_some() {
            return;
        }
        let saved = self.prefs_file.save(&self.prefs);
        let failed_before =
            std::mem::replace(&mut self.other_windows.prefs_unsaved, saved.is_err());
        if let Err(e) = saved {
            let txt = UiText::for_lang(self.prefs.lang);
            let message = format!("{} {}", txt.err_save_options, storage_error_text(&e, txt));
            // Many clicks save an option, one message box is enough.
            if failed_before {
                self.push_log(LogLevel::Error, message);
            } else {
                self.log_error(message);
            }
        }
    }

    /// Takes over the options of other windows before they are shown for editing.
    pub(super) fn refresh_prefs(&mut self) {
        // Cancel in the Preferences dialog restores a snapshot, which must not get outdated.
        if self.audit.is_some() || self.prefs_snapshot.is_some() {
            return;
        }
        let before = self.prefs.transfer_options.clone();
        if self.prefs_file.refresh(&mut self.prefs) {
            if self.prefs.transfer_options != before {
                self.set_transfer_options(stored_transfer_options(&self.prefs));
            }
            self.sync_prefs_runtime();
        }
    }

    /// Asks for the password that opens the vault. `then` is done afterwards, or dropped with Cancel.
    pub(super) fn ask_password(&mut self, reason: VaultReason, then: AfterUnlock) {
        match &mut self.site_dialogs.vault_question {
            Some(question) => question.then.push(then),
            None => {
                self.site_dialogs.vault_question = Some(VaultQuestion {
                    prompt: PasswordQuestion::new(reason),
                    then: vec![then],
                });
            }
        }
    }

    pub(super) fn take_vault_request(&mut self) {
        if let Some((reason, task)) = self.login_form.vault_request.take() {
            self.ask_password(reason, AfterUnlock::Login(task));
        }
    }

    pub(super) fn run_login_task(&mut self, task: LoginTask) {
        let txt = UiText::for_lang(self.prefs.lang);
        let action = run_login_task(
            task,
            &mut self.login_form,
            &mut self.site_store,
            &mut self.vault,
            txt,
        );
        self.take_vault_request();
        self.handle_login_action(action, txt);
    }

    /// The form gets the secrets that can be read by now.
    fn vault_opened(&mut self) {
        self.login_form.renew_locked_secrets(&self.site_store);
        self.login_form.open_locked_secrets(&self.vault);
    }

    fn unlock_vault(&mut self, password: &str) -> StorageResult<()> {
        let SecretReport {
            unreadable_sites,
            save_error,
            unprotected_copies,
            ..
        } = self.site_store.unlock_vault(&mut self.vault, password)?;
        self.vault_opened();

        let txt = UiText::for_lang(self.prefs.lang);
        if let Some(message) = unprotected_text(&unprotected_copies, txt) {
            self.log_error(message);
        }
        if unreadable_sites.is_empty() && save_error.is_none() {
            self.login_form.set_status_ok(txt.vault_unlocked);
            return Ok(());
        }
        let mut message = match &save_error {
            Some(e) => format!("{} {}", txt.vault_unlocked_not_saved, storage_error_text(e, txt)),
            None => txt.vault_unlocked.to_string(),
        };
        if !unreadable_sites.is_empty() {
            let names = unreadable_sites.join(", ");
            self.push_log(LogLevel::Warn, format!("{} {names}", txt.vault_unreadable_sites));
            let names = join_names(&unreadable_sites);
            message.push_str(&format!(" {} {names}", txt.vault_unreadable_sites));
        }
        if !self.login_form.open {
            self.log_error(message.clone());
        }
        self.login_form.set_status_err(message);
        Ok(())
    }

    pub(super) fn unlock_from_login(&mut self, password: &str, txt: &UiText) {
        match self.unlock_vault(password) {
            Ok(()) => self.login_form.master_password_input.clear(),
            Err(e) => self.login_form.set_status_err(storage_error_text(&e, txt)),
        }
    }

    pub(super) fn master_password_changed(
        &mut self,
        result: StorageResult<SecretReport>,
        txt: &UiText,
    ) {
        let status = match result {
            Ok(report) => {
                self.prefs_dialog.clear_passwords();
                self.vault_opened();
                let mut message = txt.login_msg_vault_updated.to_string();
                let unreadable = &report.unreadable_sites;
                if !unreadable.is_empty() {
                    let all = unreadable.join(", ");
                    self.push_log(LogLevel::Warn, format!("{} {all}", txt.vault_unreadable_sites));
                    let names = join_names(unreadable);
                    message.push_str(&format!(" {} {names}", txt.vault_unreadable_sites));
                }
                let unprotected = unprotected_text(&report.unprotected_copies, txt);
                if let Some(text) = &unprotected {
                    self.push_log(LogLevel::Warn, text.clone());
                    message.push_str(&format!(" {text}"));
                }
                (unreadable.is_empty() && unprotected.is_none(), message)
            }
            Err(e) => {
                if matches!(e, StorageError::WrongMasterPassword) {
                    self.prefs_dialog.mp_current.clear();
                } else {
                    // The dialog has to show whether there is a Master Password by now.
                    let _ = self.site_store.reload();
                }
                (false, storage_error_text(&e, txt))
            }
        };
        self.prefs_dialog.mp_status = Some(status);
    }

    pub(super) fn render_site_dialogs(&mut self, ctx: &egui::Context, txt: &UiText) {
        self.render_vault_question(ctx, txt);

        if let Some(mut state) = self.site_dialogs.import.take() {
            match show_import_dialog(ctx, &mut state, &self.site_store, txt) {
                DialogAnswer::None => self.site_dialogs.import = Some(state),
                DialogAnswer::Cancel => {}
                DialogAnswer::Submit => self.run_import(state),
            }
        }
        if let Some(report) = &self.site_dialogs.import_result {
            if show_import_result(ctx, report, txt) {
                self.site_dialogs.import_result = None;
            }
        }
        if let Some(mut state) = self.site_dialogs.export.take() {
            let has_master_password = self.site_store.has_master_password();
            match show_export_dialog(ctx, &mut state, has_master_password, txt) {
                DialogAnswer::None => self.site_dialogs.export = Some(state),
                DialogAnswer::Cancel => {}
                DialogAnswer::Submit => self.run_export(state),
            }
        }
    }

    fn render_vault_question(&mut self, ctx: &egui::Context, txt: &UiText) {
        let Some(mut question) = self.site_dialogs.vault_question.take() else {
            return;
        };
        let other_key = question.prompt.reason == VaultReason::OtherKey;
        if !other_key {
            match open_vault(&mut self.site_store, &mut self.vault) {
                Ok(Some(reason)) => question.prompt.reason = reason,
                Ok(None) => {
                    // Opened in the Preferences dialog, or it takes no password any more.
                    self.vault_opened();
                    self.go_on(question.then);
                    return;
                }
                Err(_) => {}
            }
        }
        match show_password_question(ctx, &mut question.prompt, txt) {
            DialogAnswer::None => self.site_dialogs.vault_question = Some(question),
            DialogAnswer::Cancel => self.vault_not_opened(question, txt),
            DialogAnswer::Submit => {
                let password = std::mem::take(&mut question.prompt.input);
                let opened = if other_key {
                    self.recover_secrets(&password)
                } else {
                    self.unlock_vault(&password)
                };
                match opened {
                    Ok(()) => self.go_on(question.then),
                    Err(e) => {
                        let error = match e {
                            StorageError::WrongMasterPassword if other_key => {
                                txt.vault_err_other.to_string()
                            }
                            e => storage_error_text(&e, txt),
                        };
                        question.prompt.ask_again(error);
                        self.site_dialogs.vault_question = Some(question);
                    }
                }
            }
        }
    }

    /// Opens secrets that were saved under something else than the Master Password.
    fn recover_secrets(&mut self, password: &str) -> StorageResult<()> {
        self.site_store.recover_secrets(&self.vault, password)?;
        self.save_sites();
        self.vault_opened();
        Ok(())
    }

    fn go_on(&mut self, then: Vec<AfterUnlock>) {
        for next in then {
            match next {
                AfterUnlock::Login(task) => self.run_login_task(task),
                AfterUnlock::OpenImport(file) => self.open_import(file),
                AfterUnlock::Import(state) => self.run_import(state),
                AfterUnlock::Export(state) => self.run_export(state),
                AfterUnlock::SaveSites => {
                    self.save_sites();
                }
            }
        }
    }

    /// Cancel: leaves everything as it was, with the dialogs that were waiting.
    fn vault_not_opened(&mut self, question: VaultQuestion, txt: &UiText) {
        let not_opened = if question.prompt.reason == VaultReason::OtherKey {
            txt.vault_unreadable_hint
        } else {
            txt.vault_not_unlocked
        };
        for next in question.then {
            match next {
                AfterUnlock::Login(LoginTask::SaveSites(_)) => {
                    self.login_form.set_status_err(txt.vault_not_saved);
                }
                AfterUnlock::Login(_) => {
                    self.login_form.set_status_err(not_opened);
                    self.login_form.open = true;
                }
                AfterUnlock::OpenImport(_) => self.login_form.set_status_err(not_opened),
                AfterUnlock::Import(state) => self.site_dialogs.import = Some(state),
                AfterUnlock::Export(state) => self.site_dialogs.export = Some(state),
                AfterUnlock::SaveSites => {
                    self.push_log(LogLevel::Warn, txt.vault_not_saved.to_string());
                    self.login_form.set_status_err(txt.vault_not_saved);
                }
            }
        }
    }

    pub(super) fn start_import(&mut self, kind: ImportKind) {
        let mut file = ImportFile {
            kind,
            name: String::new(),
            text: String::new(),
        };
        if kind != ImportKind::PuttyRegistry {
            let dialog = rfd::FileDialog::new();
            let dialog = match kind {
                ImportKind::WinScpIni => dialog.add_filter("WinSCP INI", &["ini"]),
                ImportKind::FileZillaXml => dialog.add_filter("FileZilla XML", &["xml"]),
                ImportKind::PuttyReg => dialog.add_filter("Registry", &["reg"]),
                ImportKind::SitesJson | ImportKind::Backup => dialog.add_filter("JSON", &["json"]),
                ImportKind::SshConfig | ImportKind::PuttyRegistry => dialog,
            };
            let Some(path) = choose_file(dialog, false) else {
                return;
            };
            match read_import_file(&path) {
                Ok(text) => file.text = text,
                Err(e) => return self.import_failed(&e),
            }
            file.name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        }
        self.open_import(file);
    }

    fn import_failed(&mut self, error: &StorageError) {
        let txt = UiText::for_lang(self.prefs.lang);
        let reason = storage_error_text(error, txt);
        self.login_form.set_status_err(format!("{} {reason}", txt.err_import_prefix));
    }

    fn parse_import(&self, file: &ImportFile) -> StorageResult<(ImportData, ImportPassword)> {
        let data = file.parse(&self.vault, None)?;
        let password = match &data {
            ImportData::Sites(_)
                if file.kind == ImportKind::WinScpIni && winscp_ini_is_protected(&file.text) =>
            {
                ImportPassword::Needed
            }
            ImportData::Sites(_) => ImportPassword::NotNeeded,
            ImportData::Backup(backup) => SiteStore::import_needs_password(backup, &self.vault)?,
        };
        Ok((data, password))
    }

    /// Shows what is in the file and asks how to import it.
    fn open_import(&mut self, file: ImportFile) {
        let _ = self.site_store.reload();
        let mut parsed = self.parse_import(&file);
        let needs_vault = match &parsed {
            Ok((data, _)) => self.site_store.vault_outdated() && any_secrets(data.sites()),
            Err(e) => matches!(e, StorageError::VaultLocked),
        };
        if needs_vault {
            match open_vault(&mut self.site_store, &mut self.vault) {
                Ok(None) => parsed = self.parse_import(&file),
                Ok(Some(reason)) => {
                    return self.ask_password(reason, AfterUnlock::OpenImport(file));
                }
                Err(e) => parsed = Err(e),
            }
        }
        match parsed {
            Ok((data, password)) => {
                // On a new computer there are no options that could get lost.
                let with_options =
                    self.site_store.list().is_empty() && self.unread_sites().is_none();
                let state = ImportDialogState::new(file, data, password, with_options);
                self.site_dialogs.import = Some(Box::new(state));
            }
            Err(e) => self.import_failed(&e),
        }
    }

    fn run_import(&mut self, mut state: Box<ImportDialogState>) {
        let txt = UiText::for_lang(self.prefs.lang);
        let _ = self.site_store.reload();
        let password = Some(state.password.as_str())
            .filter(|password| !password.is_empty() && !state.without_passwords);
        let has_secrets = match &state.data {
            // Those that WinSCP has protected are not there before `password` opens them. All
            // others are taken over in any case.
            ImportData::Sites(sites) => any_secrets(sites) || password.is_some(),
            ImportData::Backup(backup) => any_secrets(&backup.sites) && !state.without_passwords,
        };
        let opened = if has_secrets {
            open_vault(&mut self.site_store, &mut self.vault)
        } else {
            Ok(None)
        };
        let conflict = if state.replace {
            ImportConflict::Replace
        } else {
            ImportConflict::Skip
        };
        let secrets = match password {
            Some(password) => ImportSecrets::Password(password),
            None if state.without_passwords => ImportSecrets::Without,
            None => ImportSecrets::CurrentKey,
        };
        let imported = match opened {
            Ok(Some(reason)) => match state.file.parse(&self.vault, password) {
                // Told before another Master Password is asked for.
                Err(e @ StorageError::WrongImportPassword) => Err(e),
                _ => return self.ask_password(reason, AfterUnlock::Import(state)),
            },
            // Read again, as the vault may have got another key since the dialog was opened.
            Ok(None) => state.file.parse(&self.vault, password).and_then(|data| match data {
                ImportData::Sites(sites) => Ok(self.site_store.import_sites(sites, conflict)),
                ImportData::Backup(backup) => {
                    self.site_store.import_backup(&backup, &self.vault, secrets, conflict)
                }
            }),
            Err(e) => Err(e),
        };
        let report = match imported {
            Ok(report) => report,
            Err(e) => {
                state.error = Some(storage_error_text(&e, txt));
                self.site_dialogs.import = Some(state);
                return;
            }
        };
        if let ImportData::Backup(backup) = &state.data {
            self.import_commands_and_options(backup, state.replace, state.with_options);
        }

        let level = if report.passwords_lost.is_empty() {
            LogLevel::Success
        } else {
            LogLevel::Warn
        };
        let summary = import_summary(&report, txt, join_names);
        match site_dialogs::save_sites(&mut self.site_store, &mut self.vault) {
            Ok(()) => {
                self.push_log(level, import_summary(&report, txt, |names| names.join(", ")));
                self.login_form.set_status_ok(summary);
            }
            Err(StorageError::MasterPasswordChanged) => {
                let task = LoginTask::SaveSites(summary);
                self.ask_password(VaultReason::Changed, AfterUnlock::Login(task));
            }
            Err(e) => {
                let reason = storage_error_text(&e, txt);
                let message = format!("{} {reason}", txt.err_save_prefix);
                self.push_log(LogLevel::Error, message.clone());
                self.login_form.set_status_err(message);
            }
        }
        if !report.passwords_lost.is_empty() {
            self.site_dialogs.import_result = Some(report);
        }
    }

    fn import_commands_and_options(
        &mut self,
        backup: &FullConfigBackup,
        replace: bool,
        with_options: bool,
    ) {
        let mut changed = false;
        for cmd in &backup.custom_commands {
            let exists = self
                .custom_cmd_store
                .list()
                .iter()
                .any(|c| c.id == cmd.id || c.name.eq_ignore_ascii_case(&cmd.name));
            if replace || !exists {
                self.custom_cmd_store.upsert(cmd.clone());
                changed = true;
            }
        }
        if changed {
            self.save_custom_commands();
        }
        let options = backup.preferences.clone().filter(|_| with_options);
        if let Some(prefs) = options.and_then(|v| serde_json::from_value(v).ok()) {
            self.prefs = prefs;
            self.set_transfer_options(stored_transfer_options(&self.prefs));
            self.persist_prefs();
            self.sync_prefs_runtime();
        }
    }

    pub(super) fn start_export(&mut self, full: bool) {
        let _ = self.site_store.reload();
        let choice = if !any_secrets(self.site_store.list()) {
            // Nothing to protect, so there is nothing to ask.
            return self.run_export(ExportDialogState::new(full, ExportChoice::Without));
        } else if self.site_store.has_master_password() {
            ExportChoice::MasterPassword
        } else {
            ExportChoice::Password
        };
        self.site_dialogs.export = Some(ExportDialogState::new(full, choice));
    }

    fn exported_sites(&self, state: &ExportDialogState) -> StorageResult<ExportedSites> {
        if state.full {
            let prefs = serde_json::to_value(&self.prefs).ok();
            let commands = self.custom_cmd_store.list();
            self.site_store.export_backup(&self.vault, state.secrets(), commands, prefs)
        } else {
            self.site_store.export_sites(&self.vault, state.secrets())
        }
    }

    fn run_export(&mut self, mut state: ExportDialogState) {
        let txt = UiText::for_lang(self.prefs.lang);
        let _ = self.site_store.reload();
        let has_secrets = any_secrets(self.site_store.list());
        let mut exported = if let Some(e) = self.unread_sites() {
            Err(e)
        } else if state.choice == ExportChoice::Password && has_secrets {
            Err(StorageError::VaultLocked)
        } else {
            self.exported_sites(&state)
        };
        if matches!(
            exported,
            Err(StorageError::VaultLocked | StorageError::MasterPasswordChanged)
        ) {
            match open_vault(&mut self.site_store, &mut self.vault) {
                Ok(None) => exported = self.exported_sites(&state),
                Ok(Some(reason)) => return self.ask_password(reason, AfterUnlock::Export(state)),
                Err(e) => exported = Err(e),
            }
        }
        let name = if state.full { "rustscp_backup.json" } else { "rustscp_sites.json" };
        let written = exported.and_then(|exported| {
            let dialog = rfd::FileDialog::new().add_filter("JSON", &["json"]).set_file_name(name);
            let Some(path) = choose_file(dialog, true) else {
                return Ok(None);
            };
            std::fs::write(&path, &exported.json)?;
            Ok(Some((path, exported.unreadable_sites)))
        });
        match written {
            Ok(Some((path, unreadable))) => {
                let count = self.site_store.list().len();
                let done = format!("{} ({count}) {}", txt.msg_exported_sites, path.display());
                if unreadable.is_empty() {
                    self.push_log(LogLevel::Success, done.clone());
                    self.login_form.set_status_ok(done);
                } else {
                    let all = unreadable.join(", ");
                    self.push_log(LogLevel::Warn, format!("{done} {} {all}", txt.exp_unreadable));
                    let names = join_names(&unreadable);
                    let message = format!("{done} {} {names}", txt.exp_unreadable);
                    self.login_form.set_status_err(message);
                }
            }
            Ok(None) => self.site_dialogs.export = has_secrets.then_some(state),
            Err(e) => {
                let message = format!("{} {}", txt.err_export_prefix, storage_error_text(&e, txt));
                self.push_log(LogLevel::Error, message.clone());
                self.login_form.set_status_err(message.clone());
                state.error = Some(message);
                self.site_dialogs.export = has_secrets.then_some(state);
            }
        }
    }

    /// Result of a changed Master Password, for the visual audit.
    pub(super) fn show_audit_unprotected_copies(&mut self) {
        let txt = UiText::for_lang(self.prefs.lang);
        let copy = PathBuf::from(r"C:\Users\deploy\AppData\Roaming\RustSCP\sites.json.damaged-1");
        let error = StorageError::Busy(copy.clone());
        let report = SecretReport {
            unprotected_copies: vec![(copy, error)],
            ..Default::default()
        };
        self.master_password_changed(Ok(report), txt);
    }

    /// Fills the dialogs of this file for the visual audit.
    pub(super) fn show_audit_site_dialog(&mut self, which: usize) {
        match which {
            0 => {
                let task = AfterUnlock::Login(LoginTask::Connect);
                self.ask_password(VaultReason::OtherKey, task);
            }
            1 => {
                let mut state = ExportDialogState::new(true, ExportChoice::Password);
                state.password = "demo".into();
                if let Ok(exported) = self.exported_sites(&state) {
                    self.open_import(ImportFile {
                        kind: ImportKind::Backup,
                        name: "rustscp_backup.json".into(),
                        text: exported.json,
                    });
                }
            }
            2 => {
                let names = |names: &[&str]| names.iter().map(|n| n.to_string()).collect();
                self.site_dialogs.import_result = Some(ImportReport {
                    imported: names(&["Production/prod-us-01", "Production/prod-us-02"]),
                    skipped: names(&["Staging/staging-api-02"]),
                    replaced: Vec::new(),
                    passwords_lost: names(&["Production/prod-us-01", "Production/prod-us-02"]),
                });
            }
            _ => {
                let mut state = ExportDialogState::new(true, ExportChoice::Password);
                state.error = Some(UiText::for_lang(self.prefs.lang).prefs_mp_mismatch.into());
                self.site_dialogs.export = Some(state);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::commands::tests::{sent, Headless};
    use super::*;
    use egui::Modifiers;

    fn site(name: &str, password: &str, vault: &Vault) -> SiteEntry {
        let config = SessionConfig {
            name: name.into(),
            host: format!("{}.local", name.to_lowercase()),
            username: "deploy".into(),
            auth: AuthMethod::Password(password.into()),
            ..Default::default()
        };
        SiteEntry::from_config(&config, "", vault).unwrap()
    }

    /// File with the site `Web`, whose password is `web-pw`, and the given Master Password.
    fn sites_file(ui: &Headless, name: &str, master: Option<&str>) -> PathBuf {
        let path = ui.dir.path().join(name).join("sites.json");
        let mut store = SiteStore::load(&path).unwrap();
        let mut vault = Vault::new_machine_default();
        store.upsert(site("Web", "web-pw", &vault)).unwrap();
        store.save().unwrap();
        if let Some(master) = master {
            store.change_master_password(&mut vault, "", master).unwrap();
        }
        path
    }

    /// As after a start of the program with these sites.
    fn start_with(ui: &mut Headless, path: &Path) {
        let app = &mut ui.app;
        app.site_store = SiteStore::load(path).unwrap();
        app.vault = app.site_store.initial_vault();
        app.other_windows = OtherWindows::new(&app.site_store, &app.custom_cmd_store, true, true);
        app.login_form = LoginFormState::new_open();
        app.site_dialogs = SiteDialogs::default();
        ui.settle();
    }

    /// Names and passwords in the file. `master` is empty when there is no Master Password.
    fn stored(path: &Path, master: &str) -> Vec<(String, String)> {
        let mut store = SiteStore::load(path).unwrap();
        let mut vault = store.initial_vault();
        assert_eq!(store.has_master_password(), !master.is_empty());
        if !master.is_empty() {
            store.unlock_vault(&mut vault, master).unwrap();
        }
        let mut sites: Vec<(String, String)> = store
            .list()
            .iter()
            .map(|s| match s.to_session_config(&vault).unwrap().auth {
                AuthMethod::Password(password) => (s.name.clone(), password),
                other => panic!("unexpected auth {other:?}"),
            })
            .collect();
        sites.sort();
        sites
    }

    fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        expected.iter().map(|(n, p)| (n.to_string(), p.to_string())).collect()
    }

    fn type_site(ui: &mut Headless, name: &str, password: &str) {
        let form = &mut ui.app.login_form;
        form.name = name.into();
        form.host = "new.local".into();
        form.username = "deploy".into();
        form.password = password.into();
    }

    /// Types into the field that has the keyboard, and presses Enter.
    fn answer(ui: &mut Headless, text: &str) {
        ui.settle();
        ui.step(vec![egui::Event::Text(text.into())]);
        ui.press(Modifiers::NONE, Key::Enter);
        ui.settle();
    }

    fn import(ui: &mut Headless, kind: ImportKind, name: &str, content: impl AsRef<[u8]>) {
        let path = ui.dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        CHOSEN_FILE.set(Some(path));
        ui.app.start_import(kind);
        ui.settle();
    }

    #[test]
    fn saving_a_site_while_locked_asks_for_the_master_password() {
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let path = sites_file(&ui, "a", Some("master"));
        start_with(&mut ui, &path);
        let on_disk = std::fs::read(&path).unwrap();
        assert!(!ui.app.vault.is_unlocked(), "starts locked");

        type_site(&mut ui, "New", "new-pw");
        ui.click_button(txt.btn_save, txt.login_btn_login);
        ui.settle();
        assert!(ui.shows(txt.vault_ask_locked));

        // Cancel changes nothing and loses nothing.
        ui.press(Modifiers::NONE, Key::Escape);
        ui.settle();
        assert!(ui.app.site_dialogs.vault_question.is_none());
        assert_eq!(ui.app.login_form.password, "new-pw");
        assert_eq!(ui.app.site_store.list().len(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), on_disk);

        ui.click_button(txt.btn_save, txt.login_btn_login);
        answer(&mut ui, "wrong");
        assert!(ui.shows(txt.vault_err_wrong) && !ui.app.vault.is_unlocked());
        assert_eq!(std::fs::read(&path).unwrap(), on_disk);
        answer(&mut ui, "master");
        assert!(ui.app.site_dialogs.vault_question.is_none());
        assert_eq!(ui.app.login_form.status_msg.as_deref(), Some(txt.login_msg_saved));
        assert_eq!(stored(&path, "master"), pairs(&[("New", "new-pw"), ("Web", "web-pw")]));
    }

    #[test]
    fn connecting_while_locked_goes_on_after_the_master_password() {
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let (_events, mut commands) = ui.detach_backend();
        let path = sites_file(&ui, "a", Some("master"));
        start_with(&mut ui, &path);
        ui.app.tabs[0].connected = false;
        let password_sent = |cmd| match cmd {
            UiCommand::Connect { config, .. } => match config.auth {
                AuthMethod::Password(password) => Some(password),
                _ => None,
            },
            _ => None,
        };

        // As with `--site`: the Login dialog is not open.
        let web = ui.app.site_store.list()[0].clone();
        ui.app.login_form.load_site(&web, &ui.app.vault);
        ui.app.login_form.open = false;
        ui.app.run_login_task(LoginTask::Connect);
        ui.settle();
        assert!(ui.shows(txt.vault_ask_locked));
        ui.press(Modifiers::NONE, Key::Escape);
        ui.settle();
        assert!(ui.app.login_form.open && sent(&mut commands, password_sent).is_none());

        ui.app.site_store.move_site_to_folder(web.id, "Prod".into());
        ui.app.run_login_task(LoginTask::FolderConnect("Prod".into()));
        ui.settle();
        assert!(ui.shows(txt.vault_ask_locked));
        ui.press(Modifiers::NONE, Key::Escape);
        ui.settle();
        assert!(ui.app.login_form.open && sent(&mut commands, password_sent).is_none());

        ui.app.run_login_task(LoginTask::Connect);
        answer(&mut ui, "master");
        assert_eq!(sent(&mut commands, password_sent).as_deref(), Some("web-pw"));
        assert!(!ui.app.login_form.open);
    }

    #[test]
    fn login_never_replaces_a_session_that_is_open_or_being_opened() {
        use super::super::commands::tests::{connected, identity};
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let (events, mut commands) = ui.detach_backend();
        let config = |host: &str| SessionConfig {
            host: host.into(),
            username: "me".into(),
            ..Default::default()
        };
        // Tabs and hosts of all sessions that the action opens. It must not close any.
        let mut open = |ui: &mut Headless, action| {
            while commands.try_recv().is_ok() {}
            ui.app.handle_login_action(action, txt);
            let mut opened = Vec::new();
            while let Ok(cmd) = commands.try_recv() {
                match cmd {
                    UiCommand::Connect { tab_id, config, .. } => opened.push((tab_id, config.host)),
                    UiCommand::Disconnect { .. } => panic!("a session is closed"),
                    _ => {}
                }
            }
            assert!(!ui.app.is_ending());
            opened
        };
        let mut login = |ui: &mut Headless, host: &str| {
            let opened = open(ui, LoginAction::Connect(Box::new(config(host))));
            let [(tab_id, to)] = &opened[..] else {
                panic!("one session expected: {opened:?}");
            };
            assert_eq!(to, host);
            assert_eq!(ui.app.active_tab().unwrap().id, *tab_id);
            *tab_id
        };
        let first = ui.app.tabs[0].id;
        ui.app.tabs[0].server = Some(identity("a"));
        let queued = ui.app.tabs[0].queue_items.len();
        let second = login(&mut ui, "b");
        assert_ne!(second, first, "connected");
        let tab = ui.app.tab_by_id(first).unwrap();
        assert!(tab.connected && tab.queue_items.len() == queued);
        let third = login(&mut ui, "c");
        assert_ne!(third, second, "still connecting");

        let failed = AppEvent::ConnectFailed {
            tab_id: third,
            error: "refused".into(),
        };
        let _ = events.send(failed);
        ui.step(Vec::new());
        assert_eq!(login(&mut ui, "c"), third, "the tab is free");
        let _ = events.send(connected(third, identity("c")));
        ui.step(Vec::new());
        ui.app.disconnect_tab_by_id(third);
        assert_eq!(login(&mut ui, "d"), third, "the tab is free");

        // The user gives it up when the connection has just been made.
        ui.app.disconnect_tab_by_id(third);
        let _ = events.send(connected(third, identity("d")));
        ui.step(Vec::new());
        assert!(!ui.app.tab_by_id(third).unwrap().connected);

        // Changes that are not uploaded wait for their server in the first tab.
        let local = ui.edit_offline();
        ui.app.tabs[0].connected = false;
        ui.app.tabs[0].queue_items.clear();
        ui.app.active_tab = 0;
        assert_ne!(login(&mut ui, "b"), first);
        ui.app.active_tab = 0;
        assert_eq!(login(&mut ui, "a"), first);
        let _ = ui.app.edited.discard(&local, true);

        // More sites at once, while the active tab is connecting.
        let tabs = ui.app.tabs.len();
        let sites = [config("x"), config("y")].map(|config| (None, config));
        let opened = open(&mut ui, LoginAction::ConnectMultiple(sites.into()));
        assert!(opened.len() == 2 && opened[0].0 != opened[1].0);
        assert_eq!(ui.app.tabs.len(), tabs + 2);
        let workspace = WorkspaceEntry {
            id: Uuid::new_v4(),
            name: "Work".into(),
            folder: String::new(),
            tabs: vec![WorkspaceTabEntry {
                needs_route: false,
                site_id: None,
                site_name: "Mine".into(),
                session_url: Some("sftp://me@w/".into()),
                local_dir: None,
                remote_dir: None,
            }],
            created_at: Utc::now(),
        };
        let opened = open(&mut ui, LoginAction::OpenWorkspace(workspace));
        assert_eq!(opened.len(), 1);
        assert_eq!(ui.app.tabs.len(), tabs + 3);
        assert_eq!(ui.app.tabs[tabs + 2].title, "Mine");
    }

    fn server_config(host: &str) -> SessionConfig {
        SessionConfig {
            host: host.into(),
            username: "me".into(),
            ..Default::default()
        }
    }

    /// Lets the tab be connected as if the user had logged in there.
    fn log_in(ui: &mut Headless, events: &mpsc::UnboundedSender<AppEvent>, tab: usize, host: &str) {
        use super::super::commands::tests::{connected, identity};
        let tab = &mut ui.app.tabs[tab];
        tab.connecting = true;
        tab.last_config = Some(server_config(host));
        let _ = events.send(connected(tab.id, identity(host)));
        ui.step(Vec::new());
    }

    /// Tab and host of the session that is opened next.
    fn opened(commands: &mut mpsc::UnboundedReceiver<UiCommand>) -> Option<(Uuid, SessionConfig)> {
        sent(commands, |cmd| match cmd {
            UiCommand::Connect { tab_id, config, .. } => Some((tab_id, config)),
            _ => None,
        })
    }

    #[test]
    fn file_in_an_external_editor_keeps_its_tab_for_its_server() {
        use super::super::commands::tests::identity;
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        log_in(&mut ui, &events, 0, "a");
        let first = ui.app.tabs[0].id;
        let local = ui.open_externally();
        ui.app.disconnect_tab_by_id(first);
        assert!(!ui.app.is_ending(), "nothing has been changed yet");

        ui.app.open_session(None, server_config("b"), None);
        let (other, config) = opened(&mut commands).expect("session");
        assert!(config.host == "b" && other != first);

        // Saved in the editor only now, while the other tab is the active one.
        std::fs::write(&local, "changed").unwrap();
        ui.app.open_session(None, server_config("a"), None);
        assert_eq!(opened(&mut commands).expect("session").0, first);
        assert_eq!(ui.app.active_tab().unwrap().id, first);
        // What the backend does then.
        let server = ui.reconnect_editor(first);
        let manager = ui.app.edited.manager(first, &identity("a")).expect("the same tab and server");
        ui.app._rt.block_on(manager.retry_all());
        assert_eq!(server.text("/etc/motd").as_deref(), Some("changed"));
        assert!(ui.app.edited.pending(None).is_empty());
    }

    #[test]
    fn open_document_keeps_its_tab_for_its_server() {
        use super::super::commands::tests::identity;
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        log_in(&mut ui, &events, 0, "a");
        let first = ui.app.tabs[0].id;
        ui.open_document("hello", false);
        ui.app.disconnect_tab_by_id(first);
        // Where the session is opened, with the first tab as the active one.
        let mut open = |ui: &mut Headless, host: &str| {
            ui.app.active_tab = 0;
            ui.app.open_session(None, server_config(host), None);
            let (tab_id, _) = opened(&mut commands).expect("session");
            ui.app.disconnect_tab_by_id(tab_id);
            tab_id
        };
        assert_ne!(open(&mut ui, "b"), first);
        assert_eq!(open(&mut ui, "a"), first);

        // With documents of two servers, both can still be saved.
        let mut document = ui.app.multi_editor.docs[0].clone();
        document.origin = DocOrigin::Remote(identity("b"));
        ui.app.multi_editor.docs.push(document);
        for host in ["a", "b"] {
            assert_eq!(open(&mut ui, host), first, "{host}");
        }
        assert_ne!(open(&mut ui, "c"), first);

        // The user name is typed during login, so it is not known whether it is the same one.
        ui.app.active_tab = 0;
        let config = SessionConfig {
            username: String::new(),
            ..server_config("a")
        };
        assert!(ui.app.is_free_for(&ui.app.tabs[0], &config));

        // Nothing is waited for after they were closed.
        ui.app.multi_editor.close_docs_for_tab(first);
        assert_eq!(open(&mut ui, "c"), first);
    }

    #[test]
    fn reconnect_goes_to_the_server_that_is_waited_for() {
        let mut ui = Headless::new();
        let (events, mut commands) = ui.detach_backend();
        log_in(&mut ui, &events, 0, "a");
        log_in(&mut ui, &events, 0, "b");
        ui.app.tabs[0].remote_dir = "/only/on/b".into();
        ui.open_document("a document of server a", false);
        ui.app.multi_editor.open = false;
        let host = |ui: &Headless| {
            ui.app.reconnect_config(&ui.app.tabs[0]).map(|config| config.host.clone())
        };
        assert_eq!(host(&ui).as_deref(), Some("b"), "the session that is open");

        let first = ui.app.tabs[0].id;
        ui.app.disconnect_tab_by_id(first);
        ui.settle();
        assert!(ui.shows_part("(me@a:22)"), "tells where it goes");
        ui.app.reconnect_tab(0);
        let (tab_id, config) = opened(&mut commands).expect("session");
        assert_eq!((tab_id, config.host.as_str()), (first, "a"));
        assert_eq!(config.initial_remote_dir, None, "that was a directory of the other one");

        // It is not known how to get there.
        ui.app.disconnect_tab_by_id(first);
        let tab = &mut ui.app.tabs[0];
        tab.last_config = Some(server_config("b"));
        tab.known_configs.clear();
        ui.app.reconnect_tab(0);
        assert!(opened(&mut commands).is_none() && host(&ui).is_none());
        ui.app.multi_editor.close_docs_for_tab(first);
        ui.app.reconnect_tab(0);
        assert_eq!(opened(&mut commands).expect("session").1.host, "b");
    }

    #[test]
    fn unlock_field_exists_only_with_a_master_password() {
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let path = sites_file(&ui, "a", None);
        start_with(&mut ui, &path);
        assert!(ui.shows(txt.login_host_name) && !ui.shows(txt.login_unlock_vault));

        let path = sites_file(&ui, "b", Some("master"));
        start_with(&mut ui, &path);
        let web = ui.app.site_store.list()[0].clone();
        ui.app.login_form.load_site(&web, &ui.app.vault);
        ui.app.login_form.master_password_input = "wrong".into();
        ui.click_button(txt.login_unlock_vault, txt.login_host_name);
        ui.settle();
        assert!(!ui.app.vault.is_unlocked() && ui.app.login_form.password.is_empty());
        assert_eq!(ui.app.login_form.status_msg.as_deref(), Some(txt.vault_err_wrong));

        ui.app.login_form.master_password_input = "master".into();
        ui.click_button(txt.login_unlock_vault, txt.login_host_name);
        ui.settle();
        assert!(ui.app.vault.is_unlocked() && ui.app.login_form.password == "web-pw");
        assert!(ui.app.login_form.master_password_input.is_empty());
        assert!(!ui.shows(txt.login_unlock_vault) && ui.shows(txt.vault_unlocked));
    }

    #[test]
    fn windows_show_and_keep_the_sites_of_each_other() {
        let mut ui = Headless::new();
        let path = sites_file(&ui, "a", None);
        start_with(&mut ui, &path);
        let vault = Vault::new_machine_default();
        let mut other = SiteStore::load(&path).unwrap();

        // Shown when the dialog is opened, and while it is open.
        ui.app.login_form.open = false;
        ui.settle();
        other.upsert(site("Second", "2", &vault)).unwrap();
        other.save().unwrap();
        ui.app.login_form.open = true;
        ui.settle();
        assert!(ui.shows("Second"));
        other.upsert(site("Third", "3", &vault)).unwrap();
        other.save().unwrap();
        ui.app.other_windows.checked = None;
        ui.settle();
        assert!(ui.shows("Third"));

        // Bookmarks and a workspace saved in the main window do not undo changes of the other one.
        ui.app.login_form.open = false;
        ui.settle();
        other.upsert(site("Fourth", "4", &vault)).unwrap();
        let web = other.find_by_name("Web").unwrap().id;
        other.add_bookmark(web, "/there".into());
        other.save().unwrap();
        ui.app.tabs[0].site_id = Some(web);
        ui.app.tabs[0].remote_dir = "/here".into();
        ui.app.add_remote_bookmark();
        let now = SiteStore::load(&path).unwrap();
        assert_eq!(now.list().len(), 4);
        let mut bookmarks = now.find_by_name("Web").unwrap().bookmarks.clone();
        bookmarks.sort();
        assert_eq!(bookmarks, ["/here", "/there"]);
        assert!(ui.app.error_messages.is_empty());

        // The selected bookmark is removed, not the one that has its place by now.
        ui.app.bookmarks_dialog.open = true;
        ui.app.bookmarks_dialog.selected = Some("/here".into());
        other.reload().unwrap();
        other.remove_bookmark(web, "/there");
        other.save().unwrap();
        ui.app.other_windows.checked = None;
        let txt = UiText::for_lang(Lang::En);
        ui.click_button(txt.bm_remove, txt.bm_add_current);
        let now = SiteStore::load(&path).unwrap();
        assert!(now.find_by_name("Web").unwrap().bookmarks.is_empty());
        assert_eq!(now.list().len(), 4);
    }

    /// As after a start of the program when these files may not be readable.
    fn start_with_unread(ui: &mut Headless, sites: &Path, commands: &Path) {
        let app = &mut ui.app;
        let (site_store, no_sites) = SiteStore::load_or_empty(sites);
        let (custom_cmd_store, no_commands) = CustomCommandStore::load_or_empty(commands);
        app.vault = site_store.initial_vault();
        app.other_windows = OtherWindows::new(
            &site_store,
            &custom_cmd_store,
            no_sites.is_none(),
            no_commands.is_none(),
        );
        (app.site_store, app.custom_cmd_store) = (site_store, custom_cmd_store);
        app.login_form = LoginFormState::new_open();
        let txt = UiText::for_lang(app.prefs.lang);
        for (what, error) in
            [(txt.err_sites_unreadable, no_sites), (txt.err_commands_unreadable, no_commands)]
        {
            if let Some(error) = error {
                app.tell_unreadable_file(what, &error);
            }
        }
    }

    #[test]
    fn damaged_site_file_is_reported_and_kept() {
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let dir = ui.dir.path().join("a");
        std::fs::create_dir(&dir).unwrap();
        let (path, commands) = (dir.join("sites.json"), dir.join("custom_commands.json"));
        std::fs::write(&path, "{ damaged").unwrap();
        start_with_unread(&mut ui, &path, &commands);
        let [message] = &ui.app.error_messages[..] else {
            panic!("{:?}", ui.app.error_messages);
        };
        assert!(message.starts_with(txt.err_sites_unreadable), "{message}");
        assert!(message.contains(&path.display().to_string()), "{message}");
        ui.wait_until_seen();
        assert!(ui.shows_part(txt.err_sites_unreadable));
        ui.press(Modifiers::NONE, Key::Escape);
        ui.settle();
        assert!(ui.app.error_messages.is_empty());

        // An empty list is not what the user has: it is no backup, and no sign of a new computer.
        let export = ui.dir.path().join("export.json");
        CHOSEN_FILE.set(Some(export.clone()));
        ui.app.start_export(true);
        CHOSEN_FILE.take();
        let status = ui.app.login_form.status_msg.clone().unwrap();
        assert!(status.starts_with(txt.err_export_prefix) && !export.exists(), "{status}");
        let backup = r#"{"version":1,"exported_at":"2026-01-01T00:00:00Z","sites":[],
            "preferences":{"confirm_delete":false}}"#;
        import(&mut ui, ImportKind::Backup, "backup.json", backup);
        assert!(!ui.app.site_dialogs.import.take().expect("dialog").with_options);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ damaged");

        // Sites are saved to the file itself, and what was in it stays next to it.
        type_site(&mut ui, "New", "new-pw");
        ui.app.run_login_task(LoginTask::Save);
        assert_eq!(ui.app.login_form.status_msg.as_deref(), Some(txt.login_msg_saved));
        assert_eq!(stored(&path, ""), pairs(&[("New", "new-pw")]));
        let kept: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().contains("sites.json.damaged-"))
            .map(|path| std::fs::read_to_string(path).unwrap())
            .collect();
        assert_eq!(kept, ["{ damaged"]);
    }

    /// A backup program has the files open while the program starts.
    #[cfg(windows)]
    #[test]
    fn files_in_use_are_loaded_as_soon_as_they_are_free() {
        use std::os::windows::fs::OpenOptionsExt;
        let mut ui = Headless::new();
        let path = sites_file(&ui, "a", None);
        let commands = path.with_file_name("custom_commands.json");
        let mut store = CustomCommandStore::load(&commands).unwrap();
        let mut own = store.list()[0].clone();
        (own.id, own.name) = (Uuid::new_v4(), "Mine".into());
        store.upsert(own);
        store.save().unwrap();
        let has_own = |ui: &Headless| {
            ui.app.custom_cmd_store.list().iter().any(|command| command.name == "Mine")
        };
        let on_disk = [&path, &commands].map(|path| std::fs::read(path).unwrap());

        let in_use = [&path, &commands].map(|path| {
            std::fs::OpenOptions::new().read(true).share_mode(0).open(path).unwrap()
        });
        start_with_unread(&mut ui, &path, &commands);
        assert_eq!(ui.app.error_messages.len(), 2);
        ui.app.error_messages.clear();
        ui.settle();
        assert!(ui.app.site_store.list().is_empty() && !has_own(&ui));
        ui.app.site_store.upsert(site("Late", "late-pw", &ui.app.vault)).unwrap();
        assert!(!ui.app.save_sites(), "it is not known what is in the file");
        drop(in_use);
        assert_eq!([&path, &commands].map(|path| std::fs::read(path).unwrap()), on_disk);

        ui.app.error_messages.clear();
        ui.app.other_windows.checked = None;
        ui.settle();
        assert!(ui.shows("Web") && has_own(&ui));
        assert!(ui.app.save_sites());
        assert_eq!(stored(&path, ""), pairs(&[("Late", "late-pw"), ("Web", "web-pw")]));
    }

    #[test]
    fn sites_that_an_older_version_has_saved_elsewhere_are_mentioned() {
        let dir = tempfile::tempdir().unwrap();
        let txt = UiText::for_lang(Lang::En);
        let old = dir.path().join("rustscp_sites.json");
        let error = StorageError::Unreadable {
            path: "sites.json".into(),
            reason: "damaged".into(),
        };
        let text = |old| unreadable_file_text("No sites.", &error, old, txt);
        let plain = format!("No sites.\n{} sites.json (damaged)", txt.err_file_unreadable);
        assert_eq!(text(Some(old.as_path())), plain);
        std::fs::write(&old, "{}").unwrap();
        assert_eq!(text(None), plain);
        let expected = format!("{plain}\n{} {}", txt.err_old_sites_in_temp, old.display());
        assert_eq!(text(Some(old.as_path())), expected);
    }

    #[test]
    fn master_password_changed_in_another_window_is_asked_for_again() {
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let path = sites_file(&ui, "a", Some("first"));
        start_with(&mut ui, &path);
        ui.app.unlock_vault("first").unwrap();
        let mut other = SiteStore::load(&path).unwrap();
        let mut other_vault = other.initial_vault();
        other.change_master_password(&mut other_vault, "first", "second").unwrap();

        type_site(&mut ui, "New", "new-pw");
        ui.app.run_login_task(LoginTask::Save);
        ui.settle();
        assert!(ui.shows(txt.vault_ask_changed));
        answer(&mut ui, "first");
        assert!(ui.shows(txt.vault_err_wrong));
        answer(&mut ui, "second");
        assert_eq!(ui.app.login_form.status_msg.as_deref(), Some(txt.login_msg_saved));
        assert_eq!(stored(&path, "second"), pairs(&[("New", "new-pw"), ("Web", "web-pw")]));

        // The same for a change that was not noticed before it is written.
        let vault = Vault::from_master_password("second");
        other.reload().unwrap();
        other.change_master_password(&mut other_vault, "second", "third").unwrap();
        ui.app.site_store.upsert(site("Late", "late-pw", &vault)).unwrap();
        assert!(!ui.app.save_sites());
        answer(&mut ui, "third");
        assert!(ui.app.site_dialogs.vault_question.is_none());
        let all = [("Late", "late-pw"), ("New", "new-pw"), ("Web", "web-pw")];
        assert_eq!(stored(&path, "third"), pairs(&all));

        // Removed: there is nothing to ask for.
        other.reload().unwrap();
        other.remove_master_password(&mut other_vault, "third").unwrap();
        type_site(&mut ui, "Web2", "web2-pw");
        ui.app.login_form.selected_site_id = None;
        ui.app.run_login_task(LoginTask::Save);
        assert!(ui.app.site_dialogs.vault_question.is_none());
        assert_eq!(stored(&path, "").len(), 4);
    }

    #[test]
    fn master_password_is_changed_and_removed_without_unlocking_first() {
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let path = sites_file(&ui, "a", Some("first"));
        // A secret that was saved under something typed by mistake.
        let mut store = SiteStore::load(&path).unwrap();
        store.upsert(site("Broken", "x", &Vault::from_master_password("typo"))).unwrap();
        store.save().unwrap();
        start_with(&mut ui, &path);
        ui.app.login_form.open = false;
        ui.app.prefs_dialog.open = true;
        ui.app.prefs_dialog.page = PrefsPage::SecurityStorage;
        ui.app.prefs_dialog.mp_current = "wrong".into();
        ui.app.prefs_dialog.mp_new = "second".into();
        ui.app.prefs_dialog.mp_confirm = "second".into();
        ui.click_button(txt.prefs_mp_set_btn, txt.prefs_mp_new);
        assert_eq!(
            ui.app.prefs_dialog.mp_status,
            Some((false, txt.vault_err_wrong.to_string()))
        );
        assert_eq!(ui.app.prefs_dialog.mp_new, "second", "nothing has to be typed again");

        ui.app.prefs_dialog.mp_current = "first".into();
        ui.click_button(txt.prefs_mp_set_btn, txt.prefs_mp_new);
        let (complete, message) = ui.app.prefs_dialog.mp_status.clone().unwrap();
        assert!(!complete && message.contains("Broken") && !message.contains("Web"));
        assert!(ui.app.vault.is_unlocked() && ui.app.prefs_dialog.mp_new.is_empty());

        // The site can still be opened with what was typed at that time.
        let broken = ui.app.site_store.find_by_name("Broken").unwrap().clone();
        ui.app.login_form.load_site(&broken, &ui.app.vault);
        ui.app.prefs_dialog.open = false;
        ui.app.run_login_task(LoginTask::GenerateUrl);
        ui.settle();
        assert!(ui.shows(txt.vault_ask_other));
        answer(&mut ui, "typo");
        assert!(ui.app.genurl_dialog.open);
        assert_eq!(stored(&path, "second"), pairs(&[("Broken", "x"), ("Web", "web-pw")]));

        // Removing it, after another start.
        start_with(&mut ui, &path);
        ui.app.login_form.open = false;
        let txt = UiText::for_lang(Lang::En);
        let removed = ui.app.site_store.remove_master_password(&mut ui.app.vault, "second");
        ui.app.master_password_changed(removed, txt);
        assert!(ui.app.prefs_dialog.mp_status.as_ref().unwrap().0);
        assert_eq!(stored(&path, ""), pairs(&[("Broken", "x"), ("Web", "web-pw")]));
    }

    /// Another program has a damaged copy open, so it cannot be protected.
    #[cfg(windows)]
    #[test]
    fn copies_with_passwords_that_are_not_protected_are_named() {
        use std::os::windows::fs::OpenOptionsExt;
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let path = sites_file(&ui, "a", None);
        let copy = path.with_file_name(format!(
            "{}.damaged-1",
            path.file_name().unwrap().to_string_lossy()
        ));
        std::fs::copy(&path, &copy).unwrap();
        start_with(&mut ui, &path);
        let in_use = std::fs::OpenOptions::new().read(true).share_mode(0).open(&copy).unwrap();
        let changed = ui.app.site_store.change_master_password(&mut ui.app.vault, "", "master");
        ui.app.master_password_changed(changed, txt);
        drop(in_use);
        let (complete, message) = ui.app.prefs_dialog.mp_status.clone().unwrap();
        assert!(!complete && message.contains(txt.vault_unprotected_copies), "{message}");
        assert!(message.contains(&copy.display().to_string()), "{message}");
        assert!(ui.app.logs.iter().any(|log| log.message.contains(txt.vault_unprotected_copies)));

        // Without such a copy there is nothing to tell.
        let changed =
            ui.app.site_store.change_master_password(&mut ui.app.vault, "master", "other");
        ui.app.master_password_changed(changed, txt);
        let expected = (true, txt.login_msg_vault_updated.to_string());
        assert_eq!(ui.app.prefs_dialog.mp_status, Some(expected));
    }

    #[test]
    fn import_leaves_existing_sites_alone_unless_told_otherwise() {
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let path = sites_file(&ui, "a", Some("master"));
        start_with(&mut ui, &path);
        let server = |name: &str, host: &str, pass: &str| {
            format!(
                "<Server><Host>{host}</Host><Port>22</Port><Protocol>1</Protocol>\
                 <User>deploy</User>{pass}<Name>{name}</Name></Server>"
            )
        };
        let xml = format!(
            "<FileZilla3><Servers>{}{}{}</Servers></FileZilla3>",
            server("Web", "imported.local", ""),
            server("New", "new.local", "<Pass encoding=\"base64\">c2VjcmV0</Pass>"),
            server("Crypt", "crypt.local", "<Pass encoding=\"crypt\" pubkey=\"x\">c2VjcmV0</Pass>"),
        );
        let host = |ui: &Headless| ui.app.site_store.find_by_name("Web").unwrap().host.clone();

        // The password in the file has to be protected as well.
        import(&mut ui, ImportKind::FileZillaXml, "sites.xml", &xml);
        assert!(ui.shows(txt.vault_ask_locked) && ui.app.site_dialogs.import.is_none());
        answer(&mut ui, "master");
        assert!(ui.shows(&format!("{} 3", txt.imp_found)));
        assert!(ui.shows(&format!("{} 1", txt.imp_existing)));
        ui.press(Modifiers::NONE, Key::Escape);
        ui.settle();
        assert_eq!(ui.app.site_store.list().len(), 1);

        import(&mut ui, ImportKind::FileZillaXml, "sites.xml", &xml);
        ui.click_button(txt.imp_btn, txt.btn_cancel);
        ui.settle();
        assert_eq!(host(&ui), "web.local", "the existing site stays");
        let message = ui.app.login_form.status_msg.clone().unwrap();
        for part in [
            format!("{} 2.", txt.imp_res_imported),
            format!("{} 1.", txt.imp_res_skipped),
            format!("{} Crypt.", txt.imp_res_lost),
        ] {
            assert!(message.contains(&part), "{message}");
        }
        assert!(ui.shows(txt.imp_res_title), "tells what is missing");
        ui.press(Modifiers::NONE, Key::Escape);

        import(&mut ui, ImportKind::FileZillaXml, "sites.xml", &xml);
        ui.app.site_dialogs.import.as_mut().unwrap().replace = true;
        ui.click_button(txt.imp_btn, txt.btn_cancel);
        assert_eq!(host(&ui), "imported.local");
        let expected = [("Crypt", ""), ("New", "secret"), ("Web", "web-pw")];
        assert_eq!(stored(&path, "master"), pairs(&expected), "keeps the known password");
    }

    /// The site `Mine` with the password `s3cret`, which is under the Master Password `master` of
    /// WinSCP.
    const WINSCP_INI: &str = "[Configuration\\Security]\r\nUseMasterPassword=1\r\n\
        MasterPasswordVerifier=0102030405060708090A0B0C0D0E0F10202122232425262728292A2B2C2D2E2FD422\
        CAEDD04820897CDE\r\n\
        [Sessions\\Mine]\r\nHostName=mine.local\r\nUserName=deploy\r\n\
        Password=A35D0102030405060708090A0B0C0D0E0F10042AED4844DFF29303E36BF5835753B60F19B7C7D2B899\
        E2BC3216\r\n";

    #[test]
    fn winscp_ini_with_a_master_password_asks_for_it() {
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let path = sites_file(&ui, "a", None);
        start_with(&mut ui, &path);
        import(&mut ui, ImportKind::WinScpIni, "WinSCP.ini", WINSCP_INI);
        assert!(ui.shows(txt.imp_winscp_hint) && ui.shows(txt.login_master_password));
        answer(&mut ui, "wrong");
        assert!(ui.shows(txt.imp_err_wrong_password) && ui.app.site_store.list().len() == 1);
        ui.app.site_dialogs.import.as_mut().unwrap().password = "master".into();
        ui.click_button(txt.imp_btn, txt.btn_cancel);
        ui.settle();
        assert!(!ui.app.site_dialogs.any_open());
        assert_eq!(stored(&path, ""), pairs(&[("Mine", "s3cret"), ("Web", "web-pw")]));
    }

    #[test]
    fn master_password_of_winscp_is_not_mixed_up_with_the_own_one() {
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let path = sites_file(&ui, "a", Some("own"));
        start_with(&mut ui, &path);

        // There is no password to protect yet, and a wrong one opens nothing.
        import(&mut ui, ImportKind::WinScpIni, "WinSCP.ini", WINSCP_INI);
        assert!(ui.shows(txt.imp_winscp_hint) && !ui.shows(txt.vault_ask_locked));
        answer(&mut ui, "own");
        assert!(ui.shows(txt.imp_err_wrong_password) && !ui.shows(txt.vault_ask_locked));

        ui.app.site_dialogs.import.as_mut().unwrap().password = "master".into();
        ui.click_button(txt.imp_btn, txt.btn_cancel);
        ui.settle();
        assert!(ui.shows(txt.vault_ask_locked) && !ui.app.vault.is_unlocked());
        ui.press(Modifiers::NONE, Key::Escape);
        ui.settle();
        assert_eq!(ui.app.site_dialogs.import.as_ref().unwrap().password, "master");
        ui.click_button(txt.imp_btn, txt.btn_cancel);
        answer(&mut ui, "own");
        assert!(!ui.app.site_dialogs.any_open());
        assert_eq!(stored(&path, "own"), pairs(&[("Mine", "s3cret"), ("Web", "web-pw")]));

        // Without the password, nothing has to be protected and the site is named.
        let path = sites_file(&ui, "b", Some("own"));
        start_with(&mut ui, &path);
        import(&mut ui, ImportKind::WinScpIni, "WinSCP.ini", WINSCP_INI);
        ui.app.site_dialogs.import.as_mut().unwrap().without_passwords = true;
        ui.click_button(txt.imp_btn, txt.btn_cancel);
        ui.settle();
        assert!(ui.app.site_dialogs.vault_question.is_none() && !ui.app.vault.is_unlocked());
        assert!(ui.shows(txt.imp_res_title) && ui.shows("Mine"));
        assert_eq!(stored(&path, "own"), pairs(&[("Mine", ""), ("Web", "web-pw")]));
    }

    /// `regedit` writes UTF-16 with a byte order mark.
    #[test]
    fn registry_file_of_regedit_is_imported() {
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let path = sites_file(&ui, "a", None);
        start_with(&mut ui, &path);
        let text = "\u{FEFF}Windows Registry Editor Version 5.00\r\n\r\n\
            [HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\My%20server]\r\n\
            \"HostName\"=\"putty.local\"\r\n\"UserName\"=\"ho\u{E0}ng\"\r\n\
            \"PortNumber\"=dword:000008ae\r\n\
            \"PublicKeyFile\"=\"C:\\\\kh\u{F3}a\\\\id.ppk\"\r\n";
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        import(&mut ui, ImportKind::PuttyReg, "putty.reg", utf16);
        ui.click_button(txt.imp_btn, txt.btn_cancel);
        let store = SiteStore::load(&path).unwrap();
        let site = store.find_by_name("My server").expect("imported");
        assert_eq!(site.folder, "PuTTY");
        let config = site.to_session_config(&Vault::new_machine_default()).unwrap();
        assert_eq!((config.host.as_str(), config.port), ("putty.local", 2222));
        assert_eq!(config.username, "ho\u{E0}ng");
        assert!(matches!(
            &config.auth,
            AuthMethod::PrivateKey { path, .. } if path == Path::new("C:\\kh\u{F3}a\\id.ppk")
        ));

        // Half a character, and a code page that is not known.
        let half = &b"\xFF\xFE\x00\xD8"[..];
        for (name, bytes) in [("half.reg", half), ("ansi.reg", &b"REGEDIT4\r\n\xE0"[..])] {
            import(&mut ui, ImportKind::PuttyReg, name, bytes);
            assert!(ui.app.site_dialogs.import.is_none());
            let status = ui.app.login_form.status_msg.clone().unwrap();
            assert!(status.starts_with(txt.err_import_prefix) && status.contains(name), "{status}");
        }
        assert_eq!(SiteStore::load(&path).unwrap().list().len(), 2);
    }

    #[test]
    fn exported_passwords_can_be_read_on_another_computer() {
        let mut ui = Headless::new();
        let txt = UiText::for_lang(Lang::En);
        let path = sites_file(&ui, "here", None);
        start_with(&mut ui, &path);
        let file = ui.dir.path().join("export.json");

        ui.app.start_export(true);
        ui.settle();
        ui.click_button(txt.exp_btn, txt.btn_cancel);
        ui.settle();
        assert!(ui.shows(txt.err_empty_password) && !file.exists());
        ui.app.site_dialogs.export.as_mut().unwrap().password = "for the file".into();
        ui.click_button(txt.exp_btn, txt.btn_cancel);
        ui.settle();
        assert!(ui.shows(txt.prefs_mp_mismatch) && !file.exists());
        ui.app.site_dialogs.export.as_mut().unwrap().confirm = "for the file".into();
        // No file was chosen: the dialog stays with what was typed.
        ui.click_button(txt.exp_btn, txt.btn_cancel);
        ui.settle();
        assert!(ui.app.site_dialogs.export.is_some());
        CHOSEN_FILE.set(Some(file.clone()));
        ui.click_button(txt.exp_btn, txt.btn_cancel);
        ui.settle();
        assert!(ui.app.site_dialogs.export.is_none());
        let exported = std::fs::read_to_string(&file).unwrap();
        assert!(!exported.contains("web-pw") && !exported.contains("for the file"));

        // Another computer, with a key of its own.
        let there = ui.dir.path().join("there").join("sites.json");
        let mut store = SiteStore::load(&there).unwrap();
        let mut vault = Vault::from_master_password("other computer");
        store.change_master_password(&mut vault, "", "master").unwrap();
        start_with(&mut ui, &there);
        import(&mut ui, ImportKind::Backup, "export.json", &exported);
        answer(&mut ui, "master");
        assert!(ui.shows(txt.imp_password_hint));
        answer(&mut ui, "wrong");
        assert!(ui.shows(txt.imp_err_wrong_password) && ui.app.site_store.list().is_empty());
        ui.app.site_dialogs.import.as_mut().unwrap().password = "for the file".into();
        ui.click_button(txt.imp_btn, txt.btn_cancel);
        assert_eq!(stored(&there, "master"), pairs(&[("Web", "web-pw")]));

        // The Master Password protects a file as well. Asked for by nobody, passwords stay here.
        ui.app.start_export(false);
        ui.settle();
        assert!(ui.shows(txt.exp_master));
        ui.app.site_dialogs.export.as_mut().unwrap().choice = ExportChoice::Without;
        CHOSEN_FILE.set(Some(file.clone()));
        ui.click_button(txt.exp_btn, txt.btn_cancel);
        let bare = SiteStore::parse_import_file(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert!(!any_secrets(&bare.sites) && bare.sites.len() == 1);
    }
}
