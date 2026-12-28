//! Opening the vault with the saved passwords, the question for the Master Password, and the dialogs
//! that import and export sites.

use crate::dialog_keys::dialog_keys;
use crate::dialogs::{centered_window_pos, dialog_footer, dialog_header, white_box};
use crate::i18n::UiText;
use crate::icons::{self, DialogBtnStyle, IconKind};
use egui::{Color32, Key, RichText, ScrollArea, TextEdit};
use rscp_storage::sites::normalize_folder_path;
use rscp_storage::{
    import_filezilla_xml, import_putty_reg, import_putty_windows_registry, import_ssh_config,
    import_winscp_ini_with, EncryptedBlob, ExportSecrets, FullConfigBackup, ImportPassword,
    ImportReport, SiteEntry, SiteStore, StorageError, StorageResult, Vault,
};

/// Why the vault does not open a secret yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultReason {
    Locked,
    /// Another window has set or changed the Master Password.
    Changed,
    /// The vault is open, but the secret is under another key.
    OtherKey,
}

/// Opens the vault if that takes no password. Returns why the Master Password is needed otherwise.
pub fn open_vault(store: &mut SiteStore, vault: &mut Vault) -> StorageResult<Option<VaultReason>> {
    if store.vault_outdated() {
        if !store.has_master_password() {
            // Removed in another window. What could not be written shows up with the next save.
            match store.unlock_vault(vault, "") {
                Ok(_) => return Ok(None),
                // There is a new one meanwhile.
                Err(StorageError::WrongMasterPassword) => store.reload()?,
                Err(e) => return Err(e),
            }
        }
        return Ok(Some(VaultReason::Changed));
    }
    if !vault.is_unlocked() {
        if store.has_master_password() {
            return Ok(Some(VaultReason::Locked));
        }
        *vault = Vault::try_new_machine_default()?;
    }
    Ok(None)
}

/// Saves the sites. Fails with `MasterPasswordChanged` only if the new one has to be asked for.
pub fn save_sites(store: &mut SiteStore, vault: &mut Vault) -> StorageResult<()> {
    match store.save() {
        Err(StorageError::MasterPasswordChanged) => match open_vault(store, vault)? {
            Some(_) => Err(StorageError::MasterPasswordChanged),
            None => store.save(),
        },
        result => result,
    }
}

pub fn storage_error_text(error: &StorageError, txt: &UiText) -> String {
    match error {
        StorageError::VaultLocked | StorageError::MasterPasswordUnavailable(_) => {
            txt.vault_err_locked.to_string()
        }
        StorageError::NoMasterPassword => txt.prefs_mp_not_set.to_string(),
        StorageError::WrongMasterPassword => txt.vault_err_wrong.to_string(),
        StorageError::MasterPasswordChanged => txt.vault_err_changed.to_string(),
        StorageError::DecryptionFailed => txt.vault_unreadable_hint.to_string(),
        StorageError::EmptyPassword | StorageError::ExportPasswordNeeded => {
            txt.err_empty_password.to_string()
        }
        StorageError::ImportPasswordNeeded => txt.imp_err_password_needed.to_string(),
        StorageError::WrongImportPassword => txt.imp_err_wrong_password.to_string(),
        StorageError::Busy(path) => format!("{} {}", txt.err_file_busy, path.display()),
        StorageError::Unreadable { path, reason } => {
            format!("{} {} ({reason})", txt.err_file_unreadable, path.display())
        }
        StorageError::DuplicateSite(name) => format!("{} {name}", txt.err_site_exists),
        other => other.to_string(),
    }
}

/// Names for a message of one line. The session log gets all of them.
pub fn join_names(names: &[String]) -> String {
    const SHOWN: usize = 10;
    let mut text = names.iter().take(SHOWN).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > SHOWN {
        text.push_str(", ...");
    }
    text
}

pub fn secrets_of(site: &SiteEntry) -> impl Iterator<Item = &EncryptedBlob> {
    [
        &site.encrypted_password,
        &site.encrypted_passphrase,
        &site.encrypted_s3_secret,
        &site.encrypted_s3_session_token,
        &site.encrypted_proxy_password,
        &site.encrypted_tunnel_secret,
    ]
    .into_iter()
    .flatten()
}

pub fn any_secrets(sites: &[SiteEntry]) -> bool {
    sites.iter().any(|site| secrets_of(site).next().is_some())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogAnswer {
    None,
    Cancel,
    Submit,
}

fn error_line(ui: &mut egui::Ui, error: Option<&String>) {
    if let Some(error) = error {
        let color = if ui.visuals().dark_mode {
            Color32::from_rgb(245, 112, 112)
        } else {
            Color32::from_rgb(192, 32, 32)
        };
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(error).color(color)).wrap());
    }
}

/// Returns whether Enter was pressed in the field.
fn password_field(ui: &mut egui::Ui, label: &str, value: &mut String, focus: bool) -> bool {
    ui.label(RichText::new(label).strong());
    let resp = ui.add(
        TextEdit::singleline(value)
            .id_salt(("password_field", label))
            .password(true)
            .desired_width(f32::INFINITY),
    );
    if focus {
        resp.request_focus();
    }
    resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))
}

fn hint(ui: &mut egui::Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).small().weak()).wrap());
}

fn name_list(ui: &mut egui::Ui, id: &str, names: &[String]) {
    white_box(ui, |ui| {
        ScrollArea::vertical()
            .id_salt(id)
            .max_height(110.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                for name in names {
                    ui.add(egui::Label::new(name).truncate());
                }
            });
    });
}

/// Cancel and the main button of a dialog.
fn answer_buttons(
    ui: &mut egui::Ui,
    icon: IconKind,
    submit: &str,
    enabled: bool,
    answer: &mut DialogAnswer,
    txt: &UiText,
) {
    dialog_footer(ui, |ui| {
        if icons::dialog_button(ui, None, txt.btn_cancel, DialogBtnStyle::Standard, true).clicked()
        {
            *answer = DialogAnswer::Cancel;
        }
        if icons::dialog_button(ui, Some(icon), submit, DialogBtnStyle::Primary, enabled).clicked()
        {
            *answer = DialogAnswer::Submit;
        }
    });
}

/// The question for the Master Password, whatever it is needed for.
pub struct PasswordQuestion {
    pub reason: VaultReason,
    pub input: String,
    error: Option<String>,
    focus: bool,
}

impl PasswordQuestion {
    pub fn new(reason: VaultReason) -> Self {
        Self {
            reason,
            input: String::new(),
            error: None,
            focus: true,
        }
    }

    pub fn ask_again(&mut self, error: String) {
        self.input.clear();
        self.error = Some(error);
        self.focus = true;
    }
}

pub fn show_password_question(
    ctx: &egui::Context,
    question: &mut PasswordQuestion,
    txt: &UiText,
) -> DialogAnswer {
    let mut answer = DialogAnswer::None;
    let keys = dialog_keys(ctx, "winscp_master_password_dialog");
    let (explanation, label) = match question.reason {
        VaultReason::Locked => (txt.vault_ask_locked, txt.login_master_password),
        VaultReason::Changed => (txt.vault_ask_changed, txt.login_master_password),
        VaultReason::OtherKey => (txt.vault_ask_other, txt.vault_other_password),
    };
    egui::Window::new(txt.prefs_mp_section)
        .id(egui::Id::new("winscp_master_password_dialog"))
        // The Login dialog waits for the answer and must not cover the question.
        .order(egui::Order::Foreground)
        .default_pos(centered_window_pos(ctx, 430.0, 200.0))
        .default_width(430.0)
        .max_width(470.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Lock, txt.prefs_mp_section, Some(explanation));
            let focus = std::mem::take(&mut question.focus);
            let enter = password_field(ui, label, &mut question.input, focus) || keys.enter;
            error_line(ui, question.error.as_ref());
            let has_input = !question.input.is_empty();
            answer_buttons(ui, IconKind::Key, txt.btn_ok, has_input, &mut answer, txt);
            if enter && has_input {
                answer = DialogAnswer::Submit;
            } else if enter {
                question.focus = true;
            }
        });
    if answer == DialogAnswer::None && keys.escape {
        answer = DialogAnswer::Cancel;
    }
    answer
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportKind {
    WinScpIni,
    SshConfig,
    FileZillaXml,
    PuttyReg,
    /// Sessions of PuTTY on this computer; there is no file.
    PuttyRegistry,
    SitesJson,
    Backup,
}

/// Something to import, as it was read.
pub struct ImportFile {
    pub kind: ImportKind,
    pub name: String,
    pub text: String,
}

pub enum ImportData {
    Sites(Vec<SiteEntry>),
    Backup(Box<FullConfigBackup>),
}

impl ImportFile {
    /// Passwords in files of other programs get encrypted with the key of `vault`. `password` is
    /// the Master Password of WinSCP; those of a backup are opened by `SiteStore::import_backup`.
    pub fn parse(&self, vault: &Vault, password: Option<&str>) -> StorageResult<ImportData> {
        let text = self.text.as_str();
        Ok(match self.kind {
            ImportKind::WinScpIni => {
                ImportData::Sites(import_winscp_ini_with(text, vault, password)?)
            }
            ImportKind::SshConfig => ImportData::Sites(import_ssh_config(text, vault)?),
            ImportKind::FileZillaXml => ImportData::Sites(import_filezilla_xml(text, vault)?),
            ImportKind::PuttyReg => ImportData::Sites(import_putty_reg(text, vault)?),
            ImportKind::PuttyRegistry => ImportData::Sites(import_putty_windows_registry(vault)?),
            ImportKind::SitesJson => {
                let backup = SiteStore::parse_import_file(text)?;
                ImportData::Backup(Box::new(FullConfigBackup {
                    workspaces: Vec::new(),
                    shared_bookmarks: Vec::new(),
                    shared_location_profiles: Vec::new(),
                    custom_commands: Vec::new(),
                    preferences: None,
                    ..backup
                }))
            }
            ImportKind::Backup => {
                ImportData::Backup(Box::new(SiteStore::parse_import_file(text)?))
            }
        })
    }
}

impl ImportData {
    pub fn sites(&self) -> &[SiteEntry] {
        match self {
            Self::Sites(sites) => sites,
            Self::Backup(backup) => &backup.sites,
        }
    }

    /// Whether there is anything besides sites.
    fn has_more(&self) -> bool {
        match self {
            Self::Sites(_) => false,
            Self::Backup(backup) => {
                backup.preferences.is_some()
                    || !backup.workspaces.is_empty()
                    || !backup.shared_bookmarks.is_empty()
                    || !backup.shared_location_profiles.is_empty()
                    || !backup.custom_commands.is_empty()
            }
        }
    }

    fn has_options(&self) -> bool {
        matches!(self, Self::Backup(backup) if backup.preferences.is_some())
    }

    /// Names of the sites that `SiteStore::import_sites` will find in `store`.
    fn existing_sites(&self, store: &SiteStore) -> Vec<String> {
        let exists = |site: &&SiteEntry| {
            let folder = normalize_folder_path(&site.folder);
            store.list().iter().any(|s| {
                s.id == site.id
                    || s.name.eq_ignore_ascii_case(&site.name)
                        && normalize_folder_path(&s.folder).eq_ignore_ascii_case(&folder)
            })
        };
        self.sites().iter().filter(exists).map(SiteEntry::full_name).collect()
    }
}

pub struct ImportDialogState {
    pub file: ImportFile,
    pub data: ImportData,
    needs_password: ImportPassword,
    pub replace: bool,
    pub password: String,
    pub without_passwords: bool,
    pub with_options: bool,
    pub error: Option<String>,
    focus: bool,
}

impl ImportDialogState {
    /// `with_options` tells whether options in the file are taken over unless the user says no.
    pub fn new(
        file: ImportFile,
        data: ImportData,
        needs_password: ImportPassword,
        with_options: bool,
    ) -> Self {
        Self {
            file,
            data,
            needs_password,
            replace: false,
            password: String::new(),
            without_passwords: false,
            with_options,
            error: None,
            focus: true,
        }
    }

    fn can_import(&self) -> bool {
        let has_password = self.needs_password != ImportPassword::Needed
            || self.without_passwords
            || !self.password.is_empty();
        has_password && (!self.data.sites().is_empty() || self.data.has_more())
    }
}

pub fn show_import_dialog(
    ctx: &egui::Context,
    state: &mut ImportDialogState,
    store: &SiteStore,
    txt: &UiText,
) -> DialogAnswer {
    let mut answer = DialogAnswer::None;
    let mut open = true;
    let keys = dialog_keys(ctx, "winscp_import_sites_dialog");
    egui::Window::new(txt.imp_title)
        .id(egui::Id::new("winscp_import_sites_dialog"))
        .order(egui::Order::Foreground)
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 480.0, 340.0))
        .default_width(480.0)
        .max_width(520.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            let name = Some(state.file.name.as_str()).filter(|name| !name.is_empty());
            dialog_header(ui, IconKind::Import, txt.imp_title, name);

            let existing = state.data.existing_sites(store);
            ui.label(format!("{} {}", txt.imp_found, state.data.sites().len()));
            ui.label(format!("{} {}", txt.imp_existing, existing.len()));
            if !existing.is_empty() {
                name_list(ui, "import_existing_scroll", &existing);
                ui.add_space(4.0);
                ui.radio_value(&mut state.replace, false, txt.imp_skip);
                ui.radio_value(&mut state.replace, true, txt.imp_replace);
                hint(ui, txt.imp_replace_hint);
            }

            let mut enter = false;
            if state.needs_password != ImportPassword::NotNeeded {
                ui.add_space(6.0);
                ui.separator();
                let (explanation, label) = if state.file.kind == ImportKind::WinScpIni {
                    (txt.imp_winscp_hint, txt.login_master_password)
                } else if state.needs_password == ImportPassword::Needed {
                    (txt.imp_password_hint, txt.file_password)
                } else {
                    (txt.imp_password_maybe, txt.file_password)
                };
                ui.add(egui::Label::new(explanation).wrap());
                ui.add_space(4.0);
                let focus = std::mem::take(&mut state.focus);
                ui.add_enabled_ui(!state.without_passwords, |ui| {
                    enter = password_field(ui, label, &mut state.password, focus);
                });
                ui.checkbox(&mut state.without_passwords, txt.imp_without);
            }
            if state.data.has_options() {
                ui.add_space(4.0);
                ui.checkbox(&mut state.with_options, txt.imp_options);
            }
            error_line(ui, state.error.as_ref());

            let enabled = state.can_import();
            answer_buttons(ui, IconKind::Import, txt.imp_btn, enabled, &mut answer, txt);
            if (enter || keys.enter) && enabled {
                answer = DialogAnswer::Submit;
            }
        });
    if answer == DialogAnswer::None && (!open || keys.escape) {
        answer = DialogAnswer::Cancel;
    }
    answer
}

/// One line about an import. `names` turns the names of sites without a password into text.
pub fn import_summary(
    report: &ImportReport,
    txt: &UiText,
    names: impl Fn(&[String]) -> String,
) -> String {
    let mut text = format!("{} {}.", txt.imp_res_imported, report.imported.len());
    for (label, sites) in [
        (txt.imp_res_replaced, &report.replaced),
        (txt.imp_res_skipped, &report.skipped),
    ] {
        if !sites.is_empty() {
            text.push_str(&format!(" {label} {}.", sites.len()));
        }
    }
    let lost = &report.passwords_lost;
    if !lost.is_empty() {
        text.push_str(&format!(" {} {}.", txt.imp_res_lost, names(lost)));
    }
    text
}

/// Shows what an import could not take over. Returns whether the dialog was closed.
pub fn show_import_result(ctx: &egui::Context, report: &ImportReport, txt: &UiText) -> bool {
    let mut open = true;
    let mut close = false;
    let keys = dialog_keys(ctx, "winscp_import_result_dialog");
    egui::Window::new(txt.imp_res_title)
        .id(egui::Id::new("winscp_import_result_dialog"))
        .order(egui::Order::Foreground)
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 460.0, 280.0))
        .default_width(460.0)
        .max_width(500.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Warning, txt.imp_res_title, None);
            for (label, sites) in [
                (txt.imp_res_imported, &report.imported),
                (txt.imp_res_replaced, &report.replaced),
                (txt.imp_res_skipped, &report.skipped),
            ] {
                ui.label(format!("{label} {}", sites.len()));
            }
            ui.add_space(4.0);
            let lost = &report.passwords_lost;
            ui.label(RichText::new(format!("{} ({})", txt.imp_res_lost, lost.len())).strong());
            name_list(ui, "import_lost_scroll", lost);
            dialog_footer(ui, |ui| {
                close = icons::dialog_button(
                    ui,
                    None,
                    txt.btn_close,
                    DialogBtnStyle::Primary,
                    true,
                )
                .clicked();
            });
        });
    close || !open || keys.enter || keys.escape
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportChoice {
    MasterPassword,
    Password,
    Without,
}

pub struct ExportDialogState {
    /// Everything that is configured, not only the sites.
    pub full: bool,
    pub choice: ExportChoice,
    pub password: String,
    pub confirm: String,
    pub error: Option<String>,
    focus: bool,
}

impl ExportDialogState {
    pub fn new(full: bool, choice: ExportChoice) -> Self {
        Self {
            full,
            choice,
            password: String::new(),
            confirm: String::new(),
            error: None,
            focus: true,
        }
    }

    pub fn secrets(&self) -> ExportSecrets<'_> {
        match self.choice {
            ExportChoice::MasterPassword => ExportSecrets::MasterPassword,
            ExportChoice::Password => ExportSecrets::Password(&self.password),
            ExportChoice::Without => ExportSecrets::Without,
        }
    }

    fn problem(&self, txt: &UiText) -> Option<&'static str> {
        if self.choice != ExportChoice::Password {
            None
        } else if self.password.is_empty() {
            Some(txt.err_empty_password)
        } else if self.password != self.confirm {
            Some(txt.prefs_mp_mismatch)
        } else {
            None
        }
    }
}

pub fn show_export_dialog(
    ctx: &egui::Context,
    state: &mut ExportDialogState,
    has_master_password: bool,
    txt: &UiText,
) -> DialogAnswer {
    let mut answer = DialogAnswer::None;
    let mut open = true;
    let keys = dialog_keys(ctx, "winscp_export_sites_dialog");
    if state.choice == ExportChoice::MasterPassword && !has_master_password {
        state.choice = ExportChoice::Password;
    }
    egui::Window::new(txt.exp_title)
        .id(egui::Id::new("winscp_export_sites_dialog"))
        .order(egui::Order::Foreground)
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 460.0, 300.0))
        .default_width(460.0)
        .max_width(500.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            dialog_header(ui, IconKind::Save, txt.exp_title, Some(txt.exp_hint));
            if has_master_password {
                ui.radio_value(&mut state.choice, ExportChoice::MasterPassword, txt.exp_master);
            }
            ui.radio_value(&mut state.choice, ExportChoice::Password, txt.exp_password);
            let mut enter = false;
            if state.choice == ExportChoice::Password {
                ui.indent("export_password", |ui| {
                    let focus = std::mem::take(&mut state.focus);
                    password_field(ui, txt.file_password, &mut state.password, focus);
                    enter = password_field(ui, txt.prefs_mp_confirm, &mut state.confirm, false);
                    hint(ui, txt.exp_password_hint);
                });
            }
            ui.radio_value(&mut state.choice, ExportChoice::Without, txt.exp_without);
            error_line(ui, state.error.as_ref());
            answer_buttons(ui, IconKind::Save, txt.exp_btn, true, &mut answer, txt);
            if enter || keys.enter {
                answer = DialogAnswer::Submit;
            }
        });
    if answer == DialogAnswer::Submit {
        state.error = state.problem(txt).map(str::to_string);
        if state.error.is_some() {
            answer = DialogAnswer::None;
        }
    } else if answer == DialogAnswer::None
        && (!open || keys.escape)
    {
        answer = DialogAnswer::Cancel;
    }
    answer
}
