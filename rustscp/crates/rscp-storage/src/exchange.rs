//! Taking sites over from other programs, and exporting and importing sites with their secrets.

use crate::error::{StorageError, StorageResult};
use crate::import::has_import_warnings_only;
use crate::sites::{
    free_name, normalize_folder_path, rekey_sites, FullConfigBackup, Named, SiteEntry, SiteFile,
    SiteStore, StoredAuthKind, Unreadable, FILE_VERSION,
};
use crate::vault::{EncryptedBlob, Vault};
use chrono::Utc;
use rscp_core::{AuthMethod, Protocol, SshTunnelConfig};
use serde::Serialize;
use std::collections::HashSet;
use uuid::Uuid;

/// What an import does with a site that exists already, i.e. has the same folder and name or is a
/// copy of the same site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImportConflict {
    /// Leave the existing site as it is, like WinSCP.
    #[default]
    Skip,
    /// Take the settings of the imported site. What it does not have is kept: the way to log in,
    /// secrets, bookmarks, directory profiles, note, colour and host key.
    Replace,
}

/// Names of the sites (with the folder) by what an import did with them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub imported: Vec<String>,
    pub skipped: Vec<String>,
    pub replaced: Vec<String>,
    /// Imported or replaced sites that have a password in the source which could not be taken over.
    pub passwords_lost: Vec<String>,
}

/// What to do with the secrets of an imported file.
#[derive(Clone, Copy)]
pub enum ImportSecrets<'a> {
    /// Take the secrets that the current key opens. A file with a password of its own is refused
    /// with [`StorageError::ImportPasswordNeeded`].
    CurrentKey,
    /// The password of the file: the one chosen for the export, or its Master Password.
    Password(&'a str),
    /// Import the sites without their secrets.
    Without,
}

/// Whether the user has to be asked for the password of a file before it is imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportPassword {
    NotNeeded,
    Needed,
    /// A file of version 0.1.0 with secrets that the current key does not open. If they were under a
    /// Master Password, that one opens them. If not, nothing does.
    MayHelp,
}

/// What an exported file does with the secrets.
#[derive(Clone, Copy)]
pub enum ExportSecrets<'a> {
    /// They stay under the Master Password, which opens the file on any computer.
    MasterPassword,
    /// They are re-encrypted with a password chosen for the file.
    Password(&'a str),
    /// The file has no secrets.
    Without,
}

#[derive(Debug)]
pub struct ExportedSites {
    pub json: String,
    /// Sites with a secret that could not be decrypted. The file has it as it is, probably useless.
    pub unreadable_sites: Vec<String>,
}

fn to_json(value: &impl Serialize) -> StorageResult<String> {
    serde_json::to_string_pretty(value).map_err(|e| StorageError::Serialization(e.to_string()))
}

fn is_ssh(protocol: Protocol) -> bool {
    matches!(protocol, Protocol::Sftp | Protocol::Scp)
}

/// Whether a site has a way to log in, and not just "ask for the password".
fn has_login(site: &SiteEntry) -> bool {
    site.encrypted_password.is_some()
        || site.encrypted_passphrase.is_some()
        || site.encrypted_s3_secret.is_some()
        || site.private_key_path.as_ref().is_some_and(|path| !path.as_os_str().is_empty())
        || site.use_agent
        || site.auth_kind == StoredAuthKind::SshAgent
        // An SSH site without a user name and a password is stored as anonymous.
        || (site.auth_kind == StoredAuthKind::Anonymous && !is_ssh(site.protocol))
        || (site.protocol == Protocol::S3 && site.aws_profile.is_some())
}

/// Whether `source` can log in the way that `existing` does.
fn can_log_in_like(existing: &SiteEntry, source: &SiteEntry) -> bool {
    let protocol = source.protocol;
    // The secrets do not matter, so the vault can be a locked one.
    match existing.to_session_config_partial(&Vault::new_locked()).0.auth {
        AuthMethod::Password(_) => {
            (protocol == Protocol::S3) == (existing.protocol == Protocol::S3)
        }
        AuthMethod::BearerToken(_) => matches!(protocol, Protocol::WebDav | Protocol::WebDavs),
        AuthMethod::PrivateKey { .. } | AuthMethod::Agent => is_ssh(protocol),
        AuthMethod::AwsCredentials { .. } => protocol == Protocol::S3,
        AuthMethod::Anonymous => {
            !is_ssh(protocol)
                && protocol != Protocol::S3
                && (source.username.is_empty() || source.username == existing.username)
        }
    }
}

/// Gives `source`, which has no way to log in, the one of `existing`. For a protocol that cannot use
/// it, only the path of the key is kept.
fn keep_login(existing: &SiteEntry, source: &mut SiteEntry) {
    if can_log_in_like(existing, source) {
        source.auth_kind = existing.auth_kind;
        source.use_agent = existing.use_agent;
        if source.username.is_empty() {
            source.username = existing.username.clone();
        }
        if source.s3_access_key.as_deref().unwrap_or_default().is_empty() {
            source.s3_access_key = existing.s3_access_key.clone();
        }
        if source.aws_profile.is_none() {
            source.aws_profile = existing.aws_profile.clone();
        }
    } else if source.auth_kind == StoredAuthKind::Auto {
        // Together with a path, this would mean the key.
        return;
    }
    source.private_key_path = existing.private_key_path.clone();
}

/// `source` in place of `existing`, which keeps what the source does not have. With `login_guessed`,
/// the source does not tell how to log in.
fn replaced_by_import(
    existing: &SiteEntry,
    mut source: SiteEntry,
    login_guessed: bool,
) -> SiteEntry {
    source.id = existing.id;
    let warnings_only = has_import_warnings_only(&source.note);
    if source.note.is_empty() || (warnings_only && existing.note.contains(&source.note)) {
        source.note = existing.note.clone();
    } else if warnings_only && !existing.note.is_empty() {
        source.note = format!("{}\n\n{}", source.note, existing.note);
    }
    source.color_hex = source.color_hex.or_else(|| existing.color_hex.clone());
    source.expected_hostkey = source.expected_hostkey.or_else(|| existing.expected_hostkey.clone());
    source.last_used = source.last_used.max(existing.last_used);

    let mut bookmarks = existing.bookmarks.clone();
    bookmarks.extend(source.bookmarks.into_iter().filter(|b| !existing.bookmarks.contains(b)));
    source.bookmarks = bookmarks;
    for profile in &existing.location_profiles {
        if !source.location_profiles.iter().any(|p| p.name.eq_ignore_ascii_case(&profile.name)) {
            source.location_profiles.push(profile.clone());
        }
    }

    let has_own_login = !login_guessed && has_login(&source);
    let other_server =
        !source.host.eq_ignore_ascii_case(&existing.host) || source.port != existing.port;
    let other_account =
        other_server || (!source.username.is_empty() && source.username != existing.username);
    if has_login(existing) && !has_own_login {
        keep_login(existing, &mut source);
    }
    // The same on the tunnel host, where the agent stands for "nothing is given".
    let has_key = |tunnel: &SshTunnelConfig| matches!(tunnel.auth, AuthMethod::PrivateKey { .. });
    if let (Some(old), Some(new)) = (&existing.ssh_tunnel, &mut source.ssh_tunnel) {
        if (has_key(old) || existing.encrypted_tunnel_secret.is_some())
            && !has_key(new)
            && source.encrypted_tunnel_secret.is_none()
        {
            new.auth = old.auth.clone();
            if new.username.is_empty() {
                new.username = old.username.clone();
            }
        }
    }
    let mut kept = existing.clone();
    // It would be tried next to the key or the agent of the source. A token is no password at all.
    if has_own_login && (other_account || existing.auth_kind == StoredAuthKind::BearerToken) {
        kept.encrypted_password = None;
    }
    for (slot, old) in source.secrets_mut().into_iter().zip(kept.secrets_mut()) {
        if slot.is_none() {
            *slot = old.take();
        }
    }
    source
}

/// Sites of a file with their secrets re-encrypted for `vault`. A secret that cannot be opened is
/// left out and its site marked.
fn open_sites(
    backup: &FullConfigBackup,
    vault: &Vault,
    secrets: ImportSecrets<'_>,
) -> StorageResult<Vec<SiteEntry>> {
    let mut sites = backup.sites.clone();
    sites.iter_mut().for_each(SiteEntry::sanitize_plaintext_secrets);
    if !sites.iter().any(SiteEntry::has_secrets) {
        return Ok(sites);
    }
    if matches!(secrets, ImportSecrets::Without) {
        for site in &mut sites {
            site.password_lost = site.has_secrets();
            site.secrets_mut().into_iter().for_each(|slot| *slot = None);
        }
        return Ok(sites);
    }
    vault.require_unlocked()?;

    let password = match secrets {
        ImportSecrets::Password(password) => Some(password),
        _ => None,
    };
    let file_vault = match (&backup.master_password_verifier, password) {
        (Some(verifier), _) if vault.matches_verifier(verifier) => None,
        (Some(_), None) => return Err(StorageError::ImportPasswordNeeded),
        (Some(verifier), Some(password)) if !verifier.is_verifier_of(password) => {
            return Err(StorageError::WrongImportPassword);
        }
        (_, password) => password.map(Vault::from_master_password),
    };
    let fallback = vault.machine_fallback();
    let keys: Vec<&Vault> = [vault].into_iter().chain(&fallback).chain(&file_vault).collect();
    let result = rekey_sites(&mut sites, &keys, vault, &[], Unreadable::Drop)?;
    // Without a verifier, only this tells a wrong password.
    if backup.master_password_verifier.is_none()
        && file_vault.is_some()
        && result.opened.last() == Some(&0)
        && !result.unreadable_sites.is_empty()
    {
        return Err(StorageError::WrongImportPassword);
    }
    Ok(sites)
}

impl SiteStore {
    /// Adds sites of another program or file. The caller has to save.
    pub fn import_sites(
        &mut self,
        sites: Vec<SiteEntry>,
        conflict: ImportConflict,
    ) -> ImportReport {
        let mut report = ImportReport::default();
        let mut from_here: HashSet<Uuid> = HashSet::new();
        for mut site in sites {
            site.folder = normalize_folder_path(&site.folder);
            let password_lost = std::mem::take(&mut site.password_lost);
            let login_guessed = std::mem::take(&mut site.login_guessed);
            let found = self
                .sites
                .iter()
                .position(|s| s.same_place(&site))
                .or_else(|| self.sites.iter().position(|s| s.id == site.id));
            let name = match found {
                Some(i) if from_here.contains(&self.sites[i].id) => {
                    // The source has the name twice, which some programs allow.
                    site.name = free_name(&self.sites, &site.folder, &site.name);
                    site.id = Uuid::new_v4();
                    from_here.insert(site.id);
                    let name = site.full_name();
                    self.sites.push(site);
                    report.imported.push(name.clone());
                    name
                }
                Some(_) if conflict == ImportConflict::Skip => {
                    report.skipped.push(site.full_name());
                    continue;
                }
                Some(i) => {
                    let name = site.full_name();
                    self.sites[i] = replaced_by_import(&self.sites[i], site, login_guessed);
                    from_here.insert(self.sites[i].id);
                    report.replaced.push(name.clone());
                    name
                }
                None => {
                    from_here.insert(site.id);
                    let name = site.full_name();
                    self.sites.push(site);
                    report.imported.push(name.clone());
                    name
                }
            };
            if password_lost {
                report.passwords_lost.push(name);
            }
        }
        report
    }

    /// Adds an imported site or replaces the one of the same folder and name.
    #[deprecated(note = "use import_sites, which leaves existing sites alone by default")]
    pub fn upsert_importing(&mut self, entry: SiteEntry) {
        self.import_sites(vec![entry], ImportConflict::Replace);
    }

    /// Whether [`Self::import_backup`] needs a password for the secrets in the file. Fails with
    /// [`StorageError::VaultLocked`] when the vault has to be unlocked before the import.
    pub fn import_needs_password(
        backup: &FullConfigBackup,
        vault: &Vault,
    ) -> StorageResult<ImportPassword> {
        let mut secrets = backup.sites.iter().flat_map(SiteEntry::secrets).peekable();
        if secrets.peek().is_none() {
            return Ok(ImportPassword::NotNeeded);
        }
        vault.require_unlocked()?;
        Ok(match &backup.master_password_verifier {
            Some(verifier) if vault.matches_verifier(verifier) => ImportPassword::NotNeeded,
            Some(_) => ImportPassword::Needed,
            None if secrets.all(|blob| vault.decrypt(blob).is_ok()) => ImportPassword::NotNeeded,
            None => ImportPassword::MayHelp,
        })
    }

    /// Adds the sites, workspaces, shared bookmarks and shared directory profiles of a backup or of
    /// exported sites. Secrets are re-encrypted for `vault`; those that cannot be opened are
    /// reported and never replace the existing ones. The caller has to save, and to take over the
    /// custom commands and preferences. Nothing is changed when an error is returned.
    pub fn import_backup(
        &mut self,
        backup: &FullConfigBackup,
        vault: &Vault,
        secrets: ImportSecrets<'_>,
        conflict: ImportConflict,
    ) -> StorageResult<ImportReport> {
        let sites = open_sites(backup, vault, secrets)?;
        let report = self.import_sites(sites, conflict);

        let replace = conflict == ImportConflict::Replace;
        for workspace in &backup.workspaces {
            let exists = self
                .workspaces
                .iter()
                .any(|w| w.id == workspace.id || w.same_place(workspace));
            if replace || !exists {
                self.upsert_workspace(workspace.clone());
            }
        }
        for bookmark in &backup.shared_bookmarks {
            self.add_shared_bookmark(bookmark.clone());
        }
        for profile in &backup.shared_location_profiles {
            let exists = self
                .shared_location_profiles
                .iter()
                .any(|p| p.name.eq_ignore_ascii_case(profile.name.trim()));
            if replace || !exists {
                self.add_shared_location_profile(profile.clone());
            }
        }
        Ok(report)
    }

    fn sites_to_export(
        &self,
        vault: &Vault,
        secrets: ExportSecrets<'_>,
    ) -> StorageResult<(Vec<SiteEntry>, Option<EncryptedBlob>, Vec<String>)> {
        let mut sites = self.sites.clone();
        sites.iter_mut().for_each(SiteEntry::sanitize_plaintext_secrets);
        let has_secrets = sites.iter().any(SiteEntry::has_secrets);
        let fallback = vault.machine_fallback();
        let keys: Vec<&Vault> = [vault].into_iter().chain(&fallback).collect();
        match secrets {
            ExportSecrets::Without => {
                for site in &mut sites {
                    site.secrets_mut().into_iter().for_each(|slot| *slot = None);
                }
                Ok((sites, None, Vec::new()))
            }
            ExportSecrets::MasterPassword => {
                let verifier = self
                    .master_password_verifier
                    .clone()
                    .ok_or(StorageError::NoMasterPassword)?;
                if self.vault_outdated() {
                    return Err(StorageError::MasterPasswordChanged);
                }
                let mut unreadable = Vec::new();
                if has_secrets && !self.secrets_unified {
                    // Some may be under the machine key, which no other computer has.
                    vault.require_unlocked()?;
                    if !vault.matches_verifier(&verifier) {
                        return Err(StorageError::VaultLocked);
                    }
                    let result = rekey_sites(&mut sites, &keys, vault, &[], Unreadable::Keep)?;
                    unreadable = result.unreadable_sites;
                }
                Ok((sites, Some(verifier), unreadable))
            }
            ExportSecrets::Password("") => Err(StorageError::EmptyPassword),
            ExportSecrets::Password(_) if !has_secrets => Ok((sites, None, Vec::new())),
            ExportSecrets::Password(password) => {
                vault.require_unlocked()?;
                let target = Vault::from_master_password(password);
                let result = rekey_sites(&mut sites, &keys, &target, &[], Unreadable::Keep)?;
                Ok((sites, Some(target.verifier()?), result.unreadable_sites))
            }
        }
    }

    /// Exports the sites only.
    pub fn export_sites(
        &self,
        vault: &Vault,
        secrets: ExportSecrets<'_>,
    ) -> StorageResult<ExportedSites> {
        let (sites, master_password_verifier, unreadable_sites) =
            self.sites_to_export(vault, secrets)?;
        let json = to_json(&SiteFile {
            version: FILE_VERSION,
            sites,
            master_password_verifier,
            ..Default::default()
        })?;
        Ok(ExportedSites {
            json,
            unreadable_sites,
        })
    }

    /// Exports the sites with everything else that is configured.
    pub fn export_backup(
        &self,
        vault: &Vault,
        secrets: ExportSecrets<'_>,
        custom_cmds: &[rscp_core::CustomCommand],
        prefs: Option<serde_json::Value>,
    ) -> StorageResult<ExportedSites> {
        let (sites, master_password_verifier, unreadable_sites) =
            self.sites_to_export(vault, secrets)?;
        let json = to_json(&FullConfigBackup {
            version: 1,
            exported_at: Utc::now(),
            sites,
            workspaces: self.workspaces.clone(),
            shared_bookmarks: self.shared_bookmarks.clone(),
            shared_location_profiles: self.shared_location_profiles.clone(),
            custom_commands: custom_cmds.to_vec(),
            preferences: prefs,
            master_password_verifier,
        })?;
        Ok(ExportedSites {
            json,
            unreadable_sites,
        })
    }

    /// The only ways to export that need neither a password nor the vault.
    fn default_export_secrets(&self) -> StorageResult<ExportSecrets<'static>> {
        if self.has_master_password() {
            Ok(ExportSecrets::MasterPassword)
        } else if self.sites.iter().any(SiteEntry::has_secrets) {
            Err(StorageError::ExportPasswordNeeded)
        } else {
            Ok(ExportSecrets::Without)
        }
    }

    /// Fails with [`StorageError::ExportPasswordNeeded`] when the secrets are under the machine key,
    /// because no other computer could read them.
    #[deprecated(note = "use export_backup")]
    pub fn export_full_backup_json(
        &self,
        custom_cmds: &[rscp_core::CustomCommand],
        prefs: Option<serde_json::Value>,
    ) -> StorageResult<String> {
        let secrets = self.default_export_secrets()?;
        self.export_backup(&Vault::new_locked(), secrets, custom_cmds, prefs)
            .map(|exported| exported.json)
    }

    pub fn parse_full_backup_json(json: &str) -> StorageResult<FullConfigBackup> {
        let mut backup: FullConfigBackup = serde_json::from_str(json.trim_start_matches('\u{FEFF}'))
            .map_err(StorageError::invalid_json)?;
        for site in &mut backup.sites {
            site.sanitize_plaintext_secrets();
        }
        for ws in &mut backup.workspaces {
            ws.folder = normalize_folder_path(&ws.folder);
        }
        Ok(backup)
    }

    /// Reads any file that [`Self::import_backup`] accepts: a backup, exported sites, a copy of
    /// `sites.json`, or a plain list of sites.
    pub fn parse_import_file(json: &str) -> StorageResult<FullConfigBackup> {
        if let Ok(backup) = Self::parse_full_backup_json(json) {
            return Ok(backup);
        }
        let json = json.trim_start_matches('\u{FEFF}');
        let file = match serde_json::from_str::<SiteFile>(json) {
            Ok(file) => file,
            Err(_) => SiteFile {
                sites: serde_json::from_str(json).map_err(StorageError::invalid_json)?,
                ..Default::default()
            },
        };
        let mut backup = FullConfigBackup {
            version: 1,
            exported_at: Utc::now(),
            sites: file.sites,
            workspaces: file.workspaces,
            shared_bookmarks: file.shared_bookmarks,
            shared_location_profiles: file.shared_location_profiles,
            custom_commands: Vec::new(),
            preferences: None,
            master_password_verifier: file.master_password_verifier,
        };
        for site in &mut backup.sites {
            site.sanitize_plaintext_secrets();
        }
        Ok(backup)
    }

    /// Fails with [`StorageError::ExportPasswordNeeded`] when the secrets are under the machine key,
    /// because no other computer could read them.
    #[deprecated(note = "use export_sites")]
    pub fn export_json(&self) -> StorageResult<String> {
        let secrets = self.default_export_secrets()?;
        self.export_sites(&Vault::new_locked(), secrets).map(|exported| exported.json)
    }

    /// Adds the sites that do not exist yet, with their secrets as they are. Returns their number.
    #[deprecated(note = "use parse_import_file and import_backup, which check the secrets")]
    pub fn import_json(&mut self, json: &str) -> StorageResult<usize> {
        let backup = Self::parse_import_file(json)?;
        let has_secrets = backup.sites.iter().any(SiteEntry::has_secrets);
        if has_secrets
            && backup.master_password_verifier.is_some()
            && backup.master_password_verifier != self.master_password_verifier
        {
            return Err(StorageError::ImportPasswordNeeded);
        }
        Ok(self.import_sites(backup.sites, ImportConflict::Skip).imported.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::{
        import_filezilla_xml, import_putty_reg, import_ssh_config, import_winscp_ini,
    };
    use rscp_core::SessionConfig;
    use std::path::PathBuf;

    fn site(name: &str, host: &str, password: &str, vault: &Vault) -> SiteEntry {
        let cfg = SessionConfig {
            name: name.into(),
            host: host.into(),
            username: "joe".into(),
            auth: AuthMethod::Password(password.into()),
            ..Default::default()
        };
        SiteEntry::from_config(&cfg, "Work", vault).unwrap()
    }

    fn password(store: &SiteStore, name: &str, vault: &Vault) -> String {
        match store.find_by_name(name).unwrap().to_session_config(vault).unwrap().auth {
            AuthMethod::Password(password) => password,
            other => panic!("unexpected auth {other:?}"),
        }
    }

    fn empty_store(dir: &tempfile::TempDir, name: &str) -> SiteStore {
        SiteStore::load(dir.path().join(name)).unwrap()
    }

    #[test]
    fn import_skips_existing_sites_and_replacing_keeps_what_the_source_lacks() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::from_master_password("test");
        let mut store = empty_store(&dir, "sites.json");
        let mut own = site("web", "old.local", "saved", &vault);
        own.bookmarks = vec!["/own".into()];
        own.note = "own note".into();
        own.color_hex = Some("#112233".into());
        let id = own.id;
        store.upsert(own).unwrap();

        let source = || {
            let mut web = site("WEB", "new.local", "", &vault);
            web.password_lost = true;
            web.bookmarks = vec!["/source".into()];
            // The same name twice in the source
            vec![web, site("db", "db1", "", &vault), site("db", "db2", "", &vault)]
        };
        let report = store.import_sites(source(), ImportConflict::default());
        assert_eq!(report.skipped, ["Work/WEB"]);
        assert_eq!(report.imported, ["Work/db", "Work/db (2)"]);
        assert!(report.replaced.is_empty() && report.passwords_lost.is_empty());
        assert_eq!(store.find_by_name("web").unwrap().host, "old.local");
        assert_eq!(password(&store, "web", &vault), "saved");

        let report = store.import_sites(source(), ImportConflict::Replace);
        assert_eq!(report.replaced, ["Work/WEB", "Work/db"]);
        assert_eq!(report.passwords_lost, ["Work/WEB"]);
        let web = store.find_by_name("web").unwrap();
        assert_eq!((web.id, web.host.as_str()), (id, "new.local"));
        assert_eq!(web.bookmarks, ["/own", "/source"]);
        assert_eq!(web.note, "own note");
        assert_eq!(web.color_hex.as_deref(), Some("#112233"));
        assert_eq!(password(&store, "web", &vault), "saved");
    }

    #[test]
    fn replacing_keeps_a_key_whose_passphrase_is_stored() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::from_master_password("test");
        let mut store = empty_store(&dir, "sites.json");
        let cfg = SessionConfig {
            name: "web".into(),
            host: "old.local".into(),
            auth: AuthMethod::PrivateKey {
                path: PathBuf::from("id.ppk"),
                passphrase: Some("phrase".into()),
            },
            ..Default::default()
        };
        store.upsert(SiteEntry::from_config(&cfg, "Work", &vault).unwrap()).unwrap();
        store.import_sites(vec![site("web", "new.local", "", &vault)], ImportConflict::Replace);
        let cfg = store.find_by_name("web").unwrap().to_session_config(&vault).unwrap();
        assert_eq!(cfg.host, "new.local");
        assert!(matches!(
            cfg.auth,
            AuthMethod::PrivateKey { passphrase: Some(phrase), .. } if phrase == "phrase"
        ));
    }

    /// Site without a stored secret.
    fn site_with(protocol: Protocol, username: &str, auth: AuthMethod) -> SiteEntry {
        let cfg = SessionConfig {
            name: "web".into(),
            protocol,
            host: "old.local".into(),
            username: username.into(),
            auth,
            ..Default::default()
        };
        SiteEntry::from_config(&cfg, "Work", &Vault::new_locked()).unwrap()
    }

    fn key(path: &str) -> AuthMethod {
        AuthMethod::PrivateKey {
            path: path.into(),
            passphrase: None,
        }
    }

    fn blob(text: &str) -> EncryptedBlob {
        EncryptedBlob {
            version: 1,
            salt_b64: "salt".into(),
            nonce_b64: "nonce".into(),
            ciphertext_b64: text.into(),
        }
    }

    /// `existing` after `source` was imported over it.
    fn replace(existing: &SiteEntry, mut source: SiteEntry) -> SiteEntry {
        let dir = tempfile::tempdir().unwrap();
        let mut store = empty_store(&dir, "sites.json");
        store.upsert(existing.clone()).unwrap();
        source.folder = existing.folder.clone();
        let report = store.import_sites(vec![source], ImportConflict::Replace);
        assert_eq!(report.replaced, ["Work/web"]);
        assert!(!store.list()[0].login_guessed);
        store.list()[0].clone()
    }

    fn login(site: &SiteEntry) -> String {
        format!("{:?}", site.to_session_config_partial(&Vault::new_locked()).0.auth)
    }

    #[test]
    fn replacing_keeps_the_login_when_the_source_has_none() {
        let vault = Vault::new_locked();
        let putty = r#"Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\web]
"HostName"="new.local"
"#;
        let filezilla = "<FileZilla3><Servers><Server><Host>new.local</Host><Protocol>1</Protocol>\
                         <Name>web</Name></Server></Servers></FileZilla3>";
        let sources = [
            import_winscp_ini("[Sessions\\web]\nHostName=new.local\n", &vault),
            import_ssh_config("Host web\n  HostName new.local\n", &vault),
            import_putty_reg(putty, &vault),
            import_filezilla_xml(filezilla, &vault),
        ]
        .map(|sites| sites.unwrap().remove(0));

        let mut with_password =
            site_with(Protocol::Scp, "joe", AuthMethod::Password(String::new()));
        with_password.encrypted_password = Some(blob("password"));
        let existing = [
            site_with(Protocol::Sftp, "joe", key("id.ppk")),
            site_with(Protocol::Sftp, "joe", AuthMethod::Agent),
            with_password,
        ];
        for existing in &existing {
            for source in &sources {
                let now = replace(existing, source.clone());
                assert_eq!(now.host, "new.local");
                assert_eq!(login(&now), login(existing), "{source:?}");
                assert_eq!(now.private_key_path, existing.private_key_path);
                assert_eq!(now.use_agent, existing.use_agent);
                assert_eq!(now.encrypted_password, existing.encrypted_password);
                assert_eq!(now.username, "joe");
            }
        }
    }

    #[test]
    fn replacing_takes_the_login_of_the_source() {
        let old_key = site_with(Protocol::Sftp, "joe", key("old.ppk"));
        let now = replace(&old_key, site_with(Protocol::Sftp, "ann", key("new.ppk")));
        assert_eq!((login(&now), now.username.as_str()), (format!("{:?}", key("new.ppk")), "ann"));

        // The user has chosen the agent in RustSCP, no importer has guessed it.
        let now = replace(&old_key, site_with(Protocol::Sftp, "", AuthMethod::Agent));
        assert_eq!((login(&now), now.private_key_path), ("Agent".into(), None));

        let mut source = site_with(Protocol::Sftp, "joe", AuthMethod::Password(String::new()));
        source.encrypted_password = Some(blob("new"));
        let now = replace(&old_key, source.clone());
        assert_eq!((now.auth_kind, &now.private_key_path), (StoredAuthKind::Password, &None));
        assert_eq!(now.encrypted_password, source.encrypted_password);

        let anonymous = site_with(Protocol::Ftp, "", AuthMethod::Anonymous);
        let ask = || AuthMethod::Password(String::new());
        let now = replace(&anonymous, site_with(Protocol::Ftp, "joe", ask()));
        assert_eq!(now.auth_kind, StoredAuthKind::Password);
        let now = replace(&anonymous, site_with(Protocol::Ftp, "", ask()));
        assert_eq!(now.auth_kind, StoredAuthKind::Anonymous);
    }

    #[test]
    fn replacing_drops_the_password_of_another_account() {
        let mut existing = site_with(Protocol::Sftp, "joe", AuthMethod::Password(String::new()));
        existing.encrypted_password = Some(blob("password of joe"));
        for auth in [key("new.ppk"), AuthMethod::Agent] {
            // It is of use next to the key, but only for the same account.
            let now = replace(&existing, site_with(Protocol::Sftp, "joe", auth.clone()));
            assert_eq!(now.encrypted_password, existing.encrypted_password);
            let now = replace(&existing, site_with(Protocol::Sftp, "", auth.clone()));
            assert_eq!(now.encrypted_password, existing.encrypted_password);
            let now = replace(&existing, site_with(Protocol::Sftp, "ann", auth.clone()));
            assert_eq!((login(&now), now.encrypted_password), (format!("{auth:?}"), None));

            // The same name on another server is another account.
            for username in ["joe", ""] {
                let password_on = |host: &str, port| {
                    let mut source = site_with(Protocol::Sftp, username, auth.clone());
                    (source.host, source.port) = (host.into(), port);
                    replace(&existing, source).encrypted_password
                };
                assert_eq!(password_on("OLD.local", existing.port), existing.encrypted_password);
                assert_eq!(password_on("new.local", existing.port), None);
                assert_eq!(password_on("old.local", existing.port + 1), None);
            }
        }

        // A guess of the importer does not count as a login.
        let mut guessed = site_with(Protocol::Sftp, "ann", AuthMethod::Agent);
        guessed.login_guessed = true;
        let now = replace(&existing, guessed);
        assert_eq!(login(&now), login(&existing));
        assert_eq!(now.encrypted_password, existing.encrypted_password);

        let token = AuthMethod::BearerToken(String::new());
        let mut existing = site_with(Protocol::WebDavs, "joe", token);
        existing.encrypted_password = Some(blob("token"));
        let now = replace(&existing, site_with(Protocol::Sftp, "joe", key("new.ppk")));
        assert_eq!(now.encrypted_password, None);
    }

    #[test]
    fn replacing_keeps_the_own_note_below_a_warning() {
        let mut existing = site_with(Protocol::Sftp, "joe", AuthMethod::Agent);
        existing.note = "own note".into();
        let config = "Host web\n  HostName new.local\n  ProxyJump a,b\n";
        let source = || import_ssh_config(config, &Vault::new_locked()).unwrap().remove(0);
        let now = replace(&existing, source());
        assert_eq!(now.note, format!("{}\n\nown note", source().note));
        // Importing once more does not repeat the warning.
        assert_eq!(replace(&now, source()).note, now.note);

        let mut source = source();
        source.note = "own".into();
        assert_eq!(replace(&existing, source).note, "own");
    }

    #[test]
    fn replacing_keeps_only_a_login_that_the_protocol_has() {
        let ask = || AuthMethod::Password(String::new());
        let old_key = site_with(Protocol::Sftp, "joe", key("id.ppk"));
        let now = replace(&old_key, site_with(Protocol::Ftp, "joe", ask()));
        assert_eq!(login(&now), format!("{:?}", ask()));
        assert_eq!(now.private_key_path, old_key.private_key_path);

        let credentials = |access_key: &str| AuthMethod::AwsCredentials {
            access_key: access_key.into(),
            secret_key: String::new(),
            session_token: None,
        };
        let mut bucket = site_with(Protocol::S3, "", credentials(""));
        bucket.aws_profile = Some("work".into());
        let now = replace(&bucket, site_with(Protocol::S3, "", credentials("")));
        assert_eq!(now.aws_profile.as_deref(), Some("work"));
        bucket.s3_access_key = Some("AKIA1".into());
        bucket.encrypted_s3_secret = Some(blob("secret"));
        let now = replace(&bucket, site_with(Protocol::S3, "", credentials("")));
        assert_eq!(login(&now), format!("{:?}", credentials("AKIA1")));
        let now = replace(&bucket, site_with(Protocol::S3, "AKIA2", credentials("AKIA2")));
        assert_eq!(login(&now), format!("{:?}", credentials("AKIA2")));
        assert_eq!(now.encrypted_s3_secret, bucket.encrypted_s3_secret);
    }

    #[test]
    fn replacing_keeps_the_login_on_the_tunnel_host() {
        let with_tunnel = |auth: AuthMethod| {
            let mut site = site_with(Protocol::Sftp, "joe", AuthMethod::Agent);
            site.ssh_tunnel = Some(SshTunnelConfig {
                enabled: true,
                host: "jump.local".into(),
                port: 22,
                username: "jump".into(),
                auth,
            });
            site
        };
        let tunnel_login = |site: &SiteEntry| {
            let cfg = site.to_session_config_partial(&Vault::new_locked()).0;
            format!("{:?}", cfg.ssh_tunnel.unwrap().auth)
        };
        let old_key = with_tunnel(key("old.ppk"));
        let mut old_password = with_tunnel(AuthMethod::Password(String::new()));
        old_password.encrypted_tunnel_secret = Some(blob("tunnel"));
        for existing in [&old_key, &old_password] {
            let now = replace(existing, with_tunnel(AuthMethod::Agent));
            assert_eq!(tunnel_login(&now), tunnel_login(existing));
            assert_eq!(now.encrypted_tunnel_secret, existing.encrypted_tunnel_secret);
            let now = replace(existing, with_tunnel(key("new.ppk")));
            assert!(tunnel_login(&now).starts_with("PrivateKey { path: \"new.ppk\""));
        }
        let now = replace(&old_key, old_password.clone());
        assert_eq!(tunnel_login(&now), tunnel_login(&old_password));
    }

    #[test]
    fn exported_secrets_open_on_another_computer_with_the_password_of_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let (here, there) = (Vault::from_master_password("here"), Vault::from_master_password("there"));
        let mut store = empty_store(&dir, "here.json");
        store.upsert(site("web", "web.local", "secret", &here)).unwrap();
        store.add_shared_bookmark("/srv".into());

        #[allow(deprecated)]
        {
            let no_password = store.export_full_backup_json(&[], None);
            assert!(matches!(no_password, Err(StorageError::ExportPasswordNeeded)));
            assert!(matches!(store.export_json(), Err(StorageError::ExportPasswordNeeded)));
        }
        let export = |secrets| store.export_backup(&here, secrets, &[], None);
        assert!(matches!(
            export(ExportSecrets::MasterPassword),
            Err(StorageError::NoMasterPassword)
        ));
        assert!(matches!(export(ExportSecrets::Password("")), Err(StorageError::EmptyPassword)));
        assert!(matches!(
            store.export_sites(&Vault::new_locked(), ExportSecrets::Password("file")),
            Err(StorageError::VaultLocked)
        ));
        assert!(!export(ExportSecrets::Without).unwrap().json.contains("ciphertext_b64"));

        let exported = export(ExportSecrets::Password("file")).unwrap();
        assert!(exported.unreadable_sites.is_empty());
        let backup = SiteStore::parse_import_file(&exported.json).unwrap();
        assert_eq!(
            SiteStore::import_needs_password(&backup, &there).unwrap(),
            ImportPassword::Needed
        );
        let mut other = empty_store(&dir, "there.json");
        let mut import = |vault: &Vault, secrets| {
            let report = other.import_backup(&backup, vault, secrets, ImportConflict::Skip);
            (report, other.list().len())
        };
        let (error, sites) = import(&Vault::new_locked(), ImportSecrets::Password("file"));
        assert!(matches!(error, Err(StorageError::VaultLocked)) && sites == 0);
        let (error, sites) = import(&there, ImportSecrets::CurrentKey);
        assert!(matches!(error, Err(StorageError::ImportPasswordNeeded)) && sites == 0);
        let (error, sites) = import(&there, ImportSecrets::Password("typo"));
        assert!(matches!(error, Err(StorageError::WrongImportPassword)) && sites == 0);
        let (report, _) = import(&there, ImportSecrets::Password("file"));
        let report = report.unwrap();
        assert_eq!(report.imported, ["Work/web"]);
        assert!(report.passwords_lost.is_empty());
        assert_eq!(password(&other, "web", &there), "secret");
        assert_eq!(other.shared_bookmarks(), ["/srv"]);

        // The user may not know the password but want the sites.
        let mut without = empty_store(&dir, "without.json");
        let report = without
            .import_backup(
                &backup,
                &Vault::new_locked(),
                ImportSecrets::Without,
                ImportConflict::Skip,
            )
            .unwrap();
        assert_eq!((report.imported.len(), report.passwords_lost.len()), (1, 1));
        assert_eq!(password(&without, "web", &there), "");
    }

    #[test]
    fn sites_under_a_master_password_are_exported_with_its_verifier() {
        let dir = tempfile::tempdir().unwrap();
        let master = Vault::from_master_password("master");
        let file = serde_json::json!({
            "sites": [site("web", "web.local", "secret", &master)],
            "master_password_verifier": master.verifier().unwrap(),
        });
        let path = dir.path().join("sites.json");
        std::fs::write(&path, file.to_string()).unwrap();
        let store = SiteStore::load(&path).unwrap();

        // The file may have secrets under the machine key, which has to be checked first.
        let locked = Vault::new_locked();
        assert!(matches!(
            store.export_sites(&locked, ExportSecrets::MasterPassword),
            Err(StorageError::VaultLocked)
        ));
        let exported = store.export_sites(&master, ExportSecrets::MasterPassword).unwrap();
        let backup = SiteStore::parse_import_file(&exported.json).unwrap();
        assert!(backup.master_password_verifier.is_some());

        let there = Vault::from_master_password("there");
        let mut other = empty_store(&dir, "there.json");
        other
            .import_backup(&backup, &there, ImportSecrets::Password("master"), ImportConflict::Skip)
            .unwrap();
        assert_eq!(password(&other, "web", &there), "secret");
    }

    #[test]
    fn backup_of_the_old_version_never_replaces_a_working_password() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::from_master_password("current");
        let foreign = Vault::from_master_password("other computer");
        let old = serde_json::json!({
            "version": 1,
            "exported_at": "2026-12-01T00:00:00Z",
            "sites": [
                site("readable", "a.local", "taken", &vault),
                site("existing", "new.local", "unknown", &foreign),
                site("new", "c.local", "unknown", &foreign),
            ],
        });
        let backup = SiteStore::parse_full_backup_json(&old.to_string()).unwrap();
        assert_eq!(
            SiteStore::import_needs_password(&backup, &vault).unwrap(),
            ImportPassword::MayHelp
        );

        let mut store = empty_store(&dir, "sites.json");
        store.upsert(site("existing", "old.local", "working", &vault)).unwrap();
        let mut import =
            |secrets| store.import_backup(&backup, &vault, secrets, ImportConflict::Replace);
        assert!(matches!(
            import(ImportSecrets::Password("typo")),
            Err(StorageError::WrongImportPassword)
        ));
        let report = import(ImportSecrets::CurrentKey).unwrap();
        assert_eq!(report.passwords_lost, ["Work/existing", "Work/new"]);
        assert_eq!(password(&store, "readable", &vault), "taken");
        assert_eq!(password(&store, "existing", &vault), "working");
        assert_eq!(store.find_by_name("existing").unwrap().host, "new.local");
        assert_eq!(password(&store, "new", &vault), "");

        // It came from a computer with a Master Password after all.
        let report = store
            .import_backup(
                &backup,
                &vault,
                ImportSecrets::Password("other computer"),
                ImportConflict::Replace,
            )
            .unwrap();
        assert!(report.passwords_lost.is_empty());
        assert_eq!(password(&store, "new", &vault), "unknown");
    }
}
