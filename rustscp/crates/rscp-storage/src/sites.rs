use crate::error::{StorageError, StorageResult};
use crate::file_copies::{protect_copies, Outcomes};
use crate::shared_file::{
    keep_damaged_copy, load_file, lock_for_writing, merge_lists, merge_value, read_optional,
    retry_denied, same, sibling, LOCK_LIMIT,
};
use crate::vault::{EncryptedBlob, MasterPasswordPrompt, Vault};
use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use rscp_core::{AuthMethod, Protocol, ProxyConfig, SessionConfig, SshTunnelConfig};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

/// Number of the files written since version 0.1.1. Version 0.1.0 wrote 1 and does not check it.
pub(crate) const FILE_VERSION: u8 = 2;
/// The last file of version 0.1.0 is kept under this suffix.
pub(crate) const OLD_VERSION_SUFFIX: &str = "before-0.1.1";

fn default_keepalive() -> u64 {
    30
}

fn default_timeout() -> u64 {
    30
}

fn default_true() -> bool {
    true
}

/// Atomically persist bytes to `path` via a sibling temporary file + `sync_all` + `rename`.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> StorageResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".to_string());
    let tmp_path = path.with_file_name(format!("{file_name}.tmp.{}", Uuid::new_v4()));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    if let Err(err) = retry_denied(|| std::fs::rename(&tmp_path, path)) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    Ok(())
}

/// Normalize a site folder path (`\` -> `/`, trim each segment, drop empties, rejoin with `/`).
pub fn normalize_folder_path(folder: &str) -> String {
    folder
        .replace('\\', "/")
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// Same authentication method (key path and access key included) with every secret blanked.
fn auth_without_secrets(auth: &AuthMethod) -> AuthMethod {
    match auth {
        AuthMethod::Password(_) => AuthMethod::Password(String::new()),
        AuthMethod::BearerToken(_) => AuthMethod::BearerToken(String::new()),
        AuthMethod::PrivateKey { path, .. } => AuthMethod::PrivateKey {
            path: path.clone(),
            passphrase: None,
        },
        AuthMethod::AwsCredentials { access_key, .. } => AuthMethod::AwsCredentials {
            access_key: access_key.clone(),
            secret_key: String::new(),
            session_token: None,
        },
        other => other.clone(),
    }
}

fn strip_proxy_password(proxy: &mut ProxyConfig) {
    match proxy {
        ProxyConfig::None => {}
        ProxyConfig::Socks5 { password, .. } | ProxyConfig::HttpConnect { password, .. } => {
            *password = None;
        }
    }
}

/// Remove every secret of a config that is stored as is (the default site template).
fn strip_config_secrets(config: &mut SessionConfig) {
    config.auth = auth_without_secrets(&config.auth);
    config.extra_password = None;
    strip_proxy_password(&mut config.proxy);
    if let Some(tunnel) = &mut config.ssh_tunnel {
        tunnel.auth = auth_without_secrets(&tunnel.auth);
    }
}

/// Whether a password can be stored next to this method, see [`SessionConfig::extra_password`].
fn takes_extra_password(auth: &AuthMethod) -> bool {
    matches!(auth, AuthMethod::PrivateKey { .. } | AuthMethod::Agent)
}

/// Whether the keys come from the AWS environment or a profile. As in WinSCP, those that the site
/// may still have do not count then.
fn uses_aws_profile(protocol: Protocol, profile: Option<&str>) -> bool {
    protocol == Protocol::S3 && profile.is_some_and(|name| !name.trim().is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum StoredAuthKind {
    #[default]
    Auto,
    Password,
    BearerToken,
    PrivateKey,
    SshAgent,
    AwsCredentials,
    Anonymous,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationProfile {
    pub name: String,
    pub local_dir: String,
    pub remote_dir: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTabEntry {
    pub site_id: Option<Uuid>,
    pub site_name: String,
    pub session_url: Option<String>,
    pub local_dir: Option<String>,
    pub remote_dir: Option<String>,
    /// The session goes through a proxy or an SSH tunnel, which its URL does not tell. It must not
    /// be opened without that.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub needs_route: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEntry {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub folder: String,
    pub tabs: Vec<WorkspaceTabEntry>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullConfigBackup {
    pub version: u32,
    pub exported_at: DateTime<Utc>,
    pub sites: Vec<SiteEntry>,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceEntry>,
    #[serde(default)]
    pub shared_bookmarks: Vec<String>,
    #[serde(default)]
    pub shared_location_profiles: Vec<LocationProfile>,
    #[serde(default)]
    pub custom_commands: Vec<rscp_core::CustomCommand>,
    #[serde(default)]
    pub preferences: Option<serde_json::Value>,
    /// Verifier of the password that opens the secrets of the sites: the one chosen for the export
    /// or the Master Password. Backups of version 0.1.0 do not have it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_password_verifier: Option<EncryptedBlob>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteEntry {
    pub id: Uuid,
    pub name: String,
    pub folder: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub auth_kind: StoredAuthKind,
    /// Password, bearer token, or the extra password next to a private key or the agent. Versions
    /// up to 0.1.1 do not use the last one, but keep it.
    pub encrypted_password: Option<EncryptedBlob>,
    pub private_key_path: Option<PathBuf>,
    pub encrypted_passphrase: Option<EncryptedBlob>,
    pub use_agent: bool,
    pub initial_remote_dir: Option<String>,
    pub initial_local_dir: Option<PathBuf>,
    pub ftp_passive: bool,
    pub accept_invalid_certs: bool,
    pub webdav_base_path: Option<String>,
    pub s3_region: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_endpoint: Option<String>,
    pub s3_access_key: Option<String>,
    pub encrypted_s3_secret: Option<EncryptedBlob>,
    #[serde(default)]
    pub encrypted_s3_session_token: Option<EncryptedBlob>,
    pub bookmarks: Vec<String>,
    pub last_used: Option<DateTime<Utc>>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub encrypted_proxy_password: Option<EncryptedBlob>,
    #[serde(default)]
    pub ssh_tunnel: Option<SshTunnelConfig>,
    #[serde(default)]
    pub encrypted_tunnel_secret: Option<EncryptedBlob>,
    #[serde(default = "default_keepalive")]
    pub keepalive_secs: u64,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub expected_hostkey: Option<String>,
    #[serde(default = "default_true")]
    pub s3_path_style: bool,
    #[serde(default)]
    pub location_profiles: Vec<LocationProfile>,
    #[serde(default)]
    pub color_hex: Option<String>,
    #[serde(default)]
    pub sftp_server_cmd: Option<String>,
    #[serde(default)]
    pub scp_shell: Option<String>,
    #[serde(default)]
    pub ssh_compression: bool,
    #[serde(default)]
    pub ssh_agent_forwarding: bool,
    #[serde(default)]
    pub ftp_post_login_cmds: Vec<String>,
    #[serde(default)]
    pub sync_browsing_on_connect: bool,
    #[serde(default)]
    pub remember_last_dir: bool,
    #[serde(default)]
    pub aws_profile: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recycle_deleted: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recycle_overwritten: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub recycle_bin_path: String,
    /// Set by the imports: the source has a password of this site that could not be taken over.
    #[serde(skip)]
    pub password_lost: bool,
    /// Set by the imports: the source does not tell how to log in, the method is a guess.
    #[serde(skip)]
    pub login_guessed: bool,
}

/// Which secret of a site a stored blob holds.
#[derive(Debug, Clone, Copy)]
enum SecretSlot {
    Password,
    ExtraPassword,
    Passphrase,
    S3SessionToken,
    ProxyPassword,
    TunnelSecret,
}

/// Secrets of a loaded site that the vault could not decrypt (locked, or another master password),
/// still encrypted. They travel with the edited config, so that saving it cannot wipe them.
#[derive(Debug, Clone, Default)]
pub struct LockedSecrets {
    /// Login password, also the one next to a key or the agent, bearer token or S3 secret key.
    pub password: Option<EncryptedBlob>,
    pub passphrase: Option<EncryptedBlob>,
    pub s3_session_token: Option<EncryptedBlob>,
    pub proxy_password: Option<EncryptedBlob>,
    /// Password or key passphrase of the SSH tunnel.
    pub tunnel_secret: Option<EncryptedBlob>,
}

impl LockedSecrets {
    pub fn is_empty(&self) -> bool {
        self.password.is_none()
            && self.passphrase.is_none()
            && self.s3_session_token.is_none()
            && self.proxy_password.is_none()
            && self.tunnel_secret.is_none()
    }

    fn insert(&mut self, slot: SecretSlot, blob: EncryptedBlob) {
        let target = match slot {
            SecretSlot::Password | SecretSlot::ExtraPassword => &mut self.password,
            SecretSlot::Passphrase => &mut self.passphrase,
            SecretSlot::S3SessionToken => &mut self.s3_session_token,
            SecretSlot::ProxyPassword => &mut self.proxy_password,
            SecretSlot::TunnelSecret => &mut self.tunnel_secret,
        };
        *target = Some(blob);
    }

    /// The secrets `config` makes use of but has no value for, i.e. the user did not retype them.
    pub fn missing_in(&self, config: &SessionConfig) -> Self {
        fn blank(secret: &Option<String>) -> bool {
            secret.as_deref().unwrap_or_default().is_empty()
        }

        let (password, passphrase, s3_session_token) = match &config.auth {
            _ if uses_aws_profile(config.protocol, config.aws_profile.as_deref()) => {
                (false, false, false)
            }
            AuthMethod::Password(secret) | AuthMethod::BearerToken(secret) => {
                (secret.is_empty(), false, false)
            }
            AuthMethod::PrivateKey { passphrase, .. } => {
                (blank(&config.extra_password), blank(passphrase), false)
            }
            AuthMethod::Agent => (blank(&config.extra_password), false, false),
            AuthMethod::AwsCredentials {
                secret_key,
                session_token,
                ..
            } => (secret_key.is_empty(), false, blank(session_token)),
            _ => (false, false, false),
        };
        let proxy_password = match &config.proxy {
            ProxyConfig::None => false,
            ProxyConfig::Socks5 { password, .. } | ProxyConfig::HttpConnect { password, .. } => {
                blank(password)
            }
        };
        let tunnel_secret = config.ssh_tunnel.as_ref().is_some_and(|t| match &t.auth {
            AuthMethod::Password(secret) | AuthMethod::BearerToken(secret) => secret.is_empty(),
            AuthMethod::PrivateKey { passphrase, .. } => blank(passphrase),
            AuthMethod::AwsCredentials { secret_key, .. } => secret_key.is_empty(),
            _ => false,
        });

        let keep = |wanted: bool, blob: &Option<EncryptedBlob>| {
            if wanted {
                blob.clone()
            } else {
                None
            }
        };
        Self {
            password: keep(password, &self.password),
            passphrase: keep(passphrase, &self.passphrase),
            s3_session_token: keep(s3_session_token, &self.s3_session_token),
            proxy_password: keep(proxy_password, &self.proxy_password),
            tunnel_secret: keep(tunnel_secret, &self.tunnel_secret),
        }
    }

    /// Only the password next to a key or the agent is missing: the login works without it.
    pub fn only_extra_password(&self, config: &SessionConfig) -> bool {
        let mut missing = self.missing_in(config);
        takes_extra_password(&config.auth)
            && missing.password.take().is_some()
            && missing.is_empty()
    }
}

impl SiteEntry {
    /// Like [`Self::from_config`], but a secret that `config` leaves empty keeps its stored value
    /// from `locked`. Works with a locked vault as long as no new secret has to be encrypted.
    pub fn from_config_keeping(
        config: &SessionConfig,
        folder: &str,
        vault: &Vault,
        locked: &LockedSecrets,
    ) -> StorageResult<Self> {
        let mut entry = Self::from_config(config, folder, vault)?;
        let kept = locked.missing_in(config);
        if entry.auth_kind == StoredAuthKind::AwsCredentials {
            entry.encrypted_s3_secret = entry.encrypted_s3_secret.or(kept.password);
        } else {
            entry.encrypted_password = entry.encrypted_password.or(kept.password);
        }
        entry.encrypted_passphrase = entry.encrypted_passphrase.or(kept.passphrase);
        entry.encrypted_s3_session_token =
            entry.encrypted_s3_session_token.or(kept.s3_session_token);
        entry.encrypted_proxy_password = entry.encrypted_proxy_password.or(kept.proxy_password);
        entry.encrypted_tunnel_secret = entry.encrypted_tunnel_secret.or(kept.tunnel_secret);
        Ok(entry)
    }

    pub fn from_config(config: &SessionConfig, folder: &str, vault: &Vault) -> StorageResult<Self> {
        let mut auth_kind = StoredAuthKind::Auto;
        let mut encrypted_password = None;
        let mut private_key_path = None;
        let mut encrypted_passphrase = None;
        let mut use_agent = false;
        let mut s3_access_key = None;
        let mut encrypted_s3_secret = None;
        let mut encrypted_s3_session_token = None;

        match &config.auth {
            AuthMethod::Password(pw) if config.protocol == Protocol::S3 => {
                auth_kind = StoredAuthKind::AwsCredentials;
                s3_access_key = Some(config.username.clone());
                if !pw.is_empty() {
                    encrypted_s3_secret = Some(vault.encrypt(pw)?);
                }
            }
            AuthMethod::Password(pw) => {
                auth_kind = StoredAuthKind::Password;
                if !pw.is_empty() {
                    encrypted_password = Some(vault.encrypt(pw)?);
                }
            }
            AuthMethod::BearerToken(tok) => {
                auth_kind = StoredAuthKind::BearerToken;
                if !tok.is_empty() {
                    encrypted_password = Some(vault.encrypt(tok)?);
                }
            }
            AuthMethod::PrivateKey { path, passphrase } => {
                auth_kind = StoredAuthKind::PrivateKey;
                private_key_path = Some(path.clone());
                if let Some(pp) = passphrase {
                    if !pp.is_empty() {
                        encrypted_passphrase = Some(vault.encrypt(pp)?);
                    }
                }
            }
            AuthMethod::Agent => {
                auth_kind = StoredAuthKind::SshAgent;
                use_agent = true;
            }
            AuthMethod::AwsCredentials {
                access_key,
                secret_key,
                session_token,
            } => {
                auth_kind = StoredAuthKind::AwsCredentials;
                s3_access_key = Some(access_key.clone());
                if !secret_key.is_empty() {
                    encrypted_s3_secret = Some(vault.encrypt(secret_key)?);
                }
                if let Some(tok) = session_token {
                    if !tok.is_empty() {
                        encrypted_s3_session_token = Some(vault.encrypt(tok)?);
                    }
                }
            }
            AuthMethod::Anonymous => {
                auth_kind = StoredAuthKind::Anonymous;
            }
            #[allow(unreachable_patterns)]
            _ => {}
        }
        if takes_extra_password(&config.auth) {
            if let Some(pw) = config.extra_password.as_ref().filter(|pw| !pw.is_empty()) {
                encrypted_password = Some(vault.encrypt(pw)?);
            }
        }

        // Strip & encrypt proxy password so no plaintext proxy credentials hit disk
        let mut encrypted_proxy_password = None;
        let sanitized_proxy = match &config.proxy {
            ProxyConfig::None => ProxyConfig::None,
            ProxyConfig::Socks5 {
                host,
                port,
                username,
                password,
            } => {
                if let Some(pw) = password {
                    if !pw.is_empty() {
                        encrypted_proxy_password = Some(vault.encrypt(pw)?);
                    }
                }
                ProxyConfig::Socks5 {
                    host: host.clone(),
                    port: *port,
                    username: username.clone(),
                    password: None,
                }
            }
            ProxyConfig::HttpConnect {
                host,
                port,
                username,
                password,
            } => {
                if let Some(pw) = password {
                    if !pw.is_empty() {
                        encrypted_proxy_password = Some(vault.encrypt(pw)?);
                    }
                }
                ProxyConfig::HttpConnect {
                    host: host.clone(),
                    port: *port,
                    username: username.clone(),
                    password: None,
                }
            }
        };

        // Strip & encrypt SSH tunnel secret across all AuthMethod variants so zero plaintext hits disk
        let mut encrypted_tunnel_secret = None;
        let sanitized_tunnel = match &config.ssh_tunnel {
            None => None,
            Some(t) => {
                let clean_auth = match &t.auth {
                    AuthMethod::Password(pw) => {
                        if !pw.is_empty() {
                            encrypted_tunnel_secret = Some(vault.encrypt(pw)?);
                        }
                        AuthMethod::Password(String::new())
                    }
                    AuthMethod::BearerToken(tok) => {
                        if !tok.is_empty() {
                            encrypted_tunnel_secret = Some(vault.encrypt(tok)?);
                        }
                        AuthMethod::BearerToken(String::new())
                    }
                    AuthMethod::PrivateKey { path, passphrase } => {
                        if let Some(pp) = passphrase {
                            if !pp.is_empty() {
                                encrypted_tunnel_secret = Some(vault.encrypt(pp)?);
                            }
                        }
                        AuthMethod::PrivateKey {
                            path: path.clone(),
                            passphrase: None,
                        }
                    }
                    AuthMethod::AwsCredentials {
                        access_key,
                        secret_key,
                        ..
                    } => {
                        if !secret_key.is_empty() {
                            encrypted_tunnel_secret = Some(vault.encrypt(secret_key)?);
                        }
                        AuthMethod::AwsCredentials {
                            access_key: access_key.clone(),
                            secret_key: String::new(),
                            session_token: None,
                        }
                    }
                    other => other.clone(),
                };
                Some(SshTunnelConfig {
                    enabled: t.enabled,
                    host: t.host.clone(),
                    port: t.port,
                    username: t.username.clone(),
                    auth: clean_auth,
                })
            }
        };

        Ok(Self {
            id: Uuid::new_v4(),
            name: if config.name.is_empty() {
                format!("{}@{}", config.username, config.host)
            } else {
                config.name.clone()
            },
            folder: normalize_folder_path(folder),
            protocol: config.protocol,
            host: config.host.clone(),
            port: config.port,
            username: config.username.clone(),
            auth_kind,
            encrypted_password,
            private_key_path,
            encrypted_passphrase,
            use_agent,
            initial_remote_dir: config.initial_remote_dir.clone(),
            initial_local_dir: config.initial_local_dir.clone(),
            ftp_passive: config.ftp_passive,
            accept_invalid_certs: config.accept_invalid_certs,
            webdav_base_path: config.webdav_base_path.clone(),
            s3_region: config.s3_region.clone(),
            s3_bucket: config.s3_bucket.clone(),
            s3_endpoint: config.s3_endpoint.clone(),
            s3_access_key,
            encrypted_s3_secret,
            encrypted_s3_session_token,
            bookmarks: Vec::new(),
            last_used: None,
            note: config.note.clone(),
            proxy: sanitized_proxy,
            encrypted_proxy_password,
            ssh_tunnel: sanitized_tunnel,
            encrypted_tunnel_secret,
            keepalive_secs: config.keepalive_secs,
            timeout_secs: config.timeout_secs,
            expected_hostkey: config.expected_hostkey.clone(),
            s3_path_style: config.s3_path_style,
            location_profiles: Vec::new(),
            color_hex: config.color_hex.clone(),
            sftp_server_cmd: config.sftp_server_cmd.clone(),
            scp_shell: config.scp_shell.clone(),
            ssh_compression: config.ssh_compression,
            ssh_agent_forwarding: config.ssh_agent_forwarding,
            ftp_post_login_cmds: config.ftp_post_login_cmds.clone(),
            sync_browsing_on_connect: config.sync_browsing_on_connect,
            remember_last_dir: config.remember_last_dir,
            aws_profile: config.aws_profile.clone(),
            recycle_deleted: config.recycle_deleted,
            recycle_overwritten: config.recycle_overwritten,
            recycle_bin_path: config.recycle_bin_path.clone(),
            password_lost: false,
            login_guessed: false,
        })
    }

    /// Name with the folder, as accepted by [`SiteStore::find_by_name`].
    pub fn full_name(&self) -> String {
        if self.folder.is_empty() {
            self.name.clone()
        } else {
            format!("{}/{}", self.folder, self.name)
        }
    }

    pub(crate) fn secrets(&self) -> impl Iterator<Item = &EncryptedBlob> {
        [
            &self.encrypted_password,
            &self.encrypted_passphrase,
            &self.encrypted_s3_secret,
            &self.encrypted_s3_session_token,
            &self.encrypted_proxy_password,
            &self.encrypted_tunnel_secret,
        ]
        .into_iter()
        .flatten()
    }

    pub(crate) fn secrets_mut(&mut self) -> [&mut Option<EncryptedBlob>; 6] {
        [
            &mut self.encrypted_password,
            &mut self.encrypted_passphrase,
            &mut self.encrypted_s3_secret,
            &mut self.encrypted_s3_session_token,
            &mut self.encrypted_proxy_password,
            &mut self.encrypted_tunnel_secret,
        ]
    }

    pub(crate) fn has_secrets(&self) -> bool {
        self.secrets().next().is_some()
    }

    /// Normalize folder and strip any plaintext credentials that could be injected via external JSON.
    pub fn sanitize_plaintext_secrets(&mut self) {
        self.folder = normalize_folder_path(&self.folder);
        strip_proxy_password(&mut self.proxy);
        if let Some(tunnel) = &mut self.ssh_tunnel {
            tunnel.auth = auth_without_secrets(&tunnel.auth);
        }
    }

    /// What is needed to connect. An extra password that the vault cannot open is left out, as the
    /// key or the agent may do; a locked vault is an error all the same. A site that takes its keys
    /// from an AWS profile comes without the stored ones.
    pub fn to_session_config(&self, vault: &Vault) -> StorageResult<SessionConfig> {
        let open = |slot, blob: &EncryptedBlob| match (slot, vault.decrypt(blob)) {
            (
                SecretSlot::ExtraPassword,
                Err(StorageError::DecryptionFailed | StorageError::MasterPasswordUnavailable(_)),
            ) => Ok(String::new()),
            (_, opened) => opened,
        };
        if uses_aws_profile(self.protocol, self.aws_profile.as_deref()) {
            let without_keys = Self {
                username: String::new(),
                encrypted_password: None,
                s3_access_key: None,
                encrypted_s3_secret: None,
                encrypted_s3_session_token: None,
                ..self.clone()
            };
            return without_keys.session_config_with(open);
        }
        self.session_config_with(open)
    }

    /// Like [`Self::to_session_config`], but a secret the vault cannot decrypt is left empty in the
    /// config and handed back still encrypted, instead of failing the whole site.
    pub fn to_session_config_partial(&self, vault: &Vault) -> (SessionConfig, LockedSecrets) {
        let mut locked = LockedSecrets::default();
        let config = self.session_config_with(|slot, blob| {
            Ok::<_, Infallible>(vault.decrypt(blob).unwrap_or_else(|_| {
                locked.insert(slot, blob.clone());
                String::new()
            }))
        });
        match config {
            Ok(config) => (config, locked),
            Err(never) => match never {},
        }
    }

    fn session_config_with<E>(
        &self,
        mut open: impl FnMut(SecretSlot, &EncryptedBlob) -> Result<String, E>,
    ) -> Result<SessionConfig, E> {
        let mut open_opt = |slot: SecretSlot, blob: &Option<EncryptedBlob>| {
            blob.as_ref().map(|b| open(slot, b)).transpose()
        };

        // Older versions stored keys and agents for any protocol.
        let is_ssh = matches!(self.protocol, Protocol::Sftp | Protocol::Scp);
        let auth = match self.auth_kind {
            StoredAuthKind::BearerToken => AuthMethod::BearerToken(
                open_opt(SecretSlot::Password, &self.encrypted_password)?.unwrap_or_default(),
            ),
            StoredAuthKind::Anonymous => AuthMethod::Anonymous,
            StoredAuthKind::AwsCredentials => AuthMethod::AwsCredentials {
                access_key: self
                    .s3_access_key
                    .clone()
                    .unwrap_or_else(|| self.username.clone()),
                secret_key: open_opt(SecretSlot::Password, &self.encrypted_s3_secret)?
                    .unwrap_or_default(),
                session_token: open_opt(
                    SecretSlot::S3SessionToken,
                    &self.encrypted_s3_session_token,
                )?,
            },
            StoredAuthKind::PrivateKey if is_ssh => AuthMethod::PrivateKey {
                path: self.private_key_path.clone().unwrap_or_default(),
                passphrase: open_opt(SecretSlot::Passphrase, &self.encrypted_passphrase)?,
            },
            StoredAuthKind::SshAgent if is_ssh => AuthMethod::Agent,
            StoredAuthKind::Password => AuthMethod::Password(
                open_opt(SecretSlot::Password, &self.encrypted_password)?.unwrap_or_default(),
            ),
            StoredAuthKind::Auto | StoredAuthKind::PrivateKey | StoredAuthKind::SshAgent => {
                if self.protocol == Protocol::S3 {
                    AuthMethod::AwsCredentials {
                        access_key: self.s3_access_key.clone().unwrap_or_default(),
                        secret_key: open_opt(SecretSlot::Password, &self.encrypted_s3_secret)?
                            .unwrap_or_default(),
                        session_token: open_opt(
                            SecretSlot::S3SessionToken,
                            &self.encrypted_s3_session_token,
                        )?,
                    }
                } else if let Some(key_path) = self.private_key_path.as_ref().filter(|_| is_ssh) {
                    AuthMethod::PrivateKey {
                        path: key_path.clone(),
                        passphrase: open_opt(SecretSlot::Passphrase, &self.encrypted_passphrase)?,
                    }
                } else if self.use_agent && is_ssh {
                    AuthMethod::Agent
                } else if let Some(pw) = open_opt(SecretSlot::Password, &self.encrypted_password)? {
                    AuthMethod::Password(pw)
                } else if self.username.is_empty() {
                    AuthMethod::Anonymous
                } else {
                    AuthMethod::Password(String::new())
                }
            }
        };
        let extra_password = if takes_extra_password(&auth) {
            open_opt(SecretSlot::ExtraPassword, &self.encrypted_password)?
                .filter(|pw| !pw.is_empty())
        } else {
            None
        };

        let mut proxy = self.proxy.clone();
        match &mut proxy {
            ProxyConfig::None => {}
            ProxyConfig::Socks5 { password, .. } | ProxyConfig::HttpConnect { password, .. } => {
                if let Some(pw) =
                    open_opt(SecretSlot::ProxyPassword, &self.encrypted_proxy_password)?
                {
                    *password = Some(pw);
                }
            }
        }

        let mut ssh_tunnel = self.ssh_tunnel.clone();
        if let Some(tunnel) = &mut ssh_tunnel {
            // Agent and anonymous tunnels have no secret to restore.
            let secret = if matches!(tunnel.auth, AuthMethod::Agent | AuthMethod::Anonymous) {
                None
            } else {
                open_opt(SecretSlot::TunnelSecret, &self.encrypted_tunnel_secret)?
            };
            if let Some(secret) = secret {
                match &mut tunnel.auth {
                    AuthMethod::Password(value)
                    | AuthMethod::BearerToken(value)
                    | AuthMethod::AwsCredentials {
                        secret_key: value, ..
                    } => *value = secret,
                    AuthMethod::PrivateKey { passphrase, .. } => *passphrase = Some(secret),
                    _ => {}
                }
            }
        }

        Ok(SessionConfig {
            name: self.name.clone(),
            protocol: self.protocol,
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            auth,
            extra_password,
            initial_remote_dir: self.initial_remote_dir.clone(),
            initial_local_dir: self.initial_local_dir.clone(),
            ftp_passive: self.ftp_passive,
            accept_invalid_certs: self.accept_invalid_certs,
            webdav_base_path: self.webdav_base_path.clone(),
            s3_region: self.s3_region.clone(),
            s3_bucket: self.s3_bucket.clone(),
            s3_endpoint: self.s3_endpoint.clone(),
            s3_path_style: self.s3_path_style,
            keepalive_secs: self.keepalive_secs,
            timeout_secs: self.timeout_secs,
            expected_hostkey: self.expected_hostkey.clone(),
            proxy,
            ssh_tunnel,
            note: self.note.clone(),
            sftp_server_cmd: self.sftp_server_cmd.clone(),
            scp_shell: self.scp_shell.clone(),
            ssh_compression: self.ssh_compression,
            ssh_agent_forwarding: self.ssh_agent_forwarding,
            ftp_post_login_cmds: self.ftp_post_login_cmds.clone(),
            sync_browsing_on_connect: self.sync_browsing_on_connect,
            remember_last_dir: self.remember_last_dir,
            color_hex: self.color_hex.clone(),
            aws_profile: self.aws_profile.clone(),
            recycle_deleted: self.recycle_deleted,
            recycle_overwritten: self.recycle_overwritten,
            recycle_bin_path: self.recycle_bin_path.clone(),
        })
    }
}

/// Result of re-encrypting the stored secrets.
#[derive(Debug, Default)]
pub struct SecretReport {
    /// Number of secrets that were re-encrypted.
    pub reencrypted: usize,
    /// Sites (with the folder) with a secret that none of the known keys opens. It was kept as it
    /// is; the password has to be typed again.
    pub unreadable_sites: Vec<String>,
    /// Unlocking has worked, but its changes could not be written to the file yet.
    pub save_error: Option<StorageError>,
    /// Older or damaged copies next to the file (`sites.json.before-0.1.1`, `sites.json.damaged-*`)
    /// that may still have passwords which open without the present Master Password, and why they
    /// could not be changed. The Master Password itself is in effect; the user has to be told about
    /// them. Every unlocking tries it again and names those that are left.
    pub unprotected_copies: Vec<(PathBuf, StorageError)>,
}

/// What [`rekey_sites`] does with a secret that no key opens.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unreadable {
    Keep,
    /// Leave it out and mark the site.
    Drop,
}

pub(crate) struct Rekeyed {
    /// Number of secrets that each of the keys has opened.
    pub opened: Vec<usize>,
    pub reencrypted: usize,
    pub unreadable_sites: Vec<String>,
    pub outcomes: Outcomes,
}

/// Encrypts the secrets of `sites` with the key of `target`. The first of `keys` that opens a secret
/// is used; if that is `target` itself, the secret needs no change. Secrets in `known` are skipped.
pub(crate) fn rekey_sites(
    sites: &mut [SiteEntry],
    keys: &[&Vault],
    target: &Vault,
    known: &[EncryptedBlob],
    unreadable: Unreadable,
) -> StorageResult<Rekeyed> {
    let mut result = Rekeyed {
        opened: vec![0; keys.len()],
        reencrypted: 0,
        unreadable_sites: Vec::new(),
        outcomes: Outcomes::new(),
    };
    for site in sites {
        let mut lost = false;
        for slot in site.secrets_mut() {
            let Some(blob) = slot.clone().filter(|blob| !known.contains(blob)) else {
                continue;
            };
            let opened = keys
                .iter()
                .enumerate()
                .find_map(|(i, key)| Some((i, key.decrypt_own(&blob).ok()?)));
            let mut renewed = None;
            if let Some((i, plain)) = opened {
                result.opened[i] += 1;
                if !std::ptr::eq(keys[i], target) {
                    renewed = Some(target.encrypt(&plain)?);
                    slot.clone_from(&renewed);
                    result.reencrypted += 1;
                }
            } else {
                lost = true;
                if unreadable == Unreadable::Drop {
                    *slot = None;
                }
            }
            result.outcomes.insert(blob, renewed);
        }
        if lost {
            result.unreadable_sites.push(site.full_name());
            site.password_lost |= unreadable == Unreadable::Drop;
        }
    }
    Ok(result)
}

/// A recycle bin that is not used is not written, as in the sites: earlier versions do not know it.
fn serialize_template<S: serde::Serializer>(
    template: &Option<SessionConfig>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut value = serde_json::to_value(template).map_err(serde::ser::Error::custom)?;
    if let Some(fields) = value.as_object_mut() {
        fields.retain(|name, value| {
            !name.starts_with("recycle_") || (*value != false && *value != "")
        });
    }
    value.serialize(serializer)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct SiteFile {
    #[serde(default)]
    pub version: u8,
    #[serde(default)]
    pub sites: Vec<SiteEntry>,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceEntry>,
    #[serde(default)]
    pub shared_bookmarks: Vec<String>,
    #[serde(default)]
    pub shared_location_profiles: Vec<LocationProfile>,
    #[serde(default, serialize_with = "serialize_template")]
    pub default_site_template: Option<SessionConfig>,
    #[serde(default)]
    pub master_password_verifier: Option<EncryptedBlob>,
    /// Every secret was seen to be under the Master Password. Version 0.1.0, which could store some
    /// under the machine key, drops this field with every save.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secrets_unified: bool,
}

impl SiteFile {
    fn parse(content: &[u8]) -> StorageResult<Self> {
        let mut parsed: Self =
            serde_json::from_slice(content).map_err(StorageError::invalid_json)?;
        for site in &mut parsed.sites {
            site.folder = normalize_folder_path(&site.folder);
        }
        for ws in &mut parsed.workspaces {
            ws.folder = normalize_folder_path(&ws.folder);
        }
        // Older versions wrote the template with its passwords in plaintext; the next save drops them.
        if let Some(tpl) = &mut parsed.default_site_template {
            strip_config_secrets(tpl);
        }
        Ok(parsed)
    }

    fn secrets(&self) -> Vec<EncryptedBlob> {
        self.sites.iter().flat_map(SiteEntry::secrets).cloned().collect()
    }
}

/// The file as it is now, which another window may have written.
struct FileState {
    /// `None` when the file does not exist.
    content: Option<Vec<u8>>,
    damaged: bool,
    data: SiteFile,
}

/// Fields that have a meaning only together.
const COUPLED_SITE_FIELDS: &[&[&str]] = &[
    &[
        "protocol",
        "host",
        "port",
        "username",
        "auth_kind",
        "encrypted_password",
        "private_key_path",
        "encrypted_passphrase",
        "use_agent",
        "s3_access_key",
        "encrypted_s3_secret",
        "encrypted_s3_session_token",
        "aws_profile",
    ],
    &["proxy", "encrypted_proxy_password"],
    &["ssh_tunnel", "encrypted_tunnel_secret"],
    &["recycle_deleted", "recycle_overwritten", "recycle_bin_path"],
];

/// Applies what was changed here from `base` to `ours` to the site that another window has saved.
fn merge_site(base: &SiteEntry, ours: &SiteEntry, theirs: &SiteEntry) -> SiteEntry {
    let json = |site: &SiteEntry| serde_json::to_value(site).unwrap_or_default();
    let (base_json, ours_json, theirs_json) = (json(base), json(ours), json(theirs));
    let changed = |field: &str| base_json[field] != ours_json[field];
    let same_login_kind = ours.auth_kind == theirs.auth_kind;

    let mut merged = theirs_json.clone();
    // A setting that is not used is left out, so the fields of both are needed.
    let fields: std::collections::BTreeSet<&String> = [&ours_json, &theirs_json]
        .into_iter()
        .filter_map(serde_json::Value::as_object)
        .flat_map(|object| object.keys())
        .collect();
    for field in fields {
        let field = field.as_str();
        let take = match COUPLED_SITE_FIELDS.iter().find(|g| g.contains(&field)) {
            Some(group) => group.iter().any(|f| changed(f)),
            None => changed(field),
        };
        // A secret that was not touched here may have been replaced or re-encrypted by the other.
        let newer_secret = field.starts_with("encrypted_")
            && !changed(field)
            && !theirs_json[field].is_null()
            && same_login_kind;
        if take && !newer_secret {
            match (ours_json.get(field), merged.as_object_mut()) {
                (Some(value), _) => merged[field] = value.clone(),
                (None, Some(object)) => {
                    object.remove(field);
                }
                (None, None) => {}
            }
        }
    }
    let Ok(mut merged) = serde_json::from_value::<SiteEntry>(merged) else {
        return ours.clone();
    };
    merged.bookmarks = merge_bookmarks(&base.bookmarks, &ours.bookmarks, &theirs.bookmarks);
    merged.location_profiles = merge_profiles(
        &base.location_profiles,
        &ours.location_profiles,
        &theirs.location_profiles,
    );
    merged
}

fn merge_bookmarks(base: &[String], ours: &[String], theirs: &[String]) -> Vec<String> {
    merge_lists(base, ours, theirs, String::clone, |_, _| true, |_, ours, _| ours.clone())
}

fn merge_profiles(
    base: &[LocationProfile],
    ours: &[LocationProfile],
    theirs: &[LocationProfile],
) -> Vec<LocationProfile> {
    merge_lists(
        base,
        ours,
        theirs,
        |profile| profile.name.to_ascii_lowercase(),
        |old, now| old == now,
        |_, ours, _| ours.clone(),
    )
}

/// Item of a list in which the name with the folder is unique.
pub(crate) trait Named {
    fn id(&self) -> Uuid;
    fn folder(&self) -> &str;
    fn name_mut(&mut self) -> &mut String;
    fn name(&self) -> &str;

    fn has_place(&self, folder: &str, name: &str) -> bool {
        normalize_folder_path(self.folder()).eq_ignore_ascii_case(&normalize_folder_path(folder))
            && self.name().eq_ignore_ascii_case(name)
    }

    fn same_place(&self, other: &Self) -> bool {
        self.has_place(other.folder(), other.name())
    }
}

impl Named for SiteEntry {
    fn id(&self) -> Uuid {
        self.id
    }
    fn folder(&self) -> &str {
        &self.folder
    }
    fn name_mut(&mut self) -> &mut String {
        &mut self.name
    }
    fn name(&self) -> &str {
        &self.name
    }
}

impl Named for WorkspaceEntry {
    fn id(&self) -> Uuid {
        self.id
    }
    fn folder(&self) -> &str {
        &self.folder
    }
    fn name_mut(&mut self) -> &mut String {
        &mut self.name
    }
    fn name(&self) -> &str {
        &self.name
    }
}

/// `name`, or with a number when `items` has it in the folder already.
pub(crate) fn free_name<T: Named>(items: &[T], folder: &str, name: &str) -> String {
    let mut candidate = name.to_string();
    let mut n = 2usize;
    while items.iter().any(|item| item.has_place(folder, &candidate)) {
        candidate = format!("{name} ({n})");
        n += 1;
    }
    candidate
}

/// Both windows may have given the same name to different items. The one from here gets a number.
fn number_duplicates<T: Named>(merged: &mut [T], ours: &[T], theirs: &[T]) {
    for i in 0..merged.len() {
        let item = &merged[i];
        let from_file = theirs.iter().any(|t| t.id() == item.id() && t.same_place(item));
        let clash = !from_file
            && merged.iter().any(|other| {
                other.id() != item.id()
                    && other.same_place(item)
                    // Not a new duplicate.
                    && !ours.iter().any(|o| o.id() == other.id() && o.same_place(item))
            });
        if clash {
            let name = free_name(merged, item.folder(), item.name());
            *merged[i].name_mut() = name;
        }
    }
}

pub struct SiteStore {
    path: PathBuf,
    pub(crate) sites: Vec<SiteEntry>,
    pub(crate) workspaces: Vec<WorkspaceEntry>,
    pub(crate) shared_bookmarks: Vec<String>,
    pub(crate) shared_location_profiles: Vec<LocationProfile>,
    default_site_template: Option<SessionConfig>,
    /// The one in the file, as far as known.
    pub(crate) master_password_verifier: Option<EncryptedBlob>,
    pub(crate) secrets_unified: bool,
    /// Content of the file when it was read or written the last time. What differs from it was
    /// changed here, the rest may have been changed by another window.
    saved: SiteFile,
    /// Verifier of the key that the vault of this window has, or gets when it is unlocked.
    vault_verifier: Option<EncryptedBlob>,
    /// The vault was unlocked by this store, so it encrypts with the right key.
    vault_checked: bool,
    /// Secrets of each site that were re-encrypted or replaced, and what took their place. A site
    /// that is still open in a form may come back with the old ones. Duplicates of a site have the
    /// same blobs, but not the same password any more when one of them was changed.
    superseded: HashMap<Uuid, HashMap<EncryptedBlob, EncryptedBlob>>,
    /// Secrets that were only re-encrypted here, so this holds for every site, even for a new one.
    reencrypted: HashMap<EncryptedBlob, EncryptedBlob>,
}

impl SiteStore {
    /// Directory of sites, host keys, preferences and the vault. `RUSTSCP_CONFIG_DIR` replaces the
    /// profile directory, e.g. for a portable copy on a USB drive.
    pub fn default_config_dir() -> PathBuf {
        if let Some(dir) = std::env::var_os("RUSTSCP_CONFIG_DIR").filter(|d| !d.is_empty()) {
            return PathBuf::from(dir);
        }
        ProjectDirs::from("net", "rustscp", "RustSCP")
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from(".rustscp"))
    }

    pub fn default_path() -> PathBuf {
        Self::default_config_dir().join("sites.json")
    }

    pub fn load(path: impl Into<PathBuf>) -> StorageResult<Self> {
        let path = path.into();
        let file = load_file(&path, SiteFile::parse)?.unwrap_or_default();
        Ok(Self::with_file(path, file))
    }

    /// Like [`Self::load`]. When the file cannot be read, the store is empty and the reason is
    /// returned. The store belongs to the same file all the same: saving keeps a copy of a damaged
    /// file, and fails as long as the file cannot be opened.
    pub fn load_or_empty(path: impl Into<PathBuf>) -> (Self, Option<StorageError>) {
        let path = path.into();
        match Self::load(&path) {
            Ok(store) => (store, None),
            Err(e) => (Self::with_file(path, SiteFile::default()), Some(e)),
        }
    }

    fn with_file(path: PathBuf, file: SiteFile) -> Self {
        let mut store = Self {
            path,
            sites: Vec::new(),
            workspaces: Vec::new(),
            shared_bookmarks: Vec::new(),
            shared_location_profiles: Vec::new(),
            default_site_template: None,
            master_password_verifier: None,
            secrets_unified: false,
            vault_verifier: file.master_password_verifier.clone(),
            vault_checked: false,
            superseded: HashMap::new(),
            reencrypted: HashMap::new(),
            saved: SiteFile::default(),
        };
        store.take_over(file.clone(), file);
        store
    }

    pub fn load_default() -> StorageResult<Self> {
        Self::load(Self::default_path())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes the changes made here to the file and takes over those that other windows have saved
    /// since. When both have changed the same setting of a site, the one saved later stays.
    ///
    /// Fails with [`StorageError::MasterPasswordChanged`] when there are new secrets here under a key
    /// that is not the one of the file any more; `unlock_vault` helps and saves the changes.
    pub fn save(&mut self) -> StorageResult<()> {
        let _lock = lock_for_writing(&self.path, LOCK_LIMIT)?;
        let file = self.read_file()?;
        let mut merged = self.merge(&file.data);
        let in_file = file.data.secrets();
        let new_secrets =
            merged.sites.iter().flat_map(SiteEntry::secrets).any(|blob| !in_file.contains(blob));
        if new_secrets && self.vault_verifier != file.data.master_password_verifier {
            self.master_password_verifier = file.data.master_password_verifier;
            return Err(StorageError::MasterPasswordChanged);
        }
        merged.secrets_unified &= self.vault_checked || !new_secrets;
        self.write_file(&file, &merged)?;
        self.take_over(merged.clone(), merged);
        Ok(())
    }

    /// Takes over what other windows have saved. Changes made here that are not saved yet stay.
    pub fn reload(&mut self) -> StorageResult<()> {
        let file = self.read_file()?;
        let merged = self.merge(&file.data);
        self.take_over(file.data, merged);
        Ok(())
    }

    fn read_file(&self) -> StorageResult<FileState> {
        let content = read_optional(&self.path)?;
        let parsed = content.as_deref().map(SiteFile::parse);
        Ok(FileState {
            content,
            damaged: matches!(parsed, Some(Err(_))),
            // This window has all that was there before the file got lost or damaged.
            data: match parsed {
                Some(Ok(data)) => data,
                _ => self.saved.clone(),
            },
        })
    }

    /// Replaces the file, for which the caller holds the lock.
    fn write_file(&self, old: &FileState, new: &SiteFile) -> StorageResult<()> {
        if let Some(content) = &old.content {
            let backup = sibling(&self.path, OLD_VERSION_SUFFIX);
            if old.damaged {
                keep_damaged_copy(&self.path, content)?;
            } else if old.data.version < FILE_VERSION && !backup.exists() {
                atomic_write(&backup, content)?;
            }
        }
        let json = serde_json::to_string_pretty(new)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        atomic_write(&self.path, json.as_bytes())
    }

    /// The content of `file` with the changes made here since the file was read the last time.
    fn merge(&self, file: &SiteFile) -> SiteFile {
        let saved = &self.saved;
        // Every secret looks different under another Master Password.
        let same_key = saved.master_password_verifier == file.master_password_verifier;
        let untouched = |old: &SiteEntry, now: &SiteEntry| {
            let (mut old, mut now) = (old.clone(), now.clone());
            if !same_key {
                old.secrets_mut().into_iter().for_each(|slot| *slot = None);
                now.secrets_mut().into_iter().for_each(|slot| *slot = None);
            }
            same(&old, &now)
        };
        let mut sites =
            merge_lists(&saved.sites, &self.sites, &file.sites, |s| s.id, untouched, merge_site);
        number_duplicates(&mut sites, &self.sites, &file.sites);
        let mut workspaces = merge_lists(
            &saved.workspaces,
            &self.workspaces,
            &file.workspaces,
            |w| w.id,
            |old, now| old == now,
            |_, ours, _| ours.clone(),
        );
        number_duplicates(&mut workspaces, &self.workspaces, &file.workspaces);
        SiteFile {
            version: FILE_VERSION,
            sites,
            workspaces,
            shared_bookmarks: merge_bookmarks(
                &saved.shared_bookmarks,
                &self.shared_bookmarks,
                &file.shared_bookmarks,
            ),
            shared_location_profiles: merge_profiles(
                &saved.shared_location_profiles,
                &self.shared_location_profiles,
                &file.shared_location_profiles,
            ),
            default_site_template: merge_value(
                &saved.default_site_template,
                &self.default_site_template,
                &file.default_site_template,
            ),
            // These change only together with the secrets, see `replace_key`.
            master_password_verifier: file.master_password_verifier.clone(),
            secrets_unified: file.secrets_unified,
        }
    }

    fn take_over(&mut self, saved: SiteFile, mut current: SiteFile) {
        for blob in current.sites.iter().flat_map(SiteEntry::secrets) {
            // In use again, for example as an older file was put back.
            self.reencrypted.remove(blob);
        }
        self.replace_sites(std::mem::take(&mut current.sites));
        self.workspaces = current.workspaces;
        self.shared_bookmarks = current.shared_bookmarks;
        self.shared_location_profiles = current.shared_location_profiles;
        self.default_site_template = current.default_site_template;
        self.master_password_verifier = current.master_password_verifier;
        self.secrets_unified = current.secrets_unified;
        self.saved = saved;
    }

    /// Puts `sites` in place of the current ones and notes which of their secrets have changed.
    fn replace_sites(&mut self, mut sites: Vec<SiteEntry>) {
        for site in &mut self.sites {
            let Some(now) = sites.iter_mut().find(|s| s.id == site.id) else {
                continue;
            };
            let superseded = self.superseded.entry(site.id).or_default();
            for (old, new) in site.secrets_mut().into_iter().zip(now.secrets_mut()) {
                if let (Some(old), Some(new)) = (old.take(), new.as_ref()) {
                    if old != *new {
                        superseded.remove(new);
                        superseded.insert(old, new.clone());
                    }
                }
            }
        }
        self.sites = sites;
    }

    fn note_reencrypted(&mut self, outcomes: Outcomes) {
        self.reencrypted
            .extend(outcomes.into_iter().filter_map(|(old, new)| Some((old, new?))));
    }

    /// What took the place of a secret of the site `id`.
    fn newer_secret(&self, id: Uuid, blob: &EncryptedBlob) -> Option<&EncryptedBlob> {
        let of_site = self.superseded.get(&id).and_then(|superseded| superseded.get(blob));
        of_site.or_else(|| self.reencrypted.get(blob))
    }

    pub fn list(&self) -> &[SiteEntry] {
        &self.sites
    }

    fn find_index_by_name(&self, query: &str) -> Option<usize> {
        let normalized = query.replace('\\', "/");
        let trimmed = normalized.trim().trim_matches('/');
        if trimmed.is_empty() {
            return None;
        }
        if let Some((raw_folder, raw_name)) = trimmed.rsplit_once('/') {
            let target_folder = normalize_folder_path(raw_folder);
            let target_name = raw_name.trim();
            let in_folder = self.sites.iter().position(|s| {
                normalize_folder_path(&s.folder).eq_ignore_ascii_case(&target_folder)
                    && s.name.eq_ignore_ascii_case(target_name)
            });
            // The name itself can have a slash. A site that only has the last part of the query for
            // its name is another one.
            return in_folder.or_else(|| {
                self.sites
                    .iter()
                    .position(|s| s.full_name().replace('\\', "/").eq_ignore_ascii_case(trimmed))
            });
        }
        if let Some(idx) = self.sites.iter().position(|s| {
            normalize_folder_path(&s.folder).is_empty() && s.name.eq_ignore_ascii_case(trimmed)
        }) {
            return Some(idx);
        }
        self.sites
            .iter()
            .position(|s| s.name.eq_ignore_ascii_case(trimmed))
    }

    /// The site with the full name `name`, i.e. with the folder. A name without a folder finds a site
    /// outside of all folders first, then the first one in any folder.
    pub fn find_by_name(&self, name: &str) -> Option<&SiteEntry> {
        self.find_index_by_name(name).map(|idx| &self.sites[idx])
    }

    pub fn upsert(&mut self, mut entry: SiteEntry) -> StorageResult<()> {
        entry.folder = normalize_folder_path(&entry.folder);
        let id = entry.id;
        for blob in entry.secrets_mut().into_iter().flatten() {
            while let Some(newer) = self.newer_secret(id, blob) {
                *blob = newer.clone();
            }
        }
        let target_folder = entry.folder.to_ascii_lowercase();
        let target_name = entry.name.to_ascii_lowercase();
        if self.sites.iter().any(|s| {
            s.id != entry.id
                && normalize_folder_path(&s.folder).to_ascii_lowercase() == target_folder
                && s.name.to_ascii_lowercase() == target_name
        }) {
            return Err(StorageError::DuplicateSite(entry.name));
        }
        if let Some(existing) = self.sites.iter_mut().find(|s| s.id == entry.id) {
            *existing = entry;
        } else {
            self.sites.push(entry);
        }
        Ok(())
    }

    pub fn remove_by_name(&mut self, name: &str) -> StorageResult<()> {
        let Some(idx) = self.find_index_by_name(name) else {
            return Err(StorageError::SiteNotFound(name.to_string()));
        };
        self.sites.remove(idx);
        Ok(())
    }

    pub fn remove_by_id(&mut self, id: Uuid) -> bool {
        let before = self.sites.len();
        self.sites.retain(|s| s.id != id);
        self.sites.len() != before
    }

    pub fn add_bookmark(&mut self, site_id: Uuid, path: String) -> bool {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Some(site) = self.sites.iter_mut().find(|s| s.id == site_id) else {
            return false;
        };
        if site.bookmarks.iter().any(|b| b == trimmed) {
            return false;
        }
        site.bookmarks.push(trimmed.to_string());
        true
    }

    pub fn remove_bookmark(&mut self, site_id: Uuid, path: &str) -> bool {
        let Some(site) = self.sites.iter_mut().find(|s| s.id == site_id) else {
            return false;
        };
        let before = site.bookmarks.len();
        site.bookmarks.retain(|b| b != path);
        site.bookmarks.len() != before
    }

    pub fn rename_site(&mut self, id: Uuid, new_name: String) -> bool {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Some(target_folder) = self
            .sites
            .iter()
            .find(|s| s.id == id)
            .map(|s| normalize_folder_path(&s.folder))
        else {
            return false;
        };
        if self.sites.iter().any(|s| {
            s.id != id
                && normalize_folder_path(&s.folder).eq_ignore_ascii_case(&target_folder)
                && s.name.eq_ignore_ascii_case(trimmed)
        }) {
            return false;
        }
        let Some(site) = self.sites.iter_mut().find(|s| s.id == id) else {
            return false;
        };
        site.name = trimmed.to_string();
        true
    }

    pub fn duplicate_site(&mut self, id: Uuid) -> Option<SiteEntry> {
        let orig = self.sites.iter().find(|s| s.id == id)?.clone();
        let orig_folder = normalize_folder_path(&orig.folder);
        let base = format!("{} (Copy)", orig.name);
        let mut candidate = base.clone();
        let mut n = 2usize;
        while self.sites.iter().any(|s| {
            normalize_folder_path(&s.folder).eq_ignore_ascii_case(&orig_folder)
                && s.name.eq_ignore_ascii_case(&candidate)
        }) {
            candidate = format!("{} (Copy {n})", orig.name);
            n += 1;
        }
        let mut copy = orig;
        copy.id = Uuid::new_v4();
        copy.folder = orig_folder;
        copy.name = candidate;
        copy.last_used = None;
        self.sites.push(copy.clone());
        Some(copy)
    }

    pub fn move_site_to_folder(&mut self, id: Uuid, folder: String) -> bool {
        let norm_folder = normalize_folder_path(&folder);
        let Some(site_name) = self
            .sites
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.name.clone())
        else {
            return false;
        };
        if self.sites.iter().any(|s| {
            s.id != id
                && normalize_folder_path(&s.folder).eq_ignore_ascii_case(&norm_folder)
                && s.name.eq_ignore_ascii_case(&site_name)
        }) {
            return false;
        }
        let Some(site) = self.sites.iter_mut().find(|s| s.id == id) else {
            return false;
        };
        site.folder = norm_folder;
        true
    }

    pub fn rename_folder(&mut self, old_folder: &str, new_folder: &str) -> usize {
        let old_f = normalize_folder_path(old_folder);
        let new_f = normalize_folder_path(new_folder);
        if old_f.is_empty() || new_f.is_empty() || old_f == new_f {
            return 0;
        }
        let prefix = format!("{old_f}/");
        let mut updated = 0usize;
        for site in &mut self.sites {
            let current = normalize_folder_path(&site.folder);
            if current == old_f {
                site.folder = new_f.clone();
                updated += 1;
            } else if let Some(rest) = current.strip_prefix(&prefix) {
                site.folder = format!("{new_f}/{rest}");
                updated += 1;
            }
        }
        updated
    }

    pub fn delete_folder(&mut self, folder: &str, delete_sites: bool) -> usize {
        let target = normalize_folder_path(folder);
        if target.is_empty() {
            return 0;
        }
        let prefix = format!("{target}/");
        if delete_sites {
            let before = self.sites.len();
            self.sites.retain(|s| {
                let current = normalize_folder_path(&s.folder);
                current != target && !current.starts_with(&prefix)
            });
            before - self.sites.len()
        } else {
            let mut moved = 0usize;
            for site in &mut self.sites {
                let current = normalize_folder_path(&site.folder);
                if current == target || current.starts_with(&prefix) {
                    site.folder.clear();
                    moved += 1;
                }
            }
            moved
        }
    }

    pub fn folders(&self) -> Vec<String> {
        let mut set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for site in &self.sites {
            let f = normalize_folder_path(&site.folder);
            if !f.is_empty() {
                set.insert(f);
            }
        }
        set.into_iter().collect()
    }

    pub fn sites_in_folder(&self, folder: &str) -> Vec<SiteEntry> {
        let target = normalize_folder_path(folder);
        if target.is_empty() {
            return Vec::new();
        }
        let prefix = format!("{target}/");
        self.sites
            .iter()
            .filter(|s| {
                let current = normalize_folder_path(&s.folder);
                current == target || current.starts_with(&prefix)
            })
            .cloned()
            .collect()
    }

    pub fn add_location_profile(&mut self, site_id: Uuid, profile: LocationProfile) -> bool {
        let trimmed_name = profile.name.trim();
        if trimmed_name.is_empty() {
            return false;
        }
        let Some(site) = self.sites.iter_mut().find(|s| s.id == site_id) else {
            return false;
        };
        let normalized = LocationProfile {
            name: trimmed_name.to_string(),
            local_dir: profile.local_dir.trim().to_string(),
            remote_dir: profile.remote_dir.trim().to_string(),
        };
        if let Some(existing) = site
            .location_profiles
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(&normalized.name))
        {
            *existing = normalized;
        } else {
            site.location_profiles.push(normalized);
        }
        true
    }

    pub fn remove_location_profile(&mut self, site_id: Uuid, idx: usize) -> bool {
        let Some(site) = self.sites.iter_mut().find(|s| s.id == site_id) else {
            return false;
        };
        if idx >= site.location_profiles.len() {
            return false;
        }
        site.location_profiles.remove(idx);
        true
    }

    pub fn workspaces(&self) -> &[WorkspaceEntry] {
        &self.workspaces
    }

    pub fn upsert_workspace(&mut self, mut ws: WorkspaceEntry) {
        ws.folder = normalize_folder_path(&ws.folder);
        ws.name = ws.name.trim().to_string();
        if let Some(existing) = self.workspaces.iter_mut().find(|w| w.id == ws.id) {
            *existing = ws;
        } else if let Some(existing) = self.workspaces.iter_mut().find(|w| {
            normalize_folder_path(&w.folder).eq_ignore_ascii_case(&ws.folder)
                && w.name.eq_ignore_ascii_case(&ws.name)
        }) {
            *existing = ws;
        } else {
            self.workspaces.push(ws);
        }
    }

    pub fn rename_workspace(&mut self, id: Uuid, new_name: &str) -> StorageResult<()> {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            return Err(StorageError::Serialization(
                "Workspace name cannot be empty".into(),
            ));
        }
        let Some(target_folder) = self
            .workspaces
            .iter()
            .find(|w| w.id == id)
            .map(|w| normalize_folder_path(&w.folder))
        else {
            return Err(StorageError::SiteNotFound(id.to_string()));
        };
        if self.workspaces.iter().any(|w| {
            w.id != id
                && normalize_folder_path(&w.folder).eq_ignore_ascii_case(&target_folder)
                && w.name.eq_ignore_ascii_case(trimmed)
        }) {
            return Err(StorageError::DuplicateSite(trimmed.to_string()));
        }
        if let Some(ws) = self.workspaces.iter_mut().find(|w| w.id == id) {
            ws.name = trimmed.to_string();
        }
        Ok(())
    }

    pub fn remove_workspace(&mut self, id: Uuid) -> bool {
        let before = self.workspaces.len();
        self.workspaces.retain(|w| w.id != id);
        self.workspaces.len() != before
    }

    pub fn find_workspace_by_id(&self, id: Uuid) -> Option<&WorkspaceEntry> {
        self.workspaces.iter().find(|w| w.id == id)
    }

    pub fn shared_bookmarks(&self) -> &[String] {
        &self.shared_bookmarks
    }

    pub fn add_shared_bookmark(&mut self, path: String) {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return;
        }
        if !self.shared_bookmarks.iter().any(|b| b == trimmed) {
            self.shared_bookmarks.push(trimmed.to_string());
        }
    }

    pub fn remove_shared_bookmark(&mut self, idx: usize) -> bool {
        if idx >= self.shared_bookmarks.len() {
            return false;
        }
        self.shared_bookmarks.remove(idx);
        true
    }

    pub fn shared_location_profiles(&self) -> &[LocationProfile] {
        &self.shared_location_profiles
    }

    pub fn add_shared_location_profile(&mut self, profile: LocationProfile) {
        let trimmed_name = profile.name.trim();
        if trimmed_name.is_empty() {
            return;
        }
        let normalized = LocationProfile {
            name: trimmed_name.to_string(),
            local_dir: profile.local_dir.trim().to_string(),
            remote_dir: profile.remote_dir.trim().to_string(),
        };
        if let Some(existing) = self
            .shared_location_profiles
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(&normalized.name))
        {
            *existing = normalized;
        } else {
            self.shared_location_profiles.push(normalized);
        }
    }

    pub fn remove_shared_location_profile(&mut self, idx: usize) -> bool {
        if idx >= self.shared_location_profiles.len() {
            return false;
        }
        self.shared_location_profiles.remove(idx);
        true
    }

    pub fn default_site_template(&self) -> Option<&SessionConfig> {
        self.default_site_template.as_ref()
    }

    /// Set the defaults for new sites. The template is stored unencrypted, so it never keeps secrets.
    pub fn set_default_site_template(&mut self, mut tpl: Option<SessionConfig>) {
        if let Some(tpl) = &mut tpl {
            strip_config_secrets(tpl);
        }
        self.default_site_template = tpl;
    }

    pub fn has_master_password(&self) -> bool {
        self.master_password_verifier.is_some()
    }

    pub fn verify_master_password(&self, candidate: &str) -> bool {
        self.master_password_verifier
            .as_ref()
            .is_some_and(|verifier| verifier.is_verifier_of(candidate))
    }

    /// Vault to start with: locked when there is a Master Password, else with the machine key.
    pub fn initial_vault(&self) -> Vault {
        if self.has_master_password() {
            Vault::new_locked()
        } else {
            Vault::new_machine_default()
        }
    }

    /// Like [`Self::initial_vault`], but the locked vault calls `ask` when a secret is needed.
    pub fn initial_vault_asking(&self, ask: Arc<MasterPasswordPrompt>) -> Vault {
        match &self.master_password_verifier {
            Some(verifier) => {
                Vault::asking(verifier.clone(), Vault::existing_machine().as_ref(), ask)
            }
            None => Vault::new_machine_default(),
        }
    }

    /// Whether another window has set, changed or removed the Master Password, so that the vault of
    /// this window has to be unlocked again.
    pub fn vault_outdated(&self) -> bool {
        self.vault_verifier != self.master_password_verifier
    }

    /// Unlocks `vault` with the Master Password of the file, which another window may have changed.
    /// When it was removed there, the password does not matter and `vault` gets the machine key.
    ///
    /// Secrets that are still under the old key or under the machine key are re-encrypted, and the
    /// file is saved if needed, together with changes that could not be saved before.
    pub fn unlock_vault(&mut self, vault: &mut Vault, password: &str) -> StorageResult<SecretReport> {
        self.unlock_vault_and(vault, password, Vault::existing_machine())
    }

    fn unlock_vault_and(
        &mut self,
        vault: &mut Vault,
        password: &str,
        mut machine: Option<Vault>,
    ) -> StorageResult<SecretReport> {
        // Unlocking has to work with a read-only file as well.
        let lock = lock_for_writing(&self.path, LOCK_LIMIT);
        let file = self.read_file()?;
        let unlocked = match &file.data.master_password_verifier {
            Some(verifier) if verifier.is_verifier_of(password) => {
                Vault::from_master_password_and(password, machine.as_ref())
            }
            Some(_) => return Err(StorageError::WrongMasterPassword),
            None if self.vault_verifier.is_none() => return Err(StorageError::NoMasterPassword),
            None => machine.take().unwrap_or_default(),
        };
        unlocked.require_unlocked()?;

        let mut merged = self.merge(&file.data);
        let known = if file.data.secrets_unified { file.data.secrets() } else { Vec::new() };
        let mut keys = vec![&unlocked, &*vault];
        keys.extend(&machine);
        let rekeyed = rekey_sites(&mut merged.sites, &keys, &unlocked, &known, Unreadable::Keep)?;
        let mut report = SecretReport {
            reencrypted: rekeyed.reencrypted,
            unreadable_sites: rekeyed.unreadable_sites,
            ..Default::default()
        };
        let mut outcomes = rekeyed.outcomes;
        merged.secrets_unified =
            merged.master_password_verifier.is_some() && report.unreadable_sites.is_empty();

        let mut saved = merged.clone();
        let writable = lock.as_ref().map(|_| ());
        if !same(&merged, &file.data) {
            let written = writable
                .map_err(StorageError::again)
                .and_then(|()| self.write_file(&file, &merged));
            if let Err(error) = written {
                report.save_error = Some(error);
                saved = file.data;
            }
        }
        // A copy can be new, or it was in use when the Master Password was set.
        outcomes.extend(known.into_iter().map(|blob| (blob, None)));
        report.unprotected_copies =
            protect_copies(&self.path, &merged, &keys, &unlocked, &mut outcomes, writable);
        drop(lock);
        self.vault_verifier = merged.master_password_verifier.clone();
        self.vault_checked = true;
        self.note_reencrypted(outcomes);
        self.take_over(saved, merged);
        *vault = unlocked;
        Ok(report)
    }

    /// Sets or changes the Master Password, re-encrypts all secrets and saves the file. `current` is
    /// ignored when there is none yet. `vault` may still be locked and gets the new key.
    ///
    /// The secrets in the copies that were kept of the file are re-encrypted, too. If that fails, the
    /// new Master Password is in effect all the same and the report names the copies.
    pub fn change_master_password(
        &mut self,
        vault: &mut Vault,
        current: &str,
        new: &str,
    ) -> StorageResult<SecretReport> {
        if new.is_empty() {
            return Err(StorageError::EmptyPassword);
        }
        let machine = Vault::existing_machine();
        let new_vault = Vault::from_master_password_and(new, machine.as_ref());
        self.replace_key(vault, current, machine, new_vault, true)
    }

    /// Removes the Master Password, re-encrypts all secrets with the machine key and saves the file.
    /// `vault` may still be locked and gets the machine key.
    pub fn remove_master_password(
        &mut self,
        vault: &mut Vault,
        current: &str,
    ) -> StorageResult<SecretReport> {
        let machine = Vault::new_machine_default();
        machine.require_unlocked()?;
        self.replace_key(vault, current, None, machine, false)
    }

    fn replace_key(
        &mut self,
        vault: &mut Vault,
        current: &str,
        machine: Option<Vault>,
        new_vault: Vault,
        enable_master: bool,
    ) -> StorageResult<SecretReport> {
        let lock = lock_for_writing(&self.path, LOCK_LIMIT)?;
        let file = self.read_file()?;
        let entered = match &file.data.master_password_verifier {
            Some(verifier) if verifier.is_verifier_of(current) => {
                Some(Vault::from_master_password(current))
            }
            Some(_) if self.vault_verifier == file.data.master_password_verifier => {
                return Err(StorageError::WrongMasterPassword);
            }
            Some(_) => {
                self.master_password_verifier = file.data.master_password_verifier;
                return Err(StorageError::MasterPasswordChanged);
            }
            None if !enable_master => return Err(StorageError::NoMasterPassword),
            None => None,
        };
        let keys: Vec<&Vault> = entered
            .iter()
            .chain([&*vault])
            .chain(&machine)
            // Secrets that version 0.1.0 has stored under the machine key.
            .chain((!enable_master).then_some(&new_vault))
            .collect();
        let report = self.write_with_key(&file, &keys, &new_vault, enable_master, false)?;
        drop(lock);
        *vault = new_vault;
        Ok(report)
    }

    /// Re-encrypts everything for `new_vault`, writes the file and takes over the result.
    fn write_with_key(
        &mut self,
        file: &FileState,
        keys: &[&Vault],
        new_vault: &Vault,
        enable_master: bool,
        all_or_nothing: bool,
    ) -> StorageResult<SecretReport> {
        let mut merged = self.merge(&file.data);
        let rekeyed = rekey_sites(&mut merged.sites, keys, new_vault, &[], Unreadable::Keep)?;
        if all_or_nothing && !rekeyed.unreadable_sites.is_empty() {
            return Err(StorageError::DecryptionFailed);
        }
        merged.master_password_verifier =
            enable_master.then(|| new_vault.verifier()).transpose()?;
        merged.secrets_unified = enable_master && rekeyed.unreadable_sites.is_empty();
        self.write_file(file, &merged)?;
        let mut outcomes = rekeyed.outcomes;
        let unprotected_copies =
            protect_copies(&self.path, &merged, keys, new_vault, &mut outcomes, Ok(()));
        self.vault_verifier = merged.master_password_verifier.clone();
        self.vault_checked = true;
        self.note_reencrypted(outcomes);
        self.take_over(merged.clone(), merged);
        Ok(SecretReport {
            reencrypted: rekeyed.reencrypted,
            unreadable_sites: rekeyed.unreadable_sites,
            save_error: None,
            unprotected_copies,
        })
    }

    /// Re-encrypts all secrets and saves the file. Fails without any change if one of them cannot be
    /// decrypted.
    #[deprecated(note = "use change_master_password or remove_master_password")]
    pub fn reencrypt_all_secrets(
        &mut self,
        old_vault: &Vault,
        new_vault: &Vault,
        enable_master: bool,
    ) -> StorageResult<()> {
        let _lock = lock_for_writing(&self.path, LOCK_LIMIT)?;
        let file = self.read_file()?;
        if self.vault_verifier != file.data.master_password_verifier {
            self.master_password_verifier = file.data.master_password_verifier;
            return Err(StorageError::MasterPasswordChanged);
        }
        let fallback = old_vault.machine_fallback();
        let keys: Vec<&Vault> = [old_vault].into_iter().chain(&fallback).collect();
        self.write_with_key(&file, &keys, new_vault, enable_master, true)
            .map(|_| ())
    }

    /// Opens secrets that the key of `vault` does not open with another password, for example with
    /// one that version 0.1.0 has accepted although no Master Password was set. They are
    /// re-encrypted for `vault`; the caller has to save.
    pub fn recover_secrets(&mut self, vault: &Vault, password: &str) -> StorageResult<SecretReport> {
        vault.require_unlocked()?;
        let fallback = vault.machine_fallback();
        let other = Vault::from_master_password(password);
        let keys: Vec<&Vault> = [vault].into_iter().chain(&fallback).chain([&other]).collect();
        let mut sites = self.sites.clone();
        let rekeyed = rekey_sites(&mut sites, &keys, vault, &[], Unreadable::Keep)?;
        if rekeyed.opened.last() == Some(&0) && !rekeyed.unreadable_sites.is_empty() {
            return Err(StorageError::WrongMasterPassword);
        }
        self.note_reencrypted(rekeyed.outcomes);
        self.replace_sites(sites);
        Ok(SecretReport {
            reencrypted: rekeyed.reencrypted,
            unreadable_sites: rekeyed.unreadable_sites,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_file::test_files::*;

    #[test]
    fn site_store_roundtrip_encrypted_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let vault = Vault::new_machine_default();

        let cfg = SessionConfig {
            name: "Prod SFTP".into(),
            protocol: Protocol::Sftp,
            host: "10.0.0.5".into(),
            port: 22,
            username: "deploy".into(),
            auth: AuthMethod::Password("s3cr3t!".into()),
            ..Default::default()
        };

        let mut store = SiteStore::load(&path).unwrap();
        let entry = SiteEntry::from_config(&cfg, "Production", &vault).unwrap();
        store.upsert(entry).unwrap();
        store.save().unwrap();

        let reloaded = SiteStore::load(&path).unwrap();
        let found = reloaded.find_by_name("Prod SFTP").unwrap();
        let restored = found.to_session_config(&vault).unwrap();
        match restored.auth {
            AuthMethod::Password(pw) => assert_eq!(pw, "s3cr3t!"),
            _ => panic!("expected password auth"),
        }
    }

    fn secret_site(name: &str, protocol: Protocol, auth: AuthMethod) -> SessionConfig {
        SessionConfig {
            name: name.into(),
            protocol,
            host: "srv.example.com".into(),
            username: "deploy".into(),
            auth,
            proxy: ProxyConfig::HttpConnect {
                host: "proxy.local".into(),
                port: 3128,
                username: Some("puser".into()),
                password: Some("proxy-secret".into()),
            },
            ssh_tunnel: Some(SshTunnelConfig {
                enabled: true,
                host: "bastion".into(),
                port: 22,
                username: "jump".into(),
                auth: AuthMethod::Password("tunnel-secret".into()),
            }),
            ..Default::default()
        }
    }

    fn key_auth() -> AuthMethod {
        AuthMethod::PrivateKey {
            path: PathBuf::from(r"C:\keys\id_ed25519"),
            passphrase: Some("key-secret".into()),
        }
    }

    fn aws_auth() -> AuthMethod {
        AuthMethod::AwsCredentials {
            access_key: "AKIA1".into(),
            secret_key: "s3-secret".into(),
            session_token: Some("s3-token".into()),
        }
    }

    /// Secrets in the order password / passphrase / token / proxy / tunnel.
    fn secrets_of(entry: &SiteEntry, vault: &Vault) -> Vec<String> {
        let cfg = entry.to_session_config(vault).unwrap();
        let mut out = match cfg.auth {
            AuthMethod::Password(pw) | AuthMethod::BearerToken(pw) => vec![pw],
            AuthMethod::PrivateKey { path, passphrase } => {
                assert_eq!(path, PathBuf::from(r"C:\keys\id_ed25519"));
                vec![passphrase.unwrap_or_default()]
            }
            AuthMethod::AwsCredentials {
                access_key,
                secret_key,
                session_token,
            } => vec![access_key, secret_key, session_token.unwrap_or_default()],
            other => panic!("unexpected auth {other:?}"),
        };
        if let ProxyConfig::HttpConnect { password, .. } = cfg.proxy {
            out.push(password.unwrap_or_default());
        }
        if let Some(AuthMethod::Password(pw)) = cfg.ssh_tunnel.map(|t| t.auth) {
            out.push(pw);
        }
        out
    }

    #[test]
    fn resaving_with_locked_or_wrong_vault_keeps_every_secret() {
        let vault = Vault::from_master_password("master");
        let locked_vaults = [Vault::new_locked(), Vault::from_master_password("wrong")];
        let cases = [
            (
                Protocol::Sftp,
                AuthMethod::Password("login-secret".into()),
                vec!["login-secret", "proxy-secret", "tunnel-secret"],
            ),
            (
                Protocol::WebDavs,
                AuthMethod::BearerToken("bearer-secret".into()),
                vec!["bearer-secret", "proxy-secret", "tunnel-secret"],
            ),
            (
                Protocol::Sftp,
                key_auth(),
                vec!["key-secret", "proxy-secret", "tunnel-secret"],
            ),
            (
                Protocol::S3,
                aws_auth(),
                vec![
                    "AKIA1",
                    "s3-secret",
                    "s3-token",
                    "proxy-secret",
                    "tunnel-secret",
                ],
            ),
        ];
        for (protocol, auth, expected) in cases {
            let cfg = secret_site("Site", protocol, auth);
            let stored = SiteEntry::from_config(&cfg, "Prod", &vault).unwrap();
            for other in &locked_vaults {
                let (mut edited, locked) = stored.to_session_config_partial(other);
                assert!(!locked.is_empty());
                assert!(!locked.missing_in(&edited).is_empty());
                edited.name = "Renamed".into();
                let saved =
                    SiteEntry::from_config_keeping(&edited, "Other", other, &locked).unwrap();
                assert_eq!(saved.name, "Renamed");
                assert_eq!(saved.auth_kind, stored.auth_kind);
                assert_eq!(secrets_of(&saved, &vault), expected);
            }
        }
    }

    #[test]
    fn retyped_secret_replaces_only_its_locked_value() {
        let old = Vault::from_master_password("old");
        let new = Vault::from_master_password("new");
        let cfg = secret_site("Site", Protocol::Sftp, AuthMethod::Password("old-pw".into()));
        let stored = SiteEntry::from_config(&cfg, "", &old).unwrap();

        let (mut edited, locked) = stored.to_session_config_partial(&new);
        edited.auth = AuthMethod::Password("new-pw".into());
        let missing = locked.missing_in(&edited);
        assert!(missing.password.is_none());
        assert!(missing.proxy_password.is_some() && missing.tunnel_secret.is_some());

        let saved = SiteEntry::from_config_keeping(&edited, "", &new, &locked).unwrap();
        assert_eq!(new.decrypt(&saved.encrypted_password.unwrap()).unwrap(), "new-pw");
        assert_eq!(
            old.decrypt(&saved.encrypted_proxy_password.unwrap()).unwrap(),
            "proxy-secret"
        );

        // A locked vault cannot encrypt the new value: refuse, do not store it any other way.
        assert!(matches!(
            SiteEntry::from_config_keeping(&edited, "", &Vault::new_locked(), &locked),
            Err(StorageError::VaultLocked)
        ));

        // Next to a key or the agent, the old one stays of use. Without a password it does not.
        edited.auth = AuthMethod::Agent;
        let saved = SiteEntry::from_config_keeping(&edited, "", &new, &locked).unwrap();
        assert_eq!(saved.encrypted_password, stored.encrypted_password);
        edited.auth = AuthMethod::Anonymous;
        let saved = SiteEntry::from_config_keeping(&edited, "", &new, &locked).unwrap();
        assert!(saved.encrypted_password.is_none());
    }

    /// Site with a password next to `auth`, which is a key or the agent.
    fn extra_password_site(auth: AuthMethod) -> SessionConfig {
        SessionConfig {
            name: "Site".into(),
            host: "srv.example.com".into(),
            username: "deploy".into(),
            auth,
            extra_password: Some("extra-secret".into()),
            ..Default::default()
        }
    }

    #[test]
    fn keys_and_agents_are_only_for_ssh() {
        let vault = machine();
        for auth in [key_auth(), AuthMethod::Agent] {
            let mut site = SiteEntry::from_config(&extra_password_site(auth), "", &vault).unwrap();
            for kind in [site.auth_kind, StoredAuthKind::Auto] {
                site.auth_kind = kind;
                site.protocol = Protocol::Ftp;
                let auth = site.to_session_config(&vault).unwrap().auth;
                assert!(matches!(&auth, AuthMethod::Password(pw) if pw == "extra-secret"), "{auth:?}");
                site.protocol = Protocol::Scp;
                let auth = site.to_session_config(&vault).unwrap().auth;
                assert!(matches!(auth, AuthMethod::PrivateKey { .. } | AuthMethod::Agent), "{auth:?}");
            }
        }
    }

    #[test]
    fn key_and_agent_sites_keep_their_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let mut vault = machine();
        let mut store = SiteStore::load(&path).unwrap();
        for (folder, auth, kind) in [
            ("key", key_auth(), StoredAuthKind::PrivateKey),
            ("agent", AuthMethod::Agent, StoredAuthKind::SshAgent),
        ] {
            let site =
                SiteEntry::from_config(&extra_password_site(auth), folder, &vault).unwrap();
            assert_eq!(site.auth_kind, kind);
            store.upsert(site).unwrap();
        }
        store.save().unwrap();
        // It has to follow a new Master Password like any other secret.
        assert_eq!(set_master(&mut store, &mut vault, "", "m1").unwrap().reencrypted, 3);
        assert!(!std::fs::read_to_string(&path).unwrap().contains("-secret"));

        let store = SiteStore::load(&path).unwrap();
        let config = |name: &str| {
            let site = store.find_by_name(name).unwrap();
            let config = site.to_session_config(&vault).unwrap();
            assert_eq!(config.extra_password.as_deref(), Some("extra-secret"));
            config
        };
        assert!(matches!(
            config("key/Site").auth,
            AuthMethod::PrivateKey { passphrase: Some(phrase), .. } if phrase == "key-secret"
        ));
        assert!(matches!(config("agent/Site").auth, AuthMethod::Agent));

        // As far as the kind is not stored, older files have it in the other fields.
        let mut old = store.find_by_name("agent/Site").unwrap().clone();
        old.auth_kind = StoredAuthKind::Auto;
        let config = old.to_session_config(&vault).unwrap();
        assert!(matches!(config.auth, AuthMethod::Agent));
        assert_eq!(config.extra_password.as_deref(), Some("extra-secret"));
    }

    #[test]
    fn locked_password_next_to_a_key_survives_saving() {
        let vault = Vault::from_master_password("master");
        let locked_vault = Vault::new_locked();
        for auth in [key_auth(), AuthMethod::Agent] {
            let is_key = matches!(auth, AuthMethod::PrivateKey { .. });
            let stored = SiteEntry::from_config(&extra_password_site(auth), "", &vault).unwrap();
            let (mut edited, locked) = stored.to_session_config_partial(&locked_vault);
            assert_eq!(edited.extra_password, None);
            // The passphrase is needed for the login, the password may not be.
            assert_eq!(locked.only_extra_password(&edited), !is_key);
            edited.name = "Renamed".into();
            let saved =
                SiteEntry::from_config_keeping(&edited, "", &locked_vault, &locked).unwrap();
            assert_eq!(saved.name, "Renamed");
            assert_eq!(saved.encrypted_password, stored.encrypted_password);
            assert_eq!(saved.encrypted_passphrase, stored.encrypted_passphrase);

            if let AuthMethod::PrivateKey { passphrase, .. } = &mut edited.auth {
                *passphrase = Some("typed".into());
            }
            assert!(locked.only_extra_password(&edited));
            edited.extra_password = Some("typed".into());
            assert!(!locked.only_extra_password(&edited));
            edited.auth = AuthMethod::Password(String::new());
            assert!(!locked.only_extra_password(&edited));
        }
    }

    #[test]
    fn unreadable_password_does_not_block_a_key() {
        let vault = Vault::from_master_password("master");
        let auth = AuthMethod::PrivateKey {
            path: "id.ppk".into(),
            passphrase: None,
        };
        let site = SiteEntry::from_config(&extra_password_site(auth), "", &vault).unwrap();

        let no_answer = Arc::new(|_: u32| Err::<String, _>("no console".to_string()));
        let nobody_there = Vault::asking(vault.verifier().unwrap(), None, no_answer);
        for vault in [Vault::from_master_password("other"), nobody_there] {
            let config = site.to_session_config(&vault).unwrap();
            assert!(matches!(config.auth, AuthMethod::PrivateKey { .. }));
            assert_eq!(config.extra_password, None);
        }
        // Here the user can still be asked for the Master Password.
        assert!(matches!(
            site.to_session_config(&Vault::new_locked()),
            Err(StorageError::VaultLocked)
        ));
    }

    #[test]
    fn s3_site_with_a_profile_does_not_need_its_keys() {
        let vault = Vault::from_master_password("master");
        let locked_vault = Vault::new_locked();
        let config = SessionConfig {
            name: "Site".into(),
            protocol: Protocol::S3,
            username: "AKIA1".into(),
            auth: aws_auth(),
            aws_profile: Some("work".into()),
            ..Default::default()
        };
        let stored = SiteEntry::from_config(&config, "", &vault).unwrap();
        let opened = stored.to_session_config(&locked_vault).unwrap();
        assert_eq!((opened.name.as_str(), opened.username.as_str()), ("Site", ""));
        assert_eq!(opened.aws_profile.as_deref(), Some("work"));
        assert!(matches!(
            &opened.auth,
            AuthMethod::AwsCredentials { access_key, secret_key, session_token: None }
                if access_key.is_empty() && secret_key.is_empty()
        ));

        // The form gets the keys, in case that the profile is not wanted any more.
        let (mut form, locked) = stored.to_session_config_partial(&locked_vault);
        assert_eq!(locked.password, stored.encrypted_s3_secret);
        assert_eq!(locked.s3_session_token, stored.encrypted_s3_session_token);
        assert!(locked.missing_in(&form).is_empty());
        form.aws_profile = None;
        assert_eq!(locked.missing_in(&form).password, stored.encrypted_s3_secret);

        for (protocol, profile) in [(Protocol::S3, " "), (Protocol::Sftp, "work")] {
            let mut site = stored.clone();
            site.protocol = protocol;
            site.aws_profile = Some(profile.into());
            assert!(matches!(
                site.to_session_config(&locked_vault),
                Err(StorageError::VaultLocked)
            ));
            assert_eq!(site.to_session_config_partial(&locked_vault).0.username, "AKIA1");
        }
    }

    #[test]
    fn partial_config_with_the_right_vault_has_nothing_locked() {
        let vault = Vault::from_master_password("master");
        let stored =
            SiteEntry::from_config(&secret_site("S", Protocol::S3, aws_auth()), "", &vault)
                .unwrap();
        let (cfg, locked) = stored.to_session_config_partial(&vault);
        assert!(locked.is_empty());
        let resaved = SiteEntry::from_config_keeping(&cfg, "", &vault, &locked).unwrap();
        assert_eq!(secrets_of(&resaved, &vault), secrets_of(&stored, &vault));
    }

    #[test]
    fn legacy_auto_site_without_username_keeps_its_locked_password() {
        let vault = Vault::from_master_password("master");
        let cfg = SessionConfig {
            name: "Legacy".into(),
            auth: AuthMethod::Password("pw".into()),
            ..Default::default()
        };
        let mut stored = SiteEntry::from_config(&cfg, "", &vault).unwrap();
        stored.auth_kind = StoredAuthKind::Auto;
        let (edited, locked) = stored.to_session_config_partial(&Vault::new_locked());
        assert!(matches!(&edited.auth, AuthMethod::Password(pw) if pw.is_empty()));
        let saved =
            SiteEntry::from_config_keeping(&edited, "", &Vault::new_locked(), &locked).unwrap();
        assert_eq!(vault.decrypt(&saved.encrypted_password.unwrap()).unwrap(), "pw");
    }

    #[test]
    fn rename_move_and_duplicate_keep_secrets_without_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let vault = Vault::from_master_password("master");
        let cfg = secret_site("Site", Protocol::Sftp, key_auth());
        let entry = SiteEntry::from_config(&cfg, "A", &vault).unwrap();
        let id = entry.id;
        let mut store = SiteStore::load(&path).unwrap();
        store.upsert(entry).unwrap();
        assert!(store.rename_site(id, "New name".into()));
        assert!(store.move_site_to_folder(id, "B/C".into()));
        let copy_id = store.duplicate_site(id).unwrap().id;
        store.save().unwrap();

        let store = SiteStore::load(&path).unwrap();
        for id in [id, copy_id] {
            let site = store.list().iter().find(|s| s.id == id).unwrap();
            assert_eq!(site.folder, "B/C");
            assert_eq!(
                secrets_of(site, &vault),
                ["key-secret", "proxy-secret", "tunnel-secret"]
            );
        }
    }

    #[test]
    fn turning_off_the_recycle_bin_is_merged_and_an_unused_one_is_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let config = SessionConfig {
            name: "web".into(),
            host: "h".into(),
            recycle_deleted: true,
            recycle_overwritten: true,
            recycle_bin_path: "/bin".into(),
            ..Default::default()
        };
        let vault = Vault::new_locked();
        let mut first = SiteStore::load(&path).unwrap();
        first.upsert(SiteEntry::from_config(&config, "", &vault).unwrap()).unwrap();
        first.save().unwrap();

        let mut second = SiteStore::load(&path).unwrap();
        let mut noted = first.find_by_name("web").unwrap().clone();
        noted.note = "of the first".into();
        first.upsert(noted).unwrap();
        first.save().unwrap();
        let mut off = second.find_by_name("web").unwrap().clone();
        off.recycle_deleted = false;
        off.recycle_overwritten = false;
        off.recycle_bin_path.clear();
        second.upsert(off).unwrap();
        second.set_default_site_template(Some(SessionConfig::default()));
        second.save().unwrap();

        let saved = SiteStore::load(&path).unwrap();
        let web = saved.find_by_name("web").unwrap();
        assert_eq!(web.note, "of the first");
        assert!(!web.recycle_deleted && !web.recycle_overwritten);
        assert_eq!(web.recycle_bin_path, "");
        assert!(!std::fs::read_to_string(&path).unwrap().contains("recycle_"));
        assert!(saved.default_site_template().is_some());
    }

    #[test]
    fn default_site_template_never_stores_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let secrets = [
            "login-secret",
            "bearer-secret",
            "key-secret",
            "s3-secret",
            "s3-token",
            "proxy-secret",
            "tunnel-secret",
            "extra-secret",
        ];
        for (protocol, auth) in [
            (Protocol::Sftp, AuthMethod::Password("login-secret".into())),
            (Protocol::WebDav, AuthMethod::BearerToken("bearer-secret".into())),
            (Protocol::Sftp, key_auth()),
            (Protocol::S3, aws_auth()),
        ] {
            let mut tpl = secret_site("Tpl", protocol, auth);
            tpl.extra_password = Some("extra-secret".into());

            let mut store = SiteStore::load(&path).unwrap();
            store.set_default_site_template(Some(tpl.clone()));
            store.save().unwrap();
            let json = std::fs::read_to_string(&path).unwrap();
            for secret in secrets {
                assert!(!json.contains(secret), "{secret} written in plaintext");
            }

            // A file from an older version, with the secrets in it, is cleaned by the next save.
            let mut old: serde_json::Value = serde_json::from_str(&json).unwrap();
            old["default_site_template"] = serde_json::to_value(&tpl).unwrap();
            let old = old.to_string();
            assert!(old.contains("proxy-secret"));
            std::fs::write(&path, old).unwrap();
            SiteStore::load(&path).unwrap().save().unwrap();
            let json = std::fs::read_to_string(&path).unwrap();
            for secret in secrets {
                assert!(!json.contains(secret), "{secret} survived the next save");
            }
        }

        // Everything that is not a secret stays.
        let mut store = SiteStore::load(&path).unwrap();
        store.set_default_site_template(Some(secret_site("Tpl", Protocol::Sftp, key_auth())));
        let tpl = store.default_site_template().unwrap();
        assert_eq!(tpl.username, "deploy");
        assert!(matches!(
            &tpl.auth,
            AuthMethod::PrivateKey { path, passphrase: None }
                if path.to_string_lossy().ends_with("id_ed25519")
        ));
        assert!(matches!(
            &tpl.proxy,
            ProxyConfig::HttpConnect { port: 3128, username: Some(u), password: None, .. }
                if u == "puser"
        ));
        assert_eq!(tpl.ssh_tunnel.as_ref().unwrap().host, "bastion");
    }

    #[test]
    fn site_store_bookmarks_and_tunnel_proxy_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let vault = Vault::new_machine_default();

        let cfg = SessionConfig {
            name: "Bastion App".into(),
            protocol: Protocol::Sftp,
            host: "10.20.0.15".into(),
            port: 22,
            username: "appuser".into(),
            auth: AuthMethod::Agent,
            proxy: ProxyConfig::Socks5 {
                host: "127.0.0.1".into(),
                port: 1080,
                username: Some("proxyuser".into()),
                password: Some("ProxyPlainSecret42!".into()),
            },
            ssh_tunnel: Some(SshTunnelConfig {
                enabled: true,
                host: "bastion.example.com".into(),
                port: 2222,
                username: "jump".into(),
                auth: AuthMethod::Password("TunnelPlainSecret99!".into()),
            }),
            note: "Production app node behind bastion".into(),
            ..Default::default()
        };

        let mut store = SiteStore::load(&path).unwrap();
        let entry = SiteEntry::from_config(&cfg, "Prod", &vault).unwrap();
        let site_id = entry.id;
        store.upsert(entry).unwrap();

        assert!(store.add_bookmark(site_id, "/var/www".into()));
        assert!(store.add_bookmark(site_id, "/var/log/app".into()));
        assert!(!store.add_bookmark(site_id, "/var/www".into()));
        assert!(!store.add_bookmark(Uuid::new_v4(), "/tmp".into()));
        assert!(store.remove_bookmark(site_id, "/var/log/app"));
        assert!(!store.remove_bookmark(site_id, "/nonexistent"));
        store.save().unwrap();

        // Security assertion: neither proxy password nor tunnel password may appear in plaintext on disk
        let raw_json = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw_json.contains("ProxyPlainSecret42!"),
            "proxy password must be encrypted on disk"
        );
        assert!(
            !raw_json.contains("TunnelPlainSecret99!"),
            "SSH tunnel password must be encrypted on disk"
        );

        let reloaded = SiteStore::load(&path).unwrap();
        let found = reloaded.find_by_name("Bastion App").unwrap();
        assert_eq!(found.bookmarks, ["/var/www"]);
        assert_eq!(found.note, "Production app node behind bastion");

        let restored = found.to_session_config(&vault).unwrap();
        assert_eq!(restored.note, "Production app node behind bastion");
        match &restored.proxy {
            ProxyConfig::Socks5 {
                host,
                port,
                username,
                password,
            } => {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(*port, 1080);
                assert_eq!(username.as_deref(), Some("proxyuser"));
                assert_eq!(password.as_deref(), Some("ProxyPlainSecret42!"));
            }
            other => panic!("expected Socks5 proxy, got {other:?}"),
        }
        let tunnel = restored
            .ssh_tunnel
            .as_ref()
            .expect("ssh_tunnel should be preserved");
        assert!(tunnel.enabled);
        assert_eq!(tunnel.host, "bastion.example.com");
        assert_eq!(tunnel.port, 2222);
        assert_eq!(tunnel.username, "jump");
        match &tunnel.auth {
            AuthMethod::Password(pw) => assert_eq!(pw, "TunnelPlainSecret99!"),
            other => panic!("expected decrypted tunnel password, got {other:?}"),
        }
    }

    #[test]
    fn site_store_persists_advanced_fields_and_loads_legacy_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let vault = Vault::new_machine_default();

        let cfg = SessionConfig {
            name: "Pinned S3".into(),
            protocol: Protocol::S3,
            host: "s3.amazonaws.com".into(),
            port: 443,
            keepalive_secs: 45,
            timeout_secs: 90,
            expected_hostkey: Some("SHA256:abcdef123456".into()),
            s3_path_style: false,
            ..Default::default()
        };

        let mut store = SiteStore::load(&path).unwrap();
        store
            .upsert(SiteEntry::from_config(&cfg, "Cloud", &vault).unwrap())
            .unwrap();
        store.save().unwrap();

        let reloaded = SiteStore::load(&path).unwrap();
        let restored = reloaded
            .find_by_name("Pinned S3")
            .unwrap()
            .to_session_config(&vault)
            .unwrap();
        assert_eq!(restored.keepalive_secs, 45);
        assert_eq!(restored.timeout_secs, 90);
        assert_eq!(
            restored.expected_hostkey.as_deref(),
            Some("SHA256:abcdef123456")
        );
        assert!(!restored.s3_path_style);

        // Legacy JSON missing keepalive_secs/timeout_secs/expected_hostkey/s3_path_style
        let legacy_path = dir.path().join("legacy_sites.json");
        let legacy_json = r#"{
  "version": 1,
  "sites": [
    {
      "id": "00000000-0000-0000-0000-000000000001",
      "name": "Legacy",
      "folder": "",
      "protocol": "Sftp",
      "host": "old.example.com",
      "port": 22,
      "username": "admin",
      "encrypted_password": null,
      "private_key_path": null,
      "encrypted_passphrase": null,
      "use_agent": false,
      "initial_remote_dir": null,
      "initial_local_dir": null,
      "ftp_passive": true,
      "accept_invalid_certs": false,
      "webdav_base_path": null,
      "s3_region": null,
      "s3_bucket": null,
      "s3_endpoint": null,
      "s3_access_key": null,
      "encrypted_s3_secret": null,
      "bookmarks": [],
      "last_used": null
    }
  ]
}"#;
        std::fs::write(&legacy_path, legacy_json).unwrap();
        let legacy_store = SiteStore::load(&legacy_path).unwrap();
        let legacy = legacy_store.find_by_name("Legacy").unwrap();
        assert_eq!(legacy.keepalive_secs, 30);
        assert_eq!(legacy.timeout_secs, 30);
        assert_eq!(legacy.expected_hostkey, None);
        assert!(legacy.s3_path_style);
        assert!(legacy.location_profiles.is_empty());
    }

    #[test]
    #[allow(deprecated)]
    fn site_store_rename_location_profiles_and_json_import_export() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let vault = Vault::new_machine_default();

        let mut store = SiteStore::load(&path).unwrap();
        let cfg1 = SessionConfig {
            name: "Alpha".into(),
            protocol: Protocol::Sftp,
            host: "alpha.example.com".into(),
            port: 22,
            username: "ops".into(),
            ..Default::default()
        };
        let cfg2 = SessionConfig {
            name: "Beta".into(),
            protocol: Protocol::Ftp,
            host: "beta.example.com".into(),
            port: 21,
            username: "ftp".into(),
            ..Default::default()
        };
        let e1 = SiteEntry::from_config(&cfg1, "Work", &vault).unwrap();
        let e2 = SiteEntry::from_config(&cfg2, "Work", &vault).unwrap();
        let id1 = e1.id;
        store.upsert(e1).unwrap();
        store.upsert(e2).unwrap();

        // Rename site
        assert!(!store.rename_site(id1, "   ".into()));
        assert!(!store.rename_site(id1, "beta".into())); // collision with Beta
        assert!(store.rename_site(id1, "Alpha Prod".into()));
        assert!(store.find_by_name("Alpha Prod").is_some());

        // Location profiles
        assert!(store.add_location_profile(
            id1,
            LocationProfile {
                name: "Webroot".into(),
                local_dir: "C:\\work\\web".into(),
                remote_dir: "/var/www/html".into(),
            }
        ));
        assert!(store.add_location_profile(
            id1,
            LocationProfile {
                name: "Logs".into(),
                local_dir: "C:\\work\\logs".into(),
                remote_dir: "/var/log/app".into(),
            }
        ));
        assert!(!store.remove_location_profile(id1, 99));
        assert!(store.remove_location_profile(id1, 0));
        let alpha = store.find_by_name("Alpha Prod").unwrap();
        assert_eq!(alpha.location_profiles.len(), 1);
        assert_eq!(alpha.location_profiles[0].name, "Logs");

        // Export & import as SitesFile JSON
        let exported = store.export_json().unwrap();
        let mut store2 = SiteStore::load(dir.path().join("imported.json")).unwrap();
        assert_eq!(store2.import_json(&exported).unwrap(), 2);
        assert_eq!(
            store2.find_by_name("Alpha Prod").unwrap().location_profiles[0].remote_dir,
            "/var/log/app"
        );

        // Import as Vec<SiteEntry> JSON
        let array_json = serde_json::to_string(store.list()).unwrap();
        let mut store3 = SiteStore::load(dir.path().join("imported_arr.json")).unwrap();
        assert_eq!(store3.import_json(&array_json).unwrap(), 2);
        assert_eq!(store3.list().len(), 2);
    }

    #[test]
    fn site_store_duplicate_move_rename_and_delete_folder() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites_folders.json");
        let vault = Vault::new_machine_default();
        let mut store = SiteStore::load(&path).unwrap();

        let cfg = SessionConfig {
            name: "khach-01".into(),
            protocol: Protocol::Sftp,
            host: "10.0.0.10".into(),
            port: 22,
            username: "root".into(),
            ..Default::default()
        };
        let e1 = SiteEntry::from_config(&cfg, "khach", &vault).unwrap();
        let id1 = e1.id;
        store.upsert(e1).unwrap();

        let dup = store.duplicate_site(id1).expect("duplicate succeeds");
        assert_eq!(dup.name, "khach-01 (Copy)");
        assert_eq!(dup.folder, "khach");
        assert_ne!(dup.id, id1);

        let dup2 = store.duplicate_site(id1).expect("second duplicate succeeds");
        assert_eq!(dup2.name, "khach-01 (Copy 2)");

        assert!(store.move_site_to_folder(dup2.id, "khach/vip".into()));
        assert_eq!(store.sites_in_folder("khach").len(), 3);
        assert_eq!(store.folders(), vec!["khach", "khach/vip"]);

        assert_eq!(store.rename_folder("khach", "clients"), 3);
        assert_eq!(store.folders(), vec!["clients", "clients/vip"]);

        // Ungroup (move to root)
        assert_eq!(store.delete_folder("clients/vip", false), 1);
        assert_eq!(store.sites_in_folder("clients").len(), 2);

        // Delete folder and all sites inside
        assert_eq!(store.delete_folder("clients", true), 2);
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.list()[0].folder, "");
    }

    #[test]
    #[allow(deprecated)]
    fn normalize_folder_and_duplicate_site_guard_and_scoped_lookup() {
        assert_eq!(normalize_folder_path(r" \ClientA\ / sub / "), "ClientA/sub");
        assert_eq!(normalize_folder_path("///"), "");

        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::new_machine_default();
        let mut store = SiteStore::load(dir.path().join("scoped.json")).unwrap();

        let mk = |host: &str| SessionConfig {
            name: "web".into(),
            protocol: Protocol::Sftp,
            host: host.into(),
            port: 22,
            username: "ops".into(),
            ..Default::default()
        };

        let a = SiteEntry::from_config(&mk("a.example.com"), r"\ClientA\", &vault).unwrap();
        let b = SiteEntry::from_config(&mk("b.example.com"), "ClientB", &vault).unwrap();
        let dup_a = SiteEntry::from_config(&mk("a2.example.com"), "clienta", &vault).unwrap();

        store.upsert(a).unwrap();
        store.upsert(b).unwrap();
        assert!(matches!(
            store.upsert(dup_a),
            Err(StorageError::DuplicateSite(_))
        ));
        assert_eq!(store.list().len(), 2);

        // Folder-qualified lookup and removal only targets the requested folder
        assert_eq!(
            store.find_by_name("ClientA/web").unwrap().host,
            "a.example.com"
        );
        assert_eq!(
            store.find_by_name(r"ClientB\web").unwrap().host,
            "b.example.com"
        );

        // A name can have a slash itself, for example one that was imported.
        for (name, host) in [("web", "root"), ("a/b", "slash"), (r"c\d", "backslash")] {
            let mut site = SiteEntry::from_config(&mk(host), "", &vault).unwrap();
            site.name = name.into();
            store.upsert(site).unwrap();
        }
        for site in store.list() {
            assert_eq!(store.find_by_name(&site.full_name()).unwrap().id, site.id);
        }
        assert_eq!(store.find_by_name("web").unwrap().host, "root");
        assert_eq!(store.find_by_name("A/B").unwrap().host, "slash");
        // Never a site of the same name from another folder.
        assert!(store.find_by_name("Gone/web").is_none());
        assert!(store.find_by_name("b").is_none());
        for name in ["web", "a/b", "c/d"] {
            store.remove_by_name(name).unwrap();
        }

        // upsert_importing keeps distinct folders and preserves existing id on re-import
        let existing_a_id = store.find_by_name("ClientA/web").unwrap().id;
        let updated_a =
            SiteEntry::from_config(&mk("a-new.example.com"), "ClientA", &vault).unwrap();
        store.upsert_importing(updated_a);
        assert_eq!(store.list().len(), 2);
        assert_eq!(store.find_by_name("ClientA/web").unwrap().id, existing_a_id);
        assert_eq!(
            store.find_by_name("ClientA/web").unwrap().host,
            "a-new.example.com"
        );

        // remove_by_name only removes one site, not all same-named sites across folders
        store.remove_by_name("ClientA/web").unwrap();
        assert_eq!(store.list().len(), 1);
        assert!(store.find_by_name("ClientB/web").is_some());
    }

    #[test]
    #[allow(deprecated)]
    fn auth_kind_roundtrip_and_zero_plaintext_leak_on_import_json() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::new_machine_default();

        // BearerToken roundtrip
        let bearer_cfg = SessionConfig {
            name: "WebDAV Token".into(),
            protocol: Protocol::WebDavs,
            host: "dav.example.com".into(),
            port: 443,
            username: "api".into(),
            auth: AuthMethod::BearerToken("tok-secret-123".into()),
            ..Default::default()
        };
        let bearer_entry = SiteEntry::from_config(&bearer_cfg, "", &vault).unwrap();
        assert_eq!(bearer_entry.auth_kind, StoredAuthKind::BearerToken);
        match bearer_entry.to_session_config(&vault).unwrap().auth {
            AuthMethod::BearerToken(t) => assert_eq!(t, "tok-secret-123"),
            other => panic!("expected BearerToken, got {other:?}"),
        }

        // Anonymous with non-empty username roundtrip
        let anon_cfg = SessionConfig {
            name: "Anon FTP".into(),
            protocol: Protocol::Ftp,
            host: "ftp.example.com".into(),
            port: 21,
            username: "anonymous".into(),
            auth: AuthMethod::Anonymous,
            ..Default::default()
        };
        let anon_entry = SiteEntry::from_config(&anon_cfg, "", &vault).unwrap();
        assert_eq!(anon_entry.auth_kind, StoredAuthKind::Anonymous);
        assert!(matches!(
            anon_entry.to_session_config(&vault).unwrap().auth,
            AuthMethod::Anonymous
        ));

        // S3 AwsCredentials with session_token roundtrip + S3 Password mapping
        let s3_cfg = SessionConfig {
            name: "STS S3".into(),
            protocol: Protocol::S3,
            host: "s3.amazonaws.com".into(),
            port: 443,
            username: "AKIA123".into(),
            auth: AuthMethod::AwsCredentials {
                access_key: "AKIA123".into(),
                secret_key: "S3SecretKey!".into(),
                session_token: Some("StsSessionTok!".into()),
            },
            ..Default::default()
        };
        let s3_entry = SiteEntry::from_config(&s3_cfg, "Cloud", &vault).unwrap();
        let s3_json = serde_json::to_string(&s3_entry).unwrap();
        assert!(!s3_json.contains("S3SecretKey!"));
        assert!(!s3_json.contains("StsSessionTok!"));
        match s3_entry.to_session_config(&vault).unwrap().auth {
            AuthMethod::AwsCredentials {
                access_key,
                secret_key,
                session_token,
            } => {
                assert_eq!(access_key, "AKIA123");
                assert_eq!(secret_key, "S3SecretKey!");
                assert_eq!(session_token.as_deref(), Some("StsSessionTok!"));
            }
            other => panic!("expected AwsCredentials, got {other:?}"),
        }

        let s3_pw_cfg = SessionConfig {
            name: "S3 Pw".into(),
            protocol: Protocol::S3,
            host: "s3.amazonaws.com".into(),
            port: 443,
            username: "AKIAPW".into(),
            auth: AuthMethod::Password("MappedSecret!".into()),
            ..Default::default()
        };
        let s3_pw_entry = SiteEntry::from_config(&s3_pw_cfg, "", &vault).unwrap();
        assert_eq!(s3_pw_entry.auth_kind, StoredAuthKind::AwsCredentials);
        match s3_pw_entry.to_session_config(&vault).unwrap().auth {
            AuthMethod::AwsCredentials {
                access_key,
                secret_key,
                ..
            } => {
                assert_eq!(access_key, "AKIAPW");
                assert_eq!(secret_key, "MappedSecret!");
            }
            other => panic!("expected AwsCredentials, got {other:?}"),
        }

        // Tunnel BearerToken & import_json plaintext injection sanitization
        let mut injected = bearer_entry;
        injected.proxy = ProxyConfig::HttpConnect {
            host: "proxy.local".into(),
            port: 8080,
            username: Some("u".into()),
            password: Some("InjectedPlainProxy!".into()),
        };
        injected.ssh_tunnel = Some(SshTunnelConfig {
            enabled: true,
            host: "jump.local".into(),
            port: 22,
            username: "j".into(),
            auth: AuthMethod::BearerToken("InjectedPlainTunnel!".into()),
        });
        let injected_json = serde_json::to_string(&vec![injected]).unwrap();
        let store_path = dir.path().join("sanitized.json");
        let mut store = SiteStore::load(&store_path).unwrap();
        store.import_json(&injected_json).unwrap();
        store.save().unwrap();
        let on_disk = std::fs::read_to_string(&store_path).unwrap();
        assert!(!on_disk.contains("InjectedPlainProxy!"));
        assert!(!on_disk.contains("InjectedPlainTunnel!"));
    }

    #[test]
    fn site_store_workspaces_shared_items_and_template_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites_ws.json");
        let mut store = SiteStore::load(&path).unwrap();

        let ws_id = Uuid::new_v4();
        let ws = WorkspaceEntry {
            id: ws_id,
            name: "Deploy Stack".into(),
            folder: r"\Prod\Core\".into(),
            tabs: vec![
                WorkspaceTabEntry {
                    needs_route: false,
                    site_id: Some(Uuid::new_v4()),
                    site_name: "Web01".into(),
                    session_url: Some("sftp://deploy@10.0.0.10/var/www".into()),
                    local_dir: Some(r"C:\work\web".into()),
                    remote_dir: Some("/var/www".into()),
                },
                WorkspaceTabEntry {
                    needs_route: false,
                    site_id: None,
                    site_name: "Logs".into(),
                    session_url: None,
                    local_dir: None,
                    remote_dir: Some("/var/log".into()),
                },
            ],
            created_at: Utc::now(),
        };
        store.upsert_workspace(ws);
        assert_eq!(store.workspaces().len(), 1);
        assert_eq!(store.find_workspace_by_id(ws_id).unwrap().folder, "Prod/Core");

        // Second workspace to test rename duplicate guard
        let ws2_id = Uuid::new_v4();
        store.upsert_workspace(WorkspaceEntry {
            id: ws2_id,
            name: "Other Stack".into(),
            folder: "Prod/Core".into(),
            tabs: Vec::new(),
            created_at: Utc::now(),
        });
        assert!(store.rename_workspace(ws_id, "   ").is_err());
        assert!(matches!(
            store.rename_workspace(ws_id, "other stack"),
            Err(StorageError::DuplicateSite(_))
        ));
        assert!(store.rename_workspace(Uuid::new_v4(), "Missing").is_err());
        store.rename_workspace(ws_id, "Deploy Primary").unwrap();
        assert_eq!(
            store.find_workspace_by_id(ws_id).unwrap().name,
            "Deploy Primary"
        );

        // Shared bookmarks & shared location profiles & default template
        store.add_shared_bookmark("/var/www".into());
        store.add_shared_bookmark("/var/www".into());
        store.add_shared_bookmark("   ".into());
        store.add_shared_bookmark("/etc/nginx".into());
        assert_eq!(store.shared_bookmarks(), &["/var/www", "/etc/nginx"]);
        assert!(store.remove_shared_bookmark(0));
        assert!(!store.remove_shared_bookmark(99));
        assert_eq!(store.shared_bookmarks(), &["/etc/nginx"]);

        store.add_shared_location_profile(LocationProfile {
            name: "Shared Web".into(),
            local_dir: r"C:\src".into(),
            remote_dir: "/srv/www".into(),
        });
        store.add_shared_location_profile(LocationProfile {
            name: "shared web".into(),
            local_dir: r"C:\src2".into(),
            remote_dir: "/srv/www2".into(),
        });
        assert_eq!(store.shared_location_profiles().len(), 1);
        assert_eq!(store.shared_location_profiles()[0].remote_dir, "/srv/www2");

        let tpl = SessionConfig {
            name: "Default".into(),
            protocol: Protocol::Sftp,
            ssh_compression: true,
            ssh_agent_forwarding: true,
            color_hex: Some("#2563EB".into()),
            ..Default::default()
        };
        store.set_default_site_template(Some(tpl));
        store.save().unwrap();

        let mut reloaded = SiteStore::load(&path).unwrap();
        assert_eq!(reloaded.workspaces().len(), 2);
        assert_eq!(
            reloaded.find_workspace_by_id(ws_id).unwrap().name,
            "Deploy Primary"
        );
        assert_eq!(reloaded.shared_bookmarks(), &["/etc/nginx"]);
        assert_eq!(reloaded.shared_location_profiles().len(), 1);
        let reloaded_tpl = reloaded.default_site_template().expect("template saved");
        assert!(reloaded_tpl.ssh_compression);
        assert!(reloaded_tpl.ssh_agent_forwarding);
        assert_eq!(reloaded_tpl.color_hex.as_deref(), Some("#2563EB"));

        assert!(reloaded.remove_workspace(ws_id));
        assert!(!reloaded.remove_workspace(ws_id));
        assert!(reloaded.remove_shared_location_profile(0));
        assert!(!reloaded.remove_shared_location_profile(0));
    }

    #[test]
    #[allow(deprecated)]
    fn site_store_master_password_verify_and_transactional_reencryption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites_master.json");
        let old_vault = Vault::from_master_password("initial-machine-secret");

        let cfg_pw = SessionConfig {
            name: "SSH+Proxy+Tunnel".into(),
            protocol: Protocol::Sftp,
            host: "10.1.2.3".into(),
            port: 22,
            username: "admin".into(),
            auth: AuthMethod::Password("SitePw!123".into()),
            proxy: ProxyConfig::Socks5 {
                host: "127.0.0.1".into(),
                port: 1080,
                username: Some("pu".into()),
                password: Some("ProxyPw!456".into()),
            },
            ssh_tunnel: Some(SshTunnelConfig {
                enabled: true,
                host: "bastion.local".into(),
                port: 2222,
                username: "jump".into(),
                auth: AuthMethod::Password("TunnelPw!789".into()),
            }),
            color_hex: Some("#DC2626".into()),
            sftp_server_cmd: Some("sudo /usr/lib/openssh/sftp-server".into()),
            scp_shell: Some("/bin/bash".into()),
            ssh_compression: true,
            ssh_agent_forwarding: true,
            ftp_post_login_cmds: vec!["SITE UMASK 002".into()],
            sync_browsing_on_connect: true,
            remember_last_dir: true,
            aws_profile: Some("prod-admin".into()),
            ..Default::default()
        };
        let cfg_key = SessionConfig {
            name: "KeySite".into(),
            protocol: Protocol::Sftp,
            host: "10.1.2.4".into(),
            port: 22,
            username: "ops".into(),
            auth: AuthMethod::PrivateKey {
                path: PathBuf::from("/keys/id_ed25519"),
                passphrase: Some("KeyPass!111".into()),
            },
            ..Default::default()
        };
        let cfg_s3 = SessionConfig {
            name: "S3Site".into(),
            protocol: Protocol::S3,
            host: "s3.amazonaws.com".into(),
            port: 443,
            username: "AKIA001".into(),
            auth: AuthMethod::AwsCredentials {
                access_key: "AKIA001".into(),
                secret_key: "S3Sec!222".into(),
                session_token: Some("S3Tok!333".into()),
            },
            ..Default::default()
        };

        let mut store = SiteStore::load(&path).unwrap();
        store
            .upsert(SiteEntry::from_config(&cfg_pw, "Prod", &old_vault).unwrap())
            .unwrap();
        store
            .upsert(SiteEntry::from_config(&cfg_key, "Prod", &old_vault).unwrap())
            .unwrap();
        store
            .upsert(SiteEntry::from_config(&cfg_s3, "Cloud", &old_vault).unwrap())
            .unwrap();
        assert!(!store.has_master_password());
        assert!(!store.verify_master_password("anything"));

        // Failed re-encryption with wrong old_vault must leave store completely untouched
        let wrong_old = Vault::from_master_password("wrong-old-secret");
        let master_vault = Vault::from_master_password("MyStrongMaster#2026");
        assert!(store
            .reencrypt_all_secrets(&wrong_old, &master_vault, true)
            .is_err());
        assert!(!store.has_master_password());
        // Original secrets still decrypt with old_vault
        match store
            .find_by_name("SSH+Proxy+Tunnel")
            .unwrap()
            .to_session_config(&old_vault)
            .unwrap()
            .auth
        {
            AuthMethod::Password(pw) => assert_eq!(pw, "SitePw!123"),
            other => panic!("expected Password, got {other:?}"),
        }

        // Successful transactional re-encryption enabling master password
        store
            .reencrypt_all_secrets(&old_vault, &master_vault, true)
            .unwrap();
        assert!(store.has_master_password());
        assert!(store.verify_master_password("MyStrongMaster#2026"));
        assert!(!store.verify_master_password("wrong-master"));
        store.save().unwrap();

        let mut reloaded = SiteStore::load(&path).unwrap();
        assert!(reloaded.has_master_password());
        assert!(reloaded.verify_master_password("MyStrongMaster#2026"));

        let restored_pw = reloaded
            .find_by_name("SSH+Proxy+Tunnel")
            .unwrap()
            .to_session_config(&master_vault)
            .unwrap();
        assert_eq!(restored_pw.color_hex.as_deref(), Some("#DC2626"));
        assert_eq!(
            restored_pw.sftp_server_cmd.as_deref(),
            Some("sudo /usr/lib/openssh/sftp-server")
        );
        assert_eq!(restored_pw.scp_shell.as_deref(), Some("/bin/bash"));
        assert!(restored_pw.ssh_compression);
        assert!(restored_pw.ssh_agent_forwarding);
        assert_eq!(restored_pw.ftp_post_login_cmds, vec!["SITE UMASK 002"]);
        assert!(restored_pw.sync_browsing_on_connect);
        assert!(restored_pw.remember_last_dir);
        assert_eq!(restored_pw.aws_profile.as_deref(), Some("prod-admin"));
        match restored_pw.auth {
            AuthMethod::Password(pw) => assert_eq!(pw, "SitePw!123"),
            other => panic!("expected Password, got {other:?}"),
        }
        match restored_pw.proxy {
            ProxyConfig::Socks5 { password, .. } => {
                assert_eq!(password.as_deref(), Some("ProxyPw!456"));
            }
            other => panic!("expected Socks5, got {other:?}"),
        }
        match restored_pw.ssh_tunnel.unwrap().auth {
            AuthMethod::Password(pw) => assert_eq!(pw, "TunnelPw!789"),
            other => panic!("expected tunnel password, got {other:?}"),
        }
        match reloaded
            .find_by_name("KeySite")
            .unwrap()
            .to_session_config(&master_vault)
            .unwrap()
            .auth
        {
            AuthMethod::PrivateKey { passphrase, .. } => {
                assert_eq!(passphrase.as_deref(), Some("KeyPass!111"));
            }
            other => panic!("expected PrivateKey, got {other:?}"),
        }
        match reloaded
            .find_by_name("S3Site")
            .unwrap()
            .to_session_config(&master_vault)
            .unwrap()
            .auth
        {
            AuthMethod::AwsCredentials {
                secret_key,
                session_token,
                ..
            } => {
                assert_eq!(secret_key, "S3Sec!222");
                assert_eq!(session_token.as_deref(), Some("S3Tok!333"));
            }
            other => panic!("expected AwsCredentials, got {other:?}"),
        }

        // Disabling master password clears verifier and re-encrypts back to old_vault
        reloaded
            .reencrypt_all_secrets(&master_vault, &old_vault, false)
            .unwrap();
        assert!(!reloaded.has_master_password());
        assert!(!reloaded.verify_master_password("MyStrongMaster#2026"));
    }

    #[test]
    fn full_config_backup_export_and_parse_sanitizes_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::from_master_password("backup-test-key");
        let mut store = SiteStore::load(dir.path().join("backup_store.json")).unwrap();

        let cfg = SessionConfig {
            name: "BackedUp".into(),
            protocol: Protocol::Sftp,
            host: "backup.example.com".into(),
            port: 22,
            username: "ops".into(),
            auth: AuthMethod::Password("SecretPw!".into()),
            ..Default::default()
        };
        let mut entry = SiteEntry::from_config(&cfg, "Infra", &vault).unwrap();
        // Simulate an in-memory plaintext proxy secret to verify export sanitization
        entry.proxy = ProxyConfig::HttpConnect {
            host: "proxy.local".into(),
            port: 8080,
            username: Some("u".into()),
            password: Some("PlainProxyLeak!".into()),
        };
        store.upsert(entry).unwrap();
        store.upsert_workspace(WorkspaceEntry {
            id: Uuid::new_v4(),
            name: "Ops WS".into(),
            folder: "Infra".into(),
            tabs: vec![WorkspaceTabEntry {
                needs_route: false,
                site_id: None,
                site_name: "BackedUp".into(),
                session_url: None,
                local_dir: None,
                remote_dir: Some("/srv".into()),
            }],
            created_at: Utc::now(),
        });
        store.add_shared_bookmark("/srv".into());
        store.add_shared_location_profile(LocationProfile {
            name: "Srv".into(),
            local_dir: "/tmp".into(),
            remote_dir: "/srv".into(),
        });

        let cmds = rscp_core::default_winscp_custom_commands();
        let prefs = serde_json::json!({ "theme": "dark", "confirm_delete": true });
        let json = store
            .export_backup(
                &vault,
                crate::exchange::ExportSecrets::Password("export"),
                &cmds,
                Some(prefs.clone()),
            )
            .unwrap()
            .json;
        assert!(!json.contains("PlainProxyLeak!"));
        assert!(!json.contains("SecretPw!"));

        let parsed = SiteStore::parse_full_backup_json(&json).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.sites.len(), 1);
        assert_eq!(parsed.workspaces.len(), 1);
        assert_eq!(parsed.shared_bookmarks, vec!["/srv"]);
        assert_eq!(parsed.shared_location_profiles.len(), 1);
        assert_eq!(parsed.custom_commands.len(), cmds.len());
        assert_eq!(parsed.preferences, Some(prefs));
    }

    fn machine() -> Vault {
        Vault::from_master_password("synthetic machine key")
    }

    /// The public functions with a synthetic machine key instead of the one of this computer.
    fn unlock(store: &mut SiteStore, vault: &mut Vault, password: &str) -> StorageResult<SecretReport> {
        store.unlock_vault_and(vault, password, Some(machine()))
    }

    fn set_master(
        store: &mut SiteStore,
        vault: &mut Vault,
        current: &str,
        new: &str,
    ) -> StorageResult<SecretReport> {
        let new = Vault::from_master_password_and(new, Some(&machine()));
        store.replace_key(vault, current, Some(machine()), new, true)
    }

    fn remove_master(
        store: &mut SiteStore,
        vault: &mut Vault,
        current: &str,
    ) -> StorageResult<SecretReport> {
        store.replace_key(vault, current, None, machine(), false)
    }

    /// Site on the host `<name>.local`, without a stored secret when `password` is empty.
    fn simple_site(name: &str, password: &str, vault: &Vault) -> SiteEntry {
        let cfg = SessionConfig {
            name: name.into(),
            host: format!("{name}.local"),
            username: "joe".into(),
            auth: AuthMethod::Password(password.into()),
            ..Default::default()
        };
        SiteEntry::from_config(&cfg, "", vault).unwrap()
    }

    fn names(store: &SiteStore) -> Vec<&str> {
        let mut names: Vec<&str> = store.list().iter().map(|s| s.name.as_str()).collect();
        names.sort_unstable();
        names
    }

    /// Password under the key of `vault` itself, not under the one it only falls back to.
    fn own_password(store: &SiteStore, name: &str, vault: &Vault) -> String {
        let site = store.find_by_name(name).unwrap();
        vault.decrypt_own(site.encrypted_password.as_ref().unwrap()).unwrap().to_string()
    }

    #[test]
    fn two_windows_keep_the_changes_of_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let locked = Vault::new_locked();
        let mut store = SiteStore::load(&path).unwrap();
        for name in ["one", "two", "three"] {
            store.upsert(simple_site(name, "", &locked)).unwrap();
        }
        store.save().unwrap();

        let mut first = SiteStore::load(&path).unwrap();
        let mut second = SiteStore::load(&path).unwrap();
        let one = first.find_by_name("one").unwrap().id;
        first.upsert(simple_site("first", "", &locked)).unwrap();
        assert!(first.rename_site(one, "renamed".into()));
        assert!(first.move_site_to_folder(one, "Work".into()));
        first.remove_by_name("two").unwrap();
        first.add_shared_bookmark("/first".into());
        first.save().unwrap();

        second.upsert(simple_site("second", "", &locked)).unwrap();
        // Closing a tab stores the directory in the site as it is known here.
        let mut stale = second.find_by_name("one").unwrap().clone();
        stale.initial_remote_dir = Some("/srv".into());
        second.upsert(stale).unwrap();
        assert!(second.add_bookmark(one, "/second".into()));
        second.add_shared_bookmark("/second".into());
        second.save().unwrap();

        // Saving without any change must not bring anything back either.
        first.save().unwrap();
        for store in [&first, &second, &SiteStore::load(&path).unwrap()] {
            assert_eq!(names(store), ["first", "renamed", "second", "three"]);
            let site = store.find_by_name("Work/renamed").unwrap();
            assert_eq!(site.id, one);
            assert_eq!(site.initial_remote_dir.as_deref(), Some("/srv"));
            assert_eq!(site.bookmarks, ["/second"]);
            assert_eq!(store.shared_bookmarks(), ["/first", "/second"]);
        }
    }

    #[test]
    fn conflicting_changes_of_two_windows_lose_no_site() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let locked = Vault::new_locked();
        let mut store = SiteStore::load(&path).unwrap();
        for name in ["both", "edited-here", "edited-there"] {
            store.upsert(simple_site(name, "", &locked)).unwrap();
        }
        store.save().unwrap();

        let mut first = SiteStore::load(&path).unwrap();
        let mut second = SiteStore::load(&path).unwrap();
        let set_host = |store: &mut SiteStore, name: &str, host: &str| {
            let mut site = store.find_by_name(name).unwrap().clone();
            site.host = host.into();
            store.upsert(site).unwrap();
        };
        set_host(&mut first, "both", "first.local");
        set_host(&mut first, "edited-there", "new.local");
        first.remove_by_name("edited-here").unwrap();
        first.upsert(simple_site("same name", "", &locked)).unwrap();
        first.save().unwrap();

        set_host(&mut second, "both", "second.local");
        set_host(&mut second, "edited-here", "new.local");
        second.remove_by_name("edited-there").unwrap();
        second.upsert(simple_site("same name", "", &locked)).unwrap();
        second.save().unwrap();

        let store = SiteStore::load(&path).unwrap();
        assert_eq!(
            names(&store),
            ["both", "edited-here", "edited-there", "same name", "same name (2)"]
        );
        assert_eq!(store.find_by_name("both").unwrap().host, "second.local");
        assert_eq!(store.find_by_name("edited-here").unwrap().host, "new.local");
        assert_eq!(store.find_by_name("edited-there").unwrap().host, "new.local");
    }

    #[test]
    fn last_file_of_the_old_version_and_damaged_files_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let backup = dir.path().join("sites.json.before-0.1.1");
        let locked = Vault::new_locked();

        // A file that never was an old one needs no copy.
        let mut store = SiteStore::load(&path).unwrap();
        store.upsert(simple_site("one", "", &locked)).unwrap();
        store.save().unwrap();
        store.save().unwrap();
        assert!(!backup.exists());

        let write_old = |store: &SiteStore| {
            let old = serde_json::json!({ "version": 1, "sites": store.list() }).to_string();
            std::fs::write(&path, &old).unwrap();
            old
        };
        let old = write_old(&store);
        let mut store = SiteStore::load(&path).unwrap();
        assert!(!backup.exists());
        store.upsert(simple_site("two", "", &locked)).unwrap();
        store.save().unwrap();
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), old);

        // The old version may write once more; the first copy stays.
        write_old(&store);
        store.save().unwrap();
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), old);

        std::fs::write(&path, "{ damaged").unwrap();
        assert!(SiteStore::load(&path).is_err());
        store.upsert(simple_site("three", "", &locked)).unwrap();
        store.save().unwrap();
        assert_eq!(names(&SiteStore::load(&path).unwrap()), ["one", "three", "two"]);
        let copy = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.to_string_lossy().contains("sites.json.damaged-"))
            .unwrap();
        assert_eq!(std::fs::read_to_string(copy).unwrap(), "{ damaged");
    }

    #[test]
    fn unreadable_file_gives_an_empty_store_on_the_same_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let locked = Vault::new_locked();
        assert!(SiteStore::load_or_empty(&path).1.is_none());

        std::fs::write(&path, "{ damaged").unwrap();
        let (mut store, error) = SiteStore::load_or_empty(&path);
        assert!(store.list().is_empty());
        assert_eq!(store.path(), path);
        let error = error.unwrap();
        assert!(error.to_string().contains(path.to_str().unwrap()), "{error}");
        assert!(matches!(error, StorageError::Unreadable { path: named, .. } if named == path));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ damaged");
        assert!(damaged_copies(&path).is_empty());

        store.upsert(simple_site("one", "", &locked)).unwrap();
        store.save().unwrap();
        assert_eq!(damaged_copies(&path), ["{ damaged"]);
        let (store, error) = SiteStore::load_or_empty(&path);
        assert!(error.is_none());
        assert_eq!(names(&store), ["one"]);

        // The error tells the place, but does not quote what is there.
        std::fs::write(&path, "{\n\"sites\": [{\"encrypted_password\": \"typed-in\"}]}").unwrap();
        let error = SiteStore::load(&path).err().unwrap().to_string();
        assert!(error.contains("line 2") && !error.contains("typed-in"), "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn file_in_use_is_not_replaced_by_an_empty_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let locked = Vault::new_locked();
        let mut store = SiteStore::load(&path).unwrap();
        store.upsert(simple_site("one", "", &locked)).unwrap();
        store.save().unwrap();
        let content = std::fs::read(&path).unwrap();

        let other_program = lock_out_others(&path);
        let (mut store, error) = SiteStore::load_or_empty(&path);
        assert!(matches!(error, Some(StorageError::Unreadable { .. })));
        store.upsert(simple_site("two", "", &locked)).unwrap();
        assert!(store.save().is_err());
        assert!(store.reload().is_err());
        assert_eq!(names(&store), ["two"]);
        drop(other_program);

        assert_eq!(std::fs::read(&path).unwrap(), content);
        assert!(damaged_copies(&path).is_empty());
        store.reload().unwrap();
        assert_eq!(names(&store), ["one", "two"]);
        store.save().unwrap();
        assert_eq!(names(&SiteStore::load(&path).unwrap()), ["one", "two"]);
    }

    #[test]
    fn master_password_changed_by_another_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let mut store = SiteStore::load(&path).unwrap();
        store.upsert(simple_site("one", "p1", &machine())).unwrap();
        store.save().unwrap();

        let (mut first, mut first_vault) = (SiteStore::load(&path).unwrap(), machine());
        let (mut second, mut second_vault) = (SiteStore::load(&path).unwrap(), machine());
        set_master(&mut first, &mut first_vault, "", "m1").unwrap();

        // Changes without secrets can be saved, new secrets under the old key cannot.
        let one = second.find_by_name("one").unwrap().id;
        assert!(second.add_bookmark(one, "/srv".into()));
        second.save().unwrap();
        assert!(second.vault_outdated());
        second.upsert(simple_site("two", "p2", &second_vault)).unwrap();
        assert!(matches!(second.save(), Err(StorageError::MasterPasswordChanged)));
        assert!(second.has_master_password());
        assert_eq!(names(&second), ["one", "two"]);
        assert_eq!(names(&SiteStore::load(&path).unwrap()), ["one"]);

        assert!(matches!(
            unlock(&mut second, &mut second_vault, "typo"),
            Err(StorageError::WrongMasterPassword)
        ));
        let report = unlock(&mut second, &mut second_vault, "m1").unwrap();
        assert_eq!(report.reencrypted, 1);
        assert!(report.unreadable_sites.is_empty() && report.save_error.is_none());
        assert!(!second.vault_outdated());
        let saved = SiteStore::load(&path).unwrap();
        assert_eq!(own_password(&saved, "one", &second_vault), "p1");
        assert_eq!(own_password(&saved, "two", &second_vault), "p2");
        assert_eq!(saved.find_by_name("one").unwrap().bookmarks, ["/srv"]);

        // Removed: any password will do, the vault gets the machine key.
        first.reload().unwrap();
        remove_master(&mut first, &mut first_vault, "m1").unwrap();
        second.upsert(simple_site("three", "p3", &second_vault)).unwrap();
        assert!(matches!(second.save(), Err(StorageError::MasterPasswordChanged)));
        assert!(!second.has_master_password());
        unlock(&mut second, &mut second_vault, "").unwrap();
        let saved = SiteStore::load(&path).unwrap();
        for (name, password) in [("one", "p1"), ("two", "p2"), ("three", "p3")] {
            assert_eq!(own_password(&saved, name, &machine()), password);
            assert_eq!(own_password(&second, name, &second_vault), password);
        }
    }

    #[test]
    fn unlocking_needs_the_master_password_of_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = SiteStore::load(dir.path().join("sites.json")).unwrap();
        store.upsert(simple_site("one", "p1", &machine())).unwrap();
        let mut vault = machine();
        for password in ["", "anything"] {
            assert!(matches!(
                unlock(&mut store, &mut vault, password),
                Err(StorageError::NoMasterPassword)
            ));
        }
        assert_eq!(own_password(&store, "one", &vault), "p1");
        assert!(matches!(
            remove_master(&mut store, &mut vault, "anything"),
            Err(StorageError::NoMasterPassword)
        ));

        // Secrets that got behind such a string in the old version can be rescued with it.
        let lost = simple_site("lost", "p2", &Vault::from_master_password("anything"));
        store.upsert(lost).unwrap();
        assert!(matches!(
            store.recover_secrets(&vault, "wrong"),
            Err(StorageError::WrongMasterPassword)
        ));
        let form = store.find_by_name("lost").unwrap().clone();
        assert_eq!(store.recover_secrets(&vault, "anything").unwrap().reencrypted, 1);
        store.upsert(form).unwrap();
        assert_eq!(own_password(&store, "lost", &vault), "p2");
    }

    #[test]
    fn secrets_under_two_keys_are_unified_and_a_damaged_one_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let master = Vault::from_master_password("m1");
        let mut broken = simple_site("broken", "p3", &master);
        broken.encrypted_password.as_mut().unwrap().ciphertext_b64 = "AAAA".into();
        let damaged = broken.encrypted_password.clone();
        // As written by version 0.1.0.
        let old = serde_json::json!({
            "version": 1,
            "sites": [simple_site("good", "p1", &master), simple_site("mixed", "p2", &machine()), broken],
            "master_password_verifier": master.verifier().unwrap(),
        });
        std::fs::write(&path, old.to_string()).unwrap();

        let mut store = SiteStore::load(&path).unwrap();
        let mut vault = store.initial_vault();
        assert!(!vault.is_unlocked());
        // Editing a site keeps its secret while the vault is locked, a new secret needs it unlocked.
        let mixed = store.find_by_name("mixed").unwrap().clone();
        let (mut cfg, stale) = mixed.to_session_config_partial(&vault);
        cfg.note = "edited".into();
        let mut edited = SiteEntry::from_config_keeping(&cfg, "", &vault, &stale).unwrap();
        edited.id = mixed.id;
        store.upsert(edited.clone()).unwrap();
        store.save().unwrap();
        cfg.auth = AuthMethod::Password("new".into());
        assert!(matches!(
            SiteEntry::from_config_keeping(&cfg, "", &vault, &stale),
            Err(StorageError::VaultLocked)
        ));

        let report = unlock(&mut store, &mut vault, "m1").unwrap();
        assert_eq!((report.reencrypted, report.unreadable_sites), (1, vec!["broken".into()]));
        // A form opened before the unlocking still has the old secret.
        edited.note = "edited again".into();
        store.upsert(edited).unwrap();
        store.save().unwrap();
        let saved = SiteStore::load(&path).unwrap();
        assert_eq!(own_password(&saved, "good", &master), "p1");
        assert_eq!(own_password(&saved, "mixed", &master), "p2");
        assert_eq!(saved.find_by_name("mixed").unwrap().note, "edited again");

        // Works without unlocking before, too.
        let mut locked = Vault::new_locked();
        assert!(matches!(
            set_master(&mut store, &mut locked, "typo", "m2"),
            Err(StorageError::WrongMasterPassword)
        ));
        let report = set_master(&mut store, &mut locked, "m1", "m2").unwrap();
        assert_eq!((report.reencrypted, report.unreadable_sites), (2, vec!["broken".into()]));
        assert_eq!(own_password(&store, "mixed", &locked), "p2");
        remove_master(&mut store, &mut locked, "m2").unwrap();
        let saved = SiteStore::load(&path).unwrap();
        assert!(!saved.has_master_password());
        assert_eq!(own_password(&saved, "good", &machine()), "p1");
        assert_eq!(saved.find_by_name("broken").unwrap().encrypted_password, damaged);
    }

    /// Site with something in every place for a secret, without the time that a real key takes.
    fn site_with_blobs(name: &str, secret: &str) -> SiteEntry {
        let mut site = simple_site(name, "", &Vault::new_locked());
        set_blobs(&mut site, secret);
        site
    }

    fn set_blobs(site: &mut SiteEntry, secret: &str) {
        for (i, slot) in site.secrets_mut().into_iter().enumerate() {
            *slot = Some(EncryptedBlob {
                version: 1,
                salt_b64: "salt".into(),
                nonce_b64: "nonce".into(),
                ciphertext_b64: format!("{secret}-{i}"),
            });
        }
    }

    fn assert_blobs(store: &SiteStore, id: Uuid, secret: &str) {
        let site = store.list().iter().find(|s| s.id == id).unwrap();
        let mut expected = site.clone();
        set_blobs(&mut expected, secret);
        assert!(site.secrets().eq(expected.secrets()), "{}: {:?}", site.name, site.secrets().next());
    }

    #[test]
    fn a_password_changed_in_another_window_stays_out_of_the_duplicate() {
        for change_the_copy in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("sites.json");
            let mut here = SiteStore::load(&path).unwrap();
            here.upsert(site_with_blobs("web", "old")).unwrap();
            let web = here.list()[0].id;
            let copy = here.duplicate_site(web).unwrap().id;
            here.save().unwrap();
            let forms = here.list().to_vec();
            let (changed, other) = if change_the_copy { (copy, web) } else { (web, copy) };

            let mut there = SiteStore::load(&path).unwrap();
            let mut change_there = |secret: &str| {
                there.reload().unwrap();
                let mut site = there.list().iter().find(|s| s.id == changed).unwrap().clone();
                set_blobs(&mut site, secret);
                there.upsert(site).unwrap();
                there.save().unwrap();
            };
            change_there("new");
            here.reload().unwrap();
            // Closing a tab stores the directory in the site as it is in the list.
            let mut site = here.list().iter().find(|s| s.id == other).unwrap().clone();
            site.initial_remote_dir = Some("/srv".into());
            here.upsert(site).unwrap();
            here.save().unwrap();
            for store in [&here, &SiteStore::load(&path).unwrap()] {
                assert_blobs(store, changed, "new");
                assert_blobs(store, other, "old");
            }

            // Both are still open in a form, and the other window saves before this one.
            change_there("newer");
            for form in forms {
                here.upsert(form).unwrap();
            }
            here.save().unwrap();
            here.upsert(site_with_blobs("another", "old")).unwrap();
            for store in [&here, &SiteStore::load(&path).unwrap()] {
                assert_blobs(store, changed, "newer");
                assert_blobs(store, other, "old");
            }
            assert_blobs(&here, here.find_by_name("another").unwrap().id, "old");
        }
    }

    #[test]
    fn duplicates_keep_their_own_password_under_a_new_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let mut here = SiteStore::load(&path).unwrap();
        here.upsert(simple_site("web", "p1", &machine())).unwrap();
        let web = here.list()[0].clone();
        let copy = here.duplicate_site(web.id).unwrap();
        let mut vault = machine();
        set_master(&mut here, &mut vault, "", "m1").unwrap();

        let mut there = SiteStore::load(&path).unwrap();
        let changed = SiteEntry {
            encrypted_password: Some(vault.encrypt("p2").unwrap()),
            ..there.find_by_name(&copy.name).unwrap().clone()
        };
        there.upsert(changed).unwrap();
        there.save().unwrap();
        here.reload().unwrap();

        // All of these are from forms that were opened before there was a Master Password.
        let new = SiteEntry {
            id: Uuid::new_v4(),
            name: "new".into(),
            ..web.clone()
        };
        let name = copy.name.clone();
        for form in [web, copy, new] {
            here.upsert(form).unwrap();
        }
        assert_eq!(own_password(&here, "web", &vault), "p1");
        assert_eq!(own_password(&here, &name, &vault), "p2");
        assert_eq!(own_password(&here, "new", &vault), "p1");
    }

    #[test]
    fn a_file_that_was_put_back_does_not_confuse_the_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let mut store = SiteStore::load(&path).unwrap();
        store.upsert(simple_site("web", "p1", &machine())).unwrap();
        store.save().unwrap();
        let old = std::fs::read(&path).unwrap();
        let form = store.list()[0].clone();
        set_master(&mut store, &mut machine(), "", "m1").unwrap();
        let newer_form = store.list()[0].clone();

        std::fs::write(&path, old).unwrap();
        store.reload().unwrap();
        for form in [form.clone(), newer_form] {
            store.upsert(form).unwrap();
        }
        assert_eq!(store.list()[0].encrypted_password, form.encrypted_password);
    }

    #[test]
    fn setting_a_master_password_protects_the_copies_of_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let site = simple_site("web", "p1", &machine());
        let readable = site.encrypted_password.clone().unwrap().ciphertext_b64;
        let old = SiteFile {
            version: 1,
            sites: vec![site],
            shared_bookmarks: vec!["/kept".into()],
            ..Default::default()
        };
        let old = serde_json::to_string_pretty(&old).unwrap();
        std::fs::write(&path, &old).unwrap();
        let file = |name: &str, text: &str| {
            let file = dir.path().join(format!("sites.json.{name}"));
            std::fs::write(&file, text).unwrap();
            file
        };
        let cut_off = file("damaged-1", &old[..old.rfind("/kept").unwrap()]);
        let broken = file("damaged-2", &old.replace("\"ciphertext_b64\": \"", "\"ciphertext_b64\": "));
        let foreign = file("bak", &old);

        let mut store = SiteStore::load(&path).unwrap();
        #[allow(unused_mut)]
        let mut expected = vec![broken];
        #[cfg(windows)]
        let _in_use = {
            use std::os::windows::fs::OpenOptionsExt;
            let locked = file("damaged-3", &old);
            let handle = std::fs::OpenOptions::new().read(true).share_mode(0).open(&locked).unwrap();
            expected.push(locked);
            handle
        };
        // This is the first change of the file, so the copy of the old version is made here.
        let mut vault = machine();
        let report = set_master(&mut store, &mut vault, "", "m1").unwrap();
        assert_eq!((report.reencrypted, report.unreadable_sites.len()), (1, 0));
        let unprotected: Vec<PathBuf> =
            report.unprotected_copies.into_iter().map(|(path, _)| path).collect();
        assert_eq!(unprotected, expected);

        let store = SiteStore::load(&path).unwrap();
        assert_eq!(own_password(&store, "web", &vault), "p1");
        let backup = SiteStore::load(dir.path().join("sites.json.before-0.1.1")).unwrap();
        assert_eq!(backup.master_password_verifier, store.master_password_verifier);
        assert_eq!(backup.list()[0].encrypted_password, store.list()[0].encrypted_password);
        assert_eq!(backup.shared_bookmarks(), ["/kept"]);
        let cut_off = std::fs::read_to_string(cut_off).unwrap();
        let new = &store.list()[0].encrypted_password.as_ref().unwrap().ciphertext_b64;
        assert!(cut_off.contains(new.as_str()) && !cut_off.contains(&readable));
        // Not made by the program.
        assert_eq!(std::fs::read_to_string(foreign).unwrap(), old);
    }

    #[test]
    fn copies_follow_when_the_master_password_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let master = Vault::from_master_password("m1");
        let old = serde_json::json!({
            "version": 1,
            "sites": [simple_site("web", "p1", &master)],
            "master_password_verifier": master.verifier().unwrap(),
        });
        std::fs::write(&path, old.to_string()).unwrap();
        let mut store = SiteStore::load(&path).unwrap();
        let report = set_master(&mut store, &mut Vault::new_locked(), "m1", "m2").unwrap();
        assert!(report.unprotected_copies.is_empty());
        let backup = SiteStore::load(dir.path().join("sites.json.before-0.1.1")).unwrap();
        assert!(backup.verify_master_password("m2"));
        assert_eq!(backup.list()[0].encrypted_password, store.list()[0].encrypted_password);
    }

    #[test]
    fn unlocking_protects_what_the_old_version_left_under_the_machine_key_in_the_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let old = serde_json::json!({
            "version": 1,
            "sites": [simple_site("mixed", "p1", &machine())],
            "master_password_verifier": Vault::from_master_password("m1").verifier().unwrap(),
        });
        std::fs::write(&path, old.to_string()).unwrap();
        let mut store = SiteStore::load(&path).unwrap();
        store.add_shared_bookmark("/srv".into());
        store.save().unwrap();
        let backup = dir.path().join("sites.json.before-0.1.1");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), old.to_string());

        let report = unlock(&mut store, &mut Vault::new_locked(), "m1").unwrap();
        assert_eq!(report.reencrypted, 1);
        assert!(report.unprotected_copies.is_empty() && report.save_error.is_none());
        let backup = SiteStore::load(&backup).unwrap();
        assert_eq!(backup.master_password_verifier, store.master_password_verifier);
        assert_eq!(backup.list()[0].encrypted_password, store.list()[0].encrypted_password);
    }

    /// Site file with one site and the Master Password "m1", and its text before that.
    fn protected_file(path: &Path) -> String {
        let mut store = SiteStore::load(path).unwrap();
        store.upsert(simple_site("web", "p1", &machine())).unwrap();
        store.save().unwrap();
        let old = std::fs::read_to_string(path).unwrap();
        set_master(&mut store, &mut machine(), "", "m1").unwrap();
        old
    }

    /// Unlocks the file as another start of the program does. Returns the unprotected copies.
    fn unlock_again(path: &Path, password: &str) -> Vec<PathBuf> {
        let mut store = SiteStore::load(path).unwrap();
        let mut vault = store.initial_vault();
        let report = unlock(&mut store, &mut vault, password).unwrap();
        assert!(report.save_error.is_none() && report.unreadable_sites.is_empty());
        assert_eq!(own_password(&store, "web", &vault), "p1");
        report.unprotected_copies.into_iter().map(|(path, _)| path).collect()
    }

    fn assert_copy_protected(copy: &Path, password: &str) {
        let copy = SiteStore::load(copy).unwrap();
        assert!(copy.verify_master_password(password));
        assert_eq!(own_password(&copy, "web", &Vault::from_master_password(password)), "p1");
    }

    #[test]
    fn unlocking_protects_copies_that_came_later() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let old = protected_file(&path);
        let derived_keys = || {
            let before = crate::vault::DERIVED_KEYS.get();
            assert!(unlock_again(&path, "m1").is_empty());
            // One more is needed to compare the password of the site.
            crate::vault::DERIVED_KEYS.get() - before - 1
        };
        // Without copies only the Master Password itself is checked.
        assert_eq!(derived_keys(), 1);

        let copy = dir.path().join("sites.json.damaged-1");
        std::fs::write(&copy, &old).unwrap();
        assert!(derived_keys() > 1);
        assert_copy_protected(&copy, "m1");
        let protected = std::fs::read(&copy).unwrap();
        assert_eq!(derived_keys(), 1);
        assert_eq!(std::fs::read(&copy).unwrap(), protected);

        // The mark does not count for another Master Password.
        let mut store = SiteStore::load(&path).unwrap();
        let report = set_master(&mut store, &mut Vault::new_locked(), "m1", "m2").unwrap();
        assert!(report.unprotected_copies.is_empty());
        assert_copy_protected(&copy, "m2");
    }

    #[test]
    fn copies_that_cannot_be_protected_are_named_by_every_unlocking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let old = protected_file(&path);
        let broken = dir.path().join("sites.json.damaged-1");
        let text = old.replace("\"ciphertext_b64\": \"", "\"ciphertext_b64\": ");
        std::fs::write(&broken, &text).unwrap();
        for _ in 0..2 {
            assert_eq!(unlock_again(&path, "m1"), [broken.clone()]);
            assert_eq!(std::fs::read_to_string(&broken).unwrap(), text);
        }
        std::fs::remove_file(&broken).unwrap();

        // Changing the Master Password has failed for this one, and "m1" is forgotten now.
        let copy = dir.path().join("sites.json.before-0.1.1");
        let under_m1 = std::fs::read(&path).unwrap();
        let mut other = SiteStore::load(&path).unwrap();
        let mut store = SiteStore::load(&path).unwrap();
        set_master(&mut store, &mut Vault::new_locked(), "m1", "m2").unwrap();
        std::fs::write(&copy, &under_m1).unwrap();
        for _ in 0..2 {
            assert_eq!(unlock_again(&path, "m2"), [copy.clone()]);
            assert_eq!(std::fs::read(&copy).unwrap(), under_m1);
        }
        // Another window still has it.
        let mut vault = Vault::from_master_password("m1");
        let report = unlock(&mut other, &mut vault, "m2").unwrap();
        assert!(report.unprotected_copies.is_empty());
        assert_copy_protected(&copy, "m2");
    }

    #[cfg(windows)]
    #[test]
    fn copy_in_use_is_protected_by_the_next_unlocking() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let mut store = SiteStore::load(&path).unwrap();
        store.upsert(simple_site("web", "p1", &machine())).unwrap();
        store.save().unwrap();
        let copy = dir.path().join("sites.json.damaged-1");
        std::fs::copy(&path, &copy).unwrap();
        let in_use = std::fs::OpenOptions::new().read(true).share_mode(0).open(&copy).unwrap();
        let report = set_master(&mut store, &mut machine(), "", "m1").unwrap();
        assert_eq!(report.unprotected_copies.len(), 1);
        assert_eq!(unlock_again(&path, "m1"), [copy.clone()]);
        drop(in_use);
        assert!(unlock_again(&path, "m1").is_empty());
        assert_copy_protected(&copy, "m1");
    }

    #[test]
    fn unlocking_works_without_the_lock_and_names_the_copies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sites.json");
        let old = protected_file(&path);
        let copy = dir.path().join("sites.json.damaged-1");
        std::fs::write(&copy, &old).unwrap();
        // Nobody can open this for writing, as in a directory that is read-only.
        let lock = dir.path().join("sites.json.lock");
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        assert_eq!(unlock_again(&path, "m1"), [copy.clone()]);
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), old);

        std::fs::remove_dir(&lock).unwrap();
        assert!(unlock_again(&path, "m1").is_empty());
        assert_copy_protected(&copy, "m1");
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        assert!(unlock_again(&path, "m1").is_empty());
    }
}
