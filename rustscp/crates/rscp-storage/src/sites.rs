use crate::error::{StorageError, StorageResult};
use crate::vault::{EncryptedBlob, Vault};
use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use rscp_core::{AuthMethod, Protocol, ProxyConfig, SessionConfig, SshTunnelConfig};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroize;

const MASTER_PASSWORD_SENTINEL: &str = "RUSTSCP_MASTER_OK_V1";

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

    if let Err(err) = std::fs::rename(&tmp_path, path) {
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
    strip_proxy_password(&mut config.proxy);
    if let Some(tunnel) = &mut config.ssh_tunnel {
        tunnel.auth = auth_without_secrets(&tunnel.auth);
    }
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
}

/// Which secret of a site a stored blob holds.
#[derive(Debug, Clone, Copy)]
enum SecretSlot {
    Password,
    Passphrase,
    S3SessionToken,
    ProxyPassword,
    TunnelSecret,
}

/// Secrets of a loaded site that the vault could not decrypt (locked, or another master password),
/// still encrypted. They travel with the edited config, so that saving it cannot wipe them.
#[derive(Debug, Clone, Default)]
pub struct LockedSecrets {
    /// Login password, bearer token or S3 secret key.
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
            SecretSlot::Password => &mut self.password,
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
            AuthMethod::Password(secret) | AuthMethod::BearerToken(secret) => {
                (secret.is_empty(), false, false)
            }
            AuthMethod::PrivateKey { passphrase, .. } => (false, blank(passphrase), false),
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
        })
    }

    /// Normalize folder and strip any plaintext credentials that could be injected via external JSON.
    pub fn sanitize_plaintext_secrets(&mut self) {
        self.folder = normalize_folder_path(&self.folder);
        strip_proxy_password(&mut self.proxy);
        if let Some(tunnel) = &mut self.ssh_tunnel {
            tunnel.auth = auth_without_secrets(&tunnel.auth);
        }
    }

    pub fn to_session_config(&self, vault: &Vault) -> StorageResult<SessionConfig> {
        self.session_config_with(|_, blob| vault.decrypt(blob))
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
            StoredAuthKind::PrivateKey => AuthMethod::PrivateKey {
                path: self.private_key_path.clone().unwrap_or_default(),
                passphrase: open_opt(SecretSlot::Passphrase, &self.encrypted_passphrase)?,
            },
            StoredAuthKind::SshAgent => AuthMethod::Agent,
            StoredAuthKind::Password => AuthMethod::Password(
                open_opt(SecretSlot::Password, &self.encrypted_password)?.unwrap_or_default(),
            ),
            StoredAuthKind::Auto => {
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
                } else if let Some(key_path) = &self.private_key_path {
                    AuthMethod::PrivateKey {
                        path: key_path.clone(),
                        passphrase: open_opt(SecretSlot::Passphrase, &self.encrypted_passphrase)?,
                    }
                } else if self.use_agent {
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
        })
    }
}

fn reencrypt_optional_blob(
    blob: &mut Option<EncryptedBlob>,
    old_vault: &Vault,
    new_vault: &Vault,
) -> StorageResult<()> {
    if let Some(existing) = blob.as_ref() {
        let mut plain = old_vault.decrypt(existing)?;
        let reencrypted = new_vault.encrypt(&plain);
        plain.zeroize();
        *blob = Some(reencrypted?);
    }
    Ok(())
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct SiteFile {
    #[serde(default)]
    version: u8,
    #[serde(default)]
    sites: Vec<SiteEntry>,
    #[serde(default)]
    workspaces: Vec<WorkspaceEntry>,
    #[serde(default)]
    shared_bookmarks: Vec<String>,
    #[serde(default)]
    shared_location_profiles: Vec<LocationProfile>,
    #[serde(default)]
    default_site_template: Option<SessionConfig>,
    #[serde(default)]
    master_password_verifier: Option<EncryptedBlob>,
}

pub struct SiteStore {
    path: PathBuf,
    sites: Vec<SiteEntry>,
    workspaces: Vec<WorkspaceEntry>,
    shared_bookmarks: Vec<String>,
    shared_location_profiles: Vec<LocationProfile>,
    default_site_template: Option<SessionConfig>,
    master_password_verifier: Option<EncryptedBlob>,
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
        if !path.exists() {
            return Ok(Self {
                path,
                sites: Vec::new(),
                workspaces: Vec::new(),
                shared_bookmarks: Vec::new(),
                shared_location_profiles: Vec::new(),
                default_site_template: None,
                master_password_verifier: None,
            });
        }
        let text = std::fs::read_to_string(&path)?;
        let mut parsed: SiteFile = serde_json::from_str(&text)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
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
        Ok(Self {
            path,
            sites: parsed.sites,
            workspaces: parsed.workspaces,
            shared_bookmarks: parsed.shared_bookmarks,
            shared_location_profiles: parsed.shared_location_profiles,
            default_site_template: parsed.default_site_template,
            master_password_verifier: parsed.master_password_verifier,
        })
    }

    pub fn load_default() -> StorageResult<Self> {
        Self::load(Self::default_path())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn save(&self) -> StorageResult<()> {
        let payload = SiteFile {
            version: 1,
            sites: self.sites.clone(),
            workspaces: self.workspaces.clone(),
            shared_bookmarks: self.shared_bookmarks.clone(),
            shared_location_profiles: self.shared_location_profiles.clone(),
            default_site_template: self.default_site_template.clone(),
            master_password_verifier: self.master_password_verifier.clone(),
        };
        let json = serde_json::to_string_pretty(&payload)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        atomic_write(&self.path, json.as_bytes())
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
            return self.sites.iter().position(|s| {
                normalize_folder_path(&s.folder).eq_ignore_ascii_case(&target_folder)
                    && s.name.eq_ignore_ascii_case(target_name)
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

    pub fn find_by_name(&self, name: &str) -> Option<&SiteEntry> {
        self.find_index_by_name(name).map(|idx| &self.sites[idx])
    }

    pub fn upsert(&mut self, mut entry: SiteEntry) -> StorageResult<()> {
        entry.folder = normalize_folder_path(&entry.folder);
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

    /// Upsert an imported site entry by `(normalized_folder, name)` case-insensitively, updating
    /// in-place (preserving existing `id`) or inserting new — keeping same-named sites across
    /// distinct folders separate.
    pub fn upsert_importing(&mut self, mut entry: SiteEntry) {
        entry.folder = normalize_folder_path(&entry.folder);
        let target_folder = entry.folder.to_ascii_lowercase();
        let target_name = entry.name.to_ascii_lowercase();
        if let Some(existing) = self.sites.iter_mut().find(|s| {
            normalize_folder_path(&s.folder).to_ascii_lowercase() == target_folder
                && s.name.to_ascii_lowercase() == target_name
        }) {
            entry.id = existing.id;
            *existing = entry;
        } else if let Some(existing) = self.sites.iter_mut().find(|s| s.id == entry.id) {
            *existing = entry;
        } else {
            self.sites.push(entry);
        }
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
        let Some(verifier) = &self.master_password_verifier else {
            return false;
        };
        let vault = Vault::from_master_password(candidate);
        vault
            .decrypt(verifier)
            .map(|plain| plain == MASTER_PASSWORD_SENTINEL)
            .unwrap_or(false)
    }

    pub fn reencrypt_all_secrets(
        &mut self,
        old_vault: &Vault,
        new_vault: &Vault,
        enable_master: bool,
    ) -> StorageResult<()> {
        let mut cloned_sites = self.sites.clone();
        for site in &mut cloned_sites {
            reencrypt_optional_blob(&mut site.encrypted_password, old_vault, new_vault)?;
            reencrypt_optional_blob(&mut site.encrypted_passphrase, old_vault, new_vault)?;
            reencrypt_optional_blob(&mut site.encrypted_s3_secret, old_vault, new_vault)?;
            reencrypt_optional_blob(&mut site.encrypted_s3_session_token, old_vault, new_vault)?;
            reencrypt_optional_blob(&mut site.encrypted_proxy_password, old_vault, new_vault)?;
            reencrypt_optional_blob(&mut site.encrypted_tunnel_secret, old_vault, new_vault)?;
        }
        let new_verifier = if enable_master {
            Some(new_vault.encrypt(MASTER_PASSWORD_SENTINEL)?)
        } else {
            None
        };
        self.sites = cloned_sites;
        self.master_password_verifier = new_verifier;
        Ok(())
    }

    pub fn export_full_backup_json(
        &self,
        custom_cmds: &[rscp_core::CustomCommand],
        prefs: Option<serde_json::Value>,
    ) -> StorageResult<String> {
        let mut sanitized_sites = self.sites.clone();
        for site in &mut sanitized_sites {
            site.sanitize_plaintext_secrets();
        }
        let backup = FullConfigBackup {
            version: 1,
            exported_at: Utc::now(),
            sites: sanitized_sites,
            workspaces: self.workspaces.clone(),
            shared_bookmarks: self.shared_bookmarks.clone(),
            shared_location_profiles: self.shared_location_profiles.clone(),
            custom_commands: custom_cmds.to_vec(),
            preferences: prefs,
        };
        serde_json::to_string_pretty(&backup)
            .map_err(|e| StorageError::Serialization(e.to_string()))
    }

    pub fn parse_full_backup_json(json: &str) -> StorageResult<FullConfigBackup> {
        let mut backup: FullConfigBackup = serde_json::from_str(json)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        for site in &mut backup.sites {
            site.sanitize_plaintext_secrets();
        }
        for ws in &mut backup.workspaces {
            ws.folder = normalize_folder_path(&ws.folder);
        }
        Ok(backup)
    }

    pub fn export_json(&self) -> StorageResult<String> {
        let payload = SiteFile {
            version: 1,
            sites: self.sites.clone(),
            ..Default::default()
        };
        serde_json::to_string_pretty(&payload)
            .map_err(|e| StorageError::Serialization(e.to_string()))
    }

    pub fn import_json(&mut self, json: &str) -> StorageResult<usize> {
        let entries: Vec<SiteEntry> = if let Ok(file) = serde_json::from_str::<SiteFile>(json) {
            file.sites
        } else {
            serde_json::from_str::<Vec<SiteEntry>>(json)
                .map_err(|e| StorageError::Serialization(e.to_string()))?
        };
        let count = entries.len();
        for mut entry in entries {
            entry.sanitize_plaintext_secrets();
            self.upsert_importing(entry);
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // A login method without a password has no use for the old one.
        edited.auth = AuthMethod::Agent;
        let saved = SiteEntry::from_config_keeping(&edited, "", &new, &locked).unwrap();
        assert!(saved.encrypted_password.is_none());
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
        ];
        for (protocol, auth) in [
            (Protocol::Sftp, AuthMethod::Password("login-secret".into())),
            (Protocol::WebDav, AuthMethod::BearerToken("bearer-secret".into())),
            (Protocol::Sftp, key_auth()),
            (Protocol::S3, aws_auth()),
        ] {
            let tpl = secret_site("Tpl", protocol, auth);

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
            AuthMethod::PrivateKey { path, passphrase: None } if path.ends_with("id_ed25519")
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
                    site_id: Some(Uuid::new_v4()),
                    site_name: "Web01".into(),
                    session_url: Some("sftp://deploy@10.0.0.10/var/www".into()),
                    local_dir: Some(r"C:\work\web".into()),
                    remote_dir: Some("/var/www".into()),
                },
                WorkspaceTabEntry {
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
            .export_full_backup_json(&cmds, Some(prefs.clone()))
            .unwrap();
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
}
