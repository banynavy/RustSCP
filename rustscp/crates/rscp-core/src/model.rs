use bitflags::bitflags;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    #[default]
    Sftp,
    Scp,
    Ftp,
    FtpsExplicit,
    FtpsImplicit,
    WebDav,
    WebDavs,
    S3,
    Local,
}

impl Protocol {
    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Sftp | Protocol::Scp => 22,
            Protocol::Ftp | Protocol::FtpsExplicit => 21,
            Protocol::FtpsImplicit => 990,
            Protocol::WebDav => 80,
            Protocol::WebDavs | Protocol::S3 => 443,
            Protocol::Local => 0,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Protocol::Sftp => "SFTP",
            Protocol::Scp => "SCP",
            Protocol::Ftp => "FTP",
            Protocol::FtpsExplicit => "FTPS (Explicit TLS)",
            Protocol::FtpsImplicit => "FTPS (Implicit TLS)",
            Protocol::WebDav => "WebDAV (HTTP)",
            Protocol::WebDavs => "WebDAV (HTTPS)",
            Protocol::S3 => "Amazon S3",
            Protocol::Local => "Local",
        }
    }

    pub fn scheme(self) -> &'static str {
        match self {
            Protocol::Sftp => "sftp",
            Protocol::Scp => "scp",
            Protocol::Ftp => "ftp",
            Protocol::FtpsExplicit => "ftpes",
            Protocol::FtpsImplicit => "ftps",
            Protocol::WebDav => "dav",
            Protocol::WebDavs => "davs",
            Protocol::S3 => "s3",
            Protocol::Local => "local",
        }
    }

    pub fn all() -> &'static [Protocol] {
        &[
            Protocol::Sftp,
            Protocol::Scp,
            Protocol::Ftp,
            Protocol::FtpsExplicit,
            Protocol::FtpsImplicit,
            Protocol::WebDav,
            Protocol::WebDavs,
            Protocol::S3,
            Protocol::Local,
        ]
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FsCapabilities: u32 {
        const READ_DIR           = 1 << 0;
        const UPLOAD             = 1 << 1;
        const DOWNLOAD           = 1 << 2;
        const RESUME             = 1 << 3;
        const RENAME             = 1 << 4;
        const DELETE             = 1 << 5;
        const MKDIR              = 1 << 6;
        const CHMOD              = 1 << 7;
        const SYMLINK            = 1 << 8;
        const HARDLINK           = 1 << 9;
        const REMOTE_COPY        = 1 << 10;
        const EXEC_COMMAND       = 1 << 11;
        const CHECKSUM           = 1 << 12;
        const LOCKING            = 1 << 13;
        const PARALLEL_TRANSFERS = 1 << 14;
        const PRESERVE_TIMESTAMP = 1 << 15;
        const TEXT_MODE          = 1 << 16;
        const TAGS               = 1 << 17;
        const RESUME_DOWNLOAD    = 1 << 18;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePermissions(pub u32);

impl FilePermissions {
    pub fn new(mode: u32) -> Self {
        Self(mode & 0o7777)
    }

    pub fn mode(self) -> u32 {
        self.0 & 0o7777
    }

    pub fn to_octal_string(self) -> String {
        format!("{:04o}", self.mode())
    }

    pub fn parse_octal(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.len() > 4 {
            return None;
        }
        u32::from_str_radix(trimmed, 8).ok().map(Self::new)
    }

    pub fn to_rwx_string(self) -> String {
        let m = self.0;
        let bit = |mask: u32, ch: char| if (m & mask) != 0 { ch } else { '-' };
        let mut s = String::with_capacity(9);
        s.push(bit(0o400, 'r'));
        s.push(bit(0o200, 'w'));
        s.push(match (m & 0o100 != 0, m & 0o4000 != 0) {
            (true, true) => 's',
            (false, true) => 'S',
            (true, false) => 'x',
            (false, false) => '-',
        });
        s.push(bit(0o040, 'r'));
        s.push(bit(0o020, 'w'));
        s.push(match (m & 0o010 != 0, m & 0o2000 != 0) {
            (true, true) => 's',
            (false, true) => 'S',
            (true, false) => 'x',
            (false, false) => '-',
        });
        s.push(bit(0o004, 'r'));
        s.push(bit(0o002, 'w'));
        s.push(match (m & 0o001 != 0, m & 0o1000 != 0) {
            (true, true) => 't',
            (false, true) => 'T',
            (true, false) => 'x',
            (false, false) => '-',
        });
        s
    }

    pub fn parse_rwx(s: &str) -> Option<Self> {
        let chars: Vec<char> = s.trim().chars().collect();
        let slice = if chars.len() == 10 {
            &chars[1..]
        } else if chars.len() == 9 {
            &chars[..]
        } else {
            return None;
        };
        let mut m = 0u32;
        if slice[0] == 'r' {
            m |= 0o400;
        }
        if slice[1] == 'w' {
            m |= 0o200;
        }
        match slice[2] {
            'x' => m |= 0o100,
            's' => m |= 0o4100,
            'S' => m |= 0o4000,
            _ => {}
        }
        if slice[3] == 'r' {
            m |= 0o040;
        }
        if slice[4] == 'w' {
            m |= 0o020;
        }
        match slice[5] {
            'x' => m |= 0o010,
            's' => m |= 0o2010,
            'S' => m |= 0o2000,
            _ => {}
        }
        if slice[6] == 'r' {
            m |= 0o004;
        }
        if slice[7] == 'w' {
            m |= 0o002;
        }
        match slice[8] {
            'x' => m |= 0o001,
            't' => m |= 0o1001,
            'T' => m |= 0o1000,
            _ => {}
        }
        Some(Self(m))
    }
}

impl fmt::Display for FilePermissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:04o})", self.to_rwx_string(), self.mode())
    }
}

/// Old servers list modification times without seconds, or only the day for older files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimePrecision {
    Day,
    Minute,
    #[default]
    Second,
}

impl TimePrecision {
    /// Compares an exact time with a listed one, both in seconds. The listed time was cut to the
    /// precision, so everything within that day or minute counts as equal, and so do two seconds
    /// because of file systems with a coarse clock.
    pub fn compare(self, exact: i64, listed: i64) -> std::cmp::Ordering {
        const GRACE: i64 = 2;
        let span = match self {
            Self::Day => 24 * 3600 - 1,
            Self::Minute => 59,
            Self::Second => GRACE,
        };
        if (-GRACE..=span).contains(&(exact - listed)) {
            std::cmp::Ordering::Equal
        } else {
            exact.cmp(&listed)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteEntry {
    pub name: String,
    pub full_path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub permissions: Option<FilePermissions>,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub symlink_target: Option<String>,
    /// How exactly the server reported `modified`.
    #[serde(default)]
    pub time_precision: TimePrecision,
}

impl RemoteEntry {
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Directory
    }

    pub fn is_file(&self) -> bool {
        self.kind == EntryKind::File
    }

    pub fn extension(&self) -> &str {
        if self.is_dir() {
            return "";
        }
        match self.name.rsplit_once('.') {
            Some((_, ext)) if !ext.is_empty() => ext,
            _ => "",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChecksumAlg {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl ChecksumAlg {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "md5" => Some(Self::Md5),
            "sha1" | "sha-1" => Some(Self::Sha1),
            "sha256" | "sha-256" => Some(Self::Sha256),
            "sha512" | "sha-512" => Some(Self::Sha512),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostKeyInfo {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub sha256_fingerprint: String,
    pub key_base64: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyDecision {
    AcceptOnce,
    AcceptAndSave,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthPromptKind {
    UserName,
    Password,
    /// Passphrase of an encrypted private key file.
    Passphrase,
    /// Server-driven SSH keyboard-interactive round (OTP, 2FA, PAM...).
    KeyboardInteractive,
}

/// One input field of an [`AuthPromptRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPromptField {
    pub label: String,
    /// `false` when the typed text must be masked.
    pub echo: bool,
}

/// A request for credentials that are not stored in the session configuration.
#[derive(Debug, Clone)]
pub struct AuthPromptRequest {
    pub kind: AuthPromptKind,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Extra text: server instructions, the key file path, or the reason of the previous failure.
    pub instructions: String,
    pub fields: Vec<AuthPromptField>,
    /// 0 for the first try, incremented each time the server rejected the previous answer.
    pub attempt: u32,
}

#[async_trait::async_trait]
pub trait HostKeyVerifier: Send + Sync {
    async fn verify(&self, info: &HostKeyInfo) -> HostKeyDecision;

    /// Asks the user for credentials. Returns one answer per field, or `None` when the user
    /// cancelled or when nobody can answer (batch mode, tests).
    async fn prompt_credentials(&self, _request: &AuthPromptRequest) -> Option<Vec<String>> {
        None
    }
}

/// Verifier that always rejects unknown keys (strict mode default when no store is provided).
pub struct RejectAllHostKeyVerifier;

#[async_trait::async_trait]
impl HostKeyVerifier for RejectAllHostKeyVerifier {
    async fn verify(&self, _info: &HostKeyInfo) -> HostKeyDecision {
        HostKeyDecision::Reject
    }
}

/// Verifier that accepts all host keys (only for explicit user opt-in or tests).
pub struct AcceptAllHostKeyVerifier;

#[async_trait::async_trait]
impl HostKeyVerifier for AcceptAllHostKeyVerifier {
    async fn verify(&self, _info: &HostKeyInfo) -> HostKeyDecision {
        HostKeyDecision::AcceptOnce
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub enum AuthMethod {
    #[default]
    Anonymous,
    Password(String),
    PrivateKey {
        path: PathBuf,
        passphrase: Option<String>,
    },
    Agent,
    AwsCredentials {
        access_key: String,
        secret_key: String,
        session_token: Option<String>,
    },
    BearerToken(String),
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub enum ProxyConfig {
    #[default]
    None,
    Socks5 {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    HttpConnect {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshTunnelConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: AuthMethod,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionConfig {
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: AuthMethod,
    /// Password next to the private key or the agent of `auth`, for a server that refuses the key or
    /// wants both. Not used with other methods.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_password: Option<String>,
    pub initial_remote_dir: Option<String>,
    pub initial_local_dir: Option<PathBuf>,
    pub keepalive_secs: u64,
    pub timeout_secs: u64,
    pub proxy: ProxyConfig,
    /// FTP passive mode (true = PASV/EPSV, false = ACTIVE/PORT)
    pub ftp_passive: bool,
    /// Allow invalid TLS certs (only when user explicitly opts in)
    pub accept_invalid_certs: bool,
    /// Optional expected SSH host key SHA-256 fingerprint
    pub expected_hostkey: Option<String>,
    /// WebDAV base path (e.g. "/dav")
    pub webdav_base_path: Option<String>,
    /// S3 specific settings
    pub s3_region: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_endpoint: Option<String>,
    pub s3_path_style: bool,
    #[serde(default)]
    pub ssh_tunnel: Option<SshTunnelConfig>,
    #[serde(default)]
    pub note: String,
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
    pub color_hex: Option<String>,
    #[serde(default)]
    pub aws_profile: Option<String>,
    /// Files that the user deletes on the server are moved to `recycle_bin_path`.
    #[serde(default)]
    pub recycle_deleted: bool,
    /// The old version of a file that is overwritten is moved to `recycle_bin_path`.
    #[serde(default)]
    pub recycle_overwritten: bool,
    /// Directory of the server, see [`RecycleBin`](crate::recycle::RecycleBin). Without it both
    /// options above have no effect.
    #[serde(default)]
    pub recycle_bin_path: String,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            protocol: Protocol::Sftp,
            host: String::new(),
            port: Protocol::Sftp.default_port(),
            username: String::new(),
            auth: AuthMethod::Password(String::new()),
            extra_password: None,
            initial_remote_dir: None,
            initial_local_dir: None,
            keepalive_secs: 30,
            timeout_secs: 30,
            proxy: ProxyConfig::None,
            ftp_passive: true,
            accept_invalid_certs: false,
            expected_hostkey: None,
            webdav_base_path: None,
            // The S3 crate falls back to the region of the AWS profile, then to us-east-1.
            s3_region: None,
            s3_bucket: None,
            s3_endpoint: None,
            s3_path_style: true,
            ssh_tunnel: None,
            note: String::new(),
            sftp_server_cmd: None,
            scp_shell: None,
            ssh_compression: false,
            ssh_agent_forwarding: false,
            ftp_post_login_cmds: Vec::new(),
            sync_browsing_on_connect: false,
            remember_last_dir: false,
            color_hex: None,
            aws_profile: None,
            recycle_deleted: false,
            recycle_overwritten: false,
            recycle_bin_path: String::new(),
        }
    }
}

impl SessionConfig {
    /// The password that is known for the login, also if it is not the first thing to try.
    pub fn login_password(&self) -> Option<&str> {
        let password = match &self.auth {
            AuthMethod::Password(password) => Some(password),
            AuthMethod::PrivateKey { .. } | AuthMethod::Agent => self.extra_password.as_ref(),
            _ => None,
        };
        password.map(String::as_str).filter(|password| !password.is_empty())
    }
}

/// A change of permissions that can leave some bits of every item as they are.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModeChange {
    /// Bits that are set.
    pub set: u32,
    /// Bits that are removed.
    pub clear: u32,
}

impl ModeChange {
    const ALL: u32 = 0o7777;

    pub fn exact(mode: u32) -> Self {
        let set = mode & Self::ALL;
        Self {
            set,
            clear: !set & Self::ALL,
        }
    }

    /// Whether the result does not depend on the permissions so far.
    pub fn is_exact(self) -> bool {
        (self.set | self.clear) & Self::ALL == Self::ALL
    }

    pub fn apply(self, current: u32) -> u32 {
        (current & !self.clear | self.set) & Self::ALL
    }
}

/// Join POSIX remote path segments cleanly.
pub fn join_remote_path(base: &str, name: &str) -> String {
    if name.starts_with('/') {
        return normalize_remote_path(name);
    }
    let b = base.trim_end_matches('/');
    if b.is_empty() {
        format!("/{}", name.trim_start_matches('/'))
    } else {
        format!("{}/{}", b, name.trim_start_matches('/'))
    }
}

/// Normalize a POSIX remote path (resolving `.` and `..`).
pub fn normalize_remote_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Parent directory of a POSIX remote path.
pub fn parent_remote_path(path: &str) -> String {
    let norm = normalize_remote_path(path);
    if norm == "/" {
        return "/".to_string();
    }
    match norm.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((parent, _)) => parent.to_string(),
        None => "/".to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SizeFormatMode {
    #[default]
    Short,
    Kilobytes,
    Bytes,
}

fn format_with_thousands_sep(n: u64) -> String {
    let s = n.to_string();
    let len = s.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Format byte sizes in a human-readable WinSCP style.
pub fn format_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

/// Format byte sizes according to the selected `SizeFormatMode`.
pub fn format_size_with_mode(bytes: u64, mode: SizeFormatMode) -> String {
    match mode {
        SizeFormatMode::Short => format_size(bytes),
        SizeFormatMode::Kilobytes => {
            let kb = bytes.div_ceil(1024);
            format!("{} KB", format_with_thousands_sep(kb))
        }
        SizeFormatMode::Bytes => format!("{} B", format_with_thousands_sep(bytes)),
    }
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn user_home_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home));
    }
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(profile));
        }
        if let (Some(drive), Some(path)) = (
            std::env::var_os("HOMEDRIVE").filter(|v| !v.is_empty()),
            std::env::var_os("HOMEPATH").filter(|v| !v.is_empty()),
        ) {
            let mut combined = drive;
            combined.push(path);
            return Some(PathBuf::from(combined));
        }
    }
    None
}

fn parse_aws_ini_section(content: &str, section_names: &[&str]) -> HashMap<String, String> {
    let mut values = HashMap::new();
    let stripped = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut in_target = false;

    for raw_line in stripped.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            in_target = section_names.contains(&sec);
            continue;
        }
        if in_target {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_string();
                if !key.is_empty() && !val.is_empty() {
                    values.insert(key, val);
                }
            }
        }
    }
    values
}

fn load_aws_credentials_from_files(
    profile_name: &str,
    creds_path: Option<&Path>,
    config_path: Option<&Path>,
) -> Option<(String, String, Option<String>, Option<String>)> {
    let creds_map = creds_path
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|txt| parse_aws_ini_section(&txt, &[profile_name]))
        .unwrap_or_default();

    let cfg_section_primary = if profile_name == "default" {
        "default".to_string()
    } else {
        format!("profile {profile_name}")
    };
    let cfg_section_alt = if profile_name == "default" {
        "profile default".to_string()
    } else {
        profile_name.to_string()
    };
    let config_map = config_path
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|txt| {
            let primary = parse_aws_ini_section(&txt, &[cfg_section_primary.as_str()]);
            if primary.is_empty() {
                parse_aws_ini_section(&txt, &[cfg_section_alt.as_str()])
            } else {
                primary
            }
        })
        .unwrap_or_default();

    let access_key = creds_map
        .get("aws_access_key_id")
        .or_else(|| config_map.get("aws_access_key_id"))
        .cloned()?;
    let secret_key = creds_map
        .get("aws_secret_access_key")
        .or_else(|| config_map.get("aws_secret_access_key"))
        .cloned()?;
    let session_token = creds_map
        .get("aws_session_token")
        .or_else(|| config_map.get("aws_session_token"))
        .cloned();
    let region = creds_map
        .get("region")
        .or_else(|| config_map.get("region"))
        .cloned()
        .or_else(|| non_empty_env("AWS_REGION"))
        .or_else(|| non_empty_env("AWS_DEFAULT_REGION"));

    Some((access_key, secret_key, session_token, region))
}

/// Load AWS credentials `(access_key, secret_key, session_token, region)` from environment variables
/// (when `profile` is `None` or `"env"`) and/or `~/.aws/credentials` + `~/.aws/config`.
pub fn load_aws_credentials_from_env_or_profile(
    profile: Option<&str>,
) -> Option<(String, String, Option<String>, Option<String>)> {
    let requested = profile.map(str::trim).filter(|s| !s.is_empty());
    let is_env_explicit = requested.is_some_and(|p| p.eq_ignore_ascii_case("env"));

    if requested.is_none() || is_env_explicit {
        if let (Some(ak), Some(sk)) = (
            non_empty_env("AWS_ACCESS_KEY_ID"),
            non_empty_env("AWS_SECRET_ACCESS_KEY"),
        ) {
            let token = non_empty_env("AWS_SESSION_TOKEN");
            let region = non_empty_env("AWS_REGION").or_else(|| non_empty_env("AWS_DEFAULT_REGION"));
            return Some((ak, sk, token, region));
        }
    }

    // "env" without the variables means the default profile, as in the AWS command line.
    let prof_name = requested
        .filter(|_| !is_env_explicit)
        .map(str::to_string)
        .or_else(|| non_empty_env("AWS_PROFILE"))
        .unwrap_or_else(|| "default".to_string());

    let home = user_home_dir();
    let creds_path = non_empty_env("AWS_SHARED_CREDENTIALS_FILE")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".aws").join("credentials")));
    let config_path = non_empty_env("AWS_CONFIG_FILE")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".aws").join("config")));

    load_aws_credentials_from_files(&prof_name, creds_path.as_deref(), config_path.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listed_times_compare_within_their_precision() {
        use std::cmp::Ordering::{Equal, Greater, Less};
        let minute = TimePrecision::Minute;
        assert_eq!(minute.compare(36_035, 36_000), Equal);
        assert_eq!(minute.compare(36_061, 36_000), Greater);
        assert_eq!(minute.compare(35_990, 36_000), Less);
        assert_eq!(TimePrecision::Second.compare(36_035, 36_000), Greater);
        assert_eq!(TimePrecision::Second.compare(35_998, 36_000), Equal);
        assert_eq!(TimePrecision::Day.compare(80_000, 0), Equal);
        assert_eq!(TimePrecision::Day.compare(86_400, 0), Greater);
    }

    #[test]
    fn permissions_round_trip() {
        let p = FilePermissions::parse_octal("755").unwrap();
        assert_eq!(p.to_octal_string(), "0755");
        assert_eq!(p.to_rwx_string(), "rwxr-xr-x");
        assert_eq!(FilePermissions::parse_rwx("rwxr-xr-x"), Some(p));
        assert_eq!(FilePermissions::parse_rwx("-rwxr-xr-x"), Some(p));

        let suid = FilePermissions::parse_octal("4755").unwrap();
        assert_eq!(suid.to_rwx_string(), "rwsr-xr-x");
        assert_eq!(FilePermissions::parse_rwx("rwsr-xr-x"), Some(suid));
    }

    #[test]
    fn remote_path_helpers() {
        assert_eq!(normalize_remote_path("/a/b/../c/./d/"), "/a/c/d");
        assert_eq!(join_remote_path("/var/www", "index.html"), "/var/www/index.html");
        assert_eq!(parent_remote_path("/var/www/index.html"), "/var/www");
        assert_eq!(parent_remote_path("/var"), "/");
        assert_eq!(parent_remote_path("/"), "/");
    }

    #[test]
    fn size_format_modes() {
        assert_eq!(format_size_with_mode(1_048_576, SizeFormatMode::Bytes), "1,048,576 B");
        assert_eq!(format_size_with_mode(1_048_576, SizeFormatMode::Kilobytes), "1,024 KB");
        assert_eq!(format_size_with_mode(1_048_576, SizeFormatMode::Short), "1.00 MB");
        assert_eq!(format_size_with_mode(0, SizeFormatMode::Bytes), "0 B");
        assert_eq!(format_size_with_mode(0, SizeFormatMode::Kilobytes), "0 KB");
        assert_eq!(format_size_with_mode(500, SizeFormatMode::Kilobytes), "1 KB");
        assert_eq!(format_size_with_mode(1_234_567_890, SizeFormatMode::Bytes), "1,234,567,890 B");
    }

    #[test]
    fn aws_credentials_from_profile_files() {
        let dir = tempfile::tempdir().unwrap();
        let creds = dir.path().join("credentials");
        let cfg = dir.path().join("config");
        std::fs::write(
            &creds,
            "[default]\naws_access_key_id = AKIA_DEFAULT\naws_secret_access_key = SECRET_DEFAULT\n\n[staging]\naws_access_key_id = AKIA_STAGE\naws_secret_access_key = SECRET_STAGE\naws_session_token = TOK_STAGE\n",
        )
        .unwrap();
        std::fs::write(
            &cfg,
            "[default]\nregion = us-west-2\n\n[profile staging]\nregion = eu-central-1\n",
        )
        .unwrap();

        let (ak, sk, tok, reg) =
            load_aws_credentials_from_files("default", Some(&creds), Some(&cfg)).unwrap();
        assert_eq!(ak, "AKIA_DEFAULT");
        assert_eq!(sk, "SECRET_DEFAULT");
        assert_eq!(tok, None);
        assert_eq!(reg.as_deref(), Some("us-west-2"));

        let (ak2, sk2, tok2, reg2) =
            load_aws_credentials_from_files("staging", Some(&creds), Some(&cfg)).unwrap();
        assert_eq!(ak2, "AKIA_STAGE");
        assert_eq!(sk2, "SECRET_STAGE");
        assert_eq!(tok2.as_deref(), Some("TOK_STAGE"));
        assert_eq!(reg2.as_deref(), Some("eu-central-1"));

        assert!(load_aws_credentials_from_files("missing", Some(&creds), Some(&cfg)).is_none());
    }

    #[test]
    fn session_config_new_fields_default_cleanly() {
        let cfg = SessionConfig::default();
        assert_eq!(cfg.sftp_server_cmd, None);
        assert_eq!(cfg.scp_shell, None);
        assert!(!cfg.ssh_compression);
        assert!(!cfg.ssh_agent_forwarding);
        assert!(cfg.ftp_post_login_cmds.is_empty());
        assert!(!cfg.sync_browsing_on_connect);
        assert!(!cfg.remember_last_dir);
        assert_eq!(cfg.color_hex, None);
        assert_eq!(cfg.aws_profile, None);
    }
}
