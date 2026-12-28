use rscp_core::{AuthMethod, CoreError, CoreResult, Protocol, ProxyConfig, SessionConfig, SshTunnelConfig};
use std::borrow::Cow;
use std::path::PathBuf;
use url::Url;

const S3_HOST_NAMES: &[&str] = &[
    "amazonaws.com",
    "digitaloceanspaces.com",
    "storage.googleapis.com",
    "r2.cloudflarestorage.com",
];

/// SSH host key algorithms, longest names first so that no name hides another one.
const HOST_KEY_ALGORITHMS: &[&str] = &[
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ssh-ed25519",
    "ssh-ed448",
    "ssh-rsa",
    "ssh-dss",
];

/// Query keys of the RustSCP URL extension. WinSCP has no query part, `?` belongs to the path there.
const QUERY_KEYS: &[&str] = &[
    "hostkey",
    "privatekey",
    "key",
    "region",
    "bucket",
    "endpoint",
    "pathstyle",
    "basepath",
    "passive",
    "insecure",
];

fn invalid(message: impl Into<String>) -> CoreError {
    CoreError::InvalidConfig(message.into())
}

fn is_ssh(protocol: Protocol) -> bool {
    matches!(protocol, Protocol::Sftp | Protocol::Scp)
}

/// Parse a WinSCP-style session URL into a `SessionConfig`.
///
/// Supported schemes: `sftp://`, `scp://`, `ftp://`, `ftps://`, `ftpes://`, `dav://`, `davs://`,
/// `http://`, `https://`, `s3://`, `s3plain://`, `ssh://`, `local://`, each also with the `winscp-` prefix.
///
/// Like in WinSCP, the user part can carry `;fingerprint=<host key>` and `;x-<raw setting>=<value>`,
/// and the path can be followed by `;save`. Error messages never repeat the URL, it may hold a password.
///
/// With `?privatekey=<file>`, the password is the passphrase of that key. The one for the server can
/// be given next to it by `;x-PasswordPlain=`.
pub fn parse_session_url(input: &str) -> CoreResult<SessionConfig> {
    let trimmed = input.trim();

    // Special-case local:// paths (case-insensitive scheme, percent-decoded, preserves Windows UNC paths)
    if trimmed
        .get(.."local://".len())
        .is_some_and(|s| s.eq_ignore_ascii_case("local://"))
    {
        let rest = &trimmed["local://".len()..];
        let decoded = percent_decode(rest);
        let path_str = if cfg!(windows) {
            if decoded.starts_with("//") || decoded.starts_with("\\\\") {
                decoded
            } else {
                let bytes = decoded.as_bytes();
                if bytes.len() >= 3
                    && bytes[0] == b'/'
                    && bytes[1].is_ascii_alphabetic()
                    && bytes[2] == b':'
                {
                    decoded[1..].to_string()
                } else {
                    decoded
                }
            }
        } else {
            decoded
        };
        return Ok(SessionConfig {
            name: format!("local:{path_str}"),
            protocol: Protocol::Local,
            host: path_str.clone(),
            port: 0,
            username: String::new(),
            auth: AuthMethod::Anonymous,
            initial_remote_dir: Some(path_str),
            ..Default::default()
        });
    }

    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| invalid("Invalid session URL: missing protocol"))?;
    let scheme = scheme.to_ascii_lowercase();
    let scheme = scheme.strip_prefix("winscp-").unwrap_or(&scheme);
    let mut protocol = match scheme {
        "sftp" | "ssh" => Protocol::Sftp,
        "scp" => Protocol::Scp,
        "ftp" => Protocol::Ftp,
        "ftpes" => Protocol::FtpsExplicit,
        "ftps" => Protocol::FtpsImplicit,
        "dav" | "http" => Protocol::WebDav,
        "davs" | "https" => Protocol::WebDavs,
        "s3" | "s3plain" => Protocol::S3,
        _ if scheme.chars().all(|c| c.is_ascii_alphanumeric()) => {
            return Err(invalid(format!("Unsupported session URL scheme: {scheme}")));
        }
        _ => return Err(invalid("Unsupported session URL scheme")),
    };

    let (user_info, host_info, tail) = split_authority(rest);
    let (host, explicit_port) = parse_host_port(host_info)?;
    let (path_part, query) = split_known_query(tail);

    let plain_http = matches!(scheme, "s3plain" | "http");
    if matches!(protocol, Protocol::WebDav | Protocol::WebDavs) && is_s3_host(&host) {
        protocol = Protocol::S3;
    }
    let s3_plain = protocol == Protocol::S3 && plain_http;
    let port = explicit_port.unwrap_or(if s3_plain { 80 } else { protocol.default_port() });

    // `user:password;fingerprint=...;x-name=...`
    let (credentials, connection_params) = match user_info.split_once(';') {
        Some((c, p)) => (c, p),
        None => (user_info, ""),
    };
    let (username, password) = match credentials.split_once(':') {
        // RustSCP 0.1.0 and 0.1.1 wrote this in place of a password they left out, also to saved
        // workspaces. A password that really is `***` is encoded in generated URLs.
        Some((u, "***")) => (percent_decode(u), None),
        Some((u, p)) => (percent_decode(u), Some(percent_decode(p))),
        None => (percent_decode(credentials), None),
    };

    let mut cfg = SessionConfig {
        name: default_session_name(&username, &host),
        protocol,
        host: host.clone(),
        port,
        username: username.clone(),
        auth: match (&protocol, &password) {
            (Protocol::S3, Some(sk)) => AuthMethod::AwsCredentials {
                access_key: username.clone(),
                secret_key: sk.clone(),
                session_token: None,
            },
            (_, Some(pw)) => AuthMethod::Password(pw.clone()),
            (_, None) if username.is_empty() => AuthMethod::Anonymous,
            _ => AuthMethod::Password(String::new()),
        },
        ..Default::default()
    };
    if s3_plain {
        cfg.s3_endpoint = Some(plain_s3_endpoint(&host, port));
    }

    let mut raw_settings: Vec<(String, String)> = Vec::new();
    for param in connection_params.split(';').filter(|p| !p.is_empty()) {
        let (name, value) = param.split_once('=').unwrap_or((param, ""));
        if name.eq_ignore_ascii_case("fingerprint") {
            cfg.expected_hostkey = Some(server_fingerprint(protocol, percent_decode(value))?);
        } else if name.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("x-")) {
            let key = percent_decode(&name[2..]);
            raw_settings.retain(|(k, _)| !k.eq_ignore_ascii_case(&key));
            raw_settings.push((key, percent_decode(value)));
        } else {
            return Err(invalid(
                "Unknown connection parameter in the user part of the session URL (expected fingerprint or x-<setting>)",
            ));
        }
    }
    let has_raw_password = raw_settings.iter().any(|(name, _)| {
        ["PasswordPlain", "Password"].iter().any(|n| n.eq_ignore_ascii_case(name))
    });
    apply_raw_settings(&mut cfg, raw_settings, true)?;

    // `/path;save`
    let mut session_params = path_part.split(';');
    let remote_dir = percent_decode(session_params.next().unwrap_or(""));
    for param in session_params.filter(|p| !p.is_empty()) {
        let name = param.split_once('=').map_or(param, |(n, _)| n);
        // Only tells the GUI to save the site instead of opening it, no effect on the session itself.
        if !name.eq_ignore_ascii_case("save") {
            return Err(invalid(
                "Unknown parameter after `;` in the path of the session URL; encode a literal semicolon as %3B",
            ));
        }
    }
    if !remote_dir.is_empty() && remote_dir != "/" {
        cfg.initial_remote_dir = Some(remote_dir);
    }

    // Parse query manually using RFC 3986 percent-decoding so '+' in Base64 SHA-256 hostkeys is preserved.
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = percent_decode(raw_v);
        match percent_decode(raw_k).to_ascii_lowercase().as_str() {
            "hostkey" => cfg.expected_hostkey = Some(v),
            "privatekey" | "key" => {
                let key = AuthMethod::PrivateKey {
                    path: PathBuf::from(v),
                    passphrase: password.clone(),
                };
                let raw_password = match std::mem::replace(&mut cfg.auth, key) {
                    AuthMethod::Password(password) => Some(password),
                    _ => cfg.extra_password.take(),
                };
                // Otherwise it is the passphrase, which the server must never get.
                cfg.extra_password =
                    raw_password.filter(|password| has_raw_password && !password.is_empty());
            }
            "region" => cfg.s3_region = Some(v),
            "bucket" => cfg.s3_bucket = Some(v),
            "endpoint" => cfg.s3_endpoint = Some(v),
            "pathstyle" => cfg.s3_path_style = v != "0" && !v.eq_ignore_ascii_case("false"),
            "basepath" => {
                if !v.is_empty() {
                    cfg.webdav_base_path = Some(v);
                }
            }
            "passive" => cfg.ftp_passive = v != "0" && !v.eq_ignore_ascii_case("false"),
            "insecure" => cfg.accept_invalid_certs = v == "1" || v.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    // For s3:// URLs without an explicit ?bucket=..., treat the first path segment as the bucket name.
    if cfg.protocol == Protocol::S3 && cfg.s3_bucket.as_deref().is_none_or(str::is_empty) {
        if let Some(dir) = cfg.initial_remote_dir.clone() {
            let trimmed_path = dir.trim_start_matches('/');
            if !trimmed_path.is_empty() {
                match trimmed_path.split_once('/') {
                    Some((bucket, rest)) => {
                        cfg.s3_bucket = Some(bucket.to_string());
                        let rest_trimmed = rest.trim_start_matches('/');
                        cfg.initial_remote_dir = if rest_trimmed.is_empty() {
                            None
                        } else {
                            Some(format!("/{rest_trimmed}"))
                        };
                    }
                    None => {
                        cfg.s3_bucket = Some(trimmed_path.to_string());
                        cfg.initial_remote_dir = None;
                    }
                }
            }
        }
    }

    Ok(cfg)
}

/// Splits `user@host/path` to the user part, the host with the port, and the rest. The user part
/// ends with the last `@` before the first slash.
fn split_authority(rest: &str) -> (&str, &str, &str) {
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let (user_info, after_user) = match rest[..authority_end].rfind('@') {
        Some(at) => (&rest[..at], &rest[at + 1..]),
        None => ("", rest),
    };
    let host_end = after_user.find(['/', '?']).unwrap_or(after_user.len());
    let (host_info, tail) = after_user.split_at(host_end);
    (user_info, host_info, tail)
}

pub(crate) fn has_explicit_port(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    parse_host_port(split_authority(rest).1).is_ok_and(|(_, port)| port.is_some())
}

pub(crate) fn default_session_name(username: &str, host: &str) -> String {
    if username.is_empty() {
        host.to_string()
    } else {
        format!("{username}@{host}")
    }
}

fn parse_host_port(info: &str) -> CoreResult<(String, Option<u16>)> {
    let (host, port) = match info.strip_prefix('[').and_then(|s| s.split_once(']')) {
        Some((v6, rest)) => (v6.to_string(), rest.strip_prefix(':').unwrap_or(rest)),
        None => {
            let (h, p) = info.split_once(':').unwrap_or((info, ""));
            (percent_decode(h), p)
        }
    };
    if host.is_empty() {
        return Err(invalid("Missing host in session URL"));
    }
    let port = match port {
        "" => None,
        p => Some(
            percent_decode(p)
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| invalid("Invalid port number in session URL"))?,
        ),
    };
    Ok((host, port))
}

/// Splits `path?query` when every key of the query is known, otherwise `?` stays a part of the path.
fn split_known_query(tail: &str) -> (&str, &str) {
    match tail.split_once('?') {
        Some((path, query))
            if query.split('&').filter(|p| !p.is_empty()).all(|pair| {
                let key = percent_decode(pair.split_once('=').map_or(pair, |(k, _)| k));
                QUERY_KEYS.iter().any(|k| k.eq_ignore_ascii_case(&key))
            }) =>
        {
            (path, query)
        }
        _ => (tail, ""),
    }
}

fn is_s3_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let in_domain = |domain: &str| {
        host.strip_suffix(domain)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    };
    S3_HOST_NAMES.iter().any(|d| in_domain(d))
        || (in_domain("oraclecloud.com") && host.contains(".compat.objectstorage."))
}

fn plain_s3_endpoint(host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 80 {
        format!("http://{host}")
    } else {
        format!("http://{host}:{port}")
    }
}

/// Converts the host key formats of WinSCP (`alg bits hash`, `alg-hash`, URL-safe Base64, `;` lists)
/// to `alg SHA256:hash`, which the protocol layer compares. `*` and `acceptnew` are kept.
pub(crate) fn normalize_fingerprint(spec: &str) -> CoreResult<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(invalid("Empty host key fingerprint"));
    }
    if trimmed.eq_ignore_ascii_case("acceptnew") {
        return Ok("acceptnew".into());
    }
    let mut keys = Vec::new();
    for key in trimmed.split(';').map(str::trim).filter(|k| !k.is_empty()) {
        if key == "*" {
            keys.push("*".to_string());
            continue;
        }
        let algorithm = HOST_KEY_ALGORITHMS.iter().find(|alg| {
            key.get(..alg.len()).is_some_and(|k| k.eq_ignore_ascii_case(alg))
                && matches!(key.as_bytes().get(alg.len()), Some(b' ' | b'-'))
        });
        let hash = match algorithm {
            Some(alg) => {
                let rest = key[alg.len() + 1..].trim();
                // `alg bits hash`
                rest.rsplit(' ').next().unwrap_or(rest)
            }
            None => key.rsplit(' ').next().unwrap_or(key),
        };
        let body = match hash.get(..7) {
            Some(p) if p.eq_ignore_ascii_case("SHA256:") => &hash[7..],
            _ => hash,
        };
        if is_md5_hash(body) {
            return Err(invalid(format!(
                "MD5 host key fingerprint '{key}' is not supported; use the SHA-256 fingerprint of the key"
            )));
        }
        let body = body.trim_end_matches('=').replace('-', "+").replace('_', "/");
        keys.push(match algorithm {
            Some(alg) => format!("{alg} SHA256:{body}"),
            None => format!("SHA256:{body}"),
        });
    }
    Ok(keys.join(";"))
}

/// Fingerprint of the server as the protocol layer compares it. That of a certificate is kept, the
/// format of SSH host keys would damage it.
fn server_fingerprint(protocol: Protocol, fingerprint: String) -> CoreResult<String> {
    if is_ssh(protocol) {
        normalize_fingerprint(&fingerprint)
    } else {
        Ok(fingerprint)
    }
}

fn is_md5_hash(hash: &str) -> bool {
    let parts: Vec<&str> = hash.split([':', '-']).collect();
    parts.len() == 16
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Credentials given apart from the session URL or the site, by switches or raw settings.
#[derive(Clone, Default)]
pub(crate) struct Credentials {
    pub username: Option<String>,
    pub password: Option<String>,
    pub private_key: Option<PathBuf>,
    pub passphrase: Option<String>,
}

impl Credentials {
    /// Merges the values into `cfg`. A value the protocol cannot use is an error, never ignored.
    /// Next to a private key, the password is kept for a server that refuses the key or wants both.
    pub(crate) fn apply(self, cfg: &mut SessionConfig) -> CoreResult<()> {
        let Self {
            username,
            password,
            private_key,
            passphrase,
        } = self;
        if username.is_none() && password.is_none() && private_key.is_none() && passphrase.is_none() {
            return Ok(());
        }
        if cfg.protocol == Protocol::Local {
            return Err(invalid("Credentials cannot be used with a local session"));
        }
        if !is_ssh(cfg.protocol) && private_key.is_some() {
            return Err(invalid("-privatekey can be used with SFTP and SCP only"));
        }

        let auto_name = cfg.name == default_session_name(&cfg.username, &cfg.host);
        if let Some(user) = &username {
            cfg.username = user.clone();
            if auto_name {
                cfg.name = default_session_name(user, &cfg.host);
            }
        }

        let existing = std::mem::take(&mut cfg.auth);
        let known_password = match (&password, cfg.extra_password.take(), &existing) {
            (Some(given), _, _) => Some(given.clone()),
            (None, Some(extra), _) => Some(extra),
            (None, None, AuthMethod::Password(saved)) => Some(saved.clone()),
            _ => None,
        };
        cfg.auth = if cfg.protocol == Protocol::S3 {
            if passphrase.is_some() {
                return Err(invalid("-passphrase cannot be used with S3"));
            }
            let (access_key, secret_key, session_token) = match existing {
                AuthMethod::AwsCredentials {
                    access_key,
                    secret_key,
                    session_token,
                } => (access_key, secret_key, session_token),
                _ => (cfg.username.clone(), String::new(), None),
            };
            AuthMethod::AwsCredentials {
                access_key: username.unwrap_or(access_key),
                secret_key: password.unwrap_or(secret_key),
                session_token,
            }
        } else {
            match (private_key, existing) {
                (Some(path), _) => AuthMethod::PrivateKey { path, passphrase },
                (
                    None,
                    AuthMethod::PrivateKey {
                        path,
                        passphrase: saved,
                    },
                ) => AuthMethod::PrivateKey {
                    path,
                    passphrase: passphrase.or(saved),
                },
                (None, _) if passphrase.is_some() => {
                    return Err(invalid("-passphrase needs a private key (-privatekey)"));
                }
                (None, existing) => match (password, existing) {
                    (Some(pw), _) => AuthMethod::Password(pw),
                    (None, AuthMethod::Anonymous) => AuthMethod::Password(String::new()),
                    (None, other) => other,
                },
            }
        };
        if matches!(cfg.auth, AuthMethod::PrivateKey { .. } | AuthMethod::Agent) {
            cfg.extra_password = known_password.filter(|p| !p.is_empty());
        }
        Ok(())
    }
}

/// Raw settings that only affect the GUI, caching or speed, so a script gives the same result without them.
/// Settings that are used and are no secrets. The value of one that is missing here is not logged.
const USED_RAW_SETTINGS: &[&str] = &[
    "AgentFwd",
    "Compression",
    "DeleteToRecycleBin",
    "FSProtocol",
    "FtpPasvMode",
    "Ftps",
    "HostName",
    "LocalDirectory",
    "Name",
    "Note",
    "OverwrittenToRecycleBin",
    "PingInterval",
    "PingIntervalSec",
    "PingIntervalSecs",
    "PingType",
    "PortNumber",
    "ProxyHost",
    "ProxyMethod",
    "ProxyPort",
    "ProxyUsername",
    "PublicKeyFile",
    "RecycleBinPath",
    "RemoteDirectory",
    "S3DefaultRegion",
    "S3Profile",
    "S3UrlStyle",
    "SftpServer",
    "Shell",
    "SshHostKey",
    "SynchronizeBrowsing",
    "Timeout",
    "Tunnel",
    "TunnelHostName",
    "TunnelPortNumber",
    "TunnelPublicKeyFile",
    "TunnelUserName",
    "UpdateDirectories",
    "UserName",
];

/// Whether the setting is known, and its value can be logged.
pub(crate) fn can_be_logged(setting: &str) -> bool {
    let fixed = FIXED_RAW_SETTINGS.iter().map(|(name, _)| name);
    let mut known = USED_RAW_SETTINGS.iter().chain(NEUTRAL_RAW_SETTINGS).chain(fixed);
    known.any(|name| name.eq_ignore_ascii_case(setting))
}

const NEUTRAL_RAW_SETTINGS: &[&str] = &[
    "CacheDirectories",
    "CacheDirectoryChanges",
    "PreserveDirectoryChanges",
    "Color",
    "CustomParam1",
    "CustomParam2",
    "InternalEditorEncoding",
    "OtherLocalDirectory",
    "SendBuf",
    "SshSendBuf",
    "SshSimple",
    "TcpNoDelay",
];

/// Raw settings accepted only with the value that matches what RustSCP does anyway.
const FIXED_RAW_SETTINGS: &[(&str, &str)] = &[
    ("AddressFamily", "0"),
    ("AuthGSSAPI", "0"),
    ("AuthGSSAPIKEX", "0"),
    ("AuthKI", "1"),
    ("AuthKIPassword", "1"),
    ("FollowDirectorySymlinks", "0"),
    ("FtpProxyLogonType", "0"),
    ("ResolveSymlinks", "1"),
    ("SshNoUserAuth", "0"),
    ("TryAgent", "0"),
    ("TunnelLocalPortNumber", "0"),
];

struct RawSettings(Vec<(String, String)>);

impl RawSettings {
    fn take(&mut self, name: &str) -> Option<String> {
        let index = self.0.iter().position(|(k, _)| k.eq_ignore_ascii_case(name))?;
        let value = self.0.remove(index).1;
        self.0.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        Some(value)
    }

    fn take_non_empty(&mut self, name: &str) -> Option<String> {
        self.take(name).filter(|v| !v.is_empty())
    }

    fn take_number<T: std::str::FromStr>(&mut self, name: &str) -> CoreResult<Option<T>> {
        self.take(name)
            .map(|v| {
                v.trim()
                    .parse()
                    .map_err(|_| invalid(format!("Invalid value of raw setting '{name}'")))
            })
            .transpose()
    }

    fn take_bool(&mut self, name: &str) -> CoreResult<Option<bool>> {
        Ok(self.take_number::<i32>(name)?.map(|v| v != 0))
    }
}

/// Applies raw site settings (names as in `WinSCP.ini`) to `cfg`.
///
/// A setting without a counterpart in RustSCP is an error that names it. Values are never
/// repeated in messages, some of them are passwords.
pub(crate) fn apply_raw_settings(
    cfg: &mut SessionConfig,
    settings: Vec<(String, String)>,
    with_name: bool,
) -> CoreResult<()> {
    if settings.is_empty() {
        return Ok(());
    }
    let mut raw = RawSettings(settings);

    if with_name {
        if let Some(name) = raw.take_non_empty("Name") {
            cfg.name = name;
        }
    }

    let fs_protocol = raw.take_number::<u8>("FSProtocol")?;
    let ftps = raw.take_number::<u8>("Ftps")?;
    if fs_protocol.is_some() || ftps.is_some() {
        let (current_fs, current_ftps) = match cfg.protocol {
            Protocol::Scp => (0, 0),
            Protocol::Sftp => (2, 0),
            Protocol::Ftp => (5, 0),
            Protocol::FtpsImplicit => (5, 1),
            Protocol::FtpsExplicit => (5, 3),
            Protocol::WebDav => (6, 0),
            Protocol::WebDavs => (6, 1),
            Protocol::S3 if cfg.s3_endpoint.as_deref().is_some_and(|e| e.starts_with("http://")) => (7, 0),
            Protocol::S3 => (7, 1),
            Protocol::Local => return Err(invalid("Raw settings cannot be used with a local session")),
        };
        let ftps = ftps.unwrap_or(current_ftps);
        cfg.protocol = match (fs_protocol.unwrap_or(current_fs), ftps) {
            (0, _) => Protocol::Scp,
            (1 | 2, _) => Protocol::Sftp,
            (5, 0) => Protocol::Ftp,
            (5, 1) => Protocol::FtpsImplicit,
            (5, 3) => Protocol::FtpsExplicit,
            (6, 0) => Protocol::WebDav,
            (6, 1) => Protocol::WebDavs,
            (7, 0) => {
                cfg.s3_endpoint = Some(plain_s3_endpoint(&cfg.host, cfg.port));
                Protocol::S3
            }
            (7, 1) => Protocol::S3,
            _ => return Err(invalid("Unsupported combination of raw settings 'FSProtocol' and 'Ftps'")),
        };
    }

    let auto_name = cfg.name == default_session_name(&cfg.username, &cfg.host);
    if let Some(port) = raw.take_number::<u16>("PortNumber")? {
        cfg.port = port;
    }
    if let Some(host) = raw.take_non_empty("HostName") {
        match host.rsplit_once('@') {
            Some((user, host)) => {
                cfg.username = user.to_string();
                cfg.host = host.to_string();
            }
            None => cfg.host = host,
        }
        if auto_name {
            cfg.name = default_session_name(&cfg.username, &cfg.host);
        }
    }
    let mut credentials = Credentials {
        username: raw.take("UserName"),
        password: raw.take("PasswordPlain"),
        private_key: raw.take_non_empty("PublicKeyFile").map(PathBuf::from),
        passphrase: None,
    };
    if let Some(encoded) = raw.take_non_empty("Password") {
        if credentials.password.is_none() {
            let user = credentials.username.as_deref().unwrap_or(&cfg.username);
            credentials.password = Some(
                rscp_storage::decode_winscp_simple_password(&encoded, user, &cfg.host)
                    .ok_or_else(|| invalid("Raw setting 'Password' cannot be decoded; use 'PasswordPlain'"))?,
            );
        }
    }
    credentials.apply(cfg)?;

    if let Some(key) = raw.take_non_empty("SshHostKey") {
        cfg.expected_hostkey = Some(server_fingerprint(cfg.protocol, key)?);
    }
    if let Some(note) = raw.take("Note") {
        cfg.note = note;
    }
    if let Some(secs) = raw.take_number::<u64>("Timeout")? {
        cfg.timeout_secs = secs;
    }
    let ping_minutes = raw.take_number::<u64>("PingInterval")?;
    let ping_secs = match raw.take_number::<u64>("PingIntervalSecs")? {
        Some(secs) => Some(secs),
        None => raw.take_number::<u64>("PingIntervalSec")?,
    };
    if ping_minutes.is_some() || ping_secs.is_some() {
        // As in the original, the seconds are 30 unless they are given.
        let total = ping_minutes
            .unwrap_or(0)
            .saturating_mul(60)
            .saturating_add(ping_secs.unwrap_or(30));
        cfg.keepalive_secs = if total == 0 { 30 } else { total };
    }
    match raw.take_number::<u8>("PingType")? {
        None | Some(1) => {}
        Some(0) => cfg.keepalive_secs = 0,
        Some(_) => return Err(invalid("Raw setting 'PingType' supports 0 (off) and 1 (null packets) only")),
    }
    if let Some(on) = raw.take_bool("AgentFwd")? {
        cfg.ssh_agent_forwarding = on;
    }
    if let Some(on) = raw.take_bool("Compression")? {
        cfg.ssh_compression = on;
    }
    if let Some(on) = raw.take_bool("SynchronizeBrowsing")? {
        cfg.sync_browsing_on_connect = on;
    }
    if let Some(on) = raw.take_bool("UpdateDirectories")? {
        cfg.remember_last_dir = on;
    }
    if let Some(dir) = raw.take("LocalDirectory") {
        cfg.initial_local_dir = (!dir.is_empty()).then(|| PathBuf::from(dir));
    }
    if let Some(dir) = raw.take("RemoteDirectory") {
        cfg.initial_remote_dir = (!dir.is_empty()).then_some(dir);
    }
    if let Some(shell) = raw.take("Shell") {
        cfg.scp_shell = (!shell.is_empty()).then_some(shell);
    }
    if let Some(server) = raw.take("SftpServer") {
        cfg.sftp_server_cmd = (!server.is_empty()).then_some(server);
    }
    if let Some(on) = raw.take_bool("FtpPasvMode")? {
        cfg.ftp_passive = on;
    }
    if let Some(on) = raw.take_bool("DeleteToRecycleBin")? {
        cfg.recycle_deleted = on;
    }
    if let Some(on) = raw.take_bool("OverwrittenToRecycleBin")? {
        cfg.recycle_overwritten = on;
    }
    if let Some(dir) = raw.take("RecycleBinPath") {
        cfg.recycle_bin_path = dir;
    }
    if matches!(
        cfg.protocol,
        Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit
    ) {
        if let Some(commands) = raw.take("PostLoginCommands") {
            cfg.ftp_post_login_cmds = commands
                .lines()
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(str::to_string)
                .collect();
        }
    }
    if let Some(region) = raw.take_non_empty("S3DefaultRegion") {
        cfg.s3_region = Some(region);
    }
    if let Some(profile) = raw.take_non_empty("S3Profile") {
        cfg.aws_profile = Some(profile);
    }
    if let Some(style) = raw.take_number::<u8>("S3UrlStyle")? {
        cfg.s3_path_style = style != 0;
    }
    if let Some(token) = raw.take_non_empty("S3SessionToken") {
        match &mut cfg.auth {
            AuthMethod::AwsCredentials { session_token, .. } => *session_token = Some(token),
            _ => return Err(invalid("Raw setting 'S3SessionToken' needs an S3 session with an access key")),
        }
    }
    apply_raw_proxy(cfg, &mut raw)?;
    apply_raw_tunnel(cfg, &mut raw)?;

    raw.0.retain(|(name, value)| {
        !NEUTRAL_RAW_SETTINGS.iter().any(|n| n.eq_ignore_ascii_case(name))
            && !FIXED_RAW_SETTINGS
                .iter()
                .any(|(n, v)| n.eq_ignore_ascii_case(name) && *v == value.trim())
    });
    if !raw.0.is_empty() {
        let names: Vec<&str> = raw.0.iter().map(|(name, _)| name.as_str()).collect();
        return Err(invalid(format!(
            "Raw site settings not supported by RustSCP: {}",
            names.join(", ")
        )));
    }
    Ok(())
}

fn apply_raw_proxy(cfg: &mut SessionConfig, raw: &mut RawSettings) -> CoreResult<()> {
    let method = raw.take_number::<u8>("ProxyMethod")?;
    let host = raw.take("ProxyHost");
    let port = raw.take_number::<u16>("ProxyPort")?;
    let user = raw.take("ProxyUsername");
    let password = raw.take("ProxyPassword");
    if method.is_none() && host.is_none() && port.is_none() && user.is_none() && password.is_none() {
        return Ok(());
    }
    let (old_method, old_host, old_port, old_user, old_password) = match std::mem::take(&mut cfg.proxy) {
        ProxyConfig::None => (0, String::new(), 80, None, None),
        ProxyConfig::Socks5 {
            host,
            port,
            username,
            password,
        } => (2, host, port, username, password),
        ProxyConfig::HttpConnect {
            host,
            port,
            username,
            password,
        } => (3, host, port, username, password),
    };
    let method = method.unwrap_or(old_method);
    let host = host.unwrap_or(old_host);
    let port = port.unwrap_or(old_port);
    let username = user.or(old_user).filter(|u| !u.is_empty());
    let password = password.or(old_password).filter(|p| !p.is_empty());
    if matches!(method, 2 | 3) && host.is_empty() {
        return Err(invalid("Raw setting 'ProxyMethod' needs 'ProxyHost'"));
    }
    cfg.proxy = match method {
        0 => ProxyConfig::None,
        2 => ProxyConfig::Socks5 {
            host,
            port,
            username,
            password,
        },
        3 => ProxyConfig::HttpConnect {
            host,
            port,
            username,
            password,
        },
        _ => {
            return Err(invalid(
                "Raw setting 'ProxyMethod' supports 0 (none), 2 (SOCKS5) and 3 (HTTP) only",
            ))
        }
    };
    Ok(())
}

fn apply_raw_tunnel(cfg: &mut SessionConfig, raw: &mut RawSettings) -> CoreResult<()> {
    let enabled = raw.take_bool("Tunnel")?;
    let host = raw.take_non_empty("TunnelHostName");
    let port = raw.take_number::<u16>("TunnelPortNumber")?;
    let user = raw.take("TunnelUserName");
    let password = raw.take_non_empty("TunnelPasswordPlain");
    let key = raw.take_non_empty("TunnelPublicKeyFile").map(PathBuf::from);
    let passphrase = raw.take_non_empty("TunnelPassphrasePlain");
    if enabled.is_none()
        && host.is_none()
        && port.is_none()
        && user.is_none()
        && password.is_none()
        && key.is_none()
        && passphrase.is_none()
    {
        return Ok(());
    }
    let mut tunnel = cfg.ssh_tunnel.take().unwrap_or(SshTunnelConfig {
        port: 22,
        auth: AuthMethod::Agent,
        ..Default::default()
    });
    if let Some(on) = enabled {
        tunnel.enabled = on;
    }
    if let Some(port) = port {
        tunnel.port = port;
    }
    if let Some(user) = user {
        tunnel.username = user;
    }
    if let Some(host) = host {
        match host.rsplit_once('@') {
            Some((user, host)) => {
                tunnel.username = user.to_string();
                tunnel.host = host.to_string();
            }
            None => tunnel.host = host,
        }
    }
    match (key, password, passphrase) {
        (Some(path), _, passphrase) => tunnel.auth = AuthMethod::PrivateKey { path, passphrase },
        (None, _, Some(new)) => match &mut tunnel.auth {
            AuthMethod::PrivateKey { passphrase, .. } => *passphrase = Some(new),
            _ => return Err(invalid("Raw setting 'TunnelPassphrasePlain' needs 'TunnelPublicKeyFile'")),
        },
        (None, Some(pw), None) => tunnel.auth = AuthMethod::Password(pw),
        (None, None, None) => {}
    }
    if tunnel.enabled && tunnel.host.is_empty() {
        return Err(invalid("Raw setting 'Tunnel' needs 'TunnelHostName'"));
    }
    cfg.ssh_tunnel = Some(tunnel);
    Ok(())
}

/// Replaces the password of a session URL by `***` and drops its `;name=value` parameters.
///
/// The URL can be wrong: without some of its slashes, or with characters in the password that should
/// have been encoded. Everything from the first colon to the last `@` is replaced then.
pub fn mask_session_url(url: &str) -> String {
    let start = match url.find("://") {
        Some(p) if !url[..p].trim_end_matches(':').contains([':', '@']) => p + 3,
        // None, or it is in the password.
        _ => 0,
    };
    let (scheme, rest) = url.split_at(start);
    if scheme.eq_ignore_ascii_case("local://") {
        return url.to_string();
    }
    let (user_info, host_info, tail) = split_authority(rest);
    let host = parse_host_port(host_info).ok().filter(|_| !host_info.contains(';'));
    let has_host = host.is_some_and(|(_, port)| {
        // `joe:/pw@host` and `joe:12/pw@host` look like a host with a port.
        let is_login = user_info.is_empty() && port.is_some() && !host_info.starts_with('[');
        !(tail.contains('@') && (host_info.ends_with(':') || is_login))
    });
    if has_host {
        if user_info.is_empty() {
            return match tail.strip_prefix("//") {
                // The colon after the scheme is missing.
                Some(rest) if scheme.is_empty() => {
                    format!("{host_info}//{}", mask_session_url(rest))
                }
                _ => url.to_string(),
            };
        }
        let credentials = user_info.split(';').next().unwrap_or("");
        let masked = match credentials.split_once(':') {
            Some((user, _)) => format!("{user}:***"),
            None => credentials.to_string(),
        };
        return format!("{scheme}{masked}@{host_info}{tail}");
    }
    let Some(from) = rest.find([':', ';']) else {
        return url.to_string();
    };
    let to = rest.rfind('@').filter(|at| *at > from).unwrap_or(rest.len());
    let is_windows_path = scheme.is_empty()
        && to == rest.len()
        && from == 1
        && rest.starts_with(|c: char| c.is_ascii_alphabetic());
    if is_windows_path {
        return url.to_string();
    }
    format!("{scheme}{}:***{}", &rest[..from], &rest[to..])
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

pub(crate) fn percent_decode(input: &str) -> String {
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16)).map(|d| d as u8);
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let (Some(hi), Some(lo)) = (hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_component(input: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Scripts escape a quote by doubling it; a backslash has no special meaning there.
fn escape_script_arg(input: &str) -> String {
    input.replace('"', "\"\"")
}

/// The command line follows the same quoting rules as scripts.
fn escape_cli_arg(input: &str) -> String {
    escape_script_arg(input)
}

fn escape_batch_arg(input: &str) -> String {
    escape_cli_arg(input).replace('%', "%%")
}

fn escape_powershell_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '`' => out.push_str("``"),
            '"' => out.push_str("`\""),
            '$' => out.push_str("`$"),
            '\r' => out.push_str("`r"),
            '\n' => out.push_str("`n"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_csharp_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

fn resolve_session_host(config: &SessionConfig) -> String {
    if config.protocol == Protocol::S3 && config.host.is_empty() {
        config
            .s3_endpoint
            .as_deref()
            .and_then(|ep| Url::parse(ep).ok())
            .and_then(|u| u.host_str().map(|h| strip_ipv6_brackets(h).to_string()))
            .unwrap_or_default()
    } else {
        strip_ipv6_brackets(&config.host).to_string()
    }
}

/// Options controlling what components are included in generated session URLs and code snippets.
#[derive(Debug, Clone)]
pub struct UrlGenOptions {
    pub include_password: bool,
    pub include_username: bool,
    pub include_hostkey: bool,
    pub include_remote_dir: bool,
    pub include_advanced: bool,
}

impl Default for UrlGenOptions {
    fn default() -> Self {
        Self {
            include_password: false,
            include_username: true,
            include_hostkey: true,
            include_remote_dir: true,
            include_advanced: true,
        }
    }
}

/// Output format for generated automation code snippets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CodeGenFormat {
    #[default]
    ScriptFile,
    BatchFile,
    CommandLine,
    PowerShell,
    CSharpDotNet,
}

/// The login as far as the options let it be in generated URLs and code.
struct ShownLogin<'a> {
    user: &'a str,
    password: Option<&'a str>,
    key_file: Option<Cow<'a, str>>,
    /// Only along with the key: alone it would be taken for the password and sent to the server.
    passphrase: Option<&'a str>,
}

impl<'a> ShownLogin<'a> {
    fn new(config: &'a SessionConfig, opts: &UrlGenOptions) -> Self {
        let user = match &config.auth {
            AuthMethod::Anonymous => "",
            AuthMethod::AwsCredentials { access_key, .. } => access_key,
            _ => &config.username,
        };
        let password = match &config.auth {
            AuthMethod::AwsCredentials {
                secret_key: secret, ..
            }
            | AuthMethod::BearerToken(secret) => Some(secret.as_str()),
            _ => config.login_password(),
        };
        let (key_file, passphrase) = match &config.auth {
            AuthMethod::PrivateKey { path, passphrase }
                if opts.include_advanced && !path.as_os_str().is_empty() =>
            {
                (Some(path.to_string_lossy()), passphrase.as_deref())
            }
            _ => (None, None),
        };
        let is_shown = |secret: &&str| opts.include_password && !secret.is_empty();
        Self {
            user: if opts.include_username { user } else { "" },
            password: password.filter(is_shown),
            key_file,
            passphrase: passphrase.filter(is_shown),
        }
    }
}

/// Generate a WinSCP-compatible session URL from a `SessionConfig` using granular options.
///
/// When `opts.include_password` is `false`, the URL has no password or other secret at all, so that
/// whoever opens it is asked for one.
pub fn generate_session_url_with_options(config: &SessionConfig, opts: &UrlGenOptions) -> String {
    use std::fmt::Write;

    if config.protocol == Protocol::Local {
        let path = if opts.include_remote_dir {
            config
                .initial_remote_dir
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&config.host)
                .replace('\\', "/")
        } else {
            config.host.replace('\\', "/")
        };
        return format!("local://{path}");
    }

    let scheme = config.protocol.scheme();
    let login = ShownLogin::new(config, opts);
    let (secret, raw_password) = match &login.key_file {
        Some(_) => (login.passphrase, login.password),
        None => (login.password, None),
    };

    let profile = config.aws_profile.as_deref().filter(|profile| {
        config.protocol == Protocol::S3 && opts.include_advanced && !profile.trim().is_empty()
    });

    // Without a directory or anything to move there, the settings have no effect.
    let uses_bin = opts.include_advanced
        && !config.recycle_bin_path.trim().is_empty()
        && (config.recycle_deleted || config.recycle_overwritten);

    let mut out = format!("{scheme}://");
    let has_raw_settings = raw_password.is_some() || profile.is_some() || uses_bin;
    if !login.user.is_empty() || secret.is_some() || has_raw_settings {
        out.push_str(&percent_encode_component(login.user));
        if let Some(secret) = secret {
            out.push(':');
            out.push_str(&percent_encode_component(secret));
        }
        if let Some(password) = raw_password {
            out.push_str(";x-PasswordPlain=");
            out.push_str(&percent_encode_component(password));
        }
        if let Some(profile) = profile {
            out.push_str(";x-S3Profile=");
            out.push_str(&percent_encode_component(profile));
        }
        if uses_bin {
            if config.recycle_deleted {
                out.push_str(";x-DeleteToRecycleBin=1");
            }
            if config.recycle_overwritten {
                out.push_str(";x-OverwrittenToRecycleBin=1");
            }
            out.push_str(";x-RecycleBinPath=");
            out.push_str(&percent_encode_component(&config.recycle_bin_path));
        }
        out.push('@');
    }

    let resolved_host = resolve_session_host(config);
    if resolved_host.contains(':') {
        out.push('[');
        out.push_str(&resolved_host);
        out.push(']');
    } else {
        out.push_str(&resolved_host);
    }

    if config.port != 0 && config.port != config.protocol.default_port() {
        let _ = write!(out, ":{}", config.port);
    }

    if opts.include_remote_dir {
        if let Some(dir) = config
            .initial_remote_dir
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            let trimmed = dir.trim_start_matches('/');
            if !trimmed.is_empty() {
                out.push('/');
                let encoded = trimmed
                    .split('/')
                    .map(percent_encode_component)
                    .collect::<Vec<_>>()
                    .join("/");
                out.push_str(&encoded);
            }
        }
    }

    let mut query: Vec<String> = Vec::new();
    if opts.include_hostkey {
        if let Some(hk) = config
            .expected_hostkey
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            query.push(format!("hostkey={}", percent_encode_component(hk)));
        }
    }
    if opts.include_advanced {
        if let Some(key_file) = &login.key_file {
            query.push(format!("privatekey={}", percent_encode_component(key_file)));
        }
        if config.protocol == Protocol::S3 {
            if let Some(r) = config.s3_region.as_deref().filter(|s| !s.is_empty()) {
                query.push(format!("region={}", percent_encode_component(r)));
            }
            if let Some(b) = config.s3_bucket.as_deref().filter(|s| !s.is_empty()) {
                query.push(format!("bucket={}", percent_encode_component(b)));
            }
            if let Some(ep) = config.s3_endpoint.as_deref().filter(|s| !s.is_empty()) {
                query.push(format!("endpoint={}", percent_encode_component(ep)));
            }
            if !config.s3_path_style {
                query.push("pathstyle=0".to_string());
            }
        }
        if let Some(bp) = config
            .webdav_base_path
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            query.push(format!("basepath={}", percent_encode_component(bp)));
        }
        if matches!(
            config.protocol,
            Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit
        ) && !config.ftp_passive
        {
            query.push("passive=0".to_string());
        }
        if config.accept_invalid_certs {
            query.push("insecure=1".to_string());
        }
    }

    if !query.is_empty() {
        out.push('?');
        out.push_str(&query.join("&"));
    }

    out
}

/// Generate a WinSCP-compatible session URL from a `SessionConfig`.
///
/// When `include_password` is `false`, any password or other secret is left out.
pub fn generate_session_url(config: &SessionConfig, include_password: bool) -> String {
    generate_session_url_with_options(
        config,
        &UrlGenOptions {
            include_password,
            ..Default::default()
        },
    )
}

/// Generate a ready-to-use automation code snippet for the given session and target format.
pub fn generate_code_snippet(
    config: &SessionConfig,
    format: CodeGenFormat,
    opts: &UrlGenOptions,
) -> String {
    let url = generate_session_url_with_options(config, opts);
    let remote_dir = if opts.include_remote_dir {
        config
            .initial_remote_dir
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
    } else {
        "/"
    };

    match format {
        CodeGenFormat::ScriptFile => {
            let mut lines = vec![
                "# RustSCP / WinSCP automation script".to_string(),
                "option batch abort".to_string(),
                "option confirm off".to_string(),
                format!("open \"{}\"", escape_script_arg(&url)),
            ];
            if let Some(local_dir) = &config.initial_local_dir {
                lines.push(format!(
                    "lcd \"{}\"",
                    escape_script_arg(&local_dir.to_string_lossy())
                ));
            }
            lines.push(format!("cd \"{}\"", escape_script_arg(remote_dir)));
            lines.push("# Transfer examples:".to_string());
            lines.push("put local_file.txt".to_string());
            lines.push("# get remote_file.txt".to_string());
            lines.push("exit".to_string());
            lines.join("\n")
        }
        CodeGenFormat::BatchFile => {
            let mut cmds = vec![
                "option batch abort".to_string(),
                "option confirm off".to_string(),
                format!("open \"{}\"", escape_script_arg(&url)),
            ];
            if let Some(local_dir) = &config.initial_local_dir {
                cmds.push(format!(
                    "lcd \"{}\"",
                    escape_script_arg(&local_dir.to_string_lossy())
                ));
            }
            cmds.push(format!("cd \"{}\"", escape_script_arg(remote_dir)));
            cmds.push("put local_file.txt".to_string());
            cmds.push("exit".to_string());

            let mut lines = vec![
                "@echo off".to_string(),
                "REM RustSCP / WinSCP batch automation script".to_string(),
                String::new(),
                "rscp.exe ^".to_string(),
                "  /log=\"rscp.log\" ^".to_string(),
                "  /command ^".to_string(),
            ];
            for (i, cmd) in cmds.iter().enumerate() {
                let cont = if i + 1 < cmds.len() { " ^" } else { "" };
                lines.push(format!("    \"{}\"{cont}", escape_batch_arg(cmd)));
            }
            lines.push(String::new());
            lines.push("set RSCP_RESULT=%ERRORLEVEL%".to_string());
            lines.push("if %RSCP_RESULT% equ 0 (".to_string());
            lines.push("  echo Success".to_string());
            lines.push(") else (".to_string());
            lines.push("  echo Error (%RSCP_RESULT%)".to_string());
            lines.push(")".to_string());
            lines.push("exit /b %RSCP_RESULT%".to_string());
            lines.join("\n")
        }
        CodeGenFormat::CommandLine => {
            let mut cmds = vec![
                "option batch abort".to_string(),
                "option confirm off".to_string(),
                format!("open \"{}\"", escape_script_arg(&url)),
            ];
            if let Some(local_dir) = &config.initial_local_dir {
                cmds.push(format!(
                    "lcd \"{}\"",
                    escape_script_arg(&local_dir.to_string_lossy())
                ));
            }
            cmds.push(format!("cd \"{}\"", escape_script_arg(remote_dir)));
            cmds.push("put local_file.txt".to_string());
            cmds.push("exit".to_string());

            let formatted_cmds = cmds
                .iter()
                .map(|c| format!("\"{}\"", escape_cli_arg(c)))
                .collect::<Vec<_>>()
                .join(" ");
            format!("rscp /log=\"rscp.log\" /command {formatted_cmds}")
        }
        CodeGenFormat::PowerShell => generate_powershell_snippet(config, opts, remote_dir),
        CodeGenFormat::CSharpDotNet => generate_csharp_snippet(config, opts, remote_dir),
    }
}

fn dotnet_protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Sftp => "Sftp",
        Protocol::Scp => "Scp",
        Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit => "Ftp",
        Protocol::WebDav | Protocol::WebDavs => "Webdav",
        Protocol::S3 => "S3",
        Protocol::Local => "Sftp",
    }
}

/// Name of the property for the fingerprint of the server.
fn dotnet_fingerprint_name(protocol: Protocol) -> &'static str {
    if is_ssh(protocol) {
        "SshHostKeyFingerprint"
    } else {
        "TlsHostCertificateFingerprint"
    }
}

fn format_remote_target_dir(remote_dir: &str) -> String {
    if remote_dir.ends_with('/') {
        remote_dir.to_string()
    } else {
        format!("{remote_dir}/")
    }
}

fn generate_powershell_snippet(
    config: &SessionConfig,
    opts: &UrlGenOptions,
    remote_dir: &str,
) -> String {
    let host = resolve_session_host(config);
    let login = ShownLogin::new(config, opts);
    let proto_name = dotnet_protocol_name(config.protocol);

    let mut props = vec![
        format!("    Protocol = [WinSCP.Protocol]::{proto_name}"),
        format!("    HostName = \"{}\"", escape_powershell_str(&host)),
    ];

    if config.port != 0 && config.port != config.protocol.default_port() {
        props.push(format!("    PortNumber = {}", config.port));
    }
    if !login.user.is_empty() {
        props.push(format!(
            "    UserName = \"{}\"",
            escape_powershell_str(login.user)
        ));
    }
    for (name, secret) in [
        ("Password", login.password),
        ("PrivateKeyPassphrase", login.passphrase),
    ] {
        if let Some(secret) = secret {
            let value = escape_powershell_str(secret);
            props.push(format!("    {name} = \"{value}\""));
        }
    }
    if opts.include_hostkey {
        if let Some(hk) = config
            .expected_hostkey
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            props.push(format!(
                "    {} = \"{}\"",
                dotnet_fingerprint_name(config.protocol),
                escape_powershell_str(hk)
            ));
        }
    }
    match config.protocol {
        Protocol::FtpsExplicit => {
            props.push("    FtpSecure = [WinSCP.FtpSecure]::Explicit".to_string());
        }
        Protocol::FtpsImplicit => {
            props.push("    FtpSecure = [WinSCP.FtpSecure]::Implicit".to_string());
        }
        Protocol::WebDavs => {
            props.push("    WebdavSecure = $true".to_string());
        }
        _ => {}
    }
    if opts.include_advanced {
        if let Some(key_file) = &login.key_file {
            props.push(format!(
                "    SshPrivateKeyPath = \"{}\"",
                escape_powershell_str(key_file)
            ));
        }
        if let Some(bp) = config
            .webdav_base_path
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            props.push(format!(
                "    WebdavRoot = \"{}\"",
                escape_powershell_str(bp)
            ));
        }
        if matches!(
            config.protocol,
            Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit
        ) && !config.ftp_passive
        {
            props.push("    FtpMode = [WinSCP.FtpMode]::Active".to_string());
        }
        if config.accept_invalid_certs {
            props.push("    GiveUpSecurityAndAcceptAnyTlsHostCertificate = $true".to_string());
        }
    }

    let mut lines = vec![
        "# RustSCP / WinSCP PowerShell (.NET Assembly) script".to_string(),
        "Add-Type -Path \"WinSCPnet.dll\"".to_string(),
        String::new(),
        "$sessionOptions = New-Object WinSCP.SessionOptions -Property @{".to_string(),
    ];
    lines.extend(props);
    lines.push("}".to_string());

    if opts.include_advanced && config.protocol == Protocol::S3 {
        if let Some(region) = config.s3_region.as_deref().filter(|s| !s.is_empty()) {
            lines.push(format!(
                "$sessionOptions.AddRawSettings(\"S3DefaultRegion\", \"{}\")",
                escape_powershell_str(region)
            ));
        }
    }

    let local_source = config
        .initial_local_dir
        .as_ref()
        .map(|d| format!("{}\\local_file.txt", d.to_string_lossy().trim_end_matches(['\\', '/'])))
        .unwrap_or_else(|| "local_file.txt".to_string());
    let remote_target = format_remote_target_dir(remote_dir);

    lines.push(String::new());
    lines.push("$session = New-Object WinSCP.Session".to_string());
    lines.push("try {".to_string());
    lines.push("    $session.Open($sessionOptions)".to_string());
    lines.push(format!(
        "    $session.PutFiles(\"{}\", \"{}\").Check()",
        escape_powershell_str(&local_source),
        escape_powershell_str(&remote_target)
    ));
    lines.push("} finally {".to_string());
    lines.push("    $session.Dispose()".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}

fn generate_csharp_snippet(
    config: &SessionConfig,
    opts: &UrlGenOptions,
    remote_dir: &str,
) -> String {
    let host = resolve_session_host(config);
    let login = ShownLogin::new(config, opts);
    let proto_name = dotnet_protocol_name(config.protocol);

    let mut props = vec![
        format!("            Protocol = Protocol.{proto_name},"),
        format!("            HostName = \"{}\",", escape_csharp_str(&host)),
    ];

    if config.port != 0 && config.port != config.protocol.default_port() {
        props.push(format!("            PortNumber = {},", config.port));
    }
    if !login.user.is_empty() {
        props.push(format!(
            "            UserName = \"{}\",",
            escape_csharp_str(login.user)
        ));
    }
    for (name, secret) in [
        ("Password", login.password),
        ("PrivateKeyPassphrase", login.passphrase),
    ] {
        if let Some(secret) = secret {
            let value = escape_csharp_str(secret);
            props.push(format!("            {name} = \"{value}\","));
        }
    }
    if opts.include_hostkey {
        if let Some(hk) = config
            .expected_hostkey
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            props.push(format!(
                "            {} = \"{}\",",
                dotnet_fingerprint_name(config.protocol),
                escape_csharp_str(hk)
            ));
        }
    }
    match config.protocol {
        Protocol::FtpsExplicit => {
            props.push("            FtpSecure = FtpSecure.Explicit,".to_string());
        }
        Protocol::FtpsImplicit => {
            props.push("            FtpSecure = FtpSecure.Implicit,".to_string());
        }
        Protocol::WebDavs => {
            props.push("            WebdavSecure = true,".to_string());
        }
        _ => {}
    }
    if opts.include_advanced {
        if let Some(key_file) = &login.key_file {
            props.push(format!(
                "            SshPrivateKeyPath = \"{}\",",
                escape_csharp_str(key_file)
            ));
        }
        if let Some(bp) = config
            .webdav_base_path
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            props.push(format!(
                "            WebdavRoot = \"{}\",",
                escape_csharp_str(bp)
            ));
        }
        if matches!(
            config.protocol,
            Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit
        ) && !config.ftp_passive
        {
            props.push("            FtpMode = FtpMode.Active,".to_string());
        }
        if config.accept_invalid_certs {
            props.push("            GiveUpSecurityAndAcceptAnyTlsHostCertificate = true,".to_string());
        }
    }

    let local_source = config
        .initial_local_dir
        .as_ref()
        .map(|d| format!("{}\\local_file.txt", d.to_string_lossy().trim_end_matches(['\\', '/'])))
        .unwrap_or_else(|| "local_file.txt".to_string());
    let remote_target = format_remote_target_dir(remote_dir);

    let mut lines = vec![
        "// RustSCP / WinSCP C# (.NET Assembly) snippet".to_string(),
        "using System;".to_string(),
        "using WinSCP;".to_string(),
        String::new(),
        "class Program".to_string(),
        "{".to_string(),
        "    public static int Main()".to_string(),
        "    {".to_string(),
        "        SessionOptions sessionOptions = new SessionOptions".to_string(),
        "        {".to_string(),
    ];
    lines.extend(props);
    lines.push("        };".to_string());

    if opts.include_advanced && config.protocol == Protocol::S3 {
        if let Some(region) = config.s3_region.as_deref().filter(|s| !s.is_empty()) {
            lines.push(format!(
                "        sessionOptions.AddRawSettings(\"S3DefaultRegion\", \"{}\");",
                escape_csharp_str(region)
            ));
        }
    }

    lines.push(String::new());
    lines.push("        using (Session session = new Session())".to_string());
    lines.push("        {".to_string());
    lines.push("            session.Open(sessionOptions);".to_string());
    lines.push(format!(
        "            session.PutFiles(\"{}\", \"{}\").Check();",
        escape_csharp_str(&local_source),
        escape_csharp_str(&remote_target)
    ));
    lines.push("        }".to_string());
    lines.push("        return 0;".to_string());
    lines.push("    }".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}

/// Generate a ready-to-run WinSCP / RustSCP script block for the given session.
///
/// Passwords are left out of the generated `open` command.
pub fn generate_script_snippet(config: &SessionConfig) -> String {
    generate_code_snippet(config, CodeGenFormat::ScriptFile, &UrlGenOptions::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sftp_and_s3_urls() {
        let cfg = parse_session_url("sftp://alice:p%40ss@example.com:2222/var/www?hostkey=SHA256:xyz")
            .unwrap();
        assert_eq!(cfg.protocol, Protocol::Sftp);
        assert_eq!(cfg.host, "example.com");
        assert_eq!(cfg.port, 2222);
        assert_eq!(cfg.username, "alice");
        assert_eq!(cfg.expected_hostkey.as_deref(), Some("SHA256:xyz"));
        assert_eq!(cfg.initial_remote_dir.as_deref(), Some("/var/www"));
        match cfg.auth {
            AuthMethod::Password(pw) => assert_eq!(pw, "p@ss"),
            _ => panic!("expected password"),
        }

        let s3 = parse_session_url("s3://AKIA:SECRET@s3.us-east-1.amazonaws.com/mybucket?region=us-west-2")
            .unwrap();
        assert_eq!(s3.protocol, Protocol::S3);
        assert_eq!(s3.s3_region.as_deref(), Some("us-west-2"));
        assert_eq!(s3.s3_bucket.as_deref(), Some("mybucket"));
        assert_eq!(s3.initial_remote_dir, None);
    }

    #[test]
    fn preserves_plus_in_sha256_hostkey_query() {
        let cfg = parse_session_url(
            "sftp://alice@example.com/srv?hostkey=SHA256:ab+cd/ef+gh123=",
        )
        .unwrap();
        assert_eq!(
            cfg.expected_hostkey.as_deref(),
            Some("SHA256:ab+cd/ef+gh123=")
        );
    }

    #[test]
    fn parses_local_case_insensitive_percent_decoded_and_unc() {
        let cfg = parse_session_url("LOCAL://C:/My%20Docs/test").unwrap();
        assert_eq!(cfg.protocol, Protocol::Local);
        assert_eq!(cfg.initial_remote_dir.as_deref(), Some("C:/My Docs/test"));

        let unc = parse_session_url("local:////fileserver/share/dir%201").unwrap();
        assert_eq!(unc.protocol, Protocol::Local);
        assert_eq!(
            unc.initial_remote_dir.as_deref(),
            Some("//fileserver/share/dir 1")
        );
    }

    #[test]
    fn strips_and_rewraps_ipv6_hosts() {
        let cfg = parse_session_url("sftp://alice@[2001:db8::1]:2222/var/log").unwrap();
        assert_eq!(cfg.host, "2001:db8::1");
        assert_eq!(cfg.port, 2222);

        let url = generate_session_url(&cfg, true);
        assert_eq!(url, "sftp://alice@[2001:db8::1]:2222/var/log");
    }

    #[test]
    fn parses_and_generates_s3_bucket_path_endpoint_pathstyle_and_webdav_basepath() {
        let s3 = parse_session_url(
            "s3://AKIA:SECRET@s3.example.com/mybucket/sub/dir?region=eu-west-1&pathstyle=0",
        )
        .unwrap();
        assert_eq!(s3.s3_bucket.as_deref(), Some("mybucket"));
        assert_eq!(s3.initial_remote_dir.as_deref(), Some("/sub/dir"));
        assert!(!s3.s3_path_style);

        let s3_from_endpoint = SessionConfig {
            protocol: Protocol::S3,
            host: String::new(),
            s3_endpoint: Some("https://minio.internal:9000".into()),
            s3_bucket: Some("backups".into()),
            s3_path_style: false,
            auth: AuthMethod::AwsCredentials {
                access_key: "AKIA".into(),
                secret_key: "SEC".into(),
                session_token: None,
            },
            ..Default::default()
        };
        let s3_url = generate_session_url(&s3_from_endpoint, true);
        assert!(s3_url.starts_with("s3://AKIA:SEC@minio.internal"));
        assert!(s3_url.contains("bucket=backups"));
        assert!(s3_url.contains("pathstyle=0"));

        let dav = parse_session_url(
            "davs://:tok123@dav.example.com/files?basepath=%2Fremote.php%2Fdav",
        )
        .unwrap();
        assert_eq!(dav.username, "");
        assert_eq!(dav.webdav_base_path.as_deref(), Some("/remote.php/dav"));

        let bearer_cfg = SessionConfig {
            protocol: Protocol::WebDavs,
            host: "dav.example.com".into(),
            port: 443,
            username: String::new(),
            auth: AuthMethod::BearerToken("my-secret-token".into()),
            webdav_base_path: Some("/remote.php/dav".into()),
            ..Default::default()
        };
        let without_token = generate_session_url(&bearer_cfg, false);
        assert!(without_token.starts_with("davs://dav.example.com?"));
        assert!(without_token.contains("basepath=%2Fremote.php%2Fdav"));
        let with_token = generate_session_url(&bearer_cfg, true);
        assert!(with_token.starts_with("davs://:my-secret-token@dav.example.com?"));
    }

    #[test]
    fn parses_connection_and_session_parameters() {
        let cfg = parse_session_url(
            "winscp-sftp://joe:p%40ss;fingerprint=ssh-ed25519-aB-_9;x-name=My%20Site;x-Compression=1;x-proxymethod=2;x-proxyhost=px@h.example.com/dir%3Ba;save",
        )
        .unwrap();
        assert_eq!((cfg.username.as_str(), cfg.name.as_str()), ("joe", "My Site"));
        assert!(matches!(&cfg.auth, AuthMethod::Password(p) if p == "p@ss"));
        assert_eq!(cfg.expected_hostkey.as_deref(), Some("ssh-ed25519 SHA256:aB+/9"));
        assert!(cfg.ssh_compression);
        assert!(matches!(&cfg.proxy, ProxyConfig::Socks5 { host, .. } if host == "px"));
        assert_eq!(cfg.initial_remote_dir.as_deref(), Some("/dir;a"));

        for url in [
            "sftp://joe:s3cret;unknown=1@h/",
            "sftp://joe:s3cret;x-NoSuchSetting=1@h/",
            "sftp://joe:s3cret@h/dir;what",
            "sftp://joe:s3cret@h:port/",
            "sftp://joe:s3cret@/dir",
            "gopher://joe:s3cret@h/",
            "joe:s3cret@h",
        ] {
            let error = parse_session_url(url).unwrap_err().to_string();
            assert!(!error.contains("s3cret"), "{error}");
        }
    }

    #[test]
    fn parses_urls_like_winscp() {
        let cfg = parse_session_url("ssh://a@b@h/what?is=this").unwrap();
        assert_eq!((cfg.protocol, cfg.username.as_str()), (Protocol::Sftp, "a@b"));
        assert_eq!(cfg.initial_remote_dir.as_deref(), Some("/what?is=this"));
        let cfg = parse_session_url("s3plain://k:s@minio:9000/bucket").unwrap();
        assert_eq!((cfg.protocol, cfg.port), (Protocol::S3, 9000));
        assert_eq!(cfg.s3_endpoint.as_deref(), Some("http://minio:9000"));
        let cfg = parse_session_url("https://k:s@s3.eu-west-1.amazonaws.com/b").unwrap();
        assert_eq!(cfg.protocol, Protocol::S3);
        assert_eq!(parse_session_url("https://dav.example.com").unwrap().protocol, Protocol::WebDavs);
        assert_eq!(parse_session_url("sftp://h/%zz%\u{e9}%").unwrap().initial_remote_dir.as_deref(), Some("/%zz%\u{e9}%"));
        assert!(has_explicit_port("ftp://u:1@h:21/x") && !has_explicit_port("ftp://u:1@h/x:21"));
    }

    #[test]
    fn keepalive_is_in_minutes_and_seconds() {
        for (settings, secs) in [
            ("x-PingIntervalSecs=15", 15),
            ("x-PingInterval=2;x-PingIntervalSecs=5", 125),
            ("x-PingInterval=1", 90),
            ("x-PingInterval=0;x-PingIntervalSecs=0", 30),
            ("x-PingInterval=1;x-PingType=0", 0),
        ] {
            let cfg = parse_session_url(&format!("sftp://joe;{settings}@h/")).unwrap();
            assert_eq!(cfg.keepalive_secs, secs, "{settings}");
        }
    }

    #[test]
    fn masks_passwords_in_urls() {
        for (url, masked) in [
            ("sftp://joe:pw@h/a@b", "sftp://joe:***@h/a@b"),
            ("sftp://joe:p@w;x-proxypassword=z@h", "sftp://joe:***@h"),
            ("sftp://joe@h", "sftp://joe@h"),
            ("sftp://joe:pw@[::1]:22/a:b@c", "sftp://joe:***@[::1]:22/a:b@c"),
            ("http://h:8080/a/b;save", "http://h:8080/a/b;save"),
            ("sftp://h:/dir?privatekey=C:/k.ppk", "sftp://h:/dir?privatekey=C:/k.ppk"),
            ("local:///C:/a@b/c:d", "local:///C:/a@b/c:d"),
            ("site/path", "site/path"),
            ("site/path/a:b@c", "site/path/a:b@c"),
            (r"C:\dir\file", r"C:\dir\file"),
        ] {
            assert_eq!(mask_session_url(url), masked);
        }
    }

    #[test]
    fn masks_passwords_in_wrong_urls() {
        for (url, masked) in [
            ("sftp://joe:p/w@h/dir", "sftp://joe:***@h/dir"),
            ("sftp://joe:/pw@h", "sftp://joe:***@h"),
            ("sftp://joe:p:/@?;w@h:22/dir", "sftp://joe:***@h:22/dir"),
            ("sftp://joe:p?w/x@h", "sftp://joe:***@h"),
            ("sftp://joe:a://b@h", "sftp://joe:***@h"),
            ("ftp://joe@example.com:p/w@h", "ftp://joe@example.com:***@h"),
            ("sftp://joe;x-PasswordPlain=p/w@h", "sftp://joe:***@h"),
            ("sftp://joe:p;x-ProxyPassword=q/w@h", "sftp://joe:***@h"),
            ("sftp://joe:pw", "sftp://joe:***"),
            ("sftp:///joe:pw@h", "sftp:///joe:***@h"),
            ("sftp:/joe:pw@h/dir", "sftp:***@h/dir"),
            ("sftp:joe:pw@h", "sftp:***@h"),
            ("sftp:://joe:pw@h", "sftp:://joe:***@h"),
            ("joe:pw@h/dir", "joe:***@h/dir"),
            ("joe:p/w@h", "joe:***@h"),
            ("joe:a://b@h", "joe:***@h"),
            ("joe:p", "joe:***"),
            ("sftp://joe:01/02/1990@h/dir", "sftp://joe:***@h/dir"),
            ("joe:2024/Ab@h", "joe:***@h"),
            ("sftp//joe:pw@h/dir", "sftp//joe:***@h/dir"),
            ("sftp//joe:01/2@h", "sftp//joe:***@h"),
            // These are right.
            ("sftp//joe@h/dir", "sftp//joe@h/dir"),
            ("sftp://[::1]:22/a@b", "sftp://[::1]:22/a@b"),
            ("sftp://joe@h:2222/a@b", "sftp://joe@h:2222/a@b"),
            ("site/path/a:b@c", "site/path/a:b@c"),
        ] {
            assert_eq!(mask_session_url(url), masked, "{url}");
        }
    }

    fn key_config(passphrase: Option<&str>, password: Option<&str>) -> SessionConfig {
        SessionConfig {
            host: "h".into(),
            username: "joe".into(),
            auth: AuthMethod::PrivateKey {
                path: PathBuf::from("C:/keys/id one"),
                passphrase: passphrase.map(str::to_string),
            },
            extra_password: password.map(str::to_string),
            ..Default::default()
        }
    }

    /// Passphrase and password of a session with a private key.
    fn key_secrets(cfg: &SessionConfig) -> (Option<&str>, Option<&str>) {
        match &cfg.auth {
            AuthMethod::PrivateKey { passphrase, .. } => {
                (passphrase.as_deref(), cfg.extra_password.as_deref())
            }
            other => panic!("private key expected, not {other:?}"),
        }
    }

    #[test]
    fn url_without_a_password_can_be_used_again() {
        let with_auth = |protocol: Protocol, auth: AuthMethod| SessionConfig {
            protocol,
            host: "h.example.com".into(),
            port: protocol.default_port(),
            username: "joe".into(),
            auth,
            ..Default::default()
        };
        let aws = AuthMethod::AwsCredentials {
            access_key: "joe".into(),
            secret_key: "s3cret".into(),
            session_token: None,
        };
        for cfg in [
            with_auth(Protocol::Sftp, AuthMethod::Password("s3cret".into())),
            with_auth(Protocol::Ftp, AuthMethod::Password("s3cret".into())),
            with_auth(Protocol::S3, aws),
        ] {
            let url = generate_session_url(&cfg, false);
            assert!(!url.contains('*') && !url.contains("s3cret"), "{url}");
            let again = parse_session_url(&url).unwrap();
            assert_eq!((again.host.as_str(), again.username.as_str()), ("h.example.com", "joe"));
            assert!(matches!(&again.auth, AuthMethod::Password(p) if p.is_empty()), "{url}");
        }

        let url = generate_session_url(&key_config(Some("s3cret"), Some("s3cret")), false);
        assert!(!url.contains('*') && !url.contains("s3cret"), "{url}");
        let again = parse_session_url(&url).unwrap();
        assert_eq!(again.username, "joe");
        assert_eq!(key_secrets(&again), (None, None));

        let bearer = with_auth(Protocol::WebDavs, AuthMethod::BearerToken("s3cret".into()));
        let url = generate_session_url(&bearer, false);
        assert_eq!(url, "davs://joe@h.example.com");
    }

    #[test]
    fn masked_password_of_older_versions_is_no_password() {
        for url in ["sftp://u:***@h", "ftp://u:***@h/dir", "s3://u:***@h/b"] {
            let cfg = parse_session_url(url).unwrap();
            assert_eq!(cfg.username, "u");
            assert!(matches!(&cfg.auth, AuthMethod::Password(p) if p.is_empty()), "{url}");
        }
        let cfg = parse_session_url("davs://:***@h").unwrap();
        assert!(matches!(cfg.auth, AuthMethod::Anonymous));
        let cfg = parse_session_url("sftp://u:***@h?privatekey=k").unwrap();
        assert_eq!(key_secrets(&cfg), (None, None));

        let stars = SessionConfig {
            host: "h".into(),
            username: "u".into(),
            auth: AuthMethod::Password("***".into()),
            ..Default::default()
        };
        let url = generate_session_url(&stars, true);
        assert_eq!(url, "sftp://u:%2A%2A%2A@h");
        let cfg = parse_session_url(&url).unwrap();
        assert!(matches!(&cfg.auth, AuthMethod::Password(p) if p == "***"));
    }

    #[test]
    fn aws_profile_survives_a_session_url() {
        let config = SessionConfig {
            protocol: Protocol::S3,
            host: "s3.amazonaws.com".into(),
            auth: AuthMethod::AwsCredentials {
                access_key: String::new(),
                secret_key: String::new(),
                session_token: None,
            },
            aws_profile: Some("my work".into()),
            ..Default::default()
        };
        let url = generate_session_url(&config, false);
        let again = parse_session_url(&url).unwrap();
        assert_eq!(again.aws_profile, config.aws_profile, "{url}");
        assert!(again.username.is_empty(), "{url}");
    }

    #[test]
    fn recycle_bin_survives_a_session_url() {
        let bin = |config: &SessionConfig| {
            (config.recycle_deleted, config.recycle_overwritten, config.recycle_bin_path.clone())
        };
        for (deleted, overwritten, username) in
            [(true, false, "joe"), (false, true, ""), (true, true, "joe")]
        {
            let config = SessionConfig {
                protocol: Protocol::Sftp,
                host: "h".into(),
                username: username.into(),
                recycle_deleted: deleted,
                recycle_overwritten: overwritten,
                recycle_bin_path: "/home/joe/th\u{f9}ng r\u{e1}c;@:1".into(),
                ..Default::default()
            };
            let url = generate_session_url(&config, false);
            assert_eq!(bin(&parse_session_url(&url).unwrap()), bin(&config), "{url}");
        }
        // Without anything to move there, the directory is not a part of the URL.
        let config = SessionConfig {
            protocol: Protocol::Sftp,
            host: "h".into(),
            recycle_bin_path: "/bin".into(),
            ..Default::default()
        };
        assert_eq!(generate_session_url(&config, false), "sftp://h");
    }

    #[test]
    fn key_and_password_survive_a_session_url() {
        for (passphrase, password) in [
            (Some("p;h@"), Some("p@s;s:w=")),
            (None, Some("***")),
            (Some("only"), None),
            (None, None),
        ] {
            let url = generate_session_url(&key_config(passphrase, password), true);
            let again = parse_session_url(&url).unwrap();
            assert_eq!(again.username, "joe", "{url}");
            assert_eq!(key_secrets(&again), (passphrase, password), "{url}");
            for secret in [passphrase, password].into_iter().flatten() {
                let masked = mask_session_url(&url);
                assert!(!masked.contains(&percent_encode_component(secret)), "{masked}");
            }
        }

        // The key is left out, so its passphrase would be sent to the server as the password.
        let opts = UrlGenOptions {
            include_password: true,
            include_advanced: false,
            ..Default::default()
        };
        let url = |password| {
            generate_session_url_with_options(&key_config(Some("phrase"), password), &opts)
        };
        assert_eq!(url(Some("pw")), "sftp://joe:pw@h");
        assert_eq!(url(None), "sftp://joe@h");
    }

    #[test]
    fn password_of_a_url_with_a_key_stays_the_passphrase() {
        for url in [
            "sftp://joe:X@h/?privatekey=k",
            "sftp://joe:X;x-Compression=1@h/?key=k",
            "sftp://joe:X;x-PublicKeyFile=k@h/?privatekey=k",
            "sftp://joe:X;x-PasswordPlain=@h/?privatekey=k",
        ] {
            let cfg = parse_session_url(url).unwrap();
            assert_eq!(key_secrets(&cfg), (Some("X"), None), "{url}");
        }
        for url in [
            "sftp://joe:X;x-passwordplain=pw@h/?privatekey=k",
            "sftp://joe:X;x-passwordplain=pw;x-PublicKeyFile=k@h/?privatekey=k",
        ] {
            let cfg = parse_session_url(url).unwrap();
            assert_eq!(key_secrets(&cfg), (Some("X"), Some("pw")), "{url}");
        }
    }

    #[test]
    fn password_is_kept_next_to_a_key() {
        let apply = |mut cfg: SessionConfig, key: Option<&str>, password: Option<&str>| {
            let credentials = Credentials {
                username: Some("joe".into()),
                password: password.map(str::to_string),
                private_key: key.map(PathBuf::from),
                passphrase: None,
            };
            credentials.apply(&mut cfg).unwrap();
            cfg
        };
        let url = |url: &str| parse_session_url(url).unwrap();
        for (cfg, expected) in [
            (apply(url("sftp://joe@h"), Some("k"), Some("pw")), (None, Some("pw"))),
            (apply(url("sftp://joe:saved@h"), Some("k"), None), (None, Some("saved"))),
            (apply(url("sftp://joe:saved@h"), Some("k"), Some("pw")), (None, Some("pw"))),
            (apply(url("sftp://joe:saved@h"), Some("k"), Some("")), (None, None)),
            (apply(url("sftp://joe@h"), Some("k"), None), (None, None)),
            (apply(key_config(Some("pp"), Some("saved")), None, None), (Some("pp"), Some("saved"))),
            (apply(key_config(Some("pp"), None), None, Some("pw")), (Some("pp"), Some("pw"))),
            (apply(key_config(Some("pp"), Some("saved")), None, Some("")), (Some("pp"), None)),
            (apply(key_config(Some("pp"), Some("saved")), Some("k"), None), (None, Some("saved"))),
        ] {
            assert_eq!(key_secrets(&cfg), expected);
        }

        let agent = || SessionConfig {
            auth: AuthMethod::Agent,
            extra_password: Some("saved".into()),
            ..Default::default()
        };
        let cfg = apply(agent(), None, None);
        assert!(matches!(cfg.auth, AuthMethod::Agent));
        assert_eq!(cfg.extra_password.as_deref(), Some("saved"));
        let cfg = apply(agent(), None, Some("pw"));
        assert!(matches!(&cfg.auth, AuthMethod::Password(p) if p == "pw"));
        assert_eq!(cfg.extra_password, None);
    }

    #[test]
    fn raw_setting_of_a_tls_session_keeps_its_fingerprint() {
        let fingerprint = "ab-cd:".repeat(16).trim_end_matches(':').to_string();
        for scheme in ["ftps", "ftpes", "davs", "s3"] {
            let raw = format!("{scheme}://joe:pw;x-SshHostKey={fingerprint}@h/");
            let own = format!("{scheme}://joe:pw;fingerprint={fingerprint}@h/");
            for url in [raw, own] {
                let cfg = parse_session_url(&url).unwrap();
                assert_eq!(cfg.expected_hostkey.as_ref(), Some(&fingerprint), "{url}");
            }
        }
        let cfg = parse_session_url("sftp://joe;x-SshHostKey=ssh-ed25519-aB-_9@h/").unwrap();
        assert_eq!(cfg.expected_hostkey.as_deref(), Some("ssh-ed25519 SHA256:aB+/9"));
    }

    #[test]
    fn escapes_quotes_in_generated_script_snippet() {
        let cfg = SessionConfig {
            protocol: Protocol::Sftp,
            host: "example.com".into(),
            username: "alice".into(),
            initial_local_dir: Some(PathBuf::from(r#"C:\dir "one""#)),
            initial_remote_dir: Some(r#"/srv/"quoted""#.into()),
            ..Default::default()
        };
        let snippet = generate_script_snippet(&cfg);
        assert!(snippet.contains(r#"lcd "C:\dir ""one""""#));
        assert!(snippet.contains(r#"cd "/srv/""quoted""""#));
    }

    #[test]
    fn generates_session_url_and_script_snippet() {
        let cfg = SessionConfig {
            name: "prod".into(),
            protocol: Protocol::Sftp,
            host: "deploy.example.com".into(),
            port: 2222,
            username: "alice".into(),
            auth: AuthMethod::Password("s3cr@t!".into()),
            initial_remote_dir: Some("/srv/app".into()),
            expected_hostkey: Some("SHA256:abc123".into()),
            ..Default::default()
        };

        let unmasked = generate_session_url(&cfg, true);
        assert!(unmasked.starts_with("sftp://alice:s3cr%40t%21@deploy.example.com:2222/srv/app?"));
        assert!(unmasked.contains("hostkey=SHA256%3Aabc123"));

        // Verify round-trip parse of unmasked URL
        let parsed = parse_session_url(&unmasked).unwrap();
        assert_eq!(parsed.host, "deploy.example.com");
        assert_eq!(parsed.port, 2222);
        assert_eq!(parsed.username, "alice");
        assert_eq!(parsed.initial_remote_dir.as_deref(), Some("/srv/app"));
        assert_eq!(parsed.expected_hostkey.as_deref(), Some("SHA256:abc123"));
        match parsed.auth {
            AuthMethod::Password(pw) => assert_eq!(pw, "s3cr@t!"),
            _ => panic!("expected password"),
        }

        let without_password = generate_session_url(&cfg, false);
        assert!(without_password.starts_with("sftp://alice@deploy.example.com:2222/srv/app?"));
        assert!(!without_password.contains("s3cr"));

        let snippet = generate_script_snippet(&cfg);
        assert!(snippet.contains("open \"sftp://alice@deploy.example.com:2222/srv/app"));
        assert!(snippet.contains("cd \"/srv/app\""));
        assert!(snippet.contains("put "));
        assert!(snippet.contains("get "));
        assert!(snippet.contains("exit"));
        assert!(!snippet.contains("s3cr"));
    }

    #[test]
    fn url_gen_options_toggle_individual_components() {
        let cfg = SessionConfig {
            name: "prod".into(),
            protocol: Protocol::Sftp,
            host: "deploy.example.com".into(),
            port: 2222,
            username: "alice".into(),
            auth: AuthMethod::Password("s3cr@t!".into()),
            initial_remote_dir: Some("/srv/app".into()),
            expected_hostkey: Some("SHA256:abc123".into()),
            accept_invalid_certs: true,
            ..Default::default()
        };

        let minimal = generate_session_url_with_options(
            &cfg,
            &UrlGenOptions {
                include_password: false,
                include_username: false,
                include_hostkey: false,
                include_remote_dir: false,
                include_advanced: false,
            },
        );
        assert_eq!(minimal, "sftp://deploy.example.com:2222");

        let no_hostkey_no_dir = generate_session_url_with_options(
            &cfg,
            &UrlGenOptions {
                include_password: true,
                include_username: true,
                include_hostkey: false,
                include_remote_dir: false,
                include_advanced: true,
            },
        );
        assert_eq!(
            no_hostkey_no_dir,
            "sftp://alice:s3cr%40t%21@deploy.example.com:2222?insecure=1"
        );

        let only_hostkey = generate_session_url_with_options(
            &cfg,
            &UrlGenOptions {
                include_password: false,
                include_username: true,
                include_hostkey: true,
                include_remote_dir: true,
                include_advanced: false,
            },
        );
        assert_eq!(
            only_hostkey,
            "sftp://alice@deploy.example.com:2222/srv/app?hostkey=SHA256%3Aabc123"
        );
    }

    #[test]
    fn generates_code_snippets_for_all_five_formats() {
        let cfg = SessionConfig {
            name: "prod".into(),
            protocol: Protocol::Sftp,
            host: "deploy.example.com".into(),
            port: 2222,
            username: "alice".into(),
            auth: AuthMethod::Password("p$ss\"word".into()),
            initial_local_dir: Some(PathBuf::from(r#"C:\work\"proj""#)),
            initial_remote_dir: Some(r#"/srv/"app""#.into()),
            expected_hostkey: Some("SHA256:abc123".into()),
            ..Default::default()
        };

        let masked_opts = UrlGenOptions::default();
        let unmasked_opts = UrlGenOptions {
            include_password: true,
            ..Default::default()
        };

        // 1. ScriptFile
        let script_masked = generate_code_snippet(&cfg, CodeGenFormat::ScriptFile, &masked_opts);
        assert!(script_masked.contains("option batch abort"));
        assert!(script_masked.contains("open \"sftp://alice@deploy.example.com:2222"));
        assert!(!script_masked.contains("word"));
        let script_plain = generate_code_snippet(&cfg, CodeGenFormat::ScriptFile, &unmasked_opts);
        assert!(script_plain.contains("p%24ss%22word"));

        // 2. BatchFile
        let batch_masked = generate_code_snippet(&cfg, CodeGenFormat::BatchFile, &masked_opts);
        assert!(batch_masked.starts_with("@echo off"));
        assert!(batch_masked.contains("rscp.exe ^"));
        assert!(batch_masked.contains("/command ^"));
        assert!(batch_masked.contains("%%3Aabc123"));
        assert!(!batch_masked.contains("word"));
        let batch_plain = generate_code_snippet(&cfg, CodeGenFormat::BatchFile, &unmasked_opts);
        assert!(batch_plain.contains("p%%24ss%%22word"));

        // 3. CommandLine
        let cli_masked = generate_code_snippet(&cfg, CodeGenFormat::CommandLine, &masked_opts);
        assert!(cli_masked.starts_with("rscp /log=\"rscp.log\" /command "));
        assert!(!cli_masked.contains('\n'));
        assert!(cli_masked.contains("open \"\"sftp://alice@deploy.example.com:2222"));
        assert!(!cli_masked.contains("word"));
        let cli_plain = generate_code_snippet(&cfg, CodeGenFormat::CommandLine, &unmasked_opts);
        assert!(cli_plain.contains("p%24ss%22word"));

        // 4. PowerShell
        let ps_masked = generate_code_snippet(&cfg, CodeGenFormat::PowerShell, &masked_opts);
        assert!(ps_masked.contains("WinSCP.SessionOptions"));
        assert!(ps_masked.contains("Protocol = [WinSCP.Protocol]::Sftp"));
        assert!(!ps_masked.contains("Password") && !ps_masked.contains("***"));
        assert!(ps_masked.contains("SshHostKeyFingerprint = \"SHA256:abc123\""));
        assert!(!ps_masked.contains("p`$ss"));
        assert!(!ps_masked.contains("p$ss"));
        let ps_plain = generate_code_snippet(&cfg, CodeGenFormat::PowerShell, &unmasked_opts);
        assert!(ps_plain.contains("Password = \"p`$ss`\"word\""));

        // 5. CSharpDotNet
        let cs_masked = generate_code_snippet(&cfg, CodeGenFormat::CSharpDotNet, &masked_opts);
        assert!(cs_masked.contains("using WinSCP;"));
        assert!(cs_masked.contains("Protocol = Protocol.Sftp,"));
        assert!(!cs_masked.contains("Password") && !cs_masked.contains("***"));
        assert!(cs_masked.contains("SshHostKeyFingerprint = \"SHA256:abc123\","));
        assert!(!cs_masked.contains("p$ss"));
        let cs_plain = generate_code_snippet(&cfg, CodeGenFormat::CSharpDotNet, &unmasked_opts);
        assert!(cs_plain.contains("Password = \"p$ss\\\"word\","));
        assert!(cs_plain.contains(r#"C:\\work\\\"proj\"\\local_file.txt"#));
    }

    #[test]
    fn dotnet_code_names_the_secrets_and_the_fingerprint() {
        const FORMATS: [CodeGenFormat; 2] = [CodeGenFormat::PowerShell, CodeGenFormat::CSharpDotNet];
        let code = |cfg: &SessionConfig, format, include_password, include_advanced| {
            let opts = UrlGenOptions {
                include_password,
                include_advanced,
                ..Default::default()
            };
            generate_code_snippet(cfg, format, &opts)
        };
        let key = key_config(Some("phrase"), Some("pw"));
        for format in FORMATS {
            let all = code(&key, format, true, true);
            assert!(all.contains(" Password = \"pw\""), "{all}");
            assert!(all.contains(" PrivateKeyPassphrase = \"phrase\""), "{all}");
            assert!(all.contains(" SshPrivateKeyPath = \"C:/keys/id one\""), "{all}");
            let without_key = code(&key, format, true, false);
            assert!(without_key.contains(" Password = \"pw\""), "{without_key}");
            assert!(!without_key.contains("PrivateKey"), "{without_key}");
            let without_secrets = code(&key, format, false, true);
            for part in ["Pass", "pw", "phrase", "***"] {
                assert!(!without_secrets.contains(part), "{without_secrets}");
            }

            for (protocol, name, other) in [
                (Protocol::Sftp, "SshHostKeyFingerprint", "TlsHostCertificateFingerprint"),
                (Protocol::FtpsExplicit, "TlsHostCertificateFingerprint", "SshHostKeyFingerprint"),
                (Protocol::WebDavs, "TlsHostCertificateFingerprint", "SshHostKeyFingerprint"),
            ] {
                let cfg = SessionConfig {
                    protocol,
                    host: "h".into(),
                    expected_hostkey: Some("ab:cd".into()),
                    ..Default::default()
                };
                let text = code(&cfg, format, false, true);
                assert!(text.contains(&format!(" {name} = \"ab:cd\"")), "{text}");
                assert!(!text.contains(other), "{text}");
            }
        }
    }
}
