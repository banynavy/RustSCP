use crate::error::{StorageError, StorageResult};
use crate::sites::{normalize_folder_path, SiteEntry};
use crate::vault::Vault;
use crate::winscp_crypto;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rscp_core::{AuthMethod, Protocol, ProxyConfig, SessionConfig, SshTunnelConfig};
use std::collections::HashMap;
use std::path::PathBuf;

/// Decode WinSCP's `PWALG_SIMPLE` hex-obfuscated password string during `WinSCP.ini` migration
/// (matching WinSCP 6.7.2 `Security.cpp`).
///
/// - `flag == 0xFF`, `version == 0x00`: 1-byte length, prefixed with `username + hostname`
/// - `flag == 0xFF`, `version == 0x02`: 2-byte big-endian length, prefixed with `username + hostname`
/// - `flag == 0xFF`, `version == 0x01`: master-password protected -> returns `None`
/// - `flag != 0xFF`: legacy format without `username + hostname` prefix
pub fn decode_winscp_simple_password(hex_pw: &str, username: &str, hostname: &str) -> Option<String> {
    let bytes = hex::decode(hex_pw.trim()).ok()?;
    let mut idx = 0usize;
    let next_byte = |i: &mut usize| -> Option<u8> {
        let b = *bytes.get(*i)?;
        *i += 1;
        Some(!(b ^ 0xA3))
    };

    let flag = next_byte(&mut idx)?;
    let (len, has_key_prefix) = if flag == 0xFF {
        let version = next_byte(&mut idx)?;
        match version {
            0x00 => (next_byte(&mut idx)? as usize, true),
            0x02 => {
                let hi = next_byte(&mut idx)? as usize;
                let lo = next_byte(&mut idx)? as usize;
                ((hi << 8) | lo, true)
            }
            // 0x01 = master-password protected (PWALG_SIMPLE_EXTERNAL); unknown versions rejected.
            _ => return None,
        }
    } else {
        (flag as usize, false)
    };

    let skip = next_byte(&mut idx)? as usize;
    for _ in 0..skip {
        let _ = next_byte(&mut idx)?;
    }

    let mut plain = Vec::with_capacity(len);
    for _ in 0..len {
        plain.push(next_byte(&mut idx)?);
    }
    let decoded = String::from_utf8(plain).ok()?;
    if has_key_prefix {
        let key = format!("{username}{hostname}");
        decoded.strip_prefix(&key).map(|s| s.to_string())
    } else {
        Some(decoded)
    }
}

/// Encode using WinSCP `PWALG_SIMPLE` v0 (used in unit tests to verify decoder compatibility).
#[cfg(test)]
fn encode_winscp_simple_password(password: &str, username: &str, hostname: &str) -> String {
    let payload = format!("{username}{hostname}{password}");
    let mut raw = vec![
        0xFFu8, // flag
        0x00u8, // version 0
        payload.len() as u8,
        0x02u8, // 2 random padding bytes
        0x41u8,
        0x42u8,
    ];
    raw.extend_from_slice(payload.as_bytes());
    let enc: Vec<u8> = raw.into_iter().map(|b| (!b) ^ 0xA3).collect();
    hex::encode_upper(enc)
}

/// Percent-decode a WinSCP INI munged UTF-8 string and strip any leading UTF-8 BOM (`\u{FEFF}`).
pub fn unmunge_winscp_str(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(Ok(v)) = s.get(i + 1..i + 3).map(|hex| u8::from_str_radix(hex, 16)) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out)
        .trim_start_matches('\u{FEFF}')
        .to_string()
}

/// Non-empty string value of a `WinSCP.ini` key.
fn winscp_string(map: &HashMap<String, String>, key: &str) -> Option<String> {
    map.get(key)
        .map(|s| unmunge_winscp_str(s))
        .filter(|s| !s.is_empty())
}

/// A stored password. One under the Master Password of WinSCP needs that one as `master`.
fn winscp_password(
    encrypted: &str,
    username: &str,
    hostname: &str,
    master: Option<&str>,
) -> Option<String> {
    decode_winscp_simple_password(encrypted, username, hostname)
        .or_else(|| winscp_crypto::decrypt(encrypted, master?))
}

/// Whether a password is stored but cannot be read, because it is damaged or `master` is not the
/// Master Password that WinSCP has encrypted it with.
fn winscp_password_unreadable(
    map: &HashMap<String, String>,
    encrypted_key: &str,
    plain_key: &str,
    username: &str,
    hostname: &str,
    master: Option<&str>,
) -> bool {
    winscp_string(map, plain_key).is_none()
        && map.get(encrypted_key).is_some_and(|enc| {
            !enc.is_empty() && winscp_password(enc, username, hostname, master).is_none()
        })
}

/// Boolean value of a `WinSCP.ini` key: an integer, or `on` / `off` in hand-written files.
/// WinSCP writes only the values that differ from its own defaults, so a missing key means `default`.
fn winscp_bool(map: &HashMap<String, String>, key: &str, default: bool) -> bool {
    match map.get(key).map(|v| v.to_ascii_lowercase()).as_deref() {
        Some("on") => true,
        Some("off") => false,
        Some(v) => v.parse::<i64>().map_or(default, |n| n != 0),
        None => default,
    }
}

/// `Color` is a Delphi `TColor` (`0x00BBGGRR`), 0 when the site has no colour.
fn winscp_color_hex(map: &HashMap<String, String>) -> Option<String> {
    let color = map
        .get("Color")
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|c| (1..=0xFF_FFFF).contains(c))?;
    let [r, g, b, _] = color.to_le_bytes();
    Some(format!("#{r:02X}{g:02X}{b:02X}"))
}

/// `ProxyMethod` as its number (`TProxyMethod`); hand-written files may use the name.
fn winscp_proxy_method(map: &HashMap<String, String>) -> i64 {
    match map
        .get("ProxyMethod")
        .map(|v| v.to_ascii_lowercase())
        .as_deref()
    {
        Some("socks4") => 1,
        Some("socks5") => 2,
        Some("http") => 3,
        Some("telnet") => 4,
        Some("cmd") => 5,
        Some(v) => v.parse().unwrap_or(0),
        None => 0,
    }
}

/// Number of seconds or minutes, or the number of an enumerated setting.
fn winscp_number(map: &HashMap<String, String>, key: &str) -> Option<u64> {
    map.get(key).and_then(|v| v.parse::<u32>().ok()).map(u64::from)
}

/// Interval of the SSH keepalives in seconds, as `TSessionData::Load` reads it from WinSCP and
/// PuTTY settings: `PingInterval` is in minutes, `PingIntervalSecs` (formerly `PingIntervalSec`) in
/// seconds.
fn ping_interval_secs(map: &HashMap<String, String>) -> u64 {
    // WinSCP does not write the seconds of its default, half a minute.
    let secs = winscp_number(map, "PingIntervalSecs")
        .or_else(|| winscp_number(map, "PingIntervalSec"))
        .unwrap_or(30);
    match winscp_number(map, "PingInterval").unwrap_or(0) * 60 + secs {
        0 => 30,
        total => total,
    }
}

/// Keepalive interval of a `WinSCP.ini` site in seconds, 0 when keepalives are off. FTP sites have
/// settings of their own. Only an explicit "off" turns them off.
fn winscp_keepalive_secs(map: &HashMap<String, String>, protocol: Protocol) -> u64 {
    let is_ftp = matches!(
        protocol,
        Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit
    );
    if winscp_number(map, if is_ftp { "FtpPingType" } else { "PingType" }) == Some(0) {
        0
    } else if is_ftp {
        winscp_number(map, "FtpPingInterval")
            .filter(|&secs| secs > 0)
            .unwrap_or(30)
    } else {
        ping_interval_secs(map)
    }
}

/// Put a warning about a setting that could not be imported on top of the site's note.
fn add_import_warning(note: &mut String, source: &str, warning: &str) {
    let old = std::mem::take(note);
    *note = format!("[{source} import] WARNING: {warning}");
    if !old.is_empty() {
        note.push_str("\n\n");
        note.push_str(&old);
    }
}

/// Whether the note of an imported site has nothing but warnings of the import.
pub(crate) fn has_import_warnings_only(note: &str) -> bool {
    note.split("\n\n")
        .all(|part| part.starts_with('[') && part.contains(" import] WARNING: "))
}

type IniSection = (String, HashMap<String, String>);

fn ini_sections(content: &str) -> Vec<IniSection> {
    let content = content.trim_start_matches('\u{FEFF}');
    let mut sections: Vec<IniSection> = Vec::new();
    let mut current: Option<IniSection> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(sec) = current.take() {
                sections.push(sec);
            }
            let title = &line[1..line.len() - 1];
            current = Some((title.to_string(), HashMap::new()));
        } else if let Some((_, map)) = &mut current {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    if let Some(sec) = current {
        sections.push(sec);
    }
    sections
}

/// Name (with the folder), host and settings of the sites in a `WinSCP.ini` file.
fn winscp_sites(
    sections: &[IniSection],
) -> impl Iterator<Item = (String, String, &HashMap<String, String>)> {
    sections.iter().filter_map(|(title, map)| {
        let (start, rest) = title.split_at_checked(r"Sessions\".len())?;
        if !start.eq_ignore_ascii_case(r"Sessions\") {
            return None;
        }
        let name = unmunge_winscp_str(rest);
        if name.eq_ignore_ascii_case("Default Settings") {
            return None;
        }
        Some((name, winscp_string(map, "HostName")?, map))
    })
}

/// The passwords of a site that would be imported, but are under the Master Password of WinSCP.
fn protected_winscp_passwords(map: &HashMap<String, String>) -> impl Iterator<Item = &str> {
    // Next to the key of a tunnel, there is no place for its password.
    let has_tunnel = map.get("Tunnel").is_some_and(|v| v == "1")
        && winscp_string(map, "TunnelPublicKeyFile").is_none();
    let has_proxy = matches!(winscp_proxy_method(map), 2 | 3);
    [
        ("Password", "PasswordPlain", true),
        ("TunnelPassword", "TunnelPasswordPlain", has_tunnel),
        ("ProxyPasswordEnc", "ProxyPassword", has_proxy),
    ]
    .into_iter()
    .filter(|(_, plain_key, used)| *used && winscp_string(map, plain_key).is_none())
    .filter_map(|(encrypted_key, ..)| map.get(encrypted_key).map(String::as_str))
    .filter(|value| winscp_crypto::external_payload(value).is_some())
}

/// Whether `master` is the Master Password of WinSCP. Sites that were copied from elsewhere can be
/// under another one than the configuration has, so one password that opens will do.
fn is_winscp_master_password(sections: &[IniSection], master: &str) -> bool {
    let verifier = sections
        .iter()
        .find(|(title, _)| title.eq_ignore_ascii_case(r"Configuration\Security"))
        .and_then(|(_, map)| map.get("MasterPasswordVerifier"));
    verifier.is_some_and(|verifier| winscp_crypto::is_verifier_of(verifier, master))
        || winscp_sites(sections)
            .flat_map(|(_, _, map)| protected_winscp_passwords(map))
            .any(|value| winscp_crypto::decrypt(value, master).is_some())
}

fn has_protected_passwords(sections: &[IniSection]) -> bool {
    winscp_sites(sections).any(|(_, _, map)| protected_winscp_passwords(map).next().is_some())
}

/// Whether a `WinSCP.ini` file has passwords that can only be imported with the Master Password of
/// WinSCP, see [`import_winscp_ini_with`].
pub fn winscp_ini_is_protected(content: &str) -> bool {
    has_protected_passwords(&ini_sections(content))
}

/// Import saved sessions from a `WinSCP.ini` file into encrypted `SiteEntry` records.
///
/// A setting that is not supported and changes how safe the connection is (proxy type, file
/// encryption) is reported in the note of the imported site. Passwords under the Master Password of
/// WinSCP are left out and their sites marked with [`SiteEntry::password_lost`].
pub fn import_winscp_ini(content: &str, vault: &Vault) -> StorageResult<Vec<SiteEntry>> {
    import_winscp_ini_with(content, vault, None)
}

/// Like [`import_winscp_ini`], but `master` opens the passwords that WinSCP has encrypted with its
/// Master Password. Fails with [`StorageError::WrongImportPassword`] when it is another one.
pub fn import_winscp_ini_with(
    content: &str,
    vault: &Vault,
    master: Option<&str>,
) -> StorageResult<Vec<SiteEntry>> {
    let sections = ini_sections(content);
    if let Some(master) = master {
        if has_protected_passwords(&sections) && !is_winscp_master_password(&sections, master) {
            return Err(StorageError::WrongImportPassword);
        }
    }

    let mut imported = Vec::new();
    for (full_name, host, map) in winscp_sites(&sections) {
        let (folder, name) = match full_name.rsplit_once('/') {
            Some((f, n)) => (normalize_folder_path(f), n.to_string()),
            None => (String::new(), full_name),
        };

        let fs_proto = map
            .get("FSProtocol")
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(1);
        let ftps = map
            .get("Ftps")
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(0);
        let protocol = match fs_proto {
            0 => Protocol::Scp,
            1 | 2 => Protocol::Sftp,
            5 => match ftps {
                1 => Protocol::FtpsImplicit,
                2 | 3 => Protocol::FtpsExplicit,
                _ => Protocol::Ftp,
            },
            6 if ftps == 0 => Protocol::WebDav,
            6 => Protocol::WebDavs,
            7 => Protocol::S3,
            _ => Protocol::Sftp,
        };

        let is_ssh = matches!(protocol, Protocol::Sftp | Protocol::Scp);
        // WinSCP leaves out settings that have the default value: no TLS.
        let s3_http = protocol == Protocol::S3 && ftps == 0;
        let port = map
            .get("PortNumber")
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or_else(|| if s3_http { 80 } else { protocol.default_port() });
        let username = map
            .get("UserName")
            .map(|s| unmunge_winscp_str(s))
            .unwrap_or_default();

        let resolved_password = || -> Option<String> {
            if let Some(plain) = map
                .get("PasswordPlain")
                .map(|s| unmunge_winscp_str(s))
                .filter(|s| !s.is_empty())
            {
                return Some(plain);
            }
            map.get("Password")
                .filter(|s| !s.is_empty())
                .and_then(|enc| winscp_password(enc, &username, &host, master))
        };

        // With other protocols, it is left over from before.
        let key_file = winscp_string(map, "PublicKeyFile").filter(|_| is_ssh);
        let mut extra_password = None;
        let auth = if protocol == Protocol::S3 {
            let secret_key = resolved_password().unwrap_or_default();
            let session_token = map
                .get("S3SessionToken")
                .map(|s| unmunge_winscp_str(s))
                .filter(|s| !s.is_empty());
            AuthMethod::AwsCredentials {
                access_key: username.clone(),
                secret_key,
                session_token,
            }
        } else if let Some(key_file) = key_file {
            extra_password = resolved_password();
            AuthMethod::PrivateKey {
                path: PathBuf::from(key_file),
                passphrase: None,
            }
        } else if let Some(pw) = resolved_password() {
            AuthMethod::Password(pw)
        } else {
            AuthMethod::Password(String::new())
        };

        let mut password_lost =
            winscp_password_unreadable(map, "Password", "PasswordPlain", &username, &host, master);

        let ftp_passive = map
            .get("FtpPasvMode")
            .and_then(|v| v.parse::<u8>().ok())
            .map(|v| v != 0)
            .unwrap_or(true);
        let timeout_secs = map
            .get("Timeout")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(30);
        let keepalive_secs = winscp_keepalive_secs(map, protocol);
        let expected_hostkey = map
            .get("SshHostKey")
            .map(|s| unmunge_winscp_str(s))
            .filter(|s| !s.is_empty());
        let mut note = map
            .get("Note")
            .map(|s| unmunge_winscp_str(s))
            .unwrap_or_default();

        let s3_region = map
            .get("S3DefaultRegion")
            .map(|s| unmunge_winscp_str(s))
            .filter(|s| !s.is_empty());
        let s3_path_style = match map.get("S3UrlStyle").and_then(|v| v.parse::<u8>().ok()) {
            Some(1) => true,
            // WinSCP leaves out settings that have the default value: virtual host.
            _ => false,
        };
        let s3_endpoint = if s3_http {
            if port == 80 {
                Some(format!("http://{host}"))
            } else {
                Some(format!("http://{host}:{port}"))
            }
        } else {
            None
        };

        let ssh_tunnel = if map.get("Tunnel").map(|s| s.as_str()) == Some("1") {
            let t_host = map
                .get("TunnelHostName")
                .map(|s| unmunge_winscp_str(s))
                .unwrap_or_default();
            if t_host.is_empty() {
                None
            } else {
                let t_port = map
                    .get("TunnelPortNumber")
                    .and_then(|v| v.parse::<u16>().ok())
                    .unwrap_or(22);
                let t_user = map
                    .get("TunnelUserName")
                    .map(|s| unmunge_winscp_str(s))
                    .unwrap_or_default();
                let t_auth = if let Some(t_key) = map
                    .get("TunnelPublicKeyFile")
                    .map(|s| unmunge_winscp_str(s))
                    .filter(|s| !s.is_empty())
                {
                    AuthMethod::PrivateKey {
                        path: PathBuf::from(t_key),
                        passphrase: None,
                    }
                } else if let Some(t_plain) = map
                    .get("TunnelPasswordPlain")
                    .map(|s| unmunge_winscp_str(s))
                    .filter(|s| !s.is_empty())
                {
                    AuthMethod::Password(t_plain)
                } else if let Some(t_enc) =
                    map.get("TunnelPassword").filter(|s| !s.is_empty())
                {
                    AuthMethod::Password(
                        winscp_password(t_enc, &t_user, &t_host, master).unwrap_or_default(),
                    )
                } else {
                    AuthMethod::Agent
                };
                // Whether there is one, readable or not.
                let has_tunnel_secret = |encrypted_key: &str, plain_key: &str| {
                    winscp_string(map, plain_key).is_some()
                        || map.get(encrypted_key).is_some_and(|enc| {
                            !enc.is_empty()
                                && winscp_password(enc, &t_user, &t_host, master).as_deref()
                                    != Some("")
                        })
                };
                let took_password = matches!(&t_auth, AuthMethod::Password(pw) if !pw.is_empty());
                password_lost |= !took_password
                    && has_tunnel_secret("TunnelPassword", "TunnelPasswordPlain")
                    || has_tunnel_secret("TunnelPassphrase", "TunnelPassphrasePlain");
                Some(SshTunnelConfig {
                    enabled: true,
                    host: t_host,
                    port: t_port,
                    username: t_user,
                    auth: t_auth,
                })
            }
        } else {
            None
        };

        // Defaults of `TSessionData::DefaultProxy`, which WinSCP leaves out of the file.
        let p_host = map
            .get("ProxyHost")
            .map(|s| unmunge_winscp_str(s))
            .unwrap_or_else(|| "proxy".to_string());
        let p_port = map
            .get("ProxyPort")
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(80);
        let proxy = match winscp_proxy_method(map) {
            0 => ProxyConfig::None,
            method @ (2 | 3) if !p_host.is_empty() => {
                let p_user = winscp_string(map, "ProxyUsername");
                // Unlike the other passwords, the plain name holds the plain value here.
                let p_pass = winscp_string(map, "ProxyPassword").or_else(|| {
                    map.get("ProxyPasswordEnc")
                        .filter(|s| !s.is_empty())
                        .and_then(|enc| {
                            winscp_password(
                                enc,
                                p_user.as_deref().unwrap_or(""),
                                &p_host,
                                master,
                            )
                        })
                });
                password_lost |= winscp_password_unreadable(
                    map,
                    "ProxyPasswordEnc",
                    "ProxyPassword",
                    p_user.as_deref().unwrap_or(""),
                    &p_host,
                    master,
                );
                if method == 2 {
                    ProxyConfig::Socks5 {
                        host: p_host,
                        port: p_port,
                        username: p_user,
                        password: p_pass,
                    }
                } else {
                    ProxyConfig::HttpConnect {
                        host: p_host,
                        port: p_port,
                        username: p_user,
                        password: p_pass,
                    }
                }
            }
            method => {
                let kind = match method {
                    1 => format!("a SOCKS4 proxy ({p_host}:{p_port})"),
                    4 => format!("a Telnet proxy ({p_host}:{p_port})"),
                    // The command itself may contain a password.
                    5 => "a local proxy command".to_string(),
                    2 | 3 => "a proxy without a host name".to_string(),
                    n => format!("a proxy of an unknown type ({n})"),
                };
                add_import_warning(
                    &mut note,
                    "WinSCP",
                    &format!(
                        "this site used {kind}, which is not supported. \
                         It now connects DIRECTLY, without any proxy."
                    ),
                );
                ProxyConfig::None
            }
        };

        // The key encrypts the content of remote files. An empty key may be stored encrypted too.
        let encrypts_files = winscp_string(map, "EncryptKeyPlain").is_some()
            || map.get("EncryptKey").is_some_and(|enc| {
                !enc.is_empty()
                    && winscp_password(enc, &username, &host, master).as_deref() != Some("")
            });
        if encrypts_files {
            add_import_warning(
                &mut note,
                "WinSCP",
                "WinSCP encrypted the files of this site, which is not supported. \
                 Uploads are NOT encrypted, and encrypted files are downloaded as they are.",
            );
        }

        // The profile is in effect only while credentials are taken from the AWS environment, and
        // those that are stored with the site come first.
        let has_keys = matches!(
            &auth,
            AuthMethod::AwsCredentials { access_key, secret_key, .. }
                if !access_key.is_empty() && !secret_key.is_empty()
        );
        let aws_profile = (protocol == Protocol::S3
            && !has_keys
            && winscp_bool(map, "S3CredentialsEnv", false))
        .then(|| winscp_string(map, "S3Profile").unwrap_or_else(|| "env".to_string()));
        let ftp_post_login_cmds = winscp_string(map, "PostLoginCommands")
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToString::to_string)
            .collect();

        let cfg = SessionConfig {
            name,
            protocol,
            host,
            port,
            username,
            auth,
            extra_password,
            initial_remote_dir: map
                .get("RemoteDirectory")
                .map(|s| unmunge_winscp_str(s))
                .filter(|s| !s.is_empty()),
            initial_local_dir: map
                .get("LocalDirectory")
                .map(|s| unmunge_winscp_str(s))
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            ftp_passive,
            s3_region,
            s3_endpoint,
            s3_path_style,
            keepalive_secs,
            timeout_secs,
            expected_hostkey,
            proxy,
            ssh_tunnel,
            note,
            sftp_server_cmd: winscp_string(map, "SftpServer"),
            scp_shell: winscp_string(map, "Shell"),
            ssh_compression: winscp_bool(map, "Compression", false),
            ssh_agent_forwarding: winscp_bool(map, "AgentFwd", false),
            ftp_post_login_cmds,
            sync_browsing_on_connect: winscp_bool(map, "SynchronizeBrowsing", false),
            remember_last_dir: winscp_bool(map, "UpdateDirectories", true),
            color_hex: winscp_color_hex(map),
            aws_profile,
            recycle_deleted: winscp_bool(map, "DeleteToRecycleBin", false),
            recycle_overwritten: winscp_bool(map, "OverwrittenToRecycleBin", false),
            recycle_bin_path: winscp_string(map, "RecycleBinPath").unwrap_or_default(),
            ..Default::default()
        };

        let mut entry = SiteEntry::from_config(&cfg, &folder, vault)?;
        entry.password_lost = password_lost;
        imported.push(entry);
    }

    Ok(imported)
}

fn strip_ssh_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_ssh_kv(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let sep_idx = trimmed.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = &trimmed[..sep_idx];
    let rest = trimmed[sep_idx..].trim_start();
    let val = rest
        .strip_prefix('=')
        .map(str::trim_start)
        .unwrap_or(rest)
        .trim_end();
    if key.is_empty() || val.is_empty() {
        return None;
    }
    Some((key.to_ascii_lowercase(), val.to_string()))
}

fn unquote_ssh_value(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn split_ssh_tokens(val: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in val.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn expand_tilde_path(val: &str) -> PathBuf {
    if let Some(rest) = val.strip_prefix("~/").or_else(|| val.strip_prefix(r"~\")) {
        std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .map(|h| PathBuf::from(h).join(rest))
            .unwrap_or_else(|_| PathBuf::from(val))
    } else {
        PathBuf::from(val)
    }
}

/// Value of `ProxyJump` in an OpenSSH configuration.
#[derive(Clone)]
enum Jump {
    /// `none`, which keeps the jump host of `Host *` from being used.
    Direct,
    Via {
        /// As it is written there; it can be the name of a `Host` block.
        host: String,
        port: Option<u16>,
        user: Option<String>,
        more_hops: bool,
    },
}

fn parse_proxy_jump(raw: &str) -> Option<Jump> {
    let cleaned = unquote_ssh_value(raw);
    if cleaned.eq_ignore_ascii_case("none") {
        return Some(Jump::Direct);
    }
    let mut hops = cleaned.split(',').map(str::trim).filter(|hop| !hop.is_empty());
    let first_hop = hops.next()?;
    let more_hops = hops.next().is_some();
    let first_hop = match first_hop.strip_prefix("ssh://") {
        Some(uri) => uri.trim_end_matches('/'),
        None => first_hop,
    };
    let (user, hostport) = match first_hop.rsplit_once('@') {
        Some((u, hp)) => (Some(u.trim()).filter(|u| !u.is_empty()), hp.trim()),
        None => (None, first_hop),
    };
    let (host, port) = if let Some(after_open) = hostport.strip_prefix('[') {
        let (h, rest) = after_open.split_once(']')?;
        (h, rest.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()))
    } else {
        // More than one colon is an IPv6 address.
        let split = hostport.rsplit_once(':').filter(|(h, _)| !h.contains(':'));
        match split.and_then(|(h, p)| Some((h, p.parse::<u16>().ok()?))) {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(Jump::Via {
        host: host.to_string(),
        port,
        user: user.map(str::to_string),
        more_hops,
    })
}

/// Settings of a `Host` block of an OpenSSH configuration.
#[derive(Default)]
struct HostOpts {
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity: Option<PathBuf>,
    proxy_jump: Option<Jump>,
}

/// The tunnel for the site `alias`, and whether the way to its jump host takes yet another one. As
/// with `ssh`, the settings of the jump host come from its own block, unless `jump` has them.
fn jump_tunnel(
    jump: &Jump,
    alias: &str,
    entries: &[(String, HostOpts)],
    defaults: &HostOpts,
) -> Option<(SshTunnelConfig, bool)> {
    let Jump::Via {
        host,
        port,
        user,
        more_hops,
    } = jump
    else {
        return None;
    };
    // The jump host of `Host *` is not reached through itself.
    if host == alias {
        return None;
    }
    let own = entries.iter().find(|(name, _)| name == host).map_or(defaults, |(_, opts)| opts);
    let next = own.proxy_jump.as_ref().or(defaults.proxy_jump.as_ref());
    let more_hops = *more_hops || matches!(next, Some(Jump::Via { host: next, .. }) if next != host);
    let tunnel = SshTunnelConfig {
        enabled: true,
        host: own.hostname.as_ref().or(defaults.hostname.as_ref()).unwrap_or(host).clone(),
        port: port.or(own.port).or(defaults.port).unwrap_or(22),
        username: user
            .as_ref()
            .or(own.user.as_ref())
            .or(defaults.user.as_ref())
            .cloned()
            .unwrap_or_default(),
        auth: match own.identity.as_ref().or(defaults.identity.as_ref()) {
            Some(path) => AuthMethod::PrivateKey {
                path: path.clone(),
                passphrase: None,
            },
            None => AuthMethod::Agent,
        },
    };
    Some((tunnel, more_hops))
}

/// Import SSH hosts from an OpenSSH `~/.ssh/config` file.
///
/// Of several jump hosts, only the first one is used. The note of the site tells about it.
pub fn import_ssh_config(content: &str, vault: &Vault) -> StorageResult<Vec<SiteEntry>> {
    let mut entries: Vec<(String, HostOpts)> = Vec::new();
    let mut defaults = HostOpts::default();
    let mut active_indices: Vec<usize> = Vec::new();
    let mut active_defaults = false;

    for raw in content.lines() {
        let stripped = strip_ssh_comment(raw);
        let Some((key, raw_val)) = parse_ssh_kv(stripped) else {
            continue;
        };
        match key.as_str() {
            "host" => {
                active_indices.clear();
                active_defaults = false;
                for token in split_ssh_tokens(&raw_val) {
                    if token == "*" {
                        active_defaults = true;
                    } else if !token.contains('*')
                        && !token.contains('?')
                        && !token.starts_with('!')
                    {
                        let idx = if let Some(pos) =
                            entries.iter().position(|(alias, _)| alias == &token)
                        {
                            pos
                        } else {
                            entries.push((token, HostOpts::default()));
                            entries.len() - 1
                        };
                        if !active_indices.contains(&idx) {
                            active_indices.push(idx);
                        }
                    }
                }
            }
            "match" => {
                active_indices.clear();
                active_defaults = false;
            }
            "hostname" => {
                let val = unquote_ssh_value(&raw_val);
                if !val.is_empty() {
                    for &idx in &active_indices {
                        if entries[idx].1.hostname.is_none() {
                            entries[idx].1.hostname = Some(val.clone());
                        }
                    }
                    if active_defaults && defaults.hostname.is_none() {
                        defaults.hostname = Some(val);
                    }
                }
            }
            "user" => {
                let val = unquote_ssh_value(&raw_val);
                if !val.is_empty() {
                    for &idx in &active_indices {
                        if entries[idx].1.user.is_none() {
                            entries[idx].1.user = Some(val.clone());
                        }
                    }
                    if active_defaults && defaults.user.is_none() {
                        defaults.user = Some(val);
                    }
                }
            }
            "port" => {
                let val = unquote_ssh_value(&raw_val);
                if let Ok(port) = val.parse::<u16>() {
                    for &idx in &active_indices {
                        if entries[idx].1.port.is_none() {
                            entries[idx].1.port = Some(port);
                        }
                    }
                    if active_defaults && defaults.port.is_none() {
                        defaults.port = Some(port);
                    }
                }
            }
            "identityfile" => {
                let val = unquote_ssh_value(&raw_val);
                if !val.is_empty() {
                    let expanded = expand_tilde_path(&val);
                    for &idx in &active_indices {
                        if entries[idx].1.identity.is_none() {
                            entries[idx].1.identity = Some(expanded.clone());
                        }
                    }
                    if active_defaults && defaults.identity.is_none() {
                        defaults.identity = Some(expanded);
                    }
                }
            }
            "proxyjump" => {
                if let Some(jump) = parse_proxy_jump(&raw_val) {
                    for &idx in &active_indices {
                        if entries[idx].1.proxy_jump.is_none() {
                            entries[idx].1.proxy_jump = Some(jump.clone());
                        }
                    }
                    if active_defaults && defaults.proxy_jump.is_none() {
                        defaults.proxy_jump = Some(jump);
                    }
                }
            }
            _ => {}
        }
    }

    let mut result = Vec::with_capacity(entries.len());
    for (alias, opts) in &entries {
        let host = opts.hostname.as_ref().or(defaults.hostname.as_ref()).unwrap_or(alias).clone();
        let user = opts.user.as_ref().or(defaults.user.as_ref()).cloned().unwrap_or_default();
        let port = opts.port.or(defaults.port).unwrap_or(22);
        let identity = opts.identity.clone().or_else(|| defaults.identity.clone());
        let login_guessed = identity.is_none();
        let jump = opts.proxy_jump.as_ref().or(defaults.proxy_jump.as_ref());
        let tunnel = jump.and_then(|jump| jump_tunnel(jump, alias, &entries, &defaults));
        let mut note = String::new();
        if let Some((tunnel, true)) = &tunnel {
            add_import_warning(
                &mut note,
                "OpenSSH",
                &format!(
                    "several jump hosts lead to this site, but only one jump host is supported. \
                     It now connects through {} only.",
                    tunnel.host
                ),
            );
        }
        let auth = match identity {
            Some(path) => AuthMethod::PrivateKey {
                path,
                passphrase: None,
            },
            None => AuthMethod::Agent,
        };
        let cfg = SessionConfig {
            name: alias.clone(),
            protocol: Protocol::Sftp,
            host,
            port,
            username: user,
            auth,
            ssh_tunnel: tunnel.map(|(tunnel, _)| tunnel),
            note,
            ..Default::default()
        };
        let mut entry = SiteEntry::from_config(&cfg, "OpenSSH", vault)?;
        entry.login_guessed = login_guessed;
        result.push(entry);
    }
    Ok(result)
}

fn unescape_xml_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        if let Some(semi) = after_amp.find(';') {
            let entity = &after_amp[..semi];
            let decoded: Option<char> = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => entity[1..]
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after_amp[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    out
}

fn parse_xml_attributes(raw: &str) -> HashMap<String, String> {
    let mut attrs = HashMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if i == key_start {
            i += 1;
            continue;
        }
        let key = raw[key_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        let val = if quote == b'"' || quote == b'\'' {
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let slice = &raw[val_start..i];
            if i < bytes.len() {
                i += 1;
            }
            unescape_xml_entities(slice)
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                i += 1;
            }
            unescape_xml_entities(&raw[val_start..i])
        };
        attrs.insert(key, val);
    }
    attrs
}

fn parse_filezilla_remote_dir(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Some(trimmed.to_string());
    }
    // FileZilla internal ServerPath encoding: "<type> <prefix_len> [prefix] [<seg_len> <seg>]*"
    let mut parts = trimmed.split(' ');
    if parts.next() == Some("1") {
        let Some(Ok(prefix_len)) = parts.next().map(str::parse::<usize>) else {
            return Some(trimmed.to_string());
        };
        let mut cursor = trimmed
            .find(' ')
            .and_then(|p1| trimmed[p1 + 1..].find(' ').map(|p2| p1 + 1 + p2 + 1))
            .unwrap_or(trimmed.len());
        if prefix_len > 0 {
            let prefix_end = cursor.saturating_add(prefix_len);
            if prefix_end > trimmed.len() || !trimmed.is_char_boundary(prefix_end) {
                return Some(trimmed.to_string());
            }
            cursor = prefix_end;
            if trimmed.as_bytes().get(cursor) == Some(&b' ') {
                cursor += 1;
            }
        }
        let mut segments = Vec::new();
        while cursor < trimmed.len() {
            let rem = &trimmed[cursor..];
            let Some(sp) = rem.find(' ') else {
                return Some(trimmed.to_string());
            };
            let Ok(seg_len) = rem[..sp].parse::<usize>() else {
                return Some(trimmed.to_string());
            };
            let seg_start = cursor + sp + 1;
            let seg_end = seg_start.saturating_add(seg_len);
            if seg_end > trimmed.len() || !trimmed.is_char_boundary(seg_end) {
                return Some(trimmed.to_string());
            }
            segments.push(&trimmed[seg_start..seg_end]);
            cursor = seg_end;
            if trimmed.as_bytes().get(cursor) == Some(&b' ') {
                cursor += 1;
            }
        }
        return Some(format!("/{}", segments.join("/")));
    }
    Some(trimmed.to_string())
}

/// Import saved sessions from a FileZilla `sitemanager.xml` file.
pub fn import_filezilla_xml(xml: &str, vault: &Vault) -> StorageResult<Vec<SiteEntry>> {
    #[derive(Default)]
    struct FzServer {
        name: String,
        host: String,
        port: Option<u16>,
        protocol_code: Option<u8>,
        user: String,
        pass: Option<String>,
        pass_encoding: Option<String>,
        logontype: Option<u8>,
        keyfile: Option<String>,
        comments: String,
        local_dir: Option<String>,
        remote_dir: Option<String>,
        pasv_mode: Option<String>,
        sync_browsing: bool,
    }

    let content = xml.trim_start_matches('\u{FEFF}');
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;

    // Stack of (folder_name, label_sealed)
    let mut folder_stack: Vec<(String, bool)> = Vec::new();
    let mut current_server: Option<FzServer> = None;
    let mut active_field: Option<(String, HashMap<String, String>)> = None;
    let mut field_buf = String::new();
    let mut imported = Vec::new();

    while pos < len {
        if bytes[pos] == b'<' {
            // XML comment
            if content[pos..].starts_with("<!--") {
                if let Some(end) = content[pos + 4..].find("-->") {
                    pos += 4 + end + 3;
                    continue;
                }
                break;
            }
            // CDATA section
            if content[pos..].starts_with("<![CDATA[") {
                if let Some(end) = content[pos + 9..].find("]]>") {
                    let text = &content[pos + 9..pos + 9 + end];
                    if active_field.is_some() {
                        field_buf.push_str(text);
                    } else if current_server.is_none() {
                        if let Some((name, sealed)) = folder_stack.last_mut() {
                            if !*sealed {
                                name.push_str(text);
                            }
                        }
                    }
                    pos += 9 + end + 3;
                    continue;
                }
                break;
            }
            // Processing instruction or DOCTYPE
            if content[pos..].starts_with("<?") || content[pos..].starts_with("<!") {
                if let Some(end) = content[pos..].find('>') {
                    pos += end + 1;
                    continue;
                }
                break;
            }

            // Find matching '>' outside quotes
            let mut end = pos + 1;
            let mut quote: Option<u8> = None;
            while end < len {
                let b = bytes[end];
                match quote {
                    Some(q) if b == q => quote = None,
                    None if b == b'"' || b == b'\'' => quote = Some(b),
                    None if b == b'>' => break,
                    _ => {}
                }
                end += 1;
            }
            if end >= len {
                break;
            }

            let raw_tag = content[pos + 1..end].trim();
            pos = end + 1;
            if raw_tag.is_empty() {
                continue;
            }

            if let Some(closing_name) = raw_tag.strip_prefix('/') {
                let tag_lower = closing_name.trim().to_ascii_lowercase();
                if let Some((ref fname, _)) = active_field {
                    if *fname == tag_lower {
                        let (fname, attrs) = active_field.take().unwrap();
                        if let Some(srv) = current_server.as_mut() {
                            let val = field_buf.trim().to_string();
                            match fname.as_str() {
                                "host" => srv.host = val,
                                "port" => srv.port = val.parse::<u16>().ok(),
                                "protocol" => srv.protocol_code = val.parse::<u8>().ok(),
                                "user" => srv.user = val,
                                "pass" => {
                                    srv.pass = Some(field_buf.clone());
                                    srv.pass_encoding = attrs.get("encoding").cloned();
                                }
                                "logontype" => srv.logontype = val.parse::<u8>().ok(),
                                "keyfile" => {
                                    if !val.is_empty() {
                                        srv.keyfile = Some(val);
                                    }
                                }
                                "name" => srv.name = val,
                                "comments" => srv.comments = val,
                                "localdir" => {
                                    if !val.is_empty() {
                                        srv.local_dir = Some(val);
                                    }
                                }
                                "remotedir" => {
                                    srv.remote_dir = parse_filezilla_remote_dir(&val);
                                }
                                "pasvmode" => {
                                    if !val.is_empty() {
                                        srv.pasv_mode = Some(val);
                                    }
                                }
                                "syncbrowsing" => srv.sync_browsing = val == "1",
                                _ => {}
                            }
                        }
                        field_buf.clear();
                        continue;
                    }
                }
                if tag_lower == "server" {
                    if let Some(srv) = current_server.take() {
                        if !srv.host.trim().is_empty() {
                            let protocol = match srv.protocol_code.unwrap_or(0) {
                                // 6 is "Only use plain FTP".
                                0 | 6 => Protocol::Ftp,
                                1 => Protocol::Sftp,
                                3 => Protocol::FtpsImplicit,
                                4 => Protocol::FtpsExplicit,
                                5 => Protocol::WebDavs,
                                8 => Protocol::S3,
                                _ => Protocol::Ftp,
                            };
                            let port = srv.port.unwrap_or_else(|| protocol.default_port());
                            let decoded_pass = match (&srv.pass, srv.pass_encoding.as_deref()) {
                                (Some(raw), Some(enc)) if enc.eq_ignore_ascii_case("base64") => {
                                    B64.decode(raw.trim())
                                        .ok()
                                        .and_then(|b| String::from_utf8(b).ok())
                                }
                                (Some(_), Some(enc)) if enc.eq_ignore_ascii_case("crypt") => None,
                                (Some(raw), _) => Some(raw.clone()),
                                (None, _) => None,
                            };

                            let password_lost = srv.logontype != Some(0)
                                && srv.pass.as_ref().is_some_and(|raw| !raw.trim().is_empty())
                                && decoded_pass.is_none();

                            let keyfile = srv.keyfile.filter(|_| protocol == Protocol::Sftp);
                            let login_guessed = srv.logontype != Some(0)
                                && keyfile.is_none()
                                && decoded_pass.is_none();
                            let mut extra_password = None;
                            let auth = if srv.logontype == Some(0) {
                                AuthMethod::Anonymous
                            } else if let Some(key) = keyfile {
                                extra_password = decoded_pass;
                                AuthMethod::PrivateKey {
                                    path: PathBuf::from(key),
                                    passphrase: None,
                                }
                            } else if let Some(pw) = decoded_pass {
                                AuthMethod::Password(pw)
                            } else if srv.user.is_empty() {
                                AuthMethod::Anonymous
                            } else {
                                AuthMethod::Password(String::new())
                            };

                            let ftp_passive = srv
                                .pasv_mode
                                .as_deref()
                                .map(|m| !m.eq_ignore_ascii_case("MODE_ACTIVE"))
                                .unwrap_or(true);

                            let folder = normalize_folder_path(
                                &folder_stack
                                    .iter()
                                    .map(|(n, _)| n.trim())
                                    .filter(|n| !n.is_empty())
                                    .collect::<Vec<_>>()
                                    .join("/"),
                            );
                            let name = if srv.name.is_empty() {
                                srv.host.clone()
                            } else {
                                srv.name
                            };
                            let cfg = SessionConfig {
                                name,
                                protocol,
                                host: srv.host,
                                port,
                                username: srv.user,
                                auth,
                                extra_password,
                                initial_local_dir: srv.local_dir.map(PathBuf::from),
                                initial_remote_dir: srv.remote_dir,
                                ftp_passive,
                                note: srv.comments,
                                sync_browsing_on_connect: srv.sync_browsing,
                                ..Default::default()
                            };
                            let mut entry = SiteEntry::from_config(&cfg, &folder, vault)?;
                            entry.password_lost = password_lost;
                            entry.login_guessed = login_guessed;
                            imported.push(entry);
                        }
                    }
                } else if tag_lower == "folder" {
                    folder_stack.pop();
                }
            } else {
                let self_closing = raw_tag.ends_with('/');
                let inner = raw_tag.trim_end_matches('/').trim();
                let (tag_name, attr_str) = match inner.find(|c: char| c.is_ascii_whitespace()) {
                    Some(idx) => (&inner[..idx], &inner[idx..]),
                    None => (inner, ""),
                };
                let tag_lower = tag_name.to_ascii_lowercase();

                if tag_lower == "folder" {
                    if let Some((_, sealed)) = folder_stack.last_mut() {
                        *sealed = true;
                    }
                    if !self_closing {
                        folder_stack.push((String::new(), false));
                    }
                } else if tag_lower == "server" {
                    if let Some((_, sealed)) = folder_stack.last_mut() {
                        *sealed = true;
                    }
                    if !self_closing {
                        current_server = Some(FzServer::default());
                        active_field = None;
                        field_buf.clear();
                    }
                } else if current_server.is_some() && !self_closing {
                    let attrs = parse_xml_attributes(attr_str);
                    active_field = Some((tag_lower, attrs));
                    field_buf.clear();
                }
            }
        } else {
            let next_lt = content[pos..].find('<').map(|i| pos + i).unwrap_or(len);
            let raw_text = &content[pos..next_lt];
            pos = next_lt;
            if active_field.is_some() {
                field_buf.push_str(&unescape_xml_entities(raw_text));
            } else if current_server.is_none() {
                if let Some((name, sealed)) = folder_stack.last_mut() {
                    if !*sealed {
                        let unescaped = unescape_xml_entities(raw_text);
                        let trimmed = unescaped.trim();
                        if !trimmed.is_empty() {
                            if !name.is_empty() {
                                name.push(' ');
                            }
                            name.push_str(trimmed);
                        }
                    }
                }
            }
        }
    }

    Ok(imported)
}

fn unescape_reg_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn build_putty_site_entry(
    raw_session_name: &str,
    map: &HashMap<String, String>,
    vault: &Vault,
) -> StorageResult<Option<SiteEntry>> {
    let name = unmunge_winscp_str(raw_session_name).trim().to_string();
    if name.is_empty() || name.eq_ignore_ascii_case("Default Settings") {
        return Ok(None);
    }

    let raw_host = map.get("HostName").map(|s| s.trim()).unwrap_or("");
    if raw_host.is_empty() {
        return Ok(None);
    }

    let mut username = map
        .get("UserName")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let host = if let Some((u, h)) = raw_host.rsplit_once('@') {
        if username.is_empty() {
            username = u.to_string();
        }
        h.to_string()
    } else {
        raw_host.to_string()
    };
    if host.is_empty() {
        return Ok(None);
    }

    let port = map
        .get("PortNumber")
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(22);

    let auth = if let Some(key) = map
        .get("PublicKeyFile")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        AuthMethod::PrivateKey {
            path: PathBuf::from(key),
            passphrase: None,
        }
    } else {
        AuthMethod::Agent
    };

    let proxy = match map.get("ProxyMethod").and_then(|v| v.parse::<u8>().ok()) {
        Some(method @ (2 | 3)) => {
            let p_host = map
                .get("ProxyHost")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if p_host.is_empty() {
                ProxyConfig::None
            } else {
                let p_port = map
                    .get("ProxyPort")
                    .and_then(|v| v.parse::<u16>().ok())
                    .filter(|&p| p > 0)
                    .unwrap_or(if method == 2 { 1080 } else { 8080 });
                let p_user = map
                    .get("ProxyUsername")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let p_pass = map
                    .get("ProxyPassword")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                if method == 2 {
                    ProxyConfig::Socks5 {
                        host: p_host,
                        port: p_port,
                        username: p_user,
                        password: p_pass,
                    }
                } else {
                    ProxyConfig::HttpConnect {
                        host: p_host,
                        port: p_port,
                        username: p_user,
                        password: p_pass,
                    }
                }
            }
        }
        _ => ProxyConfig::None,
    };

    // Never turn a proxied session into a direct one without saying so.
    let note = match map.get("ProxyMethod").map(|s| s.trim()) {
        None | Some("" | "0" | "2" | "3") => String::new(),
        Some(method) => format!(
            "[PuTTY import] WARNING: the proxy type of this session (ProxyMethod={method}) is not \
             supported. It would connect directly, without the proxy."
        ),
    };

    let ssh_compression = map
        .get("Compression")
        .and_then(|v| v.parse::<u32>().ok())
        .is_some_and(|v| v != 0);
    let ssh_agent_forwarding = map
        .get("AgentFwd")
        .and_then(|v| v.parse::<u32>().ok())
        .is_some_and(|v| v != 0);
    let keepalive_secs = ping_interval_secs(map);

    let cfg = SessionConfig {
        name,
        protocol: Protocol::Sftp,
        host,
        port,
        username,
        auth,
        proxy,
        keepalive_secs,
        ssh_compression,
        ssh_agent_forwarding,
        note,
        ..Default::default()
    };

    let mut entry = SiteEntry::from_config(&cfg, "PuTTY", vault)?;
    entry.login_guessed = entry.use_agent;
    Ok(Some(entry))
}

fn extract_putty_session_key(header: &str) -> Option<&str> {
    let lower = header.to_ascii_lowercase();
    let needle = r"\software\simontatham\putty\sessions\";
    let idx = lower.find(needle)?;
    let rest = &header[idx + needle.len()..];
    if rest.is_empty() || rest.contains('\\') {
        return None;
    }
    Some(rest)
}

/// Import saved SSH sessions from an exported Windows `.reg` file containing PuTTY sessions.
pub fn import_putty_reg(reg_text: &str, vault: &Vault) -> StorageResult<Vec<SiteEntry>> {
    let content = reg_text.trim_start_matches('\u{FEFF}');
    let mut sections: Vec<(String, HashMap<String, String>)> = Vec::new();
    let mut current: Option<(String, HashMap<String, String>)> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(sec) = current.take() {
                sections.push(sec);
            }
            let header = &line[1..line.len() - 1];
            if let Some(session_name) = extract_putty_session_key(header) {
                current = Some((session_name.to_string(), HashMap::new()));
            }
            continue;
        }
        if let Some((_, map)) = &mut current {
            let Some((raw_k, raw_v)) = line.split_once('=') else {
                continue;
            };
            let key = raw_k.trim();
            if !(key.len() >= 2 && key.starts_with('"') && key.ends_with('"')) {
                continue;
            }
            let key_name = unescape_reg_string(&key[1..key.len() - 1]);
            let val_trimmed = raw_v.trim();
            let parsed_val = if val_trimmed.len() >= 2
                && val_trimmed.starts_with('"')
                && val_trimmed.ends_with('"')
            {
                Some(unescape_reg_string(&val_trimmed[1..val_trimmed.len() - 1]))
            } else if let Some(hex_str) = val_trimmed
                .strip_prefix("dword:")
                .or_else(|| val_trimmed.strip_prefix("DWORD:"))
            {
                u32::from_str_radix(hex_str.trim(), 16)
                    .ok()
                    .map(|n| n.to_string())
            } else {
                None
            };
            if let Some(v) = parsed_val {
                map.insert(key_name, v);
            }
        }
    }
    if let Some(sec) = current {
        sections.push(sec);
    }

    let mut imported = Vec::new();
    for (session_name, map) in sections {
        if let Some(entry) = build_putty_site_entry(&session_name, &map, vault)? {
            imported.push(entry);
        }
    }
    Ok(imported)
}

#[cfg(any(windows, test))]
fn parse_putty_reg_query_output(stdout: &str, vault: &Vault) -> StorageResult<Vec<SiteEntry>> {
    let mut sections: Vec<(String, HashMap<String, String>)> = Vec::new();
    let mut current: Option<(String, HashMap<String, String>)> = None;

    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if let Some(sec) = current.take() {
                sections.push(sec);
            }
            if let Some(session_name) = extract_putty_session_key(line.trim()) {
                current = Some((session_name.to_string(), HashMap::new()));
            }
            continue;
        }
        if let Some((_, map)) = &mut current {
            let trimmed = line.trim_start();
            let mut parts = trimmed.splitn(3, "    ");
            let Some(key) = parts.next().map(str::trim).filter(|k| !k.is_empty()) else {
                continue;
            };
            let Some(reg_type) = parts.next().map(str::trim) else {
                continue;
            };
            let val = parts.next().map(str::trim).unwrap_or("");
            if reg_type.eq_ignore_ascii_case("REG_SZ")
                || reg_type.eq_ignore_ascii_case("REG_EXPAND_SZ")
            {
                map.insert(key.to_string(), val.to_string());
            } else if reg_type.eq_ignore_ascii_case("REG_DWORD") {
                let parsed = val
                    .strip_prefix("0x")
                    .or_else(|| val.strip_prefix("0X"))
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .or_else(|| val.parse::<u32>().ok());
                if let Some(n) = parsed {
                    map.insert(key.to_string(), n.to_string());
                }
            }
        }
    }
    if let Some(sec) = current {
        sections.push(sec);
    }

    let mut imported = Vec::new();
    for (session_name, map) in sections {
        if let Some(entry) = build_putty_site_entry(&session_name, &map, vault)? {
            imported.push(entry);
        }
    }
    Ok(imported)
}

/// Query and import PuTTY sessions directly from the Windows Registry (`HKCU\Software\SimonTatham\PuTTY\Sessions`).
/// Returns an empty list on non-Windows platforms or if PuTTY is not present.
#[cfg(windows)]
pub fn import_putty_windows_registry(vault: &Vault) -> StorageResult<Vec<SiteEntry>> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let output = std::process::Command::new("reg.exe")
        .args(["query", r"HKCU\Software\SimonTatham\PuTTY\Sessions", "/s"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let Ok(out) = output else {
        return Ok(Vec::new());
    };
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_putty_reg_query_output(&stdout, vault)
}

/// Query and import PuTTY sessions directly from the Windows Registry (no-op on non-Windows).
#[cfg(not(windows))]
pub fn import_putty_windows_registry(_vault: &Vault) -> StorageResult<Vec<SiteEntry>> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreign_text_with_any_letters_is_read() {
        // There is no secret in the texts.
        let vault = Vault::new_locked();
        let ini = "[Dữ liệu]\nHostName=no\n[Sessionsừ]\nHostName=no\n[é]\n[]\n\
                   [sessions\\Máy chủ/Trạm %aớ]\nHostName=h%ế\nUserName=100%\n\
                   [Sessions\\b%C3%A9]\nHostName=b\nUserName=%4\n";
        let sites = import_winscp_ini(ini, &vault).unwrap();
        let found: Vec<_> = sites
            .iter()
            .map(|site| [&site.folder, &site.name, &site.host, &site.username].map(String::as_str))
            .collect();
        assert_eq!(found, [["Máy chủ", "Trạm %aớ", "h%ế", "100%"], ["", "bé", "b", "%4"]]);
        assert!(!winscp_ini_is_protected(ini));
        assert_eq!(unmunge_winscp_str("%"), "%");
        assert_eq!(unmunge_winscp_str("%zz%41"), "%zzA");

        // The same with the other formats: every line cut off at every character.
        let reg = "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Trạm%20ớ]\n\
                   \"HostName\"=\"hộp\"\n\"UserName\"=\"ế\\\\\"\n\"PortNumber\"=dword:0000ớ\n";
        let query = "HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\ớ\n    \
                     HostName    REG_SZ    hộp\n    PortNumber    REG_DWORD    0xớ\n";
        let ssh = "Host ớ\n HostName \"hộp\"\n User=ế # ớ\n ProxyJump ớ@[ế]:22\n IdentityFile ~/ế\n";
        let xml = "<FileZilla3><Servers><Folder>ớ&#x1EDB;&ớ;<Server ớ=\"ế\"><Host>hộp</Host>\
                   <RemoteDir>1 0 3 ớ 2 ế</RemoteDir><Pass encoding=\"base64\">ớ</Pass>\
                   <!-- ớ --><![CDATA[ế]]><Name>ớ</Name></Server></Folder></Servers></FileZilla3>";
        for text in [ini, reg, query, ssh, xml] {
            for (at, ch) in text.char_indices() {
                let joined = [&text[..at], &text[at + ch.len_utf8()..]].concat();
                for text in [&text[..at], &joined] {
                    let _ = import_winscp_ini(text, &vault);
                    let _ = import_putty_reg(text, &vault);
                    let _ = parse_putty_reg_query_output(text, &vault);
                    let _ = import_ssh_config(text, &vault);
                    let _ = import_filezilla_xml(text, &vault);
                }
            }
        }
    }

    #[test]
    fn winscp_ini_import_and_password_decode() {
        let vault = Vault::new_machine_default();
        let enc = encode_winscp_simple_password("Pass@2026", "admin", "192.168.1.10");
        let ini = format!(
            "\u{FEFF}\n\
[Sessions\\Default%20Settings]\n\
HostName=ignored.example.com\n\
[sessions\\Production%2FWeb01]\n\
HostName=192.168.1.10\n\
PortNumber=2222\n\
UserName=%EF%BB%BFadmin\n\
FSProtocol=1\n\
Password={enc}\n\
RemoteDirectory=/var/www\n\
Note=Prod%20note\n\
Timeout=45\n\
PingIntervalSecs=15\n\
SshHostKey=ssh-ed25519%20255%20SHA256:AbCdEf\n"
        );
        let sites = import_winscp_ini(&ini, &vault).unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].folder, "Production");
        assert_eq!(sites[0].name, "Web01");
        assert_eq!(sites[0].port, 2222);
        assert_eq!(sites[0].username, "admin");
        assert_eq!(sites[0].note, "Prod note");
        assert_eq!(sites[0].timeout_secs, 45);
        assert_eq!(sites[0].keepalive_secs, 15);
        assert_eq!(
            sites[0].expected_hostkey.as_deref(),
            Some("ssh-ed25519 255 SHA256:AbCdEf")
        );
        let cfg = sites[0].to_session_config(&vault).unwrap();
        match cfg.auth {
            AuthMethod::Password(pw) => assert_eq!(pw, "Pass@2026"),
            _ => panic!("expected password"),
        }
    }

    #[test]
    fn winscp_password_versions_v2_v1_and_legacy() {
        // v2: 2-byte big-endian length
        let payload = "userhostLongSecretV2";
        let mut raw_v2 = vec![
            0xFFu8,
            0x02u8,
            ((payload.len() >> 8) & 0xFF) as u8,
            (payload.len() & 0xFF) as u8,
            0x01u8,
            0x77u8,
        ];
        raw_v2.extend_from_slice(payload.as_bytes());
        let enc_v2 = hex::encode_upper(raw_v2.into_iter().map(|b| (!b) ^ 0xA3).collect::<Vec<_>>());
        assert_eq!(
            decode_winscp_simple_password(&enc_v2, "user", "host").as_deref(),
            Some("LongSecretV2")
        );

        // v1: master password protected -> None
        let raw_v1 = vec![0xFFu8, 0x01u8, 0x04u8, 0x00u8, b'a', b'b', b'c', b'd'];
        let enc_v1 = hex::encode_upper(raw_v1.into_iter().map(|b| (!b) ^ 0xA3).collect::<Vec<_>>());
        assert_eq!(decode_winscp_simple_password(&enc_v1, "user", "host"), None);

        // Legacy flag != 0xFF (no username+hostname prefix)
        let mut raw_legacy = vec![0x06u8, 0x01u8, 0x55u8];
        raw_legacy.extend_from_slice(b"legacy");
        let enc_legacy =
            hex::encode_upper(raw_legacy.into_iter().map(|b| (!b) ^ 0xA3).collect::<Vec<_>>());
        assert_eq!(
            decode_winscp_simple_password(&enc_legacy, "user", "host").as_deref(),
            Some("legacy")
        );
    }

    #[test]
    fn winscp_ini_imports_webdav_s3_ftp_tunnel_and_proxy() {
        let vault = Vault::new_machine_default();
        let tun_enc = encode_winscp_simple_password("TunPass!", "jump", "bastion.local");
        let proxy_enc = encode_winscp_simple_password("ProxyPass!", "puser", "127.0.0.1");
        let ini = format!(
            r#"
[Sessions\DAVPlain]
HostName=dav.local
FSProtocol=6
Ftps=0

[Sessions\DAVTls]
HostName=davs.local
FSProtocol=6
Ftps=1

[Sessions\MyS3]
HostName=s3.amazonaws.com
UserName=AKIA999
PasswordPlain=S3PlainSecret
FSProtocol=7
Ftps=1
S3DefaultRegion=ap-southeast-1
S3UrlStyle=0
S3SessionToken=Tok999

[Sessions\FtpActive]
HostName=ftp.local
FSProtocol=5
FtpPasvMode=0
Tunnel=1
TunnelHostName=bastion.local
TunnelPortNumber=2222
TunnelUserName=jump
TunnelPassword={tun_enc}
ProxyMethod=2
ProxyHost=127.0.0.1
ProxyPort=1080
ProxyUsername=puser
ProxyPasswordEnc={proxy_enc}
"#
        );
        let sites = import_winscp_ini(&ini, &vault).unwrap();
        assert_eq!(sites.len(), 4);
        assert_eq!(sites[0].protocol, Protocol::WebDav);
        assert_eq!(sites[1].protocol, Protocol::WebDavs);

        let s3 = sites[2].to_session_config(&vault).unwrap();
        assert_eq!(s3.protocol, Protocol::S3);
        assert_eq!(s3.s3_region.as_deref(), Some("ap-southeast-1"));
        assert!(!s3.s3_path_style);
        match s3.auth {
            AuthMethod::AwsCredentials {
                access_key,
                secret_key,
                session_token,
            } => {
                assert_eq!(access_key, "AKIA999");
                assert_eq!(secret_key, "S3PlainSecret");
                assert_eq!(session_token.as_deref(), Some("Tok999"));
            }
            other => panic!("expected AwsCredentials, got {other:?}"),
        }

        let ftp = sites[3].to_session_config(&vault).unwrap();
        assert!(!ftp.ftp_passive);
        let tun = ftp.ssh_tunnel.expect("tunnel");
        assert_eq!(tun.host, "bastion.local");
        assert_eq!(tun.port, 2222);
        match tun.auth {
            AuthMethod::Password(pw) => assert_eq!(pw, "TunPass!"),
            other => panic!("expected tunnel password, got {other:?}"),
        }
        match ftp.proxy {
            ProxyConfig::Socks5 {
                host,
                port,
                username,
                password,
            } => {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(port, 1080);
                assert_eq!(username.as_deref(), Some("puser"));
                assert_eq!(password.as_deref(), Some("ProxyPass!"));
            }
            other => panic!("expected Socks5 proxy, got {other:?}"),
        }
    }

    /// Values of `WinSCP.ini` as in the tests of `winscp_crypto`, all but the last one under the
    /// Master Password `master`.
    const UNDER_MASTER: &str = "A35D0102030405060708090A0B0C0D0E0F10042AED4844DFF29303E36BF5835753B6\
                                0F19B7C7D2B899E2BC3216";
    const TUNNEL_UNDER_MASTER: &str = "A35DAE37D7031BFE91F3F544E197FBA8D14485BACDED99B73341F3C44718485\
                                       5A65B9FA8DEB9D4025EEE2ED61C";
    const PROXY_UNDER_MASTER: &str = "A35D2AB204D76CDCEC4609D290441FED2EEC960D7D500D4D91F543CEC74D51C\
                                      3637AA7BE7F4D620C671400C26E";
    const UNDER_OTHER: &str = "A35D132F322BDC46F8E326C11756A713610376A737FCB0096B2CD98E53E55169E68CF\
                               EC8FE5834B2A0D0BDA3B0";
    const VERIFIER: &str = "0102030405060708090A0B0C0D0E0F10202122232425262728292A2B2C2D2E2FD422CAED\
                            D04820897CDE";

    fn protected_ini() -> String {
        format!(
            "[Configuration\\Security]\nUseMasterPassword=1\nMasterPasswordVerifier={VERIFIER}\n\
             [Sessions\\web]\nHostName=h\nUserName=joe\nPassword={UNDER_MASTER}\n\
             [Sessions\\key]\nHostName=h\nPassword={UNDER_MASTER}\nPublicKeyFile=k.ppk\n\
             [Sessions\\tunnel]\nHostName=h\nTunnel=1\nTunnelHostName=t\n\
             TunnelPassword={TUNNEL_UNDER_MASTER}\n\
             [Sessions\\proxy]\nHostName=h\nProxyMethod=3\nProxyHost=p\n\
             ProxyPasswordEnc={PROXY_UNDER_MASTER}\n\
             [Sessions\\other]\nHostName=h\nPassword={UNDER_OTHER}\n"
        )
    }

    fn marked(sites: &[SiteEntry]) -> Vec<&str> {
        sites.iter().filter(|s| s.password_lost).map(|s| s.name.as_str()).collect()
    }

    #[test]
    fn winscp_master_password_opens_the_passwords() {
        let vault = Vault::from_master_password("test");
        let ini = protected_ini();
        assert!(winscp_ini_is_protected(&ini));
        let sites = import_winscp_ini_with(&ini, &vault, Some("master")).unwrap();
        assert_eq!(marked(&sites), ["other"]);
        let configs: Vec<_> =
            sites.iter().map(|site| site.to_session_config(&vault).unwrap()).collect();
        assert!(matches!(&configs[0].auth, AuthMethod::Password(pw) if pw == "s3cret"));
        assert!(matches!(&configs[1].auth, AuthMethod::PrivateKey { .. }));
        assert_eq!(configs[1].extra_password.as_deref(), Some("s3cret"));
        assert!(matches!(
            configs[2].ssh_tunnel.as_ref().map(|tunnel| &tunnel.auth),
            Some(AuthMethod::Password(pw)) if pw == "tunnel-pw"
        ));
        assert!(matches!(
            &configs[3].proxy,
            ProxyConfig::HttpConnect { password: Some(pw), .. } if pw == "proxy-pw"
        ));
        assert!(matches!(&configs[4].auth, AuthMethod::Password(pw) if pw.is_empty()));

        // Without the configuration, the passwords themselves tell whether it is the right one.
        let (_, sites_only) = ini.split_once("[Sessions").unwrap();
        let sites_only = format!("[Sessions{sites_only}");
        for ini in [&ini, &sites_only] {
            for wrong in ["", "Master", "s3cret"] {
                assert!(matches!(
                    import_winscp_ini_with(ini, &vault, Some(wrong)),
                    Err(StorageError::WrongImportPassword)
                ));
            }
            assert!(matches!(
                import_winscp_ini_with(ini, &Vault::new_locked(), Some("master")),
                Err(StorageError::VaultLocked)
            ));
        }
        // A site that was copied from another computer
        let sites = import_winscp_ini_with(&ini, &vault, Some("other")).unwrap();
        assert_eq!(marked(&sites), ["web", "key", "tunnel", "proxy"]);
    }

    #[test]
    fn without_the_winscp_master_password_the_sites_are_marked() {
        // No password can be read, so the vault is not needed.
        let sites = import_winscp_ini(&protected_ini(), &Vault::new_locked()).unwrap();
        assert_eq!(marked(&sites), ["web", "key", "tunnel", "proxy", "other"]);
        assert!(sites.iter().all(|site| !site.has_secrets()));
    }

    #[test]
    fn winscp_master_password_is_not_asked_for_in_vain() {
        let security =
            format!("[Configuration\\Security]\nUseMasterPassword=1\nMasterPasswordVerifier={VERIFIER}\n");
        for sites in [
            String::new(),
            "[Sessions\\web]\nHostName=h\n".into(),
            format!("[Sessions\\web]\nHostName=h\nPassword={}\n", &UNDER_MASTER[..20]),
            format!("[Sessions\\web]\nHostName=h\nPassword={UNDER_MASTER}\nPasswordPlain=pw\n"),
            format!("[Sessions\\web]\nPassword={UNDER_MASTER}\n"),
            format!("[Sessions\\Default%20Settings]\nHostName=h\nPassword={UNDER_MASTER}\n"),
            // Left over, the tunnel and the proxy are off.
            format!(
                "[Sessions\\web]\nHostName=h\nTunnelPassword={UNDER_MASTER}\n\
                 ProxyPasswordEnc={UNDER_MASTER}\n"
            ),
            format!(
                "[Sessions\\web]\nHostName=h\nTunnel=1\nTunnelHostName=t\n\
                 TunnelPublicKeyFile=t.ppk\nTunnelPassword={UNDER_MASTER}\n"
            ),
        ] {
            let ini = format!("{security}{sites}");
            assert!(!winscp_ini_is_protected(&ini), "{ini}");
        }
        // Then it does not matter what was typed.
        let ini = format!("{security}[Sessions\\web]\nHostName=h\n");
        let sites = import_winscp_ini_with(&ini, &Vault::new_locked(), Some("typo")).unwrap();
        assert_eq!((sites.len(), sites[0].password_lost), (1, false));
    }

    #[test]
    fn winscp_ini_s3_without_ftps_is_plain_http() {
        let ini = r"
[Sessions\Minio]
HostName=minio.local
FSProtocol=7
PortNumber=9000
S3UrlStyle=1

[Sessions\Default port]
HostName=host
FSProtocol=7

[Sessions\Written]
HostName=host
FSProtocol=7
Ftps=0

[Sessions\Amazon]
HostName=s3.amazonaws.com
FSProtocol=7
Ftps=1

[Sessions\Dav]
HostName=host
FSProtocol=6

[Sessions\DavTls]
HostName=host
FSProtocol=6
Ftps=3
";
        let sites = import_winscp_ini(ini, &Vault::new_locked()).unwrap();
        let found: Vec<_> = sites
            .iter()
            .map(|site| (site.protocol, site.s3_endpoint.as_deref(), site.port))
            .collect();
        assert_eq!(
            found,
            [
                (Protocol::S3, Some("http://minio.local:9000"), 9000),
                (Protocol::S3, Some("http://host"), 80),
                (Protocol::S3, Some("http://host"), 80),
                (Protocol::S3, None, 443),
                (Protocol::WebDav, None, 80),
                (Protocol::WebDavs, None, 443),
            ]
        );
        assert!(sites[0].s3_path_style);
    }

    #[test]
    fn winscp_ini_with_s3_keys_does_not_use_the_environment() {
        let vault = Vault::from_master_password("test");
        let section = |name: &str, login: &str| {
            format!(
                "[Sessions\\{name}]\nHostName=s3.amazonaws.com\nFSProtocol=7\nFtps=1\n\
                 S3CredentialsEnv=1\nS3Profile=work\n{login}"
            )
        };
        let ini = [
            section("Keys", "UserName=AKIA1\nPasswordPlain=secret\n"),
            section("Half", "UserName=AKIA1\n"),
            section("Locked", &format!("UserName=AKIA1\nPassword={UNDER_MASTER}\n")),
        ]
        .concat();
        let sites = import_winscp_ini(&ini, &vault).unwrap();
        assert_eq!(sites[0].aws_profile, None);
        assert!(matches!(
            sites[0].to_session_config(&vault).unwrap().auth,
            AuthMethod::AwsCredentials { access_key, secret_key, .. }
                if access_key == "AKIA1" && secret_key == "secret"
        ));
        assert_eq!(sites[1].aws_profile.as_deref(), Some("work"));
        assert_eq!(sites[2].aws_profile.as_deref(), Some("work"));
        assert_eq!(marked(&sites), ["Locked"]);
    }

    #[test]
    fn winscp_ini_imports_advanced_settings() {
        let vault = Vault::from_master_password("test");
        let ini = r#"
[Sessions\Defaults]
HostName=plain.local

[Sessions\Ssh]
HostName=ssh.local
SftpServer=sudo%20/usr/lib/sftp-server
Shell=/bin/bash
Compression=1
AgentFwd=1
SynchronizeBrowsing=1
UpdateDirectories=0
Color=13792793
S3Profile=ignored

[Sessions\Ftp]
HostName=ftp.local
FSProtocol=5
PostLoginCommands=SITE%20UMASK%20022%0D%0A%0D%0AOPTS%20UTF8%20ON%0D%0A
Compression=off
AgentFwd=on
Color=0

[Sessions\S3Named]
HostName=s3.amazonaws.com
FSProtocol=7
Ftps=1
S3CredentialsEnv=1
S3Profile=work

[Sessions\S3General]
HostName=s3.amazonaws.com
FSProtocol=7
Ftps=1
S3CredentialsEnv=1

[Sessions\S3Keys]
HostName=s3.amazonaws.com
FSProtocol=7
Ftps=1
S3Profile=work
"#;
        let sites = import_winscp_ini(ini, &vault).unwrap();
        assert_eq!(sites.len(), 6);

        let plain = &sites[0];
        assert!(plain.remember_last_dir);
        assert!(!plain.ssh_compression && !plain.ssh_agent_forwarding);
        assert!(!plain.sync_browsing_on_connect);
        assert_eq!(plain.sftp_server_cmd, None);
        assert_eq!(plain.scp_shell, None);
        assert_eq!(plain.color_hex, None);
        assert_eq!(plain.note, "");

        let ssh = &sites[1];
        assert_eq!(ssh.sftp_server_cmd.as_deref(), Some("sudo /usr/lib/sftp-server"));
        assert_eq!(ssh.scp_shell.as_deref(), Some("/bin/bash"));
        assert!(ssh.ssh_compression && ssh.ssh_agent_forwarding);
        assert!(ssh.sync_browsing_on_connect);
        assert!(!ssh.remember_last_dir);
        assert_eq!(ssh.color_hex.as_deref(), Some("#1976D2"));
        assert_eq!(ssh.aws_profile, None);

        let ftp = &sites[2];
        assert_eq!(ftp.ftp_post_login_cmds, ["SITE UMASK 022", "OPTS UTF8 ON"]);
        assert!(!ftp.ssh_compression && ftp.ssh_agent_forwarding);
        assert_eq!(ftp.color_hex, None);

        assert_eq!(sites[3].aws_profile.as_deref(), Some("work"));
        assert_eq!(sites[3].s3_region, None);
        assert_eq!(sites[4].aws_profile.as_deref(), Some("env"));
        assert_eq!(sites[5].aws_profile, None);
    }

    #[test]
    fn winscp_ini_imports_the_recycle_bin() {
        let vault = Vault::from_master_password("test");
        let ini = r#"
[Sessions\Binned]
HostName=a.local
DeleteToRecycleBin=1
OverwrittenToRecycleBin=1
RecycleBinPath=/tmp/th%C3%B9ng%20r%C3%A1c

[Sessions\Plain]
HostName=b.local
"#;
        let sites = import_winscp_ini(ini, &vault).unwrap();
        let bin = |site: &SiteEntry| {
            (site.recycle_deleted, site.recycle_overwritten, site.recycle_bin_path.clone())
        };
        assert_eq!(bin(&sites[0]), (true, true, "/tmp/th\u{f9}ng r\u{e1}c".to_string()));
        assert_eq!(bin(&sites[1]), (false, false, String::new()));
    }

    #[test]
    fn winscp_ini_reports_unsupported_proxy_and_file_encryption() {
        let vault = Vault::from_master_password("test");
        let key = encode_winscp_simple_password("0123456789abcdef-file-key", "u", "enc.local");
        let empty_key = encode_winscp_simple_password("", "u", "empty.local");
        let ini = format!(
            r#"
[Sessions\Socks4]
HostName=a.local
Note=Keep%20me
ProxyMethod=1
ProxyHost=old-proxy
ProxyPort=1080

[Sessions\Telnet]
HostName=b.local
ProxyMethod=4

[Sessions\Cmd]
HostName=c.local
ProxyMethod=5
ProxyTelnetCommand=plink -pw TopSecret %host

[Sessions\NoHost]
HostName=d.local
ProxyMethod=3
ProxyHost=

[Sessions\HttpDefaults]
HostName=e.local
ProxyMethod=HTTP
ProxyUsername=pu
ProxyPassword=PlainProxyPw

[Sessions\Encrypted]
HostName=enc.local
UserName=u
EncryptKey={key}

[Sessions\EncryptedPlain]
HostName=f.local
EncryptKeyPlain=0123456789abcdef-file-key

[Sessions\EmptyKey]
HostName=empty.local
UserName=u
EncryptKey={empty_key}
"#
        );
        let sites = import_winscp_ini(&ini, &vault).unwrap();
        assert_eq!(sites.len(), 8);

        for site in &sites[..4] {
            assert!(matches!(site.proxy, ProxyConfig::None));
            assert!(site.note.contains("DIRECTLY"), "{}: {}", site.name, site.note);
        }
        assert!(sites[0].note.contains("SOCKS4 proxy (old-proxy:1080)"));
        assert!(sites[0].note.ends_with("\n\nKeep me"));
        assert!(sites[1].note.contains("Telnet proxy (proxy:80)"));
        assert!(!sites[2].note.contains("TopSecret"));

        assert_eq!(sites[4].note, "");
        match sites[4].to_session_config(&vault).unwrap().proxy {
            ProxyConfig::HttpConnect {
                host,
                port,
                username,
                password,
            } => {
                assert_eq!((host.as_str(), port), ("proxy", 80));
                assert_eq!(username.as_deref(), Some("pu"));
                assert_eq!(password.as_deref(), Some("PlainProxyPw"));
            }
            other => panic!("expected HTTP proxy, got {other:?}"),
        }

        for site in &sites[5..7] {
            assert!(site.note.contains("Uploads are NOT encrypted"), "{}", site.note);
            assert!(!site.note.contains("file-key"));
        }
        assert_eq!(sites[7].note, "");
    }

    #[test]
    fn ssh_config_import() {
        let vault = Vault::new_machine_default();
        let conf = r#"
Host prod-api prod-worker *.internal
    HostName=203.0.113.5 # trailing comment
    User "ubuntu#ops"
    Port=2200
    IdentityFile ~\keys\id_ed25519
    ProxyJump jump@bastion.example.com:2222

Match host prod-api
    User should-not-leak
    Port 9999

Host fallback-only
    HostName 10.0.0.9

Host *
    User default-user
    Port 2201
    IdentityFile ~/.ssh/id_default
"#;
        let sites = import_ssh_config(conf, &vault).unwrap();
        assert_eq!(sites.len(), 3);

        let api = sites[0].to_session_config(&vault).unwrap();
        assert_eq!(api.name, "prod-api");
        assert_eq!(api.host, "203.0.113.5");
        assert_eq!(api.port, 2200);
        assert_eq!(api.username, "ubuntu#ops");
        let tun = api.ssh_tunnel.expect("proxy jump parsed");
        assert_eq!(tun.host, "bastion.example.com");
        assert_eq!(tun.port, 2222);
        assert_eq!(tun.username, "jump");

        let worker = sites[1].to_session_config(&vault).unwrap();
        assert_eq!(worker.name, "prod-worker");
        assert_eq!(worker.host, "203.0.113.5");
        assert_eq!(worker.port, 2200);

        let fb = sites[2].to_session_config(&vault).unwrap();
        assert_eq!(fb.name, "fallback-only");
        assert_eq!(fb.host, "10.0.0.9");
        assert_eq!(fb.username, "default-user");
        assert_eq!(fb.port, 2201);
        assert!(matches!(fb.auth, AuthMethod::PrivateKey { .. }));
    }

    #[test]
    fn ssh_config_proxy_jump_uses_the_host_block() {
        let import = |config: &str| import_ssh_config(config, &Vault::new_locked()).unwrap();
        // Host, port, user and key of the tunnel of every site
        let tunnels = |config: &str| -> Vec<(String, Option<(String, u16, String, String)>)> {
            import(config)
                .into_iter()
                .map(|site| {
                    let tunnel = site.ssh_tunnel.map(|tunnel| {
                        let key = match tunnel.auth {
                            AuthMethod::PrivateKey { path, .. } => path.display().to_string(),
                            AuthMethod::Agent => String::new(),
                            other => panic!("unexpected auth {other:?}"),
                        };
                        (tunnel.host, tunnel.port, tunnel.username, key)
                    });
                    (site.name, tunnel)
                })
                .collect()
        };
        let via = |site: &str, host: &str, port: u16, user: &str, key: &str| {
            (site.to_string(), Some((host.into(), port, user.into(), key.into())))
        };
        let direct = |site: &str| (site.to_string(), None);

        let bastion = "Host bastion\n HostName b.example.com\n User joe\n Port 2222\n IdentityFile b.key\n";
        let config = format!(
            "Host web\n ProxyJump bastion\n\
             Host db\n ProxyJump ann@bastion:2200\n\
             Host uri\n ProxyJump ssh://ann@bastion:2200/\n{bastion}"
        );
        assert_eq!(
            tunnels(&config),
            [
                via("web", "b.example.com", 2222, "joe", "b.key"),
                via("db", "b.example.com", 2200, "ann", "b.key"),
                via("uri", "b.example.com", 2200, "ann", "b.key"),
                direct("bastion"),
            ]
        );
        assert!(import(&config).iter().all(|site| site.note.is_empty()));

        // A jump host without a block, and one that everything goes through
        let config = format!(
            "Host web\nHost site\n ProxyJump none\nHost six\n ProxyJump [::1]:2022\n{bastion}\
             Host *\n User all\n IdentityFile all.key\n ProxyJump bastion\n"
        );
        assert_eq!(
            tunnels(&config),
            [
                via("web", "b.example.com", 2222, "joe", "b.key"),
                direct("site"),
                via("six", "::1", 2022, "all", "all.key"),
                direct("bastion"),
            ]
        );
    }

    #[test]
    fn ssh_config_with_several_jump_hosts_gets_a_warning() {
        let config = "Host web\n ProxyJump a,b\nHost a\n HostName a.local\n\
                      Host chain\n ProxyJump c\nHost c\n ProxyJump a\n";
        let sites = import_ssh_config(config, &Vault::new_locked()).unwrap();
        let found: Vec<_> = sites
            .iter()
            .map(|site| {
                let host = site.ssh_tunnel.as_ref().map(|tunnel| tunnel.host.as_str());
                (site.name.as_str(), host, site.note.contains("[OpenSSH import] WARNING"))
            })
            .collect();
        assert_eq!(
            found,
            [
                ("web", Some("a.local"), true),
                ("a", None, false),
                ("chain", Some("c"), true),
                ("c", Some("a.local"), false),
            ]
        );
        assert!(sites[0].note.contains("through a.local only"), "{}", sites[0].note);
    }

    #[test]
    fn filezilla_xml_import_folders_protocols_and_passwords() {
        let vault = Vault::from_master_password("fz-test-key");
        let b64_pass = B64.encode("FzSecret@2026");
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.67.1" platform="windows">
    <Servers>
        <Folder expanded="true">Production &amp; Ops
            <Server>
                <Host>10.0.0.10</Host>
                <Port>2222</Port>
                <Protocol>1</Protocol>
                <User>deploy</User>
                <Pass encoding="base64">{b64_pass}</Pass>
                <Logontype>1</Logontype>
                <Name>Web &lt;01&gt;</Name>
                <Comments>Primary &amp; backup node</Comments>
                <LocalDir>C:\work\web</LocalDir>
                <RemoteDir>1 0 3 var 3 www 4 html</RemoteDir>
                <SyncBrowsing>1</SyncBrowsing>
            </Server>
            <Folder expanded="true">FTPS
                <Server>
                    <Host>ftps-imp.example.com</Host>
                    <Port>990</Port>
                    <Protocol>3</Protocol>
                    <User>ftpimp</User>
                    <Pass>PlainPass!</Pass>
                    <Name>Implicit FTPS</Name>
                    <RemoteDir>/uploads</RemoteDir>
                </Server>
                <Server>
                    <Host>ftps-exp.example.com</Host>
                    <Port>21</Port>
                    <Protocol>4</Protocol>
                    <User>ftpexp</User>
                    <Pass>ExpPass!</Pass>
                    <Name>Explicit FTPS</Name>
                </Server>
            </Folder>
        </Folder>
        <Server>
            <Host>ftp.example.com</Host>
            <Port>21</Port>
            <Protocol>0</Protocol>
            <User>anonymous</User>
            <Logontype>0</Logontype>
            <Name>Public FTP</Name>
        </Server>
    </Servers>
</FileZilla3>"#
        );

        let sites = import_filezilla_xml(&xml, &vault).unwrap();
        assert_eq!(sites.len(), 4);

        assert_eq!(sites[0].folder, "Production & Ops");
        assert_eq!(sites[0].name, "Web <01>");
        let cfg0 = sites[0].to_session_config(&vault).unwrap();
        assert_eq!(cfg0.protocol, Protocol::Sftp);
        assert_eq!(cfg0.host, "10.0.0.10");
        assert_eq!(cfg0.port, 2222);
        assert_eq!(cfg0.username, "deploy");
        assert_eq!(cfg0.note, "Primary & backup node");
        assert_eq!(cfg0.initial_local_dir, Some(PathBuf::from(r"C:\work\web")));
        assert_eq!(cfg0.initial_remote_dir.as_deref(), Some("/var/www/html"));
        assert!(cfg0.sync_browsing_on_connect);
        match cfg0.auth {
            AuthMethod::Password(pw) => assert_eq!(pw, "FzSecret@2026"),
            other => panic!("expected Password, got {other:?}"),
        }

        assert_eq!(sites[1].folder, "Production & Ops/FTPS");
        let cfg1 = sites[1].to_session_config(&vault).unwrap();
        assert_eq!(cfg1.protocol, Protocol::FtpsImplicit);
        assert_eq!(cfg1.port, 990);
        assert_eq!(cfg1.initial_remote_dir.as_deref(), Some("/uploads"));
        match cfg1.auth {
            AuthMethod::Password(pw) => assert_eq!(pw, "PlainPass!"),
            other => panic!("expected Password, got {other:?}"),
        }

        assert_eq!(sites[2].folder, "Production & Ops/FTPS");
        let cfg2 = sites[2].to_session_config(&vault).unwrap();
        assert_eq!(cfg2.protocol, Protocol::FtpsExplicit);

        assert_eq!(sites[3].folder, "");
        let cfg3 = sites[3].to_session_config(&vault).unwrap();
        assert_eq!(cfg3.protocol, Protocol::Ftp);
        assert!(matches!(cfg3.auth, AuthMethod::Anonymous));
    }

    #[test]
    fn putty_reg_and_reg_query_import() {
        let vault = Vault::from_master_password("putty-test-key");
        let reg = r#"Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Default%20Settings]
"HostName"=""
"PortNumber"=dword:00000016

[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Prod%20Web01]
"HostName"="192.168.10.20"
"PortNumber"=dword:000008ae
"UserName"="ubuntu"
"PublicKeyFile"="C:\\Users\\Admin\\.ssh\\id_ed25519.ppk"
"ProxyMethod"=dword:00000002
"ProxyHost"="127.0.0.1"
"ProxyPort"=dword:00000438
"Compression"=dword:00000001
"AgentFwd"=dword:00000001

[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\HttpProxyNode]
"HostName"="ops@node2.internal"
"PortNumber"=dword:00000016
"ProxyMethod"=dword:00000003
"ProxyHost"="proxy.corp.local"
"ProxyPort"=dword:00001f90
"#;
        let sites = import_putty_reg(reg, &vault).unwrap();
        assert_eq!(sites.len(), 2);

        assert_eq!(sites[0].folder, "PuTTY");
        assert_eq!(sites[0].name, "Prod Web01");
        let cfg0 = sites[0].to_session_config(&vault).unwrap();
        assert_eq!(cfg0.protocol, Protocol::Sftp);
        assert_eq!(cfg0.host, "192.168.10.20");
        assert_eq!(cfg0.port, 2222);
        assert_eq!(cfg0.username, "ubuntu");
        assert!(cfg0.ssh_compression);
        assert!(cfg0.ssh_agent_forwarding);
        match cfg0.auth {
            AuthMethod::PrivateKey { path, .. } => {
                assert_eq!(path, PathBuf::from(r"C:\Users\Admin\.ssh\id_ed25519.ppk"));
            }
            other => panic!("expected PrivateKey, got {other:?}"),
        }
        match cfg0.proxy {
            ProxyConfig::Socks5 { host, port, .. } => {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(port, 1080);
            }
            other => panic!("expected Socks5, got {other:?}"),
        }

        let cfg1 = sites[1].to_session_config(&vault).unwrap();
        assert_eq!(cfg1.name, "HttpProxyNode");
        assert_eq!(cfg1.host, "node2.internal");
        assert_eq!(cfg1.username, "ops");
        match cfg1.proxy {
            ProxyConfig::HttpConnect { host, port, .. } => {
                assert_eq!(host, "proxy.corp.local");
                assert_eq!(port, 8080);
            }
            other => panic!("expected HttpConnect, got {other:?}"),
        }

        // Also verify reg.exe query stdout parser
        let reg_query_out = concat!(
            "HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Reg%20Node\r\n",
            "    HostName    REG_SZ    10.5.5.5\r\n",
            "    PortNumber    REG_DWORD    0x16\r\n",
            "    UserName    REG_SZ    root\r\n",
            "    PublicKeyFile    REG_SZ    C:\\Keys\\my key.ppk\r\n",
        );
        let qsites = parse_putty_reg_query_output(reg_query_out, &vault).unwrap();
        assert_eq!(qsites.len(), 1);
        let qcfg = qsites[0].to_session_config(&vault).unwrap();
        assert_eq!(qcfg.name, "Reg Node");
        assert_eq!(qcfg.host, "10.5.5.5");
        assert_eq!(qcfg.port, 22);
        assert_eq!(qcfg.username, "root");
        match qcfg.auth {
            AuthMethod::PrivateKey { path, .. } => {
                assert_eq!(path, PathBuf::from(r"C:\Keys\my key.ppk"));
            }
            other => panic!("expected PrivateKey, got {other:?}"),
        }
    }

    #[test]
    fn key_left_over_from_another_protocol_is_not_used() {
        let vault = Vault::from_master_password("test");
        let password = encode_winscp_simple_password("secret", "joe", "h");
        let ini = format!(
            "[Sessions\\ftp]\nHostName=h\nUserName=joe\nFSProtocol=5\nPassword={password}\n\
             PublicKeyFile=k.ppk\n"
        );
        let xml = "<FileZilla3><Servers><Server><Host>h</Host><Protocol>0</Protocol><User>joe</User>\
                   <Pass>secret</Pass><Keyfile>k.ppk</Keyfile></Server></Servers></FileZilla3>";
        for sites in [import_winscp_ini(&ini, &vault), import_filezilla_xml(xml, &vault)] {
            let config = sites.unwrap()[0].to_session_config(&vault).unwrap();
            assert_eq!(config.protocol, Protocol::Ftp);
            assert!(matches!(config.auth, AuthMethod::Password(pw) if pw == "secret"));
            assert_eq!(config.extra_password, None);
        }
    }

    #[test]
    fn passwords_that_cannot_be_imported_are_marked() {
        let vault = Vault::from_master_password("test");
        let readable = encode_winscp_simple_password("secret", "joe", "h");
        // Flag 0xFF, version 1: under the Master Password of WinSCP
        let locked = hex::encode_upper([0xFFu8, 0x01, 0x01, 0x00, b'x'].map(|b| (!b) ^ 0xA3));
        let ini = format!(
            "[Sessions\\ok]\nHostName=h\nUserName=joe\nPassword={readable}\n\
             [Sessions\\none]\nHostName=h\nUserName=joe\n\
             [Sessions\\locked]\nHostName=h\nUserName=joe\nPassword={locked}\n\
             [Sessions\\key]\nHostName=h\nUserName=joe\nPassword={readable}\nPublicKeyFile=k.ppk\n\
             [Sessions\\proxy]\nHostName=h\nProxyMethod=3\nProxyHost=p\nProxyPasswordEnc={locked}\n\
             [Sessions\\tunnel]\nHostName=h\nTunnel=1\nTunnelHostName=t\nTunnelPassword={locked}\n"
        );
        let sites = import_winscp_ini(&ini, &vault).unwrap();
        assert_eq!(sites.len(), 6);
        assert_eq!(marked(&sites), ["locked", "proxy", "tunnel"]);
        let key = sites[3].to_session_config(&vault).unwrap();
        assert!(matches!(key.auth, AuthMethod::PrivateKey { .. }));
        assert_eq!(key.extra_password.as_deref(), Some("secret"));

        // These have no place in a tunnel with a key.
        let secret = encode_winscp_simple_password("secret", "", "t");
        for given in [
            format!("TunnelPassword={secret}"),
            format!("TunnelPassphrase={secret}"),
            "TunnelPassphrasePlain=secret".to_string(),
        ] {
            let ini = format!(
                "[Sessions\\tunnel]\nHostName=h\nTunnel=1\nTunnelHostName=t\n\
                 TunnelPublicKeyFile=t.ppk\n{given}\n"
            );
            let sites = import_winscp_ini(&ini, &Vault::new_locked()).unwrap();
            assert_eq!(marked(&sites), ["tunnel"], "{given}");
        }

        let server = |name: &str, more: &str| {
            format!("<Server><Host>h</Host><User>joe</User>{more}<Name>{name}</Name></Server>")
        };
        let readable = "<Pass encoding=\"base64\">c2VjcmV0</Pass>";
        let encrypted = "<Pass encoding=\"crypt\" pubkey=\"x\">c2VjcmV0</Pass>";
        let with_key = "<Protocol>1</Protocol><Logontype>5</Logontype><Keyfile>k.ppk</Keyfile>";
        let xml = format!(
            "<FileZilla3><Servers>{}{}{}{}{}</Servers></FileZilla3>",
            server("ok", readable),
            server("crypt", encrypted),
            server("none", ""),
            server("key", &format!("{with_key}{readable}")),
            server("key and crypt", &format!("{with_key}{encrypted}")),
        );
        let sites = import_filezilla_xml(&xml, &vault).unwrap();
        assert_eq!(marked(&sites), ["crypt", "key and crypt"]);
        let key = sites[3].to_session_config(&vault).unwrap();
        assert!(matches!(key.auth, AuthMethod::PrivateKey { .. }));
        assert_eq!(key.extra_password.as_deref(), Some("secret"));
        assert!(matches!(
            sites[4].to_session_config(&vault).unwrap().auth,
            AuthMethod::PrivateKey { .. }
        ));

        // A locked vault is an error of its own as soon as there is a secret to store.
        assert!(matches!(
            import_winscp_ini(&ini, &Vault::new_locked()),
            Err(crate::error::StorageError::VaultLocked)
        ));
        let without = "[Sessions\\none]\nHostName=h\nUserName=joe\n";
        assert_eq!(import_winscp_ini(without, &Vault::new_locked()).unwrap().len(), 1);
    }

    #[test]
    fn keepalive_of_winscp_sites_is_in_minutes_and_seconds() {
        let vault = Vault::new_locked();
        let cases = [
            ("", 30),
            // One minute, as WinSCP writes it
            ("PingType=1\nPingInterval=1\nPingIntervalSecs=0", 60),
            ("PingInterval=2\nPingIntervalSecs=15", 135),
            // The seconds of the default, half a minute, are not written.
            ("PingType=1\nPingInterval=1", 90),
            ("PingIntervalSecs=15", 15),
            ("PingInterval=1\nPingIntervalSec=5", 65),
            ("PingInterval=1\nPingIntervalSecs=-1\nPingIntervalSec=5", 65),
            ("PingInterval=0\nPingIntervalSecs=0", 30),
            ("PingType=0\nPingInterval=1", 0),
            ("PingType=2\nPingIntervalSecs=45", 45),
            ("FtpPingInterval=45\nFtpPingType=0", 30),
            // FTP sites have settings of their own.
            ("FSProtocol=5\nPingType=0\nPingInterval=5", 30),
            ("FSProtocol=5\nFtpPingInterval=120", 120),
            ("FSProtocol=5\nFtps=3\nFtpPingType=1\nFtpPingInterval=45", 45),
            ("FSProtocol=5\nFtps=1\nFtpPingType=0\nFtpPingInterval=45", 0),
            ("FSProtocol=5\nFtpPingInterval=0", 30),
        ];
        for (settings, expected) in cases {
            let ini = format!("[Sessions\\s]\nHostName=h\n{settings}\n");
            let sites = import_winscp_ini(&ini, &vault).unwrap();
            assert_eq!(sites[0].keepalive_secs, expected, "{settings}");
        }
    }

    #[test]
    fn keepalive_of_putty_sessions_is_in_minutes_and_seconds() {
        let vault = Vault::new_locked();
        for (minutes, secs, expected) in [(0, 0, 30), (1, 0, 60), (2, 15, 135), (0, 15, 15)] {
            let reg = format!(
                "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\s]\n\
                 \"HostName\"=\"h\"\n\"PingInterval\"=dword:{minutes:08x}\n\
                 \"PingIntervalSecs\"=dword:{secs:08x}\n"
            );
            let sites = import_putty_reg(&reg, &vault).unwrap();
            assert_eq!(sites[0].keepalive_secs, expected, "{minutes} min {secs} s");
        }
    }

    #[test]
    fn filezilla_plain_ftp_only_is_not_encrypted() {
        let xml = "<FileZilla3><Servers><Server><Host>h</Host><Protocol>6</Protocol>\
                   <Logontype>0</Logontype></Server></Servers></FileZilla3>";
        let sites = import_filezilla_xml(xml, &Vault::new_locked()).unwrap();
        assert_eq!((sites[0].protocol, sites[0].port), (Protocol::Ftp, 21));
    }

    #[test]
    fn percent_sign_before_a_wide_letter_is_kept() {
        let vault = Vault::new_locked();
        // In a section name, in names of keys and in values, also one hex digit before the letter.
        let ini = "[Sessions\\a%€b%4é]\n%€=1\nNa%4€me=2\nHostName=h\nNote=10%€ %4€ %é\n";
        let sites = import_winscp_ini(ini, &vault).unwrap();
        assert_eq!(sites[0].name, "a%€b%4é");
        assert_eq!(sites[0].note, "10%€ %4€ %é");
    }
}
