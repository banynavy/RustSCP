use crate::connector::connect_session;
use crate::url::{
    apply_raw_settings, has_explicit_port, mask_session_url, normalize_fingerprint,
    parse_session_url, percent_decode, Credentials,
};
use crate::xmllog::XmlSessionLogger;
use chrono::{Datelike, Duration, Local, Months, NaiveDate, NaiveDateTime, NaiveTime, Timelike};
use rscp_core::{
    apply_dir_execute_bits, apply_filename_case, find_remote_files, format_size, join_remote_path,
    sanitize_windows_filename, AcceptAllHostKeyVerifier, AuthMethod, ChecksumAlg, CoreError,
    CoreResult, EntryKind, FileMask, FilePermissions, FileTransferOutcome, FilenameCaseMode,
    FindOptions, FsCapabilities, HostKeyVerifier, KeepUpToDateWatcher, OverwriteChoice,
    OverwritePolicy, OverwritePromptFn, OverwriteQuery, Protocol, ProxyConfig,
    ReconnectingFileSystem, RemoteEntry, RemoteFileSystem, ResumeSupport, SessionConfig, SyncActionKind, SyncChecklistItem,
    SyncCriterion, SyncDirection, SyncEngine, SyncOptions, TransferEngine, TransferHooks,
    TransferMode, TransferOptions,
};
use rscp_storage::{
    import_filezilla_xml, KnownHostsStore, SiteEntry, SiteStore, StoreHostKeyVerifier, Vault,
    VerifyPolicy,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const AMBIGUOUS_SLASH: &str = "Selecting files using a path ending with slash is ambiguous. Remove the slash to select the folder. Append * mask to select all files in the folder.";

/// Raw site settings whose value is a password (`TSessionData::MaskPasswordInOptionParameter`).
const SECRET_RAW_SETTINGS: &[&str] = &[
    "Password",
    "PasswordPlain",
    "ProxyPassword",
    "ProxyPasswordEnc",
    "TunnelPassword",
    "TunnelPasswordPlain",
    "TunnelPassphrase",
    "TunnelPassphrasePlain",
    "EncryptKey",
    "EncryptKeyPlain",
    "S3SessionToken",
];

/// How long scripts keep trying to restore a lost connection unless `option reconnecttime` says
/// otherwise, as in the original.
pub const DEFAULT_RECONNECT_SECS: u64 = 120;

const TOGGLE_NAMES: &[&str] = &["off", "on"];
const BATCH_NAMES: &[&str] = &["off", "on", "abort", "continue"];
const TRANSFER_MODE_NAMES: &[&str] = &["binary", "ascii", "automatic"];
const OPTION_NAMES: &[&str] = &[
    "echo",
    "batch",
    "confirm",
    "transfer",
    "synchdelete",
    "exclude",
    "include",
    "reconnecttime",
    "failonnomatch",
];

/// What happens after an error, as set by `option batch`.
///
/// - `Abort`: the script ends.
/// - `On`, `Off`: the failed command ends, the script goes on with the next one.
/// - `Continue`: like `On`, and a file that fails is skipped without failing its command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchMode {
    On,
    Off,
    Abort,
    Continue,
}

/// Receives output lines as soon as they are produced.
pub type OutputSink = Arc<dyn Fn(&str) + Send + Sync>;

/// Stops a running `keepuptodate` from another task, for example on Ctrl-C.
#[derive(Clone, Default)]
pub struct WatchInterrupt(Arc<Mutex<Option<CancellationToken>>>);

impl WatchInterrupt {
    /// Returns `false` when no `keepuptodate` is running.
    pub fn stop(&self) -> bool {
        match self.0.lock().expect("watch lock").take() {
            Some(token) => {
                token.cancel();
                true
            }
            None => false,
        }
    }
}

fn invalid(message: impl Into<String>) -> CoreError {
    CoreError::InvalidConfig(message.into())
}

fn unsupported(what: &str) -> CoreError {
    CoreError::UnsupportedCapability(format!("{what} is not supported by RustSCP"))
}

fn missing_params(command: &str) -> CoreError {
    invalid(format!("Missing parameter for command '{command}'."))
}

fn too_many_params(command: &str) -> CoreError {
    invalid(format!("Too many parameters for command '{command}'."))
}

// ---------------------------------------------------------------------------------------------
// Tokens, switches and command names
// ---------------------------------------------------------------------------------------------

struct Token<'a> {
    value: String,
    raw: &'a str,
    rest: &'a str,
}

/// Takes the next token, like `CutToken` of WinSCP: tokens are separated by spaces and tabs,
/// `"` toggles quoting, `""` is a literal quote. A backslash and an apostrophe are ordinary
/// characters and an unclosed quote extends to the end of the line.
fn cut_token(input: &str) -> Option<Token<'_>> {
    let text = input.trim_start_matches([' ', '\t']);
    if text.is_empty() {
        return None;
    }
    let mut value = String::new();
    let mut quoting = false;
    let mut end = text.len();
    let mut chars = text.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        match ch {
            ' ' | '\t' if !quoting => {
                end = index;
                break;
            }
            '"' if chars.next_if(|(_, next)| *next == '"').is_some() => value.push('"'),
            '"' => quoting = !quoting,
            other => value.push(other),
        }
    }
    Some(Token {
        value,
        raw: &text[..end],
        rest: text.get(end + 1..).unwrap_or(""),
    })
}

/// Splits a script line or a command line to tokens by the quoting rules of WinSCP.
pub fn split_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut rest = line;
    while let Some(token) = cut_token(rest) {
        args.push(token.value);
        rest = token.rest;
    }
    args
}

/// Splits `-name`, `-name=value`, `-name:value` or `-name[value]`. Returns `None` for a plain
/// parameter, which includes anything with other characters than letters in the name.
pub fn split_switch(token: &str, marks: &[char]) -> Option<(String, Option<String>)> {
    let mark = token.chars().next().filter(|c| marks.contains(c))?;
    let body = &token[mark.len_utf8()..];
    if body.is_empty() {
        return None;
    }
    let long = mark == '-' && body.starts_with('-');
    for (index, ch) in body.char_indices() {
        match ch {
            '=' | ':' | '[' => {
                let mut value = &body[index + 1..];
                if ch == '[' {
                    value = value.strip_suffix(']').unwrap_or(value);
                }
                return Some((body[..index].to_string(), Some(value.to_string())));
            }
            '-' if long => {}
            c if c == '?' || c.is_alphabetic() => {}
            _ => return None,
        }
    }
    Some((body.to_string(), None))
}

struct CommandArg {
    switch: Option<String>,
    value: Option<String>,
    used: bool,
}

/// Parameters and switches of one command, a port of `TOptions`. Every switch has to be asked
/// for before [`CommandArgs::check_unused`], which rejects the remaining ones.
struct CommandArgs {
    items: Vec<CommandArg>,
}

impl CommandArgs {
    fn new(tokens: impl IntoIterator<Item = String>) -> Self {
        let mut items = Vec::new();
        let mut only_params = false;
        for token in tokens {
            if !only_params && token == "--" {
                only_params = true;
                continue;
            }
            let switch = if only_params {
                None
            } else {
                split_switch(&token, &['-'])
            };
            items.push(match switch {
                Some((name, value)) => CommandArg {
                    switch: Some(name),
                    value,
                    used: false,
                },
                None => CommandArg {
                    switch: None,
                    value: Some(token),
                    used: false,
                },
            });
        }
        Self { items }
    }

    fn params(&self) -> Vec<String> {
        self.items
            .iter()
            .filter(|i| i.switch.is_none())
            .filter_map(|i| i.value.clone())
            .collect()
    }

    fn find(&mut self, name: &str) -> Option<usize> {
        let index = self.items.iter().position(|i| {
            i.switch
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(name))
        })?;
        self.items[index].used = true;
        Some(index)
    }

    fn has(&mut self, name: &str) -> bool {
        self.find(name).is_some()
    }

    /// Value of the switch, empty when it was given without one.
    fn switch(&mut self, name: &str) -> Option<String> {
        let index = self.find(name)?;
        Some(self.items[index].value.clone().unwrap_or_default())
    }

    /// `on`, `off` or a number; `default` when the switch was given without a value.
    fn bool_switch(&mut self, name: &str, default: bool) -> CoreResult<Option<bool>> {
        let Some(value) = self.switch(name) else {
            return Ok(None);
        };
        Ok(Some(match value.to_ascii_lowercase().as_str() {
            "" => default,
            "on" => true,
            "off" => false,
            other => other.parse::<i32>().map(|n| n != 0).map_err(|_| {
                invalid(format!(
                    "Invalid value '{value}' of switch '{name}'. Valid values are 'on' and 'off'."
                ))
            })?,
        }))
    }

    /// `name=value` parameters following the switch: all up to the next switch, or as many as
    /// `-name[count]` tells. They are removed from the parameters.
    fn settings(&mut self, name: &str) -> CoreResult<Option<Vec<(String, String)>>> {
        let Some(index) = self.find(name) else {
            return Ok(None);
        };
        let limit = match self.items[index].value.as_deref().map(str::trim) {
            None | Some("") => usize::MAX,
            Some(count) => count.parse().map_err(|_| {
                invalid(format!("Switch '{name}' accepts only the number of its settings as a value"))
            })?,
        };
        let count = self.items[index + 1..]
            .iter()
            .take_while(|i| i.switch.is_none())
            .count()
            .min(limit);
        let mut settings: Vec<(String, String)> = Vec::new();
        for item in self.items.drain(index + 1..index + 1 + count) {
            let text = item.value.unwrap_or_default();
            // The text is not repeated in the message, it can be a password.
            let (key, value) = text.split_once('=').ok_or_else(|| {
                invalid(format!(
                    "Switch '{name}' expects parameters in the form setting=value. Use -{name}[n] when other parameters follow the n settings."
                ))
            })?;
            let value = percent_decode(value);
            settings.push((key.to_string(), value.trim_start_matches('\u{feff}').to_string()));
        }
        Ok(Some(settings))
    }

    fn check_unused(&self) -> CoreResult<()> {
        match self.items.iter().find(|i| i.switch.is_some() && !i.used) {
            Some(item) => Err(invalid(format!(
                "Unknown switch '{}'.",
                item.switch.as_deref().unwrap_or_default()
            ))),
            None => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cmd {
    Help,
    Call,
    Pwd,
    Cd,
    Ls,
    Rm,
    Rmdir,
    Mv,
    Cp,
    Chmod,
    Ln,
    Mkdir,
    Get,
    Put,
    Option,
    Ascii,
    Binary,
    Synchronize,
    KeepUpToDate,
    Echo,
    Stat,
    Checksum,
    CopyId,
    Exit,
    Open,
    Close,
    Session,
    Lpwd,
    Lcd,
    Lls,
    Find,
}

struct CommandSpec {
    name: &'static str,
    cmd: Cmd,
    min: usize,
    max: Option<usize>,
    /// The command checks its switches itself.
    switches: bool,
    usage: &'static str,
}

const fn command(
    name: &'static str,
    cmd: Cmd,
    min: usize,
    max: Option<usize>,
    switches: bool,
    usage: &'static str,
) -> CommandSpec {
    CommandSpec {
        name,
        cmd,
        min,
        max,
        switches,
        usage,
    }
}

const GET_USAGE: &str = "get [-delete] [-resume] [-latest] [-onlyfile] [-neweronly] [-[no]preservetime] [-speed=<kbps>] [-transfer=<mode>] [-filemask=<mask>] [-resumesupport=on|off|<kb>] [-rawtransfersettings ...] <file> [ [ <file2> ... ] <directory>\\[ <newname> ] ]";
const PUT_USAGE: &str = "put [-delete] [-resume] [-latest] [-neweronly] [-[no]preservetime] [-permissions=<mode>] [-nopermissions] [-speed=<kbps>] [-transfer=<mode>] [-filemask=<mask>] [-resumesupport=on|off|<kb>] [-rawtransfersettings ...] <file> [ [ <file2> ... ] <directory>/[ <newname> ] ]";
const MV_USAGE: &str = "mv <file> [ <file2> ... ] [ <directory>/ ][ <newname> ]";

/// Commands sorted by name. All are from WinSCP except `find` and `quit`.
const COMMANDS: &[CommandSpec] = &[
    command("!", Cmd::Call, 1, None, true, "call <command>"),
    command("ascii", Cmd::Ascii, 0, Some(0), false, "ascii"),
    command("binary", Cmd::Binary, 0, Some(0), false, "binary"),
    command("bye", Cmd::Exit, 0, Some(0), false, "exit"),
    command("call", Cmd::Call, 1, None, true, "call <command>"),
    command("cd", Cmd::Cd, 0, Some(1), false, "cd [ <directory> ]"),
    command("checksum", Cmd::Checksum, 2, Some(2), false, "checksum md5|sha-1|sha-256|sha-512 <file>"),
    command("chmod", Cmd::Chmod, 2, None, false, "chmod <mode> <file> [ <file2> ... ]"),
    command("close", Cmd::Close, 0, Some(1), false, "close [ <session> ]"),
    command("copyid", Cmd::CopyId, 1, Some(1), false, ""),
    command("cp", Cmd::Cp, 2, None, false, "cp <file> [ <file2> ... ] [ <directory>/ ][ <newname> ]"),
    command("dir", Cmd::Ls, 0, Some(1), false, "ls [ <directory> ]/[ <wildcard> ]"),
    command("echo", Cmd::Echo, 0, None, true, "echo <message>"),
    command("exit", Cmd::Exit, 0, Some(0), false, "exit"),
    command("find", Cmd::Find, 0, None, true, "find [-filemask=<mask>] [-minsize=<bytes>] [-maxsize=<bytes>] [-norecursive] [ <directory> ] [ <mask> ]"),
    command("get", Cmd::Get, 0, None, true, GET_USAGE),
    command("help", Cmd::Help, 0, None, false, "help [ <command> [ <command2> ... ] ]"),
    command("keepuptodate", Cmd::KeepUpToDate, 0, Some(2), true, "keepuptodate [-delete] [-permissions=<mode>] [-speed=<kbps>] [-transfer=<mode>] [-filemask=<mask>] [ <local directory> [ <remote directory> ] ]"),
    command("lcd", Cmd::Lcd, 1, Some(1), false, "lcd <directory>"),
    command("lls", Cmd::Lls, 0, Some(1), false, "lls [ <directory> ]\\[ <wildcard> ]"),
    command("ln", Cmd::Ln, 2, Some(2), false, "ln <target> <symlink>"),
    command("lpwd", Cmd::Lpwd, 0, Some(0), false, "lpwd"),
    command("ls", Cmd::Ls, 0, Some(1), false, "ls [ <directory> ]/[ <wildcard> ]"),
    command("man", Cmd::Help, 0, None, false, "help [ <command> [ <command2> ... ] ]"),
    command("mget", Cmd::Get, 0, None, true, GET_USAGE),
    command("mkdir", Cmd::Mkdir, 1, Some(1), false, "mkdir <directory>"),
    command("mput", Cmd::Put, 0, None, true, PUT_USAGE),
    command("mv", Cmd::Mv, 2, None, false, MV_USAGE),
    command("open", Cmd::Open, 0, None, true, "open <site>|<url> [-username=] [-password=] [-privatekey=] [-passphrase=] [-passwordsfromfiles] [-hostkey=<fingerprint>|*|acceptnew] [-certificate=*] [-timeout=<sec>] [-passive=on|off] [-implicit] [-explicit] [-sessionname=] [-filezilla] [-rawsettings setting=value ...]"),
    command("option", Cmd::Option, 0, Some(2), false, "option [ <option> [ <value> ] ]"),
    command("put", Cmd::Put, 0, None, true, PUT_USAGE),
    command("pwd", Cmd::Pwd, 0, Some(0), false, "pwd"),
    command("quit", Cmd::Exit, 0, Some(0), false, "exit"),
    command("recv", Cmd::Get, 0, None, true, GET_USAGE),
    command("rename", Cmd::Mv, 2, None, false, MV_USAGE),
    command("rm", Cmd::Rm, 1, None, true, "rm [-onlyfile] <file> [ <file2> ... ]"),
    command("rmdir", Cmd::Rmdir, 1, None, false, "rmdir <directory> [ <directory2> ... ]"),
    command("send", Cmd::Put, 0, None, true, PUT_USAGE),
    command("session", Cmd::Session, 0, Some(1), false, "session [ <session> ]"),
    command("stat", Cmd::Stat, 1, Some(1), false, "stat <file>"),
    command("symlink", Cmd::Ln, 2, Some(2), false, "ln <target> <symlink>"),
    command("synchronize", Cmd::Synchronize, 0, None, true, "synchronize [-preview] [-delete] [-mirror] [-criteria=none|time|size|either] [-permissions=<mode>] [-speed=<kbps>] [-transfer=<mode>] [-filemask=<mask>] local|remote|both [ <local directory> [ <remote directory> ] ]"),
];

/// Finds a name by its unique, case-insensitive prefix. An exact match always wins.
/// The error holds all matches, none when the name is unknown.
fn find_name(names: &[&str], value: &str) -> Result<usize, Vec<String>> {
    if let Some(exact) = names.iter().position(|n| n.eq_ignore_ascii_case(value)) {
        return Ok(exact);
    }
    let matches: Vec<usize> = (0..names.len())
        .filter(|i| {
            names[*i]
                .get(..value.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(value))
        })
        .collect();
    match matches.as_slice() {
        [only] => Ok(*only),
        many => Err(many.iter().map(|i| names[*i].to_string()).collect()),
    }
}

fn resolve_command(name: &str) -> CoreResult<&'static CommandSpec> {
    let names: Vec<&str> = COMMANDS.iter().map(|c| c.name).collect();
    match find_name(&names, name) {
        Ok(index) => Ok(&COMMANDS[index]),
        Err(matches) if matches.is_empty() => Err(invalid(format!(
            "Unknown command '{}'.",
            mask_session_url(name)
        ))),
        Err(matches) => Err(invalid(format!(
            "Ambiguous command '{name}'. Possible matches are: {}",
            matches.join(", ")
        ))),
    }
}

fn quote_arg(value: &str) -> String {
    let escaped = value.replace('"', "\"\"");
    if escaped.contains([' ', '\t']) {
        format!("\"{escaped}\"")
    } else {
        escaped
    }
}

/// Replaces passwords of a script command by `***`, so that it can be logged.
pub fn mask_command_secrets(line: &str) -> String {
    let Some(name) = cut_token(line) else {
        return line.to_string();
    };
    let is_open = resolve_command(&name.value).is_ok_and(|c| c.cmd == Cmd::Open);
    if !is_open && !line.contains("://") {
        return line.to_string();
    }
    let mut out = mask_session_url(name.raw);
    let mut rest = name.rest;
    let mut raw_settings = false;
    let mut target_seen = false;
    while let Some(token) = cut_token(rest) {
        let mut masked = None;
        if let Some((switch, value)) = split_switch(&token.value, &['-']).filter(|_| is_open) {
            raw_settings = switch.eq_ignore_ascii_case("rawsettings");
            let is = |name: &str| switch.eq_ignore_ascii_case(name);
            let secret = is("password")
                || is("newpassword")
                || is("passphrase")
                // The key itself instead of a file name.
                || (is("privatekey") && value.as_deref().is_some_and(|v| v.starts_with('@')));
            if secret && value.is_some() {
                masked = Some(format!("-{switch}=***"));
            }
        } else if raw_settings {
            if let Some((key, _)) = token.value.split_once('=') {
                if SECRET_RAW_SETTINGS.iter().any(|s| s.eq_ignore_ascii_case(key)) {
                    masked = Some(format!("{key}=***"));
                }
            }
        } else if token.value.contains("://") || (is_open && !target_seen) {
            target_seen = true;
            let url = mask_session_url(&token.value);
            if url != token.value {
                masked = Some(quote_arg(&url));
            }
        }
        out.push(' ');
        out.push_str(masked.as_deref().unwrap_or(token.raw));
        rest = token.rest;
    }
    out
}

// ---------------------------------------------------------------------------------------------
// %1%, %TIMESTAMP...% and %VARIABLE% expansion
// ---------------------------------------------------------------------------------------------

/// Expands script parameters (`%1%`), timestamps (`%TIMESTAMP%`, `%TIMESTAMP#yyyy-mm-dd%`,
/// `%TIMESTAMP-1D#yyyymmdd%`) and environment variables, in this order like WinSCP.
pub fn expand_command(command: &str, parameters: &[String], now: NaiveDateTime) -> CoreResult<String> {
    const TIMESTAMP: &str = "%TIMESTAMP";
    if !command.contains('%') {
        return Ok(command.to_string());
    }
    let mut out = command.to_string();
    for (index, value) in parameters.iter().enumerate() {
        out = out.replace(&format!("%{}%", index + 1), value);
    }

    if std::env::var_os("TIMESTAMP").is_none_or(|v| v.is_empty()) {
        out = out.replace("%TIMESTAMP%", &now.format("%Y%m%d%H%M%S").to_string());
    }

    let mut offset = 0;
    while let Some(start) = out.to_ascii_uppercase()[offset..]
        .find(TIMESTAMP)
        .map(|p| p + offset)
    {
        let modifier_start = start + TIMESTAMP.len();
        let Some(end) = out[modifier_start..].find('%').map(|p| p + modifier_start) else {
            break;
        };
        offset = modifier_start;
        let Some(hash) = out[modifier_start..end].find('#').map(|p| p + modifier_start) else {
            continue;
        };
        let modifier = &out[modifier_start..hash];
        let time = match modifier.chars().next() {
            None => Some(now),
            Some('+') => relative_time(&modifier[1..], now, true),
            Some('-') => relative_time(&modifier[1..], now, false),
            Some(_) => continue,
        };
        offset = hash + 1;
        if let Some(time) = time {
            let text = format_timestamp(&out[hash + 1..end], time)?;
            out.replace_range(start..=end, &text);
            offset = start + text.len();
        }
    }
    Ok(expand_environment(&out))
}

/// Expands `%NAME%` like `ExpandEnvironmentStrings`: an unknown name is left as it is.
fn expand_environment(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let Some(end) = rest[1..].find('%').map(|p| p + 1) else {
            break;
        };
        let name = &rest[1..end];
        let value = (!name.is_empty() && !name.contains(['=', '\0']))
            .then(|| std::env::var_os(name))
            .flatten();
        match value {
            Some(value) => {
                out.push_str(&value.to_string_lossy());
                rest = &rest[end + 1..];
            }
            None => {
                // The closing percent sign can start another name.
                out.push_str(&rest[..end]);
                rest = &rest[end..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// `<number><unit>`, `today` or `yesterday`; the units are S, N (minute), H, D and Y, a second
/// `S` rounds down to the start of the unit.
fn relative_time(spec: &str, now: NaiveDateTime, add: bool) -> Option<NaiveDateTime> {
    let spec = match spec.trim().to_ascii_uppercase() {
        s if s == "TODAY" => "0DS".to_string(),
        s if s == "YESTERDAY" => "1DS".to_string(),
        s => s,
    };
    let digits = spec
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(spec.len());
    let number = i64::from(spec[..digits].parse::<i32>().ok()?);
    let number = if add { number } else { -number };
    let unit = spec[digits..].trim();
    let (unit, start) = match unit.strip_suffix('S') {
        Some(u) if u.chars().count() == 1 => (u, true),
        _ => (unit, false),
    };
    let time = match unit {
        "S" => now.checked_add_signed(Duration::seconds(number))?,
        "N" => now.checked_add_signed(Duration::minutes(number))?,
        "H" => now.checked_add_signed(Duration::hours(number))?,
        "D" => now.checked_add_signed(Duration::days(number))?,
        "Y" => {
            let months = Months::new(u32::try_from(number.unsigned_abs()).ok()?.checked_mul(12)?);
            if add {
                now.checked_add_months(months)?
            } else {
                now.checked_sub_months(months)?
            }
        }
        _ => return None,
    };
    if !start {
        return Some(time);
    }
    let date = time.date();
    match unit {
        "S" => time.with_nanosecond(0),
        "N" => date.and_hms_opt(time.hour(), time.minute(), 0),
        "H" => date.and_hms_opt(time.hour(), 0, 0),
        "D" => Some(date.and_time(NaiveTime::MIN)),
        _ => Some(NaiveDate::from_ymd_opt(date.year(), 1, 1)?.and_time(NaiveTime::MIN)),
    }
}

/// Formats a time by the format of the Delphi function `FormatDateTime`. Specifiers that depend on
/// the language settings of Windows are an error; `/` and `:` are kept as they are.
fn format_timestamp(format: &str, time: NaiveDateTime) -> CoreResult<String> {
    use std::fmt::Write;
    let mut out = String::new();
    let mut after_hour = false;
    let mut chars = format.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' || ch == '"' {
            out.extend(chars.by_ref().take_while(|c| *c != ch));
            continue;
        }
        let mut letter = ch.to_ascii_lowercase();
        if !matches!(letter, 'a' | 'c' | 'd' | 'e' | 'g' | 'h' | 'm' | 'n' | 's' | 't' | 'y' | 'z') {
            out.push(ch);
            after_hour &= !ch.is_ascii_alphabetic();
            continue;
        }
        let mut count = 1;
        while chars.next_if(|c| c.eq_ignore_ascii_case(&ch)).is_some() {
            count += 1;
        }
        if letter == 'm' && after_hour {
            letter = 'n';
        }
        after_hour = letter == 'h';
        let two_digits = |value: u32| match count {
            1 => Some(value.to_string()),
            2 => Some(format!("{value:02}")),
            _ => None,
        };
        let text = match letter {
            'y' if count <= 2 => Some(format!("{:02}", time.year().rem_euclid(100))),
            'y' if count <= 4 => Some(format!("{:04}", time.year())),
            'm' => two_digits(time.month()),
            'd' => two_digits(time.day()),
            'h' => two_digits(time.hour()),
            'n' => two_digits(time.minute()),
            's' => two_digits(time.second()),
            'z' if count == 1 => Some((time.nanosecond() / 1_000_000).to_string()),
            'z' if count <= 3 => Some(format!("{:03}", time.nanosecond() / 1_000_000)),
            _ => None,
        };
        match text {
            Some(text) => {
                let _ = write!(out, "{text}");
            }
            None => {
                return Err(invalid(format!(
                    "Format '{format}' of %TIMESTAMP% uses '{}', which is not supported. Supported are yy, yyyy, m, mm, d, dd, h, hh, n, nn, s, ss, z and zzz; put literal letters in apostrophes.",
                    ch.to_string().repeat(count)
                )))
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Paths and masks
// ---------------------------------------------------------------------------------------------

/// Whether a remote path selects files by a mask (`TFileMasks::IsMask`).
fn is_mask(path: &str) -> bool {
    path.contains(['*', '?', '['])
}

fn is_remote_separator(ch: char, is_local: bool) -> bool {
    ch == '/' || (is_local && ch == '\\')
}

/// Splits a remote path to the directory with its trailing slash and the file name.
fn split_remote(path: &str, is_local: bool) -> (&str, &str) {
    let end = path
        .rfind(|c| is_remote_separator(c, is_local))
        .map_or(0, |p| p + 1);
    path.split_at(end)
}

/// Splits a local path to the directory with its trailing separator and the file name.
fn split_local(path: &str) -> (&str, &str) {
    let end = path
        .rfind(['/', '\\'])
        .or_else(|| (path.as_bytes().get(1) == Some(&b':')).then_some(1))
        .map_or(0, |p| p + 1);
    path.split_at(end)
}

fn strip_remote_slash(path: &str, is_local: bool) -> &str {
    let stripped = path.trim_end_matches(|c| is_remote_separator(c, is_local));
    if stripped.is_empty() || (is_local && stripped.ends_with(':')) {
        path
    } else {
        stripped
    }
}

fn join_remote(dir: &str, name: &str, is_local: bool) -> String {
    if is_local {
        Path::new(dir).join(name).to_string_lossy().into_owned()
    } else {
        join_remote_path(dir, name)
    }
}

fn absolute_remote(cwd: &str, path: &str, is_local: bool) -> String {
    let path = strip_remote_slash(path, is_local);
    if path.is_empty() || path == "." {
        cwd.to_string()
    } else if !is_local && path.starts_with('/') {
        path.to_string()
    } else {
        join_remote(cwd, path, is_local)
    }
}

fn parse_mask(text: &str) -> CoreResult<FileMask> {
    FileMask::validate(text).map_err(|e| invalid(format!("File mask '{text}': {e}")))?;
    Ok(FileMask::parse(text))
}

/// Tests an entry of a directory by the mask of a command. Files and directories are both tested
/// as files, like in WinSCP.
fn entry_matches(mask: &FileMask, entry: &RemoteEntry) -> bool {
    !matches!(entry.name.as_str(), "" | "." | "..")
        && mask.matches_entry(&entry.name, false, Some(entry.size), entry.modified)
}

/// Matches a local file name like `FindFirstFile`: `*.*` is any file, `name.*` includes `name`
/// and `?` at the end of the name or before a dot can match nothing.
fn local_wildcard_match(pattern: &str, name: &str) -> bool {
    fn matches(p: &[char], n: &[char]) -> bool {
        match p.split_first() {
            None => n.is_empty(),
            Some(('*', rest)) => (0..=n.len()).any(|i| matches(rest, &n[i..])),
            Some(('?', rest)) => {
                (n.first().is_none_or(|c| *c == '.') && matches(rest, n))
                    || (!n.is_empty() && matches(rest, &n[1..]))
            }
            Some((c, rest)) => n.first() == Some(c) && matches(rest, &n[1..]),
        }
    }
    let fold = |s: &str| -> Vec<char> {
        if cfg!(windows) {
            s.to_lowercase().chars().collect()
        } else {
            s.chars().collect()
        }
    };
    // Repeated stars mean the same as one and would only slow the matching down.
    let mut pattern = fold(if pattern == "*.*" { "*" } else { pattern });
    pattern.dedup_by(|a, b| *a == '*' && *b == '*');
    let mut name = fold(name);
    if matches(&pattern, &name) {
        return true;
    }
    if name.contains(&'.') {
        return false;
    }
    name.push('.');
    matches(&pattern, &name)
}

/// Applies an operation mask to a file name (`MaskFileName`): `*` is the rest of the original
/// name or extension, `?` one original character, a plain name replaces the original one.
fn mask_file_name(name: &str, mask: &str) -> String {
    fn mask_part(part: &str, mask: &str) -> String {
        let part: Vec<char> = part.chars().collect();
        let mut out = String::new();
        let mut position = 0;
        let mut escaped = false;
        for ch in mask.chars() {
            match ch {
                '\\' if !escaped => escaped = true,
                '*' if !escaped => {
                    out.extend(part.iter().skip(position));
                    position = part.len();
                }
                '?' if !escaped => {
                    out.extend(part.get(position));
                    position += 1;
                }
                other => {
                    out.push(other);
                    position += 1;
                    escaped = false;
                }
            }
        }
        out
    }

    if matches!(mask, "" | "*" | "*.*") {
        return name.to_string();
    }
    let Some((stem_mask, ext_mask)) = mask.rsplit_once('.') else {
        return mask_part(name, mask);
    };
    let (stem, ext) = match name.rfind('.') {
        Some(dot) if dot > 0 => (&name[..dot], &name[dot + 1..]),
        _ => (name, ""),
    };
    let stem = mask_part(stem, stem_mask);
    let ext = mask_part(ext, ext_mask);
    if ext.is_empty() {
        stem
    } else {
        format!("{stem}.{ext}")
    }
}

/// Refuses an operation that would store two different files under one name.
fn ensure_distinct_targets<'a>(
    jobs: impl Iterator<Item = (&'a str, String)>,
    ignore_case: bool,
) -> CoreResult<()> {
    let mut sources: HashMap<String, &str> = HashMap::new();
    for (source, target) in jobs {
        let key = if ignore_case {
            target.to_lowercase()
        } else {
            target.clone()
        };
        if let Some(other) = sources.insert(key, source) {
            if other != source {
                return Err(invalid(format!(
                    "Files '{other}' and '{source}' would overwrite one another in '{target}'. To keep the file names, make sure you terminate the target path with a slash."
                )));
            }
        }
    }
    Ok(())
}

fn directory_target_error(target: &str) -> CoreError {
    CoreError::InvalidPath(format!(
        "'{target}' is a directory. Terminate the target path with a slash to transfer into it."
    ))
}

fn parse_octal(text: &str) -> CoreResult<u32> {
    if matches!(text.len(), 3 | 4) && text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        if let Ok(mode) = u32::from_str_radix(text, 8) {
            return Ok(mode);
        }
    }
    Err(invalid(format!(
        "Cannot apply permissions '{text}': expected three or four octal digits."
    )))
}

fn parse_toggle(option: &str, value: &str) -> CoreResult<bool> {
    find_name(TOGGLE_NAMES, value)
        .map(|index| index == 1)
        .map_err(|_| unknown_value(option, value))
}

fn unknown_value(option: &str, value: &str) -> CoreError {
    invalid(format!("Unknown value '{value}' of option '{option}'."))
}

fn parse_transfer_mode(value: &str) -> CoreResult<TransferMode> {
    match find_name(TRANSFER_MODE_NAMES, value) {
        Ok(0) => Ok(TransferMode::Binary),
        Ok(1) => Ok(TransferMode::Ascii),
        Ok(_) => Ok(TransferMode::Automatic),
        Err(_) => Err(unknown_value("transfer", value)),
    }
}

fn is_hidden(name: &str, meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
        if meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0 {
            return true;
        }
    }
    #[cfg(not(windows))]
    let _ = meta;
    name.starts_with('.')
}

fn is_same_file(a: &Path, b: &Path) -> bool {
    matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

// ---------------------------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------------------------

struct ScriptSession {
    name: String,
    fs: Arc<dyn RemoteFileSystem>,
    /// Directory for `cd` without parameters, when it is known.
    home: Option<String>,
}

struct RemoteItem {
    path: String,
    name: String,
    /// Not known for a file named directly when the command does not need it.
    entry: Option<RemoteEntry>,
}

impl RemoteItem {
    fn is_dir(&self) -> bool {
        self.entry.as_ref().is_some_and(RemoteEntry::is_dir)
    }
}

#[derive(Clone, Copy, Default)]
struct TransferFlags {
    resume: bool,
    delete: bool,
}

/// Overwrite behavior shared by all files of one `get` or `put`.
struct OverwriteRules {
    hooks: TransferHooks,
    /// Target that was not overwritten because `option confirm` is on.
    refused: Arc<Mutex<Option<String>>>,
}

impl OverwriteRules {
    fn explain(&self, error: CoreError) -> CoreError {
        match (error, self.refused.lock().expect("refused lock").take()) {
            (CoreError::Cancelled, Some(path)) => CoreError::AlreadyExists(format!(
                "{path}; overwriting has to be confirmed, use 'option confirm off' to allow it"
            )),
            (error, _) => error,
        }
    }
}

pub struct ScriptEngine {
    sessions: Vec<ScriptSession>,
    active: Option<usize>,
    local_dir: PathBuf,
    transfer_options: TransferOptions,
    mask_option_used: bool,
    batch_mode: BatchMode,
    batch_set: bool,
    confirm: bool,
    confirm_set: bool,
    echo: bool,
    fail_on_no_match: bool,
    /// Seconds to keep trying to restore a lost connection; 0 = off.
    reconnect_time: u64,
    synch_delete: bool,
    parameters: Vec<String>,
    verifier: Arc<dyn HostKeyVerifier>,
    known_hosts: Option<Arc<KnownHostsStore>>,
    can_store_host_keys: bool,
    sites: Option<SiteStore>,
    vault: Vault,
    xml_log: XmlSessionLogger,
    output_lines: Vec<String>,
    output_sink: Option<OutputSink>,
    overwrite_prompt: Option<OverwritePromptFn>,
    watch: WatchInterrupt,
    exited: bool,
}

impl ScriptEngine {
    pub fn new(
        verifier: Arc<dyn HostKeyVerifier>,
        sites: Option<SiteStore>,
        vault: Vault,
        xml_log_path: Option<PathBuf>,
    ) -> Self {
        Self {
            sessions: Vec::new(),
            active: None,
            local_dir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            transfer_options: TransferOptions::default(),
            mask_option_used: false,
            batch_mode: BatchMode::Abort,
            batch_set: false,
            confirm: false,
            confirm_set: false,
            echo: false,
            fail_on_no_match: false,
            reconnect_time: DEFAULT_RECONNECT_SECS,
            synch_delete: false,
            parameters: Vec::new(),
            verifier,
            known_hosts: None,
            can_store_host_keys: true,
            sites,
            vault,
            xml_log: XmlSessionLogger::new(xml_log_path),
            output_lines: Vec::new(),
            output_sink: None,
            overwrite_prompt: None,
            watch: WatchInterrupt::default(),
            exited: false,
        }
    }

    /// Store that `-hostkey=acceptnew` saves new keys to; the default one when not set.
    pub fn set_known_hosts(&mut self, store: Arc<KnownHostsStore>) {
        self.known_hosts = Some(store);
    }

    /// Without a persistent configuration, `-hostkey=acceptnew` is an error like in WinSCP,
    /// because the key could not be verified the next time.
    pub fn forbid_storing_host_keys(&mut self) {
        self.can_store_host_keys = false;
    }

    /// Changes the default transfer settings by `name=value` pairs of `rawtransfersettings`.
    pub fn set_raw_transfer_settings(&mut self, settings: Vec<String>) -> CoreResult<()> {
        let switch = "-rawtransfersettings".to_string();
        let mut args = CommandArgs::new(std::iter::once(switch).chain(settings));
        self.transfer_options = self.copy_params(&mut args)?;
        Ok(())
    }

    /// Values of `%1%`, `%2%`... in commands.
    pub fn set_parameters(&mut self, parameters: Vec<String>) {
        self.parameters = parameters;
    }

    /// Passes output to `sink` instead of collecting it for [`ScriptEngine::take_output`].
    pub fn set_output_sink(&mut self, sink: OutputSink) {
        self.output_sink = Some(sink);
    }

    /// Asks the user about overwriting while `option batch` is off and `option confirm` is on.
    pub fn set_overwrite_prompt(&mut self, prompt: OverwritePromptFn) {
        self.overwrite_prompt = Some(prompt);
    }

    /// Switches to commands typed by the user: batch mode off and confirmations on,
    /// unless the script has set these options.
    pub fn start_interactive(&mut self) {
        if !self.batch_set {
            self.batch_mode = BatchMode::Off;
        }
        if !self.confirm_set {
            self.confirm = true;
        }
    }

    pub fn watch_interrupt(&self) -> WatchInterrupt {
        self.watch.clone()
    }

    pub fn batch_mode(&self) -> BatchMode {
        self.batch_mode
    }

    pub fn is_exited(&self) -> bool {
        self.exited
    }

    pub fn output_lines(&self) -> &[String] {
        &self.output_lines
    }

    pub fn take_output(&mut self) -> Vec<String> {
        std::mem::take(&mut self.output_lines)
    }

    pub fn flush_xml_log(&self) -> std::io::Result<()> {
        self.xml_log.flush()
    }

    pub fn render_xml_log(&self) -> String {
        self.xml_log.render()
    }

    pub fn local_dir(&self) -> &PathBuf {
        &self.local_dir
    }

    pub fn is_connected(&self) -> bool {
        self.active.is_some()
    }

    pub fn record_xml_op(&mut self, tag: &str, target: &str, ok: bool, err: Option<&str>) {
        self.xml_log.record_op(tag, target, ok, err);
    }

    pub async fn open_target(&mut self, target: &str) -> CoreResult<()> {
        self.open_with_switches(vec![target.to_string()]).await
    }

    /// Opens a session by the parameters and switches of the `open` command.
    pub async fn open_with_switches(&mut self, args: Vec<String>) -> CoreResult<()> {
        self.cmd_open(CommandArgs::new(args)).await
    }

    fn print(&mut self, line: impl Into<String>) {
        let line = line.into();
        match &self.output_sink {
            Some(sink) => sink(&line),
            None => self.output_lines.push(line),
        }
    }

    /// Runs all lines. In the batch mode `abort` the first error ends the script, otherwise
    /// the first error is returned after the last line.
    pub async fn execute_script(&mut self, script: &str) -> CoreResult<()> {
        let mut first_err: Option<CoreError> = None;
        for line in script.trim_start_matches('\u{feff}').lines() {
            if let Err(e) = self.execute_line(line).await {
                self.print(format!("Error: {e}"));
                if self.batch_mode == BatchMode::Abort {
                    let _ = self.xml_log.flush();
                    return Err(e);
                }
                first_err.get_or_insert(e);
            }
            if self.exited {
                break;
            }
        }
        let _ = self.xml_log.flush();
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub async fn execute_line(&mut self, line: &str) -> CoreResult<()> {
        let is_comment = |l: &str| l.trim().is_empty() || l.trim_start().starts_with(['#', ';']);
        if is_comment(line) {
            return Ok(());
        }
        let line = expand_command(line, &self.parameters, Local::now().naive_local())?;
        if is_comment(&line) {
            return Ok(());
        }
        let Some(name) = cut_token(&line) else {
            return Ok(());
        };
        if self.echo {
            self.print(mask_command_secrets(&line));
        }
        let spec = resolve_command(&name.value)?;
        let text = name.rest;
        let args = CommandArgs::new(split_args(text));
        let params = args.params();
        if params.len() < spec.min {
            return Err(missing_params(spec.name));
        }
        if spec.max.is_some_and(|max| params.len() > max) {
            return Err(too_many_params(spec.name));
        }
        if !spec.switches {
            args.check_unused()?;
        }

        match spec.cmd {
            Cmd::Open => self.cmd_open(args).await,
            Cmd::Close => self.cmd_close(params.first()).await,
            Cmd::Session => self.cmd_session(params.first()),
            Cmd::Exit => {
                for session in std::mem::take(&mut self.sessions) {
                    let _ = session.fs.close().await;
                }
                self.active = None;
                self.exited = true;
                Ok(())
            }
            Cmd::Option => self.cmd_option(params.first(), params.get(1)),
            Cmd::Ascii => self.set_option("transfer", "ascii"),
            Cmd::Binary => self.set_option("transfer", "binary"),
            Cmd::Echo => {
                self.print(text);
                Ok(())
            }
            Cmd::Help => self.cmd_help(&params),
            Cmd::Lpwd => {
                self.print(self.local_dir.display().to_string());
                Ok(())
            }
            Cmd::Lcd => {
                self.change_local_dir(&params[0])?;
                self.print(self.local_dir.display().to_string());
                Ok(())
            }
            Cmd::Lls => self.cmd_lls(params.first()),
            Cmd::Pwd => {
                let cwd = self.require_fs()?.pwd().await?;
                self.print(cwd);
                Ok(())
            }
            Cmd::Cd => self.cmd_cd(params.first()).await,
            Cmd::Ls => self.cmd_ls(params.first()).await,
            Cmd::Mkdir => {
                let fs = self.require_fs()?;
                let res = fs.mkdir(&params[0]).await;
                self.record("mkdir", &params[0], &res);
                res
            }
            Cmd::Rm => self.cmd_rm(args).await,
            Cmd::Rmdir => self.cmd_rmdir(&params).await,
            Cmd::Mv => self.cmd_move_or_copy(&params, false).await,
            Cmd::Cp => self.cmd_move_or_copy(&params, true).await,
            Cmd::Chmod => self.cmd_chmod(&params).await,
            Cmd::Ln => self.require_fs()?.symlink(&params[0], &params[1]).await,
            Cmd::Stat => {
                let st = self.require_fs()?.stat(&params[0]).await?;
                self.print(format!(
                    "{} ({:?}, {} bytes)",
                    st.full_path, st.kind, st.size
                ));
                Ok(())
            }
            Cmd::Checksum => self.cmd_checksum(&params).await,
            Cmd::Call => self.cmd_call(text).await,
            Cmd::Put => self.cmd_put(args).await,
            Cmd::Get => self.cmd_get(args).await,
            Cmd::Find => self.cmd_find(args).await,
            Cmd::Synchronize => self.cmd_synchronize(args).await,
            Cmd::KeepUpToDate => self.cmd_keep_up_to_date(args).await,
            Cmd::CopyId => Err(unsupported("Command 'copyid'")),
        }
    }

    fn require_fs(&self) -> CoreResult<Arc<dyn RemoteFileSystem>> {
        self.active
            .and_then(|index| self.sessions.get(index))
            .map(|session| session.fs.clone())
            .ok_or_else(|| CoreError::ConnectionLost("No active session; run `open` first".into()))
    }

    fn record<T>(&mut self, tag: &str, target: &str, res: &CoreResult<T>) {
        let error = res.as_ref().err().map(|e| e.to_string());
        self.xml_log
            .record_op(tag, target, res.is_ok(), error.as_deref());
    }

    /// Handles a file that failed: in the batch mode `continue` it is reported and skipped,
    /// otherwise the error ends the command.
    fn file_failed(&mut self, error: CoreError) -> CoreResult<()> {
        if self.batch_mode == BatchMode::Continue
            && !matches!(error, CoreError::ConnectionLost(_) | CoreError::Cancelled)
        {
            self.print(format!("Error: {error}"));
            Ok(())
        } else {
            Err(error)
        }
    }

    fn no_match(&mut self, mask: &str, detail: Option<String>) -> CoreResult<()> {
        let mut message = format!("No file matching '{mask}' found.");
        if let Some(detail) = detail {
            message.push_str(&format!(" ({detail})"));
        }
        self.nothing_to_do(message)
    }

    fn nothing_to_do(&mut self, message: String) -> CoreResult<()> {
        if self.fail_on_no_match {
            Err(CoreError::NotFound(message))
        } else {
            self.print(message);
            Ok(())
        }
    }

    fn local_path(&self, path: &str) -> PathBuf {
        let joined = self.local_dir.join(path);
        std::path::absolute(&joined).unwrap_or(joined)
    }

    fn change_local_dir(&mut self, path: &str) -> CoreResult<()> {
        let dir = self.local_path(path);
        if !dir.is_dir() {
            return Err(CoreError::NotFound(dir.to_string_lossy().into_owned()));
        }
        self.local_dir = dir;
        Ok(())
    }

    // -- sessions ------------------------------------------------------------------------------

    /// Finds the session for the parameter of `open`: a URL, a site (with an optional remote
    /// directory after its name), or `[user[:password]@]host[:port][/path]` for SFTP.
    fn resolve_target(&mut self, target: &str) -> CoreResult<SessionConfig> {
        if target.contains("://") {
            return parse_session_url(target);
        }
        let decoded = percent_decode(target);
        if let Some(store) = &self.sites {
            // Full names with the folder go first.
            let full_name = |site: &SiteEntry| {
                if site.folder.is_empty() {
                    site.name.clone()
                } else {
                    format!("{}/{}", site.folder, site.name)
                }
            };
            let sites = store.list();
            let found = sites
                .iter()
                .map(|site| (site, full_name(site)))
                .chain(sites.iter().map(|site| (site, site.name.clone())))
                .find_map(|(site, name)| {
                    let rest = decoded.get(name.len()..)?;
                    let matches = !name.is_empty()
                        && decoded[..name.len()].eq_ignore_ascii_case(&name)
                        && (rest.is_empty() || rest.starts_with('/'));
                    matches.then_some((site, rest))
                });
            if let Some((site, remote_dir)) = found {
                let mut cfg = site
                    .to_session_config(&self.vault)
                    .map_err(|e| CoreError::AuthFailed(e.to_string()))?;
                if !remote_dir.is_empty() && remote_dir != "/" {
                    cfg.initial_remote_dir = Some(remote_dir.to_string());
                }
                return Ok(cfg);
            }
            let is_group = store.folders().iter().any(|f| f.eq_ignore_ascii_case(&decoded))
                || store
                    .workspaces()
                    .iter()
                    .any(|w| w.name.eq_ignore_ascii_case(&decoded));
            if is_group {
                return Err(invalid("Cannot open site folder or workspace."));
            }
        }
        let cfg = parse_session_url(&format!("sftp://{target}"))?;
        self.print(format!(
            "'{}' is not a saved site, connecting to it as an SFTP host.",
            mask_session_url(target)
        ));
        Ok(cfg)
    }

    fn filezilla_site(&self, name: &str) -> CoreResult<SessionConfig> {
        let path = match std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            Some(dir) => PathBuf::from(dir).join("FileZilla"),
            None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                .join(".config")
                .join("filezilla"),
        }
        .join("sitemanager.xml");
        let xml = std::fs::read_to_string(&path).map_err(|_| {
            CoreError::NotFound(format!("FileZilla site manager file {}", path.display()))
        })?;
        import_filezilla_xml(&xml, &self.vault)
            .map_err(|e| invalid(e.to_string()))?
            .iter()
            .find(|site| {
                site.name.eq_ignore_ascii_case(name)
                    || format!("{}/{}", site.folder, site.name).eq_ignore_ascii_case(name)
            })
            .ok_or_else(|| invalid(format!("FileZilla site \"{name}\" was not found.")))?
            .to_session_config(&self.vault)
            .map_err(|e| CoreError::AuthFailed(e.to_string()))
    }

    /// Session configuration by the parameters and switches of `open`. Every switch is followed or
    /// is an error. The flag tells that a password was given, but only the private key will be used.
    fn session_config(&mut self, mut args: CommandArgs) -> CoreResult<(SessionConfig, bool)> {
        let raw_settings = args.settings("rawsettings")?;
        let params = args.params();
        if params.len() > 1 {
            return Err(too_many_params("open"));
        }
        let target = params
            .first()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| invalid("open requires a session URL or site name"))?;

        let mut cfg = if args.has("filezilla") {
            self.filezilla_site(target)?
        } else {
            self.resolve_target(target)?
        };
        let password_in_url = matches!(&cfg.auth, AuthMethod::Password(p) if !p.is_empty());

        for name in ["newpassword", "clientcert", "explicitssl"] {
            if args.has(name) {
                return Err(unsupported(&format!("Switch '{name}' of command 'open'")));
            }
        }
        let credentials = Credentials {
            username: args.switch("username"),
            password: args.switch("password"),
            private_key: args
                .switch("privatekey")
                .filter(|k| !k.is_empty())
                .map(PathBuf::from),
            passphrase: args.switch("passphrase"),
        };
        if credentials
            .private_key
            .as_ref()
            .is_some_and(|k| k.to_string_lossy().starts_with('@'))
        {
            return Err(unsupported("Private key given directly instead of a file"));
        }
        let password_given = password_in_url || credentials.password.is_some();
        credentials.apply(&mut cfg)?;
        if let Some(name) = args.switch("sessionname") {
            cfg.name = name;
        }
        if let Some(value) = args.switch("timeout") {
            cfg.timeout_secs = value
                .trim()
                .parse()
                .map_err(|_| unknown_value("timeout", &value))?;
        }
        let host_key = match args.switch("hostkey") {
            Some(key) => Some(key),
            None => args.switch("certificate"),
        };
        if let Some(passive) = args.bool_switch("passive", cfg.ftp_passive)? {
            cfg.ftp_passive = passive;
        }
        let port_defined = target.contains("://") && has_explicit_port(target);
        for (name, protocol) in [
            ("implicit", Protocol::FtpsImplicit),
            ("explicit", Protocol::FtpsExplicit),
            ("explicittls", Protocol::FtpsExplicit),
        ] {
            let Some(enabled) = args.bool_switch(name, true)? else {
                continue;
            };
            if !is_ftp(cfg.protocol) {
                return Err(invalid(format!("Switch '{name}' can be used with FTP only")));
            }
            cfg.protocol = if enabled { protocol } else { Protocol::Ftp };
            if enabled && !port_defined {
                cfg.port = protocol.default_port();
            }
        }
        if let Some(settings) = raw_settings {
            apply_raw_settings(&mut cfg, settings, false)?;
        }
        if args.has("passwordsfromfiles") {
            read_passwords_from_files(&mut cfg)?;
        }
        args.check_unused()?;

        if let Some(key) = host_key {
            cfg.expected_hostkey = Some(key);
        }
        let password_unused = password_given && matches!(cfg.auth, AuthMethod::PrivateKey { .. });
        Ok((cfg, password_unused))
    }

    async fn cmd_open(&mut self, args: CommandArgs) -> CoreResult<()> {
        let (mut cfg, password_unused) = self.session_config(args)?;
        let verifier = self.host_key_verifier(&mut cfg)?;
        let fs = connect_session(&cfg, verifier).await.map_err(|e| match e {
            CoreError::AuthFailed(reason) if password_unused => CoreError::AuthFailed(format!(
                "{reason} (the private key was tried only, not the password)"
            )),
            other => other,
        })?;

        let home = match cfg.initial_remote_dir {
            Some(_) if cfg.protocol != Protocol::Local => None,
            _ => fs.pwd().await.ok(),
        };
        self.sessions.push(ScriptSession {
            name: cfg.name.clone(),
            fs,
            home,
        });
        self.active = Some(self.sessions.len() - 1);
        self.print_active_session();
        match &cfg.initial_local_dir {
            Some(dir) if !dir.as_os_str().is_empty() => {
                self.change_local_dir(&dir.to_string_lossy())
            }
            _ => Ok(()),
        }
    }

    /// Turns the host key policy of `cfg` into a verifier. Only fingerprints of SSH host keys stay
    /// in `cfg`, nothing else can be checked by the protocols.
    fn host_key_verifier(&mut self, cfg: &mut SessionConfig) -> CoreResult<Arc<dyn HostKeyVerifier>> {
        let Some(spec) = cfg.expected_hostkey.take().filter(|s| !s.trim().is_empty()) else {
            return Ok(self.verifier.clone());
        };
        let accept_any = spec.split(';').any(|key| key.trim() == "*");
        if accept_any {
            self.print("Warning: any host key or certificate is accepted, the identity of the server is not verified.");
        }
        match cfg.protocol {
            Protocol::Sftp | Protocol::Scp if accept_any => Ok(Arc::new(AcceptAllHostKeyVerifier)),
            Protocol::Sftp | Protocol::Scp => {
                let key = normalize_fingerprint(&spec)?;
                if key != "acceptnew" {
                    cfg.expected_hostkey = Some(key);
                    return Ok(self.verifier.clone());
                }
                if !self.can_store_host_keys {
                    return Err(invalid(
                        "-hostkey=acceptnew cannot be used without a persistent configuration (/ini=nul), the new host key cannot be stored",
                    ));
                }
                let store = match &self.known_hosts {
                    Some(store) => store.clone(),
                    None => {
                        let store = KnownHostsStore::load_default()
                            .map_err(|e| invalid(format!("Cannot load known host keys: {e}")))?;
                        self.known_hosts.insert(Arc::new(store)).clone()
                    }
                };
                Ok(Arc::new(StoreHostKeyVerifier::new(
                    store,
                    VerifyPolicy::AcceptNew,
                    None,
                )))
            }
            Protocol::FtpsExplicit | Protocol::FtpsImplicit | Protocol::WebDavs | Protocol::S3 => {
                if !accept_any {
                    return Err(unsupported(
                        "Verifying a TLS certificate by its fingerprint (-certificate, -hostkey)",
                    ));
                }
                cfg.accept_invalid_certs = true;
                Ok(self.verifier.clone())
            }
            Protocol::Ftp | Protocol::WebDav | Protocol::Local => Err(invalid(format!(
                "Host key or certificate (-hostkey, -certificate) cannot be verified with {}",
                cfg.protocol
            ))),
        }
    }

    fn print_active_session(&mut self) {
        if let Some(index) = self.active {
            let name = self.sessions[index].name.clone();
            self.print(format!("Active session: [{}] {name}", index + 1));
        }
    }

    fn find_session(&self, number: &str) -> CoreResult<usize> {
        number
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=self.sessions.len()).contains(n))
            .map(|n| n - 1)
            .ok_or_else(|| invalid(format!("Invalid session number '{number}'.")))
    }

    async fn cmd_close(&mut self, number: Option<&String>) -> CoreResult<()> {
        self.require_fs()?;
        let index = match number {
            Some(number) => self.find_session(number)?,
            None => self.active.unwrap_or_default(),
        };
        let session = self.sessions.remove(index);
        let res = session.fs.close().await;
        self.print(format!("Session '{}' closed.", session.name));
        match self.active {
            Some(active) if active == index => {
                if self.sessions.is_empty() {
                    self.active = None;
                    self.print("No session.");
                } else {
                    self.active = Some(if index < self.sessions.len() { index } else { 0 });
                    self.print_active_session();
                }
            }
            Some(active) if active > index => self.active = Some(active - 1),
            _ => {}
        }
        res
    }

    fn cmd_session(&mut self, number: Option<&String>) -> CoreResult<()> {
        self.require_fs()?;
        match number {
            Some(number) => self.active = Some(self.find_session(number)?),
            None => {
                for index in 0..self.sessions.len() {
                    let line = format!("{:>3}  {}", index + 1, self.sessions[index].name);
                    self.print(line);
                }
            }
        }
        self.print_active_session();
        Ok(())
    }

    // -- options -------------------------------------------------------------------------------

    fn cmd_option(&mut self, name: Option<&String>, value: Option<&String>) -> CoreResult<()> {
        let Some(name) = name.filter(|n| !n.is_empty()) else {
            for option in ["echo", "batch", "confirm", "failonnomatch"] {
                self.set_option(option, "")?;
            }
            return Ok(());
        };
        let option = find_name(OPTION_NAMES, name)
            .map(|index| OPTION_NAMES[index])
            .map_err(|_| invalid(format!("Unknown option '{name}'.")))?;
        self.set_option(option, value.map_or("", String::as_str))
    }

    /// Sets an option, or only prints its value when `value` is empty.
    fn set_option(&mut self, option: &str, value: &str) -> CoreResult<()> {
        let set = !value.is_empty();
        let toggle_name = |on: bool| TOGGLE_NAMES[usize::from(on)].to_string();
        let current = match option {
            "echo" => {
                if set {
                    self.echo = parse_toggle(option, value)?;
                }
                toggle_name(self.echo)
            }
            "batch" => {
                if set {
                    self.batch_mode = match find_name(BATCH_NAMES, value) {
                        Ok(0) => BatchMode::Off,
                        Ok(1) => BatchMode::On,
                        Ok(2) => BatchMode::Abort,
                        Ok(_) => BatchMode::Continue,
                        Err(_) => return Err(unknown_value(option, value)),
                    };
                    self.batch_set = true;
                }
                match self.batch_mode {
                    BatchMode::Off => "off",
                    BatchMode::On => "on",
                    BatchMode::Abort => "abort",
                    BatchMode::Continue => "continue",
                }
                .to_string()
            }
            "confirm" => {
                if set {
                    self.confirm = parse_toggle(option, value)?;
                    self.confirm_set = true;
                }
                toggle_name(self.confirm)
            }
            "transfer" => {
                if set {
                    self.transfer_options.mode = parse_transfer_mode(value)?;
                }
                match self.transfer_options.mode {
                    TransferMode::Binary => "binary",
                    TransferMode::Ascii => "ascii",
                    TransferMode::Automatic => "automatic",
                }
                .to_string()
            }
            "synchdelete" => {
                if set {
                    self.synch_delete = parse_toggle(option, value)?;
                }
                toggle_name(self.synch_delete)
            }
            "include" | "exclude" => {
                if set {
                    let clear = value == "clear";
                    let mask = match option {
                        _ if clear => String::new(),
                        "include" => value.to_string(),
                        _ if value.contains('|') => return Err(unknown_value(option, value)),
                        _ => format!("|{value}"),
                    };
                    self.transfer_options.mask = parse_mask(&mask)?;
                    self.mask_option_used = !clear;
                }
                let mask = self.transfer_options.mask.raw.clone();
                self.print(format!("{:<15} {mask:<10}", "include"));
                return Ok(());
            }
            "failonnomatch" => {
                if set {
                    self.fail_on_no_match = parse_toggle(option, value)?;
                }
                toggle_name(self.fail_on_no_match)
            }
            "reconnecttime" => {
                if set {
                    let secs: u64 = if value.eq_ignore_ascii_case("off") {
                        0
                    } else {
                        value.parse().map_err(|_| unknown_value(option, value))?
                    };
                    self.reconnect_time = secs;
                    ReconnectingFileSystem::set_reopen_time_limit(Some(
                        std::time::Duration::from_secs(secs),
                    ));
                }
                match self.reconnect_time {
                    0 => "off".to_string(),
                    secs => secs.to_string(),
                }
            }
            _ => return Err(unknown_value(option, value)),
        };
        self.print(format!("{option:<15} {current:<10}"));
        Ok(())
    }

    fn cmd_help(&mut self, names: &[String]) -> CoreResult<()> {
        if names.is_empty() {
            let mut seen = Vec::new();
            for spec in COMMANDS.iter().filter(|c| !c.usage.is_empty()) {
                if !seen.contains(&spec.cmd) {
                    seen.push(spec.cmd);
                    self.print(spec.usage);
                }
            }
        }
        for name in names {
            let usage = resolve_command(name)?.usage;
            self.print(usage);
        }
        Ok(())
    }

    // -- remote files --------------------------------------------------------------------------

    /// Files selected by the parameters of a command. With `query`, files named directly must
    /// exist, and the command fails before it touches the first file when one does not.
    async fn remote_items(
        &mut self,
        fs: &dyn RemoteFileSystem,
        specs: &[String],
        query: bool,
    ) -> CoreResult<Vec<RemoteItem>> {
        let is_local = fs.protocol() == Protocol::Local;
        let cwd = fs.pwd().await?;
        let mut items = Vec::new();
        for spec in specs {
            if strip_remote_slash(spec, is_local) != spec {
                self.print(AMBIGUOUS_SLASH);
            }
            if !is_mask(spec) {
                let path = absolute_remote(&cwd, spec, is_local);
                let entry = if query {
                    Some(fs.lstat(&path).await?)
                } else {
                    None
                };
                let name = split_remote(strip_remote_slash(spec, is_local), is_local).1;
                items.push(RemoteItem {
                    name: name.to_string(),
                    path,
                    entry,
                });
                continue;
            }

            let (dir, mask) = split_remote(spec, is_local);
            if mask.is_empty() {
                return Err(invalid(format!(
                    "'{spec}' has a wildcard in the directory part; wildcards can select files in one directory only"
                )));
            }
            let name_mask = parse_mask(mask)?;
            let dir = absolute_remote(&cwd, dir, is_local);
            let entries = match fs.list_dir(&dir).await {
                Ok(entries) => entries,
                Err(e) => {
                    self.file_failed(e)?;
                    Vec::new()
                }
            };
            let count = items.len();
            items.extend(
                entries
                    .into_iter()
                    .filter(|entry| entry_matches(&name_mask, entry))
                    .map(|entry| RemoteItem {
                        path: join_remote(&dir, &entry.name, is_local),
                        name: entry.name.clone(),
                        entry: Some(entry),
                    }),
            );
            if items.len() == count {
                self.no_match(mask, None)?;
            }
        }
        Ok(items)
    }

    async fn cmd_cd(&mut self, target: Option<&String>) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let dir = match target {
            Some(target) => fs.cd(target).await?,
            None => {
                let home = self
                    .active
                    .and_then(|index| self.sessions[index].home.clone())
                    .ok_or_else(|| {
                        invalid("The home directory is not known, because the session was opened in a specific directory. Use cd with the directory.")
                    })?;
                fs.cd(&home).await?
            }
        };
        self.print(dir);
        Ok(())
    }

    async fn cmd_ls(&mut self, target: Option<&String>) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let is_local = fs.protocol() == Protocol::Local;
        let target = target.map_or(".", String::as_str);
        let (dir, mask) = match split_remote(target, is_local) {
            ("", name) if is_mask(name) => (".", name),
            (dir, name) if is_mask(name) => (strip_remote_slash(dir, is_local), name),
            _ => (target, ""),
        };
        let mut entries = fs.list_dir(dir).await?;
        if !mask.is_empty() {
            let name_mask = parse_mask(mask)?;
            entries.retain(|entry| entry_matches(&name_mask, entry));
        }
        self.xml_log.record_op("ls", target, true, None);
        if entries.is_empty() && !mask.is_empty() {
            return self.no_match(mask, None);
        }
        for e in &entries {
            let perms = e
                .permissions
                .map(|p| p.to_rwx_string())
                .unwrap_or_else(|| "---------".into());
            let k = if e.is_dir() { 'd' } else { '-' };
            self.print(format!(
                "{k}{perms} {:>10} {}",
                format_size(e.size),
                e.name
            ));
        }
        Ok(())
    }

    fn cmd_lls(&mut self, target: Option<&String>) -> CoreResult<()> {
        let target = target.map_or("", String::as_str);
        let (dir, mask) = match split_local(target) {
            (dir, name) if name.contains(['*', '?']) => (dir, name),
            _ => (target, ""),
        };
        let mut lines = Vec::new();
        for item in std::fs::read_dir(self.local_path(dir))? {
            let item = item?;
            let name = item.file_name().to_string_lossy().into_owned();
            if mask.is_empty() || local_wildcard_match(mask, &name) {
                let meta = item.metadata()?;
                let kind = if meta.is_dir() { "d" } else { "-" };
                lines.push(format!("{kind} {:>10} {name}", meta.len()));
            }
        }
        if lines.is_empty() && !mask.is_empty() {
            return self.no_match(mask, None);
        }
        for line in lines {
            self.print(line);
        }
        Ok(())
    }

    async fn cmd_call(&mut self, command: &str) -> CoreResult<()> {
        let command = command.trim();
        let fs = self.require_fs()?;
        let out = match fs.exec(command).await {
            Ok(o) => o,
            Err(e) => {
                self.xml_log
                    .record_call_details(command, "", &e.to_string(), None, false);
                return Err(e);
            }
        };
        let code = out.exit_code.unwrap_or(0);
        let ok = code == 0;
        self.xml_log
            .record_call_details(command, &out.stdout, &out.stderr, out.exit_code, ok);
        for text in [&out.stdout, &out.stderr] {
            if !text.is_empty() {
                self.print(text.trim_end());
            }
        }
        if !ok {
            return Err(CoreError::Protocol(format!(
                "Remote command exited with code {code}"
            )));
        }
        Ok(())
    }

    async fn cmd_checksum(&mut self, params: &[String]) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let alg = ChecksumAlg::parse(&params[0])
            .ok_or_else(|| invalid(format!("Unknown alg: {}", params[0])))?;
        if fs.stat(&params[1]).await?.is_dir() {
            return Err(CoreError::InvalidPath(format!("'{}' is not file!", params[1])));
        }
        let digest = fs.checksum(&params[1], alg).await?;
        let name = split_remote(&params[1], fs.protocol() == Protocol::Local).1;
        self.print(format!("{digest} {name}"));
        Ok(())
    }

    async fn cmd_rm(&mut self, mut args: CommandArgs) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let only_file = args.has("onlyfile");
        args.check_unused()?;
        let items = self.remote_items(fs.as_ref(), &args.params(), true).await?;
        for item in &items {
            refuse_special_directory(&item.name)?;
            if only_file && item.is_dir() {
                return Err(CoreError::InvalidPath(format!("'{}' is not file!", item.name)));
            }
        }
        for item in items {
            // A link to a directory is deleted as a file, the directory stays.
            let res = if item.is_dir() {
                fs.remove_dir(&item.path, true).await
            } else {
                fs.remove_file(&item.path).await
            };
            self.record("rm", &item.path, &res);
            match res {
                Ok(()) => self.print(item.path),
                Err(e) => self.file_failed(e)?,
            }
        }
        Ok(())
    }

    async fn cmd_rmdir(&mut self, params: &[String]) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let is_local = fs.protocol() == Protocol::Local;
        let cwd = fs.pwd().await?;
        for param in params {
            refuse_special_directory(split_remote(strip_remote_slash(param, is_local), is_local).1)?;
        }
        for param in params {
            let path = absolute_remote(&cwd, param, is_local);
            let res = match fs.lstat(&path).await {
                // Its files would be deleted from the directory the link points to.
                Ok(entry) if entry.kind == EntryKind::Symlink => Err(CoreError::InvalidPath(
                    format!("'{param}' is a symbolic link; use rm to delete the link"),
                )),
                Ok(entry) if !entry.is_dir() => Err(CoreError::InvalidPath(format!(
                    "'{param}' is not a directory"
                ))),
                Ok(_) => fs.remove_dir(&path, true).await,
                Err(e) => Err(e),
            };
            self.record("rmdir", &path, &res);
            match res {
                Ok(()) => self.print(path),
                Err(e) => self.file_failed(e)?,
            }
        }
        Ok(())
    }

    async fn cmd_chmod(&mut self, params: &[String]) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let mode = parse_octal(&params[0])?;
        for item in self.remote_items(fs.as_ref(), &params[1..], false).await? {
            let res = fs.chmod(&item.path, mode).await;
            self.record("chmod", &item.path, &res);
            match res {
                Ok(()) => self.print(item.path),
                Err(e) => self.file_failed(e)?,
            }
        }
        Ok(())
    }

    /// `mv` and `cp`: the last parameter is `[directory/][name or operation mask]`, all the others
    /// are sources. An existing target is never overwritten.
    async fn cmd_move_or_copy(&mut self, params: &[String], copy: bool) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let is_local = fs.protocol() == Protocol::Local;
        let tag = if copy { "cp" } else { "mv" };
        let Some((target, sources)) = params.split_last() else {
            return Err(missing_params(tag));
        };
        let items = self.remote_items(fs.as_ref(), sources, true).await?;
        let cwd = fs.pwd().await?;
        let (target_dir, mask) = split_remote(target, is_local);
        let jobs: Vec<(RemoteItem, String)> = items
            .into_iter()
            .map(|item| {
                let dir = if !target_dir.is_empty() {
                    absolute_remote(&cwd, target_dir, is_local)
                } else if !copy && fs.protocol() == Protocol::Sftp {
                    // With SFTP, WinSCP renames within the directory of the source
                    // when the target has no directory.
                    absolute_remote(&cwd, split_remote(&item.path, is_local).0, is_local)
                } else {
                    cwd.clone()
                };
                let destination = join_remote(&dir, &mask_file_name(&item.name, mask), is_local);
                (item, destination)
            })
            .collect();
        ensure_distinct_targets(
            jobs.iter().map(|(item, to)| (item.path.as_str(), to.clone())),
            false,
        )?;

        for (item, destination) in jobs {
            if item.path == destination {
                self.print(format!(
                    "Target '{destination}' is same as source - skipping."
                ));
                continue;
            }
            let res = if item.path.starts_with(&format!("{destination}/")) {
                Err(CoreError::InvalidPath(format!(
                    "Target '{destination}' is a parent directory of '{}'",
                    item.path
                )))
            } else if copy {
                copy_to_new(fs.as_ref(), &item.path, &destination).await
            } else {
                fs.rename(&item.path, &destination, false).await
            };
            self.xml_log.record_move(
                tag,
                &item.path,
                &destination,
                res.is_ok(),
                res.as_ref().err().map(|e| e.to_string()).as_deref(),
            );
            match res {
                Ok(()) => self.print(format!("{} -> {destination}", item.path)),
                Err(e) => self.file_failed(e)?,
            }
        }
        Ok(())
    }

    // -- transfers -----------------------------------------------------------------------------

    /// Switches common to all transfer commands (`TScript::CopyParamParams`).
    fn copy_params(&mut self, args: &mut CommandArgs) -> CoreResult<TransferOptions> {
        let mut opts = self.transfer_options.clone();
        if args.has("nopreservetime") {
            opts.preserve_timestamp = false;
        }
        if let Some(value) = args.switch("preservetime") {
            if value.eq_ignore_ascii_case("all") {
                return Err(unsupported("Preserving timestamps of directories (-preservetime=all)"));
            }
            opts.preserve_timestamp = true;
        }
        if args.has("nopermissions") {
            opts.preserve_permissions = false;
            opts.upload_chmod = None;
        }
        if let Some(mode) = args.switch("permissions") {
            opts.upload_chmod = Some(parse_octal(&mode)?);
        }
        if let Some(value) = args.switch("speed") {
            let kbps = match value.trim() {
                "" => 0,
                v => v
                    .parse::<i64>()
                    .map_err(|_| unknown_value("speed", &value))?,
            };
            opts.speed_limit_bps = u64::try_from(kbps)
                .ok()
                .filter(|k| *k > 0)
                .map(|k| k.saturating_mul(1024));
        }
        if let Some(value) = args.switch("transfer") {
            opts.mode = parse_transfer_mode(&value)?;
        }
        if let Some(mask) = args.switch("filemask") {
            opts.mask = parse_mask(&mask)?;
            if self.mask_option_used {
                self.print("Switch -filemask overrides obsolete options include/exclude.");
            }
        }
        if let Some(value) = args.switch("resumesupport") {
            opts.resume = match find_name(TOGGLE_NAMES, &value) {
                Ok(0) => ResumeSupport::Off,
                Ok(_) => ResumeSupport::On,
                Err(_) => value
                    .trim()
                    .parse::<u64>()
                    .map(|kb| ResumeSupport::Smart(kb.saturating_mul(1024)))
                    .map_err(|_| unknown_value("resumesupport", &value))?,
            };
        }
        if args.has("noneweronly") {
            opts.overwrite = OverwritePolicy::Overwrite;
        }
        if args.has("neweronly") {
            opts.overwrite = OverwritePolicy::NewerOnly;
        }
        if let Some(settings) = args.settings("rawtransfersettings")? {
            apply_raw_transfer_settings(&mut opts, settings)?;
        }
        Ok(opts)
    }

    /// Switches of `get` and `put` (`TScript::TransferParamParams`).
    fn transfer_flags(args: &mut CommandArgs) -> CoreResult<TransferFlags> {
        let delete = args.has("delete");
        let resume = args.has("resume");
        if !resume && args.has("append") {
            return Err(unsupported("Appending to the target file (-append)"));
        }
        Ok(TransferFlags { resume, delete })
    }

    /// Decides about files that exist in the target. With `-resume`, a smaller target is
    /// completed and any other one is overwritten.
    fn overwrite_rules(&self, opts: &mut TransferOptions, flags: TransferFlags) -> OverwriteRules {
        let refused = Arc::new(Mutex::new(None));
        let newer_only = opts.overwrite == OverwritePolicy::NewerOnly;
        // `batch continue` answers the question about overwriting positively.
        let ask = self.confirm && !newer_only && self.batch_mode != BatchMode::Continue;
        let mut hooks = TransferHooks::default();
        if flags.resume || ask {
            opts.overwrite = OverwritePolicy::Ask;
            let prompt = self
                .overwrite_prompt
                .clone()
                .filter(|_| self.batch_mode == BatchMode::Off);
            let refused = refused.clone();
            hooks.overwrite_prompt = Some(Arc::new(move |query: OverwriteQuery| {
                let choice = if flags.resume && query.dest_size < query.source_size {
                    OverwriteChoice::Resume
                } else if newer_only {
                    OverwriteChoice::NewerOnly
                } else if !ask {
                    OverwriteChoice::Overwrite
                } else if let Some(prompt) = &prompt {
                    return prompt(query);
                } else {
                    *refused.lock().expect("refused lock") = Some(query.dest_path);
                    OverwriteChoice::Cancel
                };
                Box::pin(std::future::ready(choice))
            }));
            hooks.sticky_overwrite = Some(Arc::new(Mutex::new(None)));
        }
        OverwriteRules { hooks, refused }
    }

    /// Reports the result of one transferred file or directory. The returned error does not end
    /// the command, but it has to fail in the end.
    fn transfer_done(
        &mut self,
        verb: &str,
        source: &str,
        target: &str,
        is_dir: bool,
        res: CoreResult<Option<u64>>,
    ) -> CoreResult<Option<CoreError>> {
        match res {
            Ok(Some(bytes)) => {
                self.print(format!(
                    "{verb} {source} -> {target} ({})",
                    format_size(bytes)
                ));
                Ok(None)
            }
            Ok(None) => {
                self.print(format!("Skipped {source}"));
                Ok(None)
            }
            Err(e) if is_dir && self.batch_mode == BatchMode::Continue => {
                // The rest of the directory was not transferred, that cannot pass as a success.
                let message = format!("'{source}' was transferred only partially: {e}");
                self.file_failed(e)?;
                Ok(Some(CoreError::Protocol(message)))
            }
            Err(e) => self.file_failed(e).map(|()| None),
        }
    }

    fn local_items(&mut self, specs: &[String], latest: bool) -> CoreResult<Vec<PathBuf>> {
        let mut items = Vec::new();
        for spec in specs {
            let trimmed = match spec.trim_end_matches(['/', '\\']) {
                "" => spec.as_str(),
                t => t,
            };
            if trimmed != spec {
                self.print(AMBIGUOUS_SLASH);
            }
            let (dir, name) = split_local(trimmed);
            if !trimmed.contains(['*', '?']) {
                let path = self.local_path(trimmed);
                if matches!(name, "." | "..") {
                    self.no_match(name, None)?;
                } else if latest && !path.exists() {
                    return Err(CoreError::NotFound(path.to_string_lossy().into_owned()));
                } else {
                    // A missing file fails later, when its turn comes.
                    items.push(path);
                }
                continue;
            }
            let mut found = Vec::new();
            let mut detail = None;
            match std::fs::read_dir(self.local_path(dir)) {
                Ok(entries) => {
                    for entry in entries {
                        let entry = entry?;
                        if local_wildcard_match(name, &entry.file_name().to_string_lossy()) {
                            found.push(entry.path());
                        }
                    }
                }
                Err(e) => detail = Some(e.to_string()),
            }
            if found.is_empty() {
                self.no_match(name, detail)?;
            }
            found.sort();
            items.append(&mut found);
        }
        if latest {
            let modified = |path: &PathBuf| std::fs::metadata(path).and_then(|m| m.modified()).ok();
            items = latest_of(items, modified).into_iter().collect();
        }
        Ok(items)
    }

    async fn cmd_put(&mut self, mut args: CommandArgs) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let latest = args.has("latest");
        let mut opts = self.copy_params(&mut args)?;
        let flags = Self::transfer_flags(&mut args)?;
        args.check_unused()?;
        let params = args.params();
        let (sources, target) = split_sources(&params).ok_or_else(|| missing_params("put"))?;

        let is_local = fs.protocol() == Protocol::Local;
        let items = self.local_items(sources, latest)?;
        let cwd = fs.pwd().await?;
        let (dir, mask) = split_remote(target, is_local);
        let dir = absolute_remote(&cwd, dir, is_local);
        let jobs: Vec<(PathBuf, String)> = items
            .into_iter()
            .map(|path| {
                let name = local_name(&path);
                let remote = join_remote(&dir, &mask_file_name(&name, mask), is_local);
                (path, remote)
            })
            .collect();
        let sources: Vec<String> = jobs
            .iter()
            .map(|(path, _)| path.to_string_lossy().into_owned())
            .collect();
        ensure_distinct_targets(
            sources
                .iter()
                .zip(&jobs)
                .map(|(source, (_, remote))| (source.as_str(), remote.clone())),
            false,
        )?;

        let rules = self.overwrite_rules(&mut opts, flags);
        let mut failed = None;
        for (source, (path, remote)) in sources.iter().zip(&jobs) {
            let res = upload_item(&fs, path, remote, &opts, flags, &rules.hooks)
                .await
                .map_err(|e| rules.explain(e));
            self.xml_log.record_upload(
                source,
                remote,
                res.is_ok(),
                res.as_ref().err().map(|e| e.to_string()).as_deref(),
            );
            let error = self.transfer_done("Uploaded", source, remote, path.is_dir(), res)?;
            failed = failed.or(error);
        }
        failed.map_or(Ok(()), Err)
    }

    async fn cmd_get(&mut self, mut args: CommandArgs) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let latest = args.has("latest");
        let only_file = args.has("onlyfile");
        let mut opts = self.copy_params(&mut args)?;
        let flags = Self::transfer_flags(&mut args)?;
        args.check_unused()?;
        let params = args.params();
        let (sources, target) = split_sources(&params).ok_or_else(|| missing_params("get"))?;

        let mut items = match self.remote_items(fs.as_ref(), sources, true).await {
            Ok(items) => items,
            Err(e) => {
                self.xml_log.record_download(
                    &sources.join(" "),
                    &self.local_dir.to_string_lossy(),
                    false,
                    Some(&e.to_string()),
                );
                return Err(e);
            }
        };
        if latest {
            let modified = |i: &RemoteItem| i.entry.as_ref().and_then(|e| e.modified);
            items = latest_of(items, modified).into_iter().collect();
        }
        if let Some(dir) = items.iter().find(|i| only_file && i.is_dir()) {
            return Err(CoreError::InvalidPath(format!("'{}' is not file!", dir.name)));
        }
        let (dir, mask) = split_local(target);
        let dir = self.local_path(dir);
        let jobs: Vec<(RemoteItem, PathBuf)> = items
            .into_iter()
            .map(|item| {
                let mut name = mask_file_name(&item.name, mask);
                if item.is_dir() {
                    name = apply_filename_case(&name, opts.filename_case);
                }
                let local = dir.join(sanitize_windows_filename(&name));
                (item, local)
            })
            .collect();
        ensure_distinct_targets(
            jobs.iter()
                .map(|(item, local)| (item.path.as_str(), local.to_string_lossy().into_owned())),
            cfg!(windows),
        )?;

        let rules = self.overwrite_rules(&mut opts, flags);
        let mut failed = None;
        for (item, local) in &jobs {
            let res = download_item(&fs, item, local, &opts, flags, &rules.hooks)
                .await
                .map_err(|e| rules.explain(e));
            let target = local.to_string_lossy();
            self.xml_log.record_download(
                &item.path,
                &target,
                res.is_ok(),
                res.as_ref().err().map(|e| e.to_string()).as_deref(),
            );
            let error = self.transfer_done("Downloaded", &item.path, &target, item.is_dir(), res)?;
            failed = failed.or(error);
        }
        failed.map_or(Ok(()), Err)
    }

    async fn cmd_find(&mut self, mut args: CommandArgs) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let mut opts = FindOptions {
            recursive: true,
            ..Default::default()
        };
        let mask = args.switch("filemask");
        if let Some(mask) = &mask {
            opts.mask = parse_mask(mask)?;
        }
        let mut size = |name: &str| {
            args.switch(name)
                .map(|v| v.parse::<u64>().map_err(|_| unknown_value(name, &v)))
                .transpose()
        };
        opts.min_size = size("minsize")?;
        opts.max_size = size("maxsize")?;
        if args.has("norecursive") || args.has("nonrecursive") {
            opts.recursive = false;
        }
        args.check_unused()?;

        let pwd = fs.pwd().await?;
        let is_local = fs.protocol() == Protocol::Local;
        let raw_root = resolve_find_args(&args.params(), mask.is_some(), &pwd, &mut opts.mask);
        opts.mask = parse_mask(&opts.mask.raw)?;
        let root = if raw_root == "." {
            pwd.clone()
        } else if raw_root.starts_with('/')
            || raw_root.starts_with('\\')
            || is_windows_drive_path(&raw_root)
        {
            raw_root
        } else {
            join_remote(&pwd, &raw_root, is_local)
        };

        let matches =
            find_remote_files(fs.as_ref(), &root, &opts, CancellationToken::new()).await?;
        for entry in &matches {
            let k = if entry.is_dir() { 'd' } else { '-' };
            self.print(format!(
                "{k} {:>10} {}",
                format_size(entry.size),
                entry.full_path
            ));
        }
        self.xml_log.record_op("find", &root, true, None);
        Ok(())
    }

    /// Local and remote directory of `synchronize` and `keepuptodate`.
    async fn sync_directories(
        &self,
        fs: &dyn RemoteFileSystem,
        params: &[String],
    ) -> CoreResult<(PathBuf, String)> {
        let local = params
            .first()
            .map_or_else(|| self.local_dir.clone(), |p| self.local_path(p));
        let cwd = fs.pwd().await?;
        let remote = params.get(1).map_or_else(
            || cwd.clone(),
            |p| absolute_remote(&cwd, p, fs.protocol() == Protocol::Local),
        );
        check_sync_roots(fs, &local, &remote).await?;
        Ok((local, remote))
    }

    async fn cmd_synchronize(&mut self, mut args: CommandArgs) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let mut transfer_options = self.copy_params(&mut args)?;
        let params = args.params();
        let mode = params.first().ok_or_else(|| missing_params("synchronize"))?;
        if params.len() > 3 {
            return Err(too_many_params("synchronize"));
        }
        let direction = match find_name(&["remote", "local", "both"], mode) {
            Ok(0) => SyncDirection::Remote,
            Ok(1) => SyncDirection::Local,
            Ok(_) => SyncDirection::Both,
            Err(_) => return Err(invalid(format!("Unknown option '{mode}'."))),
        };
        let both = direction == SyncDirection::Both;
        let delete_extraneous = args.has("delete") || self.synch_delete;
        let mirror = args.has("mirror") && !both;
        let criteria = match args.switch("criteria") {
            Some(value) => SyncCriteria::parse(&value)?,
            None => SyncCriteria::TIME,
        };
        // Like in WinSCP, the mode `both` always compares by time.
        let criteria = if both { SyncCriteria::TIME } else { criteria };
        let preview = args.has("preview");
        args.check_unused()?;
        let (local_dir, remote_dir) = self.sync_directories(fs.as_ref(), &params[1..]).await?;

        let newer_only = transfer_options.overwrite == OverwritePolicy::NewerOnly;
        transfer_options.overwrite = OverwritePolicy::Overwrite;
        if criteria.time {
            // Without the timestamps, the files would differ again the next time.
            transfer_options.preserve_timestamp = true;
        }
        let opts = SyncOptions {
            direction,
            criterion: criteria.criterion(),
            delete_extraneous,
            mirror,
            mask: transfer_options.mask.clone(),
            transfer_options,
            ..Default::default()
        };

        self.print("Comparing...");
        let mut checklist =
            SyncEngine::compute_checklist(fs.as_ref(), &local_dir, &remote_dir, &opts).await?;
        checklist.retain(|item| {
            let (source, target) = match item.kind {
                SyncActionKind::UploadUpdate => (item.local_mtime, item.remote_mtime),
                SyncActionKind::DownloadUpdate => (item.remote_mtime, item.local_mtime),
                _ => return true,
            };
            criteria.compares_files() && (!newer_only || source > target)
        });
        if checklist.is_empty() {
            return self.nothing_to_do("Nothing to synchronize.".into());
        }
        if preview {
            self.print("Differences found:");
            for item in &checklist {
                self.print(describe_sync_item(item));
            }
            return Ok(());
        }

        self.print("Synchronizing...");
        let mut res = SyncEngine::execute_checklist(
            fs.as_ref(),
            &local_dir,
            &remote_dir,
            &checklist,
            &opts,
            None,
            CancellationToken::new(),
        )
        .await;
        if let (Ok(_), Some(mode)) = (&res, opts.transfer_options.upload_chmod) {
            let new_dirs: Vec<String> = checklist
                .iter()
                .filter(|i| i.kind == SyncActionKind::MkDirRemote)
                .map(|i| join_remote_path(&remote_dir, &i.relative_path))
                .collect();
            if let Err(e) = chmod_directories(fs.as_ref(), &new_dirs, mode).await {
                res = Err(e);
            }
        }
        self.record("synchronize", &remote_dir, &res);
        let summary = res?;
        self.print(format!(
            "Synchronized: {} uploaded, {} downloaded, {} deleted remote, {} deleted local",
            summary.uploaded, summary.downloaded, summary.deleted_remote, summary.deleted_local
        ));
        Ok(())
    }

    /// Uploads changes of a local directory until [`WatchInterrupt::stop`] is called.
    async fn cmd_keep_up_to_date(&mut self, mut args: CommandArgs) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let transfer_options = self.copy_params(&mut args)?;
        let delete_extraneous = args.has("delete") || self.synch_delete;
        args.check_unused()?;
        let (local_dir, remote_dir) = self.sync_directories(fs.as_ref(), &args.params()).await?;
        if transfer_options.upload_chmod.is_some() {
            self.print("Permissions will be set on uploaded files only, not on new directories.");
        }
        let opts = SyncOptions {
            direction: SyncDirection::Remote,
            delete_extraneous,
            mask: transfer_options.mask.clone(),
            transfer_options,
            ..Default::default()
        };

        let stopped = CancellationToken::new();
        let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel();
        let watcher = KeepUpToDateWatcher::start(fs, local_dir, remote_dir, opts, Some(log_tx))?;
        *self.watch.0.lock().expect("watch lock") = Some(stopped.clone());
        self.print("Watching for changes, press Ctrl-C to abort...");
        let res = loop {
            tokio::select! {
                _ = stopped.cancelled() => break Ok(()),
                line = log_rx.recv() => match line {
                    None => break Err(CoreError::Protocol("Watching for changes has ended".into())),
                    Some(line) if line.contains("] Error ") => {
                        if let Err(e) = self.file_failed(CoreError::Protocol(line)) {
                            break Err(e);
                        }
                    }
                    Some(line) => self.print(line),
                },
            }
        };
        watcher.stop();
        self.watch.0.lock().expect("watch lock").take();
        res
    }
}

/// Verifies that both directories of a synchronization exist. The engine takes a missing directory
/// for an empty one, so with `-delete` a mistyped path would delete everything on the other side.
pub async fn check_sync_roots(
    fs: &dyn RemoteFileSystem,
    local_dir: &Path,
    remote_dir: &str,
) -> CoreResult<()> {
    if !local_dir.is_dir() {
        return Err(CoreError::NotFound(format!(
            "Local directory '{}'",
            local_dir.display()
        )));
    }
    // S3 lists a missing directory as an empty one.
    if fs.list_dir(remote_dir).await?.is_empty() && !fs.stat(remote_dir).await?.is_dir() {
        return Err(CoreError::NotFound(format!(
            "Remote directory '{remote_dir}'"
        )));
    }
    Ok(())
}

/// Comparison criteria of `synchronize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SyncCriteria {
    time: bool,
    size: bool,
}

impl SyncCriteria {
    const TIME: Self = Self {
        time: true,
        size: false,
    };

    fn parse(value: &str) -> CoreResult<Self> {
        let mut criteria = Self {
            time: false,
            size: false,
        };
        match find_name(&["none", "either", "both"], value) {
            _ if value.is_empty() => return Ok(criteria),
            Ok(0) => return Ok(criteria),
            Ok(_) => {
                return Ok(Self {
                    time: true,
                    size: true,
                })
            }
            Err(_) => {}
        }
        for token in value.split(',').map(str::trim) {
            match find_name(&["time", "size", "checksum"], token) {
                Ok(0) => criteria.time = true,
                Ok(1) => criteria.size = true,
                Ok(_) => return Err(unsupported("Synchronizing by checksum (-criteria=checksum)")),
                Err(_) => return Err(unknown_value("criteria", value)),
            }
        }
        Ok(criteria)
    }

    /// With `-criteria=none`, files that exist on both sides are never transferred.
    fn compares_files(self) -> bool {
        self.time || self.size
    }

    fn criterion(self) -> SyncCriterion {
        match (self.time, self.size) {
            (true, true) => SyncCriterion::Both,
            (false, true) => SyncCriterion::Size,
            _ => SyncCriterion::Time,
        }
    }
}

fn describe_sync_item(item: &SyncChecklistItem) -> String {
    let file = |size: Option<u64>, modified: Option<SystemTime>| {
        if item.is_dir {
            return format!("{}/", item.relative_path);
        }
        let modified = modified.map_or_else(
            || "unknown time".to_string(),
            |t| {
                chrono::DateTime::<Local>::from(t)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string()
            },
        );
        format!(
            "{} [{}, {modified}]",
            item.relative_path,
            size.unwrap_or_default()
        )
    };
    let local = file(item.local_size, item.local_mtime);
    let remote = file(item.remote_size, item.remote_mtime);
    match item.kind {
        SyncActionKind::UploadNew | SyncActionKind::MkDirRemote => format!("New local file {local}"),
        SyncActionKind::DownloadNew | SyncActionKind::MkDirLocal => {
            format!("New remote file {remote}")
        }
        SyncActionKind::UploadUpdate | SyncActionKind::UpdateTimestampRemote => {
            format!("Local file {local} newer than remote file {remote}")
        }
        SyncActionKind::DownloadUpdate | SyncActionKind::UpdateTimestampLocal => {
            format!("Remote file {remote} newer than local file {local}")
        }
        SyncActionKind::DeleteRemote => format!("Orphan remote file {remote}"),
        SyncActionKind::DeleteLocal => format!("Orphan local file {local}"),
    }
}

fn is_ftp(protocol: Protocol) -> bool {
    matches!(
        protocol,
        Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit
    )
}

/// Replaces every password of the session by the first line of the file it names.
fn read_passwords_from_files(cfg: &mut SessionConfig) -> CoreResult<()> {
    fn read(secret: &mut String) -> CoreResult<()> {
        if secret.is_empty() {
            return Ok(());
        }
        // The name is not in the message, it could be a password given by mistake.
        let bytes = std::fs::read(&*secret)
            .map_err(|e| invalid(format!("Cannot read a password file: {e}")))?;
        let text = decode_script(&bytes)?;
        *secret = text.lines().next().unwrap_or_default().to_string();
        Ok(())
    }
    fn read_auth(auth: &mut AuthMethod) -> CoreResult<()> {
        match auth {
            AuthMethod::Password(secret)
            | AuthMethod::AwsCredentials {
                secret_key: secret, ..
            } => read(secret),
            AuthMethod::PrivateKey {
                passphrase: Some(secret),
                ..
            } => read(secret),
            _ => Ok(()),
        }
    }
    read_auth(&mut cfg.auth)?;
    if let Some(tunnel) = &mut cfg.ssh_tunnel {
        read_auth(&mut tunnel.auth)?;
    }
    match &mut cfg.proxy {
        ProxyConfig::Socks5 {
            password: Some(secret),
            ..
        }
        | ProxyConfig::HttpConnect {
            password: Some(secret),
            ..
        } => read(secret),
        _ => Ok(()),
    }
}

/// Decodes a script file: UTF-8, or UTF-16 with a byte order mark.
pub fn decode_script(bytes: &[u8]) -> CoreResult<String> {
    let utf16 = |data: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = data.chunks_exact(2).map(|c| unit([c[0], c[1]])).collect();
        String::from_utf16(&units).ok()
    };
    let text = match bytes {
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8(rest.to_vec()).ok(),
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        _ => String::from_utf8(bytes.to_vec()).ok(),
    };
    text.ok_or_else(|| invalid("The text file is not in UTF-8 or UTF-16 encoding"))
}

fn refuse_special_directory(name: &str) -> CoreResult<()> {
    if matches!(name, "" | "." | "..") {
        return Err(CoreError::InvalidPath(format!(
            "Refusing to delete the directory '{}', use its full path",
            if name.is_empty() { "/" } else { name }
        )));
    }
    Ok(())
}

/// Splits parameters of a transfer to the sources and the target, which is empty with one parameter.
fn split_sources(params: &[String]) -> Option<(&[String], &str)> {
    match params {
        [] => None,
        [_] => Some((params, "")),
        [sources @ .., target] => Some((sources, target)),
    }
}

fn latest_of<T>(items: Vec<T>, modified: impl Fn(&T) -> Option<SystemTime>) -> Option<T> {
    let mut items = items.into_iter();
    let mut latest = items.next()?;
    for item in items {
        if modified(&item) > modified(&latest) {
            latest = item;
        }
    }
    Some(latest)
}

fn local_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

async fn copy_to_new(fs: &dyn RemoteFileSystem, from: &str, to: &str) -> CoreResult<()> {
    match fs.lstat(to).await {
        Ok(_) => Err(CoreError::AlreadyExists(to.to_string())),
        Err(CoreError::NotFound(_)) => fs.copy_remote(from, to).await,
        Err(e) => Err(e),
    }
}

/// Uploads one file or directory. Returns `None` when it was skipped.
async fn upload_item(
    fs: &Arc<dyn RemoteFileSystem>,
    local: &Path,
    remote: &str,
    opts: &TransferOptions,
    flags: TransferFlags,
    hooks: &TransferHooks,
) -> CoreResult<Option<u64>> {
    let meta = std::fs::metadata(local)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                CoreError::NotFound(local.to_string_lossy().into_owned())
            }
            _ => CoreError::Io(e),
        })?;
    let name = local_name(local);
    let size = (!meta.is_dir()).then(|| meta.len());
    if (opts.exclude_hidden && is_hidden(&name, &meta))
        || !opts
            .mask
            .matches_entry(&name, meta.is_dir(), size, meta.modified().ok())
    {
        return Ok(None);
    }
    if fs.protocol() == Protocol::Local && is_same_file(local, Path::new(remote)) {
        return Err(CoreError::InvalidPath(format!(
            "Source and target are the same: {remote}"
        )));
    }

    if meta.is_dir() {
        let mode = opts
            .upload_chmod
            .filter(|_| fs.capabilities().contains(FsCapabilities::CHMOD));
        let new_dirs = match mode {
            Some(_) => missing_remote_dirs(fs.as_ref(), local, remote, opts).await?,
            None => Vec::new(),
        };
        let cancel = CancellationToken::new();
        let hooks = hooks.clone();
        let summary = if flags.delete {
            TransferEngine::move_dir_local_to_remote_with_hooks(
                fs.clone(),
                local,
                remote,
                opts,
                None,
                cancel,
                hooks,
            )
            .await?
        } else {
            TransferEngine::upload_dir_recursive_with_hooks(
                fs.clone(),
                local,
                remote,
                opts,
                None,
                cancel,
                hooks,
            )
            .await?
        };
        if let Some(mode) = mode {
            chmod_directories(fs.as_ref(), &new_dirs, mode).await?;
        }
        return Ok(Some(summary.bytes_transferred));
    }

    let mut opts = opts.clone();
    match fs.stat(remote).await {
        Ok(entry) if entry.is_dir() => return Err(directory_target_error(remote)),
        // Completes a partial transfer, there is no target file to decide about.
        Err(CoreError::NotFound(_)) if flags.resume => opts.overwrite = OverwritePolicy::Resume,
        _ => {}
    }
    let outcome = TransferEngine::upload_file_with_hooks(
        fs.as_ref(),
        local,
        remote,
        &opts,
        Uuid::new_v4(),
        None,
        CancellationToken::new(),
        hooks.clone(),
    )
    .await?;
    match outcome {
        FileTransferOutcome::Transferred(bytes) => {
            if flags.delete {
                std::fs::remove_file(local)?;
            }
            Ok(Some(bytes))
        }
        FileTransferOutcome::Skipped => Ok(None),
    }
}

/// Downloads one file or directory. Returns `None` when it was skipped.
async fn download_item(
    fs: &Arc<dyn RemoteFileSystem>,
    item: &RemoteItem,
    local: &Path,
    opts: &TransferOptions,
    flags: TransferFlags,
    hooks: &TransferHooks,
) -> CoreResult<Option<u64>> {
    let entry = match &item.entry {
        Some(entry) if entry.kind != EntryKind::Symlink => entry.clone(),
        Some(_) => {
            let target = fs.stat(&item.path).await?;
            if target.is_dir() {
                // Links to directories are not followed, like in WinSCP.
                return Ok(None);
            }
            target
        }
        None => fs.stat(&item.path).await?,
    };
    let size = (!entry.is_dir()).then_some(entry.size);
    if (opts.exclude_hidden && item.name.starts_with('.'))
        || !opts
            .mask
            .matches_entry(&item.name, entry.is_dir(), size, entry.modified)
    {
        return Ok(None);
    }
    if fs.protocol() == Protocol::Local && is_same_file(local, Path::new(&item.path)) {
        return Err(CoreError::InvalidPath(format!(
            "Source and target are the same: {}",
            item.path
        )));
    }

    if entry.is_dir() {
        let cancel = CancellationToken::new();
        let hooks = hooks.clone();
        let summary = if flags.delete {
            TransferEngine::move_dir_remote_to_local_with_hooks(
                fs.clone(),
                &item.path,
                local,
                opts,
                None,
                cancel,
                hooks,
            )
            .await?
        } else {
            TransferEngine::download_dir_recursive_with_hooks(
                fs.clone(),
                &item.path,
                local,
                opts,
                None,
                cancel,
                hooks,
            )
            .await?
        };
        return Ok(Some(summary.bytes_transferred));
    }

    if local.is_dir() {
        return Err(directory_target_error(&local.to_string_lossy()));
    }
    let mut opts = opts.clone();
    if flags.resume && !local.exists() {
        // Completes a partial transfer, there is no target file to decide about.
        opts.overwrite = OverwritePolicy::Resume;
    }
    let outcome = TransferEngine::download_file_with_hooks(
        fs.as_ref(),
        &item.path,
        local,
        &opts,
        Uuid::new_v4(),
        None,
        CancellationToken::new(),
        hooks.clone(),
    )
    .await?;
    match outcome {
        FileTransferOutcome::Transferred(bytes) => {
            if flags.delete {
                fs.remove_file(&item.path).await?;
            }
            Ok(Some(bytes))
        }
        FileTransferOutcome::Skipped => Ok(None),
    }
}

/// Remote directories that the upload of `local` to `remote` is going to create.
async fn missing_remote_dirs(
    fs: &dyn RemoteFileSystem,
    local: &Path,
    remote: &str,
    opts: &TransferOptions,
) -> CoreResult<Vec<String>> {
    let is_local = fs.protocol() == Protocol::Local;
    let mut missing = Vec::new();
    let mut stack = vec![(local.to_path_buf(), remote.to_string(), String::new())];
    while let Some((dir, remote, rel)) = stack.pop() {
        if matches!(fs.stat(&remote).await, Err(CoreError::NotFound(_))) {
            missing.push(remote.clone());
        }
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if opts.mask.should_descend_dir(&child_rel) {
                let name = apply_filename_case(&name, opts.filename_case);
                stack.push((entry.path(), join_remote(&remote, &name, is_local), child_rel));
            }
        }
    }
    Ok(missing)
}

/// Sets permissions of new directories, adding the right to enter them (`AddXToDirectories`).
async fn chmod_directories(
    fs: &dyn RemoteFileSystem,
    dirs: &[String],
    mode: u32,
) -> CoreResult<()> {
    if !fs.capabilities().contains(FsCapabilities::CHMOD) {
        return Ok(());
    }
    for dir in dirs {
        // A directory excluded by the mask or as an empty one was not created.
        if fs.stat(dir).await.is_ok() {
            fs.chmod(dir, apply_dir_execute_bits(mode)).await?;
        }
    }
    Ok(())
}

/// Applies `-rawtransfersettings`, with names as in `WinSCP.ini`. A setting that cannot be
/// followed is an error that names it.
fn apply_raw_transfer_settings(
    opts: &mut TransferOptions,
    settings: Vec<(String, String)>,
) -> CoreResult<()> {
    let mut preserve_rights = None;
    let mut rights = None;
    let mut resume = None;
    let mut threshold = match opts.resume {
        ResumeSupport::Smart(bytes) => bytes,
        _ => 100 * 1024,
    };
    let mut exclude_mask = None;
    let mut negative_exclude = false;
    let mut include_mask = None;
    let mut rejected = Vec::new();
    for (name, value) in settings {
        let number = || {
            value
                .trim()
                .parse::<u64>()
                .map_err(|_| unknown_value(&name, &value))
        };
        let flag = || number().map(|n| n != 0);
        match name.to_ascii_lowercase().as_str() {
            "transfermode" => {
                opts.mode = match number()? {
                    0 => TransferMode::Binary,
                    1 => TransferMode::Ascii,
                    2 => TransferMode::Automatic,
                    _ => return Err(unknown_value(&name, &value)),
                }
            }
            "resumesupport" => resume = Some(number()?),
            "resumethreshold" => threshold = number()?,
            "cpslimit" => opts.speed_limit_bps = Some(number()?).filter(|bps| *bps > 0),
            "neweronly" => {
                opts.overwrite = if flag()? {
                    OverwritePolicy::NewerOnly
                } else {
                    OverwritePolicy::Overwrite
                }
            }
            "preservetime" => opts.preserve_timestamp = flag()?,
            "preserverights" => preserve_rights = Some(flag()?),
            "text" => rights = Some(value.clone()),
            "filenamecase" => {
                opts.filename_case = match number()? {
                    0 => FilenameCaseMode::Unchanged,
                    1 => FilenameCaseMode::Upper,
                    2 => FilenameCaseMode::Lower,
                    3 => FilenameCaseMode::FirstUpper,
                    4 => FilenameCaseMode::Lower83,
                    _ => return Err(unknown_value(&name, &value)),
                }
            }
            "removebom" => opts.remove_bom = flag()?,
            "excludehiddenfiles" => opts.exclude_hidden = flag()?,
            "excludeemptydirectories" => opts.exclude_empty_dirs = flag()?,
            "masks" => opts.text_mask = parse_mask(&value)?,
            "includefilemask" => include_mask = Some(value.clone()),
            "excludefilemask" => exclude_mask = Some(value.clone()),
            "negativeexclude" => negative_exclude = flag()?,
            // No effect on the result of a script.
            "calculatesize" | "encryptnewfiles" | "ignorepermerrors" => {}
            // Accepted only with the value that matches what RustSCP does anyway.
            "addxtodirectories" if flag()? => {}
            "preservetimedirs" | "preservereadonly" | "cleararchive" | "removectrlz"
                if !flag()? => {}
            _ => rejected.push(name.clone()),
        }
    }
    if !rejected.is_empty() {
        return Err(unsupported(&format!(
            "Raw transfer setting {}",
            rejected.join(", ")
        )));
    }
    match resume {
        Some(0) => opts.resume = ResumeSupport::On,
        Some(1) => opts.resume = ResumeSupport::Smart(threshold),
        Some(2) => opts.resume = ResumeSupport::Off,
        Some(other) => return Err(unknown_value("ResumeSupport", &other.to_string())),
        None if matches!(opts.resume, ResumeSupport::Smart(_)) => {
            opts.resume = ResumeSupport::Smart(threshold)
        }
        None => {}
    }
    match preserve_rights {
        Some(true) => {
            let mode = match &rights {
                Some(text) => FilePermissions::parse_rwx(text)
                    .ok_or_else(|| unknown_value("Text", text))?
                    .mode(),
                None => opts.upload_chmod.unwrap_or(0o644),
            };
            opts.upload_chmod = Some(mode);
        }
        Some(false) => opts.upload_chmod = None,
        None => {}
    }
    if let Some(mask) = include_mask {
        opts.mask = parse_mask(&mask)?;
    } else if let Some(mask) = exclude_mask.filter(|m| !m.is_empty()) {
        opts.mask = if negative_exclude {
            parse_mask(&mask)?
        } else if mask.contains('|') {
            return Err(unknown_value("ExcludeFileMask", &mask));
        } else {
            parse_mask(&format!("|{mask}"))?
        };
    }
    Ok(())
}

fn is_windows_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn has_find_mask_chars(s: &str) -> bool {
    s.contains(['*', '?', ';', '|'])
}

fn is_find_path_arg(s: &str) -> bool {
    s.starts_with('/')
        || s.starts_with('\\')
        || s == "."
        || s == ".."
        || is_windows_drive_path(s)
        || (!has_find_mask_chars(s) && (s.contains('/') || s.contains('\\')))
}

fn resolve_find_args(
    positional: &[String],
    explicit_mask: bool,
    pwd: &str,
    mask_out: &mut FileMask,
) -> String {
    if explicit_mask {
        return positional.first().cloned().unwrap_or_else(|| pwd.to_string());
    }
    match positional {
        [] => pwd.to_string(),
        [only] => {
            if is_find_path_arg(only) {
                only.clone()
            } else {
                *mask_out = FileMask::parse(only);
                pwd.to_string()
            }
        }
        [first, second, ..] => {
            if is_find_path_arg(first) {
                *mask_out = FileMask::parse(second);
                first.clone()
            } else if is_find_path_arg(second) || has_find_mask_chars(first) {
                *mask_out = FileMask::parse(first);
                second.clone()
            } else {
                *mask_out = FileMask::parse(second);
                first.clone()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration as StdDuration;
    use tokio::io::{AsyncRead, AsyncWrite};

    type Fut<'a, T> = Pin<Box<dyn Future<Output = CoreResult<T>> + Send + 'a>>;

    #[derive(Clone)]
    struct Node {
        kind: EntryKind,
        data: Vec<u8>,
        mode: u32,
        modified: SystemTime,
        target: String,
    }

    type Nodes = Arc<Mutex<BTreeMap<String, Node>>>;

    /// In-memory SFTP server without `.` and `..` in listings, but with names Windows cannot store.
    struct MemFs {
        nodes: Nodes,
        cwd: Mutex<String>,
        protocol: Protocol,
    }

    impl MemFs {
        fn new() -> Arc<Self> {
            let fs = Self {
                nodes: Arc::default(),
                cwd: Mutex::new("/home".into()),
                protocol: Protocol::Sftp,
            };
            fs.dir("/");
            fs.dir("/home");
            Arc::new(fs)
        }

        fn add(&self, path: &str, kind: EntryKind, data: &[u8], target: &str) {
            let mut nodes = self.nodes.lock().unwrap();
            let age = nodes.len() as u64;
            nodes.insert(
                path.to_string(),
                Node {
                    kind,
                    data: data.to_vec(),
                    mode: 0o600,
                    modified: SystemTime::UNIX_EPOCH + StdDuration::from_secs(1_700_000_000 + age * 100),
                    target: target.to_string(),
                },
            );
        }

        fn dir(&self, path: &str) {
            self.add(path, EntryKind::Directory, b"", "");
        }

        fn file(&self, path: &str, data: &str) {
            self.add(path, EntryKind::File, data.as_bytes(), "");
        }

        fn link(&self, path: &str, target: &str) {
            self.add(path, EntryKind::Symlink, b"", target);
        }

        fn data(&self, path: &str) -> Option<String> {
            let nodes = self.nodes.lock().unwrap();
            let node = nodes.get(path)?;
            Some(String::from_utf8(node.data.clone()).unwrap())
        }

        fn mode(&self, path: &str) -> u32 {
            self.nodes.lock().unwrap()[path].mode
        }

        fn paths(&self) -> Vec<String> {
            self.nodes.lock().unwrap().keys().cloned().collect()
        }

        fn absolute(&self, path: &str) -> String {
            rscp_core::normalize_remote_path(&join_remote_path(&self.cwd.lock().unwrap(), path))
        }

        fn entry(&self, path: &str, follow: bool) -> CoreResult<RemoteEntry> {
            let mut path = self.absolute(path);
            let name = path.rsplit('/').next().unwrap_or("").to_string();
            let nodes = self.nodes.lock().unwrap();
            let mut node = nodes
                .get(&path)
                .ok_or_else(|| CoreError::NotFound(path.clone()))?;
            if follow && node.kind == EntryKind::Symlink {
                path = node.target.clone();
                node = nodes
                    .get(&path)
                    .ok_or_else(|| CoreError::NotFound(path.clone()))?;
            }
            Ok(RemoteEntry {
                name,
                full_path: path,
                kind: node.kind,
                size: node.data.len() as u64,
                modified: Some(node.modified),
                permissions: Some(FilePermissions::new(node.mode)),
                owner: None,
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            })
        }

        fn list(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            let dir = self.entry(path, true)?;
            if !dir.is_dir() {
                return Err(CoreError::InvalidPath(dir.full_path));
            }
            let prefix = format!("{}/", dir.full_path.trim_end_matches('/'));
            let mut entries = Vec::new();
            for name in ["", ".."] {
                // Servers do list these, they must never be selected by a mask.
                let mut dots = dir.clone();
                dots.name = format!(".{name}").replace("...", "..");
                entries.push(dots);
            }
            for child in self.paths() {
                if let Some(name) = child.strip_prefix(&prefix) {
                    if !name.is_empty() && !name.contains('/') {
                        entries.push(self.entry(&child, false)?);
                    }
                }
            }
            Ok(entries)
        }

        fn remove(&self, path: &str, dir: bool, recursive: bool) -> CoreResult<()> {
            let entry = self.entry(path, false)?;
            if entry.is_dir() != dir {
                return Err(CoreError::InvalidPath(entry.full_path));
            }
            let prefix = format!("{}/", entry.full_path);
            let mut nodes = self.nodes.lock().unwrap();
            if !recursive && nodes.keys().any(|p| p.starts_with(&prefix)) {
                return Err(CoreError::Protocol("Directory not empty".into()));
            }
            nodes.retain(|p, _| *p != entry.full_path && !p.starts_with(&prefix));
            Ok(())
        }

        fn transfer(&self, from: &str, to: &str, keep: bool) -> CoreResult<()> {
            let (from, to) = (self.entry(from, false)?.full_path, self.absolute(to));
            let mut nodes = self.nodes.lock().unwrap();
            let moved: Vec<(String, Node)> = nodes
                .iter()
                .filter(|(p, _)| **p == from || p.starts_with(&format!("{from}/")))
                .map(|(p, n)| (format!("{to}{}", &p[from.len()..]), n.clone()))
                .collect();
            if !keep {
                nodes.retain(|p, _| *p != from && !p.starts_with(&format!("{from}/")));
            }
            nodes.extend(moved);
            Ok(())
        }
    }

    struct MemWriter {
        nodes: Nodes,
        path: String,
    }

    impl AsyncWrite for MemWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let mut nodes = self.nodes.lock().unwrap();
            nodes.get_mut(&self.path).unwrap().data.extend(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// `async fn` of the trait written without the `async_trait` macro, which is not a dependency.
    macro_rules! mem_fn {
        ($name:ident($($arg:ident: &str),* $(; $value:ident: $ty:ty)*) -> $out:ty, |$fs:ident| $body:expr) => {
            #[allow(clippy::type_complexity)]
            fn $name<'a, 'b, 't>(&'a self, $($arg: mem_fn!(@str $arg 'b),)* $($value: $ty),*) -> Fut<'t, $out>
            where
                'a: 't,
                'b: 't,
                Self: 't,
            {
                let $fs = self;
                Box::pin(std::future::ready($body))
            }
        };
        (@str $arg:ident $life:lifetime) => { &$life str };
    }

    impl RemoteFileSystem for MemFs {
        fn protocol(&self) -> Protocol {
            self.protocol
        }

        fn capabilities(&self) -> FsCapabilities {
            FsCapabilities::RESUME
                | FsCapabilities::RESUME_DOWNLOAD
                | FsCapabilities::RENAME
                | FsCapabilities::CHMOD
        }

        fn pwd<'a, 't>(&'a self) -> Fut<'t, String>
        where
            'a: 't,
            Self: 't,
        {
            Box::pin(std::future::ready(Ok(self.cwd.lock().unwrap().clone())))
        }

        mem_fn!(cd(path: &str) -> String, |fs| fs.entry(path, true).map(|e| {
            fs.cwd.lock().unwrap().clone_from(&e.full_path);
            e.full_path
        }));
        mem_fn!(list_dir(path: &str) -> Vec<RemoteEntry>, |fs| fs.list(path));
        mem_fn!(stat(path: &str) -> RemoteEntry, |fs| fs.entry(path, true));
        mem_fn!(lstat(path: &str) -> RemoteEntry, |fs| fs.entry(path, false));
        mem_fn!(mkdir(path: &str) -> (), |fs| {
            let path = fs.absolute(path);
            if fs.data(&path).is_some() {
                Err(CoreError::AlreadyExists(path))
            } else {
                fs.dir(&path);
                Ok(())
            }
        });
        mem_fn!(remove_file(path: &str) -> (), |fs| fs.remove(path, false, false));
        mem_fn!(remove_dir(path: &str; recursive: bool) -> (), |fs| fs.remove(path, true, recursive));
        mem_fn!(chmod(path: &str; mode: u32) -> (), |fs| fs.entry(path, true).map(|e| {
            fs.nodes.lock().unwrap().get_mut(&e.full_path).unwrap().mode = mode;
        }));
        mem_fn!(set_modified(path: &str; mtime: SystemTime) -> (), |fs| fs.entry(path, true).map(|e| {
            fs.nodes.lock().unwrap().get_mut(&e.full_path).unwrap().modified = mtime;
        }));

        fn rename<'a, 'b, 'c, 't>(
            &'a self,
            from: &'b str,
            to: &'c str,
            overwrite: bool,
        ) -> Fut<'t, ()>
        where
            'a: 't,
            'b: 't,
            'c: 't,
            Self: 't,
        {
            let exists = self.entry(to, false).is_ok();
            Box::pin(std::future::ready(if exists && !overwrite {
                Err(CoreError::AlreadyExists(to.to_string()))
            } else {
                self.transfer(from, to, false)
            }))
        }

        fn copy_remote<'a, 'b, 'c, 't>(&'a self, from: &'b str, to: &'c str) -> Fut<'t, ()>
        where
            'a: 't,
            'b: 't,
            'c: 't,
            Self: 't,
        {
            Box::pin(std::future::ready(self.transfer(from, to, true)))
        }

        fn open_read<'a, 'b, 't>(
            &'a self,
            path: &'b str,
            offset: u64,
        ) -> Fut<'t, Box<dyn AsyncRead + Unpin + Send>>
        where
            'a: 't,
            'b: 't,
            Self: 't,
        {
            let res = self.entry(path, true).map(|e| {
                let data = self.nodes.lock().unwrap()[&e.full_path].data[offset as usize..].to_vec();
                Box::new(std::io::Cursor::new(data)) as Box<dyn AsyncRead + Unpin + Send>
            });
            Box::pin(std::future::ready(res))
        }

        fn open_write<'a, 'b, 't>(
            &'a self,
            path: &'b str,
            _offset: u64,
            truncate: bool,
        ) -> Fut<'t, Box<dyn AsyncWrite + Unpin + Send>>
        where
            'a: 't,
            'b: 't,
            Self: 't,
        {
            let path = self.absolute(path);
            if truncate || self.data(&path).is_none() {
                self.file(&path, "");
            }
            let nodes = self.nodes.clone();
            Box::pin(std::future::ready(Ok(
                Box::new(MemWriter { nodes, path }) as Box<dyn AsyncWrite + Unpin + Send>
            )))
        }
    }

    fn new_engine() -> ScriptEngine {
        ScriptEngine::new(
            Arc::new(AcceptAllHostKeyVerifier),
            None,
            Vault::new_machine_default(),
            None,
        )
    }

    /// Engine connected to an in-memory server, with an empty local directory.
    fn connected() -> (ScriptEngine, Arc<MemFs>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = new_engine();
        engine.local_dir = dir.path().to_path_buf();
        let fs = MemFs::new();
        engine.sessions.push(ScriptSession {
            name: "test".into(),
            fs: fs.clone(),
            home: Some("/home".into()),
        });
        engine.active = Some(0);
        (engine, fs, dir)
    }

    async fn run_error(engine: &mut ScriptEngine, line: &str) -> String {
        match engine.execute_line(line).await {
            Ok(()) => panic!("'{line}' should fail"),
            Err(e) => e.to_string(),
        }
    }

    fn config(line: &str) -> CoreResult<(SessionConfig, bool)> {
        new_engine().session_config(CommandArgs::new(split_args(line)))
    }

    fn config_error(line: &str) -> String {
        config(line).map(|_| ()).unwrap_err().to_string()
    }

    // -- tokens, switches, names ---------------------------------------------------------------

    #[test]
    fn tokens_follow_quoting_of_winscp() {
        assert_eq!(split_args(r#"lcd "\\nas\x""#), ["lcd", r"\\nas\x"]);
        assert_eq!(
            split_args(r#"get a.txt "C:\dir\" b"#),
            ["get", "a.txt", r"C:\dir\", "b"]
        );
        assert_eq!(
            split_args(r#"put "say ""hi"".txt" 'it's  x"#),
            ["put", r#"say "hi".txt"#, "'it's", "x"]
        );
        assert_eq!(split_args(r#"a "" b"#), ["a", "\"", "b"]);
        assert_eq!(split_args(r#"put "not closed file"#), ["put", "not closed file"]);
        assert_eq!(split_args(" \t "), Vec::<String>::new());
        assert_eq!(cut_token("echo   two  spaces ").unwrap().rest, "  two  spaces ");
    }

    #[test]
    fn switches_are_told_from_parameters() {
        let split = |t: &str| split_switch(t, &['-']);
        let switch = |n: &str, v: Option<&str>| Some((n.to_string(), v.map(str::to_string)));
        assert_eq!(split("-delete"), switch("delete", None));
        assert_eq!(split("-filemask=*.txt|a=b"), switch("filemask", Some("*.txt|a=b")));
        assert_eq!(split("-speed:10"), switch("speed", Some("10")));
        assert_eq!(split("-rawsettings[2]"), switch("rawsettings", Some("2")));
        assert_eq!(split("-"), None);
        assert_eq!(split("-dash.txt"), None);
        assert_eq!(split("/home"), None);

        let mut args = CommandArgs::new(split_args("a -raw[1] X=1%2C2 b -on=off -- -delete"));
        assert_eq!(
            args.settings("raw").unwrap().unwrap(),
            [("X".to_string(), "1,2".to_string())]
        );
        assert_eq!(args.params(), ["a", "b", "-delete"]);
        assert_eq!(args.bool_switch("on", true).unwrap(), Some(false));
        assert!(args.check_unused().is_ok());
        assert!(!args.has("delete"));

        let mut args = CommandArgs::new(split_args("-raw X=1 secret"));
        let error = args.settings("raw").unwrap_err().to_string();
        assert!(error.contains("raw[n]") && !error.contains("secret"));
    }

    #[test]
    fn commands_are_found_by_name_alias_and_prefix() {
        let cmd = |name: &str| resolve_command(name).map(|c| c.cmd);
        for (name, expected) in [
            ("mget", Cmd::Get),
            ("recv", Cmd::Get),
            ("mput", Cmd::Put),
            ("send", Cmd::Put),
            ("rename", Cmd::Mv),
            ("symlink", Cmd::Ln),
            ("dir", Cmd::Ls),
            ("man", Cmd::Help),
            ("bye", Cmd::Exit),
            ("!", Cmd::Call),
            ("sync", Cmd::Synchronize),
            ("KEEP", Cmd::KeepUpToDate),
            ("rm", Cmd::Rm),
        ] {
            assert_eq!(cmd(name).unwrap(), expected, "{name}");
        }
        let error = cmd("op").unwrap_err().to_string();
        assert!(error.contains("open, option"), "{error}");
        assert!(cmd("nonsense").is_err());
        assert!(COMMANDS.windows(2).all(|w| w[0].name < w[1].name));
    }

    #[test]
    fn secrets_are_masked_in_commands() {
        let line = r#"open "sftp://joe:pa ss;x-proxypassword=p1@host/" -password=p2 -passphrase="p 3" -hostkey=* -rawsettings TunnelPasswordPlain=p4 Timeout=5"#;
        let masked = mask_command_secrets(line);
        assert_eq!(
            masked,
            r#"open sftp://joe:***@host/ -password=*** -passphrase=*** -hostkey=* -rawsettings TunnelPasswordPlain=*** Timeout=5"#
        );
        assert_eq!(mask_command_secrets("ope joe:pw@host"), "ope joe:***@host");
        assert_eq!(mask_command_secrets(r#"put "a b"  c"#), r#"put "a b"  c"#);
        assert!(!mask_command_secrets("sftp://joe:pw@host").contains("pw"));
    }

    // -- expansion -----------------------------------------------------------------------------

    #[test]
    fn expands_parameters_timestamps_and_variables() {
        let now = NaiveDate::from_ymd_opt(2026, 3, 1)
            .unwrap()
            .and_hms_milli_opt(4, 5, 6, 7)
            .unwrap();
        let params = ["one".to_string(), "two words".to_string()];
        let expand = |text: &str| expand_command(text, &params, now).unwrap();
        assert_eq!(expand(r#"put %1% "%2%" %3%"#), r#"put one "two words" %3%"#);
        assert_eq!(expand("a%TIMESTAMP%b"), "a20260301040506b");
        assert_eq!(expand("%TIMESTAMP#yyyy-mm-dd hh:mm:ss.zzz%"), "2026-03-01 04:05:06.007");
        assert_eq!(expand("%timestamp#yy'y'm_n%"), "26y3_5");
        assert_eq!(expand("%TIMESTAMP-1D#yyyymmdd%.log %TIMESTAMP+1Y#yyyy%"), "20260228.log 2027");
        assert_eq!(expand("%TIMESTAMP-yesterday#mmdd hhnn%"), "0228 0000");
        assert_eq!(expand("%TIMESTAMP-0YS#yyyymmddhh%"), "2026010100");
        assert_eq!(expand("%TIMESTAMP-bad#yyyy%"), "%TIMESTAMP-bad#yyyy%");
        assert!(expand_command("%TIMESTAMP#mmmm%", &[], now).is_err());

        std::env::set_var("RSCP_TEST_VAR", "value");
        assert_eq!(expand("50% %RSCP_TEST_VAR%%RSCP_NO_VAR%"), "50% value%RSCP_NO_VAR%");
        // Escapes of a URL are not taken for variables.
        assert_eq!(expand("sftp://a:p%40ss%41@h"), "sftp://a:p%40ss%41@h");
    }

    // -- masks ---------------------------------------------------------------------------------

    #[test]
    fn operation_masks_change_names() {
        for (name, mask, expected) in [
            ("index.html", "", "index.html"),
            ("index.html", "*.*", "index.html"),
            ("index.html", "about.*", "about.html"),
            ("index.html", "*.bak", "index.bak"),
            ("index.html", "about.htm", "about.htm"),
            ("index.html", "new", "new"),
            ("README", "*.txt", "README.txt"),
            (".profile", "*.bak", ".profile.bak"),
            ("a.tar.gz", "*.zip", "a.tar.zip"),
            ("abc.txt", "x??.*", "xbc.txt"),
        ] {
            assert_eq!(mask_file_name(name, mask), expected, "{name} {mask}");
        }
    }

    #[test]
    fn local_wildcards_follow_windows() {
        for (pattern, name, expected) in [
            ("*.*", "README", true),
            ("*.txt", "a.txt", true),
            ("*.txt", "a.txt.bak", false),
            ("read.*", "read", true),
            ("*.", "README", true),
            ("*.", "a.txt", false),
            ("a??.txt", "ab.txt", true),
            ("a?.txt", "abc.txt", false),
            ("a;*.txt", "b.txt", false),
        ] {
            assert_eq!(local_wildcard_match(pattern, name), expected, "{pattern} {name}");
        }
    }

    #[test]
    fn find_accepts_directory_and_mask_in_any_order() {
        let find = |params: &[&str]| {
            let params: Vec<String> = params.iter().map(|p| p.to_string()).collect();
            let mut mask = FileMask::default();
            let root = resolve_find_args(&params, false, "/default", &mut mask);
            (root, mask.raw)
        };
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(find(&["C:/Temp/logs", "*.txt"]), pair("C:/Temp/logs", "*.txt"));
        assert_eq!(find(&["*.log", r"D:\App\Data"]), pair(r"D:\App\Data", "*.log"));
        assert_eq!(find(&["sub/dir", "*.rs"]), pair("sub/dir", "*.rs"));
        assert_eq!(find(&["*.rs", "subdir"]), pair("subdir", "*.rs"));
        assert_eq!(find(&["*.rs"]), pair("/default", "*.rs"));
    }

    // -- open ----------------------------------------------------------------------------------

    #[test]
    fn open_switches_map_to_the_session() {
        let (cfg, _) = config("joe@example.com:2222/dir -password=pw -timeout=99 -sessionname=Prod").unwrap();
        assert_eq!(cfg.protocol, Protocol::Sftp);
        assert_eq!((cfg.host.as_str(), cfg.port), ("example.com", 2222));
        assert_eq!((cfg.username.as_str(), cfg.name.as_str()), ("joe", "Prod"));
        assert_eq!(cfg.timeout_secs, 99);
        assert_eq!(cfg.initial_remote_dir.as_deref(), Some("/dir"));
        assert!(matches!(&cfg.auth, AuthMethod::Password(p) if p == "pw"));

        let (cfg, unused) =
            config("sftp://joe:pw@h -username=ann -privatekey=C:\\k.ppk -passphrase=pp").unwrap();
        assert_eq!((cfg.username.as_str(), cfg.name.as_str()), ("ann", "ann@h"));
        assert!(unused);
        assert!(matches!(
            &cfg.auth,
            AuthMethod::PrivateKey { path, passphrase: Some(p) }
                if path == Path::new("C:\\k.ppk") && p == "pp"
        ));

        let (cfg, _) = config("ftp://joe:pw@h -explicit -passive=off").unwrap();
        assert_eq!((cfg.protocol, cfg.port), (Protocol::FtpsExplicit, 21));
        assert!(!cfg.ftp_passive);
        let (cfg, _) = config("ftp://h -implicit").unwrap();
        assert_eq!((cfg.protocol, cfg.port), (Protocol::FtpsImplicit, 990));
        let (cfg, _) = config("ftp://h:21 -implicit").unwrap();
        assert_eq!(cfg.port, 21);
        let (cfg, _) = config("ftpes://h -explicittls=off").unwrap();
        assert_eq!(cfg.protocol, Protocol::Ftp);

        let (cfg, _) = config(
            "h -rawsettings ProxyMethod=3 ProxyHost=proxy ProxyPort=8080 ProxyPassword=x%20y Compression=1 SendBuf=0",
        )
        .unwrap();
        assert!(cfg.ssh_compression);
        assert!(matches!(
            &cfg.proxy,
            ProxyConfig::HttpConnect { host, port: 8080, password: Some(p), .. } if host == "proxy" && p == "x y"
        ));
    }

    #[test]
    fn open_rejects_switches_it_cannot_follow() {
        for (line, name) in [
            ("h -bogus", "bogus"),
            ("h -newpassword=n3w", "newpassword"),
            ("h -clientcert=c.pfx", "clientcert"),
            ("ftp://h -privatekey=k", "privatekey"),
            ("h -implicit", "implicit"),
            ("h -passphrase=n3w", "passphrase"),
            ("h -timeout=abc", "timeout"),
            ("ftp://h -passive=maybe", "passive"),
            ("h -rawsettings Cipher=aes PasswordPlain=n3w", "Cipher"),
            ("h extra", "open"),
            ("h -password=a -password=b", "password"),
        ] {
            let error = config_error(line);
            assert!(error.contains(name), "{line}: {error}");
            assert!(!error.contains("n3w"), "{line}: {error}");
        }
    }

    #[test]
    fn host_key_switch_selects_the_verification() {
        let check = |line: &str| {
            let mut engine = new_engine();
            let (mut cfg, _) = engine.session_config(CommandArgs::new(split_args(line)))?;
            engine.host_key_verifier(&mut cfg)?;
            Ok::<_, CoreError>((cfg.expected_hostkey, cfg.accept_invalid_certs))
        };
        let (key, _) = check(r#"h "-hostkey=ssh-ed25519 255 ab-_cd=;ssh-rsa-xyz""#).unwrap();
        assert_eq!(key.as_deref(), Some("ssh-ed25519 SHA256:ab+/cd;ssh-rsa SHA256:xyz"));
        assert_eq!(check("h -hostkey=*").unwrap(), (None, false));
        assert_eq!(check("ftpes://h -certificate=*").unwrap(), (None, true));
        assert!(check("ftpes://h -certificate=aa:bb").is_err());
        assert!(check("ftp://h -hostkey=*").is_err());
        assert!(check("h -hostkey=00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff").is_err());

        let mut engine = new_engine();
        engine.forbid_storing_host_keys();
        let (mut cfg, _) = engine
            .session_config(CommandArgs::new(split_args("h -hostkey=acceptnew")))
            .unwrap();
        assert!(engine.host_key_verifier(&mut cfg).is_err());
    }

    #[test]
    fn open_finds_sites_by_name_and_folder() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::new_machine_default();
        let mut sites = SiteStore::load(dir.path().join("sites.json")).unwrap();
        let mut cfg = parse_session_url("sftp://joe@one.example.com").unwrap();
        cfg.name = "Site One".into();
        sites
            .upsert(SiteEntry::from_config(&cfg, "Work", &vault).unwrap())
            .unwrap();
        let mut engine = ScriptEngine::new(Arc::new(AcceptAllHostKeyVerifier), Some(sites), vault, None);
        let mut open = |target: &str| engine.resolve_target(target);
        assert_eq!(open("work/site one").unwrap().host, "one.example.com");
        assert_eq!(
            open("Site%20One/var/log").unwrap().initial_remote_dir.as_deref(),
            Some("/var/log")
        );
        assert!(open("Work").is_err());
        assert_eq!(open("other.example.com").unwrap().host, "other.example.com");
    }

    #[test]
    fn passwords_are_read_from_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pw.txt");
        std::fs::write(&file, "\u{feff}t0p\r\nsecond").unwrap();
        let line = format!("joe@h -password=\"{}\" -passwordsfromfiles", file.display());
        let (cfg, _) = config(&line).unwrap();
        assert!(matches!(&cfg.auth, AuthMethod::Password(p) if p == "t0p"));
        assert!(!config_error("joe@h -password=n3w -passwordsfromfiles").contains("n3w"));
    }

    // -- commands ------------------------------------------------------------------------------

    #[tokio::test]
    async fn mv_moves_all_sources_and_never_overwrites() {
        let (mut engine, fs, _dir) = connected();
        for name in ["a.txt", "b.txt", "c.log"] {
            fs.file(&format!("/home/{name}"), name);
        }
        fs.dir("/home/dir");
        fs.file("/home/dir/b.txt", "kept");

        engine.execute_line("mv a.txt c.log dir/").await.unwrap();
        assert_eq!(fs.data("/home/dir/a.txt").unwrap(), "a.txt");
        assert_eq!(fs.data("/home/dir/c.log").unwrap(), "c.log");

        assert!(engine.execute_line("mv b.txt dir/").await.is_err());
        assert_eq!(fs.data("/home/dir/b.txt").unwrap(), "kept");
        assert_eq!(fs.data("/home/b.txt").unwrap(), "b.txt");

        engine.execute_line("rename dir/*.txt /home/*.bak").await.unwrap();
        assert_eq!(fs.data("/home/a.bak").unwrap(), "a.txt");
        assert_eq!(fs.data("/home/b.bak").unwrap(), "kept");

        // Would store both files under one name.
        assert!(engine.execute_line("mv a.bak b.bak new").await.is_err());
        assert!(fs.data("/home/a.bak").is_some() && fs.data("/home/new").is_none());

        // SFTP renames in the directory of the source.
        engine.execute_line("mv dir/c.log d.log").await.unwrap();
        assert_eq!(fs.data("/home/dir/d.log").unwrap(), "c.log");
    }

    #[tokio::test]
    async fn cp_copies_by_mask_and_never_overwrites() {
        let (mut engine, fs, _dir) = connected();
        fs.file("/home/a.txt", "a");
        fs.file("/home/b.txt", "b");
        engine.execute_line("cp *.txt *.old").await.unwrap();
        assert_eq!(fs.data("/home/a.old").unwrap(), "a");
        assert_eq!(fs.data("/home/b.txt").unwrap(), "b");
        assert!(run_error(&mut engine, "cp a.txt b.txt").await.contains("exists"));
        assert_eq!(fs.data("/home/b.txt").unwrap(), "b");
    }

    #[tokio::test]
    async fn rm_deletes_only_selected_files() {
        let (mut engine, fs, _dir) = connected();
        fs.dir("/data");
        fs.file("/data/keep.txt", "keep");
        for name in ["a.log", "b.log", "c.txt", "file1.txt", "file[1].txt"] {
            fs.file(&format!("/home/{name}"), "x");
        }
        fs.dir("/home/sub");
        fs.link("/home/link", "/data");

        engine.execute_line("rm *.log").await.unwrap();
        assert!(!fs.paths().iter().any(|p| p.ends_with(".log")));
        assert!(fs.data("/home/c.txt").is_some());
        engine.execute_line("rm file[1].txt").await.unwrap();
        assert!(fs.data("/home/file1.txt").is_none() && fs.data("/home/file[1].txt").is_some());

        // Nothing is deleted when one of the files does not exist.
        assert!(engine.execute_line("rm c.txt missing.txt").await.is_err());
        assert!(fs.data("/home/c.txt").is_some());
        assert!(run_error(&mut engine, "rm -onlyfile sub").await.contains("not file"));

        for target in [".", "..", "/", "sub/..", "/data/."] {
            assert!(engine.execute_line(&format!("rm {target}")).await.is_err(), "{target}");
            assert!(engine.execute_line(&format!("rmdir {target}")).await.is_err(), "{target}");
        }
        assert!(engine.execute_line("rmdir link").await.is_err());
        engine.execute_line("rm link").await.unwrap();
        assert!(fs.data("/data/keep.txt").is_some());

        // Also hidden files, but neither `.` nor `..`.
        fs.file("/home/.hidden", "x");
        engine.execute_line("rm *").await.unwrap();
        assert_eq!(fs.paths(), ["/", "/data", "/data/keep.txt", "/home"]);
        assert!(run_error(&mut engine, "rm -foo x").await.contains("foo"));
    }

    #[tokio::test]
    async fn chmod_changes_all_listed_files() {
        let (mut engine, fs, _dir) = connected();
        for name in ["a.sh", "b.sh", "c.txt"] {
            fs.file(&format!("/home/{name}"), "x");
        }
        engine.execute_line("chmod 755 *.sh c.txt").await.unwrap();
        for name in ["a.sh", "b.sh", "c.txt"] {
            assert_eq!(fs.mode(&format!("/home/{name}")), 0o755, "{name}");
        }
        for mode in ["64", "888", "+77", "rwx"] {
            assert!(engine.execute_line(&format!("chmod {mode} a.sh")).await.is_err());
        }
        assert!(run_error(&mut engine, "chmod -R 755 a.sh").await.contains("'R'"));
        assert_eq!(fs.mode("/home/a.sh"), 0o755);
    }

    #[tokio::test]
    async fn mask_without_a_match_fails_only_when_asked_to() {
        let (mut engine, fs, _dir) = connected();
        let commands = [
            "rm *.none",
            "ls *.none",
            "lls *.none",
            "chmod 644 *.none",
            "mv *.none x/",
            "cp *.none x/",
            "get *.none",
            "put *.none",
            "synchronize remote",
        ];
        for command in commands {
            engine.execute_line(command).await.unwrap();
        }
        let message = "No file matching '*.none' found.";
        assert_eq!(engine.output_lines().iter().filter(|l| *l == message).count(), 8);
        engine.execute_line("option failonnomatch on").await.unwrap();
        for command in commands {
            assert!(engine.execute_line(command).await.is_err(), "{command}");
        }
        assert_eq!(fs.paths(), ["/", "/home"]);
    }

    #[tokio::test]
    async fn options_are_applied_or_rejected() {
        let (mut engine, _fs, _dir) = connected();
        engine
            .execute_script("option echo on\noption batch cont\noption confirm on\noption transfer auto\noption synchdelete on\noption exclude *.bak\noption failonnomatch on")
            .await
            .unwrap();
        assert!(engine.echo && engine.confirm && engine.synch_delete && engine.fail_on_no_match);
        assert_eq!(engine.batch_mode, BatchMode::Continue);
        assert_eq!(engine.transfer_options.mode, TransferMode::Automatic);
        assert_eq!(engine.transfer_options.mask.raw, "|*.bak");
        engine.execute_line("option include *.txt").await.unwrap();
        assert_eq!(engine.transfer_options.mask.raw, "*.txt");
        engine.execute_line("option include clear").await.unwrap();
        assert!(engine.transfer_options.mask.is_empty());
        engine.execute_line("ascii").await.unwrap();
        assert_eq!(engine.transfer_options.mode, TransferMode::Ascii);
        engine.execute_line("option").await.unwrap();

        for (line, name) in [
            ("option reconnecttime soon", "reconnecttime"),
            ("option bogus on", "bogus"),
            ("option batch maybe", "maybe"),
            ("option confirm o", "confirm"),
            ("option transfer text", "text"),
            ("option exclude a|b", "a|b"),
        ] {
            assert!(run_error(&mut engine, line).await.contains(name), "{line}");
        }
    }

    #[tokio::test]
    async fn batch_modes_decide_what_follows_an_error() {
        // The missing local file fails when its turn comes, the unknown command as a whole.
        for (mode, uploaded, echoed, ok) in [
            ("abort", false, false, false),
            ("on", false, true, false),
            ("off", false, true, false),
            ("continue", true, true, true),
        ] {
            let (mut engine, fs, dir) = connected();
            std::fs::write(dir.path().join("z.txt"), "z").unwrap();
            let script = format!("option batch {mode}\nput missing.txt z.txt ./\necho done");
            assert_eq!(engine.execute_script(&script).await.is_ok(), ok, "{mode}");
            assert_eq!(fs.data("/home/z.txt").is_some(), uploaded, "{mode}");
            assert_eq!(engine.output_lines().iter().any(|l| l == "done"), echoed, "{mode}");
        }
        let (mut engine, _fs, _dir) = connected();
        let script = "option batch continue\nnonsense\necho done";
        assert!(engine.execute_script(script).await.is_err());
        assert!(engine.output_lines().iter().any(|l| l == "done"));
    }

    #[tokio::test]
    async fn sessions_are_numbered_and_selected() {
        let (mut engine, _fs, _dir) = connected();
        let second = MemFs::new();
        second.dir("/second");
        engine.sessions.push(ScriptSession {
            name: "second".into(),
            fs: second,
            home: None,
        });
        engine.execute_line("session 2").await.unwrap();
        engine.execute_line("cd /second").await.unwrap();
        assert!(run_error(&mut engine, "cd").await.contains("home"));
        engine.execute_line("session").await.unwrap();
        assert!(engine.output_lines().iter().any(|l| l == "  1  test"));
        assert!(engine.execute_line("session 3").await.is_err());
        engine.execute_line("close").await.unwrap();
        assert_eq!(engine.output_lines().last().unwrap(), "Active session: [1] test");
        engine.execute_line("cd /").await.unwrap();
        engine.execute_line("cd").await.unwrap();
        assert_eq!(engine.output_lines().last().unwrap(), "/home");
        engine.execute_line("close 1").await.unwrap();
        assert!(engine.execute_line("close").await.is_err());
        assert!(engine.execute_line("pwd").await.is_err());
    }

    // -- transfers -----------------------------------------------------------------------------

    #[tokio::test]
    async fn get_stores_names_windows_cannot_have() {
        let (mut engine, fs, dir) = connected();
        fs.file("/home/app:1.log", "one");
        fs.file("/home/a?b.log", "two");
        engine.execute_line("get *.log").await.unwrap();
        assert_eq!(std::fs::read_to_string(dir.path().join("app_1.log")).unwrap(), "one");
        assert_eq!(std::fs::read_to_string(dir.path().join("a_b.log")).unwrap(), "two");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);

        // Both names would become the same.
        fs.file("/home/app_1.log", "three");
        assert!(engine.execute_line("get app*.log").await.is_err());
        assert_eq!(std::fs::read_to_string(dir.path().join("app_1.log")).unwrap(), "one");
    }

    #[tokio::test]
    async fn target_is_a_directory_only_with_a_slash() {
        let (mut engine, fs, dir) = connected();
        std::fs::write(dir.path().join("a.txt"), "a").unwrap();
        std::fs::write(dir.path().join("b.txt"), "b").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        fs.dir("/home/dir");

        engine.execute_line("put a.txt dir/").await.unwrap();
        engine.execute_line("put a.txt dir/new.*").await.unwrap();
        engine.execute_line("put a.txt b.txt dir/*.bak").await.unwrap();
        for name in ["a.txt", "new.txt", "a.bak", "b.bak"] {
            assert!(fs.data(&format!("/home/dir/{name}")).is_some(), "{name}");
        }
        assert!(run_error(&mut engine, "put a.txt dir").await.contains("slash"));
        assert!(run_error(&mut engine, "put a.txt b.txt one.txt").await.contains("slash"));
        assert!(fs.data("/home/one.txt").is_none());
        // The only match can be renamed.
        engine.execute_line("put a.* one.txt").await.unwrap();
        assert_eq!(fs.data("/home/one.txt").unwrap(), "a");

        engine.execute_line(r"get dir/a.txt sub\copy.txt").await.unwrap();
        assert!(dir.path().join("sub").join("copy.txt").is_file());
        assert!(run_error(&mut engine, "get dir/a.txt sub").await.contains("slash"));
        engine.execute_line("get dir renamed").await.unwrap();
        assert!(dir.path().join("renamed").join("new.txt").is_file());
    }

    #[tokio::test]
    async fn transfer_switches_are_followed() {
        let (mut engine, fs, dir) = connected();
        let local = |name: &str| dir.path().join(name);
        fs.file("/home/old.txt", "old");
        fs.file("/home/new.txt", "new");
        fs.file("/home/x.log", "log");

        engine.execute_line("get -latest *.txt").await.unwrap();
        assert!(local("new.txt").exists() && !local("old.txt").exists());
        engine.execute_line("get -filemask=*.log -delete new.txt x.log .\\").await.unwrap();
        assert!(local("x.log").exists() && fs.data("/home/x.log").is_none());
        assert!(fs.data("/home/new.txt").is_some());

        // Timestamps were preserved, so nothing is newer.
        std::fs::write(local("new.txt"), "changed").unwrap();
        engine.execute_line("get -neweronly new.txt").await.unwrap();
        assert_eq!(std::fs::read_to_string(local("new.txt")).unwrap(), "changed");
        engine.execute_line("get new.txt").await.unwrap();
        assert_eq!(std::fs::read_to_string(local("new.txt")).unwrap(), "new");

        std::fs::create_dir_all(local("tree").join("deep")).unwrap();
        std::fs::write(local("tree").join("deep").join("f"), "f").unwrap();
        engine.execute_line("put -permissions=640 tree").await.unwrap();
        assert_eq!(fs.mode("/home/tree/deep/f"), 0o640);
        assert_eq!(fs.mode("/home/tree/deep"), 0o750);

        engine.execute_line("put -delete tree /home/moved").await.unwrap();
        assert!(!local("tree").exists());
        assert_eq!(fs.data("/home/moved/deep/f").unwrap(), "f");

        for (switch, name) in [
            ("-append", "append"),
            ("-preservetime=all", "preservetime"),
            ("-bogus", "bogus"),
            ("-speed=fast", "speed"),
            ("-transfer=text", "text"),
            ("-resumesupport=maybe", "resumesupport"),
            ("-permissions=9", "9"),
            ("-filemask=*.txt>1X", "1X"),
            ("-rawtransfersettings[1] ClearArchive=1", "ClearArchive"),
        ] {
            let error = run_error(&mut engine, &format!("put {switch} x.log")).await;
            assert!(error.contains(name), "{switch}: {error}");
        }
        assert!(fs.data("/home/x.log").is_none());
    }

    #[tokio::test]
    async fn resume_completes_smaller_and_overwrites_other_files() {
        let (mut engine, fs, dir) = connected();
        std::fs::write(dir.path().join("a.txt"), "0123456789").unwrap();
        fs.file("/home/a.txt", "01234");
        engine.execute_line("put -resume a.txt").await.unwrap();
        assert_eq!(fs.data("/home/a.txt").unwrap(), "0123456789");
        fs.file("/home/a.txt", "abcdefghij");
        engine.execute_line("put -resume a.txt").await.unwrap();
        assert_eq!(fs.data("/home/a.txt").unwrap(), "0123456789");
    }

    #[tokio::test]
    async fn confirmation_protects_existing_files() {
        let (mut engine, fs, dir) = connected();
        std::fs::write(dir.path().join("a.txt"), "local").unwrap();
        fs.file("/home/a.txt", "remote");
        engine.execute_line("option confirm on").await.unwrap();
        assert!(run_error(&mut engine, "put a.txt").await.contains("option confirm off"));
        assert!(run_error(&mut engine, "get a.txt").await.contains("option confirm off"));
        assert_eq!(fs.data("/home/a.txt").unwrap(), "remote");
        assert_eq!(std::fs::read_to_string(dir.path().join("a.txt")).unwrap(), "local");
        engine.execute_line("option confirm off").await.unwrap();
        engine.execute_line("put a.txt").await.unwrap();
        assert_eq!(fs.data("/home/a.txt").unwrap(), "local");
    }

    // -- synchronization -----------------------------------------------------------------------

    #[tokio::test]
    async fn synchronize_requires_both_directories() {
        let (mut engine, fs, dir) = connected();
        fs.file("/home/a.txt", "a");
        std::fs::write(dir.path().join("b.txt"), "b").unwrap();
        for line in [
            "synchronize remote -delete typo /home",
            "synchronize local -delete . /typo",
            "synchronize local -delete . /home/a.txt",
            "keepuptodate -delete typo /home",
        ] {
            assert!(engine.execute_line(line).await.is_err(), "{line}");
        }
        assert!(fs.data("/home/a.txt").is_some() && dir.path().join("b.txt").exists());
    }

    #[tokio::test]
    async fn synchronize_switches_are_followed() {
        let (mut engine, fs, dir) = connected();
        let local = |name: &str| dir.path().join(name);
        std::fs::write(local("new.txt"), "new").unwrap();
        std::fs::write(local("same.txt"), "longer than remote").unwrap();
        fs.file("/home/same.txt", "short");
        fs.file("/home/orphan.txt", "orphan");

        engine.execute_line("synchronize -preview remote -delete").await.unwrap();
        let output = engine.take_output().join("\n");
        assert!(output.contains("New local file new.txt"), "{output}");
        assert!(output.contains("Orphan remote file orphan.txt"), "{output}");
        assert_eq!(fs.paths().len(), 4);

        engine.execute_line("synchronize remote -criteria=none -filemask=*.txt").await.unwrap();
        assert_eq!(fs.data("/home/new.txt").unwrap(), "new");
        assert_eq!(fs.data("/home/same.txt").unwrap(), "short");
        engine.execute_line("sync remote -criteria=time,size").await.unwrap();
        assert_eq!(fs.data("/home/same.txt").unwrap(), "longer than remote");
        assert!(fs.data("/home/orphan.txt").is_some());
        engine.execute_line("option synchdelete on").await.unwrap();
        engine.execute_line("synchronize remote").await.unwrap();
        assert!(fs.data("/home/orphan.txt").is_none());

        for (switch, name) in [
            ("-criteria=checksum", "checksum"),
            ("-criteria=bogus", "bogus"),
            ("-create", "create"),
            ("-resume", "resume"),
        ] {
            let error = run_error(&mut engine, &format!("synchronize remote {switch}")).await;
            assert!(error.contains(name), "{switch}: {error}");
        }
        assert!(engine.execute_line("synchronize sideways").await.is_err());
        assert!(engine.execute_line("synchronize remote a b c").await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn keep_up_to_date_uploads_until_it_is_stopped() {
        let (mut engine, fs, dir) = connected();
        let watch = engine.watch_interrupt();
        assert!(!watch.stop());
        let file = dir.path().join("watched.txt");
        let changes = tokio::spawn({
            let fs = fs.clone();
            async move {
                for attempt in 0..100 {
                    tokio::time::sleep(StdDuration::from_millis(200)).await;
                    std::fs::write(&file, format!("change {attempt}")).unwrap();
                    if fs.data("/home/watched.txt").is_some_and(|d| !d.is_empty()) {
                        break;
                    }
                }
                watch.stop()
            }
        });
        engine.execute_line("keepuptodate").await.unwrap();
        assert!(changes.await.unwrap());
        assert!(fs.data("/home/watched.txt").unwrap().starts_with("change"));
    }
}
