use crate::connector::{connect_session_with_known_hosts, VerifierPair};
use crate::url::{
    apply_raw_settings, can_be_logged, has_explicit_port, mask_session_url, normalize_fingerprint,
    parse_session_url, percent_decode, Credentials,
};
use crate::xmllog::XmlSessionLogger;
use chrono::{Datelike, Duration, Local, Months, NaiveDate, NaiveDateTime, NaiveTime, Timelike};
use rscp_core::{
    apply_dir_execute_bits, apply_filename_case, expand_local_path, find_remote_files, format_size,
    join_remote_path, normalize_remote_path, sanitize_windows_filename, AcceptAllHostKeyVerifier,
    AuthMethod, CertificatePins, ChecksumAlg, CoreError, CoreResult, EntryKind, FileErrorPolicy, FileMask,
    FilePermissions, FileTransferOutcome, FilenameCaseMode, FindOptions, FsCapabilities,
    HostKeyVerifier, ItemAction, ItemReport, KeepUpToDateWatcher, OverwriteChoice,
    OverwritePolicy, OverwritePromptFn, OverwriteQuery, Protocol, ProxyConfig,
    ReconnectingFileSystem, RecycleBin, RemainingTransfer, RemoteEntry, RemoteFileSystem,
    ResumeSupport, SessionConfig, SyncActionKind, SyncChecklistItem, SyncCriterion, SyncDirection, SyncEngine,
    SyncHooks, SyncOptions, SyncSummary, TimePrecision, TransferEngine, TransferHooks,
    TransferMode, TransferOptions, TransferProgress, TransferRest, TransferSummary, WatchLog,
};
use rscp_core::sync::{SyncOutcome, UndoneReason};
use rscp_storage::{
    import_filezilla_xml, KnownHostsStore, SiteEntry, SiteStore, StoreHostKeyVerifier, Vault,
    VerifyPolicy,
};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const AMBIGUOUS_SLASH: &str = "Selecting files using a path ending with slash is ambiguous. Remove the slash to select the folder. Append * mask to select all files in the folder.";

/// Raw site settings whose value is a password (`TSessionData::MaskPasswordInOptionParameter`).
/// Switches of `open` whose values can be logged. Another one can be a password with a wrong name.
const OPEN_SWITCHES: &[&str] = &[
    "username",
    "privatekey",
    "passwordsfromfiles",
    "hostkey",
    "certificate",
    "clientcert",
    "timeout",
    "passive",
    "implicit",
    "explicit",
    "explicittls",
    "explicitssl",
    "sessionname",
    "filezilla",
    "rawsettings",
];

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
/// - `On`: the failed command ends, the script goes on with the next one.
/// - `Off`: like `On`, but if there is somebody to ask, see [`ScriptEngine::set_error_prompt`], a
///   file that fails can be skipped or tried again.
/// - `Continue`: like `On`, and the command goes on with its other files after one that fails. As in
///   the original, that file is skipped, so the command succeeds all the same. The same applies to a
///   directory that cannot be created or listed, and to a link that cannot be created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchMode {
    On,
    Off,
    Abort,
    Continue,
}

/// Receives output lines as soon as they are produced. Names of files and outputs of commands that
/// are not UTF-8 are in them as [`rscp_core::decode_name`] has made them, and
/// [`rscp_core::encode_name`] gives their bytes back.
pub type OutputSink = Arc<dyn Fn(&str) + Send + Sync>;

/// What to do after a file has failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorChoice {
    Retry,
    Skip,
    /// Like `Skip`, also for all other files of the command.
    SkipAll,
    /// End the command.
    Abort,
}

/// Asks the user what to do. The error it gets has been printed already.
pub type ErrorPromptFn =
    Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = ErrorChoice> + Send>> + Send + Sync>;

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
    command("open", Cmd::Open, 0, None, true, "open <site>|<url> [-username=] [-password=] [-privatekey=] [-passphrase=] [-passwordsfromfiles] [-hostkey=<fingerprint>|*|acceptnew] [-certificate=<fingerprint>|*] [-timeout=<sec>] [-passive=on|off] [-implicit] [-explicit] [-sessionname=] [-filezilla] [-rawsettings setting=value ...]"),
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

/// Whether there is another parameter besides switches and settings.
fn has_parameter(mut rest: &str) -> bool {
    while let Some(token) = cut_token(rest) {
        let text = token.value.as_str();
        if split_switch(text, &['-']).is_none() && (text.contains("://") || !text.contains('=')) {
            return true;
        }
        rest = token.rest;
    }
    false
}

fn is_secret_switch(name: &str) -> bool {
    ["password", "newpassword", "passphrase"].iter().any(|s| s.eq_ignore_ascii_case(name))
}

/// Replaces passwords of a script command by `***`, so that it can be logged. That includes wrong
/// commands: what is no command can be a misspelled `open`.
pub fn mask_command_secrets(line: &str) -> String {
    let Some(name) = cut_token(line) else {
        return line.to_string();
    };
    let is_open = match resolve_command(&name.value) {
        Ok(command) => command.cmd == Cmd::Open,
        Err(_) => !name.value.starts_with(['#', ';']),
    };
    if !is_open && !line.contains("://") {
        return line.to_string();
    }
    let mut out = mask_session_url(name.raw);
    let mut rest = name.rest;
    let mut raw_settings = false;
    let mut target_seen = false;
    // After a password, or true after `-password` without one.
    let mut after_secret = None;
    while let Some(token) = cut_token(rest) {
        // One with spaces and without quotes goes on up to the last parameter.
        let is_secret_value =
            after_secret.take().is_some_and(|is_missing| is_missing || has_parameter(token.rest));
        let text = token.value.as_str();
        let has_login = text.contains("://") && text.contains('@');
        let setting = text.split_once('=').map(|(name, _)| name);
        let url = mask_session_url(text);
        let url = (url != text).then(|| quote_arg(&url));
        // Those of the command line can begin with a slash.
        let switch = split_switch(text, &['-']).or_else(|| {
            split_switch(text, &['/'])
                .filter(|(name, value)| value.is_some() && is_secret_switch(name))
        });
        let masked = if !is_open {
            url.filter(|_| has_login)
        } else if let Some((switch, value)) = switch {
            let name = switch.trim_start_matches('-');
            let is = |known: &str| name.eq_ignore_ascii_case(known);
            raw_settings = is("rawsettings");
            after_secret =
                is_secret_switch(name).then(|| value.as_deref().is_none_or(str::is_empty));
            let is_secret = value.is_some_and(|value| {
                !OPEN_SWITCHES.iter().any(|known| is(known))
                    // The key itself instead of a file name.
                    || (is("privatekey") && value.starts_with('@'))
                    // A setting instead of the number of settings.
                    || (raw_settings && value.contains('='))
            });
            if is_secret {
                Some(format!("{}{switch}=***", &text[..1]))
            } else {
                url.filter(|_| has_login)
            }
        } else if is_secret_value && !text.contains("://") {
            after_secret = Some(false);
            Some("***".to_string())
        } else if let Some(name) =
            setting.filter(|name| SECRET_RAW_SETTINGS.iter().any(|s| s.eq_ignore_ascii_case(name)))
        {
            Some(format!("{name}=***"))
        } else if raw_settings
            && setting.is_some_and(|name| name.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            match setting.filter(|name| !can_be_logged(name)) {
                // It can be a password with a wrong name.
                Some(name) => Some(format!("{name}=***")),
                // Not only passwords have a colon before them, but also paths and fingerprints.
                None => url.filter(|_| text.contains('@')),
            }
        } else if target_seen {
            // Only one parameter is allowed. This can be the rest of a password with a space.
            Some("***".to_string())
        } else {
            target_seen = true;
            url
        };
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
    Ok(rscp_core::expand_environment(&out))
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

/// Full path for messages and for the XML log. As it was given if the server does not tell the
/// current directory.
async fn full_remote_path(fs: &dyn RemoteFileSystem, path: &str) -> String {
    let is_local = fs.protocol() == Protocol::Local;
    match fs.pwd().await {
        Ok(cwd) if is_local => absolute_remote(&cwd, path, is_local),
        Ok(cwd) => normalize_remote_path(&absolute_remote(&cwd, path, is_local)),
        Err(_) => path.to_string(),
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
    /// Directory for `cd` without parameters. The server is asked for it when it is not known.
    home: Option<String>,
    /// Where deleted files go to, `None` when they are deleted for good.
    delete_bin: Option<RecycleBin>,
    /// Where the old versions of overwritten files go to.
    overwrite_bin: Option<RecycleBin>,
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

/// What all files of one `get` or `put` have in common.
struct TransferCommand {
    fs: Arc<dyn RemoteFileSystem>,
    opts: TransferOptions,
    flags: TransferFlags,
    rules: OverwriteRules,
}

/// New directories of an upload that have not got their permissions yet.
#[derive(Default)]
struct NewDirs {
    paths: Vec<String>,
    /// All files are uploaded, so that nothing else is left to do.
    files_done: bool,
}

impl NewDirs {
    fn add(&mut self, dirs: Vec<String>) {
        let known: HashSet<String> = self.paths.iter().cloned().collect();
        self.paths.extend(dirs.into_iter().filter(|dir| !known.contains(dir)));
    }

    /// Sets the permissions and returns the directories where it was refused.
    async fn chmod(
        &mut self,
        fs: &dyn RemoteFileSystem,
        mode: u32,
        opts: &TransferOptions,
        on_file_error: FileErrorPolicy,
    ) -> CoreResult<Vec<(String, String)>> {
        let refused = chmod_directories(fs, &self.paths, mode, opts, on_file_error).await?;
        self.paths = refused.iter().map(|(dir, _)| dir.clone()).collect();
        Ok(refused)
    }
}

/// One attempt to transfer a file or directory.
struct Attempt<'a> {
    command: &'a TransferCommand,
    hooks: TransferHooks,
    /// What the attempt before has left, `None` to do all.
    remaining: Option<RemainingTransfer>,
    /// Those of the attempts before are kept there.
    new_dirs: &'a mut NewDirs,
    progress_tx: &'a mpsc::UnboundedSender<TransferProgress>,
}

/// A parameter of `get` or `put`, or one of the files it stands for.
enum TransferItem<'a> {
    Upload { local: &'a Path, remote: &'a str },
    Download { item: &'a RemoteItem, local: &'a Path },
}

impl TransferItem<'_> {
    fn paths(&self) -> (String, String) {
        match self {
            Self::Upload { local, remote } => {
                (local.to_string_lossy().into_owned(), remote.to_string())
            }
            Self::Download { item, local } => {
                (item.path.clone(), local.to_string_lossy().into_owned())
            }
        }
    }

    fn action(&self) -> ItemAction {
        match self {
            Self::Upload { .. } => ItemAction::Upload,
            Self::Download { .. } => ItemAction::Download,
        }
    }

    async fn transfer(&self, attempt: Attempt<'_>) -> CoreResult<Option<TransferSummary>> {
        match self {
            Self::Upload { local, remote } => upload_item(attempt, local, remote).await,
            Self::Download { item, local } => download_item(attempt, item, local).await,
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
    /// Why the saved sites are not known.
    unreadable_sites: Option<String>,
    vault: Vault,
    xml_log: XmlSessionLogger,
    output_lines: Vec<String>,
    output_sink: Option<OutputSink>,
    overwrite_prompt: Option<OverwritePromptFn>,
    error_prompt: Option<ErrorPromptFn>,
    watch: WatchInterrupt,
    exited: bool,

    // For one command:
    /// Files that were skipped after an error, and the errors. These were printed.
    failed: Vec<(String, String)>,
    /// Number of files transferred.
    transferred: u64,
    /// The user does not want to be asked about other files.
    skip_all: bool,
    /// The error the command ends with was printed.
    error_printed: bool,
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
            unreadable_sites: None,
            vault,
            xml_log: XmlSessionLogger::new(xml_log_path),
            output_lines: Vec::new(),
            output_sink: None,
            overwrite_prompt: None,
            error_prompt: None,
            watch: WatchInterrupt::default(),
            exited: false,
            failed: Vec::new(),
            transferred: 0,
            skip_all: false,
            error_printed: false,
        }
    }

    /// Store that the verifier compares host keys with. A server with several keys is asked for one
    /// of those stored here, and `-hostkey=acceptnew` saves new keys to it, or to the default one
    /// when not set.
    pub fn set_known_hosts(&mut self, store: Arc<KnownHostsStore>) {
        self.known_hosts = Some(store);
    }

    /// Without a persistent configuration, `-hostkey=acceptnew` is an error like in WinSCP,
    /// because the key could not be verified the next time.
    pub fn forbid_storing_host_keys(&mut self) {
        self.can_store_host_keys = false;
    }

    /// The saved sites could not be loaded. Opening anything that can be one of them is an error
    /// then, with this reason, because its name must not be taken for the name of a server.
    pub fn set_unreadable_sites(&mut self, reason: String) {
        self.unreadable_sites = Some(reason);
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

    /// Asks the user what to do after a file has failed while `option batch` is off. Without it the
    /// command ends.
    pub fn set_error_prompt(&mut self, prompt: ErrorPromptFn) {
        self.error_prompt = Some(prompt);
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

    pub async fn open_target(&mut self, target: &str) -> CoreResult<()> {
        self.open_with_switches(vec![target.to_string()]).await
    }

    /// Opens a session by the parameters and switches of the `open` command.
    pub async fn open_with_switches(&mut self, args: Vec<String>) -> CoreResult<()> {
        let res = self.cmd_open(CommandArgs::new(args)).await;
        if let Err(e) = &res {
            self.xml_log.record_failure(&e.to_string());
        }
        res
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
                let message = match &e {
                    CoreError::SomeFilesFailed { failed, .. } => describe_failed_count(failed),
                    e => e.to_string(),
                };
                if !self.error_printed {
                    self.print(format!("Error: {message}"));
                }
                self.xml_log.record_failure(&message);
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

    /// Runs one command. When it went on after files that have failed, these were printed. In the
    /// batch mode `continue` their number is printed as well and the command succeeds, otherwise
    /// the result is [`CoreError::SomeFilesFailed`].
    pub async fn execute_line(&mut self, line: &str) -> CoreResult<()> {
        self.failed.clear();
        self.transferred = 0;
        self.skip_all = false;
        self.error_printed = false;
        let res = self.execute_command(line).await;
        match res.and_then(|()| self.check_failed()) {
            Err(CoreError::SomeFilesFailed { failed, .. })
                if self.batch_mode == BatchMode::Continue =>
            {
                self.print(format!("Error: {}", describe_failed_count(&failed)));
                Ok(())
            }
            res => res,
        }
    }

    /// Ends a command that went on after files that have failed.
    fn check_failed(&mut self) -> CoreResult<()> {
        if self.failed.is_empty() {
            return Ok(());
        }
        Err(CoreError::SomeFilesFailed {
            transferred: self.transferred,
            failed: std::mem::take(&mut self.failed),
        })
    }

    async fn execute_command(&mut self, line: &str) -> CoreResult<()> {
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
                self.xml_log.record_cwd(&cwd);
                self.print(cwd);
                Ok(())
            }
            Cmd::Cd => self.cmd_cd(params.first()).await,
            Cmd::Ls => self.cmd_ls(params.first()).await,
            Cmd::Mkdir => self.cmd_mkdir(&params[0]).await,
            Cmd::Rm => self.cmd_rm(args).await,
            Cmd::Rmdir => self.cmd_rmdir(&params).await,
            Cmd::Mv => self.cmd_move_or_copy(&params, false).await,
            Cmd::Cp => self.cmd_move_or_copy(&params, true).await,
            Cmd::Chmod => self.cmd_chmod(&params).await,
            Cmd::Ln => self.cmd_ln(&params[0], &params[1]).await,
            Cmd::Stat => self.cmd_stat(&params[0]).await,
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

    fn active_session(&self) -> Option<&ScriptSession> {
        self.sessions.get(self.active?)
    }

    fn delete_bin(&self) -> Option<RecycleBin> {
        self.active_session()?.delete_bin.clone()
    }

    fn overwrite_bin(&self) -> Option<RecycleBin> {
        self.active_session()?.overwrite_bin.clone()
    }

    /// The bin of the session, which comparisons leave out whatever is moved there.
    fn any_bin(&self) -> Option<RecycleBin> {
        self.delete_bin().or_else(|| self.overwrite_bin())
    }

    /// Deletes a file, or a directory with all that is in it: to the recycle bin of the session if
    /// it has one, unless the path is in there already. The bin itself is not deleted.
    async fn delete_remote(
        &mut self,
        fs: &dyn RemoteFileSystem,
        path: &str,
        is_dir: bool,
    ) -> CoreResult<()> {
        if let Some(bin) = self.delete_bin() {
            match bin.is_exempt(fs, path).await {
                Ok(false) => {
                    let res = bin.take(fs, path).await;
                    let error = failure_text(path, &res);
                    let target = res.as_deref().unwrap_or(bin.dir());
                    self.xml_log.record_move("mv", path, target, error.as_deref());
                    return res.map(drop);
                }
                Ok(true) => {}
                Err(e) => {
                    let res: CoreResult<()> = Err(e);
                    let error = failure_text(path, &res);
                    self.xml_log.record_rm(path, is_dir, error.as_deref());
                    return res;
                }
            }
        }
        let res = if is_dir {
            fs.remove_dir(path, true).await
        } else {
            fs.remove_file(path).await
        };
        let error = failure_text(path, &res);
        self.xml_log.record_rm(path, is_dir, error.as_deref());
        res
    }

    /// Whether a command goes on with its other files when one fails. If the user is asked, then
    /// for a directory only after the rest of it is done.
    fn file_error_policy(&self) -> FileErrorPolicy {
        match self.batch_mode {
            BatchMode::Continue => FileErrorPolicy::GoOn,
            BatchMode::Off if self.error_prompt.is_some() => FileErrorPolicy::GoOn,
            _ => FileErrorPolicy::Stop,
        }
    }

    async fn ask_after_error(&mut self, message: String) -> ErrorChoice {
        let asks = self.batch_mode == BatchMode::Off && !self.skip_all;
        let Some(prompt) = self.error_prompt.clone().filter(|_| asks) else {
            return ErrorChoice::Skip;
        };
        let choice = prompt(message).await;
        self.skip_all = choice == ErrorChoice::SkipAll;
        choice
    }

    /// Handles a file that failed. Returns whether to try it again, `false` when it is skipped. An
    /// error ends the command.
    async fn file_failed(&mut self, path: &str, error: CoreError) -> CoreResult<bool> {
        if self.file_error_policy() == FileErrorPolicy::Stop || error.ends_transfer() {
            return Err(error.about(path));
        }
        let message = describe_failure(path, &error.to_string());
        self.print(format!("Error: {message}"));
        match self.ask_after_error(message).await {
            ErrorChoice::Retry => Ok(true),
            ErrorChoice::Skip | ErrorChoice::SkipAll => {
                self.failed.push((path.to_string(), error.to_string()));
                Ok(false)
            }
            ErrorChoice::Abort => {
                self.error_printed = true;
                Err(error.about(path))
            }
        }
    }

    /// Prints `message` or handles the error. `false` when the file is to be tried again.
    async fn is_done(&mut self, path: &str, message: &str, res: CoreResult<()>) -> CoreResult<bool> {
        if res.is_ok() {
            self.print(message);
        }
        self.is_handled(path, res).await
    }

    /// Handles the error if there is one. `false` when it is to be tried again.
    async fn is_handled(&mut self, path: &str, res: CoreResult<()>) -> CoreResult<bool> {
        match res {
            Ok(()) => Ok(true),
            // The server can do it with no file at all, so the whole command fails.
            Err(e @ CoreError::UnsupportedCapability(_)) => Err(e),
            Err(e) => self.file_failed(path, e).await.map(|again| !again),
        }
    }

    /// Like [`Self::file_failed`] for some of the files in `dir`, when the rest is done.
    async fn files_failed(&mut self, dir: &str, failed: Vec<(String, String)>) -> CoreResult<bool> {
        for (path, reason) in &failed {
            self.print(format!("Error: {}", describe_failure(path, reason)));
        }
        let message = format!("{} item(s) in '{dir}' failed", failed.len());
        let choice = self.ask_after_error(message).await;
        if choice == ErrorChoice::Retry {
            return Ok(true);
        }
        self.failed.extend(failed);
        if choice == ErrorChoice::Abort {
            self.check_failed()?;
        }
        Ok(false)
    }

    /// Waits for a transfer. Meanwhile it prints and records what is done, and prints when the
    /// connection is lost and when it works again. The caller tells about `whole` itself. Returns
    /// also the reports of what has failed.
    async fn with_messages<T>(
        &mut self,
        mut progress: mpsc::UnboundedReceiver<TransferProgress>,
        mut reports: mpsc::UnboundedReceiver<ItemReport>,
        whole: Option<&str>,
        transfer: impl Future<Output = T>,
    ) -> (T, Vec<ItemReport>) {
        tokio::pin!(transfer);
        let mut lost = false;
        let mut failed = Vec::new();
        let result = loop {
            tokio::select! {
                biased;
                Some(progress) = progress.recv() => self.print_connection(&progress, &mut lost),
                Some(report) = reports.recv() => failed.extend(self.item_done(report, whole)),
                result = &mut transfer => break result,
            }
        };
        while let Ok(progress) = progress.try_recv() {
            self.print_connection(&progress, &mut lost);
        }
        while let Ok(report) = reports.try_recv() {
            failed.extend(self.item_done(report, whole));
        }
        (result, failed)
    }

    /// Returns the report if it is about a failure.
    fn item_done(&mut self, report: ItemReport, whole: Option<&str>) -> Option<ItemReport> {
        let Some(line) = describe_item(&report) else {
            return Some(report);
        };
        self.xml_log.record_item(&report);
        // A transfer deletes only what it has moved.
        let is_moved = whole.is_some() && report.action == ItemAction::DeleteRemote;
        if !is_moved && whole != Some(report.path.as_str()) {
            self.print(line);
        }
        None
    }

    fn print_connection(&mut self, progress: &TransferProgress, lost: &mut bool) {
        match &progress.reconnecting {
            Some(reason) if !*lost => {
                self.print(format!(
                    "Connection lost while transferring '{}': {reason}. Reconnecting...",
                    progress.source
                ));
                *lost = true;
            }
            None if *lost => {
                self.print(format!(
                    "Connection restored, going on with '{}'.",
                    progress.source
                ));
                *lost = false;
            }
            _ => {}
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
    /// directory after its name), or `[user[:password]@]host[:port][/path]` for SFTP. The vault is
    /// not opened for secrets of a site that are `given`. Also tells whether the remote directory has
    /// to exist, which is not so for the one saved in a site.
    fn resolve_target(
        &mut self,
        target: &str,
        given: &Credentials,
    ) -> CoreResult<(SessionConfig, bool)> {
        if target.contains("://") {
            return Ok((parse_session_url(target)?, true));
        }
        if let Some(reason) = &self.unreadable_sites {
            return Err(invalid(format!(
                "'{}' may be a saved site, but the saved sites could not be loaded: {reason}",
                mask_session_url(target)
            )));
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
                let (cfg, locked) = site.to_session_config_partial(&Vault::new_locked());
                let mut with_given = cfg.clone();
                given.clone().apply(&mut with_given)?;
                let mut cfg = if !locked.missing_in(&cfg).is_empty()
                    && locked.missing_in(&with_given).is_empty()
                {
                    cfg
                } else {
                    site.to_session_config(&self.vault)
                        .map_err(|e| CoreError::AuthFailed(e.to_string()))?
                };
                let has_dir = !remote_dir.is_empty() && remote_dir != "/";
                if has_dir {
                    cfg.initial_remote_dir = Some(remote_dir.to_string());
                }
                return Ok((cfg, has_dir));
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
        Ok((cfg, true))
    }

    fn filezilla_site(name: &str) -> CoreResult<SessionConfig> {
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
        // The passwords are encrypted only until they are read below. That must not need the vault of
        // the sites, which can be locked by the Master Password.
        let key = format!("{}{}", Uuid::new_v4(), Uuid::new_v4());
        let vault = Vault::from_master_password(key);
        import_filezilla_xml(&xml, &vault)
            .map_err(|e| invalid(e.to_string()))?
            .iter()
            .find(|site| {
                site.name.eq_ignore_ascii_case(name)
                    || format!("{}/{}", site.folder, site.name).eq_ignore_ascii_case(name)
            })
            .ok_or_else(|| {
                let name = mask_session_url(name);
                invalid(format!("FileZilla site \"{name}\" was not found."))
            })?
            .to_session_config(&vault)
            .map_err(|e| CoreError::AuthFailed(e.to_string()))
    }

    /// Session configuration by the parameters and switches of `open`, and whether its remote
    /// directory has to exist. Every switch is followed or is an error.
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
        let (mut cfg, needs_dir) = if args.has("filezilla") {
            (Self::filezilla_site(target)?, false)
        } else {
            self.resolve_target(target, &credentials)?
        };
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
        Ok((cfg, needs_dir))
    }

    async fn cmd_open(&mut self, args: CommandArgs) -> CoreResult<()> {
        let (mut cfg, needs_dir) = self.session_config(args)?;
        let verifier = self.host_key_verifier(&mut cfg)?;
        // The key given for the server says nothing about the host that its tunnel goes through.
        let has_tunnel = cfg.ssh_tunnel.as_ref().is_some_and(|tunnel| tunnel.enabled);
        let known_hosts = self
            .known_hosts
            .clone()
            .filter(|_| cfg.expected_hostkey.is_none() || has_tunnel);
        let fs = connect_session_with_known_hosts(&cfg, verifier, known_hosts).await?;
        self.xml_log.set_session_name(&cfg.name);

        let home = match self.enter_initial_dir(fs.as_ref(), &cfg, needs_dir).await {
            Ok(home) => home,
            Err(e) => {
                let _ = fs.close().await;
                return Err(e);
            }
        };
        self.sessions.push(ScriptSession {
            name: cfg.name.clone(),
            fs,
            home,
            delete_bin: RecycleBin::for_deleted(&cfg),
            overwrite_bin: RecycleBin::for_overwritten(&cfg),
        });
        self.active = Some(self.sessions.len() - 1);
        self.print_active_session();
        match &cfg.initial_local_dir {
            Some(dir) if !dir.as_os_str().is_empty() => {
                self.change_local_dir(&expand_local_path(dir).to_string_lossy())
            }
            _ => Ok(()),
        }
    }

    /// Checks the remote directory of a session just connected, which not every protocol does
    /// itself. One that does not have to exist is left for the home directory, as in the original.
    /// Returns the home directory if it is known then.
    async fn enter_initial_dir(
        &mut self,
        fs: &dyn RemoteFileSystem,
        cfg: &SessionConfig,
        needs_dir: bool,
    ) -> CoreResult<Option<String>> {
        let dir = cfg.initial_remote_dir.as_deref().map(str::trim).unwrap_or_default();
        if dir.is_empty() || cfg.protocol == Protocol::Local {
            return Ok(fs.pwd().await.ok());
        }
        let entered = match cfg.protocol {
            // The server has entered it already.
            protocol if is_ftp(protocol) => Ok(()),
            // Its `cd` does not ask the server.
            Protocol::S3 => match fs.stat(".").await {
                Ok(entry) if !entry.is_dir() => {
                    Err(CoreError::InvalidPath(format!("Not a directory: {}", entry.full_path)))
                }
                // The account can be one that may only write.
                Err(CoreError::PermissionDenied(_)) => Ok(()),
                // The answer is about an object. Whether there is a directory, only a list can tell.
                Err(missing @ CoreError::NotFound(_)) => match fs.list_dir(".").await {
                    Err(CoreError::PermissionDenied(_)) => Ok(()),
                    Err(lost @ CoreError::ConnectionLost(_)) => Err(lost),
                    _ => Err(missing),
                },
                res => res.map(drop),
            },
            _ => fs.cd(".").await.map(drop),
        };
        let error = match entered {
            Ok(()) => return Ok(None),
            Err(lost @ CoreError::ConnectionLost(_)) => return Err(lost),
            Err(e) => e,
        };
        // A directory of S3 is not created by a command, so whatever the script stores next would
        // get to the home directory without an error. That needs a directory that is missing.
        let is_missing = matches!(error, CoreError::NotFound(_) | CoreError::InvalidPath(_));
        let leaves = !needs_dir && (cfg.protocol != Protocol::S3 || is_missing);
        let home = if leaves { fs.home_dir().await? } else { None };
        let Some(home) = home else {
            return Err(CoreError::InvalidPath(format!("Cannot open the directory '{dir}': {error}")));
        };
        let home = fs.cd(&home).await?;
        self.print(format!(
            "Warning: The directory '{dir}' of the site cannot be opened, staying in the home directory '{home}'. {error}"
        ));
        Ok(Some(home))
    }

    /// Turns the host key policy of `cfg` into a verifier. Only fingerprints stay in `cfg`, of an SSH
    /// host key or of a TLS certificate. The user is asked for passwords whatever the policy is.
    fn host_key_verifier(&mut self, cfg: &mut SessionConfig) -> CoreResult<Arc<dyn HostKeyVerifier>> {
        let Some(spec) = cfg.expected_hostkey.take().filter(|s| !s.trim().is_empty()) else {
            return Ok(self.verifier.clone());
        };
        let accept_any = spec.split(';').any(|key| key.trim() == "*");
        if accept_any {
            self.print("Warning: any host key or certificate is accepted, the identity of the server is not verified.");
        }
        match cfg.protocol {
            Protocol::Sftp | Protocol::Scp if accept_any => Ok(Arc::new(VerifierPair {
                keys: Arc::new(AcceptAllHostKeyVerifier),
                user: self.verifier.clone(),
            })),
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
                Ok(Arc::new(VerifierPair {
                    keys: Arc::new(StoreHostKeyVerifier::new(store, VerifyPolicy::AcceptNew, None)),
                    user: self.verifier.clone(),
                }))
            }
            Protocol::Ftp | Protocol::WebDav | Protocol::Local => Err(invalid(format!(
                "Host key or certificate (-hostkey, -certificate) cannot be verified with {}",
                cfg.protocol
            ))),
            _ if accept_any => {
                cfg.accept_invalid_certs = true;
                Ok(self.verifier.clone())
            }
            Protocol::S3 if is_plain_http(cfg) => {
                Err(invalid("A certificate (-certificate, -hostkey) cannot be verified without TLS"))
            }
            Protocol::FtpsExplicit | Protocol::FtpsImplicit | Protocol::WebDavs | Protocol::S3 => {
                CertificatePins::parse(&spec)?;
                cfg.expected_hostkey = Some(spec);
                // Otherwise the fingerprint would not matter.
                cfg.accept_invalid_certs = false;
                Ok(self.verifier.clone())
            }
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
            let entries = loop {
                let error = match fs.list_dir(&dir).await {
                    Ok(entries) => break Some(entries),
                    Err(e) => e,
                };
                let message = describe_failure(&dir, &error.to_string());
                if !self.file_failed(&dir, error).await? {
                    // The command goes on, so it does not tell it itself.
                    self.xml_log.record_failure(&message);
                    break None;
                }
            };
            let Some(entries) = entries else {
                self.no_match(mask, None)?;
                continue;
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
                let known = self.active.and_then(|index| self.sessions[index].home.clone());
                let home = match known {
                    Some(home) => Some(home),
                    None => fs.home_dir().await?,
                };
                let home = home.ok_or_else(|| {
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
        let path = full_remote_path(fs.as_ref(), dir).await;
        let mut entries = loop {
            let res = match fs.list_dir(dir).await {
                Ok(entries) => break entries,
                Err(e) => Err(e),
            };
            if let Some(error) = failure_text(&path, &res) {
                self.xml_log.record_ls(&path, Err(&error));
            }
            if self.is_handled(&path, res).await? {
                return Ok(());
            }
        };
        if !mask.is_empty() {
            let name_mask = parse_mask(mask)?;
            entries.retain(|entry| entry_matches(&name_mask, entry));
        }
        self.xml_log.record_ls(&path, Ok(&entries));
        if entries.is_empty() && !mask.is_empty() {
            return self.no_match(mask, None);
        }
        for entry in &entries {
            self.print(listing_line(entry, has_unix_listing(fs.protocol())));
        }
        Ok(())
    }

    /// As in the original, its error is never skipped.
    async fn cmd_stat(&mut self, path: &str) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let full_path = full_remote_path(fs.as_ref(), path).await;
        let path = strip_remote_slash(path, fs.protocol() == Protocol::Local);
        let entry = match fs.lstat(path).await {
            Ok(entry) => entry,
            Err(e) => {
                let e = e.about(&full_path);
                self.xml_log.record_stat(&full_path, Err(&e.to_string()));
                return Err(e);
            }
        };
        self.xml_log.record_stat(&full_path, Ok(&entry));
        self.print(listing_line(&entry, has_unix_listing(fs.protocol())));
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

    async fn cmd_mkdir(&mut self, path: &str) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let full_path = full_remote_path(fs.as_ref(), path).await;
        loop {
            let res = fs.mkdir(path).await;
            let error = failure_text(&full_path, &res);
            self.xml_log.record_op("mkdir", &full_path, res.is_ok(), error.as_deref());
            if self.is_handled(&full_path, res).await? {
                return Ok(());
            }
        }
    }

    async fn cmd_ln(&mut self, target: &str, link: &str) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let full_path = full_remote_path(fs.as_ref(), link).await;
        loop {
            let res = fs.symlink(target, link).await;
            let error = failure_text(&full_path, &res);
            if self.is_handled(&full_path, res).await? {
                // The XML log has nothing for links, and the command does not tell it itself.
                if let Some(error) = error {
                    self.xml_log.record_failure(&error);
                }
                return Ok(());
            }
        }
    }

    async fn cmd_call(&mut self, command: &str) -> CoreResult<()> {
        let command = command.trim();
        let fs = self.require_fs()?;
        let cwd = fs.pwd().await.unwrap_or_default();
        let out = match fs.exec(command).await {
            Ok(o) => o,
            Err(e) => {
                self.xml_log.record_call_details(command, &cwd, Err(&e.to_string()));
                return Err(e);
            }
        };
        self.xml_log.record_call_details(command, &cwd, Ok(&out));
        for text in [&out.stdout, &out.stderr] {
            if !text.is_empty() {
                self.print(text.trim_end());
            }
        }
        match out.exit_code {
            Some(code) if code != 0 => Err(CoreError::Protocol(format!(
                "Remote command exited with code {code}"
            ))),
            _ => Ok(()),
        }
    }

    async fn cmd_checksum(&mut self, params: &[String]) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let alg = ChecksumAlg::parse(&params[0])
            .ok_or_else(|| invalid(format!("Unknown alg: {}", params[0])))?;
        if fs.stat(&params[1]).await?.is_dir() {
            return Err(CoreError::InvalidPath(format!("'{}' is not file!", params[1])));
        }
        let path = full_remote_path(fs.as_ref(), &params[1]).await;
        let digest = match fs.checksum(&params[1], alg).await {
            Ok(digest) => digest,
            Err(e) => {
                let e = e.about(&path);
                self.xml_log.record_checksum(&path, &params[0], Err(&e.to_string()));
                return Err(e);
            }
        };
        self.xml_log.record_checksum(&path, &params[0], Ok(&digest));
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
        // The bin itself is refused. It comes last, so that the others are moved also when that ends
        // the command, as by `rm *` next to it.
        let mut ordered = Vec::with_capacity(items.len());
        let bin = self.delete_bin();
        for item in items {
            let is_bin = match &bin {
                Some(bin) => matches!(bin.is_in(fs.as_ref(), &item.path).await, Ok(true)),
                None => false,
            };
            ordered.push((is_bin, item));
        }
        ordered.sort_by_key(|(is_bin, _)| *is_bin);
        for (_, item) in ordered {
            loop {
                // A link to a directory is deleted as a file, the directory stays.
                let res = self.delete_remote(fs.as_ref(), &item.path, item.is_dir()).await;
                if self.is_done(&item.path, &item.path, res).await? {
                    break;
                }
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
            loop {
                let entry = fs.lstat(&path).await;
                let is_dir = entry.as_ref().is_ok_and(RemoteEntry::is_dir);
                let refused = match entry {
                    // Its files would be deleted from the directory the link points to.
                    Ok(entry) if entry.kind == EntryKind::Symlink => Err(CoreError::InvalidPath(
                        format!("'{param}' is a symbolic link; use rm to delete the link"),
                    )),
                    Ok(entry) if !entry.is_dir() => Err(CoreError::InvalidPath(format!(
                        "'{param}' is not a directory"
                    ))),
                    Ok(_) => Ok(()),
                    Err(e) => Err(e),
                };
                // The original moves a directory to the recycle bin as well.
                let res = match refused {
                    Ok(()) => self.delete_remote(fs.as_ref(), &path, true).await,
                    Err(e) => {
                        let res = Err(e);
                        let error = failure_text(&path, &res);
                        self.xml_log.record_rm(&path, is_dir, error.as_deref());
                        res
                    }
                };
                if self.is_done(&path, &path, res).await? {
                    break;
                }
            }
        }
        Ok(())
    }

    async fn cmd_chmod(&mut self, params: &[String]) -> CoreResult<()> {
        let fs = self.require_fs()?;
        let mode = parse_octal(&params[0])?;
        for item in self.remote_items(fs.as_ref(), &params[1..], false).await? {
            loop {
                let res = fs.chmod(&item.path, mode).await;
                let error = failure_text(&item.path, &res);
                self.xml_log.record_chmod(&item.path, mode, error.as_deref());
                if self.is_done(&item.path, &item.path, res).await? {
                    break;
                }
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
            let done = format!("{} -> {destination}", item.path);
            let onto_parent = item.path.starts_with(&format!("{destination}/"));
            loop {
                let res = if onto_parent {
                    Err(CoreError::InvalidPath(format!(
                        "Target '{destination}' is a parent directory of '{}'",
                        item.path
                    )))
                } else if copy {
                    copy_to_new(fs.as_ref(), &item.path, &destination).await
                } else {
                    fs.rename(&item.path, &destination, false).await
                };
                let error = failure_text(&item.path, &res);
                self.xml_log.record_move(tag, &item.path, &destination, error.as_deref());
                if onto_parent {
                    // As in the original, an error of the whole command, not of one file.
                    return res;
                }
                if self.is_done(&item.path, &done, res).await? {
                    break;
                }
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

    /// Transfers one file or directory, again as long as the user wants it.
    async fn transfer(&mut self, command: &TransferCommand, item: TransferItem<'_>) -> CoreResult<()> {
        let (source, target) = item.paths();
        let rest = TransferRest::default();
        let mut new_dirs = NewDirs::default();
        loop {
            let (progress_tx, progress) = mpsc::unbounded_channel();
            let (report_tx, reports) = mpsc::unbounded_channel();
            let mut hooks = command.rules.hooks.clone();
            hooks.on_file_error = self.file_error_policy();
            hooks.rest = Some(rest.clone());
            hooks.report = Some(report_tx);
            let attempt = Attempt {
                command,
                hooks,
                remaining: rest.take_remaining(),
                new_dirs: &mut new_dirs,
                progress_tx: &progress_tx,
            };
            let transfer = Box::pin(item.transfer(attempt));
            let (res, mut failures) =
                self.with_messages(progress, reports, Some(&source), transfer).await;
            let whole = |result| ItemReport {
                action: item.action(),
                path: source.clone(),
                target: Some(target.clone()),
                result,
            };
            let res = res.map_err(|error| match error {
                CoreError::SomeFilesFailed { .. } => error,
                error => {
                    let ended = error.to_string();
                    let error = command.rules.explain(error);
                    let reason = Err(error.to_string());
                    match failures.iter_mut().find(|report| is_error_of(&ended, report)) {
                        Some(report) => report.result = reason,
                        None => failures.push(whole(reason)),
                    }
                    error
                }
            });
            for report in &failures {
                self.xml_log.record_item(report);
            }
            if let Err(CoreError::SomeFilesFailed { failed, .. }) = &res {
                let mode = command.opts.upload_chmod.map(apply_dir_execute_bits);
                for (path, reason) in without_report(failed, &failures) {
                    match mode.filter(|_| new_dirs.paths.contains(path)) {
                        Some(mode) => self.xml_log.record_chmod(path, mode, Some(reason)),
                        None => self.xml_log.record_item(&ItemReport {
                            path: path.clone(),
                            target: None,
                            ..whole(Err(reason.clone()))
                        }),
                    }
                }
            }
            let again = match res {
                Ok(Some(summary)) => {
                    self.transferred += summary.files_transferred;
                    let line = describe_item(&whole(Ok(summary.bytes_transferred)));
                    self.print(line.unwrap_or_default());
                    false
                }
                Ok(None) => {
                    self.print(format!("Skipped {source}"));
                    false
                }
                Err(CoreError::SomeFilesFailed {
                    transferred,
                    failed,
                }) => {
                    self.transferred += transferred;
                    self.files_failed(&source, failed).await?
                }
                Err(e) => self.file_failed(&source, e).await?,
            };
            if !again {
                return Ok(());
            }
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

        let mut rules = self.overwrite_rules(&mut opts, flags);
        rules.hooks.recycle_overwritten = self.overwrite_bin();
        let command = TransferCommand {
            fs,
            opts,
            flags,
            rules,
        };
        for (local, remote) in &jobs {
            self.transfer(&command, TransferItem::Upload { local, remote })
                .await?;
        }
        Ok(())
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
        let command = TransferCommand {
            fs,
            opts,
            flags,
            rules,
        };
        for (item, local) in &jobs {
            self.transfer(&command, TransferItem::Download { item, local })
                .await?;
        }
        Ok(())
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
            newer_only,
            remote_bin: self.any_bin(),
            ..Default::default()
        };

        self.print("Comparing...");
        let mut checklist =
            SyncEngine::compute_checklist(fs.as_ref(), &local_dir, &remote_dir, &opts).await?;
        checklist.retain(|item| {
            let is_update =
                matches!(item.kind, SyncActionKind::UploadUpdate | SyncActionKind::DownloadUpdate);
            criteria.compares_files() || !is_update
        });
        if checklist.is_empty() {
            return self.nothing_to_do("Nothing to synchronize.".into());
        }
        if preview {
            self.print("Differences found:");
            for item in &checklist {
                self.xml_log.record_difference(item, &local_dir, &remote_dir);
                self.print(describe_sync_item(item));
            }
            return Ok(());
        }

        self.print("Synchronizing...");
        let mut summary = SyncSummary::default();
        let res = self
            .run_checklist(fs.as_ref(), &local_dir, &remote_dir, checklist, &opts, &mut summary)
            .await;
        self.transferred = summary.uploaded + summary.downloaded;
        let res = res.and_then(|()| self.check_failed());
        let is_any_done = summary.uploaded
            + summary.downloaded
            + summary.deleted_remote
            + summary.deleted_local
            + summary.dirs_created
            > 0;
        if is_any_done || matches!(res, Ok(()) | Err(CoreError::SomeFilesFailed { .. })) {
            self.print(format!(
                "Synchronized: {} uploaded, {} downloaded, {} deleted remote, {} deleted local",
                summary.uploaded, summary.downloaded, summary.deleted_remote, summary.deleted_local
            ));
        }
        res
    }

    /// Does what the comparison has found, and what has failed again as long as the user wants it.
    async fn run_checklist(
        &mut self,
        fs: &dyn RemoteFileSystem,
        local_dir: &Path,
        remote_dir: &str,
        mut checklist: Vec<SyncChecklistItem>,
        opts: &SyncOptions,
        summary: &mut SyncSummary,
    ) -> CoreResult<()> {
        // New directories that have not got their permissions yet.
        let mut new_dirs: Vec<String> = Vec::new();
        let mut rest = None;
        loop {
            let (progress_tx, progress) = mpsc::unbounded_channel();
            let (report_tx, reports) = mpsc::unbounded_channel();
            let hooks = SyncHooks {
                on_file_error: self.file_error_policy(),
                rest: rest.take(),
                report: Some(report_tx),
                recycle_deleted: self.delete_bin(),
                recycle_overwritten: self.overwrite_bin(),
                ..Default::default()
            };
            let run = SyncEngine::run_checklist(
                fs,
                local_dir,
                remote_dir,
                &checklist,
                opts,
                Some(&progress_tx),
                CancellationToken::new(),
                hooks,
            );
            let (mut outcome, failures) =
                self.with_messages(progress, reports, None, Box::pin(run)).await;
            summary.uploaded += outcome.summary.uploaded;
            summary.downloaded += outcome.summary.downloaded;
            summary.deleted_remote += outcome.summary.deleted_remote;
            summary.deleted_local += outcome.summary.deleted_local;
            summary.dirs_created += outcome.summary.dirs_created;
            // The error it has ended with is reported by the caller.
            let (mut failed, kept) = sync_failures(&outcome);
            let mut end = sync_end_error(&mut outcome);
            for report in &failures {
                self.xml_log.record_item(report);
            }
            if let (None, Some(mode)) = (&end, opts.transfer_options.upload_chmod) {
                let undone: HashSet<&str> = outcome
                    .undone
                    .iter()
                    .filter(|u| u.item.kind == SyncActionKind::MkDirRemote)
                    .map(|u| u.item.relative_path.as_str())
                    .collect();
                let created = checklist.iter().filter(|i| {
                    i.kind == SyncActionKind::MkDirRemote
                        && !undone.contains(i.relative_path.as_str())
                });
                new_dirs.extend(created.map(|i| join_remote_path(remote_dir, &i.relative_path)));
                let policy = self.file_error_policy();
                let changed =
                    chmod_directories(fs, &new_dirs, mode, &opts.transfer_options, policy).await;
                match changed {
                    Ok(refused) => {
                        for (dir, reason) in &refused {
                            let mode = apply_dir_execute_bits(mode);
                            self.xml_log.record_chmod(dir, mode, Some(reason));
                        }
                        new_dirs = refused.iter().map(|(dir, _)| dir.clone()).collect();
                        failed.extend(refused);
                    }
                    Err(e) => end = Some(e),
                }
            }
            if kept > 0 {
                self.print(format!(
                    "{kept} item(s) were not deleted, because of the errors below."
                ));
            }
            if let Some(error) = end {
                for (path, reason) in &failed {
                    self.print(format!("Error: {}", describe_failure(path, reason)));
                }
                return Err(error);
            }
            if failed.is_empty() || !self.files_failed(remote_dir, failed).await? {
                return Ok(());
            }
            checklist = outcome.undone.into_iter().map(|u| u.item).collect();
            rest = Some(outcome.rest);
        }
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
            remote_bin: self.any_bin(),
            ..Default::default()
        };
        let hooks = SyncHooks {
            recycle_deleted: self.delete_bin(),
            recycle_overwritten: self.overwrite_bin(),
            ..Default::default()
        };

        let stopped = CancellationToken::new();
        let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel();
        let watcher = KeepUpToDateWatcher::start_with_hooks(
            fs,
            local_dir,
            remote_dir,
            opts,
            Some(log_tx),
            hooks,
        )?;
        *self.watch.0.lock().expect("watch lock") = Some(stopped.clone());
        self.print("Watching for changes, press Ctrl-C to abort...");
        let res = loop {
            tokio::select! {
                _ = stopped.cancelled() => break Ok(()),
                entry = log_rx.recv() => match entry {
                    None => break Err(CoreError::Protocol("Watching for changes has ended".into())),
                    Some(WatchLog::Error(line)) => {
                        if self.file_error_policy() == FileErrorPolicy::Stop {
                            break Err(CoreError::Protocol(line));
                        }
                        // The watcher tries it again on its own.
                        self.print(format!("Error: {line}"));
                    }
                    Some(WatchLog::Info(line) | WatchLog::Changed(line)) => self.print(line),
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
            (true, false) => SyncCriterion::Time,
            // Only the time makes the transferred files keep theirs.
            _ => SyncCriterion::Size,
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

/// With these, the original shows the type of a file as the server has written it.
fn has_unix_listing(protocol: Protocol) -> bool {
    matches!(protocol, Protocol::Sftp | Protocol::Scp)
}

/// Line of `ls` and `stat`, see `TRemoteFile::GetListingStr`. The number of blocks is not known.
fn listing_line(entry: &RemoteEntry, unix_letters: bool) -> String {
    let kind = match (entry.kind, unix_letters) {
        (EntryKind::Directory, true) => 'd',
        (EntryKind::Directory, false) => 'D',
        (EntryKind::Symlink, true) => 'l',
        (EntryKind::Symlink, false) => 'L',
        _ => '-',
    };
    let rights = entry
        .permissions
        .map_or_else(|| "---------".to_string(), FilePermissions::to_rwx_string);
    let link = match entry.kind {
        EntryKind::Symlink => {
            format!(" -> {}", entry.symlink_target.as_deref().unwrap_or_default())
        }
        _ => String::new(),
    };
    format!(
        "{kind}{rights} {:>3} {:<8} {:<8} {:>9} {:<12} {}{link}",
        0,
        entry.owner.as_deref().unwrap_or_default(),
        entry.group.as_deref().unwrap_or_default(),
        entry.size,
        listing_time(entry.modified, entry.time_precision),
        entry.name
    )
}

/// `ModificationStr`
fn listing_time(modified: Option<SystemTime>, precision: TimePrecision) -> String {
    let format = match precision {
        TimePrecision::Day => "%b %e %Y",
        TimePrecision::Minute => "%b %e %k:%M",
        TimePrecision::Second => "%b %e %k:%M:%S %Y",
    };
    modified.map_or_else(String::new, |time| {
        chrono::DateTime::<Local>::from(time).format(format).to_string()
    })
}

fn is_plain_http(cfg: &SessionConfig) -> bool {
    cfg.s3_endpoint.as_deref().is_some_and(|url| url.starts_with("http://"))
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
    if let Some(password) = &mut cfg.extra_password {
        read(password)?;
    }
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

/// Message about a file that failed. Not every error tells which file it is about.
pub fn describe_failure(path: &str, reason: &str) -> String {
    if reason.contains(path) {
        reason.to_string()
    } else {
        format!("{path}: {reason}")
    }
}

/// Error text about `path` for the XML log, `None` for a success.
fn failure_text<T>(path: &str, res: &CoreResult<T>) -> Option<String> {
    res.as_ref().err().map(|e| describe_failure(path, &e.to_string()))
}

/// Each of them was printed when it failed.
fn describe_failed_count(failed: &[(String, String)]) -> String {
    format!("{} item(s) failed.", failed.len())
}

/// Line about an item that was done, `None` for one that has failed.
pub fn describe_item(report: &ItemReport) -> Option<String> {
    let bytes = *report.result.as_ref().ok()?;
    let path = &report.path;
    let transferred = |verb: &str| {
        let target = report.target.as_deref().unwrap_or_default();
        format!("{verb} {path} -> {target} ({})", format_size(bytes))
    };
    Some(match report.action {
        ItemAction::Upload => transferred("Uploaded"),
        ItemAction::Download => transferred("Downloaded"),
        ItemAction::MkDirRemote | ItemAction::MkDirLocal => format!("Created directory {path}"),
        ItemAction::DeleteRemote | ItemAction::DeleteLocal => format!("'{path}' deleted"),
        ItemAction::SetTimeRemote | ItemAction::SetTimeLocal => format!("Set time of {path}"),
    })
}

/// Whether a transfer has ended with the error of this file. A path may have been added to it since
/// then, see [`CoreError::about`].
fn is_error_of(error: &str, report: &ItemReport) -> bool {
    report.result.as_ref().is_err_and(|reason| {
        let (kind, text) = reason.split_once(": ").unwrap_or(("", reason));
        error.starts_with(kind) && error.ends_with(text)
    })
}

/// Those of the failed items that no report is about, for example a directory that cannot be read.
fn without_report<'a>(
    failed: &'a [(String, String)],
    reports: &'a [ItemReport],
) -> impl Iterator<Item = &'a (String, String)> {
    // The report of a link is about the file it leads to.
    let is_listed = |report: &ItemReport| failed.iter().any(|(path, _)| *path == report.path);
    failed.iter().filter(move |(path, reason)| {
        !reports.iter().any(|report| {
            report.path == *path
                || (report.result.as_ref() == Err(reason) && !is_listed(report))
        })
    })
}

/// The error that has ended a synchronization, with the item it is about. `None` when all was at
/// least tried. As it is taken out of the outcome, [`sync_failures`] has to be asked before.
pub fn sync_end_error(outcome: &mut SyncOutcome) -> Option<CoreError> {
    let error = outcome.error.take_if(|e| !matches!(e, CoreError::SomeFilesFailed { .. }))?;
    let reason = UndoneReason::Failed(error.to_string());
    match outcome.undone.iter().find(|undone| undone.reason == reason) {
        Some(undone) => Some(error.about(&undone.path)),
        None => Some(error),
    }
}

/// Paths and reasons of what has failed in a synchronization, and the number of items that were not
/// deleted because of that. The error that has ended it is not among them.
pub fn sync_failures(outcome: &SyncOutcome) -> (Vec<(String, String)>, usize) {
    let end = outcome
        .error
        .as_ref()
        .filter(|e| !matches!(e, CoreError::SomeFilesFailed { .. }))
        .map(|e| e.to_string());
    let mut failed = Vec::new();
    let mut kept = 0;
    for undone in &outcome.undone {
        match &undone.reason {
            UndoneReason::NotTransferred(_) | UndoneReason::NotEmptied(_) => kept += 1,
            UndoneReason::NotReached => {}
            UndoneReason::Failed(error) if Some(error) == end.as_ref() => {}
            UndoneReason::Failed(_) | UndoneReason::NoDirectory(_) => {
                failed.push((undone.path.clone(), undone.reason.to_string()));
            }
        }
    }
    (failed, kept)
}

/// Result of the transfer of one file, `None` when it was skipped.
fn file_summary(outcome: FileTransferOutcome) -> Option<TransferSummary> {
    match outcome {
        FileTransferOutcome::Transferred(bytes) => Some(TransferSummary {
            files_transferred: 1,
            bytes_transferred: bytes,
            ..Default::default()
        }),
        FileTransferOutcome::Skipped => None,
    }
}

/// Uploads one file or directory. Returns `None` when it was skipped.
async fn upload_item(
    attempt: Attempt<'_>,
    local: &Path,
    remote: &str,
) -> CoreResult<Option<TransferSummary>> {
    let Attempt {
        command,
        hooks,
        remaining,
        new_dirs,
        progress_tx,
    } = attempt;
    let TransferCommand {
        fs, opts, flags, ..
    } = command;
    let dir_mode = opts
        .upload_chmod
        .filter(|_| fs.capabilities().contains(FsCapabilities::CHMOD));
    if let Some(mode) = dir_mode.filter(|_| new_dirs.files_done) {
        // The source is not needed any more, and with `-delete` it is gone.
        let failed = new_dirs.chmod(fs.as_ref(), mode, opts, hooks.on_file_error).await?;
        if failed.is_empty() {
            return Ok(Some(TransferSummary::default()));
        }
        return Err(CoreError::SomeFilesFailed {
            transferred: 0,
            failed,
        });
    }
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
        if dir_mode.is_some() {
            new_dirs.add(missing_remote_dirs(fs.as_ref(), local, remote, opts).await);
        }
        let cancel = CancellationToken::new();
        let on_file_error = hooks.on_file_error;
        let result = if let Some(remaining) = remaining {
            continue_transfer(command, hooks, remaining, progress_tx).await
        } else if flags.delete {
            TransferEngine::move_dir_local_to_remote_with_hooks(
                fs.clone(),
                local,
                remote,
                opts,
                Some(progress_tx),
                cancel,
                hooks,
            )
            .await
        } else {
            TransferEngine::upload_dir_recursive_with_hooks(
                fs.clone(),
                local,
                remote,
                opts,
                Some(progress_tx),
                cancel,
                hooks,
            )
            .await
        };
        let (transferred, mut failed) = match &result {
            Ok(summary) => (summary.files_transferred, Vec::new()),
            Err(CoreError::SomeFilesFailed {
                transferred,
                failed,
            }) => (*transferred, failed.clone()),
            Err(_) => return result.map(Some),
        };
        new_dirs.files_done = result.is_ok();
        if let Some(mode) = dir_mode {
            let refused = new_dirs.chmod(fs.as_ref(), mode, opts, on_file_error).await?;
            if !refused.is_empty() {
                failed.extend(refused);
                return Err(CoreError::SomeFilesFailed {
                    transferred,
                    failed,
                });
            }
        }
        return result.map(Some);
    }

    if let Some(remaining) = remaining {
        let summary = continue_transfer(command, hooks, remaining, progress_tx).await?;
        return Ok(Some(summary));
    }
    let mut opts = opts.clone();
    match fs.stat(remote).await {
        Ok(entry) if entry.is_dir() => return Err(directory_target_error(remote)),
        // Completes a partial transfer, there is no target file to decide about.
        Err(CoreError::NotFound(_)) if flags.resume => opts.overwrite = OverwritePolicy::Resume,
        _ => {}
    }
    let (id, cancel) = (Uuid::new_v4(), CancellationToken::new());
    let progress_tx = Some(progress_tx);
    let outcome = if flags.delete {
        TransferEngine::move_file_local_to_remote_with_hooks(
            fs.as_ref(),
            local,
            remote,
            &opts,
            id,
            progress_tx,
            cancel,
            hooks,
        )
        .await?
    } else {
        TransferEngine::upload_file_with_hooks(
            fs.as_ref(),
            local,
            remote,
            &opts,
            id,
            progress_tx,
            cancel,
            hooks,
        )
        .await?
    };
    Ok(file_summary(outcome))
}

/// Does only what an earlier attempt has left.
async fn continue_transfer(
    command: &TransferCommand,
    hooks: TransferHooks,
    remaining: RemainingTransfer,
    progress_tx: &mpsc::UnboundedSender<TransferProgress>,
) -> CoreResult<TransferSummary> {
    TransferEngine::continue_transfer(
        command.fs.clone(),
        remaining,
        &command.opts,
        Uuid::new_v4(),
        Some(progress_tx),
        CancellationToken::new(),
        hooks,
    )
    .await
}

/// Downloads one file or directory. Returns `None` when it was skipped.
async fn download_item(
    attempt: Attempt<'_>,
    item: &RemoteItem,
    local: &Path,
) -> CoreResult<Option<TransferSummary>> {
    let Attempt {
        command,
        hooks,
        remaining,
        progress_tx,
        ..
    } = attempt;
    if let Some(remaining) = remaining {
        let summary = continue_transfer(command, hooks, remaining, progress_tx).await?;
        return Ok(Some(summary));
    }
    let TransferCommand {
        fs, opts, flags, ..
    } = command;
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
        let summary = if flags.delete {
            TransferEngine::move_dir_remote_to_local_with_hooks(
                fs.clone(),
                &item.path,
                local,
                opts,
                Some(progress_tx),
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
                Some(progress_tx),
                cancel,
                hooks,
            )
            .await?
        };
        return Ok(Some(summary));
    }

    if local.is_dir() {
        return Err(directory_target_error(&local.to_string_lossy()));
    }
    let mut opts = opts.clone();
    if flags.resume && !local.exists() {
        // Completes a partial transfer, there is no target file to decide about.
        opts.overwrite = OverwritePolicy::Resume;
    }
    let (id, cancel) = (Uuid::new_v4(), CancellationToken::new());
    let progress_tx = Some(progress_tx);
    let outcome = if flags.delete {
        TransferEngine::move_file_remote_to_local_with_hooks(
            fs.as_ref(),
            &item.path,
            local,
            &opts,
            id,
            progress_tx,
            cancel,
            hooks,
        )
        .await?
    } else {
        TransferEngine::download_file_with_hooks(
            fs.as_ref(),
            &item.path,
            local,
            &opts,
            id,
            progress_tx,
            cancel,
            hooks,
        )
        .await?
    };
    Ok(file_summary(outcome))
}

/// Remote directories that the upload of `local` to `remote` is going to create. What cannot be
/// read is left out here, the upload reports it.
async fn missing_remote_dirs(
    fs: &dyn RemoteFileSystem,
    local: &Path,
    remote: &str,
    opts: &TransferOptions,
) -> Vec<String> {
    let is_local = fs.protocol() == Protocol::Local;
    let mut missing = Vec::new();
    let mut stack = vec![(local.to_path_buf(), remote.to_string(), String::new())];
    while let Some((dir, remote, rel)) = stack.pop() {
        if matches!(fs.stat(&remote).await, Err(CoreError::NotFound(_))) {
            missing.push(remote.clone());
        }
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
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
    missing
}

/// Sets permissions of new directories, adding the right to enter them (`AddXToDirectories`).
/// Returns those where it was refused, unless that ends it or is to be ignored.
async fn chmod_directories(
    fs: &dyn RemoteFileSystem,
    dirs: &[String],
    mode: u32,
    opts: &TransferOptions,
    on_file_error: FileErrorPolicy,
) -> CoreResult<Vec<(String, String)>> {
    let mode = apply_dir_execute_bits(mode);
    let mut refused = Vec::new();
    if !fs.capabilities().contains(FsCapabilities::CHMOD) {
        return Ok(refused);
    }
    for dir in dirs {
        // A directory excluded by the mask or as an empty one was not created.
        if matches!(fs.stat(dir).await, Err(CoreError::NotFound(_))) {
            continue;
        }
        let error = match fs.chmod(dir, mode).await {
            Err(e) if e.ends_transfer() => return Err(e),
            Err(e) if !opts.ignore_permission_errors => CoreError::PermissionsNotSet {
                path: dir.clone(),
                mode,
                reason: e.to_string(),
            },
            _ => continue,
        };
        if on_file_error == FileErrorPolicy::Stop {
            return Err(error);
        }
        refused.push((dir.clone(), error.to_string()));
    }
    Ok(refused)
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
            "ignorepermerrors" => opts.ignore_permission_errors = flag()?,
            // No effect on the result of a script.
            "calculatesize" | "encryptnewfiles" => {}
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
    use std::path::MAIN_SEPARATOR;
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
        protocol: Mutex<Protocol>,
        /// Paths where everything except `stat` is refused.
        broken: Mutex<HashSet<String>>,
        /// Paths of files that were written.
        writes: Mutex<Vec<String>>,
        /// Number of bytes after which writing fails, once.
        write_quota: Arc<Mutex<Option<usize>>>,
        /// How it fails. The connection is lost by default.
        write_error: Arc<Mutex<std::io::ErrorKind>>,
        /// The server can neither copy files nor change their permissions, nor create links.
        basic: Mutex<bool>,
        /// Nothing may be listed.
        no_lists: Mutex<bool>,
        /// Paths where only changes of the permissions are refused.
        fixed_modes: Mutex<HashSet<String>>,
        /// What the server tells about the home directory.
        home: Mutex<Option<String>>,
    }

    impl MemFs {
        fn new() -> Arc<Self> {
            let fs = Self {
                nodes: Arc::default(),
                cwd: Mutex::new("/home".into()),
                protocol: Mutex::new(Protocol::Sftp),
                broken: Mutex::default(),
                writes: Mutex::default(),
                write_quota: Arc::default(),
                write_error: Arc::new(Mutex::new(std::io::ErrorKind::ConnectionReset)),
                basic: Mutex::default(),
                no_lists: Mutex::default(),
                fixed_modes: Mutex::default(),
                home: Mutex::default(),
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

        fn set_broken(&self, paths: &[&str]) {
            *self.broken.lock().unwrap() = paths.iter().map(|p| p.to_string()).collect();
        }

        fn set_fixed_modes(&self, paths: &[&str]) {
            *self.fixed_modes.lock().unwrap() = paths.iter().map(|p| p.to_string()).collect();
        }

        fn check_mode(&self, path: &str) -> CoreResult<()> {
            match self.fixed_modes.lock().unwrap().contains(&self.absolute(path)) {
                true => Err(CoreError::PermissionDenied("fixed mode".into())),
                false => Ok(()),
            }
        }

        /// The message does not tell the path, as with some servers.
        fn check(&self, path: &str) -> CoreResult<()> {
            if self.broken.lock().unwrap().contains(&self.absolute(path)) {
                return Err(CoreError::PermissionDenied("simulated".into()));
            }
            Ok(())
        }

        fn check_extra(&self, command: &str) -> CoreResult<()> {
            match *self.basic.lock().unwrap() {
                true => Err(CoreError::UnsupportedCapability(command.into())),
                false => Ok(()),
            }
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
                symlink_target: (node.kind == EntryKind::Symlink).then(|| node.target.clone()),
                time_precision: Default::default(),
            })
        }

        fn list(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            if *self.no_lists.lock().unwrap() {
                return Err(CoreError::PermissionDenied("no lists".into()));
            }
            self.check(path)?;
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
            self.check(path)?;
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
            self.check(from)?;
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
        quota: Arc<Mutex<Option<usize>>>,
        error: Arc<Mutex<std::io::ErrorKind>>,
    }

    impl AsyncWrite for MemWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let mut quota = self.quota.lock().unwrap();
            let n = buf.len().min(quota.unwrap_or(usize::MAX));
            if n == 0 && !buf.is_empty() {
                *quota = None;
                return Poll::Ready(Err((*self.error.lock().unwrap()).into()));
            }
            *quota = quota.map(|left| left - n);
            let mut nodes = self.nodes.lock().unwrap();
            nodes.get_mut(&self.path).unwrap().data.extend(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// `async fn` of the trait that has its result at once.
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
            *self.protocol.lock().unwrap()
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

        fn home_dir<'a, 't>(&'a self) -> Fut<'t, Option<String>>
        where
            'a: 't,
            Self: 't,
        {
            Box::pin(std::future::ready(Ok(self.home.lock().unwrap().clone())))
        }

        mem_fn!(cd(path: &str) -> String, |fs| fs.entry(path, true).map(|e| {
            fs.cwd.lock().unwrap().clone_from(&e.full_path);
            e.full_path
        }));
        mem_fn!(list_dir(path: &str) -> Vec<RemoteEntry>, |fs| fs.list(path));
        mem_fn!(stat(path: &str) -> RemoteEntry, |fs| fs.entry(path, true));
        mem_fn!(lstat(path: &str) -> RemoteEntry, |fs| fs.entry(path, false));
        mem_fn!(mkdir(path: &str) -> (), |fs| {
            let refused = fs.check(path);
            let path = fs.absolute(path);
            if refused.is_err() {
                refused
            } else if fs.data(&path).is_some() {
                Err(CoreError::AlreadyExists(path))
            } else {
                fs.dir(&path);
                Ok(())
            }
        });
        mem_fn!(exec(command: &str) -> rscp_core::CommandOutput, |_fs| Ok(rscp_core::CommandOutput {
            stdout: rscp_core::decode_name(b"caf\xe9\r\n"),
            stderr: String::new(),
            exit_code: Some(i32::from(command == "false")),
        }));
        mem_fn!(remove_file(path: &str) -> (), |fs| fs.remove(path, false, false));
        mem_fn!(remove_dir(path: &str; recursive: bool) -> (), |fs| fs.remove(path, true, recursive));
        mem_fn!(chmod(path: &str; mode: u32) -> (), |fs| fs.check_extra("chmod").and_then(|()| fs.check(path)).and_then(|()| fs.check_mode(path)).and_then(|()| fs.entry(path, true)).map(|e| {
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

        fn symlink<'a, 'b, 'c, 't>(&'a self, target: &'b str, link: &'c str) -> Fut<'t, ()>
        where
            'a: 't,
            'b: 't,
            'c: 't,
            Self: 't,
        {
            let allowed = self.check_extra("symlink").and_then(|()| self.check(link));
            let created = allowed.map(|()| self.link(&self.absolute(link), target));
            Box::pin(std::future::ready(created))
        }

        fn copy_remote<'a, 'b, 'c, 't>(&'a self, from: &'b str, to: &'c str) -> Fut<'t, ()>
        where
            'a: 't,
            'b: 't,
            'c: 't,
            Self: 't,
        {
            let copied = self.check_extra("copy").and_then(|()| self.transfer(from, to, true));
            Box::pin(std::future::ready(copied))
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
            let res = self.check(path).and_then(|()| self.entry(path, true)).map(|e| {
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
            if let Err(e) = self.check(path) {
                return Box::pin(std::future::ready(Err(e)));
            }
            let path = self.absolute(path);
            self.writes.lock().unwrap().push(path.clone());
            if truncate || self.data(&path).is_none() {
                self.file(&path, "");
            }
            let writer = MemWriter {
                nodes: self.nodes.clone(),
                path,
                quota: self.write_quota.clone(),
                error: self.write_error.clone(),
            };
            Box::pin(std::future::ready(Ok(
                Box::new(writer) as Box<dyn AsyncWrite + Unpin + Send>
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
            delete_bin: None,
            overwrite_bin: None,
        });
        engine.active = Some(0);
        (engine, fs, dir)
    }

    #[tokio::test]
    async fn open_remembers_the_recycle_bins_of_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("local://{}", dir.path().to_string_lossy().replace('\\', "/"));
        let mut engine = new_engine();
        for (settings, deleted, overwritten) in [
            ("", false, false),
            (" -rawsettings DeleteToRecycleBin=1 RecycleBinPath=/bin", true, false),
            (" -rawsettings OverwrittenToRecycleBin=1 RecycleBinPath=/bin", false, true),
            // Without a directory there is no bin.
            (" -rawsettings DeleteToRecycleBin=1 OverwrittenToRecycleBin=1", false, false),
        ] {
            engine.execute_line(&format!("open {url}{settings}")).await.unwrap();
            let bin = |is_on: bool| is_on.then(|| RecycleBin::new("/bin").unwrap());
            assert_eq!(engine.delete_bin(), bin(deleted), "{settings}");
            assert_eq!(engine.overwrite_bin(), bin(overwritten), "{settings}");
        }
    }

    /// Engine of [`connected`] whose session has a recycle bin for both kinds.
    fn with_bin(dir: &str) -> (ScriptEngine, Arc<MemFs>, tempfile::TempDir) {
        let (mut engine, fs, local) = connected();
        engine.sessions[0].delete_bin = RecycleBin::new(dir);
        engine.sessions[0].overwrite_bin = RecycleBin::new(dir);
        (engine, fs, local)
    }

    #[tokio::test]
    async fn what_cannot_be_moved_to_the_recycle_bin_is_not_deleted() {
        // A file is in the way of the bin.
        let (mut engine, fs, _dir) = with_bin("/home/blocker");
        fs.file("/home/blocker", "");
        fs.file("/home/a.txt", "a");
        fs.dir("/home/sub");
        for line in ["rm a.txt", "rm sub", "rmdir sub"] {
            run_error(&mut engine, line).await;
        }
        assert_eq!(fs.data("/home/a.txt").as_deref(), Some("a"));
        assert!(fs.paths().contains(&"/home/sub".to_string()));
    }

    /// Names of what is in the directory `dir` of the server, without their times.
    fn binned(fs: &MemFs, dir: &str) -> Vec<String> {
        let prefix = format!("{dir}/");
        let name = |path: &String| {
            let name = path.strip_prefix(&prefix).filter(|name| !name.contains('/'))?;
            let (stem, rest) = name.split_once('-')?;
            let extension = rest.find('.').map_or("", |dot| &rest[dot..]);
            Some(format!("{stem}{extension}"))
        };
        let mut names: Vec<String> = fs.paths().iter().filter_map(name).collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn rm_and_rmdir_move_to_the_recycle_bin() {
        let (mut engine, fs, _dir) = with_bin("/trash");
        fs.file("/home/a.txt", "a");
        fs.dir("/home/sub");
        fs.file("/home/sub/b.txt", "b");
        fs.dir("/home/empty");
        for line in ["rm a.txt", "rm sub", "rmdir empty"] {
            engine.execute_line(line).await.unwrap();
        }
        assert_eq!(binned(&fs, "/trash"), ["a.txt", "empty", "sub"]);
        assert!(!fs.paths().iter().any(|path| path.starts_with("/home/")));
        // What is in the bin is deleted for good.
        engine.execute_line("rm /trash/*").await.unwrap();
        assert!(binned(&fs, "/trash").is_empty());
    }

    #[tokio::test]
    async fn the_bin_is_not_deleted_with_what_was_just_moved_into_it() {
        let (mut engine, fs, _dir) = with_bin("/home/trash");
        fs.file("/home/a.txt", "a");
        fs.dir("/home/trash");
        fs.file("/home/trash/old-1.txt", "old");
        fs.file("/home/z.txt", "z");
        for line in ["rm *", "rm /home/trash", "rmdir /home/trash", "rmdir /home"] {
            let error = run_error(&mut engine, line).await;
            assert!(error.contains("recycle bin '/home/trash'"), "{line}: {error}");
            assert_eq!(binned(&fs, "/home/trash"), ["a.txt", "old.txt", "z.txt"], "{line}");
        }
        assert_eq!(fs.data("/home/trash/old-1.txt").as_deref(), Some("old"));
    }

    #[tokio::test]
    async fn put_and_synchronize_keep_old_files_in_the_recycle_bin() {
        let (mut engine, fs, local) = with_bin("/home/trash");
        fs.file("/home/a.txt", "old");
        std::fs::write(local.path().join("a.txt"), "new content").unwrap();
        engine.execute_line("put a.txt").await.unwrap();
        assert_eq!(fs.data("/home/a.txt").as_deref(), Some("new content"));
        assert_eq!(binned(&fs, "/home/trash"), ["a.txt"]);

        fs.file("/home/extra.txt", "extra");
        // By size, so that the uploaded file does not count as changed again.
        engine.execute_line("synchronize remote -delete -criteria=size").await.unwrap();
        assert_eq!(binned(&fs, "/home/trash"), ["a.txt", "extra.txt"]);
        // The bin itself is not compared.
        assert!(!engine.output_lines().iter().any(|line| line.contains("trash")));
    }

    async fn run_error(engine: &mut ScriptEngine, line: &str) -> String {
        match engine.execute_line(line).await {
            Ok(()) => panic!("'{line}' should fail"),
            Err(e) => e.to_string(),
        }
    }

    fn session_config(engine: &mut ScriptEngine, line: &str) -> CoreResult<SessionConfig> {
        Ok(engine.session_config(CommandArgs::new(split_args(line)))?.0)
    }

    fn config(line: &str) -> CoreResult<SessionConfig> {
        session_config(&mut new_engine(), line)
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

    #[test]
    fn secrets_are_masked_in_every_order_and_in_mistakes() {
        for (line, masked) in [
            (
                "open -rawsettings[1] Timeout=5 sftp://joe:pw@h/dir -hostkey=*",
                "open -rawsettings[1] Timeout=5 sftp://joe:***@h/dir -hostkey=*",
            ),
            (
                "open -rawsettings Timeout=5 sftp://joe:p=w@h ProxyPassword=pw",
                "open -rawsettings Timeout=5 sftp://joe:***@h ProxyPassword=***",
            ),
            (
                "open -rawsettings[1] Color=1 TunnelPassword=pw joe:p=w@h",
                "open -rawsettings[1] Color=1 TunnelPassword=*** joe:***@h",
            ),
            (
                r"open h -rawsettings LocalDirectory=C:\d HostName=joe:pw@x UserName=a@b",
                r"open h -rawsettings LocalDirectory=C:\d HostName=joe:***@x UserName=a@b",
            ),
            ("open -rawsettings=PasswordPlain=pw h", "open -rawsettings=*** h"),
            ("open -rawsettings[PasswordPlain=pw] h", "open -rawsettings=*** h"),
            ("open sftp:/joe:pw@h", "open sftp:***@h"),
            ("open sftp:joe:pw@h", "open sftp:***@h"),
            ("open joe:p/w@h -username=ann", "open joe:***@h -username=ann"),
            (r#"open "sftp://joe:p/w@h/my dir""#, r#"open "sftp://joe:***@h/my dir""#),
            ("open joe:p w@h", "open joe:*** ***"),
            ("open sftp://joe@h -password pw", "open sftp://joe@h -password ***"),
            ("open sftp://joe@h --password=pw", "open sftp://joe@h --password=***"),
            ("open h -sessionname=sftp://joe:pw@h", "open h -sessionname=sftp://joe:***@h"),
            ("open -password pw sftp://joe@h", "open -password *** sftp://joe@h"),
            ("open -password= pw sftp://joe@h", "open -password=*** *** sftp://joe@h"),
            ("open -password sftp://joe@h/dir", "open -password sftp://joe@h/dir"),
            ("open sftp://joe@h -passwd=pw", "open sftp://joe@h -passwd=***"),
            (
                "open -passphrase=correct horse battery sftp://joe@h -privatekey=k.ppk",
                "open -passphrase=*** *** *** sftp://joe@h -privatekey=k.ppk",
            ),
            ("open -password my pass sftp://joe@h", "open -password *** *** sftp://joe@h"),
            ("open -password=pw site -timeout=5", "open -password=*** site -timeout=5"),
            (
                "open sftp://joe@h -rawsettings ProxyPasword=pw ProxyMethod=2",
                "open sftp://joe@h -rawsettings ProxyPasword=*** ProxyMethod=2",
            ),
            ("open /password=pw sftp://joe@h", "open /password=*** sftp://joe@h"),
            ("open h -timeout=5 -UserName=ann", "open h -timeout=5 -UserName=ann"),
            ("opne joe:pw@h -password=pw", "opne joe:***@h -password=***"),
            ("sftp://joe:p/w@h -password=pw", "sftp://joe:***@h -password=***"),
            ("call curl http://joe:p/w@h/a", "call curl http://joe:***@h/a"),
            // Nothing to mask.
            ("open -rawsettings[1] Color=1 site/dir", "open -rawsettings[1] Color=1 site/dir"),
            ("echo  Done: see http://h:80x/", "echo Done: see http://h:80x/"),
            ("# upload  a:b c", "# upload  a:b c"),
        ] {
            assert_eq!(mask_command_secrets(line), masked);
        }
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
        let cfg = config("joe@example.com:2222/dir -password=pw -timeout=99 -sessionname=Prod").unwrap();
        assert_eq!(cfg.protocol, Protocol::Sftp);
        assert_eq!((cfg.host.as_str(), cfg.port), ("example.com", 2222));
        assert_eq!((cfg.username.as_str(), cfg.name.as_str()), ("joe", "Prod"));
        assert_eq!(cfg.timeout_secs, 99);
        assert_eq!(cfg.initial_remote_dir.as_deref(), Some("/dir"));
        assert!(matches!(&cfg.auth, AuthMethod::Password(p) if p == "pw"));

        let cfg =
            config("sftp://joe:pw@h -username=ann -privatekey=C:\\k.ppk -passphrase=pp").unwrap();
        assert_eq!((cfg.username.as_str(), cfg.name.as_str()), ("ann", "ann@h"));
        assert_eq!(cfg.extra_password.as_deref(), Some("pw"));
        assert!(matches!(
            &cfg.auth,
            AuthMethod::PrivateKey { path, passphrase: Some(p) }
                if path == Path::new("C:\\k.ppk") && p == "pp"
        ));

        let cfg = config("ftp://joe:pw@h -explicit -passive=off").unwrap();
        assert_eq!((cfg.protocol, cfg.port), (Protocol::FtpsExplicit, 21));
        assert!(!cfg.ftp_passive);
        let cfg = config("ftp://h -implicit").unwrap();
        assert_eq!((cfg.protocol, cfg.port), (Protocol::FtpsImplicit, 990));
        let cfg = config("ftp://h:21 -implicit").unwrap();
        assert_eq!(cfg.port, 21);
        let cfg = config("ftpes://h -explicittls=off").unwrap();
        assert_eq!(cfg.protocol, Protocol::Ftp);

        let cfg = config(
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
            let mut cfg = session_config(&mut engine, line)?;
            engine.host_key_verifier(&mut cfg)?;
            Ok::<_, CoreError>((cfg.expected_hostkey, cfg.accept_invalid_certs))
        };
        let (key, _) = check(r#"h "-hostkey=ssh-ed25519 255 ab-_cd=;ssh-rsa-xyz""#).unwrap();
        assert_eq!(key.as_deref(), Some("ssh-ed25519 SHA256:ab+/cd;ssh-rsa SHA256:xyz"));
        assert_eq!(check("h -hostkey=*").unwrap(), (None, false));
        assert_eq!(check("ftpes://h -certificate=*").unwrap(), (None, true));
        let pin = "AB:cd:".repeat(16).trim_end_matches(':').to_string();
        for url in ["ftpes://h", "ftps://h", "davs://h", "s3://k:s@h/bucket"] {
            let (key, any) = check(&format!("{url} -certificate={pin}")).unwrap();
            assert_eq!((key.as_deref(), any), (Some(pin.as_str()), false), "{url}");
            assert!(check(&format!("{url} -hostkey={pin};{pin}")).is_ok(), "{url}");
            assert!(check(&format!("{url} -certificate=aa:bb")).is_err(), "{url}");
        }
        // There is no certificate.
        for url in ["s3plain://k:s@h/bucket", "dav://h", "ftp://h"] {
            assert!(check(&format!("{url} -certificate={pin}")).is_err(), "{url}");
        }
        assert!(check("s3plain://k:s@h/bucket -certificate=*").is_ok());
        assert!(check("ftp://h -hostkey=*").is_err());
        assert!(check("h -hostkey=00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff").is_err());

        let mut engine = new_engine();
        engine.forbid_storing_host_keys();
        let mut cfg = session_config(&mut engine, "h -hostkey=acceptnew").unwrap();
        assert!(engine.host_key_verifier(&mut cfg).is_err());
    }

    /// Refuses every key and answers every other question.
    struct Answering;

    #[async_trait::async_trait]
    impl HostKeyVerifier for Answering {
        async fn verify(&self, _: &rscp_core::HostKeyInfo) -> rscp_core::HostKeyDecision {
            rscp_core::HostKeyDecision::Reject
        }

        async fn prompt_credentials(
            &self,
            request: &rscp_core::AuthPromptRequest,
        ) -> Option<Vec<String>> {
            Some(vec![format!("for {}", request.host)])
        }
    }

    #[tokio::test]
    async fn host_key_switch_keeps_the_prompts() {
        let dir = tempfile::tempdir().unwrap();
        let key = rscp_core::HostKeyInfo {
            host: "h".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: "SHA256:abc".into(),
            key_base64: String::new(),
        };
        let request = rscp_core::AuthPromptRequest {
            kind: rscp_core::AuthPromptKind::Password,
            host: "h".into(),
            port: 22,
            username: "joe".into(),
            instructions: String::new(),
            fields: Vec::new(),
            attempt: 0,
        };
        for (switch, accepted) in [("", false), ("-hostkey=*", true), ("-hostkey=acceptnew", true)] {
            let mut engine = new_engine();
            engine.verifier = Arc::new(Answering);
            let store = KnownHostsStore::load(dir.path().join("known_hosts.json")).unwrap();
            engine.set_known_hosts(Arc::new(store));
            let mut cfg = session_config(&mut engine, &format!("joe@h {switch}")).unwrap();
            let verifier = engine.host_key_verifier(&mut cfg).unwrap();
            let decision = verifier.verify(&key).await;
            assert_eq!(decision != rscp_core::HostKeyDecision::Reject, accepted, "{switch}");
            let answer = verifier.prompt_credentials(&request).await;
            assert_eq!(answer.unwrap(), ["for h"], "{switch}");
        }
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
        let mut open = |target: &str| engine.resolve_target(target, &Credentials::default());
        let (cfg, needs_dir) = open("work/site one").unwrap();
        assert_eq!((cfg.host.as_str(), needs_dir), ("one.example.com", false));
        let (cfg, needs_dir) = open("Site%20One/var/log").unwrap();
        assert_eq!((cfg.initial_remote_dir.as_deref(), needs_dir), (Some("/var/log"), true));
        assert!(open("Work").is_err());
        let (cfg, needs_dir) = open("other.example.com").unwrap();
        assert_eq!((cfg.host.as_str(), needs_dir), ("other.example.com", true));
    }

    #[test]
    fn name_is_no_server_while_the_sites_are_not_known() {
        let mut engine = new_engine();
        engine.set_unreadable_sites("File 'sites.json' cannot be read: damaged".into());
        let mut open = |line: &str| session_config(&mut engine, line);
        for line in ["web", "joe:s3cret@web"] {
            let error = open(line).unwrap_err().to_string();
            assert!(error.contains("sites.json") && !error.contains("s3cret"), "{error}");
        }
        assert_eq!(open("sftp://joe@web").unwrap().host, "web");
        assert!(engine.output_lines().is_empty());
    }

    #[test]
    fn given_password_does_not_need_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::from_master_password("master".to_string());
        let mut sites = SiteStore::load(dir.path().join("sites.json")).unwrap();
        let mut add = |name: &str, change: fn(&mut SessionConfig)| {
            let mut cfg = parse_session_url("sftp://joe:saved@h").unwrap();
            cfg.name = name.into();
            change(&mut cfg);
            sites.upsert(SiteEntry::from_config(&cfg, "", &vault).unwrap()).unwrap();
        };
        add("plain", |_| {});
        add("proxied", |cfg| {
            cfg.proxy = ProxyConfig::Socks5 {
                host: "proxy".into(),
                port: 1080,
                username: Some("joe".into()),
                password: Some("saved".into()),
            }
        });
        add("key", |cfg| {
            cfg.auth = AuthMethod::PrivateKey {
                path: "k.ppk".into(),
                passphrase: Some("saved".into()),
            }
        });
        let verifier = Arc::new(AcceptAllHostKeyVerifier);
        let mut engine = ScriptEngine::new(verifier, Some(sites), Vault::new_locked(), None);
        let mut open = |line: &str| session_config(&mut engine, line);

        let cfg = open("plain -password=x").unwrap();
        assert!(matches!(&cfg.auth, AuthMethod::Password(p) if p == "x"));
        for line in [
            "plain",
            "plain -username=ann",
            // Without these, it would connect in another way than the site tells.
            "proxied",
            "proxied -password=x",
            "key -password=x",
        ] {
            assert!(open(line).is_err(), "{line}");
        }
        let cfg = open("key -passphrase=x").unwrap();
        assert!(matches!(&cfg.auth, AuthMethod::PrivateKey { passphrase: Some(p), .. } if p == "x"));

        // The other secrets come from the site as before.
        engine.vault = vault;
        let mut open = |line: &str| session_config(&mut engine, line);
        let cfg = open("proxied -password=x").unwrap();
        assert!(matches!(&cfg.auth, AuthMethod::Password(p) if p == "x"));
        assert!(matches!(&cfg.proxy, ProxyConfig::Socks5 { password: Some(p), .. } if p == "saved"));
        let cfg = open("plain -privatekey=k.ppk").unwrap();
        assert!(matches!(&cfg.auth, AuthMethod::PrivateKey { passphrase: None, .. }));
        assert_eq!(cfg.extra_password.as_deref(), Some("saved"));
    }

    #[test]
    fn passwords_are_read_from_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pw.txt");
        std::fs::write(&file, "\u{feff}t0p\r\nsecond").unwrap();
        let line = format!("joe@h -password=\"{}\" -passwordsfromfiles", file.display());
        let cfg = config(&line).unwrap();
        assert!(matches!(&cfg.auth, AuthMethod::Password(p) if p == "t0p"));
        assert!(!config_error("joe@h -password=n3w -passwordsfromfiles").contains("n3w"));

        let cfg = config(&format!("{line} -privatekey=k.ppk")).unwrap();
        assert!(matches!(&cfg.auth, AuthMethod::PrivateKey { passphrase: None, .. }));
        assert_eq!(cfg.extra_password.as_deref(), Some("t0p"));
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
            // The file is skipped, as in the original.
            ("continue", true, true, true),
        ] {
            let (mut engine, fs, dir) = connected();
            std::fs::write(dir.path().join("z.txt"), "z").unwrap();
            let script = format!("option batch {mode}\nput missing.txt z.txt ./\necho done");
            assert_eq!(engine.execute_script(&script).await.is_ok(), ok, "{mode}");
            assert_eq!(fs.data("/home/z.txt").is_some(), uploaded, "{mode}");
            assert_eq!(engine.output_lines().iter().any(|l| l == "done"), echoed, "{mode}");
            let errors = engine.output_lines().iter().filter(|l| l.starts_with("Error: "));
            assert!(errors.clone().next().unwrap().contains("missing.txt"), "{mode}");
            assert_eq!(errors.count(), if mode == "continue" { 2 } else { 1 }, "{mode}");
        }
        let (mut engine, _fs, _dir) = connected();
        let script = "option batch continue\nnonsense\necho done";
        assert!(engine.execute_script(script).await.is_err());
        assert!(engine.output_lines().iter().any(|l| l == "done"));
    }

    fn write_files(dir: &Path, names: &[&str]) {
        for name in names {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, name).unwrap();
        }
    }

    fn errors(engine: &mut ScriptEngine) -> Vec<String> {
        let output = engine.take_output();
        output.into_iter().filter(|l| l.starts_with("Error: ")).collect()
    }

    /// Number of files transferred and paths of the failed ones.
    async fn partial(engine: &mut ScriptEngine, line: &str) -> (u64, Vec<String>) {
        match engine.execute_line(line).await {
            Err(CoreError::SomeFilesFailed {
                transferred,
                failed,
            }) => (transferred, failed.into_iter().map(|(path, _)| path).collect()),
            other => panic!("'{line}' should fail in part: {other:?}"),
        }
    }

    /// Runs a command that succeeds although files have failed, and returns the errors about them.
    async fn skipped(engine: &mut ScriptEngine, line: &str) -> Vec<String> {
        engine.take_output();
        if let Err(e) = engine.execute_line(line).await {
            panic!("'{line}' should succeed: {e}");
        }
        let mut printed = errors(engine);
        let count = printed.pop().unwrap_or_else(|| panic!("'{line}' should print errors"));
        assert_eq!(count, format!("Error: {} item(s) failed.", printed.len()), "{line}");
        printed
    }

    #[tokio::test]
    async fn batch_continue_goes_on_after_files_that_failed() {
        let (mut engine, fs, dir) = connected();
        let local = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
        write_files(dir.path(), &["a.txt", "b.txt", "c.log", "tree/a", "tree/b", "tree/c"]);
        fs.set_broken(&["/home/b.txt", "/home/tree/b"]);
        engine.execute_line("option batch continue").await.unwrap();

        let failed = skipped(&mut engine, "mput *.txt *.log ./").await;
        let expected = format!("Error: {}: Permission denied: simulated", local("b.txt"));
        assert_eq!(failed, [expected]);
        assert_eq!(engine.transferred, 2);
        assert!(fs.data("/home/a.txt").is_some() && fs.data("/home/c.log").is_some());

        // A directory with a file that fails, and what follows it.
        let failed = skipped(&mut engine, "put tree c.log ./").await;
        assert!(failed.len() == 1 && failed[0].contains("simulated"), "{failed:?}");
        assert_eq!(engine.transferred, 3);
        assert!(fs.data("/home/tree/a").is_some() && fs.data("/home/tree/c").is_some());

        // The same for downloads, also when a directory of a mask cannot be read.
        fs.dir("/home/secret");
        fs.file("/home/b.txt", "b");
        fs.set_broken(&["/home/secret", "/home/b.txt"]);
        let mget = format!("mget secret/* *.txt *.log got{MAIN_SEPARATOR}");
        let failed = skipped(&mut engine, &mget).await;
        assert!(failed.len() == 2 && failed[0].contains("/home/secret"), "{failed:?}");
        assert!(failed[1].contains("/home/b.txt"), "{failed:?}");
        assert_eq!(engine.transferred, 2);
        assert!(dir.path().join(r"got").join("a.txt").exists());
        assert!(dir.path().join(r"got").join("c.log").exists());

        engine.take_output();
        let script = "rm *.txt *.log\nchmod 600 b.txt tree\necho done";
        engine.execute_script(script).await.unwrap();
        assert!(fs.data("/home/a.txt").is_none() && fs.data("/home/c.log").is_none());
        assert!(fs.data("/home/b.txt").is_some());
        assert_eq!(fs.mode("/home/tree"), 0o600);
        assert!(engine.output_lines().iter().any(|l| l == "done"));
        let printed = errors(&mut engine);
        assert_eq!(printed.len(), 4, "{printed:?}");
        assert_eq!(printed[1], "Error: 1 item(s) failed.");

        fs.set_broken(&[]);
        engine.execute_line("put *.txt *.log tree ./").await.unwrap();
        assert!(errors(&mut engine).is_empty());
    }

    #[tokio::test]
    async fn failed_files_fail_the_command_unless_they_are_skipped() {
        for (command, tag, broken) in [
            ("put a.txt b.txt ./", "upload", "/home/a.txt"),
            (r"get *.r got\", "download", "/home/a.r"),
            ("rm *.r", "rm", "/home/a.r"),
            ("rmdir one two", "rm recursive=\"true\"", "/home/one"),
            ("chmod 640 a.r b.r", "chmod", "/home/a.r"),
            ("mv *.r new/", "mv", "/home/a.r"),
            ("cp *.r new/", "cp", "/home/a.r"),
            ("synchronize remote", "upload", "/home/a.txt"),
            ("mkdir sub", "mkdir", "/home/sub"),
            ("ln a.r link", "failure", "/home/link"),
            ("ls", "ls", "/home"),
            ("ls new/*.r", "ls", "/home/new"),
        ] {
            for mode in ["continue", "abort", "on", "off"] {
                let (mut engine, fs, dir) = connected();
                write_files(dir.path(), &["a.txt", "b.txt"]);
                for name in ["a.r", "b.r"] {
                    fs.file(&format!("/home/{name}"), name);
                }
                for name in ["one", "two", "new"] {
                    fs.dir(&format!("/home/{name}"));
                }
                fs.set_broken(&[broken]);
                let script = format!("option batch {mode}\n{command}");
                let result = engine.execute_script(&script).await;
                assert_eq!(result.is_ok(), mode == "continue", "{mode}, {command}: {result:?}");

                let printed = errors(&mut engine);
                assert!(printed[0].contains("simulated"), "{mode}, {command}: {printed:?}");
                if mode == "continue" {
                    assert_eq!(printed[1..], ["Error: 1 item(s) failed."], "{command}");
                }
                let xml = engine.render_xml_log();
                let start = format!("<{tag}>");
                let entries = xml.split(&start).skip(1);
                let failures = entries.filter(|e| {
                    let element = e.split("\n  </").next().unwrap();
                    element.contains("simulated</message>")
                });
                assert_eq!(failures.count(), 1, "{mode}, {command}: {xml}");
                // The command itself has not failed when the file was skipped.
                let is_ended = mode != "continue" || tag == "failure";
                assert_eq!(xml.matches("<failure>").count(), usize::from(is_ended), "{mode}, {command}");
            }
        }
    }

    #[tokio::test]
    async fn commands_that_fail_leave_a_failure() {
        for script in ["cd missing", "open local:///no/such/directory", "nonsense"] {
            for mode in ["abort", "on", "continue"] {
                let (mut engine, _fs, _dir) = connected();
                let script = format!("option batch {mode}\n{script}");
                assert!(engine.execute_script(&script).await.is_err(), "{script}");
                let printed = errors(&mut engine);
                let message = printed[0].strip_prefix("Error: ").unwrap().replace('\'', "&apos;");
                let expected = format!("  <failure>\n    <message>{message}</message>\n  </failure>\n");
                let xml = engine.render_xml_log();
                assert_eq!(xml.matches("<failure>").count(), 1, "{script}: {xml}");
                assert!(xml.contains(&expected), "{script}: {xml}");
            }
        }
        // The session on the command line is not opened by a script.
        let mut engine = new_engine();
        assert!(engine.open_target("local:///no/such/directory").await.is_err());
        let xml = engine.render_xml_log();
        assert_eq!(xml.matches("<failure>").count(), 1, "{xml}");
        assert!(xml.contains("name=\"nosession\""), "{xml}");
    }

    #[tokio::test]
    async fn commands_are_recorded_with_full_paths() {
        let (mut engine, fs, _dir) = connected();
        fs.dir("/home/sub");
        fs.file("/home/sub/a.txt", "abc");
        fs.link("/home/sub/link", "/home/sub/a.txt");
        for command in [
            "cd sub",
            "pwd",
            "mkdir ../new",
            "ls *.txt",
            "ls *.none",
            "stat ./link",
            "checksum md5 a.txt",
            "chmod 640 a.txt",
            "call true",
            "rm a.txt",
            "rmdir /home/new",
        ] {
            engine.execute_line(command).await.unwrap();
        }
        assert!(engine.execute_line("call false").await.is_err());
        let xml = engine.render_xml_log();
        let element = |tag: &str, number: usize| {
            let element = xml.split(&format!("  <{tag}>\n")).nth(number).unwrap_or_else(|| panic!("{tag}: {xml}"));
            element.split(&format!("  </{tag}>\n")).next().unwrap().to_string()
        };
        assert!(element("cwd", 1).starts_with("    <cwd value=\"/home/sub\" />\n"));
        assert!(element("mkdir", 1).starts_with("    <filename value=\"/home/new\" />\n"));
        let listing = element("ls", 1);
        assert!(listing.starts_with("    <destination value=\"/home/sub\" />\n    <files>\n"), "{listing}");
        assert!(listing.contains("<filename value=\"a.txt\" />"), "{listing}");
        assert!(listing.contains("<size value=\"3\" />") && !listing.contains("link"), "{listing}");
        assert!(element("ls", 2).contains("    <files>\n    </files>\n"));
        let entry = element("stat", 1);
        assert!(entry.starts_with("    <filename value=\"/home/sub/link\" />\n    <file>\n"), "{entry}");
        assert!(entry.contains("<type value=\"L\" />"), "{entry}");
        let checksum = element("checksum", 1);
        assert!(checksum.contains("<checksum value=\"900150983cd24fb0d6963f7d28e17f72\" />"), "{checksum}");
        assert!(element("chmod", 1).contains("<permissions value=\"rw-r-----\" />"));
        assert!(element("rm", 1).starts_with("    <filename value=\"/home/sub/a.txt\" />\n"));
        assert!(xml.contains("  <rm recursive=\"true\">\n    <filename value=\"/home/new\" />"), "{xml}");
        assert!(element("call", 1).contains("<destination value=\"/home/sub\" />"));
        assert!(element("call", 2).contains("<message>Exit code 1</message>"));

        // The bytes that the command has printed can be had back.
        let line = engine.output_lines().iter().find(|line| line.starts_with("caf")).unwrap();
        assert_eq!(rscp_core::encode_name(line).as_ref(), b"caf\xe9");
    }

    #[test]
    fn listing_lines_are_those_of_winscp() {
        use chrono::TimeZone;
        let modified = Local.with_ymd_and_hms(2026, 3, 7, 9, 5, 2).unwrap();
        let mut entry = RemoteEntry {
            name: "a.txt".into(),
            full_path: "/home/a.txt".into(),
            kind: EntryKind::File,
            size: 1234567,
            modified: Some(modified.into()),
            permissions: Some(FilePermissions::new(0o640)),
            owner: Some("joe".into()),
            group: Some("administrators".into()),
            symlink_target: None,
            time_precision: TimePrecision::Second,
        };
        assert_eq!(
            listing_line(&entry, true),
            "-rw-r-----   0 joe      administrators   1234567 Mar  7  9:05:02 2026 a.txt"
        );
        entry.group = None;
        entry.time_precision = TimePrecision::Minute;
        assert_eq!(
            listing_line(&entry, false),
            "-rw-r-----   0 joe                 1234567 Mar  7  9:05 a.txt"
        );
        entry.time_precision = TimePrecision::Day;
        (entry.kind, entry.symlink_target) = (EntryKind::Symlink, Some("b/c".into()));
        let link = "rw-r-----   0 joe                 1234567 Mar  7 2026  a.txt -> b/c";
        assert_eq!(listing_line(&entry, true), format!("l{link}"));
        assert_eq!(listing_line(&entry, false), format!("L{link}"));
        let entry = RemoteEntry {
            kind: EntryKind::Directory,
            size: 0,
            modified: None,
            permissions: None,
            owner: None,
            ..entry
        };
        let dir = "---------   0                           0              a.txt";
        assert_eq!(listing_line(&entry, true), format!("d{dir}"));
        assert_eq!(listing_line(&entry, false), format!("D{dir}"));
    }

    #[tokio::test]
    async fn ls_and_stat_print_exact_sizes() {
        let (mut engine, fs, _dir) = connected();
        fs.file("/home/big.bin", &"x".repeat(12345));
        fs.link("/home/link", "/home/big.bin");
        engine.execute_line("ls *.bin").await.unwrap();
        let line = engine.take_output().remove(0);
        let words: Vec<&str> = line.split_whitespace().collect();
        assert_eq!((words[0], words[2]), ("-rw-------", "12345"), "{line}");
        assert!(words[3] == "Nov" && line.ends_with(" 2023 big.bin"), "{line}");

        engine.execute_line("stat link").await.unwrap();
        let line = engine.take_output().remove(0);
        assert!(line.starts_with('l') && line.ends_with(" link -> /home/big.bin"), "{line}");
        *fs.protocol.lock().unwrap() = Protocol::Ftp;
        engine.execute_line("stat link").await.unwrap();
        assert!(engine.take_output()[0].starts_with('L'));
    }

    #[tokio::test]
    async fn batch_continue_does_not_hide_errors_of_whole_commands() {
        let (mut engine, fs, _dir) = connected();
        fs.file("/home/dir/a", "a");
        fs.file("/home/b", "b");
        for name in ["dir", "secret"] {
            fs.dir(&format!("/home/{name}"));
        }
        fs.set_broken(&["/home/secret"]);
        engine.execute_line("option batch continue").await.unwrap();
        for line in [
            r"get missing b got\",
            "rm missing b",
            "mv missing b dir/",
            "cp missing b dir/",
            "mv dir/a /home/dir",
            "put -bogus a",
            "synchronize remote . /missing",
            "nonsense",
        ] {
            assert!(engine.execute_script(line).await.is_err(), "{line}");
            assert_eq!(errors(&mut engine).len(), 1, "{line}");
        }
        // No file can be copied or changed there.
        *fs.basic.lock().unwrap() = true;
        for line in ["cp b dir/a dir/*.new", "chmod 640 b dir/a"] {
            let error = run_error(&mut engine, line).await;
            assert!(error.contains("Unsupported"), "{line}: {error}");
        }
        assert_eq!(fs.paths(), ["/", "/home", "/home/b", "/home/dir", "/home/dir/a", "/home/secret"]);

        // Nothing is found in a directory that cannot be read.
        assert_eq!(skipped(&mut engine, "rm secret/*").await.len(), 1);
        engine.execute_line("option failonnomatch on").await.unwrap();
        assert!(run_error(&mut engine, "rm secret/*").await.contains("No file matching"));
    }

    #[tokio::test]
    async fn batch_continue_skips_a_directory_that_exists() {
        let (mut engine, fs, _dir) = connected();
        fs.dir("/home/x");
        let script = "option batch continue\nmkdir x\noption batch abort\nmkdir y\necho done";
        engine.execute_script(script).await.unwrap();
        assert!(fs.data("/home/y").is_some());
        assert_eq!(engine.output_lines().last().unwrap(), "done");
        let xml = engine.render_xml_log();
        assert_eq!(xml.matches("<mkdir>").count(), 2, "{xml}");
        assert_eq!(xml.matches("success=\"false\"").count(), 1, "{xml}");
        assert!(engine.execute_script("mkdir x\necho more").await.is_err());
        assert_eq!(engine.output_lines().last().unwrap(), "Error: Already exists: /home/x");

        // The original never skips these.
        engine.execute_line("option batch continue").await.unwrap();
        for line in ["stat missing", "cd missing"] {
            assert!(run_error(&mut engine, line).await.contains("/home/missing"), "{line}");
        }
        assert!(engine.render_xml_log().contains("<stat>"));
        *fs.basic.lock().unwrap() = true;
        assert!(run_error(&mut engine, "ln x link").await.contains("Unsupported"));
        // A listing of nothing is no error.
        engine.execute_line("ls *.none").await.unwrap();

        // The user can try it again.
        engine.execute_line("option batch off").await.unwrap();
        fs.set_broken(&["/home/x", "/home/z"]);
        let server = fs.clone();
        let questions = answering(&mut engine, move |asked| {
            if asked % 2 == 0 {
                server.set_broken(&[]);
            }
            ErrorChoice::Retry
        });
        engine.execute_line("mkdir z").await.unwrap();
        assert!(fs.data("/home/z").is_some());
        fs.set_broken(&["/home/x"]);
        engine.execute_line("ls x").await.unwrap();
        assert_eq!(questions.lock().unwrap().len(), 4);
        assert!(questions.lock().unwrap()[2].starts_with("/home/x: "));
    }

    #[tokio::test]
    async fn lost_connection_is_not_skipped() {
        let (mut engine, _fs, _dir) = connected();
        engine.execute_line("option batch continue").await.unwrap();
        let lost = || Err(CoreError::ConnectionLost("gone".into()));
        assert!(matches!(engine.is_handled("x", lost()).await, Err(CoreError::ConnectionLost(_))));
        engine.execute_line("close").await.unwrap();
        for line in ["mkdir x", "ln x y", "ls", "stat x"] {
            let result = engine.execute_script(line).await;
            assert!(matches!(result, Err(CoreError::ConnectionLost(_))), "{line}: {result:?}");
        }
    }

    #[tokio::test]
    async fn batch_abort_ends_at_the_first_file_that_failed() {
        for mode in ["abort", "on", "off"] {
            let (mut engine, fs, dir) = connected();
            write_files(dir.path(), &["a.txt", "b.txt", "c.txt"]);
            fs.set_broken(&["/home/b.txt"]);
            let script = format!("option batch {mode}\nput a.txt b.txt c.txt ./");
            let result = engine.execute_script(&script).await;
            assert!(matches!(result, Err(CoreError::PermissionDenied(_))), "{mode}: {result:?}");
            assert!(fs.data("/home/a.txt").is_some() && fs.data("/home/c.txt").is_none());
            assert_eq!(errors(&mut engine).len(), 1, "{mode}");
        }
    }

    #[tokio::test]
    async fn permissions_of_new_directories_are_set_in_spite_of_a_failed_file() {
        let (mut engine, fs, dir) = connected();
        write_files(dir.path(), &["tree/a", "tree/b", "tree/deep/c"]);
        engine.execute_line("option batch continue").await.unwrap();
        for (command, path) in [("put -permissions=640 tree", "tree"), ("sync remote -permissions=640", "synced")] {
            if path == "synced" {
                std::fs::rename(dir.path().join("tree"), dir.path().join("synced")).unwrap();
            }
            fs.set_broken(&[&format!("/home/{path}/b")]);
            assert_eq!(skipped(&mut engine, command).await.len(), 1, "{command}");
            assert_eq!(engine.transferred, 2, "{command}");
            assert_eq!(fs.mode(&format!("/home/{path}/a")), 0o640);
            assert_eq!(fs.mode(&format!("/home/{path}")), 0o750);
            assert_eq!(fs.mode(&format!("/home/{path}/deep")), 0o750);
        }
    }

    #[tokio::test]
    async fn refused_permissions_of_files_are_reported() {
        let (mut engine, fs, dir) = connected();
        write_files(dir.path(), &["a.txt", "tree/a", "tree/b"]);
        let refused = "/home/a.txt was uploaded, but its permissions could not be set to 0600";
        fs.set_fixed_modes(&["/home/a.txt", "/home/tree/a"]);
        let error = run_error(&mut engine, "put -delete -permissions=600 a.txt").await;
        assert!(error.contains(refused), "{error}");
        assert_eq!(fs.data("/home/a.txt").unwrap(), "a.txt");
        assert!(dir.path().join("a.txt").exists());
        let xml = engine.render_xml_log();
        assert_eq!(xml.matches("<upload>").count(), 1, "{xml}");
        assert!(xml.contains(refused), "{xml}");

        let ignoring = "put -permissions=600 -rawtransfersettings[1] IgnorePermErrors=1";
        engine.execute_line(&format!("{ignoring} a.txt")).await.unwrap();

        engine.execute_line("option batch continue").await.unwrap();
        let failed = skipped(&mut engine, "put -permissions=600 tree").await;
        assert!(failed.len() == 1 && failed[0].contains("/home/tree/a was uploaded"), "{failed:?}");
        assert_eq!(fs.data("/home/tree/b").unwrap(), "tree/b");
        assert_eq!(engine.transferred, 1);

        fs.file("/home/tree/old", "old");
        fs.remove("/home/tree/a", false, false).unwrap();
        let line = "synchronize remote -delete -permissions=600 tree tree";
        assert_eq!(skipped(&mut engine, line).await.len(), 1);
        assert!(fs.data("/home/tree/old").is_none() && fs.data("/home/tree/a").is_some());

        // Those of new directories are followed and ignored in the same way.
        engine.execute_line("option batch abort").await.unwrap();
        fs.set_fixed_modes(&["/home/new", "/home/sub"]);
        std::fs::create_dir_all(dir.path().join("outer").join("sub")).unwrap();
        for (command, path) in [
            ("put -permissions=640 tree new", "/home/new"),
            ("synchronize remote -permissions=640 outer", "/home/sub"),
        ] {
            let error = run_error(&mut engine, command).await;
            assert!(error.contains(path) && error.contains("0750"), "{command}: {error}");
            fs.remove(path, true, true).unwrap();
            let ignoring = format!("{command} -rawtransfersettings IgnorePermErrors=1");
            engine.execute_line(&ignoring).await.unwrap();
            assert_eq!(fs.mode(path), 0o600, "{command}");
        }
    }

    #[tokio::test]
    async fn every_file_has_its_own_record() {
        let (mut engine, fs, dir) = connected();
        write_files(dir.path(), &["tree/a", "tree/b", "tree/deep/c"]);
        engine.execute_line("put tree").await.unwrap();
        let output = engine.take_output();
        let local = |name: &str| dir.path().join("tree").join(name).to_string_lossy().into_owned();
        for line in [
            "Created directory /home/tree/deep".to_string(),
            format!("Uploaded {} -> /home/tree/a (6 B)", local("a")),
        ] {
            assert_eq!(output.iter().filter(|l| **l == line).count(), 1, "{line}: {output:?}");
        }
        let total = output.last().unwrap();
        assert!(total.starts_with(&format!("Uploaded {} -> /home/tree (", dir.path().join("tree").display())), "{total}");
        assert_eq!(output.len(), 6, "{output:?}");

        let xml = engine.render_xml_log();
        assert_eq!(xml.matches("<upload>").count(), 3, "{xml}");
        assert_eq!(xml.matches("<mkdir>").count(), 2, "{xml}");
        let record = format!(
            "  <upload>\n    <filename value=\"{}\" />\n    <destination value=\"/home/tree/a\" />\n    <size value=\"6\" />\n    <result success=\"true\" />\n  </upload>\n",
            local("a")
        );
        assert!(xml.contains(&record), "{xml}");

        fs.set_broken(&["/home/tree/deep"]);
        engine.execute_line("option batch continue").await.unwrap();
        assert_eq!(skipped(&mut engine, r"get tree got\").await.len(), 1);
        let xml = engine.render_xml_log();
        assert_eq!(xml.matches("<download>").count(), 3, "{xml}");
        assert_eq!(xml.matches("success=\"false\"").count(), 1, "{xml}");
        assert!(xml.contains("<message>/home/tree/deep: Permission denied: simulated</message>"), "{xml}");
    }

    #[tokio::test]
    async fn moved_files_are_recorded_as_removed() {
        let (mut engine, fs, _dir) = connected();
        fs.dir("/home/out");
        fs.file("/home/out/a", "content");
        engine.execute_line(r"get -delete out in\").await.unwrap();
        let output = engine.take_output();
        assert!(!output.iter().any(|line| line.contains("deleted")), "{output:?}");
        let xml = engine.render_xml_log();
        let (_, after) = xml.split_once("<download>").expect("the download");
        assert!(after.contains("<rm>\n    <filename value=\"/home/out/a\" />"), "{xml}");
    }

    #[tokio::test]
    async fn skipped_files_are_not_recorded() {
        let (mut engine, fs, dir) = connected();
        write_files(dir.path(), &["a.log", "b.txt"]);
        fs.file("/home/b.txt", "newer");
        let newer = SystemTime::now() + StdDuration::from_secs(86_400);
        fs.nodes.lock().unwrap().get_mut("/home/b.txt").unwrap().modified = newer;
        for command in ["put -filemask=*.txt a.log", "put -neweronly b.txt"] {
            engine.execute_line(command).await.unwrap();
            assert!(engine.take_output()[0].starts_with("Skipped "), "{command}");
        }
        let xml = engine.render_xml_log();
        assert_eq!(xml.matches("<upload>").count(), 0, "{xml}");

        // The reason is not only that it was cancelled.
        engine.execute_line("option confirm on").await.unwrap();
        assert!(engine.execute_line("put b.txt").await.is_err());
        let xml = engine.render_xml_log();
        assert_eq!(xml.matches("<upload>").count(), 1, "{xml}");
        assert!(xml.contains("option confirm off") && !xml.contains("cancelled"), "{xml}");
    }

    #[tokio::test]
    async fn first_error_names_the_file() {
        for (command, done) in [
            ("put tree", "Uploaded "),
            ("rm tree/*", "/home/tree/a"),
            ("synchronize remote tree tree", "Synchronized: 1 uploaded"),
        ] {
            let (mut engine, fs, dir) = connected();
            write_files(dir.path(), &["tree/a", "tree/b", "tree/c"]);
            fs.set_broken(&["/home/tree/b"]);
            let mut path = dir.path().join("tree").join("b").display().to_string();
            if !command.starts_with("put") {
                fs.dir("/home/tree");
            }
            if command.starts_with("rm") {
                for name in ["a", "b", "c"] {
                    fs.file(&format!("/home/tree/{name}"), name);
                }
                path = "/home/tree/b".into();
            }
            assert!(engine.execute_script(command).await.is_err(), "{command}");
            let output = engine.output_lines().to_vec();
            assert!(output.iter().any(|line| line.starts_with(done)), "{command}: {output:?}");
            let printed = errors(&mut engine);
            assert_eq!(printed.len(), 1, "{command}: {printed:?}");
            assert_eq!(printed[0].matches(&path).count(), 1, "{command}: {printed:?}");
        }
    }

    #[test]
    fn end_of_a_synchronization_names_its_item() {
        let undone = |path: &str, reason| rscp_core::UndoneSyncItem {
            item: SyncChecklistItem {
                relative_path: String::new(),
                is_dir: false,
                kind: SyncActionKind::UploadNew,
                local_size: None,
                remote_size: None,
                local_mtime: None,
                remote_mtime: None,
                selected: true,
            },
            path: path.into(),
            reason,
            half_written: false,
        };
        let refused = || CoreError::PermissionDenied("refused".into());
        let mut outcome = SyncOutcome {
            undone: vec![
                undone("/a", UndoneReason::Failed("Path not found: x".into())),
                undone("/b", UndoneReason::Failed(refused().to_string())),
                undone("/c", UndoneReason::NotReached),
            ],
            error: Some(refused()),
            ..Default::default()
        };
        let (failed, _) = sync_failures(&outcome);
        assert_eq!(failed.len(), 1, "{failed:?}");
        let end = sync_end_error(&mut outcome).unwrap();
        assert!(matches!(&end, CoreError::PermissionDenied(text) if text == "/b: refused"), "{end}");

        outcome.error = Some(CoreError::SomeFilesFailed { transferred: 0, failed });
        assert!(sync_end_error(&mut outcome).is_none());
        assert!(outcome.error.is_some());
    }

    /// Answers questions about errors and remembers them.
    fn answering(
        engine: &mut ScriptEngine,
        answers: impl Fn(usize) -> ErrorChoice + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<String>>> {
        let questions = Arc::new(Mutex::new(Vec::new()));
        let asked = questions.clone();
        engine.set_error_prompt(Arc::new(move |message| {
            let mut asked = asked.lock().unwrap();
            asked.push(message);
            Box::pin(std::future::ready(answers(asked.len())))
        }));
        questions
    }

    #[tokio::test]
    async fn user_decides_what_follows_an_error() {
        let start = || {
            let (mut engine, fs, dir) = connected();
            write_files(dir.path(), &["a", "b", "c", "d", "tree/a", "tree/b", "tree/c"]);
            fs.set_broken(&["/home/b", "/home/c", "/home/tree/b"]);
            engine.start_interactive();
            engine.confirm = false;
            (engine, fs, dir)
        };

        let (mut engine, fs, _dir) = start();
        let questions = answering(&mut engine, |_| ErrorChoice::Skip);
        assert_eq!(partial(&mut engine, "put a b c d ./").await.0, 2);
        assert_eq!(questions.lock().unwrap().len(), 2);
        assert!(questions.lock().unwrap()[0].contains("simulated"));
        assert!(fs.data("/home/d").is_some());

        let (mut engine, fs, _dir) = start();
        let questions = answering(&mut engine, |_| ErrorChoice::SkipAll);
        for asked in 1..=2 {
            // It holds for one command only.
            assert_eq!(partial(&mut engine, "put a b c d ./").await.0, 2);
            assert_eq!(questions.lock().unwrap().len(), asked);
        }
        assert!(fs.data("/home/d").is_some());

        let (mut engine, fs, _dir) = start();
        answering(&mut engine, |_| ErrorChoice::Abort);
        let result = engine.execute_script("put a b c d ./").await;
        assert!(matches!(result, Err(CoreError::PermissionDenied(_))), "{result:?}");
        assert!(fs.data("/home/a").is_some() && fs.data("/home/d").is_none());
        assert_eq!(errors(&mut engine).len(), 1);

        // About a directory it is asked in the end, and only what failed is tried again.
        let (mut engine, fs, _dir) = start();
        let server = fs.clone();
        let questions = answering(&mut engine, move |asked| {
            if asked == 2 {
                server.set_broken(&[]);
            }
            ErrorChoice::Retry
        });
        engine.execute_line("put tree").await.unwrap();
        assert_eq!(questions.lock().unwrap().len(), 2);
        assert!(questions.lock().unwrap()[0].starts_with("1 item(s) in '"));
        let mut writes = fs.writes.lock().unwrap().clone();
        writes.sort();
        assert_eq!(writes, ["/home/tree/a", "/home/tree/b", "/home/tree/c"]);

        // Not when commands are not typed by the user.
        let (mut engine, _fs, _dir) = start();
        let questions = answering(&mut engine, |_| ErrorChoice::Skip);
        engine.execute_line("option batch on").await.unwrap();
        assert!(run_error(&mut engine, "put a b c d ./").await.contains("simulated"));
        assert!(questions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn refused_permissions_of_directories_are_set_when_the_user_tries_again() {
        for (switch, broken) in [("", ""), ("-delete", ""), ("", "/home/tree/b")] {
            let (mut engine, fs, dir) = connected();
            write_files(dir.path(), &["tree/a", "tree/b", "tree/deep/c"]);
            engine.start_interactive();
            fs.set_broken(&[broken]);
            fs.set_fixed_modes(&["/home/tree", "/home/tree/deep"]);
            let server = fs.clone();
            let questions = answering(&mut engine, move |asked| {
                server.set_broken(&[]);
                let fixed: &[&str] = if asked == 1 { &["/home/tree"] } else { &[] };
                server.set_fixed_modes(fixed);
                ErrorChoice::Retry
            });
            let command = format!("put {switch} -permissions=640 tree");
            engine.execute_line(&command).await.unwrap();
            let first = if broken.is_empty() { "2 item(s)" } else { "3 item(s)" };
            let questions = questions.lock().unwrap();
            assert_eq!(questions.len(), 2, "{command}: {questions:?}");
            for (question, expected) in questions.iter().zip([first, "1 item(s)"]) {
                assert!(question.starts_with(expected), "{command}: {questions:?}");
            }
            assert_eq!(fs.mode("/home/tree"), 0o750, "{command}");
            assert_eq!(fs.mode("/home/tree/deep"), 0o750, "{command}");
            // The files are not uploaded again for that.
            let mut writes = fs.writes.lock().unwrap().clone();
            writes.sort();
            assert_eq!(writes, ["/home/tree/a", "/home/tree/b", "/home/tree/deep/c"], "{command}");
            assert_eq!(dir.path().join("tree").exists(), switch.is_empty());
        }

        // They are not forgotten either when the user gives up.
        let (mut engine, fs, dir) = connected();
        write_files(dir.path(), &["tree/a"]);
        engine.start_interactive();
        fs.set_fixed_modes(&["/home/tree"]);
        answering(&mut engine, |asked| match asked {
            1 => ErrorChoice::Retry,
            _ => ErrorChoice::Skip,
        });
        let (transferred, failed) = partial(&mut engine, "put -permissions=640 tree").await;
        assert_eq!(transferred, 1);
        assert_eq!(failed, ["/home/tree"]);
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
            delete_bin: None,
            overwrite_bin: None,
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

    #[tokio::test]
    async fn cd_goes_to_the_home_directory_told_by_the_server() {
        let (mut engine, fs, _dir) = connected();
        engine.sessions[0].home = None;
        fs.dir("/users/joe");
        engine.execute_line("cd /").await.unwrap();
        *fs.home.lock().unwrap() = Some("/users/joe".into());
        engine.execute_line("cd").await.unwrap();
        assert_eq!(engine.output_lines().last().unwrap(), "/users/joe");
    }

    #[tokio::test]
    async fn only_a_saved_directory_is_left_for_the_home_directory() {
        for protocol in [Protocol::Sftp, Protocol::Scp, Protocol::S3] {
            let (mut engine, fs, _dir) = connected();
            // Without asking the server, the session is there after it was connected.
            *fs.cwd.lock().unwrap() = "/missing".into();
            let cfg = SessionConfig {
                protocol,
                initial_remote_dir: Some("/missing".into()),
                ..Default::default()
            };
            // The home directory is not known when a saved one cannot be opened for the first time.
            for needs_dir in [true, false] {
                let entered = engine.enter_initial_dir(fs.as_ref(), &cfg, needs_dir).await;
                let error = entered.unwrap_err().to_string();
                assert!(error.contains("'/missing'"), "{protocol}: {error}");
            }
            *fs.home.lock().unwrap() = Some("/home".into());
            assert!(engine.enter_initial_dir(fs.as_ref(), &cfg, true).await.is_err());
            assert!(engine.output_lines().is_empty());

            let home = engine.enter_initial_dir(fs.as_ref(), &cfg, false).await.unwrap();
            assert_eq!(home.as_deref(), Some("/home"));
            assert_eq!(*fs.cwd.lock().unwrap(), "/home");
            let output = engine.take_output().join("\n");
            assert!(output.starts_with("Warning:") && output.contains("'/missing'"), "{output}");

            fs.dir("/missing");
            *fs.cwd.lock().unwrap() = "/missing".into();
            assert_eq!(engine.enter_initial_dir(fs.as_ref(), &cfg, true).await.unwrap(), None);
            assert_eq!(*fs.cwd.lock().unwrap(), "/missing");

            // Some accounts of S3 may only write. Their files must not get to another directory.
            fs.set_broken(&["/missing"]);
            for needs_dir in [true, false].into_iter().filter(|_| protocol == Protocol::S3) {
                let entered = engine.enter_initial_dir(fs.as_ref(), &cfg, needs_dir).await;
                assert_eq!(entered.unwrap(), None);
                assert_eq!(*fs.cwd.lock().unwrap(), "/missing");

                // Others are told that there is no such object, but may not list what is there.
                fs.set_broken(&[]);
                *fs.no_lists.lock().unwrap() = true;
                *fs.cwd.lock().unwrap() = "/server1".into();
                let entered = engine.enter_initial_dir(fs.as_ref(), &cfg, needs_dir).await;
                assert_eq!(entered.unwrap(), None);
                assert_eq!(*fs.cwd.lock().unwrap(), "/server1");
                *fs.no_lists.lock().unwrap() = false;
                *fs.cwd.lock().unwrap() = "/missing".into();
                fs.set_broken(&["/missing"]);
            }
        }
    }

    /// WebDAV server with the directories `/` and `/dir`, and with the file `/file`.
    async fn web_server() -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    // Closing the socket before everything is read would reset the connection.
                    while !request.ends_with(b"</D:propfind>") {
                        if socket.read_buf(&mut request).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let request = String::from_utf8_lossy(&request);
                    let path = request.split(' ').nth(1).unwrap_or_default();
                    let (status, kind) = match path {
                        "/" | "/dir" => ("207 Multi-Status", "<D:collection/>"),
                        "/file" => ("207 Multi-Status", ""),
                        _ => ("404 Not Found", ""),
                    };
                    let body = format!(
                        "<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>{path}</D:href><D:propstat><D:prop><D:resourcetype>{kind}</D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"
                    );
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        address
    }

    #[tokio::test]
    async fn open_fails_when_its_directory_cannot_be_opened() {
        let address = web_server().await;
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::new_machine_default();
        let mut sites = SiteStore::load(dir.path().join("sites.json")).unwrap();
        let mut cfg = parse_session_url(&format!("dav://{address}/file")).unwrap();
        cfg.name = "web".into();
        sites.upsert(SiteEntry::from_config(&cfg, "", &vault).unwrap()).unwrap();
        let mut engine = ScriptEngine::new(Arc::new(AcceptAllHostKeyVerifier), Some(sites), vault, None);

        for target in [format!("dav://{address}/file"), "web/file".to_string()] {
            let error = run_error(&mut engine, &format!("open {target}")).await;
            assert!(error.contains("'/file'"), "{target}: {error}");
            assert!(!engine.is_connected(), "{target}");
        }

        engine.execute_line("open web").await.unwrap();
        let output = engine.take_output().join("\n");
        assert!(output.contains("Warning:") && output.contains("'/file'"), "{output}");
        engine.execute_line("pwd").await.unwrap();
        assert_eq!(engine.take_output(), ["/"]);

        engine.execute_line(&format!("open dav://{address}/dir")).await.unwrap();
        engine.execute_line("pwd").await.unwrap();
        assert_eq!(engine.output_lines().last().unwrap(), "/dir");
        engine.execute_line("cd").await.unwrap();
        assert_eq!(engine.output_lines().last().unwrap(), "/");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn variables_in_the_local_directory_are_expanded() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("local://{}", dir.path().to_string_lossy().replace('\\', "/"));
        let line = format!(r#"open "{url}" -rawsettings LocalDirectory=%25SystemRoot%25\System32"#);
        let mut engine = new_engine();
        engine.execute_line(&line).await.unwrap();
        let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        assert_eq!(*engine.local_dir(), root.join("System32"));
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

        engine.execute_line(&format!("get dir/a.txt sub{MAIN_SEPARATOR}copy.txt")).await.unwrap();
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
        let get = format!("get -filemask=*.log -delete new.txt x.log .{MAIN_SEPARATOR}");
        engine.execute_line(&get).await.unwrap();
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

    /// In one test, as the time limit is shared by all sessions of the program.
    #[tokio::test]
    async fn reconnect_time_governs_interrupted_transfers() {
        let (mut engine, fs, dir) = connected();
        let factory: rscp_core::reconnect::FsFactory = Arc::new({
            let fs = fs.clone();
            move || {
                let fs: Arc<dyn RemoteFileSystem> = fs.clone();
                Box::pin(std::future::ready(Ok(fs)))
            }
        });
        engine.sessions[0].fs = Arc::new(ReconnectingFileSystem::from_existing(fs.clone(), factory));
        std::fs::write(dir.path().join("a.txt"), "0123456789").unwrap();
        std::fs::write(dir.path().join("b.txt"), "b").unwrap();
        let lose_connection = || *fs.write_quota.lock().unwrap() = Some(4);

        engine.execute_line("option reconnecttime 20").await.unwrap();
        for command in ["put a.txt", "synchronize remote"] {
            engine.take_output();
            lose_connection();
            engine.execute_line(command).await.unwrap();
            assert_eq!(fs.data("/home/a.txt").unwrap(), "0123456789");
            let output = engine.output_lines();
            let position = |text: &str| output.iter().position(|l| l.contains(text));
            let lost = position("Connection lost while transferring").expect(command);
            assert!(output[lost].contains("a.txt"), "{output:?}");
            assert!(position("Connection restored") > Some(lost), "{output:?}");
            fs.remove("/home/a.txt", false, false).unwrap();
        }

        // It ends the command in any mode, as the next file would fail as well.
        engine.execute_line("option reconnecttime off").await.unwrap();
        engine.execute_line("option batch continue").await.unwrap();
        for command in ["put a.txt b.txt ./", "synchronize remote"] {
            let _ = fs.remove("/home/b.txt", false, false);
            lose_connection();
            let result = engine.execute_line(command).await;
            assert!(matches!(result, Err(CoreError::ConnectionLost(_))), "{command}: {result:?}");
            assert!(fs.data("/home/b.txt").is_none(), "{command}");
        }
        ReconnectingFileSystem::set_reopen_time_limit(None);
    }

    // -- synchronization -----------------------------------------------------------------------

    #[tokio::test]
    async fn synchronize_goes_on_after_files_that_failed() {
        let (mut engine, fs, dir) = connected();
        write_files(dir.path(), &["a.txt", "b.txt", "c.txt"]);
        fs.file("/home/old.txt", "b.txt");
        fs.set_broken(&["/home/b.txt"]);

        // The first error ends the script unless told otherwise.
        let script = "synchronize remote -delete\necho done";
        let result = engine.execute_script(script).await;
        assert!(matches!(result, Err(CoreError::PermissionDenied(_))), "{result:?}");
        assert!(fs.data("/home/c.txt").is_none() && fs.data("/home/old.txt").is_some());
        assert!(!engine.output_lines().iter().any(|l| l == "done"));

        engine.execute_line("option batch continue").await.unwrap();
        engine.take_output();
        engine.execute_script("synchronize remote -delete").await.unwrap();
        assert_eq!(engine.transferred, 1);
        assert!(fs.data("/home/c.txt").is_some());
        // It can be the old name of the file.
        assert_eq!(fs.data("/home/old.txt").unwrap(), "b.txt");
        let output = engine.take_output().join("\n");
        assert!(output.contains("1 item(s) were not deleted"), "{output}");
        assert_eq!(output.matches("b.txt: Permission denied").count(), 1, "{output}");
        assert!(output.contains("Synchronized: 1 uploaded"), "{output}");
        assert!(output.ends_with("Error: 1 item(s) failed."), "{output}");
        assert!(engine.render_xml_log().contains("b.txt: Permission denied"));

        // The user can try it again.
        engine.execute_line("option batch off").await.unwrap();
        let server = fs.clone();
        answering(&mut engine, move |_| {
            server.set_broken(&[]);
            ErrorChoice::Retry
        });
        engine.execute_line("synchronize remote -delete").await.unwrap();
        assert_eq!(fs.data("/home/b.txt").unwrap(), "b.txt");
        assert!(fs.data("/home/old.txt").is_none());
        engine.execute_line("option failonnomatch on").await.unwrap();
        let nothing = run_error(&mut engine, "synchronize remote -delete").await;
        assert!(nothing.contains("Nothing to synchronize"), "{nothing}");
    }

    #[tokio::test]
    async fn synchronize_tells_what_it_has_done() {
        let (mut engine, fs, dir) = connected();
        write_files(dir.path(), &["a.txt", "sub/b.txt"]);
        fs.file("/home/old.txt", "old");
        engine.execute_line("synchronize -preview remote -delete").await.unwrap();
        let xml = engine.render_xml_log();
        assert_eq!(xml.matches("<difference>").count(), 4, "{xml}");
        for (action, path) in [
            ("uploadnew", dir.path().join("sub").join("b.txt").display().to_string()),
            ("deleteremote", "/home/old.txt".to_string()),
        ] {
            let record = format!(
                "    <action value=\"{action}\" />\n    <type value=\"-\" />\n    <filename value=\"{path}\" />\n"
            );
            assert!(xml.contains(&record), "{record}: {xml}");
        }

        engine.take_output();
        engine.execute_line("synchronize remote -delete").await.unwrap();
        let output = engine.take_output();
        for (path, target, size) in [("a.txt", "/home/a.txt", 5), ("sub/b.txt", "/home/sub/b.txt", 9)] {
            let source = path.split('/').fold(dir.path().to_path_buf(), |dir, name| dir.join(name));
            let line = format!("Uploaded {} -> {target} ({size} B)", source.display());
            assert_eq!(output.iter().filter(|l| **l == line).count(), 1, "{line}: {output:?}");
        }
        assert!(output.iter().any(|l| l == "'/home/old.txt' deleted"), "{output:?}");
        assert!(output.iter().any(|l| l == "Created directory /home/sub"), "{output:?}");
        assert!(output.last().unwrap().starts_with("Synchronized: 2 uploaded"), "{output:?}");
        let xml = engine.render_xml_log();
        for (tag, count) in [("upload", 2), ("mkdir", 1), ("rm", 1), ("failure", 0)] {
            assert_eq!(xml.matches(&format!("<{tag}>")).count(), count, "{tag}: {xml}");
        }
    }

    #[tokio::test]
    async fn newer_only_does_not_keep_an_incomplete_file() {
        let (mut engine, fs, dir) = connected();
        // Elsewhere an incomplete file is deleted, or has a name of its own.
        *fs.protocol.lock().unwrap() = Protocol::Ftp;
        let whole = "some content\n".repeat(100);
        let set_newer = |path: &str| {
            let newer = SystemTime::now() + StdDuration::from_secs(86_400);
            fs.nodes.lock().unwrap().get_mut(path).unwrap().modified = newer;
        };
        std::fs::write(dir.path().join("a.txt"), &whole).unwrap();
        *fs.write_quota.lock().unwrap() = Some(100);
        assert!(engine.execute_line("synchronize remote").await.is_err());
        assert_eq!(fs.data("/home/a.txt").unwrap().len(), 100);

        // Both are newer in the target, but the other one is complete.
        write_files(dir.path(), &["theirs.txt"]);
        fs.file("/home/theirs.txt", "newer");
        set_newer("/home/a.txt");
        set_newer("/home/theirs.txt");
        let command = "synchronize remote -neweronly -criteria=size";
        engine.execute_line(&format!("{command} -preview")).await.unwrap();
        let output = engine.take_output().join("\n");
        assert!(output.contains("a.txt") && !output.contains("theirs.txt"), "{output}");
        engine.execute_line(command).await.unwrap();
        assert_eq!(fs.data("/home/a.txt").unwrap(), whole);
        assert_eq!(fs.data("/home/theirs.txt").unwrap(), "newer");
        engine.execute_line("synchronize remote -criteria=size").await.unwrap();
        assert_eq!(fs.data("/home/theirs.txt").unwrap(), "theirs.txt");
    }

    #[tokio::test]
    async fn synchronize_knows_what_it_has_left_incomplete_when_it_tries_again() {
        let (mut engine, fs, dir) = connected();
        // Elsewhere an incomplete file is deleted, or has a name of its own.
        *fs.protocol.lock().unwrap() = Protocol::Ftp;
        std::fs::write(dir.path().join("a.txt"), "some content\n".repeat(100)).unwrap();
        *fs.write_quota.lock().unwrap() = Some(100);
        *fs.write_error.lock().unwrap() = std::io::ErrorKind::Other;
        engine.execute_line("option batch off").await.unwrap();
        let server = fs.clone();
        let questions = answering(&mut engine, move |asked| {
            // Somebody else stores the file in the meantime.
            server.file("/home/a.txt", "theirs");
            let newer = SystemTime::now() + StdDuration::from_secs(86_400);
            server.nodes.lock().unwrap().get_mut("/home/a.txt").unwrap().modified = newer;
            if asked == 1 { ErrorChoice::Retry } else { ErrorChoice::Skip }
        });
        // It is not reported as done.
        assert_eq!(partial(&mut engine, "synchronize remote").await.1.len(), 1);
        assert_eq!(questions.lock().unwrap().len(), 2);
        assert_eq!(fs.data("/home/a.txt").unwrap(), "theirs");
    }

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
        let criterion = |time, size| SyncCriteria { time, size }.criterion();
        assert_eq!(criterion(false, false), SyncCriterion::Size);
        assert_eq!(criterion(true, false), SyncCriterion::Time);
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
