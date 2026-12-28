mod console;
mod events;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use console::{
    console_questions, master_password_from_file, master_password_prompt, ConsoleVerifier,
};
use rscp_core::sync::SyncOutcome;
use rscp_core::{
    encode_name, expand_local_path, AcceptAllHostKeyVerifier, AuthMethod, DeleteLocalFn,
    FileErrorPolicy, HostKeyVerifier, ItemReport, OverwriteChoice, OverwritePolicy,
    OverwritePromptFn, OverwriteQuery, RecycleBin, SessionConfig, SyncDirection, SyncEngine,
    SyncHooks, SyncOptions,
};
use rscp_script::{
    check_sync_roots, connect_session_with_known_hosts, console_error_prompt, decode_script,
    describe_failure, describe_item, expand_command, mask_command_secrets, mask_session_url,
    parse_session_url, split_args, split_switch, sync_end_error, sync_failures, AnswerLimit,
    BatchMode, ErrorPromptFn, ScriptEngine, XmlSessionLogger,
};
use rscp_storage::{
    import_ssh_config, import_winscp_ini, import_winscp_ini_with, winscp_ini_is_protected,
    ImportConflict, ImportReport, KnownHostsStore, MasterPasswordPrompt, SiteEntry, SiteStore,
    StorageError, StoreHostKeyVerifier, SyncProfileStore, Vault, VerifyPolicy,
};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Asks for the Master Password that the passwords in a `WinSCP.ini` file are under.
const WINSCP_MASTER_PASSWORD: &str = "Master Password of WinSCP: ";

#[derive(Parser)]
#[command(
    name = "rscp",
    version,
    about = "RustSCP - WinSCP-compatible multi-protocol file transfer & automation CLI",
    after_help = "Switches of WinSCP are accepted as well, for example:\n  rscp /ini=nul /log=session.log /loglevel=1 /xmllog=session.xml /script=deploy.txt /parameter // first second\n  rscp /command \"open sftp://user@example.com/ -hostkey=\"\"...\"\"\" \"put file.txt\" \"exit\""
)]
struct Cli {
    /// Session to open before the commands: a URL or a saved site name
    session: Option<String>,

    /// Execute commands from a WinSCP-compatible script file (also supports /script=...)
    #[arg(long)]
    script: Option<PathBuf>,

    /// Execute one or more script commands (also supports /command ...)
    #[arg(long, allow_hyphen_values = true)]
    command: Vec<String>,

    /// Value of %1%, %2%... in the script (also supports /parameter // ...)
    #[arg(long, allow_hyphen_values = true)]
    parameter: Vec<String>,

    /// Write WinSCP-compatible XML session log (also supports /xmllog=...)
    #[arg(long)]
    xmllog: Option<PathBuf>,

    /// Write timestamped session log to a file (also supports /log=...)
    #[arg(long)]
    log: Option<PathBuf>,

    /// Level of the session log, from -1 to 2 (also supports /loglevel=...)
    #[arg(long, allow_hyphen_values = true)]
    loglevel: Option<String>,

    /// Rename the session log at a size, [<count>*]<size>[K|M|G] (also supports /logsize=...)
    #[arg(long)]
    logsize: Option<String>,

    /// Use sites from a WinSCP.ini file, or no sites and stored host keys with "nul" (also supports /ini=...)
    #[arg(long)]
    ini: Option<PathBuf>,

    /// Override a configuration setting, name=value (also supports /rawconfig ...)
    #[arg(long)]
    rawconfig: Vec<String>,

    /// Override a transfer setting, name=value (also supports /rawtransfersettings ...)
    #[arg(long)]
    rawtransfersettings: Vec<String>,

    /// Never ask the user, for example in a scheduled task (also supports /nointeractiveinput)
    #[arg(long, default_value_t = false)]
    nointeractiveinput: bool,

    /// Switch or parameter for opening SESSION, for example -privatekey=key.ppk
    #[arg(long, hide = true, allow_hyphen_values = true)]
    open_arg: Vec<String>,

    /// Accept new SSH host keys automatically (TOFU)
    #[arg(long, default_value_t = false)]
    accept_new_hostkey: bool,

    /// Insecure: accept any SSH host key without checking known_hosts
    #[arg(long, default_value_t = false)]
    insecure_hostkey: bool,

    /// Custom path to sites.json (portable mode)
    #[arg(long)]
    sites_file: Option<PathBuf>,

    /// Take the Master Password from the first line of this file instead of asking for it; with --ini, that of WinSCP
    #[arg(long)]
    master_password_file: Option<PathBuf>,

    #[command(subcommand)]
    subcommand: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Open an interactive session REPL to a URL or saved Site
    Open {
        /// Session URL (e.g. sftp://user@host/path) or saved site name
        target: String,
    },
    /// Manage saved sites & import from WinSCP.ini or ~/.ssh/config
    Site {
        #[command(subcommand)]
        action: SiteAction,
    },
    /// Synchronize a local directory with a remote session URL, or run a saved profile
    ///
    /// It goes on after a file that fails. Then nothing is deleted, and the exit code is 1.
    Sync(SyncArgs),
}

#[derive(clap::Args)]
struct SyncArgs {
    #[arg(required_unless_present_any = ["profile", "list_profiles"])]
    local_dir: Option<PathBuf>,
    #[arg(required_unless_present_any = ["profile", "list_profiles"])]
    remote_url: Option<String>,
    /// local, remote or both
    #[arg(long, default_value = "remote")]
    direction: String,
    #[arg(long, default_value_t = false)]
    delete: bool,
    #[arg(long, default_value_t = false)]
    dry_run: bool,
    /// Seconds to add to the times of the server before they are compared
    #[arg(long, allow_negative_numbers = true)]
    time_offset: Option<i64>,
    /// Run a saved synchronization profile, which has the site, the directories and the options
    #[arg(
        long,
        conflicts_with_all = ["local_dir", "remote_url", "direction", "delete", "time_offset"]
    )]
    profile: Option<String>,
    /// List the saved synchronization profiles
    #[arg(
        long,
        conflicts_with_all = [
            "local_dir", "remote_url", "direction", "delete", "time_offset", "profile", "dry_run",
        ]
    )]
    list_profiles: bool,
}

#[derive(Subcommand)]
enum SiteAction {
    List,
    Add {
        #[arg(long)]
        name: String,
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "")]
        folder: String,
    },
    Remove {
        name: String,
    },
    ImportWinscp {
        ini_path: PathBuf,
        /// Replace sites that exist already, instead of skipping them
        #[arg(long, default_value_t = false)]
        overwrite: bool,
    },
    ImportSsh {
        config_path: PathBuf,
        /// Replace sites that exist already, instead of skipping them
        #[arg(long, default_value_t = false)]
        overwrite: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SwitchKind {
    /// `/name=value`
    Value,
    /// `/name`
    Flag,
    /// `/name value1 value2 ...`, up to the next switch
    List,
    /// Switch of the session given on the command line, the same as of the `open` command
    Session,
    /// Settings of the session, `/rawsettings name=value ...`
    SessionList,
    /// Has no meaning here, the program always runs in a console
    Ignored,
    Help,
}

/// Switches of WinSCP that can be followed. Any other one is an error.
const WINSCP_SWITCHES: &[(&str, SwitchKind)] = &[
    ("script", SwitchKind::Value),
    ("xmllog", SwitchKind::Value),
    ("log", SwitchKind::Value),
    ("loglevel", SwitchKind::Value),
    ("logsize", SwitchKind::Value),
    ("ini", SwitchKind::Value),
    ("command", SwitchKind::List),
    ("parameter", SwitchKind::List),
    ("rawconfig", SwitchKind::List),
    ("rawtransfersettings", SwitchKind::List),
    ("nointeractiveinput", SwitchKind::Flag),
    ("console", SwitchKind::Ignored),
    ("help", SwitchKind::Help),
    ("h", SwitchKind::Help),
    ("?", SwitchKind::Help),
    ("rawsettings", SwitchKind::SessionList),
    ("username", SwitchKind::Session),
    ("password", SwitchKind::Session),
    ("newpassword", SwitchKind::Session),
    ("privatekey", SwitchKind::Session),
    ("passphrase", SwitchKind::Session),
    ("passwordsfromfiles", SwitchKind::Session),
    ("clientcert", SwitchKind::Session),
    ("hostkey", SwitchKind::Session),
    ("certificate", SwitchKind::Session),
    ("timeout", SwitchKind::Session),
    ("passive", SwitchKind::Session),
    ("implicit", SwitchKind::Session),
    ("explicit", SwitchKind::Session),
    ("explicittls", SwitchKind::Session),
    ("explicitssl", SwitchKind::Session),
    ("sessionname", SwitchKind::Session),
    ("filezilla", SwitchKind::Session),
];

struct WinscpSwitch {
    name: &'static str,
    kind: SwitchKind,
    value: Option<String>,
}

/// Recognizes a WinSCP switch, `/name` or `-name`.
fn winscp_switch(arg: &str) -> Option<WinscpSwitch> {
    let (name, value) = split_switch(arg, &['/', '-'])?;
    let (name, kind) = WINSCP_SWITCHES
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(&name))?;
    Some(WinscpSwitch {
        name,
        kind: *kind,
        value,
    })
}

/// Normalize classic WinSCP switches (`/script=...`, `/command ...`, `/privatekey=...`) to POSIX `--` flags.
/// A `/switch` that RustSCP cannot follow is an error.
fn normalize_winscp_args(raw: impl IntoIterator<Item = String>) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut iter = raw.into_iter();
    out.extend(iter.next());
    // Flag receiving the parameters that follow a list switch, with the number of those left.
    let mut list: Option<(&str, usize)> = None;
    let mut only_params = false;
    let mut subcommand = false;
    for arg in iter {
        let switch = if only_params { None } else { winscp_switch(&arg) };
        if let Some(switch) = switch {
            list = None;
            let value = switch.value.as_deref();
            match switch.kind {
                SwitchKind::Value => match value.filter(|v| !v.is_empty()) {
                    Some(value) => out.push(format!("--{}={value}", switch.name)),
                    None => bail!("Switch '/{0}' needs a value, /{0}=<value>", switch.name),
                },
                SwitchKind::Flag => out.push(format!("--{}", switch.name)),
                SwitchKind::Ignored => {}
                SwitchKind::Help => out.push("--help".into()),
                SwitchKind::Session => out.push(match value {
                    Some(value) => format!("--open-arg=-{}={value}", switch.name),
                    None => format!("--open-arg=-{}", switch.name),
                }),
                SwitchKind::List | SwitchKind::SessionList => {
                    let limit = match value.map(str::trim).filter(|v| !v.is_empty()) {
                        Some(count) => count.parse().ok().with_context(|| {
                            format!("Switch '/{}' accepts only the number of its parameters as a value", switch.name)
                        })?,
                        None => usize::MAX,
                    };
                    let flag = if switch.kind == SwitchKind::SessionList {
                        out.push(format!("--open-arg=-{}", switch.name));
                        "open-arg"
                    } else {
                        switch.name
                    };
                    list = Some((flag, limit));
                }
            }
            continue;
        }
        if !only_params && (arg == "//" || (arg == "--" && list.is_some())) {
            only_params = true;
            if list.is_none() {
                out.push("--".into());
            }
            continue;
        }
        let is_posix_flag = !only_params && arg.starts_with("--");
        // An unknown switch does not belong to the list, it could be a mistyped option.
        let marks: &[char] = if list.is_some() { &['/', '-'] } else { &['/'] };
        if !only_params && !subcommand && !is_posix_flag && split_switch(&arg, marks).is_some() {
            let name = arg.split(['=', ':', '[']).next().unwrap_or(&arg);
            bail!("Switch '{name}' of WinSCP is not supported by RustSCP");
        }
        if !is_posix_flag {
            if let Some((flag, left)) = &mut list {
                if *left > 0 {
                    *left -= 1;
                    out.push(format!("--{flag}={arg}"));
                    continue;
                }
            }
        }
        list = None;
        subcommand |= matches!(arg.as_str(), "open" | "site" | "sync");
        out.push(arg);
    }
    Ok(out)
}

/// Arguments of the process. When it was started with switches of WinSCP, the command line is split
/// by its quoting rules, where a backslash before a quote has no special meaning.
fn raw_arguments() -> Vec<String> {
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    #[cfg(windows)]
    if args.iter().skip(1).any(|a| winscp_switch(a).is_some()) {
        return split_args(&windows_command_line());
    }
    args
}

#[cfg(windows)]
fn windows_command_line() -> String {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCommandLineW() -> *const u16;
    }
    // SAFETY: GetCommandLineW takes no arguments and returns a pointer to a null-terminated
    // string that stays valid and unchanged for the lifetime of the process.
    unsafe {
        let text = GetCommandLineW();
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    }
}

fn parse_cli(raw: Vec<String>) -> Result<Cli, ExitCode> {
    let args = match normalize_winscp_args(raw) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("Error: {e}");
            return Err(ExitCode::FAILURE);
        }
    };
    Cli::try_parse_from(&args).map_err(|e| {
        if !e.use_stderr() {
            let _ = e.print();
            return ExitCode::SUCCESS;
        }
        let mut message = e.to_string();
        for arg in &args {
            message = message.replace(arg.as_str(), &mask_session_url(arg));
        }
        eprintln!("{message}");
        ExitCode::FAILURE
    })
}

fn parse_sync_direction(direction: &str) -> Result<SyncDirection> {
    match direction.to_ascii_lowercase().as_str() {
        "local" => Ok(SyncDirection::Local),
        "remote" => Ok(SyncDirection::Remote),
        "both" => Ok(SyncDirection::Both),
        other => anyhow::bail!(
            "Invalid --direction '{other}' (expected local, remote, or both)"
        ),
    }
}

/// `/ini=nul` stands for no configuration at all: no sites and no stored host keys.
fn without_configuration(cli: &Cli) -> bool {
    cli.ini
        .as_deref()
        .is_some_and(|p| p.as_os_str().eq_ignore_ascii_case("nul"))
}

/// Verifier that asks the user, if there can be one, and the store with the known host keys.
fn build_verifier(
    cli: &Cli,
    limit: &AnswerLimit,
) -> Result<(Arc<dyn HostKeyVerifier>, Option<Arc<KnownHostsStore>>)> {
    let (keys, known_hosts) = host_key_policy(cli)?;
    if cli.nointeractiveinput || !io::stdin().is_terminal() {
        return Ok((keys, known_hosts));
    }
    // Like in the original, a key that could not be saved is not offered to be accepted.
    let saved_to = known_hosts.clone().filter(|_| !without_configuration(cli));
    let verifier = ConsoleVerifier::new(keys, saved_to, console_questions(limit.clone()));
    Ok((Arc::new(verifier), known_hosts))
}

fn host_key_policy(cli: &Cli) -> Result<(Arc<dyn HostKeyVerifier>, Option<Arc<KnownHostsStore>>)> {
    if cli.insecure_hostkey {
        return Ok((Arc::new(AcceptAllHostKeyVerifier), None));
    }
    let store = Arc::new(if without_configuration(cli) {
        if cli.accept_new_hostkey {
            bail!("--accept-new-hostkey cannot be used with /ini=nul, the new host key cannot be stored");
        }
        KnownHostsStore::load(missing_file(cli))?
    } else {
        KnownHostsStore::load_default()?
    });
    let policy = if cli.accept_new_hostkey {
        VerifyPolicy::AcceptNew
    } else {
        VerifyPolicy::Strict
    };
    let verifier = Arc::new(StoreHostKeyVerifier::new(store.clone(), policy, None));
    Ok((verifier, Some(store)))
}

/// Path below the INI file, which cannot exist; stores loaded from it are empty.
fn missing_file(cli: &Cli) -> PathBuf {
    cli.ini.clone().unwrap_or_default().join("store.json")
}

/// Text of a file in UTF-8 or, as Windows programs export it, in UTF-16.
fn read_text(path: &Path) -> Result<String> {
    let cannot_read = || format!("Cannot read {}", path.display());
    let bytes = std::fs::read(path).with_context(cannot_read)?;
    decode_script(&bytes).with_context(cannot_read)
}

/// Sites of the text of a `WinSCP.ini` file. When `ask` has no answer to the question for the Master
/// Password that they need, the passwords under it are left out and the reason is returned as well.
fn winscp_sites(
    content: &str,
    vault: &Vault,
    ask: &MasterPasswordPrompt,
) -> Result<(Vec<SiteEntry>, Option<String>)> {
    if !winscp_ini_is_protected(content) {
        return Ok((import_winscp_ini(content, vault)?, None));
    }
    let mut wrong_answers = 0;
    loop {
        match ask(wrong_answers) {
            Ok(master) => match import_winscp_ini_with(content, vault, Some(&master)) {
                Err(StorageError::WrongImportPassword) => wrong_answers += 1,
                sites => return Ok((sites?, None)),
            },
            Err(reason) if wrong_answers == 0 => {
                return Ok((import_winscp_ini(content, vault)?, Some(reason)));
            }
            Err(reason) => bail!("The passwords of WinSCP cannot be read: {reason}"),
        }
    }
}

fn describe_locked_passwords(reason: &str) -> String {
    format!("Passwords under the Master Password of WinSCP were left out: {reason}.")
}

/// Sites of a `WinSCP.ini` file. A missing file is an empty configuration, like in WinSCP. Without
/// `ask`, none of the sites is going to be opened.
fn load_ini_sites(
    cli: &Cli,
    ini: &Path,
    vault: &Vault,
    ask: Option<&MasterPasswordPrompt>,
) -> Result<SiteStore> {
    let mut store = SiteStore::load(missing_file(cli))?;
    if without_configuration(cli) || !ini.exists() {
        return Ok(store);
    }
    let content = read_text(ini)?;
    let Some(ask) = ask else {
        store.import_sites(import_winscp_ini(&content, vault)?, ImportConflict::Replace);
        return Ok(store);
    };
    let (sites, locked) = winscp_sites(&content, vault, ask)?;
    if let Some(reason) = locked.as_ref().filter(|_| cli.master_password_file.is_some()) {
        bail!("The passwords of WinSCP cannot be read: {reason}");
    }
    let report = store.import_sites(sites, ImportConflict::Replace);
    if !report.passwords_lost.is_empty() {
        eprintln!(
            "Passwords of {} site(s) in {} could not be read: {}",
            report.passwords_lost.len(),
            ini.display(),
            report.passwords_lost.join(", ")
        );
    }
    if let Some(reason) = locked {
        eprintln!("{}", describe_locked_passwords(&reason));
    }
    Ok(store)
}

/// Whether one of the sites may be opened, as far as the commands tell that before they are run.
fn may_open_site(cli: &Cli, commands: &[String]) -> bool {
    let is_url = |text: &str| text.contains("://");
    let opens_site = |command: &String| {
        // Commands can be shortened.
        let start = command.trim_start().get(..3);
        start.is_some_and(|start| start.eq_ignore_ascii_case("ope")) && !is_url(command)
    };
    // Without commands, the user types them.
    commands.is_empty()
        || cli.session.as_deref().is_some_and(|session| !is_url(session))
        || commands.iter().any(opens_site)
}

fn load_site_store(cli: &Cli) -> Result<SiteStore> {
    let store = match &cli.sites_file {
        Some(p) => SiteStore::load(p)?,
        None => SiteStore::load_default()?,
    };
    Ok(store)
}

/// Sites for the command `open`.
fn load_session_sites(
    cli: &Cli,
    vault: &Vault,
    ask: Option<&MasterPasswordPrompt>,
) -> Result<SiteStore> {
    match (&cli.sites_file, &cli.ini) {
        (Some(p), _) => Ok(SiteStore::load(p)?),
        (None, Some(ini)) => load_ini_sites(cli, ini, vault, ask),
        (None, None) => Ok(SiteStore::load_default()?),
    }
}

/// The Master Password of the configuration that is used, from a file or from the user.
fn master_password(
    cli: &Cli,
    question: &'static str,
    limit: &AnswerLimit,
) -> Arc<MasterPasswordPrompt> {
    match &cli.master_password_file {
        Some(path) => master_password_from_file(path.clone()),
        None => master_password_prompt(question, cli.nointeractiveinput, limit.clone()),
    }
}

/// Vault for the secrets of `store`. With a Master Password it stays locked until a secret is needed.
fn open_vault(cli: &Cli, store: &SiteStore, limit: &AnswerLimit) -> Vault {
    store.initial_vault_asking(master_password(cli, "Master Password: ", limit))
}

/// Questions wait forever only when the user types the commands. A scheduled task can have a
/// console, too, but nobody sees them there.
fn answer_limit(cli: &Cli) -> AnswerLimit {
    let is_script = cli.script.is_some() || !cli.command.is_empty();
    AnswerLimit::new(is_script.then_some(AnswerLimit::SCRIPT))
}

/// For questions of a subcommand that can be in a scheduled task as well.
fn subcommand_limit() -> AnswerLimit {
    AnswerLimit::new(Some(AnswerLimit::SCRIPT))
}

fn build_engine(cli: &Cli, commands: &[String], limit: &AnswerLimit) -> Result<ScriptEngine> {
    let mut vault = Vault::new_machine_default();
    let ask = may_open_site(cli, commands)
        .then(|| master_password(cli, WINSCP_MASTER_PASSWORD, limit));
    let is_default = cli.sites_file.is_none() && cli.ini.is_none();
    let mut unreadable = None;
    let store = match load_session_sites(cli, &vault, ask.as_deref()) {
        Ok(store) => Some(store),
        // Sessions given by a URL do not need it.
        Err(e) if is_default => {
            eprintln!("Warning: The saved sites cannot be opened. {e}");
            unreadable = Some(e.to_string());
            None
        }
        Err(e) => return Err(e),
    };
    if let Some(store) = store.as_ref().filter(|store| store.has_master_password()) {
        vault = open_vault(cli, store, limit);
    }
    let (verifier, known_hosts) = build_verifier(cli, limit)?;
    let mut engine = ScriptEngine::new(verifier, store, vault, cli.xmllog.clone());
    if let Some(reason) = unreadable {
        engine.set_unreadable_sites(reason);
    }
    if let Some(known_hosts) = known_hosts {
        engine.set_known_hosts(known_hosts);
    }
    if without_configuration(cli) {
        engine.forbid_storing_host_keys();
    }
    engine.set_parameters(cli.parameter.clone());
    engine.set_raw_transfer_settings(cli.rawtransfersettings.clone())?;
    if !cli.nointeractiveinput {
        // Asked only with `option batch off`, where the original waits without a limit, too.
        set_prompts(&mut engine, console_error_prompt(AnswerLimit::default()));
    }
    Ok(engine)
}

/// Questions about the files of a command. The one after an error needs somebody to answer it.
fn set_prompts(engine: &mut ScriptEngine, error_prompt: Option<ErrorPromptFn>) {
    engine.set_overwrite_prompt(overwrite_prompt());
    if let Some(prompt) = error_prompt {
        engine.set_error_prompt(prompt);
    }
}

/// Follows `/rawconfig` settings that have a counterpart here, any other one is an error.
fn apply_raw_config(cli: &mut Cli) -> Result<()> {
    let mut logging = None;
    let mut log_file = None;
    let mut log_size = None;
    let mut log_count = "0";
    for setting in &cli.rawconfig {
        let (name, value) = setting
            .split_once('=')
            .context("/rawconfig expects parameters in the form setting=value")?;
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "logging\\logging" => logging = Some(value != "0"),
            "logging\\logfilename" => log_file = Some(PathBuf::from(value)),
            "logging\\logprotocol" => {
                cli.loglevel.get_or_insert_with(|| value.to_string());
            }
            "logging\\logmaxsize" => log_size = Some(value),
            "logging\\logmaxcount" => log_count = value,
            "logging\\logfileappend" if value != "0" => {}
            "logging\\logsensitive" if value == "0" => {}
            _ if lower.starts_with("interface\\updates\\") => {}
            _ => bail!("Configuration setting '{name}' of /rawconfig is not supported by RustSCP"),
        }
    }
    if logging == Some(true) && cli.log.is_none() {
        cli.log = Some(log_file.context(
            "Configuration setting 'Logging\\Logging' needs 'Logging\\LogFileName' as well",
        )?);
    }
    if let Some(size) = log_size {
        cli.logsize.get_or_insert_with(|| format!("{log_count}*{size}"));
    }
    Ok(())
}

/// Limits of the session log, `[<count>*]<size>[K|M|G]`.
fn parse_log_size(value: &str) -> Result<LogLimits> {
    let parse = || {
        let (count, size) = value.split_once('*').unwrap_or(("0", value));
        let size = size.trim();
        let digits = size.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(size.len());
        let (number, unit) = size.split_at(digits);
        let factor = match unit.trim().to_ascii_uppercase().as_str() {
            "" => 1,
            "K" => 1 << 10,
            "M" => 1 << 20,
            "G" => 1 << 30,
            _ => return None,
        };
        Some(LogLimits {
            max_size: number.parse::<u64>().ok()?.checked_mul(factor)?,
            max_count: count.trim().parse().ok()?,
        })
    };
    parse().with_context(|| {
        format!("Invalid log size '{value}', expected [<count>*]<size>[K|M|G], for example 5*10M")
    })
}

/// Level of the session log. Passwords are never logged, not even with `*`.
fn parse_log_level(value: &str) -> Result<i32> {
    if value.contains('*') && !value.contains("*-") {
        eprintln!("Passwords and other sensitive information are never logged, '*' of the log level has no effect.");
    }
    let number = value.replacen("*-", "", 1).replacen('*', "", 1);
    match number.trim() {
        "" => Ok(0),
        n => n
            .parse()
            .ok()
            .filter(|level| (-1..=2).contains(level))
            .with_context(|| format!("Invalid log level '{value}', expected a number from -1 to 2")),
    }
}

/// Expands `%VARIABLE%` and the patterns `!Y`, `!M`, `!D`, `!T`, `!P` and `!!` in the name of a log file.
fn expand_log_name(path: &Path) -> Result<PathBuf> {
    let now = chrono::Local::now();
    let text = expand_command(&path.to_string_lossy(), &[], now.naive_local())?;
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '!' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('y' | 'Y') => out.push_str(&now.format("%Y").to_string()),
            Some('m' | 'M') => out.push_str(&now.format("%m").to_string()),
            Some('d' | 'D') => out.push_str(&now.format("%d").to_string()),
            Some('t' | 'T') => out.push_str(&now.format("%H%M%S").to_string()),
            Some('p' | 'P') => out.push_str(&std::process::id().to_string()),
            Some('!') => out.push('!'),
            Some(pattern @ ('@' | 's' | 'S')) => {
                bail!("Pattern '!{pattern}' in the name of a log file is not supported by RustSCP")
            }
            other => {
                out.push('!');
                out.extend(other);
            }
        }
    }
    Ok(PathBuf::from(out))
}

/// Prints a line that can hold names of files. Where a name is not UTF-8, a file or another program
/// gets its bytes and a console something that it can show.
fn write_line(mut out: impl Write + IsTerminal, line: &str) {
    let mut bytes = encode_name(line).into_owned();
    if out.is_terminal() {
        bytes = String::from_utf8_lossy(&bytes).into_owned().into_bytes();
    }
    bytes.push(b'\n');
    // Whoever reads it may be gone, but the transfers go on.
    let _ = out.write_all(&bytes);
}

fn overwrite_prompt() -> OverwritePromptFn {
    Arc::new(|query| {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || ask_overwrite(&query))
                .await
                .unwrap_or(OverwriteChoice::Cancel)
        })
    })
}

fn overwrite_question(query: &OverwriteQuery) -> String {
    if query.dest_unknown {
        return format!(
            "The server does not tell whether '{}' exists. If it does, it will be replaced by a \
             file of {} bytes. Overwrite?",
            query.dest_path, query.source_size
        );
    }
    format!(
        "File '{}' already exists ({} bytes), the new one has {} bytes. Overwrite?",
        query.dest_path, query.dest_size, query.source_size
    )
}

fn overwrite_answer(query: &OverwriteQuery, answer: &str) -> Option<OverwriteChoice> {
    Some(match answer.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => OverwriteChoice::Overwrite,
        "n" | "no" => OverwriteChoice::Skip,
        "a" | "all" => OverwriteChoice::OverwriteAll,
        "e" | "newer" if !query.dest_unknown => OverwriteChoice::NewerOnly,
        "k" => OverwriteChoice::SkipAll,
        "c" | "cancel" => OverwriteChoice::Cancel,
        _ => return None,
    })
}

fn ask_overwrite(query: &OverwriteQuery) -> OverwriteChoice {
    write_line(io::stdout().lock(), &overwrite_question(query));
    let newer = if query.dest_unknown { "" } else { "N(e)wer only, " };
    loop {
        print!("(Y)es, (N)o, (A)ll, {newer}S(k)ip all, (C)ancel: ");
        let _ = io::stdout().flush();
        let mut answer = String::new();
        if !matches!(io::stdin().lock().read_line(&mut answer), Ok(n) if n > 0) {
            return OverwriteChoice::Cancel;
        }
        if let Some(choice) = overwrite_answer(query, &answer) {
            return choice;
        }
    }
}

fn format_utc_timestamp() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02}.{millis:03}")
}

/// Limits of the size of the session log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LogLimits {
    /// Instead of reaching this size, the log is renamed and a new one is started; 0 for no limit.
    max_size: u64,
    /// How many renamed logs are kept; 0 for all of them.
    max_count: u32,
}

struct LogFile {
    file: std::fs::File,
    path: PathBuf,
    size: u64,
    limits: LogLimits,
}

impl LogFile {
    fn open(path: &Path, limits: LogLimits) -> io::Result<Self> {
        let file = Self::append_to(path)?;
        let mut log = Self {
            // A device such as `nul` has no size.
            size: file.metadata().map_or(0, |meta| meta.len()),
            file,
            path: path.to_path_buf(),
            limits,
        };
        // An older log can be too large already.
        log.make_room(0);
        Ok(log)
    }

    fn append_to(path: &Path) -> io::Result<std::fs::File> {
        std::fs::OpenOptions::new().create(true).append(true).open(path)
    }

    /// `TSessionLog::CheckSize`
    fn make_room(&mut self, added: u64) {
        let max_size = self.limits.max_size;
        if max_size == 0 || self.size + added < max_size {
            return;
        }
        if let Err(e) = self.rotate() {
            // Whatever has its name now, the file is still open.
            self.limits = LogLimits::default();
            let path = self.path.display();
            let message = format!("The log {path} cannot be renamed, so it has no limit now. {e}");
            write_line(io::stderr().lock(), &message);
        }
    }

    /// Renames `a.log.1` to `a.log.2` and `a.log` to `a.log.1`, so a higher number is an older log.
    fn rotate(&mut self) -> io::Result<()> {
        let part = |number: u32| {
            let mut path = self.path.clone().into_os_string();
            if number > 0 {
                path.push(format!(".{number}"));
            }
            PathBuf::from(path)
        };
        let max_count = self.limits.max_count;
        let last = (0..).find(|number| !part(number + 1).is_file()).unwrap_or(0);
        for number in (0..=last).rev() {
            if max_count > 0 && number >= max_count {
                std::fs::remove_file(part(number))?;
            } else {
                std::fs::rename(part(number), part(number + 1))?;
            }
        }
        self.file = Self::append_to(&self.path)?;
        self.size = 0;
        Ok(())
    }

    fn write(&mut self, line: &str) {
        self.make_room(line.len() as u64);
        if self.file.write_all(line.as_bytes()).is_ok() {
            self.size += line.len() as u64;
        }
    }
}

struct SessionFileLogger {
    file: Option<Mutex<LogFile>>,
}

impl SessionFileLogger {
    fn open(path: Option<&Path>, limits: LogLimits) -> Result<Self> {
        let file = match path {
            Some(p) => {
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                Some(Mutex::new(LogFile::open(p, limits)?))
            }
            None => None,
        };
        Ok(Self { file })
    }

    fn log(&self, level: &str, message: &str) {
        if let Some(file) = &self.file {
            let mut file = file.lock().expect("log lock");
            let ts = format_utc_timestamp();
            if message.is_empty() {
                file.write(&format!("[{ts}] [{level}]\n"));
            }
            for line in message.lines() {
                file.write(&format!("[{ts}] [{level}] {line}\n"));
            }
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match parse_cli(raw_arguments()) {
        Ok(cli) => cli,
        Err(code) => return code,
    };
    match run(cli).await {
        Ok(true) => ExitCode::SUCCESS,
        // The errors were printed when they happened.
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            write_line(io::stderr().lock(), &format!("Error: {e:#}"));
            ExitCode::FAILURE
        }
    }
}

/// Returns `false` when any command has failed.
async fn run(mut cli: Cli) -> Result<bool> {
    rscp_core::ReconnectingFileSystem::set_reopen_time_limit(Some(std::time::Duration::from_secs(
        rscp_script::DEFAULT_RECONNECT_SECS,
    )));
    apply_raw_config(&mut cli)?;
    let log_level = cli.loglevel.as_deref().map_or(Ok(0), parse_log_level)?;
    cli.log = cli.log.as_deref().map(expand_log_name).transpose()?;
    cli.xmllog = cli.xmllog.as_deref().map(expand_log_name).transpose()?;
    let log_limits = cli.logsize.as_deref().map_or(Ok(LogLimits::default()), parse_log_size)?;
    let session_log = Arc::new(SessionFileLogger::open(cli.log.as_deref(), log_limits)?);
    events::start(&session_log, log_level);
    session_log.log("STATUS", "RustSCP CLI session started");

    // 1. Subcommands
    match &cli.subcommand {
        Some(Commands::Site { .. } | Commands::Sync(_)) => {
            run_subcommand(&cli, &session_log).await?;
            return Ok(true);
        }
        Some(Commands::Open { target }) => {
            cli.session = Some(target.clone());
        }
        None => {}
    }

    // 2. Session, script file and commands, then commands from the standard input
    let ok = run_commands(&cli, &session_log).await;
    let message = match &ok {
        Ok(ok) => format!("Exit code: {}", i32::from(!ok)),
        Err(e) => {
            session_log.log("ERROR", &format!("{e:#}"));
            "Exit code: 1".into()
        }
    };
    session_log.log("STATUS", &message);
    if log_level >= 1 {
        println!("{message}");
    }
    ok
}

/// Commands of the script and of the command line, and the engine that runs them.
fn prepare_commands(
    cli: &Cli,
    limit: &AnswerLimit,
    session_log: &SessionFileLogger,
) -> Result<(Vec<String>, ScriptEngine)> {
    if cli.session.is_none() && !cli.open_arg.is_empty() {
        bail!("Switches of a session need the session to open: rscp <session> /switch ...");
    }
    // The script goes first, no session has to be opened when it cannot be read.
    let mut commands: Vec<String> = Vec::new();
    if let Some(path) = &cli.script {
        session_log.log("CMD", &format!("script {}", path.display()));
        let bytes = std::fs::read(path)
            .with_context(|| format!("Cannot read the script {}", path.display()))?;
        commands.extend(decode_script(&bytes)?.lines().map(str::to_string));
    }
    commands.extend(cli.command.iter().cloned());
    let engine = build_engine(cli, &commands, limit)?;
    Ok((commands, engine))
}

async fn run_commands(cli: &Cli, session_log: &Arc<SessionFileLogger>) -> Result<bool> {
    let limit = answer_limit(cli);
    let prepared = prepare_commands(cli, &limit, session_log);
    if let Err(e) = &prepared {
        // Otherwise the file would still tell about the last run. Later errors are recorded by the
        // engine.
        let mut xml = XmlSessionLogger::new(cli.xmllog.clone());
        xml.record_failure(&format!("{e:#}"));
        let _ = xml.flush();
    }
    let (commands, mut engine) = prepared?;
    let sink_log = session_log.clone();
    engine.set_output_sink(Arc::new(move |line| {
        write_line(io::stdout().lock(), line);
        sink_log.log("OUT", line);
    }));
    let watch = engine.watch_interrupt();
    tokio::spawn(async move {
        while tokio::signal::ctrl_c().await.is_ok() {
            // Ctrl-C ends `keepuptodate` only, otherwise the program.
            if !watch.stop() {
                std::process::exit(1);
            }
        }
    });

    if let Some(session) = &cli.session {
        session_log.log("CMD", &format!("open {}", mask_session_url(session)));
        let args = std::iter::once(session.clone()).chain(cli.open_arg.iter().cloned());
        let opened = engine.open_with_switches(args.collect()).await;
        let flushed = engine.flush_xml_log();
        opened?;
        flushed?;
    }

    let mut ok = true;
    for command in &commands {
        let done = run_command(&mut engine, command, session_log).await?;
        ok &= done;
        if engine.is_exited() || (!done && engine.batch_mode() == BatchMode::Abort) {
            return Ok(ok);
        }
    }

    // Like WinSCP, a script without `exit` goes on with commands typed by the user.
    if cli.nointeractiveinput && io::stdin().is_terminal() {
        return Ok(ok);
    }
    if commands.is_empty() && cli.session.is_none() {
        println!("RustSCP Interactive Console (type `help` for commands, `exit` to quit)");
    }
    engine.start_interactive();
    limit.set(None);
    Ok(run_repl(&mut engine, session_log).await? && ok)
}

/// Runs one command and returns whether it succeeded. Its error is printed by the engine.
async fn run_command(
    engine: &mut ScriptEngine,
    command: &str,
    session_log: &SessionFileLogger,
) -> Result<bool> {
    // As in the original, comments are not logged. There can be passwords in them.
    if !command.trim_start().starts_with(['#', ';']) {
        session_log.log("CMD", &mask_command_secrets(command));
    }
    let res = engine.execute_script(command).await;
    engine.flush_xml_log()?;
    if let Err(e) = &res {
        session_log.log("ERROR", &e.to_string());
    }
    Ok(res.is_ok())
}

async fn run_repl(engine: &mut ScriptEngine, session_log: &SessionFileLogger) -> Result<bool> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut ok = true;
    while !engine.is_exited() {
        print!("rscp> ");
        stdout.flush()?;
        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            println!();
            break;
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() {
            continue;
        }
        let done = run_command(engine, line, session_log).await?;
        ok &= done;
        if !done && engine.batch_mode() == BatchMode::Abort {
            break;
        }
    }
    Ok(ok)
}

/// Tells what an import has done, one line for each kind of result.
fn describe_import(report: &ImportReport, source: &str) -> Vec<String> {
    let done = report.imported.len() + report.replaced.len();
    let mut lines = vec![format!("Imported {done} site(s) from {source}.")];
    if !report.replaced.is_empty() {
        lines.push(format!(
            "Replaced {} existing site(s): {}",
            report.replaced.len(),
            report.replaced.join(", ")
        ));
    }
    if !report.skipped.is_empty() {
        lines.push(format!(
            "Skipped {} existing site(s), use --overwrite to replace them: {}",
            report.skipped.len(),
            report.skipped.join(", ")
        ));
    }
    if !report.passwords_lost.is_empty() {
        lines.push(format!(
            "Passwords of {} site(s) could not be taken over: {}",
            report.passwords_lost.len(),
            report.passwords_lost.join(", ")
        ));
    }
    lines
}

fn import_into(
    store: &mut SiteStore,
    sites: Vec<SiteEntry>,
    overwrite: bool,
    source: &str,
    session_log: &SessionFileLogger,
) -> Result<()> {
    let conflict = if overwrite {
        ImportConflict::Replace
    } else {
        ImportConflict::Skip
    };
    let report = store.import_sites(sites, conflict);
    store.save()?;
    for line in describe_import(&report, source) {
        println!("{line}");
        session_log.log("STATUS", &line);
    }
    Ok(())
}

/// Prints what is left to do after `rscp sync` and the numbers of what was done. It ends with an
/// error if anything is left.
fn finish_sync(mut outcome: SyncOutcome, session_log: &SessionFileLogger) -> Result<()> {
    let (failed, kept) = sync_failures(&outcome);
    let end = sync_end_error(&mut outcome);
    for (path, reason) in &failed {
        let msg = describe_failure(path, reason);
        write_line(io::stderr().lock(), &format!("Error: {msg}"));
        session_log.log("ERROR", &msg);
    }
    if kept > 0 {
        let msg = format!("{kept} item(s) were not deleted because of the errors.");
        eprintln!("{msg}");
        session_log.log("STATUS", &msg);
    }
    let summary = outcome.summary;
    let is_any_done = summary.uploaded
        + summary.downloaded
        + summary.deleted_remote
        + summary.deleted_local
        + summary.dirs_created
        > 0;
    if is_any_done || end.is_none() {
        let msg = format!(
            "Done: {} uploaded, {} downloaded, {} deleted remote, {} deleted local",
            summary.uploaded, summary.downloaded, summary.deleted_remote, summary.deleted_local
        );
        println!("{msg}");
        session_log.log("STATUS", &msg);
    }
    if let Some(e) = end {
        return Err(e.into());
    }
    if outcome.error.is_some() {
        bail!("{} item(s) failed.", failed.len());
    }
    Ok(())
}

/// What `rscp sync` works with, from the command line or from a profile.
struct SyncJob {
    cfg: SessionConfig,
    local_dir: PathBuf,
    options: SyncOptions,
    /// Whether local files are deleted to the Recycle Bin.
    use_trash: bool,
}

fn sync_job(cli: &Cli, args: &SyncArgs) -> Result<SyncJob> {
    if let Some(name) = &args.profile {
        return profile_job(cli, name);
    }
    let direction = parse_sync_direction(&args.direction)?;
    let (Some(local_dir), Some(url)) = (&args.local_dir, &args.remote_url) else {
        bail!("The local directory and the session URL are needed");
    };
    Ok(SyncJob {
        cfg: parse_session_url(url)?,
        local_dir: local_dir.clone(),
        options: SyncOptions {
            direction,
            delete_extraneous: args.delete,
            time_offset_secs: args.time_offset.unwrap_or(0),
            ..Default::default()
        },
        use_trash: false,
    })
}

fn load_profiles(cli: &Cli) -> Result<SyncProfileStore> {
    if without_configuration(cli) {
        bail!("Synchronization profiles cannot be used with /ini=nul");
    }
    Ok(SyncProfileStore::load(SyncProfileStore::default_path())?)
}

fn profile_job(cli: &Cli, name: &str) -> Result<SyncJob> {
    let profiles = load_profiles(cli)?;
    let Some(profile) = profiles.find_by_name(name) else {
        let names: Vec<&str> = profiles.list().iter().map(|p| p.name.as_str()).collect();
        if names.is_empty() {
            bail!("There is no synchronization profile '{name}', none is saved.");
        }
        bail!(
            "There is no synchronization profile '{name}'. Saved profiles: {}",
            names.join(", ")
        );
    };
    if profile.local_dir.as_os_str().is_empty() {
        bail!("The profile '{}' has no local directory.", profile.name);
    }
    // Another directory, such as that of the site, could lose everything that is not here.
    if profile.remote_dir.trim().is_empty() {
        bail!("The profile '{}' has no remote directory.", profile.name);
    }
    let limit = subcommand_limit();
    let mut vault = Vault::new_machine_default();
    let ask = master_password(cli, WINSCP_MASTER_PASSWORD, &limit);
    let sites = load_session_sites(cli, &vault, Some(ask.as_ref()))?;
    // Only the full name: a site with the same name in another folder can be another server.
    let site_name = profile.site_name.to_lowercase();
    let by_name = || {
        let mut all = sites.list().iter();
        all.find(|site| site.full_name().to_lowercase() == site_name)
    };
    let by_id = profile
        .site_id
        .and_then(|id| sites.list().iter().find(|site| site.id == id));
    let Some(site) = by_id.or_else(by_name) else {
        bail!(
            "The site '{}' of the profile '{}' is not found.",
            profile.site_name,
            profile.name
        );
    };
    if sites.has_master_password() {
        vault = open_vault(cli, &sites, &limit);
    }
    let mut cfg = site.to_session_config(&vault)?;
    cfg.initial_remote_dir = Some(profile.remote_dir.clone());
    let mut options = profile.options.clone();
    let overwrite = &mut options.transfer_options.overwrite;
    if matches!(overwrite, OverwritePolicy::Ask | OverwritePolicy::Resume) {
        // There is nobody to ask. What to replace is known from the comparison, and a file that
        // has appeared since then is replaced only by a newer one.
        *overwrite = OverwritePolicy::Overwrite;
    }
    Ok(SyncJob {
        cfg,
        local_dir: expand_local_path(&profile.local_dir),
        options,
        use_trash: profile.use_trash,
    })
}

fn list_profiles(cli: &Cli, session_log: &SessionFileLogger) -> Result<()> {
    let profiles = load_profiles(cli)?;
    let print = |line: String| {
        write_line(io::stdout().lock(), &line);
        session_log.log("OUT", &line);
    };
    if profiles.list().is_empty() {
        print(format!(
            "No saved synchronization profiles ({}).",
            profiles.path().display()
        ));
    }
    for profile in profiles.list() {
        let direction = match profile.options.direction {
            SyncDirection::Local => "local",
            SyncDirection::Remote => "remote",
            SyncDirection::Both => "both",
        };
        print(format!(
            "{}\t{direction}\t{}\t{}\t{}",
            profile.name,
            profile.site_name,
            profile.local_dir.display(),
            profile.remote_dir
        ));
    }
    Ok(())
}

/// How the items of a checklist are carried out. A file that fails does not stop the others.
fn sync_hooks(cfg: &SessionConfig, use_trash: bool) -> SyncHooks {
    SyncHooks {
        // A file that cannot be moved to the Recycle Bin stays.
        delete_local: use_trash.then(|| -> DeleteLocalFn {
            Arc::new(|path: &Path| {
                rscp_win_shell::move_to_trash(path)
                    .map_err(|e| io::Error::other(e.to_string()))
            })
        }),
        on_file_error: FileErrorPolicy::GoOn,
        recycle_deleted: RecycleBin::for_deleted(cfg),
        recycle_overwritten: RecycleBin::for_overwritten(cfg),
        ..Default::default()
    }
}

/// Runs `rscp sync`. The error it ends with is in both logs, too.
async fn run_sync(cli: &Cli, args: &SyncArgs, session_log: &SessionFileLogger) -> Result<()> {
    if args.list_profiles {
        session_log.log("CMD", "sync --list-profiles");
        return list_profiles(cli, session_log);
    }
    let what = match (&args.profile, &args.local_dir) {
        (Some(name), _) => format!("sync --profile {name} (dry_run={})", args.dry_run),
        (None, local_dir) => format!(
            "sync {} (direction={}, delete={}, dry_run={})",
            local_dir.as_deref().unwrap_or(Path::new("")).display(),
            args.direction,
            args.delete,
            args.dry_run
        ),
    };
    session_log.log("CMD", &what);
    let mut xml = XmlSessionLogger::new(cli.xmllog.clone());
    let done = Box::pin(synchronize(cli, args, &mut xml, session_log)).await;
    if let Err(e) = &done {
        let message = format!("{e:#}");
        session_log.log("ERROR", &message);
        xml.record_failure(&message);
    }
    let flushed = xml.flush();
    done?;
    Ok(flushed?)
}

async fn synchronize(
    cli: &Cli,
    args: &SyncArgs,
    xml: &mut XmlSessionLogger,
    session_log: &SessionFileLogger,
) -> Result<()> {
    let SyncJob {
        cfg,
        local_dir,
        mut options,
        use_trash,
    } = sync_job(cli, args)?;
    let (verifier, known_hosts) = build_verifier(cli, &subcommand_limit())?;
    let fs = connect_session_with_known_hosts(&cfg, verifier, known_hosts).await?;
    xml.set_session_name(&cfg.name);
    let local_dir = std::path::absolute(&local_dir).unwrap_or(local_dir);
    let remote_root = match &cfg.initial_remote_dir {
        Some(d) if !d.is_empty() => d.clone(),
        _ => fs.pwd().await?,
    };
    check_sync_roots(fs.as_ref(), &local_dir, &remote_root).await?;
    let mut hooks = sync_hooks(&cfg, use_trash);
    options.remote_bin = hooks
        .recycle_deleted
        .clone()
        .or_else(|| hooks.recycle_overwritten.clone());
    let checklist =
        SyncEngine::compute_checklist(fs.as_ref(), &local_dir, &remote_root, &options).await?;
    if checklist.is_empty() {
        let msg = "Directories are already synchronized.";
        println!("{msg}");
        session_log.log("STATUS", msg);
        return Ok(());
    }
    let print = |line: &str| {
        write_line(io::stdout().lock(), line);
        session_log.log("OUT", line);
    };
    for item in &checklist {
        print(&format!("{:?}\t{}", item.kind, item.relative_path));
    }
    if args.dry_run {
        for item in &checklist {
            xml.record_difference(item, &local_dir, &remote_root);
        }
        session_log.log("STATUS", "Sync dry-run completed");
        return Ok(());
    }

    let (report_tx, mut reports) = mpsc::unbounded_channel();
    hooks.report = Some(report_tx);
    let mut run = Box::pin(SyncEngine::run_checklist(
        fs.as_ref(),
        &local_dir,
        &remote_root,
        &checklist,
        &options,
        None,
        CancellationToken::new(),
        hooks,
    ));
    // What has failed is printed in the end.
    let mut item_done = |report: ItemReport| {
        xml.record_item(&report);
        if let Some(line) = describe_item(&report) {
            print(&line);
        }
    };
    let outcome = loop {
        tokio::select! {
            biased;
            Some(report) = reports.recv() => item_done(report),
            outcome = &mut run => break outcome,
        }
    };
    while let Ok(report) = reports.try_recv() {
        item_done(report);
    }
    finish_sync(outcome, session_log)
}

/// Keys that are given in a session URL are used. A profile in the same URL would replace them once
/// the site is saved.
fn prefer_given_keys(cfg: &mut SessionConfig) {
    let has_keys = matches!(
        &cfg.auth,
        AuthMethod::AwsCredentials { access_key, secret_key, .. }
            if !access_key.is_empty() && !secret_key.is_empty()
    );
    if has_keys {
        cfg.aws_profile = None;
    }
}

async fn run_subcommand(cli: &Cli, session_log: &SessionFileLogger) -> Result<()> {
    if let Some(sub) = &cli.subcommand {
        match sub {
            Commands::Site { action } => {
                let mut store = load_site_store(cli)?;
                match action {
                    SiteAction::List => {
                        session_log.log("CMD", "site list");
                        if store.list().is_empty() {
                            let msg = format!("No saved sites found ({}).", store.path().display());
                            println!("{msg}");
                            session_log.log("OUT", &msg);
                        } else {
                            println!("{:<22} {:<16} {:<28} {:<14}", "NAME", "PROTOCOL", "HOST:PORT", "USER");
                            println!("{}", "-".repeat(82));
                            for s in store.list() {
                                let row = format!(
                                    "{:<22} {:<16} {:<28} {:<14}",
                                    s.name,
                                    s.protocol.display_name(),
                                    format!("{}:{}", s.host, s.port),
                                    s.username
                                );
                                println!("{row}");
                                session_log.log("OUT", &row);
                            }
                        }
                        session_log.log("STATUS", "Command completed (exit 0)");
                        return Ok(());
                    }
                    SiteAction::Add { name, url, folder } => {
                        session_log.log("CMD", &format!("site add --name {name}"));
                        let mut cfg: SessionConfig = parse_session_url(url)?;
                        cfg.name = name.clone();
                        prefer_given_keys(&mut cfg);
                        let vault = open_vault(cli, &store, &AnswerLimit::default());
                        let entry = SiteEntry::from_config(&cfg, folder, &vault)?;
                        store.upsert(entry)?;
                        store.save()?;
                        let msg = format!("Saved site '{}' -> {}", name, store.path().display());
                        println!("{msg}");
                        session_log.log("STATUS", &msg);
                        return Ok(());
                    }
                    SiteAction::Remove { name } => {
                        session_log.log("CMD", &format!("site remove {name}"));
                        store.remove_by_name(name)?;
                        store.save()?;
                        let msg = format!("Removed site '{name}'.");
                        println!("{msg}");
                        session_log.log("STATUS", &msg);
                        return Ok(());
                    }
                    SiteAction::ImportWinscp {
                        ini_path,
                        overwrite,
                    } => {
                        session_log.log(
                            "CMD",
                            &format!("site import-winscp {}", ini_path.display()),
                        );
                        let content = read_text(ini_path)?;
                        let vault = open_vault(cli, &store, &AnswerLimit::default());
                        // The password in --master-password-file is that of RustSCP.
                        let ask = master_password_prompt(
                            WINSCP_MASTER_PASSWORD,
                            cli.nointeractiveinput,
                            subcommand_limit(),
                        );
                        let (sites, locked) = winscp_sites(&content, &vault, ask.as_ref())?;
                        import_into(&mut store, sites, *overwrite, "WinSCP.ini", session_log)?;
                        if let Some(reason) = locked {
                            let msg = describe_locked_passwords(&reason)
                                + " Import the file again with --overwrite to add them.";
                            println!("{msg}");
                            session_log.log("STATUS", &msg);
                        }
                        return Ok(());
                    }
                    SiteAction::ImportSsh {
                        config_path,
                        overwrite,
                    } => {
                        session_log.log(
                            "CMD",
                            &format!("site import-ssh {}", config_path.display()),
                        );
                        let content = read_text(config_path)?;
                        let vault = open_vault(cli, &store, &AnswerLimit::default());
                        let sites = import_ssh_config(&content, &vault)?;
                        import_into(&mut store, sites, *overwrite, "SSH config", session_log)?;
                        return Ok(());
                    }
                }
            }
            Commands::Sync(args) => return run_sync(cli, args, session_log).await,
            Commands::Open { .. } => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscp_script::ErrorChoice;
    use std::time::Duration;

    /// `WinSCP.ini` whose password `s3cret` is under the Master Password `master`.
    const PROTECTED_INI: &str = "[Configuration\\Security]\r\nUseMasterPassword=1\r\n\
        MasterPasswordVerifier=0102030405060708090A0B0C0D0E0F10202122232425262728292A2B2C2D2E2FD422CAEDD04820897CDE\r\n\
        [Sessions\\web]\r\nHostName=example.com\r\nUserName=joe\r\n\
        Password=A35D0102030405060708090A0B0C0D0E0F10042AED4844DFF29303E36BF5835753B60F19B7C7D2B899E2BC3216\r\n\
        [Sessions\\open]\r\nHostName=example.org\r\nUserName=joe\r\nPasswordPlain=pl4in\r\n";

    fn password_of(sites: &[SiteEntry], name: &str, vault: &Vault) -> String {
        let site = sites.iter().find(|site| site.name == name).unwrap();
        match site.to_session_config(vault).unwrap().auth {
            AuthMethod::Password(password) => password,
            auth => panic!("{auth:?}"),
        }
    }

    #[test]
    fn question_about_an_unknown_target_claims_nothing() {
        let mut query = OverwriteQuery {
            direction: rscp_core::TransferDirection::Upload,
            source_path: "a.zip".into(),
            dest_path: "/incoming/a.zip".into(),
            source_size: 7,
            dest_size: 0,
            source_mtime: None,
            dest_mtime: None,
            dest_unknown: true,
        };
        let question = overwrite_question(&query);
        assert!(!question.contains("already exists") && !question.contains("(0"), "{question}");
        assert_eq!(overwrite_answer(&query, "e"), None);
        assert_eq!(overwrite_answer(&query, " Y\n"), Some(OverwriteChoice::Overwrite));
        query.dest_unknown = false;
        assert!(overwrite_question(&query).contains("already exists (0 bytes)"));
        assert_eq!(overwrite_answer(&query, "e"), Some(OverwriteChoice::NewerOnly));
    }

    fn normalize(args: &[&str]) -> Result<Vec<String>> {
        let args = std::iter::once("rscp").chain(args.iter().copied());
        normalize_winscp_args(args.map(str::to_string)).map(|out| out[1..].to_vec())
    }

    fn parse(args: &[&str]) -> Cli {
        let args = normalize(args).unwrap();
        Cli::try_parse_from(std::iter::once("rscp".to_string()).chain(args))
            .map_err(|e| e.to_string())
            .unwrap()
    }

    #[test]
    fn normalize_winscp_args_stops_on_posix_flags_and_switches_with_spaces() {
        assert_eq!(
            normalize(&[
                "/command",
                "open sftp://example.com",
                "put a.txt /srv/a.txt",
                "/XMLLOG=C:\\My Logs\\session.xml",
                "-script=C:\\My Scripts\\extra.txt",
            ])
            .unwrap(),
            [
                "--command=open sftp://example.com",
                "--command=put a.txt /srv/a.txt",
                "--xmllog=C:\\My Logs\\session.xml",
                "--script=C:\\My Scripts\\extra.txt",
            ]
        );
        assert_eq!(
            normalize(&["/command", "echo hi", "--xmllog", "out.xml"]).unwrap(),
            ["--command=echo hi", "--xmllog", "out.xml"]
        );
    }

    #[test]
    fn winscp_switches_are_parsed() {
        let cli = parse(&[
            "sftp://joe@example.com/",
            "/ini=nul",
            "/privatekey=C:\\k.ppk",
            "/rawsettings",
            "Compression=1",
            "/hostkey=*",
            "/nointeractiveinput",
            "/console",
            "/loglevel=1",
            "/log:C:\\a.log",
            "/rawtransfersettings[1]",
            "NewerOnly=1",
            "/command",
            "exit",
            "/parameter",
            "//",
            "/home/joe",
            "/delete",
            "-y",
        ]);
        assert_eq!(cli.session.as_deref(), Some("sftp://joe@example.com/"));
        assert_eq!(
            cli.open_arg,
            ["-privatekey=C:\\k.ppk", "-rawsettings", "Compression=1", "-hostkey=*"]
        );
        assert!(without_configuration(&cli) && cli.nointeractiveinput);
        assert_eq!(cli.log, Some(PathBuf::from("C:\\a.log")));
        assert_eq!(cli.loglevel.as_deref(), Some("1"));
        assert_eq!(cli.rawtransfersettings, ["NewerOnly=1"]);
        assert_eq!(cli.command, ["exit"]);
        assert_eq!(cli.parameter, ["/home/joe", "/delete", "-y"]);
    }

    #[test]
    fn unsupported_winscp_switches_are_errors() {
        for (args, name) in [
            (&["/xmlgroups"][..], "/xmlgroups"),
            (&["/stdout"], "/stdout"),
            (&["/command", "exit", "/STDIN"], "/STDIN"),
            (&["/stdout=chunked", "/command", "exit"], "/stdout"),
            (&["/logsize"], "/logsize"),
            (&["/script"], "/script"),
            (&["/command", "exit", "-foo"], "-foo"),
            (&["/command[x]"], "/command"),
        ] {
            let error = normalize(args).unwrap_err().to_string();
            assert!(error.contains(name), "{error}");
        }
        // Paths are not switches.
        assert_eq!(normalize(&["sync", "/tmp", "sftp://h"]).unwrap(), ["sync", "/tmp", "sftp://h"]);

        let mut cli = parse(&["/rawconfig", "Logging\\LogProtocol=2", "Interface\\Updates\\Period=0"]);
        apply_raw_config(&mut cli).unwrap();
        assert_eq!(cli.loglevel.as_deref(), Some("2"));
        let mut cli = parse(&["/rawconfig", "Interface\\ConfirmOverwriting=1"]);
        assert!(apply_raw_config(&mut cli).is_err());
        assert!(parse_log_level("3").is_err());
        assert_eq!(parse_log_level("-1*").unwrap(), -1);
    }

    #[test]
    fn log_size_has_an_optional_count_and_unit() {
        for (value, max_count, max_size) in [
            ("5*10M", 5, 10 << 20),
            ("5* 10 m ", 5, 10 << 20),
            ("0*3K", 0, 3 << 10),
            ("2G", 0, 2 << 30),
            ("100", 0, 100),
            ("0", 0, 0),
        ] {
            let limits = LogLimits { max_size, max_count };
            assert_eq!(parse_log_size(value).unwrap(), limits, "{value}");
        }
        for value in ["", "x", "10MB", "10T", "-1*9M", "*9M", "a*9M", "5*", "5*M", "99999999999G"] {
            let error = parse_log_size(value).unwrap_err().to_string();
            assert!(error.contains(&format!("'{value}'")), "{error}");
        }

        assert_eq!(parse(&["/LogSize=5*10M"]).logsize.as_deref(), Some("5*10M"));
        let raw = ["/rawconfig", "Logging\\LogMaxSize=1000", "Logging\\LogMaxCount=3"];
        let mut cli = parse(&raw);
        apply_raw_config(&mut cli).unwrap();
        assert_eq!(cli.logsize.as_deref(), Some("3*1000"));
        let mut cli = parse(&[&raw[..], &["/logsize=2K"]].concat());
        apply_raw_config(&mut cli).unwrap();
        assert_eq!(cli.logsize.as_deref(), Some("2K"));
    }

    #[test]
    fn large_log_is_renamed_and_old_ones_are_deleted() {
        let dir = std::env::temp_dir().join(format!("rscp_cli_rotation_{}", std::process::id()));
        let path = dir.join("a.log");
        let line = |number: u32| format!("line {number}");
        // Two lines with their time and level.
        let max_size = 2 * (format_utc_timestamp().len() + "[] [OUT] line 1\n".len()) as u64 + 1;
        let logs = |max_count: u32, lines: std::ops::RangeInclusive<u32>| {
            let limits = LogLimits { max_size, max_count };
            let logger = SessionFileLogger::open(Some(&path), limits).unwrap();
            lines.for_each(|number| logger.log("OUT", &line(number)));
            let mut names: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            let read = |name: String| {
                let text = std::fs::read_to_string(dir.join(&name)).unwrap();
                assert!((text.len() as u64) < max_size, "{name}: {text}");
                let lines = text.lines().map(|line| line.rsplit(' ').next().unwrap().to_string());
                (name, lines.collect::<Vec<_>>().join(" "))
            };
            names.into_iter().map(read).collect::<Vec<_>>()
        };
        let expected = |logs: &[(&str, &str)]| -> Vec<(String, String)> {
            logs.iter().map(|(name, lines)| (name.to_string(), lines.to_string())).collect()
        };
        let first = logs(2, 1..=5);
        // What the last run has left counts as well.
        let second = logs(2, 6..=9);
        let all = logs(0, 0..=1);
        let one = logs(1, 2..=2);
        std::fs::write(&path, "x".repeat(max_size as usize)).unwrap();
        let limits = LogLimits { max_size, max_count: 0 };
        drop(SessionFileLogger::open(Some(&path), limits).unwrap());
        let too_large = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(first, expected(&[("a.log", "5"), ("a.log.1", "3 4"), ("a.log.2", "1 2")]));
        assert_eq!(second, expected(&[("a.log", "9"), ("a.log.1", "7 8"), ("a.log.2", "5 6")]));
        assert_eq!(
            all,
            expected(&[("a.log", "1"), ("a.log.1", "9 0"), ("a.log.2", "7 8"), ("a.log.3", "5 6")])
        );
        // No rename was needed, so nothing was deleted either.
        assert_eq!(one[0], ("a.log".to_string(), "1 2".to_string()));
        assert_eq!(one.len(), 4);
        assert!(too_large.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn log_that_cannot_be_renamed_goes_on() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = std::env::temp_dir().join(format!("rscp_cli_locked_log_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.log");
        std::fs::write(&path, "").unwrap();
        // Another program reads it and does not let anybody rename it.
        let reader = std::fs::OpenOptions::new().read(true).share_mode(3).open(&path).unwrap();
        let limits = LogLimits { max_size: 50, max_count: 1 };
        let logger = SessionFileLogger::open(Some(&path), limits).unwrap();
        for number in 0..5 {
            logger.log("OUT", &format!("line {number}"));
        }
        drop(reader);
        let lines = std::fs::read_to_string(&path).unwrap().lines().count();
        let files = std::fs::read_dir(&dir).unwrap().count();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((lines, files), (5, 1));
    }

    #[tokio::test]
    async fn long_script_only_appends_to_the_xml_log() {
        let dir = std::env::temp_dir().join(format!("rscp_cli_xmllog_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("remote")).unwrap();
        let path = dir.join("job.xml");
        let log = SessionFileLogger::open(None, LogLimits::default()).unwrap();
        let keys = Arc::new(AcceptAllHostKeyVerifier);
        let mut engine = ScriptEngine::new(keys, None, Vault::new_locked(), Some(path.clone()));
        let url = format!("local://{}", dir.join("remote").display()).replace('\\', "/");
        for command in [format!("open \"{url}\"").as_str(), "mkdir made"] {
            assert!(run_command(&mut engine, command, &log).await.unwrap());
        }
        // This change stays unless the whole file is written again.
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("mkdir>", "MKDIR>")).unwrap();
        for _ in 0..1000 {
            assert!(run_command(&mut engine, "pwd", &log).await.unwrap());
        }
        let text = std::fs::read_to_string(&path).unwrap();
        // Nothing is written after a command that is not logged.
        let old = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_modified(old).unwrap();
        drop(file);
        assert!(run_command(&mut engine, "echo hello", &log).await.unwrap());
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(text.matches("<MKDIR>").count(), 1);
        assert_eq!(text.matches("<cwd>").count(), 1000);
        assert!(text.ends_with("</session>\n"));
        assert_eq!(modified, old);
    }

    #[test]
    fn log_names_are_expanded() {
        let expand = |name: &str| expand_log_name(Path::new(name)).map(|p| p.display().to_string());
        let year = chrono::Local::now().format("%Y").to_string();
        assert_eq!(expand("a!!b-!Y.log").unwrap(), format!("a!b-{year}.log"));
        assert!(expand("!S.log").is_err());
    }

    #[test]
    fn ini_file_provides_sites() {
        let dir = std::env::temp_dir().join(format!("rscp_cli_ini_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ini = dir.join("winscp.ini");
        std::fs::write(&ini, "[Sessions\\My%20Site]\r\nHostName=example.com\r\n").unwrap();
        let vault = Vault::new_locked();
        let names = |path: &Path| {
            let cli = parse(&[&format!("/ini={}", path.display())]);
            let store = load_session_sites(&cli, &vault, None).unwrap();
            store.list().iter().map(|s| s.name.clone()).collect::<Vec<_>>()
        };
        let sites = names(&ini);
        let missing = names(&dir.join("missing.ini"));
        let none = names(Path::new("NUL"));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(sites, ["My Site"]);
        assert!(missing.is_empty() && none.is_empty());
    }

    #[test]
    fn master_password_of_winscp_opens_its_passwords() {
        let vault = Vault::from_master_password("vault");
        let passwords = |answers: &'static [&'static str]| {
            let ask = |wrong_answers: u32| {
                let answer = answers.get(wrong_answers as usize).map(|answer| answer.to_string());
                answer.ok_or_else(|| "nobody is here".to_string())
            };
            winscp_sites(PROTECTED_INI, &vault, &ask).map(|(sites, locked)| {
                let passwords = ["web", "open"].map(|name| password_of(&sites, name, &vault));
                (passwords, sites.iter().any(|site| site.password_lost), locked)
            })
        };
        let all = (["s3cret".to_string(), "pl4in".into()], false, None);
        assert_eq!(passwords(&["master"]).unwrap(), all);
        assert_eq!(passwords(&["typo", "master"]).unwrap(), all);
        let open = ([String::new(), "pl4in".into()], true, Some("nobody is here".into()));
        assert_eq!(passwords(&[]).unwrap(), open);
        // Then nothing is imported, a mistake is not a wish to have the sites without passwords.
        assert!(passwords(&["typo"]).unwrap_err().to_string().contains("nobody is here"));

        // Without protected passwords, there is no question.
        let ini = "[Sessions\\web]\r\nHostName=example.com\r\n";
        let ask = |_: u32| -> Result<String, String> { panic!("asked") };
        assert_eq!(winscp_sites(ini, &vault, &ask).unwrap().1, None);
    }

    #[test]
    fn ini_file_takes_the_master_password_from_a_file() {
        let dir = std::env::temp_dir().join(format!("rscp_cli_ini_master_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ini = dir.join("winscp.ini");
        std::fs::write(&ini, PROTECTED_INI).unwrap();
        let vault = Vault::from_master_password("vault");
        let file = dir.join("master.txt");
        let load = |password: Option<&str>| {
            if let Some(password) = password {
                std::fs::write(&file, password).unwrap();
            }
            let cli = parse(&[
                &format!("/ini={}", ini.display()),
                &format!("--master-password-file={}", file.display()),
                "/nointeractiveinput",
            ]);
            let ask = master_password(&cli, WINSCP_MASTER_PASSWORD, &AnswerLimit::default());
            let store = load_session_sites(&cli, &vault, Some(ask.as_ref()))?;
            Ok::<_, anyhow::Error>(password_of(store.list(), "web", &vault))
        };
        let missing = load(None).unwrap_err().to_string();
        let right = load(Some("master\r\n"));
        let wrong = load(Some("typo\r\n")).unwrap_err().to_string();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(missing.contains("cannot be read"), "{missing}");
        assert_eq!(right.unwrap(), "s3cret");
        assert!(wrong.contains("incorrect") && !wrong.contains("typo"), "{wrong}");
    }

    #[test]
    fn password_of_winscp_is_needed_only_to_open_a_site() {
        for (args, expected) in [
            (&["/command", "open web", "exit"][..], true),
            (&["/command", "  OPEN \"web\" -timeout=5"], true),
            (&["web", "/command", "ls"], true),
            (&["ftp://h/"], true),
            (&["/command", "option batch abort", "open sftp://joe@h/", "opt"], false),
            (&["ftp://h/", "/command", "ls", "op"], false),
        ] {
            let cli = parse(args);
            assert_eq!(may_open_site(&cli, &cli.command), expected, "{args:?}");
        }
    }

    #[test]
    fn keys_in_the_url_go_before_a_profile_there() {
        let profile = |url: &str| {
            let mut cfg = parse_session_url(url).unwrap();
            prefer_given_keys(&mut cfg);
            cfg.aws_profile
        };
        assert_eq!(profile("s3://key:secret;x-S3Profile=work@s3.amazonaws.com/"), None);
        for user in ["", "key"] {
            let url = format!("s3://{user};x-S3Profile=work@s3.amazonaws.com/");
            assert_eq!(profile(&url).as_deref(), Some("work"), "{url}");
        }
    }

    #[test]
    fn sync_takes_either_a_profile_or_the_directory_and_url() {
        let parse = |args: &[&str]| {
            let args: Vec<String> =
                ["rscp", "sync"].iter().chain(args).map(ToString::to_string).collect();
            normalize_winscp_args(args).map(|args| Cli::try_parse_from(args).is_ok()).unwrap()
        };
        for args in [
            &["dir", "sftp://h"][..],
            &["dir", "sftp://h", "--time-offset", "-3600"],
            &["dir", "sftp://h", "--time-offset=7200"],
            &["--profile", "site"],
            &["--profile", "site", "--dry-run"],
            &["--list-profiles"],
        ] {
            assert!(parse(args), "{args:?}");
        }
        for args in [
            &[][..],
            &["dir"],
            &["--dry-run"],
            &["dir", "sftp://h", "--profile", "p"],
            &["dir", "--profile", "p"],
            &["--profile", "p", "--direction", "local"],
            &["--profile", "p", "--delete"],
            &["--profile", "p", "--time-offset", "1"],
            &["--profile", "p", "--list-profiles"],
            &["dir", "sftp://h", "--time-offset", "1h"],
        ] {
            assert!(!parse(args), "{args:?}");
        }
    }

    #[test]
    fn sync_deletes_as_the_site_and_the_profile_say() {
        let mut cfg = SessionConfig {
            recycle_bin_path: "/bin".into(),
            ..Default::default()
        };
        let hooks = sync_hooks(&cfg, false);
        assert!(hooks.delete_local.is_none());
        assert!(hooks.recycle_deleted.is_none() && hooks.recycle_overwritten.is_none());
        assert_eq!(hooks.on_file_error, FileErrorPolicy::GoOn);
        cfg.recycle_deleted = true;
        let hooks = sync_hooks(&cfg, true);
        assert!(hooks.delete_local.is_some() && hooks.recycle_overwritten.is_none());
        assert_eq!(hooks.recycle_deleted, RecycleBin::new("/bin"));
        cfg.recycle_overwritten = true;
        assert_eq!(sync_hooks(&cfg, false).recycle_overwritten, RecycleBin::new("/bin"));
    }

    #[test]
    fn parse_sync_direction_strictly_validates_values() {
        assert!(matches!(
            parse_sync_direction("local").unwrap(),
            SyncDirection::Local
        ));
        assert!(matches!(
            parse_sync_direction("REMOTE").unwrap(),
            SyncDirection::Remote
        ));
        assert!(matches!(
            parse_sync_direction("Both").unwrap(),
            SyncDirection::Both
        ));
        assert!(parse_sync_direction("invalid").is_err());
        assert!(parse_sync_direction("").is_err());
    }

    #[test]
    fn load_session_sites_propagates_explicit_sites_file_errors() {
        let dir = std::env::temp_dir().join(format!(
            "rscp_cli_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let bad_file = dir.join("corrupt_sites.json");
        std::fs::write(&bad_file, "{not valid json").unwrap();

        let cli = Cli::parse_from([
            "rscp",
            "--sites-file",
            bad_file.to_str().unwrap(),
        ]);
        let res = load_session_sites(&cli, &Vault::new_locked(), None);
        let _ = std::fs::remove_file(&bad_file);
        let _ = std::fs::remove_dir(&dir);
        assert!(
            res.is_err(),
            "explicit --sites-file load error must be propagated"
        );
    }

    #[test]
    fn session_logger_writes_all_records() {
        let log_path = std::env::temp_dir().join(format!(
            "rscp_cli_log_test_{}.log",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&log_path);
        {
            let logger = SessionFileLogger::open(Some(&log_path), LogLimits::default()).unwrap();
            logger.log("CMD", "echo hello");
            logger.log("OUT", "hello");
            logger.log("STATUS", "Commands completed successfully");
        }
        let written = std::fs::read_to_string(&log_path).unwrap();
        let _ = std::fs::remove_file(&log_path);
        assert!(written.contains("[CMD] echo hello"));
        assert!(written.contains("[OUT] hello"));
        assert!(written.contains("[STATUS] Commands completed successfully"));
    }

    #[test]
    fn site_import_skips_existing_sites_unless_told_otherwise() {
        let overwrites = |args: &[&str]| match parse(args).subcommand {
            Some(Commands::Site {
                action:
                    SiteAction::ImportSsh { overwrite, .. } | SiteAction::ImportWinscp { overwrite, .. },
            }) => overwrite,
            _ => panic!("import expected"),
        };
        assert!(!overwrites(&["site", "import-ssh", "config"]));
        assert!(overwrites(&["site", "import-winscp", "a.ini", "--overwrite"]));

        let dir = std::env::temp_dir().join(format!("rscp_cli_import_{}", std::process::id()));
        let path = dir.join("sites.json");
        let logger = SessionFileLogger::open(None, LogLimits::default()).unwrap();
        let vault = Vault::new_locked();
        let import = |host: &str, overwrite: bool| {
            let config = format!("Host web\n HostName {host}\n");
            let sites = import_ssh_config(&config, &vault).unwrap();
            let mut store = SiteStore::load(&path).unwrap();
            import_into(&mut store, sites, overwrite, "SSH config", &logger).unwrap();
            SiteStore::load(&path).unwrap().find_by_name("web").unwrap().host.clone()
        };
        let hosts = [import("one", false), import("two", false), import("three", true)];
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(hosts, ["one", "one", "three"]);

        let report = ImportReport {
            imported: vec!["a".into()],
            skipped: vec!["b".into(), "c".into()],
            passwords_lost: vec!["a".into()],
            ..Default::default()
        };
        let lines = describe_import(&report, "WinSCP.ini");
        assert_eq!(lines[0], "Imported 1 site(s) from WinSCP.ini.");
        assert!(lines[1].starts_with("Skipped 2 ") && lines[1].contains("--overwrite"));
        assert!(lines[2].starts_with("Passwords of 1 "));
    }

    #[tokio::test]
    async fn user_can_skip_a_file_that_failed() {
        let dir = std::env::temp_dir().join(format!("rscp_cli_prompt_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("remote")).unwrap();
        std::fs::write(dir.join("a.txt"), "a").unwrap();
        let questions = Arc::new(Mutex::new(Vec::new()));
        let asked = questions.clone();
        let mut engine =
            ScriptEngine::new(Arc::new(AcceptAllHostKeyVerifier), None, Vault::new_locked(), None);
        set_prompts(
            &mut engine,
            Some(Arc::new(move |message| {
                asked.lock().unwrap().push(message);
                Box::pin(std::future::ready(ErrorChoice::Skip))
            })),
        );
        let url = format!("local://{}", dir.join("remote").display()).replace('\\', "/");
        let script = format!("lcd \"{}\"\nopen \"{url}\"\noption batch off", dir.display());
        engine.execute_script(&script).await.unwrap();
        let _ = engine.execute_line("put missing.txt a.txt ./").await;
        let uploaded = dir.join("remote").join("a.txt").exists();
        let _ = std::fs::remove_dir_all(&dir);
        let questions = questions.lock().unwrap();
        assert!(questions.len() == 1 && questions[0].contains("missing.txt"), "{questions:?}");
        assert!(uploaded);
    }

    #[test]
    fn only_commands_of_a_script_limit_the_time_for_an_answer() {
        let limit = |args: &[&str]| answer_limit(&parse(args)).get();
        assert_eq!(limit(&["/script=a.txt"]), Some(Duration::from_secs(10)));
        assert_eq!(limit(&["my site", "/command", "exit"]), Some(Duration::from_secs(10)));
        for args in [&[][..], &["my site"], &["open", "my site"], &["/console"]] {
            assert_eq!(limit(args), None, "{args:?}");
        }
    }

    /// Is set for a test that was started once more, with a console of its own.
    #[cfg(windows)]
    const HAS_CONSOLE: &str = "RSCP_TEST_HAS_CONSOLE";

    /// Helper of the test below: asks where nobody can answer, as in a scheduled task.
    #[cfg(windows)]
    #[test]
    fn helper_asks_on_a_console_that_nobody_sees() {
        use rscp_core::{
            AuthPromptField, AuthPromptKind, AuthPromptRequest, HostKeyDecision, HostKeyInfo,
        };
        use std::ffi::c_void;
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::IntoRawHandle;

        /// `INPUT_RECORD`
        type Record = [u32; 5];
        const STD_INPUT_HANDLE: u32 = -10i32 as u32;
        #[link(name = "kernel32")]
        extern "system" {
            fn SetStdHandle(kind: u32, handle: *mut c_void) -> i32;
            fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
            fn WriteConsoleInputW(
                handle: *mut c_void,
                records: *const Record,
                size: u32,
                count: *mut u32,
            ) -> i32;
        }

        if std::env::var_os(HAS_CONSOLE).is_none() {
            return;
        }
        let mut options = std::fs::OpenOptions::new();
        let input = options.read(true).write(true).share_mode(3).open("CONIN$").unwrap();
        let input = input.into_raw_handle();
        // SAFETY: the handle is never closed.
        assert_ne!(unsafe { SetStdHandle(STD_INPUT_HANDLE, input) }, 0);
        let mode = || {
            let mut mode = 0;
            // SAFETY: `mode` is valid for the call.
            assert_ne!(unsafe { GetConsoleMode(input, &mut mode) }, 0);
            mode
        };
        let send = |records: &[Record]| {
            let mut count = 0;
            let size = records.len() as u32;
            // SAFETY: `records` holds `size` records, and `count` is valid for the call.
            let sent = unsafe { WriteConsoleInputW(input, records.as_ptr(), size, &mut count) };
            assert!(sent != 0 && count == size);
        };
        let key = |down: bool, code: u32, character: char| -> Record {
            [1, down.into(), 1 | (code << 16), u32::from(character) << 16, 0]
        };

        let shown = mode();
        let limit = AnswerLimit::new(Some(Duration::from_millis(1500)));
        let ask = master_password_prompt("Master Password: ", false, limit.clone());
        // The window gets the focus, Enter is released and Shift is pressed.
        send(&[[0x10, 1, 0, 0, 0], key(false, 13, '\r'), key(true, 16, '\0')]);
        let error = ask(0).unwrap_err();
        assert!(error.contains("nobody has answered"), "{error}");
        assert!(error.contains("/nointeractiveinput"), "{error}");
        assert_eq!(mode(), shown);

        let dir = std::env::temp_dir().join(format!("rscp_cli_console_{}", std::process::id()));
        let store = Arc::new(KnownHostsStore::load(dir.join("known_hosts.json")).unwrap());
        let keys = StoreHostKeyVerifier::new(store.clone(), VerifyPolicy::Strict, None);
        let questions = console_questions(limit.clone());
        let verifier = ConsoleVerifier::new(Arc::new(keys), Some(store), questions);
        let host_key = HostKeyInfo {
            host: "example.com".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: "SHA256:one".into(),
            key_base64: String::new(),
        };
        let password = AuthPromptRequest {
            kind: AuthPromptKind::Password,
            host: "example.com".into(),
            port: 22,
            username: "joe".into(),
            instructions: String::new(),
            fields: vec![AuthPromptField {
                label: "Password".into(),
                echo: false,
            }],
            attempt: 0,
        };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let decide = || runtime.block_on(verifier.verify(&host_key));
        let log_in = || runtime.block_on(verifier.prompt_credentials(&password));
        assert_eq!(decide(), HostKeyDecision::Reject);
        assert_eq!(log_in(), None);
        assert_eq!(mode(), shown);

        // Nothing goes on reading, so what is typed now is for the next question.
        let type_text = |text: &str| {
            let code = |ch| if ch == '\r' { 13 } else { 0 };
            let keys: Vec<Record> = text.chars().map(|ch| key(true, code(ch), ch)).collect();
            send(&keys);
        };
        type_text("o\r");
        assert_eq!(decide(), HostKeyDecision::AcceptOnce);
        type_text("secret\r");
        assert_eq!(log_in(), Some(vec!["secret".to_string()]));
        assert_eq!(mode(), shown);
        for (text, limit_now) in [("first\r", limit.get()), ("second\r", None)] {
            limit.set(limit_now);
            type_text(text);
            assert_eq!(ask(0).unwrap(), text.trim_end());
            assert_eq!(mode(), shown);
        }
        println!("all was asked");
    }

    #[cfg(windows)]
    #[test]
    fn questions_are_not_waited_for_forever_by_a_script() {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::helper_asks_on_a_console_that_nobody_sees", "--nocapture"])
            .env(HAS_CONSOLE, "1")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        while child.try_wait().unwrap().is_none() {
            if started.elapsed() > Duration::from_secs(60) {
                child.kill().unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let output = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{text}{errors}");
        assert!(text.contains("all was asked"), "{text}{errors}");
    }
}
