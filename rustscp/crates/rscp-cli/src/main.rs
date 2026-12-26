use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use rscp_core::{
    AcceptAllHostKeyVerifier, HostKeyVerifier, OverwriteChoice, OverwritePromptFn, OverwriteQuery,
    SessionConfig, SyncDirection, SyncEngine, SyncOptions,
};
use rscp_script::{
    check_sync_roots, connect_session, decode_script, expand_command, mask_command_secrets,
    mask_session_url, parse_session_url, split_args, split_switch, BatchMode, ScriptEngine,
};
use rscp_storage::{
    import_ssh_config, import_winscp_ini, KnownHostsStore, SiteEntry, SiteStore,
    StoreHostKeyVerifier, Vault, VerifyPolicy,
};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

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

    /// Use sites from a WinSCP.ini file, or no sites and stored host keys with "nul" (also supports /ini=...)
    #[arg(long)]
    ini: Option<PathBuf>,

    /// Override a configuration setting, name=value (also supports /rawconfig ...)
    #[arg(long)]
    rawconfig: Vec<String>,

    /// Override a transfer setting, name=value (also supports /rawtransfersettings ...)
    #[arg(long)]
    rawtransfersettings: Vec<String>,

    /// Never ask the user (also supports /nointeractiveinput)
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
    /// Synchronize a local directory with a remote session URL
    Sync {
        local_dir: PathBuf,
        remote_url: String,
        #[arg(long, default_value = "remote")]
        direction: String,
        #[arg(long, default_value_t = false)]
        delete: bool,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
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
    },
    ImportSsh {
        config_path: PathBuf,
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

fn build_verifier(cli: &Cli) -> Result<(Arc<dyn HostKeyVerifier>, Option<Arc<KnownHostsStore>>)> {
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

/// Sites of a `WinSCP.ini` file. A missing file is an empty configuration, like in WinSCP.
fn load_ini_sites(cli: &Cli, ini: &Path, vault: &Vault) -> Result<SiteStore> {
    let mut store = SiteStore::load(missing_file(cli))?;
    if !without_configuration(cli) && ini.exists() {
        let bytes =
            std::fs::read(ini).with_context(|| format!("Cannot read {}", ini.display()))?;
        for site in import_winscp_ini(&decode_script(&bytes)?, vault)? {
            store.upsert_importing(site);
        }
    }
    Ok(store)
}

fn load_site_store(cli: &Cli) -> Result<SiteStore> {
    let store = match &cli.sites_file {
        Some(p) => SiteStore::load(p)?,
        None => SiteStore::load_default()?,
    };
    Ok(store)
}

fn load_site_store_optional(cli: &Cli, vault: &Vault) -> Result<Option<SiteStore>> {
    match (&cli.sites_file, &cli.ini) {
        (Some(p), _) => Ok(Some(SiteStore::load(p)?)),
        (None, Some(ini)) => load_ini_sites(cli, ini, vault).map(Some),
        (None, None) => Ok(SiteStore::load_default().ok()),
    }
}

fn build_engine(cli: &Cli, vault: Vault) -> Result<ScriptEngine> {
    let store = load_site_store_optional(cli, &vault)?;
    let (verifier, known_hosts) = build_verifier(cli)?;
    let mut engine = ScriptEngine::new(verifier, store, vault, cli.xmllog.clone());
    if let Some(known_hosts) = known_hosts {
        engine.set_known_hosts(known_hosts);
    }
    if without_configuration(cli) {
        engine.forbid_storing_host_keys();
    }
    engine.set_parameters(cli.parameter.clone());
    engine.set_raw_transfer_settings(cli.rawtransfersettings.clone())?;
    if !cli.nointeractiveinput {
        engine.set_overwrite_prompt(overwrite_prompt());
    }
    Ok(engine)
}

/// Follows `/rawconfig` settings that have a counterpart here, any other one is an error.
fn apply_raw_config(cli: &mut Cli) -> Result<()> {
    let mut logging = None;
    let mut log_file = None;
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
    Ok(())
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

fn overwrite_prompt() -> OverwritePromptFn {
    Arc::new(|query| {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || ask_overwrite(&query))
                .await
                .unwrap_or(OverwriteChoice::Cancel)
        })
    })
}

fn ask_overwrite(query: &OverwriteQuery) -> OverwriteChoice {
    println!(
        "File '{}' already exists ({} bytes), the new one has {} bytes. Overwrite?",
        query.dest_path, query.dest_size, query.source_size
    );
    loop {
        print!("(Y)es, (N)o, (A)ll, N(e)wer only, S(k)ip all, (C)ancel: ");
        let _ = io::stdout().flush();
        let mut answer = String::new();
        if !matches!(io::stdin().lock().read_line(&mut answer), Ok(n) if n > 0) {
            return OverwriteChoice::Cancel;
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => return OverwriteChoice::Overwrite,
            "n" | "no" => return OverwriteChoice::Skip,
            "a" | "all" => return OverwriteChoice::OverwriteAll,
            "e" | "newer" => return OverwriteChoice::NewerOnly,
            "k" => return OverwriteChoice::SkipAll,
            "c" | "cancel" => return OverwriteChoice::Cancel,
            _ => {}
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

struct SessionFileLogger {
    file: Option<Mutex<std::fs::File>>,
}

impl SessionFileLogger {
    fn open(path: Option<&std::path::Path>) -> Result<Self> {
        let file = match path {
            Some(p) => {
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                let f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)?;
                Some(Mutex::new(f))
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
                let _ = writeln!(file, "[{ts}] [{level}]");
            } else {
                for line in message.lines() {
                    let _ = writeln!(file, "[{ts}] [{level}] {line}");
                }
            }
            let _ = file.flush();
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = match parse_cli(raw_arguments()) {
        Ok(cli) => cli,
        Err(code) => return code,
    };
    match run(cli).await {
        Ok(true) => ExitCode::SUCCESS,
        // The errors were printed when they happened.
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("Error: {e:#}");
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
    let session_log = Arc::new(SessionFileLogger::open(cli.log.as_deref())?);
    session_log.log("STATUS", "RustSCP CLI session started");
    let vault = Vault::new_machine_default();

    // 1. Subcommands
    match &cli.subcommand {
        Some(Commands::Site { .. }) | Some(Commands::Sync { .. }) => {
            run_subcommand(&cli, vault, &session_log).await?;
            return Ok(true);
        }
        Some(Commands::Open { target }) => {
            cli.session = Some(target.clone());
        }
        None => {}
    }

    // 2. Session, script file and commands, then commands from the standard input
    let ok = run_commands(&cli, vault, &session_log).await;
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

async fn run_commands(
    cli: &Cli,
    vault: Vault,
    session_log: &Arc<SessionFileLogger>,
) -> Result<bool> {
    // The script goes first, no session has to be opened when it cannot be read.
    let mut commands: Vec<String> = Vec::new();
    if let Some(path) = &cli.script {
        session_log.log("CMD", &format!("script {}", path.display()));
        let bytes = std::fs::read(path)
            .with_context(|| format!("Cannot read the script {}", path.display()))?;
        commands.extend(decode_script(&bytes)?.lines().map(str::to_string));
    }
    commands.extend(cli.command.iter().cloned());

    let mut engine = build_engine(cli, vault)?;
    let sink_log = session_log.clone();
    engine.set_output_sink(Arc::new(move |line| {
        println!("{line}");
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
        if let Err(e) = engine.open_with_switches(args.collect()).await {
            engine.flush_xml_log()?;
            return Err(e.into());
        }
    } else if !cli.open_arg.is_empty() {
        bail!("Switches of a session need the session to open: rscp <session> /switch ...");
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
    Ok(run_repl(&mut engine, session_log).await? && ok)
}

/// Runs one command and returns whether it succeeded. Its error is printed by the engine.
async fn run_command(
    engine: &mut ScriptEngine,
    command: &str,
    session_log: &SessionFileLogger,
) -> Result<bool> {
    session_log.log("CMD", &mask_command_secrets(command));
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

async fn run_subcommand(cli: &Cli, vault: Vault, session_log: &SessionFileLogger) -> Result<()> {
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
                    SiteAction::ImportWinscp { ini_path } => {
                        session_log.log(
                            "CMD",
                            &format!("site import-winscp {}", ini_path.display()),
                        );
                        let content = std::fs::read_to_string(ini_path)?;
                        let imported = import_winscp_ini(&content, &vault)?;
                        let count = imported.len();
                        for s in imported {
                            store.upsert_importing(s);
                        }
                        store.save()?;
                        let msg = format!("Imported {count} site(s) from WinSCP.ini.");
                        println!("{msg}");
                        session_log.log("STATUS", &msg);
                        return Ok(());
                    }
                    SiteAction::ImportSsh { config_path } => {
                        session_log.log(
                            "CMD",
                            &format!("site import-ssh {}", config_path.display()),
                        );
                        let content = std::fs::read_to_string(config_path)?;
                        let imported = import_ssh_config(&content, &vault)?;
                        let count = imported.len();
                        for s in imported {
                            store.upsert_importing(s);
                        }
                        store.save()?;
                        let msg = format!("Imported {count} site(s) from SSH config.");
                        println!("{msg}");
                        session_log.log("STATUS", &msg);
                        return Ok(());
                    }
                }
            }
            Commands::Sync {
                local_dir,
                remote_url,
                direction,
                delete,
                dry_run,
            } => {
                session_log.log(
                    "CMD",
                    &format!(
                        "sync {} (direction={direction}, delete={delete}, dry_run={dry_run})",
                        local_dir.display()
                    ),
                );
                let dir = parse_sync_direction(direction)?;
                let cfg = parse_session_url(remote_url)?;
                let (verifier, _) = build_verifier(cli)?;
                let mut xml_engine =
                    ScriptEngine::new(verifier.clone(), None, vault, cli.xmllog.clone());
                let fs = connect_session(&cfg, verifier).await?;
                let remote_root = match &cfg.initial_remote_dir {
                    Some(d) if !d.is_empty() => d.clone(),
                    _ => fs.pwd().await?,
                };
                check_sync_roots(fs.as_ref(), local_dir, &remote_root).await?;
                let opts = SyncOptions {
                    direction: dir,
                    delete_extraneous: *delete,
                    ..Default::default()
                };
                let checklist = match SyncEngine::compute_checklist(
                    fs.as_ref(),
                    local_dir,
                    &remote_root,
                    &opts,
                )
                .await
                {
                    Ok(c) => c,
                    Err(e) => {
                        session_log.log("ERROR", &e.to_string());
                        xml_engine.record_xml_op(
                            "synchronize",
                            &remote_root,
                            false,
                            Some(&e.to_string()),
                        );
                        let _ = xml_engine.flush_xml_log();
                        return Err(e.into());
                    }
                };
                if checklist.is_empty() {
                    let msg = "Directories are already synchronized.";
                    println!("{msg}");
                    session_log.log("STATUS", msg);
                    xml_engine.record_xml_op("synchronize", &remote_root, true, None);
                    xml_engine.flush_xml_log()?;
                    return Ok(());
                }
                for item in &checklist {
                    let line = format!("{:?}\t{}", item.kind, item.relative_path);
                    println!("{line}");
                    session_log.log("OUT", &line);
                }
                if !dry_run {
                    match SyncEngine::execute_checklist(
                        fs.as_ref(),
                        local_dir,
                        &remote_root,
                        &checklist,
                        &opts,
                        None,
                        CancellationToken::new(),
                    )
                    .await
                    {
                        Ok(summary) => {
                            xml_engine.record_xml_op("synchronize", &remote_root, true, None);
                            xml_engine.flush_xml_log()?;
                            let msg = format!(
                                "Done: {} uploaded, {} downloaded, {} deleted remote, {} deleted local",
                                summary.uploaded,
                                summary.downloaded,
                                summary.deleted_remote,
                                summary.deleted_local
                            );
                            println!("{msg}");
                            session_log.log("STATUS", &msg);
                        }
                        Err(e) => {
                            session_log.log("ERROR", &e.to_string());
                            xml_engine.record_xml_op(
                                "synchronize",
                                &remote_root,
                                false,
                                Some(&e.to_string()),
                            );
                            let _ = xml_engine.flush_xml_log();
                            return Err(e.into());
                        }
                    }
                } else {
                    session_log.log("STATUS", "Sync dry-run completed");
                    xml_engine.record_xml_op("synchronize", &remote_root, true, None);
                    xml_engine.flush_xml_log()?;
                }
                return Ok(());
            }
            Commands::Open { .. } => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
            (&["/command", "exit", "/logsize=5*10M"], "/logsize"),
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
        let vault = Vault::new_machine_default();
        let names = |path: &Path| {
            let cli = parse(&[&format!("/ini={}", path.display())]);
            let store = load_site_store_optional(&cli, &vault).unwrap().unwrap();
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
    fn load_site_store_optional_propagates_explicit_sites_file_errors() {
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
        let res = load_site_store_optional(&cli, &Vault::new_machine_default());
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
            let logger = SessionFileLogger::open(Some(&log_path)).unwrap();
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
}
