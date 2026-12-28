//! Runs the program with command lines as they are written for `winscp.com`.
#![cfg(windows)]

use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Temporary directory with `local` and `remote`, deleted in the end.
struct Dirs(PathBuf);

impl Dirs {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rscp_cmd_{name}_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("my local")).unwrap();
        std::fs::create_dir_all(dir.join("remote")).unwrap();
        Self(dir)
    }

    fn local(&self) -> PathBuf {
        self.0.join("my local")
    }

    fn remote(&self) -> PathBuf {
        self.0.join("remote")
    }

    fn url(&self) -> String {
        format!("local://{}", self.remote().display()).replace('\\', "/")
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Starts the program with the exact text of the command line and the standard input.
fn run(dir: &Path, command_line: &str, input: &str) -> (Output, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rscp"))
        .raw_arg(command_line)
        .current_dir(dir)
        // Never the configuration of the user.
        .env("RUSTSCP_CONFIG_DIR", dir.join("config"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The program can end without reading its input.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let output = child.wait_with_output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output, text)
}

#[test]
fn commands_with_quotes_and_trailing_backslashes() {
    let dirs = Dirs::new("quotes");
    std::fs::write(dirs.remote().join("a.txt"), "a").unwrap();
    let line = format!(
        r#"/ini=nul /command "open ""{}""" "get ""a.txt"" ""{}\""" "exit""#,
        dirs.url(),
        dirs.local().display()
    );
    let (output, text) = run(&dirs.0, &line, "");
    assert!(output.status.success(), "{text}");
    assert_eq!(std::fs::read(dirs.local().join("a.txt")).unwrap(), b"a");
}

#[test]
fn script_with_parameters_and_logs() {
    let dirs = Dirs::new("script");
    std::fs::write(dirs.remote().join("a.txt"), "a").unwrap();
    std::fs::write(
        dirs.0.join("job.txt"),
        "\u{feff}open %1%\r\nmv a.txt %TIMESTAMP#yyyy%.txt\r\nopen sftp:://joe:s3cret@h\r\necho not reached\r\n",
    )
    .unwrap();
    let line = format!(
        "/script=job.txt /log=job-!Y.log /xmllog=job.xml /loglevel=1 /ini=nul /parameter // {}",
        dirs.url()
    );
    let (output, text) = run(&dirs.0, &line, "echo not reached\n");
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("Exit code: 1") && !text.contains("not reached"), "{text}");

    let year = std::fs::read_dir(dirs.remote())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(year.len(), 1);
    let year = year[0].strip_suffix(".txt").unwrap();
    assert!(year.len() == 4 && year.starts_with("20"), "{year}");
    let log = std::fs::read_to_string(dirs.0.join(format!("job-{year}.log"))).unwrap();
    assert!(log.contains("open sftp:://joe:***@h"), "{log}");
    let xml = std::fs::read_to_string(dirs.0.join("job.xml")).unwrap();
    assert!(xml.contains("<mv>"), "{xml}");
    for text in [log, xml, text] {
        assert!(!text.contains("s3cret"), "{text}");
    }
}

#[test]
fn log_is_renamed_when_it_is_too_large() {
    let dirs = Dirs::new("logsize");
    for _ in 0..12 {
        let line = r#"/ini=nul /log=job.log /logsize=1*1K /command "echo one" "echo two" "exit""#;
        let (output, text) = run(&dirs.0, line, "");
        assert!(output.status.success(), "{text}");
    }
    let size = |name: &str| std::fs::metadata(dirs.0.join(name)).map(|meta| meta.len()).ok();
    for name in ["job.log", "job.log.1"] {
        assert!(size(name).is_some_and(|size| size > 0 && size < 1024), "{name}: {:?}", size(name));
    }
    assert_eq!(size("job.log.2"), None);
}

#[test]
fn session_on_the_command_line_and_commands_from_input() {
    let dirs = Dirs::new("session");
    let (output, text) = run(
        &dirs.0,
        &format!("{} /ini=nul /nointeractiveinput", dirs.url()),
        "mkdir made\r\n",
    );
    assert!(output.status.success(), "{text}");
    assert!(dirs.remote().join("made").is_dir());

    // Errors of commands from the input fail the program as well, but do not end it.
    let (output, text) = run(&dirs.0, "/ini=nul /console", "nonsense\r\necho reached\r\n");
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("reached"), "{text}");
}

#[test]
fn files_skipped_by_batch_continue_do_not_fail_the_program() {
    let dirs = Dirs::new("continue");
    std::fs::write(dirs.0.join("there.txt"), "there").unwrap();
    let put = "put missing.txt there.txt ./";
    for (batch, command, code, uploaded) in [
        ("continue", put, 0, true),
        ("continue", "get missing.txt", 1, false),
        ("continue", "nonsense missing.txt", 1, false),
        ("on", put, 1, false),
        ("off", put, 1, false),
        ("abort", put, 1, false),
    ] {
        let line = format!(
            r#"/ini=nul /xmllog=job.xml /command "open ""{}""" "option batch {batch}" "{command}" "echo reached" "exit""#,
            dirs.url()
        );
        let (output, text) = run(&dirs.0, &line, "");
        assert_eq!(output.status.code(), Some(code), "{line}: {text}");
        assert!(text.contains("Error: "), "{line}: {text}");
        assert_eq!(text.contains("Error: 1 item(s) failed."), uploaded, "{line}: {text}");
        assert_eq!(text.contains("reached"), batch != "abort", "{line}: {text}");
        let target = dirs.remote().join("there.txt");
        assert_eq!(target.exists(), uploaded, "{line}: {text}");
        let _ = std::fs::remove_file(target);
        if !command.starts_with("nonsense") {
            let xml = std::fs::read_to_string(dirs.0.join("job.xml")).unwrap();
            assert!(xml.contains("success=\"false\"") && xml.contains("missing.txt"), "{xml}");
        }
    }
}

#[test]
fn sync_goes_on_after_a_file_that_failed_and_deletes_nothing() {
    let dirs = Dirs::new("sync");
    for name in ["a.txt", "b.txt", "c.txt"] {
        std::fs::write(dirs.local().join(name), name).unwrap();
    }
    std::fs::write(dirs.remote().join("old.txt"), "old").unwrap();
    let line = format!(
        r#"/ini=nul /xmllog=sync.xml /log=sync.log sync "{}" "{}" --delete"#,
        dirs.local().display(),
        dirs.url()
    );
    let locked = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(dirs.local().join("a.txt"))
        .unwrap();
    let (output, text) = run(&dirs.0, &line, "");
    drop(locked);
    assert_eq!(output.status.code(), Some(1), "{text}");
    let names_file = |line: &str| line.starts_with("Error: ") && line.contains("a.txt");
    assert_eq!(text.lines().filter(|line| names_file(line)).count(), 1, "{text}");
    assert!(text.contains("Error: 1 item(s) failed."), "{text}");
    assert!(text.contains("1 item(s) were not deleted"), "{text}");
    assert!(text.contains("Done: 2 uploaded"), "{text}");
    let exists = |name: &str| dirs.remote().join(name).exists();
    assert!(exists("b.txt") && exists("c.txt") && exists("old.txt") && !exists("a.txt"), "{text}");
    assert_eq!(text.lines().filter(|line| line.starts_with("Uploaded ")).count(), 2, "{text}");
    let read_xml = || std::fs::read_to_string(dirs.0.join("sync.xml")).unwrap();
    let xml = read_xml();
    let results = ["success=\"true\"", "success=\"false\"", "<upload>", "<failure>", "<rm>"];
    assert_eq!(results.map(|text| xml.matches(text).count()), [2, 1, 3, 1, 0], "{xml}");
    assert!(xml.contains("a.txt") && xml.contains(">1 item(s) failed.</message>"), "{xml}");
    let log = std::fs::read_to_string(dirs.0.join("sync.log")).unwrap();
    assert!(log.contains("[ERROR]") && log.contains("1 item(s) failed."), "{log}");

    let (output, text) = run(&dirs.0, &format!("{line} --dry-run"), "");
    assert!(output.status.success() && !exists("a.txt") && exists("old.txt"), "{text}");
    let xml = read_xml();
    assert_eq!(xml.matches("<difference>").count(), 2, "{xml}");
    for action in ["uploadnew", "deleteremote"] {
        assert!(xml.contains(&format!("<action value=\"{action}\" />")), "{xml}");
    }

    let (output, text) = run(&dirs.0, &line, "");
    assert!(output.status.success() && !text.contains("Error: "), "{text}");
    assert_eq!(std::fs::read(dirs.remote().join("a.txt")).unwrap(), b"a.txt");
    assert!(!exists("old.txt") && text.contains("old.txt' deleted"), "{text}");
    let xml = read_xml();
    assert_eq!(results.map(|text| xml.matches(text).count()), [2, 0, 1, 0, 1], "{xml}");
}

#[test]
fn failed_open_is_in_the_xml_log() {
    let dirs = Dirs::new("failure");
    let missing = format!("{}/missing", dirs.url());
    let local = dirs.local();
    for (number, line) in [
        format!("{missing} /ini=nul"),
        format!(r#"/ini=nul /command "open ""{missing}""" "exit""#),
        format!(r#"/ini=nul sync "{}" "{missing}""#, local.display()),
        format!(r#"/ini=nul sync "{}\missing" "{}""#, local.display(), dirs.url()),
    ]
    .iter()
    .enumerate()
    {
        let (output, text) = run(&dirs.0, &format!("/xmllog={number}.xml {line}"), "");
        assert_eq!(output.status.code(), Some(1), "{line}: {text}");
        let xml = std::fs::read_to_string(dirs.0.join(format!("{number}.xml"))).unwrap();
        assert_eq!(xml.matches("<failure>").count(), 1, "{line}: {xml}");
        assert!(xml.contains("<message>") && xml.contains("missing"), "{line}: {xml}");
    }
}

#[test]
fn failed_start_replaces_the_xml_log_of_the_last_run() {
    let dirs = Dirs::new("start");
    let config = dirs.0.join("config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("known_hosts.json"), "{ damaged").unwrap();
    std::fs::write(dirs.0.join("latin.txt"), b"echo \xe9\r\n").unwrap();
    let open_url = format!(r#"/command "open ""{}""" "exit""#, dirs.url());
    for (line, reason) in [
        ("/ini=nul /script=missing.txt", "missing.txt"),
        ("/ini=nul /script=latin.txt", "not in UTF-8"),
        ("/ini=nul /password=s3cret /command exit", "Switches of a session"),
        (open_url.as_str(), "known_hosts.json"),
    ] {
        let xml = dirs.0.join("job.xml");
        std::fs::write(&xml, "<result success=\"true\" />").unwrap();
        let (output, text) = run(&dirs.0, &format!("/xmllog=job.xml {line}"), "");
        assert_eq!(output.status.code(), Some(1), "{line}: {text}");
        assert!(text.contains(reason), "{line}: {text}");
        let xml = std::fs::read_to_string(xml).unwrap();
        assert_eq!(xml.matches("<failure>").count(), 1, "{line}: {xml}");
        assert!(xml.contains(reason) && !xml.contains("success"), "{line}: {xml}");
        assert!(!xml.contains("s3cret"), "{line}: {xml}");
    }
}

#[test]
fn damaged_sites_file_matters_only_to_saved_sites() {
    let dirs = Dirs::new("damaged");
    let sites = dirs.0.join("config").join("sites.json");
    std::fs::create_dir_all(sites.parent().unwrap()).unwrap();
    std::fs::write(&sites, "{ damaged").unwrap();
    let open_url = format!(r#"/command "open ""{}""" "mkdir made" "exit""#, dirs.url());
    for (line, code) in [
        (r#"/command "open web" "exit""#, 1),
        ("site list", 1),
        (open_url.as_str(), 0),
    ] {
        let (output, text) = run(&dirs.0, line, "");
        assert_eq!(output.status.code(), Some(code), "{line}: {text}");
        assert!(text.contains("sites.json"), "{line}: {text}");
        // The name of a site is not the name of a server.
        assert!(!text.contains("connecting to it"), "{line}: {text}");
    }
    assert!(dirs.remote().join("made").is_dir());
    assert_eq!(std::fs::read_to_string(&sites).unwrap(), "{ damaged");
}

#[test]
fn sites_of_winscp_are_imported_as_far_as_they_can_be_read() {
    let dirs = Dirs::new("import");
    let ini = "\u{feff}[Sessions\\web]\r\nHostName=example.com\r\n";
    let utf16: Vec<u8> = ini.encode_utf16().flat_map(u16::to_le_bytes).collect();
    std::fs::write(dirs.0.join("utf16.ini"), utf16).unwrap();
    let (output, text) = run(&dirs.0, "site import-winscp utf16.ini", "");
    assert!(output.status.success() && text.contains("Imported 1 site(s)"), "{text}");

    // Nobody can be asked for the Master Password of WinSCP.
    let ini = "[Sessions\\secure]\r\nHostName=127.0.0.1\r\nPortNumber=1\r\nUserName=joe\r\n\
        Password=A35D0102030405060708090A0B0C0D0E0F10042AED4844DFF29303E36BF5835753B60F19B7C7D2B899E2BC3216\r\n";
    std::fs::write(dirs.0.join("winscp.ini"), ini).unwrap();
    for (line, code) in [
        ("site import-winscp winscp.ini", 0),
        ("/nointeractiveinput site import-winscp winscp.ini --overwrite", 0),
        (r#"/ini=winscp.ini /command "open secure" "exit""#, 1),
    ] {
        let (output, text) = run(&dirs.0, line, "master\r\n");
        assert_eq!(output.status.code(), Some(code), "{line}: {text}");
        let lost = text.lines().find(|line| line.starts_with("Passwords of 1 site(s)"));
        assert!(lost.is_some_and(|line| line.contains("secure")), "{line}: {text}");
        assert!(text.contains("Passwords under the Master Password of WinSCP"), "{line}: {text}");
    }
    let (_, text) = run(&dirs.0, "site list", "");
    assert!(text.contains("example.com:22") && text.contains("127.0.0.1:1 "), "{text}");

    // It does not matter to a session given by a URL.
    let line = format!(r#"/ini=winscp.ini /command "open ""{}""" "exit""#, dirs.url());
    let (output, text) = run(&dirs.0, &line, "");
    assert!(output.status.success() && !text.contains("Master Password"), "{text}");
}

#[test]
fn unsupported_switches_stop_the_program() {
    let dirs = Dirs::new("switches");
    for (line, name) in [
        ("/ini=nul /xmlgroups /command exit", "/xmlgroups"),
        ("/ini=nul /stdout /command exit", "/stdout"),
        ("/ini=nul /stdin=binary /command exit", "/stdin"),
        ("/ini=nul /log=a.log /logsize=5*10X /command exit", "5*10X"),
        ("/ini=nul /rawconfig Interface\\Beep=1 /command exit", "Interface\\Beep"),
        ("/ini=nul nohost.invalid /clientcert=x.pfx /command exit", "clientcert"),
        ("/ini=nul /password=s3cret /command exit", "session"),
        ("/ini=nul /command exit sftp://a:s3cret@h --bogus", "bogus"),
    ] {
        let (output, text) = run(&dirs.0, line, "");
        assert_eq!(output.status.code(), Some(1), "{line}: {text}");
        assert!(text.contains(name) && !text.contains("s3cret"), "{line}: {text}");
    }
}
