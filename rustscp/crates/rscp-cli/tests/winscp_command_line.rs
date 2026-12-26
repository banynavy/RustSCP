//! Runs the program with command lines as they are written for `winscp.com`.
#![cfg(windows)]

use std::io::Write;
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
fn unsupported_switches_stop_the_program() {
    let dirs = Dirs::new("switches");
    for (line, name) in [
        ("/ini=nul /xmlgroups /command exit", "/xmlgroups"),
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
