//! Runs the program against small servers on this computer.

use rscp_core::{HostKeyInfo, Protocol, SessionConfig, SyncDirection, SyncOptions};
use rscp_script::parse_session_url;
use rscp_storage::{
    KnownHostsStore, SiteEntry, SiteStore, SyncProfile, SyncProfileStore, Vault,
};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Temporary directory where the program runs, deleted in the end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rscp_servers_{name}_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("config")).unwrap();
        Self(dir)
    }

    fn write(&self, path: &str, data: &str) {
        let path = self.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }

    /// Runs the program without the configuration of the user and without any input.
    fn run(&self, args: &[String]) -> (Output, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_rscp"))
            .args(args)
            .current_dir(&self.0)
            .env("RUSTSCP_CONFIG_DIR", self.0.join("config"))
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{args:?}: {}\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        (output, text)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// With this file on the server, the connection is lost by the first `MLST` of a file.
const LOST_ONCE: &str = "/lost once";

/// FTP server with its files in memory; those without data are directories.
#[derive(Clone)]
struct FtpServer(Arc<Mutex<BTreeMap<String, Option<Vec<u8>>>>>);

impl FtpServer {
    /// Returns also the URL of the root directory.
    fn start(files: &[(&str, &str)]) -> (Self, String) {
        let files = files
            .iter()
            .map(|(path, data)| (path.to_string(), Some(data.as_bytes().to_vec())))
            .chain([("/".to_string(), None)]);
        let server = Self(Arc::new(Mutex::new(files.collect())));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ftp://joe:secret@{}/", listener.local_addr().unwrap());
        let accepting = server.clone();
        thread::spawn(move || {
            for control in listener.incoming().flatten() {
                let server = accepting.clone();
                thread::spawn(move || server.serve(control));
            }
        });
        (server, url)
    }

    fn data(&self, path: &str) -> Option<String> {
        let data = self.0.lock().unwrap().get(path)?.clone()?;
        Some(String::from_utf8(data).unwrap())
    }

    fn facts(node: &Option<Vec<u8>>) -> String {
        match node {
            Some(data) => format!("type=file;size={};", data.len()),
            None => "type=dir;".into(),
        }
    }

    fn listing(&self, dir: &str) -> String {
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        let files = self.0.lock().unwrap();
        let line = |(path, node): (&String, &Option<Vec<u8>>)| {
            let name = path.strip_prefix(&prefix)?;
            let is_child = !name.is_empty() && !name.contains('/');
            is_child.then(|| format!("{} {name}\r\n", Self::facts(node)))
        };
        files.iter().filter_map(line).collect()
    }

    /// Answers commands until the client closes the connection.
    fn serve(&self, mut control: TcpStream) -> io::Result<()> {
        const MISSING: &str = "550 No such file or directory.";
        let commands = BufReader::new(control.try_clone()?).lines();
        let mut cwd = "/".to_string();
        let mut passive: Option<TcpListener> = None;
        let mut renamed = None;
        // The client connects before it sends the command that needs the data connection.
        let open_data = |passive: &mut Option<TcpListener>, control: &mut TcpStream| {
            let listener = passive.take().ok_or(io::ErrorKind::NotConnected)?;
            let (data, _) = listener.accept()?;
            control.write_all(b"150 go on\r\n")?;
            Ok::<_, io::Error>(data)
        };
        control.write_all(b"220 ready\r\n")?;
        for line in commands {
            let line = line?;
            let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
            let path = match argument.trim_end_matches('/') {
                "" => "/".to_string(),
                absolute if absolute.starts_with('/') => absolute.to_string(),
                name => format!("{}/{name}", cwd.trim_end_matches('/')),
            };
            let node = self.0.lock().unwrap().get(&path).cloned();
            let reply = match (command, node) {
                ("USER", _) => "331 password please".into(),
                ("PASS", _) if argument == "secret" => "230 logged in".into(),
                ("PASS", _) => "530 login incorrect".into(),
                ("FEAT", _) => "211-Features\r\n MLST type*;size*;\r\n MFMT\r\n211 End".into(),
                ("TYPE" | "NOOP", _) => "200 ok".into(),
                ("QUIT", _) => "221 bye".into(),
                ("PWD", _) => format!("257 \"{cwd}\""),
                ("CWD", Some(None)) => {
                    cwd = path;
                    "250 ok".into()
                }
                ("PASV", _) => {
                    let listener = TcpListener::bind("127.0.0.1:0")?;
                    let port = listener.local_addr()?.port();
                    passive = Some(listener);
                    format!("227 ok (127,0,0,1,{},{})", port / 256, port % 256)
                }
                ("MLSD", _) => {
                    let mut data = open_data(&mut passive, &mut control)?;
                    data.write_all(self.listing(&cwd).as_bytes())?;
                    "226 done".into()
                }
                ("RETR", Some(Some(content))) => {
                    let mut data = open_data(&mut passive, &mut control)?;
                    data.write_all(&content)?;
                    "226 done".into()
                }
                ("STOR", _) => {
                    let mut content = Vec::new();
                    open_data(&mut passive, &mut control)?.read_to_end(&mut content)?;
                    self.0.lock().unwrap().insert(path, Some(content));
                    "226 done".into()
                }
                ("MLST", Some(Some(_)))
                    if self.0.lock().unwrap().remove(LOST_ONCE).is_some() =>
                {
                    return Ok(())
                }
                ("MLST", Some(node)) => {
                    format!("250-Listing\r\n {} {path}\r\n250 End", Self::facts(&node))
                }
                ("SIZE", Some(Some(content))) => format!("213 {}", content.len()),
                // Its argument is a time and a path.
                ("MFMT", _) => "213 set".into(),
                ("MKD", Some(_)) => "550 It exists.".into(),
                // The connection is lost.
                ("MKD", None) if path == "/lost" => return Ok(()),
                ("MKD", None) => {
                    self.0.lock().unwrap().insert(path, None);
                    "257 created".into()
                }
                ("DELE" | "RMD", Some(_)) => {
                    self.0.lock().unwrap().remove(&path);
                    "250 deleted".into()
                }
                ("RNFR", Some(node)) => {
                    renamed = Some((path, node));
                    "350 go on".into()
                }
                ("RNTO", _) => match renamed.take() {
                    Some((from, node)) => {
                        let mut files = self.0.lock().unwrap();
                        files.remove(&from);
                        files.insert(path, node);
                        "250 renamed".into()
                    }
                    None => "503 RNFR comes first".into(),
                },
                ("CWD" | "RETR" | "MLST" | "SIZE" | "DELE" | "RMD" | "RNFR", _) => MISSING.into(),
                _ => "500 unknown command".to_string(),
            };
            control.write_all(format!("{reply}\r\n").as_bytes())?;
        }
        Ok(())
    }
}

/// Runs in the main thread of the program, whose stack has to be large enough for a debug build.
#[test]
fn script_transfers_files_over_ftp() {
    let dir = Dir::new("ftp");
    dir.write("up.txt", "from here");
    dir.write("tree/deep/x.txt", "x");
    let (server, url) = FtpServer::start(&[("/hello.txt", "hello")]);
    let open = format!("open {url}");
    let commands = [
        open.as_str(),
        "ls",
        "put up.txt ./",
        "get hello.txt got.txt",
        "synchronize remote tree ./",
        "exit",
    ];
    let (output, text) = dir.run(&commands.map(|command| format!("--command={command}")));
    assert!(output.status.success(), "{text}");
    assert!(text.lines().any(|line| line.ends_with(" hello.txt")), "{text}");
    assert_eq!(server.data("/up.txt").as_deref(), Some("from here"), "{text}");
    assert_eq!(std::fs::read_to_string(dir.0.join("got.txt")).unwrap(), "hello");
    assert_eq!(server.data("/deep/x.txt").as_deref(), Some("x"), "{text}");
}

/// The output can be read by another program.
#[test]
fn warnings_are_not_in_the_output_of_the_commands() {
    let dir = Dir::new("warnings");
    let (_, url) = FtpServer::start(&[("/hello.txt", "hello"), (LOST_ONCE, "")]);
    let open = format!("open {url}");
    let commands = [open.as_str(), "stat hello.txt", "exit"];
    let (output, text) = dir.run(&commands.map(|command| format!("--command={command}")));
    assert!(output.status.success(), "{text}");
    let printed = String::from_utf8_lossy(&output.stdout);
    let warnings = String::from_utf8_lossy(&output.stderr);
    assert!(printed.contains("hello.txt") && !printed.contains("WARN"), "{text}");
    assert!(warnings.contains("WARN") && warnings.contains("reconnecting"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text:?}");
}

#[test]
fn log_level_adds_details_of_the_connection_but_no_password() {
    let dir = Dir::new("loglevel");
    for level in [-1, 0, 1, 2] {
        let (_, url) = FtpServer::start(&[("/hello.txt", "hello"), (LOST_ONCE, "")]);
        let (output, text) = dir.run(&[
            format!("/log={level}.log"),
            format!("/loglevel={level}"),
            "/command".into(),
            format!("open {url}"),
            "# open joe:secret@another".into(),
            "stat hello.txt".into(),
            "exit".into(),
        ]);
        assert!(output.status.success(), "{text}");
        let log = std::fs::read_to_string(dir.0.join(format!("{level}.log"))).unwrap();
        for (detail, from_level) in [
            ("[CMD] stat hello.txt", -1),
            ("[WARN] rscp_core::reconnect: Connection lost; reconnecting", 1),
            ("[DEBUG] rscp_proto_ftp: Logged in to the FTP server", 1),
            ("tokio_ftp::control: CC OUT: USER joe", 2),
            ("tokio_ftp::control: CC OUT: PASS ***", 2),
            ("tokio_ftp::control: CC IN: 230 logged in", 2),
        ] {
            assert_eq!(log.contains(detail), level >= from_level, "{level}, {detail}: {log}");
        }
        assert!(!log.contains("secret"), "{log}");
        assert!(!text.contains("CC OUT"), "{text}");
    }
}

#[test]
fn sync_subcommand_uploads_over_ftp() {
    let dir = Dir::new("sync");
    dir.write("tree/deep/x.txt", "x");
    let (server, url) = FtpServer::start(&[]);
    let (output, text) =
        dir.run(&["--xmllog=sync.xml".into(), "sync".into(), "tree".into(), url]);
    assert!(output.status.success(), "{text}");
    assert_eq!(server.data("/deep/x.txt").as_deref(), Some("x"), "{text}");
    assert!(text.contains("Created directory /deep"), "{text}");
    let is_upload = |line: &str| line.starts_with("Uploaded ") && line.contains(" -> /deep/x.txt");
    assert_eq!(text.lines().filter(|line| is_upload(line)).count(), 1, "{text}");
    let xml = std::fs::read_to_string(dir.0.join("sync.xml")).unwrap();
    assert!(xml.contains("name=\"joe@127.0.0.1\""), "{xml}");
    assert!(xml.contains("<mkdir>") && xml.contains("<filename value=\"/deep\" />"), "{xml}");
    let target = "<destination value=\"/deep/x.txt\" />\n    <size value=\"1\" />\n    \
        <result success=\"true\" />";
    assert!(xml.contains("<upload>") && xml.contains(target), "{xml}");
    assert!(!xml.contains("<failure>") && !xml.contains("<synchronize>"), "{xml}");
}

/// URL of the session that the helper below saves.
const SAVED_SESSION: &str = "RSCP_TEST_SAVED_SESSION";

/// Helper of the test below. It runs apart, because the key of the user would be read otherwise.
#[test]
fn helper_saves_a_site_under_a_master_password() {
    let Ok(url) = std::env::var(SAVED_SESSION) else {
        return;
    };
    let mut store = SiteStore::load_default().unwrap();
    let mut vault = store.initial_vault();
    let mut config = parse_session_url(&url).unwrap();
    config.name = "web".into();
    store.upsert(SiteEntry::from_config(&config, "", &vault).unwrap()).unwrap();
    store.change_master_password(&mut vault, "", "m\u{1ead}t").unwrap();
}

#[test]
fn master_password_file_opens_a_saved_site() {
    let dir = Dir::new("master");
    dir.write("up.txt", "from here");
    dir.write("right.txt", "\u{feff}m\u{1ead}t\r\n");
    dir.write("wrong.txt", "s3cret");
    let (server, url) = FtpServer::start(&[]);
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "helper_saves_a_site_under_a_master_password"])
        .env("RUSTSCP_CONFIG_DIR", dir.0.join("config"))
        .env(SAVED_SESSION, url)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(dir.0.join("config").join("sites.json").exists(), "{output:?}");

    for (file, open, told) in [
        (Some("right.txt"), "open web", None),
        // The vault is not needed.
        (None, "open web -password=secret", None),
        (None, "open web", Some("/nointeractiveinput")),
        (Some("wrong.txt"), "open web", Some("is incorrect")),
        (Some("missing.txt"), "open web", Some("cannot be read")),
    ] {
        let mut args = vec!["--nointeractiveinput".to_string()];
        args.extend(file.map(|file| format!("--master-password-file={file}")));
        args.extend([open, "put up.txt ./", "exit"].map(|command| format!("--command={command}")));
        let (output, text) = dir.run(&args);
        assert_eq!(output.status.success(), told.is_none(), "{text}");
        assert!(text.contains(told.unwrap_or_default()) && !text.contains("s3cret"), "{text}");
        let uploaded = server.0.lock().unwrap().remove("/up.txt");
        assert_eq!(uploaded.is_some(), told.is_none(), "{text}");
    }
}

/// Common in scripts: `option batch continue` only for a `mkdir` that may fail.
#[test]
fn batch_continue_skips_what_cannot_be_created_or_listed() {
    let dir = Dir::new("batch");
    for (mode, command, code, goes_on) in [
        ("continue", "mkdir taken", 0, Some(true)),
        ("continue", "ls missing", 0, Some(true)),
        ("abort", "mkdir taken", 1, Some(false)),
        ("abort", "ls missing", 1, Some(false)),
        // The original does not skip these either.
        ("continue", "stat missing", 1, Some(true)),
        ("continue", "cd missing", 1, Some(true)),
        ("continue", "ln taken link", 1, Some(true)),
        ("continue", "mkdir lost", 1, None),
    ] {
        let (server, url) = FtpServer::start(&[("/taken", "a file")]);
        let script = format!(
            "open {url}\noption reconnecttime off\noption batch {mode}\n{command}\n\
             option batch abort\nmkdir made\nexit\n"
        );
        dir.write("job.txt", &script);
        let (output, text) = dir.run(&["--script=job.txt".into(), "--xmllog=job.xml".into()]);

        assert_eq!(output.status.code(), Some(code), "{mode}, {command}: {text}");
        assert!(text.contains("Error: "), "{mode}, {command}: {text}");
        if let Some(goes_on) = goes_on {
            let is_made = server.0.lock().unwrap().contains_key("/made");
            assert_eq!(is_made, goes_on, "{mode}, {command}: {text}");
        }
        assert_eq!(server.data("/taken").as_deref(), Some("a file"));
        let xml = std::fs::read_to_string(dir.0.join("job.xml")).unwrap();
        // The schema of the log has no elements for these.
        let is_logged = !command.starts_with("cd") && !command.starts_with("ln");
        assert_eq!(xml.contains("success=\"false\""), is_logged, "{mode}, {command}: {xml}");
        assert_eq!(xml.contains("<failure>"), code != 0, "{mode}, {command}: {xml}");
    }
}

/// Types of host keys that an SSH client asks for, the preferred one first. The connection ends
/// after that.
fn requested_key_types(mut client: TcpStream) -> io::Result<Vec<String>> {
    client.write_all(b"SSH-2.0-test\r\n")?;
    let mut reader = BufReader::new(client);
    reader.read_until(b'\n', &mut Vec::new())?;
    let mut length = [0; 4];
    reader.read_exact(&mut length)?;
    let mut packet = vec![0; u32::from_be_bytes(length) as usize];
    reader.read_exact(&mut packet)?;

    // After the length of the padding, the type of the message and the cookie, lists with their
    // lengths: the first one has the key exchange methods, the second one the types of host keys.
    let list_at = |start: usize| {
        let length = u32::from_be_bytes(packet[start..start + 4].try_into().unwrap()) as usize;
        start + 4..start + 4 + length
    };
    let types = &packet[list_at(list_at(18).end)];
    Ok(String::from_utf8_lossy(types).split(',').map(str::to_string).collect())
}

fn start_ssh_server() -> (u16, mpsc::Receiver<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, requests) = mpsc::channel();
    thread::spawn(move || {
        for client in listener.incoming().flatten() {
            if let Ok(types) = requested_key_types(client) {
                let _ = sender.send(types);
            }
        }
    });
    (port, requests)
}

/// A server can have got an Ed25519 key after its RSA key was accepted. It presents only one of
/// them, and any other than the stored one is refused.
#[test]
fn stored_type_of_host_key_is_requested() {
    let dir = Dir::new("hostkey");
    let (port, requests) = start_ssh_server();
    let store = KnownHostsStore::load(dir.0.join("config").join("known_hosts.json")).unwrap();
    store
        .trust(&HostKeyInfo {
            host: "127.0.0.1".into(),
            port,
            algorithm: "ssh-rsa".into(),
            sha256_fingerprint: "SHA256:stored".into(),
            key_base64: String::new(),
        })
        .unwrap();

    let url = format!("sftp://joe:secret@127.0.0.1:{port}/");
    let key = "-hostkey=SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
    let tunnel = format!(
        "-rawsettings Tunnel=1 TunnelHostName=127.0.0.1 TunnelPortNumber={port} TunnelUserName=joe TunnelPasswordPlain=secret"
    );
    let open = |args: &str| vec![format!("--command=open {args}")];
    for (args, stored_type_first) in [
        (open(&url), true),
        (open(&format!("{url} -hostkey=acceptnew")), true),
        // The script gives the key itself.
        (open(&format!("{url} {key}")), false),
        // But not that of the host the tunnel goes through.
        (open(&format!("sftp://joe:secret@127.0.0.1:1/ {key} {tunnel}")), true),
        (vec!["sync".into(), ".".into(), url.clone(), "--dry-run".into()], true),
    ] {
        let (output, text) = dir.run(&args);
        assert_eq!(output.status.code(), Some(1), "{text}");
        let types = requests.recv_timeout(Duration::from_secs(30)).expect(&text);
        assert_eq!(types[0].starts_with("rsa-sha2-"), stored_type_first, "{types:?}\n{text}");
        assert!(types.iter().any(|name| name == "ssh-ed25519"), "{types:?}");
    }
}

/// A site of the protocol `local`, whose server is a directory.
fn save_local_site(dir: &Dir, folder: &str, config: SessionConfig) -> SiteEntry {
    let mut store = SiteStore::load(dir.0.join("config").join("sites.json")).unwrap();
    // Nothing is encrypted, so the key of the user is not needed.
    let entry = SiteEntry::from_config(&config, folder, &Vault::new_locked()).unwrap();
    store.upsert(entry.clone()).unwrap();
    store.save().unwrap();
    entry
}

fn local_site(name: &str, directory: PathBuf) -> SessionConfig {
    SessionConfig {
        name: name.into(),
        protocol: Protocol::Local,
        initial_remote_dir: Some(directory.to_string_lossy().into_owned()),
        ..Default::default()
    }
}

fn save_profile(dir: &Dir, profile: SyncProfile) {
    let path = dir.0.join("config").join("sync_profiles.json");
    let mut store = SyncProfileStore::load(path).unwrap();
    store.upsert(profile);
    store.save().unwrap();
}

fn profile(dir: &Dir, name: &str, site_name: &str, remote_dir: &str) -> SyncProfile {
    SyncProfile {
        id: Default::default(),
        name: name.into(),
        site_id: None,
        site_name: site_name.into(),
        local_dir: dir.0.join("local"),
        remote_dir: dir.0.join(remote_dir).to_string_lossy().into_owned(),
        options: SyncOptions::default(),
        use_trash: false,
    }
}

fn args(args: &[&str]) -> Vec<String> {
    args.iter().map(ToString::to_string).collect()
}

#[test]
fn sync_profile_has_the_site_the_directories_and_the_options() {
    let dir = Dir::new("profile");
    dir.write("local/new.txt", "new");
    dir.write("remote/extra.txt", "extra");
    dir.write("elsewhere/other.txt", "other");
    let site = save_local_site(&dir, "Work", local_site("box", dir.0.join("elsewhere")));
    // By the id, although the name is another one now. Its directory wins over that of the site.
    let mut by_id = profile(&dir, "Đẩy lên", "Old/name", "remote");
    by_id.site_id = Some(site.id);
    by_id.options.delete_extraneous = true;
    save_profile(&dir, by_id);
    let mut by_name = profile(&dir, "pull", "work/BOX", "remote");
    by_name.options.direction = SyncDirection::Local;
    save_profile(&dir, by_name);

    let (output, text) = dir.run(&args(&["sync", "--list-profiles"]));
    assert!(output.status.success(), "{text}");
    let listed = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(listed.contains("Đẩy lên\tremote\tOld/name\t"), "{text}");
    assert!(listed.contains("pull\tlocal\twork/BOX\t"), "{text}");

    let (output, text) = dir.run(&args(&["sync", "--profile", "đẩy LÊN", "--dry-run"]));
    assert!(output.status.success(), "{text}");
    assert!(text.contains("new.txt") && text.contains("extra.txt"), "{text}");
    assert!(!dir.0.join("remote/new.txt").exists(), "{text}");

    let (output, text) = dir.run(&args(&["sync", "--profile", "Đẩy lên"]));
    assert!(output.status.success(), "{text}");
    assert!(dir.0.join("remote/new.txt").exists(), "{text}");
    assert!(!dir.0.join("remote/extra.txt").exists(), "{text}");
    assert!(dir.0.join("elsewhere/other.txt").exists(), "{text}");

    dir.write("remote/from there.txt", "there");
    let (output, text) = dir.run(&args(&["sync", "--profile", "pull"]));
    assert!(output.status.success(), "{text}");
    assert!(dir.0.join("local/from there.txt").exists(), "{text}");
}

#[test]
fn sync_profile_that_cannot_run_says_why() {
    let dir = Dir::new("noprofile");
    dir.write("local/a.txt", "a");
    dir.write("remote/b.txt", "b");
    let (output, text) = dir.run(&args(&["sync", "--list-profiles"]));
    assert!(output.status.success() && text.contains("No saved"), "{text}");
    let (output, text) = dir.run(&args(&["sync", "--profile", "web"]));
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("none is saved"), "{text}");

    // Another folder has a site of this name.
    save_local_site(&dir, "Other", local_site("box", dir.0.join("remote")));
    save_profile(&dir, profile(&dir, "First", "box", "remote"));
    save_profile(&dir, profile(&dir, "Second", "Other/box", "missing"));
    for (name, told) in [
        ("web", "Saved profiles: First, Second"),
        ("First", "The site 'box' of the profile 'First' is not found"),
        ("Second", "missing"),
    ] {
        let (output, text) = dir.run(&args(&["sync", "--profile", name]));
        assert_eq!(output.status.code(), Some(1), "{text}");
        assert!(text.contains(told), "{text}");
    }
    assert!(!dir.0.join("remote/a.txt").exists());
}

#[test]
fn sync_profile_asks_for_the_master_password() {
    let dir = Dir::new("profilemaster");
    dir.write("local/up.txt", "from here");
    dir.write("right.txt", "m\u{1ead}t");
    let (server, url) = FtpServer::start(&[]);
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "helper_saves_a_site_under_a_master_password"])
        .env("RUSTSCP_CONFIG_DIR", dir.0.join("config"))
        .env(SAVED_SESSION, url)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let mut saved = profile(&dir, "ftp", "web", "");
    saved.remote_dir = "/".into();
    save_profile(&dir, saved);

    let (output, text) = dir.run(&args(&["--nointeractiveinput", "sync", "--profile", "ftp"]));
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert_eq!(server.data("/up.txt"), None, "{text}");

    // The directory where the session happens to start is not meant.
    let mut nowhere = profile(&dir, "nowhere", "web", "");
    nowhere.remote_dir = " ".into();
    save_profile(&dir, nowhere);
    let (output, text) = dir.run(&args(&["--nointeractiveinput", "sync", "--profile", "nowhere"]));
    assert!(output.status.code() == Some(1) && text.contains("no remote directory"), "{text}");

    let mut with_password = args(&["--master-password-file=right.txt"]);
    with_password.extend(args(&["sync", "--profile", "ftp"]));
    let (output, text) = dir.run(&with_password);
    assert!(output.status.success(), "{text}");
    assert_eq!(server.data("/up.txt").as_deref(), Some("from here"), "{text}");
}

#[test]
fn time_offset_of_sync_is_added_to_the_times_of_the_server() {
    let dir = Dir::new("offset");
    let time = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    for (path, seconds) in [("local/a.txt", 3600), ("remote/a.txt", 0)] {
        dir.write(path, "same");
        let file = std::fs::File::options().write(true).open(dir.0.join(path)).unwrap();
        file.set_modified(time + Duration::from_secs(seconds)).unwrap();
    }
    let url = format!("local://{}", dir.0.join("remote").to_string_lossy().replace('\\', "/"));
    for (offset, same) in [("3600", true), ("-3600", false), ("0", false)] {
        let run = ["sync", "local", &url, "--dry-run", "--time-offset", offset];
        let (output, text) = dir.run(&args(&run));
        assert!(output.status.success(), "{text}");
        assert_eq!(text.contains("already synchronized"), same, "{offset}: {text}");
    }
}

#[test]
fn sync_moves_what_it_replaces_and_deletes_to_the_bin_of_the_site() {
    let dir = Dir::new("recycle");
    dir.write("local/a.txt", "new content");
    dir.write("remote/a.txt", "old");
    dir.write("remote/extra.txt", "extra");
    let time = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let old = std::fs::File::options().write(true).open(dir.0.join("remote/a.txt")).unwrap();
    old.set_modified(time).unwrap();
    drop(old);
    let mut site = local_site("box", dir.0.join("remote"));
    site.recycle_deleted = true;
    site.recycle_overwritten = true;
    site.recycle_bin_path = dir.0.join("remote/trash").to_string_lossy().into_owned();
    save_local_site(&dir, "", site);
    let mut saved = profile(&dir, "push", "box", "remote");
    saved.options.delete_extraneous = true;
    save_profile(&dir, saved);

    let (output, text) = dir.run(&args(&["sync", "--profile", "push"]));
    assert!(output.status.success(), "{text}");
    assert!(!dir.0.join("remote/extra.txt").exists(), "{text}");
    let mut binned: Vec<String> = std::fs::read_dir(dir.0.join("remote/trash"))
        .expect(&text)
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .map(|name| name.split('-').next().unwrap().to_string())
        .collect();
    binned.sort();
    assert_eq!(binned, ["a", "extra"], "{text}");
    // The bin is not compared, so nothing is left to do.
    let (output, text) = dir.run(&args(&["sync", "--profile", "push", "--dry-run"]));
    assert!(output.status.success() && text.contains("already synchronized"), "{text}");
}
