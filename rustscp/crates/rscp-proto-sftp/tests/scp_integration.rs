//! SCP file system against an in-process SSH server that runs the commands with a real `sh`.
//! On Windows the shell of Git is used; without any shell the tests only print a note.

use rscp_core::{
    AcceptAllHostKeyVerifier, AuthMethod, CoreError, EntryKind, Protocol, RemoteFileSystem,
    SessionConfig,
};
use rscp_proto_sftp::ScpFileSystem;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::PrivateKey;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, ChannelMsg};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn find_shell(name: &str) -> Option<PathBuf> {
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&std::env::var_os("PATH")?).collect();
    dirs.push(r"C:\Program Files\Git\usr\bin".into());
    dirs.into_iter().map(|dir| dir.join(&file)).find(|p| p.is_file())
}

#[derive(Default)]
struct Observed {
    agent_requests: AtomicUsize,
    /// Whether a channel to the agent of the client could be opened, per command.
    agent_channels: Mutex<Vec<bool>>,
}

/// Temporary server: `root` holds the files, `bin` holds commands that replace the system ones.
struct TestServer {
    dir: TempDir,
    config: SessionConfig,
    observed: Arc<Observed>,
}

impl TestServer {
    async fn start() -> Option<Self> {
        let Some(shell) = find_shell("sh") else {
            eprintln!("skipped: no sh on this computer");
            return None;
        };
        let dir = TempDir::new().unwrap();
        for sub in ["root", "bin", "scripts"] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
        }
        let observed = Arc::new(Observed::default());
        let mut listener = SshListener {
            shell,
            dir: dir.path().to_path_buf(),
            observed: observed.clone(),
        };

        let mut ssh = russh::server::Config::default();
        ssh.keys
            .push(PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32])));
        ssh.auth_rejection_time = Duration::from_millis(10);
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = listener.run_on_socket(Arc::new(ssh), &socket).await;
        });

        let root = posix_path(&dir.path().join("root"));
        let config = SessionConfig {
            protocol: Protocol::Scp,
            host: "127.0.0.1".into(),
            port,
            username: "testuser".into(),
            auth: AuthMethod::Password("testpass".into()),
            initial_remote_dir: Some(root),
            ..Default::default()
        };
        Some(Self {
            dir,
            config,
            observed,
        })
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("root")
    }

    /// Replaces a command of the server by a script.
    fn replace_command(&self, name: &str, script: &str) {
        let path = self.dir.path().join("bin").join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    async fn connect(&self) -> ScpFileSystem {
        ScpFileSystem::connect(&self.config, Arc::new(AcceptAllHostKeyVerifier))
            .await
            .unwrap()
    }
}

/// `L:\dir` is `/l/dir` for the shell of Git.
fn posix_path(path: &Path) -> String {
    let path = path.to_str().unwrap().replace('\\', "/");
    match path.split_once(":/") {
        Some((drive, rest)) => format!("/{}/{rest}", drive.to_lowercase()),
        None => path,
    }
}

#[derive(Clone)]
struct SshListener {
    shell: PathBuf,
    dir: PathBuf,
    observed: Arc<Observed>,
}

impl russh::server::Server for SshListener {
    type Handler = SshSession;

    fn new_client(&mut self, _: Option<SocketAddr>) -> SshSession {
        SshSession {
            server: self.clone(),
            channels: HashMap::new(),
        }
    }
}

struct SshSession {
    server: SshListener,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl russh::server::Handler for SshSession {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn agent_request(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.server.observed.agent_requests.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let number = COUNTER.fetch_add(1, Ordering::SeqCst);
        let script = self.server.dir.join("scripts").join(format!("{number}.sh"));
        std::fs::write(&script, data)?;
        session.channel_success(id)?;

        let tools = self.server.shell.parent().unwrap().to_path_buf();
        let mut path = vec![self.server.dir.join("bin"), tools];
        path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
        let mut child = tokio::process::Command::new(&self.server.shell)
            .arg(script)
            .current_dir(&self.server.dir)
            .env("PATH", std::env::join_paths(path)?)
            // Real symbolic links instead of copies.
            .env("MSYS", "winsymlinks:lnk")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let handle = session.handle();
        let mut channel = self.channels.remove(&id).unwrap();
        let mut stdin = child.stdin.take();
        tokio::spawn(async move {
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        if let Some(stdin) = &mut stdin {
                            let _ = stdin.write_all(&data).await;
                            let _ = stdin.flush().await;
                        }
                    }
                    ChannelMsg::Eof => stdin = None,
                    _ => {}
                }
            }
        });
        let observed = self.server.observed.clone();
        tokio::spawn(async move {
            let agent = handle.channel_open_agent().await.is_ok();
            observed.agent_channels.lock().unwrap().push(agent);

            let mut stderr = child.stderr.take().unwrap();
            let errors = tokio::spawn(async move {
                let mut text = Vec::new();
                let _ = stderr.read_to_end(&mut text).await;
                text
            });
            let mut stdout = child.stdout.take().unwrap();
            let mut buf = vec![0; 32 * 1024];
            while let Ok(n @ 1..) = stdout.read(&mut buf).await {
                if handle.data(id, buf[..n].to_vec()).await.is_err() {
                    return;
                }
            }
            let _ = handle.extended_data(id, 1, errors.await.unwrap()).await;
            let code = child.wait().await.unwrap().code().unwrap_or(255);
            let _ = handle.exit_status_request(id, code as u32).await;
            let _ = handle.eof(id).await;
            let _ = handle.close(id).await;
        });
        Ok(())
    }
}

async fn write_file(fs: &dyn RemoteFileSystem, path: &str, content: &[u8]) {
    let mut writer = fs.open_write(path, 0, true).await.unwrap();
    writer.write_all(content).await.unwrap();
    writer.shutdown().await.unwrap();
}

async fn read_file(fs: &dyn RemoteFileSystem, path: &str) -> Vec<u8> {
    let mut content = Vec::new();
    let mut reader = fs.open_read(path, 0).await.unwrap();
    reader.read_to_end(&mut content).await.unwrap();
    content
}

async fn names(fs: &dyn RemoteFileSystem, path: &str) -> Vec<String> {
    let entries = fs.list_dir(path).await.unwrap();
    entries.into_iter().map(|e| e.name).collect()
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

#[tokio::test]
async fn linked_directory_lists_its_contents_and_failures_are_errors() {
    let Some(server) = TestServer::start().await else {
        return;
    };
    let fs = server.connect().await;
    fs.mkdir("real dir").await.unwrap();
    fs.mkdir("empty").await.unwrap();
    write_file(&fs, "real dir/it's here.txt", b"content").await;
    fs.symlink("real dir", "link").await.unwrap();
    fs.symlink("missing", "broken").await.unwrap();

    assert_eq!(names(&fs, "link").await, ["it's here.txt"]);
    assert_eq!(names(&fs, "real dir").await, ["it's here.txt"]);
    assert!(names(&fs, "empty").await.is_empty());

    assert!(matches!(fs.list_dir("nowhere").await, Err(CoreError::NotFound(_))));
    for not_a_directory in ["real dir/it's here.txt", "broken"] {
        let result = fs.list_dir(not_a_directory).await;
        assert!(matches!(result, Err(CoreError::InvalidPath(_))), "{result:?}");
    }

    assert_eq!(fs.stat("link").await.unwrap().kind, EntryKind::Directory);
    let link = fs.lstat("link").await.unwrap();
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(link.symlink_target.as_deref(), Some("real dir"));
    assert_eq!(fs.stat("broken").await.unwrap().kind, EntryKind::Symlink);
    assert!(matches!(fs.stat("nowhere").await, Err(CoreError::NotFound(_))));

    // Deleting the link keeps the directory it points to.
    fs.remove_dir("link", true).await.unwrap();
    assert_eq!(names(&fs, "real dir").await, ["it's here.txt"]);
}

#[tokio::test]
async fn home_is_known_in_a_session_with_a_directory() {
    let Some(mut server) = TestServer::start().await else {
        return;
    };
    let fs = server.connect().await;
    let home = fs.home_dir().await.unwrap().unwrap();
    fs.cd(&home).await.unwrap();
    assert_eq!(names(&fs, ".").await, ["bin", "root", "scripts"]);

    server.config.initial_remote_dir = None;
    assert_eq!(server.connect().await.pwd().await.unwrap(), home);
}

#[tokio::test]
async fn failed_ls_is_never_an_empty_directory() {
    let Some(server) = TestServer::start().await else {
        return;
    };
    let fs = server.connect().await;
    fs.mkdir("dir").await.unwrap();

    server.replace_command("ls", "echo 'ls: dir/: Permission denied' >&2; exit 2");
    let denied = fs.list_dir("dir").await;
    assert!(matches!(denied, Err(CoreError::PermissionDenied(_))), "{denied:?}");
    // BSD reports every failure with code 1.
    server.replace_command("ls", "echo 'ls: dir/: Input/output error' >&2; exit 1");
    assert!(fs.list_dir("dir").await.is_err());
    server.replace_command("ls", "echo total 0");
    assert!(fs.list_dir("dir").await.is_err());
}

#[tokio::test]
async fn upload_time_is_set_and_read_back() {
    let Some(server) = TestServer::start().await else {
        return;
    };
    let fs = server.connect().await;
    write_file(&fs, "file", b"content").await;
    let time = UNIX_EPOCH + Duration::from_secs(1_600_000_001);
    fs.set_modified("file", time).await.unwrap();

    let on_disk = std::fs::metadata(server.root().join("file")).unwrap();
    assert_eq!(seconds(on_disk.modified().unwrap()), 1_600_000_001);
    assert_eq!(fs.list_dir(".").await.unwrap()[0].modified, Some(time));
    assert_eq!(fs.stat("file").await.unwrap().modified, Some(time));

    let missing = fs.set_modified("nowhere", time).await;
    assert!(matches!(missing, Err(CoreError::NotFound(_))), "{missing:?}");
    assert!(!server.root().join("nowhere").exists());

    // Old BusyBox: only `touch -d`.
    server.replace_command(
        "touch",
        "case \"$*\" in *' -t '*) exit 1;; esac; PATH=${PATH#*:}; exec touch \"$@\"",
    );
    let time = UNIX_EPOCH + Duration::from_secs(1_500_000_002);
    fs.set_modified("file", time).await.unwrap();
    assert_eq!(fs.stat("file").await.unwrap().modified, Some(time));

    server.replace_command("touch", "echo 'touch: not permitted' >&2; exit 1");
    assert!(fs.set_modified("file", time).await.is_err());
}

#[tokio::test]
async fn server_without_full_time_uses_its_zone() {
    let Some(server) = TestServer::start().await else {
        return;
    };
    server.replace_command(
        "ls",
        "case \"$*\" in *--full-time*) echo 'unknown option' >&2; exit 2;; esac\n\
         echo 'drwxr-xr-x 2 a b 40 Jan  1 00:00 .'\n\
         echo '-rw-r--r-- 1 a b 5 2025-12-25 05:30 file'",
    );
    server.replace_command("date", "echo +0330");
    let fs = server.connect().await;
    let entries = fs.list_dir(".").await.unwrap();
    assert_eq!(entries.len(), 1);
    // 05:30 at +0330 is 02:00 UTC.
    assert_eq!(seconds(entries[0].modified.unwrap()), 1_766_628_000);
}

/// The zone of the server is not known, but a time that was set has to be read back. Otherwise the
/// file would differ in the next synchronization.
#[tokio::test]
async fn upload_time_is_read_back_from_a_server_with_an_unknown_zone() {
    let Some(server) = TestServer::start().await else {
        return;
    };
    let real = "PATH=${PATH#*:}; export TZ PATH";
    server.replace_command(
        "ls",
        &format!("case \"$*\" in *--full-time*) exit 2;; esac; TZ=SRV-9; {real}; exec ls \"$@\""),
    );
    server.replace_command(
        "touch",
        &format!("[ \"$TZ\" = UTC0 ] || TZ=SRV-9; {real}; exec touch \"$@\""),
    );
    server.replace_command("date", "echo %z");
    // Listed with minutes only, and without them when it is older.
    let days_ago = SystemTime::now() - Duration::from_secs(3 * 86_400);
    let time = UNIX_EPOCH + Duration::from_secs(seconds(days_ago) as u64 / 60 * 60);
    for is_listed_before in [true, false] {
        let fs = server.connect().await;
        write_file(&fs, "file", b"content").await;
        if is_listed_before {
            fs.list_dir(".").await.unwrap();
        }
        fs.set_modified("file", time).await.unwrap();
        assert_eq!(fs.stat("file").await.unwrap().modified, Some(time), "{is_listed_before}");
    }
}

#[tokio::test]
async fn configured_shell_runs_all_commands() {
    let Some(mut server) = TestServer::start().await else {
        return;
    };
    // dash used to read its input in blocks, which could swallow uploaded data.
    let shells = ["sh", "dash"].into_iter().filter(|name| find_shell(name).is_some());
    for shell in shells {
        server.config.scp_shell = Some(format!("echo Welcome; WHO=configured; export WHO; {shell}"));
        let fs = server.connect().await;
        assert_eq!(fs.exec("echo $WHO").await.unwrap().stdout, "configured\n");
        assert_eq!(fs.exec("exit 3").await.unwrap().exit_code, Some(3));

        let content: Vec<u8> = (0..200_000u32).flat_map(|i| i.to_le_bytes()).collect();
        write_file(&fs, "data", &content).await;
        assert_eq!(read_file(&fs, "data").await, content);
        write_file(&fs, "script", b"echo intruder\nexit 1\n").await;
        assert_eq!(read_file(&fs, "script").await, b"echo intruder\nexit 1\n");
        assert_eq!(names(&fs, ".").await, ["data", "script"]);
    }

    server.config.scp_shell = Some("echo 'sudo: a password is required' >&2; exit 1".into());
    server.config.initial_remote_dir = None;
    let refused = ScpFileSystem::connect(&server.config, Arc::new(AcceptAllHostKeyVerifier))
        .await
        .err()
        .unwrap();
    assert!(refused.to_string().contains("a password is required"), "{refused}");
}

#[tokio::test]
async fn agent_is_offered_only_when_forwarding_is_enabled() {
    let Some(mut server) = TestServer::start().await else {
        return;
    };
    let fs = server.connect().await;
    fs.exec("true").await.unwrap();
    assert_eq!(server.observed.agent_requests.load(Ordering::SeqCst), 0);
    // A server that opens the channel nevertheless is refused.
    assert_eq!(*server.observed.agent_channels.lock().unwrap(), [false]);

    server.config.ssh_agent_forwarding = true;
    let fs = server.connect().await;
    fs.exec("true").await.unwrap();
    assert_eq!(server.observed.agent_requests.load(Ordering::SeqCst), 1);
}
