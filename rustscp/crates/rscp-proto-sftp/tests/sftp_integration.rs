//! End-to-end integration test spinning up an in-process SSH2 + SFTP server backed by `tempfile::TempDir`
//! using `russh::server::Server` and `russh_sftp::server::Handler`.

use rscp_core::{
    AcceptAllHostKeyVerifier, AuthMethod, AuthPromptKind, AuthPromptRequest, CoreError,
    HostKeyDecision, HostKeyInfo, HostKeyVerifier, OverwritePolicy, Protocol, ProxyConfig,
    RejectAllHostKeyVerifier, RemoteFileSystem, ResumeSupport, SessionConfig, SshTunnelConfig,
    SyncDirection, SyncEngine, SyncOptions, TransferEngine, TransferOptions,
};
use rand::RngCore;
use rscp_proto_sftp::{AnswerCache, ReplayingVerifier, SftpFileSystem};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::PrivateKey;
use russh::server::{
    Auth, ChannelOpenHandle, Msg, Response, Server as _, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// How the test server authenticates `testuser`.
#[derive(Clone, Copy, PartialEq)]
enum AuthScript {
    /// Password "testpass" or any key.
    PasswordOrKey,
    /// Password "testpass" only.
    Password,
    /// Keyboard-interactive: "testpass", then the code "123456", then a round without prompts.
    PasswordThenCode,
    /// Any key, then the code "123456" by keyboard-interactive.
    KeyThenCode,
    /// Any key, then the password "testpass".
    KeyThenPassword,
    /// Password "testpass"; keys are offered as well, but none is accepted.
    KeyRefused,
}

impl AuthScript {
    fn first_methods(self) -> Vec<MethodKind> {
        match self {
            Self::PasswordOrKey => MethodSet::server_supported().to_vec(),
            Self::Password => vec![MethodKind::Password],
            Self::PasswordThenCode => vec![MethodKind::KeyboardInteractive],
            Self::KeyThenCode | Self::KeyThenPassword => vec![MethodKind::PublicKey],
            Self::KeyRefused => vec![MethodKind::PublicKey, MethodKind::Password],
        }
    }
}

/// Passwords and keyboard-interactive answers received by a test server.
type ReceivedSecrets = Arc<std::sync::Mutex<Vec<String>>>;

#[derive(Clone)]
struct TestServer {
    root: PathBuf,
    script: AuthScript,
    received: ReceivedSecrets,
}

impl russh::server::Server for TestServer {
    type Handler = TestSshSession;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
        TestSshSession {
            root: self.root.clone(),
            script: self.script,
            received: self.received.clone(),
            interactive_round: 0,
            clients: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

struct TestSshSession {
    root: PathBuf,
    script: AuthScript,
    received: ReceivedSecrets,
    interactive_round: usize,
    clients: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Handler for TestSshSession {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.received.lock().unwrap().push(password.to_string());
        if user == "testuser" && password == "testpass" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                // Unlike the russh default, keep offering the password method, as OpenSSH does.
                proceed_with_methods: Some(self.script.first_methods()[..].into()),
                partial_success: false,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let (proceed_with, partial_success) = match self.script {
            AuthScript::KeyThenCode => (vec![MethodKind::KeyboardInteractive], true),
            AuthScript::KeyThenPassword => (vec![MethodKind::Password], true),
            AuthScript::KeyRefused => (self.script.first_methods(), false),
            _ => return Ok(Auth::Accept),
        };
        Ok(Auth::Reject {
            proceed_with_methods: Some(proceed_with[..].into()),
            partial_success,
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        fn ask(prompts: &'static [(&'static str, bool)]) -> Auth {
            Auth::Partial {
                name: "Two-factor login".into(),
                instructions: "Use your phone".into(),
                prompts: prompts
                    .iter()
                    .map(|(label, echo)| ((*label).into(), *echo))
                    .collect(),
            }
        }

        // Expected answer and what follows it, per round.
        let rounds: &[(&str, &'static [(&'static str, bool)])] = match self.script {
            AuthScript::PasswordThenCode => &[
                ("testpass", &[("Password: ", false)]),
                ("123456", &[("Verification code: ", false)]),
                ("", &[]),
            ],
            AuthScript::KeyThenCode => &[("123456", &[("Verification code: ", false)])],
            _ => return Ok(Auth::reject()),
        };
        let Some(response) = response else {
            self.interactive_round = 0;
            return Ok(ask(rounds[0].1));
        };

        let answers: Vec<String> = response
            .map(|answer| String::from_utf8_lossy(&answer).into_owned())
            .collect();
        self.received.lock().unwrap().extend(answers.iter().cloned());
        let (expected, prompts) = rounds[self.interactive_round];
        if answers.len() != prompts.len() || answers.iter().any(|answer| answer != expected) {
            return Ok(Auth::reject());
        }
        self.interactive_round += 1;
        Ok(match rounds.get(self.interactive_round) {
            Some((_, prompts)) => ask(prompts),
            None => Auth::Accept,
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.clients.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let target_addr = format!("{host_to_connect}:{port_to_connect}");
        match tokio::net::TcpStream::connect(&target_addr).await {
            Ok(mut target) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
                });
                Ok(())
            }
            Err(_) => {
                reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
                Ok(())
            }
        }
    }

    async fn exec_request(
        &mut self,
        channel_id: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel_id)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            let channel = self.clients.lock().await.remove(&channel_id).unwrap();
            let sftp = LocalDirSftpHandler::new(self.root.clone());
            session.channel_success(channel_id)?;
            russh_sftp::server::run(channel.into_stream(), sftp).await;
        } else {
            session.channel_failure(channel_id)?;
        }
        Ok(())
    }
}

struct LocalDirSftpHandler {
    root: PathBuf,
    next_id: u64,
    open_files: HashMap<SftpHandle, std::fs::File>,
    open_dirs: HashMap<SftpHandle, (PathBuf, bool)>,
    perms_override: HashMap<PathBuf, u32>,
}

impl LocalDirSftpHandler {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_id: 1,
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
            perms_override: HashMap::new(),
        }
    }

    fn alloc_handle(&mut self) -> SftpHandle {
        let id = self.next_id;
        self.next_id += 1;
        SftpHandle::from(format!("h{id}"))
    }

    fn map_path(&self, virtual_path: &str) -> PathBuf {
        let stripped = virtual_path.trim_start_matches('/').trim_start_matches('.');
        let stripped = stripped.trim_start_matches('/');
        if stripped.is_empty() {
            self.root.clone()
        } else {
            self.root.join(stripped.replace('/', std::path::MAIN_SEPARATOR_STR))
        }
    }

    fn meta_to_attrs(&self, path: &Path, meta: &std::fs::Metadata) -> FileAttributes {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(if meta.is_dir() { 0 } else { meta.len() });
        let default_mode = if meta.is_dir() { 0o040755 } else { 0o100644 };
        let perm = self
            .perms_override
            .get(path)
            .map(|p| (default_mode & 0o170000) | (*p & 0o7777))
            .unwrap_or(default_mode);
        attrs.permissions = Some(perm);
        if let Ok(m) = meta.modified() {
            if let Ok(dur) = m.duration_since(std::time::UNIX_EPOCH) {
                attrs.mtime = Some(dur.as_secs() as u32);
                attrs.atime = Some(dur.as_secs() as u32);
            }
        }
        attrs
    }
}

impl russh_sftp::server::Handler for LocalDirSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let raw = path.to_string();
        let norm = if raw == "." || raw.is_empty() {
            "/".to_string()
        } else {
            rscp_core::normalize_remote_path(&raw)
        };
        Ok(Name {
            id,
            files: vec![File::dummy(norm)],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let p = self.map_path(&path.to_string());
        let meta = std::fs::metadata(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: self.meta_to_attrs(&p, &meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let p = self.map_path(&path.to_string());
        let meta = std::fs::symlink_metadata(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: self.meta_to_attrs(&p, &meta),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let p = self.map_path(&path.to_string());
        if !p.exists() {
            return Err(StatusCode::NoSuchFile);
        }
        if let Some(perm) = attrs.permissions {
            self.perms_override.insert(p, perm & 0o7777);
        }
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let p = self.map_path(&path.to_string());
        if !p.is_dir() {
            return Err(StatusCode::NoSuchFile);
        }
        let h = self.alloc_handle();
        self.open_dirs.insert(h.clone(), (p, false));
        Ok(Handle { id, handle: h })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let (dir_path, done) = match self.open_dirs.get_mut(&handle) {
            Some(entry) => entry,
            None => return Err(StatusCode::Failure),
        };
        if *done {
            return Err(StatusCode::Eof);
        }
        *done = true;
        let dir_path = dir_path.clone();
        let mut files = Vec::new();
        let rd = std::fs::read_dir(&dir_path).map_err(|_| StatusCode::Failure)?;
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if let Ok(meta) = item.metadata() {
                let attrs = self.meta_to_attrs(&item.path(), &meta);
                files.push(File::new(name, attrs));
            }
        }
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let p = self.map_path(&filename.to_string());
        let mut opts = std::fs::OpenOptions::new();
        if pflags.contains(OpenFlags::READ) {
            opts.read(true);
        }
        if pflags.contains(OpenFlags::WRITE) {
            opts.write(true);
        }
        if pflags.contains(OpenFlags::CREATE) {
            opts.create(true);
        }
        if pflags.contains(OpenFlags::TRUNCATE) {
            opts.truncate(true);
        }
        let f = opts.open(&p).map_err(|_| StatusCode::NoSuchFile)?;
        let h = self.alloc_handle();
        self.open_files.insert(h.clone(), f);
        Ok(Handle { id, handle: h })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let f = self
            .open_files
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        let mut buf = vec![0u8; len as usize];
        let n = f.read(&mut buf).map_err(|_| StatusCode::Failure)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let f = self
            .open_files
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        f.write_all(&data).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.open_files.remove(&handle);
        self.open_dirs.remove(&handle);
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let p = self.map_path(&path.to_string());
        std::fs::create_dir_all(&p).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let p = self.map_path(&path.to_string());
        std::fs::remove_dir(&p).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let p = self.map_path(&filename.to_string());
        std::fs::remove_file(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let src = self.map_path(&oldpath.to_string());
        let dst = self.map_path(&newpath.to_string());
        if dst.exists() {
            let _ = std::fs::remove_file(&dst);
        }
        std::fs::rename(&src, &dst).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }
}

fn random_key() -> PrivateKey {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

async fn start_embedded_sftp_server(root: PathBuf) -> u16 {
    start_scripted_server(root, AuthScript::PasswordOrKey, |_| {})
        .await
        .0
}

async fn start_scripted_server(
    root: PathBuf,
    script: AuthScript,
    configure: impl FnOnce(&mut russh::server::Config),
) -> (u16, ReceivedSecrets) {
    let mut cfg = russh::server::Config::default();
    cfg.keys.push(random_key());
    cfg.methods = script.first_methods()[..].into();
    cfg.auth_rejection_time = Duration::from_millis(10);
    configure(&mut cfg);
    let cfg = Arc::new(cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = ReceivedSecrets::default();
    let mut server = TestServer {
        root,
        script,
        received: received.clone(),
    };

    tokio::spawn(async move {
        let _ = server.run_on_socket(cfg, &listener).await;
    });

    (port, received)
}

/// Accepts any host key and answers credential prompts from a list; `None` is a cancelled prompt.
struct ScriptedUser {
    answers: std::sync::Mutex<VecDeque<Option<&'static str>>>,
    prompts: std::sync::Mutex<Vec<AuthPromptRequest>>,
}

impl ScriptedUser {
    fn new(answers: &[Option<&'static str>]) -> Arc<Self> {
        Arc::new(Self {
            answers: std::sync::Mutex::new(answers.iter().copied().collect()),
            prompts: std::sync::Mutex::default(),
        })
    }

    /// Kind, label and attempt number of every prompt shown so far.
    fn prompts(&self) -> Vec<(AuthPromptKind, String, u32)> {
        let prompts = self.prompts.lock().unwrap();
        prompts
            .iter()
            .map(|p| (p.kind, p.fields[0].label.clone(), p.attempt))
            .collect()
    }
}

#[async_trait::async_trait]
impl HostKeyVerifier for ScriptedUser {
    async fn verify(&self, _info: &HostKeyInfo) -> HostKeyDecision {
        HostKeyDecision::AcceptOnce
    }

    async fn prompt_credentials(&self, request: &AuthPromptRequest) -> Option<Vec<String>> {
        self.prompts.lock().unwrap().push(request.clone());
        let answer = self.answers.lock().unwrap().pop_front();
        answer
            .expect("unexpected credential prompt")
            .map(|text| vec![text.to_string()])
    }
}

fn login_config(port: u16, auth: AuthMethod) -> SessionConfig {
    SessionConfig {
        protocol: Protocol::Sftp,
        host: "127.0.0.1".into(),
        port,
        username: "testuser".into(),
        auth,
        ..Default::default()
    }
}

#[tokio::test]
async fn keyboard_interactive_uses_the_stored_password_and_asks_for_the_code() {
    let dir = TempDir::new().unwrap();
    let (port, received) =
        start_scripted_server(dir.path().into(), AuthScript::PasswordThenCode, |_| {}).await;
    let cfg = login_config(port, AuthMethod::Password("testpass".into()));

    let user = ScriptedUser::new(&[Some("123456")]);
    let fs = SftpFileSystem::connect(&cfg, user.clone()).await.unwrap();
    fs.close().await.unwrap();

    // The round without prompts is answered without bothering the user.
    assert_eq!(
        user.prompts(),
        [(
            AuthPromptKind::KeyboardInteractive,
            "Verification code:".to_string(),
            0
        )]
    );
    assert_eq!(*received.lock().unwrap(), ["testpass", "123456"]);
    let prompt = user.prompts.lock().unwrap()[0].clone();
    assert_eq!(prompt.instructions, "Two-factor login\nUse your phone");
    assert_eq!((prompt.host.as_str(), prompt.port), ("127.0.0.1", port));
    assert_eq!(prompt.username, "testuser");
    assert!(!prompt.fields[0].echo);
}

#[tokio::test]
async fn stored_password_is_never_sent_as_one_time_code() {
    let dir = TempDir::new().unwrap();
    let (port, received) =
        start_scripted_server(dir.path().into(), AuthScript::PasswordThenCode, |_| {}).await;
    let cfg = login_config(port, AuthMethod::Password("wrong".into()));

    // The stored password is refused, then a mistyped code, then everything is right.
    let user = ScriptedUser::new(&[
        Some("testpass"),
        Some("000000"),
        Some("testpass"),
        Some("123456"),
    ]);
    let fs = SftpFileSystem::connect(&cfg, user.clone()).await.unwrap();
    fs.close().await.unwrap();

    let attempts: Vec<_> = user.prompts().into_iter().map(|(_, l, a)| (l, a)).collect();
    assert_eq!(
        attempts,
        [
            ("Password:".to_string(), 1),
            ("Verification code:".to_string(), 1),
            ("Password:".to_string(), 2),
            ("Verification code:".to_string(), 2),
        ]
    );
    assert_eq!(
        *received.lock().unwrap(),
        ["wrong", "testpass", "000000", "testpass", "123456"]
    );
}

#[tokio::test]
async fn wrong_stored_password_leads_to_a_prompt_and_the_answer_survives_a_reconnect() {
    let dir = TempDir::new().unwrap();
    let (port, received) =
        start_scripted_server(dir.path().into(), AuthScript::Password, |_| {}).await;
    let cfg = login_config(port, AuthMethod::Password("wrong".into()));

    let user = ScriptedUser::new(&[Some("mistyped"), Some("testpass")]);
    let cache = AnswerCache::default();
    for _connection in 0..2 {
        let verifier = Arc::new(ReplayingVerifier::new(user.clone(), cache.clone()));
        let fs = SftpFileSystem::connect(&cfg, verifier).await.unwrap();
        fs.close().await.unwrap();
    }

    assert_eq!(
        user.prompts(),
        [
            (AuthPromptKind::Password, "Password".to_string(), 1),
            (AuthPromptKind::Password, "Password".to_string(), 2),
        ]
    );
    assert_eq!(
        *received.lock().unwrap(),
        ["wrong", "mistyped", "testpass", "wrong", "testpass"]
    );
}

#[tokio::test]
async fn missing_user_name_and_password_are_asked_for_at_most_three_times() {
    let dir = TempDir::new().unwrap();
    let (port, _) = start_scripted_server(dir.path().into(), AuthScript::Password, |_| {}).await;
    let mut cfg = login_config(port, AuthMethod::Password(String::new()));
    cfg.username.clear();

    let user = ScriptedUser::new(&[Some("testuser"), Some("a"), Some("b"), Some("c")]);
    let err = SftpFileSystem::connect(&cfg, user.clone()).await.err().unwrap();

    let kinds: Vec<_> = user.prompts().into_iter().map(|(k, _, a)| (k, a)).collect();
    assert_eq!(
        kinds,
        [
            (AuthPromptKind::UserName, 0),
            (AuthPromptKind::Password, 0),
            (AuthPromptKind::Password, 1),
            (AuthPromptKind::Password, 2),
        ]
    );
    assert!(user.prompts.lock().unwrap()[0].fields[0].echo);
    let CoreError::AuthFailed(message) = err else {
        panic!("unexpected error {err}");
    };
    assert!(message.contains("'testuser'"), "{message}");
}

#[tokio::test]
async fn encrypted_key_asks_for_its_passphrase() {
    let dir = TempDir::new().unwrap();
    let (port, _) =
        start_scripted_server(dir.path().into(), AuthScript::PasswordOrKey, |_| {}).await;
    let key_path = dir.path().join("id_encrypted");
    let mut pem = Vec::new();
    russh::keys::encode_pkcs8_pem_encrypted(&random_key(), b"open sesame", 10, &mut pem).unwrap();
    std::fs::write(&key_path, pem).unwrap();
    let key_auth = |passphrase: Option<&str>| AuthMethod::PrivateKey {
        path: key_path.clone(),
        passphrase: passphrase.map(str::to_string),
    };

    // A wrong stored passphrase, then a mistyped one, then the right one.
    let user = ScriptedUser::new(&[Some("nope"), Some("open sesame")]);
    let cfg = login_config(port, key_auth(Some("stored")));
    let fs = SftpFileSystem::connect(&cfg, user.clone()).await.unwrap();
    fs.close().await.unwrap();
    assert_eq!(
        user.prompts(),
        [
            (AuthPromptKind::Passphrase, "Passphrase".to_string(), 1),
            (AuthPromptKind::Passphrase, "Passphrase".to_string(), 2),
        ]
    );
    assert_eq!(
        user.prompts.lock().unwrap()[0].instructions,
        key_path.display().to_string()
    );

    // A file that is not a key is an error, not a reason to ask for a passphrase.
    std::fs::write(&key_path, "not a key").unwrap();
    let silent = ScriptedUser::new(&[]);
    let cfg = login_config(port, key_auth(None));
    let err = SftpFileSystem::connect(&cfg, silent).await.err().unwrap();
    assert!(err.to_string().contains("Failed to load key"), "{err}");
}

/// Sites of WinSCP can have such paths. On other systems, `%` has no meaning there.
#[cfg(windows)]
#[tokio::test]
async fn variables_in_paths_of_keys_are_expanded() {
    let dir = TempDir::new().unwrap();
    let (port, received) =
        start_scripted_server(dir.path().into(), AuthScript::PasswordOrKey, |_| {}).await;
    std::env::set_var("RSCP_TEST_KEY_DIR", dir.path());
    let key_auth = |name: &str| {
        let mut pem = Vec::new();
        russh::keys::encode_pkcs8_pem(&random_key(), &mut pem).unwrap();
        std::fs::write(dir.path().join(name), pem).unwrap();
        let path = format!(r"%RSCP_TEST_KEY_DIR%\{name}").into();
        AuthMethod::PrivateKey { path, passphrase: None }
    };

    let mut cfg = login_config(port, key_auth("id_main"));
    let fs = SftpFileSystem::connect(&cfg, ScriptedUser::new(&[])).await.unwrap();
    fs.close().await.unwrap();

    // The server is its own jump host.
    cfg.auth = AuthMethod::Password("testpass".into());
    cfg.ssh_tunnel = Some(SshTunnelConfig {
        enabled: true,
        host: "127.0.0.1".into(),
        port,
        username: "testuser".into(),
        auth: key_auth("id_tunnel"),
    });
    let fs = SftpFileSystem::connect(&cfg, ScriptedUser::new(&[])).await.unwrap();
    fs.close().await.unwrap();
    assert_eq!(*received.lock().unwrap(), ["testpass"]);
}

#[tokio::test]
async fn key_with_partial_success_continues_with_the_second_factor() {
    let dir = TempDir::new().unwrap();
    let (port, received) =
        start_scripted_server(dir.path().into(), AuthScript::KeyThenCode, |_| {}).await;
    let key_path = dir.path().join("id_plain");
    let mut pem = Vec::new();
    russh::keys::encode_pkcs8_pem(&random_key(), &mut pem).unwrap();
    std::fs::write(&key_path, pem).unwrap();

    let user = ScriptedUser::new(&[Some("123456")]);
    let cfg = login_config(
        port,
        AuthMethod::PrivateKey {
            path: key_path,
            passphrase: None,
        },
    );
    let fs = SftpFileSystem::connect(&cfg, user.clone()).await.unwrap();
    fs.close().await.unwrap();

    assert_eq!(
        user.prompts(),
        [(
            AuthPromptKind::KeyboardInteractive,
            "Verification code:".to_string(),
            0
        )]
    );
    assert_eq!(*received.lock().unwrap(), ["123456"]);
}

/// Session with a new key and the password next to it. With a passphrase, the key is encrypted.
fn key_and_password_config(
    port: u16,
    dir: &Path,
    passphrase: Option<&str>,
    password: &str,
) -> SessionConfig {
    let path = dir.join("id_key");
    let mut pem = Vec::new();
    match passphrase {
        Some(passphrase) => russh::keys::encode_pkcs8_pem_encrypted(
            &random_key(),
            passphrase.as_bytes(),
            10,
            &mut pem,
        )
        .unwrap(),
        None => russh::keys::encode_pkcs8_pem(&random_key(), &mut pem).unwrap(),
    }
    std::fs::write(&path, pem).unwrap();
    let passphrase = None;
    SessionConfig {
        extra_password: Some(password.into()),
        ..login_config(port, AuthMethod::PrivateKey { path, passphrase })
    }
}

#[tokio::test]
async fn key_and_password_log_in_where_the_server_wants_both() {
    let dir = TempDir::new().unwrap();
    let (port, received) =
        start_scripted_server(dir.path().into(), AuthScript::KeyThenPassword, |_| {}).await;
    let cfg = key_and_password_config(port, dir.path(), None, "testpass");
    let fs = SftpFileSystem::connect(&cfg, ScriptedUser::new(&[])).await.unwrap();
    fs.close().await.unwrap();
    assert_eq!(*received.lock().unwrap(), ["testpass"]);
}

#[tokio::test]
async fn refused_key_falls_back_to_the_stored_password() {
    let dir = TempDir::new().unwrap();
    let (port, received) =
        start_scripted_server(dir.path().into(), AuthScript::KeyRefused, |_| {}).await;
    let cfg = key_and_password_config(port, dir.path(), None, "testpass");
    let fs = SftpFileSystem::connect(&cfg, ScriptedUser::new(&[])).await.unwrap();
    fs.close().await.unwrap();
    assert_eq!(*received.lock().unwrap(), ["testpass"]);
}

#[tokio::test]
async fn wrong_extra_password_leads_to_a_prompt() {
    let dir = TempDir::new().unwrap();
    let (port, received) =
        start_scripted_server(dir.path().into(), AuthScript::KeyRefused, |_| {}).await;
    let cfg = key_and_password_config(port, dir.path(), None, "wrong");
    let user = ScriptedUser::new(&[Some("testpass")]);
    let fs = SftpFileSystem::connect(&cfg, user.clone()).await.unwrap();
    fs.close().await.unwrap();
    assert_eq!(user.prompts(), [(AuthPromptKind::Password, "Password".to_string(), 1)]);
    assert_eq!(*received.lock().unwrap(), ["wrong", "testpass"]);
}

#[tokio::test]
async fn unreadable_key_file_does_not_stop_the_password() {
    let dir = TempDir::new().unwrap();
    let (port, received) =
        start_scripted_server(dir.path().into(), AuthScript::KeyRefused, |_| {}).await;
    let mut cfg = key_and_password_config(port, dir.path(), None, "testpass");
    std::fs::write(dir.path().join("id_key"), "not a key").unwrap();
    let fs = SftpFileSystem::connect(&cfg, ScriptedUser::new(&[])).await.unwrap();
    fs.close().await.unwrap();
    assert_eq!(*received.lock().unwrap(), ["testpass"]);

    // The reason is told when the password is of no use either.
    cfg.extra_password = Some("wrong".into());
    let refused = SftpFileSystem::connect(&cfg, ScriptedUser::new(&[None])).await.err().unwrap();
    let message = refused.to_string();
    assert!(message.contains("Access denied"), "{message}");
    assert!(message.contains("Failed to load key"), "{message}");

    cfg.extra_password = None;
    let refused = SftpFileSystem::connect(&cfg, ScriptedUser::new(&[])).await.err().unwrap();
    assert!(refused.to_string().contains("Failed to load key"), "{refused}");
    assert_eq!(*received.lock().unwrap(), ["testpass", "wrong"]);
}

#[tokio::test]
async fn cancelled_passphrase_does_not_send_the_password() {
    let dir = TempDir::new().unwrap();
    let (port, received) =
        start_scripted_server(dir.path().into(), AuthScript::KeyRefused, |_| {}).await;
    let cfg = key_and_password_config(port, dir.path(), Some("open sesame"), "testpass");
    let user = ScriptedUser::new(&[None]);
    let cancelled = SftpFileSystem::connect(&cfg, user.clone()).await.err().unwrap();
    assert!(matches!(cancelled, CoreError::AuthFailed(_)), "{cancelled}");
    assert_eq!(user.prompts(), [(AuthPromptKind::Passphrase, "Passphrase".to_string(), 0)]);
    assert!(received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cancelled_prompt_fails_with_the_offered_methods() {
    let dir = TempDir::new().unwrap();
    for (script, method) in [
        (AuthScript::Password, "password"),
        (AuthScript::PasswordThenCode, "keyboard-interactive"),
    ] {
        let (port, received) = start_scripted_server(dir.path().into(), script, |_| {}).await;
        let cfg = login_config(port, AuthMethod::Password(String::new()));
        let user = ScriptedUser::new(&[None]);
        let err = SftpFileSystem::connect(&cfg, user).await.err().unwrap();
        let CoreError::AuthFailed(message) = err else {
            panic!("unexpected error {err}");
        };
        assert!(message.contains("cancelled"), "{message}");
        assert!(message.contains(&format!("server: {method})")), "{message}");
        assert!(received.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn jump_host_prompts_name_the_jump_host() {
    let dir = TempDir::new().unwrap();
    let (jump_port, _) =
        start_scripted_server(dir.path().into(), AuthScript::Password, |_| {}).await;
    let (target_port, _) =
        start_scripted_server(dir.path().into(), AuthScript::Password, |_| {}).await;
    let mut cfg = login_config(target_port, AuthMethod::Password(String::new()));
    cfg.ssh_tunnel = Some(SshTunnelConfig {
        enabled: true,
        host: "127.0.0.1".into(),
        port: jump_port,
        username: "testuser".into(),
        auth: AuthMethod::Agent,
    });

    let user = ScriptedUser::new(&[Some("testpass"), Some("testpass")]);
    let fs = SftpFileSystem::connect(&cfg, user.clone()).await.unwrap();
    fs.close().await.unwrap();
    let ports: Vec<u16> = user.prompts.lock().unwrap().iter().map(|p| p.port).collect();
    assert_eq!(ports, [jump_port, target_port]);
}

#[tokio::test]
async fn server_with_only_legacy_algorithms_is_reachable() {
    let dir = TempDir::new().unwrap();
    let (port, _) = start_scripted_server(dir.path().into(), AuthScript::Password, |cfg| {
        cfg.preferred.kex = vec![russh::kex::DH_G14_SHA1].into();
        cfg.preferred.cipher = vec![russh::cipher::AES_128_CBC].into();
        cfg.preferred.mac = vec![russh::mac::HMAC_SHA1].into();
    })
    .await;
    let cfg = login_config(port, AuthMethod::Password("testpass".into()));
    let fs = SftpFileSystem::connect(&cfg, Arc::new(AcceptAllHostKeyVerifier))
        .await
        .unwrap();
    fs.close().await.unwrap();
}

#[tokio::test]
async fn sftp_end_to_end_transfer_resume_chmod_and_sync() {
    let server_dir = TempDir::new().unwrap();
    let client_dir = TempDir::new().unwrap();
    let port = start_embedded_sftp_server(server_dir.path().to_path_buf()).await;

    let cfg = SessionConfig {
        name: "local-sftp-test".into(),
        protocol: Protocol::Sftp,
        host: "127.0.0.1".into(),
        port,
        username: "testuser".into(),
        auth: AuthMethod::Password("testpass".into()),
        ..Default::default()
    };

    // 1. Verify strict host key rejection works
    let rejected = SftpFileSystem::connect(&cfg, Arc::new(RejectAllHostKeyVerifier)).await;
    assert!(rejected.is_err());

    // 2. Connect with accepted host key
    let fs = SftpFileSystem::connect(&cfg, Arc::new(AcceptAllHostKeyVerifier))
        .await
        .expect("SFTP connect failed");

    assert_eq!(fs.pwd().await.unwrap(), "/");
    fs.mkdir("/uploads").await.unwrap();
    assert_eq!(fs.cd("/uploads").await.unwrap(), "/uploads");

    // 3. Upload file with `.filepart` resume from partial remote file
    let payload: Vec<u8> = (0..16_384).map(|i| (i % 251) as u8).collect();
    let local_src = client_dir.path().join("archive.bin");
    std::fs::write(&local_src, &payload).unwrap();

    // Seed partial `.filepart` on server side (first 4096 bytes)
    std::fs::write(
        server_dir.path().join("uploads").join("archive.bin.filepart"),
        &payload[..4096],
    )
    .unwrap();

    let opts = TransferOptions {
        resume: ResumeSupport::On,
        overwrite: OverwritePolicy::Resume,
        ..Default::default()
    };
    let uploaded_bytes = TransferEngine::upload_file(
        &fs,
        &local_src,
        "/uploads/archive.bin",
        &opts,
        Uuid::new_v4(),
        None,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(uploaded_bytes, 16_384 - 4096);
    assert!(!server_dir
        .path()
        .join("uploads")
        .join("archive.bin.filepart")
        .exists());

    // 4. Download back and verify byte-for-byte integrity
    let local_dl = client_dir.path().join("downloaded.bin");
    TransferEngine::download_file(
        &fs,
        "/uploads/archive.bin",
        &local_dl,
        &opts,
        Uuid::new_v4(),
        None,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&local_dl).unwrap(), payload);

    // 5. Chmod, rename, list_dir
    fs.chmod("/uploads/archive.bin", 0o755).await.unwrap();
    let st = fs.stat("/uploads/archive.bin").await.unwrap();
    assert_eq!(st.permissions.unwrap().mode(), 0o755);

    fs.rename("/uploads/archive.bin", "/uploads/renamed.bin", true)
        .await
        .unwrap();
    let list = fs.list_dir("/uploads").await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "renamed.bin");

    // 5b. Remote duplicate (copy_remote) via SFTP fallback
    fs.copy_remote("/uploads/renamed.bin", "/uploads/copied.bin")
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(server_dir.path().join("uploads").join("copied.bin")).unwrap(),
        payload
    );
    fs.remove_file("/uploads/copied.bin").await.unwrap();

    // 6. SyncEngine over real SFTP
    let sync_local = client_dir.path().join("sync_src");
    std::fs::create_dir_all(&sync_local).unwrap();
    std::fs::write(sync_local.join("hello.txt"), b"synced via sftp").unwrap();
    fs.mkdir("/synced").await.unwrap();

    let sync_opts = SyncOptions {
        direction: SyncDirection::Remote,
        ..Default::default()
    };
    let checklist = SyncEngine::compute_checklist(&fs, &sync_local, "/synced", &sync_opts)
        .await
        .unwrap();
    assert_eq!(checklist.len(), 1);
    let summary = SyncEngine::execute_checklist(
        &fs,
        &sync_local,
        "/synced",
        &checklist,
        &sync_opts,
        None,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(summary.uploaded, 1);
    assert_eq!(
        std::fs::read(server_dir.path().join("synced").join("hello.txt")).unwrap(),
        b"synced via sftp"
    );

    // 7. Cleanup
    fs.remove_file("/uploads/renamed.bin").await.unwrap();
    fs.remove_dir("/uploads", false).await.unwrap();
    fs.close().await.unwrap();
}

#[tokio::test]
async fn sftp_through_ssh_jump_host_tunnel() {
    let jump_dir = TempDir::new().unwrap();
    let target_dir = TempDir::new().unwrap();
    let client_dir = TempDir::new().unwrap();

    let jump_port = start_embedded_sftp_server(jump_dir.path().to_path_buf()).await;
    let target_port = start_embedded_sftp_server(target_dir.path().to_path_buf()).await;

    let cfg = SessionConfig {
        name: "tunneled-sftp-test".into(),
        protocol: Protocol::Sftp,
        host: "127.0.0.1".into(),
        port: target_port,
        username: "testuser".into(),
        auth: AuthMethod::Password("testpass".into()),
        ssh_tunnel: Some(SshTunnelConfig {
            enabled: true,
            host: "127.0.0.1".into(),
            port: jump_port,
            username: "testuser".into(),
            auth: AuthMethod::Password("testpass".into()),
        }),
        ..Default::default()
    };

    let fs = SftpFileSystem::connect(&cfg, Arc::new(AcceptAllHostKeyVerifier))
        .await
        .expect("Tunneled SFTP connect failed");

    let payload: Vec<u8> = (0..12_288).map(|i| ((i * 31) % 256) as u8).collect();
    let local_src = client_dir.path().join("jumped.bin");
    std::fs::write(&local_src, &payload).unwrap();

    let opts = TransferOptions::default();
    TransferEngine::upload_file(
        &fs,
        &local_src,
        "/jumped.bin",
        &opts,
        Uuid::new_v4(),
        None,
        CancellationToken::new(),
    )
    .await
    .unwrap();

    assert!(target_dir.path().join("jumped.bin").exists());
    assert!(!jump_dir.path().join("jumped.bin").exists());

    let local_dl = client_dir.path().join("jumped_dl.bin");
    TransferEngine::download_file(
        &fs,
        "/jumped.bin",
        &local_dl,
        &opts,
        Uuid::new_v4(),
        None,
        CancellationToken::new(),
    )
    .await
    .unwrap();

    assert_eq!(std::fs::read(&local_dl).unwrap(), payload);
    fs.close().await.unwrap();
}

async fn start_mock_socks5_proxy() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();

    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let hits_inner = hits_clone.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; usize::from(hdr[1])];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if methods.contains(&0x00) {
                    if client.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                } else if methods.contains(&0x02) {
                    if client.write_all(&[0x05, 0x02]).await.is_err() {
                        return;
                    }
                    let mut auth_hdr = [0u8; 2];
                    if client.read_exact(&mut auth_hdr).await.is_err() {
                        return;
                    }
                    let mut user = vec![0u8; usize::from(auth_hdr[1])];
                    if client.read_exact(&mut user).await.is_err() {
                        return;
                    }
                    let mut plen = [0u8; 1];
                    if client.read_exact(&mut plen).await.is_err() {
                        return;
                    }
                    let mut pass = vec![0u8; usize::from(plen[0])];
                    if client.read_exact(&mut pass).await.is_err() {
                        return;
                    }
                    if client.write_all(&[0x01, 0x00]).await.is_err() {
                        return;
                    }
                } else {
                    let _ = client.write_all(&[0x05, 0xFF]).await;
                    return;
                }

                let mut req_hdr = [0u8; 4];
                if client.read_exact(&mut req_hdr).await.is_err()
                    || req_hdr[0] != 0x05
                    || req_hdr[1] != 0x01
                {
                    return;
                }
                let dest_host = match req_hdr[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut dom = vec![0u8; usize::from(len[0])];
                        if client.read_exact(&mut dom).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&dom).into_owned()
                    }
                    0x04 => {
                        let mut ip = [0u8; 16];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        format!("[{}]", std::net::Ipv6Addr::from(ip))
                    }
                    _ => return,
                };
                let mut port_buf = [0u8; 2];
                if client.read_exact(&mut port_buf).await.is_err() {
                    return;
                }
                let dest_port = u16::from_be_bytes(port_buf);

                let Ok(mut upstream) =
                    tokio::net::TcpStream::connect(format!("{dest_host}:{dest_port}")).await
                else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };

                hits_inner.fetch_add(1, Ordering::SeqCst);
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    (port, hits)
}

#[tokio::test]
async fn sftp_through_socks5_proxy() {
    let target_dir = TempDir::new().unwrap();
    let client_dir = TempDir::new().unwrap();

    let target_port = start_embedded_sftp_server(target_dir.path().to_path_buf()).await;
    let (proxy_port, proxy_hits) = start_mock_socks5_proxy().await;

    let cfg = SessionConfig {
        name: "socks5-sftp-test".into(),
        protocol: Protocol::Sftp,
        host: "127.0.0.1".into(),
        port: target_port,
        username: "testuser".into(),
        auth: AuthMethod::Password("testpass".into()),
        proxy: ProxyConfig::Socks5 {
            host: "127.0.0.1".into(),
            port: proxy_port,
            username: None,
            password: None,
        },
        ..Default::default()
    };

    let fs = SftpFileSystem::connect(&cfg, Arc::new(AcceptAllHostKeyVerifier))
        .await
        .expect("SFTP via SOCKS5 proxy failed");

    let payload = b"transferred securely via socks5 proxy";
    let local_src = client_dir.path().join("proxied.txt");
    std::fs::write(&local_src, payload).unwrap();

    let opts = TransferOptions::default();
    TransferEngine::upload_file(
        &fs,
        &local_src,
        "/proxied.txt",
        &opts,
        Uuid::new_v4(),
        None,
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let entries = fs.list_dir("/").await.unwrap();
    assert!(entries.iter().any(|e| e.name == "proxied.txt"));

    let local_dl = client_dir.path().join("proxied_dl.txt");
    TransferEngine::download_file(
        &fs,
        "/proxied.txt",
        &local_dl,
        &opts,
        Uuid::new_v4(),
        None,
        CancellationToken::new(),
    )
    .await
    .unwrap();

    assert_eq!(std::fs::read(&local_dl).unwrap(), payload);
    assert!(proxy_hits.load(Ordering::SeqCst) >= 1);
    fs.close().await.unwrap();
}
