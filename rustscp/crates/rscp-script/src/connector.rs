use async_trait::async_trait;
use rscp_core::reconnect::FsFactory;
use rscp_core::{
    AuthMethod, AuthPromptField, AuthPromptKind, AuthPromptRequest, CoreError, CoreResult,
    HostKeyDecision, HostKeyInfo, HostKeyVerifier, LocalFileSystem, Protocol,
    ReconnectingFileSystem, RemoteFileSystem, SessionConfig,
};
use rscp_proto_ftp::FtpFileSystem;
use rscp_proto_s3::S3FileSystem;
use rscp_proto_sftp::{
    AnswerCache, KnownKeyTypes, ReplayingVerifier, ScpFileSystem, SftpFileSystem,
};
use rscp_proto_webdav::WebDavFileSystem;
use rscp_storage::{HostKeyStatus, KnownHostsStore};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

/// How many times the user is asked for a password before the login gives up.
const MAX_PASSWORD_ASKS: u32 = 3;

/// Types of host keys that servers use.
const HOST_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
];

/// Types of the keys that `store` has for a server.
fn stored_key_types(store: &KnownHostsStore, host: &str, port: u16) -> Vec<String> {
    let is_stored = |algorithm: &&str| {
        let check = |sha256_fingerprint: String| {
            store.check(&HostKeyInfo {
                host: host.to_string(),
                port,
                algorithm: algorithm.to_string(),
                sha256_fingerprint,
                key_base64: String::new(),
            })
        };
        // For a type that is not stored, this is the fingerprint of a key of another type.
        match check(String::new()) {
            HostKeyStatus::Mismatch {
                expected_fingerprint,
            } => check(expected_fingerprint) == HostKeyStatus::Trusted,
            _ => false,
        }
    };
    let types = HOST_KEY_TYPES.iter().filter(|algorithm| is_stored(algorithm));
    types.map(|algorithm| algorithm.to_string()).collect()
}

fn known_key_types(store: Arc<KnownHostsStore>) -> KnownKeyTypes {
    KnownKeyTypes::new(move |host, port| {
        let types = stored_key_types(&store, host, port);
        if !types.is_empty() {
            return types;
        }
        // The key may have been accepted in another window meanwhile.
        match KnownHostsStore::load(store.path()) {
            Ok(saved) => stored_key_types(&saved, host, port),
            Err(_) => types,
        }
    })
}

fn validate_tunnel_support(config: &SessionConfig) -> CoreResult<()> {
    if matches!(
        config.protocol,
        Protocol::Ftp
            | Protocol::FtpsExplicit
            | Protocol::FtpsImplicit
            | Protocol::WebDav
            | Protocol::WebDavs
            | Protocol::S3
    ) && config.ssh_tunnel.as_ref().is_some_and(|t| t.enabled)
    {
        return Err(CoreError::InvalidConfig(
            "SSH tunnel is only supported for SFTP/SCP sessions; refusing direct un-tunneled connection"
                .into(),
        ));
    }
    Ok(())
}

/// Lets `keys` decide about host keys, while `user` still answers the other questions.
pub(crate) struct VerifierPair {
    pub keys: Arc<dyn HostKeyVerifier>,
    pub user: Arc<dyn HostKeyVerifier>,
}

#[async_trait]
impl HostKeyVerifier for VerifierPair {
    async fn verify(&self, info: &HostKeyInfo) -> HostKeyDecision {
        self.keys.verify(info).await
    }

    async fn prompt_credentials(&self, request: &AuthPromptRequest) -> Option<Vec<String>> {
        self.user.prompt_credentials(request).await
    }
}

/// Asks for the password of the configured user. `None` when nobody can or wants to answer.
async fn ask_password(
    config: &SessionConfig,
    verifier: &dyn HostKeyVerifier,
    instructions: String,
    attempt: u32,
) -> Option<String> {
    let request = AuthPromptRequest {
        kind: AuthPromptKind::Password,
        host: config.host.clone(),
        port: config.port,
        username: config.username.clone(),
        instructions,
        fields: vec![AuthPromptField {
            label: "Password".into(),
            echo: false,
        }],
        attempt,
    };
    verifier.prompt_credentials(&request).await?.pop()
}

/// Connects a protocol that sends the password together with the user name. The user is asked when
/// no password is stored and again whenever the server refuses it, as in the SSH login.
async fn connect_with_password<F, Fut>(
    config: &SessionConfig,
    verifier: &dyn HostKeyVerifier,
    connect: F,
) -> CoreResult<Arc<dyn RemoteFileSystem>>
where
    F: Fn(SessionConfig) -> Fut,
    Fut: Future<Output = CoreResult<Arc<dyn RemoteFileSystem>>>,
{
    let mut config = config.clone();
    let user = config.username.trim();
    let named_user = !user.is_empty() && !user.eq_ignore_ascii_case("anonymous");
    let mut asks_left = match &config.auth {
        AuthMethod::Password(_) if named_user => MAX_PASSWORD_ASKS,
        _ => 0,
    };

    if asks_left > 0 && matches!(&config.auth, AuthMethod::Password(pw) if pw.is_empty()) {
        match ask_password(&config, verifier, String::new(), 0).await {
            Some(password) => {
                config.auth = AuthMethod::Password(password);
                asks_left -= 1;
            }
            // No request is sent when connecting, so the session would seem to be open.
            None if config.protocol == Protocol::S3 => {
                return Err(CoreError::AuthFailed(format!(
                    "No secret access key was entered for {user}"
                )));
            }
            // Nobody answered: let the server decide whether an empty password is enough.
            None => asks_left = 0,
        }
    }

    let mut attempt = 0;
    loop {
        let refusal = match connect(config.clone()).await {
            Err(CoreError::AuthFailed(reason)) if asks_left > 0 => reason,
            finished => return finished,
        };
        attempt += 1;
        asks_left -= 1;
        match ask_password(&config, verifier, refusal.clone(), attempt).await {
            Some(password) => config.auth = AuthMethod::Password(password),
            None => return Err(CoreError::AuthFailed(refusal)),
        }
    }
}

async fn connect_raw_session(
    config: &SessionConfig,
    host_key_verifier: Arc<dyn HostKeyVerifier>,
    known_keys: &KnownKeyTypes,
) -> CoreResult<Arc<dyn RemoteFileSystem>> {
    validate_tunnel_support(config)?;
    match config.protocol {
        Protocol::Sftp => {
            let connected =
                SftpFileSystem::connect_with_known_keys(config, host_key_verifier, known_keys);
            Ok(Arc::new(connected.await?))
        }
        Protocol::Scp => {
            let connected =
                ScpFileSystem::connect_with_known_keys(config, host_key_verifier, known_keys);
            Ok(Arc::new(connected.await?))
        }
        Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit => {
            connect_with_password(config, host_key_verifier.as_ref(), |cfg| async move {
                let fs = FtpFileSystem::connect(&cfg).await?;
                Ok(Arc::new(fs) as Arc<dyn RemoteFileSystem>)
            })
            .await
        }
        Protocol::WebDav | Protocol::WebDavs => {
            connect_with_password(config, host_key_verifier.as_ref(), |cfg| async move {
                let fs = WebDavFileSystem::connect(&cfg).await?;
                Ok(Arc::new(fs) as Arc<dyn RemoteFileSystem>)
            })
            .await
        }
        // The secret key is a password here only if a session URL has left it out.
        Protocol::S3 => {
            connect_with_password(config, host_key_verifier.as_ref(), |cfg| async move {
                let fs = S3FileSystem::connect(&cfg).await?;
                Ok(Arc::new(fs) as Arc<dyn RemoteFileSystem>)
            })
            .await
        }
        Protocol::Local => {
            let root = config
                .initial_remote_dir
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    if !config.host.is_empty() {
                        Some(PathBuf::from(&config.host))
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            if !root.exists() {
                return Err(CoreError::NotFound(root.to_string_lossy().into_owned()));
            }
            Ok(Arc::new(LocalFileSystem::new(root)))
        }
    }
}

/// Unified protocol dispatcher connecting any `SessionConfig` to a `RemoteFileSystem`.
/// All remote protocols are automatically wrapped in [`ReconnectingFileSystem`] so transient
/// connection drops reconnect transparently and restore the working directory. Passwords typed by
/// the user are remembered for these reconnects until the session is dropped.
///
/// FTP can do only one thing at a time over a connection. Its sessions can therefore open more of
/// them for the transfer queue, by [`RemoteFileSystem::open_separate`] and without any question.
pub async fn connect_session(
    config: &SessionConfig,
    host_key_verifier: Arc<dyn HostKeyVerifier>,
) -> CoreResult<Arc<dyn RemoteFileSystem>> {
    connect_session_with_known_hosts(config, host_key_verifier, None).await
}

/// Like [`connect_session`] for callers whose verifier compares SSH host keys with `known_hosts`. A
/// server with several keys is asked for one of those stored there, as it presents only one and any
/// other would be refused. The verifier still decides about the key.
pub async fn connect_session_with_known_hosts(
    config: &SessionConfig,
    host_key_verifier: Arc<dyn HostKeyVerifier>,
    known_hosts: Option<Arc<KnownHostsStore>>,
) -> CoreResult<Arc<dyn RemoteFileSystem>> {
    validate_tunnel_support(config)?;
    let known_keys = known_hosts.map_or_else(KnownKeyTypes::default, known_key_types);
    if config.protocol == Protocol::Local {
        return connect_raw_session(config, host_key_verifier, &known_keys).await;
    }

    let answers = AnswerCache::default();
    let factory = |is_separate: bool| -> FsFactory {
        let cfg = config.clone();
        let verifier = Arc::clone(&host_key_verifier);
        let answers = answers.clone();
        let known_keys = known_keys.clone();
        Arc::new(move || {
            let mut c = cfg.clone();
            let (verifier, answers) = (Arc::clone(&verifier), answers.clone());
            let v = Arc::new(if is_separate {
                ReplayingVerifier::without_questions(verifier, answers)
            } else {
                ReplayingVerifier::new(verifier, answers)
            });
            let known_keys = known_keys.clone();
            Box::pin(async move {
                if is_separate {
                    // A typed password goes before the stored one, which the server has refused.
                    // Servers block addresses with too many wrong passwords.
                    let typed = ask_password(&c, v.as_ref(), String::new(), 0).await;
                    c.auth = typed.map_or(c.auth, AuthMethod::Password);
                }
                let connected = connect_raw_session(&c, v.clone(), &known_keys).await;
                // Servers refuse a further login also when there are too many of them.
                if !is_separate && matches!(connected, Err(CoreError::AuthFailed(_))) {
                    v.login_refused();
                }
                connected
            })
        })
    };

    let mut session = ReconnectingFileSystem::connect(factory(false)).await?;
    if matches!(
        config.protocol,
        Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit
    ) {
        session = session.with_separate_sessions(factory(true));
    }
    Ok(Arc::new(session))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_session_url;
    use rscp_core::{AcceptAllHostKeyVerifier, QueueTaskKind, TransferOptions, TransferQueue};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    /// Answers password prompts from a list and records the attempt number of each prompt.
    struct ScriptedUser {
        answers: Mutex<Vec<Option<&'static str>>>,
        attempts: Mutex<Vec<u32>>,
    }

    impl ScriptedUser {
        fn new(answers: &[Option<&'static str>]) -> Arc<Self> {
            Arc::new(Self {
                answers: Mutex::new(answers.iter().rev().copied().collect()),
                attempts: Mutex::default(),
            })
        }
    }

    #[async_trait]
    impl HostKeyVerifier for ScriptedUser {
        async fn verify(&self, _info: &HostKeyInfo) -> HostKeyDecision {
            HostKeyDecision::Reject
        }

        async fn prompt_credentials(&self, request: &AuthPromptRequest) -> Option<Vec<String>> {
            self.attempts.lock().unwrap().push(request.attempt);
            let answer = self.answers.lock().unwrap().pop().expect("unexpected prompt");
            answer.map(|text| vec![text.to_string()])
        }
    }

    #[test]
    fn stored_host_keys_tell_their_types() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts.json");
        let key = |host: &str, port, algorithm: &str| HostKeyInfo {
            host: host.into(),
            port,
            algorithm: algorithm.into(),
            sha256_fingerprint: format!("SHA256:{host}{port}{algorithm}"),
            key_base64: String::new(),
        };
        let store = Arc::new(KnownHostsStore::load(&path).unwrap());
        store.trust(&key("one", 22, "ssh-rsa")).unwrap();
        store.trust(&key("two", 22, "ecdsa-sha2-nistp384")).unwrap();
        store.trust(&key("two", 22, "ssh-ed25519")).unwrap();
        assert_eq!(stored_key_types(&store, "ONE", 22), ["ssh-rsa"]);
        assert_eq!(stored_key_types(&store, "two", 22), ["ssh-ed25519", "ecdsa-sha2-nistp384"]);
        assert!(stored_key_types(&store, "one", 2222).is_empty());
        assert!(stored_key_types(&store, "three", 22).is_empty());

        // Another window accepts a key after this one has read the file.
        let other_window = KnownHostsStore::load(&path).unwrap();
        other_window.trust(&key("three", 22, "ssh-rsa")).unwrap();
        assert!(stored_key_types(&store, "three", 22).is_empty());
        assert_eq!(known_key_types(store).lookup("three", 22), ["ssh-rsa"]);
    }

    fn config(username: &str, password: &str) -> SessionConfig {
        SessionConfig {
            protocol: Protocol::Ftp,
            username: username.into(),
            auth: AuthMethod::Password(password.into()),
            ..Default::default()
        }
    }

    /// Logs in to a pretend server whose password is "right"; returns the passwords it received.
    async fn login(
        config: &SessionConfig,
        verifier: &dyn HostKeyVerifier,
    ) -> (CoreResult<()>, Vec<String>) {
        let received = Mutex::new(Vec::new());
        let connected = connect_with_password(config, verifier, |cfg| {
            let AuthMethod::Password(password) = cfg.auth else {
                panic!("password expected");
            };
            let accepted = password == "right";
            received.lock().unwrap().push(password);
            async move {
                if accepted {
                    let fs = LocalFileSystem::new(PathBuf::from("."));
                    Ok(Arc::new(fs) as Arc<dyn RemoteFileSystem>)
                } else {
                    Err(CoreError::AuthFailed("530 login incorrect".into()))
                }
            }
        })
        .await;
        (connected.map(|_| ()), received.into_inner().unwrap())
    }

    #[tokio::test]
    async fn missing_password_is_asked_before_connecting_and_reused_on_reconnect() {
        let user = ScriptedUser::new(&[Some("typo"), Some("right")]);
        let cfg = config("bob", "");
        let answers = AnswerCache::default();

        let first = ReplayingVerifier::new(user.clone(), answers.clone());
        let (result, received) = login(&cfg, &first).await;
        result.unwrap();
        assert_eq!(received, ["typo", "right"]);
        assert_eq!(*user.attempts.lock().unwrap(), [0, 1]);

        let reconnect = ReplayingVerifier::new(user.clone(), answers.clone());
        let (result, received) = login(&cfg, &reconnect).await;
        result.unwrap();
        assert_eq!(received, ["right"]);
        assert_eq!(user.attempts.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn refused_password_is_asked_for_at_most_three_times() {
        let user = ScriptedUser::new(&[Some("a"), Some("b"), Some("c")]);
        let (result, received) = login(&config("bob", ""), user.as_ref()).await;
        assert!(matches!(result, Err(CoreError::AuthFailed(_))));
        assert_eq!(received, ["a", "b", "c"]);

        let user = ScriptedUser::new(&[Some("right")]);
        let (result, received) = login(&config("bob", "stored"), user.as_ref()).await;
        result.unwrap();
        assert_eq!(received, ["stored", "right"]);
        assert_eq!(*user.attempts.lock().unwrap(), [1]);
    }

    #[tokio::test]
    async fn unanswered_and_anonymous_logins_are_not_asked_again() {
        let user = ScriptedUser::new(&[None]);
        let (result, received) = login(&config("bob", ""), user.as_ref()).await;
        assert!(matches!(result, Err(CoreError::AuthFailed(_))));
        assert_eq!(received, [""]);

        let nobody = ScriptedUser::new(&[]);
        let (result, received) = login(&config("anonymous", ""), nobody.as_ref()).await;
        assert!(result.is_err());
        assert_eq!(received, [""]);
    }

    #[tokio::test]
    async fn pair_of_verifiers_still_asks_the_user() {
        let user = ScriptedUser::new(&[Some("right")]);
        let pair = VerifierPair {
            keys: Arc::new(AcceptAllHostKeyVerifier),
            user: user.clone(),
        };
        let info = HostKeyInfo {
            host: "h".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: String::new(),
            key_base64: String::new(),
        };
        assert_eq!(pair.verify(&info).await, HostKeyDecision::AcceptOnce);
        let (result, received) = login(&config("bob", ""), &pair).await;
        result.unwrap();
        assert_eq!(received, ["right"]);
    }

    #[tokio::test]
    async fn missing_secret_key_is_asked_once() {
        // Nothing is sent to the server before the first listing.
        let user = ScriptedUser::new(&[Some("secret")]);
        let cfg = parse_session_url("s3://key@127.0.0.1:1/bucket").unwrap();
        connect_session(&cfg, user.clone()).await.unwrap();
        assert_eq!(*user.attempts.lock().unwrap(), [0]);

        let nobody = ScriptedUser::new(&[]);
        for url in ["s3://key:secret@127.0.0.1:1/bucket", "s3://127.0.0.1:1/bucket"] {
            let cfg = parse_session_url(url).unwrap();
            connect_session(&cfg, nobody.clone()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn session_is_not_open_without_the_secret_key() {
        let user = ScriptedUser::new(&[None]);
        let cfg = parse_session_url("s3://key@127.0.0.1:1/bucket").unwrap();
        let refused = connect_session(&cfg, user.clone()).await.map(drop);
        let Err(CoreError::AuthFailed(reason)) = refused else {
            panic!("{refused:?}");
        };
        assert!(reason.contains("secret access key") && reason.ends_with(" key"), "{reason}");
        assert_eq!(*user.attempts.lock().unwrap(), [0]);
    }

    /// Nothing of the FTP tests may take longer.
    const LIMIT: Duration = Duration::from_secs(10);

    /// FTP server with one file, of which it never sends the end. The password is "right".
    struct FtpServer {
        /// How many more logins it allows.
        logins_left: AtomicUsize,
        wrong_passwords: AtomicUsize,
        downloading: Notify,
    }

    impl FtpServer {
        async fn start(logins: usize) -> (Arc<Self>, SessionConfig) {
            let server = Arc::new(Self {
                logins_left: AtomicUsize::new(logins),
                wrong_passwords: AtomicUsize::new(0),
                downloading: Notify::new(),
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cfg = SessionConfig {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                keepalive_secs: 0,
                ..config("bob", "")
            };
            let accepting = server.clone();
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let server = accepting.clone();
                    tokio::spawn(async move { server.serve(socket).await });
                }
            });
            (server, cfg)
        }

        async fn serve(&self, socket: TcpStream) -> std::io::Result<()> {
            let (reader, mut control) = socket.into_split();
            let mut lines = BufReader::new(reader).lines();
            let mut passive: Option<TcpListener> = None;
            let mut unfinished = None;
            control.write_all(b"220 ready\r\n").await?;
            while let Some(line) = lines.next_line().await? {
                let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
                let reply = match command {
                    "USER" => "331 password please".to_string(),
                    "PASS" if argument != "right" => {
                        self.wrong_passwords.fetch_add(1, Ordering::SeqCst);
                        "530 login incorrect".into()
                    }
                    "PASS" if self.logins_left.load(Ordering::SeqCst) == 0 => {
                        "530 too many connections".into()
                    }
                    "PASS" => {
                        self.logins_left.fetch_sub(1, Ordering::SeqCst);
                        "230 logged in".into()
                    }
                    "FEAT" => "211-Features\r\n MLST type*;size*;\r\n211 End".into(),
                    "PWD" => "257 \"/\"".into(),
                    "CWD" => "250 ok".into(),
                    "MLST" => {
                        format!("250-Listing\r\n type=file;size=1000000; {argument}\r\n250 End")
                    }
                    "PASV" => {
                        let listener = TcpListener::bind("127.0.0.1:0").await?;
                        let port = listener.local_addr()?.port();
                        passive = Some(listener);
                        format!("227 ok (127,0,0,1,{},{})", port / 256, port % 256)
                    }
                    "MLSD" | "RETR" => {
                        let (mut data, _) = passive.take().unwrap().accept().await?;
                        control.write_all(b"150 go on\r\n").await?;
                        if command == "RETR" {
                            data.write_all(&[7; 1000]).await?;
                            unfinished = Some(data);
                            self.downloading.notify_one();
                            continue;
                        }
                        data.write_all(b"type=file;size=1000000; large\r\n").await?;
                        "226 done".into()
                    }
                    "ABOR" => {
                        drop(unfinished.take());
                        "426 stopped\r\n226 done".into()
                    }
                    _ => "200 ok".into(),
                };
                control.write_all(format!("{reply}\r\n").as_bytes()).await?;
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn browsing_does_not_wait_for_the_queue() {
        let (server, cfg) = FtpServer::start(2).await;
        // The other session gets the same password, for which nobody is asked again.
        let user = ScriptedUser::new(&[Some("right")]);
        let fs = connect_session(&cfg, user.clone()).await.unwrap();

        let dir = tempfile::tempdir().unwrap();
        let queue = TransferQueue::new(3, None);
        let task = QueueTaskKind::DownloadFile {
            remote: "/large".into(),
            local: dir.path().join("large"),
        };
        queue.enqueue(fs.clone(), task, TransferOptions::default());
        let started = tokio::time::timeout(LIMIT, server.downloading.notified()).await;
        started.expect("no download");

        let listing = tokio::time::timeout(LIMIT, fs.list_dir("/")).await;
        let listing = listing.expect("the listing waits for the download").unwrap();
        assert_eq!(listing.len(), 1);
        assert_eq!(server.logins_left.load(Ordering::SeqCst), 0);
        assert_eq!(*user.attempts.lock().unwrap(), [0]);
        assert_eq!(queue.close_and_wait(LIMIT).await.len(), 1);
        fs.close().await.unwrap();
    }

    #[tokio::test]
    async fn refused_further_login_asks_nobody_and_keeps_the_password() {
        let (server, cfg) = FtpServer::start(1).await;
        let user = ScriptedUser::new(&[Some("right")]);
        let fs = connect_session(&cfg, user.clone()).await.unwrap();
        let refused = fs.open_separate().await.map(drop);
        assert!(matches!(refused, Err(CoreError::AuthFailed(_))), "{refused:?}");

        server.logins_left.store(1, Ordering::SeqCst);
        let separate = fs.open_separate().await.unwrap().expect("no session of its own");
        assert_eq!(separate.list_dir("/").await.unwrap().len(), 1);
        assert_eq!(*user.attempts.lock().unwrap(), [0]);
    }

    #[tokio::test]
    async fn refused_stored_password_is_not_tried_in_further_sessions() {
        let (server, mut cfg) = FtpServer::start(3).await;
        cfg.auth = AuthMethod::Password("old".into());
        let user = ScriptedUser::new(&[Some("right")]);
        let fs = connect_session(&cfg, user.clone()).await.unwrap();
        for _ in 0..2 {
            assert!(fs.open_separate().await.unwrap().is_some());
        }
        assert_eq!(server.logins_left.load(Ordering::SeqCst), 0);
        assert_eq!(server.wrong_passwords.load(Ordering::SeqCst), 1);
        assert_eq!(*user.attempts.lock().unwrap(), [1]);
    }
}
