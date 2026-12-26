use rscp_core::reconnect::FsFactory;
use rscp_core::{
    AuthMethod, AuthPromptField, AuthPromptKind, AuthPromptRequest, CoreError, CoreResult,
    HostKeyVerifier, LocalFileSystem, Protocol, ReconnectingFileSystem, RemoteFileSystem,
    SessionConfig,
};
use rscp_proto_ftp::FtpFileSystem;
use rscp_proto_s3::S3FileSystem;
use rscp_proto_sftp::{AnswerCache, ReplayingVerifier, ScpFileSystem, SftpFileSystem};
use rscp_proto_webdav::WebDavFileSystem;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

/// How many times the user is asked for a password before the login gives up.
const MAX_PASSWORD_ASKS: u32 = 3;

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
) -> CoreResult<Arc<dyn RemoteFileSystem>> {
    validate_tunnel_support(config)?;
    match config.protocol {
        Protocol::Sftp => {
            let fs = SftpFileSystem::connect(config, host_key_verifier).await?;
            Ok(Arc::new(fs))
        }
        Protocol::Scp => {
            let fs = ScpFileSystem::connect(config, host_key_verifier).await?;
            Ok(Arc::new(fs))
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
        Protocol::S3 => {
            let fs = S3FileSystem::connect(config).await?;
            Ok(Arc::new(fs))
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
pub async fn connect_session(
    config: &SessionConfig,
    host_key_verifier: Arc<dyn HostKeyVerifier>,
) -> CoreResult<Arc<dyn RemoteFileSystem>> {
    validate_tunnel_support(config)?;
    if config.protocol == Protocol::Local {
        return connect_raw_session(config, host_key_verifier).await;
    }

    let cfg = config.clone();
    let verifier = Arc::clone(&host_key_verifier);
    let answers = AnswerCache::default();
    let factory: FsFactory = Arc::new(move || {
        let c = cfg.clone();
        let v = Arc::new(ReplayingVerifier::new(
            Arc::clone(&verifier),
            answers.clone(),
        ));
        Box::pin(async move {
            let connected = connect_raw_session(&c, v.clone()).await;
            if matches!(connected, Err(CoreError::AuthFailed(_))) {
                v.login_refused();
            }
            connected
        })
    });

    let reconnecting = ReconnectingFileSystem::connect(factory).await?;
    Ok(Arc::new(reconnecting))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscp_core::{HostKeyDecision, HostKeyInfo};
    use std::pin::Pin;
    use std::sync::Mutex;

    /// Answers password prompts from a list and records the attempt number of each prompt.
    /// Written without `async_trait`, which this crate does not depend on.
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

    impl HostKeyVerifier for ScriptedUser {
        fn verify<'a, 'b, 'c>(
            &'a self,
            _info: &'b HostKeyInfo,
        ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send + 'c>>
        where
            'a: 'c,
            'b: 'c,
            Self: 'c,
        {
            Box::pin(async { HostKeyDecision::Reject })
        }

        fn prompt_credentials<'a, 'b, 'c>(
            &'a self,
            request: &'b AuthPromptRequest,
        ) -> Pin<Box<dyn Future<Output = Option<Vec<String>>> + Send + 'c>>
        where
            'a: 'c,
            'b: 'c,
            Self: 'c,
        {
            self.attempts.lock().unwrap().push(request.attempt);
            let answer = self.answers.lock().unwrap().pop().expect("unexpected prompt");
            Box::pin(async move { answer.map(|text| vec![text.to_string()]) })
        }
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
}
