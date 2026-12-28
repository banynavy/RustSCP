//! SSH user authentication (RFC 4252).
//!
//! Follows the methods the server offers, in the order private key, SSH agent,
//! keyboard-interactive, password, and asks the user for whatever the session configuration does
//! not contain. With a stored password, the agent comes first only if the session is configured for
//! it, and otherwise when nothing else is left: servers count its refused keys as failed logins.

use crate::answers::is_one_time_code_prompt;
use crate::ssh::{RscpSshHandler, SessionMonitor};
use rscp_core::{
    expand_local_path, AuthMethod, AuthPromptField, AuthPromptKind, AuthPromptRequest, CoreError,
    CoreResult, HostKeyVerifier, SessionConfig,
};
use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse, Prompt};
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::agent::{AgentIdentity, AgentSessionBinding};
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{decode_secret_key, Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg};
use russh::{AgentAuthError, MethodKind, MethodSet, Signer};
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// How many times the user is asked for one authentication factor.
const MAX_ASKS: u32 = 3;
/// Shortest wait for the reply to an authentication request. Far longer than a connect timeout,
/// because push-based second factors reply only once the user has confirmed on another device.
const MIN_REPLY_TIMEOUT: Duration = Duration::from_secs(120);
const AGENT_LIST_TIMEOUT: Duration = Duration::from_secs(30);

type DynAgentClient = AgentClient<Box<dyn AgentStream + Send + Unpin>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    PrivateKey,
    Agent,
    KeyboardInteractive,
    Password,
}

/// What is left to try for the current authentication factor.
#[derive(Default)]
struct Progress {
    key_pending: bool,
    agent_pending: bool,
    /// The agent is not to be used before the server wants a key and nothing else.
    agent_fallback: bool,
    /// Stored password, until keyboard-interactive has used it.
    ki_password: Option<String>,
    /// Stored password, until the password method has used it.
    password: Option<String>,
    ki_tried: bool,
    /// The server lists keyboard-interactive but refuses it without asking anything.
    ki_refused: bool,
    /// Attempts in which the user was asked.
    asks: u32,
    /// Refused passwords and keyboard-interactive exchanges.
    rejections: u32,
}

impl Progress {
    fn next_step(&self, methods: &MethodSet) -> Option<Step> {
        let public_key = methods.contains(&MethodKind::PublicKey);
        let interactive = methods.contains(&MethodKind::KeyboardInteractive) && !self.ki_refused;
        let password = methods.contains(&MethodKind::Password);
        let may_ask = self.asks < MAX_ASKS;

        if public_key && self.key_pending {
            Some(Step::PrivateKey)
        } else if public_key && self.agent_pending {
            Some(Step::Agent)
        } else if interactive && !self.ki_tried {
            Some(Step::KeyboardInteractive)
        } else if password && self.password.is_some() {
            // The stored password gets its chance with both methods before the user is bothered.
            Some(Step::Password)
        } else if interactive && may_ask {
            Some(Step::KeyboardInteractive)
        } else if password && may_ask {
            Some(Step::Password)
        } else if public_key && self.agent_fallback && !interactive && !password {
            Some(Step::Agent)
        } else {
            None
        }
    }

    /// The server accepted one factor and wants another one.
    fn next_factor(&mut self) {
        self.ki_tried = false;
        self.ki_refused = false;
        self.asks = 0;
        self.rejections = 0;
    }
}

/// Why there is no private key to log in with.
enum KeyProblem {
    /// The file cannot be used, or not with any passphrase that was given.
    Unusable(String),
    /// Nobody gave the passphrase.
    Cancelled(CoreError),
}

struct Login<'a> {
    handle: &'a mut Handle<RscpSshHandler>,
    monitor: &'a SessionMonitor,
    verifier: &'a dyn HostKeyVerifier,
    config: &'a SessionConfig,
    username: String,
    reply_timeout: Duration,
    progress: Progress,
    /// Every method the server has offered, for error messages.
    offered: Vec<MethodKind>,
    credentials_sent: bool,
    rsa_hash: Option<Option<HashAlg>>,
    /// Configured key the server has already seen; not offered again from the agent.
    configured_key: Option<KeyData>,
    /// Why the configured key was left out in favour of the password.
    key_problem: Option<String>,
    agent_problem: Option<&'static str>,
}

/// Logs in on an established SSH transport.
pub(crate) async fn authenticate(
    handle: &mut Handle<RscpSshHandler>,
    config: &SessionConfig,
    verifier: &dyn HostKeyVerifier,
    monitor: &SessionMonitor,
) -> CoreResult<()> {
    if matches!(config.auth, AuthMethod::AwsCredentials { .. } | AuthMethod::BearerToken(_)) {
        return Err(CoreError::InvalidConfig(
            "Unsupported auth method for SSH/SFTP".into(),
        ));
    }
    let stored_password = config.login_password().map(str::to_string);
    let agent_pending = stored_password.is_none() || matches!(config.auth, AuthMethod::Agent);

    Login {
        handle,
        monitor,
        verifier,
        config,
        username: config.username.clone(),
        reply_timeout: Duration::from_secs(config.timeout_secs).max(MIN_REPLY_TIMEOUT),
        progress: Progress {
            key_pending: matches!(config.auth, AuthMethod::PrivateKey { .. }),
            agent_pending,
            agent_fallback: !agent_pending,
            ki_password: stored_password.clone(),
            password: stored_password,
            ..Progress::default()
        },
        offered: Vec::new(),
        credentials_sent: false,
        rsa_hash: None,
        configured_key: None,
        key_problem: None,
        agent_problem: None,
    }
    .run()
    .await
}

/// Result of a request that got no answer because the session has ended. The server never sends
/// an empty method list on a session that can continue: russh closes such a session itself.
fn session_ended() -> AuthResult {
    AuthResult::Failure {
        remaining_methods: MethodSet::empty(),
        partial_success: false,
    }
}

fn is_partial_success(result: &AuthResult) -> bool {
    matches!(
        result,
        AuthResult::Failure {
            partial_success: true,
            ..
        }
    )
}

fn is_refused(result: &AuthResult) -> bool {
    !result.success() && !is_partial_success(result)
}

/// Server texts are shown to the user, possibly in a terminal: drop control characters.
fn clean_server_text(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

/// `error` is the reason why the key could not be read without a passphrase.
fn needs_passphrase(pem: &str, error: &russh::keys::Error) -> bool {
    matches!(error, russh::keys::Error::KeyIsEncrypted)
        || pem.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
        || (pem.trim_start().starts_with("PuTTY-User-Key-File-")
            && pem
                .lines()
                .filter_map(|line| line.strip_prefix("Encryption:"))
                .any(|cipher| cipher.trim() != "none"))
}

impl Login<'_> {
    async fn run(&mut self) -> CoreResult<()> {
        if self.username.trim().is_empty() {
            self.username = self.ask_user_name().await?;
        }

        // Servers normally refuse "none", but the refusal lists the methods they accept.
        let request = self.handle.authenticate_none(self.username.as_str());
        let mut result = wait_reply(self.monitor, self.reply_timeout, request)
            .await?
            .unwrap_or_else(session_ended);

        loop {
            let methods = match result {
                AuthResult::Success => return Ok(()),
                AuthResult::Failure {
                    remaining_methods, ..
                } => remaining_methods,
            };
            if methods.is_empty() {
                return Err(self.connection_closed().await);
            }
            for method in methods.iter() {
                if !self.offered.contains(method) {
                    self.offered.push(*method);
                }
            }

            let tried = match self.progress.next_step(&methods) {
                Some(Step::PrivateKey) => self.try_private_key().await?,
                Some(Step::Agent) => self.try_agent().await?,
                Some(Step::KeyboardInteractive) => Some(self.try_keyboard_interactive().await?),
                Some(Step::Password) => Some(self.try_password().await?),
                None => return Err(self.rejected()),
            };
            result = tried.unwrap_or_else(|| AuthResult::Failure {
                remaining_methods: methods,
                partial_success: false,
            });
            if is_partial_success(&result) {
                tracing::debug!("SSH server accepted one factor and requires another");
                self.progress.next_factor();
            }
        }
    }

    /// `None` when the key cannot be used, but there is still a password to try.
    async fn try_private_key(&mut self) -> CoreResult<Option<AuthResult>> {
        self.progress.key_pending = false;
        let AuthMethod::PrivateKey { path, passphrase } = &self.config.auth else {
            return Err(CoreError::InvalidConfig("No private key configured".into()));
        };
        let path = expand_local_path(path);
        let key = match self.load_private_key(&path, passphrase.as_deref()).await {
            Ok(key) => key,
            Err(KeyProblem::Cancelled(error)) => return Err(error),
            Err(KeyProblem::Unusable(problem)) if self.progress.password.is_some() => {
                tracing::warn!(%problem, "Private key not used");
                self.key_problem = Some(problem);
                return Ok(None);
            }
            Err(KeyProblem::Unusable(problem)) => return Err(CoreError::AuthFailed(problem)),
        };
        self.configured_key = Some(key.public_key().key_data().clone());
        let hash_alg = self.signature_hash(&key.algorithm()).await;

        self.credentials_sent = true;
        let request = self.handle.authenticate_publickey(
            self.username.as_str(),
            PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
        );
        let result = wait_reply(self.monitor, self.reply_timeout, request).await?;
        Ok(Some(result.unwrap_or_else(session_ended)))
    }

    async fn load_private_key(
        &self,
        path: &Path,
        stored: Option<&str>,
    ) -> Result<PrivateKey, KeyProblem> {
        let failed = |reason: String| {
            KeyProblem::Unusable(format!("Failed to load key {}: {reason}", path.display()))
        };
        let pem = std::fs::read_to_string(path).map_err(|e| failed(e.to_string()))?;
        match decode_secret_key(&pem, None) {
            Ok(key) => return Ok(key),
            Err(e) if needs_passphrase(&pem, &e) => {}
            Err(e) => return Err(failed(e.to_string())),
        }

        let mut attempt = 0;
        if let Some(passphrase) = stored.filter(|p| !p.is_empty()) {
            if let Ok(key) = decode_secret_key(&pem, Some(passphrase)) {
                return Ok(key);
            }
            attempt = 1;
        }
        for _ in 0..MAX_ASKS {
            let passphrase = self
                .ask_one(
                    AuthPromptKind::Passphrase,
                    "Passphrase",
                    path.display().to_string(),
                    attempt,
                )
                .await
                .map_err(KeyProblem::Cancelled)?;
            if let Ok(key) = decode_secret_key(&pem, Some(&passphrase)) {
                return Ok(key);
            }
            attempt += 1;
        }
        Err(failed("wrong passphrase".into()))
    }

    /// Hash to sign with; only RSA keys leave a choice.
    async fn signature_hash(&mut self, algorithm: &Algorithm) -> Option<HashAlg> {
        if !matches!(algorithm, Algorithm::Rsa { .. }) {
            return None;
        }
        if let Some(known) = self.rsa_hash {
            return known;
        }
        let best = self
            .handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        self.rsa_hash = Some(best);
        best
    }

    /// Offers the keys of the SSH agent one by one. `None` when there was nothing to offer.
    async fn try_agent(&mut self) -> CoreResult<Option<AuthResult>> {
        self.progress.agent_pending = false;
        self.progress.agent_fallback = false;
        let binding = self.handle.agent_session_binding();
        let listed = tokio::time::timeout(AGENT_LIST_TIMEOUT, load_agent_identities(binding, false))
            .await
            .unwrap_or(Err("the SSH agent does not respond"));
        let (agent, identities) = match listed {
            Ok(found) => found,
            Err(problem) => {
                tracing::debug!(problem, "SSH agent not used");
                self.agent_problem = Some(problem);
                return Ok(None);
            }
        };

        self.agent_problem = Some("the server accepted none of the keys held by the SSH agent");
        let mut signer = ConfirmingSigner {
            agent,
            monitor: self.monitor,
        };
        let mut last = None;
        for identity in identities {
            let hash_alg = match &identity {
                AgentIdentity::PublicKey { key, .. } => {
                    if self.configured_key.as_ref() == Some(key.key_data()) {
                        continue;
                    }
                    self.signature_hash(&key.algorithm()).await
                }
                AgentIdentity::Certificate { certificate, .. } => {
                    self.signature_hash(&certificate.algorithm()).await
                }
            };

            self.credentials_sent = true;
            let user = self.username.as_str();
            let signed = match identity {
                AgentIdentity::PublicKey { key, .. } => {
                    let request = self
                        .handle
                        .authenticate_publickey_with(user, key, hash_alg, &mut signer);
                    self.monitor
                        .network_timeout(self.reply_timeout, request)
                        .await
                }
                AgentIdentity::Certificate { certificate, .. } => {
                    let request = self.handle.authenticate_certificate_with(
                        user,
                        certificate,
                        hash_alg,
                        &mut signer,
                    );
                    self.monitor
                        .network_timeout(self.reply_timeout, request)
                        .await
                }
            };
            let result = match signed {
                None => return Err(no_reply(self.reply_timeout)),
                Some(Ok(result)) => result,
                Some(Err(AgentAuthError::Send(_))) => session_ended(),
                Some(Err(AgentAuthError::Key(e))) => {
                    tracing::debug!(error = %e, "SSH agent did not sign with one of its keys");
                    continue;
                }
            };
            match &result {
                AuthResult::Failure {
                    remaining_methods,
                    partial_success: false,
                } if remaining_methods.contains(&MethodKind::PublicKey) => last = Some(result),
                _ => return Ok(Some(result)),
            }
        }
        Ok(last)
    }

    async fn try_keyboard_interactive(&mut self) -> CoreResult<AuthResult> {
        self.progress.ki_tried = true;
        let mut asked = false;
        let mut answered = false;

        let request = self
            .handle
            .authenticate_keyboard_interactive_start(self.username.as_str(), None);
        let mut reply = wait_reply(self.monitor, self.reply_timeout, request).await?;
        let result = loop {
            let (name, instructions, prompts) = match reply {
                None => break session_ended(),
                Some(KeyboardInteractiveAuthResponse::Success) => break AuthResult::Success,
                Some(KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods,
                    partial_success,
                }) => {
                    break AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    }
                }
                Some(KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                }) => (name, instructions, prompts),
            };

            // Servers may send rounds without prompts, typically as the last one.
            let answers = if prompts.is_empty() {
                Vec::new()
            } else {
                answered = true;
                match self.stored_answer(&prompts) {
                    Some(password) => vec![password],
                    None => {
                        if !asked {
                            asked = true;
                            self.progress.asks += 1;
                        }
                        self.ask_server_prompts(&name, &instructions, &prompts)
                            .await?
                    }
                }
            };
            self.credentials_sent |= answered;
            let request = self
                .handle
                .authenticate_keyboard_interactive_respond(answers);
            reply = wait_reply(self.monitor, self.reply_timeout, request).await?;
        };

        if is_refused(&result) {
            if answered {
                self.progress.rejections += 1;
            } else {
                self.progress.ki_refused = true;
            }
        }
        Ok(result)
    }

    /// The stored password answers one masked prompt, unless it is meant for a one-time code.
    fn stored_answer(&mut self, prompts: &[Prompt]) -> Option<String> {
        match prompts {
            [only] if !only.echo && !is_one_time_code_prompt(&only.prompt) => {
                self.progress.ki_password.take()
            }
            _ => None,
        }
    }

    async fn try_password(&mut self) -> CoreResult<AuthResult> {
        let password = match self.progress.password.take() {
            Some(stored) => stored,
            None => {
                self.progress.asks += 1;
                self.ask_one(
                    AuthPromptKind::Password,
                    "Password",
                    String::new(),
                    self.progress.rejections,
                )
                .await?
            }
        };

        self.credentials_sent = true;
        let request = self
            .handle
            .authenticate_password(self.username.as_str(), password);
        let result = wait_reply(self.monitor, self.reply_timeout, request)
            .await?
            .unwrap_or_else(session_ended);
        if is_refused(&result) {
            self.progress.rejections += 1;
        } else {
            // Accepted: whatever the server asks for next is not this password.
            self.progress.ki_password = None;
        }
        Ok(result)
    }

    async fn ask(
        &self,
        kind: AuthPromptKind,
        fields: Vec<AuthPromptField>,
        instructions: String,
        attempt: u32,
    ) -> CoreResult<Vec<String>> {
        let request = AuthPromptRequest {
            kind,
            host: self.config.host.clone(),
            port: self.config.port,
            username: self.username.clone(),
            instructions,
            fields,
            attempt,
        };
        match self.verifier.prompt_credentials(&request).await {
            Some(answers) if answers.len() == request.fields.len() => Ok(answers),
            _ => Err(self.cancelled(kind, attempt)),
        }
    }

    async fn ask_one(
        &self,
        kind: AuthPromptKind,
        label: &str,
        instructions: String,
        attempt: u32,
    ) -> CoreResult<String> {
        let field = AuthPromptField {
            label: label.into(),
            echo: kind == AuthPromptKind::UserName,
        };
        let mut answers = self.ask(kind, vec![field], instructions, attempt).await?;
        Ok(answers.pop().unwrap_or_default())
    }

    async fn ask_user_name(&self) -> CoreResult<String> {
        let kind = AuthPromptKind::UserName;
        let answer = self.ask_one(kind, "User name", String::new(), 0).await?;
        let name = answer.trim();
        if name.is_empty() {
            return Err(self.cancelled(kind, 0));
        }
        Ok(name.to_string())
    }

    async fn ask_server_prompts(
        &self,
        name: &str,
        instructions: &str,
        prompts: &[Prompt],
    ) -> CoreResult<Vec<String>> {
        let header = [name, instructions]
            .map(clean_server_text)
            .into_iter()
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        let fields = prompts
            .iter()
            .map(|prompt| AuthPromptField {
                label: clean_server_text(&prompt.prompt),
                echo: prompt.echo,
            })
            .collect();
        self.ask(
            AuthPromptKind::KeyboardInteractive,
            fields,
            header,
            self.progress.rejections,
        )
        .await
    }

    /// ` (methods offered by the server: ...)`, or nothing before the server has been asked.
    fn offered_text(&self) -> String {
        if self.offered.is_empty() {
            return String::new();
        }
        let names: Vec<&str> = self.offered.iter().map(<&str>::from).collect();
        format!(" (methods offered by the server: {})", names.join(", "))
    }

    /// What a failed login has to tell besides the refusal: the configured key was not even tried.
    fn key_text(&self) -> String {
        let problem = self.key_problem.as_ref();
        problem.map_or_else(String::new, |problem| format!("; {problem}"))
    }

    fn cancelled(&self, kind: AuthPromptKind, attempt: u32) -> CoreError {
        let what = match kind {
            AuthPromptKind::UserName => "user name",
            AuthPromptKind::Password => "password",
            AuthPromptKind::Passphrase => "key passphrase",
            AuthPromptKind::KeyboardInteractive => "answer to the server's question",
        };
        let offered = self.offered_text() + &self.key_text();
        CoreError::AuthFailed(match (kind, attempt) {
            (AuthPromptKind::UserName, _) => format!("Login cancelled: no {what} entered"),
            (_, 0) => format!(
                "Login cancelled for user '{}': no {what} entered{offered}",
                self.username
            ),
            _ => format!(
                "Access denied for user '{}' and no other {what} entered{offered}",
                self.username
            ),
        })
    }

    fn rejected(&self) -> CoreError {
        let agent = match self.agent_problem {
            Some(problem) if matches!(self.config.auth, AuthMethod::Agent) => {
                format!("; {problem}")
            }
            _ => String::new(),
        };
        CoreError::AuthFailed(format!(
            "Authentication rejected for user '{}'{}{}{agent}",
            self.username,
            self.offered_text(),
            self.key_text()
        ))
    }

    /// Tells a refused login (final) from a lost connection (worth a reconnect).
    async fn connection_closed(&mut self) -> CoreError {
        // The handler records the server's farewell just before the session task ends.
        let _ = tokio::time::timeout(Duration::from_secs(1), &mut *self.handle).await;
        let offered = self.offered_text() + &self.key_text();
        match self.monitor.disconnect_message() {
            Some(message) => CoreError::AuthFailed(format!(
                "Server closed the connection during login of user '{}': {}{offered}",
                self.username,
                clean_server_text(&message)
            )),
            None if self.credentials_sent => CoreError::AuthFailed(format!(
                "Server closed the connection during login of user '{}'{offered}",
                self.username
            )),
            None => {
                CoreError::ConnectionLost("Server closed the connection before login".to_string())
            }
        }
    }
}

fn no_reply(limit: Duration) -> CoreError {
    CoreError::ConnectionLost(format!(
        "No reply from the server during login for {} seconds",
        limit.as_secs()
    ))
}

/// Waits for the reply to an authentication request. `None` when the session has ended.
async fn wait_reply<T>(
    monitor: &SessionMonitor,
    limit: Duration,
    request: impl Future<Output = Result<T, russh::Error>>,
) -> CoreResult<Option<T>> {
    match monitor.network_timeout(limit, request).await {
        Some(reply) => Ok(reply.ok()),
        None => Err(no_reply(limit)),
    }
}

/// Signs with the agent while the network timeout is suspended: Pageant, a security key or a smart
/// card may ask the user to confirm.
struct ConfirmingSigner<'a> {
    agent: DynAgentClient,
    monitor: &'a SessionMonitor,
}

impl Signer for ConfirmingSigner<'_> {
    type Error = AgentAuthError;

    async fn auth_sign(
        &mut self,
        key: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        let _waiting = self.monitor.wait_for_user();
        Ok(self.agent.sign_request(key, hash_alg, to_sign).await?)
    }
}

#[cfg(windows)]
async fn connect_ssh_agents() -> Vec<DynAgentClient> {
    let mut agents = Vec::new();
    if let Ok(client) = AgentClient::connect_pageant().await {
        agents.push(client.dynamic());
    }
    if let Ok(client) = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
        agents.push(client.dynamic());
    }
    agents
}

#[cfg(unix)]
async fn connect_ssh_agents() -> Vec<DynAgentClient> {
    match AgentClient::connect_env().await {
        Ok(client) => vec![client.dynamic()],
        Err(_) => Vec::new(),
    }
}

#[cfg(not(any(windows, unix)))]
async fn connect_ssh_agents() -> Vec<DynAgentClient> {
    Vec::new()
}

/// Keys of the first agent that holds any (Pageant before the Windows OpenSSH agent).
/// `forwarding` tells the agent that the server will use it, not only this login.
pub(crate) async fn load_agent_identities(
    binding: Option<&AgentSessionBinding>,
    forwarding: bool,
) -> Result<(DynAgentClient, Vec<AgentIdentity>), &'static str> {
    let mut problem = "no SSH agent is running";
    for mut agent in connect_ssh_agents().await {
        if let Some(binding) = binding {
            let _ = agent.bind_session(binding, forwarding).await;
        }
        match agent.request_identities().await {
            Ok(identities) if !identities.is_empty() => return Ok((agent, identities)),
            Ok(_) => problem = "the SSH agent holds no keys",
            // Connecting to Pageant always succeeds; only this request shows it is not running.
            Err(e) => tracing::debug!(error = %e, "SSH agent did not list its keys"),
        }
    }
    Err(problem)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn methods(kinds: &[MethodKind]) -> MethodSet {
        MethodSet::from(kinds)
    }

    #[test]
    fn methods_are_tried_in_order_and_only_when_offered() {
        let all = methods(&[
            MethodKind::Password,
            MethodKind::KeyboardInteractive,
            MethodKind::PublicKey,
        ]);
        let mut progress = Progress {
            key_pending: true,
            agent_pending: true,
            ..Progress::default()
        };
        assert_eq!(progress.next_step(&all), Some(Step::PrivateKey));
        progress.key_pending = false;
        assert_eq!(progress.next_step(&all), Some(Step::Agent));
        progress.agent_pending = false;
        assert_eq!(progress.next_step(&all), Some(Step::KeyboardInteractive));
        progress.ki_refused = true;
        assert_eq!(progress.next_step(&all), Some(Step::Password));
        progress.asks = MAX_ASKS;
        assert_eq!(progress.next_step(&all), None);

        progress.key_pending = true;
        progress.next_factor();
        assert_eq!(
            progress.next_step(&methods(&[MethodKind::KeyboardInteractive])),
            Some(Step::KeyboardInteractive)
        );
        assert_eq!(progress.next_step(&methods(&[MethodKind::HostBased])), None);
    }

    #[test]
    fn stored_password_is_tried_with_both_methods_before_asking() {
        let both = methods(&[MethodKind::Password, MethodKind::KeyboardInteractive]);
        let mut progress = Progress {
            password: Some("stored".into()),
            ..Progress::default()
        };
        assert_eq!(progress.next_step(&both), Some(Step::KeyboardInteractive));
        progress.ki_tried = true;
        assert_eq!(progress.next_step(&both), Some(Step::Password));
        progress.password = None;
        assert_eq!(progress.next_step(&both), Some(Step::KeyboardInteractive));
    }

    #[test]
    fn agent_is_the_last_resort_with_a_stored_password() {
        let key_only = methods(&[MethodKind::PublicKey]);
        let mut progress = Progress {
            agent_fallback: true,
            password: Some("stored".into()),
            ..Progress::default()
        };
        for other in [MethodKind::Password, MethodKind::KeyboardInteractive] {
            let both = methods(&[MethodKind::PublicKey, other]);
            progress.asks = 0;
            assert_ne!(progress.next_step(&both), Some(Step::Agent));
            progress.ki_tried = true;
            progress.password = None;
            assert_ne!(progress.next_step(&both), Some(Step::Agent));
            progress.asks = MAX_ASKS;
            assert_eq!(progress.next_step(&both), None);
        }
        assert_eq!(progress.next_step(&key_only), Some(Step::Agent));

        // Offered, but refused without a question.
        let both = methods(&[MethodKind::PublicKey, MethodKind::KeyboardInteractive]);
        progress.ki_refused = true;
        assert_eq!(progress.next_step(&both), Some(Step::Agent));

        progress.key_pending = true;
        assert_eq!(progress.next_step(&key_only), Some(Step::PrivateKey));
        progress.key_pending = false;
        progress.agent_fallback = false;
        assert_eq!(progress.next_step(&key_only), None);
    }

    #[test]
    fn encrypted_keys_are_told_from_broken_ones() {
        let broken = russh::keys::Error::CouldNotReadKey;
        assert!(needs_passphrase("", &russh::keys::Error::KeyIsEncrypted));
        assert!(needs_passphrase(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n",
            &broken
        ));
        assert!(needs_passphrase(
            "PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: aes256-cbc\r\n",
            &broken
        ));
        assert!(!needs_passphrase(
            "PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: none\r\n",
            &broken
        ));
        assert!(!needs_passphrase("not a key", &broken));
    }

    #[test]
    fn server_text_loses_control_characters() {
        assert_eq!(
            clean_server_text("\r\n\u{1b}[31mEnter code\r\nnow: "),
            "[31mEnter code\nnow:"
        );
    }
}
