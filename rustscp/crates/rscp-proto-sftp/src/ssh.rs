use crate::auth::{authenticate, load_agent_identities};
use rscp_core::{
    connect_tcp_through_proxy, CommandOutput, CoreError, CoreResult, HostKeyDecision, HostKeyInfo,
    HostKeyVerifier, Protocol, SessionConfig,
};
use russh::client::{self, DisconnectReason, Handle};
use russh::keys::agent::AgentSessionBinding;
use russh::keys::{HashAlg, PublicKeyOrCertificate};
use russh::{cipher, kex, mac, Channel, ChannelMsg};
use std::borrow::Cow;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Algorithms of old servers that russh supports but does not offer by default. They are appended
/// after the defaults, so they are used only with servers that know nothing better.
const LEGACY_KEX: &[kex::Name] = &[kex::DH_G14_SHA1, kex::DH_G1_SHA1];
const LEGACY_CIPHERS: &[cipher::Name] =
    &[cipher::AES_256_CBC, cipher::AES_192_CBC, cipher::AES_128_CBC];
const LEGACY_MACS: &[mac::Name] = &[mac::HMAC_SHA1_ETM, mac::HMAC_SHA1];

#[derive(Debug)]
pub enum SshHandlerError {
    Core(CoreError),
    Ssh(russh::Error),
}

impl From<russh::Error> for SshHandlerError {
    fn from(value: russh::Error) -> Self {
        Self::Ssh(value)
    }
}

impl From<CoreError> for SshHandlerError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

pub(crate) fn map_ssh_error(context: &str, err: russh::Error) -> CoreError {
    match err {
        russh::Error::Disconnect
        | russh::Error::HUP
        | russh::Error::ConnectionTimeout
        | russh::Error::KeepaliveTimeout
        | russh::Error::InactivityTimeout
        | russh::Error::SendError
        | russh::Error::RecvError
        | russh::Error::IO(_)
        | russh::Error::Elapsed(_) => CoreError::ConnectionLost(format!("{context}: {err}")),
        other => CoreError::Protocol(format!("{context}: {other}")),
    }
}

impl From<SshHandlerError> for CoreError {
    fn from(value: SshHandlerError) -> Self {
        match value {
            SshHandlerError::Core(err) => err,
            SshHandlerError::Ssh(err) => map_ssh_error("SSH error", err),
        }
    }
}

fn strip_sha256_prefix(s: &str) -> Option<&str> {
    if s.len() >= 7 && s[..7].eq_ignore_ascii_case("SHA256:") {
        Some(&s[7..])
    } else {
        None
    }
}

/// Match an expected hostkey specification against the server's algorithm and SHA-256 fingerprint.
///
/// Supports:
/// - `;`-separated hostkey lists
/// - WinSCP format: `"ssh-ed25519 255 SHA256:<base64>"` (algorithm checked case-insensitively)
/// - OpenSSH format: `"SHA256:<base64>"` (prefix matched case-insensitively, Base64 body matched **case-sensitively**)
pub(crate) fn hostkey_matches(
    expected_spec: &str,
    actual_algorithm: &str,
    actual_sha256_fingerprint: &str,
) -> bool {
    let actual_body = strip_sha256_prefix(actual_sha256_fingerprint)
        .unwrap_or(actual_sha256_fingerprint)
        .trim_end_matches('=');

    for raw_entry in expected_spec.split(';') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = entry.split_whitespace().collect();
        let fp_token = if tokens.len() >= 2 {
            // WinSCP format: "<algo> [<bits>] <fingerprint>"
            if !tokens[0].eq_ignore_ascii_case(actual_algorithm) {
                continue;
            }
            tokens[tokens.len() - 1]
        } else {
            tokens[0]
        };

        let matched = if let Some(expected_body) = strip_sha256_prefix(fp_token) {
            expected_body.trim_end_matches('=') == actual_body
        } else if !fp_token.contains(':') {
            fp_token.trim_end_matches('=') == actual_body
        } else {
            false
        };

        if matched {
            return true;
        }
    }
    false
}

/// State shared by the russh session task, which runs the [`RscpSshHandler`], and the code that
/// waits for the login to complete.
#[derive(Debug)]
pub(crate) struct SessionMonitor {
    /// `true` while the user is deciding about something the session waits for.
    waiting_for_user: watch::Sender<bool>,
    /// Text of the disconnect message sent by the server.
    disconnect_message: Mutex<Option<String>>,
    /// Identifies this session to an agent whose keys are restricted to certain hosts.
    agent_binding: OnceLock<AgentSessionBinding>,
}

impl SessionMonitor {
    fn new() -> Self {
        Self {
            waiting_for_user: watch::Sender::new(false),
            disconnect_message: Mutex::new(None),
            agent_binding: OnceLock::new(),
        }
    }

    /// Suspends [`Self::network_timeout`] until the returned guard is dropped.
    pub(crate) fn wait_for_user(&self) -> UserWait<'_> {
        self.waiting_for_user.send_replace(true);
        UserWait(self)
    }

    pub(crate) fn disconnect_message(&self) -> Option<String> {
        self.disconnect_message
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Runs a network operation and gives up (`None`) after `limit`. The time the user spends on
    /// a decision does not count; the full limit applies again after it.
    pub(crate) async fn network_timeout<F: Future>(
        &self,
        limit: Duration,
        operation: F,
    ) -> Option<F::Output> {
        let mut waiting_for_user = self.waiting_for_user.subscribe();
        tokio::pin!(operation);
        loop {
            let suspended = *waiting_for_user.borrow_and_update();
            tokio::select! {
                biased;
                output = &mut operation => return Some(output),
                _ = waiting_for_user.changed() => {}
                _ = tokio::time::sleep(limit), if !suspended => return None,
            }
        }
    }
}

pub(crate) struct UserWait<'a>(&'a SessionMonitor);

impl Drop for UserWait<'_> {
    fn drop(&mut self) {
        self.0.waiting_for_user.send_replace(false);
    }
}

pub struct RscpSshHandler {
    host: String,
    port: u16,
    verifier: Arc<dyn HostKeyVerifier>,
    expected_hostkey: Option<String>,
    monitor: Arc<SessionMonitor>,
    agent_forwarding: bool,
}

impl RscpSshHandler {
    pub fn new(
        host: String,
        port: u16,
        verifier: Arc<dyn HostKeyVerifier>,
        expected_hostkey: Option<String>,
    ) -> Self {
        Self {
            host,
            port,
            verifier,
            expected_hostkey,
            monitor: Arc::new(SessionMonitor::new()),
            agent_forwarding: false,
        }
    }
}

fn extract_host_key_info(
    host: &str,
    port: u16,
    server_public_key: &PublicKeyOrCertificate,
) -> HostKeyInfo {
    match server_public_key {
        PublicKeyOrCertificate::PublicKey { key, .. } => HostKeyInfo {
            host: host.to_string(),
            port,
            algorithm: key.algorithm().as_str().to_string(),
            sha256_fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            key_base64: key.to_openssh().unwrap_or_default(),
        },
        PublicKeyOrCertificate::Certificate(cert) => HostKeyInfo {
            host: host.to_string(),
            port,
            algorithm: cert.algorithm().as_str().to_string(),
            sha256_fingerprint: cert.public_key().fingerprint(HashAlg::Sha256).to_string(),
            key_base64: cert.to_openssh().unwrap_or_default(),
        },
    }
}

impl client::Handler for RscpSshHandler {
    type Error = SshHandlerError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let info = extract_host_key_info(&self.host, self.port, server_public_key);
        if let Some(expected) = &self.expected_hostkey {
            if hostkey_matches(expected, &info.algorithm, &info.sha256_fingerprint) {
                return Ok(true);
            }
            return Err(CoreError::HostKeyMismatch {
                host: self.host.clone(),
                port: self.port,
                reason: format!(
                    "Expected fingerprint {}, got {} {}",
                    expected, info.algorithm, info.sha256_fingerprint
                ),
            }
            .into());
        }

        let decision = {
            let _waiting = self.monitor.wait_for_user();
            self.verifier.verify(&info).await
        };
        match decision {
            HostKeyDecision::AcceptOnce | HostKeyDecision::AcceptAndSave => Ok(true),
            HostKeyDecision::Reject => Err(CoreError::HostKeyMismatch {
                host: self.host.clone(),
                port: self.port,
                reason: format!(
                    "Untrusted or mismatched host key ({} {})",
                    info.algorithm, info.sha256_fingerprint
                ),
            }
            .into()),
        }
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        // Dropping `reply` refuses the channel.
        if self.agent_forwarding {
            let monitor = self.monitor.clone();
            tokio::spawn(async move {
                match load_agent_identities(monitor.agent_binding.get(), true).await {
                    Ok((agent, _)) => {
                        reply.accept().await;
                        let mut agent = agent.into_inner();
                        let mut server = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut server, &mut agent).await;
                    }
                    Err(problem) => tracing::debug!(problem, "SSH agent not forwarded"),
                }
            });
        }
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        match reason {
            DisconnectReason::ReceivedDisconnect(info) => {
                *self
                    .monitor
                    .disconnect_message
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(info.message);
                Ok(())
            }
            DisconnectReason::Error(e) => Err(e),
        }
    }
}

pub struct SshConnection {
    pub handle: Handle<RscpSshHandler>,
    _tunnel_outer: Option<Box<SshConnection>>,
    /// Command that starts the shell for remote commands (such as `sudo su -`) instead of the
    /// login shell of the account.
    shell: Option<String>,
    agent_forwarding: bool,
}

/// Printed by a configured shell just before it runs a command, to skip its login messages.
const COMMAND_STARTED: &str = "RustSCP: this is begin-of-output";
/// Login messages longer than this mean that the shell does not run the command.
const MAX_PREAMBLE: usize = 1024 * 1024;

/// A command running on the server, started directly or by the configured shell.
pub(crate) struct RemoteCommand {
    channel: Channel<client::Msg>,
    /// What the configured shell printed so far; `None` once the command itself runs.
    preamble: Option<Vec<u8>>,
}

impl RemoteCommand {
    /// Next message of the command, without the login messages of the shell.
    pub(crate) async fn wait(&mut self) -> Option<ChannelMsg> {
        loop {
            let msg = self.channel.wait().await?;
            let Some(preamble) = &mut self.preamble else {
                return Some(msg);
            };
            let ChannelMsg::Data { data } = msg else {
                return Some(msg);
            };
            preamble.extend_from_slice(&data);
            let marker = COMMAND_STARTED.as_bytes();
            let Some(start) = preamble.windows(marker.len()).position(|w| w == marker) else {
                if preamble.len() > MAX_PREAMBLE {
                    return None;
                }
                continue;
            };
            let after_marker = &preamble[start + marker.len()..];
            if let Some(line_end) = after_marker.iter().position(|b| *b == b'\n') {
                let output = after_marker[line_end + 1..].to_vec();
                self.preamble = None;
                return Some(ChannelMsg::Data {
                    data: output.into(),
                });
            }
        }
    }

    /// Waits until the command may be given its standard input. A shell can read ahead, so input
    /// sent right after the command line could be taken for further command lines.
    pub(crate) async fn ready_for_input(&mut self) -> std::io::Result<()> {
        let mut stderr = Vec::new();
        while self.preamble.is_some() {
            match self.wait().await {
                Some(ChannelMsg::ExtendedData { data, .. }) => stderr.extend_from_slice(&data),
                Some(ChannelMsg::Failure | ChannelMsg::Close) | None => {
                    return Err(std::io::Error::other(shell_problem(&stderr)));
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// `false` when the configured shell ended without running the command.
    pub(crate) fn has_started(&self) -> bool {
        self.preamble.is_none()
    }

    pub(crate) async fn data(&self, data: &[u8]) -> Result<(), russh::Error> {
        self.channel.data(data).await
    }

    pub(crate) async fn eof(&self) -> Result<(), russh::Error> {
        self.channel.eof().await
    }

    pub(crate) async fn close(&self) -> Result<(), russh::Error> {
        self.channel.close().await
    }
}

pub(crate) fn shell_problem(stderr: &[u8]) -> String {
    format!(
        "The configured remote shell did not run the command: {}",
        String::from_utf8_lossy(stderr).trim()
    )
}

impl SshConnection {
    /// Opens a session channel, with agent forwarding when the session asks for it.
    pub(crate) async fn open_session(&self) -> Result<Channel<client::Msg>, russh::Error> {
        let channel = self.handle.channel_open_session().await?;
        if self.agent_forwarding {
            // Without waiting for a reply: a server that refuses it still serves the session.
            channel.agent_forward(false).await?;
        }
        Ok(channel)
    }

    /// Starts `command`. With `needs_input` its standard input stays open, see
    /// [`RemoteCommand::ready_for_input`].
    pub(crate) async fn start(
        &self,
        command: &str,
        needs_input: bool,
    ) -> Result<RemoteCommand, russh::Error> {
        let channel = self.open_session().await?;
        let Some(shell) = &self.shell else {
            channel.exec(true, command).await?;
            return Ok(RemoteCommand {
                channel,
                preamble: None,
            });
        };
        channel.exec(true, shell.as_str()).await?;
        let script = format!("echo '{COMMAND_STARTED}'\n{command}\n");
        channel.data(script.as_bytes()).await?;
        if !needs_input {
            channel.eof().await?;
        }
        Ok(RemoteCommand {
            channel,
            preamble: Some(Vec::new()),
        })
    }

    pub(crate) async fn exec(&self, command: &str) -> CoreResult<CommandOutput> {
        self.exec_cancellable(command, CancellationToken::new()).await
    }

    pub(crate) async fn exec_cancellable(
        &self,
        command: &str,
        cancel: CancellationToken,
    ) -> CoreResult<CommandOutput> {
        if self.handle.is_closed() {
            return Err(CoreError::ConnectionLost("SSH session is closed".into()));
        }
        let running = self.start(command, false).await.map_err(map_exec_error)?;
        collect_output(&self.handle, running, cancel).await
    }

    pub async fn disconnect(&self) -> CoreResult<()> {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "closed", "en")
            .await;
        let mut cur = self._tunnel_outer.as_deref();
        while let Some(outer) = cur {
            let _ = outer
                .handle
                .disconnect(russh::Disconnect::ByApplication, "closed", "en")
                .await;
            cur = outer._tunnel_outer.as_deref();
        }
        Ok(())
    }
}

fn build_ssh_client_config(config: &SessionConfig) -> Arc<client::Config> {
    let mut ssh_cfg = client::Config::default();
    if config.keepalive_secs > 0 {
        ssh_cfg.keepalive_interval = Some(Duration::from_secs(config.keepalive_secs));
        ssh_cfg.keepalive_max = 3;
    }
    if config.ssh_compression {
        let mut comp = Vec::new();
        for alg in ["zlib@openssh.com", "zlib", "none"] {
            if let Ok(name) = russh::compression::Name::try_from(alg) {
                comp.push(name);
            }
        }
        if !comp.is_empty() {
            ssh_cfg.preferred.compression = Cow::Owned(comp);
        }
    }
    let preferred = &mut ssh_cfg.preferred;
    preferred.kex.to_mut().extend_from_slice(LEGACY_KEX);
    preferred.cipher.to_mut().extend_from_slice(LEGACY_CIPHERS);
    preferred.mac.to_mut().extend_from_slice(LEGACY_MACS);
    ssh_cfg.inactivity_timeout = Some(Duration::from_secs(config.timeout_secs.max(30) * 10));
    Arc::new(ssh_cfg)
}

/// SSH handshake and login over an established stream.
async fn open_ssh_session<S>(
    config: &SessionConfig,
    stream: S,
    verifier: Arc<dyn HostKeyVerifier>,
    timeout_message: String,
) -> CoreResult<Handle<RscpSshHandler>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ssh_cfg = build_ssh_client_config(config);
    let mut handler = RscpSshHandler::new(
        config.host.clone(),
        config.port,
        verifier.clone(),
        config.expected_hostkey.clone(),
    );
    handler.agent_forwarding = config.ssh_agent_forwarding;
    let monitor = handler.monitor.clone();

    let limit = Duration::from_secs(config.timeout_secs.max(5));
    let mut handle = monitor
        .network_timeout(limit, client::connect_stream(ssh_cfg, stream, handler))
        .await
        .ok_or(CoreError::ConnectionLost(timeout_message))?
        .map_err(CoreError::from)?;

    if let Some(binding) = handle.agent_session_binding() {
        let _ = monitor.agent_binding.set(binding.clone());
    }

    authenticate(&mut handle, config, verifier.as_ref(), &monitor).await?;
    Ok(handle)
}

async fn connect_direct_ssh(
    config: &SessionConfig,
    verifier: Arc<dyn HostKeyVerifier>,
) -> CoreResult<SshConnection> {
    let timeout_secs = config.timeout_secs.max(5);
    let tcp_stream =
        connect_tcp_through_proxy(&config.proxy, &config.host, config.port, timeout_secs).await?;
    let handle = open_ssh_session(
        config,
        tcp_stream,
        verifier,
        format!("Connection timed out to {}:{}", config.host, config.port),
    )
    .await?;
    Ok(new_connection(config, handle, None))
}

fn new_connection(
    config: &SessionConfig,
    handle: Handle<RscpSshHandler>,
    tunnel_outer: Option<Box<SshConnection>>,
) -> SshConnection {
    SshConnection {
        handle,
        _tunnel_outer: tunnel_outer,
        shell: config
            .scp_shell
            .as_deref()
            .map(str::trim)
            .filter(|shell| !shell.is_empty())
            .map(str::to_string),
        agent_forwarding: config.ssh_agent_forwarding,
    }
}

pub async fn connect_ssh(
    config: &SessionConfig,
    verifier: Arc<dyn HostKeyVerifier>,
) -> CoreResult<SshConnection> {
    if let Some(tunnel) = config
        .ssh_tunnel
        .as_ref()
        .filter(|t| t.enabled && !t.host.is_empty())
    {
        let jump_port = if tunnel.port == 0 { 22 } else { tunnel.port };
        let outer_cfg = SessionConfig {
            name: format!("tunnel:{}", tunnel.host),
            protocol: Protocol::Sftp,
            host: tunnel.host.clone(),
            port: jump_port,
            username: tunnel.username.clone(),
            auth: tunnel.auth.clone(),
            keepalive_secs: config.keepalive_secs,
            timeout_secs: config.timeout_secs,
            proxy: config.proxy.clone(),
            ssh_tunnel: None,
            ..Default::default()
        };

        let outer = connect_direct_ssh(&outer_cfg, verifier.clone()).await?;
        let timeout_secs = config.timeout_secs.max(5);
        let tunnel_channel = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            outer.handle.channel_open_direct_tcpip(
                &config.host,
                u32::from(config.port),
                "127.0.0.1",
                0,
            ),
        )
        .await
        .map_err(|_| {
            CoreError::ConnectionLost(format!(
                "SSH tunnel channel open timed out to {}:{} via {}:{}",
                config.host, config.port, tunnel.host, jump_port
            ))
        })?
        .map_err(|e| {
            CoreError::ConnectionLost(format!(
                "SSH tunnel direct-tcpip to {}:{} via {}:{} failed: {e}",
                config.host, config.port, tunnel.host, jump_port
            ))
        })?;

        let inner_handle = open_ssh_session(
            config,
            tunnel_channel.into_stream(),
            verifier,
            format!(
                "Tunneled SSH handshake timed out to {}:{} via {}:{}",
                config.host, config.port, tunnel.host, jump_port
            ),
        )
        .await?;
        return Ok(new_connection(config, inner_handle, Some(Box::new(outer))));
    }

    connect_direct_ssh(config, verifier).await
}

pub(crate) fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

pub(crate) fn wrap_command_with_cwd(cwd: &str, command: &str) -> String {
    let trimmed = cwd.trim();
    if trimmed.is_empty() || trimmed == "." {
        command.to_string()
    } else {
        format!("cd {} || exit 1\n{}", shell_quote(trimmed), command)
    }
}

fn map_exec_error(err: russh::Error) -> CoreError {
    match err {
        russh::Error::ChannelOpenFailure(reason) => {
            CoreError::Protocol(format!("Open exec channel refused ({reason:?})"))
        }
        other => map_ssh_error("SSH exec failed", other),
    }
}

/// Runs a command with the login shell of the account.
pub async fn exec_ssh_command(
    handle: &Handle<RscpSshHandler>,
    command: &str,
) -> CoreResult<CommandOutput> {
    if handle.is_closed() {
        return Err(CoreError::ConnectionLost("SSH session is closed".into()));
    }
    let channel = handle.channel_open_session().await.map_err(map_exec_error)?;
    channel.exec(true, command).await.map_err(map_exec_error)?;
    let running = RemoteCommand {
        channel,
        preamble: None,
    };
    collect_output(handle, running, CancellationToken::new()).await
}

async fn collect_output(
    handle: &Handle<RscpSshHandler>,
    mut running: RemoteCommand,
    cancel: CancellationToken,
) -> CoreResult<CommandOutput> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = None;
    let mut got_close = false;

    loop {
        let maybe_msg = tokio::select! {
            _ = cancel.cancelled() => {
                let _ = running.eof().await;
                let _ = running.close().await;
                return Err(CoreError::Cancelled);
            }
            msg = running.wait() => msg,
        };
        let Some(msg) = maybe_msg else {
            break;
        };
        match msg {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, ext } => {
                if ext == 1 {
                    stderr.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExitStatus { exit_status } => {
                exit_code = Some(exit_status as i32);
            }
            ChannelMsg::Failure => {
                let _ = running.close().await;
                return Err(CoreError::UnsupportedCapability(
                    "SSH exec request rejected by server".into(),
                ));
            }
            ChannelMsg::Eof => {}
            ChannelMsg::Close => {
                got_close = true;
                break;
            }
            _ => {}
        }
    }

    if !got_close && exit_code.is_none() && handle.is_closed() {
        return Err(CoreError::ConnectionLost(
            "SSH transport disconnected during command execution".into(),
        ));
    }

    if !running.has_started() {
        return Err(CoreError::Protocol(shell_problem(&stderr)));
    }

    Ok(CommandOutput {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        exit_code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_command_with_cwd_quotes_path_and_preserves_command() {
        assert_eq!(wrap_command_with_cwd("", "ls -la"), "ls -la");
        assert_eq!(wrap_command_with_cwd(".", "ls -la"), "ls -la");
        assert_eq!(
            wrap_command_with_cwd("/home/gate'way", "ls -la # comment"),
            "cd '/home/gate'\\''way' || exit 1\nls -la # comment"
        );
    }

    #[test]
    fn hostkey_base64_is_case_sensitive_and_supports_winscp_and_lists() {
        let actual = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
        // Exact match & case-insensitive SHA256: prefix
        assert!(hostkey_matches(actual, "ssh-ed25519", actual));
        assert!(hostkey_matches(
            "sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
            "ssh-ed25519",
            actual
        ));
        // Base64 body differs only by case -> MUST reject!
        assert!(!hostkey_matches(
            "SHA256:47deqpj8hbsa+/timw+5jceuqerkm5nmpjwzg3hsufu",
            "ssh-ed25519",
            actual
        ));
        // WinSCP format with algorithm and key bits
        assert!(hostkey_matches(
            "ssh-ed25519 255 SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
            "ssh-ed25519",
            actual
        ));
        assert!(!hostkey_matches(
            "ssh-rsa 2048 SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
            "ssh-ed25519",
            actual
        ));
        // Semicolon-separated list
        assert!(hostkey_matches(
            "SHA256:wrongKey; ssh-ed25519 255 sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
            "ssh-ed25519",
            actual
        ));
    }

    #[test]
    fn legacy_algorithms_come_after_all_defaults() {
        let defaults = russh::Preferred::DEFAULT;
        let offered = &build_ssh_client_config(&SessionConfig::default()).preferred;
        assert!(offered.kex.starts_with(&defaults.kex));
        assert!(offered.cipher.starts_with(&defaults.cipher));
        assert!(offered.mac.starts_with(&defaults.mac));

        let ends_with = |names: Vec<&str>, legacy: &[&str]| names.ends_with(legacy);
        assert!(ends_with(
            offered.kex.iter().map(AsRef::as_ref).collect(),
            &["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"]
        ));
        assert!(ends_with(
            offered.cipher.iter().map(AsRef::as_ref).collect(),
            &["aes256-cbc", "aes192-cbc", "aes128-cbc"]
        ));
        assert!(ends_with(
            offered.mac.iter().map(AsRef::as_ref).collect(),
            &["hmac-sha1-etm@openssh.com", "hmac-sha1"]
        ));
    }

    #[tokio::test]
    async fn network_timeout_does_not_count_the_time_of_the_user() {
        let monitor = SessionMonitor::new();
        let limit = Duration::from_millis(100);

        let stalled = monitor.network_timeout(limit, std::future::pending::<()>());
        assert!(stalled.await.is_none());

        let slow_user = monitor.network_timeout(limit, async {
            let _waiting = monitor.wait_for_user();
            tokio::time::sleep(limit * 4).await;
        });
        assert!(slow_user.await.is_some());

        let stalled_after_answer = monitor.network_timeout(limit, async {
            drop(monitor.wait_for_user());
            std::future::pending::<()>().await;
        });
        assert!(stalled_after_answer.await.is_none());
    }

    #[test]
    fn ssh_compression_config_prefers_zlib_when_enabled() {
        let mut cfg = SessionConfig::default();
        let default_ssh = build_ssh_client_config(&cfg);
        assert_eq!(default_ssh.preferred.compression[0].as_ref(), "none");

        cfg.ssh_compression = true;
        let comp_ssh = build_ssh_client_config(&cfg);
        assert!(!comp_ssh.preferred.compression.is_empty());
        if russh::compression::Name::try_from("zlib@openssh.com").is_ok() {
            assert_eq!(
                comp_ssh.preferred.compression[0].as_ref(),
                "zlib@openssh.com"
            );
        }
    }
}
