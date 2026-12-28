use crate::auth::{authenticate, load_agent_identities};
use crate::link::{Link, MeteredStream, Sign, Silence};
use rscp_core::{
    connect_tcp_through_proxy, decode_name, encode_name, send_command_chunk, CommandChunk,
    CommandOutput, CoreError, CoreResult, HostKeyDecision, HostKeyInfo, HostKeyVerifier,
    PiecewiseUtf8, Protocol, SessionConfig,
};
use russh::client::{self, DisconnectReason, Handle};
use russh::keys::agent::AgentSessionBinding;
use russh::keys::{Algorithm, HashAlg, PublicKeyOrCertificate};
use russh::{
    cipher, kex, mac, AlgorithmKind, Channel, ChannelId, ChannelMsg, ChannelReadHalf,
    ChannelWriteHalf, Sig,
};
use std::borrow::Cow;
use std::future::{poll_fn, Future};
use std::io::ErrorKind;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_util::bytes::Bytes;
use tokio_util::sync::CancellationToken;

/// Algorithms of old servers that russh supports but does not offer by default. They are appended
/// after the defaults, so they are used only with servers that know nothing better.
const LEGACY_KEX: &[kex::Name] = &[kex::DH_G14_SHA1, kex::DH_G1_SHA1];
const LEGACY_CIPHERS: &[cipher::Name] =
    &[cipher::AES_256_CBC, cipher::AES_192_CBC, cipher::AES_128_CBC];
const LEGACY_MACS: &[mac::Name] = &[mac::HMAC_SHA1_ETM, mac::HMAC_SHA1];

/// How long a session may take to end after it was asked to.
const DISCONNECT_LIMIT: Duration = Duration::from_secs(5);
/// How long the server is given to close the channel of a command that has ended.
const CLOSE_LIMIT: Duration = Duration::from_secs(1);

/// Command that finds out whether there is a shell. Only one that knows the quotes of `sh`, which
/// other commands of this program need as well, prints [`SHELL_ANSWER`].
const SHELL_PROBE: &str = "echo RustSCP''-shell";
const SHELL_ANSWER: &str = "RustSCP-shell";
/// How long to wait for the answer. A shell can need some time to start.
#[cfg(not(test))]
const SHELL_PROBE_LIMIT: Duration = Duration::from_secs(20);
#[cfg(test)]
const SHELL_PROBE_LIMIT: Duration = Duration::from_secs(3);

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
    let has_prefix = s.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("SHA256:"));
    has_prefix.then(|| &s[7..])
}

/// Tells the types of the host keys that are already known for a host and port, named as in
/// [`HostKeyInfo::algorithm`]. A server that has several keys presents one of these, not a key that
/// nobody has seen yet. Asked again for every connection, also for that of an SSH tunnel.
#[derive(Clone)]
pub struct KnownKeyTypes(Arc<dyn Fn(&str, u16) -> Vec<String> + Send + Sync>);

impl KnownKeyTypes {
    pub fn new(lookup: impl Fn(&str, u16) -> Vec<String> + Send + Sync + 'static) -> Self {
        Self(Arc::new(lookup))
    }

    pub fn lookup(&self, host: &str, port: u16) -> Vec<String> {
        (self.0)(host, port)
    }
}

impl Default for KnownKeyTypes {
    fn default() -> Self {
        Self::new(|_, _| Vec::new())
    }
}

/// Type of the key that an algorithm uses: an RSA key can sign in several ways.
fn key_type(algorithm: &str) -> String {
    let algorithm = algorithm.trim().to_ascii_lowercase();
    match algorithm.as_str() {
        "rsa-sha2-256" | "rsa-sha2-512" => "ssh-rsa".into(),
        _ => algorithm,
    }
}

/// Host key algorithms in the order of preference: those of the expected keys, then those of the
/// other keys known for the server, then the rest.
fn host_key_order(expected_spec: Option<&str>, known_types: &[String]) -> Vec<Algorithm> {
    let expected: Vec<String> = expected_spec
        .unwrap_or_default()
        .split(';')
        .filter_map(|entry| entry.trim().split_once(char::is_whitespace))
        .map(|(algorithm, _)| key_type(algorithm))
        .collect();
    let known: Vec<String> = known_types.iter().map(|name| key_type(name)).collect();
    let mut order = russh::Preferred::DEFAULT.key.to_vec();
    order.sort_by_key(|algorithm| {
        let name = key_type(algorithm.as_str());
        (!expected.contains(&name), !known.contains(&name))
    });
    order
}

/// `true` when some expected fingerprint does not tell the type of its key.
fn expects_unnamed_type(expected_spec: &str) -> bool {
    expected_spec.split(';').map(str::trim).any(|entry| {
        !entry.is_empty()
            && !entry.contains(char::is_whitespace)
            && (strip_sha256_prefix(entry).is_some() || !entry.contains(':'))
    })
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
            if key_type(tokens[0]) != key_type(actual_algorithm) {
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
    /// Key of the server that is not the expected one.
    unexpected_key: OnceLock<HostKeyInfo>,
}

impl SessionMonitor {
    fn new() -> Self {
        Self {
            waiting_for_user: watch::Sender::new(false),
            disconnect_message: Mutex::new(None),
            agent_binding: OnceLock::new(),
            unexpected_key: OnceLock::new(),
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
    link: Arc<Link>,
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
            link: Link::new(Duration::MAX, None),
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

/// `keys` of one server, none of which is expected.
fn unexpected_keys_error(expected: &str, keys: &[HostKeyInfo]) -> CoreError {
    let presented: Vec<String> = keys
        .iter()
        .map(|key| format!("{} {}", key.algorithm, key.sha256_fingerprint))
        .collect();
    CoreError::HostKeyMismatch {
        host: keys[0].host.clone(),
        port: keys[0].port,
        reason: format!("Expected fingerprint {expected}, got {}", presented.join(", ")),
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
            let mismatch = unexpected_keys_error(expected, std::slice::from_ref(&info));
            let _ = self.monitor.unexpected_key.set(info);
            return Err(mismatch.into());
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
            let link = self.link.clone();
            tokio::spawn(async move {
                match load_agent_identities(monitor.agent_binding.get(), true).await {
                    Ok((agent, _)) => {
                        reply.accept().await;
                        let mut agent = agent.into_inner();
                        let mut server = channel.into_stream();
                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut server, &mut agent) => {}
                            () = link.ended() => {}
                        }
                    }
                    Err(problem) => tracing::debug!(problem, "SSH agent not forwarded"),
                }
            });
        }
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        _data: &[u8],
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.link.note_transfer();
        Ok(())
    }

    async fn extended_data(
        &mut self,
        _channel: ChannelId,
        _ext: u32,
        _data: &[u8],
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.link.note_transfer();
        Ok(())
    }

    async fn window_adjusted(
        &mut self,
        _channel: ChannelId,
        _new_size: u32,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.link.note_transfer();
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
    pub(crate) link: Arc<Link>,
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
    output: ChannelReadHalf,
    input: ChannelWriteHalf<client::Msg>,
    /// What the configured shell printed so far; `None` once the command itself runs.
    preamble: Option<Vec<u8>>,
    /// Output that came while input was sent.
    early_output: Vec<u8>,
    pub(crate) report: CommandReport,
}

/// A piece of what a command has printed.
enum Printed {
    Stdout(Bytes),
    Stderr(Vec<u8>),
}

/// What a command has told apart from its output.
#[derive(Default)]
pub(crate) struct CommandReport {
    pub(crate) stderr: Vec<u8>,
    pub(crate) exit_code: Option<i32>,
    /// The server refused to run the command.
    rejected: bool,
    /// The output is complete.
    eof: bool,
    /// The server has closed the channel.
    closed: bool,
    /// No more messages can be received.
    over: bool,
}

impl CommandReport {
    /// Takes in a message other than output, or `None` at the end of the session.
    fn note(&mut self, msg: Option<ChannelMsg>) {
        match msg {
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => self.stderr.extend_from_slice(&data),
            Some(ChannelMsg::ExitStatus { exit_status }) => {
                self.exit_code = Some(exit_status as i32);
            }
            Some(ChannelMsg::Failure) => {
                self.stderr.extend_from_slice(b"SSH exec request rejected by server");
                self.rejected = true;
                self.over = true;
            }
            Some(ChannelMsg::Eof) => self.eof = true,
            Some(ChannelMsg::Close) => {
                self.closed = true;
                self.over = true;
            }
            Some(_) => {}
            None => self.over = true,
        }
    }

    /// The command does not run any more. Some of its messages may still be on the way.
    pub(crate) fn has_ended(&self) -> bool {
        self.over || self.exit_code.is_some()
    }

    /// Nothing more follows. Some servers do not close the channel by themselves.
    fn is_complete(&self) -> bool {
        self.over || (self.eof && self.exit_code.is_some())
    }
}

/// Next message of the command, without the login messages of the shell.
async fn next_message(
    output: &mut ChannelReadHalf,
    preamble: &mut Option<Vec<u8>>,
) -> Option<ChannelMsg> {
    loop {
        let msg = output.wait().await?;
        let Some(printed) = preamble else {
            return Some(msg);
        };
        let ChannelMsg::Data { data } = msg else {
            return Some(msg);
        };
        printed.extend_from_slice(&data);
        let marker = COMMAND_STARTED.as_bytes();
        let Some(start) = printed.windows(marker.len()).position(|w| w == marker) else {
            if printed.len() > MAX_PREAMBLE {
                return None;
            }
            continue;
        };
        let after_marker = &printed[start + marker.len()..];
        if let Some(line_end) = after_marker.iter().position(|b| *b == b'\n') {
            let output = after_marker[line_end + 1..].to_vec();
            *preamble = None;
            return Some(ChannelMsg::Data {
                data: output.into(),
            });
        }
    }
}

impl RemoteCommand {
    fn new(channel: Channel<client::Msg>, preamble: Option<Vec<u8>>) -> Self {
        let (output, input) = channel.split();
        Self {
            output,
            input,
            preamble,
            early_output: Vec::new(),
            report: CommandReport::default(),
        }
    }

    /// Next part of the output; `None` when it is complete or the command cannot go on, see
    /// [`Self::report`].
    pub(crate) async fn next_output(&mut self) -> Option<Bytes> {
        if !self.early_output.is_empty() {
            return Some(std::mem::take(&mut self.early_output).into());
        }
        while !self.report.is_complete() {
            match next_message(&mut self.output, &mut self.preamble).await {
                Some(ChannelMsg::Data { data }) => return Some(data),
                other => self.report.note(other),
            }
        }
        None
    }

    /// Like [`Self::next_output`], but also for the error output, which does not pile up in the report
    /// then. It stays there if the command did not run.
    async fn next_printed(&mut self) -> Option<Printed> {
        loop {
            if !self.early_output.is_empty() {
                return Some(Printed::Stdout(std::mem::take(&mut self.early_output).into()));
            }
            if self.has_started() && !self.report.rejected && !self.report.stderr.is_empty() {
                return Some(Printed::Stderr(std::mem::take(&mut self.report.stderr)));
            }
            if self.report.is_complete() {
                return None;
            }
            match next_message(&mut self.output, &mut self.preamble).await {
                Some(ChannelMsg::Data { data }) => return Some(Printed::Stdout(data)),
                other => self.report.note(other),
            }
        }
    }

    /// Ends the command when its result is not wanted any more. A server that does not support
    /// signals lets it run until it prints something.
    fn abandon(self) {
        // Not waited for, the session can be busy sending.
        tokio::spawn(async move {
            let _ = self.input.signal(Sig::TERM).await;
            let _ = self.input.eof().await;
            let _ = self.input.close().await;
        });
    }

    /// Waits until the command may be given its standard input. A shell can read ahead, so input
    /// sent right after the command line could be taken for further command lines.
    pub(crate) async fn ready_for_input(&mut self) {
        while self.preamble.is_some() && !self.report.has_ended() {
            let msg = next_message(&mut self.output, &mut self.preamble).await;
            self.report.note(msg);
        }
    }

    /// `false` when the configured shell ended without running the command.
    pub(crate) fn has_started(&self) -> bool {
        self.preamble.is_none()
    }

    /// Sends input and listens meanwhile: a command that has failed does not take in any more input,
    /// so that the rest could wait for ever. Returns `false` when the command has ended.
    pub(crate) async fn send(&mut self, data: &[u8]) -> Result<bool, russh::Error> {
        let sending = self.input.data(data);
        tokio::pin!(sending);
        loop {
            tokio::select! {
                sent = &mut sending => return sent.map(|()| true),
                msg = next_message(&mut self.output, &mut self.preamble) => match msg {
                    Some(ChannelMsg::Data { data }) => self.early_output.extend_from_slice(&data),
                    other => {
                        self.report.note(other);
                        if self.report.has_ended() {
                            return Ok(false);
                        }
                    }
                },
            }
        }
    }

    /// Waits until the command does not run any more.
    pub(crate) async fn ended(&mut self) {
        while !self.report.has_ended() {
            let msg = next_message(&mut self.output, &mut self.preamble).await;
            self.report.note(msg);
        }
    }

    /// Ends the input and takes in everything that the command still tells.
    pub(crate) async fn finish(&mut self) -> Result<(), russh::Error> {
        self.input.eof().await?;
        while self.next_output().await.is_some() {}
        Ok(())
    }

    /// Closes the channel. The server normally does that after the end of the command and is given a
    /// moment for it, because it can limit the number of open channels.
    pub(crate) async fn close(&mut self) {
        if self.report.is_complete() {
            let closed = async {
                while !self.report.over {
                    let msg = self.output.wait().await;
                    self.report.note(msg);
                }
            };
            let _ = tokio::time::timeout(CLOSE_LIMIT, closed).await;
        }
        if !self.report.closed {
            let _ = self.input.close().await;
            self.report.closed = true;
            self.report.over = true;
        }
    }

    /// The session has ended before the command, whose output can be incomplete.
    pub(crate) fn is_cut_short(&self, handle: &Handle<RscpSshHandler>) -> bool {
        let report = &self.report;
        let complete = report.closed || (report.eof && report.exit_code.is_some());
        report.over && !complete && handle.is_closed()
    }
}

/// What the configured shell is given to run a command.
pub(crate) fn shell_input(command: &str, needs_input: bool) -> String {
    // The shell must not run the input of a command that has failed and does not read it.
    let end = if needs_input { "; exit" } else { "" };
    format!("echo '{COMMAND_STARTED}'\n{command}{end}\n")
}

pub(crate) fn shell_problem(stderr: &[u8]) -> String {
    format!(
        "The configured remote shell did not run the command: {}",
        decode_name(stderr).trim()
    )
}

/// Kind of an error that the server has described.
pub(crate) fn refusal_kind(text: &str) -> ErrorKind {
    let text = text.to_ascii_lowercase();
    let is = |part: &str| text.contains(part);
    if is("permission denied") || is("not permitted") || is("read-only file system") {
        ErrorKind::PermissionDenied
    } else if is("no space left") || is("disk full") {
        ErrorKind::StorageFull
    } else if is("quota exceeded") {
        ErrorKind::QuotaExceeded
    } else if is("no such file") {
        ErrorKind::NotFound
    } else {
        ErrorKind::Other
    }
}

/// Waits for something only the server can bring about, and gives the connection up when nothing at
/// all arrives any more. A command may need long without a word, so the server is asked now and then
/// whether it is still there.
async fn while_alive<F: Future>(
    handle: &Handle<RscpSshHandler>,
    link: &Link,
    operation: F,
) -> CoreResult<F::Output> {
    let begun = Instant::now();
    let asking = async {
        loop {
            let ask_at = link.last(Sign::Any).max(begun) + link.limit() / 2;
            if Instant::now() < ask_at {
                tokio::time::sleep_until(ask_at).await;
            } else {
                let _ = handle.send_keepalive(true).await;
                tokio::time::sleep(link.limit() / 2).await;
            }
        }
    };
    tokio::select! {
        biased;
        output = operation => Ok(output),
        () = silence(link, Sign::Any) => Err(link.error()),
        () = asking => Err(link.error()),
    }
}

/// Ends when the server has been silent for too long, and gives the connection up.
async fn silence(link: &Link, sign: Sign) {
    let mut silence = Silence::new(sign);
    silence.set_waiting(true);
    poll_fn(|cx| silence.poll_lost(cx, link)).await;
    link.give_up();
}

impl SshConnection {
    pub(crate) async fn while_alive<F: Future>(&self, operation: F) -> CoreResult<F::Output> {
        while_alive(&self.handle, &self.link, operation).await
    }

    /// Like [`Self::while_alive`] for sending data: the server has to take in some of it.
    pub(crate) async fn while_moving<F: Future>(&self, operation: F) -> CoreResult<F::Output> {
        tokio::select! {
            biased;
            output = operation => Ok(output),
            () = silence(&self.link, Sign::Transfer) => Err(self.link.error()),
        }
    }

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
            channel.exec(true, encode_name(command).into_owned()).await?;
            return Ok(RemoteCommand::new(channel, None));
        };
        channel.exec(true, shell.as_str()).await?;
        let script = shell_input(command, needs_input);
        let mut running = RemoteCommand::new(channel, Some(Vec::new()));
        if running.send(&encode_name(&script)).await? && !needs_input {
            running.input.eof().await?;
        }
        Ok(running)
    }

    pub(crate) async fn exec(&self, command: &str) -> CoreResult<CommandOutput> {
        self.exec_cancellable(command, CancellationToken::new()).await
    }

    pub(crate) async fn exec_cancellable(
        &self,
        command: &str,
        cancel: CancellationToken,
    ) -> CoreResult<CommandOutput> {
        let running = self.start_cancellable(command, &cancel).await?;
        collect_output(&self.handle, Some(&self.link), running, cancel).await
    }

    /// Whether commands are run at all. A server only for SFTP can accept any command and start its
    /// SFTP server instead, as OpenSSH does with `ForceCommand internal-sftp`. That one waits for
    /// requests for ever, while the connection is all right. Fails if nothing was found out.
    pub(crate) async fn has_shell(&self) -> CoreResult<bool> {
        let cancel = CancellationToken::new();
        let mut probing = Box::pin(async {
            // May fail only because there are too many channels at the moment.
            let running = self.start_cancellable(SHELL_PROBE, &cancel).await?;
            if self.shell.is_none() {
                // An SFTP server ends at once then. The configured shell has got it already.
                let _ = self.while_alive(running.input.eof()).await?;
            }
            let (handle, link) = (&self.handle, Some(&*self.link));
            match collect_output(handle, link, running, cancel.clone()).await {
                Ok(output) => Ok(output.stdout.contains(SHELL_ANSWER)),
                Err(lost @ CoreError::ConnectionLost(_)) => Err(lost),
                Err(_) => Ok(false),
            }
        });
        let probed = tokio::select! {
            biased;
            probed = &mut probing => probed,
            () = tokio::time::sleep(SHELL_PROBE_LIMIT) => {
                cancel.cancel();
                probing.await
            }
        };
        match probed {
            Err(CoreError::Cancelled) => Ok(false),
            probed => probed,
        }
    }

    /// See [`rscp_core::RemoteFileSystem::exec_streaming`].
    pub(crate) async fn exec_streaming(
        &self,
        command: &str,
        cancel: CancellationToken,
        output: mpsc::Sender<CommandChunk>,
    ) -> CoreResult<CommandOutput> {
        let running = Box::pin(self.start_cancellable(command, &cancel)).await?;
        Box::pin(stream_output(&self.handle, &self.link, running, cancel, output)).await
    }

    async fn start_cancellable(
        &self,
        command: &str,
        cancel: &CancellationToken,
    ) -> CoreResult<RemoteCommand> {
        if self.handle.is_closed() {
            return Err(self.link.error());
        }
        tokio::select! {
            // First, because a command that has been started has to be told to end.
            biased;
            started = self.while_alive(self.start(command, false)) => started?.map_err(map_exec_error),
            () = cancel.cancelled() => Err(CoreError::Cancelled),
        }
    }

    pub async fn disconnect(&self) -> CoreResult<()> {
        let mut cur = Some(self);
        while let Some(connection) = cur {
            // The session cannot say goodbye while it waits for a server that takes in no data.
            let link = connection.link.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(DISCONNECT_LIMIT, link.ended()).await;
                link.cut();
            });
            let _ = connection
                .handle
                .disconnect(russh::Disconnect::ByApplication, "closed", "en")
                .await;
            cur = connection._tunnel_outer.as_deref();
        }
        Ok(())
    }
}

fn build_ssh_client_config(config: &SessionConfig) -> client::Config {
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
    // No inactivity_timeout: a paused transfer is no reason to end the session. Whoever waits for the
    // server finds out that the connection is lost, see `Link`.
    ssh_cfg
}

/// SSH handshake and login over the stream that `open_stream` establishes.
async fn open_ssh_session<S, F, Fut>(
    config: &SessionConfig,
    known_keys: &KnownKeyTypes,
    verifier: Arc<dyn HostKeyVerifier>,
    outer: Option<&Arc<Link>>,
    timeout_message: String,
    open_stream: F,
) -> CoreResult<(Handle<RscpSshHandler>, Arc<Link>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn() -> Fut,
    Fut: Future<Output = CoreResult<S>>,
{
    let limit = Duration::from_secs(config.timeout_secs.max(5));
    // Without a configured time, the shortest one that SFTP has always waited.
    let silence_limit = Duration::from_secs(match config.timeout_secs {
        0 => 15,
        secs => secs,
    });
    let expected = config.expected_hostkey.as_deref();
    let known_types = known_keys.lookup(&config.host, config.port);
    let mut key_order = host_key_order(expected, &known_types);
    let mut unexpected_keys = Vec::new();

    let (mut handle, link, monitor, unfinished) = loop {
        let stream = open_stream().await?;
        let mut ssh_cfg = build_ssh_client_config(config);
        ssh_cfg.preferred.key = Cow::Owned(key_order.clone());
        let link = Link::new(silence_limit, outer.cloned());
        let unfinished = link.cut_on_drop();
        let mut handler = RscpSshHandler::new(
            config.host.clone(),
            config.port,
            verifier.clone(),
            config.expected_hostkey.clone(),
        );
        handler.agent_forwarding = config.ssh_agent_forwarding;
        handler.link = link.clone();
        let monitor = handler.monitor.clone();

        let stream = MeteredStream::new(stream, link.clone());
        let connected = monitor
            .network_timeout(limit, client::connect_stream(Arc::new(ssh_cfg), stream, handler))
            .await
            .ok_or_else(|| CoreError::ConnectionLost(timeout_message.clone()))?;
        let error = match connected {
            Ok(handle) => break (handle, link, monitor, unfinished),
            Err(error) => error,
        };

        // A fingerprint without the type of its key can be that of another key of the same server,
        // which presents only one per connection.
        let Some(expected) = expected.filter(|spec| expects_unnamed_type(spec)) else {
            return Err(error.into());
        };
        if let Some(key) = monitor.unexpected_key.get() {
            let refused_type = key_type(&key.algorithm);
            let offered = key_order.len();
            key_order.retain(|algorithm| key_type(algorithm.as_str()) != refused_type);
            unexpected_keys.push(key.clone());
            if !key_order.is_empty() && key_order.len() < offered {
                continue;
            }
        } else if unexpected_keys.is_empty() || !is_without_common_key(&error) {
            return Err(error.into());
        }
        return Err(unexpected_keys_error(expected, &unexpected_keys));
    };

    if let Some(binding) = handle.agent_session_binding() {
        let _ = monitor.agent_binding.set(binding.clone());
    }

    tracing::debug!(host = %config.host, port = config.port, "The SSH server is connected");
    authenticate(&mut handle, config, verifier.as_ref(), &monitor).await?;
    tracing::debug!(user = %config.username, "Logged in to the SSH server");
    unfinished.disarm();
    Ok((handle, link))
}

fn is_without_common_key(error: &SshHandlerError) -> bool {
    matches!(
        error,
        SshHandlerError::Ssh(russh::Error::NoCommonAlgo {
            kind: AlgorithmKind::Key,
            ..
        })
    )
}

async fn connect_direct_ssh(
    config: &SessionConfig,
    known_keys: &KnownKeyTypes,
    verifier: Arc<dyn HostKeyVerifier>,
) -> CoreResult<SshConnection> {
    let timeout_secs = config.timeout_secs.max(5);
    let session = open_ssh_session(
        config,
        known_keys,
        verifier,
        None,
        format!("Connection timed out to {}:{}", config.host, config.port),
        || connect_tcp_through_proxy(&config.proxy, &config.host, config.port, timeout_secs),
    )
    .await?;
    Ok(new_connection(config, session, None))
}

fn new_connection(
    config: &SessionConfig,
    (handle, link): (Handle<RscpSshHandler>, Arc<Link>),
    tunnel_outer: Option<Box<SshConnection>>,
) -> SshConnection {
    SshConnection {
        handle,
        link,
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
    connect_ssh_with_known_keys(config, verifier, &KnownKeyTypes::default()).await
}

/// Like [`connect_ssh`], but asks the server for the types of keys that are already known.
pub async fn connect_ssh_with_known_keys(
    config: &SessionConfig,
    verifier: Arc<dyn HostKeyVerifier>,
    known_keys: &KnownKeyTypes,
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

        let outer = connect_direct_ssh(&outer_cfg, known_keys, verifier.clone()).await?;
        let timeout_secs = config.timeout_secs.max(5);
        let open_channel = || async {
            let channel = tokio::time::timeout(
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
            Ok(channel.into_stream())
        };

        let session = open_ssh_session(
            config,
            known_keys,
            verifier,
            Some(&outer.link),
            format!(
                "Tunneled SSH handshake timed out to {}:{} via {}:{}",
                config.host, config.port, tunnel.host, jump_port
            ),
            open_channel,
        )
        .await?;
        return Ok(new_connection(config, session, Some(Box::new(outer))));
    }

    connect_direct_ssh(config, known_keys, verifier).await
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
    channel
        .exec(true, encode_name(command).into_owned())
        .await
        .map_err(map_exec_error)?;
    let running = RemoteCommand::new(channel, None);
    collect_output(handle, None, running, CancellationToken::new()).await
}

async fn collect_output(
    handle: &Handle<RscpSshHandler>,
    link: Option<&Link>,
    mut running: RemoteCommand,
    cancel: CancellationToken,
) -> CoreResult<CommandOutput> {
    let mut stdout = Vec::new();
    loop {
        let next = async {
            match link {
                Some(link) => while_alive(handle, link, running.next_output()).await,
                None => Ok(running.next_output().await),
            }
        };
        let output = tokio::select! {
            _ = cancel.cancelled() => {
                running.abandon();
                return Err(CoreError::Cancelled);
            }
            output = next => output?,
        };
        match output {
            Some(data) => stdout.extend_from_slice(&data),
            None => break,
        }
    }
    end_command(handle, link, &mut running).await?;

    Ok(CommandOutput {
        stdout: decode_name(&stdout),
        stderr: decode_name(&running.report.stderr),
        exit_code: running.report.exit_code,
    })
}

/// Passes on what the command prints. However long it prints nothing, it goes on while the server
/// answers.
async fn stream_output(
    handle: &Handle<RscpSshHandler>,
    link: &Link,
    mut running: RemoteCommand,
    cancel: CancellationToken,
    output: mpsc::Sender<CommandChunk>,
) -> CoreResult<CommandOutput> {
    let (mut stdout, mut stderr) = (PiecewiseUtf8::default(), PiecewiseUtf8::default());
    loop {
        let printed = tokio::select! {
            _ = cancel.cancelled() => {
                running.abandon();
                return Err(CoreError::Cancelled);
            }
            printed = while_alive(handle, link, running.next_printed()) => printed?,
        };
        let chunk = match printed {
            Some(Printed::Stdout(data)) => CommandChunk::Stdout(stdout.decode(&data)),
            Some(Printed::Stderr(data)) => CommandChunk::Stderr(stderr.decode(&data)),
            None => break,
        };
        // While the receiver is behind, the server is not waited for.
        if let Err(cancelled) = send_command_chunk(&output, chunk, &cancel).await {
            running.abandon();
            return Err(cancelled);
        }
    }
    // Whatever becomes of these, the command has ended.
    let _ = send_command_chunk(&output, CommandChunk::Stdout(stdout.finish()), &cancel).await;
    let _ = send_command_chunk(&output, CommandChunk::Stderr(stderr.finish()), &cancel).await;
    end_command(handle, Some(link), &mut running).await?;

    Ok(CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: running.report.exit_code,
    })
}

/// Closes the channel after the output has ended. Fails if the command did not run to its end.
async fn end_command(
    handle: &Handle<RscpSshHandler>,
    link: Option<&Link>,
    running: &mut RemoteCommand,
) -> CoreResult<()> {
    if running.is_cut_short(handle) {
        let lost = CoreError::ConnectionLost(
            "SSH transport disconnected during command execution".into(),
        );
        return Err(link.map_or(lost, Link::error));
    }
    running.close().await;
    if running.report.rejected {
        return Err(CoreError::UnsupportedCapability(
            "SSH exec request rejected by server".into(),
        ));
    }
    if !running.has_started() {
        return Err(CoreError::Protocol(shell_problem(&running.report.stderr)));
    }
    Ok(())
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
        // A character across the seventh byte
        assert!(!hostkey_matches("SHA256\u{1b0};ssh-ed25519 ng\u{1b0}\u{1edd}i", "ssh-ed25519", actual));
        // Semicolon-separated list
        assert!(hostkey_matches(
            "SHA256:wrongKey; ssh-ed25519 255 sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
            "ssh-ed25519",
            actual
        ));
    }

    #[test]
    fn host_keys_that_are_expected_or_known_come_first() {
        let order = |expected: &str, known: &[&str]| -> Vec<String> {
            let known: Vec<String> = known.iter().map(|name| name.to_string()).collect();
            let expected = Some(expected).filter(|spec| !spec.is_empty());
            let order = host_key_order(expected, &known);
            assert_eq!(order.len(), russh::Preferred::DEFAULT.key.len());
            order.iter().map(|algorithm| algorithm.as_str().to_string()).collect()
        };
        let default = order("", &[]);
        assert_eq!(default[0], "ssh-ed25519");
        let rsa_first = order("", &["ssh-rsa"]);
        assert_eq!(rsa_first[..4], ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-ed25519"]);
        for expected in ["ssh-rsa 2048 SHA256:a", "RSA-SHA2-256 SHA256:a", " ;ssh-rsa SHA256:a; "] {
            assert_eq!(order(expected, &[]), rsa_first, "{expected}");
        }
        let both = order("ssh-rsa SHA256:a", &["ecdsa-sha2-nistp384", "ssh-ed25519"]);
        assert_eq!(both[2..5], ["ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp384"]);
        for unknown in ["SHA256:a", "a", "ssh-dss 1024 SHA256:a", "0a:1b:2c"] {
            assert_eq!(order(unknown, &["ssh-dss"]), default, "{unknown}");
        }

        for unnamed in ["SHA256:a", "sha256:a", "YWJj=", "ssh-rsa SHA256:a;SHA256:b"] {
            assert!(expects_unnamed_type(unnamed), "{unnamed}");
        }
        // An MD5 fingerprint is not supported and never matches.
        for named in ["ssh-rsa 2048 SHA256:a", "", " ; ", "0a:1b:2c"] {
            assert!(!expects_unnamed_type(named), "{named}");
        }
    }

    #[test]
    fn server_text_tells_the_kind_of_the_error() {
        for (text, kind) in [
            ("sh: can't create /x: Permission denied", ErrorKind::PermissionDenied),
            ("cat: write error: No space left on device", ErrorKind::StorageFull),
            ("cat: write error: Disk quota exceeded", ErrorKind::QuotaExceeded),
            ("cat: /x: No such file or directory", ErrorKind::NotFound),
            ("Connection reset by peer", ErrorKind::Other),
            ("", ErrorKind::Other),
        ] {
            assert_eq!(refusal_kind(text), kind, "{text}");
        }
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
