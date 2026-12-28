mod clock;
pub mod parser;
mod socket;
#[cfg(test)]
mod transfer_tests;

use async_trait::async_trait;
use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, Utc};
use clock::{Precision, ServerClock};
use parser::{parse_list_line, parse_mlsd_line, parse_mlst_line, Listed, ListingLine};
use rscp_core::local::safe_rename::{rename_in_steps, RenameSteps};
use rscp_core::{
    connect_tcp_through_proxy, decode_name, encode_name, join_remote_path, normalize_remote_path,
    parent_remote_path, server_identity, AuthMethod, CertificatePins, CoreError, CoreResult,
    EntryKind, FsCapabilities, Protocol, ProxyConfig, RemoteEntry, RemoteFileSystem, SessionConfig,
};
use socket::{Connector, Failure, Link, MaxTls, Socket, Trust};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};
use suppaftp::tokio::{ImplAsyncFtpStream, TransferStream};
use suppaftp::types::{FileType, Response};
use suppaftp::{Encoding, FtpError, Mode, Status};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, MutexGuard, Notify};
use tokio_util::sync::{CancellationToken, DropGuard};

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// `false` for addresses that cannot be reached from another network, such as the internal address
/// a server behind NAT puts into its PASV reply.
fn is_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let shared_nat = a == 100 && (64..128).contains(&b);
            !(a == 0
                || v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || shared_nat)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let unique_local = first & 0xfe00 == 0xfc00;
            let link_local = first & 0xffc0 == 0xfe80;
            !(v6.is_loopback() || v6.is_unspecified() || unique_local || link_local)
        }
    }
}

/// Host to open a passive data connection to.
///
/// `advertised` comes from the server (PASV) or is the peer of the control connection (EPSV).
/// With a proxy that peer is the proxy itself, so the FTP server is only known by `proxied_host`,
/// the configured host name.
fn passive_data_host(
    advertised: IpAddr,
    control_peer: IpAddr,
    proxied_host: Option<&str>,
) -> String {
    match proxied_host {
        Some(host) if advertised == control_peer || !is_routable(advertised) => host.to_string(),
        None if !is_routable(advertised) => control_peer.to_string(),
        _ => advertised.to_string(),
    }
}

/// Opens passive data connections the same way as the control connection: through the proxy.
async fn connect_passive_data(
    proxy: ProxyConfig,
    host: String,
    control_peer: IpAddr,
    advertised: SocketAddr,
    timeout_secs: u64,
) -> Result<TcpStream, FtpError> {
    let proxied_host = (!matches!(proxy, ProxyConfig::None)).then_some(host.as_str());
    let data_host = passive_data_host(advertised.ip(), control_peer, proxied_host);
    if data_host != advertised.ip().to_string() {
        tracing::debug!(
            advertised = %advertised,
            used = %data_host,
            "FTP server sent an unusable passive address; using the server address instead"
        );
    }
    connect_tcp_through_proxy(&proxy, &data_host, advertised.port(), timeout_secs)
        .await
        .map_err(|e| {
            FtpError::ConnectionError(match e {
                CoreError::Io(io) => io,
                CoreError::ConnectionLost(reason) => std::io::Error::other(reason),
                other => std::io::Error::other(other.to_string()),
            })
        })
}

fn map_login_err(err: FtpError) -> CoreError {
    match map_ftp_err(err) {
        CoreError::Protocol(reason) => CoreError::AuthFailed(reason),
        other => other,
    }
}

/// Keeps the bytes of names that are not UTF-8.
#[derive(Debug)]
struct NameEncoding;

impl Encoding for NameEncoding {
    fn decode(&self, bytes: &[u8]) -> String {
        decode_name(bytes)
    }

    fn encode(&self, text: &str) -> std::io::Result<Vec<u8>> {
        Ok(encode_name(text).into_owned())
    }
}

/// Optional commands announced in the reply to `FEAT`.
#[derive(Debug, Clone, Copy, Default)]
struct Features {
    mlsd: bool,
    mdtm: bool,
    mfmt: bool,
    utf8: bool,
    clnt: bool,
}

impl Features {
    fn parse(reply: &str) -> Self {
        let mut features = Self::default();
        for line in reply.lines() {
            let name = line.split_whitespace().next().unwrap_or("");
            match name.to_ascii_uppercase().as_str() {
                // MLST stands for both commands.
                "MLSD" | "MLST" => features.mlsd = true,
                "MDTM" => features.mdtm = true,
                "MFMT" => features.mfmt = true,
                "UTF8" => features.utf8 = true,
                "CLNT" => features.clnt = true,
                _ => {}
            }
        }
        features
    }

    async fn query(ftp: &mut Connection) -> CoreResult<Self> {
        // `feat()` waits forever for the rest of a one-line reply. Expecting another code makes
        // suppaftp read the whole reply and hand it over as an unexpected one.
        match ftp.custom_command("FEAT", &[Status::CommandOk]).await {
            Err(FtpError::UnexpectedResponse(reply)) if reply.status == Status::System => {
                Ok(Self::parse(&String::from_utf8_lossy(&reply.body)))
            }
            Err(e @ FtpError::ConnectionError(_)) => Err(map_ftp_err(e)),
            _ => Ok(Self {
                // Old servers without FEAT usually know this command.
                mdtm: true,
                ..Self::default()
            }),
        }
    }
}

/// What previous listings have shown about the server.
#[derive(Debug, Default)]
struct ListingState {
    mlsd: bool,
    /// Whether `LIST -a` works; `None` until a listing has shown it.
    list_all: Option<bool>,
    /// The server lists "." and "..", so a listing without any line is a failed one.
    lists_dots: bool,
    /// The server has refused the last listing, for whatever reason.
    refused: bool,
    clock: Option<ServerClock>,
}

type FtpStream = ImplAsyncFtpStream<Socket>;
type Transfer = TransferStream<Socket>;

/// How long to wait for the reply after a transfer was stopped or has failed.
const ABORT_LIMIT: Duration = Duration::from_secs(10);
/// The same for the second reply to `ABOR`, which not every server sends.
const SECOND_REPLY_LIMIT: Duration = Duration::from_secs(5);
const CLOSE_LIMIT: Duration = Duration::from_secs(3);

const NO_ANSWER: &str = "the FTP server does not respond";

/// How long the server may take to confirm an upload. Some scan or copy the file first.
fn confirmation_limit(reply_timeout: Duration, size: u64) -> Duration {
    const MAX_EXTRA_SECS: u64 = 30 * 60;
    let mebibytes = size >> 20;
    reply_timeout.saturating_add(Duration::from_secs(mebibytes.min(MAX_EXTRA_SECS)))
}

enum DataCommand<'a> {
    List(&'a str),
    Read(&'a str, u64),
    Write(&'a str, u64),
}

/// The control connection. All commands go through it and get the time limit `reply_timeout`,
/// which starts again with every byte. Without a reply in time the connection is closed, because a
/// late reply would be taken for the one to the next command, and a file that exists would seem to
/// be missing.
struct Connection {
    /// `Err` tells why the connection was given up.
    ftp: Result<FtpStream, String>,
    link: Arc<Link>,
    reply_timeout: Duration,
    /// The server opens the data connections.
    active_mode: bool,
}

/// Runs a command of suppaftp, for which the stream is taken out of the connection.
macro_rules! command {
    ($connection:expr, $limit:expr, |$ftp:ident| $command:expr) => {{
        let mut $ftp = $connection.take()?;
        let reply = $connection.link.unless_idle($limit, $command).await;
        $connection.settle($ftp, reply)
    }};
}

impl Connection {
    fn check(&self) -> CoreResult<()> {
        match &self.ftp {
            Err(reason) => Err(CoreError::ConnectionLost(reason.clone())),
            Ok(_) => Ok(()),
        }
    }

    fn take(&mut self) -> Result<FtpStream, FtpError> {
        // Remains when the caller stops waiting, which closes the connection.
        let interrupted = Err("an FTP command was interrupted".to_string());
        std::mem::replace(&mut self.ftp, interrupted).map_err(|reason| {
            self.ftp = Err(reason.clone());
            FtpError::ConnectionError(std::io::Error::other(reason))
        })
    }

    /// Puts the stream back, unless the reply is missing (`None`) or announces the end.
    fn settle<T>(
        &mut self,
        ftp: FtpStream,
        reply: Option<Result<T, FtpError>>,
    ) -> Result<T, FtpError> {
        let mut reply = reply.unwrap_or_else(|| Err(no_answer()));
        if let Err(FtpError::UnexpectedResponse(refusal)) = &mut reply {
            // suppaftp shows no text at all if the reply repeats a name that is not UTF-8.
            refusal.body = decode_name(&refusal.body).into_bytes();
            self.link.explain_refusal(refusal);
        }
        self.ftp = match &reply {
            Err(FtpError::ConnectionError(io)) if !is_unsendable(io) => Err(io.to_string()),
            Err(FtpError::UnexpectedResponse(reply)) if reply.status == Status::NotAvailable => {
                Err(reply.to_string())
            }
            _ => Ok(ftp),
        };
        reply
    }

    fn give_up(&mut self) -> FtpError {
        self.ftp = Err(NO_ANSWER.into());
        no_answer()
    }

    async fn login(&mut self, user: &str, password: &str) -> Result<(), FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.login(user, password))
    }

    async fn transfer_type(&mut self, file_type: FileType) -> Result<(), FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.transfer_type(file_type))
    }

    async fn mlst(&mut self, path: &str) -> Result<String, FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.mlst(Some(path)))
    }

    async fn size(&mut self, path: &str) -> Result<usize, FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.size(path))
    }

    async fn rm(&mut self, path: &str) -> Result<(), FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.rm(path))
    }

    async fn mkdir(&mut self, path: &str) -> Result<(), FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.mkdir(path))
    }

    async fn rmdir(&mut self, path: &str) -> Result<(), FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.rmdir(path))
    }

    async fn rename(&mut self, from: &str, to: &str) -> Result<(), FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.rename(from, to))
    }

    async fn site(&mut self, command: &str) -> Result<Response, FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.site(command))
    }

    async fn custom_command(
        &mut self,
        command: &str,
        expected: &[Status],
    ) -> Result<Response, FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.custom_command(command, expected))
    }

    async fn cwd(&mut self, path: &str) -> Result<(), FtpError> {
        match command!(self, self.reply_timeout, |ftp| ftp.cwd(path)) {
            // Another success does not belong to this command: the replies are out of step.
            Err(FtpError::UnexpectedResponse(reply))
                if (100..400).contains(&reply.status.code())
                    && reply.status != Status::CommandNotImplemented =>
            {
                let reason = format!("unexpected FTP reply: {reply}");
                self.ftp = Err(reason.clone());
                Err(FtpError::ConnectionError(std::io::Error::other(reason)))
            }
            reply => reply,
        }
    }

    async fn pwd(&mut self) -> Result<String, FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.pwd())
    }

    /// Where a new session is; `/` if the server does not tell it.
    async fn working_directory(&mut self) -> CoreResult<String> {
        let pwd = self.pwd().await;
        self.check()?;
        Ok(normalize_remote_path(pwd.as_deref().unwrap_or("/")))
    }

    async fn noop(&mut self) -> Result<(), FtpError> {
        let limit = self.reply_timeout.min(Duration::from_secs(10));
        command!(self, limit, |ftp| ftp.noop())
    }

    async fn quit(&mut self) -> Result<(), FtpError> {
        command!(self, self.reply_timeout, |ftp| ftp.quit())
    }

    /// Asks for encrypted data connections after an implicit TLS handshake, as the original does.
    async fn protect_data(&mut self) -> Result<(), FtpError> {
        for command in ["PBSZ 0", "PROT P"] {
            match self.custom_command(command, &[Status::CommandOk]).await {
                Ok(_) => {}
                // Some servers refuse it, although they encrypt the data in this mode anyway.
                Err(FtpError::UnexpectedResponse(reply))
                    if reply.status != Status::NotAvailable =>
                {
                    tracing::warn!(%command, %reply, "The FTPS server refused a command");
                    if command == "PROT P" {
                        self.link.set_protection_refusal(reply.to_string());
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Has to come before an upload. A server that does not encrypt data connections would store the
    /// TLS handshake in place of a file that may exist, but a listing shows it without any harm.
    async fn check_protection(&mut self) -> Result<(), FtpError> {
        let Some(refusal) = self.link.protection_refusal() else {
            return Ok(());
        };
        match self.read_lines("LIST").await {
            Err(FtpError::UnexpectedResponse(reply)) if reply.status != Status::NotAvailable => {
                Err(unprotected(&refusal, reply))
            }
            result => result.map(|_| ()),
        }
    }

    /// Requests a transfer and opens its data connection.
    async fn open_data(&mut self, command: DataCommand<'_>) -> Result<Transfer, FtpError> {
        const OPENED: &[Status] = &[Status::AboutToSend, Status::AlreadyOpen];
        if let DataCommand::Read(path, _) | DataCommand::Write(path, _) = &command {
            // Refused by suppaftp as well, but only after `REST`.
            if path.contains(['\r', '\n']) {
                return Err(FtpError::ConnectionError(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "the path contains a line break",
                )));
            }
        }
        let mut ftp = self.take()?;
        self.link.take_failure();
        let opening = async {
            match command {
                DataCommand::List(command) => {
                    let opened = ftp.custom_data_command(command, OPENED).await;
                    opened.map(|(_, data)| data)
                }
                DataCommand::Read(path, offset) => {
                    ftp.resume_transfer(offset as usize).await?;
                    ftp.retr_as_stream(path).await
                }
                DataCommand::Write(path, offset) => {
                    ftp.resume_transfer(offset as usize).await?;
                    ftp.put_with_stream(path).await
                }
            }
        };
        // Opening the TCP connection has the same limit and a better message.
        let limit = self.reply_timeout.saturating_add(Duration::from_secs(1));
        let opened = self.link.unless_idle(limit, opening).await;
        match (opened, self.link.take_failure()) {
            (Some(Err(e)), Some(Failure::Tcp)) => {
                self.ftp = Ok(ftp);
                Err(e)
            }
            (Some(Err(e)), Some(Failure::Tls(kind))) => {
                Err(self.data_without_tls(ftp, e, kind).await)
            }
            (None, _) if self.active_mode => {
                let reason = "the FTP server does not respond or cannot open a data connection to \
                              this computer (active mode)";
                self.ftp = Err(reason.into());
                Err(FtpError::ConnectionError(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    reason,
                )))
            }
            (opened, _) => self.settle(ftp, opened),
        }
    }

    /// Reads the reply to a transfer for which the TLS handshake has failed. Otherwise it would be
    /// taken for the reply to the next command.
    async fn data_without_tls(
        &mut self,
        mut ftp: FtpStream,
        error: FtpError,
        kind: std::io::ErrorKind,
    ) -> FtpError {
        let limit = self.reply_timeout.min(ABORT_LIMIT);
        let reply = self.link.unless_idle(limit, ftp.read_response_in(&[])).await;
        let reply = self.settle(ftp, reply);
        if let Some(refusal) = self.link.protection_refusal() {
            // An empty file without encryption looks like a lost connection, but the server answers.
            if !is_connection_kind(kind) || !matches!(reply, Err(FtpError::ConnectionError(_))) {
                return unprotected(&refusal, error);
            }
        }
        match reply {
            Err(FtpError::UnexpectedResponse(reply)) if is_refusal(&reply) => {
                if is_connection_kind(kind) || reply.status == Status::NotAvailable {
                    FtpError::UnexpectedResponse(reply)
                } else {
                    FtpError::SecureError(format!("{error}; {reply}"))
                }
            }
            _ if is_connection_kind(kind) => {
                FtpError::ConnectionError(std::io::Error::new(kind, error.to_string()))
            }
            _ => error,
        }
    }

    /// Closes the data connection and waits for the server to confirm the transfer, but not for
    /// long after `abandoned`.
    async fn finish(
        &mut self,
        data: Transfer,
        limit: Duration,
        abandoned: &CancellationToken,
    ) -> Result<(), FtpError> {
        let ftp = self.take()?;
        let patience = self.reply_timeout.min(ABORT_LIMIT);
        let reply = tokio::select! {
            biased;
            reply = self.link.unless_idle(limit, data.finish()) => reply,
            () = async {
                abandoned.cancelled().await;
                tokio::time::sleep(patience).await;
            } => None,
        };
        self.settle(ftp, reply)
    }

    /// Why a data connection has broken. If the server has ended it, its reply tells the reason.
    async fn data_error(
        &mut self,
        data: Transfer,
        error: std::io::Error,
        abandoned: &CancellationToken,
    ) -> FtpError {
        let limit = self.reply_timeout.min(ABORT_LIMIT);
        match self.finish(data, limit, abandoned).await {
            Err(refusal @ FtpError::UnexpectedResponse(_)) => refusal,
            // Not even a confirmation helps: the file is incomplete.
            _ => FtpError::ConnectionError(error),
        }
    }

    /// Stops a transfer. The connection is kept only if the server answers both the transfer and
    /// `ABOR`: with 426 and 226, with 426 and 225 as vsftpd, or with 226 and any other reply if the
    /// transfer has ended before.
    async fn abort(&mut self, data: Transfer) {
        let Ok(mut ftp) = self.take() else { return };
        let limit = self.reply_timeout.min(ABORT_LIMIT);
        let stopping = async {
            let abor = tokio::task::coop::unconstrained(ftp.custom_command("ABOR", &[]));
            tokio::pin!(abor);
            // The first poll sends the command. It has to come before the end of the data, which
            // makes an upload look complete, but servers may read it only after that.
            match futures::poll!(abor.as_mut()) {
                Poll::Ready(reply) => reply,
                Poll::Pending => {
                    drop(data);
                    abor.await
                }
            }
        };
        let first = self.link.unless_idle(limit, stopping).await;
        let mut stopped = matches!(
            &first,
            Some(Err(FtpError::UnexpectedResponse(reply)))
                if reply.status != Status::NotAvailable
                    && matches!(reply.body.first(), Some(b'2' | b'4' | b'5'))
        );
        if stopped {
            // Any command reads the outstanding reply first, and this one sends nothing.
            let limit = limit.min(SECOND_REPLY_LIMIT);
            let second = self.link.unless_idle(limit, ftp.resume_transfer(0)).await;
            stopped = matches!(second, Some(Ok(())));
        }
        self.ftp = if stopped {
            Ok(ftp)
        } else {
            Err("the FTP server did not confirm the end of a transfer".into())
        };
    }

    /// Output of a listing command. suppaftp would report a broken data connection as a wrong
    /// reply.
    async fn read_lines(&mut self, command: &str) -> Result<Vec<String>, FtpError> {
        let never = CancellationToken::new();
        let mut data = self.open_data(DataCommand::List(command)).await?;
        let mut text = Vec::new();
        let reading = data.read_to_end(&mut text);
        match self.link.unless_idle(self.reply_timeout, reading).await {
            Some(Ok(_)) => self.finish(data, self.reply_timeout, &never).await?,
            Some(Err(e)) => return Err(self.data_error(data, e, &never).await),
            None => return Err(self.give_up()),
        }
        let lines = text.split(|byte| *byte == b'\n');
        Ok(lines
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .filter(|line| !line.is_empty())
            .map(decode_name)
            .collect())
    }

    /// Passes a file from the server on to `writer`.
    async fn receive(
        &mut self,
        mut data: Transfer,
        path: &str,
        writer: &mut DuplexStream,
        cancel: &CancellationToken,
    ) -> std::io::Result<()> {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let read = tokio::select! {
                () = cancel.cancelled() => {
                    self.abort(data).await;
                    return Err(std::io::Error::other(CoreError::Cancelled));
                }
                read = self.link.unless_idle(self.reply_timeout, data.read(&mut buf)) => read,
            };
            match read {
                Some(Ok(0)) => break,
                Some(Ok(n)) => {
                    // Has no time limit: the transfer may be paused.
                    if writer.write_all(&buf[..n]).await.is_err() {
                        self.abort(data).await;
                        return Err(std::io::Error::other(CoreError::Cancelled));
                    }
                }
                Some(Err(e)) => {
                    let error = self.data_error(data, e, cancel).await;
                    return Err(stream_error(error, path));
                }
                None => return Err(stream_error(self.give_up(), path)),
            }
        }
        let limit = self.reply_timeout;
        let finished = self.finish(data, limit, cancel).await;
        finished.map_err(|e| stream_error(e, path))
    }

    /// Uploads what comes from `reader`, after the `offset` bytes that the server has already. The
    /// file is complete only if `committed` is set at its end; after that `cancel` does not cut it
    /// off any more.
    async fn send(
        &mut self,
        mut data: Transfer,
        path: &str,
        offset: u64,
        reader: &mut DuplexStream,
        committed: &AtomicBool,
        cancel: &CancellationToken,
    ) -> std::io::Result<()> {
        let stopped = async {
            cancel.cancelled().await;
            if committed.load(Ordering::Acquire) {
                std::future::pending::<()>().await;
            }
        };
        tokio::pin!(stopped);
        let mut buf = vec![0u8; 64 * 1024];
        // The server checks the whole file at the end, not only what is sent now.
        let mut size = offset;
        loop {
            // Has no time limit: the transfer may be paused.
            let read = tokio::select! {
                () = &mut stopped => None,
                read = reader.read(&mut buf) => read.ok(),
            };
            let n = match read {
                Some(0) if committed.load(Ordering::Acquire) => break,
                Some(n) if n > 0 => n,
                _ => {
                    self.abort(data).await;
                    return Err(std::io::Error::other(CoreError::Cancelled));
                }
            };
            let writing = data.write_all(&buf[..n]);
            let written = tokio::select! {
                () = &mut stopped => {
                    self.abort(data).await;
                    return Err(std::io::Error::other(CoreError::Cancelled));
                }
                written = self.link.unless_idle(self.reply_timeout, writing) => written,
            };
            match written {
                Some(Ok(())) => size += n as u64,
                Some(Err(e)) => {
                    let error = self.data_error(data, e, cancel).await;
                    return Err(stream_error(error, path));
                }
                None => return Err(stream_error(self.give_up(), path)),
            }
        }

        let ending = async {
            data.flush().await?;
            data.shutdown().await
        };
        match self.link.unless_idle(self.reply_timeout, ending).await {
            Some(Ok(())) => {}
            Some(Err(e)) => {
                let error = self.data_error(data, e, cancel).await;
                return Err(stream_error(error, path));
            }
            None => return Err(stream_error(self.give_up(), path)),
        }
        let limit = confirmation_limit(self.reply_timeout, size);
        let finished = self.finish(data, limit, cancel).await;
        finished.map_err(|e| stream_error(e, path))
    }
}

/// Locks the connection for a transfer, unless nobody waits for the transfer any more. An upload
/// would destroy the existing file nevertheless.
async fn lock_for_transfer<'a>(
    stream: &'a Mutex<Connection>,
    cancel: &CancellationToken,
) -> Option<MutexGuard<'a, Connection>> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        ftp = stream.lock() => Some(ftp),
    }
}

/// Keeps address translation on the way alive during long transfers, and notices a dead server
/// while it is given a long time to confirm an upload.
fn enable_tcp_keepalive(stream: &TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    if let Err(e) = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive) {
        tracing::debug!(error = %e, "Cannot turn on TCP keepalive for the FTP control connection");
    }
}

pub struct FtpFileSystem {
    protocol: Protocol,
    stream: Arc<Mutex<Connection>>,
    features: Features,
    identity: String,
    /// Always locked after `stream`.
    listing: Mutex<ListingState>,
    /// Where the login has led.
    home: String,
    cwd: Arc<Mutex<String>>,
    keepalive_stop: Arc<Notify>,
    keepalive_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for FtpFileSystem {
    fn drop(&mut self) {
        self.keepalive_stop.notify_waiters();
        if let Ok(mut guard) = self.keepalive_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl FtpFileSystem {
    pub async fn connect(config: &SessionConfig) -> CoreResult<Self> {
        let timeout_dur = Duration::from_secs(config.timeout_secs.max(5));
        Self::connect_within(config, timeout_dur).await
    }

    /// `timeout_dur` limits the time without any answer for all commands of the session.
    async fn connect_within(config: &SessionConfig, timeout_dur: Duration) -> CoreResult<Self> {
        let proxied = !matches!(config.proxy, ProxyConfig::None);
        if proxied && !config.ftp_passive {
            // The server would connect straight to this machine, past the proxy.
            return Err(CoreError::InvalidConfig(
                "FTP active mode does not work through a proxy; enable passive mode".into(),
            ));
        }

        let mut max_tls = MaxTls::FIRST;
        let (connected, control_peer, link) = loop {
            let link = Link::new();
            let opening = Self::open_control(config, timeout_dur, &link, max_tls);
            match Box::pin(opening).await {
                Ok((connected, control_peer)) => break (connected, control_peer, link),
                // No certificate was seen yet, so this repeats no question about it.
                Err(e)
                    if max_tls != MaxTls::V1_3
                        && link.failure()
                            == Some(Failure::Tls(std::io::ErrorKind::Unsupported)) =>
                {
                    tracing::info!(error = %e, "The FTPS server refuses TLS 1.2, offering TLS 1.3");
                    max_tls = MaxTls::V1_3;
                }
                Err(e) => return Err(e),
            }
        };
        let timeout_secs = config.timeout_secs.max(5);

        let mut ftp = {
            let (proxy, host) = (config.proxy.clone(), config.host.clone());
            let link = link.clone();
            connected.passive_stream_builder(move |advertised| {
                let connecting = connect_passive_data(
                    proxy.clone(),
                    host.clone(),
                    control_peer,
                    advertised,
                    timeout_secs,
                );
                let link = link.clone();
                Box::pin(async move {
                    link.touch();
                    let connected = connecting.await;
                    link.touch();
                    if connected.is_err() {
                        link.set_failure(Failure::Tcp);
                    }
                    connected
                })
            })
        };
        // PASV cannot express IPv6 addresses. Behind a proxy only a literal address tells that the
        // server is reached over IPv6.
        let ipv6 = if proxied {
            config.host.contains(':')
        } else {
            control_peer.is_ipv6()
        };
        ftp.set_mode(match (config.ftp_passive, ipv6) {
            (true, true) => Mode::ExtendedPassive,
            (true, false) => Mode::Passive,
            (false, _) => Mode::Active,
        });
        ftp.set_encoding(NameEncoding).await;
        let mut ftp = Connection {
            ftp: Ok(ftp),
            link,
            reply_timeout: timeout_dur,
            active_mode: !config.ftp_passive,
        };

        let (user, pass) = match &config.auth {
            AuthMethod::Anonymous => ("anonymous".to_string(), "anonymous@rustscp.local".to_string()),
            AuthMethod::Password(pw) => {
                let u = if config.username.is_empty() {
                    "anonymous".to_string()
                } else {
                    config.username.clone()
                };
                (u, pw.clone())
            }
            _ => {
                return Err(CoreError::InvalidConfig(
                    "FTP/FTPS supports Anonymous or Password authentication".into(),
                ));
            }
        };

        ftp.login(&user, &pass).await.map_err(map_login_err)?;
        if config.protocol == Protocol::FtpsImplicit {
            ftp.protect_data().await.map_err(map_ftp_err)?;
        }
        let _ = ftp.transfer_type(FileType::Binary).await;
        ftp.check()?;
        let features = Features::query(&mut ftp).await?;
        tracing::debug!(%user, server = %control_peer, ?features, "Logged in to the FTP server");
        if features.utf8 {
            // Some servers, such as IIS, announce UTF-8 but use it only after `OPTS`, and others
            // take that only after `CLNT`. Names stay usable if they refuse it.
            let client = features.clnt.then_some("CLNT RustSCP");
            for command in client.into_iter().chain(["OPTS UTF8 ON"]) {
                let _ = ftp.custom_command(command, &[]).await;
                ftp.check()?;
            }
        }

        for raw_cmd in &config.ftp_post_login_cmds {
            let cmd = raw_cmd.trim();
            if cmd.is_empty() || cmd.contains(['\r', '\n']) {
                continue;
            }
            // A refusal (e.g. of an unsupported SITE/OPTS) is not fatal. No reply is expected, so
            // that suppaftp reads all lines even of a system status.
            let _ = ftp.custom_command(cmd, &[]).await;
            ftp.check()?;
        }

        let mut home = None;
        if let Some(dir) = config
            .initial_remote_dir
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
        {
            // The server does not tell it any more once it is in another directory.
            home = Some(ftp.working_directory().await?);
            ftp.cwd(dir).await.map_err(map_ftp_err)?;
        }
        let cwd = ftp.working_directory().await?;

        let stream = Arc::new(Mutex::new(ftp));
        let keepalive_stop = Arc::new(Notify::new());
        let keepalive_task = if config.keepalive_secs > 0 {
            let interval = Duration::from_secs(config.keepalive_secs);
            let stream_bg = stream.clone();
            let stop_bg = keepalive_stop.clone();
            Some(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop_bg.notified() => break,
                        _ = tokio::time::sleep(interval) => {
                            if let Ok(mut ftp) = stream_bg.try_lock() {
                                let _ = ftp.noop().await;
                            }
                        }
                    }
                }
            }))
        } else {
            None
        };

        Ok(Self {
            protocol: config.protocol,
            stream,
            features,
            identity: server_identity(config),
            listing: Mutex::new(ListingState {
                mlsd: features.mlsd,
                ..ListingState::default()
            }),
            home: home.unwrap_or_else(|| cwd.clone()),
            cwd: Arc::new(Mutex::new(cwd)),
            keepalive_stop,
            keepalive_task: std::sync::Mutex::new(keepalive_task),
        })
    }

    /// Opens the control connection up to the greeting, or up to the encryption with explicit TLS.
    async fn open_control(
        config: &SessionConfig,
        timeout_dur: Duration,
        link: &Arc<Link>,
        max_tls: MaxTls,
    ) -> CoreResult<(FtpStream, IpAddr)> {
        let proxied = !matches!(config.proxy, ProxyConfig::None);
        let addr = format_host_port(&config.host, config.port);
        let tcp_host = if proxied {
            config.host.as_str()
        } else {
            config.host.trim_start_matches('[').trim_end_matches(']')
        };
        let timeout_secs = config.timeout_secs.max(5);
        let stream =
            connect_tcp_through_proxy(&config.proxy, tcp_host, config.port, timeout_secs)
                .await
                .map_err(|e| match e {
                    // Refused by the proxy: asking for the FTP password again would not help.
                    CoreError::AuthFailed(reason) => CoreError::InvalidConfig(reason),
                    other => other,
                })?;
        let control_peer = stream.peer_addr()?.ip();
        enable_tcp_keepalive(&stream);

        let tls_connector = || {
            let trust = if config.accept_invalid_certs {
                Trust::Any
            } else {
                CertificatePins::from_config(config).map_or(Trust::System, Trust::SystemOr)
            };
            Connector::tls(link.clone(), trust, max_tls)
                .map_err(|e| map_ftp_err(FtpError::SecureError(e.to_string())))
        };
        let connected = match config.protocol {
            Protocol::Ftp => {
                let connector = Connector::plain(link.clone());
                let connecting = FtpStream::connect_secure_implicit_with_stream(
                    stream,
                    connector,
                    &config.host,
                );
                link.unless_idle(timeout_dur, connecting)
                    .await
                    .ok_or_else(|| {
                        CoreError::ConnectionLost(format!("FTP handshake timed out to {addr}"))
                    })?
                    .map_err(map_ftp_err)?
            }
            Protocol::FtpsExplicit => {
                let connector = tls_connector()?;
                let connecting = FtpStream::connect_with_stream(stream);
                let plain = link
                    .unless_idle(timeout_dur, connecting)
                    .await
                    .ok_or_else(|| {
                        CoreError::ConnectionLost(format!("FTP handshake timed out to {addr}"))
                    })?
                    .map_err(map_ftp_err)?;
                link.unless_idle(timeout_dur, plain.into_secure(connector, &config.host))
                    .await
                    .ok_or_else(|| {
                        CoreError::ConnectionLost(format!("FTPS TLS upgrade timed out to {addr}"))
                    })?
                    .map_err(|e| match e {
                        // `AUTH` was accepted, but not `PBSZ` or `PROT`.
                        FtpError::UnexpectedResponse(reply)
                            if link.is_encrypted() && reply.status != Status::NotAvailable =>
                        {
                            map_ftp_err(FtpError::SecureError(format!(
                                "The server refuses to encrypt data connections: {reply}"
                            )))
                        }
                        e => map_handshake_err(e, link),
                    })?
            }
            Protocol::FtpsImplicit => {
                let connecting = FtpStream::connect_secure_implicit_with_stream(
                    stream,
                    tls_connector()?,
                    &config.host,
                );
                link.unless_idle(timeout_dur, connecting)
                    .await
                    .ok_or_else(|| {
                        CoreError::ConnectionLost(format!(
                            "Implicit FTPS connect timed out to {addr}"
                        ))
                    })?
                    .map_err(|e| map_handshake_err(e, link))?
            }
            other => {
                return Err(CoreError::InvalidConfig(format!(
                    "FtpFileSystem cannot handle protocol {other}"
                )));
            }
        };
        Ok((connected, control_peer))
    }

    async fn resolve(&self, path: &str) -> String {
        if path.is_empty() || path == "." {
            return self.cwd.lock().await.clone();
        }
        if path.starts_with('/') {
            normalize_remote_path(path)
        } else {
            let cwd = self.cwd.lock().await.clone();
            join_remote_path(&cwd, path)
        }
    }

    async fn connection(&self) -> CoreResult<MutexGuard<'_, Connection>> {
        let ftp = self.stream.lock().await;
        ftp.check()?;
        Ok(ftp)
    }

    /// Asks about `target`. Some servers, such as ProFTPD, do not tell where a link leads; with
    /// `follow` they are asked what is there. A broken link stays a link.
    async fn look_up(&self, target: String, follow: bool) -> CoreResult<RemoteEntry> {
        let mut ftp = self.connection().await?;
        let mut link = None;
        let mlst = match ftp.mlst(&target).await {
            Ok(line) => match parse_mlst_line(&line, &target) {
                Some(entry)
                    if follow
                        && entry.kind == EntryKind::Symlink
                        && entry.symlink_target.is_none() =>
                {
                    link = Some(entry);
                    Refusal::Unclear
                }
                Some(entry) => return Ok(entry),
                None => Refusal::Unclear,
            },
            Err(e) => match Refusal::of(e, &target)? {
                refusal if self.features.mlsd => refusal,
                // Refused for any path, because the server does not know the command.
                _ => Refusal::Missing,
            },
        };
        let name = target
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_string();
        let size = match ftp.size(&target).await {
            Ok(size) => {
                let modified = match query_mdtm(&mut ftp, &target).await {
                    Ok(utc) => utc.map(|utc| utc.and_utc().into()),
                    Err(e) => {
                        Refusal::of(e, &target)?;
                        None
                    }
                };
                return Ok(RemoteEntry {
                    name,
                    full_path: target,
                    kind: EntryKind::File,
                    size: size as u64,
                    modified,
                    permissions: None,
                    owner: None,
                    group: None,
                    symlink_target: None,
                    time_precision: Default::default(),
                });
            }
            Err(e) => Refusal::of(e, &target)?,
        };
        // Fallback probe for directories on servers without MLST (e.g. vsftpd)
        let prev_cwd = self.cwd.lock().await.clone();
        let cwd = match ftp.cwd(&target).await {
            Ok(()) => {
                let _ = ftp.cwd(&prev_cwd).await;
                return Ok(RemoteEntry {
                    name,
                    full_path: target,
                    kind: EntryKind::Directory,
                    size: 0,
                    modified: None,
                    permissions: None,
                    owner: None,
                    group: None,
                    symlink_target: None,
                    time_precision: Default::default(),
                });
            }
            Err(e) => Refusal::of(e, &target)?,
        };
        if let Some(link) = link {
            return Ok(link);
        }
        if let (Refusal::Missing, Refusal::Missing, Refusal::Missing) = (&mlst, &size, &cwd) {
            return Err(CoreError::NotFound(target));
        }

        // The file can exist nevertheless, so the listing decides, as in the original.
        let parent = parent_remote_path(&target);
        let mut listing = self.listing.lock().await;
        let siblings = match listing
            .read_directory(&mut ftp, self.features, &parent, false)
            .await
        {
            Err(CoreError::NotFound(_) | CoreError::InvalidPath(_)) => Vec::new(),
            // Whatever the words of the server are, it does not tell whether the file is there.
            Err(CoreError::Protocol(reason)) if listing.refused => {
                return Err(CoreError::PermissionDenied(format!("{parent}: {reason}")));
            }
            siblings => siblings?,
        };
        let knows_size = !matches!(size, Refusal::Unclear);
        if let Some(found) = find_listed(&siblings, &target, knows_size) {
            return Ok(RemoteEntry {
                name,
                full_path: target,
                ..found.clone()
            });
        }
        // vsftpd denies permission for SIZE also when its administrator has turned the command off.
        // That is no obstacle, unless the listing could have left the file out.
        let is_hidden = name.starts_with('.');
        for (refusal, is_about_path) in [(mlst, true), (cwd, true), (size, is_hidden)] {
            match refusal {
                Refusal::Denied(e) if is_about_path => return Err(e),
                _ => {}
            }
        }
        Err(CoreError::NotFound(target))
    }

    /// Deletes `path` unless it is a real directory, which servers refuse to delete as a file.
    async fn delete_if_not_directory(&self, path: &str) -> CoreResult<bool> {
        match self.connection().await?.rm(path).await {
            Ok(()) => Ok(true),
            Err(FtpError::UnexpectedResponse(reply)) if reply.status != Status::NotAvailable => {
                Ok(false)
            }
            Err(e) => Err(map_ftp_err(e)),
        }
    }
}

/// Keeps the connection for all steps of a rename, so that no transfer gets in between.
struct FtpRename<'a> {
    fs: &'a FtpFileSystem,
    ftp: &'a mut Connection,
}

impl FtpRename<'_> {
    async fn list(&mut self, dir: &str) -> CoreResult<Vec<RemoteEntry>> {
        let mut listing = self.fs.listing.lock().await;
        listing
            .read_directory(self.ftp, self.fs.features, dir, false)
            .await
    }
}

#[async_trait]
impl RenameSteps for FtpRename<'_> {
    /// Unlike `stat`, does not take every refusal for a missing file.
    async fn lookup(&mut self, path: &str) -> CoreResult<Option<EntryKind>> {
        if self.fs.features.mlsd {
            match self.ftp.mlst(path).await {
                Ok(line) => {
                    if let Some(entry) = parse_mlst_line(&line, path) {
                        return Ok(Some(entry.kind));
                    }
                }
                Err(e) => {
                    let missing =
                        matches!(&e, FtpError::UnexpectedResponse(reply) if says_missing(reply));
                    match map_path_err(e, path, false) {
                        e @ CoreError::ConnectionLost(_) => return Err(e),
                        // "Not found or access denied" does not decide it.
                        CoreError::PermissionDenied(_) if missing => {}
                        e @ CoreError::PermissionDenied(_) => return Err(e),
                        _ if missing => return Ok(None),
                        _ => {}
                    }
                }
            }
        }

        let knows_size = match self.ftp.size(path).await {
            // The size was sent, even if it is not understood.
            Ok(_) | Err(FtpError::BadResponse) => return Ok(Some(EntryKind::File)),
            Err(FtpError::UnexpectedResponse(reply)) if reply.status != Status::NotAvailable => {
                !is_unknown_command(&reply)
            }
            Err(e) => return Err(map_ftp_err(e)),
        };
        match self.ftp.cwd(path).await {
            Ok(()) => return Ok(Some(EntryKind::Directory)),
            Err(FtpError::UnexpectedResponse(reply)) if reply.status != Status::NotAvailable => {}
            Err(e) => return Err(map_ftp_err(e)),
        }
        // Neither refusal tells whether the file is missing: it can be a broken link or a directory
        // that must not be entered. As in the original, the listing decides.
        let siblings = self.list(&parent_remote_path(path)).await?;
        Ok(find_listed(&siblings, path, knows_size).map(|e| e.kind))
    }

    async fn list_names(&mut self, dir: &str) -> CoreResult<Vec<String>> {
        let entries = self.list(dir).await?;
        Ok(entries.into_iter().map(|e| e.name).collect())
    }

    /// Whether an existing target is replaced or refused is up to the server.
    async fn relocate(&mut self, from: &str, to: &str, _replace: bool) -> CoreResult<()> {
        self.ftp.rename(from, to).await.map_err(map_ftp_err)
    }

    async fn delete(&mut self, path: &str) -> CoreResult<()> {
        self.ftp.rm(path).await.map_err(map_ftp_err)
    }
}

/// Finds `path` in the listing of its directory.
fn find_listed<'a>(
    siblings: &'a [RemoteEntry],
    path: &str,
    knows_size: bool,
) -> Option<&'a RemoteEntry> {
    let name = path.rsplit('/').next().unwrap_or_default();
    let same_letters = |e: &&RemoteEntry| e.name.to_lowercase() == name.to_lowercase();
    siblings.iter().find(|e| e.name == name).or_else(|| {
        // Without SIZE, a server that ignores the case has not been able to show the file.
        siblings.iter().filter(|_| !knows_size).find(same_letters)
    })
}

/// A command with a line break in a name, which suppaftp reports as an error of the connection.
fn is_unsendable(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::InvalidInput
}

fn no_answer() -> FtpError {
    FtpError::ConnectionError(std::io::Error::new(std::io::ErrorKind::TimedOut, NO_ANSWER))
}

/// Kinds of errors that mean a dead connection.
fn is_connection_kind(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        kind,
        ConnectionReset | ConnectionAborted | BrokenPipe | NotConnected | TimedOut | UnexpectedEof
    )
}

fn is_refusal(reply: &Response) -> bool {
    matches!(reply.body.first(), Some(b'4' | b'5'))
}

/// Whether the server does not want to carry out a command. A failed connection, for which the
/// second digit of a reply is 2, is something else.
fn is_unwilling(err: &FtpError) -> bool {
    matches!(err, FtpError::UnexpectedResponse(reply)
        if is_refusal(reply) && reply.body.get(1) != Some(&b'2'))
}

/// Error for a server that has answered `PROT P` with `refusal`. The original goes on without
/// encryption then, and does not tell anybody.
fn unprotected(refusal: &str, consequence: impl std::fmt::Display) -> FtpError {
    FtpError::SecureError(format!(
        "The server refuses to encrypt data connections, so nothing can be listed or transferred. \
         Its reply to PROT P: {refusal} ({consequence})"
    ))
}

/// Error of the TLS handshake for the control connection. A certificate is not to blame if the
/// connection was lost.
fn map_handshake_err(err: FtpError, link: &Link) -> CoreError {
    match (err, link.failure()) {
        (FtpError::SecureError(text), Some(Failure::Tls(kind))) if is_connection_kind(kind) => {
            CoreError::ConnectionLost(text)
        }
        (FtpError::SecureError(text), Some(Failure::Tls(std::io::ErrorKind::Unsupported))) => {
            map_ftp_err(FtpError::SecureError(format!(
                "The server accepts none of the TLS versions and ciphers of this computer, which \
                 has TLS 1.2 and, from Windows 11 and Windows Server 2022 on, TLS 1.3 ({text})"
            )))
        }
        (err, _) => map_ftp_err(err),
    }
}

/// Error of a data stream. Its kind tells whether the connection was lost, so that the transfer
/// can go on over a new one, or the server refuses the file.
fn stream_error(err: FtpError, path: &str) -> std::io::Error {
    use std::io::ErrorKind;
    let (kind, error) = match err {
        FtpError::ConnectionError(io) => {
            let kind = Some(io.kind()).filter(|kind| is_connection_kind(*kind));
            let error = CoreError::ConnectionLost(io.to_string());
            (kind.unwrap_or(ErrorKind::ConnectionAborted), error)
        }
        // 426: the data connection has broken.
        FtpError::UnexpectedResponse(reply)
            if matches!(reply.status, Status::NotAvailable | Status::TransferAborted) =>
        {
            let error = CoreError::ConnectionLost(reply.to_string());
            (ErrorKind::ConnectionAborted, error)
        }
        err => {
            let kind = match &err {
                FtpError::UnexpectedResponse(reply) => refusal_kind(reply),
                _ => ErrorKind::Other,
            };
            match map_path_err(err, path, false) {
                e @ CoreError::PermissionDenied(_) => (ErrorKind::PermissionDenied, e),
                // The core unwraps a `CoreError`, but has to see these kinds: a full disk ends the
                // transfer of all files.
                e if kind != ErrorKind::Other => return std::io::Error::new(kind, e.to_string()),
                e => (kind, e),
            }
        }
    };
    std::io::Error::new(kind, error)
}

fn refusal_kind(reply: &Response) -> std::io::ErrorKind {
    use std::io::ErrorKind;
    let text = String::from_utf8_lossy(&reply.body).to_ascii_lowercase();
    let says = |words: &[&str]| words.iter().any(|word| text.contains(word));
    if says(&["quota"]) {
        ErrorKind::QuotaExceeded
    } else if says(&["disk full", "disk is full", "no space", "not enough space"])
        || reply.status == Status::RequestedActionNotTaken
    {
        ErrorKind::StorageFull
    } else if reply.status == Status::ExceededStorage && !names_file_limit(&text) {
        ErrorKind::QuotaExceeded
    } else if says_missing(reply) {
        ErrorKind::NotFound
    } else {
        ErrorKind::Other
    }
}

/// Whether the lower-case text of a 552 is about the size of a single file, as `MaxStoreFileSize` of
/// ProFTPD limits it. Other files can still be stored then.
fn names_file_limit(text: &str) -> bool {
    let says = |words: &[&str]| words.iter().any(|word| text.contains(word));
    says(&["file size", "filesize", "exceeds", "too large", "too big"])
        && !says(&["storage", "disk", "space", "allocation"])
}

fn map_ftp_err(err: FtpError) -> CoreError {
    match err {
        FtpError::ConnectionError(io) if is_unsendable(&io) => CoreError::Protocol(io.to_string()),
        FtpError::ConnectionError(io) => CoreError::ConnectionLost(io.to_string()),
        // 421: the server closes the connection (idle too long, too many users, shutting down).
        FtpError::UnexpectedResponse(reply) if reply.status == Status::NotAvailable => {
            CoreError::ConnectionLost(reply.to_string())
        }
        other => CoreError::Protocol(other.to_string()),
    }
}

/// Error of a command that was refused because of `path`; `missing` tells whether a refusal
/// without a stated reason means that it does not exist.
fn map_path_err(err: FtpError, path: &str, missing: bool) -> CoreError {
    let FtpError::UnexpectedResponse(reply) = &err else {
        return map_ftp_err(err);
    };
    let text = reply.to_string();
    let lower = text.to_ascii_lowercase();
    let denied = ["denied", "permission", "not permitted", "not authorized"];
    if denied.iter().any(|reason| lower.contains(reason)) || reply.status == Status::NotLoggedIn {
        CoreError::PermissionDenied(format!("{path}: {text}"))
    } else if missing && (reply.status == Status::FileUnavailable || says_missing(reply)) {
        CoreError::NotFound(path.to_string())
    } else {
        map_ftp_err(err)
    }
}

/// What a refused command tells about its path.
enum Refusal {
    Missing,
    Denied(CoreError),
    /// Nothing: the server does not know the command, is busy, or has another reason.
    Unclear,
}

impl Refusal {
    /// Fails when there was no answer at all.
    fn of(err: FtpError, path: &str) -> CoreResult<Self> {
        if matches!(err, FtpError::BadResponse) {
            return Ok(Self::Unclear);
        }
        let FtpError::UnexpectedResponse(reply) = &err else {
            return Err(map_ftp_err(err));
        };
        let missing = says_missing(reply);
        // "Not a directory" is said about files.
        let text = String::from_utf8_lossy(&reply.body).to_ascii_lowercase();
        let is_file = text.contains("not a directory");
        match map_path_err(err, path, true) {
            e @ CoreError::ConnectionLost(_) => Err(e),
            CoreError::NotFound(_) if !is_file => Ok(Self::Missing),
            // "Not found or access denied" does not decide it.
            e @ CoreError::PermissionDenied(_) if !missing => Ok(Self::Denied(e)),
            _ => Ok(Self::Unclear),
        }
    }
}

fn is_unknown_command(reply: &Response) -> bool {
    matches!(
        reply.status,
        Status::BadCommand
            | Status::NotImplemented
            | Status::NotImplementedParameter
            | Status::CommandNotImplemented
    )
}

fn says_missing(reply: &Response) -> bool {
    let text = String::from_utf8_lossy(&reply.body).to_ascii_lowercase();
    matches!(reply.status, Status::FileUnavailable | Status::RequestFileActionIgnored)
        && ["no such", "not found", "not exist", "n't exist", "cannot find", "can't find"]
            .iter()
            .any(|message| text.contains(message))
}

/// Some servers report an empty directory as an error.
fn means_empty_directory(reply: &Response) -> bool {
    let text = String::from_utf8_lossy(&reply.body).to_ascii_lowercase();
    ["no members found", "no data sets found", "no files found"]
        .iter()
        .any(|message| text.contains(message))
}

/// Reads the working directory with `LIST`. The original lists it without a path as well, because
/// servers disagree about spaces and leading dashes in the argument.
async fn list_working_directory(
    ftp: &mut Connection,
    options: Option<&str>,
) -> Result<Vec<String>, FtpError> {
    let command = options.map_or_else(|| "LIST".to_string(), |options| format!("LIST {options}"));
    match ftp.read_lines(&command).await {
        Err(FtpError::UnexpectedResponse(reply)) if means_empty_directory(&reply) => Ok(Vec::new()),
        result => result,
    }
}

/// Modification time from `MDTM`, in UTC.
async fn query_mdtm(
    ftp: &mut Connection,
    path: &str,
) -> Result<Option<NaiveDateTime>, FtpError> {
    let dt = command!(ftp, ftp.reply_timeout, |stream| stream.mdtm(path))?;
    let part = |value: i8| u32::try_from(value).ok();
    let to_naive = || {
        NaiveDate::from_ymd_opt(i32::from(dt.year()), part(dt.month())?, part(dt.day())?)?
            .and_hms_opt(part(dt.hour())?, part(dt.minute())?, part(dt.second())?)
    };
    Ok(to_naive())
}

impl ListingState {
    /// Lists a directory. `show_links` asks for `LIST`, because some servers resolve links in the
    /// output of `MLSD`.
    async fn read_directory(
        &mut self,
        ftp: &mut Connection,
        features: Features,
        dir: &str,
        show_links: bool,
    ) -> CoreResult<Vec<RemoteEntry>> {
        self.refused = false;
        // Some servers, such as vsftpd, answer with an empty listing when they cannot open the
        // directory.
        match ftp.cwd(dir).await {
            Ok(()) => self.read_entered(ftp, features, dir, show_links).await,
            Err(e) => {
                let refused = is_unwilling(&e);
                let error = self.why_not_entered(ftp, features, dir, e).await;
                // Not the listing of the parent, which was only read to find the reason.
                self.refused = refused;
                Err(error)
            }
        }
    }

    /// vsftpd refuses a missing directory and one without access in the same words. The listing of
    /// the parent tells them apart.
    async fn why_not_entered(
        &mut self,
        ftp: &mut Connection,
        features: Features,
        dir: &str,
        refused: FtpError,
    ) -> CoreError {
        let reason = refused.to_string();
        let is_clear = matches!(&refused, FtpError::UnexpectedResponse(r) if says_missing(r));
        let error = map_path_err(refused, dir, true);
        if is_clear || dir == "/" || !matches!(error, CoreError::NotFound(_)) {
            return error;
        }
        let parent = parent_remote_path(dir);
        if let Err(e) = ftp.cwd(&parent).await {
            return map_path_err(e, dir, true);
        }
        match self.read_entered(ftp, features, &parent, false).await {
            Ok(siblings) => match siblings.iter().find(|e| e.full_path == dir) {
                Some(e) if e.is_file() => {
                    CoreError::InvalidPath(format!("Not a directory: {dir}"))
                }
                Some(_) => CoreError::PermissionDenied(format!("{dir}: {reason}")),
                None => error,
            },
            Err(e) => e,
        }
    }

    /// Lists `dir`, which is the working directory.
    async fn read_entered(
        &mut self,
        ftp: &mut Connection,
        features: Features,
        dir: &str,
        show_links: bool,
    ) -> CoreResult<Vec<RemoteEntry>> {
        if self.mlsd && !show_links {
            match ftp.read_lines("MLSD").await {
                Ok(lines) => {
                    let parse = |line: &str, _| {
                        parse_mlsd_line(line, dir).or_else(|| self.parse_list(line, dir, false))
                    };
                    let (files, dots) = parse_listing(&lines, parse)?;
                    self.lists_dots |= dots;
                    return self.finish(ftp, features, dir, files, lines.is_empty()).await;
                }
                Err(FtpError::UnexpectedResponse(reply)) if is_unknown_command(&reply) => {
                    self.mlsd = false;
                }
                Err(e) => return Err(self.refuse(e, dir)),
            }
        }

        let lines = self.read_list(ftp, dir).await?;
        let parse = |line: &str, is_first| self.parse_list(line, dir, is_first);
        let (files, dots) = parse_listing(&lines, parse)?;
        self.lists_dots |= dots;
        if lines.is_empty() && self.list_all.is_none() {
            // Nothing is known yet that would tell an empty directory from an unreadable one.
            self.probe_dots(ftp).await?;
        }
        self.finish(ftp, features, dir, files, lines.is_empty()).await
    }

    fn refuse(&mut self, err: FtpError, dir: &str) -> CoreError {
        self.refused = is_unwilling(&err);
        map_path_err(err, dir, false)
    }

    fn parse_list(&self, line: &str, dir: &str, is_first: bool) -> Option<ListingLine> {
        parse_list_line(line, dir, Local::now().naive_local(), is_first)
    }

    /// Output of `LIST -a`, or of plain `LIST` on servers that do not know the option. As in the
    /// original, the first directory that is not empty decides.
    async fn read_list(
        &mut self,
        ftp: &mut Connection,
        dir: &str,
    ) -> CoreResult<Vec<String>> {
        if self.list_all != Some(false) {
            match list_working_directory(ftp, Some("-a")).await {
                Ok(lines) if !lines.is_empty() || self.list_all.is_some() => {
                    self.list_all = Some(true);
                    return Ok(lines);
                }
                // Maybe the option was taken for a file mask.
                Ok(_) => {}
                Err(FtpError::UnexpectedResponse(reply))
                    if self.list_all.is_none() && reply.status != Status::NotAvailable => {}
                Err(e) => return Err(self.refuse(e, dir)),
            }
        }
        let lines = list_working_directory(ftp, None).await.map_err(|e| self.refuse(e, dir))?;
        if !lines.is_empty() {
            self.list_all = Some(false);
        }
        Ok(lines)
    }

    async fn probe_dots(&mut self, ftp: &mut Connection) -> CoreResult<()> {
        if let Err(e) = ftp.cwd("/").await {
            Refusal::of(e, "/")?;
        }
        match list_working_directory(ftp, Some("-a")).await {
            Ok(lines) => {
                self.lists_dots |= lines
                    .iter()
                    .any(|line| matches!(self.parse_list(line, "/", false), Some(ListingLine::Dot)));
                Ok(())
            }
            Err(FtpError::UnexpectedResponse(reply)) if reply.status != Status::NotAvailable => {
                Ok(())
            }
            Err(e) => Err(map_ftp_err(e)),
        }
    }

    /// Rejects a failed listing and converts the listed times to UTC.
    async fn finish(
        &mut self,
        ftp: &mut Connection,
        features: Features,
        dir: &str,
        files: Vec<Listed>,
        no_output: bool,
    ) -> CoreResult<Vec<RemoteEntry>> {
        if no_output && self.lists_dots {
            return Err(CoreError::PermissionDenied(format!(
                "{dir}: the server returned no listing"
            )));
        }
        if self.clock.is_none() {
            self.clock = detect_clock(ftp, features, &files).await?;
        }
        let clock = self.clock.unwrap_or(ServerClock::Client);
        Ok(files
            .into_iter()
            .map(|Listed { mut entry, time }| {
                if let Some(time) = time {
                    entry.modified = clock.resolve(time);
                    entry.time_precision = time.precision;
                }
                entry
            })
            .collect())
    }
}

/// Listed files, and whether "." or ".." was among the lines.
fn parse_listing(
    lines: &[String],
    parse: impl Fn(&str, bool) -> Option<ListingLine>,
) -> CoreResult<(Vec<Listed>, bool)> {
    let mut files = Vec::new();
    let mut dots = false;
    for (index, line) in lines.iter().enumerate() {
        match parse(line, index == 0) {
            Some(ListingLine::File(listed)) => files.push(*listed),
            Some(ListingLine::Dot) => dots = true,
            Some(ListingLine::Note) => {}
            None => {
                // Without this file the listing would make a synchronization delete it.
                let shown: String = line.chars().filter(|c| !c.is_control()).collect();
                return Err(CoreError::Protocol(format!(
                    "Unexpected directory listing line: {shown}"
                )));
            }
        }
    }
    Ok((files, dots))
}

/// Finds out how listed times relate to UTC by comparing one with `MDTM`, as the original does.
/// `None` when none of the files is suitable.
async fn detect_clock(
    ftp: &mut Connection,
    features: Features,
    files: &[Listed],
) -> CoreResult<Option<ServerClock>> {
    const MAX_ATTEMPTS: usize = 5;
    if !features.mdtm {
        return Ok(Some(ServerClock::Client));
    }
    let candidates = files.iter().filter_map(|listed| {
        let time = listed.time.filter(|t| t.precision != Precision::Day)?;
        listed.entry.is_file().then_some((&listed.entry.full_path, time))
    });
    for (path, listed) in candidates.take(MAX_ATTEMPTS) {
        match query_mdtm(ftp, path).await {
            Ok(Some(utc)) => {
                if let Some(clock) = ServerClock::detect(listed, utc, Utc::now().naive_utc()) {
                    tracing::debug!(?clock, file = %path, "Detected time zone of the FTP server");
                    return Ok(Some(clock));
                }
            }
            Ok(None) | Err(FtpError::BadResponse) => {}
            Err(FtpError::UnexpectedResponse(reply)) if is_unknown_command(&reply) => {
                return Ok(Some(ServerClock::Client));
            }
            Err(FtpError::UnexpectedResponse(reply)) if reply.status != Status::NotAvailable => {}
            Err(e) => return Err(map_ftp_err(e)),
        }
    }
    Ok(None)
}

/// Result of the task that transfers the file.
type Done = tokio::sync::oneshot::Receiver<std::io::Result<()>>;

fn poll_done(done: &mut Option<Done>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    let Some(rx) = done else {
        return Poll::Ready(Ok(()));
    };
    let result = std::task::ready!(Pin::new(rx).poll(cx));
    *done = None;
    // Without a result nobody knows whether the file is complete.
    Poll::Ready(result.unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "the FTP transfer was interrupted",
        ))
    }))
}

struct PipeReader {
    inner: DuplexStream,
    done_rx: Option<Done>,
    /// If the reader is dropped before reaching clean EOF, aborts the active FTP transfer.
    _cancel: DropGuard,
}

impl AsyncRead for PipeReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    return Poll::Ready(Ok(()));
                }
                // EOF on duplex stream: surface any background FTP error before completing.
                poll_done(&mut self.done_rx, cx)
            }
        }
    }
}

struct PipeWriter {
    inner: DuplexStream,
    committed: Arc<AtomicBool>,
    done_rx: Option<Done>,
    /// Aborts the transfer when the writer is dropped, unless it is `committed`.
    _cancel: DropGuard,
}

impl AsyncWrite for PipeWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            // The transfer has ended. Its result tells why, for instance because the disk is full.
            Poll::Ready(Err(broken)) => {
                poll_done(&mut self.done_rx, cx).map(|done| Err(done.err().unwrap_or(broken)))
            }
            written => written,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.committed.store(true, Ordering::Release);
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => poll_done(&mut self.done_rx, cx),
        }
    }
}

#[async_trait]
impl RemoteFileSystem for FtpFileSystem {
    fn protocol(&self) -> Protocol {
        self.protocol
    }

    fn server_identity(&self) -> String {
        self.identity.clone()
    }

    fn capabilities(&self) -> FsCapabilities {
        let preserves_time = if self.features.mfmt || self.features.mdtm {
            FsCapabilities::PRESERVE_TIMESTAMP
        } else {
            FsCapabilities::empty()
        };
        preserves_time
            | FsCapabilities::READ_DIR
            | FsCapabilities::UPLOAD
            | FsCapabilities::DOWNLOAD
            | FsCapabilities::RESUME
            | FsCapabilities::RESUME_DOWNLOAD
            | FsCapabilities::RENAME
            | FsCapabilities::DELETE
            | FsCapabilities::MKDIR
            | FsCapabilities::CHMOD
            | FsCapabilities::CHECKSUM
            | FsCapabilities::TEXT_MODE
    }

    async fn pwd(&self) -> CoreResult<String> {
        Ok(self.cwd.lock().await.clone())
    }

    async fn cd(&self, path: &str) -> CoreResult<String> {
        let target = self.resolve(path).await;
        let mut ftp = self.connection().await?;
        ftp.cwd(&target).await.map_err(map_ftp_err)?;
        let actual = ftp.pwd().await;
        ftp.check()?;
        let actual = actual.unwrap_or(target);
        let norm = normalize_remote_path(&actual);
        *self.cwd.lock().await = norm.clone();
        Ok(norm)
    }

    async fn home_dir(&self) -> CoreResult<Option<String>> {
        Ok(Some(self.home.clone()))
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let target = self.resolve(path).await;
        let mut entries = {
            let mut ftp = self.connection().await?;
            let mut listing = self.listing.lock().await;
            listing
                .read_directory(&mut ftp, self.features, &target, false)
                .await?
        };
        entries.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }

    async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
        self.look_up(self.resolve(path).await, true).await
    }

    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path).await;
        // `look_up` asks about the path itself, which servers without MLST answer for the target of
        // a link. Only a listing of the parent shows the link.
        if !self.features.mlsd && target != "/" {
            let parent = parent_remote_path(&target);
            let mut ftp = self.connection().await?;
            let mut listing = self.listing.lock().await;
            let siblings = listing
                .read_directory(&mut ftp, self.features, &parent, true)
                .await?;
            let found = siblings.into_iter().find(|e| e.full_path == target);
            if let Some(link) = found.filter(|e| e.kind == EntryKind::Symlink) {
                return Ok(link);
            }
        }
        self.look_up(target, false).await
    }

    async fn mkdir(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let mut ftp = self.connection().await?;
        match ftp.mkdir(&target).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // Treat already-existing directory as success, but propagate real failures.
                if let Ok(line) = ftp.mlst(&target).await {
                    if parse_mlst_line(&line, &target).is_some_and(|ent| ent.is_dir()) {
                        return Ok(());
                    }
                } else {
                    let prev_cwd = self.cwd.lock().await.clone();
                    if ftp.cwd(&target).await.is_ok() {
                        let _ = ftp.cwd(&prev_cwd).await;
                        return Ok(());
                    }
                }
                ftp.check()?;
                Err(map_ftp_err(e))
            }
        }
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let mut ftp = self.connection().await?;
        ftp.rm(&target).await.map_err(map_ftp_err)
    }

    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
        let target = self.resolve(path).await;
        if recursive {
            // A link to a directory has to go as a file, or the contents of its target would be
            // deleted. Trying that first works even if the server does not tell links apart.
            if self.delete_if_not_directory(&target).await? {
                return Ok(());
            }
            for entry in self.list_dir(&target).await? {
                if entry.is_dir() {
                    self.remove_dir(&entry.full_path, true).await?;
                } else {
                    self.remove_file(&entry.full_path).await?;
                }
            }
        }
        let refused = {
            let mut ftp = self.connection().await?;
            // Some servers do not delete their working directory, which the listing has changed.
            let _ = ftp.cwd(&parent_remote_path(&target)).await;
            ftp.check()?;
            match ftp.rmdir(&target).await {
                Ok(()) => return Ok(()),
                Err(e) => map_ftp_err(e),
            }
        };
        let is_refusal = matches!(refused, CoreError::Protocol(_));
        if is_refusal && !recursive && self.delete_if_not_directory(&target).await? {
            return Ok(());
        }
        Err(refused)
    }

    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        let mut ftp = self.connection().await?;
        let mut steps = FtpRename {
            fs: self,
            ftp: &mut ftp,
        };
        rename_in_steps(&mut steps, &src, &dst, overwrite).await
    }

    async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let mut ftp = self.connection().await?;
        ftp.site(&format!("CHMOD {:04o} {}", mode & 0o7777, target))
            .await
            .map_err(map_ftp_err)?;
        Ok(())
    }

    async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
        // Like the original, fall back to MDTM with two arguments, a common extension.
        let command = if self.features.mfmt {
            "MFMT"
        } else if self.features.mdtm {
            "MDTM"
        } else {
            return Err(CoreError::UnsupportedCapability(
                "the FTP server cannot set modification times".into(),
            ));
        };
        let target = self.resolve(path).await;
        let time = DateTime::<Utc>::from(mtime).format("%Y%m%d%H%M%S");
        let mut ftp = self.connection().await?;
        let reply = ftp
            .custom_command(&format!("{command} {time} {target}"), &[Status::File])
            .await;
        match reply {
            // Some servers confirm with 253, which suppaftp does not know.
            Err(FtpError::UnexpectedResponse(reply)) if !reply.body.starts_with(b"2") => Err(
                map_path_err(FtpError::UnexpectedResponse(reply), &target, false),
            ),
            Ok(_) | Err(FtpError::UnexpectedResponse(_)) => Ok(()),
            Err(e) => Err(map_ftp_err(e)),
        }
    }

    async fn security_info(&self) -> Option<String> {
        match self.protocol {
            Protocol::FtpsExplicit | Protocol::FtpsImplicit => {
                Some("TLS / FTPS (Encrypted)".into())
            }
            _ => None,
        }
    }

    async fn open_read(
        &self,
        path: &str,
        offset: u64,
    ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
        let target = self.resolve(path).await;
        let stream_arc = self.stream.clone();
        let (writer, reader) = tokio::io::duplex(256 * 1024);
        let (init_tx, init_rx) = tokio::sync::oneshot::channel::<CoreResult<()>>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<std::io::Result<()>>();
        let cancel = CancellationToken::new();
        let cancel_guard = cancel.clone().drop_guard();

        tokio::spawn(async move {
            // The reader sees the end when this is dropped, so the result has to be sent before.
            let mut writer = writer;
            let Some(mut ftp) = lock_for_transfer(&stream_arc, &cancel).await else {
                return;
            };
            let data = match ftp.open_data(DataCommand::Read(&target, offset)).await {
                Ok(d) => {
                    let _ = init_tx.send(Ok(()));
                    d
                }
                Err(e) => {
                    let _ = init_tx.send(Err(map_ftp_err(e)));
                    return;
                }
            };
            let transfer_res = ftp.receive(data, &target, &mut writer, &cancel).await;
            let _ = done_tx.send(transfer_res);
        });

        match init_rx.await {
            Ok(Ok(())) => Ok(Box::new(PipeReader {
                inner: reader,
                done_rx: Some(done_rx),
                _cancel: cancel_guard,
            })),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(CoreError::ConnectionLost(
                "FTP read task terminated unexpectedly".into(),
            )),
        }
    }

    async fn open_write(
        &self,
        path: &str,
        offset: u64,
        _truncate: bool,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let target = self.resolve(path).await;
        let stream_arc = self.stream.clone();
        let (writer, reader) = tokio::io::duplex(256 * 1024);
        let (init_tx, init_rx) = tokio::sync::oneshot::channel::<CoreResult<()>>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<std::io::Result<()>>();
        let cancel = CancellationToken::new();
        let cancel_guard = cancel.clone().drop_guard();
        let committed = Arc::new(AtomicBool::new(false));
        let committed_bg = committed.clone();

        tokio::spawn(async move {
            // The writer fails when this is dropped, so the result has to be sent before.
            let mut reader = reader;
            let Some(mut ftp) = lock_for_transfer(&stream_arc, &cancel).await else {
                return;
            };
            let opened = match Box::pin(ftp.check_protection()).await {
                Ok(()) => ftp.open_data(DataCommand::Write(&target, offset)).await,
                Err(e) => Err(e),
            };
            let data = match opened {
                Ok(d) => {
                    let _ = init_tx.send(Ok(()));
                    d
                }
                Err(e) => {
                    let _ = init_tx.send(Err(map_ftp_err(e)));
                    return;
                }
            };
            let transfer_res = ftp
                .send(data, &target, offset, &mut reader, &committed_bg, &cancel)
                .await;
            let _ = done_tx.send(transfer_res);
        });

        match init_rx.await {
            Ok(Ok(())) => Ok(Box::new(PipeWriter {
                inner: writer,
                committed,
                done_rx: Some(done_rx),
                _cancel: cancel_guard,
            })),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(CoreError::ConnectionLost(
                "FTP write task terminated unexpectedly".into(),
            )),
        }
    }

    async fn close(&self) -> CoreResult<()> {
        self.keepalive_stop.notify_waiters();
        if let Ok(mut guard) = self.keepalive_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
        // A paused transfer can hold the connection for any time. It ends with its stream.
        let _ = tokio::time::timeout(CLOSE_LIMIT, async {
            let mut ftp = self.stream.lock().await;
            if ftp.check().is_ok() {
                let _ = ftp.quit().await;
                ftp.ftp = Err("the FTP session is closed".into());
            }
        })
        .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscp_core::{directory_behind_link, plan_download};
    use std::collections::{BTreeMap, HashMap};
    use std::time::UNIX_EPOCH;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;

    const DOT: &str = "drwxr-xr-x 2 ftp ftp 4096 Dec 25  2024 .";

    #[test]
    fn formats_ipv6_hosts_with_brackets() {
        assert_eq!(format_host_port("::1", 21), "[::1]:21");
        assert_eq!(format_host_port("[::1]", 21), "[::1]:21");
        assert_eq!(format_host_port("ftp.example.com", 21), "ftp.example.com:21");
    }

    #[test]
    fn passive_address_choice() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (public, other_public) = (ip("203.0.113.5"), ip("198.51.100.7"));

        // Direct: unusable addresses are replaced by the peer, usable ones are respected.
        for unusable in [
            "10.0.0.5",
            "172.20.1.1",
            "192.168.1.5",
            "127.0.0.1",
            "169.254.3.4",
            "100.64.0.9",
            "0.0.0.0",
        ] {
            assert_eq!(passive_data_host(ip(unusable), public, None), "203.0.113.5");
        }
        assert_eq!(passive_data_host(other_public, public, None), "198.51.100.7");
        assert_eq!(passive_data_host(ip("172.32.0.1"), public, None), "172.32.0.1");
        let local = ip("192.168.1.5");
        assert_eq!(passive_data_host(local, local, None), "192.168.1.5");
        assert_eq!(passive_data_host(ip("fd00::5"), ip("2001:db8::1"), None), "2001:db8::1");

        // Proxied: the peer is the proxy, so the configured host stands for the server.
        let proxy = ip("192.0.2.1");
        let host = Some("ftp.example.com");
        assert_eq!(passive_data_host(ip("10.0.0.5"), proxy, host), "ftp.example.com");
        assert_eq!(passive_data_host(proxy, proxy, host), "ftp.example.com");
        assert_eq!(passive_data_host(public, proxy, host), "203.0.113.5");
    }

    /// Content and abilities of the test server.
    struct FakeServer {
        features: &'static [&'static str],
        /// Where the login leads.
        home: &'static str,
        /// Lines listed for each directory that can be entered.
        directories: HashMap<&'static str, &'static [&'static str]>,
        /// Paths that `DELE` deletes.
        files: &'static [&'static str],
        /// Replies to `MDTM`.
        times: HashMap<&'static str, &'static str>,
        /// Answer an unknown option of `LIST` as a file mask that matches nothing.
        option_is_mask: bool,
        /// Reply to `MLST` for a path that is not on the disk.
        mlst_reply: &'static str,
        /// Files that can be renamed, in addition to the fixed content above.
        disk: Disk,
        /// Commands that always get the same reply.
        replies: &'static [(&'static str, &'static str)],
        /// Happens once, at the given command.
        trouble: std::sync::Mutex<Option<(&'static str, Trouble)>>,
        commands: std::sync::Mutex<Vec<String>>,
    }

    #[derive(Debug, Clone, Copy)]
    enum Trouble {
        HangUp,
        /// The reply comes after [`LATE`].
        Delay,
        /// Announced end of the connection.
        Closing,
    }

    const LATE: Duration = Duration::from_millis(300);

    /// Paths with the contents of files; `None` is a directory.
    #[derive(Default)]
    struct Disk {
        files: std::sync::Mutex<BTreeMap<String, Option<String>>>,
        ignores_case: bool,
        /// `RNTO` deletes an existing target first; otherwise it refuses one.
        deletes_target: bool,
        /// File that cannot be renamed.
        locked: &'static str,
        /// Name that no file can get.
        forbidden: &'static str,
        /// Paths that are shown as links, without telling where they lead, as by ProFTPD.
        links: &'static [&'static str],
        rename_from: std::sync::Mutex<Option<String>>,
    }

    impl Disk {
        fn new(files: &[(&str, Option<&str>)]) -> Self {
            let owned = |(path, data): &(&str, Option<&str>)| {
                (path.to_string(), data.map(str::to_string))
            };
            Self {
                files: std::sync::Mutex::new(files.iter().map(owned).collect()),
                ..Self::default()
            }
        }

        /// The path as it is stored.
        fn find(&self, path: &str) -> Option<String> {
            let files = self.files.lock().unwrap();
            let same = |stored: &&String| {
                *stored == path
                    || (self.ignores_case && stored.to_lowercase() == path.to_lowercase())
            };
            files.keys().find(same).cloned()
        }

        fn is_directory(&self, path: &str) -> bool {
            let found = self.find(path);
            found.is_some_and(|stored| self.files.lock().unwrap()[&stored].is_none())
        }

        fn listing(&self, dir: &str, facts: bool) -> Vec<String> {
            let files = self.files.lock().unwrap();
            let line = |(path, data): (&String, &Option<String>)| {
                let name = path.rsplit('/').next().unwrap();
                match (parent_remote_path(path) == dir, facts, data) {
                    (false, ..) => None,
                    (_, true, _) if self.links.contains(&path.as_str()) => {
                        Some(format!("type=OS.unix=symlink; {name}"))
                    }
                    (_, true, Some(data)) => Some(format!("type=file;size={}; {name}", data.len())),
                    (_, true, None) => Some(format!("type=dir; {name}")),
                    (_, false, Some(data)) => {
                        Some(format!("-rw-r--r-- 1 ftp ftp {} Dec 25  2024 {name}", data.len()))
                    }
                    (_, false, None) => {
                        Some(format!("drwxr-xr-x 2 ftp ftp 4096 Dec 25  2024 {name}"))
                    }
                }
            };
            files.iter().filter_map(line).collect()
        }

        /// Reply to a command about one path, `None` if the disk has nothing to do with it.
        fn answer(&self, command: &str, path: &str) -> Option<String> {
            let found = self.find(path);
            Some(match command {
                "MLST" if self.links.contains(&path) => {
                    format!("250-Listing\r\n type=OS.unix=symlink; {path}\r\n250 End")
                }
                "MLST" => {
                    let stored = found?;
                    let kind = if self.is_directory(&stored) { "dir" } else { "file" };
                    format!("250-Listing\r\n type={kind}; {stored}\r\n250 End")
                }
                "SIZE" if self.is_directory(path) => "550 not a regular file".into(),
                "SIZE" => {
                    let size = self.files.lock().unwrap()[&found?].as_ref().unwrap().len();
                    format!("213 {size}")
                }
                "DELE" if self.is_directory(path) => "550 not a regular file".into(),
                "DELE" => {
                    self.files.lock().unwrap().remove(&found?);
                    "250 deleted".into()
                }
                "RNFR" if path == self.locked => "550 The file is used by another process.".into(),
                "RNFR" => {
                    *self.rename_from.lock().unwrap() = Some(found?);
                    "350 ready".into()
                }
                "RNTO" if path == self.forbidden => "553 This name is not allowed.".into(),
                "RNTO" => {
                    let from = self.rename_from.lock().unwrap().take()?;
                    let mut files = self.files.lock().unwrap();
                    match found {
                        Some(target) if self.deletes_target => drop(files.remove(&target)),
                        Some(_) => return Some("550 The file already exists.".into()),
                        None => {}
                    }
                    let Some(data) = files.remove(&from) else {
                        return Some("550 No such file or directory.".into());
                    };
                    files.insert(path.to_string(), data);
                    "250 renamed".into()
                }
                _ => return None,
            })
        }
    }

    impl Default for FakeServer {
        fn default() -> Self {
            Self {
                features: &["MLST type*;size*;modify*;", "MDTM", "MFMT"],
                home: "/",
                directories: HashMap::from([("/", ["type=file;size=5; hello.txt"].as_slice())]),
                files: &[],
                times: HashMap::new(),
                option_is_mask: false,
                mlst_reply: "500 unknown command",
                disk: Disk::default(),
                replies: &[],
                trouble: std::sync::Mutex::default(),
                commands: std::sync::Mutex::default(),
            }
        }
    }

    impl FakeServer {
        /// Server without FEAT entries for listings, as vsftpd.
        fn listing(directories: &[(&'static str, &'static [&'static str])]) -> Self {
            Self {
                features: &["EPSV", "MDTM"],
                directories: directories.iter().copied().collect(),
                ..Self::default()
            }
        }

        /// Server with files that can be renamed; without `MLST`, as vsftpd or IIS, if asked for.
        fn with_disk(disk: Disk, mlst: bool) -> Self {
            let mut server = Self::listing(&[("/", &[])]);
            if mlst {
                server.features = Self::default().features;
            }
            server.mlst_reply = "550 No such file or directory.";
            server.disk = disk;
            server
        }

        /// Names and contents of the files on the disk.
        fn files(&self) -> Vec<(String, Option<String>)> {
            self.disk.files.lock().unwrap().clone().into_iter().collect()
        }

        fn sent(&self, name: &str) -> Vec<String> {
            let commands = self.commands.lock().unwrap();
            let matching = commands.iter().filter(|c| c.starts_with(name));
            matching.cloned().collect()
        }

        async fn start(self) -> (Arc<Self>, FtpFileSystem) {
            let server = Arc::new(self);
            let addr = start_ftp_server(server.clone(), "127.0.0.1:0").await.unwrap();
            (server, FtpFileSystem::connect(&ftp_config(addr)).await.unwrap())
        }
    }

    /// FTP server whose PASV reply carries an address that cannot be reached; EPSV is the only
    /// passive command on IPv6.
    async fn start_ftp_server(server: Arc<FakeServer>, bind: &str) -> Option<SocketAddr> {
        let control = TcpListener::bind(bind).await.ok()?;
        let addr = control.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((socket, _)) = control.accept().await {
                tokio::spawn(serve_ftp_client(server.clone(), socket, addr.ip()));
            }
        });
        Some(addr)
    }

    async fn serve_ftp_client(server: Arc<FakeServer>, socket: TcpStream, ip: IpAddr) {
        let (reader, mut writer) = socket.into_split();
        let mut lines = BufReader::new(reader).split(b'\n');
        let mut data: Option<TcpListener> = None;
        let mut cwd = server.home.to_string();
        writer.write_all(b"220 ready\r\n").await.unwrap();
        while let Ok(Some(line)) = lines.next_segment().await {
            let line = decode_name(line.strip_suffix(b"\r").unwrap_or(&line));
            server.commands.lock().unwrap().push(line.clone());
            let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
            let trouble = server.trouble.lock().unwrap().take_if(|(at, _)| *at == command);
            match trouble {
                Some((_, Trouble::HangUp)) => return,
                Some((_, Trouble::Delay)) => tokio::time::sleep(LATE).await,
                Some((_, Trouble::Closing)) => {
                    let _ = writer.write_all(b"421 Timeout.\r\n").await;
                    return;
                }
                None => {}
            }
            let fixed = server.replies.iter().find(|(name, _)| *name == command);
            let from_disk = server.disk.answer(command, argument);
            let reply = match command {
                _ if fixed.is_some() => fixed.unwrap().1.into(),
                _ if from_disk.is_some() => from_disk.unwrap(),
                "USER" => "331 password please".to_string(),
                "PASS" if argument == "secret" => "230 logged in".into(),
                "PASS" => "530 login incorrect".into(),
                "FEAT" if server.features.is_empty() => "211 no features".into(),
                "FEAT" => {
                    let names = server.features.join("\r\n ");
                    format!("211-Features:\r\n {names}\r\n211 End")
                }
                "TYPE" | "NOOP" => "200 ok".into(),
                "PWD" => format!("257 \"{cwd}\" is the current directory"),
                "CWD"
                    if server.directories.contains_key(argument)
                        || server.disk.is_directory(argument) =>
                {
                    cwd = argument.to_string();
                    "250 ok".into()
                }
                "CWD" if argument == "/secret" => "550 Permission denied.".into(),
                "CWD" => "550 Failed to change directory.".into(),
                "DELE" if server.files.contains(&argument) => "250 deleted".into(),
                "DELE" => "550 Delete operation failed.".into(),
                "RMD" if server.directories.contains_key(argument) => "250 removed".into(),
                "RMD" => "550 Remove directory operation failed.".into(),
                "MFMT" => "213 done".into(),
                "MDTM" if argument.starts_with("2020") => "253 Date/time changed okay.".into(),
                "MDTM" => match server.times.get(argument) {
                    Some(time) => format!("213 {time}"),
                    None => "550 no such file".into(),
                },
                "PASV" | "EPSV" if (command == "EPSV") != ip.is_ipv6() => "522 wrong family".into(),
                "PASV" | "EPSV" => {
                    let listener = TcpListener::bind((ip, 0)).await.unwrap();
                    let port = listener.local_addr().unwrap().port();
                    data = Some(listener);
                    if ip.is_ipv6() {
                        format!("229 Entering Extended Passive Mode (|||{port}|)")
                    } else {
                        format!("227 ok (10,255,255,1,{},{})", port / 256, port % 256)
                    }
                }
                "MLST" => server.mlst_reply.into(),
                "RNFR" => "550 No such file or directory.".into(),
                "SIZE" => "550 Could not get file size.".into(),
                "MLSD" | "LIST" | "RETR" => {
                    let (mut transfer, _) = data.take().unwrap().accept().await.unwrap();
                    writer.write_all(b"150 here it comes\r\n").await.unwrap();
                    if command == "RETR" {
                        let content = server.disk.files.lock().unwrap()[argument].clone().unwrap();
                        transfer.write_all(content.as_bytes()).await.unwrap();
                    } else if argument.is_empty() || !server.option_is_mask {
                        let fixed = server.directories.get(cwd.as_str()).copied().unwrap_or(&[]);
                        let mut listed: Vec<String> = fixed.iter().map(|l| l.to_string()).collect();
                        listed.extend(server.disk.listing(&cwd, command == "MLSD"));
                        let text = listed.join("\r\n") + "\r\n";
                        transfer.write_all(&encode_name(&text)).await.unwrap();
                    }
                    drop(transfer);
                    "226 done".into()
                }
                _ => "500 unknown command".into(),
            };
            let reply = format!("{reply}\r\n");
            if writer.write_all(&encode_name(&reply)).await.is_err() {
                return;
            }
        }
    }

    /// HTTP CONNECT proxy that records the requested targets.
    async fn start_proxy() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let targets = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = targets.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let mut client = BufReader::new(client);
                    let mut request = String::new();
                    client.read_line(&mut request).await.unwrap();
                    let mut header = String::new();
                    while header != "\r\n" {
                        header.clear();
                        client.read_line(&mut header).await.unwrap();
                    }
                    let target = request.split(' ').nth(1).unwrap().to_string();
                    recorded.lock().unwrap().push(target.clone());
                    let mut upstream = TcpStream::connect(target).await.unwrap();
                    client.write_all(b"HTTP/1.1 200 ok\r\n\r\n").await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        (port, targets)
    }

    fn ftp_config(server: SocketAddr) -> SessionConfig {
        SessionConfig {
            protocol: Protocol::Ftp,
            host: server.ip().to_string(),
            port: server.port(),
            username: "bob".into(),
            auth: AuthMethod::Password("secret".into()),
            timeout_secs: 5,
            ..Default::default()
        }
    }

    async fn assert_lists_one_file(config: &SessionConfig) {
        let fs = FtpFileSystem::connect(config).await.unwrap();
        let entries = fs.list_dir("/").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello.txt");
    }

    #[tokio::test]
    async fn passive_mode_survives_an_unroutable_address() {
        let server = start_ftp_server(Arc::default(), "127.0.0.1:0").await.unwrap();
        assert_lists_one_file(&ftp_config(server)).await;
    }

    #[tokio::test]
    async fn ipv6_control_connection_uses_epsv() {
        // Skipped on machines without IPv6.
        if let Some(server) = start_ftp_server(Arc::default(), "[::1]:0").await {
            assert_lists_one_file(&ftp_config(server)).await;
        }
    }

    #[tokio::test]
    async fn data_connection_goes_through_the_proxy() {
        let server = start_ftp_server(Arc::default(), "127.0.0.1:0").await.unwrap();
        let (port, targets) = start_proxy().await;
        let mut config = ftp_config(server);
        config.proxy = ProxyConfig::HttpConnect {
            host: "127.0.0.1".into(),
            port,
            username: None,
            password: None,
        };
        assert_lists_one_file(&config).await;

        let targets = targets.lock().unwrap().clone();
        assert_eq!(targets.len(), 2, "{targets:?}");
        assert_eq!(targets[0], server.to_string());
        assert!(targets[1].starts_with("127.0.0.1:"), "{targets:?}");

        // Active mode would bypass the proxy.
        config.ftp_passive = false;
        let refused = FtpFileSystem::connect(&config).await.err().unwrap();
        assert!(matches!(refused, CoreError::InvalidConfig(_)), "{refused}");
    }

    fn names(entries: &[RemoteEntry]) -> Vec<&str> {
        entries.iter().map(|e| e.name.as_str()).collect()
    }

    #[tokio::test]
    async fn directory_that_cannot_be_opened_is_not_empty() {
        let (server, fs) = FakeServer::listing(&[
            ("/", &[DOT, "-rw-r--r-- 1 ftp ftp 5 Dec 25  2024 file name"]),
            ("/empty", &[DOT]),
            // vsftpd lets enter a directory without the right to read it, and lists nothing.
            ("/unreadable", &[]),
        ])
        .start()
        .await;

        // The first listing of the session already has to notice it.
        let unreadable = fs.list_dir("/unreadable").await;
        assert!(matches!(unreadable, Err(CoreError::PermissionDenied(_))), "{unreadable:?}");
        assert!(matches!(fs.list_dir("/missing").await, Err(CoreError::NotFound(_))));
        assert!(matches!(fs.list_dir("/secret").await, Err(CoreError::PermissionDenied(_))));

        assert_eq!(names(&fs.list_dir("/").await.unwrap()), ["file name"]);
        assert!(fs.list_dir("/empty").await.unwrap().is_empty());
        assert!(fs.list_dir("/unreadable").await.is_err());
        assert!(server.sent("MLSD").is_empty());
    }

    #[tokio::test]
    async fn plain_list_serves_servers_without_options() {
        let mut server = FakeServer::listing(&[
            ("/", &["total 1", "12-25-24  09:15AM  5 file"]),
            ("/empty", &[]),
        ]);
        server.option_is_mask = true;
        let (server, fs) = server.start().await;
        assert!(fs.list_dir("/empty").await.unwrap().is_empty());
        assert_eq!(names(&fs.list_dir("/").await.unwrap()), ["file"]);
        // Known now: no more attempts with the option.
        let before = server.sent("LIST -a").len();
        fs.list_dir("/").await.unwrap();
        assert_eq!(server.sent("LIST -a").len(), before);
    }

    #[tokio::test]
    async fn line_that_is_not_understood_is_an_error() {
        let (_, fs) = FakeServer::listing(&[(
            "/",
            &[DOT, "-rw-r--r-- 1 ftp ftp 5 Dec 25  2024 known", "+i83,m82,\u{1b}[31mr,\tnew file"],
        )])
        .start()
        .await;
        let error = fs.list_dir("/").await.unwrap_err().to_string();
        assert!(error.contains("+i83,m82,[31mr,new file"), "{error}");
    }

    #[tokio::test]
    async fn times_of_list_are_converted_with_the_detected_offset() {
        let mut server = FakeServer::listing(&[(
            "/",
            &[
                "drwxr-xr-x 2 ftp ftp 4096 2025-12-25 05:00 dir",
                "-rw-r--r-- 1 ftp ftp 5 Dec 25  2024 old",
                "-rw-r--r-- 1 ftp ftp 5 2025-12-25 05:30 changed",
                "-rw-r--r-- 1 ftp ftp 5 2025-12-25 05:30 file",
            ],
        )]);
        // The server runs at +03:30; "changed" was written to after the listing.
        server.times = HashMap::from([
            ("/changed", "20251225020700"),
            ("/file", "20251225020041"),
        ]);
        let (server, fs) = server.start().await;
        for _ in 0..2 {
            let entries = fs.list_dir("/").await.unwrap();
            let file = entries.iter().find(|e| e.name == "file").unwrap();
            let expected = UNIX_EPOCH + Duration::from_secs(1_766_628_000);
            assert_eq!(file.modified, Some(expected));
        }
        // Detected once per session
        assert_eq!(server.sent("MDTM"), ["MDTM /changed", "MDTM /file"]);
    }

    #[tokio::test]
    async fn upload_time_is_set_with_the_command_the_server_knows() {
        let time = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        for (features, expected) in [
            (["MFMT", "MDTM"].as_slice(), "MFMT 20200913122640 /a file"),
            (["MDTM"].as_slice(), "MDTM 20200913122640 /a file"),
        ] {
            let server = FakeServer {
                features,
                ..FakeServer::default()
            };
            let (server, fs) = server.start().await;
            assert!(fs.capabilities().contains(FsCapabilities::PRESERVE_TIMESTAMP));
            fs.set_modified("/a file", time).await.unwrap();
            assert_eq!(server.sent(&expected[..5]), [expected]);
        }

        let server = FakeServer {
            features: &[],
            ..FakeServer::default()
        };
        let (_, fs) = server.start().await;
        assert!(!fs.capabilities().contains(FsCapabilities::PRESERVE_TIMESTAMP));
        let unsupported = fs.set_modified("/a file", time).await;
        assert!(matches!(unsupported, Err(CoreError::UnsupportedCapability(_))));
    }

    #[tokio::test]
    async fn deleting_a_linked_directory_keeps_the_contents_of_its_target() {
        let mut server = FakeServer::listing(&[
            (
                "/",
                &[
                    DOT,
                    "lrwxrwxrwx 1 ftp ftp 4 Dec 25  2024 link -> real",
                    "drwxr-xr-x 2 ftp ftp 4096 Dec 25  2024 real",
                ],
            ),
            ("/link", &[DOT, "-rw-r--r-- 1 ftp ftp 5 Dec 25  2024 precious"]),
            ("/real", &[DOT, "-rw-r--r-- 1 ftp ftp 5 Dec 25  2024 precious"]),
            // The server shows the link inside as a directory.
            ("/tree", &[DOT, "drwxr-xr-x 2 ftp ftp 4096 Dec 25  2024 inner"]),
            ("/tree/inner", &[DOT, "-rw-r--r-- 1 ftp ftp 5 Dec 25  2024 precious"]),
        ]);
        server.files = &["/link", "/real/precious", "/tree/inner", "/tree/inner/precious"];
        let (server, fs) = server.start().await;

        assert_eq!(fs.lstat("/link").await.unwrap().kind, EntryKind::Symlink);
        assert_eq!(fs.lstat("/real").await.unwrap().kind, EntryKind::Directory);

        fs.remove_dir("/link", true).await.unwrap();
        fs.remove_dir("/tree", true).await.unwrap();
        assert_eq!(server.sent("DELE"), ["DELE /link", "DELE /tree", "DELE /tree/inner"]);
        assert_eq!(server.sent("RMD"), ["RMD /tree"]);

        // A real directory is emptied and removed.
        fs.remove_dir("/real", true).await.unwrap();
        assert_eq!(server.sent("DELE /real/"), ["DELE /real/precious"]);
        assert_eq!(server.sent("RMD"), ["RMD /tree", "RMD /real"]);
    }

    #[tokio::test]
    async fn link_without_a_target_is_followed_by_the_server() {
        let disk = Disk {
            links: &["/tree/broken", "/tree/dir", "/tree/file"],
            ..Disk::new(&[
                ("/tree", None),
                ("/tree/dir", None),
                ("/tree/dir/inside", Some("123")),
                ("/tree/file", Some("12345")),
            ])
        };
        let mut server = FakeServer::with_disk(disk, true);
        server.directories.insert("/tree", &["type=OS.unix=symlink; broken"]);
        let (_, fs) = server.start().await;

        for (path, kind, size) in [
            ("/tree/broken", EntryKind::Symlink, 0),
            ("/tree/dir", EntryKind::Directory, 0),
            ("/tree/file", EntryKind::File, 5),
        ] {
            // What deletes files has to see the link itself.
            assert_eq!(fs.lstat(path).await.unwrap().kind, EntryKind::Symlink, "{path}");
            let behind = fs.stat(path).await.unwrap();
            assert_eq!((behind.kind, behind.size), (kind, size), "{path}");
            let directory = directory_behind_link(&fs, path).await.unwrap();
            let expected = (kind == EntryKind::Directory).then_some(path);
            assert_eq!(directory.as_deref(), expected);
        }

        let planned = async |path: &str| {
            let (options, cancel) = (Default::default(), CancellationToken::new());
            let chosen = [fs.lstat(path).await.unwrap()];
            let plan = plan_download(&fs, &chosen, &options, &cancel).await.unwrap();
            let files = plan.into_iter().filter(|item| !item.is_dir);
            files.map(|item| (item.remote_path, item.size)).collect::<Vec<_>>()
        };
        assert_eq!(planned("/tree").await, [("/tree/file".to_string(), 5)]);
        assert_eq!(planned("/tree/dir").await, [("/tree/dir/inside".to_string(), 3)]);
    }

    fn content(path: &str, data: &str) -> (String, Option<String>) {
        (path.to_string(), Some(data.to_string()))
    }

    #[tokio::test]
    async fn rename_never_replaces_anything_unless_asked() {
        for mlst in [true, false] {
            let disk = Disk {
                deletes_target: true,
                ..Disk::new(&[
                    ("/a", Some("new")),
                    ("/b", Some("old")),
                    ("/dir", None),
                    ("/dir/file", Some("inside")),
                ])
            };
            let (server, fs) = FakeServer::with_disk(disk, mlst).start().await;
            let before = server.files();
            for (from, to, overwrite) in [
                ("/a", "/b", false),
                ("/a", "/dir", false),
                // Not even then, whatever the server would do with the directory.
                ("/a", "/dir", true),
                ("/dir", "/b", false),
            ] {
                let refused = fs.rename(from, to, overwrite).await;
                assert!(matches!(refused, Err(CoreError::AlreadyExists(_))), "{refused:?}");
            }
            assert_eq!(server.files(), before);
            assert!(server.sent("RN").is_empty() && server.sent("DELE").is_empty());

            fs.rename("/a", "/dir/new", false).await.unwrap();
            fs.rename("/dir/new", "/b", true).await.unwrap();
            assert_eq!(server.files()[0], content("/b", "new"));
            assert!(server.sent("DELE").is_empty());
        }
    }

    #[tokio::test]
    async fn failed_lookup_is_not_a_free_name() {
        for mlst in [true, false] {
            let disk = Disk::new(&[("/a", Some("new"))]);
            let mut server = FakeServer::with_disk(disk, mlst);
            // Neither MLST nor SIZE nor CWD show a broken link, but the listing does.
            server.directories.insert(
                "/links",
                &[DOT, "lrwxrwxrwx 1 ftp ftp 4 Dec 25  2024 broken -> gone"],
            );
            server.mlst_reply = "550 Request refused.";
            let (server, fs) = server.start().await;
            let refused = fs.rename("/a", "/links/broken", false).await;
            assert!(matches!(refused, Err(CoreError::AlreadyExists(_))), "{refused:?}");
            // The directory of the target cannot be read.
            let refused = fs.rename("/a", "/secret/b", false).await;
            assert!(matches!(refused, Err(CoreError::PermissionDenied(_))), "{refused:?}");
            assert!(server.sent("RNFR").is_empty());
        }
    }

    #[tokio::test]
    async fn case_change_never_deletes_the_file() {
        let (lower, upper) = ("/dir/b\u{e1}o c\u{e1}o.txt", "/dir/B\u{c1}O C\u{c1}O.TXT");
        for (mlst, overwrite) in [(true, true), (true, false), (false, true), (false, false)] {
            for deletes_target in [true, false] {
                let disk = Disk {
                    ignores_case: true,
                    deletes_target,
                    ..Disk::new(&[("/dir", None), (lower, Some("important"))])
                };
                let (server, fs) = FakeServer::with_disk(disk, mlst).start().await;
                fs.rename(lower, upper, overwrite).await.unwrap();
                assert_eq!(server.files()[1..], [content(upper, "important")]);
                fs.rename("/dir", "/Dir", overwrite).await.unwrap();
                assert_eq!(server.files()[0], ("/Dir".to_string(), None));
            }
        }
    }

    #[tokio::test]
    async fn names_that_differ_in_case_are_two_files_on_unix() {
        for mlst in [true, false] {
            let disk = Disk {
                deletes_target: true,
                ..Disk::new(&[("/a", Some("new")), ("/A", Some("old"))])
            };
            let (server, fs) = FakeServer::with_disk(disk, mlst).start().await;
            let refused = fs.rename("/a", "/A", false).await;
            assert!(matches!(refused, Err(CoreError::AlreadyExists(_))), "{refused:?}");
            assert_eq!(server.files(), [content("/A", "old"), content("/a", "new")]);
            fs.rename("/a", "/A", true).await.unwrap();
            assert_eq!(server.files(), [content("/A", "new")]);
            // Nothing is in the way, so one step is enough.
            fs.rename("/A", "/a", false).await.unwrap();
            assert_eq!(server.sent("RNTO"), ["RNTO /A", "RNTO /a"]);
        }
    }

    #[tokio::test]
    async fn refused_target_is_moved_aside_and_deleted_last() {
        let disk = Disk::new(&[("/a", Some("new")), ("/b", Some("old"))]);
        let (server, fs) = FakeServer::with_disk(disk, false).start().await;
        fs.rename("/a", "/b", true).await.unwrap();
        assert_eq!(server.files(), [content("/b", "new")]);
        let sent = server.sent("");
        let renamed = sent.iter().rposition(|c| c == "RNTO /b").unwrap();
        let deleted = sent.iter().position(|c| c.starts_with("DELE")).unwrap();
        assert!(renamed < deleted, "{sent:?}");
        assert_eq!(server.sent("DELE").len(), 1);
        assert!(server.sent("DELE /b.")[0].ends_with(".rscpold"));
    }

    #[tokio::test]
    async fn target_survives_a_failed_rename() {
        let files = [("/a", Some("new")), ("/b", Some("old"))];
        let untouched = [content("/a", "new"), content("/b", "old")];

        let mut disk = Disk::new(&files);
        disk.locked = "/a";
        let (server, fs) = FakeServer::with_disk(disk, false).start().await;
        let error = fs.rename("/a", "/b", true).await.unwrap_err().to_string();
        assert!(error.contains("used by another process"), "{error}");
        assert_eq!(server.files(), untouched);

        let missing = fs.rename("/missing", "/b", true).await;
        assert!(matches!(missing, Err(CoreError::NotFound(_))), "{missing:?}");
        assert_eq!(server.files(), untouched);

        // It cannot be moved back either, so the error has to tell where it is.
        let mut disk = Disk::new(&files);
        disk.forbidden = "/b";
        let (server, fs) = FakeServer::with_disk(disk, false).start().await;
        let error = fs.rename("/a", "/b", true).await.unwrap_err().to_string();
        let stored = server.files();
        assert_eq!(stored[0], untouched[0]);
        assert_eq!(stored[1].1.as_deref(), Some("old"));
        assert!(error.contains(&stored[1].0), "{error}");
    }

    /// Server without `MLST`, unless other replies are given, with the file `/dir/file`.
    fn server_with_a_file(replies: &'static [(&'static str, &'static str)]) -> FakeServer {
        let disk = Disk::new(&[("/dir", None), ("/dir/file", Some("12345"))]);
        let mut server = FakeServer::with_disk(disk, false);
        server.replies = replies;
        server
    }

    const NO_MLST: (&str, &str) = ("MLST", "500 Unknown command.");

    /// The queue recognizes a server that is full by the code.
    #[tokio::test]
    async fn server_that_is_full_is_told_from_a_lost_connection() {
        let mut server = server_with_a_file(&[]);
        server.trouble = std::sync::Mutex::new(Some(("PASS", Trouble::Closing)));
        let addr = start_ftp_server(Arc::new(server), "127.0.0.1:0").await.unwrap();
        let full = FtpFileSystem::connect(&ftp_config(addr)).await.err().unwrap();
        assert!(matches!(&full, CoreError::ConnectionLost(why) if why.contains("[421]")), "{full:?}");
    }

    #[tokio::test]
    async fn lost_connection_is_not_a_missing_file() {
        for trouble in [Trouble::HangUp, Trouble::Delay, Trouble::Closing] {
            for (command, path) in [
                ("MLST", "/dir/file"),
                ("SIZE", "/dir/file"),
                ("MDTM", "/dir/file"),
                ("CWD", "/dir"),
                ("NOOP", "/dir/file"),
            ] {
                let mut server = server_with_a_file(&[NO_MLST]);
                server.trouble = std::sync::Mutex::new(Some((command, trouble)));
                let (_, fs) = server.start().await;
                fs.stream.lock().await.reply_timeout = LATE / 3;
                if command == "NOOP" {
                    let _ = fs.stream.lock().await.noop().await;
                } else {
                    let lost = fs.stat(path).await;
                    let expected = matches!(lost, Err(CoreError::ConnectionLost(_)));
                    assert!(expected, "{command} {trouble:?}: {lost:?}");
                }
                // The late reply is not taken for the one to the next command.
                if matches!(trouble, Trouble::Delay) {
                    tokio::time::sleep(LATE).await;
                }
                for lost in [fs.stat(path).await, fs.lstat(path).await] {
                    let expected = matches!(lost, Err(CoreError::ConnectionLost(_)));
                    assert!(expected, "after {command} {trouble:?}: {lost:?}");
                }
                assert!(matches!(fs.list_dir("/").await, Err(CoreError::ConnectionLost(_))));
                assert!(matches!(fs.mkdir("/dir").await, Err(CoreError::ConnectionLost(_))));
            }
        }
    }

    #[tokio::test]
    async fn lookup_survives_a_lost_connection_by_reconnecting() {
        for command in ["MLST", "SIZE", "MDTM"] {
            let mut server = server_with_a_file(&[NO_MLST]);
            server.trouble = std::sync::Mutex::new(Some((command, Trouble::HangUp)));
            let addr = start_ftp_server(Arc::new(server), "127.0.0.1:0").await.unwrap();
            let factory: rscp_core::reconnect::FsFactory = Arc::new(move || {
                Box::pin(async move {
                    let fs = FtpFileSystem::connect(&ftp_config(addr)).await?;
                    Ok(Arc::new(fs) as Arc<dyn RemoteFileSystem>)
                })
            });
            let fs = rscp_core::ReconnectingFileSystem::connect(factory).await.unwrap();
            assert_eq!(fs.with_max_retries(2).stat("/dir/file").await.unwrap().size, 5);
        }
    }

    #[tokio::test]
    async fn home_is_known_in_a_session_with_a_directory() {
        let server = Arc::new(FakeServer {
            home: "/home/bob",
            ..FakeServer::listing(&[("/home/bob", &[]), ("/data", &[]), ("/data/sub", &[])])
        });
        let addr = start_ftp_server(server.clone(), "127.0.0.1:0").await.unwrap();
        let fs = FtpFileSystem::connect(&ftp_config(addr)).await.unwrap();
        assert_eq!(fs.pwd().await.unwrap(), "/home/bob");
        // Asked only once.
        assert_eq!(server.sent("PWD").len(), 1);
        fs.cd("/data").await.unwrap();
        assert_eq!(fs.home_dir().await.unwrap().as_deref(), Some("/home/bob"));

        let config = SessionConfig {
            initial_remote_dir: Some("/data".into()),
            ..ftp_config(addr)
        };
        let factory: rscp_core::reconnect::FsFactory = Arc::new(move || {
            let config = config.clone();
            Box::pin(async move {
                let fs = FtpFileSystem::connect(&config).await?;
                Ok(Arc::new(fs) as Arc<dyn RemoteFileSystem>)
            })
        });
        let fs = rscp_core::ReconnectingFileSystem::connect(factory).await.unwrap();
        let fs = fs.with_max_retries(2);
        assert_eq!(fs.pwd().await.unwrap(), "/data");
        assert_eq!(fs.home_dir().await.unwrap().as_deref(), Some("/home/bob"));

        // Another connection takes the place of the lost one, and goes to the last directory.
        fs.cd("/data/sub").await.unwrap();
        *server.trouble.lock().unwrap() = Some(("MLST", Trouble::HangUp));
        fs.stat("/data").await.unwrap();
        assert_eq!(server.sent("USER").len(), 3);
        assert_eq!(fs.pwd().await.unwrap(), "/data/sub");
        assert_eq!(fs.home_dir().await.unwrap().as_deref(), Some("/home/bob"));
    }

    #[tokio::test]
    async fn only_a_clear_answer_means_a_missing_file() {
        // Both refusals of vsftpd; no listing is needed.
        let (server, fs) = server_with_a_file(&[NO_MLST]).start().await;
        assert!(matches!(fs.stat("/dir/new").await, Err(CoreError::NotFound(_))));
        assert!(server.sent("LIST").is_empty());
        assert!(matches!(fs.stat("/secret").await, Err(CoreError::PermissionDenied(_))));

        // SIZE does not tell anything, but the listing does.
        for replies in [
            &[NO_MLST, ("SIZE", "500 Unknown command.")],
            &[NO_MLST, ("SIZE", "450 The file is busy.")],
            &[NO_MLST, ("SIZE", "550 Permission denied.")],
        ] {
            let (_, fs) = server_with_a_file(replies).start().await;
            let file = fs.stat("/dir/file").await.unwrap();
            let found = (file.kind, file.size, file.full_path.as_str());
            assert_eq!(found, (EntryKind::File, 5, "/dir/file"), "{replies:?}");
            for missing in ["/dir/new", "/gone/new", "/dir/file/new"] {
                let missing = fs.stat(missing).await;
                assert!(matches!(missing, Err(CoreError::NotFound(_))), "{replies:?} {missing:?}");
            }
            // The directory cannot be listed.
            let hidden = fs.stat("/secret/file").await;
            assert!(matches!(hidden, Err(CoreError::PermissionDenied(_))), "{hidden:?}");
        }

        // Listings often leave out such names.
        let refused = &[NO_MLST, ("SIZE", "550 Permission denied.")];
        let (_, fs) = server_with_a_file(refused).start().await;
        let hidden = fs.stat("/dir/.htaccess").await;
        assert!(matches!(hidden, Err(CoreError::PermissionDenied(_))), "{hidden:?}");

        let mut server = server_with_a_file(&[("MLST", "550 Permission denied.")]);
        server.features = FakeServer::default().features;
        let (_, fs) = server.start().await;
        let denied = fs.stat("/dir/new").await;
        assert!(matches!(denied, Err(CoreError::PermissionDenied(_))), "{denied:?}");
    }

    #[tokio::test]
    async fn refused_listing_tells_nothing_about_a_file() {
        const NO_SIZE: (&str, &str) = ("SIZE", "550 Permission denied.");
        for refused in [
            &[NO_MLST, NO_SIZE, ("LIST", "550 Access is denied.")],
            &[NO_MLST, NO_SIZE, ("LIST", "550 '/dir' cannot be listed")],
            &[NO_MLST, NO_SIZE, ("LIST", "450 LIST not allowed here")],
            &[NO_MLST, NO_SIZE, ("CWD", "553 Not for you.")],
        ] {
            let (_, fs) = server_with_a_file(refused).start().await;
            for path in ["/dir/file", "/dir/new"] {
                let unknown = fs.stat(path).await;
                let expected = matches!(unknown, Err(CoreError::PermissionDenied(_)));
                assert!(expected, "{refused:?} {unknown:?}");
            }
        }

        // The data connection has failed, and an upload would only empty the file.
        for failed in [
            &[NO_MLST, NO_SIZE, ("LIST", "425 Cannot open data connection.")],
            &[NO_MLST, NO_SIZE, ("LIST", "522 SSL connection failed; session reuse required")],
        ] {
            let (_, fs) = server_with_a_file(failed).start().await;
            let failed = fs.stat("/dir/file").await;
            assert!(matches!(failed, Err(CoreError::Protocol(_))), "{failed:?}");
        }
    }

    #[tokio::test]
    async fn reply_to_another_command_is_not_an_answer() {
        let (server, fs) = server_with_a_file(&[NO_MLST, ("CWD", "213 5")]).start().await;
        for _ in 0..2 {
            let lost = fs.stat("/dir").await;
            assert!(matches!(lost, Err(CoreError::ConnectionLost(_))), "{lost:?}");
        }
        assert_eq!(server.sent("CWD").len(), 1);
    }

    #[tokio::test]
    async fn name_with_a_line_break_does_not_end_the_session() {
        let (_, fs) = server_with_a_file(&[NO_MLST]).start().await;
        let refused = fs.stat("/dir/a\r\nDELE file").await;
        assert!(matches!(refused, Err(CoreError::Protocol(_))), "{refused:?}");
        assert!(fs.stat("/dir/file").await.is_ok());
    }

    #[tokio::test]
    async fn names_in_other_encodings_can_be_used() {
        const DIR: &[u8] = b"/\xc4\xbf\xc2\xbc";
        // GBK, and bytes that are spaces in other encodings.
        let names: [&[u8]; 2] = [b"\xce\xe4\xc1\xd6.txt", b"\x85 a\xa0"];
        for (mlst, name) in [true, false].into_iter().flat_map(|mlst| names.map(|n| (mlst, n))) {
            let dir = decode_name(DIR);
            let path = format!("{dir}/{}", decode_name(name));
            let disk = Disk::new(&[(dir.as_str(), None), (path.as_str(), Some("12345"))]);
            let (server, fs) = FakeServer::with_disk(disk, mlst).start().await;

            assert_eq!(fs.cd(&dir).await.unwrap(), dir);
            let listed = fs.list_dir(".").await.unwrap();
            let listed: Vec<_> = listed.iter().map(|e| (e.full_path.as_str(), e.size)).collect();
            assert_eq!(listed, [(path.as_str(), 5)]);
            assert_eq!(fs.stat(&path).await.unwrap().full_path, path);
            let mut content = String::new();
            let mut reader = fs.open_read(&path, 0).await.unwrap();
            reader.read_to_string(&mut content).await.unwrap();
            assert_eq!(content, "12345");
            fs.rename(&path, "/new", false).await.unwrap();
            fs.rename("/new", &path, false).await.unwrap();
            fs.remove_file(&path).await.unwrap();

            assert_eq!(server.files(), [(dir, None)]);
            for command in ["RETR", "RNFR", "RNTO", "DELE"] {
                let expected = [command.as_bytes(), b" ", DIR, b"/", name].concat();
                let sent = server.sent(command);
                assert!(sent.iter().any(|line| *encode_name(line) == *expected), "{sent:?}");
            }
        }
    }

    #[tokio::test]
    async fn refusal_that_repeats_a_name_is_understood() {
        let server = FakeServer {
            replies: &[("MLST", "550 \u{10FECE}\u{10FEE4}: Permission denied.")],
            ..FakeServer::default()
        };
        let (_, fs) = server.start().await;
        let denied = fs.stat("/file").await;
        assert!(
            matches!(&denied, Err(CoreError::PermissionDenied(e)) if e.contains("denied.")),
            "{denied:?}"
        );
    }

    #[tokio::test]
    async fn utf8_is_switched_on_when_offered() {
        // Refusals do not matter.
        for replies in [[("CLNT", "200 ok"), ("OPTS", "200 ok")].as_slice(), &[]] {
            for (features, expected) in [
                (["CLNT", "UTF8"].as_slice(), ["CLNT RustSCP", "OPTS UTF8 ON"].as_slice()),
                (&["UTF8"], &["OPTS UTF8 ON"]),
                (&["CLNT"], &[]),
            ] {
                let server = Arc::new(FakeServer {
                    features,
                    replies,
                    ..FakeServer::default()
                });
                let addr = start_ftp_server(server.clone(), "127.0.0.1:0").await.unwrap();
                let mut config = ftp_config(addr);
                // The user has the last word.
                config.ftp_post_login_cmds = vec!["OPTS UTF8 OFF".into()];
                FtpFileSystem::connect(&config).await.unwrap();

                let sent = server.sent("");
                let after_features = sent.iter().skip_while(|c| *c != "FEAT").skip(1);
                let sent: Vec<_> = after_features.take_while(|c| *c != "PWD").collect();
                assert_eq!(sent, [expected, &["OPTS UTF8 OFF"]].concat());
            }
        }
    }

    #[tokio::test]
    async fn directory_without_access_is_not_a_missing_one() {
        let (_, fs) = FakeServer::listing(&[(
            "/",
            &[
                DOT,
                "drwx------ 2 root root 4096 Dec 25  2024 private",
                "-rw-r--r-- 1 ftp ftp 5 Dec 25  2024 file",
            ],
        )])
        .start()
        .await;
        // The server gives the same reply in all cases.
        let private = fs.list_dir("/private").await;
        assert!(matches!(private, Err(CoreError::PermissionDenied(_))), "{private:?}");
        assert!(matches!(fs.list_dir("/file").await, Err(CoreError::InvalidPath(_))));
        assert!(matches!(fs.list_dir("/missing").await, Err(CoreError::NotFound(_))));
        assert!(matches!(fs.list_dir("/missing/dir").await, Err(CoreError::NotFound(_))));
    }

    #[tokio::test]
    async fn wrong_password_is_an_authentication_failure() {
        let server = start_ftp_server(Arc::default(), "127.0.0.1:0").await.unwrap();
        let mut config = ftp_config(server);
        config.auth = AuthMethod::Password("wrong".into());
        let err = FtpFileSystem::connect(&config).await.err().unwrap();
        assert!(matches!(err, CoreError::AuthFailed(_)), "{err}");
    }

    #[tokio::test]
    async fn pipe_reader_propagates_background_error_at_eof() {
        let (mut tx_stream, rx_stream) = tokio::io::duplex(64);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        tx_stream.write_all(b"partial").await.unwrap();
        drop(tx_stream);
        done_tx
            .send(Err(std::io::Error::other("550 permission denied")))
            .unwrap();

        let mut reader = PipeReader {
            inner: rx_stream,
            done_rx: Some(done_rx),
            _cancel: CancellationToken::new().drop_guard(),
        };
        let mut out = Vec::new();
        let err = reader.read_to_end(&mut out).await.unwrap_err();
        assert!(err.to_string().contains("550 permission denied"));
    }

    #[tokio::test]
    async fn pipe_writer_propagates_background_error_on_shutdown() {
        let (tx_stream, _rx_stream) = tokio::io::duplex(64);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        done_tx
            .send(Err(std::io::Error::other("552 disk full")))
            .unwrap();

        let mut writer = PipeWriter {
            inner: tx_stream,
            committed: Arc::new(AtomicBool::new(false)),
            done_rx: Some(done_rx),
            _cancel: CancellationToken::new().drop_guard(),
        };
        writer.write_all(b"hello").await.unwrap();
        let err = writer.shutdown().await.unwrap_err();
        assert!(err.to_string().contains("552 disk full"));
    }
}
