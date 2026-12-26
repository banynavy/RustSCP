mod clock;
pub mod parser;

use async_trait::async_trait;
use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, Utc};
use clock::{Precision, ServerClock};
use parser::{parse_list_line, parse_mlsd_line, parse_mlst_line, Listed, ListingLine};
use rscp_core::{
    connect_tcp_through_proxy, join_remote_path, normalize_remote_path, parent_remote_path,
    AuthMethod, CoreError, CoreResult, EntryKind, FsCapabilities, Protocol, ProxyConfig,
    RemoteEntry, RemoteFileSystem, SessionConfig,
};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};
use suppaftp::async_native_tls::TlsConnector;
use suppaftp::tokio::{AsyncNativeTlsConnector, AsyncNativeTlsFtpStream};
use suppaftp::types::{FileType, Response};
use suppaftp::{FtpError, Mode, Status};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify};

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

/// Optional commands announced in the reply to `FEAT`.
#[derive(Debug, Clone, Copy, Default)]
struct Features {
    mlsd: bool,
    mdtm: bool,
    mfmt: bool,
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
                _ => {}
            }
        }
        features
    }

    async fn query(ftp: &mut AsyncNativeTlsFtpStream) -> CoreResult<Self> {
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
    clock: Option<ServerClock>,
}

pub struct FtpFileSystem {
    protocol: Protocol,
    stream: Arc<Mutex<AsyncNativeTlsFtpStream>>,
    features: Features,
    /// Always locked after `stream`.
    listing: Mutex<ListingState>,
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
        let tls_connector = || {
            let mut builder = TlsConnector::new();
            if config.accept_invalid_certs {
                builder = builder
                    .danger_accept_invalid_certs(true)
                    .danger_accept_invalid_hostnames(true);
            }
            AsyncNativeTlsConnector::from(builder)
        };

        let proxied = !matches!(config.proxy, ProxyConfig::None);
        if proxied && !config.ftp_passive {
            // The server would connect straight to this machine, past the proxy.
            return Err(CoreError::InvalidConfig(
                "FTP active mode does not work through a proxy; enable passive mode".into(),
            ));
        }

        let addr = format_host_port(&config.host, config.port);
        let tcp_host = if proxied {
            config.host.as_str()
        } else {
            config.host.trim_start_matches('[').trim_end_matches(']')
        };
        let timeout_secs = timeout_dur.as_secs();
        let stream =
            connect_tcp_through_proxy(&config.proxy, tcp_host, config.port, timeout_secs)
                .await
                .map_err(|e| match e {
                    // Refused by the proxy: asking for the FTP password again would not help.
                    CoreError::AuthFailed(reason) => CoreError::InvalidConfig(reason),
                    other => other,
                })?;
        let control_peer = stream.peer_addr()?.ip();

        let connected = match config.protocol {
            Protocol::Ftp | Protocol::FtpsExplicit => {
                let plain = tokio::time::timeout(
                    timeout_dur,
                    AsyncNativeTlsFtpStream::connect_with_stream(stream),
                )
                .await
                .map_err(|_| {
                    CoreError::ConnectionLost(format!("FTP handshake timed out to {addr}"))
                })?
                .map_err(map_ftp_err)?;
                if config.protocol == Protocol::Ftp {
                    plain
                } else {
                    tokio::time::timeout(
                        timeout_dur,
                        plain.into_secure(tls_connector(), &config.host),
                    )
                    .await
                    .map_err(|_| {
                        CoreError::ConnectionLost(format!("FTPS TLS upgrade timed out to {addr}"))
                    })?
                    .map_err(map_ftp_err)?
                }
            }
            Protocol::FtpsImplicit => tokio::time::timeout(
                timeout_dur,
                AsyncNativeTlsFtpStream::connect_secure_implicit_with_stream(
                    stream,
                    tls_connector(),
                    &config.host,
                ),
            )
            .await
            .map_err(|_| {
                CoreError::ConnectionLost(format!("Implicit FTPS connect timed out to {addr}"))
            })?
            .map_err(map_ftp_err)?,
            other => {
                return Err(CoreError::InvalidConfig(format!(
                    "FtpFileSystem cannot handle protocol {other}"
                )));
            }
        };

        let mut ftp = {
            let (proxy, host) = (config.proxy.clone(), config.host.clone());
            connected.passive_stream_builder(move |advertised| {
                Box::pin(connect_passive_data(
                    proxy.clone(),
                    host.clone(),
                    control_peer,
                    advertised,
                    timeout_secs,
                ))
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

        tokio::time::timeout(timeout_dur, ftp.login(&user, &pass))
            .await
            .map_err(|_| CoreError::ConnectionLost("FTP login timed out".into()))?
            .map_err(map_login_err)?;
        let _ = ftp.transfer_type(FileType::Binary).await;
        let features = tokio::time::timeout(timeout_dur, Features::query(&mut ftp))
            .await
            .map_err(|_| CoreError::ConnectionLost("FTP FEAT command timed out".into()))??;

        const POST_LOGIN_OK_STATUSES: &[Status] = &[
            Status::CommandOk,
            Status::CommandNotImplemented,
            Status::System,
            Status::Directory,
            Status::File,
            Status::Help,
            Status::Name,
            Status::Ready,
            Status::DataConnectionOpen,
            Status::ClosingDataConnection,
            Status::LoggedIn,
            Status::AuthOk,
            Status::RequestedFileActionOk,
            Status::PathCreated,
        ];
        for raw_cmd in &config.ftp_post_login_cmds {
            let cmd = raw_cmd.trim();
            if cmd.is_empty() || cmd.contains(['\r', '\n']) {
                continue;
            }
            let cmd_res = if cmd.len() > 5 && cmd[..5].eq_ignore_ascii_case("site ") {
                let site_arg = cmd[5..].trim();
                if site_arg.is_empty() {
                    continue;
                }
                tokio::time::timeout(timeout_dur, ftp.site(site_arg)).await
            } else {
                tokio::time::timeout(
                    timeout_dur,
                    ftp.custom_command(cmd, POST_LOGIN_OK_STATUSES),
                )
                .await
            };
            match cmd_res {
                Ok(Ok(_)) => {}
                Ok(Err(FtpError::ConnectionError(io))) => {
                    return Err(CoreError::ConnectionLost(io.to_string()));
                }
                Ok(Err(_)) => {
                    // Non-fatal server reply (e.g. unsupported SITE/OPTS); keep session alive.
                }
                Err(_) => {
                    return Err(CoreError::ConnectionLost(format!(
                        "FTP post-login command timed out: {cmd}"
                    )));
                }
            }
        }

        if let Some(dir) = config
            .initial_remote_dir
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
        {
            ftp.cwd(dir).await.map_err(map_ftp_err)?;
        }
        let pwd = ftp.pwd().await.unwrap_or_else(|_| "/".to_string());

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
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(10),
                                    ftp.noop(),
                                )
                                .await;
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
            listing: Mutex::new(ListingState {
                mlsd: features.mlsd,
                ..ListingState::default()
            }),
            cwd: Arc::new(Mutex::new(normalize_remote_path(&pwd))),
            keepalive_stop,
            keepalive_task: std::sync::Mutex::new(keepalive_task),
        })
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

    /// Deletes `path` unless it is a real directory, which servers refuse to delete as a file.
    async fn delete_if_not_directory(&self, path: &str) -> CoreResult<bool> {
        match self.stream.lock().await.rm(path).await {
            Ok(()) => Ok(true),
            Err(FtpError::UnexpectedResponse(reply)) if reply.status != Status::NotAvailable => {
                Ok(false)
            }
            Err(e) => Err(map_ftp_err(e)),
        }
    }
}

fn map_ftp_err(err: FtpError) -> CoreError {
    match err {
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
    } else if missing && reply.status == Status::FileUnavailable {
        CoreError::NotFound(path.to_string())
    } else {
        map_ftp_err(err)
    }
}

fn is_unknown_command(reply: &Response) -> bool {
    matches!(
        reply.status,
        Status::BadCommand | Status::NotImplemented | Status::NotImplementedParameter
    )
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
    ftp: &mut AsyncNativeTlsFtpStream,
    options: Option<&str>,
) -> Result<Vec<String>, FtpError> {
    match ftp.list(options).await {
        Err(FtpError::UnexpectedResponse(reply)) if means_empty_directory(&reply) => Ok(Vec::new()),
        result => result,
    }
}

/// Modification time from `MDTM`, in UTC.
async fn query_mdtm(
    ftp: &mut AsyncNativeTlsFtpStream,
    path: &str,
) -> Result<Option<NaiveDateTime>, FtpError> {
    let dt = ftp.mdtm(path).await?;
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
        ftp: &mut AsyncNativeTlsFtpStream,
        features: Features,
        dir: &str,
        show_links: bool,
    ) -> CoreResult<Vec<RemoteEntry>> {
        // Some servers, such as vsftpd, answer with an empty listing when they cannot open the
        // directory.
        ftp.cwd(dir)
            .await
            .map_err(|e| map_path_err(e, dir, true))?;

        if self.mlsd && !show_links {
            match ftp.mlsd(None).await {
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
                Err(e) => return Err(map_path_err(e, dir, false)),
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

    fn parse_list(&self, line: &str, dir: &str, is_first: bool) -> Option<ListingLine> {
        parse_list_line(line, dir, Local::now().naive_local(), is_first)
    }

    /// Output of `LIST -a`, or of plain `LIST` on servers that do not know the option. As in the
    /// original, the first directory that is not empty decides.
    async fn read_list(
        &mut self,
        ftp: &mut AsyncNativeTlsFtpStream,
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
                Err(e) => return Err(map_path_err(e, dir, false)),
            }
        }
        let lines = list_working_directory(ftp, None)
            .await
            .map_err(|e| map_path_err(e, dir, false))?;
        if !lines.is_empty() {
            self.list_all = Some(false);
        }
        Ok(lines)
    }

    async fn probe_dots(&mut self, ftp: &mut AsyncNativeTlsFtpStream) -> CoreResult<()> {
        if let Err(e @ FtpError::ConnectionError(_)) = ftp.cwd("/").await {
            return Err(map_ftp_err(e));
        }
        match list_working_directory(ftp, Some("-a")).await {
            Ok(lines) => {
                self.lists_dots |= lines
                    .iter()
                    .any(|line| matches!(self.parse_list(line, "/", false), Some(ListingLine::Dot)));
                Ok(())
            }
            Err(FtpError::UnexpectedResponse(_)) => Ok(()),
            Err(e) => Err(map_ftp_err(e)),
        }
    }

    /// Rejects a failed listing and converts the listed times to UTC.
    async fn finish(
        &mut self,
        ftp: &mut AsyncNativeTlsFtpStream,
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
    ftp: &mut AsyncNativeTlsFtpStream,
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

struct PipeReader {
    inner: DuplexStream,
    done_rx: Option<tokio::sync::oneshot::Receiver<CoreResult<()>>>,
    cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        // If the reader is dropped before reaching clean EOF, abort the active FTP transfer
        // so the control connection stays synchronized.
        if self.done_rx.is_some() {
            if let Some(tx) = self.cancel_tx.take() {
                let _ = tx.send(());
            }
        }
    }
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
                if let Some(rx) = &mut self.done_rx {
                    match Pin::new(rx).poll(cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Ok(Ok(()))) => {
                            self.done_rx = None;
                            self.cancel_tx = None;
                            Poll::Ready(Ok(()))
                        }
                        Poll::Ready(Ok(Err(e))) => {
                            self.done_rx = None;
                            self.cancel_tx = None;
                            Poll::Ready(Err(std::io::Error::other(e.to_string())))
                        }
                        Poll::Ready(Err(_)) => {
                            self.done_rx = None;
                            self.cancel_tx = None;
                            Poll::Ready(Ok(()))
                        }
                    }
                } else {
                    Poll::Ready(Ok(()))
                }
            }
        }
    }
}

struct PipeWriter {
    inner: DuplexStream,
    committed: Arc<AtomicBool>,
    done_rx: Option<tokio::sync::oneshot::Receiver<CoreResult<()>>>,
    cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        if !self.committed.load(Ordering::Acquire) {
            if let Some(tx) = self.cancel_tx.take() {
                let _ = tx.send(());
            }
        }
    }
}

impl AsyncWrite for PipeWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.committed.store(true, Ordering::Release);
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                if let Some(rx) = &mut self.done_rx {
                    match Pin::new(rx).poll(cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Ok(Ok(()))) => {
                            self.done_rx = None;
                            self.cancel_tx = None;
                            Poll::Ready(Ok(()))
                        }
                        Poll::Ready(Ok(Err(e))) => {
                            self.done_rx = None;
                            self.cancel_tx = None;
                            Poll::Ready(Err(std::io::Error::other(e.to_string())))
                        }
                        Poll::Ready(Err(_)) => {
                            self.done_rx = None;
                            self.cancel_tx = None;
                            Poll::Ready(Ok(()))
                        }
                    }
                } else {
                    Poll::Ready(Ok(()))
                }
            }
        }
    }
}

#[async_trait]
impl RemoteFileSystem for FtpFileSystem {
    fn protocol(&self) -> Protocol {
        self.protocol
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
        let mut ftp = self.stream.lock().await;
        ftp.cwd(&target).await.map_err(map_ftp_err)?;
        let actual = ftp.pwd().await.unwrap_or(target);
        let norm = normalize_remote_path(&actual);
        *self.cwd.lock().await = norm.clone();
        Ok(norm)
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let target = self.resolve(path).await;
        let mut entries = {
            let mut ftp = self.stream.lock().await;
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
        let target = self.resolve(path).await;
        let mut ftp = self.stream.lock().await;
        if let Ok(line) = ftp.mlst(Some(&target)).await {
            if let Some(entry) = parse_mlst_line(&line, &target) {
                return Ok(entry);
            }
        }
        let name = target
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_string();
        if let Ok(size) = ftp.size(&target).await {
            let modified = query_mdtm(&mut ftp, &target)
                .await
                .ok()
                .flatten()
                .map(|utc| utc.and_utc().into());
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
        // Fallback probe for directories on servers without MLST (e.g. vsftpd)
        let prev_cwd = self.cwd.lock().await.clone();
        if ftp.cwd(&target).await.is_ok() {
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
        Err(CoreError::NotFound(target))
    }

    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path).await;
        // `stat` asks about the path itself, which servers without MLST answer for the target of a
        // link. Only a listing of the parent shows the link.
        if !self.features.mlsd && target != "/" {
            let parent = parent_remote_path(&target);
            let mut ftp = self.stream.lock().await;
            let mut listing = self.listing.lock().await;
            let siblings = listing
                .read_directory(&mut ftp, self.features, &parent, true)
                .await?;
            let found = siblings.into_iter().find(|e| e.full_path == target);
            if let Some(link) = found.filter(|e| e.kind == EntryKind::Symlink) {
                return Ok(link);
            }
        }
        self.stat(&target).await
    }

    async fn mkdir(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let mut ftp = self.stream.lock().await;
        match ftp.mkdir(&target).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // Treat already-existing directory as success, but propagate real failures.
                if let Ok(line) = ftp.mlst(Some(&target)).await {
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
                Err(map_ftp_err(e))
            }
        }
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let mut ftp = self.stream.lock().await;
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
            let mut ftp = self.stream.lock().await;
            // Some servers do not delete their working directory, which the listing has changed.
            let _ = ftp.cwd(parent_remote_path(&target)).await;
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
        if src == dst {
            return Ok(());
        }
        if !overwrite {
            match self.stat(&dst).await {
                Ok(_) => return Err(CoreError::AlreadyExists(dst)),
                Err(CoreError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        } else {
            // Verify source exists before removing destination so a missing source does not delete dst.
            self.stat(&src).await?;
        }
        let mut ftp = self.stream.lock().await;
        if overwrite {
            let _ = ftp.rm(&dst).await;
        }
        ftp.rename(&src, &dst).await.map_err(map_ftp_err)
    }

    async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let mut ftp = self.stream.lock().await;
        ftp.site(format!("CHMOD {:04o} {}", mode & 0o7777, target))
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
        let mut ftp = self.stream.lock().await;
        let reply = ftp
            .custom_command(format!("{command} {time} {target}"), &[Status::File])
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
        let (mut writer, reader) = tokio::io::duplex(256 * 1024);
        let (init_tx, init_rx) = tokio::sync::oneshot::channel::<CoreResult<()>>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<CoreResult<()>>();
        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            let mut ftp = stream_arc.lock().await;
            if offset > 0 {
                if let Err(e) = ftp.resume_transfer(offset as usize).await {
                    let _ = init_tx.send(Err(map_ftp_err(e)));
                    return;
                }
            }
            let mut data = match ftp.retr_as_stream(&target).await {
                Ok(d) => {
                    let _ = init_tx.send(Ok(()));
                    d
                }
                Err(e) => {
                    let _ = init_tx.send(Err(map_ftp_err(e)));
                    return;
                }
            };

            let mut buf = vec![0u8; 64 * 1024];
            let mut transfer_res: CoreResult<()> = Ok(());
            let mut aborted = false;
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        aborted = true;
                        break;
                    }
                    read_res = data.read(&mut buf) => {
                        match read_res {
                            Ok(0) => break,
                            Ok(n) => {
                                if let Err(e) = writer.write_all(&buf[..n]).await {
                                    aborted = true;
                                    transfer_res = Err(CoreError::Io(e));
                                    break;
                                }
                            }
                            Err(e) => {
                                aborted = true;
                                transfer_res = Err(CoreError::Io(e));
                                break;
                            }
                        }
                    }
                }
            }
            if aborted {
                let _ = tokio::time::timeout(Duration::from_secs(10), ftp.abort(data)).await;
                let _ = done_tx.send(transfer_res);
            } else {
                let finish_res = data.finish().await.map_err(map_ftp_err);
                let _ = done_tx.send(transfer_res.and(finish_res));
            }
            let _ = writer.shutdown().await;
        });

        match init_rx.await {
            Ok(Ok(())) => Ok(Box::new(PipeReader {
                inner: reader,
                done_rx: Some(done_rx),
                cancel_tx: Some(cancel_tx),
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
        let (writer, mut reader) = tokio::io::duplex(256 * 1024);
        let (init_tx, init_rx) = tokio::sync::oneshot::channel::<CoreResult<()>>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<CoreResult<()>>();
        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let committed = Arc::new(AtomicBool::new(false));
        let committed_bg = committed.clone();

        tokio::spawn(async move {
            let mut ftp = stream_arc.lock().await;
            if offset > 0 {
                if let Err(e) = ftp.resume_transfer(offset as usize).await {
                    let _ = init_tx.send(Err(map_ftp_err(e)));
                    return;
                }
            }
            let mut data = match ftp.put_with_stream(&target).await {
                Ok(d) => {
                    let _ = init_tx.send(Ok(()));
                    d
                }
                Err(e) => {
                    let _ = init_tx.send(Err(map_ftp_err(e)));
                    return;
                }
            };

            let mut buf = vec![0u8; 64 * 1024];
            let mut transfer_res: CoreResult<()> = Ok(());
            let mut cancelled = false;
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        cancelled = true;
                        break;
                    }
                    read_res = reader.read(&mut buf) => {
                        match read_res {
                            Ok(0) => break,
                            Ok(n) => {
                                tokio::select! {
                                    _ = &mut cancel_rx => {
                                        cancelled = true;
                                        break;
                                    }
                                    write_res = data.write_all(&buf[..n]) => {
                                        if let Err(e) = write_res {
                                            transfer_res = Err(CoreError::Io(e));
                                            break;
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                transfer_res = Err(CoreError::Io(e));
                                break;
                            }
                        }
                    }
                }
            }

            if cancelled || transfer_res.is_err() || !committed_bg.load(Ordering::Acquire) {
                let _ = tokio::time::timeout(Duration::from_secs(10), ftp.abort(data)).await;
                let final_res = match transfer_res {
                    Err(e) => Err(e),
                    Ok(()) => Err(CoreError::Cancelled),
                };
                let _ = done_tx.send(final_res);
            } else {
                if let Err(e) = data.flush().await {
                    transfer_res = Err(CoreError::Io(e));
                }
                let finish_res = data.finish().await.map_err(map_ftp_err);
                let _ = done_tx.send(transfer_res.and(finish_res));
            }
        });

        match init_rx.await {
            Ok(Ok(())) => Ok(Box::new(PipeWriter {
                inner: writer,
                committed,
                done_rx: Some(done_rx),
                cancel_tx: Some(cancel_tx),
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
        let mut ftp = self.stream.lock().await;
        let _ = ftp.quit().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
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
        /// Lines listed for each directory that can be entered.
        directories: HashMap<&'static str, &'static [&'static str]>,
        /// Paths that `DELE` deletes.
        files: &'static [&'static str],
        /// Replies to `MDTM`.
        times: HashMap<&'static str, &'static str>,
        /// Answer an unknown option of `LIST` as a file mask that matches nothing.
        option_is_mask: bool,
        commands: std::sync::Mutex<Vec<String>>,
    }

    impl Default for FakeServer {
        fn default() -> Self {
            Self {
                features: &["MLST type*;size*;modify*;", "MDTM", "MFMT"],
                directories: HashMap::from([("/", ["type=file;size=5; hello.txt"].as_slice())]),
                files: &[],
                times: HashMap::new(),
                option_is_mask: false,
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
        let mut lines = BufReader::new(reader).lines();
        let mut data: Option<TcpListener> = None;
        let mut cwd = "/".to_string();
        writer.write_all(b"220 ready\r\n").await.unwrap();
        while let Ok(Some(line)) = lines.next_line().await {
            server.commands.lock().unwrap().push(line.clone());
            let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
            let reply = match command {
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
                "CWD" if server.directories.contains_key(argument) => {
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
                "MLSD" | "LIST" => {
                    let (mut transfer, _) = data.take().unwrap().accept().await.unwrap();
                    writer.write_all(b"150 here it comes\r\n").await.unwrap();
                    if argument.is_empty() || !server.option_is_mask {
                        let text = server.directories[cwd.as_str()].join("\r\n") + "\r\n";
                        transfer.write_all(text.as_bytes()).await.unwrap();
                    }
                    drop(transfer);
                    "226 done".into()
                }
                _ => "500 unknown command".into(),
            };
            if writer.write_all(format!("{reply}\r\n").as_bytes()).await.is_err() {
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
            .send(Err(CoreError::Protocol("550 permission denied".into())))
            .unwrap();

        let mut reader = PipeReader {
            inner: rx_stream,
            done_rx: Some(done_rx),
            cancel_tx: None,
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
            .send(Err(CoreError::Protocol("552 disk full".into())))
            .unwrap();

        let mut writer = PipeWriter {
            inner: tx_stream,
            committed: Arc::new(AtomicBool::new(false)),
            done_rx: Some(done_rx),
            cancel_tx: None,
        };
        writer.write_all(b"hello").await.unwrap();
        let err = writer.shutdown().await.unwrap_err();
        assert!(err.to_string().contains("552 disk full"));
    }
}
