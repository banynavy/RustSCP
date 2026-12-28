//! Sockets of an FTP session. They note their traffic, which the time limits depend on, and with
//! FTPS all of them share the TLS credentials, so that data connections resume the TLS session of
//! the control connection.

use async_trait::async_trait;
use rscp_core::{certificate_fingerprint, CertificatePins};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{ready, Context, Poll};
use std::time::Duration;
use suppaftp::tokio::{AsyncTlsConnector, TokioTlsStream};
use suppaftp::types::Response;
use suppaftp::{FtpError, FtpResult, Status};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;

/// Why a connection could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// There is no TCP connection for the data. The transfer has not been requested yet.
    Tcp,
    /// The TLS handshake failed. The server still answers the request for the transfer.
    /// `Unsupported` means that it accepts none of the TLS versions offered.
    Tls(io::ErrorKind),
}

/// Highest version of TLS that a session offers. The lowest one is always TLS 1.2.
///
/// Windows is only known to resume TLS sessions up to version 1.2. FileZilla Server, vsftpd and
/// ProFTPD by default refuse every data connection that does not resume the session of the control
/// connection, so with TLS 1.3 nothing could be listed or transferred. That version is offered only
/// to servers that accept nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxTls {
    V1_2,
    V1_3,
}

impl MaxTls {
    /// The other systems do not resume sessions of any version here.
    pub const FIRST: Self = if cfg!(windows) { Self::V1_2 } else { Self::V1_3 };
}

/// Which certificates of the server are accepted.
#[derive(Debug, Clone)]
pub enum Trust {
    Any,
    System,
    /// Also those with the given fingerprints, even if they have expired or name another host, as
    /// in the original.
    SystemOr(Arc<CertificatePins>),
}

/// Tells the fingerprint, so that the user can compare it and take it over.
fn refused_certificate(reason: impl std::fmt::Display, der: &[u8]) -> io::Error {
    let fingerprint = certificate_fingerprint(der);
    io::Error::other(format!(
        "{reason}. SHA-256 fingerprint of the certificate: {fingerprint}"
    ))
}

/// What the connections of a session have in common.
#[derive(Debug)]
pub struct Link {
    last_traffic: Mutex<Instant>,
    failure: Mutex<Option<Failure>>,
    /// Whether the newest TLS connection has resumed a session; `None` if that is not known.
    resumed: Mutex<Option<bool>>,
    /// Reply to a refused `PROT P`, until a data connection is encrypted all the same.
    protection_refusal: Mutex<Option<String>>,
}

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Link {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            last_traffic: Mutex::new(Instant::now()),
            failure: Mutex::default(),
            resumed: Mutex::default(),
            protection_refusal: Mutex::default(),
        })
    }

    pub fn touch(&self) {
        *lock(&self.last_traffic) = Instant::now();
    }

    /// Result of `operation`, or `None` as soon as no byte has been moved for `limit`.
    pub async fn unless_idle<T>(
        &self,
        limit: Duration,
        operation: impl Future<Output = T>,
    ) -> Option<T> {
        // Time that has passed before does not count.
        self.touch();
        let idle = async {
            loop {
                let last = *lock(&self.last_traffic);
                match last.checked_add(limit) {
                    Some(end) if end <= Instant::now() => return,
                    Some(end) => tokio::time::sleep_until(end).await,
                    None => std::future::pending().await,
                }
            }
        };
        tokio::select! {
            biased;
            result = operation => Some(result),
            () = idle => None,
        }
    }

    pub fn set_failure(&self, failure: Failure) {
        *lock(&self.failure) = Some(failure);
    }

    pub fn take_failure(&self) -> Option<Failure> {
        lock(&self.failure).take()
    }

    pub fn failure(&self) -> Option<Failure> {
        *lock(&self.failure)
    }

    /// Whether a TLS connection was established.
    pub fn is_encrypted(&self) -> bool {
        lock(&self.resumed).is_some()
    }

    pub fn set_protection_refusal(&self, reply: String) {
        *lock(&self.protection_refusal) = Some(reply);
    }

    pub fn protection_refusal(&self) -> Option<String> {
        lock(&self.protection_refusal).clone()
    }

    /// Adds an explanation to a refusal that means a missing resumption of the TLS session. The
    /// words are those of vsftpd, FileZilla Server and ProFTPD.
    pub fn explain_refusal(&self, reply: &mut Response) {
        if *lock(&self.resumed) != Some(false) {
            return;
        }
        let text = String::from_utf8_lossy(&reply.body).to_ascii_lowercase();
        let demands_session =
            text.contains("session") && (text.contains("reuse") || text.contains("resum"));
        let unnamed_reason = reply.status == Status::CannotOpenDataConnection
            && text.contains("operation not permitted");
        if text.starts_with(['4', '5']) && (demands_session || unnamed_reason) {
            reply.body.truncate(reply.body.trim_ascii_end().len());
            reply.body.extend_from_slice(
                b" (The server requires data connections to resume the TLS session of the control \
                connection, which did not happen. Allow TLS 1.2 on the server or turn this \
                requirement off there.)",
            );
        }
    }
}

/// TCP connection that notes its traffic.
#[derive(Debug)]
pub struct Counted {
    socket: TcpStream,
    link: Arc<Link>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.socket).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.link.touch();
        }
        read
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.socket).poll_write(cx, buf);
        if matches!(written, Poll::Ready(Ok(n)) if n > 0) {
            self.link.touch();
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

/// Prepares the control connection and all data connections of a session. suppaftp passes only
/// connections with TLS through a connector, so plain FTP is treated as TLS without encryption.
#[derive(Debug)]
pub struct Connector {
    link: Arc<Link>,
    tls: Option<tls::Connector>,
}

impl Connector {
    pub fn plain(link: Arc<Link>) -> Self {
        Self { link, tls: None }
    }

    pub fn tls(link: Arc<Link>, trust: Trust, max: MaxTls) -> io::Result<Self> {
        let tls = tls::Connector::new(trust, max).inspect_err(|_| {
            // The version can be turned off in the settings of Windows.
            link.set_failure(Failure::Tls(io::ErrorKind::Unsupported));
        })?;
        Ok(Self {
            link,
            tls: Some(tls),
        })
    }
}

#[async_trait]
impl AsyncTlsConnector for Connector {
    type Stream = Socket;

    async fn connect(&self, domain: &str, socket: TcpStream) -> FtpResult<Socket> {
        let link = self.link.clone();
        let socket = Counted { socket, link };
        let layer = match &self.tls {
            None => Layer::Plain(socket),
            Some(tls) => {
                self.link.touch();
                let stream = tls.connect(domain, socket).await.map_err(|e| {
                    self.link.set_failure(Failure::Tls(e.kind()));
                    FtpError::SecureError(e.to_string())
                })?;
                let resumed = stream.resumed();
                tracing::debug!(?resumed, "TLS connection of the FTP session established");
                *lock(&self.link.resumed) = resumed;
                *lock(&self.link.protection_refusal) = None;
                Layer::Tls(stream)
            }
        };
        Ok(Socket {
            layer,
            closed: false,
        })
    }
}

#[derive(Debug)]
enum Layer {
    Plain(Counted),
    Tls(tls::Stream),
}

/// Control or data connection.
#[derive(Debug)]
pub struct Socket {
    layer: Layer,
    /// The end was sent, or sending has failed and this was reported. Closing again succeeds, so
    /// that suppaftp goes on to the reply of the server.
    closed: bool,
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.layer {
            Layer::Plain(_) if this.closed => Poll::Ready(Ok(())),
            // After an upload suppaftp reads until the server closes the connection too. Whatever
            // it has sent must not stay unread, or the system resets the connection and the end
            // of the upload can get lost.
            Layer::Tls(stream) if this.closed => Pin::new(stream.raw_mut()).poll_read(cx, buf),
            Layer::Plain(socket) => Pin::new(socket).poll_read(cx, buf),
            Layer::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = match &mut this.layer {
            Layer::Plain(socket) => Pin::new(socket).poll_write(cx, buf),
            Layer::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        };
        this.closed |= matches!(written, Poll::Ready(Err(_)));
        written
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let flushed = match &mut this.layer {
            Layer::Plain(socket) => Pin::new(socket).poll_flush(cx),
            Layer::Tls(stream) => Pin::new(stream).poll_flush(cx),
        };
        this.closed |= matches!(flushed, Poll::Ready(Err(_)));
        flushed
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Ok(()));
        }
        let ended = match &mut this.layer {
            Layer::Plain(socket) => ready!(Pin::new(socket).poll_shutdown(cx)),
            Layer::Tls(stream) => {
                let ended = ready!(Pin::new(&mut *stream).poll_shutdown(cx));
                if ended.is_ok() {
                    // TLS has told the end already. The server may have closed the connection.
                    let _ = ready!(Pin::new(stream.raw_mut()).poll_shutdown(cx));
                }
                ended
            }
        };
        this.closed = true;
        Poll::Ready(ended)
    }
}

impl TokioTlsStream for Socket {
    type InnerStream = Counted;

    /// Only for `CCC`, which is not used.
    fn tcp_stream(self) -> FtpResult<TcpStream> {
        match self.layer {
            Layer::Plain(socket) => Ok(socket.socket),
            Layer::Tls(_) => Err(FtpError::ConnectionError(io::ErrorKind::Unsupported.into())),
        }
    }

    fn get_ref(&self) -> &TcpStream {
        match &self.layer {
            Layer::Plain(socket) => &socket.socket,
            Layer::Tls(stream) => &stream.raw().socket,
        }
    }

    fn mut_ref(&mut self) -> &mut Counted {
        match &mut self.layer {
            Layer::Plain(socket) => socket,
            Layer::Tls(stream) => stream.raw_mut(),
        }
    }
}

/// TLS of Windows without `native-tls`, which acquires new credentials for every connection.
/// Windows resumes a TLS session only for connections with the same credentials and target name.
/// Two sessions with one server must not share them: Windows would mix up their TLS sessions, and
/// the server refuses the one of another control connection. Everything else is as in `native-tls`.
#[cfg(windows)]
mod tls {
    use super::{refused_certificate, Counted, MaxTls, Trust};
    use rscp_core::CertificatePins;
    use schannel::schannel_cred::{Direction, Protocol, SchannelCred};
    use schannel::tls_stream::{
        Builder, CertValidationResult, HandshakeError, MidHandshakeTlsStream, TlsStream,
    };
    use std::future::poll_fn;
    use std::io::{self, Read, Write};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    pub struct Connector {
        credentials: SchannelCred,
        trust: Trust,
    }

    impl std::fmt::Debug for Connector {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Connector")
                .field("trust", &self.trust)
                .finish_non_exhaustive()
        }
    }

    enum Handshake {
        New(Blocking),
        Started(MidHandshakeTlsStream<Blocking>),
    }

    /// First byte of a TLS record with an alert.
    const ALERT: u8 = 21;

    /// Whether the handshake may succeed with another TLS version, unless the server has already
    /// agreed to this one. The codes are those that Windows makes of the alerts of the server.
    fn refuses_version(error: &io::Error) -> bool {
        /// `protocol_version`
        const SEC_E_UNSUPPORTED_FUNCTION: i32 = 0x8009_0302_u32 as i32;
        /// `handshake_failure`, `illegal_parameter`, `unexpected_message`
        const SEC_E_ILLEGAL_MESSAGE: i32 = 0x8009_0326_u32 as i32;
        /// `insufficient_security`, also if the system itself does not allow the version.
        const SEC_E_ALGORITHM_MISMATCH: i32 = 0x8009_0331_u32 as i32;
        matches!(
            error.raw_os_error(),
            Some(SEC_E_UNSUPPORTED_FUNCTION | SEC_E_ILLEGAL_MESSAGE | SEC_E_ALGORITHM_MISMATCH)
        )
    }

    /// `Ok` if the system trusts the certificate, or if it is one of `pins`.
    fn check_certificate(
        validation: &CertValidationResult,
        pins: Option<&CertificatePins>,
    ) -> io::Result<()> {
        let Err(refusal) = validation.result() else {
            return Ok(());
        };
        // The certificate of the server comes first, then those of its issuers.
        let Some(certificate) = validation.chain().and_then(|chain| chain.get(0)) else {
            return Err(refusal);
        };
        let der = certificate.to_der();
        if pins.is_some_and(|pins| pins.matches(der)) {
            return Ok(());
        }
        Err(refused_certificate(refusal, der))
    }

    impl Connector {
        pub fn new(trust: Trust, max: MaxTls) -> io::Result<Self> {
            let versions: &[Protocol] = match max {
                MaxTls::V1_2 => &[Protocol::Tls12],
                // The versions that native-tls enables by default.
                MaxTls::V1_3 => &[Protocol::Tls12, Protocol::Tls13],
            };
            let credentials = SchannelCred::builder()
                .enabled_protocols(versions)
                .acquire(Direction::Outbound)?;
            Ok(Self { credentials, trust })
        }

        pub async fn connect(&self, domain: &str, socket: Counted) -> io::Result<Stream> {
            let mut builder = Builder::new();
            builder.domain(domain);
            match self.trust.clone() {
                Trust::Any => builder
                    .accept_invalid_hostnames(true)
                    .verify_callback(|_| Ok(())),
                Trust::System => {
                    builder.verify_callback(|validation| check_certificate(&validation, None))
                }
                Trust::SystemOr(pins) => builder.verify_callback(move |validation| {
                    check_certificate(&validation, Some(&*pins))
                }),
            };
            let first_byte = Arc::new(AtomicU8::new(0));
            let mut next = Some(Handshake::New(Blocking {
                socket,
                waker: Waker::noop().clone(),
                first_byte: first_byte.clone(),
            }));
            poll_fn(|cx| {
                let result = match next.take().expect("polled after the end of the handshake") {
                    Handshake::New(mut socket) => {
                        socket.waker.clone_from(cx.waker());
                        builder.connect(self.credentials.clone(), socket)
                    }
                    Handshake::Started(mut started) => {
                        started.get_mut().waker.clone_from(cx.waker());
                        started.handshake()
                    }
                };
                match result {
                    Ok(stream) => Poll::Ready(Ok(Stream(stream))),
                    Err(HandshakeError::Failure(e)) => {
                        // Otherwise the server has chosen a version, and its certificate follows.
                        let refused = matches!(first_byte.load(Ordering::Relaxed), 0 | ALERT);
                        Poll::Ready(Err(if refused && refuses_version(&e) {
                            io::Error::new(io::ErrorKind::Unsupported, e)
                        } else {
                            e
                        }))
                    }
                    Err(HandshakeError::Interrupted(started)) => {
                        next = Some(Handshake::Started(started));
                        Poll::Pending
                    }
                }
            })
            .await
        }
    }

    /// Non-blocking socket for `schannel`, which wakes the task that has polled last.
    #[derive(Debug)]
    struct Blocking {
        socket: Counted,
        waker: Waker,
        /// The first one from the server, 0 before that.
        first_byte: Arc<AtomicU8>,
    }

    fn or_would_block<T>(result: Poll<io::Result<T>>) -> io::Result<T> {
        match result {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    impl Read for Blocking {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut buf = ReadBuf::new(buf);
            let mut cx = Context::from_waker(&self.waker);
            or_would_block(Pin::new(&mut self.socket).poll_read(&mut cx, &mut buf))?;
            if let (0, Some(first)) = (self.first_byte.load(Ordering::Relaxed), buf.filled().first())
            {
                self.first_byte.store(*first, Ordering::Relaxed);
            }
            Ok(buf.filled().len())
        }
    }

    impl Write for Blocking {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut cx = Context::from_waker(&self.waker);
            or_would_block(Pin::new(&mut self.socket).poll_write(&mut cx, buf))
        }

        fn flush(&mut self) -> io::Result<()> {
            let mut cx = Context::from_waker(&self.waker);
            or_would_block(Pin::new(&mut self.socket).poll_flush(&mut cx))
        }
    }

    #[derive(Debug)]
    pub struct Stream(TlsStream<Blocking>);

    impl Stream {
        pub fn raw(&self) -> &Counted {
            &self.0.get_ref().socket
        }

        pub fn raw_mut(&mut self) -> &mut Counted {
            &mut self.0.get_mut().socket
        }

        pub fn resumed(&self) -> Option<bool> {
            self.0.session_resumed().ok()
        }

        fn poll<T>(
            &mut self,
            cx: &mut Context<'_>,
            operation: impl FnOnce(&mut TlsStream<Blocking>) -> io::Result<T>,
        ) -> Poll<io::Result<T>> {
            self.0.get_mut().waker.clone_from(cx.waker());
            match operation(&mut self.0) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
                result => Poll::Ready(result),
            }
        }
    }

    impl AsyncRead for Stream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.poll(cx, |tls| {
                let n = tls.read(buf.initialize_unfilled())?;
                buf.advance(n);
                Ok(())
            })
        }
    }

    impl AsyncWrite for Stream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll(cx, |tls| tls.write(buf))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll(cx, |tls| tls.flush())
        }

        /// Sends `close_notify`. Without it servers take an upload for a truncated one.
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll(cx, |tls| tls.shutdown())
        }
    }
}

/// `native-tls` does not offer to resume sessions, so servers that insist on it refuse transfers.
#[cfg(not(windows))]
mod tls {
    use super::{refused_certificate, Counted, MaxTls, Trust};
    use rscp_core::CertificatePins;
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use suppaftp::async_native_tls::{TlsConnector, TlsStream};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    #[derive(Debug)]
    pub struct Connector {
        tls: TlsConnector,
        pins: Option<Arc<CertificatePins>>,
    }

    impl Connector {
        /// A handshake that takes any certificate does not tell whether the system trusts it, so
        /// with fingerprints only these count.
        pub fn new(trust: Trust, _max: MaxTls) -> io::Result<Self> {
            let accept_any = !matches!(trust, Trust::System);
            let tls = TlsConnector::new()
                .danger_accept_invalid_certs(accept_any)
                .danger_accept_invalid_hostnames(accept_any);
            let pins = match trust {
                Trust::SystemOr(pins) => Some(pins),
                Trust::Any | Trust::System => None,
            };
            Ok(Self { tls, pins })
        }

        pub async fn connect(&self, domain: &str, socket: Counted) -> io::Result<Stream> {
            let connected = self.tls.connect(domain, socket).await;
            let stream = connected.map_err(io::Error::other)?;
            if let Some(pins) = &self.pins {
                let certificate = stream.peer_certificate().map_err(io::Error::other)?;
                let certificate = certificate
                    .ok_or_else(|| io::Error::other("The server has not sent a certificate"))?;
                let der = certificate.to_der().map_err(io::Error::other)?;
                if !pins.matches(&der) {
                    let reason = "The certificate does not have the expected fingerprint";
                    return Err(refused_certificate(reason, &der));
                }
            }
            Ok(Stream(stream))
        }
    }

    #[derive(Debug)]
    pub struct Stream(TlsStream<Counted>);

    impl Stream {
        pub fn raw(&self) -> &Counted {
            self.0.get_ref()
        }

        pub fn raw_mut(&mut self) -> &mut Counted {
            self.0.get_mut()
        }

        pub fn resumed(&self) -> Option<bool> {
            Some(false)
        }
    }

    impl AsyncRead for Stream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Stream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn limit_starts_again_with_every_byte() {
        const LIMIT: Duration = Duration::from_secs(30);
        let link = Link::new();
        let slow = async {
            for _ in 0..10 {
                tokio::time::sleep(LIMIT - Duration::from_secs(1)).await;
                link.touch();
            }
        };
        assert_eq!(link.unless_idle(LIMIT, slow).await, Some(()));

        // An earlier pause does not count, but silence does.
        tokio::time::sleep(LIMIT * 2).await;
        let started = Instant::now();
        let silent = link.unless_idle(LIMIT, std::future::pending::<()>());
        assert_eq!(silent.await, None);
        assert_eq!(started.elapsed().as_secs(), LIMIT.as_secs());

        let late = tokio::time::sleep(LIMIT * 100);
        assert_eq!(link.unless_idle(Duration::MAX, late).await, Some(()));
    }

    #[test]
    fn missing_session_resumption_is_explained() {
        let explained = |resumed: Option<bool>, reply: &str| {
            let link = Link::new();
            *lock(&link.resumed) = resumed;
            let status = Status::from(reply[..3].parse::<u32>().unwrap());
            let mut reply = Response::new(status, format!("{reply}\r\n").into_bytes());
            link.explain_refusal(&mut reply);
            reply.to_string().contains("TLS 1.2")
        };
        for reply in [
            "522 SSL connection failed; session reuse required: see require_ssl_reuse",
            "425 Unable to build data connection: TLS session of data connection not resumed.",
            "425 Unable to build data connection: Operation not permitted",
        ] {
            assert!(explained(Some(false), reply), "{reply}");
            assert!(!explained(Some(true), reply), "{reply}");
            assert!(!explained(None, reply), "{reply}");
        }
        for other in ["550 No such file.", "350 Session will resume at 5.", "425 No connection."] {
            assert!(!explained(Some(false), other), "{other}");
        }
    }
}
