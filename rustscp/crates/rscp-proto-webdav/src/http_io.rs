//! Time limits and errors of uploads and downloads, for the WebDAV crate and for the S3 crate,
//! which includes this file by its path.
//!
//! The time limits of the HTTP client are of no use here. They start with the request, so they also
//! count the time in which a body is being sent, or in which the user has paused the transfer.

use crate::http_tls::PinMismatch;
use bytes::Bytes;
use futures::Stream;
use reqwest::{RequestBuilder, Response};
use rscp_core::{CoreError, CoreResult};
use std::error::Error;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncWrite, DuplexStream};
use tokio::sync::oneshot;
use tokio::time::{sleep, sleep_until, timeout, Instant, Sleep};

/// Over TLS, the HTTP client takes about 400 KiB of a body at once, and nothing more until all of it
/// is sent (without TLS 64 KiB). This is time for that at a slow connection.
pub(crate) const TLS_BUFFER_TIME: Duration = Duration::from_secs(90);

/// Time for the answer to an upload, once the whole body is sent. Many servers and proxies store or
/// check the file only then, so there is additional time for each MiB of it.
pub(crate) const ANSWER_LIMIT: Duration = Duration::from_secs(120);
const ANSWER_TIME_PER_MIB: Duration = Duration::from_secs(1);

/// The text of an error answer is only a detail, which is not worth a long wait.
const ERROR_TEXT_LIMIT: Duration = Duration::from_secs(10);
const ERROR_TEXT_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy)]
enum BodyState {
    /// The HTTP client has taken data at that time, and is sending it.
    Sending(Instant),
    /// It wants more, but there is nothing to send, for example because the transfer is paused.
    Waiting,
    /// It does not take any more since that time.
    Ended(Instant),
}

struct Progress {
    state: BodyState,
    taken: u64,
    is_started: bool,
    is_complete: bool,
}

/// How far the HTTP client is with the body of a request.
pub(crate) struct BodyWatch(Mutex<Progress>);

impl BodyWatch {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(Progress {
            // Until the client is connected, which has a time limit of its own.
            state: BodyState::Sending(Instant::now()),
            taken: 0,
            is_started: false,
            is_complete: false,
        })))
    }

    /// For a request without a body.
    pub(crate) fn without_body() -> Arc<Self> {
        let watch = Self::new();
        watch.completed();
        watch
    }

    fn update(&self, change: impl FnOnce(&mut Progress)) {
        change(&mut self.0.lock().expect("progress lock"));
    }

    pub(crate) fn took(&self, len: usize) {
        self.update(|progress| {
            progress.is_started = true;
            progress.taken += len as u64;
            progress.state = BodyState::Sending(Instant::now());
        });
    }

    pub(crate) fn waits(&self) {
        self.update(|progress| {
            progress.is_started = true;
            progress.state = BodyState::Waiting;
        });
    }

    /// The client has got the end of the body.
    pub(crate) fn completed(&self) {
        self.update(|progress| {
            progress.is_started = true;
            progress.is_complete = true;
            progress.state = BodyState::Ended(Instant::now());
        });
    }

    /// The client has dropped the body.
    pub(crate) fn dropped(&self) {
        self.update(|progress| {
            if !progress.is_complete {
                progress.state = BodyState::Ended(Instant::now());
            }
        });
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.0.lock().expect("progress lock").is_complete
    }

    /// Whether the server can have got a part of the body.
    pub(crate) fn is_started(&self) -> bool {
        self.0.lock().expect("progress lock").is_started
    }

    /// Returns only when the server does nothing for too long.
    async fn stalled(&self, stall_limit: Duration, answer_limit: Duration) -> CoreError {
        loop {
            let (state, taken) = {
                let progress = self.0.lock().expect("progress lock");
                (progress.state, progress.taken)
            };
            let (deadline, reason) = match state {
                BodyState::Waiting => {
                    sleep(stall_limit).await;
                    continue;
                }
                BodyState::Sending(since) => (
                    since + stall_limit,
                    format!("The server has not accepted any data for {stall_limit:?}"),
                ),
                BodyState::Ended(since) => {
                    let mib = u32::try_from(taken / (1024 * 1024)).unwrap_or(u32::MAX);
                    let limit = answer_limit + ANSWER_TIME_PER_MIB * mib;
                    (since + limit, format!("The server has not answered within {limit:?}"))
                }
            };
            if Instant::now() >= deadline {
                return CoreError::ConnectionLost(reason);
            }
            sleep_until(deadline).await;
        }
    }
}

/// Sends a request whose body, if any, reports to `watch`. The answer can come before the server has
/// got the whole body only if it refuses the request.
pub(crate) async fn send_watched(
    request: RequestBuilder,
    watch: &BodyWatch,
    stall_limit: Duration,
    answer_limit: Duration,
) -> CoreResult<Response> {
    let resp = tokio::select! {
        biased;
        result = request.send() => result.map_err(send_error)?,
        error = watch.stalled(stall_limit, answer_limit) => return Err(error),
    };
    if resp.status().is_success() && !watch.is_complete() {
        return Err(CoreError::Protocol(format!(
            "The server answered HTTP {} before it had got the whole file",
            resp.status()
        )));
    }
    Ok(resp)
}

pub(crate) fn causes(error: &reqwest::Error) -> impl Iterator<Item = &(dyn Error + 'static)> {
    std::iter::successors(error.source(), |&cause| cause.source())
}

/// With the causes, which the message of the HTTP client leaves out.
pub(crate) fn describe(error: &reqwest::Error) -> String {
    let mut text = error.to_string();
    for cause in causes(error) {
        let cause_text = cause.to_string();
        if !text.contains(&cause_text) {
            text = format!("{text}: {cause_text}");
        }
    }
    text
}

pub(crate) fn send_error(error: reqwest::Error) -> CoreError {
    if let Some(mismatch) = causes(&error).find_map(|cause| cause.downcast_ref::<PinMismatch>()) {
        // Neither connecting nor logging in again would help.
        CoreError::Protocol(mismatch.to_string())
    } else if error.is_builder() || error.is_redirect() {
        CoreError::Protocol(describe(&error))
    } else {
        CoreError::ConnectionLost(describe(&error))
    }
}

/// The text of an error answer, as far as it can be read: after refusing an upload, the server can
/// close the connection at any time.
pub(crate) async fn error_text(mut resp: Response) -> String {
    let mut text = Vec::new();
    let _ = timeout(ERROR_TEXT_LIMIT, async {
        while let Ok(Some(chunk)) = resp.chunk().await {
            text.extend_from_slice(&chunk);
            if text.len() >= ERROR_TEXT_SIZE {
                break;
            }
        }
    })
    .await;
    String::from_utf8_lossy(&text).into_owned()
}

/// For the streams of uploads and downloads. The kind tells a lost connection from a refusal.
pub(crate) fn io_error(error: CoreError) -> io::Error {
    let kind = match error {
        CoreError::Io(e) => return e,
        CoreError::ConnectionLost(_) => io::ErrorKind::ConnectionAborted,
        CoreError::AuthFailed(_) | CoreError::PermissionDenied(_) => {
            io::ErrorKind::PermissionDenied
        }
        CoreError::NotFound(_) => io::ErrorKind::NotFound,
        CoreError::AlreadyExists(_) => io::ErrorKind::AlreadyExists,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

enum UploadResult {
    Pending(oneshot::Receiver<CoreResult<()>>),
    Stored,
    /// Reported already, but writing or closing again must not look like a success.
    Failed(io::ErrorKind, String),
}

/// Where the content of an upload is written, while another task sends it. The result comes from
/// `shutdown`, or already from writing, if the upload fails before it is complete.
pub(crate) struct UploadWriter {
    inner: DuplexStream,
    /// Tells a complete file from one whose writer was dropped.
    committed: Arc<AtomicBool>,
    result: UploadResult,
    /// The size that the server is told in advance.
    expected: Option<u64>,
    written: u64,
}

impl UploadWriter {
    pub(crate) fn new(
        inner: DuplexStream,
        committed: Arc<AtomicBool>,
        result: oneshot::Receiver<CoreResult<()>>,
    ) -> Self {
        Self {
            inner,
            committed,
            result: UploadResult::Pending(result),
            expected: None,
            written: 0,
        }
    }

    /// For an upload whose size the server is told in advance. If the content turns out to have
    /// another one, the upload fails, and the server does not get all that it waits for.
    pub(crate) fn expecting(mut self, total: u64) -> Self {
        self.expected = Some(total);
        self
    }

    /// Ends the upload, because nobody waits for its result any more.
    fn give_up(&mut self, reason: &str) -> io::Error {
        self.result = UploadResult::Failed(io::ErrorKind::Other, reason.into());
        io::Error::other(reason)
    }

    fn poll_result(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let receiver = match &mut self.result {
            UploadResult::Pending(receiver) => receiver,
            UploadResult::Stored => return Poll::Ready(Ok(())),
            UploadResult::Failed(kind, text) => {
                return Poll::Ready(Err(io::Error::new(*kind, text.clone())));
            }
        };
        let result = ready!(Pin::new(receiver).poll(cx))
            .unwrap_or_else(|_| Err(CoreError::Protocol("Upload ended without a result".into())));
        Poll::Ready(match result {
            Ok(()) => {
                self.result = UploadResult::Stored;
                Ok(())
            }
            Err(e) => {
                let e = io_error(e);
                self.result = UploadResult::Failed(e.kind(), e.to_string());
                Err(e)
            }
        })
    }
}

impl AsyncWrite for UploadWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Poll::Ready(result) = self.poll_result(cx) {
            let ended = || io::Error::other("The upload has already ended");
            return Poll::Ready(Err(result.err().unwrap_or_else(ended)));
        }
        if self.expected.is_some_and(|expected| buf.len() as u64 > expected - self.written) {
            let reason = "The file has become longer during its upload";
            return Poll::Ready(Err(self.give_up(reason)));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            // Nobody reads the content any more. The result tells why, and it wakes this task.
            Poll::Ready(Err(_)) => Poll::Pending,
            Poll::Ready(Ok(len)) => {
                self.written += len as u64;
                Poll::Ready(Ok(len))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_result(cx) {
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending => Pin::new(&mut self.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.result, UploadResult::Failed(..)) {
            // The other task may not have noticed yet that it must not finish the upload.
            return self.poll_result(cx);
        }
        if self.expected.is_some_and(|expected| self.written < expected) {
            // The server may have refused the upload before.
            if let Poll::Ready(Err(e)) = self.poll_result(cx) {
                return Poll::Ready(Err(e));
            }
            let reason = "The file has become shorter during its upload";
            return Poll::Ready(Err(self.give_up(reason)));
        }
        self.committed.store(true, Ordering::Release);
        ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        self.poll_result(cx)
    }
}

/// Body of a download, which fails when the server sends nothing for `limit`. The time in which
/// nobody reads does not count.
pub(crate) struct DownloadBody<S> {
    inner: S,
    limit: Duration,
    timer: Pin<Box<Sleep>>,
    is_silent: bool,
}

impl<S> DownloadBody<S> {
    pub(crate) fn new(inner: S, limit: Duration) -> Self {
        Self {
            inner,
            limit,
            timer: Box::pin(sleep(limit)),
            is_silent: false,
        }
    }
}

impl<S: Stream<Item = reqwest::Result<Bytes>> + Unpin> Stream for DownloadBody<S> {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // Before the timer: after a pause, there can be data as well as an expired timer.
        if let Poll::Ready(item) = Pin::new(&mut self.inner).poll_next(cx) {
            self.is_silent = false;
            // Not `UnexpectedEof` for a cut connection: a reader would take it for a short file.
            return Poll::Ready(item.map(|chunk| chunk.map_err(|e| io_error(send_error(e)))));
        }
        if !self.is_silent {
            self.is_silent = true;
            let deadline = Instant::now() + self.limit;
            self.timer.as_mut().reset(deadline);
        }
        ready!(self.timer.as_mut().poll(cx));
        let limit = self.limit;
        Poll::Ready(Some(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            CoreError::ConnectionLost(format!("The server has not sent any data for {limit:?}")),
        ))))
    }
}
