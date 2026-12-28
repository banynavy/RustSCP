//! Telling a slow connection from a lost one: a time limit counts only while nothing arrives.

use rscp_core::CoreError;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{ready, Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use tokio_util::sync::{CancellationToken, DropGuard, WaitForCancellationFutureOwned};

/// That many received bytes are more than replies to keepalives, which say nothing about a transfer.
const TRANSFER_BYTES: usize = 4096;
/// When the limit has passed, the server gets a tenth of it more, at most this. The computer may have
/// been suspended or busy, and what has arrived meanwhile is still to be read.
const LAST_CHANCE: Duration = Duration::from_millis(500);
/// Keeps the sums of times in range.
const MAX_LIMIT: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// Limits of the data given to the network at once, see [`MeteredStream`].
const MIN_CHUNK: usize = 16 * 1024;
const FIRST_CHUNK: usize = 64 * 1024;
const MAX_CHUNK: usize = 4 * 1024 * 1024;

/// Which signs of life of the server count.
#[derive(Clone, Copy)]
pub(crate) enum Sign {
    /// Whatever has arrived.
    Any,
    /// Data of a channel, or room for more data; not replies to keepalives.
    Transfer,
}

/// State of one SSH connection.
pub(crate) struct Link {
    start: Instant,
    /// How long the server may be silent while something waits for it.
    limit: Duration,
    /// Time of the last [`Sign::Any`] and [`Sign::Transfer`], in milliseconds since `start`.
    heard: AtomicU64,
    moved: AtomicU64,
    /// Bytes received since `moved`.
    received: AtomicUsize,
    /// Why the connection was given up.
    reason: OnceLock<String>,
    /// Cancelled when the connection has ended or has to end.
    over: CancellationToken,
    /// Connection that carries this one.
    outer: Option<Arc<Link>>,
}

impl Link {
    pub(crate) fn new(limit: Duration, outer: Option<Arc<Link>>) -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            limit: limit.min(MAX_LIMIT),
            heard: AtomicU64::new(0),
            moved: AtomicU64::new(0),
            received: AtomicUsize::new(0),
            reason: OnceLock::new(),
            over: outer
                .as_ref()
                .map_or_else(CancellationToken::new, |outer| outer.over.child_token()),
            outer,
        })
    }

    pub(crate) fn limit(&self) -> Duration {
        self.limit
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn note_received(&self, bytes: usize) {
        self.heard.store(self.now(), Ordering::Relaxed);
        if self.received.fetch_add(bytes, Ordering::Relaxed) + bytes >= TRANSFER_BYTES {
            self.note_transfer();
        }
    }

    pub(crate) fn note_transfer(&self) {
        let now = self.now();
        self.heard.store(now, Ordering::Relaxed);
        self.moved.store(now, Ordering::Relaxed);
        self.received.store(0, Ordering::Relaxed);
    }

    pub(crate) fn last(&self, sign: Sign) -> Instant {
        let time = match sign {
            Sign::Any => &self.heard,
            Sign::Transfer => &self.moved,
        };
        self.start + Duration::from_millis(time.load(Ordering::Relaxed))
    }

    /// Cuts the connection, which ends everything that waits for it.
    pub(crate) fn give_up(&self) {
        let _ = self.reason.set(format!(
            "The server has not responded for {} seconds",
            self.limit.as_secs()
        ));
        match &self.outer {
            Some(outer) => outer.give_up(),
            None => self.over.cancel(),
        }
    }

    pub(crate) fn cut(&self) {
        self.over.cancel();
    }

    /// Cuts the connection unless the guard is disarmed. A session that is still being established
    /// would not notice that nobody waits for it any more.
    pub(crate) fn cut_on_drop(&self) -> DropGuard {
        self.over.clone().drop_guard()
    }

    /// Waits for the end of the connection.
    pub(crate) async fn ended(&self) {
        self.over.cancelled().await;
    }

    fn reason(&self) -> Option<&str> {
        match (self.reason.get(), &self.outer) {
            (Some(reason), _) => Some(reason),
            (None, Some(outer)) => outer.reason(),
            (None, None) => None,
        }
    }

    /// Error of something that the end of the connection has interrupted.
    pub(crate) fn error(&self) -> CoreError {
        self.explain(CoreError::ConnectionLost("SSH session is closed".into()))
    }

    pub(crate) fn io_error(&self) -> io::Error {
        let reason = self.reason().unwrap_or("The SSH connection has been lost");
        io::Error::new(io::ErrorKind::ConnectionReset, reason)
    }

    /// Puts the reason in place of a consequence such as "session closed".
    pub(crate) fn explain(&self, error: CoreError) -> CoreError {
        match (error, self.reason()) {
            (CoreError::ConnectionLost(_), Some(reason)) => CoreError::ConnectionLost(reason.into()),
            (error, _) => error,
        }
    }
}

/// Finds out that the server is silent for too long while something waits for it.
pub(crate) struct Silence {
    sign: Sign,
    waiting_since: Option<Instant>,
    /// End of [`LAST_CHANCE`].
    lost_at: Option<Instant>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl Silence {
    pub(crate) fn new(sign: Sign) -> Self {
        Self {
            sign,
            waiting_since: None,
            lost_at: None,
            timer: None,
        }
    }

    /// Returns `true` when a wait begins, which needs a new call of [`Self::poll_lost`].
    pub(crate) fn set_waiting(&mut self, waiting: bool) -> bool {
        let begins = waiting && self.waiting_since.is_none();
        if begins {
            self.waiting_since = Some(Instant::now());
        } else if !waiting {
            self.waiting_since = None;
        }
        begins
    }

    /// Ready when the limit has passed. The timer can be left at an earlier time than needed, so that
    /// it is not set again with every packet.
    pub(crate) fn poll_lost(&mut self, cx: &mut Context<'_>, link: &Link) -> Poll<()> {
        let Some(waiting_since) = self.waiting_since else {
            self.lost_at = None;
            self.timer = None;
            return Poll::Pending;
        };
        loop {
            let now = Instant::now();
            let limit_at = link.last(self.sign).max(waiting_since) + link.limit;
            let wake_at = if now < limit_at {
                self.lost_at = None;
                limit_at
            } else {
                let lost_at = *self.lost_at.get_or_insert(now + LAST_CHANCE.min(link.limit / 10));
                if now >= lost_at {
                    return Poll::Ready(());
                }
                lost_at
            };
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(wake_at)));
            if timer.is_elapsed() || timer.deadline() > wake_at {
                timer.as_mut().reset(wake_at);
            }
            ready!(timer.as_mut().poll(cx));
        }
    }
}

/// The network below an SSH session: notes the signs of life of the server and can be cut.
///
/// Room for more data is a sign of life as well, but only when it comes regularly. Windows takes in
/// any amount at once, so the data is given to it in chunks that need a small part of the limit.
pub(crate) struct MeteredStream<S> {
    stream: S,
    link: Arc<Link>,
    read_over: Pin<Box<WaitForCancellationFutureOwned>>,
    write_over: Pin<Box<WaitForCancellationFutureOwned>>,
    chunk: usize,
    full_since: Option<Instant>,
}

impl<S> MeteredStream<S> {
    pub(crate) fn new(stream: S, link: Arc<Link>) -> Self {
        Self {
            stream,
            read_over: Box::pin(link.over.clone().cancelled_owned()),
            write_over: Box::pin(link.over.clone().cancelled_owned()),
            link,
            chunk: FIRST_CHUNK,
            full_since: None,
        }
    }

    fn note_written(&mut self) {
        let Some(full_since) = self.full_since.take() else {
            return;
        };
        self.link.note_transfer();
        let waited = full_since.elapsed();
        if waited < self.link.limit / 8 {
            self.chunk = (self.chunk * 2).min(MAX_CHUNK);
        } else if waited > self.link.limit / 3 {
            self.chunk = (self.chunk / 2).max(MIN_CHUNK);
        }
    }
}

impl<S> Drop for MeteredStream<S> {
    fn drop(&mut self) {
        self.link.over.cancel();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MeteredStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_over.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(self.link.io_error()));
        }
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.stream).poll_read(cx, buf);
        let received = buf.filled().len() - before;
        if received > 0 {
            self.link.note_received(received);
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MeteredStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_over.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(self.link.io_error()));
        }
        let chunk = &buf[..buf.len().min(self.chunk)];
        let polled = Pin::new(&mut self.stream).poll_write(cx, chunk);
        match &polled {
            Poll::Ready(Ok(_)) => self.note_written(),
            Poll::Ready(Err(_)) => {}
            Poll::Pending => {
                self.full_since.get_or_insert_with(Instant::now);
            }
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_over.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(self.link.io_error()));
        }
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_over.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        // A failure would hide the error that has ended the session.
        let _ = ready!(Pin::new(&mut self.stream).poll_shutdown(cx));
        Poll::Ready(Ok(()))
    }
}

/// Finds the packets in a stream of SFTP data.
#[derive(Default)]
struct PacketCounter {
    /// Bytes of the length that have been seen, and the length or what is left of the packet.
    header: usize,
    left: u32,
}

impl PacketCounter {
    /// Returns how many packets begin and how many end in `data`.
    fn count(&mut self, mut data: &[u8]) -> (usize, usize) {
        let (mut begun, mut ended) = (0, 0);
        while let Some((&first, rest)) = data.split_first() {
            if self.header < 4 {
                begun += usize::from(self.header == 0);
                self.left = self.left << 8 | u32::from(first);
                self.header += 1;
                data = rest;
            } else {
                let taken = data.len().min(self.left as usize);
                self.left -= taken as u32;
                data = &data[taken..];
            }
            if self.header == 4 && self.left == 0 {
                ended += 1;
                self.header = 0;
            }
        }
        (begun, ended)
    }
}

/// The channel of the SFTP server. The connection is given up when the server owes an answer, or does
/// not take in a request, and is silent. A transfer that is paused owes nothing: the answers to the
/// requests sent before are received all the same.
pub(crate) struct AnswerWatch<S> {
    stream: S,
    link: Arc<Link>,
    requests: PacketCounter,
    answers: PacketCounter,
    unanswered: usize,
    write_blocked: bool,
    silence: Silence,
    reader: Option<Waker>,
    writer: Option<Waker>,
    ended: bool,
}

impl<S> AnswerWatch<S> {
    pub(crate) fn new(stream: S, link: Arc<Link>) -> Self {
        Self {
            stream,
            link,
            requests: PacketCounter::default(),
            answers: PacketCounter::default(),
            unanswered: 0,
            write_blocked: false,
            silence: Silence::new(Sign::Transfer),
            reader: None,
            writer: None,
            ended: false,
        }
    }

    fn update_waiting(&mut self) {
        let waiting = self.unanswered > 0 || self.write_blocked;
        if self.silence.set_waiting(waiting) {
            // The timer belongs to the reader, which waits all the time.
            if let Some(reader) = self.reader.take() {
                reader.wake();
            }
        }
    }

    /// A channel that has ended never takes in the data that a writer still waits to send.
    fn end(&mut self) {
        self.ended = true;
        if let Some(writer) = self.writer.take() {
            writer.wake();
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for AnswerWatch<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        let has_room = buf.remaining() > 0;
        match Pin::new(&mut this.stream).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let received = &buf.filled()[before..];
                if !received.is_empty() {
                    let (_, answers) = this.answers.count(received);
                    this.unanswered = this.unanswered.saturating_sub(answers);
                    this.update_waiting();
                } else if has_room {
                    this.end();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                this.end();
                Poll::Ready(Err(e))
            }
            Poll::Pending => {
                this.reader = Some(cx.waker().clone());
                ready!(this.silence.poll_lost(cx, &this.link));
                this.link.give_up();
                this.end();
                Poll::Ready(Err(this.link.io_error()))
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AnswerWatch<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.ended {
            return Poll::Ready(Err(this.link.io_error()));
        }
        let polled = Pin::new(&mut this.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &polled {
            this.unanswered += this.requests.count(&buf[..*written]).0;
        }
        this.write_blocked = polled.is_pending();
        this.writer = polled.is_pending().then(|| cx.waker().clone());
        this.update_waiting();
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        self.writer = Some(cx.waker().clone());
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const LIMIT: Duration = Duration::from_millis(600);

    fn packet(length: usize) -> Vec<u8> {
        let mut data = (length as u32).to_be_bytes().to_vec();
        data.resize(4 + length, 7);
        data
    }

    #[test]
    fn packets_are_counted_however_the_stream_is_cut() {
        let stream = [packet(1), packet(300), packet(0), packet(5)].concat();
        for size in [1, 2, 3, 7, 304, stream.len()] {
            let mut counter = PacketCounter::default();
            let (mut begun, mut ended) = (0, 0);
            for part in stream.chunks(size) {
                let (b, e) = counter.count(part);
                begun += b;
                ended += e;
                assert!(begun == ended || begun == ended + 1);
            }
            assert_eq!((begun, ended), (4, 4), "parts of {size}");
        }
        let mut counter = PacketCounter::default();
        assert_eq!(counter.count(&packet(9)[..2]), (1, 0));
    }

    /// Waits until the link is given up; returns how long that took.
    async fn time_until_lost(link: &Link, sign: Sign) -> Duration {
        let start = Instant::now();
        let mut silence = Silence::new(sign);
        silence.set_waiting(true);
        poll_fn(|cx| silence.poll_lost(cx, link)).await;
        start.elapsed()
    }

    #[tokio::test]
    async fn only_silence_counts() {
        let link = Link::new(LIMIT, None);
        // A long quiet time before the wait does not matter.
        tokio::time::sleep(LIMIT * 2).await;
        let waited = time_until_lost(&link, Sign::Any).await;
        assert!(waited >= LIMIT && waited < LIMIT * 3, "{waited:?}");

        // A server that only replies to keepalives.
        let replies = async {
            for _ in 0..30 {
                tokio::time::sleep(LIMIT / 6).await;
                link.note_received(40);
            }
            std::future::pending::<()>().await;
        };
        tokio::pin!(replies);
        let waited = tokio::select! {
            waited = time_until_lost(&link, Sign::Transfer) => waited,
            () = &mut replies => unreachable!(),
        };
        assert!(waited < LIMIT * 3, "{waited:?}");
        let waited = tokio::select! {
            waited = time_until_lost(&link, Sign::Any) => waited,
            () = &mut replies => unreachable!(),
        };
        assert!(waited > LIMIT * 5 / 2, "{waited:?}");
    }

    #[tokio::test]
    async fn a_channel_that_owes_nothing_is_never_lost() {
        let link = Link::new(LIMIT, None);
        let (client, mut server) = tokio::io::duplex(1024);
        let (mut reader, mut writer) = tokio::io::split(AnswerWatch::new(client, link.clone()));
        let reading = tokio::spawn(async move {
            let mut received = Vec::new();
            let result = reader.read_to_end(&mut received).await;
            (received, result)
        });

        // Two requests, answered late but each within the limit, then a long pause.
        writer.write_all(&packet(20)).await.unwrap();
        writer.write_all(&packet(30)).await.unwrap();
        for _ in 0..3 {
            tokio::time::sleep(LIMIT / 2).await;
            link.note_transfer();
        }
        for _ in 0..2 {
            server.write_all(&packet(2)).await.unwrap();
        }
        tokio::time::sleep(LIMIT * 3).await;
        assert!(!reading.is_finished() && !link.over.is_cancelled());

        // Half an answer is none.
        let start = Instant::now();
        writer.write_all(&packet(20)).await.unwrap();
        server.write_all(&packet(2)[..5]).await.unwrap();
        let (received, result) = reading.await.unwrap();
        assert_eq!(received.len(), 17);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        assert!(start.elapsed() >= LIMIT && start.elapsed() < LIMIT * 3);
        assert!(link.over.is_cancelled());
        assert!(link.error().to_string().contains("The server has not responded for"));
        assert!(writer.write_all(&packet(20)).await.is_err());
    }

    #[tokio::test]
    async fn blocked_writer_ends_with_the_channel() {
        let link = Link::new(LIMIT * 100, None);
        let (client, mut server) = tokio::io::duplex(1024);
        let (mut reader, mut writer) = tokio::io::split(AnswerWatch::new(client, link.clone()));
        let writing = tokio::spawn(async move { writer.write_all(&packet(100_000)).await });
        tokio::time::sleep(LIMIT / 4).await;
        assert!(!writing.is_finished());
        server.shutdown().await.unwrap();
        assert_eq!(reader.read(&mut [0; 10]).await.unwrap(), 0);
        let ended = tokio::time::timeout(LIMIT * 5, writing).await;
        assert!(ended.expect("still blocked").unwrap().is_err());
    }

    /// Takes in any amount of data at once unless too much is still to be sent, as Windows does.
    struct SlowNetwork {
        bytes_per_second: f64,
        /// When everything will have been sent.
        empty_at: Instant,
        timer: Pin<Box<Sleep>>,
    }

    impl AsyncWrite for SlowNetwork {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let room_at = self.empty_at - Duration::from_secs_f64(65536.0 / self.bytes_per_second);
            if Instant::now() < room_at {
                self.timer.as_mut().reset(room_at);
                ready!(self.timer.as_mut().poll(cx));
            }
            let needed = Duration::from_secs_f64(buf.len() as f64 / self.bytes_per_second);
            self.empty_at = self.empty_at.max(Instant::now()) + needed;
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn data_that_drains_slowly_is_a_sign_of_life() {
        let link = Link::new(LIMIT, None);
        let network = SlowNetwork {
            bytes_per_second: 250_000.0,
            empty_at: Instant::now() + LIMIT,
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
        };
        let mut stream = MeteredStream::new(network, link.clone());
        let start = Instant::now();
        link.note_transfer();
        let data = vec![1; 600_000];
        tokio::select! {
            sent = stream.write_all(&data) => sent.unwrap(),
            waited = time_until_lost(&link, Sign::Transfer) => panic!("lost after {waited:?}"),
        }
        assert!(start.elapsed() > LIMIT * 2, "{:?}", start.elapsed());
        // What is left needs less than the limit.
        assert!(stream.stream.empty_at < Instant::now() + LIMIT);
    }

    #[tokio::test]
    async fn chunks_grow_on_a_fast_network() {
        let link = Link::new(Duration::from_secs(30), None);
        let network = SlowNetwork {
            bytes_per_second: 50_000_000.0,
            empty_at: Instant::now(),
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
        };
        let mut stream = MeteredStream::new(network, link);
        stream.write_all(&vec![1; 20_000_000]).await.unwrap();
        assert!(stream.chunk >= 1024 * 1024, "{}", stream.chunk);
    }

    #[tokio::test]
    async fn connection_inside_another_one_ends_with_it() {
        let outer = Link::new(LIMIT, None);
        let inner = Link::new(LIMIT, Some(outer.clone()));
        let (client, _server) = tokio::io::duplex(16);
        let mut stream = MeteredStream::new(client, inner.clone());
        let blocked = tokio::spawn(async move { stream.write_all(&[0; 100]).await });
        tokio::time::sleep(LIMIT / 4).await;
        assert!(!blocked.is_finished());
        outer.cut();
        assert!(blocked.await.unwrap().is_err());

        let inner = Link::new(LIMIT, Some(Link::new(LIMIT, None)));
        inner.give_up();
        let outer = inner.outer.as_ref().unwrap();
        assert!(outer.over.is_cancelled() && inner.over.is_cancelled());
        assert!(matches!(outer.error(), CoreError::ConnectionLost(reason) if reason.contains("responded")));
    }
}
