use crate::error::{CoreError, CoreResult};
use crate::fs::{CommandChunk, FreeSpace, RemoteFileSystem, RepeatPolicy};
use crate::model::{ChecksumAlg, CommandOutput, FsCapabilities, Protocol, RemoteEntry};
use async_trait::async_trait;
use futures::future::BoxFuture;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

const RECONNECT_BACKOFF_MS: &[u64] = &[200, 600, 1500];

/// Retry count for connections opened from now on; the user can change it in Preferences.
static DEFAULT_MAX_RETRIES: AtomicUsize = AtomicUsize::new(2);

/// How long to keep trying to restore a lost connection, in milliseconds. `u64::MAX` leaves the
/// decision to the number of retries.
static REOPEN_LIMIT_MS: AtomicU64 = AtomicU64::new(u64::MAX);

/// The same only for transfers, for connections opened from now on.
static TRANSFER_LIMIT_MS: AtomicU64 = AtomicU64::new(u64::MAX);

fn load_limit(limit: &AtomicU64) -> Option<Duration> {
    match limit.load(Ordering::Relaxed) {
        u64::MAX => None,
        ms => Some(Duration::from_millis(ms)),
    }
}

fn store_limit(limit: &AtomicU64, value: Option<Duration>) {
    let ms = value.map_or(u64::MAX, |l| l.as_millis().min(u128::from(u64::MAX - 1)) as u64);
    limit.store(ms, Ordering::Relaxed);
}

fn reopen_limit() -> Option<Duration> {
    load_limit(&REOPEN_LIMIT_MS)
}

pub type FsFactory =
    Arc<dyn Fn() -> BoxFuture<'static, CoreResult<Arc<dyn RemoteFileSystem>>> + Send + Sync>;

/// Wrapper around a [`RemoteFileSystem`] that transparently reconnects via a factory closure
/// and restores the last known working directory whenever an operation fails with
/// [`CoreError::ConnectionLost`].
///
/// [`close`](RemoteFileSystem::close) is final: it ends also a reconnect that is just running, and
/// every later operation fails without connecting again.
pub struct ReconnectingFileSystem {
    factory: FsFactory,
    /// For [`open_separate`](RemoteFileSystem::open_separate).
    separate: Option<FsFactory>,
    inner: RwLock<Arc<dyn RemoteFileSystem>>,
    protocol: Protocol,
    /// Those of the first connection.
    capabilities: FsCapabilities,
    server_identity: String,
    last_cwd: RwLock<Option<String>>,
    reconnect_lock: Mutex<()>,
    generation: AtomicU64,
    max_retries: usize,
    transfer_limit: Option<Duration>,
    /// Only for what [`open_separate`](RemoteFileSystem::open_separate) has opened: whether the
    /// server was full when it was to be restored. Other sessions wait until there is room for them.
    turned_away: Option<AtomicBool>,
    closed: CancellationToken,
}

fn closed_error() -> CoreError {
    CoreError::ConnectionLost("the session was closed".into())
}

/// Whether the server does not want more sessions for now, by the reply code of FTP for that.
fn is_server_full(error: &CoreError) -> bool {
    matches!(error, CoreError::ConnectionLost(reason) if reason.contains("[421]"))
}

impl ReconnectingFileSystem {
    /// Establish an initial connection using `factory`.
    pub async fn connect(factory: FsFactory) -> CoreResult<Self> {
        let initial = (factory)().await?;
        let protocol = initial.protocol();
        let capabilities = initial.capabilities();
        let server_identity = initial.server_identity();
        let initial_cwd = initial.pwd().await.ok();
        Ok(Self {
            factory,
            separate: None,
            inner: RwLock::new(initial),
            protocol,
            capabilities,
            server_identity,
            last_cwd: RwLock::new(initial_cwd),
            reconnect_lock: Mutex::new(()),
            generation: AtomicU64::new(0),
            max_retries: DEFAULT_MAX_RETRIES.load(Ordering::Relaxed),
            transfer_limit: load_limit(&TRANSFER_LIMIT_MS),
            turned_away: None,
            closed: CancellationToken::new(),
        })
    }

    /// Wrap an already-connected [`RemoteFileSystem`] with a factory for future reconnects.
    pub fn from_existing(initial: Arc<dyn RemoteFileSystem>, factory: FsFactory) -> Self {
        let protocol = initial.protocol();
        let capabilities = initial.capabilities();
        let server_identity = initial.server_identity();
        Self {
            factory,
            separate: None,
            inner: RwLock::new(initial),
            protocol,
            capabilities,
            server_identity,
            last_cwd: RwLock::new(None),
            reconnect_lock: Mutex::new(()),
            generation: AtomicU64::new(0),
            max_retries: DEFAULT_MAX_RETRIES.load(Ordering::Relaxed),
            transfer_limit: load_limit(&TRANSFER_LIMIT_MS),
            turned_away: None,
            closed: CancellationToken::new(),
        }
    }

    /// Changes the retry count of connections opened later. 0 turns reconnecting off.
    pub fn set_default_max_retries(max_retries: usize) {
        DEFAULT_MAX_RETRIES.store(max_retries, Ordering::Relaxed);
    }

    /// Time limit of `option reconnecttime`; it replaces the number of retries of all sessions.
    /// Zero turns reconnecting off, `None` goes back to the number of retries.
    pub fn set_reopen_time_limit(limit: Option<Duration>) {
        store_limit(&REOPEN_LIMIT_MS, limit);
    }

    /// How long transfers of connections opened later wait for a lost connection. Everything else
    /// still fails after the number of retries, so that the user is not kept waiting. `None` goes
    /// back to the number of retries for transfers as well. `option reconnecttime` and turning
    /// reconnecting off take precedence.
    pub fn set_default_transfer_limit(limit: Option<Duration>) {
        store_limit(&TRANSFER_LIMIT_MS, limit);
    }

    fn may_retry_connect(&self, retry: usize, started: Instant, delay: Duration) -> bool {
        match reopen_limit() {
            Some(limit) => started.elapsed() + delay < limit,
            None => retry < self.max_retries,
        }
    }

    /// How many times one operation may be repeated after a reconnect.
    fn max_repeats(&self) -> usize {
        match reopen_limit() {
            Some(limit) if limit.is_zero() => 0,
            Some(_) => self.max_retries.max(1),
            None => self.max_retries,
        }
    }

    pub fn with_max_retries(mut self, max_retries: usize) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// See [`set_default_transfer_limit`](Self::set_default_transfer_limit).
    pub fn with_transfer_limit(mut self, limit: Option<Duration>) -> Self {
        self.transfer_limit = limit;
        self
    }

    /// Lets [`open_separate`](RemoteFileSystem::open_separate) open sessions by `factory`, which
    /// must not ask the user anything. It connects them again as well when they are lost.
    pub fn with_separate_sessions(mut self, factory: FsFactory) -> Self {
        self.separate = Some(factory);
        self
    }

    pub fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }

    fn is_turned_away(&self) -> bool {
        self.turned_away.as_ref().is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn check_open(&self) -> CoreResult<()> {
        if self.is_closed() {
            Err(closed_error())
        } else {
            Ok(())
        }
    }

    async fn while_open<T>(&self, step: impl Future<Output = T>) -> CoreResult<T> {
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(closed_error()),
            result = step => Ok(result),
        }
    }

    async fn current(&self) -> CoreResult<(Arc<dyn RemoteFileSystem>, u64)> {
        self.check_open()?;
        let guard = self.inner.read().await;
        Ok((Arc::clone(&guard), self.generation.load(Ordering::Acquire)))
    }

    async fn reconnect(&self, failed_gen: u64) -> CoreResult<Arc<dyn RemoteFileSystem>> {
        let _guard = self.while_open(self.reconnect_lock.lock()).await?;

        // Reuse the handle if another task already completed a reconnect while we waited.
        if self.generation.load(Ordering::Acquire) != failed_gen {
            let current = self.inner.read().await;
            return Ok(Arc::clone(&current));
        }

        warn!(protocol = %self.protocol, "Connection lost; reconnecting");
        self.check_open()?;
        let fresh = self.while_open((self.factory)()).await?;
        if let Some(turned_away) = &self.turned_away {
            turned_away.store(fresh.as_ref().is_err_and(is_server_full), Ordering::Release);
        }
        let fresh = fresh?;

        let saved_cwd = self.last_cwd.read().await.clone();
        if let Some(cwd) = saved_cwd {
            match self.while_open(fresh.cd(&cwd)).await {
                Ok(Ok(_)) => info!(cwd = %cwd, "Restored working directory after reconnect"),
                Ok(Err(e)) | Err(e) => warn!(cwd = %cwd, error = %e, "Failed to restore working directory after reconnect"),
            }
        }

        let mut slot = self.inner.write().await;
        if self.is_closed() {
            // `close` looks into the slot only after setting the flag, so it closes either this
            // connection or leaves it to us.
            drop(slot);
            let _ = fresh.close().await;
            return Err(closed_error());
        }
        *slot = Arc::clone(&fresh);
        self.generation.fetch_add(1, Ordering::Release);
        Ok(fresh)
    }

    async fn reconnect_with_backoff(
        &self,
        failed_gen: u64,
    ) -> CoreResult<Arc<dyn RemoteFileSystem>> {
        let mut retry = 0usize;
        let started = Instant::now();
        loop {
            let delay_ms = RECONNECT_BACKOFF_MS.get(retry).copied().unwrap_or(1500);
            match self.reconnect(failed_gen).await {
                Ok(fs) => return Ok(fs),
                Err(CoreError::ConnectionLost(reason))
                    if !self.is_turned_away()
                        && self.may_retry_connect(
                            retry,
                            started,
                            Duration::from_millis(delay_ms),
                        ) =>
                {
                    retry += 1;
                    warn!(
                        attempt = retry,
                        delay_ms,
                        reason = %reason,
                        "Reconnect attempt failed with ConnectionLost; backing off"
                    );
                    self.while_open(tokio::time::sleep(Duration::from_millis(delay_ms)))
                        .await?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn call_with_reconnect<T, F>(&self, op: F) -> CoreResult<T>
    where
        F: Fn(Arc<dyn RemoteFileSystem>) -> BoxFuture<'static, CoreResult<T>>,
    {
        let mut attempt = 0usize;
        loop {
            let (fs, generation) = self.current().await?;
            match op(fs).await {
                Ok(val) => return Ok(val),
                Err(CoreError::ConnectionLost(_)) if self.is_closed() => {
                    return Err(closed_error())
                }
                Err(CoreError::ConnectionLost(reason)) if attempt < self.max_repeats() => {
                    attempt += 1;
                    warn!(attempt, reason = %reason, "Remote operation hit ConnectionLost; retrying after reconnect");
                    self.reconnect_with_backoff(generation).await?;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[async_trait]
impl RemoteFileSystem for ReconnectingFileSystem {
    fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// They can change, as it may turn out only later what a server refuses.
    fn capabilities(&self) -> FsCapabilities {
        // Locked only for a moment, while another connection takes the place of a lost one.
        self.inner.try_read().map_or(self.capabilities, |fs| fs.capabilities())
    }

    fn server_identity(&self) -> String {
        self.server_identity.clone()
    }

    /// As often and as long as the connection itself is restored, or as long as transfers are to
    /// wait for it.
    fn repeat_policy(&self) -> RepeatPolicy {
        if self.is_closed() {
            return RepeatPolicy::Never;
        }
        if self.is_turned_away() {
            return RepeatPolicy::Elsewhere;
        }
        match (reopen_limit(), self.transfer_limit) {
            (Some(limit), _) if limit.is_zero() => RepeatPolicy::Never,
            (Some(limit), _) => RepeatPolicy::Within(limit),
            (None, _) if self.max_retries == 0 => RepeatPolicy::Never,
            (None, Some(limit)) => RepeatPolicy::Within(limit),
            (None, None) => RepeatPolicy::Times(self.max_retries),
        }
    }

    async fn open_separate(&self) -> CoreResult<Option<Arc<dyn RemoteFileSystem>>> {
        let Some(factory) = &self.separate else {
            return Ok(None);
        };
        let opened = self.while_open(Self::connect(Arc::clone(factory))).await??;
        let mut opened = opened
            .with_max_retries(self.max_retries)
            .with_transfer_limit(self.transfer_limit);
        opened.turned_away = Some(AtomicBool::new(false));
        Ok(Some(Arc::new(opened)))
    }

    async fn pwd(&self) -> CoreResult<String> {
        let cwd = self
            .call_with_reconnect(|fs| Box::pin(async move { fs.pwd().await }))
            .await?;
        *self.last_cwd.write().await = Some(cwd.clone());
        Ok(cwd)
    }

    async fn cd(&self, path: &str) -> CoreResult<String> {
        let path_owned = path.to_string();
        let cwd = self
            .call_with_reconnect(move |fs| {
                let p = path_owned.clone();
                Box::pin(async move { fs.cd(&p).await })
            })
            .await?;
        *self.last_cwd.write().await = Some(cwd.clone());
        Ok(cwd)
    }

    async fn home_dir(&self) -> CoreResult<Option<String>> {
        self.call_with_reconnect(|fs| Box::pin(async move { fs.home_dir().await })).await
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.list_dir(&p).await })
        })
        .await
    }

    async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.stat(&p).await })
        })
        .await
    }

    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.lstat(&p).await })
        })
        .await
    }

    async fn mkdir(&self, path: &str) -> CoreResult<()> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.mkdir(&p).await })
        })
        .await
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.remove_file(&p).await })
        })
        .await
    }

    async fn remove_file_once(&self, path: &str) -> CoreResult<()> {
        let (fs, _) = self.current().await?;
        fs.remove_file_once(path).await
    }

    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.remove_dir(&p, recursive).await })
        })
        .await
    }

    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        let from_owned = from.to_string();
        let to_owned = to.to_string();
        self.call_with_reconnect(move |fs| {
            let f = from_owned.clone();
            let t = to_owned.clone();
            Box::pin(async move { fs.rename(&f, &t, overwrite).await })
        })
        .await
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        let from_owned = from.to_string();
        let to_owned = to.to_string();
        self.call_with_reconnect(move |fs| {
            let f = from_owned.clone();
            let t = to_owned.clone();
            Box::pin(async move { fs.copy_remote(&f, &t).await })
        })
        .await
    }

    async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.chmod(&p, mode).await })
        })
        .await
    }

    async fn chown(
        &self,
        path: &str,
        owner: Option<&str>,
        group: Option<&str>,
    ) -> CoreResult<()> {
        let path_owned = path.to_string();
        let owner_owned = owner.map(str::to_string);
        let group_owned = group.map(str::to_string);
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            let o = owner_owned.clone();
            let g = group_owned.clone();
            Box::pin(async move { fs.chown(&p, o.as_deref(), g.as_deref()).await })
        })
        .await
    }

    async fn security_info(&self) -> Option<String> {
        let (fs, _) = self.current().await.ok()?;
        fs.security_info().await
    }

    async fn symlink(&self, target: &str, link_path: &str) -> CoreResult<()> {
        let target_owned = target.to_string();
        let link_owned = link_path.to_string();
        self.call_with_reconnect(move |fs| {
            let t = target_owned.clone();
            let l = link_owned.clone();
            Box::pin(async move { fs.symlink(&t, &l).await })
        })
        .await
    }

    async fn read_link(&self, path: &str) -> CoreResult<String> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.read_link(&p).await })
        })
        .await
    }

    async fn exec(&self, command: &str) -> CoreResult<CommandOutput> {
        // Never auto-retry remote command execution after dispatch to prevent duplicating
        // non-idempotent commands.
        let (fs, _) = self.current().await?;
        fs.exec(command).await
    }

    async fn exec_cancellable(
        &self,
        command: &str,
        cancel: CancellationToken,
    ) -> CoreResult<CommandOutput> {
        let (fs, _) = self.current().await?;
        fs.exec_cancellable(command, cancel).await
    }

    async fn exec_streaming(
        &self,
        command: &str,
        cancel: CancellationToken,
        output: mpsc::Sender<CommandChunk>,
    ) -> CoreResult<CommandOutput> {
        // Not repeated, for the same reason as in `exec`.
        let (fs, _) = self.current().await?;
        fs.exec_streaming(command, cancel, output).await
    }

    async fn exec_streaming_in(
        &self,
        dir: &str,
        command: &str,
        cancel: CancellationToken,
        output: mpsc::Sender<CommandChunk>,
    ) -> CoreResult<CommandOutput> {
        let (fs, _) = self.current().await?;
        fs.exec_streaming_in(dir, command, cancel, output).await
    }

    async fn free_space(&self, path: &str) -> CoreResult<Option<FreeSpace>> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.free_space(&p).await })
        })
        .await
    }

    async fn checksum(&self, path: &str, alg: ChecksumAlg) -> CoreResult<String> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.checksum(&p, alg).await })
        })
        .await
    }

    async fn open_read(
        &self,
        path: &str,
        offset: u64,
    ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.open_read(&p, offset).await })
        })
        .await
    }

    async fn open_write(
        &self,
        path: &str,
        offset: u64,
        truncate: bool,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.open_write(&p, offset, truncate).await })
        })
        .await
    }

    async fn open_write_sized(
        &self,
        path: &str,
        offset: u64,
        truncate: bool,
        total_size: u64,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move {
                fs.open_write_sized(&p, offset, truncate, total_size).await
            })
        })
        .await
    }

    async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
        let path_owned = path.to_string();
        self.call_with_reconnect(move |fs| {
            let p = path_owned.clone();
            Box::pin(async move { fs.set_modified(&p, mtime).await })
        })
        .await
    }

    async fn close(&self) -> CoreResult<()> {
        self.closed.cancel();
        let fs = {
            let guard = self.inner.read().await;
            Arc::clone(&guard)
        };
        fs.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::LocalFileSystem;

    struct FlakyFs {
        inner: LocalFileSystem,
        dropped: Arc<AtomicBool>,
        exec_calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl RemoteFileSystem for FlakyFs {
        fn protocol(&self) -> Protocol {
            self.inner.protocol()
        }

        fn capabilities(&self) -> FsCapabilities {
            if self.dropped.load(Ordering::SeqCst) {
                return FsCapabilities::empty();
            }
            self.inner.capabilities()
        }

        async fn pwd(&self) -> CoreResult<String> {
            if self.dropped.load(Ordering::SeqCst) {
                return Err(CoreError::ConnectionLost("simulated drop".into()));
            }
            self.inner.pwd().await
        }

        async fn cd(&self, path: &str) -> CoreResult<String> {
            if self.dropped.load(Ordering::SeqCst) {
                return Err(CoreError::ConnectionLost("simulated drop".into()));
            }
            self.inner.cd(path).await
        }

        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            if self.dropped.load(Ordering::SeqCst) {
                return Err(CoreError::ConnectionLost("simulated drop".into()));
            }
            self.inner.list_dir(path).await
        }

        async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.inner.stat(path).await
        }

        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            self.inner.mkdir(path).await
        }

        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.inner.remove_file(path).await
        }

        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
            self.inner.remove_dir(path, recursive).await
        }

        async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
            self.inner.rename(from, to, overwrite).await
        }

        async fn exec(&self, _command: &str) -> CoreResult<CommandOutput> {
            self.exec_calls.fetch_add(1, Ordering::SeqCst);
            if self.dropped.load(Ordering::SeqCst) {
                return Err(CoreError::ConnectionLost("dropped during exec".into()));
            }
            Ok(CommandOutput {
                stdout: "ok".into(),
                stderr: String::new(),
                exit_code: Some(0),
            })
        }

        async fn exec_streaming(
            &self,
            command: &str,
            _cancel: CancellationToken,
            output: mpsc::Sender<CommandChunk>,
        ) -> CoreResult<CommandOutput> {
            output.send(CommandChunk::Stdout("begun".into())).await.unwrap();
            self.exec(command).await
        }

        async fn open_read(
            &self,
            path: &str,
            offset: u64,
        ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
            self.inner.open_read(path, offset).await
        }

        async fn open_write(
            &self,
            path: &str,
            offset: u64,
            truncate: bool,
        ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
            self.inner.open_write(path, offset, truncate).await
        }
    }

    #[tokio::test]
    async fn reconnects_and_restores_cwd_on_connection_lost() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::create_dir_all(root.join("subdir")).unwrap();
        std::fs::write(root.join("subdir").join("marker.txt"), b"ok").unwrap();

        let connect_count = Arc::new(AtomicUsize::new(0));
        let first_dropped = Arc::new(AtomicBool::new(false));
        let exec_calls = Arc::new(AtomicUsize::new(0));

        let root_clone = root.clone();
        let count_clone = Arc::clone(&connect_count);
        let dropped_clone = Arc::clone(&first_dropped);
        let exec_clone = Arc::clone(&exec_calls);

        let factory: FsFactory = Arc::new(move || {
            let r = root_clone.clone();
            let c = Arc::clone(&count_clone);
            let d = Arc::clone(&dropped_clone);
            let ec = Arc::clone(&exec_clone);
            Box::pin(async move {
                let n = c.fetch_add(1, Ordering::SeqCst);
                let flag = if n == 0 {
                    d
                } else {
                    Arc::new(AtomicBool::new(false))
                };
                let fs: Arc<dyn RemoteFileSystem> = Arc::new(FlakyFs {
                    inner: LocalFileSystem::new(r),
                    dropped: flag,
                    exec_calls: ec,
                });
                Ok(fs)
            })
        });

        let rfs = ReconnectingFileSystem::connect(factory).await.unwrap();
        let expected_cwd = rfs.cd("subdir").await.unwrap();
        assert_eq!(connect_count.load(Ordering::SeqCst), 1);

        // Simulate connection drop on the first handle
        first_dropped.store(true, Ordering::SeqCst);

        // Listing "." should trigger reconnect, restore cwd to "subdir", and succeed
        let entries = rfs.list_dir(".").await.unwrap();
        assert_eq!(connect_count.load(Ordering::SeqCst), 2);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "marker.txt");
        assert_eq!(rfs.pwd().await.unwrap(), expected_cwd);
    }

    #[tokio::test]
    async fn exec_does_not_auto_retry_and_reconnect_backs_off() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();

        let connect_count = Arc::new(AtomicUsize::new(0));
        let first_dropped = Arc::new(AtomicBool::new(false));
        let exec_calls = Arc::new(AtomicUsize::new(0));

        let root_clone = root.clone();
        let count_clone = Arc::clone(&connect_count);
        let dropped_clone = Arc::clone(&first_dropped);
        let exec_clone = Arc::clone(&exec_calls);

        let factory: FsFactory = Arc::new(move || {
            let r = root_clone.clone();
            let c = Arc::clone(&count_clone);
            let d = Arc::clone(&dropped_clone);
            let ec = Arc::clone(&exec_clone);
            Box::pin(async move {
                let n = c.fetch_add(1, Ordering::SeqCst);
                if n == 1 {
                    // Transient reconnect failure
                    return Err(CoreError::ConnectionLost("transient".into()));
                }
                let flag = if n == 0 {
                    d
                } else {
                    Arc::new(AtomicBool::new(false))
                };
                let fs: Arc<dyn RemoteFileSystem> = Arc::new(FlakyFs {
                    inner: LocalFileSystem::new(r),
                    dropped: flag,
                    exec_calls: ec,
                });
                Ok(fs)
            })
        });

        let rfs = ReconnectingFileSystem::connect(factory).await.unwrap();
        first_dropped.store(true, Ordering::SeqCst);

        // exec must NOT retry on ConnectionLost
        let res = rfs.exec("rm -rf /tmp/once").await;
        assert!(matches!(res, Err(CoreError::ConnectionLost(_))));
        assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
        assert_eq!(connect_count.load(Ordering::SeqCst), 1);

        // list_dir triggers reconnect, retries past the transient ConnectionLost failure, and succeeds
        let _ = rfs.list_dir(".").await.unwrap();
        assert_eq!(connect_count.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn streamed_command_is_passed_on_and_never_repeated() {
        let dir = tempfile::tempdir().unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let exec_calls = Arc::new(AtomicUsize::new(0));
        let fs = FlakyFs {
            inner: LocalFileSystem::new(dir.path()),
            dropped: Arc::clone(&dropped),
            exec_calls: Arc::clone(&exec_calls),
        };
        let factory: FsFactory = Arc::new(|| panic!("connected again"));
        let session = ReconnectingFileSystem::from_existing(Arc::new(fs), factory);
        for lost in [false, true] {
            dropped.store(lost, Ordering::SeqCst);
            let (tx, mut output) = mpsc::channel(4);
            let result = session.exec_streaming("rm once", CancellationToken::new(), tx).await;
            match result {
                Ok(result) => assert!(!lost && result.exit_code == Some(0)),
                Err(error) => assert!(lost && matches!(error, CoreError::ConnectionLost(_))),
            }
            assert_eq!(output.recv().await, Some(CommandChunk::Stdout("begun".into())));
            assert_eq!(output.recv().await, None);
        }
        assert_eq!(exec_calls.load(Ordering::SeqCst), 2);

        session.close().await.unwrap();
        let (tx, _output) = mpsc::channel(4);
        let result = session.exec_streaming("rm once", CancellationToken::new(), tx).await;
        assert!(is_closed_error(result));
        assert_eq!(exec_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn command_in_a_directory_is_passed_on() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub dir")).unwrap();
        let fs = LocalFileSystem::new(dir.path());
        let factory: FsFactory = Arc::new(|| panic!("connected again"));
        let session = ReconnectingFileSystem::from_existing(Arc::new(fs), factory);
        let (tx, _output) = mpsc::channel(4);
        // A shell of Windows would not understand what servers get.
        let result = session
            .exec_streaming_in("sub dir", "echo x>made", CancellationToken::new(), tx)
            .await;
        assert_eq!(result.unwrap().exit_code, Some(0));
        assert!(dir.path().join("sub dir/made").exists());

        session.close().await.unwrap();
        let (tx, _output) = mpsc::channel(4);
        let result =
            session.exec_streaming_in("sub dir", "echo x>late", CancellationToken::new(), tx).await;
        assert!(is_closed_error(result));
        assert!(!dir.path().join("sub dir/late").exists());
    }

    #[tokio::test]
    async fn what_a_server_tells_about_itself_is_passed_on() {
        let mut fs = crate::fs::mem::MemFs::new();
        fs.server = "a server".into();
        let space = FreeSpace {
            bytes: 5,
            files: Some(1),
        };
        fs.free_space = Some(space);
        let server = Arc::new(fs);
        let connected = Arc::clone(&server);
        let factory: FsFactory = Arc::new(move || {
            let fs: Arc<dyn RemoteFileSystem> = Arc::new(connected.connection());
            Box::pin(std::future::ready(Ok(fs)))
        });
        let existing =
            ReconnectingFileSystem::from_existing(Arc::new(server.connection()), factory.clone());
        for session in [existing, ReconnectingFileSystem::connect(factory).await.unwrap()] {
            assert_eq!(session.server_identity(), "a server");
            assert_eq!(session.free_space("/").await.unwrap(), Some(space));
        }
    }

    /// Only `exec` is there, as in most protocols.
    struct ExecOnly(FlakyFs);

    #[async_trait]
    impl RemoteFileSystem for ExecOnly {
        fn protocol(&self) -> Protocol {
            self.0.protocol()
        }
        fn capabilities(&self) -> FsCapabilities {
            self.0.capabilities()
        }
        async fn pwd(&self) -> CoreResult<String> {
            self.0.pwd().await
        }
        async fn cd(&self, path: &str) -> CoreResult<String> {
            self.0.cd(path).await
        }
        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            self.0.list_dir(path).await
        }
        async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.0.stat(path).await
        }
        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            self.0.mkdir(path).await
        }
        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.0.remove_file(path).await
        }
        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
            self.0.remove_dir(path, recursive).await
        }
        async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
            self.0.rename(from, to, overwrite).await
        }
        async fn exec(&self, command: &str) -> CoreResult<CommandOutput> {
            self.0.exec(command).await
        }
        async fn open_read(
            &self,
            path: &str,
            offset: u64,
        ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
            self.0.open_read(path, offset).await
        }
        async fn open_write(
            &self,
            path: &str,
            offset: u64,
            truncate: bool,
        ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
            self.0.open_write(path, offset, truncate).await
        }
    }

    #[tokio::test]
    async fn streaming_works_without_support_of_the_protocol() {
        let dir = tempfile::tempdir().unwrap();
        let fs = ExecOnly(FlakyFs {
            inner: LocalFileSystem::new(dir.path()),
            dropped: Arc::default(),
            exec_calls: Arc::default(),
        });
        let (tx, mut output) = mpsc::channel(4);
        let result = fs.exec_streaming("x", CancellationToken::new(), tx).await.unwrap();
        assert_eq!((result.stdout.as_str(), result.exit_code), ("", Some(0)));
        assert_eq!(output.recv().await, Some(CommandChunk::Stdout("ok".into())));
        assert_eq!(output.recv().await, None);

        // A receiver that does not receive does not get in the way of cancelling.
        let (tx, _output) = mpsc::channel(1);
        tx.send(CommandChunk::Stdout("full".into())).await.unwrap();
        let cancel = CancellationToken::new();
        let (result, ()) = tokio::join!(fs.exec_streaming("x", cancel.clone(), tx), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel.cancel();
        });
        assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
    }

    use crate::transfer::hooked::HookedFs;

    /// Makes connections that run `hook`, and counts the logins. The first one is lost at once.
    fn losing_factory(
        hook: impl Fn(usize, &'static str) -> BoxFuture<'static, CoreResult<()>>
            + Send
            + Sync
            + 'static,
    ) -> (FsFactory, Arc<AtomicUsize>) {
        let logins = Arc::new(AtomicUsize::new(0));
        let (count, hook) = (Arc::clone(&logins), Arc::new(hook));
        let factory: FsFactory = Arc::new(move || {
            let login = count.fetch_add(1, Ordering::SeqCst) + 1;
            let hook = Arc::clone(&hook);
            Box::pin(async move {
                hook(login, "login").await?;
                let fs: Arc<dyn RemoteFileSystem> =
                    Arc::new(HookedFs::new(move |operation, _| match operation {
                        "stat" if login == 1 => Box::pin(std::future::ready(Err(
                            CoreError::ConnectionLost("simulated drop".into()),
                        ))),
                        _ => hook(login, operation),
                    }));
                Ok(fs)
            })
        });
        (factory, logins)
    }

    /// Session over [`losing_factory`].
    async fn lost_session(
        hook: impl Fn(usize, &'static str) -> BoxFuture<'static, CoreResult<()>>
            + Send
            + Sync
            + 'static,
    ) -> (Arc<ReconnectingFileSystem>, Arc<AtomicUsize>) {
        let (factory, logins) = losing_factory(hook);
        let session = ReconnectingFileSystem::connect(factory).await.unwrap();
        (Arc::new(session.with_max_retries(2)), logins)
    }

    fn is_closed_error<T>(result: CoreResult<T>) -> bool {
        matches!(result, Err(CoreError::ConnectionLost(reason)) if reason.contains("closed"))
    }

    async fn within_limit<T>(future: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(20), future)
            .await
            .expect("in time")
    }

    #[tokio::test]
    async fn closed_session_never_connects_again() {
        let (session, logins) = lost_session(|_, _| Box::pin(std::future::ready(Ok(())))).await;
        assert_eq!(session.repeat_policy(), RepeatPolicy::Times(2));
        session.close().await.unwrap();
        assert!(session.is_closed());
        assert_eq!(session.repeat_policy(), RepeatPolicy::Never);
        assert!(is_closed_error(session.stat("/").await));
        assert!(is_closed_error(session.list_dir("/").await));
        assert!(is_closed_error(session.exec("ls").await));
        assert!(is_closed_error(session.open_write("/a", 0, true).await));
        assert_eq!(logins.load(Ordering::SeqCst), 1);

        let (session, _) = lost_session(|_, _| Box::pin(std::future::ready(Ok(())))).await;
        let session = Arc::into_inner(session).unwrap().with_max_retries(0);
        assert_eq!(session.repeat_policy(), RepeatPolicy::Never);
    }

    #[tokio::test]
    async fn transfers_wait_longer_than_other_operations() {
        let hour = Duration::from_secs(3600);
        let (session, logins) = lost_session(|login, operation| {
            Box::pin(std::future::ready(if operation == "login" && login > 1 {
                Err(CoreError::ConnectionLost("no route".into()))
            } else {
                Ok(())
            }))
        })
        .await;
        let session = Arc::into_inner(session).unwrap().with_transfer_limit(Some(hour));
        assert_eq!(session.repeat_policy(), RepeatPolicy::Within(hour));
        let result = within_limit(session.stat("/")).await;
        assert!(matches!(result, Err(CoreError::ConnectionLost(_))), "{result:?}");
        assert_eq!(logins.load(Ordering::SeqCst), 1 + 3);

        let session = session.with_max_retries(0);
        assert_eq!(session.repeat_policy(), RepeatPolicy::Never);
        let session = session.with_max_retries(1).with_transfer_limit(None);
        assert_eq!(session.repeat_policy(), RepeatPolicy::Times(1));
    }

    #[tokio::test]
    async fn capabilities_follow_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let connection = |dropped: &Arc<AtomicBool>| -> Arc<dyn RemoteFileSystem> {
            Arc::new(FlakyFs {
                inner: LocalFileSystem::new(dir.path()),
                dropped: Arc::clone(dropped),
                exec_calls: Arc::default(),
            })
        };
        let dropped = Arc::new(AtomicBool::new(false));
        let next = connection(&Arc::default());
        let factory: FsFactory = Arc::new(move || {
            let next = Arc::clone(&next);
            Box::pin(std::future::ready(Ok(next)))
        });
        let session = ReconnectingFileSystem::from_existing(connection(&dropped), factory);
        let all = LocalFileSystem::new(dir.path()).capabilities();
        assert!(!all.is_empty());
        assert_eq!(session.capabilities(), all);
        dropped.store(true, Ordering::SeqCst);
        assert_eq!(session.capabilities(), FsCapabilities::empty());
        // Over the next connection.
        session.list_dir(".").await.unwrap();
        assert_eq!(session.capabilities(), all);
    }

    #[tokio::test]
    async fn separate_session_has_a_connection_of_its_own() {
        let (session, logins) = lost_session(|_, _| Box::pin(std::future::ready(Ok(())))).await;
        assert!(session.open_separate().await.unwrap().is_none());

        let server = Arc::new(crate::fs::mem::MemFs::new());
        let opened = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&opened);
        let factory: FsFactory = Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
            let fs: Arc<dyn RemoteFileSystem> = Arc::new(server.connection());
            Box::pin(std::future::ready(Ok(fs)))
        });
        let limit = Duration::from_secs(77);
        let session = Arc::into_inner(session)
            .unwrap()
            .with_transfer_limit(Some(limit))
            .with_separate_sessions(factory);
        let separate = session.open_separate().await.unwrap().unwrap();
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        assert_eq!(separate.repeat_policy(), RepeatPolicy::Within(limit));
        assert!(separate.open_separate().await.unwrap().is_none());

        // The other one goes on until it is closed itself.
        session.close().await.unwrap();
        assert!(is_closed_error(session.open_separate().await));
        separate.stat("/").await.unwrap();
        separate.close().await.unwrap();
        assert!(is_closed_error(separate.stat("/").await));
        assert_eq!((logins.load(Ordering::SeqCst), opened.load(Ordering::SeqCst)), (1, 1));
    }

    #[tokio::test]
    async fn only_a_separate_session_gives_way_when_the_server_is_full() {
        let full = |login: usize, operation: &'static str| -> BoxFuture<'static, CoreResult<()>> {
            Box::pin(std::future::ready(if operation == "login" && login > 1 {
                Err(CoreError::ConnectionLost("[421] Too many connections from this IP".into()))
            } else {
                Ok(())
            }))
        };
        let (session, logins) = lost_session(full).await;
        let (factory, separate_logins) = losing_factory(full);
        let session = Arc::into_inner(session).unwrap().with_separate_sessions(factory);
        let separate = session.open_separate().await.unwrap().unwrap();
        assert_eq!(separate.repeat_policy(), RepeatPolicy::Times(2));

        let result = within_limit(separate.stat("/")).await;
        assert!(matches!(result, Err(CoreError::ConnectionLost(_))), "{result:?}");
        assert_eq!(separate_logins.load(Ordering::SeqCst), 2);
        assert_eq!(separate.repeat_policy(), RepeatPolicy::Elsewhere);

        let result = within_limit(session.stat("/")).await;
        assert!(matches!(result, Err(CoreError::ConnectionLost(_))), "{result:?}");
        assert_eq!(logins.load(Ordering::SeqCst), 1 + 3);
        assert_eq!(session.repeat_policy(), RepeatPolicy::Times(2));
    }

    #[tokio::test]
    async fn closing_ends_a_reconnect_in_progress() {
        // While the login hangs, and while waiting before another one.
        for hangs in [true, false] {
            let (session, logins) = lost_session(move |login, operation| {
                Box::pin(async move {
                    if operation == "login" && login > 1 {
                        if hangs {
                            std::future::pending::<()>().await;
                        }
                        return Err(CoreError::ConnectionLost("no route".into()));
                    }
                    Ok(())
                })
            })
            .await;
            let user = Arc::clone(&session);
            let operation = tokio::spawn(async move { user.stat("/").await });
            within_limit(async {
                while logins.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
            session.close().await.unwrap();
            assert!(is_closed_error(within_limit(operation).await.unwrap()));
            let count = logins.load(Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(logins.load(Ordering::SeqCst), count);
        }
    }

    #[tokio::test]
    async fn connection_made_while_closing_is_closed() {
        let closed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (entered, list) = (Arc::new(AtomicBool::new(false)), Arc::clone(&closed));
        let in_cd = Arc::clone(&entered);
        let (session, logins) = lost_session(move |login, operation| {
            let (in_cd, list) = (Arc::clone(&in_cd), Arc::clone(&list));
            Box::pin(async move {
                match operation {
                    // Connected already, but not handed over yet.
                    "cd" if login == 2 => {
                        in_cd.store(true, Ordering::SeqCst);
                        std::future::pending::<()>().await;
                    }
                    "close" => list.lock().unwrap().push(login),
                    _ => {}
                }
                Ok(())
            })
        })
        .await;
        let user = Arc::clone(&session);
        let operation = tokio::spawn(async move { user.stat("/").await });
        within_limit(async {
            while !entered.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        session.close().await.unwrap();
        assert!(is_closed_error(within_limit(operation).await.unwrap()));
        closed.lock().unwrap().sort_unstable();
        assert_eq!(*closed.lock().unwrap(), [1, 2]);
        assert_eq!(logins.load(Ordering::SeqCst), 2);
    }
}
