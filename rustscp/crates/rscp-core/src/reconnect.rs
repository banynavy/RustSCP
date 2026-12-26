use crate::error::{CoreError, CoreResult};
use crate::fs::RemoteFileSystem;
use crate::model::{ChecksumAlg, CommandOutput, FsCapabilities, Protocol, RemoteEntry};
use async_trait::async_trait;
use futures::future::BoxFuture;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

const RECONNECT_BACKOFF_MS: &[u64] = &[200, 600, 1500];

/// Retry count for connections opened from now on; the user can change it in Preferences.
static DEFAULT_MAX_RETRIES: AtomicUsize = AtomicUsize::new(2);

/// How long to keep trying to restore a lost connection, in milliseconds. `u64::MAX` leaves the
/// decision to the number of retries.
static REOPEN_LIMIT_MS: AtomicU64 = AtomicU64::new(u64::MAX);

fn reopen_limit() -> Option<Duration> {
    match REOPEN_LIMIT_MS.load(Ordering::Relaxed) {
        u64::MAX => None,
        ms => Some(Duration::from_millis(ms)),
    }
}

pub type FsFactory =
    Arc<dyn Fn() -> BoxFuture<'static, CoreResult<Arc<dyn RemoteFileSystem>>> + Send + Sync>;

/// Wrapper around a [`RemoteFileSystem`] that transparently reconnects via a factory closure
/// and restores the last known working directory whenever an operation fails with
/// [`CoreError::ConnectionLost`].
pub struct ReconnectingFileSystem {
    factory: FsFactory,
    inner: RwLock<Arc<dyn RemoteFileSystem>>,
    protocol: Protocol,
    capabilities: FsCapabilities,
    last_cwd: RwLock<Option<String>>,
    reconnect_lock: Mutex<()>,
    generation: AtomicU64,
    max_retries: usize,
}

impl ReconnectingFileSystem {
    /// Establish an initial connection using `factory`.
    pub async fn connect(factory: FsFactory) -> CoreResult<Self> {
        let initial = (factory)().await?;
        let protocol = initial.protocol();
        let capabilities = initial.capabilities();
        let initial_cwd = initial.pwd().await.ok();
        Ok(Self {
            factory,
            inner: RwLock::new(initial),
            protocol,
            capabilities,
            last_cwd: RwLock::new(initial_cwd),
            reconnect_lock: Mutex::new(()),
            generation: AtomicU64::new(0),
            max_retries: DEFAULT_MAX_RETRIES.load(Ordering::Relaxed),
        })
    }

    /// Wrap an already-connected [`RemoteFileSystem`] with a factory for future reconnects.
    pub fn from_existing(initial: Arc<dyn RemoteFileSystem>, factory: FsFactory) -> Self {
        let protocol = initial.protocol();
        let capabilities = initial.capabilities();
        Self {
            factory,
            inner: RwLock::new(initial),
            protocol,
            capabilities,
            last_cwd: RwLock::new(None),
            reconnect_lock: Mutex::new(()),
            generation: AtomicU64::new(0),
            max_retries: DEFAULT_MAX_RETRIES.load(Ordering::Relaxed),
        }
    }

    /// Changes the retry count of connections opened later. 0 turns reconnecting off.
    pub fn set_default_max_retries(max_retries: usize) {
        DEFAULT_MAX_RETRIES.store(max_retries, Ordering::Relaxed);
    }

    /// Time limit of `option reconnecttime`; it replaces the number of retries of all sessions.
    /// Zero turns reconnecting off, `None` goes back to the number of retries.
    pub fn set_reopen_time_limit(limit: Option<Duration>) {
        let ms = limit.map_or(u64::MAX, |l| l.as_millis().min(u128::from(u64::MAX - 1)) as u64);
        REOPEN_LIMIT_MS.store(ms, Ordering::Relaxed);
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

    async fn reconnect(&self, failed_gen: u64) -> CoreResult<Arc<dyn RemoteFileSystem>> {
        let _guard = self.reconnect_lock.lock().await;

        // Reuse the handle if another task already completed a reconnect while we waited.
        if self.generation.load(Ordering::Acquire) != failed_gen {
            let current = self.inner.read().await;
            return Ok(Arc::clone(&current));
        }

        warn!(protocol = %self.protocol, "Connection lost; reconnecting");
        let fresh = (self.factory)().await?;

        let saved_cwd = self.last_cwd.read().await.clone();
        if let Some(cwd) = saved_cwd {
            match fresh.cd(&cwd).await {
                Ok(_) => info!(cwd = %cwd, "Restored working directory after reconnect"),
                Err(e) => warn!(cwd = %cwd, error = %e, "Failed to restore working directory after reconnect"),
            }
        }

        let mut slot = self.inner.write().await;
        *slot = Arc::clone(&fresh);
        self.generation.fetch_add(1, Ordering::Release);
        Ok(fresh)
    }

    async fn reconnect_with_backoff(
        &self,
        mut failed_gen: u64,
    ) -> CoreResult<Arc<dyn RemoteFileSystem>> {
        let mut retry = 0usize;
        let started = Instant::now();
        loop {
            let delay_ms = RECONNECT_BACKOFF_MS.get(retry).copied().unwrap_or(1500);
            match self.reconnect(failed_gen).await {
                Ok(fs) => return Ok(fs),
                Err(CoreError::ConnectionLost(reason))
                    if self.may_retry_connect(retry, started, Duration::from_millis(delay_ms)) =>
                {
                    retry += 1;
                    warn!(
                        attempt = retry,
                        delay_ms,
                        reason = %reason,
                        "Reconnect attempt failed with ConnectionLost; backing off"
                    );
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    failed_gen = self.generation.load(Ordering::Acquire);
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
            let (fs, generation) = {
                let guard = self.inner.read().await;
                (Arc::clone(&guard), self.generation.load(Ordering::Acquire))
            };
            match op(fs).await {
                Ok(val) => return Ok(val),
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

    fn capabilities(&self) -> FsCapabilities {
        self.capabilities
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
        let fs = {
            let guard = self.inner.read().await;
            Arc::clone(&guard)
        };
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
        let fs = {
            let guard = self.inner.read().await;
            Arc::clone(&guard)
        };
        fs.exec(command).await
    }

    async fn exec_cancellable(
        &self,
        command: &str,
        cancel: CancellationToken,
    ) -> CoreResult<CommandOutput> {
        let fs = {
            let guard = self.inner.read().await;
            Arc::clone(&guard)
        };
        fs.exec_cancellable(command, cancel).await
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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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
}
