use crate::ls::{has_offsets, parse_ls_line, parse_ls_listing, ServerZone};
use crate::ssh::{
    connect_ssh, map_ssh_error, shell_problem, shell_quote, wrap_command_with_cwd, SshConnection,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rscp_core::{
    join_remote_path, normalize_remote_path, CommandOutput, CoreError, CoreResult, FsCapabilities,
    HostKeyVerifier, Protocol, RemoteEntry, RemoteFileSystem, SessionConfig,
};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{OnceCell, RwLock};
use tokio_util::sync::CancellationToken;

/// Exit codes of the checks that precede `ls`, which itself uses 0 to 2.
const EXIT_NOT_A_DIRECTORY: i32 = 41;
const EXIT_NOT_FOUND: i32 = 42;

/// SCP file system over SSH2 (`russh`) for servers without an SFTP subsystem.
pub struct ScpFileSystem {
    ssh: Arc<SshConnection>,
    cwd: RwLock<String>,
    /// Whether `ls` of the server knows `--full-time`; `None` until the first listing.
    full_time: Mutex<Option<bool>>,
    zone: OnceCell<ServerZone>,
}

impl ScpFileSystem {
    pub async fn connect(
        config: &SessionConfig,
        verifier: Arc<dyn HostKeyVerifier>,
    ) -> CoreResult<Self> {
        let ssh = Arc::new(connect_ssh(config, verifier).await?);
        let initial = match config.initial_remote_dir.as_deref().map(str::trim) {
            Some(dir) if !dir.is_empty() => normalize_remote_path(dir),
            _ => {
                let timeout = Duration::from_secs(config.timeout_secs.max(10));
                let out = tokio::time::timeout(timeout, ssh.exec("pwd"))
                    .await
                    .map_err(|_| {
                        CoreError::ConnectionLost("Timed out waiting for initial pwd".into())
                    })??;
                let p = out.stdout.trim();
                if p.is_empty() {
                    "/".to_string()
                } else {
                    p.to_string()
                }
            }
        };
        Ok(Self {
            ssh,
            cwd: RwLock::new(initial),
            full_time: Mutex::new(None),
            zone: OnceCell::new(),
        })
    }

    /// Runs `ls` and parses its output. As in the original, `--full-time` is tried first: it is the
    /// only format with seconds, the year and the time zone.
    async fn ls<T>(
        &self,
        check: &str,
        options: &str,
        operand: &str,
        path: &str,
        parse: impl Fn(&str, ServerZone) -> CoreResult<T>,
    ) -> CoreResult<T> {
        let known = *self.full_time.lock().unwrap_or_else(PoisonError::into_inner);
        let set_known = |full_time| {
            *self.full_time.lock().unwrap_or_else(PoisonError::into_inner) = Some(full_time);
        };

        if known != Some(false) {
            let command = format!("{check}ls {options} --full-time -- {operand}");
            let out = self.ssh.exec(&command).await?;
            // Older versions of BusyBox leave out the offset.
            let zone = if out.exit_code == Some(0) && !has_offsets(&out.stdout) {
                self.server_zone().await?
            } else {
                ServerZone::Client
            };
            match check_ls(&out, path).and_then(|()| parse(&out.stdout, zone)) {
                Ok(parsed) => {
                    set_known(true);
                    return Ok(parsed);
                }
                Err(e @ (CoreError::NotFound(_) | CoreError::InvalidPath(_))) => return Err(e),
                Err(e) if known == Some(true) => return Err(e),
                Err(e) => tracing::debug!(error = %e, "ls --full-time failed, trying plain ls"),
            }
        }

        let zone = self.server_zone().await?;
        // English names of months. An empty LC_ALL counts as unset.
        let command = format!("{check}LC_ALL= LC_TIME=C ls {options} -- {operand}");
        let out = self.ssh.exec(&command).await?;
        check_ls(&out, path)?;
        let parsed = parse(&out.stdout, zone)?;
        set_known(false);
        Ok(parsed)
    }

    async fn server_zone(&self) -> CoreResult<ServerZone> {
        let detect = || async {
            let out = self.ssh.exec("date +%z").await?;
            CoreResult::Ok(ServerZone::detect(&out.stdout))
        };
        self.zone.get_or_try_init(detect).await.copied()
    }

    async fn ls_one(&self, check: &str, options: &str, path: &str) -> CoreResult<RemoteEntry> {
        let parent = rscp_core::parent_remote_path(path);
        let mut entry = self
            .ls(check, options, &shell_quote(path), path, |output, zone| {
                output
                    .lines()
                    .find_map(|line| parse_ls_line(line, &parent, zone))
                    .ok_or_else(|| {
                        CoreError::Protocol(format!("Unexpected listing of {path}: {output}"))
                    })
            })
            .await?;
        entry.name = path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_string();
        entry.full_path = path.to_string();
        Ok(entry)
    }

    async fn resolve(&self, path: &str) -> String {
        if path.is_empty() || path == "." {
            return self.cwd.read().await.clone();
        }
        if path.starts_with('/') {
            normalize_remote_path(path)
        } else {
            let cwd = self.cwd.read().await.clone();
            join_remote_path(&cwd, path)
        }
    }
}

/// Like the original, accepts code 1, by which GNU `ls` reports minor problems such as a file that
/// has disappeared meanwhile, provided that there is a listing.
fn check_ls(out: &CommandOutput, path: &str) -> CoreResult<()> {
    match out.exit_code {
        Some(0) => Ok(()),
        Some(1) if !out.stdout.trim().is_empty() => Ok(()),
        Some(EXIT_NOT_A_DIRECTORY) => {
            Err(CoreError::InvalidPath(format!("Not a directory: {path}")))
        }
        Some(EXIT_NOT_FOUND) => Err(CoreError::NotFound(path.to_string())),
        code => {
            let reason = out.stderr.trim();
            Err(if reason.to_ascii_lowercase().contains("denied") {
                CoreError::PermissionDenied(reason.to_string())
            } else {
                CoreError::Protocol(format!("ls {path} failed (exit {code:?}): {reason}"))
            })
        }
    }
}

/// Async writer backed by a pipe that streams into `cat > <remote>` over SSH.
/// Tracks explicit `poll_shutdown` commit so aborted transfers do not silently leave truncated files.
struct SshPipeWriter {
    inner: DuplexStream,
    committed: Arc<AtomicBool>,
    done_rx: Option<tokio::sync::oneshot::Receiver<std::io::Result<()>>>,
}

impl AsyncWrite for SshPipeWriter {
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
                        Poll::Ready(Ok(res)) => {
                            self.done_rx = None;
                            Poll::Ready(res)
                        }
                        Poll::Ready(Err(_)) => {
                            self.done_rx = None;
                            Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "SSH upload task terminated unexpectedly",
                            )))
                        }
                    }
                } else {
                    Poll::Ready(Ok(()))
                }
            }
        }
    }
}

struct SshPipeReader {
    inner: DuplexStream,
    done_rx: Option<tokio::sync::oneshot::Receiver<std::io::Result<()>>>,
}

impl AsyncRead for SshPipeReader {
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
                // EOF on duplex stream: surface any remote non-zero exit / stderr error.
                if let Some(rx) = &mut self.done_rx {
                    match Pin::new(rx).poll(cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Ok(res)) => {
                            self.done_rx = None;
                            Poll::Ready(res)
                        }
                        Poll::Ready(Err(_)) => {
                            self.done_rx = None;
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
impl RemoteFileSystem for ScpFileSystem {
    fn protocol(&self) -> Protocol {
        Protocol::Scp
    }

    fn capabilities(&self) -> FsCapabilities {
        FsCapabilities::READ_DIR
            | FsCapabilities::UPLOAD
            | FsCapabilities::DOWNLOAD
            | FsCapabilities::RESUME_DOWNLOAD
            | FsCapabilities::RENAME
            | FsCapabilities::DELETE
            | FsCapabilities::MKDIR
            | FsCapabilities::CHMOD
            | FsCapabilities::SYMLINK
            | FsCapabilities::REMOTE_COPY
            | FsCapabilities::EXEC_COMMAND
            | FsCapabilities::CHECKSUM
            | FsCapabilities::PRESERVE_TIMESTAMP
            | FsCapabilities::TEXT_MODE
    }

    async fn pwd(&self) -> CoreResult<String> {
        Ok(self.cwd.read().await.clone())
    }

    async fn cd(&self, path: &str) -> CoreResult<String> {
        let target = self.resolve(path).await;
        let out = self.ssh.exec(&format!("cd {} && pwd", shell_quote(&target))).await?;
        if out.exit_code.unwrap_or(1) != 0 {
            return Err(CoreError::NotFound(target));
        }
        let resolved = out.stdout.trim().to_string();
        *self.cwd.write().await = resolved.clone();
        Ok(resolved)
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let target = self.resolve(path).await;
        let quoted = shell_quote(&target);
        let check = format!(
            "if test ! -d {quoted}; then if test -e {quoted} || test -L {quoted}; \
             then exit {EXIT_NOT_A_DIRECTORY}; fi; exit {EXIT_NOT_FOUND}; fi; "
        );
        // Without the slash, `ls` would list a link to the directory instead of its contents.
        let contents = shell_quote(&format!("{}/", target.trim_end_matches('/')));
        let mut entries = self
            .ls(&check, "-la", &contents, &target, |output, zone| {
                parse_ls_listing(output, &target, zone)
            })
            .await?;
        entries.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }

    async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path).await;
        let quoted = shell_quote(&target);
        // Follows links, except broken ones.
        let check = format!(
            "if test -e {quoted}; then o=-ldL; elif test -L {quoted}; then o=-ld; \
             else exit {EXIT_NOT_FOUND}; fi; "
        );
        self.ls_one(&check, "$o", &target).await
    }

    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path).await;
        let quoted = shell_quote(&target);
        let check = format!(
            "if test ! -e {quoted} && test ! -L {quoted}; then exit {EXIT_NOT_FOUND}; fi; "
        );
        self.ls_one(&check, "-ld", &target).await
    }

    async fn mkdir(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let out = self.ssh.exec(&format!("mkdir -p -- {}", shell_quote(&target))).await?;
        if out.exit_code.unwrap_or(1) != 0 {
            return Err(CoreError::Protocol(out.stderr));
        }
        Ok(())
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let out = self.ssh.exec(&format!("rm -f -- {}", shell_quote(&target))).await?;
        if out.exit_code.unwrap_or(1) != 0 {
            return Err(CoreError::Protocol(out.stderr));
        }
        Ok(())
    }

    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let cmd = if recursive {
            format!("rm -rf -- {}", shell_quote(&target))
        } else {
            format!("rmdir -- {}", shell_quote(&target))
        };
        let out = self.ssh.exec(&cmd).await?;
        if out.exit_code.unwrap_or(1) != 0 {
            return Err(CoreError::Protocol(out.stderr));
        }
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        if src == dst {
            return Ok(());
        }
        let cmd = if overwrite {
            format!("mv -f -- {} {}", shell_quote(&src), shell_quote(&dst))
        } else {
            let qdst = shell_quote(&dst);
            format!(
                "if test -e {qdst} || test -L {qdst}; then exit 42; fi; mv -- {} {qdst}",
                shell_quote(&src)
            )
        };
        let out = self.ssh.exec(&cmd).await?;
        if !overwrite && out.exit_code == Some(42) {
            return Err(CoreError::AlreadyExists(dst));
        }
        if out.exit_code.unwrap_or(1) != 0 {
            return Err(CoreError::Protocol(out.stderr));
        }
        Ok(())
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        let out = self
            .ssh
            .exec(&format!("cp -rp -- {} {}", shell_quote(&src), shell_quote(&dst)))
            .await?;
        if out.exit_code.unwrap_or(1) != 0 {
            return Err(CoreError::Protocol(out.stderr));
        }
        Ok(())
    }

    async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let out = self
            .ssh
            .exec(&format!("chmod {:04o} -- {}", mode & 0o7777, shell_quote(&target)))
            .await?;
        if out.exit_code.unwrap_or(1) != 0 {
            return Err(CoreError::Protocol(out.stderr));
        }
        Ok(())
    }

    async fn chown(
        &self,
        path: &str,
        owner: Option<&str>,
        group: Option<&str>,
    ) -> CoreResult<()> {
        let owner = owner.map(str::trim).filter(|s| !s.is_empty());
        let group = group.map(str::trim).filter(|s| !s.is_empty());
        let spec = match (owner, group) {
            (Some(o), Some(g)) => format!("{o}:{g}"),
            (Some(o), None) => o.to_string(),
            (None, Some(g)) => format!(":{g}"),
            (None, None) => return Ok(()),
        };
        let target = self.resolve(path).await;
        let out = self
            .ssh
            .exec(&format!("chown -- {} {}", shell_quote(&spec), shell_quote(&target)))
            .await?;
        if out.exit_code.unwrap_or(1) != 0 {
            return Err(CoreError::Protocol(format!(
                "chown failed (exit {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn security_info(&self) -> Option<String> {
        Some("SSH-2 / SCP (Encrypted)".into())
    }

    async fn symlink(&self, target: &str, link_path: &str) -> CoreResult<()> {
        let link = self.resolve(link_path).await;
        let out = self
            .ssh
            .exec(&format!("ln -s -- {} {}", shell_quote(target), shell_quote(&link)))
            .await?;
        if out.exit_code.unwrap_or(1) != 0 {
            return Err(CoreError::Protocol(out.stderr));
        }
        Ok(())
    }

    async fn read_link(&self, path: &str) -> CoreResult<String> {
        let target = self.resolve(path).await;
        let out = self
            .ssh
            .exec(&format!("readlink -- {}", shell_quote(&target)))
            .await?;
        if out.exit_code.unwrap_or(1) != 0 {
            return Err(CoreError::Protocol(out.stderr));
        }
        Ok(out.stdout.trim_end_matches(['\r', '\n']).to_string())
    }

    async fn exec(&self, command: &str) -> CoreResult<CommandOutput> {
        let cwd = self.cwd.read().await.clone();
        let wrapped = wrap_command_with_cwd(&cwd, command);
        self.ssh.exec(&wrapped).await
    }

    async fn exec_cancellable(
        &self,
        command: &str,
        cancel: CancellationToken,
    ) -> CoreResult<CommandOutput> {
        let cwd = self.cwd.read().await.clone();
        let wrapped = wrap_command_with_cwd(&cwd, command);
        self.ssh.exec_cancellable(&wrapped, cancel).await
    }

    async fn open_read(
        &self,
        path: &str,
        offset: u64,
    ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
        let target = self.resolve(path).await;
        let cmd = if offset > 0 {
            format!("tail -c +{} -- {}", offset + 1, shell_quote(&target))
        } else {
            format!("cat -- {}", shell_quote(&target))
        };
        let mut command = self
            .ssh
            .start(&cmd, false)
            .await
            .map_err(|e| map_ssh_error("SCP open_read failed", e))?;

        let (mut writer, reader) = tokio::io::duplex(256 * 1024);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<std::io::Result<()>>();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut stderr = Vec::new();
            let mut exit_code: Option<i32> = None;
            let mut pipe_closed = false;
            while let Some(msg) = command.wait().await {
                match msg {
                    russh::ChannelMsg::Data { data } => {
                        if writer.write_all(&data).await.is_err() {
                            pipe_closed = true;
                            let _ = command.close().await;
                            break;
                        }
                    }
                    russh::ChannelMsg::ExtendedData { data, ext } => {
                        if ext == 1 {
                            stderr.extend_from_slice(&data);
                        }
                    }
                    russh::ChannelMsg::ExitStatus { exit_status } => {
                        exit_code = Some(exit_status as i32);
                    }
                    russh::ChannelMsg::Failure => {
                        stderr.extend_from_slice(b"SSH exec request rejected by server");
                        let _ = command.close().await;
                        break;
                    }
                    russh::ChannelMsg::Eof => {}
                    russh::ChannelMsg::Close => break,
                    _ => {}
                }
            }
            if !pipe_closed {
                let res = if !command.has_started() {
                    Err(std::io::Error::other(shell_problem(&stderr)))
                } else if exit_code == Some(0) {
                    Ok(())
                } else {
                    let err_msg = String::from_utf8_lossy(&stderr);
                    Err(std::io::Error::other(format!(
                        "Remote read failed (exit {:?}): {}",
                        exit_code,
                        err_msg.trim()
                    )))
                };
                let _ = done_tx.send(res);
            }
            let _ = writer.shutdown().await;
        });

        Ok(Box::new(SshPipeReader {
            inner: reader,
            done_rx: Some(done_rx),
        }))
    }

    async fn open_write(
        &self,
        path: &str,
        offset: u64,
        truncate: bool,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let target = self.resolve(path).await;
        let cmd = if offset > 0 || !truncate {
            format!("cat >> {}", shell_quote(&target))
        } else {
            format!("cat > {}", shell_quote(&target))
        };
        let mut command = self
            .ssh
            .start(&cmd, true)
            .await
            .map_err(|e| map_ssh_error("SCP open_write failed", e))?;

        let (writer, mut reader) = tokio::io::duplex(256 * 1024);
        let committed = Arc::new(AtomicBool::new(false));
        let committed_bg = committed.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<std::io::Result<()>>();
        let ssh_bg = self.ssh.clone();
        let target_bg = target.clone();

        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            if let Err(e) = command.ready_for_input().await {
                let _ = done_tx.send(Err(e));
                return;
            }
            let mut buf = vec![0u8; 64 * 1024];
            let mut write_err: Option<std::io::Error> = None;
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Err(e) = command.data(&buf[..n]).await {
                            write_err = Some(std::io::Error::other(format!(
                                "SSH channel write failed: {e}"
                            )));
                            break;
                        }
                    }
                    Err(e) => {
                        write_err = Some(e);
                        break;
                    }
                }
            }

            if !committed_bg.load(Ordering::Acquire) || write_err.is_some() {
                // Dropped without clean poll_shutdown (or write failed): abort without clean EOF commit
                // and remove partial remote file on a best-effort basis when creating/truncating.
                let _ = command.close().await;
                if offset == 0 && truncate {
                    let rm_cmd = format!("rm -f -- {}", shell_quote(&target_bg));
                    let _ = ssh_bg.exec(&rm_cmd).await;
                }
                let err = write_err.unwrap_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "Upload aborted before shutdown",
                    )
                });
                let _ = done_tx.send(Err(err));
                return;
            }

            if let Err(e) = command.eof().await {
                let _ = done_tx.send(Err(std::io::Error::other(format!(
                    "SSH channel EOF failed: {e}"
                ))));
                return;
            }

            let mut stderr = Vec::new();
            let mut exit_code: Option<i32> = None;
            while let Some(msg) = command.wait().await {
                match msg {
                    russh::ChannelMsg::ExtendedData { data, ext } => {
                        if ext == 1 {
                            stderr.extend_from_slice(&data);
                        }
                    }
                    russh::ChannelMsg::ExitStatus { exit_status } => {
                        exit_code = Some(exit_status as i32);
                    }
                    russh::ChannelMsg::Failure => {
                        stderr.extend_from_slice(b"SSH exec request rejected by server");
                        let _ = command.close().await;
                        break;
                    }
                    russh::ChannelMsg::Eof => {}
                    russh::ChannelMsg::Close => break,
                    _ => {}
                }
            }

            let res = if exit_code == Some(0) {
                Ok(())
            } else {
                let err_msg = String::from_utf8_lossy(&stderr);
                Err(std::io::Error::other(format!(
                    "Remote write failed (exit {:?}): {}",
                    exit_code,
                    err_msg.trim()
                )))
            };
            let _ = done_tx.send(res);
        });

        Ok(Box::new(SshPipeWriter {
            inner: writer,
            committed,
            done_rx: Some(done_rx),
        }))
    }

    async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let quoted = shell_quote(&target);
        let time = DateTime::<Utc>::from(mtime);
        // Old BusyBox versions know only -d. Without the check, touch -c would ignore a missing file.
        let out = self
            .ssh
            .exec(&format!(
                "test -e {quoted} || exit {EXIT_NOT_FOUND}; \
                 TZ=UTC0 touch -c -t {} -- {quoted} 2>/dev/null || \
                 TZ=UTC0 touch -c -d '{}' -- {quoted}",
                time.format("%Y%m%d%H%M.%S"),
                time.format("%Y-%m-%d %H:%M:%S"),
            ))
            .await?;
        match out.exit_code {
            Some(0) => Ok(()),
            Some(EXIT_NOT_FOUND) => Err(CoreError::NotFound(target)),
            code => Err(CoreError::Protocol(format!(
                "Cannot set the modification time of {target} (exit {code:?}): {}",
                out.stderr.trim()
            ))),
        }
    }

    async fn close(&self) -> CoreResult<()> {
        let _ = self.ssh.disconnect().await;
        Ok(())
    }
}
