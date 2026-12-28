use crate::ls::{has_offsets, parse_ls_line, parse_ls_listing, ServerZone};
use crate::ssh::{
    connect_ssh_with_known_keys, map_ssh_error, refusal_kind, shell_problem, shell_quote,
    wrap_command_with_cwd, KnownKeyTypes, RemoteCommand, SshConnection,
};
use async_trait::async_trait;
use chrono::{DateTime, Local, Utc};
use rscp_core::local::safe_rename::{refuse_copy_onto_itself, rename_in_steps, RenameSteps};
use rscp_core::{
    decode_name, join_remote_path, normalize_remote_path, parent_remote_path, server_identity,
    CommandChunk, CommandOutput, CoreError, CoreResult, EntryKind, FsCapabilities,
    HostKeyVerifier, Protocol, RemoteEntry, RemoteFileSystem, SessionConfig,
};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{ready, Context, Poll};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, oneshot, OnceCell, RwLock};
use tokio_util::sync::{CancellationToken, DropGuard};

/// Exit codes of the checks that precede `ls`, which itself uses 0 to 2.
const EXIT_NOT_A_DIRECTORY: i32 = 41;
const EXIT_NOT_FOUND: i32 = 42;
/// Exit codes of the checks for a rename.
const EXIT_EXISTS: i32 = 43;
const EXIT_LINK: i32 = 44;
const EXIT_DIRECTORY: i32 = 45;
/// It cannot be told whether there is anything.
const EXIT_UNREADABLE: i32 = 46;

/// Data between a transfer and the task that serves it.
const PIPE_SIZE: usize = 256 * 1024;
/// How long a failed command may take to tell the reason.
const REASON_LIMIT: Duration = Duration::from_secs(5);

/// SCP file system over SSH2 (`russh`) for servers without an SFTP subsystem.
pub struct ScpFileSystem {
    ssh: Arc<SshConnection>,
    cwd: RwLock<String>,
    /// Whether `ls` of the server knows `--full-time`; `None` until the first listing.
    full_time: Mutex<Option<bool>>,
    zone: OnceCell<ServerZone>,
    identity: String,
}

impl ScpFileSystem {
    pub async fn connect(
        config: &SessionConfig,
        verifier: Arc<dyn HostKeyVerifier>,
    ) -> CoreResult<Self> {
        Self::connect_with_known_keys(config, verifier, &KnownKeyTypes::default()).await
    }

    /// Like [`Self::connect`], but asks the server for the types of host keys already known.
    pub async fn connect_with_known_keys(
        config: &SessionConfig,
        verifier: Arc<dyn HostKeyVerifier>,
        known_keys: &KnownKeyTypes,
    ) -> CoreResult<Self> {
        let ssh = connect_ssh_with_known_keys(config, verifier, known_keys).await?;
        Self::start(ssh, config).await
    }

    async fn start(ssh: SshConnection, config: &SessionConfig) -> CoreResult<Self> {
        let ssh = Arc::new(ssh);
        let initial = match config.initial_remote_dir.as_deref().map(str::trim) {
            Some(dir) if !dir.is_empty() => normalize_remote_path(dir),
            _ => {
                let timeout = Duration::from_secs(config.timeout_secs.max(10));
                let out = tokio::time::timeout(timeout, ssh.exec("pwd"))
                    .await
                    .map_err(|_| {
                        CoreError::ConnectionLost("Timed out waiting for initial pwd".into())
                    })??;
                login_directory(&out)
            }
        };
        Ok(Self {
            ssh,
            cwd: RwLock::new(initial),
            full_time: Mutex::new(None),
            zone: OnceCell::new(),
            identity: server_identity(config),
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

/// Ends a command after `test` has not found `path`. That happens also when a directory above it must
/// not be searched, whatever there is in it.
fn exit_missing(path: &str) -> String {
    let mut dir = parent_remote_path(path);
    let mut above = vec![shell_quote(&dir)];
    while dir != "/" {
        dir = parent_remote_path(&dir);
        above.push(shell_quote(&dir));
    }
    format!(
        "for d in {}; do if test -d \"$d\"; \
         then test -x \"$d\" || exit {EXIT_UNREADABLE}; break; fi; done; exit {EXIT_NOT_FOUND}",
        above.join(" ")
    )
}

/// Check that precedes a command which needs a directory.
fn require_directory(path: &str) -> String {
    let quoted = shell_quote(path);
    format!(
        "if test ! -d {quoted}; then if test -e {quoted} || test -L {quoted}; \
         then exit {EXIT_NOT_A_DIRECTORY}; fi; {}; fi; ",
        exit_missing(path)
    )
}

/// Error of a command, or of the checks that precede it.
fn command_error(name: &str, out: &CommandOutput, path: &str) -> CoreError {
    let reason = out.stderr.trim();
    match out.exit_code {
        Some(EXIT_NOT_A_DIRECTORY) => CoreError::InvalidPath(format!("Not a directory: {path}")),
        Some(EXIT_NOT_FOUND) => CoreError::NotFound(path.to_string()),
        Some(EXIT_UNREADABLE) => CoreError::PermissionDenied(path.to_string()),
        _ if reason.to_ascii_lowercase().contains("denied") => {
            CoreError::PermissionDenied(reason.to_string())
        }
        code => CoreError::Protocol(format!("{name} {path} failed (exit {code:?}): {reason}")),
    }
}

/// Like the original, accepts code 1, by which GNU `ls` reports minor problems such as a file that
/// has disappeared meanwhile, provided that there is a listing.
fn check_ls(out: &CommandOutput, path: &str) -> CoreResult<()> {
    match out.exit_code {
        Some(0) => Ok(()),
        Some(1) if !out.stdout.trim().is_empty() => Ok(()),
        _ => Err(command_error("ls", out, path)),
    }
}

/// Follows links, except broken ones. Sets the options of `ls`.
fn stat_check(path: &str) -> String {
    let quoted = shell_quote(path);
    format!(
        "if test -e {quoted}; then o=-ldL; elif test -L {quoted}; then o=-ld; else {}; fi; ",
        exit_missing(path)
    )
}

fn lstat_check(path: &str) -> String {
    let quoted = shell_quote(path);
    format!("if test ! -e {quoted} && test ! -L {quoted}; then {}; fi; ", exit_missing(path))
}

/// The directory in which `pwd` was run as the first command of a shell.
fn login_directory(out: &CommandOutput) -> String {
    match out.stdout.trim() {
        "" => "/".to_string(),
        dir => dir.to_string(),
    }
}

fn enter_command(path: &str) -> String {
    format!("{}cd {} && pwd", require_directory(path), shell_quote(path))
}

/// The directory that [`enter_command`] has entered.
fn entered(out: &CommandOutput, path: &str) -> CoreResult<String> {
    match out.exit_code {
        Some(0) => Ok(out.stdout.trim().to_string()),
        _ => Err(command_error("cd", out, path)),
    }
}

#[async_trait]
impl RenameSteps for &ScpFileSystem {
    const REFUSES_EXISTING: bool = true;

    async fn lookup(&mut self, path: &str) -> CoreResult<Option<EntryKind>> {
        let out = self.ssh.exec(&lookup_command(path)).await?;
        lookup_result(&out, path)
    }

    async fn list_names(&mut self, dir: &str) -> CoreResult<Vec<String>> {
        let entries = self.list_dir(dir).await?;
        Ok(entries.into_iter().map(|e| e.name).collect())
    }

    async fn relocate(&mut self, from: &str, to: &str, replace: bool) -> CoreResult<()> {
        let out = self.ssh.exec(&move_command(from, to, replace)).await?;
        move_result(&out, to)
    }

    async fn delete(&mut self, path: &str) -> CoreResult<()> {
        self.remove_file(path).await
    }
}

fn lookup_command(path: &str) -> String {
    let quoted = shell_quote(path);
    format!(
        "if test -L {quoted}; then exit {EXIT_LINK}; \
         elif test -d {quoted}; then exit {EXIT_DIRECTORY}; \
         elif test -e {quoted}; then exit {EXIT_EXISTS}; \
         else {}; fi",
        exit_missing(path)
    )
}

fn lookup_result(out: &CommandOutput, path: &str) -> CoreResult<Option<EntryKind>> {
    match out.exit_code {
        Some(EXIT_LINK) => Ok(Some(EntryKind::Symlink)),
        Some(EXIT_DIRECTORY) => Ok(Some(EntryKind::Directory)),
        Some(EXIT_EXISTS) => Ok(Some(EntryKind::File)),
        Some(EXIT_NOT_FOUND) => Ok(None),
        Some(EXIT_UNREADABLE) => Err(CoreError::PermissionDenied(path.to_string())),
        code => Err(CoreError::Protocol(format!(
            "Cannot look up {path} (exit {code:?}): {}",
            out.stderr.trim()
        ))),
    }
}

/// Moves a file to a name that has to be free, or with `replace` can be a file in the same
/// directory. From another file system, `mv` would delete the target and then start to copy.
fn move_command(from: &str, to: &str, replace: bool) -> String {
    let (source, target) = (shell_quote(from), shell_quote(to));
    if replace && parent_remote_path(from) == parent_remote_path(to) {
        // `mv` would move the file into the directory; -T is known only to GNU and BusyBox.
        format!("if test -d {target}; then exit {EXIT_EXISTS}; fi; mv -f -- {source} {target}")
    } else {
        format!(
            "if test -e {target} || test -L {target}; then exit {EXIT_EXISTS}; fi; \
             mv -- {source} {target}"
        )
    }
}

fn move_result(out: &CommandOutput, to: &str) -> CoreResult<()> {
    match out.exit_code {
        Some(0) => Ok(()),
        Some(EXIT_EXISTS) => Err(CoreError::AlreadyExists(to.to_string())),
        _ => Err(CoreError::Protocol(out.stderr.clone())),
    }
}

/// Result of a transfer from the task that serves it, given again to whoever asks again.
struct TransferEnd {
    done: Option<oneshot::Receiver<io::Result<()>>>,
    failure: Option<(io::ErrorKind, String)>,
}

impl TransferEnd {
    fn new(done: oneshot::Receiver<io::Result<()>>) -> Self {
        Self {
            done: Some(done),
            failure: None,
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(done) = &mut self.done {
            let result = ready!(Pin::new(done).poll(cx)).unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "SSH transfer task terminated unexpectedly",
                ))
            });
            self.done = None;
            self.failure = result.err().map(|e| (e.kind(), e.to_string()));
        }
        Poll::Ready(match &self.failure {
            Some((kind, text)) => Err(io::Error::new(*kind, text.clone())),
            None => Ok(()),
        })
    }
}

/// Async writer backed by a pipe that streams into `cat > <remote>` over SSH.
/// Tracks explicit `poll_shutdown` commit so aborted transfers do not silently leave truncated files.
struct SshPipeWriter {
    inner: DuplexStream,
    committed: Arc<AtomicBool>,
    end: TransferEnd,
    _abort: DropGuard,
}

impl AsyncWrite for SshPipeWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match ready!(Pin::new(&mut self.inner).poll_write(cx, buf)) {
            Ok(written) => Poll::Ready(Ok(written)),
            // The task has ended before the transfer and knows why.
            Err(broken) => Poll::Ready(Err(ready!(self.end.poll(cx)).err().unwrap_or(broken))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.committed.store(true, Ordering::Release);
        ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        self.end.poll(cx)
    }
}

struct SshPipeReader {
    inner: DuplexStream,
    end: TransferEnd,
    _abort: DropGuard,
}

impl AsyncRead for SshPipeReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        if buf.filled().len() > before || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // EOF on duplex stream: surface any remote non-zero exit / stderr error.
        self.end.poll(cx)
    }
}

fn transfer_error(ssh: &SshConnection, error: CoreError) -> io::Error {
    match error {
        CoreError::ConnectionLost(_) => ssh.link.io_error(),
        other => io::Error::other(other.to_string()),
    }
}

/// How a transfer has ended, when `cat` does not run any more.
fn transfer_result(ssh: &SshConnection, command: &RemoteCommand, action: &str) -> io::Result<()> {
    if command.is_cut_short(&ssh.handle) {
        return Err(ssh.link.io_error());
    }
    let report = &command.report;
    let text = decode_name(&report.stderr);
    if !command.has_started() {
        return Err(io::Error::new(refusal_kind(&text), shell_problem(&report.stderr)));
    }
    if report.exit_code == Some(0) {
        return Ok(());
    }
    Err(io::Error::new(
        refusal_kind(&text),
        format!("Remote {action} failed (exit {:?}): {}", report.exit_code, text.trim()),
    ))
}

/// Passes the output of `cat` on to the pipe.
async fn download(
    ssh: &SshConnection,
    command: &mut RemoteCommand,
    pipe: &mut DuplexStream,
    aborted: &CancellationToken,
) -> io::Result<()> {
    loop {
        let output = tokio::select! {
            biased;
            () = aborted.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
            output = ssh.while_alive(command.next_output()) => output,
        };
        match output.map_err(|e| transfer_error(ssh, e))? {
            Some(data) => pipe.write_all(&data).await?,
            None => {
                let result = transfer_result(ssh, command, "read");
                command.close().await;
                return result;
            }
        }
    }
}

enum Sent {
    All,
    /// The command has ended before.
    Part,
    /// Dropped without a clean poll_shutdown.
    Aborted,
}

/// Passes the pipe on to `cat`. A failure of the command is noticed at any time, also while the pipe
/// is empty or the server does not take in any data.
async fn send_pipe(
    ssh: &SshConnection,
    command: &mut RemoteCommand,
    pipe: &mut DuplexStream,
    committed: &AtomicBool,
    aborted: &CancellationToken,
) -> CoreResult<Sent> {
    let aborted = async {
        aborted.cancelled().await;
        // What was committed is sent to the end.
        if committed.load(Ordering::Acquire) {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(aborted);

    tokio::select! {
        biased;
        () = &mut aborted => return Ok(Sent::Aborted),
        ready = ssh.while_alive(command.ready_for_input()) => ready?,
    }
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if command.report.has_ended() {
            return Ok(Sent::Part);
        }
        let read = tokio::select! {
            read = pipe.read(&mut buf) => read?,
            () = command.ended() => continue,
        };
        if read == 0 {
            let all = committed.load(Ordering::Acquire);
            return Ok(if all { Sent::All } else { Sent::Aborted });
        }
        tokio::select! {
            biased;
            () = &mut aborted => return Ok(Sent::Aborted),
            sent = ssh.while_moving(command.send(&buf[..read])) => {
                sent?.map_err(|e| map_ssh_error("SSH channel write failed", e))?;
            }
        }
    }
}

/// Serves an upload up to its end. `partial` is the file to be deleted when it is aborted.
async fn upload(
    ssh: &SshConnection,
    command: &mut RemoteCommand,
    pipe: &mut DuplexStream,
    committed: &AtomicBool,
    aborted: &CancellationToken,
    partial: Option<&str>,
) -> io::Result<()> {
    let sent = send_pipe(ssh, command, pipe, committed, aborted).await;
    match sent.map_err(|e| transfer_error(ssh, e))? {
        Sent::All => {
            ssh.while_alive(command.finish())
                .await
                .map_err(|e| transfer_error(ssh, e))?
                .map_err(|_| ssh.link.io_error())?;
            let result = transfer_result(ssh, command, "write");
            command.close().await;
            result
        }
        Sent::Part => {
            let _ = tokio::time::timeout(REASON_LIMIT, command.finish()).await;
            transfer_result(ssh, command, "write")?;
            Err(io::Error::other("Remote write ended before the end of the file"))
        }
        Sent::Aborted => {
            // Take in what has already arrived.
            let _ = tokio::time::timeout(Duration::ZERO, command.ended()).await;
            // A file that `cat` could not open was not emptied and must stay.
            let opened = command.has_started()
                && !command.report.has_ended()
                && command.report.stderr.is_empty();
            command.close().await;
            if let Some(path) = partial.filter(|_| opened) {
                let quoted = shell_quote(path);
                let _ = ssh.exec(&format!("test -w {quoted} && rm -f -- {quoted}")).await;
            }
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Upload aborted before shutdown",
            ))
        }
    }
}

#[async_trait]
impl RemoteFileSystem for ScpFileSystem {
    fn protocol(&self) -> Protocol {
        Protocol::Scp
    }

    fn server_identity(&self) -> String {
        self.identity.clone()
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
        let out = self.ssh.exec(&enter_command(&target)).await?;
        let resolved = entered(&out, &target)?;
        *self.cwd.write().await = resolved.clone();
        Ok(resolved)
    }

    /// Every command gets a new shell, which starts where the login leads.
    async fn home_dir(&self) -> CoreResult<Option<String>> {
        Ok(Some(login_directory(&self.ssh.exec("pwd").await?)))
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let target = self.resolve(path).await;
        // Without the slash, `ls` would list a link to the directory instead of its contents.
        let contents = shell_quote(&format!("{}/", target.trim_end_matches('/')));
        let mut entries = self
            .ls(&require_directory(&target), "-la", &contents, &target, |output, zone| {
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
        self.ls_one(&stat_check(&target), "$o", &target).await
    }

    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path).await;
        self.ls_one(&lstat_check(&target), "-ld", &target).await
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
        let mut steps = self;
        rename_in_steps(&mut steps, &src, &dst, overwrite).await
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        let mut steps = self;
        refuse_copy_onto_itself(&mut steps, &src, &dst).await?;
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

    async fn exec_streaming(
        &self,
        command: &str,
        cancel: CancellationToken,
        output: mpsc::Sender<CommandChunk>,
    ) -> CoreResult<CommandOutput> {
        let cwd = self.cwd.read().await.clone();
        let wrapped = wrap_command_with_cwd(&cwd, command);
        self.ssh.exec_streaming(&wrapped, cancel, output).await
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
            .while_alive(self.ssh.start(&cmd, false))
            .await?
            .map_err(|e| map_ssh_error("SCP open_read failed", e))?;

        let (mut writer, reader) = tokio::io::duplex(PIPE_SIZE);
        let (done_tx, done_rx) = oneshot::channel();
        let aborted = CancellationToken::new();
        let abort = aborted.clone().drop_guard();
        let ssh = self.ssh.clone();
        tokio::spawn(async move {
            let result = download(&ssh, &mut command, &mut writer, &aborted).await;
            let _ = done_tx.send(result);
            drop(writer);
            command.close().await;
        });

        Ok(Box::new(SshPipeReader {
            inner: reader,
            end: TransferEnd::new(done_rx),
            _abort: abort,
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
            .while_alive(self.ssh.start(&cmd, true))
            .await?
            .map_err(|e| map_ssh_error("SCP open_write failed", e))?;

        let (writer, mut reader) = tokio::io::duplex(PIPE_SIZE);
        let committed = Arc::new(AtomicBool::new(false));
        let committed_bg = committed.clone();
        let (done_tx, done_rx) = oneshot::channel();
        let aborted = CancellationToken::new();
        let abort = aborted.clone().drop_guard();
        let ssh = self.ssh.clone();
        tokio::spawn(async move {
            let partial = (offset == 0 && truncate).then_some(target.as_str());
            let (input, committed) = (&mut reader, &committed_bg);
            let result = upload(&ssh, &mut command, input, committed, &aborted, partial).await;
            // Before the pipe is dropped, so that a writer that finds it broken gets the reason.
            let _ = done_tx.send(result);
            drop(reader);
            command.close().await;
        });

        Ok(Box::new(SshPipeWriter {
            inner: writer,
            committed,
            end: TransferEnd::new(done_rx),
            _abort: abort,
        }))
    }

    async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let quoted = shell_quote(&target);
        if self.full_time.lock().unwrap_or_else(PoisonError::into_inner).is_none() {
            // Tells how the server lists times.
            if let Err(lost @ CoreError::ConnectionLost(_)) = self.lstat(&target).await {
                return Err(lost);
            }
        }
        // A time that is set has to be listed as the same one. If the zone of the server is not
        // known, listed times are taken for local ones.
        let (utc, time) = if self.zone.get() == Some(&ServerZone::Unknown) {
            ("", DateTime::<Local>::from(mtime).naive_local())
        } else {
            ("TZ=UTC0 ", DateTime::<Utc>::from(mtime).naive_utc())
        };
        // Old BusyBox versions know only -d. Without the check, touch -c would ignore a missing file.
        let out = self
            .ssh
            .exec(&format!(
                "if test ! -e {quoted}; then {}; fi; \
                 {utc}touch -c -t {} -- {quoted} 2>/dev/null || \
                 {utc}touch -c -d '{}' -- {quoted}",
                exit_missing(&target),
                time.format("%Y%m%d%H%M.%S"),
                time.format("%Y-%m-%d %H:%M:%S"),
            ))
            .await?;
        match out.exit_code {
            Some(0) => Ok(()),
            Some(EXIT_NOT_FOUND) => Err(CoreError::NotFound(target)),
            Some(EXIT_UNREADABLE) => Err(CoreError::PermissionDenied(target)),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::shell_input;
    use std::path::{Path, PathBuf};

    /// Runs the commands with a real shell on this computer.
    struct LocalShell {
        program: PathBuf,
        scripts: tempfile::TempDir,
    }

    impl LocalShell {
        /// On Windows the shell of Git; `None` without any.
        fn find() -> Option<Self> {
            let file = format!("sh{}", std::env::consts::EXE_SUFFIX);
            let path = std::env::var_os("PATH")?;
            let mut dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
            dirs.push(r"C:\Program Files\Git\usr\bin".into());
            let found = dirs.into_iter().map(|dir| dir.join(&file)).find(|p| p.is_file());
            if found.is_none() {
                eprintln!("skipped: no sh on this computer");
            }
            Some(Self {
                program: found?,
                scripts: tempfile::tempdir().unwrap(),
            })
        }

        fn run(&self, command: &str) -> CommandOutput {
            let script = self.scripts.path().join("command.sh");
            std::fs::write(&script, command).unwrap();
            let mut path = vec![self.program.parent().unwrap().to_path_buf()];
            path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
            let out = std::process::Command::new(&self.program)
                .arg(script)
                .env("PATH", std::env::join_paths(path).unwrap())
                .output()
                .unwrap();
            CommandOutput {
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                exit_code: out.status.code(),
            }
        }

        async fn rename(&mut self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
            rename_in_steps(self, from, to, overwrite).await
        }
    }

    #[async_trait]
    impl RenameSteps for LocalShell {
        const REFUSES_EXISTING: bool = <&ScpFileSystem as RenameSteps>::REFUSES_EXISTING;

        async fn lookup(&mut self, path: &str) -> CoreResult<Option<EntryKind>> {
            lookup_result(&self.run(&lookup_command(path)), path)
        }

        async fn list_names(&mut self, dir: &str) -> CoreResult<Vec<String>> {
            let out = self.run(&format!("ls -a {}", shell_quote(dir)));
            Ok(out.stdout.lines().map(str::to_string).collect())
        }

        async fn relocate(&mut self, from: &str, to: &str, replace: bool) -> CoreResult<()> {
            move_result(&self.run(&move_command(from, to, replace)), to)
        }

        async fn delete(&mut self, path: &str) -> CoreResult<()> {
            self.run(&format!("rm -f -- {}", shell_quote(path)));
            Ok(())
        }
    }

    /// `L:\dir` is `/l/dir` for the shell of Git.
    fn posix_path(path: &Path) -> String {
        let path = path.to_str().unwrap().replace('\\', "/");
        match path.split_once(":/") {
            Some((drive, rest)) => format!("/{}/{rest}", drive.to_lowercase()),
            None => path,
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let items = std::fs::read_dir(dir).unwrap();
        let mut names: Vec<String> = items
            .map(|item| item.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn rename_replaces_a_file_only_on_request_and_never_enters_a_directory() {
        let Some(mut shell) = LocalShell::find() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| format!("{}/{name}", posix_path(dir.path()));
        let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap();
        std::fs::write(dir.path().join("it's a"), "new").unwrap();
        std::fs::write(dir.path().join("b"), "old").unwrap();
        std::fs::write(dir.path().join("d.filepart"), "part").unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        std::fs::write(dir.path().join("d").join("inner"), "old inner").unwrap();

        for (from, to, overwrite) in [
            ("it's a", "b", false),
            ("it's a", "d", false),
            ("it's a", "d", true),
            ("d.filepart", "d", true),
        ] {
            let refused = shell.rename(&path(from), &path(to), overwrite).await;
            assert!(matches!(refused, Err(CoreError::AlreadyExists(_))), "{refused:?}");
        }
        let missing = shell.rename(&path("missing"), &path("b"), true).await;
        assert!(matches!(missing, Err(CoreError::NotFound(_))), "{missing:?}");
        assert_eq!(names(dir.path()), ["b", "d", "d.filepart", "it's a"]);
        assert_eq!(names(&dir.path().join("d")), ["inner"]);
        assert_eq!(read("b"), "old");

        shell.rename(&path("it's a"), &path("b"), true).await.unwrap();
        assert_eq!(read("b"), "new");
        shell.rename(&path("b"), &path("d/inner"), true).await.unwrap();
        assert_eq!(read("d/inner"), "new");
        assert_eq!(names(dir.path()), ["d", "d.filepart"]);
        assert_eq!(names(&dir.path().join("d")), ["inner"]);
    }

    #[tokio::test]
    async fn case_change_never_deletes_the_file() {
        let Some(mut shell) = LocalShell::find() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| format!("{}/{name}", posix_path(dir.path()));
        std::fs::write(dir.path().join("readme.txt"), "important").unwrap();
        for (from, to, overwrite) in [
            ("readme.txt", "README.txt", false),
            ("README.txt", "Readme.TXT", true),
        ] {
            shell.rename(&path(from), &path(to), overwrite).await.unwrap();
            assert_eq!(names(dir.path()), [to]);
            assert_eq!(std::fs::read(dir.path().join(to)).unwrap(), b"important");
        }
        // Whether this is the file itself depends on the file system.
        let same = dir.path().join("readme.txt").exists();
        let (from, to) = (path("Readme.TXT"), path("readme.txt"));
        let copy = refuse_copy_onto_itself(&mut shell, &from, &to).await;
        assert_eq!(copy.is_err(), same);
    }

    /// Replaces `test` of the shell: `/open` is a directory, `/locked` one that must not be searched.
    const FAKE_TEST: &str = "test() {
        n=; if [ \"$1\" = '!' ]; then n=1; shift; fi
        case \"$1 $2\" in '-d /'|'-x /'|'-d /open'|'-x /open'|'-d /locked') r=0;; *) r=1;; esac
        if [ \"$n\" ]; then [ $r = 1 ]; else [ $r = 0 ]; fi
    }
    ";

    #[test]
    fn path_that_cannot_be_looked_up_is_not_missing() {
        let Some(shell) = LocalShell::find() else {
            return;
        };
        let results = |path: &str| {
            let run = |command: String| shell.run(&format!("{FAKE_TEST}{command}"));
            [
                lookup_result(&run(lookup_command(path)), path).map(|found| found.is_some()),
                check_ls(&run(stat_check(path)), path).map(|()| true),
                check_ls(&run(lstat_check(path)), path).map(|()| true),
                check_ls(&run(require_directory(path)), path).map(|()| true),
                entered(&run(enter_command(path)), path).map(|_| true),
            ]
        };
        for path in ["/locked/file", "/locked/dir/file"] {
            for result in results(path) {
                assert!(matches!(result, Err(CoreError::PermissionDenied(_))), "{path} {result:?}");
            }
        }
        for path in ["/file", "/open/file", "/open/dir/file"] {
            for result in results(path) {
                let is_missing = matches!(result, Ok(false) | Err(CoreError::NotFound(_)));
                assert!(is_missing, "{path} {result:?}");
            }
        }
    }

    #[test]
    fn directory_that_cannot_be_entered_is_not_missing() {
        let output = |exit_code, stderr: &str| CommandOutput {
            stdout: String::new(),
            stderr: stderr.to_string(),
            exit_code,
        };
        let denied = entered(&output(Some(1), "sh: cd: /dir: Permission denied"), "/dir");
        assert!(matches!(denied, Err(CoreError::PermissionDenied(_))), "{denied:?}");
        // The command was killed.
        let unknown = entered(&output(None, ""), "/dir");
        assert!(matches!(unknown, Err(CoreError::Protocol(_))), "{unknown:?}");

        let Some(shell) = LocalShell::find() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("it's a dir")).unwrap();
        std::fs::write(dir.path().join("file"), "").unwrap();
        let enter = |name: &str| {
            let path = format!("{}/{name}", posix_path(dir.path()));
            entered(&shell.run(&enter_command(&path)), &path)
        };
        assert!(enter("it's a dir").unwrap().ends_with("/it's a dir"));
        assert!(matches!(enter("file"), Err(CoreError::InvalidPath(_))));
        assert!(matches!(enter("missing"), Err(CoreError::NotFound(_))));
    }

    #[test]
    fn data_of_a_refused_upload_is_not_run_by_the_configured_shell() {
        use std::io::Write;
        let Some(shell) = LocalShell::find() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        // A directory cannot be written.
        let target = posix_path(dir.path());
        let mut input = shell_input(&format!("cat > {}", shell_quote(&target)), true);
        input += &format!("echo intruder > {}\nexit 0\n", shell_quote(&format!("{target}/file")));
        let mut child = std::process::Command::new(&shell.program)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // The shell may have ended before it has read everything.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        assert!(!child.wait().unwrap().success());
        assert!(names(dir.path()).is_empty());
    }

    #[test]
    fn moves_between_directories_never_replace_the_target() {
        // `mv` could have to copy, which deletes the target first.
        assert!(move_command("/a/file", "/b/file", true).contains("test -e '/b/file'"));
        assert!(!move_command("/a/file", "/a/file2", true).contains("test -e"));
    }
}
