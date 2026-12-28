use crate::link::{AnswerWatch, Link};
use crate::ssh::{
    connect_ssh_with_known_keys, map_ssh_error, refusal_kind, shell_quote, wrap_command_with_cwd,
    KnownKeyTypes, SshConnection,
};
use async_trait::async_trait;
use rscp_core::local::safe_rename::{refuse_copy_onto_itself, rename_in_steps, RenameSteps};
use rscp_core::{
    decode_name, encode_name, join_remote_path, normalize_remote_path, server_identity,
    CommandChunk, CommandOutput, CoreError, CoreResult, EntryKind, FilePermissions, FreeSpace,
    FsCapabilities, HostKeyVerifier, Protocol, RemoteEntry, RemoteFileSystem, SessionConfig,
};
use russh_sftp::client::fs::File as SftpFile;
use russh_sftp::client::rawsession::SftpResult;
use russh_sftp::client::{Config as SftpConfig, SftpSession};
use russh_sftp::extensions::Statvfs;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags, SftpString, StatusCode};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWrite, AsyncWriteExt, ReadBuf, SeekFrom};
use tokio::sync::{mpsc, OnceCell, RwLock};
use tokio_util::sync::CancellationToken;

/// Time limit of one request, which has to wait for the answers to all requests sent before it. It is
/// practically none: [`AnswerWatch`] finds out that the server does not answer any more.
const REQUEST_TIMEOUT_SECS: u64 = 365 * 24 * 60 * 60;

/// Inspect an SFTP `SSH_FXP_VERSION` packet payload (after the 4-byte packet length)
/// for OpenSSH extensions (`posix-rename@openssh.com`, `statvfs@openssh.com`, etc.).
/// OpenSSH `sftp-server` and ProFTPD `mod_sftp` swap the `(target, link)` order in `SSH_FXP_SYMLINK`.
pub(crate) fn detect_openssh_extensions_from_version_packet(payload: &[u8]) -> bool {
    // 1 byte packet type (SSH_FXP_VERSION == 2) + 4 bytes version
    if payload.len() < 5 || payload[0] != 2 {
        return false;
    }
    let mut pos = 5;
    while pos + 4 <= payload.len() {
        let name_len =
            u32::from_be_bytes([payload[pos], payload[pos + 1], payload[pos + 2], payload[pos + 3]])
                as usize;
        pos += 4;
        if pos + name_len > payload.len() {
            break;
        }
        let name = &payload[pos..pos + name_len];
        pos += name_len;
        if pos + 4 > payload.len() {
            break;
        }
        let data_len =
            u32::from_be_bytes([payload[pos], payload[pos + 1], payload[pos + 2], payload[pos + 3]])
                as usize;
        pos += 4;
        if pos + data_len > payload.len() {
            break;
        }
        pos += data_len;

        if matches!(
            name,
            b"posix-rename@openssh.com"
                | b"statvfs@openssh.com"
                | b"hardlink@openssh.com"
                | b"fsync@openssh.com"
                | b"limits@openssh.com"
                | b"expand-path@openssh.com"
        ) {
            return true;
        }
    }
    false
}

/// Pass-through stream wrapper that passively sniffs the first `SSH_FXP_VERSION` packet
/// without altering any bytes on the wire.
struct VersionSniffStream<S> {
    inner: S,
    buf: Vec<u8>,
    done: bool,
    openssh_ext: Arc<AtomicBool>,
}

impl<S> VersionSniffStream<S> {
    fn new(inner: S, openssh_ext: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(256),
            done: false,
            openssh_ext,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VersionSniffStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        read_buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = read_buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, read_buf);
        if let Poll::Ready(Ok(())) = &poll {
            if !self.done {
                let newly_read = &read_buf.filled()[before..];
                if !newly_read.is_empty() {
                    const MAX_SNIFF: usize = 16 * 1024;
                    let remaining = MAX_SNIFF.saturating_sub(self.buf.len());
                    self.buf
                        .extend_from_slice(&newly_read[..newly_read.len().min(remaining)]);
                    if self.buf.len() >= 4 {
                        let pkt_len = u32::from_be_bytes([
                            self.buf[0],
                            self.buf[1],
                            self.buf[2],
                            self.buf[3],
                        ]) as usize;
                        if pkt_len > MAX_SNIFF - 4 || self.buf.len() >= 4 + pkt_len {
                            let end = (4 + pkt_len).min(self.buf.len());
                            if detect_openssh_extensions_from_version_packet(&self.buf[4..end]) {
                                self.openssh_ext.store(true, Ordering::Release);
                            }
                            self.done = true;
                            self.buf.clear();
                            self.buf.shrink_to_fit();
                        }
                    }
                }
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VersionSniffStream<S> {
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
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The SFTP session for names as [`decode_name`] makes them. [`SftpSession`] would take them too, but
/// send them as UTF-8, which is another name if the server uses a different encoding.
struct NamedSftp(SftpSession);

fn to_server(path: &str) -> SftpString {
    encode_name(path).into_owned().into()
}

fn from_server(path: &SftpString) -> String {
    decode_name(path.as_bytes())
}

impl NamedSftp {
    async fn canonicalize(&self, path: &str) -> SftpResult<String> {
        Ok(from_server(&self.0.canonicalize(to_server(path)).await?))
    }

    async fn read_dir(&self, path: &str) -> SftpResult<Vec<(String, FileAttributes)>> {
        let items = self.0.read_dir(to_server(path)).await?;
        Ok(items.map(|item| (from_server(&item.file_name()), item.metadata())).collect())
    }

    async fn read_link(&self, path: &str) -> SftpResult<String> {
        Ok(from_server(&self.0.read_link(to_server(path)).await?))
    }

    async fn metadata(&self, path: &str) -> SftpResult<FileAttributes> {
        self.0.metadata(to_server(path)).await
    }

    async fn symlink_metadata(&self, path: &str) -> SftpResult<FileAttributes> {
        self.0.symlink_metadata(to_server(path)).await
    }

    async fn set_metadata(&self, path: &str, attrs: FileAttributes) -> SftpResult<()> {
        self.0.set_metadata(to_server(path), attrs).await
    }

    async fn open(&self, path: &str, flags: OpenFlags) -> SftpResult<SftpFile> {
        self.0.open_with_flags(to_server(path), flags).await
    }

    async fn create_dir(&self, path: &str) -> SftpResult<()> {
        self.0.create_dir(to_server(path)).await
    }

    async fn remove_dir(&self, path: &str) -> SftpResult<()> {
        self.0.remove_dir(to_server(path)).await
    }

    async fn remove_file(&self, path: &str) -> SftpResult<()> {
        self.0.remove_file(to_server(path)).await
    }

    async fn rename(&self, from: &str, to: &str) -> SftpResult<()> {
        self.0.rename(to_server(from), to_server(to)).await
    }

    /// `false` when the server does not know this request.
    async fn posix_rename(&self, from: &str, to: &str) -> SftpResult<bool> {
        self.0.posix_rename(to_server(from), to_server(to)).await
    }

    /// Sends the paths in this order; servers do not agree which one is the link.
    async fn symlink(&self, first: &str, second: &str) -> SftpResult<()> {
        self.0.symlink(to_server(first), to_server(second)).await
    }

    async fn fs_info(&self, path: &str) -> SftpResult<Option<Statvfs>> {
        self.0.fs_info(to_server(path)).await
    }

    async fn close(&self) -> SftpResult<()> {
        self.0.close().await
    }
}

pub struct SftpFileSystem {
    ssh: SshConnection,
    sftp: NamedSftp,
    cwd: RwLock<String>,
    openssh_symlink_order: bool,
    identity: String,
    /// See [`SshConnection::has_shell`].
    has_shell: OnceCell<bool>,
}

impl SftpFileSystem {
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
        let channel = ssh
            .while_alive(ssh.open_session())
            .await?
            .map_err(|e| map_ssh_error("SFTP channel open failed", e))?;
        if let Some(cmd) = config
            .sftp_server_cmd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            channel
                .exec(true, cmd)
                .await
                .map_err(|e| map_ssh_error("Custom SFTP server command exec failed", e))?;
        } else {
            channel
                .request_subsystem(true, "sftp")
                .await
                .map_err(|e| map_ssh_error("SFTP subsystem request failed", e))?;
        }

        let sftp_cfg = SftpConfig {
            max_packet_len: 262_144,
            max_concurrent_reads: 16,
            max_concurrent_writes: 16,
            max_write_packet_len: 32_768,
            request_timeout_secs: REQUEST_TIMEOUT_SECS,
        };
        let openssh_ext = Arc::new(AtomicBool::new(false));
        let sniff_stream = VersionSniffStream::new(channel.into_stream(), openssh_ext.clone());
        let stream = AnswerWatch::new(sniff_stream, ssh.link.clone());
        let sftp = SftpSession::new_with_config(stream, sftp_cfg)
            .await
            .map(NamedSftp)
            .map_err(|e| ssh.link.explain(map_sftp_err(e)))?;
        let openssh_symlink_order = openssh_ext.load(Ordering::Acquire);

        let (dir, fallback) = match config.initial_remote_dir.as_deref().map(str::trim) {
            Some(dir) if !dir.is_empty() => (dir, normalize_remote_path(dir)),
            _ => (".", "/".to_string()),
        };
        let initial = match sftp.canonicalize(dir).await.map_err(map_sftp_err) {
            Ok(path) => path,
            Err(lost @ CoreError::ConnectionLost(_)) => return Err(ssh.link.explain(lost)),
            Err(_) => fallback,
        };

        Ok(Self {
            ssh,
            sftp,
            cwd: RwLock::new(initial),
            openssh_symlink_order,
            identity: server_identity(config),
            has_shell: OnceCell::new(),
        })
    }

    fn error(&self, err: russh_sftp::client::error::Error) -> CoreError {
        self.ssh.link.explain(map_sftp_err(err))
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

struct SftpRename<'a>(&'a NamedSftp);

#[async_trait]
impl RenameSteps for SftpRename<'_> {
    async fn lookup(&mut self, path: &str) -> CoreResult<Option<EntryKind>> {
        match self.0.symlink_metadata(path).await.map_err(map_sftp_err) {
            Ok(attrs) => Ok(Some(attrs_to_entry(String::new(), String::new(), &attrs).kind)),
            Err(CoreError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn list_names(&mut self, dir: &str) -> CoreResult<Vec<String>> {
        let items = self.0.read_dir(dir).await.map_err(map_sftp_err)?;
        Ok(items.into_iter().map(|(name, _)| name).collect())
    }

    async fn relocate(&mut self, from: &str, to: &str, replace: bool) -> CoreResult<()> {
        if replace && self.0.posix_rename(from, to).await.map_err(map_sftp_err)? {
            return Ok(());
        }
        // Servers should refuse an existing target here, but some replace it.
        self.0.rename(from, to).await.map_err(map_sftp_err)
    }

    async fn delete(&mut self, path: &str) -> CoreResult<()> {
        self.0.remove_file(path).await.map_err(map_sftp_err)
    }
}

/// Where the login leads. Only this program knows about its `cd`, so for the server `.` stays there.
async fn home_directory(sftp: &NamedSftp) -> CoreResult<String> {
    match sftp.canonicalize(".").await.map_err(map_sftp_err) {
        Err(lost @ CoreError::ConnectionLost(_)) => Err(lost),
        // As for a session that is opened without a directory.
        home => Ok(home.unwrap_or_else(|_| "/".to_string())),
    }
}

async fn make_directory(sftp: &NamedSftp, path: &str) -> CoreResult<()> {
    let Err(refused) = sftp.create_dir(path).await else {
        return Ok(());
    };
    match sftp.metadata(path).await.map_err(map_sftp_err) {
        // If already exists as dir, treat as success (matches WinSCP mkdir -p behavior)
        Ok(meta) if meta.file_type().is_dir() => Ok(()),
        Err(lost @ CoreError::ConnectionLost(_)) => Err(lost),
        _ => Err(map_sftp_err(refused)),
    }
}

/// `None` when the server does not tell it, or tells what cannot be true.
async fn free_space(sftp: &NamedSftp, path: &str) -> CoreResult<Option<FreeSpace>> {
    let info = match sftp.fs_info(path).await.map_err(map_sftp_err) {
        Ok(Some(info)) => info,
        Err(lost @ CoreError::ConnectionLost(_)) => return Err(lost),
        Ok(None) | Err(_) => return Ok(None),
    };
    let unit = if info.fragment_size > 0 { info.fragment_size } else { info.block_size };
    if info.blocks == 0 || unit == 0 {
        return Ok(None);
    }
    Ok(Some(FreeSpace {
        bytes: info.blocks_avail.saturating_mul(unit),
        // Some file systems, such as Btrfs, have no table of inodes.
        files: (info.inodes > 0).then_some(info.inodes_avail),
    }))
}

/// Whether two paths lead to one file by links.
async fn leads_to_same_file(sftp: &NamedSftp, a: &str, b: &str) -> bool {
    match (sftp.canonicalize(a).await, sftp.canonicalize(b).await) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn map_sftp_err(err: russh_sftp::client::error::Error) -> CoreError {
    use russh_sftp::client::error::Error as SE;
    match err {
        SE::Status(status) => match status.status_code {
            StatusCode::NoSuchFile => CoreError::NotFound(status.error_message),
            StatusCode::PermissionDenied => CoreError::PermissionDenied(status.error_message),
            StatusCode::ConnectionLost | StatusCode::NoConnection => {
                CoreError::ConnectionLost(format!(
                    "SFTP {:?}: {}",
                    status.status_code, status.error_message
                ))
            }
            _ => CoreError::Protocol(format!(
                "SFTP status {:?}: {}",
                status.status_code, status.error_message
            )),
        },
        SE::IO(io) => CoreError::ConnectionLost(format!("SFTP I/O error: {io}")),
        SE::Timeout => CoreError::ConnectionLost("SFTP request timed out".into()),
        SE::UnexpectedBehavior(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("closed")
                || lower.contains("sender dropped")
                || lower.contains("senderror")
                || lower.contains("recverror")
                || lower.contains("broken pipe")
                || lower.contains("eof")
            {
                CoreError::ConnectionLost(format!("SFTP session closed: {msg}"))
            } else {
                CoreError::Protocol(msg)
            }
        }
        other => CoreError::Protocol(other.to_string()),
    }
}

/// A file of the server, whose errors tell a lost connection from a refusal by their kind.
struct RemoteFile {
    file: SftpFile,
    link: Arc<Link>,
}

impl RemoteFile {
    fn new(file: SftpFile, link: &Arc<Link>) -> Self {
        Self {
            file,
            link: link.clone(),
        }
    }

    fn error(&self, error: io::Error) -> io::Error {
        let inner = error.get_ref().and_then(|e| e.downcast_ref());
        let Some(inner) = inner.cloned().map(map_sftp_err) else {
            // The text of the server.
            let text = error.to_string();
            return io::Error::new(refusal_kind(&text), text);
        };
        match inner {
            CoreError::ConnectionLost(_) => self.link.io_error(),
            CoreError::NotFound(text) => io::Error::new(io::ErrorKind::NotFound, text),
            CoreError::PermissionDenied(text) => {
                io::Error::new(io::ErrorKind::PermissionDenied, text)
            }
            other => io::Error::other(other.to_string()),
        }
    }
}

impl AsyncRead for RemoteFile {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.file).poll_read(cx, buf);
        result.map_err(|e| self.error(e))
    }
}

impl AsyncWrite for RemoteFile {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.file).poll_write(cx, buf);
        result.map_err(|e| self.error(e))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.file).poll_flush(cx);
        result.map_err(|e| self.error(e))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.file).poll_shutdown(cx);
        result.map_err(|e| self.error(e))
    }
}

impl SftpFileSystem {
    /// Runs a command of this program, not one of the user, unless the server would only pretend to
    /// run it.
    async fn run(&self, command: &str) -> CoreResult<CommandOutput> {
        let has_shell = self.has_shell.get_or_try_init(|| self.ssh.has_shell());
        if !*Box::pin(has_shell).await? {
            return Err(CoreError::UnsupportedCapability("the server does not run commands".into()));
        }
        self.ssh.exec(command).await
    }

    async fn copy_file(&self, from: &str, entry: &RemoteEntry, to: &str) -> CoreResult<()> {
        let mut reader = self.open_read(from, 0).await?;
        let mut writer = self.open_write(to, 0, true).await?;
        if entry.permissions.is_some_and(|mode| mode.mode() & 0o077 == 0) {
            // Do not let others read a private file even before it is complete.
            unless_lost(self.chmod(to, 0o600).await)?;
        }
        let copied = async {
            tokio::io::copy(&mut reader, &mut writer).await?;
            writer.flush().await?;
            writer.shutdown().await
        };
        copied.await.map_err(CoreError::from_remote_stream)?;
        self.copy_attributes(entry, to).await
    }

    /// As far as the server lets it, like `cp -p`. The owner is another one, so that the bits that
    /// give his rights to others are left out.
    async fn copy_attributes(&self, from: &RemoteEntry, to: &str) -> CoreResult<()> {
        if let Some(mode) = from.permissions {
            let kept = if from.is_dir() { 0o3777 } else { 0o777 };
            unless_lost(self.chmod(to, mode.mode() & kept).await)?;
        }
        match from.modified {
            Some(time) => unless_lost(self.set_modified(to, time).await),
            None => Ok(()),
        }
    }

    /// Copies a directory without the help of `cp`. An error names what could not be copied; the
    /// rest is there.
    async fn copy_directory(&self, from: String, entry: RemoteEntry, to: String) -> CoreResult<()> {
        const NAMED: usize = 5;
        let mut left_out = Vec::new();
        let mut directories = Vec::new();
        let mut stack = vec![(from, entry, to)];
        while let Some((from, entry, to)) = stack.pop() {
            self.mkdir(&to).await?;
            for entry in self.list_dir(&from).await? {
                let (from, to) = (entry.full_path.clone(), join_remote_path(&to, &entry.name));
                match entry.kind {
                    EntryKind::Directory => stack.push((from, entry, to)),
                    EntryKind::File => self.copy_file(&from, &entry, &to).await?,
                    EntryKind::Symlink => {
                        let copied = async {
                            let target = self.read_link(&from).await?;
                            self.symlink(&target, &to).await
                        };
                        match copied.await {
                            Ok(()) => {}
                            Err(lost @ CoreError::ConnectionLost(_)) => return Err(lost),
                            Err(_) => left_out.push(from),
                        }
                    }
                    EntryKind::Other => left_out.push(from),
                }
            }
            directories.push((entry, to));
        }
        // Only now: whatever is created in a directory changes its time, and needs the permission.
        for (entry, to) in directories.iter().rev() {
            self.copy_attributes(entry, to).await?;
        }
        if left_out.is_empty() {
            return Ok(());
        }
        let more = match left_out.len().saturating_sub(NAMED) {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        let named = left_out[..left_out.len().min(NAMED)].join(", ");
        Err(CoreError::Protocol(format!(
            "The server has no command for copying, so some items could not be copied: \
             {named}{more}. Everything else was copied"
        )))
    }
}

/// What the server refuses does not matter.
fn unless_lost(result: CoreResult<()>) -> CoreResult<()> {
    match result {
        Err(lost @ CoreError::ConnectionLost(_)) => Err(lost),
        _ => Ok(()),
    }
}

fn attrs_to_entry(name: String, full_path: String, attrs: &FileAttributes) -> RemoteEntry {
    let kind = match attrs.file_type() {
        FileType::Dir => EntryKind::Directory,
        FileType::File => EntryKind::File,
        FileType::Symlink => EntryKind::Symlink,
        FileType::Other => EntryKind::Other,
    };
    let modified = attrs
        .mtime
        .map(|secs| UNIX_EPOCH + Duration::from_secs(secs as u64));
    let permissions = attrs.permissions.map(FilePermissions::new);

    RemoteEntry {
        name,
        full_path,
        kind,
        size: attrs.size.unwrap_or(0),
        modified,
        permissions,
        owner: attrs.user.clone().or_else(|| attrs.uid.map(|u| u.to_string())),
        group: attrs.group.clone().or_else(|| attrs.gid.map(|g| g.to_string())),
        symlink_target: None,
        time_precision: Default::default(),
    }
}

#[async_trait]
impl RemoteFileSystem for SftpFileSystem {
    fn protocol(&self) -> Protocol {
        Protocol::Sftp
    }

    fn server_identity(&self) -> String {
        self.identity.clone()
    }

    async fn free_space(&self, path: &str) -> CoreResult<Option<FreeSpace>> {
        let target = self.resolve(path).await;
        free_space(&self.sftp, &target).await.map_err(|e| self.ssh.link.explain(e))
    }

    fn capabilities(&self) -> FsCapabilities {
        FsCapabilities::READ_DIR
            | FsCapabilities::UPLOAD
            | FsCapabilities::DOWNLOAD
            | FsCapabilities::RESUME
            | FsCapabilities::RESUME_DOWNLOAD
            | FsCapabilities::RENAME
            | FsCapabilities::DELETE
            | FsCapabilities::MKDIR
            | FsCapabilities::CHMOD
            | FsCapabilities::SYMLINK
            | FsCapabilities::HARDLINK
            | FsCapabilities::REMOTE_COPY
            | FsCapabilities::EXEC_COMMAND
            | FsCapabilities::CHECKSUM
            | FsCapabilities::PARALLEL_TRANSFERS
            | FsCapabilities::PRESERVE_TIMESTAMP
            | FsCapabilities::TEXT_MODE
    }

    async fn pwd(&self) -> CoreResult<String> {
        Ok(self.cwd.read().await.clone())
    }

    async fn cd(&self, path: &str) -> CoreResult<String> {
        let target = self.resolve(path).await;
        let resolved = self.sftp.canonicalize(&target).await.unwrap_or(target);
        let meta = self.sftp.metadata(&resolved).await.map_err(|e| self.error(e))?;
        if !meta.file_type().is_dir() {
            return Err(CoreError::InvalidPath(format!("Not a directory: {resolved}")));
        }
        *self.cwd.write().await = resolved.clone();
        Ok(resolved)
    }

    async fn home_dir(&self) -> CoreResult<Option<String>> {
        home_directory(&self.sftp).await.map(Some).map_err(|e| self.ssh.link.explain(e))
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let target = self.resolve(path).await;
        let items = self.sftp.read_dir(&target).await.map_err(|e| self.error(e))?;
        let mut entries = Vec::new();
        for (name, attrs) in items {
            if name == "." || name == ".." {
                continue;
            }
            let full_path = join_remote_path(&target, &name);
            let mut entry = attrs_to_entry(name, full_path.clone(), &attrs);
            if entry.kind == EntryKind::Symlink {
                if let Ok(link) = self.sftp.read_link(&full_path).await {
                    entry.symlink_target = Some(link);
                }
            }
            entries.push(entry);
        }
        entries.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }

    async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path).await;
        let attrs = match self.sftp.metadata(&target).await {
            Ok(a) => a,
            Err(russh_sftp::client::error::Error::Status(s))
                if s.status_code == StatusCode::NoSuchFile =>
            {
                // Fall back to lstat so broken symlinks can still be inspected
                self.sftp
                    .symlink_metadata(&target)
                    .await
                    .map_err(|e| self.error(e))?
            }
            Err(e) => return Err(self.error(e)),
        };
        let name = target
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_string();
        let mut entry = attrs_to_entry(name, target.clone(), &attrs);
        if entry.kind == EntryKind::Symlink {
            if let Ok(link) = self.sftp.read_link(&target).await {
                entry.symlink_target = Some(link);
            }
        }
        Ok(entry)
    }

    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path).await;
        let attrs = self
            .sftp
            .symlink_metadata(&target)
            .await
            .map_err(|e| self.error(e))?;
        let name = target
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_string();
        let mut entry = attrs_to_entry(name, target.clone(), &attrs);
        if entry.kind == EntryKind::Symlink {
            if let Ok(link) = self.sftp.read_link(&target).await {
                entry.symlink_target = Some(link);
            }
        }
        Ok(entry)
    }

    async fn mkdir(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        make_directory(&self.sftp, &target).await.map_err(|e| self.ssh.link.explain(e))
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        self.sftp
            .remove_file(&target)
            .await
            .map_err(|e| self.error(e))
    }

    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
        let target = self.resolve(path).await;
        // Never follow symlinks when deleting a directory; remove only the link itself.
        let meta = self
            .sftp
            .symlink_metadata(&target)
            .await
            .map_err(|e| self.error(e))?;
        if meta.file_type().is_symlink() {
            return self
                .sftp
                .remove_file(&target)
                .await
                .map_err(|e| self.error(e));
        }
        if !recursive {
            return self
                .sftp
                .remove_dir(&target)
                .await
                .map_err(|e| self.error(e));
        }
        // Depth-first iterative deletion
        let mut to_visit = vec![target.clone()];
        let mut dirs_to_remove = Vec::new();
        while let Some(dir) = to_visit.pop() {
            let entries = self.list_dir(&dir).await?;
            for entry in entries {
                if entry.is_dir() {
                    to_visit.push(entry.full_path);
                } else {
                    self.sftp
                        .remove_file(&entry.full_path)
                        .await
                        .map_err(|e| self.error(e))?;
                }
            }
            dirs_to_remove.push(dir);
        }
        for dir in dirs_to_remove.into_iter().rev() {
            self.sftp
                .remove_dir(&dir)
                .await
                .map_err(|e| self.error(e))?;
        }
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        rename_in_steps(&mut SftpRename(&self.sftp), &src, &dst, overwrite)
            .await
            .map_err(|e| self.ssh.link.explain(e))
    }

    async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let attrs = FileAttributes {
            permissions: Some(mode & 0o7777),
            ..FileAttributes::empty()
        };
        self.sftp
            .set_metadata(&target, attrs)
            .await
            .map_err(|e| self.error(e))
    }

    async fn chown(
        &self,
        path: &str,
        owner: Option<&str>,
        group: Option<&str>,
    ) -> CoreResult<()> {
        let owner = owner.map(str::trim).filter(|s| !s.is_empty());
        let group = group.map(str::trim).filter(|s| !s.is_empty());
        if owner.is_none() && group.is_none() {
            return Ok(());
        }
        let target = self.resolve(path).await;

        let parsed_uid = match owner {
            Some(o) => o.parse::<u32>().ok().map(Some),
            None => Some(None),
        };
        let parsed_gid = match group {
            Some(g) => g.parse::<u32>().ok().map(Some),
            None => Some(None),
        };

        // Numeric UID/GID: use SFTP SETSTAT directly (preserving existing uid/gid when only one
        // is supplied so russh-sftp does not serialize the omitted field as 0).
        if let (Some(uid_opt), Some(gid_opt)) = (parsed_uid, parsed_gid) {
            let (final_uid, final_gid) = match (uid_opt, gid_opt) {
                (Some(u), Some(g)) => (Some(u), Some(g)),
                (Some(u), None) => {
                    let existing = self
                        .sftp
                        .metadata(&target)
                        .await
                        .map_err(|e| self.error(e))?;
                    (Some(u), existing.gid)
                }
                (None, Some(g)) => {
                    let existing = self
                        .sftp
                        .metadata(&target)
                        .await
                        .map_err(|e| self.error(e))?;
                    (existing.uid, Some(g))
                }
                (None, None) => return Ok(()),
            };
            if final_uid.is_some() && final_gid.is_some() {
                let attrs = FileAttributes {
                    uid: final_uid,
                    gid: final_gid,
                    ..FileAttributes::empty()
                };
                return self
                    .sftp
                    .set_metadata(&target, attrs)
                    .await
                    .map_err(|e| self.error(e));
            }
        }

        // Named owner/group (or fallback): invoke `chown -- <spec> <path>` via SSH exec.
        let spec = match (owner, group) {
            (Some(o), Some(g)) => format!("{o}:{g}"),
            (Some(o), None) => o.to_string(),
            (None, Some(g)) => format!(":{g}"),
            (None, None) => return Ok(()),
        };
        let cmd = format!("chown -- {} {}", shell_quote(&spec), shell_quote(&target));
        let out = self.run(&cmd).await?;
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
        Some("SSH-2 / SFTP (Encrypted)".into())
    }

    async fn symlink(&self, target: &str, link_path: &str) -> CoreResult<()> {
        let link = self.resolve(link_path).await;
        if self.openssh_symlink_order {
            // OpenSSH sftp-server and ProFTPD mod_sftp expect (target, link) on the wire.
            self.sftp
                .symlink(target, &link)
                .await
                .map_err(|e| self.error(e))
        } else {
            // Draft v3 spec order: (link, target).
            self.sftp
                .symlink(&link, target)
                .await
                .map_err(|e| self.error(e))
        }
    }

    async fn read_link(&self, path: &str) -> CoreResult<String> {
        let target = self.resolve(path).await;
        self.sftp
            .read_link(&target)
            .await
            .map_err(|e| self.error(e))
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        refuse_copy_onto_itself(&mut SftpRename(&self.sftp), &src, &dst)
            .await
            .map_err(|e| self.ssh.link.explain(e))?;
        let cp_cmd = format!("cp -p -R -- {} {}", shell_quote(&src), shell_quote(&dst));
        match self.run(&cp_cmd).await {
            Ok(out) if out.exit_code == Some(0) => return Ok(()),
            // The shell has no `cp` or must not run it, so nothing was copied yet.
            Ok(out) if matches!(out.exit_code, Some(126 | 127)) => {}
            Ok(out) => {
                return Err(CoreError::Protocol(format!(
                    "Remote copy failed (exit {:?}): {}",
                    out.exit_code,
                    out.stderr.trim()
                )));
            }
            Err(CoreError::ConnectionLost(msg)) => return Err(CoreError::ConnectionLost(msg)),
            Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
            Err(_) => {
                // SSH exec channel failed to open or commands are not run on this SFTP-only server;
                // fall back to SFTP stream copy below.
            }
        }

        let meta = self.stat(&src).await?;
        if meta.is_dir() {
            let src_prefix = format!("{}/", src.trim_end_matches('/'));
            if dst == src || dst.starts_with(&src_prefix) {
                return Err(CoreError::InvalidPath(format!(
                    "Cannot copy directory '{src}' into itself or descendant '{dst}'"
                )));
            }
            Box::pin(self.copy_directory(src, meta, dst)).await
        } else {
            // Unlike `cp`, the writer would truncate the source.
            if leads_to_same_file(&self.sftp, &src, &dst).await {
                return Err(CoreError::InvalidPath(format!(
                    "Cannot copy file '{src}' onto itself"
                )));
            }
            self.copy_file(&src, &meta, &dst).await
        }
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
        let file = self.sftp.open(&target, OpenFlags::READ).await;
        let mut file = file.map_err(|e| self.error(e))?;
        if offset > 0 {
            file.seek(SeekFrom::Start(offset)).await?;
        }
        Ok(Box::new(RemoteFile::new(file, &self.ssh.link)))
    }

    async fn open_write(
        &self,
        path: &str,
        offset: u64,
        truncate: bool,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let target = self.resolve(path).await;
        let mut flags = OpenFlags::CREATE | OpenFlags::WRITE;
        if truncate && offset == 0 {
            flags |= OpenFlags::TRUNCATE;
        }
        let mut file = self
            .sftp
            .open(&target, flags)
            .await
            .map_err(|e| self.error(e))?;
        if offset > 0 {
            file.seek(SeekFrom::Start(offset)).await?;
        }
        Ok(Box::new(RemoteFile::new(file, &self.ssh.link)))
    }

    async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
        let target = self.resolve(path).await;
        if let Ok(dur) = mtime.duration_since(UNIX_EPOCH) {
            let secs = dur.as_secs() as u32;
            let attrs = FileAttributes {
                atime: Some(secs),
                mtime: Some(secs),
                ..FileAttributes::empty()
            };
            let result = self.sftp.set_metadata(&target, attrs).await;
            if let Err(lost @ CoreError::ConnectionLost(_)) = result.map_err(|e| self.error(e)) {
                return Err(lost);
            }
        }
        Ok(())
    }

    async fn close(&self) -> CoreResult<()> {
        let _ = self.sftp.close().await;
        let _ = self.ssh.disconnect().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh_sftp::protocol::{
        Attrs, ExtendedReply, File, Handle, Name, Packet, SftpHandle, Status, Version,
    };
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Mutex;

    /// Files of a test server with their contents; `None` is a directory.
    #[derive(Default)]
    struct Disk {
        files: BTreeMap<String, Option<String>>,
        /// Ignores also dots at the end of a name, as Windows does.
        ignores_case: bool,
        /// Offers `posix-rename@openssh.com`, which deletes the target first, as on Windows.
        posix_rename: bool,
        /// File that cannot be renamed.
        locked: &'static str,
        /// Path about which the server does not tell anything.
        unreadable: &'static str,
        /// Answer of the server about any file after the connection to its storage is lost.
        failure: Option<StatusCode>,
        /// Answer to `statvfs@openssh.com`, which is not offered without it.
        space: Option<[u64; 11]>,
        requests: Vec<String>,
    }

    impl Disk {
        /// The path as it is stored.
        fn find(&self, path: &str) -> Option<String> {
            let plain = |path: &str| path.trim_end_matches('.').to_lowercase();
            let same = |stored: &&String| {
                *stored == path || (self.ignores_case && plain(stored) == plain(path))
            };
            self.files.keys().find(same).cloned()
        }

        fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), StatusCode> {
            if from == self.locked {
                return Err(StatusCode::Failure);
            }
            let source = self.find(from).ok_or(StatusCode::NoSuchFile)?;
            match self.find(to) {
                Some(_) if !replace => return Err(StatusCode::Failure),
                Some(target) if self.files[&target].is_none() => return Err(StatusCode::Failure),
                Some(target) => drop(self.files.remove(&target)),
                None => {}
            }
            let data = self.files.remove(&source).ok_or(StatusCode::NoSuchFile)?;
            self.files.insert(to.to_string(), data);
            Ok(())
        }
    }

    struct DiskServer {
        disk: Arc<Mutex<Disk>>,
        /// Directory to be listed.
        open_dir: Option<String>,
    }

    impl DiskServer {
        fn log(&self, request: String) -> std::sync::MutexGuard<'_, Disk> {
            let mut disk = self.disk.lock().unwrap();
            disk.requests.push(request);
            disk
        }
    }

    fn ok(id: u32) -> Status {
        Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        }
    }

    impl russh_sftp::server::Handler for DiskServer {
        type Error = StatusCode;

        fn unimplemented(&self) -> StatusCode {
            StatusCode::OpUnsupported
        }

        async fn init(
            &mut self,
            _version: u32,
            _extensions: HashMap<String, String>,
        ) -> Result<Version, StatusCode> {
            let mut version = Version::new();
            let disk = self.disk.lock().unwrap();
            if disk.posix_rename {
                version.extensions.insert("posix-rename@openssh.com".into(), "1".into());
            }
            if disk.space.is_some() {
                version.extensions.insert("statvfs@openssh.com".into(), "2".into());
            }
            Ok(version)
        }

        async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, StatusCode> {
            let path = path.to_string();
            let disk = self.log(format!("lstat {path}"));
            if path == disk.unreadable {
                return Err(StatusCode::PermissionDenied);
            }
            if let Some(failure) = disk.failure {
                return Err(failure);
            }
            let stored = disk.find(&path).ok_or(StatusCode::NoSuchFile)?;
            let mode = if disk.files[&stored].is_none() { 0o040755 } else { 0o100644 };
            let attrs = FileAttributes {
                permissions: Some(mode),
                ..FileAttributes::empty()
            };
            Ok(Attrs { id, attrs })
        }

        async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, StatusCode> {
            self.lstat(id, path).await
        }

        async fn mkdir(
            &mut self,
            id: u32,
            path: SftpString,
            _attrs: FileAttributes,
        ) -> Result<Status, StatusCode> {
            let path = path.to_string();
            let mut disk = self.log(format!("mkdir {path}"));
            if disk.find(&path).is_some() {
                return Err(StatusCode::Failure);
            }
            disk.files.insert(path, None);
            Ok(ok(id))
        }

        async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, StatusCode> {
            let path = path.to_string();
            drop(self.log(format!("opendir {path}")));
            self.open_dir = Some(path);
            Ok(Handle {
                id,
                handle: SftpHandle::from("dir".to_string()),
            })
        }

        async fn readdir(&mut self, id: u32, _handle: SftpHandle) -> Result<Name, StatusCode> {
            let dir = self.open_dir.take().ok_or(StatusCode::Eof)?;
            let disk = self.disk.lock().unwrap();
            let inside = |path: &&String| {
                let parent = rscp_core::parent_remote_path(path);
                parent == dir || (disk.ignores_case && parent.to_lowercase() == dir.to_lowercase())
            };
            let name = |path: &String| path.rsplit('/').next().unwrap().to_string();
            let files = disk.files.keys().filter(inside);
            Ok(Name {
                id,
                files: files.map(|path| File::dummy(name(path))).collect(),
            })
        }

        async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, StatusCode> {
            Ok(ok(id))
        }

        async fn remove(&mut self, id: u32, path: SftpString) -> Result<Status, StatusCode> {
            let path = path.to_string();
            let mut disk = self.log(format!("remove {path}"));
            let stored = disk.find(&path).ok_or(StatusCode::NoSuchFile)?;
            disk.files.remove(&stored);
            Ok(ok(id))
        }

        async fn rename(
            &mut self,
            id: u32,
            from: SftpString,
            to: SftpString,
        ) -> Result<Status, StatusCode> {
            let (from, to) = (from.to_string(), to.to_string());
            self.log(format!("rename {from} {to}")).rename(&from, &to, false)?;
            Ok(ok(id))
        }

        async fn extended(
            &mut self,
            id: u32,
            request: String,
            data: Vec<u8>,
        ) -> Result<Packet, StatusCode> {
            let (from, rest) = split_string(&data);
            if request == "statvfs@openssh.com" {
                let disk = self.log(format!("statvfs {from}"));
                if let Some(failure) = disk.failure {
                    return Err(failure);
                }
                let numbers = disk.space.ok_or(StatusCode::OpUnsupported)?;
                let data = numbers.iter().flat_map(|number| number.to_be_bytes()).collect();
                return Ok(Packet::ExtendedReply(ExtendedReply { id, data }));
            }
            let (to, _) = split_string(rest);
            self.log(format!("posix-rename {from} {to}")).rename(&from, &to, true)?;
            Ok(ok(id).into())
        }

        async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, StatusCode> {
            let path = path.to_string();
            let target = if path == "/link" { "/a".to_string() } else { path };
            Ok(Name {
                id,
                files: vec![File::dummy(target)],
            })
        }
    }

    /// Splits off a string that is preceded by its length.
    fn split_string(data: &[u8]) -> (String, &[u8]) {
        let (length, rest) = data.split_at(4);
        let length = u32::from_be_bytes(length.try_into().unwrap()) as usize;
        let (text, rest) = rest.split_at(length);
        (String::from_utf8(text.to_vec()).unwrap(), rest)
    }

    async fn serve(disk: Disk) -> (Arc<Mutex<Disk>>, NamedSftp) {
        let disk = Arc::new(Mutex::new(disk));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let handler = DiskServer {
            disk: disk.clone(),
            open_dir: None,
        };
        russh_sftp::server::run(server, handler).await;
        (disk, NamedSftp(SftpSession::new(client).await.unwrap()))
    }

    fn files(items: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
        let owned = items.iter().map(|(path, data)| (path.to_string(), data.map(str::to_string)));
        owned.collect()
    }

    async fn rename(sftp: &NamedSftp, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        rename_in_steps(&mut SftpRename(sftp), from, to, overwrite).await
    }

    #[tokio::test]
    async fn finishing_an_upload_takes_one_request() {
        for existing in [true, false] {
            let mut disk = Disk {
                files: files(&[("/x.filepart", Some("new"))]),
                posix_rename: true,
                ..Disk::default()
            };
            if existing {
                disk.files.insert("/x".into(), Some("old".into()));
            }
            let (disk, sftp) = serve(disk).await;
            rename(&sftp, "/x.filepart", "/x", true).await.unwrap();
            let disk = disk.lock().unwrap();
            assert_eq!(disk.files, files(&[("/x", Some("new"))]));
            assert_eq!(disk.requests, ["posix-rename /x.filepart /x"]);
        }
    }

    #[tokio::test]
    async fn rename_never_replaces_anything_unless_asked() {
        for posix_rename in [true, false] {
            let before = files(&[
                ("/a", Some("new")),
                ("/b", Some("old")),
                ("/dir", None),
                ("/x.filepart", Some("part")),
                ("/x", None),
            ]);
            let (disk, sftp) = serve(Disk {
                files: before.clone(),
                posix_rename,
                unreadable: "/hidden",
                ..Disk::default()
            })
            .await;
            for (from, to, overwrite) in [
                ("/a", "/b", false),
                ("/a", "/dir", false),
                ("/a", "/dir", true),
                ("/x", "/dir", true),
                ("/x.filepart", "/x", true),
            ] {
                let refused = rename(&sftp, from, to, overwrite).await;
                assert!(matches!(refused, Err(CoreError::AlreadyExists(_))), "{refused:?}");
            }
            // It is not known whether the name is free.
            for overwrite in [true, false] {
                let refused = rename(&sftp, "/a", "/hidden", overwrite).await;
                assert!(matches!(refused, Err(CoreError::PermissionDenied(_))), "{refused:?}");
            }
            assert_eq!(disk.lock().unwrap().files, before);

            rename(&sftp, "/a", "/free", false).await.unwrap();
            rename(&sftp, "/free", "/b", true).await.unwrap();
            let disk = disk.lock().unwrap();
            assert_eq!(disk.files["/b"].as_deref(), Some("new"));
            assert_eq!(disk.files.len(), before.len() - 1);
        }
    }

    #[tokio::test]
    async fn case_change_never_deletes_the_file() {
        let (lower, upper) = ("/dir/b\u{e1}o.txt", "/dir/B\u{c1}O.TXT");
        let cases = [(true, true), (true, false), (false, true), (false, false)];
        for (posix_rename, overwrite) in cases {
            let (disk, sftp) = serve(Disk {
                files: files(&[("/dir", None), (lower, Some("important"))]),
                ignores_case: true,
                posix_rename,
                ..Disk::default()
            })
            .await;
            rename(&sftp, lower, upper, overwrite).await.unwrap();
            // The same file in a directory that is spelled in another way.
            rename(&sftp, upper, "/DIR/b\u{e1}o.txt", overwrite).await.unwrap();
            rename(&sftp, "/DIR/b\u{e1}o.txt", upper, overwrite).await.unwrap();
            let expected = files(&[("/dir", None), (upper, Some("important"))]);
            assert_eq!(disk.lock().unwrap().files, expected);

            let dotted = format!("{upper}.");
            rename(&sftp, upper, &dotted, overwrite).await.unwrap();
            let expected = files(&[("/dir", None), (&dotted, Some("important"))]);
            assert_eq!(disk.lock().unwrap().files, expected);
        }
    }

    #[tokio::test]
    async fn names_that_differ_in_case_are_two_files_on_unix() {
        for posix_rename in [true, false] {
            let both = files(&[("/a", Some("new")), ("/A", Some("old"))]);
            let (disk, sftp) = serve(Disk {
                files: both.clone(),
                posix_rename,
                ..Disk::default()
            })
            .await;
            let refused = rename(&sftp, "/a", "/A", false).await;
            assert!(matches!(refused, Err(CoreError::AlreadyExists(_))), "{refused:?}");
            assert_eq!(disk.lock().unwrap().files, both);
            rename(&sftp, "/a", "/A", true).await.unwrap();
            assert_eq!(disk.lock().unwrap().files, files(&[("/A", Some("new"))]));
        }
    }

    #[tokio::test]
    async fn target_survives_a_failed_rename_without_posix_rename() {
        for from in ["/locked", "/x.filepart", "/missing"] {
            let to = if from == "/x.filepart" { "/x" } else { "/b" };
            let before = files(&[(to, Some("old")), ("/locked", Some("new"))]);
            let (disk, sftp) = serve(Disk {
                files: before.clone(),
                locked: "/locked",
                ..Disk::default()
            })
            .await;
            let failed = rename(&sftp, from, to, true).await;
            let missing = matches!(failed, Err(CoreError::NotFound(_)));
            assert!(failed.is_err() && missing == (from != "/locked"), "{failed:?}");
            assert_eq!(disk.lock().unwrap().files, before);
        }
    }

    #[tokio::test]
    async fn free_space_is_told_only_when_it_is_known() {
        // Sizes of blocks and fragments; blocks and inodes: all, free, and for users; the rest.
        let space = |blocks, avail, inodes| {
            [65_536, 4096, blocks, avail + 5, avail, inodes, 9, 7, 1, 0, 255]
        };
        let known = |bytes, files| Some(FreeSpace { bytes, files });
        for (space, expected) in [
            (None, None),
            (Some(space(1000, 10, 100)), known(40_960, Some(7))),
            (Some(space(1000, 0, 100)), known(0, Some(7))),
            (Some(space(1000, u64::MAX - 5, 0)), known(u64::MAX, None)),
            (Some(space(0, 0, 0)), None),
        ] {
            let (disk, sftp) = serve(Disk {
                space,
                ..Disk::default()
            })
            .await;
            assert_eq!(free_space(&sftp, "/dir/a").await.unwrap(), expected);
            let asked: &[&str] = if space.is_some() { &["statvfs /dir/a"] } else { &[] };
            assert_eq!(disk.lock().unwrap().requests, asked);

            disk.lock().unwrap().failure = Some(StatusCode::Failure);
            assert_eq!(free_space(&sftp, "/dir/a").await.unwrap(), None);
            disk.lock().unwrap().failure = Some(StatusCode::ConnectionLost);
            let lost = free_space(&sftp, "/dir/a").await;
            assert_eq!(matches!(lost, Err(CoreError::ConnectionLost(_))), space.is_some());
        }
    }

    #[tokio::test]
    async fn copy_onto_itself_is_recognized() {
        let (disk, sftp) = serve(Disk {
            files: files(&[("/a", Some("important"))]),
            ignores_case: true,
            ..Disk::default()
        })
        .await;
        for to in ["/a", "/A"] {
            let refused = refuse_copy_onto_itself(&mut SftpRename(&sftp), "/a", to).await;
            assert!(matches!(refused, Err(CoreError::InvalidPath(_))), "{refused:?}");
        }
        refuse_copy_onto_itself(&mut SftpRename(&sftp), "/a", "/b").await.unwrap();
        assert!(leads_to_same_file(&sftp, "/a", "/link").await);
        assert!(!leads_to_same_file(&sftp, "/a", "/b").await);

        // On a server that tells the case apart, it is a copy like any other.
        disk.lock().unwrap().ignores_case = false;
        refuse_copy_onto_itself(&mut SftpRename(&sftp), "/a", "/A").await.unwrap();
        disk.lock().unwrap().files.insert("/A".into(), Some("other".into()));
        refuse_copy_onto_itself(&mut SftpRename(&sftp), "/a", "/A").await.unwrap();
    }

    #[tokio::test]
    async fn failed_lookup_is_not_a_missing_file() {
        let (disk, sftp) = serve(Disk {
            files: files(&[("/a", Some("old")), ("/dir", None)]),
            ..Disk::default()
        })
        .await;
        make_directory(&sftp, "/new").await.unwrap();
        make_directory(&sftp, "/dir").await.unwrap();
        assert!(matches!(make_directory(&sftp, "/a").await, Err(CoreError::Protocol(_))));

        for failure in [
            StatusCode::ConnectionLost,
            StatusCode::NoConnection,
            StatusCode::Failure,
            StatusCode::PermissionDenied,
        ] {
            disk.lock().unwrap().failure = Some(failure);
            let unknown = SftpRename(&sftp).lookup("/a").await;
            let is_missing = matches!(unknown, Ok(None) | Err(CoreError::NotFound(_)));
            assert!(unknown.is_err() && !is_missing, "{unknown:?}");

            let is_lost = matches!(failure, StatusCode::ConnectionLost | StatusCode::NoConnection);
            let refused = make_directory(&sftp, "/dir").await;
            let reported = matches!(refused, Err(CoreError::ConnectionLost(_)));
            assert!(refused.is_err() && reported == is_lost, "{refused:?}");
        }
    }

    fn build_version_payload(extensions: &[(&str, &str)]) -> Vec<u8> {
        let mut p = Vec::new();
        p.push(2); // SSH_FXP_VERSION
        p.extend_from_slice(&3u32.to_be_bytes()); // version 3
        for (k, v) in extensions {
            p.extend_from_slice(&(k.len() as u32).to_be_bytes());
            p.extend_from_slice(k.as_bytes());
            p.extend_from_slice(&(v.len() as u32).to_be_bytes());
            p.extend_from_slice(v.as_bytes());
        }
        p
    }

    #[test]
    fn detects_openssh_extensions_in_version_packet() {
        let openssh = build_version_payload(&[("posix-rename@openssh.com", "1")]);
        assert!(detect_openssh_extensions_from_version_packet(&openssh));

        let plain = build_version_payload(&[]);
        assert!(!detect_openssh_extensions_from_version_packet(&plain));

        let other = build_version_payload(&[("vendor-id", "acme")]);
        assert!(!detect_openssh_extensions_from_version_packet(&other));
    }

    #[test]
    fn maps_sftp_connection_and_timeout_errors_to_connection_lost() {
        use russh_sftp::client::error::Error as SE;
        assert!(matches!(
            map_sftp_err(SE::Timeout),
            CoreError::ConnectionLost(_)
        ));
        assert!(matches!(
            map_sftp_err(SE::IO("broken pipe".into())),
            CoreError::ConnectionLost(_)
        ));
        assert!(matches!(
            map_sftp_err(SE::UnexpectedBehavior("session closed".into())),
            CoreError::ConnectionLost(_)
        ));
    }
}
