use crate::ssh::{
    connect_ssh, map_ssh_error, shell_quote, wrap_command_with_cwd, SshConnection,
};
use async_trait::async_trait;
use rscp_core::{
    join_remote_path, normalize_remote_path, CommandOutput, CoreError, CoreResult, EntryKind,
    FilePermissions, FsCapabilities, HostKeyVerifier, Protocol, RemoteEntry, RemoteFileSystem,
    SessionConfig,
};
use russh_sftp::client::{Config as SftpConfig, SftpSession};
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags, StatusCode};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWrite, AsyncWriteExt, ReadBuf, SeekFrom};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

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

pub struct SftpFileSystem {
    ssh: SshConnection,
    sftp: SftpSession,
    cwd: RwLock<String>,
    openssh_symlink_order: bool,
}

impl SftpFileSystem {
    pub async fn connect(
        config: &SessionConfig,
        verifier: Arc<dyn HostKeyVerifier>,
    ) -> CoreResult<Self> {
        let ssh = connect_ssh(config, verifier).await?;
        let channel = ssh
            .open_session()
            .await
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
            request_timeout_secs: config.timeout_secs.max(15),
        };
        let openssh_ext = Arc::new(AtomicBool::new(false));
        let sniff_stream = VersionSniffStream::new(channel.into_stream(), openssh_ext.clone());
        let sftp = SftpSession::new_with_config(sniff_stream, sftp_cfg)
            .await
            .map_err(map_sftp_err)?;
        let openssh_symlink_order = openssh_ext.load(Ordering::Acquire);

        let initial = match config.initial_remote_dir.as_deref().map(str::trim) {
            Some(dir) if !dir.is_empty() => sftp
                .canonicalize(dir)
                .await
                .map(|s| s.to_string())
                .unwrap_or_else(|_| normalize_remote_path(dir)),
            _ => sftp
                .canonicalize(".")
                .await
                .map(|s| s.to_string())
                .unwrap_or_else(|_| "/".to_string()),
        };

        Ok(Self {
            ssh,
            sftp,
            cwd: RwLock::new(initial),
            openssh_symlink_order,
        })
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
        let resolved = self
            .sftp
            .canonicalize(target.as_str())
            .await
            .map(|s| s.to_string())
            .unwrap_or(target);
        let meta = self.sftp.metadata(resolved.as_str()).await.map_err(map_sftp_err)?;
        if !meta.file_type().is_dir() {
            return Err(CoreError::InvalidPath(format!("Not a directory: {resolved}")));
        }
        *self.cwd.write().await = resolved.clone();
        Ok(resolved)
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let target = self.resolve(path).await;
        let rd = self.sftp.read_dir(target.as_str()).await.map_err(map_sftp_err)?;
        let mut entries = Vec::new();
        for item in rd {
            let name = item.file_name().to_string();
            if name == "." || name == ".." {
                continue;
            }
            let full_path = join_remote_path(&target, &name);
            let attrs = item.metadata();
            let mut entry = attrs_to_entry(name, full_path.clone(), &attrs);
            if entry.kind == EntryKind::Symlink {
                if let Ok(link) = self.sftp.read_link(full_path.as_str()).await {
                    entry.symlink_target = Some(link.to_string());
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
        let attrs = match self.sftp.metadata(target.as_str()).await {
            Ok(a) => a,
            Err(russh_sftp::client::error::Error::Status(s))
                if s.status_code == StatusCode::NoSuchFile =>
            {
                // Fall back to lstat so broken symlinks can still be inspected
                self.sftp
                    .symlink_metadata(target.as_str())
                    .await
                    .map_err(map_sftp_err)?
            }
            Err(e) => return Err(map_sftp_err(e)),
        };
        let name = target
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_string();
        let mut entry = attrs_to_entry(name, target.clone(), &attrs);
        if entry.kind == EntryKind::Symlink {
            if let Ok(link) = self.sftp.read_link(target.as_str()).await {
                entry.symlink_target = Some(link.to_string());
            }
        }
        Ok(entry)
    }

    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path).await;
        let attrs = self
            .sftp
            .symlink_metadata(target.as_str())
            .await
            .map_err(map_sftp_err)?;
        let name = target
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_string();
        let mut entry = attrs_to_entry(name, target.clone(), &attrs);
        if entry.kind == EntryKind::Symlink {
            if let Ok(link) = self.sftp.read_link(target.as_str()).await {
                entry.symlink_target = Some(link.to_string());
            }
        }
        Ok(entry)
    }

    async fn mkdir(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        match self.sftp.create_dir(target.as_str()).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // If already exists as dir, treat as success (matches WinSCP mkdir -p behavior)
                if let Ok(meta) = self.sftp.metadata(target.as_str()).await {
                    if meta.file_type().is_dir() {
                        return Ok(());
                    }
                }
                Err(map_sftp_err(e))
            }
        }
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        self.sftp
            .remove_file(target.as_str())
            .await
            .map_err(map_sftp_err)
    }

    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
        let target = self.resolve(path).await;
        // Never follow symlinks when deleting a directory; remove only the link itself.
        let meta = self
            .sftp
            .symlink_metadata(target.as_str())
            .await
            .map_err(map_sftp_err)?;
        if meta.file_type().is_symlink() {
            return self
                .sftp
                .remove_file(target.as_str())
                .await
                .map_err(map_sftp_err);
        }
        if !recursive {
            return self
                .sftp
                .remove_dir(target.as_str())
                .await
                .map_err(map_sftp_err);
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
                        .remove_file(entry.full_path.as_str())
                        .await
                        .map_err(map_sftp_err)?;
                }
            }
            dirs_to_remove.push(dir);
        }
        for dir in dirs_to_remove.into_iter().rev() {
            self.sftp
                .remove_dir(dir.as_str())
                .await
                .map_err(map_sftp_err)?;
        }
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        if src == dst {
            return Ok(());
        }
        if !overwrite {
            match self.sftp.symlink_metadata(dst.as_str()).await {
                Ok(_) => return Err(CoreError::AlreadyExists(dst)),
                Err(russh_sftp::client::error::Error::Status(s))
                    if s.status_code == StatusCode::NoSuchFile => {}
                Err(e) => return Err(map_sftp_err(e)),
            }
            return self
                .sftp
                .rename(src.as_str(), dst.as_str())
                .await
                .map_err(map_sftp_err);
        }

        match self.sftp.posix_rename(src.as_str(), dst.as_str()).await {
            Ok(true) => Ok(()),
            Err(e) => Err(map_sftp_err(e)),
            Ok(false) => {
                // Verify source exists before removing destination on non-POSIX-rename servers
                self.sftp
                    .symlink_metadata(src.as_str())
                    .await
                    .map_err(map_sftp_err)?;
                let _ = self.sftp.remove_file(dst.as_str()).await;
                self.sftp
                    .rename(src.as_str(), dst.as_str())
                    .await
                    .map_err(map_sftp_err)
            }
        }
    }

    async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let attrs = FileAttributes {
            permissions: Some(mode & 0o7777),
            ..FileAttributes::empty()
        };
        self.sftp
            .set_metadata(target.as_str(), attrs)
            .await
            .map_err(map_sftp_err)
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
                        .metadata(target.as_str())
                        .await
                        .map_err(map_sftp_err)?;
                    (Some(u), existing.gid)
                }
                (None, Some(g)) => {
                    let existing = self
                        .sftp
                        .metadata(target.as_str())
                        .await
                        .map_err(map_sftp_err)?;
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
                    .set_metadata(target.as_str(), attrs)
                    .await
                    .map_err(map_sftp_err);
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
        let out = self.ssh.exec(&cmd).await?;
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
                .symlink(target, link.as_str())
                .await
                .map_err(map_sftp_err)
        } else {
            // Draft v3 spec order: (link, target).
            self.sftp
                .symlink(link.as_str(), target)
                .await
                .map_err(map_sftp_err)
        }
    }

    async fn read_link(&self, path: &str) -> CoreResult<String> {
        let target = self.resolve(path).await;
        self.sftp
            .read_link(target.as_str())
            .await
            .map(|s| s.to_string())
            .map_err(map_sftp_err)
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        let cp_cmd = format!("cp -p -R -- {} {}", shell_quote(&src), shell_quote(&dst));
        match self.ssh.exec(&cp_cmd).await {
            Ok(out) if out.exit_code == Some(0) => return Ok(()),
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
                // SSH exec channel failed to open or is unsupported on this SFTP-only server;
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
            let mut stack = vec![(src, dst)];
            while let Some((cur_src, cur_dst)) = stack.pop() {
                self.mkdir(&cur_dst).await?;
                for entry in self.list_dir(&cur_src).await? {
                    let target = join_remote_path(&cur_dst, &entry.name);
                    if entry.is_dir() {
                        stack.push((entry.full_path, target));
                    } else if entry.is_file() {
                        let mut reader = self.open_read(&entry.full_path, 0).await?;
                        let mut writer = self.open_write(&target, 0, true).await?;
                        tokio::io::copy(&mut reader, &mut writer).await?;
                        writer.flush().await?;
                        writer.shutdown().await?;
                    }
                }
            }
            Ok(())
        } else {
            if dst == src {
                return Err(CoreError::InvalidPath(format!(
                    "Cannot copy file '{src}' onto itself"
                )));
            }
            let mut reader = self.open_read(&src, 0).await?;
            let mut writer = self.open_write(&dst, 0, true).await?;
            tokio::io::copy(&mut reader, &mut writer).await?;
            writer.flush().await?;
            writer.shutdown().await?;
            Ok(())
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

    async fn open_read(
        &self,
        path: &str,
        offset: u64,
    ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
        let target = self.resolve(path).await;
        let mut file = self.sftp.open(target.as_str()).await.map_err(map_sftp_err)?;
        if offset > 0 {
            file.seek(SeekFrom::Start(offset)).await?;
        }
        Ok(Box::new(file))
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
            .open_with_flags(target.as_str(), flags)
            .await
            .map_err(map_sftp_err)?;
        if offset > 0 {
            file.seek(SeekFrom::Start(offset)).await?;
        }
        Ok(Box::new(file))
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
            let _ = self.sftp.set_metadata(target.as_str(), attrs).await;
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
