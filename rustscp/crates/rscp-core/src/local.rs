use crate::error::{CoreError, CoreResult};
use crate::fs::{send_command_chunk, CommandChunk, PiecewiseUtf8, RemoteFileSystem};
use crate::model::{
    CommandOutput, EntryKind, FilePermissions, FsCapabilities, Protocol, RemoteEntry,
};
use async_trait::async_trait;
use std::io::Read;
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{ExitStatus, Stdio};
use std::sync::RwLock;
use std::time::{Duration, SystemTime};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWrite, SeekFrom};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// Sanitize a remote file name so it can be safely written on Windows and POSIX hosts.
pub fn sanitize_windows_filename(name: &str) -> String {
    let mut cleaned: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if (c as u32) < 32 => '_',
            other => other,
        })
        .collect();

    while cleaned.ends_with(' ') || cleaned.ends_with('.') {
        cleaned.pop();
    }
    if cleaned.is_empty() {
        return "_".to_string();
    }

    let upper = cleaned.to_ascii_uppercase();
    let stem = upper.split('.').next().unwrap_or(&upper);
    let reserved = matches!(
        stem,
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if reserved {
        format!("_{cleaned}")
    } else {
        cleaned
    }
}

/// Key for matching a remote or local name with names in a local directory. As in the original,
/// names are compared as they would be spelled locally and, on Windows, ignoring the case.
pub(crate) fn local_name_key(name: &str) -> String {
    let local = sanitize_windows_filename(name);
    if cfg!(windows) {
        local.to_lowercase()
    } else {
        local
    }
}

/// What a local directory item is after following a symbolic link or junction.
pub(crate) struct LocalNode {
    /// Attributes of the item itself.
    pub own: std::fs::Metadata,
    /// Attributes of what it leads to; `None` for a broken link.
    pub target: Option<std::fs::Metadata>,
}

impl LocalNode {
    pub(crate) async fn read(path: &Path) -> std::io::Result<Self> {
        let own = tokio::fs::symlink_metadata(path).await?;
        let target = if own.file_type().is_symlink() {
            tokio::fs::metadata(path).await.ok()
        } else {
            Some(own.clone())
        };
        Ok(Self { own, target })
    }

    pub(crate) fn is_link(&self) -> bool {
        self.own.file_type().is_symlink()
    }
}

/// Directory links followed on the way to a local directory. The original follows them, but
/// relies on the path length limit to stop at a link that leads back to one of its parents.
#[derive(Debug, Clone, Default)]
pub(crate) struct LinkTrail(Vec<PathBuf>);

impl LinkTrail {
    /// Trail for the contents of the directory link `link` found in the directory `parent`.
    /// `None` when following it would never end.
    pub(crate) fn follow(&self, parent: &Path, link: &Path) -> Option<Self> {
        let target = std::fs::canonicalize(link).ok()?;
        let mut trail = self.0.clone();
        trail.push(std::fs::canonicalize(parent).ok()?);
        if trail.iter().any(|dir| dir.starts_with(&target)) {
            return None;
        }
        Some(Self(trail))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Apply Windows extended-length path prefix (`\\?\` or `\\?\UNC\`) when needed for paths > 248 chars.
pub fn to_extended_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if s.starts_with(r"\\?\") {
            if s.contains('/') {
                return PathBuf::from(s.replace('/', r"\"));
            }
            return path.to_path_buf();
        }
        if s.len() > 248 && path.is_absolute() {
            let norm = s.replace('/', r"\");
            if let Some(unc_rest) = norm.strip_prefix(r"\\") {
                return PathBuf::from(format!(r"\\?\UNC\{unc_rest}"));
            }
            return PathBuf::from(format!(r"\\?\{norm}"));
        }
    }
    path.to_path_buf()
}

fn strip_extended_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Enumerate available Windows drive roots (e.g. `C:\`, `D:\`). On non-Windows returns `["/"]`.
pub fn list_windows_drives() -> Vec<String> {
    #[cfg(windows)]
    {
        let mut drives = Vec::new();
        for letter in b'A'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            if Path::new(&root).exists() {
                drives.push(root);
            }
        }
        drives
    }
    #[cfg(not(windows))]
    {
        vec!["/".to_string()]
    }
}

pub struct LocalFileSystem {
    cwd: RwLock<PathBuf>,
}

impl LocalFileSystem {
    pub fn new(initial_dir: impl Into<PathBuf>) -> Self {
        let dir = initial_dir.into();
        let resolved = strip_extended_prefix(&std::fs::canonicalize(&dir).unwrap_or(dir));
        Self {
            cwd: RwLock::new(resolved),
        }
    }

    pub fn current_dir() -> Self {
        let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self::new(dir)
    }

    fn resolve(&self, path: &str) -> PathBuf {
        let p = Path::new(path);
        if p.is_absolute() {
            to_extended_path(p)
        } else {
            let cwd = self.cwd.read().expect("cwd lock poisoned").clone();
            to_extended_path(&cwd.join(p))
        }
    }

    fn shell_command(&self, command: &str) -> std::process::Command {
        let cwd = strip_extended_prefix(&self.cwd.read().expect("cwd lock poisoned"));
        shell_command_in(&cwd, command)
    }

    fn metadata_to_entry(path: &Path, meta: &std::fs::Metadata) -> RemoteEntry {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let kind = if meta.file_type().is_symlink() {
            EntryKind::Symlink
        } else if meta.is_dir() {
            EntryKind::Directory
        } else if meta.is_file() {
            EntryKind::File
        } else {
            EntryKind::Other
        };

        #[cfg(unix)]
        let permissions = {
            use std::os::unix::fs::PermissionsExt;
            Some(FilePermissions::new(meta.permissions().mode()))
        };
        #[cfg(not(unix))]
        let permissions = Some(FilePermissions::new(if meta.permissions().readonly() {
            0o444
        } else if meta.is_dir() {
            0o755
        } else {
            0o644
        }));

        let symlink_target = if kind == EntryKind::Symlink {
            std::fs::read_link(path)
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        };

        RemoteEntry {
            name,
            full_path: path.to_string_lossy().into_owned(),
            kind,
            size: if meta.is_dir() { 0 } else { meta.len() },
            modified: meta.modified().ok(),
            permissions,
            owner: None,
            group: None,
            symlink_target,
            time_precision: Default::default(),
        }
    }
}

/// Expands `%NAME%` like `ExpandEnvironmentStrings`: an unknown name is left as it is.
pub fn expand_environment(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let Some(end) = rest[1..].find('%').map(|p| p + 1) else {
            break;
        };
        let name = &rest[1..end];
        let value = (!name.is_empty() && !name.contains(['=', '\0']))
            .then(|| std::env::var_os(name))
            .flatten();
        match value {
            Some(value) => {
                out.push_str(&value.to_string_lossy());
                rest = &rest[end + 1..];
            }
            None => {
                // The closing percent sign can start another name.
                out.push_str(&rest[..end]);
                rest = &rest[end..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// A path of a site as it is used, such as of a private key. Sites of WinSCP can have variables like
/// `%USERPROFILE%` in it; they are stored as they are.
pub fn expand_local_path(path: &Path) -> PathBuf {
    match path.to_str() {
        Some(text) if cfg!(windows) && text.contains('%') => expand_environment(text).into(),
        _ => path.to_path_buf(),
    }
}

#[async_trait]
impl RemoteFileSystem for LocalFileSystem {
    fn protocol(&self) -> Protocol {
        Protocol::Local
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
            | FsCapabilities::REMOTE_COPY
            | FsCapabilities::CHECKSUM
            | FsCapabilities::PARALLEL_TRANSFERS
            | FsCapabilities::PRESERVE_TIMESTAMP
            | FsCapabilities::TEXT_MODE
    }

    async fn pwd(&self) -> CoreResult<String> {
        let cwd = self.cwd.read().expect("cwd lock poisoned").clone();
        Ok(cwd.to_string_lossy().into_owned())
    }

    async fn cd(&self, path: &str) -> CoreResult<String> {
        let resolved = self.resolve(path);
        let meta = tokio::fs::metadata(&resolved)
            .await
            .map_err(|_| CoreError::NotFound(resolved.to_string_lossy().into_owned()))?;
        if !meta.is_dir() {
            return Err(CoreError::InvalidPath(format!(
                "Not a directory: {}",
                resolved.display()
            )));
        }
        let canon = tokio::fs::canonicalize(&resolved).await.unwrap_or(resolved);
        let mut cwd = self.cwd.write().expect("cwd lock poisoned");
        *cwd = canon.clone();
        Ok(canon.to_string_lossy().into_owned())
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let target = if path.is_empty() || path == "." {
            self.cwd.read().expect("cwd lock poisoned").clone()
        } else {
            self.resolve(path)
        };
        let mut rd = tokio::fs::read_dir(&target).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CoreError::NotFound(target.to_string_lossy().into_owned())
            } else {
                CoreError::Io(e)
            }
        })?;

        let mut entries = Vec::new();
        while let Some(item) = rd.next_entry().await? {
            let p = item.path();
            match tokio::fs::symlink_metadata(&p).await {
                Ok(meta) => entries.push(Self::metadata_to_entry(&p, &meta)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                // It exists, so it must not be missing in the listing.
                Err(_) => entries.push(RemoteEntry {
                    name: item.file_name().to_string_lossy().into_owned(),
                    full_path: p.to_string_lossy().into_owned(),
                    kind: EntryKind::Other,
                    size: 0,
                    modified: None,
                    permissions: None,
                    owner: None,
                    group: None,
                    symlink_target: None,
                    time_precision: Default::default(),
                }),
            }
        }
        entries.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }

    async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path);
        let meta = match tokio::fs::metadata(&target).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Fall back to symlink_metadata so broken symlinks can still be inspected.
                tokio::fs::symlink_metadata(&target).await.map_err(|se| {
                    if se.kind() == std::io::ErrorKind::NotFound {
                        CoreError::NotFound(target.to_string_lossy().into_owned())
                    } else {
                        CoreError::Io(se)
                    }
                })?
            }
            Err(e) => return Err(CoreError::Io(e)),
        };
        Ok(Self::metadata_to_entry(&target, &meta))
    }

    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path);
        let meta = tokio::fs::symlink_metadata(&target).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CoreError::NotFound(target.to_string_lossy().into_owned())
            } else {
                CoreError::Io(e)
            }
        })?;
        Ok(Self::metadata_to_entry(&target, &meta))
    }

    async fn mkdir(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path);
        tokio::fs::create_dir_all(&target).await?;
        Ok(())
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path);
        tokio::fs::remove_file(&target).await?;
        Ok(())
    }

    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
        let target = self.resolve(path);
        if recursive {
            tokio::fs::remove_dir_all(&target).await?;
        } else {
            tokio::fs::remove_dir(&target).await?;
        }
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        let src = self.resolve(from);
        let dst = self.resolve(to);

        // Verify source exists before touching destination.
        tokio::fs::symlink_metadata(&src).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CoreError::NotFound(src.to_string_lossy().into_owned())
            } else {
                CoreError::Io(e)
            }
        })?;

        if src == dst {
            return Ok(());
        }

        match tokio::fs::symlink_metadata(&dst).await {
            // Only the case of the name changes, so there is nothing to replace.
            Ok(_) if is_same_item(&src, &dst).await? => {}
            Ok(meta) => {
                if !overwrite || meta.is_dir() {
                    return Err(CoreError::AlreadyExists(dst.to_string_lossy().into_owned()));
                }
                return replace_local(&src, &dst).await;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(CoreError::Io(e)),
        }

        tokio::fs::rename(&src, &dst).await?;
        Ok(())
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        let src = self.resolve(from);
        let dst = self.resolve(to);
        // It would be truncated before it is read.
        if leads_to_same_file(&src, &dst).await {
            return Err(CoreError::InvalidPath(format!(
                "Cannot copy '{}' onto itself",
                src.display()
            )));
        }
        tokio::fs::copy(&src, &dst).await?;
        Ok(())
    }

    async fn exec(&self, command: &str) -> CoreResult<CommandOutput> {
        let output = tokio::process::Command::from(self.shell_command(command))
            .output()
            .await?;
        Ok(CommandOutput {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            exit_code: output.status.code(),
        })
    }

    async fn exec_streaming(
        &self,
        command: &str,
        cancel: CancellationToken,
        output: mpsc::Sender<CommandChunk>,
    ) -> CoreResult<CommandOutput> {
        run_local_command(self.shell_command(command), cancel, output).await
    }

    async fn exec_streaming_in(
        &self,
        dir: &str,
        command: &str,
        cancel: CancellationToken,
        output: mpsc::Sender<CommandChunk>,
    ) -> CoreResult<CommandOutput> {
        let dir = strip_extended_prefix(&self.resolve(dir));
        if is_network_path(&dir) {
            // It would run the command in the directory of Windows instead.
            return Err(CoreError::InvalidPath(format!(
                "cmd.exe cannot run commands in the network directory {}",
                dir.display()
            )));
        }
        let meta = tokio::fs::metadata(&dir).await;
        if !meta.is_ok_and(|meta| meta.is_dir()) {
            return Err(CoreError::NotFound(dir.to_string_lossy().into_owned()));
        }
        let mut shell = shell_command_in(&dir, command);
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut shell, CREATE_NO_WINDOW);
        run_local_command(shell, cancel, output).await
    }

    async fn open_read(
        &self,
        path: &str,
        offset: u64,
    ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
        let target = self.resolve(path);
        let mut f = tokio::fs::File::open(&target).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CoreError::NotFound(target.to_string_lossy().into_owned())
            } else {
                CoreError::Io(e)
            }
        })?;
        if offset > 0 {
            f.seek(SeekFrom::Start(offset)).await?;
        }
        Ok(Box::new(f))
    }

    async fn open_write(
        &self,
        path: &str,
        offset: u64,
        truncate: bool,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let target = self.resolve(path);
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).write(true);
        if truncate && offset == 0 {
            opts.truncate(true);
        }
        let mut f = opts.open(&target).await?;
        if offset > 0 {
            f.seek(SeekFrom::Start(offset)).await?;
        }
        Ok(Box::new(f))
    }

    async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
        let p = self.resolve(path);
        tokio::task::spawn_blocking(move || {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&p)?
                .set_modified(mtime)
        })
        .await
        .map_err(|e| CoreError::Io(std::io::Error::other(e)))??;
        Ok(())
    }
}

/// Only on Windows, e.g. `\\server\share`.
fn is_network_path(path: &Path) -> bool {
    match path.components().next() {
        Some(Component::Prefix(prefix)) => {
            matches!(prefix.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..))
        }
        _ => false,
    }
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn shell_command_in(dir: &Path, command: &str) -> std::process::Command {
    #[cfg(windows)]
    let mut shell = {
        use std::os::windows::process::CommandExt;
        let mut shell = std::process::Command::new("cmd");
        // `cmd` removes the outer quotes, but it does not know `\"` inside.
        shell.raw_arg(format!("/S /C \"{command}\""));
        shell
    };
    #[cfg(not(windows))]
    let mut shell = {
        let mut shell = std::process::Command::new("sh");
        shell.args(["-c", command]);
        shell
    };
    shell.current_dir(dir);
    shell
}

/// How long to wait for more output of a command that has ended. A program that it has left running,
/// e.g. by `start`, can hold the output open.
const OUTPUT_GRACE: Duration = Duration::from_secs(2);
/// How long a killed command is given to disappear.
const KILL_LIMIT: Duration = Duration::from_secs(5);

/// A piece of output; `true` for the error output.
type Piece = (bool, Vec<u8>);

/// Runs a local command, e.g. that of `rscp_win_shell::local_shell_command`, without any time limit
/// and passes on what it prints at once, as [`RemoteFileSystem::exec_streaming`] does. It gets no
/// input. Line ends are those of Unix.
///
/// Cancelling kills the command with everything it has started. When the command itself has ended,
/// programs that it has started go on and are not waited for, unless they print something.
pub async fn run_local_command(
    mut command: std::process::Command,
    cancel: CancellationToken,
    output: mpsc::Sender<CommandChunk>,
) -> CoreResult<CommandOutput> {
    if cancel.is_cancelled() {
        return Err(CoreError::Cancelled);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command.spawn()?;
    let tree = ProcessTree::of(&child);

    // Threads of their own: a blocked read must not hold up the end of the async runtime.
    let (pieces_tx, mut pieces) = mpsc::channel(4);
    if let Some(stdout) = child.stdout.take() {
        read_pieces(stdout, false, pieces_tx.clone());
    }
    if let Some(stderr) = child.stderr.take() {
        read_pieces(stderr, true, pieces_tx.clone());
    }
    drop(pieces_tx);
    let mut ended = end_of(child);

    let mut status = None;
    let relayed = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(CoreError::Cancelled),
        relayed = relay_output(&mut pieces, &mut ended, &mut status, &output, &cancel) => relayed,
    };
    if let Err(error) = relayed {
        let _ = tokio::task::spawn_blocking(move || tree.kill()).await;
        if status.is_none() {
            let _ = tokio::time::timeout(KILL_LIMIT, ended).await;
        }
        return Err(error);
    }
    let status = match status {
        Some(status) => status,
        None => tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let _ = tokio::task::spawn_blocking(move || tree.kill()).await;
                return Err(CoreError::Cancelled);
            }
            status = ended => exit_status(status),
        },
    }?;
    Ok(CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: status.code(),
    })
}

/// Runs a local command whose output nobody wants, and waits for its end. The result is its exit
/// code. It gets no input.
///
/// Unlike with [`run_local_command`], nothing connects it with this process, so it goes on
/// undisturbed when this process ends or when nobody waits for it any more. Cancelling kills it
/// with everything it has started.
pub async fn run_detached_command(
    mut command: std::process::Command,
    cancel: CancellationToken,
) -> CoreResult<Option<i32>> {
    if cancel.is_cancelled() {
        return Err(CoreError::Cancelled);
    }
    // Not inherited: this process may have none, or pipes that break when it ends.
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let child = command.spawn()?;
    let tree = ProcessTree::of(&child);
    let mut ended = end_of(child);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            let _ = tokio::task::spawn_blocking(move || tree.kill()).await;
            let _ = tokio::time::timeout(KILL_LIMIT, ended).await;
            Err(CoreError::Cancelled)
        }
        status = &mut ended => Ok(exit_status(status)?.code()),
    }
}

/// Waits on a thread of its own, which does not hold up the end of the program.
fn end_of(mut child: std::process::Child) -> oneshot::Receiver<std::io::Result<ExitStatus>> {
    let (ended_tx, ended) = oneshot::channel();
    std::thread::spawn(move || {
        let _ = ended_tx.send(child.wait());
    });
    ended
}

type Ended = Result<std::io::Result<ExitStatus>, oneshot::error::RecvError>;

fn exit_status(ended: Ended) -> std::io::Result<ExitStatus> {
    ended.unwrap_or_else(|lost| Err(std::io::Error::other(lost)))
}

/// Passes on the output until its end. Notes when the command ends before.
async fn relay_output(
    pieces: &mut mpsc::Receiver<Piece>,
    ended: &mut oneshot::Receiver<std::io::Result<ExitStatus>>,
    status: &mut Option<std::io::Result<ExitStatus>>,
    output: &mpsc::Sender<CommandChunk>,
    cancel: &CancellationToken,
) -> CoreResult<()> {
    let (mut stdout, mut stderr) = (ConsoleText::default(), ConsoleText::default());
    loop {
        let piece = tokio::select! {
            biased;
            piece = pieces.recv() => piece,
            result = &mut *ended, if status.is_none() => {
                *status = Some(exit_status(result));
                continue;
            }
            () = tokio::time::sleep(OUTPUT_GRACE), if status.is_some() => None,
        };
        let chunk = match piece {
            Some((false, data)) => CommandChunk::Stdout(stdout.decode(&data)),
            Some((true, data)) => CommandChunk::Stderr(stderr.decode(&data)),
            None => break,
        };
        send_command_chunk(output, chunk, cancel).await?;
    }
    send_command_chunk(output, CommandChunk::Stdout(stdout.finish()), cancel).await?;
    send_command_chunk(output, CommandChunk::Stderr(stderr.finish()), cancel).await
}

fn read_pieces(
    mut source: impl Read + Send + 'static,
    is_stderr: bool,
    pieces: mpsc::Sender<Piece>,
) {
    std::thread::spawn(move || {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            match source.read(&mut buffer) {
                Ok(0) => break,
                // Also when nobody wants it: a program that goes on must not lose its output.
                Ok(length) => {
                    let _ = pieces.blocking_send((is_stderr, buffer[..length].to_vec()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    });
}

/// Output of a console program that comes in pieces, with the line ends of Unix.
#[derive(Debug, Default)]
struct ConsoleText {
    decoder: PiecewiseUtf8,
    /// The last piece ended between CR and what follows.
    cr: bool,
}

impl ConsoleText {
    fn decode(&mut self, piece: &[u8]) -> String {
        let text = self.decoder.decode(piece);
        self.convert(text)
    }

    fn finish(&mut self) -> String {
        let rest = self.decoder.finish();
        let mut text = self.convert(rest);
        if std::mem::take(&mut self.cr) {
            text.push('\r');
        }
        text
    }

    fn convert(&mut self, mut text: String) -> String {
        if std::mem::take(&mut self.cr) {
            text.insert(0, '\r');
        }
        if text.ends_with('\r') {
            text.pop();
            self.cr = true;
        }
        text.replace("\r\n", "\n")
    }
}

/// A command and everything it has started.
struct ProcessTree {
    pid: u32,
    /// Contains also programs whose parents have ended. They are not killed when it is closed.
    #[cfg(windows)]
    job: Option<std::os::windows::io::OwnedHandle>,
}

impl ProcessTree {
    fn of(child: &std::process::Child) -> Self {
        Self {
            pid: child.id(),
            #[cfg(windows)]
            job: job::containing(child),
        }
    }

    #[cfg(windows)]
    fn kill(&self) {
        use std::os::windows::process::CommandExt;
        if !self.job.as_ref().is_some_and(job::terminate) {
            let _ = std::process::Command::new("taskkill")
                .args(["/F", "/T", "/PID", &self.pid.to_string()])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }

    #[cfg(not(windows))]
    fn kill(&self) {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", self.pid)])
            .output();
    }
}

/// Job objects. The workspace does not enable this part of windows-sys.
#[cfg(windows)]
mod job {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> RawHandle;
        fn AssignProcessToJobObject(job: RawHandle, process: RawHandle) -> i32;
        fn TerminateJobObject(job: RawHandle, exit_code: u32) -> i32;
    }

    /// A new job with a process that has just been started, so that it has no children yet.
    pub(super) fn containing(child: &std::process::Child) -> Option<OwnedHandle> {
        // SAFETY: Both pointers may be null. The new handle belongs to nobody else.
        let job = unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return None;
            }
            OwnedHandle::from_raw_handle(handle)
        };
        // SAFETY: Both handles are open.
        let added = unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) };
        (added != 0).then_some(job)
    }

    pub(super) fn terminate(job: &OwnedHandle) -> bool {
        // SAFETY: The handle is open.
        unsafe { TerminateJobObject(job.as_raw_handle(), 1) != 0 }
    }
}

/// Whether two existing paths mean the same item of a directory. Their names can differ in case
/// when the file system ignores it.
async fn is_same_item(a: &Path, b: &Path) -> std::io::Result<bool> {
    let (Some(name_a), Some(name_b)) = (a.file_name(), b.file_name()) else {
        return Ok(false);
    };
    let (text_a, text_b) = (name_a.to_string_lossy(), name_b.to_string_lossy());
    if name_a != name_b && !safe_rename::are_alike(&text_a, &text_b) {
        return Ok(false);
    }
    let parent = |path: &Path| path.parent().map(Path::to_path_buf).unwrap_or_default();
    let dir = tokio::fs::canonicalize(parent(a)).await?;
    if dir != tokio::fs::canonicalize(parent(b)).await? {
        return Ok(false);
    }
    if name_a == name_b {
        return Ok(true);
    }
    // Also on Windows, a directory can be set to tell the case apart. Then both names are listed.
    let (mut has_a, mut has_b) = (false, false);
    let mut items = tokio::fs::read_dir(dir).await?;
    while let Some(item) = items.next_entry().await? {
        has_a |= item.file_name() == name_a;
        has_b |= item.file_name() == name_b;
    }
    Ok(!(has_a && has_b))
}

/// Replaces `dst`, which is not a directory. Where the system refuses that, such as for a link to
/// a directory on Windows, `dst` is moved aside, so that it survives a failure.
async fn replace_local(src: &Path, dst: &Path) -> CoreResult<()> {
    let Err(refused) = tokio::fs::rename(src, dst).await else {
        return Ok(());
    };
    let name = dst.file_name().unwrap_or_default().to_string_lossy();
    let aside = dst.with_file_name(safe_rename::temporary_name(&name));
    if let Err(error) = tokio::fs::rename(dst, &aside).await {
        // That the target exists was known before.
        let known = refused.kind() == std::io::ErrorKind::AlreadyExists;
        return Err(CoreError::Io(if known { error } else { refused }));
    }
    if let Err(error) = tokio::fs::rename(src, dst).await {
        return Err(match tokio::fs::rename(&aside, dst).await {
            Ok(()) => CoreError::Io(error),
            Err(_) => safe_rename::left_aside(error, &dst.display(), &aside.display()),
        });
    }
    // On Windows, a link to a directory is deleted as a directory.
    if tokio::fs::remove_file(&aside).await.is_err() {
        if let Err(e) = tokio::fs::remove_dir(&aside).await {
            tracing::warn!(path = %aside.display(), error = %e, "Cannot delete the replaced file");
        }
    }
    Ok(())
}

/// Whether two paths lead to the same contents, be it by links. On Windows, hard links are not
/// recognized.
pub(crate) async fn leads_to_same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (tokio::fs::metadata(a).await, tokio::fs::metadata(b).await) {
            (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    match (tokio::fs::canonicalize(a).await, tokio::fs::canonicalize(b).await) {
        (Ok(a), Ok(b)) => a == b,
        (Err(_), Err(_)) => {
            // Some virtual drives do not support it.
            let text = |path: &Path| {
                let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
                strip_extended_prefix(&path).to_string_lossy().to_lowercase()
            };
            text(a) == text(b)
        }
        _ => false,
    }
}

/// Whether `path`, which does not have to exist yet, is the directory `dir` or something in it.
pub(crate) async fn is_within(path: &Path, dir: &Path) -> bool {
    let mut real = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    for existing in real.ancestors() {
        if let Ok(found) = tokio::fs::canonicalize(existing).await {
            real = found;
            break;
        }
    }
    for outer in real.ancestors() {
        if leads_to_same_file(outer, dir).await {
            return true;
        }
    }
    false
}

/// Renaming for the protocol crates that never loses a file: servers disagree about what happens to
/// an existing target, and one that ignores the case finds the renamed file itself there.
/// All paths are absolute and normalized remote paths.
pub mod safe_rename {
    use crate::error::{CoreError, CoreResult};
    use crate::model::EntryKind;
    use crate::transfer::FILEPART_SUFFIX;
    use async_trait::async_trait;
    use std::collections::hash_map::RandomState;
    use std::collections::BTreeSet;
    use std::fmt::Display;
    use std::hash::{BuildHasher, Hasher};

    /// Operations of a protocol from which a rename is composed.
    #[async_trait]
    pub trait RenameSteps: Send {
        /// `relocate` to an existing target is known to do nothing and return `AlreadyExists`,
        /// unless it was asked to replace it.
        const REFUSES_EXISTING: bool = false;

        /// Kind of the item itself, not of what a link leads to. `None` only if it certainly does
        /// not exist; a failed lookup is an error.
        async fn lookup(&mut self, path: &str) -> CoreResult<Option<EntryKind>>;

        async fn list_names(&mut self, dir: &str) -> CoreResult<Vec<String>>;

        /// The rename of the protocol. With `replace`, the target can be an existing file, which
        /// may be replaced if the protocol does it in one step. It must never be deleted first.
        async fn relocate(&mut self, from: &str, to: &str, replace: bool) -> CoreResult<()>;

        async fn delete(&mut self, path: &str) -> CoreResult<()>;
    }

    /// What there is at the target of a rename.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Target {
        Free,
        /// The renamed file itself, on a server that ignores the case.
        Source,
        /// A file that may be replaced.
        File,
    }

    /// Looks what a rename would meet. Anything that must not be replaced is `AlreadyExists`,
    /// directories even with `overwrite`.
    pub async fn find_target<S: RenameSteps>(
        steps: &mut S,
        from: &str,
        to: &str,
        overwrite: bool,
    ) -> CoreResult<Target> {
        let Some(kind) = steps.lookup(to).await? else {
            return Ok(Target::Free);
        };
        if are_alike(from, to) && is_one_file(steps, from, to).await? {
            return Ok(Target::Source);
        }
        if !overwrite || kind == EntryKind::Directory {
            return Err(CoreError::AlreadyExists(to.to_string()));
        }
        Ok(Target::File)
    }

    /// `RemoteFileSystem::rename` for protocols whose own rename does not keep its contract.
    pub async fn rename_in_steps<S: RenameSteps>(
        steps: &mut S,
        from: &str,
        to: &str,
        overwrite: bool,
    ) -> CoreResult<()> {
        if from == to {
            return Ok(());
        }
        if S::REFUSES_EXISTING && !overwrite {
            match steps.relocate(from, to, false).await {
                Err(CoreError::AlreadyExists(_)) => {}
                result => return result,
            }
        }
        // The end of an upload is by far the most frequent rename. A file replaces a file there, so
        // that nothing has to be looked up in advance.
        let finishes_upload = from.strip_suffix(FILEPART_SUFFIX) == Some(to);
        if !(overwrite && finishes_upload) {
            match find_target(steps, from, to, overwrite).await? {
                Target::Free => return steps.relocate(from, to, false).await,
                Target::Source => return change_case(steps, from, to).await,
                Target::File => {}
            }
        }

        let refused = match steps.relocate(from, to, true).await {
            Ok(()) => return Ok(()),
            Err(e @ CoreError::ConnectionLost(_)) => return Err(e),
            Err(e) => e,
        };
        if steps.lookup(from).await?.is_none() {
            return Err(CoreError::NotFound(from.to_string()));
        }
        match steps.lookup(to).await? {
            None => return Err(refused),
            Some(EntryKind::Directory) => return Err(CoreError::AlreadyExists(to.to_string())),
            Some(_) => {}
        }

        let aside = path_aside(to);
        match steps.relocate(to, &aside, false).await {
            Ok(()) => {}
            // The server may have done it nevertheless.
            Err(e @ CoreError::ConnectionLost(_)) => return Err(left_aside(e, &to, &aside)),
            // That the target exists was known before.
            Err(e) if matches!(refused, CoreError::AlreadyExists(_)) => return Err(e),
            Err(_) => return Err(refused),
        }
        if let Err(e) = steps.relocate(from, to, false).await {
            return Err(move_back(steps, &aside, to, e).await);
        }
        if let Err(e) = steps.delete(&aside).await {
            tracing::warn!(path = %aside, error = %e, "Cannot delete the replaced file");
        }
        Ok(())
    }

    /// Changes the case of a name on a server that ignores it. Goes through another name, because
    /// some servers, such as OpenSSH for Windows, delete the target of a rename first, which would
    /// be the file itself.
    pub async fn change_case<S: RenameSteps>(
        steps: &mut S,
        from: &str,
        to: &str,
    ) -> CoreResult<()> {
        let aside = path_aside(to);
        match steps.relocate(from, &aside, false).await {
            Ok(()) => {}
            Err(e @ CoreError::ConnectionLost(_)) => return Err(left_aside(e, &from, &aside)),
            Err(e) => return Err(e),
        }
        match steps.relocate(&aside, to, false).await {
            Ok(()) => Ok(()),
            Err(e) => Err(move_back(steps, &aside, from, e).await),
        }
    }

    /// Rejects a copy whose target is the source itself, which would be truncated.
    pub async fn refuse_copy_onto_itself<S: RenameSteps>(
        steps: &mut S,
        from: &str,
        to: &str,
    ) -> CoreResult<()> {
        let same = from == to
            || (are_alike(from, to)
                && steps.lookup(to).await?.is_some()
                && is_one_file(steps, from, to).await?);
        if same {
            return Err(CoreError::InvalidPath(format!("Cannot copy '{from}' onto itself")));
        }
        Ok(())
    }

    /// Returns a file to its name after a failed rename. The result is the error to report.
    async fn move_back<S: RenameSteps>(
        steps: &mut S,
        aside: &str,
        path: &str,
        error: CoreError,
    ) -> CoreError {
        // If the rename was done in spite of the error, the new file must not be replaced now.
        let is_free = matches!(steps.lookup(path).await, Ok(None));
        if is_free && steps.relocate(aside, path, false).await.is_ok() {
            return error;
        }
        left_aside(error, &path, &aside)
    }

    /// Not `ConnectionLost`, which would be answered by a silent retry instead of a message.
    pub(super) fn left_aside(
        error: impl Display,
        path: &impl Display,
        aside: &impl Display,
    ) -> CoreError {
        CoreError::Protocol(format!(
            "{error}. Look for the previous content of '{path}' in '{aside}'"
        ))
    }

    fn path_aside(path: &str) -> String {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        format!("{dir}/{}", temporary_name(name))
    }

    /// Name for a file that has to make way, which no other file has.
    pub(super) fn temporary_name(name: &str) -> String {
        // File systems usually allow 255 bytes.
        let start: String = name
            .char_indices()
            .take_while(|(index, _)| *index < 200)
            .map(|(_, c)| c)
            .collect();
        let random = RandomState::new().build_hasher().finish();
        format!("{start}.{random:016x}.rscpold")
    }

    /// Whether a server could take different paths for the same: Windows ignores the case, as well
    /// as dots and spaces at the end of a name.
    pub(super) fn are_alike(a: &str, b: &str) -> bool {
        let trim = |path: &str| {
            let names = path.split('/').map(|name| name.trim_end_matches(['.', ' ']));
            names.collect::<Vec<_>>().join("/")
        };
        let (x, y) = (trim(a), trim(b));
        // Some letters are equal only in lower case, others only in upper case.
        a != b && (x.to_lowercase() == y.to_lowercase() || x.to_uppercase() == y.to_uppercase())
    }

    /// Whether two paths that are alike are one file, provided that `b` was found. A server that
    /// ignores the difference lists a single name where the paths differ.
    async fn is_one_file<S: RenameSteps>(steps: &mut S, a: &str, b: &str) -> CoreResult<bool> {
        let mut dir = String::new();
        for (name_a, name_b) in a.split('/').zip(b.split('/')) {
            if name_a != name_b {
                let names = steps.list_names(if dir.is_empty() { "/" } else { &dir }).await?;
                let variants: BTreeSet<&str> = names
                    .iter()
                    .map(String::as_str)
                    .filter(|name| *name == name_a || are_alike(name, name_a))
                    .collect();
                if variants.contains(name_a) && variants.contains(name_b) {
                    return Ok(false);
                }
                if variants.len() != 1 {
                    // It cannot be told which of the files was found.
                    return Err(CoreError::AlreadyExists(b.to_string()));
                }
            }
            if !name_a.is_empty() {
                dir = format!("{dir}/{name_a}");
            }
        }
        Ok(true)
    }
}

/// Creates a link to a directory; on Windows a junction, which does not need any privileges.
#[cfg(test)]
pub(crate) fn link_dir(target: &Path, link: &Path) {
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([link, target])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_windows_names() {
        assert_eq!(sanitize_windows_filename("normal.txt"), "normal.txt");
        assert_eq!(sanitize_windows_filename("a:b*c?.txt"), "a_b_c_.txt");
        assert_eq!(sanitize_windows_filename("CON"), "_CON");
        assert_eq!(sanitize_windows_filename("nul.txt"), "_nul.txt");
        assert_eq!(sanitize_windows_filename("trailing. "), "trailing");
    }

    #[tokio::test]
    async fn local_fs_crud() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        fs.mkdir("sub").await.unwrap();
        {
            use tokio::io::AsyncWriteExt;
            let mut w = fs.open_write("sub/test.txt", 0, true).await.unwrap();
            w.write_all(b"rustscp").await.unwrap();
            w.flush().await.unwrap();
        }
        let entries = fs.list_dir("sub").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "test.txt");
        assert_eq!(entries[0].size, 7);

        fs.rename("sub/test.txt", "sub/renamed.txt", true)
            .await
            .unwrap();
        assert!(fs.stat("sub/renamed.txt").await.is_ok());
        fs.remove_dir("sub", true).await.unwrap();
        assert!(fs.stat("sub").await.is_err());
    }

    #[test]
    fn extended_path_handles_unc_and_strip() {
        #[cfg(windows)]
        {
            let long_seg = "a".repeat(260);
            let unc = PathBuf::from(format!(r"\\server\share\{long_seg}"));
            let ext = to_extended_path(&unc);
            assert_eq!(
                ext.to_string_lossy(),
                format!(r"\\?\UNC\server\share\{long_seg}")
            );
            assert_eq!(strip_extended_prefix(&ext), unc);

            let drive = PathBuf::from(format!(r"C:\dir\{long_seg}"));
            let ext_drive = to_extended_path(&drive);
            assert_eq!(
                ext_drive.to_string_lossy(),
                format!(r"\\?\C:\dir\{long_seg}")
            );
            assert_eq!(strip_extended_prefix(&ext_drive), drive);
        }
    }

    #[tokio::test]
    async fn rename_safety_missing_src_and_case_only() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        std::fs::write(dir.path().join("keep.txt"), b"important").unwrap();

        // Missing source must NOT delete existing destination even with overwrite = true
        let err = fs.rename("missing.txt", "keep.txt", true).await;
        assert!(matches!(err, Err(CoreError::NotFound(_))));
        assert_eq!(std::fs::read(dir.path().join("keep.txt")).unwrap(), b"important");

        // Self-rename is a safe no-op
        fs.rename("keep.txt", "keep.txt", true).await.unwrap();
        assert_eq!(std::fs::read(dir.path().join("keep.txt")).unwrap(), b"important");

        // Case-only rename on Windows must not delete the file
        #[cfg(windows)]
        {
            fs.rename("keep.txt", "Keep.txt", true).await.unwrap();
            assert_eq!(std::fs::read(dir.path().join("Keep.txt")).unwrap(), b"important");
        }
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|item| item.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn rename_replaces_a_file_only_on_request_and_never_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        std::fs::write(dir.path().join("a"), b"new").unwrap();
        std::fs::write(dir.path().join("b"), b"old").unwrap();
        std::fs::create_dir(dir.path().join("empty")).unwrap();
        std::fs::create_dir(dir.path().join("other")).unwrap();

        let refused = fs.rename("a", "b", false).await;
        assert!(matches!(refused, Err(CoreError::AlreadyExists(_))), "{refused:?}");
        for from in ["a", "other"] {
            let refused = fs.rename(from, "empty", true).await;
            assert!(matches!(refused, Err(CoreError::AlreadyExists(_))), "{refused:?}");
        }
        assert_eq!(names_in(dir.path()), ["a", "b", "empty", "other"]);
        assert_eq!(std::fs::read(dir.path().join("b")).unwrap(), b"old");

        fs.rename("a", "b", true).await.unwrap();
        assert_eq!(names_in(dir.path()), ["b", "empty", "other"]);
        assert_eq!(std::fs::read(dir.path().join("b")).unwrap(), b"new");
    }

    #[tokio::test]
    async fn case_of_letters_outside_ascii_can_be_changed() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        std::fs::write(dir.path().join("b\u{e1}o c\u{e1}o.txt"), b"important").unwrap();
        fs.rename("b\u{e1}o c\u{e1}o.txt", "B\u{c1}O C\u{c1}O.txt", false).await.unwrap();
        assert_eq!(names_in(dir.path()), ["B\u{c1}O C\u{c1}O.txt"]);
        fs.rename("B\u{c1}O C\u{c1}O.txt", "B\u{e1}o c\u{e1}o.txt", true).await.unwrap();
        assert_eq!(names_in(dir.path()), ["B\u{e1}o c\u{e1}o.txt"]);
        let content = std::fs::read(dir.path().join("B\u{e1}o c\u{e1}o.txt")).unwrap();
        assert_eq!(content, b"important");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn target_survives_when_the_source_cannot_be_renamed() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        std::fs::write(dir.path().join("locked"), b"new").unwrap();
        std::fs::write(dir.path().join("target"), b"old").unwrap();
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.path().join("locked"))
            .unwrap();
        assert!(fs.rename("locked", "target", true).await.is_err());
        drop(lock);
        // A security program can leave a copy of the renamed file there for a moment.
        let mut names = names_in(dir.path());
        names.retain(|name| !name.ends_with(".tmp"));
        assert_eq!(names, ["locked", "target"]);
        assert_eq!(std::fs::read(dir.path().join("target")).unwrap(), b"old");
    }

    /// Server that refuses to replace a file, and to rename it.
    struct Refusing {
        replacing: fn(String) -> CoreError,
        relocated: Vec<String>,
    }

    #[async_trait]
    impl safe_rename::RenameSteps for Refusing {
        async fn lookup(&mut self, _path: &str) -> CoreResult<Option<EntryKind>> {
            Ok(Some(EntryKind::File))
        }
        async fn list_names(&mut self, _dir: &str) -> CoreResult<Vec<String>> {
            Ok(Vec::new())
        }
        async fn relocate(&mut self, from: &str, _to: &str, replace: bool) -> CoreResult<()> {
            self.relocated.push(from.to_string());
            if replace {
                Err((self.replacing)("target".into()))
            } else {
                Err(CoreError::PermissionDenied("directory is read-only".into()))
            }
        }
        async fn delete(&mut self, path: &str) -> CoreResult<()> {
            panic!("{path} was deleted");
        }
    }

    #[tokio::test]
    async fn refused_rename_tells_the_reason_and_not_only_that_the_target_exists() {
        for (replacing, expected) in [
            (CoreError::AlreadyExists as fn(String) -> CoreError, "read-only"),
            (CoreError::Protocol, "target"),
        ] {
            let mut server = Refusing {
                replacing,
                relocated: Vec::new(),
            };
            let error = safe_rename::rename_in_steps(&mut server, "/new", "/old", true)
                .await
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(server.relocated, ["/new", "/old"]);
        }
    }

    #[tokio::test]
    async fn copying_a_file_onto_itself_keeps_its_content() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        std::fs::write(dir.path().join("a"), b"content").unwrap();
        std::fs::hard_link(dir.path().join("a"), dir.path().join("hard")).unwrap();
        let alias = if cfg!(windows) { "A" } else { "hard" };
        for to in ["a", "./a", alias] {
            assert!(fs.copy_remote("a", to).await.is_err(), "{to}");
            assert_eq!(std::fs::read(dir.path().join("a")).unwrap(), b"content");
        }
        fs.copy_remote("a", "copy").await.unwrap();
        assert_eq!(std::fs::read(dir.path().join("copy")).unwrap(), b"content");
    }

    #[tokio::test]
    async fn path_inside_a_directory_is_recognized_before_it_exists() {
        let dir = tempfile::tempdir().unwrap();
        let (src, link) = (dir.path().join("src"), dir.path().join("link"));
        std::fs::create_dir_all(src.join("sub")).unwrap();
        link_dir(&src.join("sub"), &link);
        for inside in [src.clone(), src.join("sub/new/src"), src.join("new"), link.join("new")] {
            assert!(is_within(&inside, &src).await, "{}", inside.display());
        }
        for outside in ["src2", "other/src", "sub"] {
            assert!(!is_within(&dir.path().join(outside), &src).await, "{outside}");
        }
        assert!(!is_within(dir.path(), &src).await);
        if cfg!(windows) {
            assert!(is_within(&dir.path().join("SRC").join("new"), &src).await);
        }
    }

    #[test]
    fn variables_in_paths_are_expanded() {
        let path = |text: &str| expand_local_path(Path::new(text)).to_string_lossy().into_owned();
        assert_eq!(path("100%/%no such variable%/key"), "100%/%no such variable%/key");
        let expanded = path("%PATH%/key");
        if cfg!(windows) {
            assert_eq!(expanded, format!("{}/key", std::env::var("PATH").unwrap()));
        } else {
            assert_eq!(expanded, "%PATH%/key");
        }
    }

    #[tokio::test]
    async fn local_exec_strips_extended_prefix_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        let out = fs.exec("echo ok").await.unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(out.stdout.to_lowercase().contains("ok"));
    }

    async fn soon<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(60), future)
            .await
            .expect("in time")
    }

    /// Output until it ends with `end`, or all of it.
    async fn printed_until(output: &mut mpsc::Receiver<CommandChunk>, end: &str) -> String {
        let mut text = String::new();
        while end.is_empty() || !text.ends_with(end) {
            match output.recv().await {
                Some(CommandChunk::Stdout(part) | CommandChunk::Stderr(part)) => text += &part,
                None => break,
            }
        }
        text
    }

    /// Prints "first" and, once the file `go` exists, "second"; exit code 3.
    fn two_steps() -> &'static str {
        if cfg!(windows) {
            "echo first& (for /L %i in (1,1,100) do @if exist go (echo second& exit 3) else ping -n 2 127.0.0.1 >nul)"
        } else {
            "echo first; while [ ! -e go ]; do sleep 0.1; done; echo second; exit 3"
        }
    }

    #[tokio::test]
    async fn local_output_arrives_before_the_command_ends() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        let (tx, mut output) = mpsc::channel(4);
        let test = async {
            assert_eq!(printed_until(&mut output, "\n").await, "first\n");
            std::fs::write(dir.path().join("go"), b"").unwrap();
            assert_eq!(printed_until(&mut output, "").await, "second\n");
        };
        let run = fs.exec_streaming(two_steps(), CancellationToken::new(), tx);
        let (result, ()) = soon(async { tokio::join!(run, test) }).await;
        let result = result.unwrap();
        assert_eq!((result.stdout.as_str(), result.exit_code), ("", Some(3)));
    }

    #[tokio::test]
    async fn local_command_goes_on_without_a_receiver() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        let (tx, output) = mpsc::channel(1);
        drop(output);
        std::fs::write(dir.path().join("go"), b"").unwrap();
        let result = soon(fs.exec_streaming(two_steps(), CancellationToken::new(), tx)).await;
        assert_eq!(result.unwrap().exit_code, Some(3));
        let (tx, mut output) = mpsc::channel(4);
        let command = "echo problem>&2";
        soon(fs.exec_streaming(command, CancellationToken::new(), tx)).await.unwrap();
        let first = output.recv().await;
        assert!(matches!(first, Some(CommandChunk::Stderr(_))), "{first:?}");
    }

    #[tokio::test]
    async fn cancelling_a_local_command_kills_what_it_has_started() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        // The program keeps the file open as long as it runs.
        let command = if cfg!(windows) {
            "echo first& cmd /C ping -n 120 127.0.0.1 ^>held& echo x>after"
        } else {
            "echo first; sh -c 'sleep 120 >held'; echo x>after"
        };
        let held = dir.path().join("held");
        let (tx, mut output) = mpsc::channel(4);
        let cancel = CancellationToken::new();
        let test = async {
            assert!(output.recv().await.is_some());
            while !held.exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            cancel.cancel();
        };
        let run = fs.exec_streaming(command, cancel.clone(), tx);
        let (result, ()) = soon(async { tokio::join!(run, test) }).await;
        assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
        soon(async {
            while std::fs::remove_file(&held).is_err() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(!dir.path().join("after").exists());

        let (tx, _output) = mpsc::channel(4);
        let result = fs.exec_streaming("echo x>after", cancel, tx).await;
        assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
        assert!(!dir.path().join("after").exists());
    }

    #[tokio::test]
    async fn local_command_runs_in_the_given_directory() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub dir");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("a b.txt"), "content").unwrap();
        let fs = LocalFileSystem::new(dir.path());
        let command = if cfg!(windows) { "type \"a b.txt\"" } else { "cat \"a b.txt\"" };
        for path in ["sub dir".to_string(), sub.to_string_lossy().into_owned()] {
            let (tx, mut output) = mpsc::channel(4);
            let run = fs.exec_streaming_in(&path, command, CancellationToken::new(), tx);
            assert_eq!(soon(run).await.unwrap().exit_code, Some(0), "{path}");
            assert_eq!(printed_until(&mut output, "").await, "content");
        }

        // Nothing is run in another directory instead.
        let mut refused = vec!["missing", "sub dir/a b.txt"];
        if cfg!(windows) {
            refused.extend([r"\\server.invalid\share", "//server.invalid/share"]);
        }
        for path in refused {
            let (tx, _output) = mpsc::channel(4);
            let run = fs.exec_streaming_in(path, "echo x>made", CancellationToken::new(), tx);
            let result = soon(run).await;
            assert!(
                matches!(result, Err(CoreError::NotFound(_) | CoreError::InvalidPath(_))),
                "{path}: {result:?}"
            );
        }
        assert!(!dir.path().join("made").exists() && !sub.join("made").exists());
    }

    #[tokio::test]
    async fn detached_command_runs_to_its_end() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        let exists = |name: &str| dir.path().join(name).exists();
        // Prints more than a pipe takes.
        let command = if cfg!(windows) {
            "(for /L %i in (1,1,7000) do @echo line %i)& echo x>printed& exit 3"
        } else {
            "for i in $(seq 7000); do echo line $i; done; echo x>printed; exit 3"
        };
        let run = run_detached_command(fs.shell_command(command), CancellationToken::new());
        assert_eq!(soon(run).await.unwrap(), Some(3));
        assert!(exists("printed"));

        // It goes on when nobody waits for it any more.
        let command = if cfg!(windows) {
            "(for /L %i in (1,1,90) do @if not exist go ping -n 2 127.0.0.1)& echo x>gone"
        } else {
            "for i in $(seq 900); do [ -e go ] || { echo wait; sleep 0.1; }; done; echo x>gone"
        };
        let run = run_detached_command(fs.shell_command(command), CancellationToken::new());
        assert!(tokio::time::timeout(Duration::from_millis(300), run).await.is_err());
        assert!(!exists("gone"));
        std::fs::write(dir.path().join("go"), b"").unwrap();
        soon(async {
            while !exists("gone") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }

    #[tokio::test]
    async fn cancelling_a_detached_command_kills_what_it_has_started() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        // The program keeps the file open as long as it runs.
        let command = if cfg!(windows) {
            "cmd /C ping -n 120 127.0.0.1 ^>held& echo x>after"
        } else {
            "sh -c 'sleep 120 >held'; echo x>after"
        };
        let held = dir.path().join("held");
        let cancel = CancellationToken::new();
        let started = async {
            while !held.exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            cancel.cancel();
        };
        let run = run_detached_command(fs.shell_command(command), cancel.clone());
        let (result, ()) = soon(async { tokio::join!(run, started) }).await;
        assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
        soon(async {
            while std::fs::remove_file(&held).is_err() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(!dir.path().join("after").exists());

        let result = run_detached_command(fs.shell_command("echo x>after"), cancel).await;
        assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
        assert!(!dir.path().join("after").exists());
    }

    /// A program that goes on, as an editor would.
    #[tokio::test]
    async fn program_left_running_is_not_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        // It ends when the file `go` exists, and makes `gone`.
        let command = if cfg!(windows) {
            let program = "@for /L %%i in (1,1,90) do @if not exist go ping -n 2 127.0.0.1 >nul\r\n\
                           @echo x>gone\r\n";
            std::fs::write(dir.path().join("editor.cmd"), program).unwrap();
            "echo first& start /b cmd /C .\\editor.cmd"
        } else {
            "echo first; (for i in $(seq 900); do [ -e go ] || sleep 0.1; done; echo x>gone) &"
        };
        let (tx, mut output) = mpsc::channel(4);
        let run = fs.exec_streaming(command, CancellationToken::new(), tx);
        assert_eq!(soon(run).await.unwrap().exit_code, Some(0));
        assert_eq!(printed_until(&mut output, "").await, "first\n");
        assert!(!dir.path().join("gone").exists());
        // It has not been killed either.
        std::fs::write(dir.path().join("go"), b"").unwrap();
        soon(async {
            while !dir.path().join("gone").exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }

    #[test]
    fn line_ends_of_console_programs_are_converted() {
        let data = "một\r\nhai\r\n\r\n50%\r100%\r".as_bytes();
        for size in 1..=data.len() {
            let mut text = ConsoleText::default();
            let mut all: String = data.chunks(size).map(|piece| text.decode(piece)).collect();
            all.push_str(&text.finish());
            assert_eq!(all, "một\nhai\n\n50%\r100%\r", "{size}");
        }
    }

    #[test]
    fn link_trail_stops_at_loops() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        link_dir(&b, &a.join("to_b"));
        link_dir(&a, &b.join("to_a"));
        link_dir(dir.path(), &a.join("up"));

        let top = LinkTrail::default();
        assert!(top.follow(&a, &a.join("up")).is_none());
        let in_b = top.follow(&a, &a.join("to_b")).unwrap();
        assert!(in_b.follow(&a.join("to_b"), &a.join("to_b/to_a")).is_none());
        assert!(top.follow(&a, &a.join("missing")).is_none());
    }
}
