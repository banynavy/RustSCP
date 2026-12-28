use crate::checksum::compute_stream_checksum;
use crate::custom_cmd::posix_shell_quote;
use crate::error::{CoreError, CoreResult};
use crate::model::{
    normalize_remote_path, ChecksumAlg, CommandOutput, FsCapabilities, Protocol, RemoteEntry,
    SessionConfig,
};
use async_trait::async_trait;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// A piece of what a running command prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandChunk {
    Stdout(String),
    Stderr(String),
}

/// Makes text of UTF-8 that comes in pieces, which can end inside a character. What is not UTF-8 is
/// replaced as by `String::from_utf8_lossy`.
#[derive(Debug, Default)]
pub struct PiecewiseUtf8 {
    /// Beginning of a character.
    rest: Vec<u8>,
}

impl PiecewiseUtf8 {
    pub fn decode(&mut self, piece: &[u8]) -> String {
        let mut data = std::mem::take(&mut self.rest);
        data.extend_from_slice(piece);
        let is_incomplete = |start: &usize| {
            std::str::from_utf8(&data[*start..]).is_err_and(|e| e.error_len().is_none())
        };
        let last_starts = data.len().saturating_sub(3)..data.len();
        let end = last_starts
            .filter(|start| data[*start] >= 0xC0)
            .find(is_incomplete)
            .unwrap_or(data.len());
        self.rest = data.split_off(end);
        String::from_utf8_lossy(&data).into_owned()
    }

    /// What is left at the end of the output.
    pub fn finish(&mut self) -> String {
        String::from_utf8_lossy(&std::mem::take(&mut self.rest)).into_owned()
    }
}

/// Hands over a piece of output. Waits for a receiver that is behind, but does not mind that there
/// is none any more. Fails only when it is cancelled.
pub async fn send_command_chunk(
    output: &mpsc::Sender<CommandChunk>,
    chunk: CommandChunk,
    cancel: &CancellationToken,
) -> CoreResult<()> {
    let (CommandChunk::Stdout(text) | CommandChunk::Stderr(text)) = &chunk;
    if text.is_empty() {
        return Ok(());
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(CoreError::Cancelled),
        _ = output.send(chunk) => Ok(()),
    }
}

/// How a file is transferred again after its connection was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RepeatPolicy {
    #[default]
    Never,
    /// This many times without any progress.
    Times(usize),
    /// As long as there was some progress within this time.
    Within(Duration),
    /// Not over this session, because the server has too many of them. Another one can go on.
    Elsewhere,
}

/// What is left on a file system for new files of this account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeSpace {
    pub bytes: u64,
    /// How many files can be created. `None` when there is no limit, or it is not known.
    pub files: Option<u64>,
}

/// Text for [`RemoteFileSystem::server_identity`], from what a session is opened with. There are no
/// secrets in it.
pub fn server_identity(config: &SessionConfig) -> String {
    let protocol = config.protocol;
    let port = if config.port == 0 { protocol.default_port() } else { config.port };
    let host = config.host.trim().to_lowercase();
    let mut identity = format!("{protocol:?}\n{host}\n{port}\n{}", config.username);
    let mut add = |part: &str| {
        identity.push('\n');
        identity.push_str(part);
    };
    // The same address can be another server there.
    if let Some(tunnel) = config.ssh_tunnel.as_ref().filter(|t| t.enabled) {
        add(&format!("{}:{}", tunnel.host.trim().to_lowercase(), tunnel.port));
    }
    // What the paths are relative to.
    match protocol {
        Protocol::WebDav | Protocol::WebDavs => {
            let base = config.webdav_base_path.as_deref().unwrap_or_default();
            add(&normalize_remote_path(base.trim()));
        }
        Protocol::S3 => {
            // A URL may contain a password before `@`.
            let endpoint = config.s3_endpoint.as_deref().unwrap_or_default();
            add(endpoint.rsplit('@').next().unwrap_or_default());
            add(config.s3_bucket.as_deref().unwrap_or_default());
        }
        _ => {}
    }
    identity
}

#[async_trait]
pub trait RemoteFileSystem: Send + Sync {
    fn protocol(&self) -> Protocol;
    fn capabilities(&self) -> FsCapabilities;

    /// Tells servers and accounts apart, see [`server_identity`]. It stays the same when the
    /// connection is restored, and contains no secrets. Empty when it is not known. Has to be
    /// passed on by wrappers.
    fn server_identity(&self) -> String {
        String::new()
    }

    /// Whether a transfer interrupted by a lost connection is worth repeating, because the next
    /// operation restores the connection. It can change, e.g. when the session is closed. Has to be
    /// passed on by wrappers.
    fn repeat_policy(&self) -> RepeatPolicy {
        RepeatPolicy::Never
    }

    /// Opens another session with the same server and account, if one connection cannot do two
    /// things at once, as with FTP. `None` when it is not needed. The user is not asked anything.
    /// Once it is lost, it does not wait for a server that has too many sessions, see
    /// [`RepeatPolicy::Elsewhere`].
    async fn open_separate(&self) -> CoreResult<Option<Arc<dyn RemoteFileSystem>>> {
        Ok(None)
    }

    async fn pwd(&self) -> CoreResult<String>;
    async fn cd(&self, path: &str) -> CoreResult<String>;
    /// Where a session is that was opened without a directory. `None` if that is not known. Has to
    /// be passed on by wrappers.
    async fn home_dir(&self) -> CoreResult<Option<String>> {
        Ok(None)
    }
    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>>;
    async fn stat(&self, path: &str) -> CoreResult<RemoteEntry>;
    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        self.stat(path).await
    }
    async fn mkdir(&self, path: &str) -> CoreResult<()>;
    async fn remove_file(&self, path: &str) -> CoreResult<()>;
    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()>;
    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()>;

    /// Like [`remove_file`](Self::remove_file), but not repeated after a lost connection. The file
    /// may have been deleted before the answer was lost, and another one may have its name since
    /// then. Has to be passed on by wrappers.
    async fn remove_file_once(&self, path: &str) -> CoreResult<()> {
        self.remove_file(path).await
    }

    async fn copy_remote(&self, _from: &str, _to: &str) -> CoreResult<()> {
        Err(CoreError::UnsupportedCapability("remote_copy".into()))
    }

    async fn chmod(&self, _path: &str, _mode: u32) -> CoreResult<()> {
        Err(CoreError::UnsupportedCapability("chmod".into()))
    }

    async fn chown(
        &self,
        _path: &str,
        _owner: Option<&str>,
        _group: Option<&str>,
    ) -> CoreResult<()> {
        Err(CoreError::UnsupportedCapability("chown".into()))
    }

    async fn security_info(&self) -> Option<String> {
        None
    }

    async fn symlink(&self, _target: &str, _link_path: &str) -> CoreResult<()> {
        Err(CoreError::UnsupportedCapability("symlink".into()))
    }

    async fn read_link(&self, _path: &str) -> CoreResult<String> {
        Err(CoreError::UnsupportedCapability("read_link".into()))
    }

    async fn exec(&self, _command: &str) -> CoreResult<CommandOutput> {
        Err(CoreError::UnsupportedCapability("exec_command".into()))
    }

    async fn exec_cancellable(
        &self,
        command: &str,
        cancel: CancellationToken,
    ) -> CoreResult<CommandOutput> {
        tokio::select! {
            _ = cancel.cancelled() => Err(CoreError::Cancelled),
            res = self.exec(command) => res,
        }
    }

    /// Runs a command without any time limit and passes on what it prints at once. The result has
    /// no text, only the exit code. After an error, what was printed until then has been passed on.
    ///
    /// The command is held up while the channel is full, so the receiver has to go on receiving,
    /// and it decides how much of the output it keeps. Without a receiver, the output is thrown away
    /// and the command goes on. Has to be passed on by wrappers.
    async fn exec_streaming(
        &self,
        command: &str,
        cancel: CancellationToken,
        output: mpsc::Sender<CommandChunk>,
    ) -> CoreResult<CommandOutput> {
        let whole = self.exec_cancellable(command, cancel.clone()).await?;
        send_command_chunk(&output, CommandChunk::Stdout(whole.stdout), &cancel).await?;
        send_command_chunk(&output, CommandChunk::Stderr(whole.stderr), &cancel).await?;
        Ok(CommandOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: whole.exit_code,
        })
    }

    /// Like [`exec_streaming`](Self::exec_streaming), but in the directory `dir`, whatever the
    /// current one is. Where that cannot be entered, the command is not run: a shell of the server
    /// tells the reason and ends with the exit code 1. Has to be passed on by wrappers.
    async fn exec_streaming_in(
        &self,
        dir: &str,
        command: &str,
        cancel: CancellationToken,
        output: mpsc::Sender<CommandChunk>,
    ) -> CoreResult<CommandOutput> {
        let line = format!("cd {} || exit 1\n{command}", posix_shell_quote(dir));
        self.exec_streaming(&line, cancel, output).await
    }

    /// What is left on the file system where `path` is, a file or a directory. `None` when the
    /// server does not tell it. Has to be passed on by wrappers.
    async fn free_space(&self, _path: &str) -> CoreResult<Option<FreeSpace>> {
        Ok(None)
    }

    async fn checksum(&self, path: &str, alg: ChecksumAlg) -> CoreResult<String> {
        let mut reader = self.open_read(path, 0).await?;
        compute_stream_checksum(&mut reader, alg).await
    }

    async fn open_read(
        &self,
        path: &str,
        offset: u64,
    ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>>;

    async fn open_write(
        &self,
        path: &str,
        offset: u64,
        truncate: bool,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>>;

    /// Like [`open_write`](Self::open_write) for a file whose final size is known, for protocols
    /// that have to choose the size of upload parts in advance.
    async fn open_write_sized(
        &self,
        path: &str,
        offset: u64,
        truncate: bool,
        _total_size: u64,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        self.open_write(path, offset, truncate).await
    }

    async fn set_modified(&self, _path: &str, _mtime: SystemTime) -> CoreResult<()> {
        Ok(())
    }

    async fn close(&self) -> CoreResult<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AuthMethod, SshTunnelConfig};
    use std::collections::BTreeSet;
    use std::sync::Arc;

    #[test]
    fn characters_cut_by_the_end_of_a_piece_are_put_together() {
        let text = "Trường học 中文 😀 end";
        for size in 1..=text.len() {
            let mut decoder = PiecewiseUtf8::default();
            let pieces: Vec<String> =
                text.as_bytes().chunks(size).map(|piece| decoder.decode(piece)).collect();
            assert_eq!(pieces.concat() + &decoder.finish(), text, "{size}");
        }
        // Other encodings are not held back, and nothing gets lost.
        let mut decoder = PiecewiseUtf8::default();
        for (piece, shown) in [
            (&b"caf\xE9"[..], "caf"),
            (b" x", "\u{FFFD} x"),
            (b"\x80\xFF", "\u{FFFD}\u{FFFD}"),
            (b"a\xF0\x9F", "a"),
            (b"", ""),
            (b"\x98", ""),
            (b"\x80", "\u{1F600}"),
            (b"\xE4\xB8", ""),
        ] {
            assert_eq!(decoder.decode(piece), shown);
        }
        assert_eq!(decoder.finish(), "\u{FFFD}");
        assert_eq!(decoder.finish(), "");
    }

    #[tokio::test]
    async fn command_in_a_directory_enters_it_first() {
        let lines: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let seen = Arc::clone(&lines);
        let fs = crate::transfer::hooked::HookedFs::new(move |operation, text| {
            seen.lock().unwrap().push(format!("{operation} {text}"));
            Box::pin(std::future::ready(Ok(())))
        });
        let (output, _receiver) = mpsc::channel(4);
        let result = fs
            .exec_streaming_in("/it's here", "ls -l", CancellationToken::new(), output)
            .await;
        assert_eq!(result.unwrap().exit_code, Some(0));
        assert_eq!(*lines.lock().unwrap(), ["exec cd '/it'\\''s here' || exit 1\nls -l"]);
    }

    #[test]
    fn identity_tells_servers_apart_and_contains_no_secrets() {
        let site = |change: fn(&mut SessionConfig)| {
            let mut config = SessionConfig {
                protocol: Protocol::Ftp,
                host: "Files.Example.com".into(),
                port: 21,
                username: "deploy".into(),
                auth: AuthMethod::Password("pass-secret".into()),
                ..Default::default()
            };
            change(&mut config);
            server_identity(&config)
        };
        let same: [fn(&mut SessionConfig); 4] = [
            |_| {},
            |c| c.host = " files.example.com".into(),
            |c| c.port = 0,
            |c| (c.name, c.initial_remote_dir) = ("other name".into(), Some("/dir".into())),
        ];
        for change in same {
            assert_eq!(site(change), site(|_| {}));
        }
        let others: [fn(&mut SessionConfig); 9] = [
            |_| {},
            |c| c.host = "files.example.org".into(),
            |c| c.port = 2121,
            |c| c.username = "Deploy".into(),
            |c| c.protocol = Protocol::FtpsExplicit,
            |c| {
                c.protocol = Protocol::Sftp;
                c.ssh_tunnel = Some(SshTunnelConfig {
                    enabled: true,
                    host: "jump".into(),
                    port: 22,
                    username: "me".into(),
                    auth: AuthMethod::Password("tunnel-secret".into()),
                });
            },
            |c| c.protocol = Protocol::Sftp,
            |c| (c.protocol, c.webdav_base_path) = (Protocol::WebDav, Some("/dav/a".into())),
            |c| {
                c.protocol = Protocol::S3;
                c.s3_endpoint = Some("https://key:url-secret@s3.example.com".into());
            },
        ];
        let texts: BTreeSet<String> = others.iter().map(|change| site(*change)).collect();
        assert_eq!(texts.len(), others.len(), "{texts:?}");
        assert!(texts.iter().all(|text| !text.contains("secret")), "{texts:?}");
    }
}

/// In-memory server for tests of what `LocalFileSystem` cannot provide on Windows: names with
/// invalid characters, case-sensitive names, permissions, symbolic links and lost connections.
#[cfg(test)]
pub(crate) mod mem {
    use super::*;
    use crate::model::{parent_remote_path, EntryKind, FilePermissions};
    use std::collections::{BTreeMap, VecDeque};
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    #[derive(Clone)]
    struct Node {
        kind: EntryKind,
        data: Vec<u8>,
        mode: u32,
        modified: SystemTime,
        target: String,
    }

    #[derive(Default)]
    struct State {
        nodes: BTreeMap<String, Node>,
        list_errors: BTreeMap<String, fn(String) -> CoreError>,
        /// Bytes accepted before the connection is lost.
        write_quota: Option<usize>,
        read_quota: Option<usize>,
        /// Quotas of the connections after the next one; there is no limit after the last of them.
        next_write_quotas: Option<VecDeque<usize>>,
        next_read_quotas: Option<VecDeque<usize>>,
        /// What happens instead of losing the connection.
        write_refusal: Option<io::ErrorKind>,
        /// How many times the connection is lost while a written file is being closed.
        lost_ends: usize,
        /// How many times it is lost after a rename, before the answer to it.
        lost_rename_answers: usize,
        /// Paths opened for writing, with offsets.
        writes: Vec<(String, u64)>,
        modes_on_rename: Vec<(String, u32)>,
    }

    impl State {
        /// Follows links in the whole path; `last` tells whether also in its last component.
        fn real_path(&self, path: &str, last: bool) -> CoreResult<String> {
            let mut real = String::from("/");
            let mut rest: Vec<String> = normalize_remote_path(path)
                .split('/')
                .rev()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            let mut hops = 0;
            while let Some(name) = rest.pop() {
                let next = normalize_remote_path(&format!("{real}/{name}"));
                match self.nodes.get(&next) {
                    Some(node)
                        if node.kind == EntryKind::Symlink && (last || !rest.is_empty()) =>
                    {
                        hops += 1;
                        if hops > 16 {
                            return Err(CoreError::Protocol("Too many links".into()));
                        }
                        rest.extend(
                            node.target
                                .split('/')
                                .rev()
                                .filter(|s| !s.is_empty())
                                .map(str::to_string),
                        );
                        if node.target.starts_with('/') {
                            real = "/".into();
                        }
                    }
                    _ => real = next,
                }
            }
            Ok(real)
        }

        fn lose_writer(&mut self) -> io::Error {
            if let Some(kind) = self.write_refusal {
                return io::Error::new(kind, "simulated refusal");
            }
            if let Some(next) = &mut self.next_write_quotas {
                self.write_quota = next.pop_front();
            }
            lost()
        }

        fn lose_reader(&mut self) -> io::Error {
            if let Some(next) = &mut self.next_read_quotas {
                self.read_quota = next.pop_front();
            }
            lost()
        }

        fn entry(&self, path: &str, real: &str) -> CoreResult<RemoteEntry> {
            let node = self
                .nodes
                .get(real)
                .ok_or_else(|| CoreError::NotFound(path.to_string()))?;
            Ok(RemoteEntry {
                name: path.rsplit('/').next().unwrap_or("").to_string(),
                full_path: path.to_string(),
                kind: node.kind,
                size: node.data.len() as u64,
                modified: Some(node.modified),
                permissions: Some(FilePermissions::new(node.mode)),
                owner: None,
                group: None,
                symlink_target: (node.kind == EntryKind::Symlink).then(|| node.target.clone()),
                time_precision: Default::default(),
            })
        }
    }

    pub(crate) struct MemFs {
        state: Arc<Mutex<State>>,
        pub protocol: Protocol,
        pub capabilities: FsCapabilities,
        pub repeat_policy: RepeatPolicy,
        /// Its [`RemoteFileSystem::server_identity`].
        pub server: String,
        pub free_space: Option<FreeSpace>,
        /// Set once this connection is lost for good. `None` if it survives.
        dead: Option<Arc<AtomicBool>>,
    }

    impl MemFs {
        pub fn new() -> Self {
            let fs = Self {
                state: Arc::default(),
                repeat_policy: RepeatPolicy::Never,
                server: String::new(),
                free_space: None,
                dead: None,
                protocol: Protocol::Sftp,
                capabilities: FsCapabilities::RESUME
                    | FsCapabilities::RESUME_DOWNLOAD
                    | FsCapabilities::RENAME
                    | FsCapabilities::CHMOD,
            };
            fs.add("/", EntryKind::Directory, b"", 0o755, "");
            fs
        }

        /// Another connection to the same server. Does not work any more once it is lost.
        pub fn connection(&self) -> Self {
            Self {
                state: Arc::clone(&self.state),
                protocol: self.protocol,
                capabilities: self.capabilities,
                repeat_policy: self.repeat_policy,
                server: self.server.clone(),
                free_space: self.free_space,
                dead: Some(Arc::default()),
            }
        }

        fn alive(&self) -> CoreResult<()> {
            match &self.dead {
                Some(dead) if dead.load(Ordering::SeqCst) => {
                    Err(CoreError::ConnectionLost("simulated drop".into()))
                }
                _ => Ok(()),
            }
        }

        fn state(&self) -> std::sync::MutexGuard<'_, State> {
            self.state.lock().unwrap()
        }

        fn add(&self, path: &str, kind: EntryKind, data: &[u8], mode: u32, target: &str) {
            self.state().nodes.insert(
                path.to_string(),
                Node {
                    kind,
                    data: data.to_vec(),
                    mode,
                    modified: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
                    target: target.to_string(),
                },
            );
        }

        pub fn dir(&self, path: &str) {
            self.add(path, EntryKind::Directory, b"", 0o755, "");
        }

        pub fn file(&self, path: &str, data: &[u8]) {
            self.add(path, EntryKind::File, data, 0o644, "");
        }

        pub fn link(&self, path: &str, target: &str) {
            self.add(path, EntryKind::Symlink, b"", 0o777, target);
        }

        pub fn touch(&self, path: &str, modified: SystemTime) {
            self.state().nodes.get_mut(path).unwrap().modified = modified;
        }

        pub fn mode(&self, path: &str) -> u32 {
            self.state().nodes[path].mode
        }

        pub fn set_mode(&self, path: &str, mode: u32) {
            self.state().nodes.get_mut(path).unwrap().mode = mode;
        }

        pub fn data(&self, path: &str) -> Option<Vec<u8>> {
            self.state().nodes.get(path).map(|n| n.data.clone())
        }

        pub fn is_link(&self, path: &str) -> bool {
            self.state()
                .nodes
                .get(path)
                .is_some_and(|n| n.kind == EntryKind::Symlink)
        }

        pub fn exists(&self, path: &str) -> bool {
            self.state().nodes.contains_key(path)
        }

        pub fn fail_list(&self, path: &str, error: fn(String) -> CoreError) {
            self.state().list_errors.insert(path.to_string(), error);
        }

        pub fn lose_connection_after(&self, written: Option<usize>, read: Option<usize>) {
            let mut state = self.state();
            state.write_quota = written;
            state.read_quota = read;
            state.next_write_quotas = None;
            state.next_read_quotas = None;
        }

        /// The connection is lost after each of these numbers of bytes, and restored at once.
        pub fn drop_connections(&self, written: &[usize], read: &[usize]) {
            let mut state = self.state();
            let mut written: VecDeque<usize> = written.iter().copied().collect();
            let mut read: VecDeque<usize> = read.iter().copied().collect();
            state.write_quota = written.pop_front();
            state.read_quota = read.pop_front();
            state.next_write_quotas = Some(written);
            state.next_read_quotas = Some(read);
        }

        pub fn refuse_writes_after(&self, written: usize, kind: io::ErrorKind) {
            let mut state = self.state();
            state.write_quota = Some(written);
            state.write_refusal = Some(kind);
        }

        pub fn drop_ends_of_writing(&self, count: usize) {
            self.state().lost_ends = count;
        }

        pub fn drop_answers_to_rename(&self, count: usize) {
            self.state().lost_rename_answers = count;
        }

        pub fn take_writes(&self) -> Vec<(String, u64)> {
            std::mem::take(&mut self.state().writes)
        }

        /// Modes the files had when they were renamed to their final names.
        pub fn modes_on_rename(&self) -> Vec<(String, u32)> {
            self.state().modes_on_rename.clone()
        }
    }

    fn lost() -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionReset, "simulated drop")
    }

    struct MemStream {
        state: Arc<Mutex<State>>,
        dead: Option<Arc<AtomicBool>>,
        path: String,
        pos: usize,
    }

    impl MemStream {
        fn die(&self) {
            if let Some(dead) = &self.dead {
                dead.store(true, Ordering::SeqCst);
            }
        }
    }

    impl AsyncWrite for MemStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let state = Arc::clone(&self.state);
            let mut state = state.lock().unwrap();
            let n = buf.len().min(4096).min(state.write_quota.unwrap_or(usize::MAX));
            if n == 0 && !buf.is_empty() {
                let error = state.lose_writer();
                if error.kind() == io::ErrorKind::ConnectionReset {
                    self.die();
                }
                return Poll::Ready(Err(error));
            }
            if let Some(quota) = &mut state.write_quota {
                *quota -= n;
            }
            let pos = self.pos;
            let Some(node) = state.nodes.get_mut(&self.path) else {
                return Poll::Ready(Err(lost()));
            };
            if node.data.len() < pos + n {
                node.data.resize(pos + n, 0);
            }
            node.data[pos..pos + n].copy_from_slice(&buf[..n]);
            self.pos += n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut state = self.state.lock().unwrap();
            if state.lost_ends > 0 {
                state.lost_ends -= 1;
                self.die();
                return Poll::Ready(Err(lost()));
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for MemStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let state = Arc::clone(&self.state);
            let mut state = state.lock().unwrap();
            let left = state.nodes[&self.path].data.len().saturating_sub(self.pos);
            let n = left
                .min(buf.remaining())
                .min(4096)
                .min(state.read_quota.unwrap_or(usize::MAX));
            if n == 0 && left > 0 && buf.remaining() > 0 {
                self.die();
                return Poll::Ready(Err(state.lose_reader()));
            }
            if let Some(quota) = &mut state.read_quota {
                *quota -= n;
            }
            buf.put_slice(&state.nodes[&self.path].data[self.pos..self.pos + n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    #[async_trait]
    impl RemoteFileSystem for MemFs {
        fn protocol(&self) -> Protocol {
            self.protocol
        }

        fn capabilities(&self) -> FsCapabilities {
            self.capabilities
        }

        fn repeat_policy(&self) -> RepeatPolicy {
            self.repeat_policy
        }

        fn server_identity(&self) -> String {
            self.server.clone()
        }

        async fn free_space(&self, _path: &str) -> CoreResult<Option<FreeSpace>> {
            self.alive()?;
            Ok(self.free_space)
        }

        async fn pwd(&self) -> CoreResult<String> {
            self.alive()?;
            Ok("/".into())
        }

        async fn cd(&self, path: &str) -> CoreResult<String> {
            self.alive()?;
            Ok(path.into())
        }

        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            self.alive()?;
            let state = self.state();
            if let Some(error) = state.list_errors.get(path) {
                return Err(error(path.to_string()));
            }
            let real = state.real_path(path, true)?;
            if state.entry(path, &real)?.kind != EntryKind::Directory {
                return Err(CoreError::Protocol(format!("Not a directory: {path}")));
            }
            state
                .nodes
                .keys()
                .filter(|p| *p != "/" && parent_remote_path(p) == real)
                .map(|p| {
                    let name = p.rsplit('/').next().unwrap_or("");
                    let shown = normalize_remote_path(&format!("{path}/{name}"));
                    state.entry(&shown, p)
                })
                .collect()
        }

        async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.alive()?;
            let state = self.state();
            let real = state.real_path(path, true)?;
            state.entry(path, &real).or_else(|_| {
                let own = state.real_path(path, false)?;
                state.entry(path, &own)
            })
        }

        async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.alive()?;
            let state = self.state();
            let real = state.real_path(path, false)?;
            state.entry(path, &real)
        }

        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            self.alive()?;
            let real = self.state().real_path(path, true)?;
            if self.exists(&real) {
                return Err(CoreError::AlreadyExists(path.into()));
            }
            self.dir(&real);
            Ok(())
        }

        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.alive()?;
            let mut state = self.state();
            let real = state.real_path(path, false)?;
            match state.nodes.remove(&real) {
                Some(_) => Ok(()),
                None => Err(CoreError::NotFound(path.into())),
            }
        }

        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
            self.alive()?;
            let mut state = self.state();
            let real = state.real_path(path, false)?;
            let below = format!("{real}/");
            if !recursive && state.nodes.keys().any(|p| p.starts_with(&below)) {
                return Err(CoreError::Protocol("Directory is not empty".into()));
            }
            state
                .nodes
                .retain(|p, _| *p != real && !p.starts_with(&below));
            Ok(())
        }

        async fn rename(&self, from: &str, to: &str, _overwrite: bool) -> CoreResult<()> {
            self.alive()?;
            let mut state = self.state();
            let (from_real, to_real) = (state.real_path(from, false)?, state.real_path(to, false)?);
            let node = state
                .nodes
                .remove(&from_real)
                .ok_or_else(|| CoreError::NotFound(from.into()))?;
            state.modes_on_rename.push((to_real.clone(), node.mode));
            state.nodes.insert(to_real, node);
            if state.lost_rename_answers > 0 {
                state.lost_rename_answers -= 1;
                if let Some(dead) = &self.dead {
                    dead.store(true, Ordering::SeqCst);
                }
                return Err(CoreError::ConnectionLost("simulated drop".into()));
            }
            Ok(())
        }

        async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
            self.alive()?;
            let real = self.state().real_path(path, true)?;
            self.set_mode(&real, mode);
            Ok(())
        }

        async fn open_read(
            &self,
            path: &str,
            offset: u64,
        ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
            self.alive()?;
            let real = self.state().real_path(path, true)?;
            if !self.exists(&real) {
                return Err(CoreError::NotFound(path.into()));
            }
            Ok(Box::new(MemStream {
                state: Arc::clone(&self.state),
                dead: self.dead.clone(),
                path: real,
                pos: offset as usize,
            }))
        }

        async fn open_write(
            &self,
            path: &str,
            offset: u64,
            truncate: bool,
        ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
            self.alive()?;
            let real = self.state().real_path(path, true)?;
            if !self.exists(&parent_remote_path(&real)) {
                return Err(CoreError::NotFound(path.into()));
            }
            if !self.exists(&real) {
                self.file(&real, b"");
            }
            let mut state = self.state();
            state.writes.push((real.clone(), offset));
            if truncate && offset == 0 {
                state.nodes.get_mut(&real).unwrap().data.clear();
            }
            Ok(Box::new(MemStream {
                state: Arc::clone(&self.state),
                dead: self.dead.clone(),
                path: real,
                pos: offset as usize,
            }))
        }

        async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
            self.alive()?;
            let real = self.state().real_path(path, true)?;
            self.touch(&real, mtime);
            Ok(())
        }
    }
}
