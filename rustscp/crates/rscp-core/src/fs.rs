use crate::checksum::compute_stream_checksum;
use crate::error::{CoreError, CoreResult};
use crate::model::{ChecksumAlg, CommandOutput, FsCapabilities, Protocol, RemoteEntry};
use async_trait::async_trait;
use std::time::SystemTime;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

#[async_trait]
pub trait RemoteFileSystem: Send + Sync {
    fn protocol(&self) -> Protocol;
    fn capabilities(&self) -> FsCapabilities;

    async fn pwd(&self) -> CoreResult<String>;
    async fn cd(&self, path: &str) -> CoreResult<String>;
    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>>;
    async fn stat(&self, path: &str) -> CoreResult<RemoteEntry>;
    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        self.stat(path).await
    }
    async fn mkdir(&self, path: &str) -> CoreResult<()>;
    async fn remove_file(&self, path: &str) -> CoreResult<()>;
    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()>;
    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()>;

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

/// In-memory server for tests of what `LocalFileSystem` cannot provide on Windows: names with
/// invalid characters, case-sensitive names, permissions, symbolic links and lost connections.
#[cfg(test)]
pub(crate) mod mem {
    use super::*;
    use crate::model::{normalize_remote_path, parent_remote_path, EntryKind, FilePermissions};
    use std::collections::BTreeMap;
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use std::time::Duration;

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
    }

    impl MemFs {
        pub fn new() -> Self {
            let fs = Self {
                state: Arc::default(),
                protocol: Protocol::Sftp,
                capabilities: FsCapabilities::RESUME
                    | FsCapabilities::RESUME_DOWNLOAD
                    | FsCapabilities::RENAME
                    | FsCapabilities::CHMOD,
            };
            fs.add("/", EntryKind::Directory, b"", 0o755, "");
            fs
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
        path: String,
        pos: usize,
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
                return Poll::Ready(Err(lost()));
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
            if n == 0 && left > 0 {
                return Poll::Ready(Err(lost()));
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

        async fn pwd(&self) -> CoreResult<String> {
            Ok("/".into())
        }

        async fn cd(&self, path: &str) -> CoreResult<String> {
            Ok(path.into())
        }

        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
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
            let state = self.state();
            let real = state.real_path(path, true)?;
            state.entry(path, &real).or_else(|_| {
                let own = state.real_path(path, false)?;
                state.entry(path, &own)
            })
        }

        async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
            let state = self.state();
            let real = state.real_path(path, false)?;
            state.entry(path, &real)
        }

        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            let real = self.state().real_path(path, true)?;
            if self.exists(&real) {
                return Err(CoreError::AlreadyExists(path.into()));
            }
            self.dir(&real);
            Ok(())
        }

        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            let mut state = self.state();
            let real = state.real_path(path, false)?;
            match state.nodes.remove(&real) {
                Some(_) => Ok(()),
                None => Err(CoreError::NotFound(path.into())),
            }
        }

        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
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
            let mut state = self.state();
            let (from_real, to_real) = (state.real_path(from, false)?, state.real_path(to, false)?);
            let node = state
                .nodes
                .remove(&from_real)
                .ok_or_else(|| CoreError::NotFound(from.into()))?;
            state.modes_on_rename.push((to_real.clone(), node.mode));
            state.nodes.insert(to_real, node);
            Ok(())
        }

        async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
            let real = self.state().real_path(path, true)?;
            self.set_mode(&real, mode);
            Ok(())
        }

        async fn open_read(
            &self,
            path: &str,
            offset: u64,
        ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
            let real = self.state().real_path(path, true)?;
            if !self.exists(&real) {
                return Err(CoreError::NotFound(path.into()));
            }
            Ok(Box::new(MemStream {
                state: Arc::clone(&self.state),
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
                path: real,
                pos: offset as usize,
            }))
        }

        async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
            let real = self.state().real_path(path, true)?;
            self.touch(&real, mtime);
            Ok(())
        }
    }
}
