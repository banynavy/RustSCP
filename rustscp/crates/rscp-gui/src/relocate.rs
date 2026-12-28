//! Renaming, moving and duplicating files on one side. Nothing is replaced without a question.

use crate::backend::ANSWER_LIMIT;
use crate::messages::{RelocateFailure, RelocateOp};
use rscp_core::{
    CoreError, CoreResult, EntryKind, OverwriteChoice, OverwritePromptFn, OverwriteQuery,
    Protocol, RecycleBin, RemoteEntry, RemoteFileSystem, TransferDirection,
};
use tokio_util::sync::CancellationToken;

impl From<CoreError> for RelocateFailure {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::ConnectionLost(_) => Self::ConnectionLost(e.to_string()),
            _ => Self::Other(e.to_string()),
        }
    }
}

enum Outcome {
    Done,
    Skipped,
    /// By the answer of the user.
    Cancelled,
    /// The session is being closed.
    Stopped,
}

/// What has become of the items of one user action.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Relocated {
    /// The listing may have changed.
    pub changed: bool,
    /// The session was closed before everything was done.
    pub stopped: Option<StoppedAt>,
    /// Files that were overwritten, and where their old versions are now.
    pub recycled: Vec<(String, String)>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct StoppedAt {
    /// The first item that was not done.
    pub index: usize,
    /// Something of it may be done.
    pub is_begun: bool,
}

/// Items of one user action. An answer for all of them is forgotten together with the batch.
struct Batch<'a> {
    fs: &'a dyn RemoteFileSystem,
    op: RelocateOp,
    prompt: &'a OverwritePromptFn,
    bin: Option<&'a RecycleBin>,
    cancel: &'a CancellationToken,
    overwrite_all: Option<bool>,
    recycled: Vec<(String, String)>,
    changed: bool,
    /// Whether the server was asked to change something for the current item.
    is_begun: bool,
}

struct Found {
    entry: RemoteEntry,
    /// Also for a link that leads to a directory.
    is_dir: bool,
}

/// `None` only when the server says that nothing is there; any other error is passed on, because
/// a target that could not be checked is not a free one.
async fn look_up(fs: &dyn RemoteFileSystem, path: &str) -> CoreResult<Option<Found>> {
    let entry = match fs.lstat(path).await {
        Ok(entry) => entry,
        Err(CoreError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    let is_dir = if entry.kind == EntryKind::Symlink {
        match fs.stat(path).await {
            Ok(target) => target.is_dir(),
            // A broken link.
            Err(CoreError::NotFound(_)) => false,
            Err(e) => return Err(e),
        }
    } else {
        entry.is_dir()
    };
    Ok(Some(Found { entry, is_dir }))
}

/// A server that ignores the case of names finds the source itself under a target that differs
/// only in case. In doubt the answer is `true`, which only refuses to overwrite.
async fn is_same_file(fs: &dyn RemoteFileSystem, from: &str, to: &str) -> CoreResult<bool> {
    if from == to {
        return Ok(true);
    }
    if from.to_lowercase() != to.to_lowercase() {
        return Ok(false);
    }
    let separators: &[char] = if fs.protocol() == Protocol::Local {
        &['/', '\\']
    } else {
        &['/']
    };
    let (Some((from_dir, _)), Some((to_dir, to_name))) =
        (from.rsplit_once(separators), to.rsplit_once(separators))
    else {
        return Ok(true);
    };
    if from_dir != to_dir {
        return Ok(true);
    }
    let dir = if to_dir.is_empty() { "/" } else { to_dir };
    let entries = fs.list_dir(dir).await?;
    Ok(!entries.iter().any(|e| e.name == to_name))
}

impl Batch<'_> {
    /// A copy on the server can take long and may be given up, unlike renaming: that has more steps
    /// and could leave a file under a temporary name.
    async fn copy(&mut self, from: &str, to: &str) -> Result<Outcome, RelocateFailure> {
        if self.cancel.is_cancelled() {
            return Ok(Outcome::Stopped);
        }
        self.is_begun = true;
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Ok(Outcome::Stopped),
            copied = self.fs.copy_remote(from, to) => {
                copied?;
                Ok(Outcome::Done)
            }
        }
    }

    /// Moves the file that is to be overwritten to the recycle bin, and returns its place there.
    /// `None` when it is lost by being overwritten. After an error it must not be overwritten.
    async fn recycle(&mut self, target: &str) -> CoreResult<Option<String>> {
        let Some(bin) = self.bin else {
            return Ok(None);
        };
        if bin.is_exempt(self.fs, target).await? {
            return Ok(None);
        }
        let old = bin.take(self.fs, target).await?;
        self.recycled.push((target.to_string(), old.clone()));
        Ok(Some(old))
    }

    /// The new file has not arrived, so the old version comes back if its place is still free.
    async fn put_back(
        &mut self,
        old: &str,
        target: &str,
        failure: RelocateFailure,
    ) -> RelocateFailure {
        let is_lost = matches!(failure, RelocateFailure::ConnectionLost(_));
        if !is_lost
            && matches!(look_up(self.fs, target).await, Ok(None))
            && self.fs.rename(old, target, false).await.is_ok()
        {
            self.recycled.pop();
            return failure;
        }
        let note = |e: String| {
            let e = e.trim_end_matches('.');
            format!("{e}. The old version of '{target}' is in the recycle bin as '{old}'")
        };
        match failure {
            RelocateFailure::ConnectionLost(e) => RelocateFailure::ConnectionLost(note(e)),
            RelocateFailure::Other(e) => RelocateFailure::Other(note(e)),
            other => other,
        }
    }

    async fn process(&mut self, from: &str, to: &str) -> Result<Outcome, RelocateFailure> {
        let target = match self.op {
            RelocateOp::Rename => {
                self.is_begun = true;
                match self.fs.rename(from, to, false).await {
                    Ok(()) => {
                        self.changed = true;
                        return Ok(Outcome::Done);
                    }
                    Err(e @ CoreError::AlreadyExists(_)) => {
                        self.is_begun = false;
                        match look_up(self.fs, to).await? {
                            Some(found) => found,
                            None => return Err(e.into()),
                        }
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            RelocateOp::Duplicate => match look_up(self.fs, to).await? {
                Some(found) => found,
                None => {
                    // A failed copy can leave a part of the file behind.
                    self.changed = true;
                    return self.copy(from, to).await;
                }
            },
        };
        if is_same_file(self.fs, from, to).await? {
            return Err(RelocateFailure::SameFile);
        }
        if target.is_dir {
            return Err(RelocateFailure::TargetIsDirectory);
        }
        // Without its source the operation would only remove the target.
        let source = look_up(self.fs, from)
            .await?
            .ok_or_else(|| CoreError::NotFound(from.to_string()))?;

        let overwrite = match self.overwrite_all {
            Some(answer) => answer,
            None => {
                let query = OverwriteQuery {
                    // Not shown for these operations.
                    direction: TransferDirection::Upload,
                    source_path: from.to_string(),
                    dest_path: to.to_string(),
                    source_size: source.entry.size,
                    dest_size: target.entry.size,
                    source_mtime: source.entry.modified,
                    dest_mtime: target.entry.modified,
                    dest_unknown: false,
                };
                let answer = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => return Ok(Outcome::Stopped),
                    answer = (self.prompt)(query) => answer,
                };
                match answer {
                    OverwriteChoice::Overwrite => true,
                    OverwriteChoice::OverwriteAll => {
                        self.overwrite_all = Some(true);
                        true
                    }
                    OverwriteChoice::SkipAll => {
                        self.overwrite_all = Some(false);
                        false
                    }
                    OverwriteChoice::Cancel => return Ok(Outcome::Cancelled),
                    // The others are not offered here, and none of them is a consent.
                    OverwriteChoice::Skip
                    | OverwriteChoice::NewerOnly
                    | OverwriteChoice::Resume
                    | OverwriteChoice::Rename => false,
                }
            }
        };
        if !overwrite {
            return Ok(Outcome::Skipped);
        }
        if self.cancel.is_cancelled() {
            return Ok(Outcome::Stopped);
        }
        // Even a failure may have removed the target.
        self.changed = true;
        self.is_begun = true;
        let old = self.recycle(to).await?;
        let result = match self.op {
            RelocateOp::Rename => {
                let renamed = self.fs.rename(from, to, old.is_none()).await;
                renamed.map(|()| Outcome::Done).map_err(RelocateFailure::from)
            }
            RelocateOp::Duplicate => self.copy(from, to).await,
        };
        match (result, old) {
            (Err(failure), Some(old)) => Err(self.put_back(&old, to, failure).await),
            (result, _) => result,
        }
    }

    /// When the session is being closed, the item gets a moment to end, but the server may not
    /// answer any more.
    async fn process_in_time(&mut self, from: &str, to: &str) -> Result<Outcome, RelocateFailure> {
        let cancel = self.cancel;
        let too_late = async {
            cancel.cancelled().await;
            tokio::time::sleep(ANSWER_LIMIT).await;
        };
        let result = tokio::select! {
            biased;
            result = self.process(from, to) => result,
            _ = too_late => Ok(Outcome::Stopped),
        };
        match result {
            // It looks like this when the session is closed.
            Err(RelocateFailure::ConnectionLost(_)) if cancel.is_cancelled() => Ok(Outcome::Stopped),
            result => result,
        }
    }
}

/// Processes `items` (old and new full path) in order. `report` gets the result of each item that
/// was done or failed, and how many of the following ones are given up because of the failure.
/// Files that are overwritten go to the `bin`. `cancel` means that the session is being closed.
pub async fn relocate(
    fs: &dyn RemoteFileSystem,
    op: RelocateOp,
    items: &[(String, String)],
    prompt: &OverwritePromptFn,
    bin: Option<&RecycleBin>,
    cancel: &CancellationToken,
    report: &mut (dyn FnMut(&str, &str, Result<(), RelocateFailure>, usize) + Send),
) -> Relocated {
    let mut batch = Batch {
        fs,
        op,
        prompt,
        bin,
        cancel,
        overwrite_all: None,
        recycled: Vec::new(),
        changed: false,
        is_begun: false,
    };
    let mut stopped = None;
    for (index, (from, to)) in items.iter().enumerate() {
        if op == RelocateOp::Rename && from == to {
            continue;
        }
        batch.is_begun = false;
        let result = if cancel.is_cancelled() {
            Ok(Outcome::Stopped)
        } else {
            batch.process_in_time(from, to).await
        };
        match result {
            Ok(Outcome::Done) => report(from, to, Ok(()), 0),
            Ok(Outcome::Skipped) => {}
            Ok(Outcome::Cancelled) => break,
            Ok(Outcome::Stopped) => {
                let is_begun = batch.is_begun;
                stopped = Some(StoppedAt { index, is_begun });
                break;
            }
            Err(e) => {
                // Without a connection every other item would fail in the same way.
                let give_up = matches!(e, RelocateFailure::ConnectionLost(_));
                let rest = if give_up { items.len() - index - 1 } else { 0 };
                report(from, to, Err(e), rest);
                if give_up {
                    break;
                }
            }
        }
    }
    Relocated {
        changed: batch.changed,
        stopped,
        recycled: batch.recycled,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use async_trait::async_trait;
    use rscp_core::{send_command_chunk, CommandChunk, CommandOutput, FsCapabilities};
    use std::collections::BTreeMap;
    use std::io;
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite};

    /// Server in memory. `None` stands for a directory.
    #[derive(Default)]
    pub(crate) struct FakeServer {
        pub files: Arc<Mutex<BTreeMap<String, Option<Vec<u8>>>>>,
        /// Requests in the order they came.
        pub calls: Mutex<Vec<String>>,
        /// `stat` and other requests for this path report a lost connection.
        pub unreachable: Option<String>,
        pub ignore_case: bool,
        /// Refuses to open files for writing.
        pub read_only: bool,
        /// Writers wait until a permit is available.
        pub write_gate: Option<Arc<tokio::sync::Semaphore>>,
        /// Paths that may neither be written nor renamed.
        pub refused: Mutex<Vec<String>>,
        /// Closed for good, like a session of the user.
        pub closed: AtomicBool,
        /// Does not answer any more.
        pub silent: AtomicBool,
        /// The connection is lost once a writer has got so many bytes.
        pub breaks_after: Mutex<Option<usize>>,
        /// Listing a directory or deleting something is an error of the program.
        pub panics: bool,
        /// Renaming goes on when a permit is available.
        pub rename_gate: Option<Arc<tokio::sync::Semaphore>>,
        /// Home directory of the account.
        pub home: Option<String>,
        /// The command `wait` goes on when a permit is available.
        pub command_gate: Option<Arc<tokio::sync::Semaphore>>,
    }

    impl FakeServer {
        pub(crate) fn new(files: &[(&str, &str)]) -> Self {
            let server = Self::default();
            for (path, text) in files {
                server.put(path, text);
            }
            server
        }

        pub(crate) fn put(&self, path: &str, text: &str) {
            let content = (!path.ends_with('/')).then(|| text.as_bytes().to_vec());
            let path = path.trim_end_matches('/').to_string();
            self.files.lock().unwrap().insert(path, content);
        }

        pub(crate) fn text(&self, path: &str) -> Option<String> {
            let files = self.files.lock().unwrap();
            let content = files.get(path)?.clone()?;
            Some(String::from_utf8(content).unwrap())
        }

        fn log(&self, call: String) {
            self.calls.lock().unwrap().push(call);
        }

        /// Waits for ever if the server does not answer.
        async fn answer(&self) {
            if self.silent.load(SeqCst) {
                self.log("no answer".into());
                std::future::pending::<()>().await;
            }
        }

        pub(crate) fn count(&self, prefix: &str) -> usize {
            let calls = self.calls.lock().unwrap();
            calls.iter().filter(|c| c.starts_with(prefix)).count()
        }

        /// Stored spelling of `path`.
        fn find(&self, path: &str) -> Option<String> {
            let files = self.files.lock().unwrap();
            files
                .keys()
                .find(|p| {
                    *p == path || (self.ignore_case && p.to_lowercase() == path.to_lowercase())
                })
                .cloned()
        }
    }

    struct Writer {
        files: Arc<Mutex<BTreeMap<String, Option<Vec<u8>>>>>,
        path: String,
        breaks_after: Option<usize>,
    }

    impl AsyncWrite for Writer {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut files = self.files.lock().unwrap();
            let content = files.entry(self.path.clone()).or_default().get_or_insert_default();
            let taken = match self.breaks_after {
                Some(limit) if content.len() >= limit => {
                    let lost = io::Error::new(io::ErrorKind::ConnectionReset, "simulated");
                    return Poll::Ready(Err(lost));
                }
                Some(limit) => buf.len().min(limit - content.len()),
                None => buf.len(),
            };
            content.extend_from_slice(&buf[..taken]);
            Poll::Ready(Ok(taken))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[async_trait]
    impl RemoteFileSystem for FakeServer {
        fn protocol(&self) -> Protocol {
            Protocol::Sftp
        }

        fn capabilities(&self) -> FsCapabilities {
            FsCapabilities::RENAME
        }

        async fn pwd(&self) -> CoreResult<String> {
            Ok("/".into())
        }

        async fn home_dir(&self) -> CoreResult<Option<String>> {
            if self.unreachable.as_deref() == Some("~") {
                return Err(CoreError::ConnectionLost("simulated".into()));
            }
            Ok(self.home.clone())
        }

        async fn cd(&self, path: &str) -> CoreResult<String> {
            self.answer().await;
            if self.unreachable.as_deref() == Some(path) {
                return Err(CoreError::ConnectionLost("simulated".into()));
            }
            if matches!(self.files.lock().unwrap().get(path), Some(Some(_))) {
                return Err(CoreError::InvalidPath(format!("Not a directory: {path}")));
            }
            Ok(path.into())
        }

        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            self.log(format!("list {path}"));
            assert!(!self.panics, "simulated");
            self.answer().await;
            let paths: Vec<String> = self.files.lock().unwrap().keys().cloned().collect();
            let mut entries = Vec::new();
            for p in paths {
                if rscp_core::parent_remote_path(&p) == path {
                    entries.push(self.stat(&p).await?);
                }
            }
            Ok(entries)
        }

        async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.answer().await;
            if self.unreachable.as_deref() == Some(path) {
                return Err(CoreError::ConnectionLost("simulated".into()));
            }
            let real = self
                .find(path)
                .ok_or_else(|| CoreError::NotFound(path.to_string()))?;
            let content = self.files.lock().unwrap()[&real].clone();
            Ok(RemoteEntry {
                name: real.rsplit('/').next().unwrap_or("").to_string(),
                full_path: real,
                kind: if content.is_some() {
                    EntryKind::File
                } else {
                    EntryKind::Directory
                },
                size: content.map_or(0, |c| c.len() as u64),
                modified: None,
                permissions: None,
                owner: None,
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            })
        }

        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            self.put(&format!("{path}/"), "");
            Ok(())
        }

        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            assert!(!self.panics, "simulated");
            self.answer().await;
            if self.unreachable.as_deref() == Some(path) {
                return Err(CoreError::ConnectionLost("simulated".into()));
            }
            self.files.lock().unwrap().remove(path);
            Ok(())
        }

        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
            self.remove_file(path).await?;
            if recursive {
                let below = format!("{path}/");
                self.files.lock().unwrap().retain(|path, _| !path.starts_with(&below));
            }
            Ok(())
        }

        async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
            self.log(format!("rename {from} {to} {overwrite}"));
            self.answer().await;
            if self.unreachable.as_deref() == Some(from) {
                return Err(CoreError::ConnectionLost("simulated".into()));
            }
            if let Some(gate) = &self.rename_gate {
                gate.acquire().await.unwrap().forget();
            }
            if self.refused.lock().unwrap().iter().any(|path| path == from) {
                return Err(CoreError::PermissionDenied(from.to_string()));
            }
            let source = self
                .find(from)
                .ok_or_else(|| CoreError::NotFound(from.to_string()))?;
            let target = self.find(to).filter(|t| *t != source);
            if target.is_some() && !overwrite {
                return Err(CoreError::AlreadyExists(to.to_string()));
            }
            let mut files = self.files.lock().unwrap();
            let content = files.remove(&source).unwrap();
            if let Some(target) = target {
                files.remove(&target);
            }
            files.insert(to.to_string(), content);
            let below = format!("{source}/");
            let inside: Vec<_> = files.keys().filter(|p| p.starts_with(&below)).cloned().collect();
            for path in inside {
                let content = files.remove(&path).unwrap();
                files.insert(format!("{to}/{}", &path[below.len()..]), content);
            }
            Ok(())
        }

        async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
            self.log(format!("copy {from} {to}"));
            if let Some(gate) = &self.write_gate {
                gate.acquire().await.unwrap().forget();
            }
            let source = self
                .find(from)
                .ok_or_else(|| CoreError::NotFound(from.to_string()))?;
            let target = self.find(to).unwrap_or_else(|| to.to_string());
            let mut files = self.files.lock().unwrap();
            // Like a copy that empties the target first.
            let content = if source == target {
                Some(Vec::new())
            } else {
                files[&source].clone()
            };
            files.insert(target, content);
            Ok(())
        }

        async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
            self.log(format!("chmod {path} {mode:o}"));
            self.answer().await;
            Ok(())
        }

        async fn chown(
            &self,
            path: &str,
            owner: Option<&str>,
            group: Option<&str>,
        ) -> CoreResult<()> {
            self.log(format!("chown {path} {owner:?} {group:?}"));
            self.answer().await;
            Ok(())
        }

        /// Understands the last line of a command only, see there.
        async fn exec_streaming(
            &self,
            command: &str,
            cancel: CancellationToken,
            output: tokio::sync::mpsc::Sender<CommandChunk>,
        ) -> CoreResult<CommandOutput> {
            self.log(format!("exec {command}"));
            let say = |text: String| {
                send_command_chunk(&output, CommandChunk::Stdout(text + "\n"), &cancel)
            };
            let line = command.lines().last().unwrap_or("");
            let (name, rest) = line.split_once(' ').unwrap_or((line, ""));
            let mut exit_code = Some(0);
            match name {
                "say" => say(rest.into()).await?,
                "fail" => {
                    let problem = CommandChunk::Stderr(format!("{rest}: refused\n"));
                    send_command_chunk(&output, problem, &cancel).await?;
                    exit_code = Some(3);
                }
                "killed" => exit_code = None,
                "wait" => {
                    say("begun".into()).await?;
                    let gate = self.command_gate.as_ref().expect("gate of the command");
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
                        permit = gate.acquire() => permit.unwrap().forget(),
                    }
                }
                "lose" => {
                    say("a part".into()).await?;
                    return Err(CoreError::ConnectionLost("simulated".into()));
                }
                "flood" => {
                    for n in 0..5000 {
                        say(format!("{n} {}", "x".repeat(200))).await?;
                    }
                }
                "unknown" => return Err(CoreError::UnsupportedCapability("exec".into())),
                other => panic!("simulated: {other}"),
            }
            Ok(CommandOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code,
            })
        }

        async fn open_read(
            &self,
            path: &str,
            _offset: u64,
        ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
            let files = self.files.lock().unwrap();
            match files.get(path) {
                Some(Some(content)) => Ok(Box::new(io::Cursor::new(content.clone()))),
                _ => Err(CoreError::NotFound(path.to_string())),
            }
        }

        async fn open_write(
            &self,
            path: &str,
            _offset: u64,
            _truncate: bool,
        ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
            if self.closed.load(SeqCst) {
                return Err(CoreError::ConnectionLost("closed".into()));
            }
            self.log(format!("write {path}"));
            let is_refused = self.refused.lock().unwrap().iter().any(|p| p == path);
            if self.read_only || is_refused {
                return Err(CoreError::PermissionDenied(path.to_string()));
            }
            if let Some(gate) = &self.write_gate {
                gate.acquire().await.unwrap().forget();
            }
            self.put(path, "");
            Ok(Box::new(Writer {
                files: self.files.clone(),
                path: path.to_string(),
                breaks_after: *self.breaks_after.lock().unwrap(),
            }))
        }

        async fn close(&self) -> CoreResult<()> {
            self.log("close".into());
            self.closed.store(true, SeqCst);
            self.answer().await;
            Ok(())
        }
    }

    /// Gives the answers in order; the test fails when more questions are asked.
    pub(crate) fn answers(
        list: &[OverwriteChoice],
    ) -> (OverwritePromptFn, Arc<Mutex<Vec<OverwriteQuery>>>) {
        let asked: Arc<Mutex<Vec<OverwriteQuery>>> = Arc::default();
        let (log, list) = (asked.clone(), list.to_vec());
        let prompt: OverwritePromptFn = Arc::new(move |query| {
            let mut log = log.lock().unwrap();
            let answer = *list
                .get(log.len())
                .unwrap_or_else(|| panic!("unexpected question about {}", query.dest_path));
            log.push(query);
            Box::pin(async move { answer })
        });
        (prompt, asked)
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    struct Run {
        changed: bool,
        done: Vec<String>,
        failed: Vec<(String, RelocateFailure, usize)>,
        questions: usize,
    }

    async fn run(
        fs: &dyn RemoteFileSystem,
        op: RelocateOp,
        items: &[(&str, &str)],
        choices: &[OverwriteChoice],
    ) -> Run {
        let (prompt, asked) = answers(choices);
        let (mut done, mut failed) = (Vec::new(), Vec::new());
        let cancel = CancellationToken::new();
        let items = pairs(items);
        let relocated = relocate(fs, op, &items, &prompt, None, &cancel, &mut |from, _, result, rest| {
            match result {
                Ok(()) => done.push(from.to_string()),
                Err(e) => failed.push((from.to_string(), e, rest)),
            }
        })
        .await;
        assert_eq!(relocated.stopped, None, "the session is open");
        let questions = asked.lock().unwrap().len();
        Run {
            changed: relocated.changed,
            done,
            failed,
            questions,
        }
    }

    use OverwriteChoice::{Cancel, Overwrite, OverwriteAll, Skip, SkipAll};
    use RelocateOp::{Duplicate, Rename};

    #[tokio::test]
    async fn existing_target_is_replaced_only_after_consent() {
        for op in [Rename, Duplicate] {
            let fs = FakeServer::new(&[("/a", "new"), ("/b", "old")]);
            let refused = run(&fs, op, &[("/a", "/b")], &[Skip]).await;
            assert!(!refused.changed && refused.done.is_empty() && refused.failed.is_empty());
            assert_eq!(fs.text("/b").as_deref(), Some("old"));
            assert_eq!(fs.text("/a").as_deref(), Some("new"));

            let agreed = run(&fs, op, &[("/a", "/b")], &[Overwrite]).await;
            assert!(agreed.changed);
            assert_eq!(agreed.done, ["/a"]);
            assert_eq!(fs.text("/b").as_deref(), Some("new"));
            assert_eq!(fs.text("/a").is_some(), op == Duplicate);
        }
    }

    #[tokio::test]
    async fn overwritten_file_goes_to_the_recycle_bin_or_stays() {
        let bin = RecycleBin::new("/trash").unwrap();
        let relocated = |fs: Arc<FakeServer>, op, items: &[(&str, &str)]| {
            let (bin, items) = (bin.clone(), pairs(items));
            async move {
                let (prompt, _) = answers(&[OverwriteAll]);
                let cancel = CancellationToken::new();
                let mut failed = Vec::new();
                let mut report = |_: &str, _: &str, result: Result<(), RelocateFailure>, _| {
                    failed.extend(result.err().map(|e| e.to_string()));
                };
                let bin = Some(&bin);
                let done = relocate(&*fs, op, &items, &prompt, bin, &cancel, &mut report).await;
                (done.recycled, failed)
            }
        };
        for op in [Rename, Duplicate] {
            let fs = Arc::new(FakeServer::new(&[("/a", "new"), ("/b", "old")]));
            let (recycled, failed) = relocated(fs.clone(), op, &[("/a", "/b")]).await;
            assert!(failed.is_empty(), "{failed:?}");
            let [(from, to)] = &recycled[..] else {
                panic!("{recycled:?}");
            };
            assert!(from == "/b" && to.starts_with("/trash/b-"), "{to}");
            assert_eq!(fs.text(to).as_deref(), Some("old"));
            assert_eq!(fs.text("/b").as_deref(), Some("new"));

            // One that is in the bin has been there long enough.
            fs.put("/a", "newer");
            let (recycled, failed) = relocated(fs.clone(), op, &[("/a", to.as_str())]).await;
            assert!(recycled.is_empty() && failed.is_empty());
            assert_eq!(fs.text(to).as_deref(), Some("newer"));

            // There is a file where the bin should be.
            let fs = Arc::new(FakeServer::new(&[("/a", "new"), ("/b", "old"), ("/trash", "x")]));
            let (recycled, failed) = relocated(fs.clone(), op, &[("/a", "/b")]).await;
            assert!(recycled.is_empty() && failed.len() == 1, "{failed:?}");
            assert_eq!(fs.text("/a").as_deref(), Some("new"));
            assert_eq!(fs.text("/b").as_deref(), Some("old"));
        }

        // The new file cannot get there, so the old one comes back.
        let fs = Arc::new(FakeServer::new(&[("/a", "new"), ("/b", "old")]));
        let (prompt, _) = answers(&[Overwrite]);
        let asked = fs.clone();
        let refuses: OverwritePromptFn = Arc::new(move |query| {
            asked.refused.lock().unwrap().push("/a".into());
            prompt(query)
        });
        let (items, cancel) = (pairs(&[("/a", "/b")]), CancellationToken::new());
        let mut failures = 0;
        let mut report = |_: &str, _: &str, result: Result<(), RelocateFailure>, _: usize| {
            failures += usize::from(result.is_err());
        };
        let done =
            relocate(&*fs, Rename, &items, &refuses, Some(&bin), &cancel, &mut report).await;
        assert!(done.recycled.is_empty() && failures == 1);
        assert_eq!(fs.text("/a").as_deref(), Some("new"));
        assert_eq!(fs.text("/b").as_deref(), Some("old"));
    }

    #[tokio::test]
    async fn question_shows_both_files() {
        let fs = FakeServer::new(&[("/a", "12345"), ("/b", "1")]);
        let (prompt, asked) = answers(&[Skip]);
        let (items, cancel) = (pairs(&[("/a", "/b")]), CancellationToken::new());
        relocate(&fs, Rename, &items, &prompt, None, &cancel, &mut |_, _, _, _| {}).await;
        let asked = asked.lock().unwrap();
        assert_eq!((asked[0].source_path.as_str(), asked[0].source_size), ("/a", 5));
        assert_eq!((asked[0].dest_path.as_str(), asked[0].dest_size), ("/b", 1));
    }

    #[tokio::test]
    async fn free_target_needs_no_question() {
        for op in [Rename, Duplicate] {
            let fs = FakeServer::new(&[("/a", "x")]);
            let r = run(&fs, op, &[("/a", "/b")], &[]).await;
            assert!(r.changed && r.failed.is_empty());
            assert_eq!(fs.text("/b").as_deref(), Some("x"));
        }
    }

    #[tokio::test]
    async fn answer_for_all_covers_this_batch_only() {
        let start = [("/a", "a"), ("/b", "b"), ("/c", "c")];
        let items = [("/a", "/d/a"), ("/b", "/d/b"), ("/c", "/d/c")];
        let old = |fs: &FakeServer| {
            for (path, _) in &start {
                fs.put(&format!("/d{path}"), "old");
            }
        };
        let fs = FakeServer::new(&start);
        old(&fs);
        let r = run(&fs, Rename, &items, &[Skip, OverwriteAll]).await;
        assert_eq!((r.done.len(), r.questions), (2, 2));
        assert_eq!(fs.text("/d/a").as_deref(), Some("old"));
        assert_eq!(fs.text("/d/c").as_deref(), Some("c"));

        // The next action asks again.
        let r = run(&fs, Rename, &[("/a", "/d/a")], &[Skip]).await;
        assert_eq!(r.questions, 1);

        let fs = FakeServer::new(&start);
        old(&fs);
        let r = run(&fs, Rename, &items, &[SkipAll]).await;
        assert!(!r.changed && r.done.is_empty());
        assert_eq!(r.questions, 1);
        assert_eq!(fs.text("/d/c").as_deref(), Some("old"));
    }

    #[tokio::test]
    async fn cancel_stops_the_rest() {
        let fs = FakeServer::new(&[("/a", "a"), ("/b", "b"), ("/c", "c"), ("/d/b", "old")]);
        let items = [("/a", "/d/a"), ("/b", "/d/b"), ("/c", "/d/c")];
        let r = run(&fs, Rename, &items, &[Cancel]).await;
        assert_eq!(r.done, ["/a"]);
        assert!(r.changed && r.failed.is_empty());
        assert_eq!(fs.text("/d/b").as_deref(), Some("old"));
        assert_eq!(fs.text("/c").as_deref(), Some("c"));
    }

    #[tokio::test]
    async fn closed_session_stops_a_copy_and_the_rest() {
        let mut fs = FakeServer::new(&[("/a", "a"), ("/b", "b")]);
        fs.write_gate = Some(Arc::new(tokio::sync::Semaphore::new(0)));
        let (prompt, _) = answers(&[]);
        let (items, cancel) = (pairs(&[("/a", "/c"), ("/b", "/d")]), CancellationToken::new());
        let mut reported = 0;
        let mut report = |_: &str, _: &str, _: Result<(), RelocateFailure>, _: usize| reported += 1;
        let close = async {
            while fs.count("copy") == 0 {
                tokio::task::yield_now().await;
            }
            cancel.cancel();
        };
        let work = relocate(&fs, Duplicate, &items, &prompt, None, &cancel, &mut report);
        let (relocated, ()) = tokio::join!(work, close);
        assert_eq!((fs.count("copy"), reported), (1, 0));
        let is_begun = true;
        assert_eq!(relocated.stopped, Some(StoppedAt { index: 0, is_begun }));
    }

    #[tokio::test]
    async fn closed_session_tells_the_first_item_that_was_not_done() {
        let fs = FakeServer::new(&[("/a", "a"), ("/b", "b"), ("/c", "c"), ("/d/b", "old")]);
        let items = pairs(&[("/a", "/d/a"), ("/b", "/d/b"), ("/c", "/d/c")]);
        let cancel = CancellationToken::new();
        // The question about the second one is not answered any more.
        let closing = cancel.clone();
        let prompt: OverwritePromptFn = Arc::new(move |_| {
            closing.cancel();
            Box::pin(std::future::pending())
        });
        let relocated = relocate(&fs, Rename, &items, &prompt, None, &cancel, &mut |_, _, _, _| {}).await;
        let stopped = Some(StoppedAt {
            index: 1,
            is_begun: false,
        });
        assert_eq!((relocated.changed, relocated.stopped), (true, stopped));
        assert_eq!(fs.text("/b").as_deref(), Some("b"));
        assert_eq!(fs.text("/d/b").as_deref(), Some("old"));

        // Closed before the first one.
        let fs = FakeServer::new(&[("/a", "a")]);
        let relocated = relocate(&fs, Rename, &items, &prompt, None, &cancel, &mut |_, _, _, _| {}).await;
        let stopped = Some(StoppedAt {
            index: 0,
            is_begun: false,
        });
        assert_eq!((relocated.changed, relocated.stopped), (false, stopped));
        assert_eq!(fs.count("rename"), 0);
    }

    #[tokio::test]
    async fn directory_is_never_offered_for_overwriting() {
        for op in [Rename, Duplicate] {
            let fs = FakeServer::new(&[("/a", "a"), ("/b/", ""), ("/b/keep", "k"), ("/c", "c")]);
            let r = run(&fs, op, &[("/a", "/b"), ("/c", "/e")], &[]).await;
            assert_eq!(r.failed, [("/a".to_string(), RelocateFailure::TargetIsDirectory, 0)]);
            // One bad item does not keep the others from being processed.
            assert_eq!(r.done, ["/c"]);
            assert_eq!(fs.text("/b/keep").as_deref(), Some("k"));
        }
    }

    #[tokio::test]
    async fn target_that_cannot_be_checked_is_not_taken_for_free() {
        let mut fs = FakeServer::new(&[("/a", "a"), ("/b", "b"), ("/c", "c")]);
        fs.unreachable = Some("/b".into());
        let r = run(&fs, Duplicate, &[("/a", "/b"), ("/c", "/d")], &[]).await;
        assert!(!r.changed && r.done.is_empty());
        assert!(matches!(&r.failed[..], [(_, RelocateFailure::ConnectionLost(_), 1)]));
        assert_eq!(fs.count("copy"), 0);
        assert_eq!(fs.text("/b").as_deref(), Some("b"));
    }

    #[tokio::test]
    async fn changing_only_the_case() {
        let mut fs = FakeServer::new(&[("/Read.txt", "x")]);
        fs.ignore_case = true;
        let r = run(&fs, Rename, &[("/Read.txt", "/README.txt")], &[]).await;
        assert_eq!(r.done, ["/Read.txt"]);
        assert_eq!(fs.text("/README.txt").as_deref(), Some("x"));

        // A copy would empty the file while reading it.
        let r = run(&fs, Duplicate, &[("/README.txt", "/readme.TXT")], &[]).await;
        assert!(matches!(&r.failed[..], [(_, RelocateFailure::SameFile, _)]));
        assert_eq!(fs.text("/README.txt").as_deref(), Some("x"));

        // Two different files where the case matters.
        let fs = FakeServer::new(&[("/a", "1"), ("/A", "2")]);
        let r = run(&fs, Duplicate, &[("/a", "/A")], &[Overwrite]).await;
        assert_eq!(r.done, ["/a"]);
        assert_eq!(fs.text("/A").as_deref(), Some("1"));
    }

    #[tokio::test]
    async fn local_files_are_protected_too() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
        std::fs::write(path("a.txt"), "new").unwrap();
        std::fs::write(path("b.txt"), "old").unwrap();
        let fs = rscp_core::LocalFileSystem::new(dir.path());
        let (a, b, c) = (path("a.txt"), path("b.txt"), path("c.txt"));

        let r = run(&fs, Rename, &[(&a, &b)], &[Cancel]).await;
        assert!(!r.changed);
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "old");
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "new");

        run(&fs, Rename, &[(&a, &b)], &[Overwrite]).await;
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "new");
        assert!(!Path::new(&a).exists());

        run(&fs, Rename, &[(&b, &c)], &[]).await;
        assert_eq!(std::fs::read_to_string(&c).unwrap(), "new");
    }
}
