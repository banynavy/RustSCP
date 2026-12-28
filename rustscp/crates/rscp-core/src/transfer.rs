use crate::error::{CoreError, CoreResult};
use crate::fs::{RemoteFileSystem, RepeatPolicy};
use crate::local::{
    is_within, leads_to_same_file, local_name_key, sanitize_windows_filename, LinkTrail, LocalNode,
};
use crate::masks::FileMask;
use crate::model::{
    join_remote_path, parent_remote_path, EntryKind, FsCapabilities, Protocol, RemoteEntry,
    TimePrecision,
};
use crate::recycle::{Moving, RecycleBin};
use crate::report::{ItemAction, ItemReport};
use crate::sync::apply_time_offset;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, SeekFrom};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

pub const FILEPART_SUFFIX: &str = ".filepart";
const CHUNK_SIZE: usize = 128 * 1024;
/// How much of a partial file is compared with the source before resuming.
const RESUME_VERIFY_BYTES: u64 = 64 * 1024;
const MAX_LINK_HOPS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferMode {
    Binary,
    Ascii,
    Automatic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResumeSupport {
    /// Always use `.filepart` temporary file and resume when supported.
    On,
    /// Use `.filepart` when file size >= threshold bytes (default 100 KiB like WinSCP).
    Smart(u64),
    /// Never use `.filepart` temporary transfer files.
    Off,
}

impl Default for ResumeSupport {
    fn default() -> Self {
        Self::Smart(100 * 1024)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FilenameCaseMode {
    #[default]
    Unchanged,
    Lower,
    Upper,
    FirstUpper,
    Lower83,
}

/// Transform a filename according to WinSCP's filename modification case mode.
pub fn apply_filename_case(name: &str, mode: FilenameCaseMode) -> String {
    match mode {
        FilenameCaseMode::Unchanged => name.to_string(),
        FilenameCaseMode::Lower => name.to_lowercase(),
        FilenameCaseMode::Upper => name.to_uppercase(),
        FilenameCaseMode::FirstUpper => {
            let mut chars = name.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    let mut out = first.to_uppercase().to_string();
                    out.push_str(&chars.as_str().to_lowercase());
                    out
                }
            }
        }
        FilenameCaseMode::Lower83 => {
            let (stem, ext) = match name.split_once('.') {
                Some((s, e)) => (s, Some(e)),
                None => (name, None),
            };
            let valid_83 = !stem.is_empty()
                && stem.len() <= 8
                && match ext {
                    None => true,
                    Some(e) => !e.is_empty() && e.len() <= 3 && !e.contains('.'),
                };
            let has_upper = name.chars().any(|c| c.is_ascii_uppercase());
            let has_lower = name.chars().any(|c| c.is_ascii_lowercase());
            if valid_83 && has_upper && !has_lower {
                name.to_lowercase()
            } else {
                name.to_string()
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OverwritePolicy {
    Overwrite,
    Skip,
    Resume,
    NewerOnly,
    Rename,
    Ask,
}

#[derive(Debug, Clone)]
pub struct OverwriteQuery {
    pub direction: TransferDirection,
    pub source_path: String,
    pub dest_path: String,
    pub source_size: u64,
    pub dest_size: u64,
    pub source_mtime: Option<SystemTime>,
    pub dest_mtime: Option<SystemTime>,
    /// The server does not tell anything about the target, not even whether it exists. The other
    /// fields about it mean nothing. Only `Overwrite`, `OverwriteAll`, `Skip`, `SkipAll` and
    /// `Cancel` are possible answers.
    pub dest_unknown: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverwriteChoice {
    Overwrite,
    OverwriteAll,
    Skip,
    SkipAll,
    NewerOnly,
    Resume,
    Rename,
    Cancel,
}

pub type OverwritePromptFn = Arc<
    dyn Fn(OverwriteQuery) -> futures::future::BoxFuture<'static, OverwriteChoice> + Send + Sync,
>;

/// What a transfer of more files does when one of them fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileErrorPolicy {
    /// Ends with the error of that file.
    #[default]
    Stop,
    /// Transfers the rest and ends with [`CoreError::SomeFilesFailed`]. Errors that are not about
    /// single files, see [`CoreError::ends_transfer`], still end it at once.
    GoOn,
}

/// What has to be done yet to complete a transfer that ended with an error.
#[derive(Debug, Clone)]
pub struct RemainingTransfer(Remaining);

#[derive(Debug, Clone)]
enum Remaining {
    Dir(DirRest),
    /// The file is complete in the target, but its source could not be deleted.
    MovedFile {
        direction: TransferDirection,
        local: PathBuf,
        remote: String,
        version: FileVersion,
    },
}

#[derive(Debug, Default)]
struct RestState {
    remaining: Option<RemainingTransfer>,
    /// Targets that may have been left incomplete under their final names, with their sources.
    half_written: HashMap<(TransferDirection, String), String>,
    /// Remote targets that are not complete yet, and what has become of their old versions.
    recycled: HashMap<String, Recycled>,
    /// See [`TransferRest::of_earlier_run`].
    earlier_run: bool,
}

/// The old version of a target, which was moved to the recycle bin.
#[derive(Debug, Clone)]
struct Recycled {
    path: String,
    mode: Option<u32>,
}

/// Memory of one transfer, by which it can be continued after an error or a cancellation: only with
/// what was not done, and without asking whether to overwrite an incomplete file of its own. Clones
/// are the same.
#[derive(Debug, Clone, Default)]
pub struct TransferRest(Arc<std::sync::Mutex<RestState>>);

impl TransferRest {
    /// For a transfer that an earlier run of the program has begun, and about which it is not known
    /// what was done. A file that has arrived already is not transferred again, and an incomplete one
    /// is completed, both without a question. About any other file it is asked as usual.
    pub fn of_earlier_run() -> Self {
        let state = RestState {
            earlier_run: true,
            ..Default::default()
        };
        Self(Arc::new(std::sync::Mutex::new(state)))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, RestState> {
        self.0.lock().expect("transfer rest lock")
    }

    /// What is left, to be passed to [`TransferEngine::continue_transfer`]. `None` when there is
    /// nothing to continue and the transfer has to be started again.
    pub fn take_remaining(&self) -> Option<RemainingTransfer> {
        self.state().remaining.take()
    }

    fn set_remaining(&self, remaining: RemainingTransfer) {
        self.state().remaining = Some(remaining);
    }

    /// Whether the target of this source may have been left incomplete under its final name.
    pub(crate) fn is_source_of_half_written(
        &self,
        direction: TransferDirection,
        source: &str,
    ) -> bool {
        let state = self.state();
        let mut left = state.half_written.iter();
        left.any(|((d, _), s)| *d == direction && s == source)
    }

    fn is_of_earlier_run(&self) -> bool {
        self.state().earlier_run
    }

    fn recycled(&self, target: &str) -> Option<Recycled> {
        self.state().recycled.get(target).cloned()
    }

    fn remember_recycled(&self, target: &str, old: Option<Recycled>) {
        let mut state = self.state();
        match old {
            Some(old) => state.recycled.insert(target.to_string(), old),
            None => state.recycled.remove(target),
        };
    }

    fn is_half_written(&self, direction: TransferDirection, target: &str) -> bool {
        let target = (direction, target.to_string());
        self.state().half_written.contains_key(&target)
    }
}

/// Files that this process has left incomplete under their final names: remote ones by uploads,
/// local ones by downloads. Such a file looks newer than its source. See [`Counterparts`].
static LEFT_INCOMPLETE: std::sync::Mutex<BTreeMap<String, BTreeSet<PathBuf>>> =
    std::sync::Mutex::new(BTreeMap::new());

fn left_incomplete() -> std::sync::MutexGuard<'static, BTreeMap<String, BTreeSet<PathBuf>>> {
    LEFT_INCOMPLETE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether both lead to the same file, e.g. over the letter of a network drive and over the name of
/// its server.
fn is_same_local_file(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
        || match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
}

/// The two files of a transfer, for [`LEFT_INCOMPLETE`].
struct Counterparts {
    /// Direction and remote file, with its server. Not even the case of the path matters, because
    /// the content has to be compared anyway.
    remote: String,
    local: PathBuf,
}

impl Counterparts {
    fn new(
        fs: &dyn RemoteFileSystem,
        direction: TransferDirection,
        local: &Path,
        remote: &str,
    ) -> Self {
        let path = remote.to_lowercase();
        let remote = match direction {
            TransferDirection::Upload => {
                let (protocol, server) = (fs.protocol(), fs.server_identity());
                format!("{direction:?}\n{path}\n{protocol:?}\n{server}")
            }
            // The incomplete file is a local one, which must not get to another server either.
            TransferDirection::Download => format!("{direction:?}\n{path}"),
        };
        Self {
            remote,
            local: absolute_local_path(local).into(),
        }
    }

    /// Those of the remembered local files that are this one.
    fn remembered(&self) -> Vec<PathBuf> {
        // Not looked at while the others have to wait: a network drive can be slow.
        let known = left_incomplete().get(&self.remote).cloned().unwrap_or_default();
        known.into_iter().filter(|local| is_same_local_file(local, &self.local)).collect()
    }

    fn remember(self) {
        left_incomplete().entry(self.remote).or_default().insert(self.local);
    }

    fn forget(&self) {
        let remembered = self.remembered();
        if remembered.is_empty() {
            return;
        }
        let mut left = left_incomplete();
        if let Some(known) = left.get_mut(&self.remote) {
            known.retain(|local| !remembered.contains(local));
            if known.is_empty() {
                left.remove(&self.remote);
            }
        }
    }
}

/// Whether this process has left the target of such a transfer incomplete. The file may have been
/// replaced since then, so what is there has to be compared, see [`is_left_upload`] and
/// [`is_left_download`].
pub(crate) fn was_left_incomplete(
    fs: &dyn RemoteFileSystem,
    direction: TransferDirection,
    local: &Path,
    remote: &str,
) -> bool {
    let is_any = !left_incomplete().is_empty();
    is_any && !Counterparts::new(fs, direction, local, remote).remembered().is_empty()
}

/// A file that is being written under its final name. Unless it is completed it is remembered as
/// incomplete, also when the transfer is dropped halfway.
struct UnfinishedTarget {
    /// `None` when there is nothing to remember.
    files: Option<Counterparts>,
    rest: Option<TransferRest>,
    target: (TransferDirection, String),
    /// It was in `rest` before.
    was_known: bool,
}

impl UnfinishedTarget {
    /// To be called before the file is opened, because that empties it and can be interrupted.
    fn begin(job: &FileJob<'_>, target: &str) -> Self {
        let (local, remote) = match job.direction {
            TransferDirection::Upload => (job.local_path, target),
            TransferDirection::Download => (Path::new(target), job.remote_path),
        };
        let (rest, target) = (job.hooks.rest.clone(), (job.direction, target.to_string()));
        let was_known = rest.as_ref().is_some_and(|rest| {
            let previous = rest.state().half_written.insert(target.clone(), job.source());
            previous.is_some()
        });
        Self {
            files: Some(Counterparts::new(job.fs, job.direction, local, remote)),
            rest,
            target,
            was_known,
        }
    }

    /// It could not be opened and is as it was before.
    fn withdraw(mut self) {
        self.files = None;
        if !self.was_known {
            self.forget();
        }
    }

    /// It is complete, or there is nothing left of it.
    fn finish(mut self) {
        if let Some(files) = self.files.take() {
            files.forget();
        }
        self.forget();
    }

    fn forget(&self) {
        if let Some(rest) = &self.rest {
            rest.state().half_written.remove(&self.target);
        }
    }
}

impl Drop for UnfinishedTarget {
    fn drop(&mut self) {
        if let Some(files) = self.files.take() {
            files.remember();
        }
    }
}

#[derive(Default, Clone)]
pub struct TransferHooks {
    pub pause: Option<Arc<AtomicBool>>,
    pub secondary_pause: Option<Arc<AtomicBool>>,
    /// Bytes per second instead of the limit of the options, 0 for no limit. It can change while
    /// the transfer is running.
    pub speed_limit_override: Option<Arc<AtomicU64>>,
    pub overwrite_prompt: Option<OverwritePromptFn>,
    pub sticky_overwrite: Option<Arc<std::sync::Mutex<Option<OverwritePolicy>>>>,
    /// Held while asking, so that transfers running at once with the same `sticky_overwrite` do not
    /// all ask before the first answer is known.
    pub prompt_turn: Option<Arc<tokio::sync::Mutex<()>>>,
    pub on_file_error: FileErrorPolicy,
    /// Remembers what is left when the transfer ends with an error.
    pub rest: Option<TransferRest>,
    /// For a target that has to stay whatever happens, as when a file opened in an editor is
    /// uploaded. A failed upload does not delete it. It is written directly when the server refuses
    /// a temporary file next to it, or when replacing it would change its owner or group, but not
    /// when it is known that the server has no space for that. If it fails halfway, the complete
    /// `.filepart` stays and the error names it. The flag is set as long as an upload has begun to
    /// change the target and has not completed it.
    pub guarded_target: Option<Arc<AtomicBool>>,
    /// The mask and the other conditions of the options also decide about the file or directory that
    /// is transferred itself, and not only about what is in it. As in the original, it is meant for
    /// what the user has chosen, and not for a file of an editor or of a synchronization.
    pub filters_source: bool,
    /// Is told about every file that was transferred or has failed, about directories that were
    /// created on the server, and about what was moved from the server and so is deleted there.
    pub report: Option<mpsc::UnboundedSender<ItemReport>>,
    /// What a synchronization adds to the times of the server when it compares them. A transferred
    /// file gets its time so that it does not differ the next time.
    pub time_offset_secs: i64,
    /// Takes the old version of every remote file that is overwritten. When it cannot, the file is
    /// not overwritten and its transfer fails.
    pub recycle_overwritten: Option<RecycleBin>,
}

impl TransferHooks {
    fn local_time(&self, remote: Option<SystemTime>) -> Option<SystemTime> {
        remote.map(|time| apply_time_offset(time, self.time_offset_secs))
    }

    fn remote_time(&self, local: SystemTime) -> SystemTime {
        apply_time_offset(local, self.time_offset_secs.saturating_neg())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferOptions {
    pub mode: TransferMode,
    pub resume: ResumeSupport,
    pub overwrite: OverwritePolicy,
    /// Maximum speed in bytes/sec (None = unlimited)
    pub speed_limit_bps: Option<u64>,
    pub preserve_timestamp: bool,
    pub preserve_permissions: bool,
    pub mask: FileMask,
    pub text_mask: FileMask,
    #[serde(default)]
    pub filename_case: FilenameCaseMode,
    #[serde(default)]
    pub exclude_hidden: bool,
    #[serde(default)]
    pub exclude_empty_dirs: bool,
    /// Permissions of every uploaded file. When the server refuses them, the upload ends with
    /// [`CoreError::PermissionsNotSet`].
    #[serde(default)]
    pub upload_chmod: Option<u32>,
    #[serde(default)]
    pub remove_bom: bool,
    /// A server that refuses the permissions that were asked for is not an error.
    #[serde(default)]
    pub ignore_permission_errors: bool,
}

impl Default for TransferOptions {
    fn default() -> Self {
        Self {
            mode: TransferMode::Binary,
            resume: ResumeSupport::default(),
            overwrite: OverwritePolicy::Overwrite,
            speed_limit_bps: None,
            preserve_timestamp: true,
            preserve_permissions: false,
            mask: FileMask::default(),
            text_mask: FileMask::default_text_extensions(),
            filename_case: FilenameCaseMode::Unchanged,
            exclude_hidden: false,
            exclude_empty_dirs: false,
            upload_chmod: None,
            remove_bom: false,
            ignore_permission_errors: false,
        }
    }
}

impl TransferOptions {
    pub fn use_ascii_for(&self, filename: &str) -> bool {
        match self.mode {
            TransferMode::Binary => false,
            TransferMode::Ascii => true,
            TransferMode::Automatic => self.text_mask.matches(filename, false),
        }
    }

    fn use_ascii_for_file(&self, path: &str, size: u64, modified: Option<SystemTime>) -> bool {
        match self.mode {
            TransferMode::Binary => false,
            TransferMode::Ascii => true,
            TransferMode::Automatic => {
                self.text_mask
                    .matches_entry(path, false, Some(size), modified)
            }
        }
    }

    pub fn should_use_filepart(&self, total_size: u64, caps: FsCapabilities) -> bool {
        if !caps.contains(FsCapabilities::RESUME) || !caps.contains(FsCapabilities::RENAME) {
            return false;
        }
        match self.resume {
            ResumeSupport::On => true,
            ResumeSupport::Smart(threshold) => total_size >= threshold,
            ResumeSupport::Off => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    Pending,
    Running,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgress {
    pub item_id: Uuid,
    pub direction: TransferDirection,
    pub source: String,
    pub destination: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub eta_secs: Option<u64>,
    pub status: TransferStatus,
    pub error: Option<String>,
    /// Why the connection was lost, while waiting until it is restored and the file goes on.
    #[serde(default)]
    pub reconnecting: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileTransferOutcome {
    Transferred(u64),
    Skipped,
}

impl FileTransferOutcome {
    pub fn bytes(self) -> u64 {
        match self {
            Self::Transferred(n) => n,
            Self::Skipped => 0,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TransferSummary {
    pub files_transferred: u64,
    pub bytes_transferred: u64,
    pub skipped: u64,
}

impl TransferSummary {
    /// The only item was left out by the filters.
    fn of_excluded() -> Self {
        Self {
            skipped: 1,
            ..Default::default()
        }
    }

    fn add(&mut self, outcome: FileTransferOutcome) {
        match outcome {
            FileTransferOutcome::Transferred(bytes) => {
                self.files_transferred += 1;
                self.bytes_transferred += bytes;
            }
            FileTransferOutcome::Skipped => self.skipped += 1,
        }
    }
}

fn to_unix_secs(t: Option<SystemTime>) -> Option<i64> {
    t.and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
}

/// Compare modification times at 1-second granularity with a 2-second grace window
/// (matching `SyncEngine`) so sub-second filesystem differences do not trigger re-transfers.
fn is_not_newer_than(src: Option<SystemTime>, dst: Option<SystemTime>) -> bool {
    let (Some(s), Some(d)) = (to_unix_secs(src), to_unix_secs(dst)) else {
        return false;
    };
    s <= d + 2
}

#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly_on_windows(path: &Path) {
    #[cfg(windows)]
    {
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

fn is_safe_remote_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

/// Whether the error concerns the connection, and not the file: it is lost, or it could not be
/// restored because the login was refused or cancelled.
pub(crate) fn is_session_error(error: &CoreError) -> bool {
    matches!(
        error,
        CoreError::ConnectionLost(_)
            | CoreError::AuthFailed(_)
            | CoreError::HostKeyMismatch { .. }
            | CoreError::Cancelled
    )
}

/// Attributes of a local file, `None` only if it certainly does not exist.
async fn local_metadata(path: &Path) -> CoreResult<Option<std::fs::Metadata>> {
    match tokio::fs::metadata(path).await {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(local_error(path, e)),
    }
}

/// Follows a symbolic link found in a listing. `None` for a broken link or a link loop.
pub(crate) async fn resolve_remote_link(
    fs: &dyn RemoteFileSystem,
    link: &RemoteEntry,
) -> CoreResult<Option<RemoteEntry>> {
    let mut path = link.full_path.clone();
    let mut target = link.symlink_target.clone();
    for _ in 0..MAX_LINK_HOPS {
        match remote(fs.stat(&path).await) {
            Ok(entry) if entry.kind != EntryKind::Symlink => return Ok(Some(entry)),
            // Not all protocols follow links on their own.
            Ok(entry) => target = entry.symlink_target.or(target),
            Err(e) if is_session_error(&e) => return Err(e),
            Err(_) => return Ok(None),
        }
        match target.take() {
            Some(t) if !t.is_empty() => path = join_remote_path(&parent_remote_path(&path), &t),
            _ => return Ok(None),
        }
    }
    Ok(None)
}

/// Path of the directory that `path` leads to, be it by symbolic links. `None` when that is
/// something else, or when a link is broken.
pub async fn directory_behind_link(
    fs: &dyn RemoteFileSystem,
    path: &str,
) -> CoreResult<Option<String>> {
    let entry = remote(fs.lstat(path).await)?;
    let behind = match entry.kind {
        EntryKind::Symlink => resolve_remote_link(fs, &entry).await?,
        _ => Some(entry),
    };
    Ok(behind.filter(RemoteEntry::is_dir).map(|dir| dir.full_path))
}

/// Path of the file that a link leads to, and not that of another link. `None` when there is none.
async fn file_behind_link(
    fs: &dyn RemoteFileSystem,
    link: &RemoteEntry,
) -> CoreResult<Option<String>> {
    if fs.protocol() == Protocol::Local {
        // What is read by this path is the file.
        return Ok(fs.stat(&link.full_path).await?.is_file().then(|| link.full_path.clone()));
    }
    let mut entry = link.clone();
    for _ in 0..MAX_LINK_HOPS {
        if entry.kind != EntryKind::Symlink {
            return Ok((!entry.is_dir()).then_some(entry.full_path));
        }
        let target = match entry.symlink_target.take().filter(|target| !target.is_empty()) {
            Some(target) => target,
            None => remote(fs.read_link(&entry.full_path).await)?,
        };
        let path = join_remote_path(&parent_remote_path(&entry.full_path), &target);
        entry = match remote(fs.lstat(&path).await) {
            Ok(entry) => entry,
            Err(e) if is_missing(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
    }
    Err(CoreError::InvalidPath(format!("Too many links: {}", link.full_path)))
}

async fn is_remote_link(fs: &dyn RemoteFileSystem, path: &str) -> CoreResult<bool> {
    match fs.lstat(path).await {
        Ok(entry) => Ok(entry.kind == EntryKind::Symlink),
        Err(CoreError::NotFound(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The original writes files over FTP directly. A temporary file would lose the permissions,
/// which FTP servers often do not let change.
fn allows_remote_filepart(protocol: Protocol) -> bool {
    !matches!(
        protocol,
        Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit
    )
}

/// Whether a server can refuse to tell anything about a file and nevertheless take in new content
/// for it. Only for protocols that write the target directly.
fn can_be_write_only(protocol: Protocol) -> bool {
    protocol == Protocol::S3 || !allows_remote_filepart(protocol)
}

fn fits_filepart_suffix(name: &str) -> bool {
    name.len() + FILEPART_SUFFIX.len() <= 255
}

/// Remembers which version of the source a partial file was started from. The records are kept
/// locally; losing them only means that a transfer starts from the beginning.
struct ResumeRecord {
    path: PathBuf,
    /// `None` when the version of the source is not known.
    content: Option<String>,
}

impl ResumeRecord {
    fn new(
        fs: &dyn RemoteFileSystem,
        direction: TransferDirection,
        source: &str,
        partial: &str,
        size: u64,
        modified: Option<SystemTime>,
    ) -> Self {
        let server = format!("{:?}\n{}", fs.protocol(), fs.server_identity());
        let key = match direction {
            // The partial file is on the server, and each server can have one.
            TransferDirection::Upload => format!("{server}\n{partial}"),
            // The local partial file has one record, which tells what server it is from.
            TransferDirection::Download => partial.to_string(),
        };
        let content = modified
            .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
            .map(|m| format!("{size}\n{}\n{source}\n{partial}\n{server}\n", m.as_nanos()));
        Self {
            path: Self::dir().join(hex::encode(Sha256::digest(&key))),
            content,
        }
    }

    #[cfg(not(test))]
    fn dir() -> PathBuf {
        #[cfg(unix)]
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".cache/rustscp/resume");
        }
        std::env::temp_dir().join("rustscp-resume")
    }

    #[cfg(test)]
    fn dir() -> PathBuf {
        // The tests run at the same time and use the same remote paths.
        thread_local! {
            static DIR: tempfile::TempDir = tempfile::tempdir().unwrap();
        }
        DIR.with(|dir| dir.path().to_path_buf())
    }

    /// Whether the partial file can hold data of the current version of the source.
    /// Without a record it can be told only from the contents, so the user has to ask for it.
    fn allows_resume(&self, requested: bool) -> bool {
        match std::fs::read_to_string(&self.path) {
            Ok(stored) => self.content.as_ref() == Some(&stored),
            Err(_) => requested,
        }
    }

    fn save(&self) {
        let Some(content) = &self.content else {
            return self.remove();
        };
        let saved = std::fs::create_dir_all(Self::dir())
            .and_then(|()| std::fs::write(&self.path, content));
        if let Err(e) = saved {
            self.remove();
            warn!(error = %e, "Cannot save the state of a transfer; it will not be resumable");
        }
    }

    fn remove(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn absolute_local_path(path: &Path) -> String {
    std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

pub(crate) async fn absolute_remote_path(fs: &dyn RemoteFileSystem, path: &str) -> CoreResult<String> {
    if fs.protocol() == Protocol::Local {
        let full = Path::new(&fs.pwd().await?).join(path);
        Ok(full.to_string_lossy().into_owned())
    } else if path.starts_with('/') {
        Ok(path.to_string())
    } else {
        Ok(join_remote_path(&fs.pwd().await?, path))
    }
}

async fn read_local_range(path: &Path, start: u64, len: u64) -> std::io::Result<Vec<u8>> {
    let mut file = tokio::fs::File::open(path).await?;
    file.seek(SeekFrom::Start(start)).await?;
    let mut data = Vec::with_capacity(len as usize);
    file.take(len).read_to_end(&mut data).await?;
    Ok(data)
}

/// Whether `len` bytes from `start` are the same in both files. Failing to read the remote file for
/// other reasons than a lost connection counts as a difference.
async fn same_range(
    fs: &dyn RemoteFileSystem,
    remote_path: &str,
    local_path: &Path,
    start: u64,
    len: u64,
) -> CoreResult<bool> {
    let expected = read_local_range(local_path, start, len)
        .await
        .map_err(|e| local_error(local_path, e))?;
    let reader = match remote(fs.open_read(remote_path, start).await) {
        Ok(reader) => reader,
        Err(e) if is_session_error(&e) => return Err(e),
        Err(_) => return Ok(false),
    };
    let mut actual = Vec::with_capacity(len as usize);
    let read = reader.take(len).read_to_end(&mut actual).await;
    read.map_err(CoreError::from_remote_stream)?;
    Ok(actual.len() as u64 == len && actual == expected)
}

/// Whether the remote file of `len` bytes is the beginning of the local file. Compares its start
/// and end, which is enough to recognize another version without reading everything back.
async fn remote_part_matches(
    fs: &dyn RemoteFileSystem,
    remote_path: &str,
    len: u64,
    local_path: &Path,
) -> CoreResult<bool> {
    let tail = len.min(RESUME_VERIFY_BYTES);
    if !same_range(fs, remote_path, local_path, len - tail, tail).await? {
        return Ok(false);
    }
    // Reading only the start means aborting a transfer, which not all FTP servers survive.
    if len == tail || !allows_remote_filepart(fs.protocol()) {
        return Ok(true);
    }
    same_range(fs, remote_path, local_path, 0, tail).await
}

/// Whether `part` is the beginning of `whole`, and how much of it was read. The text mode changes
/// line ends and may remove the BOM, so these do not matter.
///
/// They do matter if it has to be `exact`.
async fn compare_beginning<P, W>(
    part: &mut P,
    part_error: impl Fn(std::io::Error) -> CoreError,
    whole: &mut W,
    whole_error: impl Fn(std::io::Error) -> CoreError,
    exact: bool,
) -> CoreResult<(bool, u64)>
where
    P: AsyncRead + Unpin + ?Sized,
    W: AsyncRead + Unpin + ?Sized,
{
    const BOM: &[u8] = b"\xEF\xBB\xBF";
    let is_compared = |b: &u8| exact || *b != b'\r';
    let mut buf = vec![0u8; 64 * 1024];
    let mut expected: Vec<u8> = Vec::new();
    let mut read = 0u64;
    loop {
        let n = part.read(&mut buf).await.map_err(&part_error)?;
        if n == 0 {
            return Ok((true, read));
        }
        let data: Vec<u8> = buf[..n].iter().copied().filter(is_compared).collect();
        while expected.len() < data.len() + BOM.len() {
            let n = whole.read(&mut buf).await.map_err(&whole_error)?;
            if n == 0 {
                break;
            }
            expected.extend(buf[..n].iter().filter(|b| is_compared(b)));
        }
        if !exact && read == 0 && expected.starts_with(BOM) && data.first() != BOM.first() {
            expected.drain(..BOM.len());
        }
        read += n as u64;
        if !expected.starts_with(&data) {
            return Ok((false, read));
        }
        expected.drain(..data.len());
    }
}

/// Not all FTP servers survive aborting a transfer, so there the rest is read.
async fn end_reading<R>(fs: &dyn RemoteFileSystem, reader: &mut R) -> CoreResult<()>
where
    R: AsyncRead + Unpin + ?Sized,
{
    if !allows_remote_filepart(fs.protocol()) {
        tokio::io::copy(reader, &mut tokio::io::sink())
            .await
            .map_err(CoreError::from_remote_stream)?;
    }
    Ok(())
}

/// Whether the remote file is what an interrupted upload of the local file left behind. It looks
/// newer than the local file, but nothing is lost by replacing it.
pub(crate) async fn is_upload_leftover(
    fs: &dyn RemoteFileSystem,
    remote_path: &str,
    remote_size: u64,
    local_path: &Path,
    local_size: u64,
) -> CoreResult<bool> {
    if remote_size == 0 {
        return Ok(true);
    }
    if remote_size > local_size {
        return Ok(false);
    }
    is_beginning_of_local(fs, remote_path, remote_size, local_path, false).await
}

/// Reads all of the remote file.
async fn is_beginning_of_local(
    fs: &dyn RemoteFileSystem,
    remote_path: &str,
    remote_size: u64,
    local_path: &Path,
    exact: bool,
) -> CoreResult<bool> {
    let read_error = |e| local_error(local_path, e);
    let mut local = tokio::fs::File::open(local_path).await.map_err(read_error)?;
    let mut remote = fs.open_read(remote_path, 0).await?;
    let (same, read) = compare_beginning(
        &mut remote,
        CoreError::from_remote_stream,
        &mut local,
        read_error,
        exact,
    )
    .await?;
    if !same {
        end_reading(fs, &mut remote).await?;
    }
    Ok(same && read == remote_size)
}

/// Reads as much of the remote file as there is in the local one.
async fn is_beginning_of_remote(
    fs: &dyn RemoteFileSystem,
    remote_path: &str,
    local_path: &Path,
    exact: bool,
) -> CoreResult<bool> {
    let read_error = |e| local_error(local_path, e);
    let mut local = tokio::fs::File::open(local_path).await.map_err(read_error)?;
    let mut remote = fs.open_read(remote_path, 0).await?;
    let (same, _) = compare_beginning(
        &mut local,
        read_error,
        &mut remote,
        CoreError::from_remote_stream,
        exact,
    )
    .await?;
    end_reading(fs, &mut remote).await?;
    Ok(same)
}

/// Like [`is_upload_leftover`], but reads only the start and the end of a file that was not
/// converted. `false` also when the server does not let it be read.
pub(crate) async fn is_left_upload(
    fs: &dyn RemoteFileSystem,
    remote_path: &str,
    remote_size: u64,
    local_path: &Path,
    local_size: u64,
) -> CoreResult<bool> {
    let compared = async {
        if remote_size > 0
            && remote_size <= local_size
            && remote_part_matches(fs, remote_path, remote_size, local_path).await?
        {
            return Ok(true);
        }
        is_upload_leftover(fs, remote_path, remote_size, local_path, local_size).await
    };
    unless_unreadable(remote_path, compared.await)
}

/// The same for the local file that an interrupted download of the remote one left behind.
pub(crate) async fn is_left_download(
    fs: &dyn RemoteFileSystem,
    remote_path: &str,
    remote_size: u64,
    local_path: &Path,
    local_size: u64,
) -> CoreResult<bool> {
    if local_size == 0 {
        return Ok(true);
    }
    let compared = async {
        if local_size <= remote_size
            && allows_remote_filepart(fs.protocol())
            && remote_part_matches(fs, remote_path, local_size, local_path).await?
        {
            return Ok(true);
        }
        is_beginning_of_remote(fs, remote_path, local_path, false).await
    };
    unless_unreadable(remote_path, compared.await)
}

fn unless_unreadable(path: &str, compared: CoreResult<bool>) -> CoreResult<bool> {
    match remote(compared) {
        Err(e) if !is_session_error(&e) => {
            warn!(path = %path, error = %e, "Cannot find out whether a file is only incomplete");
            Ok(false)
        }
        result => result,
    }
}

/// Opens the remote file to continue after the `len` bytes that are already in the local file.
/// `None` when these are not the beginning of the remote file.
async fn open_read_after_local_part(
    fs: &dyn RemoteFileSystem,
    remote_path: &str,
    local_path: &Path,
    len: u64,
) -> CoreResult<Option<Box<dyn AsyncRead + Unpin + Send>>> {
    let tail = len.min(RESUME_VERIFY_BYTES);
    if len > tail
        && allows_remote_filepart(fs.protocol())
        && !same_range(fs, remote_path, local_path, 0, tail).await?
    {
        return Ok(None);
    }
    let expected = read_local_range(local_path, len - tail, tail)
        .await
        .map_err(|e| local_error(local_path, e))?;
    let mut reader = match remote(fs.open_read(remote_path, len - tail).await) {
        Ok(reader) => reader,
        Err(e) if is_session_error(&e) => return Err(e),
        Err(_) => return Ok(None),
    };
    // Not `read_exact`, whose error at the end of a shorter file looks like a lost connection.
    let mut actual = Vec::with_capacity(tail as usize);
    let read = (&mut reader).take(tail).read_to_end(&mut actual).await;
    read.map_err(CoreError::from_remote_stream)?;
    Ok((actual == expected).then_some(reader))
}

fn split_filename_stem_ext(name: &str) -> (&str, &str) {
    if let Some(dot) = name.rfind('.') {
        if dot > 0 {
            return (&name[..dot], &name[dot..]);
        }
    }
    (name, "")
}

/// `name.ext` with a mark after the name.
fn marked_local_path(local_path: &Path, mark: &str) -> PathBuf {
    let parent = local_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = local_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let (stem, ext) = split_filename_stem_ext(&file_name);
    parent.join(format!("{stem}{mark}{ext}"))
}

fn resolve_non_colliding_local_path(local_path: &Path) -> CoreResult<PathBuf> {
    for idx in 1..=999u32 {
        let candidate = marked_local_path(local_path, &format!(" ({idx})"));
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Err(e) => return Err(local_error(&candidate, e)),
        }
    }
    Ok(marked_local_path(local_path, &format!("_{}", Uuid::new_v4())))
}

fn apply_case_to_remote_path(remote_path: &str, mode: FilenameCaseMode) -> String {
    if mode == FilenameCaseMode::Unchanged {
        return remote_path.to_string();
    }
    match remote_path.rfind('/') {
        Some(0) => format!("/{}", apply_filename_case(&remote_path[1..], mode)),
        Some(idx) => {
            let parent = &remote_path[..idx];
            let name = &remote_path[idx + 1..];
            if name.is_empty() {
                remote_path.to_string()
            } else {
                join_remote_path(parent, &apply_filename_case(name, mode))
            }
        }
        None => apply_filename_case(remote_path, mode),
    }
}

pub(crate) fn apply_case_to_local_path(local_path: &Path, mode: FilenameCaseMode) -> PathBuf {
    if mode == FilenameCaseMode::Unchanged {
        return local_path.to_path_buf();
    }
    if let Some(name) = local_path.file_name() {
        let transformed = apply_filename_case(&name.to_string_lossy(), mode);
        local_path.with_file_name(transformed)
    } else {
        local_path.to_path_buf()
    }
}

pub(crate) fn is_hidden_local(name: &str, meta: &std::fs::Metadata) -> bool {
    if name.starts_with('.') {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
        if (meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN) != 0 {
            return true;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
    }
    false
}

pub(crate) fn is_hidden_remote(name: &str) -> bool {
    name.starts_with('.')
}

/// Whether the filters let through what the user has chosen itself, see
/// [`TransferHooks::filters_source`]. `size` is `None` for a directory.
fn allows_chosen(
    options: &TransferOptions,
    parent: &str,
    name: &str,
    is_hidden: bool,
    size: Option<u64>,
    modified: Option<SystemTime>,
) -> CoreResult<bool> {
    options.mask.ensure_valid()?;
    let mask = options.mask.rooted_at(&[parent]);
    let is_allowed = !(options.exclude_hidden && is_hidden)
        && match size {
            Some(size) => mask.matches_entry(name, false, Some(size), modified),
            None => mask.should_descend_dir(name),
        };
    if !is_allowed {
        info!(name = %name, dir = %parent, "Excluded from the transfer by the filters");
    }
    Ok(is_allowed)
}

async fn allows_chosen_local(
    options: &TransferOptions,
    path: &Path,
    size: Option<u64>,
    modified: Option<SystemTime>,
) -> CoreResult<bool> {
    let path = PathBuf::from(absolute_local_path(path));
    let Some(name) = path.file_name() else {
        // A whole drive. Windows tells that it is hidden.
        return options.mask.ensure_valid().map(|()| true);
    };
    let name = name.to_string_lossy();
    let parent = path.parent().unwrap_or(Path::new("")).to_string_lossy();
    let own = tokio::fs::symlink_metadata(&path).await;
    let is_hidden = own.is_ok_and(|own| is_hidden_local(&name, &own));
    allows_chosen(options, &parent, &name, is_hidden, size, modified)
}

fn allows_chosen_remote(
    protocol: Protocol,
    options: &TransferOptions,
    path: &str,
    size: Option<u64>,
    modified: Option<SystemTime>,
) -> CoreResult<bool> {
    let separators: &[char] = if protocol == Protocol::Local { &['/', '\\'] } else { &['/'] };
    let path = path.trim_end_matches(separators);
    let (parent, name) = path.rsplit_once(separators).unwrap_or(("", path));
    allows_chosen(options, parent, name, is_hidden_remote(name), size, modified)
}

/// Whether the remote path is the local file itself, in a session with this computer. Opening such
/// a target would empty the source.
async fn is_same_file_here(
    fs: &dyn RemoteFileSystem,
    local: &Path,
    remote: &str,
) -> CoreResult<bool> {
    if fs.protocol() != Protocol::Local {
        return Ok(false);
    }
    let remote = absolute_remote_path(fs, remote).await?;
    Ok(leads_to_same_file(local, Path::new(&remote)).await)
}

/// A directory of this computer that is transferred into itself would grow without end.
async fn refuse_dir_into_itself(
    fs: &dyn RemoteFileSystem,
    direction: TransferDirection,
    local: &Path,
    remote: &str,
) -> CoreResult<()> {
    if fs.protocol() != Protocol::Local {
        return Ok(());
    }
    let remote = PathBuf::from(absolute_remote_path(fs, remote).await?);
    let (source, target) = match direction {
        TransferDirection::Upload => (local, remote.as_path()),
        TransferDirection::Download => (remote.as_path(), local),
    };
    if !is_within(target, source).await {
        return Ok(());
    }
    Err(CoreError::InvalidPath(format!(
        "The directory cannot be transferred into itself: {} to {}",
        source.display(),
        target.display()
    )))
}

async fn resolve_overwrite_policy(
    policy: OverwritePolicy,
    hooks: &TransferHooks,
    query: OverwriteQuery,
    cancel: &CancellationToken,
) -> CoreResult<OverwritePolicy> {
    if policy != OverwritePolicy::Ask {
        return Ok(policy);
    }
    let _turn = match &hooks.prompt_turn {
        Some(turn) => tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(CoreError::Cancelled),
            turn = turn.lock() => Some(turn),
        },
        None => None,
    };
    if let Some(sticky) = &hooks.sticky_overwrite {
        if let Ok(guard) = sticky.lock() {
            if let Some(prev) = *guard {
                return Ok(prev);
            }
        }
    }
    let Some(prompt) = &hooks.overwrite_prompt else {
        return Ok(OverwritePolicy::Overwrite);
    };
    let choice = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        choice = (prompt)(query) => choice,
    };
    match choice {
        OverwriteChoice::Overwrite => Ok(OverwritePolicy::Overwrite),
        OverwriteChoice::OverwriteAll => {
            if let Some(sticky) = &hooks.sticky_overwrite {
                if let Ok(mut guard) = sticky.lock() {
                    *guard = Some(OverwritePolicy::Overwrite);
                }
            }
            Ok(OverwritePolicy::Overwrite)
        }
        OverwriteChoice::Skip => Ok(OverwritePolicy::Skip),
        OverwriteChoice::SkipAll => {
            if let Some(sticky) = &hooks.sticky_overwrite {
                if let Ok(mut guard) = sticky.lock() {
                    *guard = Some(OverwritePolicy::Skip);
                }
            }
            Ok(OverwritePolicy::Skip)
        }
        OverwriteChoice::NewerOnly => Ok(OverwritePolicy::NewerOnly),
        OverwriteChoice::Resume => Ok(OverwritePolicy::Resume),
        OverwriteChoice::Rename => Ok(OverwritePolicy::Rename),
        OverwriteChoice::Cancel => Err(CoreError::Cancelled),
    }
}

/// Pauses before a file is transferred again after a lost connection.
#[cfg(not(test))]
const REPEAT_PAUSES_MS: &[u64] = &[500, 1000, 2000, 5000];
#[cfg(test)]
const REPEAT_PAUSES_MS: &[u64] = &[50];

/// Tells versions of a file apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileVersion {
    size: u64,
    modified: Option<SystemTime>,
}

impl FileVersion {
    fn local(meta: &std::fs::Metadata) -> Self {
        Self {
            size: meta.len(),
            modified: meta.modified().ok(),
        }
    }

    fn remote(entry: &RemoteEntry) -> Self {
        Self {
            size: entry.size,
            modified: entry.modified,
        }
    }

    /// `false` also when it cannot be told.
    fn is_surely(&self, other: &Self) -> bool {
        self.modified.is_some() && self == other
    }
}

/// What an earlier run of the program has done with a target, see [`TransferRest::of_earlier_run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EarlierTarget {
    /// It has arrived, with its time.
    Done,
    /// The whole content is there.
    Complete,
    /// The beginning of the content is there.
    Incomplete,
    /// Something else, or it is not known.
    Other,
}

/// How many times a file may appear in the place of an upload just before it gets its name.
const MAX_NEWCOMERS: usize = 3;

/// Repeated attempts to transfer one file.
#[derive(Default)]
struct Attempts {
    /// Repeats since the last progress.
    count: usize,
    /// When the first attempt after the last progress failed.
    since: Option<Instant>,
    /// The furthest any attempt has got.
    best: u64,
    /// Position in the source up to which the last attempt may have passed on the data. Not
    /// everything has to be written.
    reached: u64,
    /// The content is complete under the final name.
    committed: bool,
    /// The connection was lost and it has not been used successfully since.
    offline: bool,
}

impl Attempts {
    /// The pause before the next attempt, `None` when there is to be none. As in the original, the
    /// count starts again whenever there was some progress.
    fn next_pause(&mut self, policy: RepeatPolicy) -> Option<Duration> {
        let progress = self.reached.saturating_add(u64::from(self.committed));
        if progress > self.best {
            self.best = progress;
            self.count = 0;
            self.since = None;
        }
        let since = *self.since.get_or_insert_with(Instant::now);
        let index = self.count.min(REPEAT_PAUSES_MS.len() - 1);
        let mut pause = Duration::from_millis(REPEAT_PAUSES_MS[index]);
        match policy {
            RepeatPolicy::Never | RepeatPolicy::Elsewhere => return None,
            RepeatPolicy::Times(limit) if self.count >= limit => return None,
            RepeatPolicy::Times(_) => {}
            RepeatPolicy::Within(limit) => {
                let left = limit.checked_sub(since.elapsed()).filter(|t| !t.is_zero())?;
                pause = pause.min(left);
            }
        }
        self.count += 1;
        Some(pause)
    }
}

/// Error of a local file, with its path.
fn local_error(path: &Path, error: std::io::Error) -> CoreError {
    let text = format!("{}: {error}", path.display());
    CoreError::Io(std::io::Error::new(error.kind(), text))
}

/// Result of an operation of the server, with a lost connection recognized however it is reported.
pub(crate) fn remote<T>(result: CoreResult<T>) -> CoreResult<T> {
    result.map_err(|e| match e {
        CoreError::Io(e) => CoreError::from_remote_stream(e),
        e => e,
    })
}

/// Whether there is surely nothing with this path.
pub(crate) fn is_missing(error: &CoreError) -> bool {
    match error {
        CoreError::NotFound(_) => true,
        CoreError::Io(e) => e.kind() == std::io::ErrorKind::NotFound,
        _ => false,
    }
}

/// Whether there is no space for another file. Not every protocol has a code for that.
fn is_full(error: &CoreError) -> bool {
    match error {
        CoreError::Io(e) => matches!(
            e.kind(),
            std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
        ),
        CoreError::Protocol(text) => {
            let text = text.to_ascii_lowercase();
            ["no space left", "disk full", "quota exceeded"].iter().any(|s| text.contains(s))
        }
        _ => false,
    }
}

/// The error with one more sentence.
pub(crate) fn with_note(error: CoreError, note: &str) -> CoreError {
    match error {
        CoreError::ConnectionLost(text) => CoreError::ConnectionLost(format!("{text}. {note}")),
        CoreError::AuthFailed(text) => CoreError::AuthFailed(format!("{text}. {note}")),
        CoreError::PermissionDenied(text) => CoreError::PermissionDenied(format!("{text}. {note}")),
        CoreError::NotFound(text) => CoreError::NotFound(format!("{text}. {note}")),
        CoreError::Protocol(text) => CoreError::Protocol(format!("{text}. {note}")),
        CoreError::HostKeyMismatch { host, port, reason } => CoreError::HostKeyMismatch {
            host,
            port,
            reason: format!("{reason}. {note}"),
        },
        CoreError::Io(e) => {
            CoreError::Io(std::io::Error::new(e.kind(), format!("{e}. {note}")))
        }
        e => CoreError::Protocol(format!("{e}. {note}")),
    }
}

/// A cancelled transfer has to stay one.
fn with_note_unless_cancelled(error: CoreError, note: &str) -> CoreError {
    match error {
        CoreError::Cancelled => error,
        error => with_note(error, note),
    }
}

/// Runs a command on the server, and again when the connection was lost, as long as the session is
/// worth waiting for. `tell` gets the reason while it waits, and `None` when it goes on.
///
/// Only for commands that can be repeated, as one can be done although its answer was lost. After
/// a cancel none is started, and a running one is waited for as by [`finish_or_cancel`].
pub(crate) async fn insist<T, F>(
    fs: &dyn RemoteFileSystem,
    cancel: &CancellationToken,
    tell: impl Fn(Option<&str>),
    operation: impl Fn() -> F,
) -> CoreResult<T>
where
    F: Future<Output = CoreResult<T>>,
{
    let mut attempts = Attempts {
        // The session may have tried to restore the connection for the whole time limit already.
        since: Some(Instant::now()),
        ..Default::default()
    };
    loop {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let result = finish_or_cancel(cancel, operation()).await;
        let result = remote(result.unwrap_or(Err(CoreError::Cancelled)));
        let Err(CoreError::ConnectionLost(reason)) = &result else {
            if attempts.count > 0 {
                tell(None);
            }
            return result;
        };
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let Some(pause) = attempts.next_pause(fs.repeat_policy()) else {
            return result;
        };
        warn!(attempt = attempts.count, reason = %reason, "Connection lost; repeating the operation");
        tell(Some(reason));
        sleep_or_cancel(cancel, pause).await?;
    }
}

async fn sleep_or_cancel(cancel: &CancellationToken, pause: Duration) -> CoreResult<()> {
    or_cancel(cancel, async {
        tokio::time::sleep(pause).await;
        Ok(())
    })
    .await
}

/// Not for operations that must not be interrupted halfway, such as a rename.
async fn or_cancel<T>(
    cancel: &CancellationToken,
    operation: impl Future<Output = CoreResult<T>>,
) -> CoreResult<T> {
    tokio::select! {
        biased;
        result = operation => result,
        _ = cancel.cancelled() => Err(CoreError::Cancelled),
    }
}

/// How long an operation may still take after a cancel.
const CANCEL_GRACE: Duration = Duration::from_secs(1);

/// Waits for an operation. After a cancel only for a moment, in which most of them end, so that it
/// is known whether they were done. `None` when it was given up then.
pub(crate) async fn finish_or_cancel<T>(
    cancel: &CancellationToken,
    operation: impl Future<Output = T>,
) -> Option<T> {
    tokio::pin!(operation);
    tokio::select! {
        biased;
        result = &mut operation => return Some(result),
        _ = cancel.cancelled() => {}
    }
    tokio::time::timeout(CANCEL_GRACE, operation).await.ok()
}

fn has_changed(path: &str) -> CoreError {
    CoreError::Protocol(format!(
        "{path} has changed while it was being transferred, so it was not deleted"
    ))
}

fn has_changed_target(path: &str) -> CoreError {
    CoreError::Protocol(format!("{path} has just been changed, so it was not overwritten"))
}

/// The last step of moving a file to the server.
async fn delete_moved_local_file(path: &Path) -> CoreResult<()> {
    let is_link = tokio::fs::symlink_metadata(path)
        .await
        .is_ok_and(|meta| meta.file_type().is_symlink());
    if !is_link {
        clear_readonly_on_windows(path);
    }
    match tokio::fs::remove_file(path).await {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            let text = format!("it was transferred, but it cannot be deleted: {e}");
            Err(local_error(path, std::io::Error::new(e.kind(), text)))
        }
        _ => Ok(()),
    }
}

/// A file that was transferred, or skipped.
struct FileResult {
    outcome: FileTransferOutcome,
    /// Version of the source.
    version: FileVersion,
    /// The real target. Its name can differ from the requested one.
    target: String,
}

/// Transfer of one file.
struct FileJob<'a> {
    fs: &'a dyn RemoteFileSystem,
    direction: TransferDirection,
    local_path: &'a Path,
    remote_path: &'a str,
    options: &'a TransferOptions,
    item_id: Uuid,
    progress_tx: Option<&'a mpsc::UnboundedSender<TransferProgress>>,
    cancel: CancellationToken,
    hooks: &'a TransferHooks,
    /// The source is going to be deleted.
    moves: bool,
}

impl FileJob<'_> {
    /// A stream can end early without an error. Then the source has to stay.
    fn check_complete(&self, transferred: u64, version: &FileVersion, ascii: bool) -> CoreResult<()> {
        if !self.moves || ascii || transferred >= version.size {
            return Ok(());
        }
        Err(CoreError::Protocol(format!(
            "Only {transferred} of {} bytes of {} were transferred, so it was not deleted",
            version.size,
            self.source()
        )))
    }

    /// Also tells which version of the source was transferred.
    async fn run(&self) -> CoreResult<(FileTransferOutcome, FileVersion)> {
        let result = match self.direction {
            TransferDirection::Upload => self.upload().await,
            TransferDirection::Download => self.download().await,
        };
        self.report(&result);
        result.map(|done| (done.outcome, done.version))
    }

    fn report(&self, result: &CoreResult<FileResult>) {
        let Some(report) = &self.hooks.report else {
            return;
        };
        let (target, result) = match result {
            Ok(done) => match done.outcome {
                FileTransferOutcome::Transferred(bytes) => (done.target.clone(), Ok(bytes)),
                FileTransferOutcome::Skipped => return,
            },
            Err(e) => (self.requested_target(), Err(e.to_string())),
        };
        let _ = report.send(ItemReport {
            action: match self.direction {
                TransferDirection::Upload => ItemAction::Upload,
                TransferDirection::Download => ItemAction::Download,
            },
            path: self.source(),
            target: Some(target),
            result,
        });
    }

    /// Deletes the source once it is complete in the target.
    async fn run_move(&self) -> CoreResult<FileTransferOutcome> {
        let (outcome, version) = self.run().await?;
        if matches!(outcome, FileTransferOutcome::Transferred(_)) {
            let deleted = self.delete_source(None, &version).await;
            if deleted.is_err() {
                self.remember_moved(version);
            }
            deleted?;
        }
        Ok(outcome)
    }

    /// Deletes the source of which this version was transferred. If anything was written to it since
    /// then, that is not in the target, and so the source stays. `link` is the symbolic link on the
    /// server by which it was found. Then only the link is deleted.
    async fn delete_source(&self, link: Option<&str>, version: &FileVersion) -> CoreResult<()> {
        let error = match self.source_version(version.size).await {
            Ok(Some(now)) if now != *version => has_changed(&self.source()),
            Ok(_) => return self.delete_unchanged_source(link, version).await,
            Err(error) => error,
        };
        if self.direction == TransferDirection::Download {
            self.report_deletion(link.unwrap_or(self.remote_path), Err(&error));
        }
        Err(error)
    }

    async fn delete_unchanged_source(
        &self,
        link: Option<&str>,
        version: &FileVersion,
    ) -> CoreResult<()> {
        if self.direction == TransferDirection::Upload {
            return delete_moved_local_file(self.local_path).await;
        }
        let (path, size) = (link.unwrap_or(self.remote_path), version.size);
        let was_tried = AtomicBool::new(false);
        let removal = || {
            let is_repeated = was_tried.swap(true, Ordering::SeqCst);
            async move {
                // It may have been deleted, and only the answer was lost with the connection.
                if is_repeated && self.is_deleted(path, version).await? {
                    return Ok(());
                }
                self.fs.remove_file_once(path).await
            }
        };
        let result = match self.insist(size, size, removal).await {
            Err(e) if is_missing(&e) => Ok(()),
            result => result,
        };
        self.report_deletion(path, result.as_ref().copied());
        result
    }

    /// Whether the source, or the link to it, is not on the server any more. Fails when there is
    /// something else now, which was not transferred.
    async fn is_deleted(&self, path: &str, version: &FileVersion) -> CoreResult<bool> {
        let is_link = path != self.remote_path;
        let found = if is_link {
            self.fs.lstat(path).await
        } else {
            self.fs.stat(path).await
        };
        match found {
            Ok(now) if is_link && now.kind == EntryKind::Symlink => Ok(false),
            // Some servers show a link as the file it leads to.
            Ok(now) if FileVersion::remote(&now) == *version => Ok(false),
            Ok(_) => Err(has_changed(path)),
            Err(e) if is_missing(&e) => Ok(true),
            Err(e) => Err(e),
        }
    }

    fn report_deletion(&self, path: &str, result: Result<(), &CoreError>) {
        if let Some(report) = &self.hooks.report {
            let _ = report.send(ItemReport {
                action: ItemAction::DeleteRemote,
                path: path.to_string(),
                target: None,
                result: result.map(|()| 0).map_err(|e| e.to_string()),
            });
        }
    }

    /// Only the source is left to be deleted.
    fn remember_moved(&self, version: FileVersion) {
        if let Some(rest) = &self.hooks.rest {
            rest.set_remaining(RemainingTransfer(Remaining::MovedFile {
                direction: self.direction,
                local: self.local_path.to_path_buf(),
                remote: self.remote_path.to_string(),
                version,
            }));
        }
    }

    /// `None` when the source does not exist any more. `position` is how much was transferred.
    async fn source_version(&self, position: u64) -> CoreResult<Option<FileVersion>> {
        match self.direction {
            TransferDirection::Upload => {
                let meta = local_metadata(self.local_path).await?;
                Ok(meta.as_ref().map(FileVersion::local))
            }
            TransferDirection::Download => {
                let stat = || self.fs.stat(self.remote_path);
                match self.insist(position, position, stat).await {
                    Ok(entry) => Ok(Some(FileVersion::remote(&entry))),
                    Err(CoreError::NotFound(_)) => Ok(None),
                    Err(e) => Err(e),
                }
            }
        }
    }

    fn source(&self) -> String {
        match self.direction {
            TransferDirection::Upload => self.local_path.to_string_lossy().into_owned(),
            TransferDirection::Download => self.remote_path.to_string(),
        }
    }

    fn requested_target(&self) -> String {
        match self.direction {
            TransferDirection::Upload => self.remote_path.to_string(),
            TransferDirection::Download => self.local_path.to_string_lossy().into_owned(),
        }
    }

    /// See [`insist`]. For what is done before the content is transferred, or after that.
    async fn insist<T, F>(
        &self,
        position: u64,
        total: u64,
        operation: impl Fn() -> F,
    ) -> CoreResult<T>
    where
        F: Future<Output = CoreResult<T>>,
    {
        let tell = |reason: Option<&str>| {
            let reason = reason.map(str::to_string);
            self.emit_connection(&self.requested_target(), position, total, reason);
        };
        insist(self.fs, &self.cancel, tell, operation).await
    }

    /// Finished, or there was nothing to do.
    fn emit_completed(&self, destination: &str, total_bytes: u64) {
        emit_progress(
            self.progress_tx,
            self.item_id,
            self.direction,
            self.source(),
            destination.to_string(),
            total_bytes,
            total_bytes,
            0,
            TransferStatus::Completed,
            None,
        );
    }

    /// It was cancelled, but there is something that the user has to know.
    fn emit_cancelled(&self, destination: &str, position: u64, total: u64, note: String) {
        emit_progress(
            self.progress_tx,
            self.item_id,
            self.direction,
            self.source(),
            destination.to_string(),
            position,
            total,
            0,
            TransferStatus::Cancelled,
            Some(note),
        );
    }

    /// `reconnecting` tells why the connection was lost. `None` means that it works again.
    fn emit_connection(
        &self,
        destination: &str,
        position: u64,
        total: u64,
        reconnecting: Option<String>,
    ) {
        if let Some(tx) = self.progress_tx {
            let _ = tx.send(TransferProgress {
                item_id: self.item_id,
                direction: self.direction,
                source: self.source(),
                destination: destination.to_string(),
                bytes_transferred: position,
                total_bytes: total,
                speed_bps: 0,
                eta_secs: None,
                status: TransferStatus::Running,
                error: None,
                reconnecting,
            });
        }
    }

    fn copy_params(&self, destination: &str, offset: u64, total_bytes: u64) -> StreamCopyParams {
        StreamCopyParams {
            item_id: self.item_id,
            direction: self.direction,
            source: self.source(),
            destination: destination.to_string(),
            local_path: self.local_path.to_path_buf(),
            initial_offset: offset,
            total_bytes,
            speed_limit_bps: self.options.speed_limit_bps,
            speed_limit_override: self.hooks.speed_limit_override.clone(),
            crlf_transform: None,
            strip_utf8_bom: false,
            pause_flag: self.hooks.pause.clone(),
            secondary_pause: self.hooks.secondary_pause.clone(),
        }
    }

    /// After a lost connection waits before the next attempt. Otherwise returns the error to end
    /// with.
    async fn wait_to_repeat(
        &self,
        attempts: &mut Attempts,
        destination: &str,
        total: u64,
        error: CoreError,
    ) -> CoreResult<()> {
        let CoreError::ConnectionLost(reason) = &error else {
            return Err(error);
        };
        attempts.offline = true;
        if self.cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let Some(pause) = attempts.next_pause(self.fs.repeat_policy()) else {
            return Err(error);
        };
        warn!(
            source = %self.source(),
            position = attempts.reached,
            attempt = attempts.count,
            reason = %reason,
            "Transfer interrupted by a lost connection; reconnecting to go on with it"
        );
        self.emit_connection(destination, attempts.reached, total, Some(reason.clone()));
        sleep_or_cancel(&self.cancel, pause).await
    }

    /// Whether the server cannot be asked to clean up after `error`, because it would have to be
    /// connected only for that.
    fn is_offline(&self, attempts: &Attempts, error: &CoreError) -> bool {
        let lost = match error {
            // Not by the user of the transfer, so it was the login that was cancelled.
            CoreError::Cancelled => attempts.offline || !self.cancel.is_cancelled(),
            e => is_session_error(e),
        };
        lost && self.fs.repeat_policy() != RepeatPolicy::Never
    }

    /// An answer of the server is waited for also after a cancel, but then no target is opened.
    fn check_cancelled(&self) -> CoreResult<()> {
        if self.cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        Ok(())
    }

    /// By the filters, so that nothing was looked for in the target.
    fn excluded(&self, version: FileVersion) -> FileResult {
        FileResult {
            outcome: FileTransferOutcome::Skipped,
            version,
            target: self.requested_target(),
        }
    }

    fn skipped(&self, target: String, version: FileVersion) -> FileResult {
        self.emit_completed(&target, version.size);
        FileResult {
            outcome: FileTransferOutcome::Skipped,
            version,
            target,
        }
    }

    /// What to do when the target is the source itself. `true` to skip it, `false` when it gets
    /// another name.
    fn skips_itself(&self) -> CoreResult<bool> {
        match self.options.overwrite {
            OverwritePolicy::Skip => Ok(true),
            OverwritePolicy::Rename if !self.moves => Ok(false),
            _ => Err(CoreError::InvalidPath(format!(
                "Source and target are the same: {}",
                self.source()
            ))),
        }
    }

    async fn upload(&self) -> CoreResult<FileResult> {
        let (fs, options, local_path) = (self.fs, self.options, self.local_path);
        let local_meta = tokio::fs::metadata(local_path)
            .await
            .map_err(|e| local_error(local_path, e))?;
        let version = FileVersion::local(&local_meta);
        let total_bytes = version.size;
        if self.hooks.filters_source
            && !allows_chosen_local(options, local_path, Some(total_bytes), version.modified).await?
        {
            return Ok(self.excluded(version));
        }
        let ascii = options.use_ascii_for_file(&self.source(), total_bytes, version.modified);

        // Check overwrite policy against existing remote file (after applying filename case)
        let mut target = apply_case_to_remote_path(self.remote_path, options.filename_case);
        let mut effective_overwrite = options.overwrite;
        let mut replaced: Option<RemoteEntry> = None;
        // The target was left incomplete by an earlier run of this transfer.
        let mut goes_on = false;
        // It is complete already.
        let mut is_complete = false;
        let mut query = OverwriteQuery {
            direction: TransferDirection::Upload,
            source_path: self.source(),
            dest_path: target.clone(),
            source_size: total_bytes,
            dest_size: 0,
            source_mtime: version.modified,
            dest_mtime: None,
            dest_unknown: false,
        };
        let ask = |query| resolve_overwrite_policy(options.overwrite, self.hooks, query, &self.cancel);
        match self.insist(0, total_bytes, || fs.stat(&target)).await {
            Ok(existing) => {
                if is_same_file_here(fs, local_path, &target).await? && self.skips_itself()? {
                    return Ok(self.skipped(target, version));
                }
                let earlier = self.earlier_upload(&target, &existing, &version, ascii).await?;
                if earlier == EarlierTarget::Done {
                    return Ok(self.skipped(target, version));
                }
                is_complete = earlier == EarlierTarget::Complete;
                goes_on = earlier != EarlierTarget::Other
                    || self.is_own_leftover(&target, &existing, total_bytes).await?;
                if goes_on {
                    effective_overwrite = OverwritePolicy::Overwrite;
                } else {
                    query.dest_size = existing.size;
                    query.dest_mtime = existing.modified;
                    effective_overwrite = ask(query).await?;
                }
                let skips = match effective_overwrite {
                    OverwritePolicy::Skip => true,
                    OverwritePolicy::NewerOnly => {
                        is_not_newer_than(version.modified, self.hooks.local_time(existing.modified))
                    }
                    OverwritePolicy::Resume => existing.size >= total_bytes,
                    OverwritePolicy::Rename
                    | OverwritePolicy::Overwrite
                    | OverwritePolicy::Ask => false,
                };
                if skips
                    && self.may_be_incomplete(effective_overwrite, local_path, &target)
                    && self.is_leftover(&target, &existing, total_bytes).await?
                {
                    (goes_on, effective_overwrite) = (true, OverwritePolicy::Overwrite);
                } else if skips {
                    return Ok(self.skipped(target, version));
                }
                if effective_overwrite == OverwritePolicy::Rename {
                    let earlier;
                    (target, replaced, earlier) =
                        self.free_remote_name(&target, &version, ascii).await?;
                    if earlier == EarlierTarget::Done {
                        return Ok(self.skipped(target, version));
                    }
                    is_complete = earlier == EarlierTarget::Complete;
                    goes_on = replaced.is_some();
                } else {
                    replaced = Some(existing);
                }
            }
            Err(CoreError::NotFound(_)) => {}
            // An account may be allowed to write only, and then it learns nothing about the target.
            Err(e @ CoreError::PermissionDenied(_))
                if can_be_write_only(fs.protocol())
                    && match options.overwrite {
                        OverwritePolicy::Overwrite => true,
                        // Without a question, nobody has agreed that a file may get lost.
                        OverwritePolicy::Ask => self.hooks.overwrite_prompt.is_some(),
                        _ => false,
                    } =>
            {
                if let Some(bin) = &self.hooks.recycle_overwritten {
                    if !self.insist(0, total_bytes, || bin.is_exempt(fs, &target)).await? {
                        let note = "An old version could not be moved to the recycle bin";
                        return Err(with_note(e, note));
                    }
                }
                query.dest_unknown = true;
                match ask(query).await? {
                    OverwritePolicy::Overwrite | OverwritePolicy::Ask => {}
                    OverwritePolicy::Skip => return Ok(self.skipped(target, version)),
                    // Not possible without knowing the target.
                    _ => return Err(e),
                }
            }
            // It may be there, so the overwrite policy must not be skipped.
            Err(e) => return Err(e),
        }
        let bin = self.bin_for(&target, replaced.as_ref(), total_bytes).await?;
        let is_own = goes_on
            || match &replaced {
                Some(old) if bin.is_some() => {
                    was_left_incomplete(fs, self.direction, local_path, &target)
                        && self.is_leftover(&target, old, total_bytes).await?
                }
                _ => false,
            };
        // As long as nothing else is there, the old version is still the one of an earlier run.
        let recycled = self.hooks.rest.as_ref().and_then(|rest| rest.recycled(&target));
        let recycled = recycled.filter(|_| goes_on || replaced.is_none());
        self.check_cancelled()?;

        // Everything the user decides is decided now and holds for all attempts.
        let upload = Upload {
            job: self,
            target,
            replaced,
            bin,
            is_own,
            resume_requested: effective_overwrite == OverwritePolicy::Resume,
            goes_on,
            reports_lost_details: fs.repeat_policy() != RepeatPolicy::Never,
        };
        let mut state = UploadState::new(local_meta, version, ascii);
        upload.remember_recycled(recycled.clone());
        if let Some(old) = recycled {
            state.old = OldVersion::Moved(old);
        }
        if is_complete {
            (state.attempts.committed, state.attempts.reached) = (true, total_bytes);
            state.mode_to_restore = upload.kept_mode(&state);
            upload.target_finished(&mut state);
            upload.remember_recycled(None);
        }
        loop {
            let error = match upload.attempt(&mut state).await {
                Ok(()) => {
                    self.check_complete(state.attempts.reached, &state.version, ascii)?;
                    self.emit_completed(&upload.target, state.version.size);
                    return Ok(FileResult {
                        outcome: FileTransferOutcome::Transferred(state.bytes),
                        version: state.version,
                        target: upload.target,
                    });
                }
                Err(e) => e,
            };
            let total = state.version.size;
            let attempts = &mut state.attempts;
            if let Err(e) = self.wait_to_repeat(attempts, &upload.target, total, error).await {
                upload.clean_up(&mut state, &e).await;
                let e = match &state.kept_part {
                    Some(KeptPart { path, .. }) if !state.attempts.committed => {
                        with_note(e, &format!("The complete new content is on the server in '{path}'"))
                    }
                    _ => e,
                };
                return Err(match &state.old {
                    OldVersion::Moved(old) if !state.attempts.committed => {
                        let note = format!("The old version is in the recycle bin as '{}'", old.path);
                        warn!(path = %upload.target, error = %e, "Not uploaded. {note}");
                        if matches!(e, CoreError::Cancelled) {
                            // The error has no text of its own.
                            self.emit_cancelled(&upload.target, state.attempts.reached, total, note.clone());
                        }
                        with_note_unless_cancelled(e, &note)
                    }
                    _ => e,
                });
            }
        }
    }

    /// Whether the file is an incomplete one that an earlier run of this transfer has written, so
    /// that nothing is lost by completing it.
    async fn is_own_leftover(
        &self,
        path: &str,
        existing: &RemoteEntry,
        total: u64,
    ) -> CoreResult<bool> {
        let rest = self.hooks.rest.as_ref();
        if !rest.is_some_and(|rest| rest.is_half_written(self.direction, path)) {
            return Ok(false);
        }
        self.is_leftover(path, existing, total).await
    }

    async fn is_leftover(&self, path: &str, existing: &RemoteEntry, total: u64) -> CoreResult<bool> {
        let compare =
            || Box::pin(is_left_upload(self.fs, path, existing.size, self.local_path, total));
        self.insist(0, total, compare).await
    }

    /// Whether an earlier run of the program has transferred this file here already, or a part of it.
    /// All of the content is compared, because that is not known from anything else, and the source
    /// of a file that is moved is deleted then.
    async fn earlier_upload(
        &self,
        path: &str,
        existing: &RemoteEntry,
        version: &FileVersion,
        ascii: bool,
    ) -> CoreResult<EarlierTarget> {
        if !self.is_of_earlier_run() || !existing.is_file() {
            return Ok(EarlierTarget::Other);
        }
        let time = self.hooks.local_time(existing.modified);
        if existing.size == version.size
            && self.keeps_time(version.modified, time, existing.time_precision)
        {
            return Ok(EarlierTarget::Done);
        }
        let compare = || {
            Box::pin(async {
                if existing.size == 0 {
                    return Ok(true);
                }
                if existing.size > version.size {
                    return Ok(false);
                }
                let (fs, local) = (self.fs, self.local_path);
                let same = is_beginning_of_local(fs, path, existing.size, local, !ascii).await;
                unless_unreadable(path, same)
            })
        };
        let is_beginning = self.insist(0, version.size, compare).await?;
        Ok(Self::earlier_target(is_beginning, existing.size == version.size, ascii))
    }

    /// See [`earlier_upload`](Self::earlier_upload).
    async fn earlier_download(
        &self,
        path: &Path,
        existing: &std::fs::Metadata,
        source: &RemoteEntry,
        ascii: bool,
    ) -> CoreResult<EarlierTarget> {
        if !self.is_of_earlier_run() || !existing.is_file() {
            return Ok(EarlierTarget::Other);
        }
        let (size, time) = (existing.len(), self.hooks.local_time(source.modified));
        if size == source.size
            && self.keeps_time(time, existing.modified().ok(), TimePrecision::Second)
        {
            return Ok(EarlierTarget::Done);
        }
        let compare = || {
            Box::pin(async {
                if size == 0 {
                    return Ok(true);
                }
                if size > source.size && !ascii {
                    return Ok(false);
                }
                let same = is_beginning_of_remote(self.fs, self.remote_path, path, !ascii).await;
                unless_unreadable(self.remote_path, same)
            })
        };
        let is_beginning = self.insist(0, source.size, compare).await?;
        Ok(Self::earlier_target(is_beginning, size == source.size, ascii))
    }

    fn earlier_target(is_beginning: bool, same_size: bool, ascii: bool) -> EarlierTarget {
        match is_beginning {
            false => EarlierTarget::Other,
            // The converted content does not tell whether something is missing.
            true if same_size && !ascii => EarlierTarget::Complete,
            true => EarlierTarget::Incomplete,
        }
    }

    fn is_of_earlier_run(&self) -> bool {
        self.hooks.rest.as_ref().is_some_and(TransferRest::is_of_earlier_run)
    }

    /// Whether the time of the target is the one that this transfer gives it. For a file that is
    /// moved that is not enough.
    fn keeps_time(
        &self,
        source: Option<SystemTime>,
        target: Option<SystemTime>,
        precision: TimePrecision,
    ) -> bool {
        let times = to_unix_secs(source).zip(to_unix_secs(target));
        !self.moves
            && self.options.preserve_timestamp
            && times.is_some_and(|(source, target)| precision.compare(source, target).is_eq())
    }

    /// Where the old version of a target goes to before it is overwritten. `None` when that is not
    /// wanted. Another program may still create a target that is not there yet.
    async fn bin_for(
        &self,
        target: &str,
        old: Option<&RemoteEntry>,
        total: u64,
    ) -> CoreResult<Option<&RecycleBin>> {
        let Some(bin) = &self.hooks.recycle_overwritten else {
            return Ok(None);
        };
        // Found out before anything is sent.
        let is_exempt =
            old.is_some() && self.insist(0, total, || bin.is_exempt(self.fs, target)).await?;
        Ok(Some(bin).filter(|_| !is_exempt))
    }

    /// Whether a target that would be skipped could be just an incomplete one that another transfer
    /// of this process has left. Does not concern files about which the user was asked.
    fn may_be_incomplete(&self, policy: OverwritePolicy, local: &Path, remote: &str) -> bool {
        (policy == OverwritePolicy::NewerOnly || self.options.overwrite == OverwritePolicy::Skip)
            && was_left_incomplete(self.fs, self.direction, local, remote)
    }

    /// A name that is not used yet, or that of an incomplete file of this transfer.
    async fn free_remote_name(
        &self,
        remote_path: &str,
        version: &FileVersion,
        ascii: bool,
    ) -> CoreResult<(String, Option<RemoteEntry>, EarlierTarget)> {
        let total = version.size;
        let (parent_opt, file_name) = match remote_path.rfind('/') {
            Some(0) => (Some("/"), &remote_path[1..]),
            Some(idx) => (Some(&remote_path[..idx]), &remote_path[idx + 1..]),
            None => (None, remote_path),
        };
        let file_name = if file_name.is_empty() {
            "file"
        } else {
            file_name
        };
        let (stem, ext) = split_filename_stem_ext(file_name);
        let build = |name: String| match parent_opt {
            Some(p) => join_remote_path(p, &name),
            None => name,
        };
        for idx in 1..=999u32 {
            let candidate = build(format!("{stem} ({idx}){ext}"));
            match self.insist(0, total, || self.fs.stat(&candidate)).await {
                Ok(existing) => {
                    let earlier =
                        self.earlier_upload(&candidate, &existing, version, ascii).await?;
                    if earlier != EarlierTarget::Other
                        || self.is_own_leftover(&candidate, &existing, total).await?
                    {
                        return Ok((candidate, Some(existing), earlier));
                    }
                }
                Err(CoreError::NotFound(_)) => return Ok((candidate, None, EarlierTarget::Other)),
                Err(e) => return Err(e),
            }
        }
        let unique = build(format!("{stem}_{}{ext}", Uuid::new_v4()));
        Ok((unique, None, EarlierTarget::Other))
    }

    /// A name that is not used yet, or that of a file of an earlier run of the program.
    async fn free_local_name(
        &self,
        local_path: &Path,
        source: &RemoteEntry,
        ascii: bool,
    ) -> CoreResult<(PathBuf, EarlierTarget)> {
        for idx in 1..=999u32 {
            if !self.is_of_earlier_run() {
                break;
            }
            let candidate = marked_local_path(local_path, &format!(" ({idx})"));
            let Some(existing) = local_metadata(&candidate).await? else {
                break;
            };
            let earlier = self.earlier_download(&candidate, &existing, source, ascii).await?;
            if earlier != EarlierTarget::Other {
                return Ok((candidate, earlier));
            }
        }
        Ok((resolve_non_colliding_local_path(local_path)?, EarlierTarget::Other))
    }

    async fn download(&self) -> CoreResult<FileResult> {
        let (fs, options) = (self.fs, self.options);
        let remote_meta = self.insist(0, 0, || fs.stat(self.remote_path)).await?;
        let version = FileVersion::remote(&remote_meta);
        let total_bytes = version.size;
        if self.hooks.filters_source {
            let (path, size) = (self.remote_path, Some(total_bytes));
            if !allows_chosen_remote(fs.protocol(), options, path, size, version.modified)? {
                return Ok(self.excluded(version));
            }
        }

        let cased_local_path = apply_case_to_local_path(self.local_path, options.filename_case);
        let mut target = cased_local_path.clone();
        let mut effective_overwrite = options.overwrite;
        let ascii = options.use_ascii_for_file(self.remote_path, total_bytes, version.modified);
        // What an earlier run of the program has left there.
        let mut earlier = EarlierTarget::Other;
        // Any other error than a missing file ends here, so that the overwrite policy is not skipped.
        if let Some(local_meta) = local_metadata(&cased_local_path).await? {
            if is_same_file_here(fs, &cased_local_path, self.remote_path).await?
                && self.skips_itself()?
            {
                return Ok(self.skipped(target.to_string_lossy().into_owned(), version));
            }
            earlier =
                self.earlier_download(&cased_local_path, &local_meta, &remote_meta, ascii).await?;
            if earlier == EarlierTarget::Done {
                return Ok(self.skipped(target.to_string_lossy().into_owned(), version));
            }
            let (local_mtime, len) = (local_meta.modified().ok(), local_meta.len());
            let compare = || {
                let path = &cased_local_path;
                Box::pin(is_left_download(fs, self.remote_path, total_bytes, path, len))
            };
            let is_leftover = || self.insist(0, total_bytes, compare);
            let rest = self.hooks.rest.as_ref();
            let shown_target = cased_local_path.to_string_lossy();
            let is_own =
                rest.is_some_and(|rest| rest.is_half_written(self.direction, &shown_target));
            effective_overwrite = if earlier != EarlierTarget::Other
                || (is_own && is_leftover().await?)
            {
                OverwritePolicy::Overwrite
            } else {
                resolve_overwrite_policy(
                    options.overwrite,
                    self.hooks,
                    OverwriteQuery {
                        direction: TransferDirection::Download,
                        source_path: self.source(),
                        dest_path: shown_target.into_owned(),
                        source_size: total_bytes,
                        dest_size: local_meta.len(),
                        source_mtime: version.modified,
                        dest_mtime: local_mtime,
                        dest_unknown: false,
                    },
                    &self.cancel,
                )
                .await?
            };
            let skips = match effective_overwrite {
                OverwritePolicy::Skip => true,
                OverwritePolicy::NewerOnly => {
                    is_not_newer_than(self.hooks.local_time(version.modified), local_mtime)
                }
                OverwritePolicy::Resume => local_meta.len() >= total_bytes,
                OverwritePolicy::Rename | OverwritePolicy::Overwrite | OverwritePolicy::Ask => {
                    false
                }
            };
            if skips
                && self.may_be_incomplete(effective_overwrite, &cased_local_path, self.remote_path)
                && is_leftover().await?
            {
                effective_overwrite = OverwritePolicy::Overwrite;
            } else if skips {
                return Ok(self.skipped(target.to_string_lossy().into_owned(), version));
            }
            if effective_overwrite == OverwritePolicy::Rename {
                (target, earlier) =
                    self.free_local_name(&cased_local_path, &remote_meta, ascii).await?;
                if earlier == EarlierTarget::Done {
                    return Ok(self.skipped(target.to_string_lossy().into_owned(), version));
                }
                if earlier != EarlierTarget::Other {
                    effective_overwrite = OverwritePolicy::Overwrite;
                }
            }
        }
        self.check_cancelled()?;

        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| local_error(parent, e))?;
        }

        // Write through a symbolic link instead of replacing it by a file.
        let real_target = match tokio::fs::symlink_metadata(&target).await {
            Ok(meta) if meta.file_type().is_symlink() => tokio::fs::canonicalize(&target)
                .await
                .unwrap_or_else(|_| target.clone()),
            Ok(_) => target.clone(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => target.clone(),
            Err(e) => return Err(local_error(&target, e)),
        };
        let part_path =
            PathBuf::from(format!("{}{FILEPART_SUFFIX}", real_target.to_string_lossy()));
        let use_filepart = !ascii
            && real_target
                .file_name()
                .is_none_or(|name| fits_filepart_suffix(&name.to_string_lossy()))
            && match options.resume {
                ResumeSupport::On => true,
                ResumeSupport::Smart(th) => total_bytes >= th,
                ResumeSupport::Off => false,
            }
            // It would be deleted when a partial file is copied to the name of the complete one.
            && !is_same_file_here(fs, &part_path, self.remote_path).await?;
        let write_path = if use_filepart { part_path } else { real_target.clone() };

        // Everything the user decides is decided now and holds for all attempts.
        let download = Download {
            job: self,
            shown_target: target.to_string_lossy().into_owned(),
            target,
            real_target,
            write_path,
            use_filepart,
            ascii,
            overwrites: effective_overwrite == OverwritePolicy::Overwrite,
            resume_requested: effective_overwrite == OverwritePolicy::Resume,
        };
        let mut state = DownloadState::new(remote_meta);
        if earlier == EarlierTarget::Complete {
            download.target_finished(&mut state);
            download.set_attributes(&state.source);
            self.emit_completed(&download.shown_target, total_bytes);
            return Ok(FileResult {
                outcome: FileTransferOutcome::Transferred(0),
                version,
                target: download.shown_target,
            });
        }
        loop {
            let error = match download.attempt(&mut state).await {
                Ok(()) => {
                    let version = FileVersion::remote(&state.source);
                    self.check_complete(state.attempts.reached, &version, ascii)?;
                    self.emit_completed(&download.shown_target, version.size);
                    return Ok(FileResult {
                        outcome: FileTransferOutcome::Transferred(state.bytes),
                        version,
                        target: download.shown_target,
                    });
                }
                Err(e) => e,
            };
            let (attempts, total) = (&mut state.attempts, state.source.size);
            let shown = &download.shown_target;
            if let Err(e) = self.wait_to_repeat(attempts, shown, total, error).await {
                download.clean_up(&mut state).await;
                return Err(e);
            }
        }
    }
}

struct UploadState {
    attempts: Attempts,
    /// The source as it was when the last attempt started.
    source: std::fs::Metadata,
    version: FileVersion,
    ascii: bool,
    /// Decided by the first attempt.
    use_filepart: Option<bool>,
    record: Option<ResumeRecord>,
    /// Version of the source this transfer has begun to write, `None` before it has opened the file.
    written: Option<FileVersion>,
    /// It has written the file from the beginning.
    whole: bool,
    /// Where it has started.
    base: u64,
    /// How much it has transferred.
    bytes: u64,
    /// The server was asked to rename the temporary file.
    renaming: bool,
    /// The server does not allow the temporary file.
    part_refused: bool,
    /// Permissions that could not be set before the rename.
    mode_to_restore: Option<u32>,
    /// The complete temporary file, which could not replace the target.
    kept_part: Option<KeptPart>,
    /// Set from when the target is opened until it is complete.
    unfinished: Option<UnfinishedTarget>,
    old: OldVersion,
    /// See [`RecycleBin::take_known`].
    moving: Moving,
    /// The guard of the target was set before the old version was moved away.
    was_damaged: bool,
    /// What is at the target may be replaced. Otherwise nothing was there the last time.
    replaces: bool,
    /// The content goes after what is in the target already, which must not be emptied.
    appends: bool,
}

/// What has become of the old version of a target that is overwritten.
#[derive(Default)]
enum OldVersion {
    #[default]
    InPlace,
    /// To the recycle bin.
    Moved(Recycled),
    /// There is a copy of it in the recycle bin, nothing of it gets lost, or there was none.
    Safe,
}

struct KeptPart {
    path: String,
    record: Option<ResumeRecord>,
}

impl UploadState {
    fn new(source: std::fs::Metadata, version: FileVersion, ascii: bool) -> Self {
        Self {
            attempts: Attempts::default(),
            source,
            version,
            ascii,
            use_filepart: None,
            record: None,
            written: None,
            whole: false,
            base: 0,
            bytes: 0,
            renaming: false,
            part_refused: false,
            mode_to_restore: None,
            kept_part: None,
            unfinished: None,
            old: OldVersion::default(),
            moving: Moving::default(),
            was_damaged: false,
            replaces: true,
            appends: false,
        }
    }
}

/// Upload of one file after its target was decided.
struct Upload<'a> {
    job: &'a FileJob<'a>,
    /// The final path.
    target: String,
    /// The file that is there already.
    replaced: Option<RemoteEntry>,
    /// Where it goes to, unless it is just overwritten.
    bin: Option<&'a RecycleBin>,
    /// `replaced` was left incomplete by this transfer or by another one of this process.
    is_own: bool,
    resume_requested: bool,
    /// `replaced` was written by an earlier run of this transfer.
    goes_on: bool,
    /// Whether to end with an error when the connection is lost while setting the time.
    reports_lost_details: bool,
}

impl Upload<'_> {
    /// Does everything that is left to do.
    async fn attempt(&self, state: &mut UploadState) -> CoreResult<()> {
        while !state.attempts.committed {
            let renamed = state.renaming && self.was_renamed(state).await?;
            state.renaming = false;
            let result = if renamed {
                Ok(true)
            } else {
                self.write(state).await
            };
            match result {
                Ok(true) => {
                    if let Some(record) = &state.record {
                        record.remove();
                    }
                    state.attempts.committed = true;
                    self.set_guard(false);
                    self.target_finished(state);
                    self.remember_recycled(None);
                }
                // The temporary file stays until the target is complete.
                Ok(false) => {
                    self.keep_part(state);
                    self.write_directly(state);
                }
                Err(e) if std::mem::take(&mut state.part_refused) => {
                    warn!(path = %self.target, error = %e, "No temporary file is allowed there; writing the target directly");
                    self.give_up_part(state).await;
                }
                Err(e) => return Err(e),
            }
        }
        let finished = finish_or_cancel(&self.job.cancel, self.finish_target(state)).await;
        finished.unwrap_or(Err(CoreError::Cancelled))
    }

    fn write_path(&self, state: &UploadState) -> String {
        if state.use_filepart == Some(true) {
            format!("{}{FILEPART_SUFFIX}", self.target)
        } else {
            self.target.clone()
        }
    }

    /// Writes the content and gives it its final name, see [`commit`](Self::commit).
    async fn write(&self, state: &mut UploadState) -> CoreResult<bool> {
        let cancel = &self.job.cancel;
        or_cancel(cancel, self.prepare(state)).await?;
        if state.use_filepart == Some(false) {
            Box::pin(self.recycle_old(state)).await?;
        }
        or_cancel(cancel, self.send(state)).await?;
        self.commit(state).await
    }

    /// Decides what is written, and where.
    async fn prepare(&self, state: &mut UploadState) -> CoreResult<()> {
        let (job, fs, options) = (self.job, self.job.fs, self.job.options);
        let local_path = job.local_path;
        let source = tokio::fs::metadata(local_path)
            .await
            .map_err(|e| local_error(local_path, e))?;
        let version = FileVersion::local(&source);
        let total_bytes = version.size;
        (state.source, state.version) = (source, version);

        if self.bin.is_some() {
            // The old version does not have to make way for a file that cannot be read.
            let readable = tokio::fs::File::open(local_path).await;
            readable.map_err(|e| local_error(local_path, e))?;
        }
        if state.use_filepart.is_none() {
            let name = self.target.rsplit('/').next().unwrap_or(&self.target);
            // A converted file cannot be resumed, so it needs a temporary one only for its safety.
            let decided = (!state.ascii || job.hooks.guarded_target.is_some())
                && allows_remote_filepart(fs.protocol())
                && fits_filepart_suffix(name)
                && options.should_use_filepart(total_bytes, fs.capabilities())
                // Renaming a temporary file over a symbolic link would replace the link.
                && !(self.replaced.is_some()
                    && remote(is_remote_link(fs, &self.target).await)?)
                // See `FileJob::download`.
                && !is_same_file_here(
                    fs,
                    local_path,
                    &format!("{}{FILEPART_SUFFIX}", self.target),
                )
                .await?;
            state.use_filepart = Some(decided);
        }
        Ok(())
    }

    /// Writes the content, except for what the server has already.
    async fn send(&self, state: &mut UploadState) -> CoreResult<()> {
        let (job, fs, options) = (self.job, self.job.fs, self.job.options);
        let (local_path, version) = (job.local_path, state.version);
        let total_bytes = version.size;
        let use_filepart = state.use_filepart == Some(true);
        let write_path = self.write_path(state);
        state.record = if use_filepart {
            let full_path = remote(absolute_remote_path(fs, &write_path).await)?;
            Some(ResumeRecord::new(
                fs,
                TransferDirection::Upload,
                &absolute_local_path(local_path),
                &full_path,
                total_bytes,
                version.modified,
            ))
        } else {
            None
        };

        let offset = self.written_before(state, &write_path).await?;
        if state.appends && state.written.is_none() && offset == 0 {
            return Err(has_changed_target(&self.target));
        }
        let mut reader = tokio::fs::File::open(local_path)
            .await
            .map_err(|e| local_error(local_path, e))?;
        if offset > 0 {
            reader
                .seek(SeekFrom::Start(offset))
                .await
                .map_err(|e| local_error(local_path, e))?;
        }
        // S3 replaces the object once everything is there.
        let is_target = !use_filepart && fs.protocol() != Protocol::S3;
        let is_first = is_target && state.unfinished.is_none();
        if is_first {
            state.unfinished = Some(UnfinishedTarget::begin(job, &self.target));
        }
        let opened = if state.ascii {
            fs.open_write(&write_path, offset, offset == 0).await
        } else {
            fs.open_write_sized(&write_path, offset, offset == 0, total_bytes)
                .await
        };
        let mut writer = match remote(opened) {
            Ok(writer) => writer,
            Err(e) => {
                if is_session_error(&e) {
                    if is_target {
                        // The server may have emptied the target before.
                        self.set_guard(true);
                    }
                } else if is_first && Box::pin(self.is_untouched(state)).await {
                    if let Some(untouched) = state.unfinished.take() {
                        untouched.withdraw();
                    }
                }
                if use_filepart && self.can_write_directly(&e) {
                    if Box::pin(self.lacks_space(&e, total_bytes)).await? {
                        let note = "The server has no space left for the new content, \
                                    so the file was not changed";
                        return Err(with_note(e, note));
                    }
                    state.part_refused = true;
                }
                return Err(e);
            }
        };
        state.attempts.offline = false;
        state.attempts.reached = offset;
        if state.written.is_none() || offset < state.base {
            state.base = offset;
        }
        state.whole |= offset == 0;
        state.written = Some(version);
        if is_target {
            self.set_guard(true);
        }
        if state.attempts.count > 0 {
            job.emit_connection(&self.target, offset, total_bytes, None);
        }
        if let Some(record) = state.record.as_ref().filter(|_| !state.ascii) {
            record.save();
        }
        // The connection of FTP can do nothing else until the file is complete.
        let mode = self.chosen_mode().or_else(|| self.kept_mode(state));
        let mode = mode.filter(|_| allows_remote_filepart(fs.protocol()));
        let is_new = !use_filepart && matches!(state.old, OldVersion::Moved(_));
        if let Some(mode) = mode.filter(|mode| mode & 0o077 == 0 || is_new) {
            // Do not let others read a private file even before it is complete. One that takes the
            // place of the old version keeps its permissions also when it stays incomplete.
            let _ = fs.chmod(&write_path, mode | 0o600).await;
        }

        let mut params = job.copy_params(&self.target, offset, total_bytes);
        if state.ascii {
            params.crlf_transform = Some(CrlfTransform::ToLf);
            params.strip_utf8_bom = options.remove_bom && offset == 0;
        }
        // What is added to the file meanwhile is not a part of this version, and the server may have
        // been told its size.
        let left = if state.ascii { u64::MAX } else { total_bytes.saturating_sub(offset) };
        let mut reader = reader.take(left);
        // After an error, the writer is dropped without `shutdown()`, so that protocol writers
        // abort cleanly.
        let sent = copy_stream(
            &mut reader,
            &mut writer,
            params,
            &mut state.attempts.reached,
            job.progress_tx,
            job.cancel.clone(),
        )
        .await?;
        finish_writing(&mut writer)
            .await
            .map_err(CoreError::from_remote_stream)?;
        state.bytes = offset + sent - state.base;
        Ok(())
    }

    /// How much of the content the server has already, 0 to start from the beginning.
    async fn written_before(&self, state: &UploadState, write_path: &str) -> CoreResult<u64> {
        let (fs, local_path) = (self.job.fs, self.job.local_path);
        let total_bytes = state.version.size;
        // Whether what earlier attempts have written is from the current version of the source.
        let unchanged = state.written.map(|written| written.is_surely(&state.version));
        // Continue a `.filepart` left by an interrupted transfer of the same version of the source,
        // or, when requested by `OverwritePolicy::Resume`, whatever file has matching contents.
        if let Some(record) = &state.record {
            let trusted = unchanged.unwrap_or(self.resume_requested);
            match remote(fs.stat(write_path).await) {
                Ok(part) => {
                    if !state.ascii
                        && part.size > 0
                        && part.size <= total_bytes
                        && record.allows_resume(trusted)
                        && remote_part_matches(fs, write_path, part.size, local_path).await?
                    {
                        return Ok(part.size);
                    }
                    let _ = fs.remove_file(write_path).await;
                }
                Err(CoreError::NotFound(_)) => {}
                // Whether it can be created is found out next.
                Err(e) if self.can_write_directly(&e) => {}
                Err(e) => return Err(e),
            }
            record.remove();
            return Ok(0);
        }

        if state.ascii || !fs.capabilities().contains(FsCapabilities::RESUME) {
            return Ok(0);
        }
        let size = match unchanged {
            Some(true) => match remote(fs.stat(write_path).await) {
                // More than was sent cannot be from this transfer.
                Ok(existing) if existing.size <= state.attempts.reached => existing.size,
                Err(e) if is_session_error(&e) => return Err(e),
                _ => 0,
            },
            None if self.resume_requested || self.goes_on => {
                self.replaced.as_ref().map_or(0, |existing| existing.size)
            }
            _ => 0,
        };
        if size > 0
            && size <= total_bytes
            && remote_part_matches(fs, write_path, size, local_path).await?
        {
            Ok(size)
        } else {
            Ok(0)
        }
    }

    /// Permissions that were asked for, if the protocol knows them.
    fn chosen_mode(&self) -> Option<u32> {
        let mode = self.job.options.upload_chmod?;
        let can_chmod = self.job.fs.capabilities().contains(FsCapabilities::CHMOD);
        can_chmod.then_some(mode & 0o7777)
    }

    /// Renaming the temporary file would replace the permissions of the existing file. They are lost
    /// as well when that was moved away.
    fn kept_mode(&self, state: &UploadState) -> Option<u32> {
        let options = self.job.options;
        if options.upload_chmod.is_some()
            || options.preserve_permissions
            || !self.job.fs.capabilities().contains(FsCapabilities::CHMOD)
        {
            return None;
        }
        match &state.old {
            OldVersion::Moved(old) => old.mode,
            _ if state.use_filepart == Some(true) => self.replaced_mode(),
            _ => None,
        }
    }

    fn replaced_mode(&self) -> Option<u32> {
        self.replaced.as_ref()?.permissions.map(|permissions| permissions.mode())
    }

    /// Puts the old version into the recycle bin before the target changes, unless it is there
    /// already. Only a copy of it if the target has to stay what it is: a link, or a file that would
    /// get another owner. If this fails, the target must not be written.
    ///
    /// Looks every time what is there now, as it may have been created by another program.
    async fn recycle_old(&self, state: &mut UploadState) -> CoreResult<()> {
        let Some(bin) = self.bin else {
            return Ok(());
        };
        let is_direct = state.use_filepart == Some(false);
        let is_begun = state.unfinished.is_some() || state.written.is_some();
        // What is there is the new file, or it was just found that there is nothing.
        if is_direct && (is_begun || self.replaced.is_none()) {
            return Ok(());
        }
        let (fs, cancel) = (self.job.fs, &self.job.cancel);
        self.job.check_cancelled()?;
        let refused = |e: CoreError| {
            let note = "The old version could not be put into the recycle bin, \
                        so the file was not overwritten";
            with_note_unless_cancelled(e, note)
        };
        let found = match remote(fs.lstat(&self.target).await) {
            Ok(entry) => Some(entry),
            Err(e) if is_missing(&e) => None,
            Err(e) => return Err(refused(e)),
        };
        let is_pending = state.moving.pending().is_some();
        state.replaces = found.is_some() && !is_pending;
        if state.replaces && or_cancel(cancel, self.loses_nothing(state)).await.map_err(refused)? {
            if !matches!(state.old, OldVersion::Moved(_)) {
                state.old = OldVersion::Safe;
            }
            return Ok(());
        }
        let copied = match &found {
            // The upload is going to fail, whatever is done with it.
            Some(dir) if dir.is_dir() => {
                let text = format!("'{}' is a directory", self.target);
                return Err(CoreError::InvalidPath(text));
            }
            Some(link) if is_direct && link.kind == EntryKind::Symlink => {
                let file = or_cancel(cancel, file_behind_link(fs, link)).await.map_err(refused)?;
                let Some(file) = file else {
                    state.old = OldVersion::Safe;
                    return Ok(());
                };
                if or_cancel(cancel, bin.is_exempt(fs, &file)).await.map_err(refused)? {
                    state.old = OldVersion::Safe;
                    return Ok(());
                }
                Some(file)
            }
            Some(_) if is_direct && self.job.hooks.guarded_target.is_some() => {
                Some(self.target.clone())
            }
            None if !is_pending => {
                // Otherwise it was deleted, but not by this transfer.
                if !matches!(state.old, OldVersion::Moved(_)) {
                    state.old = OldVersion::Safe;
                }
                return Ok(());
            }
            _ => None,
        };
        if let Some(path) = copied {
            let copy = bin.keep_copy(fs, &path, &self.target, &mut state.moving);
            let result = or_cancel(cancel, copy).await;
            if cancel.is_cancelled() {
                // It must not look like the whole old version.
                if let Some(incomplete) = state.moving.pending() {
                    let removal = fs.remove_file(incomplete);
                    let _ = tokio::time::timeout(Duration::from_secs(5), removal).await;
                }
            }
            result.map_err(refused)?;
            state.old = OldVersion::Safe;
            return Ok(());
        }

        // Not interrupted by a cancel, so that it is known where the old version is.
        state.replaces = false;
        if !matches!(state.old, OldVersion::Moved(_)) {
            state.was_damaged = self.is_guard_set();
        }
        self.set_guard(true);
        let mode = found.and_then(|old| old.permissions).map(|permissions| permissions.mode());
        let mode = mode.or_else(|| self.replaced_mode());
        let taken = bin.take_known(fs, &self.target, &mut state.moving, false).await;
        let path = match &taken {
            Ok(path) => Some(path.clone()),
            // Perhaps.
            Err(_) => state.moving.pending().map(str::to_string),
        };
        if path.is_none() {
            self.set_guard(state.was_damaged);
        }
        let old = path.map(|path| Recycled { path, mode });
        self.remember_recycled(old.clone());
        match (taken, old) {
            (Ok(_), Some(old)) => state.old = OldVersion::Moved(old),
            (Err(e), None) if is_missing(&e) => state.old = OldVersion::Safe,
            (Err(e), _) => return Err(refused(e)),
            (Ok(_), None) => {}
        }
        Ok(())
    }

    /// Whether the file at the target can be replaced without a copy of it: it is in the recycle bin
    /// itself, this process has left it incomplete, or the new content begins with all of it.
    async fn loses_nothing(&self, state: &mut UploadState) -> CoreResult<bool> {
        let (fs, local_path) = (self.job.fs, self.job.local_path);
        if let Some(bin) = self.bin.filter(|_| self.replaced.is_none()) {
            // It was not there when this was found out for the others.
            return bin.is_exempt(fs, &self.target).await;
        }
        let Some(old) = self.replaced.as_ref().filter(|_| self.is_own || self.resume_requested)
        else {
            return Ok(false);
        };
        let now = match remote(fs.stat(&self.target).await) {
            Ok(now) => now,
            Err(e) if is_missing(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        if (now.size, now.modified) != (old.size, old.modified) || now.is_dir() {
            return Ok(false);
        }
        if self.is_own || now.size == 0 {
            return Ok(true);
        }
        // What is there stays as it is when the rest is added to it.
        if state.use_filepart == Some(false) && self.written_before(state, &self.target).await? > 0 {
            state.appends = true;
            return Ok(true);
        }
        if now.size > state.version.size {
            return Ok(false);
        }
        let same = is_beginning_of_local(fs, &self.target, now.size, local_path, true).await;
        unless_unreadable(&self.target, same)
    }

    /// Undoes [`recycle_old`](Self::recycle_old) if there is nothing in the place of the old version
    /// now. Returns whether it is there again.
    async fn put_old_back(&self, state: &mut UploadState) -> bool {
        let OldVersion::Moved(old) = &state.old else {
            return true;
        };
        let (fs, old_path) = (self.job.fs, old.path.clone());
        let is_free = match remote(fs.lstat(&self.target).await) {
            // Opening the target has created it, but nothing was written.
            Ok(now) if now.is_file() && now.size == 0 && state.unfinished.is_some() => {
                fs.remove_file(&self.target).await.is_ok()
            }
            Err(e) => is_missing(&e),
            Ok(_) => false,
        };
        if !is_free {
            return false;
        }
        if let Err(e) = remote(fs.rename(&old_path, &self.target, false).await) {
            // Perhaps only the answer was lost.
            let is_back = fs.lstat(&self.target).await.is_ok()
                && remote(fs.lstat(&old_path).await).is_err_and(|e| is_missing(&e));
            if !is_back {
                warn!(path = %self.target, old = %old_path, error = %e, "Cannot put the old version back");
                return false;
            }
        }
        if let Some(unfinished) = state.unfinished.take() {
            unfinished.finish();
        }
        state.old = OldVersion::InPlace;
        self.remember_recycled(None);
        self.set_guard(state.was_damaged);
        true
    }

    /// For the next run of this transfer.
    fn remember_recycled(&self, old: Option<Recycled>) {
        if let Some(rest) = &self.job.hooks.rest {
            rest.remember_recycled(&self.target, old);
        }
    }

    /// Gives the complete temporary file its final name. Returns `false` when it has to stay for
    /// now, because the target is to be written directly.
    async fn commit(&self, state: &mut UploadState) -> CoreResult<bool> {
        if state.use_filepart != Some(true) {
            state.mode_to_restore = self.kept_mode(state);
            return Ok(true);
        }
        let (fs, cancel) = (self.job.fs, &self.job.cancel);
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let part = self.write_path(state);
        let keeps_owner = Box::pin(self.keeps_owner(&part));
        if self.guards_existing() && !or_cancel(cancel, keeps_owner).await? {
            warn!(path = %self.target, "Replacing the file would change its owner or group; writing it directly");
            return Ok(false);
        }
        state.mode_to_restore = None;
        if let Some(mode) = self.kept_mode(state) {
            match remote(or_cancel(cancel, fs.chmod(&part, mode)).await) {
                Ok(()) => {}
                Err(e) if is_session_error(&e) => return Err(e),
                Err(_) => state.mode_to_restore = Some(mode),
            }
        }
        let mut newcomers = 0;
        let e = loop {
            state.renaming = false;
            if let Err(e) = Box::pin(self.recycle_old(state)).await {
                if state.moving.pending().is_some() || !self.can_write_directly(&e) {
                    return Err(e);
                }
                warn!(path = %self.target, error = %e, "The old version cannot be moved; writing the file directly");
                return Ok(false);
            }
            state.renaming = true;
            // Waited for also after a cancel. It may take more steps, and there is no file under the
            // final name between them.
            let Err(e) = remote(fs.rename(&part, &self.target, state.replaces).await) else {
                return Ok(true);
            };
            if is_session_error(&e) {
                // It is not known how far the server has got.
                self.set_guard(true);
                return Err(e);
            }
            // The file system may have asked again after a lost connection, although it was done.
            match self.was_renamed(state).await {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                // The error may tell where the old file is.
                Err(CoreError::Cancelled) if cancel.is_cancelled() => return Err(e),
                Err(e) => return Err(e),
            }
            if state.replaces {
                break e;
            }
            // Another program may have created a file there. It has to be recycled as well.
            match remote(fs.lstat(&self.target).await) {
                Ok(_) if newcomers < MAX_NEWCOMERS => newcomers += 1,
                Ok(_) => return Err(e),
                Err(lost) if is_session_error(&lost) => return Err(lost),
                Err(_) => break e,
            }
        };
        if !Box::pin(self.put_old_back(state)).await {
            if self.guards_existing() {
                self.keep_part(state);
            }
            return Err(e);
        }
        if !self.can_write_directly(&e) {
            return Err(e);
        }
        match remote(or_cancel(cancel, fs.lstat(&self.target)).await) {
            Ok(_) => {}
            Err(lost) if is_session_error(&lost) && !cancel.is_cancelled() => return Err(lost),
            // The old file is still under a temporary name, which the error tells.
            Err(CoreError::NotFound(_)) => {
                self.set_guard(true);
                self.keep_part(state);
                return Err(e);
            }
            Err(_) => return Err(e),
        }
        warn!(path = %self.target, error = %e, "The file cannot be replaced; writing it directly");
        Ok(false)
    }

    /// Whether the target has the same owner and group after it is replaced by the temporary file,
    /// which gets them if the server allows it. When that cannot be told, the answer is no.
    async fn keeps_owner(&self, part: &str) -> CoreResult<bool> {
        let fs = self.job.fs;
        let old = match remote(fs.lstat(&self.target).await) {
            Ok(entry) => entry,
            Err(CoreError::NotFound(_)) => return Ok(true),
            Err(e) if is_session_error(&e) => return Err(e),
            Err(_) => return Ok(false),
        };
        if old.kind == EntryKind::Symlink {
            return Ok(false);
        }
        let new = remote(fs.lstat(part).await)?;
        let is_same = |new: &RemoteEntry| (&old.owner, &old.group) == (&new.owner, &new.group);
        if is_same(&new) {
            if old.owner.is_some() && old.group.is_some() {
                return Ok(true);
            }
            // Either the protocol does not know owners at all, or only those of these files.
            return match remote(fs.lstat(&parent_remote_path(&self.target)).await) {
                Ok(dir) => Ok((old.owner.is_some() || dir.owner.is_none())
                    && (old.group.is_some() || dir.group.is_none())),
                Err(e) if is_session_error(&e) => Err(e),
                Err(_) => Ok(true),
            };
        }
        let missing = |old: &Option<String>, new: &Option<String>| old.is_none() && new.is_some();
        if missing(&old.owner, &new.owner) || missing(&old.group, &new.group) {
            return Ok(false);
        }
        let owner = old.owner.as_deref().filter(|_| old.owner != new.owner);
        let group = old.group.as_deref().filter(|_| old.group != new.group);
        let given = async {
            fs.chown(part, owner, group).await?;
            // Some servers only pretend to do it.
            fs.lstat(part).await
        };
        match remote(given.await) {
            Ok(given) => Ok(is_same(&given)),
            Err(e) if is_session_error(&e) => Err(e),
            Err(_) => Ok(false),
        }
    }

    async fn was_renamed(&self, state: &UploadState) -> CoreResult<bool> {
        let (fs, cancel) = (self.job.fs, &self.job.cancel);
        match remote(or_cancel(cancel, fs.stat(&self.write_path(state))).await) {
            Err(CoreError::NotFound(_)) => {}
            Err(e) if is_session_error(&e) => return Err(e),
            _ => return Ok(false),
        }
        match remote(or_cancel(cancel, fs.stat(&self.target)).await) {
            Ok(now) => {
                let is_moved = matches!(state.old, OldVersion::Moved(_));
                let is_old = self.replaced.as_ref().is_some_and(|old| {
                    !is_moved && (old.size, old.modified) == (now.size, now.modified)
                });
                Ok(now.size == state.version.size && !is_old)
            }
            Err(e) if is_session_error(&e) => Err(e),
            Err(_) => Ok(false),
        }
    }

    fn guards_existing(&self) -> bool {
        self.job.hooks.guarded_target.is_some() && self.replaced.is_some()
    }

    /// Whether what the server has refused to do with the temporary file can be avoided. The reason
    /// is not known: OpenSSH has one code for most of them, such as a file that is a mount point.
    fn can_write_directly(&self, refusal: &CoreError) -> bool {
        self.guards_existing() && !is_session_error(refusal) && !is_full(refusal)
    }

    /// Whether a target that could not be opened is still as it was. `false` also when that cannot
    /// be told. An FTP server creates or empties it before the data connection is ready, and after
    /// a lost connection the command may have been repeated, so that only the repeated one was
    /// refused, e.g. because the old session still has the file open.
    async fn is_untouched(&self, state: &UploadState) -> bool {
        let fs = self.job.fs;
        if allows_remote_filepart(fs.protocol()) && fs.repeat_policy() == RepeatPolicy::Never {
            return true;
        }
        let old = match &state.old {
            OldVersion::Moved(_) => None,
            _ => self.replaced.as_ref(),
        };
        match (remote(fs.stat(&self.target).await), old) {
            (Ok(now), Some(old)) => {
                now.size > 0 && (now.size, now.modified) == (old.size, old.modified)
            }
            (Err(CoreError::NotFound(_)), None) => true,
            _ => false,
        }
    }

    /// Whether the target cannot be written directly either after the temporary file was refused,
    /// because there is no space for its new content. It would only be emptied. OpenSSH does not
    /// tell this reason, so the server has to be asked. `false` also when it does not know.
    async fn lacks_space(&self, refusal: &CoreError, total_bytes: u64) -> CoreResult<bool> {
        let free = match remote(self.job.fs.free_space(&self.target).await) {
            Ok(Some(free)) => free,
            Err(e) if is_session_error(&e) => return Err(e),
            _ => return Ok(false),
        };
        if matches!(refusal, CoreError::PermissionDenied(_)) {
            // This is the reason. The old content makes way for the new one.
            let old_size = self.replaced.as_ref().map_or(0, |old| old.size);
            return Ok(free.bytes.saturating_add(old_size) < total_bytes);
        }
        Ok(free.bytes < total_bytes || free.files == Some(0))
    }

    fn keep_part(&self, state: &mut UploadState) {
        state.kept_part = Some(KeptPart {
            path: self.write_path(state),
            record: state.record.take(),
        });
    }

    async fn give_up_part(&self, state: &mut UploadState) {
        if state.written.is_some() {
            let _ = self.job.fs.remove_file(&self.write_path(state)).await;
        }
        if let Some(record) = state.record.take() {
            record.remove();
        }
        self.write_directly(state);
    }

    /// Starts again without a temporary file.
    fn write_directly(&self, state: &mut UploadState) {
        state.use_filepart = Some(false);
        state.mode_to_restore = None;
        (state.written, state.whole, state.renaming) = (None, false, false);
        (state.attempts.reached, state.attempts.best) = (0, 0);
    }

    /// The target is complete, or it does not exist any more.
    fn target_finished(&self, state: &mut UploadState) {
        // Also one that was replaced now may have been left incomplete before.
        let unfinished = state.unfinished.take();
        unfinished.unwrap_or_else(|| UnfinishedTarget::begin(self.job, &self.target)).finish();
    }

    fn set_guard(&self, damaged: bool) {
        if let Some(flag) = &self.job.hooks.guarded_target {
            flag.store(damaged, Ordering::SeqCst);
        }
    }

    fn is_guard_set(&self) -> bool {
        let guard = self.job.hooks.guarded_target.as_ref();
        guard.is_some_and(|flag| flag.load(Ordering::SeqCst))
    }

    /// What is left to do once the target is complete.
    async fn finish_target(&self, state: &mut UploadState) -> CoreResult<()> {
        if let Some(kept) = &state.kept_part {
            match remote(self.job.fs.remove_file(&kept.path).await) {
                Ok(()) | Err(CoreError::NotFound(_)) => {}
                Err(e) if self.reports_lost_details && is_session_error(&e) => return Err(e),
                Err(e) => warn!(path = %kept.path, error = %e, "Cannot delete the temporary file"),
            }
            if let Some(record) = &kept.record {
                record.remove();
            }
            state.kept_part = None;
        }
        self.set_attributes(state).await
    }

    async fn set_attributes(&self, state: &UploadState) -> CoreResult<()> {
        let (fs, options) = (self.job.fs, self.job.options);
        if let Some(mode) = state.mode_to_restore {
            let result = fs.chmod(&self.target, mode).await;
            if let Err(e) = &result {
                warn!(path = %self.target, error = %e, "Cannot restore permissions of the overwritten file");
            }
            self.unless_lost(result)?;
        }

        if options.preserve_timestamp {
            if let Some(mtime) = state.version.modified {
                let mtime = self.job.hooks.remote_time(mtime);
                self.unless_lost(fs.set_modified(&self.target, mtime).await)?;
            }
        }

        if let Some(mode) = self.chosen_mode() {
            match remote(fs.chmod(&self.target, mode).await) {
                Ok(()) => {}
                Err(e) if is_session_error(&e) => return Err(e),
                Err(e) if options.ignore_permission_errors => {
                    warn!(path = %self.target, error = %e, "Cannot set the permissions");
                }
                Err(e) => {
                    return Err(CoreError::PermissionsNotSet {
                        path: self.target.clone(),
                        mode,
                        reason: e.to_string(),
                    })
                }
            }
        } else if options.upload_chmod.is_none()
            && options.preserve_permissions
            && fs.capabilities().contains(FsCapabilities::CHMOD)
        {
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                state.source.permissions().mode() & 0o7777
            };
            #[cfg(not(unix))]
            let mode = if state.source.permissions().readonly() {
                0o444
            } else {
                0o644
            };
            self.unless_lost(fs.chmod(&self.target, mode).await)?;
        }
        Ok(())
    }

    /// Not every server lets the attributes be set, but a lost connection is not its answer.
    fn unless_lost(&self, result: CoreResult<()>) -> CoreResult<()> {
        match remote(result) {
            Err(e) if self.reports_lost_details && is_session_error(&e) => Err(e),
            _ => Ok(()),
        }
    }

    async fn clean_up(&self, state: &mut UploadState, error: &CoreError) {
        self.clean_up_content(state, error).await;
        let is_moved = matches!(state.old, OldVersion::Moved(_));
        if is_moved && !state.attempts.committed && !self.job.is_offline(&state.attempts, error) {
            let limit = Duration::from_secs(15);
            let _ = tokio::time::timeout(limit, Box::pin(self.put_old_back(state))).await;
        }
    }

    async fn clean_up_content(&self, state: &mut UploadState, error: &CoreError) {
        let (job, fs) = (self.job, self.job.fs);
        // Who has cancelled it does not want to wait. What stays there is remembered.
        let limit = Duration::from_secs(if job.cancel.is_cancelled() { 5 } else { 15 });
        if state.attempts.committed {
            return;
        }
        if state.unfinished.is_some() {
            // Also when it was cancelled while the server was opening the target.
            self.set_guard(true);
        }
        if let Some(kept) = &state.kept_part {
            // It stays if there is no other complete file.
            let guard = job.hooks.guarded_target.as_ref();
            let is_needed = guard.is_some_and(|damaged| damaged.load(Ordering::SeqCst))
                || job.is_offline(&state.attempts, error)
                || tokio::fs::metadata(job.local_path).await.is_err();
            if !is_needed {
                let deleted = tokio::time::timeout(limit, fs.remove_file(&kept.path)).await;
                if matches!(deleted, Ok(Ok(()))) {
                    if let Some(record) = &kept.record {
                        record.remove();
                    }
                    state.kept_part = None;
                }
            }
            return;
        }
        if state.written.is_none() {
            return;
        }
        let path = self.write_path(state);
        if job.is_offline(&state.attempts, error) {
            warn!(path = %path, "An incomplete file stays on the server, which is not connected");
            return;
        }
        if let Some(record) = &state.record {
            // As in the original, a cancelled transfer can be resumed. Not a converted file.
            if state.ascii || (job.cancel.is_cancelled() && state.attempts.reached == 0) {
                let _ = tokio::time::timeout(limit, fs.remove_file(&path)).await;
                record.remove();
            }
        } else if job.cancel.is_cancelled()
            && (state.whole || self.goes_on)
            && matches!(state.old, OldVersion::Moved(_))
        {
            // The old version gets its place back, and nobody would be told that this did not happen.
            let reached = state.attempts.reached;
            let deleted = tokio::time::timeout(limit, async {
                let now = remote(fs.lstat(&path).await)?;
                // More than was sent is not from this transfer.
                if !now.is_file() || now.size > reached {
                    return Err(has_changed_target(&path));
                }
                fs.remove_file(&path).await
            })
            .await;
            match deleted {
                Ok(Ok(())) => self.target_finished(state),
                Ok(Err(e)) if is_missing(&e) => self.target_finished(state),
                Ok(Err(e)) => warn!(path = %path, error = %e, "Cannot delete the incomplete file"),
                Err(_) => warn!(path = %path, "The incomplete file was not deleted in time"),
            }
        } else if state.whole
            && job.hooks.guarded_target.is_none()
            && allows_remote_filepart(fs.protocol())
            && fs.capabilities().contains(FsCapabilities::RESUME)
        {
            // As in the original, do not leave an incomplete file under the final name.
            // It would look newer than the source and a synchronization would copy it back.
            let deleted = tokio::time::timeout(limit, async {
                if !is_remote_link(fs, &path).await? {
                    fs.remove_file(&path).await?;
                }
                CoreResult::Ok(())
            })
            .await;
            if matches!(deleted, Ok(Ok(()))) {
                self.target_finished(state);
            }
        }
    }
}

struct DownloadState {
    attempts: Attempts,
    /// The source as it was when the last attempt started.
    source: RemoteEntry,
    record: Option<ResumeRecord>,
    /// See [`UploadState`].
    written: Option<FileVersion>,
    whole: bool,
    base: u64,
    bytes: u64,
    /// See [`UploadState`].
    unfinished: Option<UnfinishedTarget>,
}

impl DownloadState {
    fn new(source: RemoteEntry) -> Self {
        Self {
            attempts: Attempts::default(),
            source,
            record: None,
            written: None,
            whole: false,
            base: 0,
            bytes: 0,
            unfinished: None,
        }
    }
}

/// Download of one file after its target was decided.
struct Download<'a> {
    job: &'a FileJob<'a>,
    /// The final path.
    target: PathBuf,
    shown_target: String,
    /// Where it leads if it is a link.
    real_target: PathBuf,
    write_path: PathBuf,
    use_filepart: bool,
    ascii: bool,
    overwrites: bool,
    resume_requested: bool,
}

impl Download<'_> {
    async fn attempt(&self, state: &mut DownloadState) -> CoreResult<()> {
        or_cancel(&self.job.cancel, self.receive(state)).await?;

        if let Some(record) = &state.record {
            if self.overwrites {
                clear_readonly_on_windows(&self.real_target);
            }
            // Replaces an existing file.
            tokio::fs::rename(&self.write_path, &self.real_target)
                .await
                .map_err(|e| local_error(&self.real_target, e))?;
            record.remove();
        }
        state.attempts.committed = true;
        self.target_finished(state);
        self.set_attributes(&state.source);
        Ok(())
    }

    /// See [`Upload::target_finished`].
    fn target_finished(&self, state: &mut DownloadState) {
        let unfinished = state.unfinished.take();
        unfinished
            .unwrap_or_else(|| UnfinishedTarget::begin(self.job, &self.shown_target))
            .finish();
    }

    /// Reads the content, except for what is here already.
    async fn receive(&self, state: &mut DownloadState) -> CoreResult<()> {
        let (job, fs, write_path) = (self.job, self.job.fs, &self.write_path);
        if state.attempts.count > 0 {
            state.source = remote(fs.stat(job.remote_path).await)?;
        }
        let version = FileVersion::remote(&state.source);
        let total_bytes = state.source.size;
        state.record = if self.use_filepart {
            Some(ResumeRecord::new(
                fs,
                TransferDirection::Download,
                &remote(absolute_remote_path(fs, job.remote_path).await)?,
                &absolute_local_path(write_path),
                total_bytes,
                state.source.modified,
            ))
        } else {
            None
        };

        // Continue a `.filepart` left by an interrupted transfer of the same version of the source,
        // or, when requested by `OverwritePolicy::Resume`, whatever file has matching contents.
        let mut offset = 0u64;
        let mut resumed_reader = None;
        let trusted = match state.written {
            Some(written) => written.is_surely(&version),
            None => self.resume_requested,
        };
        let can_resume = !self.ascii
            && fs
                .capabilities()
                .intersects(FsCapabilities::RESUME | FsCapabilities::RESUME_DOWNLOAD)
            && state
                .record
                .as_ref()
                .map_or(trusted, |r| r.allows_resume(trusted));
        if can_resume {
            if let Some(part) = local_metadata(write_path).await? {
                if part.is_file() && part.len() > 0 && part.len() <= total_bytes {
                    resumed_reader =
                        open_read_after_local_part(fs, job.remote_path, write_path, part.len())
                            .await?;
                    if resumed_reader.is_some() {
                        offset = part.len();
                    }
                }
            }
        }
        if let Some(record) = state.record.as_ref().filter(|_| offset == 0) {
            clear_readonly_on_windows(write_path);
            let _ = tokio::fs::remove_file(write_path).await;
            record.remove();
        }

        if self.overwrites {
            clear_readonly_on_windows(write_path);
        }

        let mut reader = match resumed_reader {
            Some(reader) => reader,
            None => remote(fs.open_read(job.remote_path, 0).await)?,
        };
        state.attempts.offline = false;
        let mut opts = OpenOptions::new();
        opts.create(true).write(true);
        if offset == 0 {
            opts.truncate(true);
        }
        let is_first = state.record.is_none() && state.unfinished.is_none();
        if is_first {
            state.unfinished = Some(UnfinishedTarget::begin(job, &self.shown_target));
        }
        let mut writer = match opts.open(write_path).await {
            Ok(writer) => writer,
            Err(e) => {
                if let Some(untouched) = state.unfinished.take_if(|_| is_first) {
                    untouched.withdraw();
                }
                return Err(local_error(write_path, e));
            }
        };
        state.attempts.reached = offset;
        if state.written.is_none() || offset < state.base {
            state.base = offset;
        }
        state.whole |= offset == 0;
        state.written = Some(version);
        if offset > 0 {
            writer
                .seek(SeekFrom::Start(offset))
                .await
                .map_err(|e| local_error(write_path, e))?;
        }
        if state.attempts.count > 0 {
            job.emit_connection(&self.shown_target, offset, total_bytes, None);
        }
        if let Some(record) = &state.record {
            record.save();
        }

        let mut params = job.copy_params(&self.shown_target, offset, total_bytes);
        params.local_path.clone_from(write_path);
        if self.ascii {
            params.crlf_transform = Some(if cfg!(windows) {
                CrlfTransform::ToCrLf
            } else {
                CrlfTransform::ToLf
            });
        }
        let copied = copy_stream(
            &mut reader,
            &mut writer,
            params,
            &mut state.attempts.reached,
            job.progress_tx,
            job.cancel.clone(),
        )
        .await;
        let received = match copied {
            Ok(received) => received,
            Err(e) => {
                // What was received is still being written, and the next attempt counts on it.
                let _ = writer.flush().await;
                return Err(e);
            }
        };
        finish_writing(&mut writer)
            .await
            .map_err(|e| local_error(write_path, e))?;
        state.bytes = offset + received - state.base;
        Ok(())
    }

    fn set_attributes(&self, source: &RemoteEntry) {
        let options = self.job.options;
        if options.preserve_timestamp {
            if let Some(mtime) = self.job.hooks.local_time(source.modified) {
                if let Ok(f) = std::fs::File::options().write(true).open(&self.target) {
                    let _ = f.set_modified(mtime);
                }
            }
        }

        if options.preserve_permissions {
            if let Some(perms) = source.permissions {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &self.target,
                        std::fs::Permissions::from_mode(perms.mode() & 0o7777),
                    );
                }
                #[cfg(not(unix))]
                {
                    if let Ok(meta) = std::fs::metadata(&self.target) {
                        let mut p = meta.permissions();
                        p.set_readonly((perms.mode() & 0o200) == 0);
                        let _ = std::fs::set_permissions(&self.target, p);
                    }
                }
            }
        }
    }

    async fn clean_up(&self, state: &mut DownloadState) {
        if state.attempts.committed || state.written.is_none() {
            return;
        }
        if let Some(record) = &state.record {
            if self.job.cancel.is_cancelled() && state.attempts.reached == 0 {
                let _ = tokio::fs::remove_file(&self.write_path).await;
                record.remove();
            }
        } else if state.whole {
            // As in the original, do not leave an incomplete file under the final name.
            // It would look newer than the source and a synchronization would copy it back.
            if tokio::fs::remove_file(&self.write_path).await.is_ok() {
                self.target_finished(state);
            }
        }
    }
}

pub struct TransferEngine;

impl TransferEngine {
    /// Upload a single local file to a remote path with optional `.filepart` + resume + ASCII conversion + throttling.
    pub async fn upload_file(
        fs: &dyn RemoteFileSystem,
        local_path: &Path,
        remote_path: &str,
        options: &TransferOptions,
        item_id: Uuid,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
    ) -> CoreResult<u64> {
        Self::upload_file_pausable(
            fs,
            local_path,
            remote_path,
            options,
            item_id,
            progress_tx,
            cancel,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upload_file_pausable(
        fs: &dyn RemoteFileSystem,
        local_path: &Path,
        remote_path: &str,
        options: &TransferOptions,
        item_id: Uuid,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        pause_flag: Option<Arc<AtomicBool>>,
    ) -> CoreResult<u64> {
        Self::upload_file_detailed(
            fs,
            local_path,
            remote_path,
            options,
            item_id,
            progress_tx,
            cancel,
            pause_flag,
        )
        .await
        .map(FileTransferOutcome::bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upload_file_detailed(
        fs: &dyn RemoteFileSystem,
        local_path: &Path,
        remote_path: &str,
        options: &TransferOptions,
        item_id: Uuid,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        pause_flag: Option<Arc<AtomicBool>>,
    ) -> CoreResult<FileTransferOutcome> {
        Self::upload_file_with_hooks(
            fs,
            local_path,
            remote_path,
            options,
            item_id,
            progress_tx,
            cancel,
            TransferHooks {
                pause: pause_flag,
                ..Default::default()
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upload_file_with_hooks(
        fs: &dyn RemoteFileSystem,
        local_path: &Path,
        remote_path: &str,
        options: &TransferOptions,
        item_id: Uuid,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: TransferHooks,
    ) -> CoreResult<FileTransferOutcome> {
        let job = FileJob {
            fs,
            direction: TransferDirection::Upload,
            local_path,
            remote_path,
            options,
            item_id,
            progress_tx,
            cancel,
            hooks: &hooks,
            moves: false,
        };
        job.run().await.map(|(outcome, _)| outcome)
    }

    /// Uploads one file and deletes the local one once it is complete on the server. A file that is
    /// skipped stays.
    #[allow(clippy::too_many_arguments)]
    pub async fn move_file_local_to_remote_with_hooks(
        fs: &dyn RemoteFileSystem,
        local_path: &Path,
        remote_path: &str,
        options: &TransferOptions,
        item_id: Uuid,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: TransferHooks,
    ) -> CoreResult<FileTransferOutcome> {
        let job = FileJob {
            fs,
            direction: TransferDirection::Upload,
            local_path,
            remote_path,
            options,
            item_id,
            progress_tx,
            cancel,
            hooks: &hooks,
            moves: true,
        };
        job.run_move().await
    }

    /// Download a single remote file to a local path with optional `.filepart` + resume + ASCII conversion + throttling.
    pub async fn download_file(
        fs: &dyn RemoteFileSystem,
        remote_path: &str,
        local_path: &Path,
        options: &TransferOptions,
        item_id: Uuid,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
    ) -> CoreResult<u64> {
        Self::download_file_pausable(
            fs,
            remote_path,
            local_path,
            options,
            item_id,
            progress_tx,
            cancel,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn download_file_pausable(
        fs: &dyn RemoteFileSystem,
        remote_path: &str,
        local_path: &Path,
        options: &TransferOptions,
        item_id: Uuid,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        pause_flag: Option<Arc<AtomicBool>>,
    ) -> CoreResult<u64> {
        Self::download_file_detailed(
            fs,
            remote_path,
            local_path,
            options,
            item_id,
            progress_tx,
            cancel,
            pause_flag,
        )
        .await
        .map(FileTransferOutcome::bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn download_file_detailed(
        fs: &dyn RemoteFileSystem,
        remote_path: &str,
        local_path: &Path,
        options: &TransferOptions,
        item_id: Uuid,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        pause_flag: Option<Arc<AtomicBool>>,
    ) -> CoreResult<FileTransferOutcome> {
        Self::download_file_with_hooks(
            fs,
            remote_path,
            local_path,
            options,
            item_id,
            progress_tx,
            cancel,
            TransferHooks {
                pause: pause_flag,
                ..Default::default()
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn download_file_with_hooks(
        fs: &dyn RemoteFileSystem,
        remote_path: &str,
        local_path: &Path,
        options: &TransferOptions,
        item_id: Uuid,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: TransferHooks,
    ) -> CoreResult<FileTransferOutcome> {
        let job = FileJob {
            fs,
            direction: TransferDirection::Download,
            local_path,
            remote_path,
            options,
            item_id,
            progress_tx,
            cancel,
            hooks: &hooks,
            moves: false,
        };
        job.run().await.map(|(outcome, _)| outcome)
    }

    /// Downloads one file and deletes the remote one once it is complete here. A file that is
    /// skipped stays.
    #[allow(clippy::too_many_arguments)]
    pub async fn move_file_remote_to_local_with_hooks(
        fs: &dyn RemoteFileSystem,
        remote_path: &str,
        local_path: &Path,
        options: &TransferOptions,
        item_id: Uuid,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: TransferHooks,
    ) -> CoreResult<FileTransferOutcome> {
        let job = FileJob {
            fs,
            direction: TransferDirection::Download,
            local_path,
            remote_path,
            options,
            item_id,
            progress_tx,
            cancel,
            hooks: &hooks,
            moves: true,
        };
        job.run_move().await
    }

    /// Recursively upload a local directory into a remote directory respecting `options.mask`.
    pub async fn upload_dir_recursive(
        fs: Arc<dyn RemoteFileSystem>,
        local_dir: &Path,
        remote_dir: &str,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
    ) -> CoreResult<TransferSummary> {
        Self::upload_dir_recursive_pausable(fs, local_dir, remote_dir, options, progress_tx, cancel, None)
            .await
    }

    pub async fn upload_dir_recursive_pausable(
        fs: Arc<dyn RemoteFileSystem>,
        local_dir: &Path,
        remote_dir: &str,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        pause_flag: Option<Arc<AtomicBool>>,
    ) -> CoreResult<TransferSummary> {
        Self::upload_dir_recursive_with_hooks(
            fs,
            local_dir,
            remote_dir,
            options,
            progress_tx,
            cancel,
            TransferHooks {
                pause: pause_flag,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn upload_dir_recursive_with_hooks(
        fs: Arc<dyn RemoteFileSystem>,
        local_dir: &Path,
        remote_dir: &str,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: TransferHooks,
    ) -> CoreResult<TransferSummary> {
        Self::transfer_dir_local_to_remote_internal(
            fs,
            local_dir,
            remote_dir,
            options,
            progress_tx,
            cancel,
            hooks,
            false,
        )
        .await
    }

    /// Recursively move a local directory into a remote directory.
    /// Deletes each source file ONLY when transferred (`FileTransferOutcome::Transferred`),
    /// and attempts non-recursive `remove_dir` deepest-first so skipped/masked items remain intact.
    /// Nothing is deleted in directories reached by a link; of a link to a file, only the link is.
    pub async fn move_dir_local_to_remote_pausable(
        fs: Arc<dyn RemoteFileSystem>,
        local_dir: &Path,
        remote_dir: &str,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        pause_flag: Option<Arc<AtomicBool>>,
    ) -> CoreResult<TransferSummary> {
        Self::move_dir_local_to_remote_with_hooks(
            fs,
            local_dir,
            remote_dir,
            options,
            progress_tx,
            cancel,
            TransferHooks {
                pause: pause_flag,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn move_dir_local_to_remote_with_hooks(
        fs: Arc<dyn RemoteFileSystem>,
        local_dir: &Path,
        remote_dir: &str,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: TransferHooks,
    ) -> CoreResult<TransferSummary> {
        Self::transfer_dir_local_to_remote_internal(
            fs,
            local_dir,
            remote_dir,
            options,
            progress_tx,
            cancel,
            hooks,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn transfer_dir_local_to_remote_internal(
        fs: Arc<dyn RemoteFileSystem>,
        local_dir: &Path,
        remote_dir: &str,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: TransferHooks,
        delete_source: bool,
    ) -> CoreResult<TransferSummary> {
        if hooks.filters_source && !allows_chosen_local(options, local_dir, None, None).await? {
            return Ok(TransferSummary::of_excluded());
        }
        let direction = TransferDirection::Upload;
        refuse_dir_into_itself(fs.as_ref(), direction, local_dir, remote_dir).await?;
        let rest = DirRest::new(direction, local_dir, remote_dir, delete_source);
        DirTransfer::new(fs.as_ref(), rest, options, progress_tx, cancel, hooks)?
            .run()
            .await
    }

    /// Recursively download a remote directory into a local directory respecting `options.mask`.
    pub async fn download_dir_recursive(
        fs: Arc<dyn RemoteFileSystem>,
        remote_dir: &str,
        local_dir: &Path,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
    ) -> CoreResult<TransferSummary> {
        Self::download_dir_recursive_pausable(
            fs,
            remote_dir,
            local_dir,
            options,
            progress_tx,
            cancel,
            None,
        )
        .await
    }

    pub async fn download_dir_recursive_pausable(
        fs: Arc<dyn RemoteFileSystem>,
        remote_dir: &str,
        local_dir: &Path,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        pause_flag: Option<Arc<AtomicBool>>,
    ) -> CoreResult<TransferSummary> {
        Self::download_dir_recursive_with_hooks(
            fs,
            remote_dir,
            local_dir,
            options,
            progress_tx,
            cancel,
            TransferHooks {
                pause: pause_flag,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn download_dir_recursive_with_hooks(
        fs: Arc<dyn RemoteFileSystem>,
        remote_dir: &str,
        local_dir: &Path,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: TransferHooks,
    ) -> CoreResult<TransferSummary> {
        Self::transfer_dir_remote_to_local_internal(
            fs,
            remote_dir,
            local_dir,
            options,
            progress_tx,
            cancel,
            hooks,
            false,
        )
        .await
    }

    /// Recursively move a remote directory into a local directory.
    /// Deletes each remote source file ONLY when transferred (`FileTransferOutcome::Transferred`),
    /// and attempts non-recursive `fs.remove_dir(..., false)` deepest-first so skipped/masked
    /// entries are never deleted. Of a link to a file, only the link is deleted.
    pub async fn move_dir_remote_to_local_pausable(
        fs: Arc<dyn RemoteFileSystem>,
        remote_dir: &str,
        local_dir: &Path,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        pause_flag: Option<Arc<AtomicBool>>,
    ) -> CoreResult<TransferSummary> {
        Self::move_dir_remote_to_local_with_hooks(
            fs,
            remote_dir,
            local_dir,
            options,
            progress_tx,
            cancel,
            TransferHooks {
                pause: pause_flag,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn move_dir_remote_to_local_with_hooks(
        fs: Arc<dyn RemoteFileSystem>,
        remote_dir: &str,
        local_dir: &Path,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: TransferHooks,
    ) -> CoreResult<TransferSummary> {
        Self::transfer_dir_remote_to_local_internal(
            fs,
            remote_dir,
            local_dir,
            options,
            progress_tx,
            cancel,
            hooks,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn transfer_dir_remote_to_local_internal(
        fs: Arc<dyn RemoteFileSystem>,
        remote_dir: &str,
        local_dir: &Path,
        options: &TransferOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: TransferHooks,
        delete_source: bool,
    ) -> CoreResult<TransferSummary> {
        if hooks.filters_source
            && !allows_chosen_remote(fs.protocol(), options, remote_dir, None, None)?
        {
            return Ok(TransferSummary::of_excluded());
        }
        let direction = TransferDirection::Download;
        refuse_dir_into_itself(fs.as_ref(), direction, local_dir, remote_dir).await?;
        let rest = DirRest::new(direction, local_dir, remote_dir, delete_source);
        DirTransfer::new(fs.as_ref(), rest, options, progress_tx, cancel, hooks)?
            .run()
            .await
    }

    /// Goes on with a transfer that ended with an error, see [`TransferRest`]. Of a directory, only
    /// what failed or was not reached is transferred, with the same options.
    #[allow(clippy::too_many_arguments)]
    pub async fn continue_transfer(
        fs: Arc<dyn RemoteFileSystem>,
        remaining: RemainingTransfer,
        options: &TransferOptions,
        item_id: Uuid,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: TransferHooks,
    ) -> CoreResult<TransferSummary> {
        let (direction, local, remote, version) = match remaining.0 {
            Remaining::Dir(rest) => {
                return DirTransfer::new(fs.as_ref(), rest, options, progress_tx, cancel, hooks)?
                    .run()
                    .await
            }
            Remaining::MovedFile {
                direction,
                local,
                remote,
                version,
            } => (direction, local, remote, version),
        };
        let job = FileJob {
            fs: fs.as_ref(),
            direction,
            local_path: &local,
            remote_path: &remote,
            options,
            item_id,
            progress_tx,
            cancel,
            hooks: &hooks,
            moves: true,
        };
        let mut summary = TransferSummary::default();
        let deleted = match job.source_version(version.size).await {
            Ok(Some(now)) if version.is_surely(&now) => {
                job.delete_unchanged_source(None, &version).await
            }
            Ok(Some(_)) => {
                summary.add(job.run_move().await?);
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(e) => Err(e),
        };
        if deleted.is_err() {
            job.remember_moved(version);
        }
        deleted.map(|()| summary)
    }
}

/// Directory being transferred, on both sides.
#[derive(Debug)]
struct TransferDir {
    /// `None` for the directory that was chosen by the user.
    parent: Option<Arc<TransferDir>>,
    local: PathBuf,
    remote: String,
    /// Path below the chosen directory, as in the source.
    rel: String,
    /// Local links on the way to it.
    links: LinkTrail,
}

impl TransferDir {
    fn child_rel(&self, name: &str) -> String {
        if self.rel.is_empty() {
            name.to_string()
        } else {
            format!("{}/{name}", self.rel)
        }
    }

    /// The directory and its parents, from the inside out.
    fn chain(dir: &Arc<Self>) -> impl Iterator<Item = &Arc<Self>> {
        std::iter::successors(Some(dir), |dir| dir.parent.as_ref())
    }

    fn is_within(dir: &Arc<Self>, outer: &Arc<Self>) -> bool {
        Self::chain(dir).any(|d| Arc::ptr_eq(d, outer))
    }
}

/// A step of the transfer of a directory.
#[derive(Debug, Clone)]
enum DirStep {
    /// The directory with everything in it.
    Dir(Arc<TransferDir>),
    /// An item of the local directory.
    Upload {
        dir: Arc<TransferDir>,
        name: OsString,
        /// Version that is on the server already, so that only the source is left to be deleted.
        moved: Option<FileVersion>,
    },
    /// A file in the remote directory.
    Download {
        dir: Arc<TransferDir>,
        path: String,
        /// Differs from `path` if that is a link.
        source: String,
        local: PathBuf,
        /// See `Upload`.
        moved: Option<FileVersion>,
    },
}

impl DirStep {
    fn dir(&self) -> &Arc<TransferDir> {
        match self {
            Self::Dir(dir) | Self::Upload { dir, .. } | Self::Download { dir, .. } => dir,
        }
    }
}

/// What is left of the transfer of a directory.
#[derive(Debug, Clone)]
struct DirRest {
    direction: TransferDirection,
    local_root: PathBuf,
    remote_root: String,
    delete_source: bool,
    /// The next step is the last one.
    steps: Vec<DirStep>,
    /// Source directories to be deleted in the end if they are empty. Parents come first.
    emptied: Vec<Arc<TransferDir>>,
}

impl DirRest {
    fn new(
        direction: TransferDirection,
        local_dir: &Path,
        remote_dir: &str,
        delete_source: bool,
    ) -> Self {
        let root = TransferDir {
            parent: None,
            local: local_dir.to_path_buf(),
            remote: remote_dir.to_string(),
            rel: String::new(),
            links: LinkTrail::default(),
        };
        Self {
            direction,
            local_root: local_dir.to_path_buf(),
            remote_root: remote_dir.to_string(),
            delete_source,
            steps: vec![DirStep::Dir(Arc::new(root))],
            emptied: Vec::new(),
        }
    }

    /// What was planned in the directory is not done, as it failed as a whole.
    fn give_up(&mut self, dir: &Arc<TransferDir>) {
        self.steps
            .retain(|step| !TransferDir::is_within(step.dir(), dir));
        self.emptied.retain(|d| !TransferDir::is_within(d, dir));
    }
}

struct StepFailure {
    /// How to repeat it.
    step: DirStep,
    /// The source.
    path: String,
    error: CoreError,
}

/// Transfer of a directory with everything in it.
struct DirTransfer<'a> {
    fs: &'a dyn RemoteFileSystem,
    rest: DirRest,
    options: &'a TransferOptions,
    mask: FileMask,
    progress_tx: Option<&'a mpsc::UnboundedSender<TransferProgress>>,
    cancel: CancellationToken,
    hooks: TransferHooks,
    created_remote_dirs: HashSet<String>,
    summary: TransferSummary,
}

impl<'a> DirTransfer<'a> {
    fn new(
        fs: &'a dyn RemoteFileSystem,
        rest: DirRest,
        options: &'a TransferOptions,
        progress_tx: Option<&'a mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        mut hooks: TransferHooks,
    ) -> CoreResult<Self> {
        if hooks.sticky_overwrite.is_none() {
            hooks.sticky_overwrite = Some(Arc::new(std::sync::Mutex::new(None)));
        }
        // What is in the directory is filtered by its path below that.
        hooks.filters_source = false;
        options.mask.ensure_valid()?;
        let mask = options
            .mask
            .rooted_at(&[&rest.local_root.to_string_lossy(), &rest.remote_root]);
        Ok(Self {
            fs,
            rest,
            options,
            mask,
            progress_tx,
            cancel,
            hooks,
            created_remote_dirs: HashSet::new(),
            summary: TransferSummary::default(),
        })
    }

    async fn run(mut self) -> CoreResult<TransferSummary> {
        let mut failed = Vec::new();
        let mut failed_steps = Vec::new();
        while let Some(step) = self.rest.steps.pop() {
            let result = if self.cancel.is_cancelled() {
                Err(StepFailure {
                    step,
                    path: String::new(),
                    error: CoreError::Cancelled,
                })
            } else {
                self.perform(&step).await
            };
            let Err(StepFailure { step, path, error }) = result else {
                continue;
            };
            let mut ends =
                self.hooks.on_file_error == FileErrorPolicy::Stop || error.ends_transfer();
            if let DirStep::Dir(dir) = &step {
                self.rest.give_up(dir);
                // Nothing was transferred, so there is no partial result either.
                ends |= dir.parent.is_none();
            }
            failed_steps.push(step);
            if ends {
                self.remember_rest(failed_steps);
                return Err(error.about(&path));
            }
            warn!(path = %path, error = %error, "An item was not transferred; going on with the rest");
            failed.push((path, error.to_string()));
        }

        if self.rest.delete_source {
            if let Err(e) = self.remove_emptied_dirs(&failed_steps).await {
                self.remember_rest(failed_steps);
                return Err(e);
            }
        }
        if failed.is_empty() {
            return Ok(self.summary);
        }
        let transferred = self.summary.files_transferred;
        self.remember_rest(failed_steps);
        Err(CoreError::SomeFilesFailed {
            transferred,
            failed,
        })
    }

    fn remember_rest(self, failed_steps: Vec<DirStep>) {
        if let Some(rest) = &self.hooks.rest {
            let mut left = self.rest;
            left.steps.extend(failed_steps.into_iter().rev());
            rest.set_remaining(RemainingTransfer(Remaining::Dir(left)));
        }
    }

    async fn perform(&mut self, step: &DirStep) -> Result<(), StepFailure> {
        match step {
            DirStep::Dir(dir) => match self.rest.direction {
                TransferDirection::Upload => self.enter_local_dir(dir).await,
                TransferDirection::Download => {
                    let result = self.enter_remote_dir(dir).await;
                    result.map_err(|error| StepFailure {
                        step: step.clone(),
                        path: dir.remote.clone(),
                        error,
                    })
                }
            },
            DirStep::Upload { dir, name, moved } => self.upload_item(dir, name, *moved).await,
            DirStep::Download {
                path,
                source,
                local,
                moved,
                ..
            } => {
                let mut moved = *moved;
                let result = self.download_item(path, source, local, &mut moved).await;
                result.map_err(|error| {
                    let mut step = step.clone();
                    if let DirStep::Download { moved: m, .. } = &mut step {
                        *m = moved;
                    }
                    StepFailure {
                        step,
                        path: path.clone(),
                        error,
                    }
                })
            }
        }
    }

    /// See [`insist`]. For the directory itself, and not for its files.
    async fn insist<T, F>(&self, dir: &TransferDir, operation: impl Fn() -> F) -> CoreResult<T>
    where
        F: Future<Output = CoreResult<T>>,
    {
        let tell = |reason: Option<&str>| {
            let Some(tx) = self.progress_tx else {
                return;
            };
            let local = dir.local.to_string_lossy().into_owned();
            let (source, destination) = match self.rest.direction {
                TransferDirection::Upload => (local, dir.remote.clone()),
                TransferDirection::Download => (dir.remote.clone(), local),
            };
            let _ = tx.send(TransferProgress {
                item_id: Uuid::nil(),
                direction: self.rest.direction,
                source,
                destination,
                bytes_transferred: 0,
                total_bytes: 0,
                speed_bps: 0,
                eta_secs: None,
                status: TransferStatus::Running,
                error: None,
                reconnecting: reason.map(str::to_string),
            });
        };
        insist(self.fs, &self.cancel, tell, operation).await
    }

    fn wants_dir(&self, dir: &TransferDir) -> bool {
        !self.options.exclude_empty_dirs
            && (dir.rel.is_empty() || self.mask.matches_rel_path(&dir.rel, true))
    }

    fn report_dir(&self, action: ItemAction, dir: &TransferDir) {
        if let Some(report) = &self.hooks.report {
            let _ = report.send(ItemReport {
                action,
                path: dir.remote.clone(),
                target: None,
                result: Ok(0),
            });
        }
    }

    /// Whether the remote directory is surely not there yet. Creating it does not tell, because
    /// servers do not mind one that exists. Not asked when nobody wants to know.
    async fn is_new_remote_dir(&self, dir: &TransferDir) -> CoreResult<bool> {
        if self.hooks.report.is_none() {
            return Ok(false);
        }
        match self.insist(dir, || self.fs.stat(&dir.remote)).await {
            Err(e) if is_missing(&e) => Ok(true),
            Err(e) if is_session_error(&e) => Err(e),
            _ => Ok(false),
        }
    }

    async fn make_remote_dir(&self, dir: &TransferDir) -> CoreResult<()> {
        let is_new = self.is_new_remote_dir(dir).await?;
        self.insist(dir, || self.fs.mkdir(&dir.remote)).await?;
        if is_new {
            self.report_dir(ItemAction::MkDirRemote, dir);
        }
        Ok(())
    }

    /// Creates the remote directory with its parents. When one of them is refused, that one fails
    /// as a whole. `step` is what needs the directory.
    async fn create_remote_dir(
        &mut self,
        dir: &Arc<TransferDir>,
        step: impl Fn() -> DirStep,
    ) -> Result<(), StepFailure> {
        let chain: Vec<_> = TransferDir::chain(dir).collect();
        for dir in chain.into_iter().rev() {
            if self.created_remote_dirs.contains(&dir.remote) {
                continue;
            }
            match self.make_remote_dir(dir).await {
                Ok(()) | Err(CoreError::AlreadyExists(_)) => {}
                Err(CoreError::Io(ref e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(StepFailure {
                        step: if error.ends_transfer() {
                            step()
                        } else {
                            DirStep::Dir(Arc::clone(dir))
                        },
                        path: dir.local.to_string_lossy().into_owned(),
                        error,
                    })
                }
            }
            self.created_remote_dirs.insert(dir.remote.clone());
        }
        Ok(())
    }

    async fn enter_local_dir(&mut self, dir: &Arc<TransferDir>) -> Result<(), StepFailure> {
        if self.wants_dir(dir) {
            self.create_remote_dir(dir, || DirStep::Dir(Arc::clone(dir)))
                .await?;
        }
        // Read before anything in it is transferred, so that it fails as a whole or not at all.
        let items = list_local_names(&dir.local).await.map_err(|e| StepFailure {
            step: DirStep::Dir(Arc::clone(dir)),
            path: dir.local.to_string_lossy().into_owned(),
            error: local_error(&dir.local, e),
        })?;
        // Never delete what is stored elsewhere and only reachable by a link.
        if self.rest.delete_source && dir.links.is_empty() {
            self.rest.emptied.push(Arc::clone(dir));
        }
        // Files come before directories.
        let (dirs, files): (Vec<_>, Vec<_>) = items.into_iter().partition(|(_, is_dir)| *is_dir);
        let steps = dirs.into_iter().chain(files.into_iter().rev());
        self.rest.steps.extend(steps.map(|(name, _)| DirStep::Upload {
            dir: Arc::clone(dir),
            name,
            moved: None,
        }));
        Ok(())
    }

    async fn upload_item(
        &mut self,
        dir: &Arc<TransferDir>,
        os_name: &OsString,
        moved: Option<FileVersion>,
    ) -> Result<(), StepFailure> {
        let options = self.options;
        let path = dir.local.join(os_name);
        let step = |moved: Option<FileVersion>| DirStep::Upload {
            dir: Arc::clone(dir),
            name: os_name.clone(),
            moved,
        };
        let failure = |moved: Option<FileVersion>, error: CoreError| StepFailure {
            step: step(moved),
            path: path.to_string_lossy().into_owned(),
            error,
        };
        let node = match LocalNode::read(&path).await {
            Ok(node) => node,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && is_gone(dir, os_name).await => {
                if moved.is_none() {
                    warn!(path = %path.display(), "Skipping an item that was deleted meanwhile");
                    self.summary.skipped += 1;
                }
                return Ok(());
            }
            Err(e) => return Err(failure(moved, local_error(&path, e))),
        };
        let is_link = node.is_link();
        let name = os_name.to_string_lossy().into_owned();
        if options.exclude_hidden && is_hidden_local(&name, &node.own) {
            self.summary.skipped += 1;
            return Ok(());
        }
        let Some(meta) = node.target else {
            warn!(path = %path.display(), "Skipping broken symbolic link");
            self.summary.skipped += 1;
            return Ok(());
        };
        let child_rel = dir.child_rel(&name);
        let cased_name = apply_filename_case(&name, options.filename_case);
        let target_remote = join_remote_path(&dir.remote, &cased_name);
        if meta.is_dir() {
            if !self.mask.should_descend_dir(&child_rel) {
                self.summary.skipped += 1;
                return Ok(());
            }
            let links = if is_link {
                dir.links.follow(&dir.local, &path)
            } else {
                Some(dir.links.clone())
            };
            let Some(links) = links else {
                warn!(path = %path.display(), "Skipping link leading back to its parent directory");
                self.summary.skipped += 1;
                return Ok(());
            };
            self.rest.steps.push(DirStep::Dir(Arc::new(TransferDir {
                parent: Some(Arc::clone(dir)),
                local: path,
                remote: target_remote,
                rel: child_rel,
                links,
            })));
            return Ok(());
        }
        if !meta.is_file() {
            return Ok(());
        }

        let deletes = self.rest.delete_source && dir.links.is_empty();
        if let Some(version) = moved.filter(|m| m.is_surely(&FileVersion::local(&meta))) {
            let deleted = delete_moved_local_file(&path).await;
            return deleted.map_err(|e| failure(Some(version), e));
        }
        if !self.mask.matches_entry(
            &child_rel,
            false,
            Some(meta.len()),
            meta.modified().ok(),
        ) {
            self.summary.skipped += 1;
            return Ok(());
        }
        if options.exclude_empty_dirs {
            self.create_remote_dir(dir, || step(None)).await?;
        }
        let job = FileJob {
            fs: self.fs,
            direction: TransferDirection::Upload,
            local_path: &path,
            remote_path: &target_remote,
            options,
            item_id: Uuid::new_v4(),
            progress_tx: self.progress_tx,
            cancel: self.cancel.clone(),
            hooks: &self.hooks,
            moves: deletes,
        };
        let (outcome, version) = job.run().await.map_err(|e| failure(None, e))?;
        self.summary.add(outcome);
        if deletes && outcome != FileTransferOutcome::Skipped {
            let deleted = job.delete_source(None, &version).await;
            deleted.map_err(|e| failure(Some(version), e))?;
        }
        Ok(())
    }

    async fn enter_remote_dir(&mut self, dir: &Arc<TransferDir>) -> CoreResult<()> {
        let options = self.options;
        if self.wants_dir(dir) {
            tokio::fs::create_dir_all(&dir.local)
                .await
                .map_err(|e| local_error(&dir.local, e))?;
        }
        let entries = self.insist(dir, || self.fs.list_dir(&dir.remote)).await?;
        let mut skipped = 0;
        let mut dirs = Vec::new();
        let mut files = Vec::new();
        // Local names used so far, as more remote names can end up with the same one.
        let mut taken: HashSet<String> = HashSet::new();
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            if !is_safe_remote_entry_name(&entry.name) {
                warn!(name = %entry.name, dir = %dir.remote, "Skipping unsafe remote name");
                skipped += 1;
                continue;
            }
            if options.exclude_hidden && is_hidden_remote(&entry.name) {
                skipped += 1;
                continue;
            }
            let child_rel = dir.child_rel(&entry.name);
            let source = if entry.kind == EntryKind::Symlink {
                match self.insist(dir, || resolve_remote_link(self.fs, &entry)).await? {
                    Some(target) if target.is_file() => target,
                    target => {
                        // Links to directories are not followed by default in the original.
                        warn!(path = %entry.full_path, broken = target.is_none(), "Skipping symbolic link");
                        skipped += 1;
                        continue;
                    }
                }
            } else {
                entry.clone()
            };
            let cased_name = apply_filename_case(&entry.name, options.filename_case);
            let safe_name = sanitize_windows_filename(&cased_name);
            let local = dir.local.join(safe_name);
            let included = if source.is_dir() {
                self.mask.should_descend_dir(&child_rel)
            } else {
                source.is_file()
                    && self.mask.matches_entry(
                        &child_rel,
                        false,
                        Some(source.size),
                        source.modified,
                    )
            };
            if !included {
                skipped += 1;
                continue;
            }
            if !taken.insert(local_name_key(&cased_name)) {
                warn!(path = %entry.full_path, "Skipping remote file with the same local name as another one");
                skipped += 1;
                continue;
            }
            if source.is_dir() {
                dirs.push(DirStep::Dir(Arc::new(TransferDir {
                    parent: Some(Arc::clone(dir)),
                    local,
                    remote: source.full_path,
                    rel: child_rel,
                    links: LinkTrail::default(),
                })));
            } else {
                files.push(DirStep::Download {
                    dir: Arc::clone(dir),
                    path: entry.full_path,
                    source: source.full_path,
                    local,
                    moved: None,
                });
            }
        }
        self.summary.skipped += skipped;
        if self.rest.delete_source {
            self.rest.emptied.push(Arc::clone(dir));
        }
        // Files come before directories.
        self.rest.steps.extend(dirs);
        self.rest.steps.extend(files.into_iter().rev());
        Ok(())
    }

    /// `moved` tells which version is here already, before and after the call.
    async fn download_item(
        &mut self,
        path: &str,
        source: &str,
        local: &Path,
        moved: &mut Option<FileVersion>,
    ) -> CoreResult<()> {
        let job = FileJob {
            fs: self.fs,
            direction: TransferDirection::Download,
            local_path: local,
            remote_path: source,
            options: self.options,
            item_id: Uuid::new_v4(),
            progress_tx: self.progress_tx,
            cancel: self.cancel.clone(),
            hooks: &self.hooks,
            moves: self.rest.delete_source,
        };
        if let Some(version) = *moved {
            match job.source_version(version.size).await? {
                Some(now) if version.is_surely(&now) => {
                    return job.delete_unchanged_source(Some(path), &version).await
                }
                Some(_) => *moved = None,
                None => return Ok(()),
            }
        }
        let (outcome, version) = job.run().await?;
        self.summary.add(outcome);
        if self.rest.delete_source && outcome != FileTransferOutcome::Skipped {
            *moved = Some(version);
            job.delete_source(Some(path), &version).await?;
        }
        Ok(())
    }

    /// Deletes source directories that are empty now. Those with something that was skipped, or that
    /// failed, stay.
    async fn remove_emptied_dirs(&mut self, failed: &[DirStep]) -> CoreResult<()> {
        let address = |dir: &Arc<TransferDir>| Arc::as_ptr(dir) as usize;
        let mut needed: HashSet<usize> = HashSet::new();
        for step in failed {
            needed.extend(TransferDir::chain(step.dir()).map(address));
        }
        let (mut kept, removable): (Vec<_>, Vec<_>) = std::mem::take(&mut self.rest.emptied)
            .into_iter()
            .partition(|dir| needed.contains(&address(dir)));
        let mut result = Ok(());
        // The inner ones first.
        for dir in removable.into_iter().rev() {
            let is_gone = match self.rest.direction {
                _ if result.is_err() => false,
                TransferDirection::Upload => match tokio::fs::remove_dir(&dir.local).await {
                    Ok(()) => true,
                    Err(e) => e.kind() == std::io::ErrorKind::NotFound,
                },
                TransferDirection::Download => {
                    let removal = || self.fs.remove_dir(&dir.remote, false);
                    match self.insist(&dir, removal).await {
                        Ok(()) | Err(CoreError::NotFound(_)) => {
                            self.report_dir(ItemAction::DeleteRemote, &dir);
                            true
                        }
                        Err(e) => {
                            if is_session_error(&e) {
                                result = Err(e);
                            }
                            false
                        }
                    }
                }
            };
            if !is_gone {
                kept.push(dir);
            }
        }
        // Parents come first again.
        kept.sort_by_key(|dir| TransferDir::chain(dir).count());
        self.rest.emptied = kept;
        result
    }
}

/// Names in a local directory, and whether they are surely directories.
async fn list_local_names(dir: &Path) -> std::io::Result<Vec<(OsString, bool)>> {
    let mut reader = tokio::fs::read_dir(dir).await?;
    let mut items = Vec::new();
    while let Some(entry) = reader.next_entry().await? {
        let is_dir = entry.file_type().await.is_ok_and(|t| t.is_dir());
        items.push((entry.file_name(), is_dir));
    }
    Ok(items)
}

/// Whether the item is not in the directory any more. Some names are listed, but cannot be opened.
async fn is_gone(dir: &TransferDir, name: &OsString) -> bool {
    match list_local_names(&dir.local).await {
        Ok(items) => !items.iter().any(|(listed, _)| listed == name),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// One item of a download that another program carries out, see [`plan_download`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDownload {
    pub remote_path: String,
    /// Path below the target directory, with names valid on this computer.
    pub local_path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<SystemTime>,
}

/// Lists everything below `sources`, parents before their contents, with the same names and filters
/// as a download by [`TransferEngine`]. Nothing is written.
///
/// As in the original, the filters apply also to `sources` themselves. Of those, links to
/// directories are followed, while the ones found in a directory are left out.
pub async fn plan_download(
    fs: &dyn RemoteFileSystem,
    sources: &[RemoteEntry],
    options: &TransferOptions,
    cancel: &CancellationToken,
) -> CoreResult<Vec<PlannedDownload>> {
    options.mask.ensure_valid()?;
    let mut plan = Vec::new();
    let mut taken_roots = HashSet::new();
    for root in sources {
        let mask = options.mask.rooted_at(&[&root.full_path]);
        // Remote directory, its local path and its path below `root`.
        let mut stack: Vec<(String, PathBuf, String)> = Vec::new();
        let source = match root.kind {
            EntryKind::Symlink => resolve_remote_link(fs, root).await?,
            _ => Some(root.clone()),
        };
        let Some(source) = source.filter(|source| source.is_dir() || source.is_file()) else {
            warn!(path = %root.full_path, "Skipping what is neither a file nor a directory");
            continue;
        };
        let size = source.is_file().then_some(source.size);
        let (protocol, path) = (fs.protocol(), &root.full_path);
        if !allows_chosen_remote(protocol, options, path, size, source.modified)? {
            continue;
        }
        let name = apply_filename_case(&root.name, options.filename_case);
        if !taken_roots.insert(local_name_key(&name)) {
            warn!(path = %root.full_path, "Skipping remote file with the same local name as another one");
            continue;
        }
        let local = PathBuf::from(sanitize_windows_filename(&name));
        if source.is_dir() {
            stack.push((source.full_path, local, String::new()));
        } else {
            plan.push(planned(source, local));
        }

        while let Some((dir, local_dir, rel)) = stack.pop() {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            let dir_index = plan.len();
            plan.push(PlannedDownload {
                remote_path: dir.clone(),
                local_path: local_dir.clone(),
                is_dir: true,
                size: 0,
                modified: None,
            });
            let mut taken = HashSet::new();
            for entry in fs.list_dir(&dir).await? {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                if !is_safe_remote_entry_name(&entry.name) {
                    warn!(name = %entry.name, dir = %dir, "Skipping unsafe remote name");
                    continue;
                }
                if options.exclude_hidden && is_hidden_remote(&entry.name) {
                    continue;
                }
                let Some(source) = follow_file_link(fs, &entry).await? else {
                    continue;
                };
                let child_rel = if rel.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{rel}/{}", entry.name)
                };
                let included = if source.is_dir() {
                    mask.should_descend_dir(&child_rel)
                } else {
                    source.is_file()
                        && mask.matches_entry(
                            &child_rel,
                            false,
                            Some(source.size),
                            source.modified,
                        )
                };
                if !included {
                    continue;
                }
                let name = apply_filename_case(&entry.name, options.filename_case);
                if !taken.insert(local_name_key(&name)) {
                    warn!(path = %entry.full_path, "Skipping remote file with the same local name as another one");
                    continue;
                }
                let local = local_dir.join(sanitize_windows_filename(&name));
                if source.is_dir() {
                    stack.push((source.full_path, local, child_rel));
                } else {
                    plan.push(planned(source, local));
                }
            }
            // A directory the mask leaves out is created only for the files found in it.
            let wanted =
                !options.exclude_empty_dirs && (rel.is_empty() || mask.matches_rel_path(&rel, true));
            if !wanted && plan.len() == dir_index + 1 {
                plan.pop();
            }
        }
    }
    add_missing_parents(&mut plan);
    Ok(plan)
}

fn planned(source: RemoteEntry, local_path: PathBuf) -> PlannedDownload {
    PlannedDownload {
        remote_path: source.full_path,
        local_path,
        is_dir: false,
        size: source.size,
        modified: source.modified,
    }
}

/// The entry itself, or the file a link points to. `None` for links to directories, which are not
/// followed by default in the original, and for broken links.
async fn follow_file_link(
    fs: &dyn RemoteFileSystem,
    entry: &RemoteEntry,
) -> CoreResult<Option<RemoteEntry>> {
    if entry.kind != EntryKind::Symlink {
        return Ok(Some(entry.clone()));
    }
    match resolve_remote_link(fs, entry).await? {
        Some(target) if target.is_file() => Ok(Some(target)),
        target => {
            warn!(path = %entry.full_path, broken = target.is_none(), "Skipping symbolic link");
            Ok(None)
        }
    }
}

/// Lists directories that were left out as empty, but have planned items below them.
fn add_missing_parents(plan: &mut Vec<PlannedDownload>) {
    let mut listed: HashSet<PathBuf> = HashSet::new();
    let mut complete = Vec::with_capacity(plan.len());
    for item in plan.drain(..) {
        let parents: Vec<&Path> = item
            .local_path
            .ancestors()
            .skip(1)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        for parent in parents.into_iter().rev() {
            if listed.insert(parent.to_path_buf()) {
                complete.push(PlannedDownload {
                    remote_path: String::new(),
                    local_path: parent.to_path_buf(),
                    is_dir: true,
                    size: 0,
                    modified: None,
                });
            }
        }
        if !item.is_dir || listed.insert(item.local_path.clone()) {
            complete.push(item);
        }
    }
    *plan = complete;
}

#[derive(Debug, Clone, Copy)]
enum CrlfTransform {
    ToLf,
    #[allow(dead_code)]
    ToCrLf,
}

struct StreamCopyParams {
    item_id: Uuid,
    direction: TransferDirection,
    source: String,
    destination: String,
    /// The local file, for messages.
    local_path: PathBuf,
    initial_offset: u64,
    total_bytes: u64,
    speed_limit_bps: Option<u64>,
    speed_limit_override: Option<Arc<AtomicU64>>,
    crlf_transform: Option<CrlfTransform>,
    strip_utf8_bom: bool,
    pause_flag: Option<Arc<AtomicBool>>,
    secondary_pause: Option<Arc<AtomicBool>>,
}

async fn write_transformed_bytes<W>(
    writer: &mut W,
    chunk: &[u8],
    crlf_transform: Option<CrlfTransform>,
    prev_was_cr: &mut bool,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    if chunk.is_empty() {
        return Ok(());
    }
    match crlf_transform {
        None => {
            writer.write_all(chunk).await?;
        }
        Some(CrlfTransform::ToLf) => {
            let mut out = Vec::with_capacity(chunk.len());
            for &b in chunk {
                if *prev_was_cr {
                    if b == b'\n' {
                        out.push(b'\n');
                        *prev_was_cr = false;
                        continue;
                    } else {
                        out.push(b'\r');
                        *prev_was_cr = false;
                    }
                }
                if b == b'\r' {
                    *prev_was_cr = true;
                } else {
                    out.push(b);
                }
            }
            if !out.is_empty() {
                writer.write_all(&out).await?;
            }
        }
        Some(CrlfTransform::ToCrLf) => {
            let mut out = Vec::with_capacity(chunk.len() + 64);
            for &b in chunk {
                if b == b'\n' && !*prev_was_cr {
                    out.push(b'\r');
                }
                out.push(b);
                *prev_was_cr = b == b'\r';
            }
            if !out.is_empty() {
                writer.write_all(&out).await?;
            }
        }
    }
    Ok(())
}

/// Copies until the end of the source. `reached` always tells the position in the source up to which
/// data may have been passed on, so never less than what was written.
async fn copy_stream<R, W>(
    reader: &mut R,
    writer: &mut W,
    params: StreamCopyParams,
    reached: &mut u64,
    progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
    cancel: CancellationToken,
) -> CoreResult<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    // Only what happens on the side of the server can mean a lost connection.
    let read_error = |e| match params.direction {
        TransferDirection::Upload => local_error(&params.local_path, e),
        TransferDirection::Download => CoreError::from_remote_stream(e),
    };
    let write_error = |e| match params.direction {
        TransferDirection::Upload => CoreError::from_remote_stream(e),
        TransferDirection::Download => local_error(&params.local_path, e),
    };
    let effective_limit = |override_hook: &Option<Arc<AtomicU64>>, base: Option<u64>| {
        match override_hook {
            Some(hook) => Some(hook.load(Ordering::Relaxed)).filter(|bps| *bps > 0),
            None => base,
        }
    };
    let is_paused = || {
        params
            .pause_flag
            .as_ref()
            .is_some_and(|p| p.load(Ordering::Relaxed))
            || params
                .secondary_pause
                .as_ref()
                .is_some_and(|p| p.load(Ordering::Relaxed))
    };

    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut transferred_this_run: u64 = 0;
    let mut prev_was_cr = false;
    let mut bom_pending: Option<Vec<u8>> = if params.strip_utf8_bom {
        Some(Vec::with_capacity(3))
    } else {
        None
    };
    let mut started = Instant::now();
    let mut last_report = Instant::now();
    let mut last_limit = effective_limit(&params.speed_limit_override, params.speed_limit_bps);
    let mut throttle_window_start = Instant::now();
    let mut throttle_window_bytes: u64 = 0;

    loop {
        if is_paused() {
            emit_progress(
                progress_tx,
                params.item_id,
                params.direction,
                params.source.clone(),
                params.destination.clone(),
                params.initial_offset + transferred_this_run,
                params.total_bytes,
                0,
                TransferStatus::Paused,
                None,
            );
            let paused_at = Instant::now();
            while is_paused() {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        emit_progress(
                            progress_tx,
                            params.item_id,
                            params.direction,
                            params.source.clone(),
                            params.destination.clone(),
                            params.initial_offset + transferred_this_run,
                            params.total_bytes,
                            0,
                            TransferStatus::Cancelled,
                            None,
                        );
                        return Err(CoreError::Cancelled);
                    }
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                }
            }
            let pause_dur = paused_at.elapsed();
            started += pause_dur;
            throttle_window_start += pause_dur;
            emit_progress(
                progress_tx,
                params.item_id,
                params.direction,
                params.source.clone(),
                params.destination.clone(),
                params.initial_offset + transferred_this_run,
                params.total_bytes,
                0,
                TransferStatus::Running,
                None,
            );
        }

        if cancel.is_cancelled() {
            emit_progress(
                progress_tx,
                params.item_id,
                params.direction,
                params.source.clone(),
                params.destination.clone(),
                params.initial_offset + transferred_this_run,
                params.total_bytes,
                0,
                TransferStatus::Cancelled,
                None,
            );
            return Err(CoreError::Cancelled);
        }

        let current_limit = effective_limit(&params.speed_limit_override, params.speed_limit_bps);
        if current_limit != last_limit {
            last_limit = current_limit;
            throttle_window_start = Instant::now();
            throttle_window_bytes = 0;
        }
        let read_cap = match current_limit {
            Some(bps) if bps > 0 => (bps / 10).clamp(4096, CHUNK_SIZE as u64) as usize,
            _ => CHUNK_SIZE,
        };

        let n = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(CoreError::Cancelled);
            }
            res = reader.read(&mut buf[..read_cap]) => res.map_err(read_error)?,
        };
        if n == 0 {
            break;
        }

        *reached = params.initial_offset + transferred_this_run + n as u64;
        let mut chunk = &buf[..n];
        if let Some(mut pending) = bom_pending.take() {
            let need = 3usize.saturating_sub(pending.len());
            let take = need.min(chunk.len());
            pending.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
            if pending.len() < 3 {
                bom_pending = Some(pending);
            } else if pending.as_slice() != [0xEF, 0xBB, 0xBF] {
                write_transformed_bytes(writer, &pending, params.crlf_transform, &mut prev_was_cr)
                    .await
                    .map_err(write_error)?;
            }
        }
        write_transformed_bytes(writer, chunk, params.crlf_transform, &mut prev_was_cr)
            .await
            .map_err(write_error)?;

        transferred_this_run += n as u64;
        throttle_window_bytes += n as u64;

        // Bandwidth throttling (cancellable immediately, honors live override)
        let active_limit = effective_limit(&params.speed_limit_override, params.speed_limit_bps);
        if let Some(limit) = active_limit {
            if limit > 0 {
                let expected =
                    Duration::from_secs_f64(throttle_window_bytes as f64 / limit as f64);
                let elapsed = throttle_window_start.elapsed();
                if expected > elapsed {
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            emit_progress(
                                progress_tx,
                                params.item_id,
                                params.direction,
                                params.source.clone(),
                                params.destination.clone(),
                                params.initial_offset + transferred_this_run,
                                params.total_bytes,
                                0,
                                TransferStatus::Cancelled,
                                None,
                            );
                            return Err(CoreError::Cancelled);
                        }
                        _ = tokio::time::sleep(expected - elapsed) => {}
                    }
                }
            }
        }

        if last_report.elapsed() >= Duration::from_millis(100) {
            let elapsed_secs = started.elapsed().as_secs_f64().max(0.001);
            let speed = (transferred_this_run as f64 / elapsed_secs) as u64;
            emit_progress(
                progress_tx,
                params.item_id,
                params.direction,
                params.source.clone(),
                params.destination.clone(),
                params.initial_offset + transferred_this_run,
                params.total_bytes,
                speed,
                TransferStatus::Running,
                None,
            );
            last_report = Instant::now();
        }
    }

    if let Some(pending) = bom_pending.take() {
        write_transformed_bytes(writer, &pending, params.crlf_transform, &mut prev_was_cr)
            .await
            .map_err(write_error)?;
    }

    if prev_was_cr && matches!(params.crlf_transform, Some(CrlfTransform::ToLf)) {
        writer.write_all(b"\r").await.map_err(write_error)?;
    }

    Ok(transferred_this_run)
}

async fn finish_writing<W>(writer: &mut W) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    writer.flush().await?;
    writer.shutdown().await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_progress(
    tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
    item_id: Uuid,
    direction: TransferDirection,
    source: String,
    destination: String,
    bytes_transferred: u64,
    total_bytes: u64,
    speed_bps: u64,
    status: TransferStatus,
    error: Option<String>,
) {
    if let Some(tx) = tx {
        let eta_secs = if speed_bps > 0 && total_bytes > bytes_transferred {
            Some((total_bytes - bytes_transferred) / speed_bps)
        } else {
            None
        };
        let _ = tx.send(TransferProgress {
            item_id,
            direction,
            source,
            destination,
            bytes_transferred,
            total_bytes,
            speed_bps,
            eta_secs,
            status,
            error,
            reconnecting: None,
        });
    }
}

/// `MemFs` that lets a test fail or hold single operations.
#[cfg(test)]
pub(crate) mod hooked {
    use super::*;
    use crate::fs::mem::MemFs;
    use crate::fs::FreeSpace;
    use crate::model::CommandOutput;
    use async_trait::async_trait;
    use futures::future::BoxFuture;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;

    /// Gets the name of the operation and its path.
    type Hook =
        Box<dyn Fn(&'static str, &str) -> BoxFuture<'static, CoreResult<()>> + Send + Sync>;

    pub(crate) struct HookedFs {
        pub fs: MemFs,
        hook: Hook,
        /// Its streams wait forever after this many bytes, and when they are closed.
        pub stalls_after: Option<usize>,
        /// `stat` does not follow symbolic links, as that of FTP.
        pub stat_shows_links: bool,
        pub home: Option<String>,
        /// The server copies files, and links as such.
        pub copies: bool,
        /// `rename` keeps to it that nothing is to be replaced.
        pub refuses_existing: bool,
    }

    /// Names and contents of the files in a directory, which does not have to exist.
    pub(crate) async fn in_dir(fs: &MemFs, dir: &str) -> Vec<(String, Vec<u8>)> {
        let entries = match fs.list_dir(dir).await {
            Err(CoreError::NotFound(_)) => Vec::new(),
            entries => entries.unwrap(),
        };
        entries.into_iter().map(|e| (e.name, fs.data(&e.full_path).unwrap())).collect()
    }

    struct Stalling<S> {
        stream: S,
        left: usize,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Stalling<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.left == 0 {
                return Poll::Pending;
            }
            let mut part = vec![0; buf.remaining().min(self.left)];
            let mut part = ReadBuf::new(&mut part);
            let result = Pin::new(&mut self.stream).poll_read(cx, &mut part);
            self.left -= part.filled().len();
            buf.put_slice(part.filled());
            result
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Stalling<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.left == 0 {
                return Poll::Pending;
            }
            let part = &buf[..buf.len().min(self.left)];
            let result = Pin::new(&mut self.stream).poll_write(cx, part);
            if let Poll::Ready(Ok(written)) = &result {
                self.left -= *written;
            }
            result
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl HookedFs {
        pub fn new(
            hook: impl Fn(&'static str, &str) -> BoxFuture<'static, CoreResult<()>>
                + Send
                + Sync
                + 'static,
        ) -> Self {
            Self {
                fs: MemFs::new(),
                hook: Box::new(hook),
                stalls_after: None,
                stat_shows_links: false,
                home: None,
                copies: false,
                refuses_existing: false,
            }
        }

        pub fn without_hooks() -> Self {
            Self::new(|_, _| Box::pin(std::future::ready(Ok(()))))
        }

        /// One operation with one path fails.
        pub fn failing(
            operation: &'static str,
            path: &'static str,
            error: fn(String) -> CoreError,
        ) -> Self {
            Self::new(move |op, p| {
                let result = if (op, p) == (operation, path) {
                    Err(error("simulated".into()))
                } else {
                    Ok(())
                };
                Box::pin(std::future::ready(result))
            })
        }
    }

    #[async_trait]
    impl RemoteFileSystem for HookedFs {
        fn protocol(&self) -> Protocol {
            self.fs.protocol()
        }
        fn capabilities(&self) -> FsCapabilities {
            self.fs.capabilities()
        }
        fn repeat_policy(&self) -> RepeatPolicy {
            self.fs.repeat_policy()
        }
        fn server_identity(&self) -> String {
            self.fs.server_identity()
        }
        async fn free_space(&self, path: &str) -> CoreResult<Option<FreeSpace>> {
            (self.hook)("free_space", path).await?;
            self.fs.free_space(path).await
        }
        async fn exec(&self, command: &str) -> CoreResult<CommandOutput> {
            (self.hook)("exec", command).await?;
            Ok(CommandOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: Some(0),
            })
        }
        async fn pwd(&self) -> CoreResult<String> {
            self.fs.pwd().await
        }
        async fn home_dir(&self) -> CoreResult<Option<String>> {
            (self.hook)("home_dir", "").await?;
            Ok(self.home.clone())
        }
        async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
            (self.hook)("copy_remote", from).await?;
            if !self.copies {
                return Err(CoreError::UnsupportedCapability("remote_copy".into()));
            }
            let source = self.fs.lstat(from).await?;
            match &source.symlink_target {
                Some(target) => self.fs.link(to, target),
                None => {
                    self.fs.file(to, &self.fs.data(from).unwrap());
                    self.fs.set_mode(to, self.fs.mode(from));
                }
            }
            Ok(())
        }
        async fn cd(&self, path: &str) -> CoreResult<String> {
            (self.hook)("cd", path).await?;
            self.fs.cd(path).await
        }
        async fn close(&self) -> CoreResult<()> {
            (self.hook)("close", "").await
        }
        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            (self.hook)("list_dir", path).await?;
            self.fs.list_dir(path).await
        }
        async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
            (self.hook)("stat", path).await?;
            if self.stat_shows_links {
                return self.fs.lstat(path).await;
            }
            self.fs.stat(path).await
        }
        async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
            (self.hook)("lstat", path).await?;
            self.fs.lstat(path).await
        }
        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            (self.hook)("mkdir", path).await?;
            self.fs.mkdir(path).await
        }
        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            (self.hook)("remove_file", path).await?;
            self.fs.remove_file(path).await
        }
        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
            (self.hook)("remove_dir", path).await?;
            self.fs.remove_dir(path, recursive).await
        }
        async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
            (self.hook)("rename", from).await?;
            if self.refuses_existing && !overwrite && self.fs.lstat(to).await.is_ok() {
                return Err(CoreError::AlreadyExists(to.into()));
            }
            self.fs.rename(from, to, overwrite).await
        }
        async fn open_read(
            &self,
            path: &str,
            offset: u64,
        ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
            (self.hook)("open_read", path).await?;
            let stream = self.fs.open_read(path, offset).await?;
            Ok(match self.stalls_after {
                Some(left) => Box::new(Stalling { stream, left }),
                None => stream,
            })
        }
        async fn open_write(
            &self,
            path: &str,
            offset: u64,
            truncate: bool,
        ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
            (self.hook)("open_write", path).await?;
            let stream = self.fs.open_write(path, offset, truncate).await?;
            Ok(match self.stalls_after {
                Some(left) => Box::new(Stalling { stream, left }),
                None => stream,
            })
        }
        async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
            (self.hook)("chmod", path).await?;
            self.fs.chmod(path, mode).await
        }
        async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
            (self.hook)("set_modified", path).await?;
            self.fs.set_modified(path, mtime).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::hooked::HookedFs;
    use super::*;
    use async_trait::async_trait;
    use crate::fs::FreeSpace;
    use crate::local::LocalFileSystem;

    #[tokio::test]
    async fn upload_ascii_crlf_to_lf() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("notes.txt");
        let dst_dir = dir.path().join("remote");
        std::fs::create_dir_all(&dst_dir).unwrap();
        std::fs::write(&src, b"line1\r\nline2\r\nline3").unwrap();

        let fs = LocalFileSystem::new(&dst_dir);
        let opts = TransferOptions {
            mode: TransferMode::Ascii,
            ..Default::default()
        };
        TransferEngine::upload_file(
            &fs,
            &src,
            &dst_dir.join("notes.txt").to_string_lossy(),
            &opts,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        let written = std::fs::read(dst_dir.join("notes.txt")).unwrap();
        assert_eq!(written, b"line1\nline2\nline3");
    }

    #[tokio::test]
    async fn upload_resumes_from_filepart() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        let dst_dir = dir.path().join("remote");
        std::fs::create_dir_all(&dst_dir).unwrap();

        let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &payload).unwrap();

        // Simulate partial `.filepart` containing the first 1024 bytes
        let remote_final = dst_dir.join("big.bin");
        let remote_part = dst_dir.join("big.bin.filepart");
        std::fs::write(&remote_part, &payload[..1024]).unwrap();

        let fs = LocalFileSystem::new(&dst_dir);
        let opts = TransferOptions {
            resume: ResumeSupport::On,
            overwrite: OverwritePolicy::Resume,
            ..Default::default()
        };
        let transferred = TransferEngine::upload_file(
            &fs,
            &src,
            &remote_final.to_string_lossy(),
            &opts,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        assert_eq!(transferred, 3072);
        assert!(!remote_part.exists());
        assert_eq!(std::fs::read(&remote_final).unwrap(), payload);
    }

    #[tokio::test]
    async fn overwrite_discards_stale_filepart_without_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("fresh.bin");
        let dst_dir = dir.path().join("remote");
        std::fs::create_dir_all(&dst_dir).unwrap();

        let payload: Vec<u8> = (0..4096).map(|i| ((i * 7) % 251) as u8).collect();
        std::fs::write(&src, &payload).unwrap();

        let remote_final = dst_dir.join("fresh.bin");
        let remote_part = dst_dir.join("fresh.bin.filepart");
        // Write stale garbage into `.filepart`
        std::fs::write(&remote_part, vec![0xAAu8; 1024]).unwrap();

        let fs = LocalFileSystem::new(&dst_dir);
        let opts = TransferOptions {
            resume: ResumeSupport::On,
            overwrite: OverwritePolicy::Overwrite,
            ..Default::default()
        };
        let outcome = TransferEngine::upload_file_detailed(
            &fs,
            &src,
            &remote_final.to_string_lossy(),
            &opts,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(outcome, FileTransferOutcome::Transferred(4096));
        assert!(!remote_part.exists());
        assert_eq!(std::fs::read(&remote_final).unwrap(), payload);
    }

    #[tokio::test]
    async fn resume_skips_already_complete_target_without_truncating() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("done.bin");
        let dst_dir = dir.path().join("remote");
        std::fs::create_dir_all(&dst_dir).unwrap();

        let payload = b"already-complete-payload";
        std::fs::write(&src, payload).unwrap();
        let remote_final = dst_dir.join("done.bin");
        std::fs::write(&remote_final, payload).unwrap();

        let fs = LocalFileSystem::new(&dst_dir);
        let opts = TransferOptions {
            resume: ResumeSupport::Off,
            overwrite: OverwritePolicy::Resume,
            ..Default::default()
        };
        let outcome = TransferEngine::upload_file_detailed(
            &fs,
            &src,
            &remote_final.to_string_lossy(),
            &opts,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(outcome, FileTransferOutcome::Skipped);
        assert_eq!(std::fs::read(&remote_final).unwrap(), payload);
    }

    #[tokio::test]
    async fn upload_cancelled_before_it_starts_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("cancel.bin");
        let dst_dir = dir.path().join("remote");
        std::fs::create_dir_all(&dst_dir).unwrap();
        std::fs::write(&src, vec![1u8; 4096]).unwrap();

        let fs = LocalFileSystem::new(&dst_dir);
        let remote_final = dst_dir.join("cancel.bin");
        let remote_part = dst_dir.join("cancel.bin.filepart");
        let cancel = CancellationToken::new();
        cancel.cancel();

        let opts = TransferOptions {
            resume: ResumeSupport::On,
            overwrite: OverwritePolicy::Overwrite,
            ..Default::default()
        };
        let res = TransferEngine::upload_file_detailed(
            &fs,
            &src,
            &remote_final.to_string_lossy(),
            &opts,
            Uuid::new_v4(),
            None,
            cancel,
            None,
        )
        .await;
        assert!(matches!(res, Err(CoreError::Cancelled)));
        assert!(!remote_part.exists());
        assert!(!remote_final.exists());
    }

    #[tokio::test]
    async fn planned_download_lists_what_a_download_would_write() {
        let fs = MemFs::new();
        fs.dir("/site");
        fs.dir("/site/css");
        fs.dir("/site/css/deep");
        fs.dir("/site/empty");
        fs.file("/site/a:b.txt", b"12345");
        fs.file("/site/skip.log", b"x");
        fs.file("/site/css/deep/x.css", b"123");
        fs.link("/site/link.txt", "/site/a:b.txt");
        fs.link("/site/loop", "/site");
        fs.link("/site/broken", "/nowhere");
        fs.file("/top.log", b"1");
        let sources = [
            fs.lstat("/site").await.unwrap(),
            fs.lstat("/top.log").await.unwrap(),
        ];
        let cancel = CancellationToken::new();
        let list = |plan: Vec<PlannedDownload>| {
            let mut out: Vec<String> = plan
                .iter()
                .map(|p| {
                    let path = p.local_path.to_string_lossy().replace('\\', "/");
                    if p.is_dir { format!("{path}/") } else { format!("{path}={}", p.size) }
                })
                .collect();
            // Every parent is listed before its contents.
            for (i, item) in out.iter().enumerate() {
                let parent = item.trim_end_matches('/').rsplit_once('/').map(|(p, _)| format!("{p}/"));
                assert!(parent.is_none_or(|p| out[..i].contains(&p)), "{out:?}");
            }
            out.sort();
            out
        };

        let mut options = TransferOptions {
            mask: FileMask::parse("|*.log"),
            ..Default::default()
        };
        let bad_name = sanitize_windows_filename("a:b.txt");
        let plan = plan_download(&fs, &sources, &options, &cancel).await.unwrap();
        let mut expected = vec![
            "site/".to_string(),
            format!("site/{bad_name}=5"),
            "site/css/".into(),
            "site/css/deep/".into(),
            "site/css/deep/x.css=3".into(),
            "site/empty/".into(),
            "site/link.txt=5".into(),
        ];
        expected.sort();
        assert_eq!(list(plan), expected);

        // The mask decides also about what is dragged itself.
        options.mask = FileMask::parse("|site/");
        let plan = plan_download(&fs, &sources, &options, &cancel).await.unwrap();
        assert_eq!(list(plan), ["top.log=1"]);
        options.mask = FileMask::parse("|*.log");

        options.exclude_empty_dirs = true;
        let plan = list(plan_download(&fs, &sources, &options, &cancel).await.unwrap());
        assert!(!plan.contains(&"site/empty/".to_string()));
        assert!(plan.contains(&"site/css/".to_string()));

        cancel.cancel();
        assert!(matches!(
            plan_download(&fs, &sources, &options, &cancel).await,
            Err(CoreError::Cancelled)
        ));
    }

    #[tokio::test]
    async fn dragged_link_to_a_directory_is_planned_with_its_contents() {
        let fs = MemFs::new();
        for path in ["/releases", "/releases/7", "/releases/7/css"] {
            fs.dir(path);
        }
        fs.file("/releases/7/index.html", b"12345");
        fs.file("/releases/7/css/a.css", b"123");
        fs.link("/releases/7/other", "/releases");
        fs.link("/current", "releases/7");
        let sources = [fs.lstat("/current").await.unwrap()];
        let (options, cancel) = (TransferOptions::default(), CancellationToken::new());
        let plan = plan_download(&fs, &sources, &options, &cancel).await.unwrap();
        let mut paths: Vec<_> =
            plan.iter().map(|p| p.local_path.to_string_lossy().replace('\\', "/")).collect();
        paths.sort();
        let expected = ["current", "current/css", "current/css/a.css", "current/index.html"];
        assert_eq!(paths, expected);
    }

    #[tokio::test]
    async fn link_to_a_directory_is_told_from_one_to_a_file() {
        let mut fs = HookedFs::without_hooks();
        fs.fs.dir("/dir");
        fs.fs.file("/dir/a", b"a");
        fs.fs.link("/to-dir", "dir");
        fs.fs.link("/twice", "/to-dir");
        fs.fs.link("/to-file", "/dir/a");
        fs.fs.link("/broken", "/nowhere");
        fs.fs.link("/loop", "/loop2");
        fs.fs.link("/loop2", "/loop");
        for shows_links in [false, true] {
            fs.stat_shows_links = shows_links;
            for path in ["/dir", "/to-dir", "/twice"] {
                let dir = directory_behind_link(&fs, path).await.unwrap().unwrap();
                assert_eq!(fs.list_dir(&dir).await.unwrap().len(), 1, "{path} {dir}");
                assert!(!shows_links || dir == "/dir", "{path} {dir}");
            }
            for path in ["/dir/a", "/to-file", "/broken", "/loop"] {
                assert_eq!(directory_behind_link(&fs, path).await.unwrap(), None, "{path}");
            }
        }
        let missing = directory_behind_link(&fs, "/missing").await;
        assert!(matches!(missing, Err(CoreError::NotFound(_))), "{missing:?}");

        // A lost connection does not mean that the link is broken.
        let fs = HookedFs::failing("stat", "/to-dir", |text| {
            CoreError::Io(std::io::Error::new(std::io::ErrorKind::ConnectionReset, text))
        });
        fs.fs.link("/to-dir", "dir");
        let lost = directory_behind_link(&fs, "/to-dir").await;
        assert!(matches!(lost, Err(CoreError::ConnectionLost(_))), "{lost:?}");
    }

    #[tokio::test]
    async fn newer_only_respects_two_second_tolerance() {
        let now = SystemTime::now();
        assert!(is_not_newer_than(Some(now), Some(now)));
        assert!(is_not_newer_than(
            Some(now + Duration::from_secs(1)),
            Some(now)
        ));
        assert!(is_not_newer_than(
            Some(now + Duration::from_secs(2)),
            Some(now)
        ));
        assert!(!is_not_newer_than(
            Some(now + Duration::from_secs(3)),
            Some(now)
        ));
    }

    #[tokio::test]
    async fn move_dir_preserves_skipped_and_masked_files() {
        let dir = tempfile::tempdir().unwrap();
        let local_root = dir.path().join("local_src");
        let remote_root = dir.path().join("remote_dst");
        std::fs::create_dir_all(local_root.join("keep_sub")).unwrap();
        std::fs::create_dir_all(local_root.join("empty_after_move")).unwrap();
        std::fs::create_dir_all(&remote_root).unwrap();

        std::fs::write(local_root.join("keep_sub").join("move.txt"), b"moved").unwrap();
        std::fs::write(local_root.join("keep_sub").join("ignored.log"), b"stay").unwrap();
        std::fs::write(
            local_root.join("empty_after_move").join("go.txt"),
            b"gone",
        )
        .unwrap();

        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(&remote_root));
        let opts = TransferOptions {
            mask: FileMask::parse("| *.log"),
            resume: ResumeSupport::Off,
            ..Default::default()
        };
        let summary = TransferEngine::move_dir_local_to_remote_pausable(
            fs,
            &local_root,
            &remote_root.to_string_lossy(),
            &opts,
            None,
            CancellationToken::new(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(summary.files_transferred, 2);
        assert_eq!(summary.skipped, 1);
        assert!(!local_root.join("keep_sub").join("move.txt").exists());
        // Masked file and its parent directory MUST remain intact
        assert!(local_root.join("keep_sub").join("ignored.log").exists());
        // Directory whose files were all moved is cleanly removed
        assert!(!local_root.join("empty_after_move").exists());
        assert_eq!(
            std::fs::read(remote_root.join("keep_sub").join("move.txt")).unwrap(),
            b"moved"
        );
    }

    #[tokio::test]
    async fn overwrite_policy_rename_preserves_existing_file_on_upload_and_download() {
        let dir = tempfile::tempdir().unwrap();
        let local_dir = dir.path().join("local");
        let remote_dir = dir.path().join("remote");
        std::fs::create_dir_all(&local_dir).unwrap();
        std::fs::create_dir_all(&remote_dir).unwrap();

        let src = local_dir.join("report.txt");
        std::fs::write(&src, b"new-upload-content").unwrap();
        std::fs::write(remote_dir.join("report.txt"), b"original-remote").unwrap();

        let fs = LocalFileSystem::new(&remote_dir);
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Rename,
            resume: ResumeSupport::Off,
            ..Default::default()
        };

        TransferEngine::upload_file(
            &fs,
            &src,
            "report.txt",
            &opts,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        assert_eq!(
            std::fs::read(remote_dir.join("report.txt")).unwrap(),
            b"original-remote"
        );
        assert_eq!(
            std::fs::read(remote_dir.join("report (1).txt")).unwrap(),
            b"new-upload-content"
        );

        // Download back with Rename policy when local report.txt already exists
        TransferEngine::download_file(
            &fs,
            "report.txt",
            &src,
            &opts,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        assert_eq!(std::fs::read(&src).unwrap(), b"new-upload-content");
        assert_eq!(
            std::fs::read(local_dir.join("report (1).txt")).unwrap(),
            b"original-remote"
        );
    }

    #[tokio::test]
    #[allow(clippy::permissions_set_readonly_false)]
    async fn download_preserves_readonly_permission_flag() {
        let dir = tempfile::tempdir().unwrap();
        let remote_dir = dir.path().join("remote");
        let local_dir = dir.path().join("local");
        std::fs::create_dir_all(&remote_dir).unwrap();
        std::fs::create_dir_all(&local_dir).unwrap();

        let remote_file = remote_dir.join("readonly.txt");
        std::fs::write(&remote_file, b"immutable").unwrap();
        let mut rp = std::fs::metadata(&remote_file).unwrap().permissions();
        rp.set_readonly(true);
        std::fs::set_permissions(&remote_file, rp).unwrap();

        let fs = LocalFileSystem::new(&remote_dir);
        let local_dst = local_dir.join("readonly.txt");
        let opts = TransferOptions {
            preserve_permissions: true,
            resume: ResumeSupport::Off,
            ..Default::default()
        };

        TransferEngine::download_file(
            &fs,
            "readonly.txt",
            &local_dst,
            &opts,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        assert!(std::fs::metadata(&local_dst).unwrap().permissions().readonly());

        // Clean up readonly bit so tempdir removes cleanly on Windows
        let mut clean = std::fs::metadata(&local_dst).unwrap().permissions();
        clean.set_readonly(false);
        let _ = std::fs::set_permissions(&local_dst, clean);
        let mut clean_r = std::fs::metadata(&remote_file).unwrap().permissions();
        clean_r.set_readonly(false);
        let _ = std::fs::set_permissions(&remote_file, clean_r);
    }

    #[tokio::test]
    #[allow(clippy::permissions_set_readonly_false)]
    async fn download_overwrite_replaces_readonly_local_file() {
        let dir = tempfile::tempdir().unwrap();
        let remote_dir = dir.path().join("remote");
        let local_dir = dir.path().join("local");
        std::fs::create_dir_all(&remote_dir).unwrap();
        std::fs::create_dir_all(&local_dir).unwrap();

        std::fs::write(remote_dir.join("target.txt"), b"updated-content").unwrap();
        let local_dst = local_dir.join("target.txt");
        std::fs::write(&local_dst, b"old-readonly").unwrap();
        let mut perms = std::fs::metadata(&local_dst).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&local_dst, perms).unwrap();

        let fs = LocalFileSystem::new(&remote_dir);
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Overwrite,
            preserve_permissions: false,
            resume: ResumeSupport::On,
            ..Default::default()
        };
        let outcome = TransferEngine::download_file_detailed(
            &fs,
            "target.txt",
            &local_dst,
            &opts,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(outcome, FileTransferOutcome::Transferred(15));
        assert_eq!(std::fs::read(&local_dst).unwrap(), b"updated-content");
    }

    #[tokio::test]
    async fn upload_pausable_waits_while_paused_then_completes() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big_pause.bin");
        let dst_dir = dir.path().join("remote");
        std::fs::create_dir_all(&dst_dir).unwrap();
        let payload = vec![42u8; 300 * 1024];
        std::fs::write(&src, &payload).unwrap();

        let pause_flag = Arc::new(AtomicBool::new(true));
        let pause_clone = Arc::clone(&pause_flag);
        let (tx, mut rx) = mpsc::unbounded_channel::<TransferProgress>();
        let watcher = tokio::spawn(async move {
            let mut saw_paused = false;
            while let Some(ev) = rx.recv().await {
                if ev.status == TransferStatus::Paused {
                    saw_paused = true;
                    pause_clone.store(false, Ordering::SeqCst);
                }
                if ev.status == TransferStatus::Completed {
                    break;
                }
            }
            saw_paused
        });

        let fs = LocalFileSystem::new(&dst_dir);
        let opts = TransferOptions {
            resume: ResumeSupport::Off,
            ..Default::default()
        };
        TransferEngine::upload_file_pausable(
            &fs,
            &src,
            &dst_dir.join("big_pause.bin").to_string_lossy(),
            &opts,
            Uuid::new_v4(),
            Some(&tx),
            CancellationToken::new(),
            Some(pause_flag),
        )
        .await
        .unwrap();
        drop(tx);

        let saw_paused = watcher.await.unwrap();
        assert!(saw_paused);
        assert_eq!(std::fs::read(dst_dir.join("big_pause.bin")).unwrap(), payload);
    }

    #[test]
    fn filename_case_modes_transform_correctly() {
        assert_eq!(
            apply_filename_case("MyFile.TXT", FilenameCaseMode::Unchanged),
            "MyFile.TXT"
        );
        assert_eq!(
            apply_filename_case("MyFile.TXT", FilenameCaseMode::Lower),
            "myfile.txt"
        );
        assert_eq!(
            apply_filename_case("MyFile.txt", FilenameCaseMode::Upper),
            "MYFILE.TXT"
        );
        assert_eq!(
            apply_filename_case("mYfIlE.TXT", FilenameCaseMode::FirstUpper),
            "Myfile.txt"
        );
        assert_eq!(
            apply_filename_case("README.TXT", FilenameCaseMode::Lower83),
            "readme.txt"
        );
        assert_eq!(
            apply_filename_case("MAKEFILE", FilenameCaseMode::Lower83),
            "makefile"
        );
        assert_eq!(
            apply_filename_case("LONGFILENAME.TXT", FilenameCaseMode::Lower83),
            "LONGFILENAME.TXT"
        );
        assert_eq!(
            apply_filename_case("Readme.TXT", FilenameCaseMode::Lower83),
            "Readme.TXT"
        );
        assert_eq!(
            apply_filename_case("INDEX.HTML", FilenameCaseMode::Lower83),
            "INDEX.HTML"
        );
    }

    #[tokio::test]
    async fn overwrite_ask_sticky_overwrite_all_and_skip_all() {
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        let local_dir = dir.path().join("local");
        let remote_dir = dir.path().join("remote");
        std::fs::create_dir_all(&local_dir).unwrap();
        std::fs::create_dir_all(&remote_dir).unwrap();

        std::fs::write(local_dir.join("a.txt"), b"new-a").unwrap();
        std::fs::write(local_dir.join("b.txt"), b"new-b").unwrap();
        std::fs::write(remote_dir.join("a.txt"), b"old-a").unwrap();
        std::fs::write(remote_dir.join("b.txt"), b"old-b").unwrap();

        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(&remote_dir));
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Ask,
            resume: ResumeSupport::Off,
            ..Default::default()
        };

        // 1. SkipAll prompts once and skips both files
        let prompt_count = Arc::new(AtomicUsize::new(0));
        let pc = Arc::clone(&prompt_count);
        let skip_all_prompt: OverwritePromptFn = Arc::new(move |_q| {
            pc.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { OverwriteChoice::SkipAll })
        });
        let summary = TransferEngine::upload_dir_recursive_with_hooks(
            fs.clone(),
            &local_dir,
            &remote_dir.to_string_lossy(),
            &opts,
            None,
            CancellationToken::new(),
            TransferHooks {
                overwrite_prompt: Some(skip_all_prompt),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(prompt_count.load(Ordering::SeqCst), 1);
        assert_eq!(summary.files_transferred, 0);
        assert_eq!(summary.skipped, 2);
        assert_eq!(std::fs::read(remote_dir.join("a.txt")).unwrap(), b"old-a");
        assert_eq!(std::fs::read(remote_dir.join("b.txt")).unwrap(), b"old-b");

        // 2. OverwriteAll prompts once and overwrites both files
        let prompt_count2 = Arc::new(AtomicUsize::new(0));
        let pc2 = Arc::clone(&prompt_count2);
        let overwrite_all_prompt: OverwritePromptFn = Arc::new(move |_q| {
            pc2.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { OverwriteChoice::OverwriteAll })
        });
        let summary2 = TransferEngine::upload_dir_recursive_with_hooks(
            fs,
            &local_dir,
            &remote_dir.to_string_lossy(),
            &opts,
            None,
            CancellationToken::new(),
            TransferHooks {
                overwrite_prompt: Some(overwrite_all_prompt),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(prompt_count2.load(Ordering::SeqCst), 1);
        assert_eq!(summary2.files_transferred, 2);
        assert_eq!(std::fs::read(remote_dir.join("a.txt")).unwrap(), b"new-a");
        assert_eq!(std::fs::read(remote_dir.join("b.txt")).unwrap(), b"new-b");
    }

    #[tokio::test]
    async fn upload_removes_utf8_bom_and_excludes_hidden_and_empty_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let local_dir = dir.path().join("src");
        let remote_dir = dir.path().join("dst");
        std::fs::create_dir_all(local_dir.join("empty_sub")).unwrap();
        std::fs::create_dir_all(local_dir.join("populated")).unwrap();
        std::fs::create_dir_all(&remote_dir).unwrap();

        let mut bom_content = vec![0xEF, 0xBB, 0xBF];
        bom_content.extend_from_slice(b"hello\r\nworld");
        std::fs::write(local_dir.join("populated").join("DOC.TXT"), &bom_content).unwrap();
        std::fs::write(local_dir.join(".secret"), b"hidden").unwrap();

        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(&remote_dir));
        let opts = TransferOptions {
            mode: TransferMode::Ascii,
            resume: ResumeSupport::Off,
            filename_case: FilenameCaseMode::Lower,
            exclude_hidden: true,
            exclude_empty_dirs: true,
            remove_bom: true,
            ..Default::default()
        };
        let summary = TransferEngine::upload_dir_recursive_with_hooks(
            fs,
            &local_dir,
            &remote_dir.to_string_lossy(),
            &opts,
            None,
            CancellationToken::new(),
            TransferHooks::default(),
        )
        .await
        .unwrap();

        assert_eq!(summary.files_transferred, 1);
        assert!(!remote_dir.join("empty_sub").exists());
        assert!(!remote_dir.join(".secret").exists());
        assert_eq!(
            std::fs::read(remote_dir.join("populated").join("doc.txt")).unwrap(),
            b"hello\nworld"
        );
    }

    use crate::fs::mem::MemFs;
    use crate::local::link_dir;

    fn pattern(len: usize, seed: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + i / 251 + seed) % 253) as u8).collect()
    }

    fn set_mtime(path: &Path, secs: u64) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    }

    async fn put(fs: &MemFs, local: &Path, remote: &str) -> CoreResult<u64> {
        let opts = TransferOptions::default();
        let cancel = CancellationToken::new();
        TransferEngine::upload_file(fs, local, remote, &opts, Uuid::new_v4(), None, cancel).await
    }

    async fn get(fs: &MemFs, remote: &str, local: &Path) -> CoreResult<u64> {
        let opts = TransferOptions::default();
        let cancel = CancellationToken::new();
        TransferEngine::download_file(fs, remote, local, &opts, Uuid::new_v4(), None, cancel).await
    }

    #[tokio::test]
    async fn upload_by_filepart_keeps_permissions_of_overwritten_file() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("run.sh");
        std::fs::write(&src, pattern(200_000, 1)).unwrap();
        let fs = MemFs::new();
        for (path, mode) in [("/run.sh", 0o755), ("/secret", 0o600)] {
            fs.file(path, b"old");
            fs.set_mode(path, mode);
            put(&fs, &src, path).await.unwrap();
            assert_eq!(fs.mode(path), mode);
            assert_eq!(fs.data(path).unwrap(), pattern(200_000, 1));
            assert!(!fs.exists(&format!("{path}.filepart")));
        }
        // Never visible with other permissions.
        assert_eq!(
            fs.modes_on_rename(),
            [("/run.sh".to_string(), 0o755), ("/secret".to_string(), 0o600)]
        );
    }

    #[tokio::test]
    async fn upload_writes_through_symlink_and_directly_over_ftp() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        std::fs::write(&src, pattern(200_000, 1)).unwrap();

        let fs = MemFs::new();
        fs.file("/real.bin", b"old");
        fs.link("/current.bin", "real.bin");
        put(&fs, &src, "/current.bin").await.unwrap();
        assert!(fs.is_link("/current.bin"));
        assert_eq!(fs.data("/real.bin").unwrap(), pattern(200_000, 1));

        // A failed upload does not remove the link either.
        fs.lose_connection_after(Some(1000), None);
        assert!(put(&fs, &src, "/current.bin").await.is_err());
        assert!(fs.is_link("/current.bin"));

        let mut ftp = MemFs::new();
        ftp.protocol = Protocol::FtpsExplicit;
        put(&ftp, &src, "/big.bin").await.unwrap();
        assert_eq!(ftp.take_writes(), [("/big.bin".to_string(), 0)]);
    }

    async fn put_with(
        fs: &dyn RemoteFileSystem,
        local: &Path,
        remote: &str,
        overwrite: OverwritePolicy,
    ) -> CoreResult<u64> {
        let opts = TransferOptions {
            overwrite,
            ..Default::default()
        };
        let cancel = CancellationToken::new();
        TransferEngine::upload_file(fs, local, remote, &opts, Uuid::new_v4(), None, cancel).await
    }

    #[tokio::test]
    async fn target_whose_state_is_not_known_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let (small, big) = (dir.path().join("small"), dir.path().join("big"));
        std::fs::write(&small, b"mine").unwrap();
        std::fs::write(&big, pattern(200_000, 1)).unwrap();
        let errors: [fn(String) -> CoreError; 6] = [
            CoreError::Protocol,
            CoreError::ConnectionLost,
            CoreError::AuthFailed,
            CoreError::PermissionDenied,
            CoreError::InvalidPath,
            |text| std::io::Error::other(text).into(),
        ];
        for error in errors {
            for overwrite in [
                OverwritePolicy::Skip,
                OverwritePolicy::NewerOnly,
                OverwritePolicy::Ask,
                OverwritePolicy::Rename,
                OverwritePolicy::Resume,
                OverwritePolicy::Overwrite,
            ] {
                for source in [&small, &big] {
                    let fs = HookedFs::failing("stat", "/a", error);
                    fs.fs.file("/a", b"theirs");
                    let result = put_with(&fs, source, "/a", overwrite).await.unwrap_err();
                    assert!(result.to_string().contains("simulated"), "{result}");
                    assert_eq!(fs.fs.data("/a").unwrap(), b"theirs");
                    assert!(fs.fs.take_writes().is_empty());
                }
            }

            // It could be a symbolic link, which must not be replaced by a file.
            let fs = HookedFs::failing("lstat", "/a", error);
            fs.fs.file("/target", b"theirs");
            fs.fs.link("/a", "/target");
            assert!(put_with(&fs, &big, "/a", OverwritePolicy::Overwrite).await.is_err());
            assert!(fs.fs.is_link("/a") && fs.fs.take_writes().is_empty());

            let fs = HookedFs::failing("stat", "/a.filepart", error);
            fs.fs.file("/a.filepart", b"theirs");
            assert!(put_with(&fs, &big, "/a", OverwritePolicy::Overwrite).await.is_err());
            assert_eq!(fs.fs.data("/a.filepart").unwrap(), b"theirs");
        }

        // A file that certainly does not exist is uploaded.
        let fs = HookedFs::failing("stat", "/a", CoreError::NotFound);
        put_with(&fs, &small, "/a", OverwritePolicy::Skip).await.unwrap();
        assert_eq!(fs.fs.data("/a").unwrap(), b"mine");
    }

    #[tokio::test]
    async fn local_target_whose_state_is_not_known_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        // A loop, so that it cannot be told what it leads to.
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        link_dir(&b, &a);
        link_dir(&a, &b);
        let fs = MemFs::new();
        fs.file("/a", &pattern(200_000, 1));
        assert!(get(&fs, "/a", &a).await.is_err());
        // Not even a partial file was started.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        assert!(std::fs::symlink_metadata(&a).unwrap().file_type().is_symlink());
    }

    #[tokio::test]
    async fn broken_link_is_not_taken_for_a_free_name() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), b"mine").unwrap();
        link_dir(&dir.path().join("missing"), &dir.path().join("a (1)"));
        let free = resolve_non_colliding_local_path(&dir.path().join("a")).unwrap();
        assert_eq!(free, dir.path().join("a (2)"));
    }

    #[tokio::test]
    async fn interrupted_upload_resumes_only_the_same_source() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        std::fs::write(&src, pattern(400_000, 1)).unwrap();
        set_mtime(&src, 1_700_000_000);
        let fs = MemFs::new();
        fs.file("/big.bin", b"old");

        fs.lose_connection_after(Some(150_000), None);
        assert!(put(&fs, &src, "/big.bin").await.is_err());
        assert_eq!(fs.data("/big.bin.filepart").unwrap().len(), 150_000);
        assert_eq!(fs.data("/big.bin").unwrap(), b"old");
        fs.lose_connection_after(None, None);
        fs.take_writes();
        assert_eq!(put(&fs, &src, "/big.bin").await.unwrap(), 250_000);
        assert_eq!(fs.take_writes(), [("/big.bin.filepart".to_string(), 150_000)]);
        assert_eq!(fs.data("/big.bin").unwrap(), pattern(400_000, 1));

        // The source has changed since, though its size and the transferred part are the same.
        fs.lose_connection_after(Some(150_000), None);
        assert!(put(&fs, &src, "/big.bin").await.is_err());
        let mut changed = pattern(400_000, 1);
        changed[70_000] ^= 1;
        std::fs::write(&src, &changed).unwrap();
        set_mtime(&src, 1_700_000_100);
        fs.lose_connection_after(None, None);
        fs.take_writes();
        put(&fs, &src, "/big.bin").await.unwrap();
        assert_eq!(fs.take_writes(), [("/big.bin.filepart".to_string(), 0)]);
        assert_eq!(fs.data("/big.bin").unwrap(), changed);

        // The partial file is not ours any more.
        fs.lose_connection_after(Some(150_000), None);
        assert!(put(&fs, &src, "/big.bin").await.is_err());
        fs.file("/big.bin.filepart", &pattern(100_000, 7));
        fs.lose_connection_after(None, None);
        put(&fs, &src, "/big.bin").await.unwrap();
        assert_eq!(fs.data("/big.bin").unwrap(), changed);
    }

    #[tokio::test]
    async fn interrupted_download_resumes_only_the_same_source() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("big.bin");
        let part = dir.path().join("big.bin.filepart");
        std::fs::write(&dst, b"old").unwrap();
        let fs = MemFs::new();
        fs.file("/big.bin", &pattern(400_000, 1));

        fs.lose_connection_after(None, Some(150_000));
        assert!(get(&fs, "/big.bin", &dst).await.is_err());
        assert_eq!(std::fs::read(&dst).unwrap(), b"old");
        let partial = std::fs::metadata(&part).unwrap().len();
        assert!(partial > 0);
        fs.lose_connection_after(None, None);
        assert_eq!(get(&fs, "/big.bin", &dst).await.unwrap(), 400_000 - partial);
        assert_eq!(std::fs::read(&dst).unwrap(), pattern(400_000, 1));
        assert!(!part.exists());

        fs.lose_connection_after(None, Some(150_000));
        assert!(get(&fs, "/big.bin", &dst).await.is_err());
        let mut changed = pattern(400_000, 1);
        changed[70_000] ^= 1;
        fs.file("/big.bin", &changed);
        fs.touch("/big.bin", UNIX_EPOCH + Duration::from_secs(1_700_000_100));
        fs.lose_connection_after(None, None);
        assert_eq!(get(&fs, "/big.bin", &dst).await.unwrap(), 400_000);
        assert_eq!(std::fs::read(&dst).unwrap(), changed);
    }

    #[tokio::test]
    async fn partial_file_is_not_continued_with_another_server() {
        let server = |name: &str, protocol: Protocol| {
            let mut fs = MemFs::new();
            (fs.server, fs.protocol) = (name.into(), protocol);
            fs
        };
        let (one, two) = (server("one", Protocol::Sftp), server("two", Protocol::Sftp));
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        let content = pattern(400_000, 1);
        // Another version of the same size and time. It differs only where nothing is compared.
        let mut other = content.clone();
        other[70_000] ^= 1;

        std::fs::write(&src, &content).unwrap();
        one.lose_connection_after(Some(150_000), None);
        assert!(put(&one, &src, "/big.bin").await.is_err());
        assert_eq!(one.data(PART).unwrap().len(), 150_000);
        two.file(PART, &other[..150_000]);
        assert_eq!(put(&two, &src, "/big.bin").await.unwrap(), 400_000);
        assert_eq!(two.take_writes(), [(PART.to_string(), 0)]);
        assert!(two.data("/big.bin").unwrap() == content);
        // The first server has a record of its own.
        one.lose_connection_after(None, None);
        assert_eq!(put(&one, &src, "/big.bin").await.unwrap(), 250_000);
        assert!(one.data("/big.bin").unwrap() == content);

        // The user wants to continue, but not with a file that is known to be another one.
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Resume,
            ..Default::default()
        };
        for protocol in [Protocol::Sftp, Protocol::WebDav] {
            let two = server("two", protocol);
            // Both get the same time.
            one.file("/big.bin", &content);
            two.file("/big.bin", &other);
            let dst = dir.path().join(format!("{protocol:?}.bin"));
            let part = dir.path().join(format!("{protocol:?}.bin.filepart"));
            one.lose_connection_after(None, Some(300_000));
            assert!(get(&one, "/big.bin", &dst).await.is_err());
            one.lose_connection_after(None, None);
            assert!(std::fs::metadata(&part).unwrap().len() > 150_000);
            let down = TransferDirection::Download;
            let hooks = TransferHooks::default();
            let outcome = transfer_one(&two, down, false, &dst, "/big.bin", &opts, hooks).await;
            assert_eq!(outcome.unwrap(), FileTransferOutcome::Transferred(400_000));
            assert!(std::fs::read(&dst).unwrap() == other);
        }
    }

    #[tokio::test]
    async fn failed_direct_transfer_leaves_no_truncated_file() {
        let dir = tempfile::tempdir().unwrap();
        let fs = MemFs::new();
        fs.file("/small.bin", &pattern(50_000, 1));
        let dst = dir.path().join("small.bin");
        fs.lose_connection_after(None, Some(10_000));
        assert!(get(&fs, "/small.bin", &dst).await.is_err());
        assert!(!dst.exists());

        std::fs::write(&dst, pattern(50_000, 2)).unwrap();
        fs.lose_connection_after(Some(10_000), None);
        assert!(put(&fs, &dst, "/new.bin").await.is_err());
        assert!(!fs.exists("/new.bin"));
    }

    #[tokio::test]
    async fn recursive_download_follows_file_links_and_keeps_first_of_same_names() {
        let dir = tempfile::tempdir().unwrap();
        let fs = MemFs::new();
        fs.dir("/src");
        fs.dir("/other");
        fs.file("/other/target.txt", b"target");
        fs.file("/other/unwanted.txt", b"unwanted");
        fs.link("/src/file_link.txt", "../other/target.txt");
        fs.link("/src/dir_link", "/other");
        fs.link("/src/loop", ".");
        fs.link("/src/broken", "nowhere");
        fs.file("/src/a:b", b"first");
        fs.file("/src/a_b", b"second");
        let fs: Arc<MemFs> = Arc::new(fs);

        let opts = TransferOptions::default();
        let summary = TransferEngine::move_dir_remote_to_local_pausable(
            fs.clone(),
            "/src",
            dir.path(),
            &opts,
            None,
            CancellationToken::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(summary.files_transferred, 2);
        assert_eq!(summary.skipped, 4);
        let read = |name: &str| std::fs::read(dir.path().join(name)).unwrap();
        assert_eq!(read("file_link.txt"), b"target");
        assert_eq!(read("a_b"), b"first");
        assert!(!dir.path().join("dir_link").exists());
        // The link was moved, its target and the skipped file were not deleted.
        assert!(!fs.exists("/src/file_link.txt"));
        assert!(fs.exists("/other/target.txt"));
        assert_eq!(fs.data("/src/a_b").unwrap(), b"second");
    }

    #[tokio::test]
    async fn recursive_upload_follows_local_links_without_looping() {
        let dir = tempfile::tempdir().unwrap();
        let (src, shared) = (dir.path().join("src"), dir.path().join("shared"));
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::write(shared.join("data.txt"), b"data").unwrap();
        std::fs::write(src.join("big.txt"), vec![b'x'; 2000]).unwrap();
        link_dir(&shared, &src.join("linked"));
        link_dir(&src, &shared.join("back"));
        link_dir(&src, &src.join("sub").join("up"));

        let fs = Arc::new(MemFs::new());
        fs.dir("/dst");
        let opts = TransferOptions {
            mask: FileMask::parse("<1K"),
            ..Default::default()
        };
        let summary = TransferEngine::move_dir_local_to_remote_pausable(
            fs.clone(),
            &src,
            "/dst",
            &opts,
            None,
            CancellationToken::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(summary.files_transferred, 1);
        assert_eq!(fs.data("/dst/linked/data.txt").unwrap(), b"data");
        assert!(!fs.exists("/dst/big.txt"));
        assert!(!fs.exists("/dst/sub/up"));
        // Moving does not delete what is outside of the moved directory.
        assert!(shared.join("data.txt").exists());

        let invalid = TransferOptions {
            mask: FileMask::parse("*.txt>5X"),
            ..Default::default()
        };
        let result = TransferEngine::upload_dir_recursive(
            fs,
            &src,
            "/dst",
            &invalid,
            None,
            CancellationToken::new(),
        )
        .await;
        assert!(matches!(result, Err(CoreError::InvalidConfig(_))));
    }

    fn asks_once(choice: OverwriteChoice) -> (TransferHooks, Arc<std::sync::Mutex<Vec<OverwriteQuery>>>) {
        let asked: Arc<std::sync::Mutex<Vec<OverwriteQuery>>> = Arc::default();
        let list = Arc::clone(&asked);
        let hooks = TransferHooks {
            overwrite_prompt: Some(Arc::new(move |query| {
                list.lock().unwrap().push(query);
                Box::pin(std::future::ready(choice))
            })),
            ..Default::default()
        };
        (hooks, asked)
    }

    /// Transfers one file and calls `on_loss` whenever it waits for the connection.
    async fn run_file(
        fs: &dyn RemoteFileSystem,
        direction: TransferDirection,
        local: &Path,
        remote: &str,
        opts: &TransferOptions,
        hooks: TransferHooks,
        mut on_loss: impl FnMut(&CancellationToken),
    ) -> (CoreResult<FileTransferOutcome>, Vec<TransferProgress>) {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let transfer = async move {
            let (id, tx) = (Uuid::new_v4(), Some(&tx));
            match direction {
                TransferDirection::Upload => {
                    TransferEngine::upload_file_with_hooks(
                        fs, local, remote, opts, id, tx, token, hooks,
                    )
                    .await
                }
                TransferDirection::Download => {
                    TransferEngine::download_file_with_hooks(
                        fs, remote, local, opts, id, tx, token, hooks,
                    )
                    .await
                }
            }
        };
        let watching = async {
            let mut seen = Vec::new();
            while let Some(progress) = rx.recv().await {
                if progress.reconnecting.is_some() {
                    on_loss(&cancel);
                }
                seen.push(progress);
            }
            seen
        };
        let limit = Duration::from_secs(20);
        tokio::time::timeout(limit, async { tokio::join!(transfer, watching) })
            .await
            .expect("the transfer ends")
    }

    /// Losses that were reported. Checks also that the final numbers are right.
    fn losses(progress: &[TransferProgress], total: u64) -> usize {
        let last = progress.last().unwrap();
        assert_eq!(last.status, TransferStatus::Completed);
        assert_eq!((last.bytes_transferred, last.total_bytes), (total, total));
        assert!(last.reconnecting.is_none());
        progress.iter().filter(|p| p.reconnecting.is_some()).count()
    }

    fn repeating(times: usize) -> MemFs {
        let mut fs = MemFs::new();
        fs.repeat_policy = RepeatPolicy::Times(times);
        fs
    }

    const PART: &str = "/big.bin.filepart";

    #[tokio::test]
    async fn interrupted_upload_goes_on_from_the_partial_file_without_asking_again() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        std::fs::write(&src, pattern(400_000, 1)).unwrap();
        // Lost twice, but every time there was some progress.
        let fs = repeating(1);
        fs.file("/big.bin", b"old");
        fs.drop_connections(&[150_000, 100_000], &[]);
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Ask,
            ..Default::default()
        };
        let (hooks, asked) = asks_once(OverwriteChoice::Overwrite);
        let up = TransferDirection::Upload;
        let (result, progress) = run_file(&fs, up, &src, "/big.bin", &opts, hooks, |_| {
            assert_eq!(fs.data("/big.bin").unwrap(), b"old");
        })
        .await;
        assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(400_000));
        assert_eq!(losses(&progress, 400_000), 2);
        assert_eq!(asked.lock().unwrap().len(), 1);
        let part = |offset| (PART.to_string(), offset);
        assert_eq!(fs.take_writes(), [part(0), part(150_000), part(250_000)]);
        assert_eq!(fs.data("/big.bin").unwrap(), pattern(400_000, 1));
        assert!(!fs.exists(PART));

        // Without repeats it ends as before.
        let fs = MemFs::new();
        fs.drop_connections(&[150_000], &[]);
        let hooks = TransferHooks::default();
        let (result, _) = run_file(&fs, up, &src, "/big.bin", &opts, hooks, |_| panic!()).await;
        assert!(matches!(result, Err(CoreError::ConnectionLost(_))));
        assert_eq!(fs.take_writes(), [part(0)]);
        assert_eq!(fs.data(PART).unwrap().len(), 150_000);
    }

    #[tokio::test]
    async fn repeats_end_when_there_is_no_progress() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        std::fs::write(&src, pattern(400_000, 1)).unwrap();
        let fs = repeating(2);
        fs.lose_connection_after(Some(150_000), None);
        let (opts, hooks) = (TransferOptions::default(), TransferHooks::default());
        let up = TransferDirection::Upload;
        let mut lost = 0;
        let (result, _) = run_file(&fs, up, &src, "/big.bin", &opts, hooks, |_| lost += 1).await;
        assert!(matches!(result, Err(CoreError::ConnectionLost(_))));
        // The second attempt has begun to send more than the first one.
        assert!((2..=4).contains(&lost), "{lost}");
        assert_eq!(fs.data(PART).unwrap().len(), 150_000);

        let mut attempts = Attempts::default();
        let limit = RepeatPolicy::Within(Duration::from_millis(40));
        assert!(attempts.next_pause(limit).unwrap() <= Duration::from_millis(40));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(attempts.next_pause(limit).is_none());
        attempts.reached = 1;
        assert!(attempts.next_pause(limit).is_some());
        assert!(attempts.next_pause(RepeatPolicy::Never).is_none());
    }

    #[tokio::test]
    async fn interrupted_upload_without_a_partial_file_is_completed() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.bin");
        let content = pattern(400_000, 1);
        std::fs::write(&src, &content).unwrap();
        let up = TransferDirection::Upload;
        let direct = TransferOptions {
            // The incomplete target must not be skipped after the connection is restored.
            overwrite: OverwritePolicy::Skip,
            ..Default::default()
        };
        let no_resume = FsCapabilities::RESUME_DOWNLOAD | FsCapabilities::RENAME;
        for (protocol, capabilities, second) in [
            (Protocol::Ftp, MemFs::new().capabilities, 150_000),
            (Protocol::WebDav, no_resume, 0),
            (Protocol::S3, no_resume, 0),
        ] {
            let mut fs = repeating(1);
            (fs.protocol, fs.capabilities) = (protocol, capabilities);
            fs.drop_connections(&[150_000], &[]);
            let hooks = TransferHooks::default();
            let (result, progress) = run_file(&fs, up, &src, "/a.bin", &direct, hooks, |_| {}).await;
            assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(400_000));
            assert_eq!(losses(&progress, 400_000), 1);
            let expected = [("/a.bin".to_string(), 0), ("/a.bin".to_string(), second)];
            assert_eq!(fs.take_writes(), expected, "{protocol:?}");
            assert_eq!(fs.data("/a.bin").unwrap(), content);
        }

        // A converted file starts from the beginning.
        let text = "line\r\n".repeat(20_000);
        std::fs::write(&src, &text).unwrap();
        let fs = repeating(1);
        fs.drop_connections(&[70_000], &[]);
        let opts = TransferOptions {
            mode: TransferMode::Ascii,
            ..Default::default()
        };
        let hooks = TransferHooks::default();
        let (result, _) = run_file(&fs, up, &src, "/a.txt", &opts, hooks, |_| {}).await;
        result.unwrap();
        assert_eq!(fs.data("/a.txt").unwrap(), "line\n".repeat(20_000).as_bytes());

        // The other name is chosen only once.
        let fs = repeating(1);
        fs.file("/a.txt", b"theirs");
        fs.drop_connections(&[10_000], &[]);
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Rename,
            resume: ResumeSupport::Off,
            ..Default::default()
        };
        let hooks = TransferHooks::default();
        let (result, _) = run_file(&fs, up, &src, "/a.txt", &opts, hooks, |_| {}).await;
        result.unwrap();
        assert_eq!(fs.data("/a.txt").unwrap(), b"theirs");
        assert_eq!(fs.data("/a (1).txt").unwrap(), text.as_bytes());
        assert!(!fs.exists("/a (2).txt"));
    }

    #[tokio::test]
    async fn changed_source_is_transferred_from_the_beginning() {
        let dir = tempfile::tempdir().unwrap();
        let (local, opts) = (dir.path().join("big.bin"), TransferOptions::default());
        let mut changed = pattern(400_000, 1);
        changed[70_000] ^= 1;
        for protocol in [Protocol::Sftp, Protocol::Ftp] {
            std::fs::write(&local, pattern(400_000, 1)).unwrap();
            set_mtime(&local, 1_700_000_000);
            let mut fs = repeating(1);
            fs.protocol = protocol;
            fs.drop_connections(&[150_000], &[]);
            let up = TransferDirection::Upload;
            let hooks = TransferHooks::default();
            let (result, _) = run_file(&fs, up, &local, "/big.bin", &opts, hooks, |_| {
                std::fs::write(&local, &changed).unwrap();
                set_mtime(&local, 1_700_000_100);
            })
            .await;
            assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(400_000));
            let offsets: Vec<u64> = fs.take_writes().into_iter().map(|(_, at)| at).collect();
            assert_eq!(offsets, [0, 0]);
            assert_eq!(fs.data("/big.bin").unwrap(), changed);
        }

        // The next attempt has noticed the change, but it did not get to writing.
        std::fs::write(&local, pattern(400_000, 1)).unwrap();
        set_mtime(&local, 1_700_000_000);
        let opened = AtomicU64::new(0);
        let mut fs = HookedFs::new(move |operation, _| {
            let lost = operation == "open_write" && opened.fetch_add(1, Ordering::SeqCst) == 1;
            Box::pin(std::future::ready(if lost {
                Err(CoreError::ConnectionLost("simulated drop".into()))
            } else {
                Ok(())
            }))
        });
        (fs.fs.protocol, fs.fs.repeat_policy) = (Protocol::Ftp, RepeatPolicy::Times(3));
        fs.fs.drop_connections(&[150_000], &[]);
        let (up, hooks) = (TransferDirection::Upload, TransferHooks::default());
        let (result, progress) = run_file(&fs, up, &local, "/big.bin", &opts, hooks, |_| {
            std::fs::write(&local, &changed).unwrap();
            set_mtime(&local, 1_700_000_100);
        })
        .await;
        result.unwrap();
        assert_eq!(losses(&progress, 400_000), 2);
        assert_eq!(fs.fs.data("/big.bin").unwrap(), changed);

        for resume in [ResumeSupport::On, ResumeSupport::Off] {
            let fs = repeating(1);
            fs.file("/big.bin", &pattern(400_000, 1));
            fs.drop_connections(&[], &[150_000]);
            std::fs::remove_file(&local).unwrap();
            let opts = TransferOptions {
                resume,
                ..Default::default()
            };
            let down = TransferDirection::Download;
            let hooks = TransferHooks::default();
            let (result, _) = run_file(&fs, down, &local, "/big.bin", &opts, hooks, |_| {
                fs.file("/big.bin", &changed);
                fs.touch("/big.bin", UNIX_EPOCH + Duration::from_secs(1_700_000_100));
            })
            .await;
            assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(400_000));
            assert_eq!(std::fs::read(&local).unwrap(), changed);
        }
    }

    /// Connection that is restored by itself, and the number of logins.
    async fn reconnecting(server: &Arc<MemFs>) -> (crate::ReconnectingFileSystem, Arc<AtomicU64>) {
        let logins = Arc::new(AtomicU64::new(0));
        let (server, count) = (Arc::clone(server), Arc::clone(&logins));
        let fs = crate::ReconnectingFileSystem::connect(Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
            let fs: Arc<dyn RemoteFileSystem> = Arc::new(server.connection());
            Box::pin(std::future::ready(Ok(fs)))
        }))
        .await
        .unwrap()
        .with_max_retries(2);
        (fs, logins)
    }

    #[tokio::test]
    async fn interrupted_download_goes_on_over_a_new_connection() {
        let dir = tempfile::tempdir().unwrap();
        let down = TransferDirection::Download;
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Ask,
            ..Default::default()
        };
        for (name, size) in [("big.bin", 400_000), ("small.bin", 90_000)] {
            let server = Arc::new(MemFs::new());
            let (remote, local) = (format!("/{name}"), dir.path().join(name));
            server.file(&remote, &pattern(size, 1));
            std::fs::write(&local, b"old").unwrap();
            let (fs, logins) = reconnecting(&server).await;
            server.drop_connections(&[], &[size / 2, 1000]);
            let (hooks, asked) = asks_once(OverwriteChoice::Overwrite);
            let (result, progress) =
                run_file(&fs, down, &local, &remote, &opts, hooks, |_| {}).await;
            assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(size as u64));
            assert_eq!(losses(&progress, size as u64), 2, "{name}");
            assert_eq!(asked.lock().unwrap().len(), 1);
            assert_eq!(logins.load(Ordering::SeqCst), 3);
            assert_eq!(std::fs::read(&local).unwrap(), pattern(size, 1));
            assert!(!dir.path().join(format!("{name}.filepart")).exists());
        }
    }

    #[tokio::test]
    async fn connection_lost_at_the_end_of_an_upload_is_no_failure() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        std::fs::write(&src, pattern(400_000, 1)).unwrap();
        set_mtime(&src, 1_600_000_000);
        let (opts, up) = (TransferOptions::default(), TransferDirection::Upload);
        let part = |offset| (PART.to_string(), offset);
        let check = |fs: &MemFs, writes: &[(String, u64)]| {
            assert_eq!(fs.take_writes(), writes);
            assert_eq!(fs.data("/big.bin").unwrap(), pattern(400_000, 1));
            assert!(!fs.exists(PART));
        };

        // When the file is closed.
        let fs = repeating(1);
        fs.drop_ends_of_writing(1);
        let hooks = TransferHooks::default();
        let (result, _) = run_file(&fs, up, &src, "/big.bin", &opts, hooks, |_| {}).await;
        assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(400_000));
        check(&fs, &[part(0), part(400_000)]);

        // After the rename, which is then found to be done. Also when it was asked for again.
        let fs = repeating(1);
        fs.file("/big.bin", b"old");
        fs.drop_answers_to_rename(1);
        let hooks = TransferHooks::default();
        let (result, _) = run_file(&fs, up, &src, "/big.bin", &opts, hooks, |_| {}).await;
        assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(400_000));
        check(&fs, &[part(0)]);
        let server = Arc::new(MemFs::new());
        server.file("/big.bin", b"old");
        server.drop_answers_to_rename(1);
        let (fs, _) = reconnecting(&server).await;
        let hooks = TransferHooks::default();
        let (result, _) = run_file(&fs, up, &src, "/big.bin", &opts, hooks, |_| {}).await;
        assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(400_000));
        check(&server, &[part(0)]);

        // While setting the time.
        let left = Arc::new(AtomicU64::new(1));
        let mut fs = HookedFs::new(move |operation, _| {
            let lost = operation == "set_modified"
                && left
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok();
            Box::pin(std::future::ready(if lost {
                Err(CoreError::ConnectionLost("simulated drop".into()))
            } else {
                Ok(())
            }))
        });
        fs.fs.repeat_policy = RepeatPolicy::Times(1);
        let hooks = TransferHooks::default();
        let (result, _) = run_file(&fs, up, &src, "/big.bin", &opts, hooks, |_| {}).await;
        assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(400_000));
        check(&fs.fs, &[part(0)]);
        let modified = fs.fs.stat("/big.bin").await.unwrap().modified;
        assert_eq!(modified, Some(UNIX_EPOCH + Duration::from_secs(1_600_000_000)));
    }

    #[tokio::test]
    async fn cancel_ends_the_wait_for_a_connection() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        std::fs::write(&src, pattern(400_000, 1)).unwrap();
        let (opts, up) = (TransferOptions::default(), TransferDirection::Upload);
        let fs = repeating(5);
        fs.drop_connections(&[150_000], &[]);
        let hooks = TransferHooks::default();
        let (result, _) = run_file(&fs, up, &src, "/big.bin", &opts, hooks, |c| c.cancel()).await;
        assert!(matches!(result, Err(CoreError::Cancelled)));
        assert_eq!(fs.take_writes().len(), 1);
        // It is not connected again only to delete it.
        assert_eq!(fs.data(PART).unwrap().len(), 150_000);

        // While the login hangs.
        let server = Arc::new(MemFs::new());
        let (first, calls) = (Arc::clone(&server), Arc::new(AtomicU64::new(0)));
        let count = Arc::clone(&calls);
        let fs = crate::ReconnectingFileSystem::connect(Arc::new(move || {
            let fs: Arc<dyn RemoteFileSystem> = Arc::new(first.connection());
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                Box::pin(std::future::ready(Ok(fs)))
            } else {
                Box::pin(std::future::pending())
            }
        }))
        .await
        .unwrap()
        .with_max_retries(2);
        server.drop_connections(&[150_000], &[]);
        let hooks = TransferHooks::default();
        let (result, _) = run_file(&fs, up, &src, "/big.bin", &opts, hooks, |cancel| {
            let (cancel, calls) = (cancel.clone(), Arc::clone(&calls));
            tokio::spawn(async move {
                while calls.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                cancel.cancel();
            });
        })
        .await;
        assert!(matches!(result, Err(CoreError::Cancelled)));
        assert!(server.exists(PART));
    }

    #[tokio::test]
    async fn cancel_ends_the_wait_for_an_answer() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a");
        std::fs::write(&src, b"new").unwrap();
        let fs = MemFs::new();
        fs.file("/a", b"old");
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let hooks = TransferHooks {
            overwrite_prompt: Some(Arc::new(move |_| {
                token.cancel();
                Box::pin(std::future::pending())
            })),
            ..Default::default()
        };
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Ask,
            ..Default::default()
        };
        let transfer = TransferEngine::upload_file_with_hooks(
            &fs,
            &src,
            "/a",
            &opts,
            Uuid::new_v4(),
            None,
            cancel,
            hooks,
        );
        let result = tokio::time::timeout(Duration::from_secs(20), transfer).await;
        assert!(matches!(result.unwrap(), Err(CoreError::Cancelled)));
        assert_eq!(fs.data("/a").unwrap(), b"old");
    }

    #[tokio::test]
    async fn refusal_is_not_repeated() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.bin");
        std::fs::write(&src, pattern(50_000, 1)).unwrap();
        let fs = repeating(3);
        fs.refuse_writes_after(10_000, std::io::ErrorKind::StorageFull);
        let (opts, hooks) = (TransferOptions::default(), TransferHooks::default());
        let up = TransferDirection::Upload;
        let (result, _) = run_file(&fs, up, &src, "/a.bin", &opts, hooks, |_| panic!()).await;
        let error = result.unwrap_err();
        assert!(matches!(&error, CoreError::Io(e) if e.kind() == std::io::ErrorKind::StorageFull));
        assert!(error.ends_transfer());
        assert!(!fs.exists("/a.bin"));

        // Neither is an error of the local file, which is named.
        let missing = dir.path().join("missing");
        let hooks = TransferHooks::default();
        let (result, _) = run_file(&fs, up, &missing, "/b", &opts, hooks, |_| panic!()).await;
        let error = result.unwrap_err();
        assert!(matches!(&error, CoreError::Io(_)));
        assert!(error.to_string().contains(&*missing.to_string_lossy()), "{error}");
    }

    #[tokio::test]
    async fn source_is_deleted_only_after_a_complete_transfer() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        let opts = TransferOptions::default();
        for times in [0, 1] {
            std::fs::write(&src, pattern(400_000, 1)).unwrap();
            let mut fs = MemFs::new();
            if times > 0 {
                fs.repeat_policy = RepeatPolicy::Times(times);
            }
            fs.drop_connections(&[150_000], &[]);
            let result = TransferEngine::move_file_local_to_remote_with_hooks(
                &fs,
                &src,
                "/big.bin",
                &opts,
                Uuid::new_v4(),
                None,
                CancellationToken::new(),
                TransferHooks::default(),
            )
            .await;
            assert_eq!(result.is_ok(), times > 0);
            assert_eq!(src.exists(), times == 0);
            assert_eq!(fs.exists("/big.bin"), times > 0);
        }

        // It is not downloaded again only because it could not be deleted.
        let refuses = Arc::new(AtomicBool::new(true));
        let reads = Arc::new(AtomicU64::new(0));
        let (r, n) = (Arc::clone(&refuses), Arc::clone(&reads));
        let fs = HookedFs::new(move |operation, _| {
            if operation == "open_read" {
                n.fetch_add(1, Ordering::SeqCst);
            }
            let refused = operation == "remove_file" && r.load(Ordering::SeqCst);
            Box::pin(std::future::ready(if refused {
                Err(CoreError::PermissionDenied("simulated".into()))
            } else {
                Ok(())
            }))
        });
        fs.fs.file("/a", b"content");
        let fs = Arc::new(fs);
        let dst = dir.path().join("a");
        let rest = TransferRest::default();
        let hooks = TransferHooks {
            rest: Some(rest.clone()),
            ..Default::default()
        };
        let result = TransferEngine::move_file_remote_to_local_with_hooks(
            fs.as_ref(),
            "/a",
            &dst,
            &opts,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
            hooks.clone(),
        )
        .await;
        assert!(matches!(result, Err(CoreError::PermissionDenied(_))));
        assert_eq!(std::fs::read(&dst).unwrap(), b"content");
        refuses.store(false, Ordering::SeqCst);
        TransferEngine::continue_transfer(
            fs.clone(),
            rest.take_remaining().unwrap(),
            &opts,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
            hooks,
        )
        .await
        .unwrap();
        assert!(!fs.fs.exists("/a"));
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn own_incomplete_target_is_completed_by_a_later_run() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.bin");
        std::fs::write(&src, pattern(400_000, 1)).unwrap();
        let up = TransferDirection::Upload;
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Skip,
            ..Default::default()
        };
        for theirs in [false, true] {
            let mut fs = MemFs::new();
            fs.protocol = Protocol::Ftp;
            fs.drop_connections(&[150_000], &[]);
            let hooks = TransferHooks {
                rest: Some(TransferRest::default()),
                ..Default::default()
            };
            let run = |hooks| run_file(&fs, up, &src, "/a.bin", &opts, hooks, |_| {});
            assert!(run(hooks.clone()).await.0.is_err());
            if theirs {
                fs.file("/a.bin", b"theirs");
            }
            let (result, _) = run(hooks).await;
            if theirs {
                assert_eq!(result.unwrap(), FileTransferOutcome::Skipped);
                assert_eq!(fs.data("/a.bin").unwrap(), b"theirs");
            } else {
                assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(250_000));
                assert_eq!(fs.data("/a.bin").unwrap(), pattern(400_000, 1));
            }
        }
    }

    #[tokio::test]
    async fn write_only_account_can_upload_to_s3() {
        write_only_account_can_upload(Protocol::S3, FsCapabilities::RESUME_DOWNLOAD).await;
    }

    #[tokio::test]
    async fn write_only_account_can_upload_to_ftp() {
        for protocol in [Protocol::Ftp, Protocol::FtpsExplicit, Protocol::FtpsImplicit] {
            write_only_account_can_upload(protocol, MemFs::new().capabilities).await;
        }
    }

    async fn write_only_account_can_upload(protocol: Protocol, capabilities: FsCapabilities) {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a");
        std::fs::write(&src, b"mine").unwrap();
        let up = TransferDirection::Upload;
        let write_only = || {
            let mut fs = HookedFs::failing("stat", "/a", CoreError::PermissionDenied);
            (fs.fs.protocol, fs.fs.capabilities) = (protocol, capabilities);
            fs.fs.file("/a", b"theirs");
            fs
        };
        let run = |overwrite, choice| {
            let (src, mut fs) = (src.clone(), write_only());
            async move {
                // The connection is lost halfway, and nobody is asked again.
                fs.fs.repeat_policy = RepeatPolicy::Times(1);
                fs.fs.drop_connections(&[2], &[]);
                let opts = TransferOptions {
                    overwrite,
                    ..Default::default()
                };
                let (hooks, asked) = asks_once(choice);
                let (result, _) = run_file(&fs, up, &src, "/a", &opts, hooks, |_| {}).await;
                let asked = asked.lock().unwrap().clone();
                (result, asked, fs.fs.data("/a").unwrap())
            }
        };
        let (result, asked, content) =
            run(OverwritePolicy::Overwrite, OverwriteChoice::Cancel).await;
        assert!(result.is_ok() && asked.is_empty());
        assert_eq!(content, b"mine");

        let (result, asked, content) = run(OverwritePolicy::Ask, OverwriteChoice::Overwrite).await;
        assert!(result.is_ok());
        assert!(asked.len() == 1 && asked[0].dest_unknown);
        assert_eq!(content, b"mine");
        let (result, _, content) = run(OverwritePolicy::Ask, OverwriteChoice::Skip).await;
        assert_eq!(result.unwrap(), FileTransferOutcome::Skipped);
        assert_eq!(content, b"theirs");
        let (result, _, content) = run(OverwritePolicy::Ask, OverwriteChoice::NewerOnly).await;
        assert!(matches!(result, Err(CoreError::PermissionDenied(_))));
        assert_eq!(content, b"theirs");

        for overwrite in [
            OverwritePolicy::Skip,
            OverwritePolicy::NewerOnly,
            OverwritePolicy::Resume,
            OverwritePolicy::Rename,
        ] {
            let (result, asked, content) = run(overwrite, OverwriteChoice::Overwrite).await;
            assert!(matches!(result, Err(CoreError::PermissionDenied(_))));
            assert!(asked.is_empty());
            assert_eq!(content, b"theirs");
        }

        // There is nobody to ask.
        let fs = write_only();
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Ask,
            ..Default::default()
        };
        let hooks = TransferHooks::default();
        let (result, _) = run_file(&fs, up, &src, "/a", &opts, hooks, |_| {}).await;
        assert!(matches!(result, Err(CoreError::PermissionDenied(_))));
        assert_eq!(fs.fs.data("/a").unwrap(), b"theirs");
    }

    #[tokio::test]
    async fn guarded_target_survives_a_failed_upload() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.txt");
        std::fs::write(&src, "new\r\ncontent\r\n").unwrap();
        let up = TransferDirection::Upload;
        for mode in [TransferMode::Binary, TransferMode::Ascii] {
            for (protocol, damaged) in [(Protocol::Sftp, false), (Protocol::Ftp, true)] {
                let opts = TransferOptions {
                    mode,
                    resume: ResumeSupport::On,
                    ..Default::default()
                };
                let flag = Arc::new(AtomicBool::new(false));
                let hooks = TransferHooks {
                    guarded_target: Some(Arc::clone(&flag)),
                    ..Default::default()
                };
                let mut fs = MemFs::new();
                fs.protocol = protocol;
                fs.file("/a.txt", b"old");
                fs.lose_connection_after(Some(2), None);
                let run = |hooks| run_file(&fs, up, &src, "/a.txt", &opts, hooks, |_| {});
                assert!(run(hooks.clone()).await.0.is_err());
                assert_eq!(flag.load(Ordering::SeqCst), damaged);
                let left = fs.data("/a.txt").unwrap();
                assert_eq!(left, if damaged { &b"ne"[..] } else { &b"old"[..] });

                fs.lose_connection_after(None, None);
                run(hooks).await.0.unwrap();
                assert!(!flag.load(Ordering::SeqCst));
                let expected = match mode {
                    TransferMode::Ascii => "new\ncontent\n",
                    _ => "new\r\ncontent\r\n",
                };
                assert_eq!(fs.data("/a.txt").unwrap(), expected.as_bytes());
                assert!(!fs.exists("/a.txt.filepart"));
            }
        }

        // The file can be written, but nothing can be created or renamed next to it.
        for refused in ["open_write", "rename"] {
            let fs = HookedFs::failing(refused, "/a.txt.filepart", CoreError::PermissionDenied);
            fs.fs.file("/a.txt", b"old");
            let opts = TransferOptions {
                resume: ResumeSupport::On,
                ..Default::default()
            };
            let run = |hooks| run_file(&fs, up, &src, "/a.txt", &opts, hooks, |_| {});
            let result = run(TransferHooks::default()).await.0;
            assert!(matches!(result, Err(CoreError::PermissionDenied(_))));
            assert_eq!(fs.fs.data("/a.txt").unwrap(), b"old");
            let flag = Arc::new(AtomicBool::new(false));
            let hooks = TransferHooks {
                guarded_target: Some(Arc::clone(&flag)),
                ..Default::default()
            };
            run(hooks).await.0.unwrap();
            assert_eq!(fs.fs.data("/a.txt").unwrap(), b"new\r\ncontent\r\n");
            assert!(!flag.load(Ordering::SeqCst) && !fs.fs.exists("/a.txt.filepart"));
        }
    }

    #[derive(Clone, Copy)]
    enum Chown {
        Works,
        Refused,
        /// It answers that it was done.
        Ignored,
    }

    type Account = Option<(&'static str, &'static str)>;

    /// Server that reports owners.
    struct OwnedFs {
        inner: HookedFs,
        /// Owners and groups by paths, `None` where they are not told. The rest belongs to who is
        /// logged in.
        owners: std::sync::Mutex<HashMap<String, Option<(String, String)>>>,
        chown: Chown,
    }

    impl OwnedFs {
        fn new(inner: HookedFs, owners: &[(&str, Account)], chown: Chown) -> Self {
            let owned = |account: Account| account.map(|(o, g)| (o.to_string(), g.to_string()));
            let owners = owners.iter().map(|(path, account)| (path.to_string(), owned(*account)));
            Self {
                inner,
                owners: std::sync::Mutex::new(owners.collect()),
                chown,
            }
        }

        fn with_owner(&self, entry: RemoteEntry) -> RemoteEntry {
            let owners = self.owners.lock().unwrap();
            let account = match owners.get(&entry.full_path) {
                Some(account) => account.clone(),
                None => Some(("me".to_string(), "me".to_string())),
            };
            let (owner, group) = account.unzip();
            RemoteEntry {
                owner,
                group,
                ..entry
            }
        }
    }

    #[async_trait]
    impl RemoteFileSystem for OwnedFs {
        fn protocol(&self) -> Protocol {
            self.inner.protocol()
        }
        fn capabilities(&self) -> FsCapabilities {
            self.inner.capabilities()
        }
        async fn pwd(&self) -> CoreResult<String> {
            self.inner.pwd().await
        }
        async fn cd(&self, path: &str) -> CoreResult<String> {
            self.inner.cd(path).await
        }
        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            self.inner.list_dir(path).await
        }
        async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.inner.stat(path).await.map(|entry| self.with_owner(entry))
        }
        async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.inner.lstat(path).await.map(|entry| self.with_owner(entry))
        }
        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            self.inner.mkdir(path).await
        }
        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.inner.remove_file(path).await?;
            self.owners.lock().unwrap().remove(path);
            Ok(())
        }
        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
            self.inner.remove_dir(path, recursive).await
        }
        async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
            self.inner.rename(from, to, overwrite).await?;
            let mut owners = self.owners.lock().unwrap();
            owners.remove(to);
            if let Some(account) = owners.remove(from) {
                owners.insert(to.to_string(), account);
            }
            Ok(())
        }
        async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
            self.inner.fs.chmod(path, mode).await
        }
        async fn chown(
            &self,
            path: &str,
            owner: Option<&str>,
            group: Option<&str>,
        ) -> CoreResult<()> {
            match self.chown {
                Chown::Refused => return Err(CoreError::PermissionDenied(path.into())),
                Chown::Ignored => return Ok(()),
                Chown::Works => {}
            }
            let entry = self.lstat(path).await?;
            let new = |given: Option<&str>, old: Option<String>| given.map_or(old, |s| Some(s.into()));
            let account = new(owner, entry.owner).zip(new(group, entry.group));
            self.owners.lock().unwrap().insert(path.to_string(), account);
            Ok(())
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
        async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
            self.inner.set_modified(path, mtime).await
        }
    }

    const EDITED_PART: &str = "/a.txt.filepart";

    /// Uploads a file as the editor does. Tells also whether the target is damaged.
    async fn upload_edited(fs: &dyn RemoteFileSystem, src: &Path) -> (CoreResult<()>, bool) {
        let opts = TransferOptions {
            resume: ResumeSupport::On,
            ..Default::default()
        };
        let flag = Arc::new(AtomicBool::new(false));
        let hooks = TransferHooks {
            guarded_target: Some(Arc::clone(&flag)),
            ..Default::default()
        };
        let up = TransferDirection::Upload;
        let (result, _) = run_file(fs, up, src, "/a.txt", &opts, hooks, |_| {}).await;
        (result.map(|_| ()), flag.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn guarded_target_keeps_its_owner() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.txt");
        std::fs::write(&src, b"new content").unwrap();
        let www = Some(("www", "www"));
        let cases: [(&[(&str, Account)], Chown, bool); 7] = [
            (&[("/a.txt", Some(("me", "me")))], Chown::Refused, false),
            (&[("/a.txt", www)], Chown::Works, false),
            (&[("/a.txt", www)], Chown::Refused, true),
            (&[("/a.txt", Some(("me", "www")))], Chown::Ignored, true),
            // It is told for other files.
            (&[("/a.txt", None)], Chown::Works, true),
            (&[("/a.txt", None), (EDITED_PART, None)], Chown::Works, true),
            // It is not told for any.
            (&[("/a.txt", None), (EDITED_PART, None), ("/", None)], Chown::Works, false),
        ];
        for (number, (owners, chown, direct)) in cases.into_iter().enumerate() {
            let fs = OwnedFs::new(HookedFs::without_hooks(), owners, chown);
            let mem = &fs.inner.fs;
            mem.file("/a.txt", b"old");
            mem.set_mode("/a.txt", 0o640);
            let before = fs.lstat("/a.txt").await.unwrap();
            let (result, damaged) = upload_edited(&fs, &src).await;
            result.unwrap();
            assert!(!damaged && !mem.exists(EDITED_PART), "case {number}");
            assert_eq!(mem.data("/a.txt").unwrap(), b"new content");
            assert_eq!(mem.mode("/a.txt"), 0o640);
            let after = fs.lstat("/a.txt").await.unwrap();
            assert_eq!((after.owner, after.group), (before.owner, before.group), "case {number}");
            let mut expected = vec![(EDITED_PART.to_string(), 0)];
            if direct {
                expected.push(("/a.txt".to_string(), 0));
            }
            assert_eq!(mem.take_writes(), expected, "case {number}");
        }
    }

    #[tokio::test]
    async fn failed_direct_write_leaves_the_complete_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.txt");
        let content = pattern(50_000, 1);
        std::fs::write(&src, &content).unwrap();
        let owners: &[(&str, Account)] = &[("/a.txt", Some(("www", "www")))];
        for refusal in [None, Some(std::io::ErrorKind::Other)] {
            let fs = OwnedFs::new(HookedFs::without_hooks(), owners, Chown::Refused);
            let mem = &fs.inner.fs;
            mem.file("/a.txt", b"old");
            // Enough for the temporary file and a part of the target.
            match refusal {
                Some(kind) => mem.refuse_writes_after(70_000, kind),
                None => mem.lose_connection_after(Some(70_000), None),
            }
            let (result, damaged) = upload_edited(&fs, &src).await;
            let error = result.unwrap_err();
            assert_eq!(matches!(error, CoreError::ConnectionLost(_)), refusal.is_none());
            assert!(error.to_string().contains("'/a.txt.filepart'"), "{error}");
            assert!(damaged);
            assert_eq!(mem.data(EDITED_PART).unwrap(), content);
            assert_eq!(mem.data("/a.txt").unwrap(), content[..20_000]);

            // The next one makes use of it.
            mem.lose_connection_after(None, None);
            let (result, damaged) = upload_edited(&fs, &src).await;
            result.unwrap();
            assert!(!damaged && !mem.exists(EDITED_PART));
            assert_eq!(mem.data("/a.txt").unwrap(), content);
            assert_eq!(fs.lstat("/a.txt").await.unwrap().owner.as_deref(), Some("www"));
            let part = |offset| (EDITED_PART.to_string(), offset);
            let target = || ("/a.txt".to_string(), 0);
            assert_eq!(mem.take_writes(), [part(0), target(), part(50_000), target()]);
        }

        // Nothing is left behind when the target has not been touched.
        let refusing = HookedFs::failing("open_write", "/a.txt", CoreError::PermissionDenied);
        let fs = OwnedFs::new(refusing, owners, Chown::Refused);
        fs.inner.fs.file("/a.txt", b"old");
        let (result, damaged) = upload_edited(&fs, &src).await;
        assert!(matches!(result, Err(CoreError::PermissionDenied(_))), "{result:?}");
        assert!(!damaged && !fs.inner.fs.exists(EDITED_PART));
        assert_eq!(fs.inner.fs.data("/a.txt").unwrap(), b"old");
    }

    #[tokio::test]
    async fn guarded_target_is_written_whatever_refuses_the_temporary_file() {
        type Refusal = fn(String) -> CoreError;
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.txt");
        std::fs::write(&src, b"new content").unwrap();
        let failure: Refusal = |_| CoreError::Protocol("SFTP status Failure: Failure".into());
        for operation in ["stat", "open_write", "rename"] {
            let fs = HookedFs::failing(operation, EDITED_PART, failure);
            fs.fs.file("/a.txt", b"old");
            let (result, damaged) = upload_edited(&fs, &src).await;
            result.unwrap();
            assert!(!damaged && !fs.fs.exists(EDITED_PART), "{operation}");
            assert_eq!(fs.fs.data("/a.txt").unwrap(), b"new content");
        }

        let final_errors: [Refusal; 5] = [
            CoreError::ConnectionLost,
            CoreError::AuthFailed,
            |_| CoreError::Cancelled,
            |text| CoreError::Io(std::io::Error::new(std::io::ErrorKind::StorageFull, text)),
            |_| CoreError::Protocol("No space left on device".into()),
        ];
        for error in final_errors {
            for operation in ["open_write", "rename"] {
                let fs = HookedFs::failing(operation, EDITED_PART, error);
                fs.fs.file("/a.txt", b"old");
                assert!(upload_edited(&fs, &src).await.0.is_err());
                assert_eq!(fs.fs.data("/a.txt").unwrap(), b"old");
                assert!(!fs.fs.take_writes().iter().any(|(path, _)| path == "/a.txt"));
            }
        }

        // The old file has made way, but the new one did not get its name.
        const ASIDE: &str = "/a.txt.1.rscpold";
        let disk: Arc<std::sync::Mutex<Option<MemFs>>> = Arc::default();
        let hook_disk = Arc::clone(&disk);
        let fs = HookedFs::new(move |operation, _| {
            let disk = hook_disk.lock().unwrap().as_ref().map(MemFs::connection);
            Box::pin(async move {
                if operation != "rename" {
                    return Ok(());
                }
                disk.unwrap().rename("/a.txt", ASIDE, true).await?;
                Err(CoreError::Protocol(format!("refused, the old content is in '{ASIDE}'")))
            })
        });
        *disk.lock().unwrap() = Some(fs.fs.connection());
        fs.fs.file("/a.txt", b"old");
        let (result, damaged) = upload_edited(&fs, &src).await;
        let error = result.unwrap_err().to_string();
        assert!(error.contains(ASIDE) && error.contains("'/a.txt.filepart'"), "{error}");
        assert!(damaged && !fs.fs.exists("/a.txt"));
        assert_eq!(fs.fs.data(ASIDE).unwrap(), b"old");
        assert_eq!(fs.fs.data(EDITED_PART).unwrap(), b"new content");
    }

    #[tokio::test]
    async fn guarded_target_is_not_emptied_when_the_disk_is_full() {
        type Refusal = fn(String) -> CoreError;
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.txt");
        std::fs::write(&src, pattern(50_000, 1)).unwrap();
        let failure: Refusal = |_| CoreError::Protocol("SFTP status Failure: Failure".into());
        let space = |bytes, files| Some(FreeSpace { bytes, files });
        let cases: [(Refusal, Option<FreeSpace>, bool); 8] = [
            (failure, None, true),
            (failure, space(0, Some(100)), false),
            (failure, space(1 << 30, Some(0)), false),
            (failure, space(49_999, None), false),
            (failure, space(50_000, None), true),
            (failure, space(50_000, Some(1)), true),
            // The directory is read-only, so the space is needed only for what the file grows by.
            (CoreError::PermissionDenied, space(49_997, Some(0)), true),
            (CoreError::PermissionDenied, space(49_996, Some(100)), false),
        ];
        for (number, (refusal, free_space, is_written)) in cases.into_iter().enumerate() {
            let mut fs = HookedFs::failing("open_write", EDITED_PART, refusal);
            fs.fs.free_space = free_space;
            fs.fs.file("/a.txt", b"old");
            let (result, damaged) = upload_edited(&fs, &src).await;
            assert!(!damaged && result.is_ok() == is_written, "case {number}: {result:?}");
            if is_written {
                assert!(fs.fs.data("/a.txt").unwrap() == pattern(50_000, 1), "case {number}");
            } else {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("no space left"), "case {number}: {error}");
                assert_eq!(fs.fs.data("/a.txt").unwrap(), b"old");
                assert!(fs.fs.take_writes().is_empty(), "case {number}");
            }
        }

        // It is not written either when the connection is lost instead of an answer.
        let fs = HookedFs::new(|operation, path| {
            Box::pin(std::future::ready(match (operation, path) {
                ("open_write", EDITED_PART) => Err(CoreError::Protocol("Failure".into())),
                ("free_space", _) => Err(CoreError::ConnectionLost("simulated".into())),
                _ => Ok(()),
            }))
        });
        fs.fs.file("/a.txt", b"old");
        let (result, damaged) = upload_edited(&fs, &src).await;
        assert!(matches!(result, Err(CoreError::ConnectionLost(_))), "{result:?}");
        assert!(!damaged && fs.fs.take_writes().is_empty());
    }

    #[tokio::test]
    async fn cancel_waits_for_a_rename_but_not_for_a_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        std::fs::write(&src, pattern(400_000, 1)).unwrap();
        let limit = Duration::from_secs(20);
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let fs = HookedFs::new(move |operation, _| {
            let token = token.clone();
            Box::pin(async move {
                if operation == "rename" {
                    token.cancel();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Ok(())
            })
        });
        fs.fs.file("/big.bin", b"old");
        let opts = TransferOptions::default();
        let hooks = TransferHooks::default();
        let upload = TransferEngine::upload_file_with_hooks(
            &fs, &src, "/big.bin", &opts, Uuid::new_v4(), None, cancel, hooks,
        );
        let result = tokio::time::timeout(limit, upload).await.unwrap();
        assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(400_000));
        assert_eq!(fs.fs.data("/big.bin").unwrap(), pattern(400_000, 1));
        assert!(!fs.fs.exists(PART));

        // Everything was sent, but the server does not confirm it.
        let mut fs = HookedFs::without_hooks();
        (fs.fs.protocol, fs.stalls_after) = (Protocol::Ftp, Some(usize::MAX));
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Skip,
            ..Default::default()
        };
        let hooks = TransferHooks {
            rest: Some(TransferRest::default()),
            ..Default::default()
        };
        let cancel = CancellationToken::new();
        let upload = TransferEngine::upload_file_with_hooks(
            &fs, &src, "/big.bin", &opts, Uuid::new_v4(), None, cancel.clone(), hooks.clone(),
        );
        let cancelling = async {
            while fs.fs.data("/big.bin").map_or(0, |data| data.len()) < 400_000 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            cancel.cancel();
        };
        let both = async { tokio::join!(upload, cancelling).0 };
        let result = tokio::time::timeout(limit, both).await.unwrap();
        assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
        // It is not known to be complete.
        fs.stalls_after = None;
        let up = TransferDirection::Upload;
        let (result, _) = run_file(&fs, up, &src, "/big.bin", &opts, hooks, |_| {}).await;
        assert!(matches!(result, Ok(FileTransferOutcome::Transferred(_))), "{result:?}");
        assert_eq!(fs.fs.data("/big.bin").unwrap(), pattern(400_000, 1));
    }

    #[tokio::test]
    async fn file_left_incomplete_is_not_skipped_as_a_newer_one() {
        let dir = tempfile::tempdir().unwrap();
        let text = "line\r\n".repeat(10_000);
        let up = TransferDirection::Upload;
        let mut number = 0;
        for mode in [TransferMode::Binary, TransferMode::Ascii] {
            for overwrite in [OverwritePolicy::NewerOnly, OverwritePolicy::Skip] {
                for (has_rest, theirs) in [(true, false), (false, false), (true, true), (false, true)] {
                    number += 1;
                    let src = dir.path().join(format!("{number}.txt"));
                    std::fs::write(&src, &text).unwrap();
                    set_mtime(&src, 1_600_000_000);
                    let opts = TransferOptions {
                        mode,
                        overwrite,
                        ..Default::default()
                    };
                    let hooks = TransferHooks {
                        rest: has_rest.then(TransferRest::default),
                        ..Default::default()
                    };
                    let mut fs = MemFs::new();
                    fs.protocol = Protocol::Ftp;
                    fs.lose_connection_after(Some(10_000), None);
                    let run = |hooks| run_file(&fs, up, &src, "/a.txt", &opts, hooks, |_| {});
                    assert!(run(hooks.clone()).await.0.is_err());
                    fs.lose_connection_after(None, None);
                    if theirs {
                        fs.file("/a.txt", b"theirs");
                    }
                    let outcome = run(hooks).await.0.unwrap();
                    let expected = match (theirs, mode) {
                        (true, _) => "theirs".to_string(),
                        (false, TransferMode::Ascii) => text.replace('\r', ""),
                        (false, _) => text.clone(),
                    };
                    assert_eq!(outcome == FileTransferOutcome::Skipped, theirs, "case {number}");
                    assert!(fs.data("/a.txt").unwrap() == expected.as_bytes(), "case {number}");
                }
            }
        }

        // But the answer of the user holds.
        let src = dir.path().join("asked.txt");
        std::fs::write(&src, &text).unwrap();
        let mut fs = MemFs::new();
        fs.protocol = Protocol::Ftp;
        fs.lose_connection_after(Some(10_000), None);
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Ask,
            ..Default::default()
        };
        let (hooks, asked) = asks_once(OverwriteChoice::Skip);
        let run = |hooks| run_file(&fs, up, &src, "/a.txt", &opts, hooks, |_| {});
        assert!(run(hooks.clone()).await.0.is_err());
        fs.lose_connection_after(None, None);
        assert_eq!(run(hooks).await.0.unwrap(), FileTransferOutcome::Skipped);
        assert_eq!(asked.lock().unwrap().len(), 1);
        assert_eq!(fs.data("/a.txt").unwrap().len(), 10_000);
    }

    /// Server that has opened a file, and so emptied or created it, before it refuses the upload.
    /// As long as the flag is set.
    fn emptying(error: fn(String) -> CoreError) -> (HookedFs, Arc<AtomicBool>) {
        let refuses = Arc::new(AtomicBool::new(true));
        let disk: Arc<std::sync::Mutex<Option<MemFs>>> = Arc::default();
        let (hook_refuses, hook_disk) = (Arc::clone(&refuses), Arc::clone(&disk));
        let fs = HookedFs::new(move |operation, path| {
            let refused = operation == "open_write" && hook_refuses.load(Ordering::SeqCst);
            if refused {
                hook_disk.lock().unwrap().as_ref().unwrap().file(path, b"");
            }
            Box::pin(std::future::ready(if refused {
                Err(error("simulated".into()))
            } else {
                Ok(())
            }))
        });
        *disk.lock().unwrap() = Some(fs.fs.connection());
        (fs, refuses)
    }

    #[tokio::test]
    async fn target_emptied_by_a_refused_upload_does_not_count_as_a_newer_one() {
        let up = TransferDirection::Upload;
        let opts = TransferOptions {
            overwrite: OverwritePolicy::NewerOnly,
            ..Default::default()
        };
        let cases: [(Protocol, RepeatPolicy, fn(String) -> CoreError); 4] = [
            // The data connection has failed after the reply 150.
            (Protocol::Ftp, RepeatPolicy::Never, CoreError::Protocol),
            // The connection was lost and restored, and the old session has the file open yet.
            (Protocol::Ftp, RepeatPolicy::Times(1), CoreError::PermissionDenied),
            (Protocol::Sftp, RepeatPolicy::Times(1), CoreError::PermissionDenied),
            // It was lost, but the login was refused then.
            (Protocol::Sftp, RepeatPolicy::Times(1), CoreError::AuthFailed),
        ];
        for (number, (protocol, repeat_policy, error)) in cases.into_iter().enumerate() {
            let variants = [(false, false), (false, true), (true, false), (true, true)];
            for (existed, has_rest) in variants {
                let name = format!("case {number} {existed} {has_rest}");
                let dir = tempfile::tempdir().unwrap();
                let src = dir.path().join("a.bin");
                std::fs::write(&src, pattern(50_000, 1)).unwrap();
                set_mtime(&src, 1_600_000_000);
                let (mut fs, refuses) = emptying(error);
                (fs.fs.protocol, fs.fs.repeat_policy) = (protocol, repeat_policy);
                if existed {
                    fs.fs.file("/a.bin", b"old");
                    fs.fs.touch("/a.bin", UNIX_EPOCH + Duration::from_secs(1_500_000_000));
                }
                let hooks = TransferHooks {
                    rest: has_rest.then(TransferRest::default),
                    ..Default::default()
                };
                let run = |hooks| run_file(&fs, up, &src, "/a.bin", &opts, hooks, |_| {});
                assert!(run(hooks.clone()).await.0.is_err());
                assert_eq!(fs.fs.data("/a.bin").unwrap(), b"");
                let both_ways = crate::SyncOptions {
                    direction: crate::SyncDirection::Both,
                    ..Default::default()
                };
                let compared =
                    crate::SyncEngine::compute_checklist(&fs, dir.path(), "/", &both_ways).await;
                let kinds: Vec<_> = compared.unwrap().iter().map(|item| item.kind).collect();
                assert_eq!(kinds, [crate::SyncActionKind::UploadUpdate], "{name}");

                refuses.store(false, Ordering::SeqCst);
                let outcome = run(hooks).await.0.unwrap();
                assert_eq!(outcome, FileTransferOutcome::Transferred(50_000), "{name}");
                assert!(fs.fs.data("/a.bin").unwrap() == pattern(50_000, 1), "{name}");
                assert!(!was_left_incomplete(&fs, up, &src, "/a.bin"), "{name}");
            }
        }
    }

    #[tokio::test]
    async fn refused_upload_that_has_changed_nothing_is_not_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.bin");
        std::fs::write(&src, pattern(50_000, 1)).unwrap();
        let up = TransferDirection::Upload;
        let opts = TransferOptions::default();
        for protocol in [Protocol::Ftp, Protocol::Sftp] {
            for old in [None, Some(pattern(20_000, 1))] {
                let mut fs =
                    HookedFs::failing("open_write", "/a.bin", CoreError::PermissionDenied);
                (fs.fs.protocol, fs.fs.repeat_policy) = (protocol, RepeatPolicy::Times(1));
                if let Some(old) = &old {
                    fs.fs.file("/a.bin", old);
                }
                let (rest, damaged) = (TransferRest::default(), Arc::new(AtomicBool::new(false)));
                let hooks = TransferHooks {
                    rest: Some(rest.clone()),
                    guarded_target: Some(Arc::clone(&damaged)),
                    ..Default::default()
                };
                let (result, _) = run_file(&fs, up, &src, "/a.bin", &opts, hooks, |_| {}).await;
                assert!(matches!(result, Err(CoreError::PermissionDenied(_))), "{result:?}");
                assert_eq!(fs.fs.data("/a.bin"), old);
                assert!(!was_left_incomplete(&fs, up, &src, "/a.bin"));
                assert!(!rest.is_half_written(up, "/a.bin") && !damaged.load(Ordering::SeqCst));
            }
        }
    }

    #[tokio::test]
    async fn file_left_incomplete_is_known_by_all_its_local_paths() {
        let dir = tempfile::tempdir().unwrap();
        let (real, link) = (dir.path().join("real"), dir.path().join("link"));
        std::fs::create_dir(&real).unwrap();
        crate::local::link_dir(&real, &link);
        for name in ["a.bin", "b.bin"] {
            std::fs::write(real.join(name), pattern(50_000, 1)).unwrap();
            set_mtime(&real.join(name), 1_600_000_000);
        }
        let up = TransferDirection::Upload;
        let mut fs = MemFs::new();
        fs.protocol = Protocol::Ftp;
        let opts = TransferOptions {
            overwrite: OverwritePolicy::NewerOnly,
            ..Default::default()
        };
        let run = |dir: &Path| {
            let (fs, opts, path) = (&fs, &opts, dir.join("a.bin"));
            async move {
                let hooks = TransferHooks::default();
                run_file(fs, up, &path, "/a.bin", opts, hooks, |_| {}).await.0
            }
        };
        fs.lose_connection_after(Some(10_000), None);
        assert!(run(&link).await.is_err());
        assert!(was_left_incomplete(&fs, up, &real.join("a.bin"), "/a.bin"));
        assert!(!was_left_incomplete(&fs, up, &real.join("b.bin"), "/a.bin"));

        fs.lose_connection_after(None, None);
        assert_eq!(run(&real).await.unwrap(), FileTransferOutcome::Transferred(40_000));
        assert!(fs.data("/a.bin").unwrap() == pattern(50_000, 1));
        for dir in [&real, &link] {
            assert!(!was_left_incomplete(&fs, up, &dir.join("a.bin"), "/a.bin"));
        }
    }

    #[tokio::test]
    async fn dropped_download_is_completed_by_a_later_one() {
        let dir = tempfile::tempdir().unwrap();
        let opts = TransferOptions {
            overwrite: OverwritePolicy::NewerOnly,
            ..Default::default()
        };
        for (name, rest) in [("a", Some(TransferRest::default())), ("b", None)] {
            let local = dir.path().join(name);
            let hooks = TransferHooks {
                rest,
                ..Default::default()
            };
            let mut fs = HookedFs::without_hooks();
            fs.fs.file("/a.bin", &pattern(50_000, 1));
            fs.stalls_after = Some(10_000);
            let download = TransferEngine::download_file_with_hooks(
                &fs,
                "/a.bin",
                &local,
                &opts,
                Uuid::new_v4(),
                None,
                CancellationToken::new(),
                hooks.clone(),
            );
            let started = async {
                while !local.exists() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::select! {
                result = download => panic!("{result:?}"),
                _ = started => {}
            }

            // What is there looks newer than the file on the server.
            fs.stalls_after = None;
            let down = TransferDirection::Download;
            let (result, _) = run_file(&fs, down, &local, "/a.bin", &opts, hooks, |_| {}).await;
            assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(50_000), "{name}");
            assert_eq!(std::fs::read(&local).unwrap(), pattern(50_000, 1));
        }

        let local = dir.path().join("c");
        for protocol in [Protocol::Sftp, Protocol::Ftp] {
            let mut fs = MemFs::new();
            fs.protocol = protocol;
            let text = "one\ntwo\nthree\n";
            fs.file("/t", text.as_bytes());
            for (content, expected) in [
                ("", true),
                ("one\ntw", true),
                ("one\r\ntwo\r\nthree\r\n", true),
                ("one\ntwx", false),
                ("one\ntwo\nthree\nfour\n", false),
            ] {
                std::fs::write(&local, content).unwrap();
                let (size, len) = (text.len() as u64, content.len() as u64);
                let is_left = is_left_download(&fs, "/t", size, &local, len).await.unwrap();
                assert_eq!(is_left, expected, "{protocol:?} {content:?}");
            }
        }
    }

    /// Server that refuses some operations until `allowed` is set, and the failing operations.
    fn refusing(refused: &'static [(&'static str, &'static str)]) -> (HookedFs, Arc<AtomicBool>) {
        let allowed = Arc::new(AtomicBool::new(false));
        let a = Arc::clone(&allowed);
        let fs = HookedFs::new(move |operation, path| {
            let refuse = !a.load(Ordering::SeqCst) && refused.contains(&(operation, path));
            Box::pin(std::future::ready(if refuse {
                Err(CoreError::PermissionDenied("simulated".into()))
            } else {
                Ok(())
            }))
        });
        (fs, allowed)
    }

    fn going_on() -> (TransferHooks, TransferRest) {
        let rest = TransferRest::default();
        let hooks = TransferHooks {
            on_file_error: FileErrorPolicy::GoOn,
            rest: Some(rest.clone()),
            ..Default::default()
        };
        (hooks, rest)
    }

    /// Paths of what has failed.
    fn failures(result: CoreResult<TransferSummary>, expected_transferred: u64) -> Vec<String> {
        match result {
            Err(CoreError::SomeFilesFailed {
                transferred,
                failed,
            }) => {
                assert_eq!(transferred, expected_transferred);
                let mut paths: Vec<_> = failed.into_iter().map(|(path, _)| path).collect();
                paths.sort();
                paths
            }
            result => panic!("{result:?}"),
        }
    }

    async fn go_on(
        fs: &Arc<HookedFs>,
        rest: &TransferRest,
        hooks: &TransferHooks,
    ) -> CoreResult<TransferSummary> {
        TransferEngine::continue_transfer(
            fs.clone(),
            rest.take_remaining().unwrap(),
            &TransferOptions::default(),
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
            hooks.clone(),
        )
        .await
    }

    #[tokio::test]
    async fn directory_upload_goes_on_without_what_fails() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("refused/deep")).unwrap();
        std::fs::create_dir_all(src.join("sub")).unwrap();
        let files = ["a.txt", "b.txt", "c.txt", "refused/d.txt", "refused/deep/e.txt", "sub/f.txt"];
        for name in files {
            std::fs::write(src.join(name), name).unwrap();
        }
        let (fs, allowed) = refusing(&[("open_write", "/dst/b.txt"), ("mkdir", "/dst/refused")]);
        let fs = Arc::new(fs);
        let opts = TransferOptions::default();
        let (hooks, rest) = going_on();
        let run = |hooks| {
            TransferEngine::move_dir_local_to_remote_with_hooks(
                fs.clone(),
                &src,
                "/dst",
                &opts,
                None,
                CancellationToken::new(),
                hooks,
            )
        };

        // By default it ends with the error itself.
        let result = run(TransferHooks::default()).await;
        assert!(matches!(result, Err(CoreError::PermissionDenied(_))));
        assert!(src.join("b.txt").exists());

        let result = run(hooks.clone()).await;
        let text = result.as_ref().unwrap_err().to_string();
        assert!(text.starts_with("2 item(s) failed") && text.contains("simulated"), "{text}");
        let left = result.unwrap_err();
        let CoreError::SomeFilesFailed { failed, .. } = &left else {
            panic!("{left}");
        };
        let mut paths: Vec<_> = failed.iter().map(|(path, _)| PathBuf::from(path)).collect();
        paths.sort();
        assert_eq!(paths, [src.join("b.txt"), src.join("refused")]);
        // Everything else was moved, together with its directory.
        for name in ["a.txt", "c.txt", "sub/f.txt"] {
            assert_eq!(fs.fs.data(&format!("/dst/{name}")).unwrap(), name.as_bytes());
            assert!(!src.join(name).exists());
        }
        assert!(!src.join("sub").exists());
        for name in ["b.txt", "refused/d.txt", "refused/deep/e.txt"] {
            assert!(src.join(name).exists());
            assert!(!fs.fs.exists(&format!("/dst/{name}")));
        }

        // Only what has failed is tried again. Somebody has changed the rest meanwhile.
        fs.fs.file("/dst/a.txt", b"theirs");
        fs.fs.take_writes();
        assert_eq!(failures(go_on(&fs, &rest, &hooks).await, 0).len(), 2);
        allowed.store(true, Ordering::SeqCst);
        let summary = go_on(&fs, &rest, &hooks).await.unwrap();
        assert_eq!((summary.files_transferred, summary.skipped), (3, 0));
        assert_eq!(fs.fs.data("/dst/a.txt").unwrap(), b"theirs");
        assert_eq!(fs.fs.data("/dst/refused/deep/e.txt").unwrap(), b"refused/deep/e.txt");
        assert!(!src.exists());
        assert!(rest.take_remaining().is_none());
    }

    #[tokio::test]
    async fn directory_download_goes_on_without_what_fails() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("dst");
        let refused = &[
            ("open_read", "/src/b.txt"),
            ("list_dir", "/src/refused"),
            ("remove_file", "/src/sub/f.txt"),
        ];
        let (fs, allowed) = refusing(refused);
        for path in ["/src", "/src/refused", "/src/sub"] {
            fs.fs.dir(path);
        }
        for name in ["a.txt", "b.txt", "refused/d.txt", "sub/f.txt", "sub/g.txt"] {
            fs.fs.file(&format!("/src/{name}"), name.as_bytes());
        }
        let fs = Arc::new(fs);
        let (hooks, rest) = going_on();
        let opts = TransferOptions::default();
        let result = TransferEngine::move_dir_remote_to_local_with_hooks(
            fs.clone(),
            "/src",
            &dst,
            &opts,
            None,
            CancellationToken::new(),
            hooks.clone(),
        )
        .await;
        assert_eq!(failures(result, 3), ["/src/b.txt", "/src/refused", "/src/sub/f.txt"]);
        for name in ["a.txt", "sub/f.txt", "sub/g.txt"] {
            assert_eq!(std::fs::read(dst.join(name)).unwrap(), name.as_bytes());
        }
        for (path, left) in [
            ("/src/a.txt", false),
            ("/src/b.txt", true),
            ("/src/refused/d.txt", true),
            ("/src/sub/f.txt", true),
            ("/src/sub/g.txt", false),
        ] {
            assert_eq!(fs.fs.exists(path), left, "{path}");
        }

        // This one is here already and has only to be deleted.
        std::fs::write(dst.join("sub/f.txt"), b"changed").unwrap();
        allowed.store(true, Ordering::SeqCst);
        let summary = go_on(&fs, &rest, &hooks).await.unwrap();
        assert_eq!(summary.files_transferred, 2);
        assert_eq!(std::fs::read(dst.join("sub/f.txt")).unwrap(), b"changed");
        assert_eq!(std::fs::read(dst.join("refused/d.txt")).unwrap(), b"refused/d.txt");
        assert!(!fs.fs.exists("/src"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn file_locked_by_another_program_does_not_stop_the_rest() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        let locked = dir.path().join("b");
        let mut options = std::fs::OpenOptions::new();
        let lock = options.read(true).share_mode(0).open(&locked).unwrap();
        let fs = Arc::new(refusing(&[]).0);
        let (hooks, rest) = going_on();
        let result = TransferEngine::upload_dir_recursive_with_hooks(
            fs.clone(),
            dir.path(),
            "/dst",
            &TransferOptions::default(),
            None,
            CancellationToken::new(),
            hooks.clone(),
        )
        .await;
        assert_eq!(failures(result, 2), [locked.to_string_lossy()]);
        assert!(!fs.fs.exists("/dst/b"));
        drop(lock);
        let summary = go_on(&fs, &rest, &hooks).await.unwrap();
        assert_eq!(summary.files_transferred, 1);
        assert_eq!(fs.fs.data("/dst/b").unwrap(), b"b");
    }

    #[tokio::test]
    async fn directory_transfer_stops_when_nothing_else_can_succeed() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c", "d"] {
            std::fs::write(dir.path().join(name), pattern(10_000, 1)).unwrap();
        }
        let opts = TransferOptions::default();
        let run = |fs: Arc<MemFs>, hooks| {
            let (path, opts) = (dir.path().to_path_buf(), opts.clone());
            async move {
                let cancel = CancellationToken::new();
                TransferEngine::upload_dir_recursive_with_hooks(
                    fs, &path, "/dst", &opts, None, cancel, hooks,
                )
                .await
            }
        };
        let fs = Arc::new(MemFs::new());
        fs.refuse_writes_after(15_000, std::io::ErrorKind::StorageFull);
        let (hooks, _) = going_on();
        let result = run(fs.clone(), hooks).await;
        assert!(matches!(result, Err(CoreError::Io(_))), "{result:?}");
        assert_eq!(fs.take_writes().len(), 2);

        let fs = Arc::new(MemFs::new());
        fs.lose_connection_after(Some(15_000), None);
        let (hooks, rest) = going_on();
        let result = run(fs.clone(), hooks.clone()).await;
        assert!(matches!(result, Err(CoreError::ConnectionLost(_))), "{result:?}");
        assert_eq!(fs.take_writes().len(), 2);

        // What was transferred before is not transferred again.
        fs.lose_connection_after(None, None);
        let summary = TransferEngine::continue_transfer(
            fs.clone(),
            rest.take_remaining().unwrap(),
            &opts,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
            hooks,
        )
        .await
        .unwrap();
        assert_eq!(summary.files_transferred, 3);
        for name in ["a", "b", "c", "d"] {
            assert_eq!(fs.data(&format!("/dst/{name}")).unwrap(), pattern(10_000, 1));
        }

        // The directory itself: nothing was transferred, so there is nothing partial.
        let (hooks, _) = going_on();
        let missing = dir.path().join("missing");
        let result = TransferEngine::upload_dir_recursive_with_hooks(
            fs,
            &missing,
            "/dst",
            &opts,
            None,
            CancellationToken::new(),
            hooks,
        )
        .await;
        assert!(matches!(result, Err(CoreError::Io(_))), "{result:?}");
    }

    async fn transfer_one(
        fs: &dyn RemoteFileSystem,
        direction: TransferDirection,
        moves: bool,
        local: &Path,
        remote: &str,
        opts: &TransferOptions,
        hooks: TransferHooks,
    ) -> CoreResult<FileTransferOutcome> {
        type Engine = TransferEngine;
        let (id, cancel) = (Uuid::new_v4(), CancellationToken::new());
        match (direction, moves) {
            (TransferDirection::Upload, false) => {
                Engine::upload_file_with_hooks(fs, local, remote, opts, id, None, cancel, hooks)
                    .await
            }
            (TransferDirection::Upload, true) => {
                Engine::move_file_local_to_remote_with_hooks(
                    fs, local, remote, opts, id, None, cancel, hooks,
                )
                .await
            }
            (TransferDirection::Download, false) => {
                Engine::download_file_with_hooks(fs, remote, local, opts, id, None, cancel, hooks)
                    .await
            }
            (TransferDirection::Download, true) => {
                Engine::move_file_remote_to_local_with_hooks(
                    fs, remote, local, opts, id, None, cancel, hooks,
                )
                .await
            }
        }
    }

    async fn transfer_dir(
        fs: Arc<dyn RemoteFileSystem>,
        direction: TransferDirection,
        moves: bool,
        local: &Path,
        remote: &str,
        opts: &TransferOptions,
        hooks: TransferHooks,
    ) -> CoreResult<TransferSummary> {
        type Engine = TransferEngine;
        let cancel = CancellationToken::new();
        match (direction, moves) {
            (TransferDirection::Upload, false) => {
                Engine::upload_dir_recursive_with_hooks(fs, local, remote, opts, None, cancel, hooks)
                    .await
            }
            (TransferDirection::Upload, true) => {
                Engine::move_dir_local_to_remote_with_hooks(
                    fs, local, remote, opts, None, cancel, hooks,
                )
                .await
            }
            (TransferDirection::Download, false) => {
                Engine::download_dir_recursive_with_hooks(
                    fs, remote, local, opts, None, cancel, hooks,
                )
                .await
            }
            (TransferDirection::Download, true) => {
                Engine::move_dir_remote_to_local_with_hooks(
                    fs, remote, local, opts, None, cancel, hooks,
                )
                .await
            }
        }
    }

    const BOTH_WAYS: [TransferDirection; 2] =
        [TransferDirection::Upload, TransferDirection::Download];

    #[tokio::test]
    async fn chosen_files_have_to_pass_the_filters() {
        for (name, mask, exclude_hidden, passes) in [
            (".env", "*.php", false, false),
            ("a.txt", "*.php", false, false),
            ("a.php", "*.php", false, true),
            ("a.txt", "|*.txt", false, false),
            ("a.txt", "*.txt>1K", false, false),
            ("a.txt", "*.txt<1K", false, true),
            (".env", "", true, false),
            ("a.txt", "", true, true),
        ] {
            let opts = TransferOptions {
                mask: FileMask::parse(mask),
                exclude_hidden,
                ..Default::default()
            };
            for direction in BOTH_WAYS {
                for filters_source in [true, false] {
                    let dir = tempfile::tempdir().unwrap();
                    let (local, fs) = (dir.path().join(name), MemFs::new());
                    let remote = format!("/{name}");
                    match direction {
                        TransferDirection::Upload => std::fs::write(&local, name).unwrap(),
                        TransferDirection::Download => fs.file(&remote, name.as_bytes()),
                    }
                    let hooks = TransferHooks {
                        filters_source,
                        ..Default::default()
                    };
                    let outcome =
                        transfer_one(&fs, direction, true, &local, &remote, &opts, hooks).await;
                    let case = format!("{name} {mask} {direction:?} {filters_source}");
                    let moved = passes || !filters_source;
                    let is_skipped = outcome.unwrap() == FileTransferOutcome::Skipped;
                    assert_eq!(is_skipped, !moved, "{case}");
                    let is_uploaded = moved == (direction == TransferDirection::Upload);
                    assert_eq!(fs.exists(&remote), is_uploaded, "{case}");
                    assert_eq!(local.exists(), !is_uploaded, "{case}");
                }
            }
        }

        // By the full path, and in a session with this computer.
        let fs = MemFs::new();
        fs.dir("/srv");
        fs.file("/srv/a.txt", b"a");
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("b.log"), b"b").unwrap();
        let here = LocalFileSystem::new(dir.path());
        let log = dir.path().join("b.log").to_string_lossy().into_owned();
        let cases: [(&dyn RemoteFileSystem, &str, &str, bool); 5] = [
            (&fs, "/srv/a.txt", "/srv/*.txt", true),
            (&fs, "/srv/a.txt", "/var/*.txt", false),
            (&fs, "/srv/a.txt", "|/srv/*.txt", false),
            (&here, &log, "*.txt", false),
            (&here, &log, "b.log", true),
        ];
        for (number, (fs, remote, mask, passes)) in cases.into_iter().enumerate() {
            let opts = TransferOptions {
                mask: FileMask::parse(mask),
                ..Default::default()
            };
            let hooks = TransferHooks {
                filters_source: true,
                ..Default::default()
            };
            let (down, target) = (TransferDirection::Download, dir.path().join("target"));
            transfer_one(fs, down, false, &target, remote, &opts, hooks).await.unwrap();
            assert_eq!(target.exists(), passes, "case {number}");
            let _ = std::fs::remove_file(&target);
        }

        // Nothing is transferred by a mask that means nothing.
        let opts = TransferOptions {
            mask: FileMask::parse("a|b|c"),
            ..Default::default()
        };
        let local = dir.path().join("b.log");
        for direction in BOTH_WAYS {
            let hooks = TransferHooks {
                filters_source: true,
                ..Default::default()
            };
            let result =
                transfer_one(&fs, direction, false, &local, "/srv/a.txt", &opts, hooks).await;
            assert!(matches!(result, Err(CoreError::InvalidConfig(_))), "{result:?}");
        }
        assert_eq!(fs.data("/srv/a.txt").unwrap(), b"a");
        assert_eq!(std::fs::read(&local).unwrap(), b"b");
    }

    #[tokio::test]
    async fn chosen_directories_have_to_pass_the_filters() {
        for (name, mask, exclude_hidden, passes) in [
            ("node_modules", "|node_modules/", false, false),
            ("site", "|node_modules/", false, true),
            ("site", "public/", false, false),
            (".git", "", true, false),
            // Only files are concerned, by their paths in the directory.
            ("site", "x.php", false, true),
        ] {
            let opts = TransferOptions {
                mask: FileMask::parse(mask),
                exclude_hidden,
                ..Default::default()
            };
            for direction in BOTH_WAYS {
                let dir = tempfile::tempdir().unwrap();
                let (local, fs) = (dir.path().join(name), Arc::new(MemFs::new()));
                let remote = format!("/{name}");
                match direction {
                    TransferDirection::Upload => {
                        std::fs::create_dir(&local).unwrap();
                        std::fs::write(local.join("x.php"), b"x").unwrap();
                    }
                    TransferDirection::Download => {
                        fs.dir(&remote);
                        fs.file(&format!("{remote}/x.php"), b"x");
                    }
                }
                let hooks = TransferHooks {
                    filters_source: true,
                    ..Default::default()
                };
                let summary =
                    transfer_dir(fs.clone(), direction, true, &local, &remote, &opts, hooks).await;
                let summary = summary.unwrap();
                let case = format!("{name} {mask} {direction:?}");
                let counts = (summary.files_transferred, summary.skipped);
                assert_eq!(counts, if passes { (1, 0) } else { (0, 1) }, "{case}");
                let is_uploaded = passes == (direction == TransferDirection::Upload);
                assert_eq!(fs.exists(&remote), is_uploaded, "{case}");
                assert_eq!(local.exists(), !is_uploaded, "{case}");
            }
        }
    }

    async fn cancel_when<T>(
        is_halfway: impl Fn() -> bool,
        cancel: &CancellationToken,
        transfer: impl Future<Output = T>,
    ) -> T {
        let cancelling = async {
            while !is_halfway() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            cancel.cancel();
        };
        let both = async { tokio::join!(transfer, cancelling).0 };
        tokio::time::timeout(Duration::from_secs(20), both).await.unwrap()
    }

    #[tokio::test]
    async fn cancelled_transfer_goes_on_unless_the_source_has_changed() {
        let opts = TransferOptions::default();
        let content = pattern(400_000, 1);
        let mut changed = content.clone();
        changed[70_000] ^= 1;
        let no_records = || std::fs::read_dir(ResumeRecord::dir()).unwrap().next().is_none();
        for has_changed in [false, true] {
            let expected = if has_changed { &changed } else { &content };
            let dir = tempfile::tempdir().unwrap();
            let local = dir.path().join("big.bin");
            std::fs::write(&local, &content).unwrap();
            set_mtime(&local, 1_700_000_000);
            let mut fs = HookedFs::without_hooks();
            fs.stalls_after = Some(150_000);
            let (cancel, hooks) = (CancellationToken::new(), TransferHooks::default());
            let upload = TransferEngine::upload_file_with_hooks(
                &fs, &local, "/big.bin", &opts, Uuid::new_v4(), None, cancel.clone(), hooks,
            );
            let is_halfway = || fs.fs.data(PART).is_some_and(|data| data.len() == 150_000);
            let result = cancel_when(is_halfway, &cancel, upload).await;
            assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
            assert!(is_halfway() && !fs.fs.exists("/big.bin"));
            if has_changed {
                std::fs::write(&local, &changed).unwrap();
                set_mtime(&local, 1_700_000_100);
            }
            fs.stalls_after = None;
            fs.fs.take_writes();
            let up = TransferDirection::Upload;
            let hooks = TransferHooks::default();
            let outcome = transfer_one(&fs, up, false, &local, "/big.bin", &opts, hooks).await;
            let offset = if has_changed { 0 } else { 150_000 };
            assert_eq!(outcome.unwrap(), FileTransferOutcome::Transferred(400_000 - offset));
            assert_eq!(fs.fs.take_writes(), [(PART.to_string(), offset)]);
            assert!(fs.fs.data("/big.bin").as_ref() == Some(expected));
            assert!(!fs.fs.exists(PART) && no_records());

            let (local, part) = (dir.path().join("b"), dir.path().join("b.filepart"));
            fs.fs.file("/b", &content);
            fs.stalls_after = Some(150_000);
            let (cancel, hooks) = (CancellationToken::new(), TransferHooks::default());
            let download = TransferEngine::download_file_with_hooks(
                &fs, "/b", &local, &opts, Uuid::new_v4(), None, cancel.clone(), hooks,
            );
            let is_halfway = || std::fs::metadata(&part).is_ok_and(|part| part.len() >= 100_000);
            let result = cancel_when(is_halfway, &cancel, download).await;
            assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
            assert!(is_halfway() && !local.exists());
            if has_changed {
                fs.fs.file("/b", &changed);
                fs.fs.touch("/b", UNIX_EPOCH + Duration::from_secs(1_700_000_100));
            }
            fs.stalls_after = None;
            let down = TransferDirection::Download;
            let hooks = TransferHooks::default();
            let outcome = transfer_one(&fs, down, false, &local, "/b", &opts, hooks).await;
            assert_eq!(outcome.unwrap().bytes() == 400_000, has_changed);
            assert!(std::fs::read(&local).unwrap() == *expected);
            assert!(!part.exists() && no_records());
        }
    }

    #[tokio::test]
    async fn cancelled_direct_transfer_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (src, dst) = (dir.path().join("src"), dir.path().join("dst"));
        std::fs::write(&src, pattern(400_000, 1)).unwrap();
        let opts = TransferOptions {
            resume: ResumeSupport::Off,
            ..Default::default()
        };
        let mut fs = HookedFs::without_hooks();
        fs.fs.file("/src", &pattern(400_000, 1));
        fs.stalls_after = Some(150_000);
        let (cancel, hooks) = (CancellationToken::new(), TransferHooks::default());
        let upload = TransferEngine::upload_file_with_hooks(
            &fs, &src, "/dst", &opts, Uuid::new_v4(), None, cancel.clone(), hooks,
        );
        let is_halfway = || fs.fs.data("/dst").is_some_and(|data| data.len() == 150_000);
        let result = cancel_when(is_halfway, &cancel, upload).await;
        assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
        assert!(!fs.fs.exists("/dst"));

        let (cancel, hooks) = (CancellationToken::new(), TransferHooks::default());
        let download = TransferEngine::download_file_with_hooks(
            &fs, "/src", &dst, &opts, Uuid::new_v4(), None, cancel.clone(), hooks,
        );
        let is_halfway = || std::fs::metadata(&dst).is_ok_and(|dst| dst.len() >= 100_000);
        let result = cancel_when(is_halfway, &cancel, download).await;
        assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
        assert!(!dst.exists());
    }

    #[tokio::test]
    async fn file_is_never_transferred_onto_itself() {
        for size in [10, 200_000] {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("a.txt");
            let content = pattern(size, 1);
            std::fs::write(&file, &content).unwrap();
            let fs = LocalFileSystem::new(dir.path());
            let shown = |path: &Path| path.to_string_lossy().into_owned();
            let mut names = vec!["a.txt".to_string(), shown(&file)];
            names.push(shown(&std::fs::canonicalize(&file).unwrap()));
            if cfg!(windows) {
                names.push(shown(&dir.path().join("A.TXT")));
            }
            let run = |direction, moves, name: String, overwrite| {
                let (fs, file) = (&fs, &file);
                async move {
                    let opts = TransferOptions {
                        overwrite,
                        ..Default::default()
                    };
                    let hooks = TransferHooks {
                        overwrite_prompt: Some(Arc::new(|query| panic!("{query:?}"))),
                        ..Default::default()
                    };
                    transfer_one(fs, direction, moves, file, &name, &opts, hooks).await
                }
            };
            for direction in BOTH_WAYS {
                for name in &names {
                    for moves in [false, true] {
                        for overwrite in [
                            OverwritePolicy::Overwrite,
                            OverwritePolicy::Ask,
                            OverwritePolicy::NewerOnly,
                            OverwritePolicy::Resume,
                        ] {
                            let result = run(direction, moves, name.clone(), overwrite).await;
                            assert!(matches!(result, Err(CoreError::InvalidPath(_))), "{result:?}");
                        }
                        let result = run(direction, moves, name.clone(), OverwritePolicy::Skip);
                        assert_eq!(result.await.unwrap(), FileTransferOutcome::Skipped);
                    }
                    let result = run(direction, true, name.clone(), OverwritePolicy::Rename).await;
                    assert!(matches!(result, Err(CoreError::InvalidPath(_))), "{result:?}");
                    assert!(std::fs::read(&file).unwrap() == content);
                    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
                }

                run(direction, false, "a.txt".into(), OverwritePolicy::Rename).await.unwrap();
                let copy = dir.path().join("a (1).txt");
                assert!(std::fs::read(&copy).unwrap() == content);
                assert!(std::fs::read(&file).unwrap() == content);
                std::fs::remove_file(copy).unwrap();
            }
        }

        // The temporary file of the target would be the source.
        let dir = tempfile::tempdir().unwrap();
        let (part, whole) = (dir.path().join("a.filepart"), dir.path().join("a"));
        std::fs::write(&part, pattern(200_000, 1)).unwrap();
        let fs = LocalFileSystem::new(dir.path());
        let opts = TransferOptions::default();
        for (direction, local, remote) in [
            (TransferDirection::Upload, &part, "a"),
            (TransferDirection::Download, &whole, "a.filepart"),
        ] {
            let hooks = TransferHooks::default();
            transfer_one(&fs, direction, false, local, remote, &opts, hooks).await.unwrap();
            assert!(std::fs::read(&whole).unwrap() == pattern(200_000, 1));
            assert!(std::fs::read(&part).unwrap() == pattern(200_000, 1));
            std::fs::remove_file(&whole).unwrap();
        }
    }

    #[tokio::test]
    async fn directory_is_not_transferred_into_itself() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("a.txt"), b"content").unwrap();
        link_dir(&src, &dir.path().join("link"));
        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(dir.path()));
        let opts = TransferOptions::default();
        let run = |direction, moves, target: &str| {
            let (fs, opts, target) = (Arc::clone(&fs), &opts, dir.path().join(target));
            let (local, remote) = match direction {
                TransferDirection::Upload => (src.clone(), target),
                TransferDirection::Download => (target, src.clone()),
            };
            async move {
                let (remote, hooks) = (remote.to_string_lossy(), TransferHooks::default());
                let transfer = transfer_dir(fs, direction, moves, &local, &remote, opts, hooks);
                tokio::time::timeout(Duration::from_secs(20), transfer).await.expect("it ends")
            }
        };
        for direction in BOTH_WAYS {
            for target in ["src", "src/new", "src/sub/src", "link", "link/new"] {
                for moves in [false, true] {
                    let result = run(direction, moves, target).await;
                    assert!(matches!(result, Err(CoreError::InvalidPath(_))), "{target} {result:?}");
                }
            }
            assert_eq!(std::fs::read(src.join("a.txt")).unwrap(), b"content");
            assert_eq!(std::fs::read_dir(&src).unwrap().count(), 2);
            assert_eq!(std::fs::read_dir(src.join("sub")).unwrap().count(), 0);

            // Only its name begins in the same way.
            assert_eq!(run(direction, false, "src2").await.unwrap().files_transferred, 1);
            assert_eq!(std::fs::read(dir.path().join("src2/a.txt")).unwrap(), b"content");
            std::fs::remove_dir_all(dir.path().join("src2")).unwrap();
        }
    }

    /// Server whose connection is lost the first `times` that it gets one of the operations for a
    /// path.
    fn losing(operations: &'static [&'static str], times: usize) -> HookedFs {
        let calls: std::sync::Mutex<HashMap<String, usize>> = Default::default();
        HookedFs::new(move |operation, path| {
            let mut calls = calls.lock().unwrap();
            let count = calls.entry(format!("{operation} {path}")).or_default();
            *count += 1;
            let is_lost = operations.contains(&operation) && *count <= times;
            Box::pin(std::future::ready(if is_lost {
                Err(CoreError::ConnectionLost("simulated drop".into()))
            } else {
                Ok(())
            }))
        })
    }

    #[tokio::test]
    async fn lost_connection_before_the_first_byte_is_waited_for() {
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Ask,
            ..Default::default()
        };
        for direction in BOTH_WAYS {
            let dir = tempfile::tempdir().unwrap();
            let local = dir.path().join("dir");
            std::fs::create_dir(&local).unwrap();
            let mut fs = losing(&["stat", "mkdir", "list_dir", "remove_file", "remove_dir"], 2);
            fs.fs.repeat_policy = RepeatPolicy::Times(2);
            let is_upload = direction == TransferDirection::Upload;
            if is_upload {
                std::fs::create_dir(local.join("sub")).unwrap();
                std::fs::write(local.join("a.txt"), b"new").unwrap();
                std::fs::write(local.join("sub/b.txt"), b"new").unwrap();
                fs.fs.dir("/dir");
                fs.fs.file("/dir/a.txt", b"old");
            } else {
                for path in ["/dir", "/dir/sub"] {
                    fs.fs.dir(path);
                }
                fs.fs.file("/dir/a.txt", b"new");
                fs.fs.file("/b.txt", b"new");
                fs.fs.link("/dir/sub/b.txt", "/b.txt");
                std::fs::write(local.join("a.txt"), b"old").unwrap();
            }
            let fs = Arc::new(fs);
            let (hooks, asked) = asks_once(OverwriteChoice::Overwrite);
            let (tx, mut rx) = mpsc::unbounded_channel();
            let cancel = CancellationToken::new();
            let summary = if is_upload {
                TransferEngine::move_dir_local_to_remote_with_hooks(
                    fs.clone(), &local, "/dir", &opts, Some(&tx), cancel, hooks,
                )
                .await
            } else {
                TransferEngine::move_dir_remote_to_local_with_hooks(
                    fs.clone(), "/dir", &local, &opts, Some(&tx), cancel, hooks,
                )
                .await
            };
            assert_eq!(summary.unwrap().files_transferred, 2);
            assert_eq!(asked.lock().unwrap().len(), 1);
            if is_upload {
                assert_eq!(fs.fs.data("/dir/a.txt").unwrap(), b"new");
                assert_eq!(fs.fs.data("/dir/sub/b.txt").unwrap(), b"new");
                assert!(!local.exists());
            } else {
                assert_eq!(std::fs::read(local.join("a.txt")).unwrap(), b"new");
                assert_eq!(std::fs::read(local.join("sub/b.txt")).unwrap(), b"new");
                assert!(!fs.fs.exists("/dir") && fs.fs.exists("/b.txt"));
            }
            drop(tx);
            let mut waiting = HashMap::new();
            let mut losses = (0, 0);
            while let Some(progress) = rx.recv().await {
                if progress.reconnecting.is_some() {
                    losses.0 += usize::from(progress.item_id.is_nil());
                    losses.1 += usize::from(!progress.item_id.is_nil());
                }
                waiting.insert(progress.item_id, progress.reconnecting);
            }
            assert!(losses.0 >= 4 && losses.1 >= 4, "{losses:?}");
            assert!(waiting.values().all(Option::is_none), "{waiting:?}");
        }
    }

    #[tokio::test]
    async fn only_a_lost_connection_is_waited_for_and_until_it_is_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("a");
        std::fs::write(&local, b"content").unwrap();
        let opts = TransferOptions::default();
        for direction in BOTH_WAYS {
            let mut fs = losing(&["stat"], usize::MAX);
            fs.fs.repeat_policy = RepeatPolicy::Within(Duration::from_secs(3600));
            let hooks = TransferHooks::default();
            let (result, _) =
                run_file(&fs, direction, &local, "/a", &opts, hooks, |cancel| cancel.cancel())
                    .await;
            assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");

            let mut fs = HookedFs::failing("stat", "/a", CoreError::AuthFailed);
            fs.fs.repeat_policy = RepeatPolicy::Times(5);
            let hooks = TransferHooks::default();
            let (result, _) =
                run_file(&fs, direction, &local, "/a", &opts, hooks, |_| panic!()).await;
            assert!(matches!(result, Err(CoreError::AuthFailed(_))), "{result:?}");
        }

        // The time that the session has spent on it counts.
        let mut fs = MemFs::new();
        fs.repeat_policy = RepeatPolicy::Within(Duration::from_millis(40));
        let (cancel, calls) = (CancellationToken::new(), AtomicU64::new(0));
        let late = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(60)).await;
            CoreResult::<()>::Err(CoreError::ConnectionLost("simulated drop".into()))
        };
        let result = insist(&fs, &cancel, |_| panic!(), late).await;
        assert!(matches!(result, Err(CoreError::ConnectionLost(_))), "{result:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // It is known that a command was done, though it was cancelled meanwhile.
        let command = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            cancel.cancel();
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok(())
        };
        insist(&fs, &cancel, |_| panic!(), command).await.unwrap();
        let result = insist(&fs, &cancel, |_| panic!(), command).await;
        assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn private_file_is_closed_before_its_content() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a");
        std::fs::write(&src, b"secret").unwrap();
        let up = TransferDirection::Upload;
        for (protocol, resume, mode, is_closed) in [
            (Protocol::Sftp, ResumeSupport::On, 0o600, true),
            (Protocol::Sftp, ResumeSupport::Off, 0o400, true),
            (Protocol::Sftp, ResumeSupport::On, 0o644, false),
            // Another command would wait for the end of the upload, which waits for it.
            (Protocol::Ftp, ResumeSupport::Off, 0o600, false),
        ] {
            let done: Arc<std::sync::Mutex<Vec<&str>>> = Arc::default();
            let list = Arc::clone(&done);
            let mut fs = HookedFs::new(move |operation, _| {
                list.lock().unwrap().push(operation);
                Box::pin(std::future::ready(Ok(())))
            });
            fs.fs.protocol = protocol;
            let opts = TransferOptions {
                resume,
                upload_chmod: Some(mode),
                ..Default::default()
            };
            let hooks = TransferHooks::default();
            transfer_one(&fs, up, false, &src, "/a", &opts, hooks).await.unwrap();
            assert_eq!(fs.fs.data("/a").unwrap(), b"secret");
            assert_eq!(fs.fs.mode("/a"), mode);
            let done = done.lock().unwrap();
            let opened = done.iter().position(|operation| *operation == "open_write").unwrap();
            assert_eq!(done[opened + 1] == "chmod", is_closed, "{protocol:?} {mode:o} {done:?}");
        }
    }

    #[tokio::test]
    async fn refused_permissions_of_an_upload_are_an_error_only_if_they_were_asked_for() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a");
        let up = TransferDirection::Upload;
        let asked = TransferOptions {
            upload_chmod: Some(0o600),
            ..Default::default()
        };
        let ignored = TransferOptions {
            ignore_permission_errors: true,
            ..asked.clone()
        };
        let preserved = TransferOptions {
            preserve_permissions: true,
            ..Default::default()
        };
        for (opts, can_chmod, is_error) in [
            (&asked, true, true),
            (&asked, false, false),
            (&ignored, true, false),
            (&preserved, true, false),
        ] {
            std::fs::write(&src, b"content").unwrap();
            let mut fs = HookedFs::failing("chmod", "/a", CoreError::PermissionDenied);
            if !can_chmod {
                fs.fs.capabilities.remove(FsCapabilities::CHMOD);
            }
            let hooks = TransferHooks::default();
            let result = transfer_one(&fs, up, true, &src, "/a", opts, hooks).await;
            assert_eq!(fs.fs.data("/a").unwrap(), b"content");
            assert_eq!(src.exists(), is_error);
            if is_error {
                let error = result.unwrap_err();
                assert!(!error.ends_transfer());
                let CoreError::PermissionsNotSet { path, mode, reason } = error else {
                    panic!("{error:?}");
                };
                assert_eq!((path.as_str(), mode), ("/a", 0o600));
                assert!(reason.contains("simulated"), "{reason}");
            } else {
                assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(7));
            }
        }
    }

    fn reported(reports: &mut mpsc::UnboundedReceiver<ItemReport>) -> Vec<String> {
        let mut lines = Vec::new();
        while let Ok(report) = reports.try_recv() {
            let result = report.result.map_err(|_| "failed");
            lines.push(format!("{:?} {} {:?} {result:?}", report.action, report.path, report.target));
        }
        lines
    }

    #[tokio::test]
    async fn every_file_of_a_directory_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        for name in ["A.TXT", "b.txt", "c.log", "sub/d.txt"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        let (fs, _) = refusing(&[("open_write", "/dst/b.txt")]);
        let fs = Arc::new(fs);
        let opts = TransferOptions {
            mask: FileMask::parse("|*.log"),
            filename_case: FilenameCaseMode::Lower,
            ..Default::default()
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (hooks, _) = going_on();
        let hooks = TransferHooks {
            report: Some(tx.clone()),
            ..hooks
        };
        let up = TransferDirection::Upload;
        let run = || transfer_dir(fs.clone(), up, false, dir.path(), "/dst", &opts, hooks.clone());
        assert_eq!(failures(run().await, 2).len(), 1);
        let upload = |name: &str, target: &str, result: &str| {
            let path = dir.path().join(Path::new(name)).to_string_lossy().into_owned();
            format!("Upload {path} Some({target:?}) {result}")
        };
        let sub = Path::new("sub").join("d.txt").to_string_lossy().into_owned();
        let files = [
            upload("A.TXT", "/dst/a.txt", "Ok(5)"),
            upload("b.txt", "/dst/b.txt", "Err(\"failed\")"),
            upload(&sub, "/dst/sub/d.txt", "Ok(9)"),
        ];
        let mut lines = reported(&mut rx);
        assert_eq!(lines.remove(0), "MkDirRemote /dst None Ok(0)");
        // Files come before directories.
        assert_eq!(lines.remove(2), "MkDirRemote /dst/sub None Ok(0)");
        lines.sort();
        assert_eq!(lines, files);
        // The directories are there already.
        assert_eq!(failures(run().await, 2).len(), 1);
        let mut lines = reported(&mut rx);
        lines.sort();
        assert_eq!(lines, files);

        // The real target is told, and nothing about a file that was skipped.
        let local = dir.path().join("b.txt");
        fs.fs.file("/b.txt", b"theirs");
        for (overwrite, target) in [
            (OverwritePolicy::Rename, Some(dir.path().join("b (1).txt"))),
            (OverwritePolicy::Skip, None),
        ] {
            let opts = TransferOptions {
                overwrite,
                ..Default::default()
            };
            let hooks = TransferHooks {
                report: Some(tx.clone()),
                ..Default::default()
            };
            let down = TransferDirection::Download;
            transfer_one(fs.as_ref(), down, true, &local, "/b.txt", &opts, hooks).await.unwrap();
            let mut expected = Vec::new();
            if let Some(target) = target {
                let target = target.to_string_lossy();
                expected.push(format!("Download /b.txt Some({target:?}) Ok(6)"));
                expected.push("DeleteRemote /b.txt None Ok(0)".to_string());
            }
            assert_eq!(reported(&mut rx), expected);
            fs.fs.file("/b.txt", b"theirs");
        }
    }

    #[tokio::test]
    async fn only_new_directories_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        std::fs::create_dir_all(source.join("sub")).unwrap();
        std::fs::write(source.join("sub/a.txt"), b"a").unwrap();
        let opts = TransferOptions::default();
        let up = TransferDirection::Upload;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let hooks = TransferHooks {
            report: Some(tx),
            ..Default::default()
        };
        // Creates a directory that exists without an error, as servers do and `MemFs` does not.
        let fs = Arc::new(LocalFileSystem::new(dir.path()));
        for created in [2, 0] {
            let hooks = hooks.clone();
            transfer_dir(fs.clone(), up, false, &source, "target", &opts, hooks).await.unwrap();
            let lines = reported(&mut rx);
            let dirs = lines.iter().filter(|line| line.starts_with("MkDirRemote")).count();
            assert_eq!((dirs, lines.len()), (created, created + 1), "{lines:?}");
        }

        // The server is not asked when nobody listens.
        for (hooks, expected) in [(TransferHooks::default(), 0), (hooks, 2)] {
            let asked = Arc::new(AtomicU64::new(0));
            let count = Arc::clone(&asked);
            let fs = HookedFs::new(move |operation, path| {
                let is_dir = matches!(path, "/target" | "/target/sub");
                count.fetch_add(u64::from(operation == "stat" && is_dir), Ordering::SeqCst);
                Box::pin(std::future::ready(Ok(())))
            });
            transfer_dir(Arc::new(fs), up, false, &source, "/target", &opts, hooks).await.unwrap();
            assert_eq!(asked.load(Ordering::SeqCst), expected);
        }
    }

    #[tokio::test]
    async fn repeated_deletion_spares_what_was_not_transferred() {
        let opts = TransferOptions::default();
        // The connection is lost during the deletion: before it, after it, and when there is a new
        // file of the same name already. The session restores the connection or leaves it to the
        // transfer.
        for case in ["kept", "deleted", "replaced"] {
            for (is_link, has_session) in [(false, false), (false, true), (true, true)] {
                let name = format!("{case} {is_link} {has_session}");
                let mut server = MemFs::new();
                server.repeat_policy = RepeatPolicy::Times(2);
                let server = Arc::new(server);
                server.dir("/dir");
                if is_link {
                    server.file("/real", b"old");
                    server.link("/dir/a", "/real");
                } else {
                    server.file("/dir/a", b"old");
                }
                let removals = Arc::new(AtomicU64::new(0));
                let connect = {
                    let (server, removals) = (Arc::clone(&server), Arc::clone(&removals));
                    move || -> Arc<dyn RemoteFileSystem> {
                        let (disk, removals) = (Arc::clone(&server), Arc::clone(&removals));
                        let mut fs = HookedFs::new(move |operation, _| {
                            let is_lost = operation == "remove_file"
                                && removals.fetch_add(1, Ordering::SeqCst) == 0;
                            let disk = Arc::clone(&disk);
                            Box::pin(async move {
                                if !is_lost {
                                    return Ok(());
                                }
                                if case != "kept" {
                                    disk.remove_file("/dir/a").await?;
                                }
                                if case == "replaced" {
                                    disk.file("/dir/a", b"newer");
                                }
                                Err(CoreError::ConnectionLost("simulated drop".into()))
                            })
                        });
                        fs.fs = server.connection();
                        Arc::new(fs)
                    }
                };
                let fs = if has_session {
                    let factory: crate::reconnect::FsFactory =
                        Arc::new(move || Box::pin(std::future::ready(Ok(connect()))));
                    let session = crate::ReconnectingFileSystem::connect(factory).await.unwrap();
                    Arc::new(session.with_max_retries(2))
                } else {
                    connect()
                };
                let dir = tempfile::tempdir().unwrap();
                let (tx, mut rx) = mpsc::unbounded_channel();
                let hooks = TransferHooks {
                    report: Some(tx),
                    ..Default::default()
                };
                let down = TransferDirection::Download;
                let result = transfer_dir(fs, down, true, dir.path(), "/dir", &opts, hooks).await;
                assert_eq!(std::fs::read(dir.path().join("a")).unwrap(), b"old", "{name}");
                let mut lines = reported(&mut rx);
                assert!(lines.remove(0).starts_with("Download "), "{name}");
                if case == "replaced" {
                    let error = result.unwrap_err().to_string();
                    assert!(error.contains("has changed"), "{name}: {error}");
                    assert_eq!(server.data("/dir/a").unwrap(), b"newer", "{name}");
                    assert_eq!(lines, ["DeleteRemote /dir/a None Err(\"failed\")"], "{name}");
                } else {
                    result.unwrap();
                    assert!(!server.exists("/dir"), "{name}");
                    let deleted =
                        ["DeleteRemote /dir/a None Ok(0)", "DeleteRemote /dir None Ok(0)"];
                    assert_eq!(lines, deleted, "{name}");
                }
                let expected = if case == "kept" { 2 } else { 1 };
                assert_eq!(removals.load(Ordering::SeqCst), expected, "{name}");
                assert_eq!(server.exists("/real"), is_link, "{name}");
            }
        }
    }

    #[tokio::test]
    async fn error_that_ends_a_directory_names_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("b.txt");
        std::fs::write(&file, b"b").unwrap();
        let opts = TransferOptions::default();
        let up = TransferDirection::Upload;
        let (fs, _) = refusing(&[("open_write", "/dst/b.txt")]);
        let hooks = TransferHooks::default();
        let result = transfer_dir(Arc::new(fs), up, false, dir.path(), "/dst", &opts, hooks).await;
        let error = result.unwrap_err();
        assert!(matches!(&error, CoreError::PermissionDenied(_)), "{error:?}");
        let text = error.to_string();
        assert!(text.contains(&*file.to_string_lossy()) && text.contains("simulated"), "{text}");
    }

    #[tokio::test]
    async fn unlimited_choice_overrides_the_limit_of_the_options() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a");
        let (fs, up) = (MemFs::new(), TransferDirection::Upload);
        // It would take 40 seconds.
        std::fs::write(&src, pattern(40_000, 1)).unwrap();
        let limited = |bps| TransferOptions {
            speed_limit_bps: Some(bps),
            ..Default::default()
        };
        let hooks = TransferHooks {
            speed_limit_override: Some(Arc::default()),
            ..Default::default()
        };
        let (result, _) = run_file(&fs, up, &src, "/a", &limited(1000), hooks, |_| {}).await;
        assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(40_000));

        // Without any choice the options hold.
        std::fs::write(&src, pattern(8000, 1)).unwrap();
        let (started, hooks) = (Instant::now(), TransferHooks::default());
        let (result, _) = run_file(&fs, up, &src, "/a", &limited(4000), hooks, |_| {}).await;
        assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(8000));
        assert!(started.elapsed() >= Duration::from_millis(1500), "{:?}", started.elapsed());
    }

    /// Server that calls `change` when the first file is opened there.
    fn changing(change: impl Fn(&MemFs) + Send + Sync + 'static) -> HookedFs {
        let disk: Arc<std::sync::Mutex<Option<MemFs>>> = Arc::default();
        let hook_disk = Arc::clone(&disk);
        let fs = HookedFs::new(move |operation, _| {
            if matches!(operation, "open_read" | "open_write") {
                if let Some(disk) = hook_disk.lock().unwrap().take() {
                    change(&disk);
                }
            }
            Box::pin(std::future::ready(Ok(())))
        });
        *disk.lock().unwrap() = Some(fs.fs.connection());
        fs
    }

    #[tokio::test]
    async fn growing_file_is_sent_as_it_was_at_the_start() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("app.log");
        let content = pattern(50_000, 1);
        let up = TransferDirection::Upload;
        let opts = TransferOptions::default();
        for moves in [false, true] {
            std::fs::write(&log, &content).unwrap();
            let path = log.clone();
            let fs = changing(move |_| {
                let mut log = std::fs::File::options().append(true).open(&path).unwrap();
                log.write_all(b"one more line").unwrap();
            });
            let hooks = TransferHooks::default();
            let result = transfer_one(&fs, up, moves, &log, "/app.log", &opts, hooks).await;
            assert!(fs.fs.data("/app.log").as_ref() == Some(&content));
            if moves {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("has changed"), "{error}");
            } else {
                assert_eq!(result.unwrap(), FileTransferOutcome::Transferred(50_000));
            }
            assert!(std::fs::read(&log).unwrap().ends_with(b"one more line"));
        }
    }

    #[tokio::test]
    async fn moved_file_that_has_changed_is_not_deleted() {
        let opts = TransferOptions::default();
        for direction in BOTH_WAYS {
            for whole_dir in [false, true] {
                let case = format!("{direction:?} {whole_dir}");
                let dir = tempfile::tempdir().unwrap();
                let (local_dir, local) = (dir.path().join("dir"), dir.path().join("dir/a"));
                std::fs::create_dir(&local_dir).unwrap();
                let is_upload = direction == TransferDirection::Upload;
                let later = 1_700_000_100;
                // The size stays the same.
                let fs = if is_upload {
                    std::fs::write(&local, b"old").unwrap();
                    set_mtime(&local, 1_700_000_000);
                    let local = local.clone();
                    changing(move |_| {
                        std::fs::write(&local, b"new").unwrap();
                        set_mtime(&local, later);
                    })
                } else {
                    changing(move |disk| {
                        disk.file("/dir/a", b"new");
                        disk.touch("/dir/a", UNIX_EPOCH + Duration::from_secs(later));
                    })
                };
                fs.fs.dir("/dir");
                if !is_upload {
                    fs.fs.file("/dir/a", b"old");
                }
                let (fs, rest) = (Arc::new(fs), TransferRest::default());
                let hooks = TransferHooks {
                    rest: Some(rest.clone()),
                    ..Default::default()
                };
                let result = if whole_dir {
                    let (fs, hooks) = (fs.clone(), hooks.clone());
                    transfer_dir(fs, direction, true, &local_dir, "/dir", &opts, hooks)
                        .await
                        .map(|_| ())
                } else {
                    let hooks = hooks.clone();
                    transfer_one(fs.as_ref(), direction, true, &local, "/dir/a", &opts, hooks)
                        .await
                        .map(|_| ())
                };
                let error = result.unwrap_err().to_string();
                assert!(error.contains("has changed"), "{case}: {error}");
                let source = |fs: &HookedFs| match direction {
                    TransferDirection::Upload => std::fs::read(&local).ok(),
                    TransferDirection::Download => fs.fs.data("/dir/a"),
                };
                assert_eq!(source(&fs).unwrap(), b"new", "{case}");

                // Trying it again transfers the new version.
                let summary = go_on(&fs, &rest, &hooks).await.unwrap();
                assert_eq!(summary.files_transferred, 1, "{case}");
                assert_eq!(source(&fs), None, "{case}");
                let target = match direction {
                    TransferDirection::Upload => fs.fs.data("/dir/a"),
                    TransferDirection::Download => std::fs::read(&local).ok(),
                };
                assert_eq!(target.unwrap(), b"new", "{case}");
            }
        }
    }

    use super::hooked::in_dir;

    const TRASH: &str = "/trash";

    fn recycling() -> TransferHooks {
        TransferHooks {
            recycle_overwritten: RecycleBin::new(TRASH),
            ..Default::default()
        }
    }

    /// Contents of the recycle bin, sorted.
    async fn recycled(fs: &MemFs) -> Vec<Vec<u8>> {
        let mut contents: Vec<_> =
            in_dir(fs, TRASH).await.into_iter().map(|(_, content)| content).collect();
        contents.sort();
        contents
    }

    async fn upload_recycling(
        fs: &dyn RemoteFileSystem,
        src: &Path,
        remote: &str,
        hooks: TransferHooks,
    ) -> CoreResult<FileTransferOutcome> {
        let opts = TransferOptions::default();
        run_file(fs, TransferDirection::Upload, src, remote, &opts, hooks, |_| {}).await.0
    }

    #[tokio::test]
    async fn overwritten_versions_get_to_the_recycle_bin() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.bin");
        // Directly, and by a temporary file.
        for (protocol, size) in
            [(Protocol::Sftp, 5_000), (Protocol::Sftp, 200_000), (Protocol::Ftp, 200_000)]
        {
            let case = format!("{protocol:?} {size}");
            let mut fs = MemFs::new();
            fs.protocol = protocol;
            // Nothing is there yet.
            std::fs::write(&src, pattern(size, 1)).unwrap();
            upload_recycling(&fs, &src, "/a.bin", recycling()).await.unwrap();
            assert!(!fs.exists(TRASH), "{case}");
            fs.set_mode("/a.bin", 0o640);
            for version in [2, 3] {
                std::fs::write(&src, pattern(size, version)).unwrap();
                upload_recycling(&fs, &src, "/a.bin", recycling()).await.unwrap();
                assert!(fs.data("/a.bin").unwrap() == pattern(size, version), "{case}");
                assert_eq!(fs.mode("/a.bin"), 0o640, "{case}");
            }
            let mut expected = vec![pattern(size, 1), pattern(size, 2)];
            expected.sort();
            assert!(recycled(&fs).await == expected, "{case}");
            for (name, _) in in_dir(&fs, TRASH).await {
                assert!(name.starts_with("a-") && name.ends_with(".bin"), "{name}");
                assert_eq!(fs.mode(&format!("{TRASH}/{name}")), 0o640);
            }
            assert!(!fs.exists("/a.bin.filepart"));
        }
    }

    #[tokio::test]
    async fn what_is_not_an_old_version_does_not_get_to_the_recycle_bin() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.txt");
        std::fs::write(&src, b"new content").unwrap();
        let up = TransferDirection::Upload;
        let with = |overwrite| TransferOptions {
            overwrite,
            ..Default::default()
        };
        for (overwrite, target, old, expected) in [
            (OverwritePolicy::Resume, "/a.txt", &b"new"[..], &b"new content"[..]),
            (OverwritePolicy::Skip, "/a.txt", b"old", b"old"),
            (OverwritePolicy::Overwrite, "/trash/a.txt", b"old", b"new content"),
        ] {
            let fs = MemFs::new();
            fs.dir(TRASH);
            fs.file(target, old);
            let opts = with(overwrite);
            run_file(&fs, up, &src, target, &opts, recycling(), |_| {}).await.0.unwrap();
            assert_eq!(fs.data(target).unwrap(), expected);
            let is_inside = usize::from(target.starts_with(TRASH));
            assert_eq!(in_dir(&fs, TRASH).await.len(), is_inside, "{overwrite:?}");
        }

        // The file cannot be uploaded over a directory, which must not be moved because of that.
        let fs = MemFs::new();
        fs.dir("/a.txt");
        fs.file("/a.txt/theirs", b"old");
        let _ = upload_recycling(&fs, &src, "/a.txt", recycling()).await;
        assert!(fs.exists("/a.txt/theirs") && !fs.exists(TRASH));
    }

    #[tokio::test]
    async fn old_version_is_recycled_once_however_often_the_connection_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.bin");
        for (protocol, size) in
            [(Protocol::Sftp, 90_000), (Protocol::Sftp, 400_000), (Protocol::Ftp, 400_000)]
        {
            for lost_answers in 0..=2 {
                let case = format!("{protocol:?} {size} {lost_answers}");
                std::fs::write(&src, pattern(size, 1)).unwrap();
                let mut server = MemFs::new();
                server.protocol = protocol;
                server.file("/a.bin", b"old");
                server.set_mode("/a.bin", 0o640);
                let server = Arc::new(server);
                let (fs, _) = reconnecting(&server).await;
                server.drop_connections(&[size / 3, size / 3], &[]);
                // Those of moving the old version, and of the temporary file.
                server.drop_answers_to_rename(lost_answers);
                upload_recycling(&fs, &src, "/a.bin", recycling()).await.unwrap();
                assert!(server.data("/a.bin").unwrap() == pattern(size, 1), "{case}");
                assert_eq!(server.mode("/a.bin"), 0o640, "{case}");
                assert_eq!(recycled(&server).await, [b"old"], "{case}");
                assert!(!server.exists("/a.bin.filepart"), "{case}");
            }
        }
    }

    #[tokio::test]
    async fn old_version_comes_back_when_the_new_one_cannot_take_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.bin");
        let refusals = [
            // The new file cannot be created, and the temporary one cannot be renamed.
            (5_000, "open_write", "/a.bin"),
            (200_000, "rename", "/a.bin.filepart"),
        ];
        for (size, operation, path) in refusals {
            std::fs::write(&src, pattern(size, 1)).unwrap();
            let fs = HookedFs::failing(operation, path, CoreError::PermissionDenied);
            fs.fs.file("/a.bin", b"old");
            fs.fs.set_mode("/a.bin", 0o640);
            let result = upload_recycling(&fs, &src, "/a.bin", recycling()).await;
            assert!(matches!(result, Err(CoreError::PermissionDenied(_))), "{result:?}");
            assert_eq!(fs.fs.data("/a.bin").unwrap(), b"old");
            assert_eq!(fs.fs.mode("/a.bin"), 0o640);
            assert!(recycled(&fs.fs).await.is_empty());
            assert!(!was_left_incomplete(&fs, TransferDirection::Upload, &src, "/a.bin"));

            // The next one succeeds.
            upload_recycling(&fs.fs, &src, "/a.bin", recycling()).await.unwrap();
            assert!(fs.fs.data("/a.bin").unwrap() == pattern(size, 1));
            assert_eq!(recycled(&fs.fs).await, [b"old"]);
        }

        // The server refuses in the middle, so that the incomplete file is deleted.
        std::fs::write(&src, pattern(50_000, 1)).unwrap();
        let fs = MemFs::new();
        fs.file("/a.bin", b"old");
        fs.refuse_writes_after(20_000, std::io::ErrorKind::Other);
        assert!(upload_recycling(&fs, &src, "/a.bin", recycling()).await.is_err());
        assert_eq!(fs.data("/a.bin").unwrap(), b"old");
        assert!(recycled(&fs).await.is_empty());

        // FTP keeps what has arrived, so the error tells where the old version is.
        let mut fs = MemFs::new();
        fs.protocol = Protocol::Ftp;
        fs.file("/a.bin", b"old");
        fs.refuse_writes_after(20_000, std::io::ErrorKind::Other);
        let error = upload_recycling(&fs, &src, "/a.bin", recycling()).await.unwrap_err();
        let (name, old) = in_dir(&fs, TRASH).await.pop().unwrap();
        assert_eq!(old, b"old");
        assert!(error.to_string().contains(&format!("'{TRASH}/{name}'")), "{error}");
    }

    #[tokio::test]
    async fn file_whose_old_version_cannot_be_recycled_is_not_overwritten() {
        type Refusal = fn(String) -> CoreError;
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.bin");
        let errors: [Refusal; 4] = [
            CoreError::PermissionDenied,
            CoreError::ConnectionLost,
            CoreError::NotFound,
            |text| std::io::Error::other(text).into(),
        ];
        for size in [5_000, 200_000] {
            std::fs::write(&src, pattern(size, 1)).unwrap();
            for error in errors {
                for (operation, path) in [("rename", "/a.bin"), ("mkdir", TRASH), ("lstat", "/a.bin")] {
                    let fs = HookedFs::failing(operation, path, error);
                    fs.fs.file("/a.bin", b"old");
                    let result = upload_recycling(&fs, &src, "/a.bin", recycling()).await;
                    if (operation, matches!(error("".into()), CoreError::NotFound(_))) == ("lstat", true) {
                        // Then there is nothing to be recycled.
                        continue;
                    }
                    assert!(result.is_err(), "{operation} {size}");
                    assert_eq!(fs.fs.data("/a.bin").unwrap(), b"old", "{operation} {size}");
                    let writes = fs.fs.take_writes();
                    assert!(writes.iter().all(|(path, _)| path != "/a.bin"), "{writes:?}");
                    // Trying it again is all right.
                    upload_recycling(&fs.fs, &src, "/a.bin", recycling()).await.unwrap();
                    assert!(fs.fs.data("/a.bin").unwrap() == pattern(size, 1));
                    assert_eq!(recycled(&fs.fs).await, [b"old"]);
                }
            }
        }

        // The server does not even tell whether there is one.
        let mut fs = HookedFs::failing("stat", "/a.bin", CoreError::PermissionDenied);
        fs.fs.protocol = Protocol::Ftp;
        fs.fs.file("/a.bin", b"old");
        assert!(upload_recycling(&fs, &src, "/a.bin", recycling()).await.is_err());
        assert_eq!(fs.fs.data("/a.bin").unwrap(), b"old");
        // The home directory is not known.
        let hooks = TransferHooks {
            recycle_overwritten: RecycleBin::new("trash"),
            ..Default::default()
        };
        assert!(upload_recycling(&fs.fs, &src, "/a.bin", hooks).await.is_err());
        assert_eq!(fs.fs.data("/a.bin").unwrap(), b"old");
        // The source cannot be read.
        assert!(upload_recycling(&fs.fs, dir.path(), "/a.bin", recycling()).await.is_err());
        assert_eq!(fs.fs.data("/a.bin").unwrap(), b"old");
    }

    #[tokio::test]
    async fn file_behind_a_link_is_copied_to_the_recycle_bin() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.bin");
        for (protocol, copies) in
            [(Protocol::Sftp, true), (Protocol::Sftp, false), (Protocol::Ftp, false)]
        {
            let mut fs = HookedFs::without_hooks();
            fs.fs.protocol = protocol;
            fs.copies = copies;
            fs.stat_shows_links = protocol == Protocol::Ftp;
            fs.fs.dir("/real");
            fs.fs.file("/real/a.bin", b"old");
            fs.fs.link("/real/next.bin", "a.bin");
            fs.fs.link("/a.bin", "real/next.bin");
            std::fs::write(&src, pattern(200_000, 1)).unwrap();
            upload_recycling(&fs, &src, "/a.bin", recycling()).await.unwrap();
            assert!(fs.fs.is_link("/a.bin") && fs.fs.is_link("/real/next.bin"));
            assert!(fs.fs.data("/real/a.bin").unwrap() == pattern(200_000, 1));
            assert_eq!(recycled(&fs.fs).await, [b"old"], "{protocol:?} {copies}");
            let name = in_dir(&fs.fs, TRASH).await.pop().unwrap().0;
            assert!(!fs.fs.is_link(&format!("{TRASH}/{name}")));
        }

        // Without the copy, what the link leads to is left alone.
        let fs = HookedFs::failing("open_read", "/real.bin", CoreError::PermissionDenied);
        fs.fs.file("/real.bin", b"old");
        fs.fs.link("/a.bin", "real.bin");
        assert!(upload_recycling(&fs, &src, "/a.bin", recycling()).await.is_err());
        assert_eq!(fs.fs.data("/real.bin").unwrap(), b"old");
        assert!(fs.fs.is_link("/a.bin"));
    }

    async fn upload_edited_recycling(
        fs: &dyn RemoteFileSystem,
        src: &Path,
    ) -> (CoreResult<FileTransferOutcome>, bool) {
        let opts = TransferOptions {
            resume: ResumeSupport::On,
            ..Default::default()
        };
        let flag = Arc::new(AtomicBool::new(false));
        let hooks = TransferHooks {
            guarded_target: Some(Arc::clone(&flag)),
            ..recycling()
        };
        let up = TransferDirection::Upload;
        let (result, _) = run_file(fs, up, src, "/a.txt", &opts, hooks, |_| {}).await;
        (result, flag.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn guarded_target_is_recycled_without_losing_its_owner() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.txt");
        std::fs::write(&src, b"new content").unwrap();
        let owners: &[(&str, Account)] = &[("/a.txt", Some(("www", "www")))];
        for chown in [Chown::Works, Chown::Refused, Chown::Ignored] {
            for protocol in [Protocol::Sftp, Protocol::Ftp] {
                let mut inner = HookedFs::without_hooks();
                inner.fs.protocol = protocol;
                let fs = OwnedFs::new(inner, owners, chown);
                let mem = &fs.inner.fs;
                mem.file("/a.txt", b"old");
                mem.set_mode("/a.txt", 0o640);
                let (result, damaged) = upload_edited_recycling(&fs, &src).await;
                result.unwrap();
                assert!(!damaged && !mem.exists(EDITED_PART));
                assert_eq!(mem.data("/a.txt").unwrap(), b"new content");
                assert_eq!(mem.mode("/a.txt"), 0o640);
                let owner = fs.lstat("/a.txt").await.unwrap().owner;
                assert_eq!(owner.as_deref(), Some("www"), "{protocol:?}");
                assert_eq!(recycled(mem).await, [b"old"], "{protocol:?}");
            }
        }

        // The file itself cannot be moved, but it can be written.
        let fs = HookedFs::failing("rename", "/a.txt", CoreError::PermissionDenied);
        fs.fs.file("/a.txt", b"old");
        let (result, damaged) = upload_edited_recycling(&fs, &src).await;
        result.unwrap();
        assert!(!damaged && !fs.fs.exists(EDITED_PART));
        assert_eq!(fs.fs.data("/a.txt").unwrap(), b"new content");
        assert_eq!(recycled(&fs.fs).await, [b"old"]);
    }

    #[tokio::test]
    async fn guarded_target_survives_what_fails_while_it_is_recycled() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.txt");
        std::fs::write(&src, b"new content").unwrap();
        // The temporary file cannot get its name, so the old version comes back, is copied and
        // written directly.
        let fs = HookedFs::failing("rename", EDITED_PART, CoreError::PermissionDenied);
        fs.fs.file("/a.txt", b"old");
        let (result, damaged) = upload_edited_recycling(&fs, &src).await;
        result.unwrap();
        assert!(!damaged && !fs.fs.exists(EDITED_PART));
        assert_eq!(fs.fs.data("/a.txt").unwrap(), b"new content");
        assert_eq!(recycled(&fs.fs).await, [b"old"]);

        // It cannot come back either.
        let fs = HookedFs::new(|operation, path| {
            let is_refused = operation == "rename" && path != "/a.txt";
            Box::pin(std::future::ready(match is_refused {
                true => Err(CoreError::PermissionDenied("simulated".into())),
                false => Ok(()),
            }))
        });
        fs.fs.file("/a.txt", b"old");
        let (result, damaged) = upload_edited_recycling(&fs, &src).await;
        let error = result.unwrap_err().to_string();
        let (name, old) = in_dir(&fs.fs, TRASH).await.pop().unwrap();
        assert_eq!(old, b"old");
        assert!(error.contains(&name) && error.contains("'/a.txt.filepart'"), "{error}");
        assert!(damaged);
        assert_eq!(fs.fs.data(EDITED_PART).unwrap(), b"new content");

        // Nothing can be put into the bin.
        let fs = HookedFs::failing("mkdir", TRASH, CoreError::PermissionDenied);
        fs.fs.file("/a.txt", b"old");
        let (result, damaged) = upload_edited_recycling(&fs, &src).await;
        assert!(result.is_err() && !damaged);
        assert_eq!(fs.fs.data("/a.txt").unwrap(), b"old");
    }

    #[tokio::test]
    async fn incomplete_file_of_an_interrupted_upload_is_not_an_old_version() {
        let dir = tempfile::tempdir().unwrap();
        for (number, remembers) in [true, false].into_iter().enumerate() {
            for written in [0, 30_000] {
                let src = dir.path().join(format!("{number}-{written}.bin"));
                std::fs::write(&src, pattern(90_000, 1)).unwrap();
                let remote = format!("/{number}-{written}.bin");
                let mut fs = MemFs::new();
                fs.protocol = Protocol::Ftp;
                fs.file(&remote, b"old");
                fs.set_mode(&remote, 0o640);
                let (rest_hooks, _) = going_on();
                let hooks = || TransferHooks {
                    rest: rest_hooks.rest.clone().filter(|_| remembers),
                    ..recycling()
                };
                fs.lose_connection_after(Some(written), None);
                let error = upload_recycling(&fs, &src, &remote, hooks()).await.unwrap_err();
                assert!(matches!(error, CoreError::ConnectionLost(_)), "{error}");
                fs.lose_connection_after(None, None);
                upload_recycling(&fs, &src, &remote, hooks()).await.unwrap();
                assert!(fs.data(&remote).unwrap() == pattern(90_000, 1));
                assert_eq!(recycled(&fs).await, [b"old"], "{remembers} {written}");
                if remembers {
                    assert_eq!(fs.mode(&remote), 0o640);
                }
            }
        }
    }

    #[tokio::test]
    async fn cancelled_upload_puts_the_old_version_back() {
        for protocol in [Protocol::Sftp, Protocol::Ftp, Protocol::Scp] {
            cancel_while_writing(protocol).await;
        }
    }

    async fn cancel_while_writing(protocol: Protocol) {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.bin");
        std::fs::write(&src, pattern(90_000, 1)).unwrap();
        let mut fs = MemFs::new();
        fs.protocol = protocol;
        if protocol == Protocol::Scp {
            fs.capabilities = FsCapabilities::RENAME | FsCapabilities::CHMOD;
        }
        fs.file("/a.bin", b"old");
        fs.set_mode("/a.bin", 0o640);
        let opts = TransferOptions {
            speed_limit_bps: Some(20_000),
            ..Default::default()
        };
        let (rest_hooks, _) = going_on();
        let hooks = TransferHooks {
            rest: rest_hooks.rest,
            ..recycling()
        };
        let cancel = CancellationToken::new();
        let upload = TransferEngine::upload_file_with_hooks(
            &fs, &src, "/a.bin", &opts, Uuid::new_v4(), None, cancel.clone(), hooks.clone(),
        );
        let cancelling = async {
            while fs.data("/a.bin").is_none_or(|data| data == b"old" || data.is_empty()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(recycled(&fs).await, [b"old"]);
            cancel.cancel();
        };
        let limit = Duration::from_secs(20);
        let (result, ()) =
            tokio::time::timeout(limit, async { tokio::join!(upload, cancelling) }).await.unwrap();
        assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
        assert_eq!(fs.data("/a.bin").unwrap(), b"old", "{protocol:?}");
        assert!(recycled(&fs).await.is_empty(), "{protocol:?}");
        assert_eq!(fs.mode("/a.bin"), 0o640);

        // The next run is all right.
        upload_recycling(&fs, &src, "/a.bin", hooks).await.unwrap();
        assert!(fs.data("/a.bin").unwrap() == pattern(90_000, 1));
        assert_eq!(fs.mode("/a.bin"), 0o640);
        assert_eq!(recycled(&fs).await, [b"old"], "{protocol:?}");
    }

    #[tokio::test]
    async fn resuming_recycles_what_is_not_the_beginning_of_the_source() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.bin");
        let source = pattern(400_000, 1);
        std::fs::write(&src, &source).unwrap();
        let beginning = source[..300_000].to_vec();
        // Its start and its end are the same.
        let mut altered = beginning.clone();
        altered[150_000] ^= 1;
        let without_resume = FsCapabilities::RENAME | FsCapabilities::CHMOD;
        let with_resume = MemFs::new().capabilities;
        for (protocol, capabilities, resume) in [
            (Protocol::Sftp, with_resume, ResumeSupport::On),
            (Protocol::Sftp, with_resume, ResumeSupport::Off),
            (Protocol::Ftp, with_resume, ResumeSupport::On),
            (Protocol::Scp, without_resume, ResumeSupport::On),
        ] {
            for (old, is_beginning) in [
                (&b""[..], true),
                (&beginning[..], true),
                (&altered[..], false),
                (b"something else", false),
            ] {
                let case = format!("{protocol:?} {resume:?} {}", old.len());
                let mut fs = MemFs::new();
                (fs.protocol, fs.capabilities) = (protocol, capabilities);
                fs.file("/a.bin", old);
                let opts = TransferOptions {
                    overwrite: OverwritePolicy::Resume,
                    resume,
                    ..Default::default()
                };
                let up = TransferDirection::Upload;
                run_file(&fs, up, &src, "/a.bin", &opts, recycling(), |_| {}).await.0.unwrap();
                let appended = fs.take_writes() == [("/a.bin".to_string(), old.len() as u64)];
                let binned = recycled(&fs).await;
                if appended && !old.is_empty() {
                    // Nothing of what was there is lost.
                    assert!(binned.is_empty() && fs.data("/a.bin").unwrap().starts_with(old), "{case}");
                    continue;
                }
                assert!(fs.data("/a.bin").unwrap() == source, "{case}");
                assert_eq!(binned.is_empty(), is_beginning, "{case}");
                assert!(is_beginning || binned == [old], "{case}");
            }
        }
    }

    /// Server where another program creates the target when this operation is asked for with the
    /// temporary file, as many times.
    fn with_newcomer(operation: &'static str, times: usize) -> HookedFs {
        let disk: Arc<std::sync::Mutex<Option<MemFs>>> = Arc::default();
        let (hook_disk, left) = (Arc::clone(&disk), AtomicU64::new(times as u64));
        let mut fs = HookedFs::new(move |op, path| {
            if op == operation && path == PART && left.load(Ordering::SeqCst) > 0 {
                left.fetch_sub(1, Ordering::SeqCst);
                let content = format!("theirs {}", left.load(Ordering::SeqCst));
                hook_disk.lock().unwrap().as_ref().unwrap().file("/big.bin", content.as_bytes());
            }
            Box::pin(std::future::ready(Ok(())))
        });
        fs.refuses_existing = true;
        *disk.lock().unwrap() = Some(fs.fs.connection());
        fs
    }

    #[tokio::test]
    async fn file_that_appears_during_an_upload_is_recycled() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        std::fs::write(&src, pattern(200_000, 1)).unwrap();
        let up = TransferDirection::Upload;
        for is_guarded in [false, true] {
            for has_old in [false, true] {
                for (operation, times) in [("open_write", 1), ("rename", 1), ("rename", 2)] {
                    let case = format!("{operation} {times} {has_old} {is_guarded}");
                    let fs = with_newcomer(operation, times);
                    let mut expected: Vec<Vec<u8>> =
                        (0..times).map(|left| format!("theirs {left}").into_bytes()).collect();
                    if has_old {
                        fs.fs.file("/big.bin", b"old");
                        // It was overwritten by the other program before it could be recycled.
                        if operation == "rename" {
                            expected.insert(0, b"old".to_vec());
                        }
                    }
                    let flag = Arc::new(AtomicBool::new(false));
                    let hooks = TransferHooks {
                        guarded_target: is_guarded.then(|| Arc::clone(&flag)),
                        ..recycling()
                    };
                    let opts = TransferOptions::default();
                    run_file(&fs, up, &src, "/big.bin", &opts, hooks, |_| {}).await.0.unwrap();
                    assert!(fs.fs.data("/big.bin").unwrap() == pattern(200_000, 1), "{case}");
                    assert_eq!(recycled(&fs.fs).await, expected, "{case}");
                    assert!(!flag.load(Ordering::SeqCst) && !fs.fs.exists(PART), "{case}");
                }
            }
        }

        // Not without an end, and then the last one stays.
        let fs = with_newcomer("rename", 100);
        assert!(upload_recycling(&fs, &src, "/big.bin", recycling()).await.is_err());
        assert!(fs.fs.data("/big.bin").unwrap().starts_with(b"theirs"));
        assert_eq!(recycled(&fs.fs).await.len(), MAX_NEWCOMERS);

        // Without the bin, it is replaced as before.
        let fs = with_newcomer("open_write", 1);
        upload_recycling(&fs, &src, "/big.bin", TransferHooks::default()).await.unwrap();
        assert!(fs.fs.data("/big.bin").unwrap() == pattern(200_000, 1));
    }

    /// Hooks of a transfer that was begun by an earlier run, with what is asked.
    fn after_restart(
        choice: OverwriteChoice,
    ) -> (TransferHooks, Arc<std::sync::Mutex<Vec<OverwriteQuery>>>) {
        let (hooks, asked) = asks_once(choice);
        let hooks = TransferHooks {
            rest: Some(TransferRest::of_earlier_run()),
            on_file_error: FileErrorPolicy::GoOn,
            ..hooks
        };
        (hooks, asked)
    }

    fn asking() -> TransferOptions {
        TransferOptions {
            overwrite: OverwritePolicy::Ask,
            ..Default::default()
        }
    }

    /// Puts a file on both sides of a transfer.
    fn put_both(
        fs: &MemFs,
        direction: TransferDirection,
        (local, remote): (&Path, &str),
        (source, source_time): (&[u8], u64),
        (target, target_time): (&[u8], u64),
    ) {
        let (here, there) = match direction {
            TransferDirection::Upload => ((source, source_time), (target, target_time)),
            TransferDirection::Download => ((target, target_time), (source, source_time)),
        };
        std::fs::write(local, here.0).unwrap();
        set_mtime(local, here.1);
        fs.file(remote, there.0);
        fs.touch(remote, UNIX_EPOCH + Duration::from_secs(there.1));
    }

    /// Contents of the source and of the target.
    fn both(
        fs: &MemFs,
        direction: TransferDirection,
        (local, remote): (&Path, &str),
    ) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        let (here, there) = (std::fs::read(local).ok(), fs.data(remote));
        match direction {
            TransferDirection::Upload => (here, there),
            TransferDirection::Download => (there, here),
        }
    }

    const EARLY: u64 = 1_600_000_000;

    #[tokio::test]
    async fn file_that_has_arrived_before_a_restart_is_done() {
        let dir = tempfile::tempdir().unwrap();
        let paths = (&*dir.path().join("a"), "/a");
        for direction in BOTH_WAYS {
            for offset in [0, 3600] {
                let fs = MemFs::new();
                // Only the sizes and the times are compared, so the contents may differ here.
                let remote_early = |time: u64| match direction {
                    TransferDirection::Upload => (EARLY, time),
                    TransferDirection::Download => (time, EARLY),
                };
                let (source_time, target_time) = remote_early(EARLY - offset);
                put_both(&fs, direction, paths, (b"mine", source_time), (b"same", target_time));
                let (hooks, asked) = after_restart(OverwriteChoice::Skip);
                let hooks = TransferHooks {
                    time_offset_secs: offset as i64,
                    ..hooks
                };
                let run = |opts: TransferOptions, hooks: TransferHooks, moves| {
                    let fs = &fs;
                    async move {
                        let (local, remote) = paths;
                        transfer_one(fs, direction, moves, local, remote, &opts, hooks).await
                    }
                };
                let result = run(asking(), hooks.clone(), false).await;
                assert_eq!(result.unwrap(), FileTransferOutcome::Skipped);
                assert!(asked.lock().unwrap().is_empty() && fs.take_writes().is_empty());

                // The time means nothing when it is not kept, and it is not enough to delete a file.
                let without_time = TransferOptions {
                    preserve_timestamp: false,
                    ..asking()
                };
                run(without_time, hooks.clone(), false).await.unwrap();
                run(asking(), hooks.clone(), true).await.unwrap();
                assert_eq!(asked.lock().unwrap().len(), 2, "{direction:?}");
                let expected = (Some(b"mine".to_vec()), Some(b"same".to_vec()));
                assert_eq!(both(&fs, direction, paths), expected);
            }
        }
    }

    #[tokio::test]
    async fn file_begun_before_a_restart_is_completed_without_a_question() {
        let dir = tempfile::tempdir().unwrap();
        let paths = (&*dir.path().join("a"), "/a");
        for direction in BOTH_WAYS {
            for size in [0, 9, 1000, 90_000, 300_000] {
                let source = pattern(size, 1);
                for done in [0, size / 3, size] {
                    for moves in [false, true] {
                        let case = format!("{direction:?} {done} of {size}, moves {moves}");
                        let fs = MemFs::new();
                        let target = &source[..done];
                        put_both(&fs, direction, paths, (&source, EARLY), (target, EARLY + 100));
                        let (hooks, asked) = after_restart(OverwriteChoice::Cancel);
                        let (local, remote) = paths;
                        let opts = asking();
                        transfer_one(&fs, direction, moves, local, remote, &opts, hooks)
                            .await
                            .unwrap();
                        assert!(asked.lock().unwrap().is_empty());
                        if done == size {
                            assert!(fs.take_writes().is_empty(), "{case}");
                        }
                        let (old, new) = both(&fs, direction, paths);
                        assert!(new.unwrap() == source, "{case}");
                        assert_eq!(old.is_none(), moves, "{case}");
                        let time = UNIX_EPOCH + Duration::from_secs(EARLY);
                        let modified = match direction {
                            TransferDirection::Upload => fs.stat("/a").await.unwrap().modified,
                            _ => std::fs::metadata(local).unwrap().modified().ok(),
                        };
                        assert_eq!(modified, Some(time), "{case}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn other_content_is_asked_about_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let paths = (&*dir.path().join("a"), "/a");
        let source = pattern(400_000, 1);
        // Only a byte in the middle differs, or a line end.
        let mut old = source.clone();
        old[200_000] ^= 1;
        let mut with_cr = source.clone();
        with_cr[200_000] = b'\r';
        let mut longer = source.clone();
        longer.push(1);
        for direction in BOTH_WAYS {
            for target in [&old, &with_cr, &longer, &old[..300_000].to_vec()] {
                for moves in [false, true] {
                    let fs = MemFs::new();
                    // With the same time it would be done, but not if it is moved.
                    let time = if moves { EARLY } else { EARLY + 100 };
                    put_both(&fs, direction, paths, (&source, EARLY), (target, time));
                    let (local, remote) = paths;
                    let rest = TransferRest::of_earlier_run();
                    for (choice, expected) in [
                        (OverwriteChoice::Skip, (Some(&source), Some(target))),
                        // Also when it is tried again.
                        (OverwriteChoice::Overwrite, (Some(&source).filter(|_| !moves), Some(&source))),
                    ] {
                        let (hooks, asked) = after_restart(choice);
                        let hooks = TransferHooks {
                            rest: Some(rest.clone()),
                            ..hooks
                        };
                        let opts = asking();
                        transfer_one(&fs, direction, moves, local, remote, &opts, hooks)
                            .await
                            .unwrap();
                        assert_eq!(asked.lock().unwrap().len(), 1, "{direction:?} {moves}");
                        let (from, to) = both(&fs, direction, paths);
                        assert!((from.as_ref(), to.as_ref()) == expected, "{direction:?} {moves}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn converted_file_begun_before_a_restart_is_written_again() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("a.txt");
        let opts = TransferOptions {
            mode: TransferMode::Ascii,
            ..asking()
        };
        let lines = b"one line\r\n".repeat(1000);
        let converted = b"one line\n".repeat(1000);
        for done in [0, 1000, converted.len()] {
            std::fs::write(&local, &lines).unwrap();
            let fs = MemFs::new();
            fs.file("/a.txt", &converted[..done]);
            let (hooks, asked) = after_restart(OverwriteChoice::Cancel);
            let up = TransferDirection::Upload;
            transfer_one(&fs, up, true, &local, "/a.txt", &opts, hooks).await.unwrap();
            assert!(asked.lock().unwrap().is_empty() && !local.exists());
            assert!(fs.data("/a.txt").unwrap() == converted);
        }
    }

    #[tokio::test]
    async fn new_name_given_before_a_restart_is_found_again() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("a.bin");
        let source = pattern(1000, 1);
        let opts = TransferOptions {
            overwrite: OverwritePolicy::Rename,
            ..Default::default()
        };
        for direction in BOTH_WAYS {
            for done in [500, 1000] {
                for moves in [false, true] {
                    let fs = MemFs::new();
                    let paths = (&*local, "/a.bin");
                    put_both(&fs, direction, paths, (&source, EARLY), (b"theirs", EARLY));
                    let new_local = dir.path().join("a (1).bin");
                    let _ = std::fs::remove_file(&new_local);
                    match direction {
                        TransferDirection::Upload => fs.file("/a (1).bin", &source[..done]),
                        _ => std::fs::write(&new_local, &source[..done]).unwrap(),
                    }
                    let (hooks, _) = after_restart(OverwriteChoice::Cancel);
                    transfer_one(&fs, direction, moves, &local, "/a.bin", &opts, hooks)
                        .await
                        .unwrap();
                    let new = both(&fs, direction, (&new_local, "/a (1).bin")).1;
                    assert!(new.unwrap() == source, "{direction:?} {done} {moves}");
                    let (from, to) = both(&fs, direction, paths);
                    assert_eq!((from.is_none(), to.unwrap()), (moves, b"theirs".to_vec()));
                    assert!(!fs.exists("/a (2).bin") && !dir.path().join("a (2).bin").exists());
                }
            }
        }
    }

    #[tokio::test]
    async fn directory_goes_on_after_a_restart() {
        for direction in BOTH_WAYS {
            for moves in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let local = dir.path().join("dir");
                std::fs::create_dir(&local).unwrap();
                let fs = MemFs::new();
                fs.dir("/dir");
                let content = |seed| pattern(90_000, seed);
                let path = |name: &str| (local.join(name), format!("/dir/{name}"));
                for (name, target, time) in [
                    ("done", content(1), EARLY),
                    ("half", content(2)[..40_000].to_vec(), EARLY + 100),
                    ("theirs", b"other content".to_vec(), EARLY + 100),
                ] {
                    let source = match name {
                        "done" => content(1),
                        "half" => content(2),
                        _ => content(3),
                    };
                    let (here, there) = path(name);
                    put_both(&fs, direction, (&here, &there), (&source, EARLY), (&target, time));
                }
                let (hooks, asked) = after_restart(OverwriteChoice::Skip);
                let fs = Arc::new(fs);
                transfer_dir(fs.clone(), direction, moves, &local, "/dir", &asking(), hooks)
                    .await
                    .unwrap();
                let case = format!("{direction:?} {moves}");
                let asked: Vec<_> =
                    asked.lock().unwrap().iter().map(|q| q.dest_path.clone()).collect();
                assert!(asked.len() == 1 && asked[0].ends_with("theirs"), "{case} {asked:?}");
                for (name, expected, is_gone) in [
                    ("done", content(1), moves),
                    ("half", content(2), moves),
                    ("theirs", b"other content".to_vec(), false),
                ] {
                    let (here, there) = path(name);
                    let (from, to) = both(&fs, direction, (&here, &there));
                    assert!(to.unwrap() == expected, "{case} {name}");
                    assert_eq!(from.is_none(), is_gone, "{case} {name}");
                }
            }
        }
    }
}
