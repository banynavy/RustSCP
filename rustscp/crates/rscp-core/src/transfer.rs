use crate::error::{CoreError, CoreResult};
use crate::fs::RemoteFileSystem;
use crate::local::{local_name_key, sanitize_windows_filename, LinkTrail, LocalNode};
use crate::masks::FileMask;
use crate::model::{
    join_remote_path, parent_remote_path, EntryKind, FsCapabilities, Protocol, RemoteEntry,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, SeekFrom};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::warn;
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

#[derive(Default, Clone)]
pub struct TransferHooks {
    pub pause: Option<Arc<AtomicBool>>,
    pub secondary_pause: Option<Arc<AtomicBool>>,
    pub speed_limit_override: Option<Arc<AtomicU64>>,
    pub overwrite_prompt: Option<OverwritePromptFn>,
    pub sticky_overwrite: Option<Arc<std::sync::Mutex<Option<OverwritePolicy>>>>,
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
    #[serde(default)]
    pub upload_chmod: Option<u32>,
    #[serde(default)]
    pub remove_bom: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone)]
pub struct TransferSummary {
    pub files_transferred: u64,
    pub bytes_transferred: u64,
    pub skipped: u64,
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

/// Follows a symbolic link found in a listing. `None` for a broken link or a link loop.
pub(crate) async fn resolve_remote_link(
    fs: &dyn RemoteFileSystem,
    link: &RemoteEntry,
) -> CoreResult<Option<RemoteEntry>> {
    let mut path = link.full_path.clone();
    let mut target = link.symlink_target.clone();
    for _ in 0..MAX_LINK_HOPS {
        match fs.stat(&path).await {
            Ok(entry) if entry.kind != EntryKind::Symlink => return Ok(Some(entry)),
            // Not all protocols follow links on their own.
            Ok(entry) => target = entry.symlink_target.or(target),
            Err(e @ CoreError::ConnectionLost(_)) | Err(e @ CoreError::Cancelled) => {
                return Err(e)
            }
            Err(_) => return Ok(None),
        }
        match target.take() {
            Some(t) if !t.is_empty() => path = join_remote_path(&parent_remote_path(&path), &t),
            _ => return Ok(None),
        }
    }
    Ok(None)
}

async fn is_remote_link(fs: &dyn RemoteFileSystem, path: &str) -> CoreResult<bool> {
    match fs.lstat(path).await {
        Ok(entry) => Ok(entry.kind == EntryKind::Symlink),
        Err(e @ CoreError::ConnectionLost(_)) | Err(e @ CoreError::Cancelled) => Err(e),
        Err(_) => Ok(false),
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
        protocol: Protocol,
        source: &str,
        partial: &str,
        size: u64,
        modified: Option<SystemTime>,
    ) -> Self {
        let partial = format!("{protocol:?}\n{partial}");
        let content = modified
            .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
            .map(|m| format!("{size}\n{}\n{source}\n{partial}\n", m.as_nanos()));
        Self {
            path: Self::dir().join(hex::encode(Sha256::digest(&partial))),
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
        static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
        DIR.get_or_init(|| tempfile::tempdir().unwrap())
            .path()
            .to_path_buf()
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

async fn absolute_remote_path(fs: &dyn RemoteFileSystem, path: &str) -> CoreResult<String> {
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
    let expected = read_local_range(local_path, start, len).await?;
    let reader = match fs.open_read(remote_path, start).await {
        Ok(reader) => reader,
        Err(e @ CoreError::ConnectionLost(_)) | Err(e @ CoreError::Cancelled) => return Err(e),
        Err(_) => return Ok(false),
    };
    let mut actual = Vec::with_capacity(len as usize);
    reader.take(len).read_to_end(&mut actual).await?;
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
    let expected = read_local_range(local_path, len - tail, tail).await?;
    let mut reader = match fs.open_read(remote_path, len - tail).await {
        Ok(reader) => reader,
        Err(e @ CoreError::ConnectionLost(_)) | Err(e @ CoreError::Cancelled) => return Err(e),
        Err(_) => return Ok(None),
    };
    let mut actual = vec![0u8; tail as usize];
    match reader.read_exact(&mut actual).await {
        Ok(_) => Ok((actual == expected).then_some(reader)),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn split_filename_stem_ext(name: &str) -> (&str, &str) {
    if let Some(dot) = name.rfind('.') {
        if dot > 0 {
            return (&name[..dot], &name[dot..]);
        }
    }
    (name, "")
}

async fn resolve_non_colliding_remote_path(
    fs: &dyn RemoteFileSystem,
    remote_path: &str,
) -> CoreResult<String> {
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
        match fs.stat(&candidate).await {
            Ok(_) => continue,
            Err(CoreError::NotFound(_)) => return Ok(candidate),
            Err(e) => return Err(e),
        }
    }
    Ok(build(format!("{stem}_{}{ext}", Uuid::new_v4())))
}

fn resolve_non_colliding_local_path(local_path: &Path) -> PathBuf {
    let parent = local_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = local_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let (stem, ext) = split_filename_stem_ext(&file_name);
    for idx in 1..=999u32 {
        let candidate = parent.join(format!("{stem} ({idx}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    parent.join(format!("{stem}_{}{ext}", Uuid::new_v4()))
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

fn is_hidden_local(name: &str, meta: &std::fs::Metadata) -> bool {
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

fn is_hidden_remote(name: &str) -> bool {
    name.starts_with('.')
}

async fn resolve_overwrite_policy(
    policy: OverwritePolicy,
    hooks: &TransferHooks,
    query: OverwriteQuery,
) -> CoreResult<OverwritePolicy> {
    if policy != OverwritePolicy::Ask {
        return Ok(policy);
    }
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
    match (prompt)(query).await {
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

async fn ensure_remote_dir_chain(
    fs: &dyn RemoteFileSystem,
    chain: &[String],
    created: &mut HashSet<String>,
) -> CoreResult<()> {
    for dir in chain {
        if created.contains(dir) {
            continue;
        }
        match fs.mkdir(dir).await {
            Ok(()) | Err(CoreError::AlreadyExists(_)) => {}
            Err(CoreError::Io(ref e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        created.insert(dir.clone());
    }
    Ok(())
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
        let local_meta = tokio::fs::metadata(local_path).await?;
        let total_bytes = local_meta.len();
        let file_name = local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();

        // Check overwrite policy against existing remote file (after applying filename case)
        let cased_remote_path = apply_case_to_remote_path(remote_path, options.filename_case);
        let mut effective_remote_path = cased_remote_path.clone();
        let mut effective_overwrite = options.overwrite;
        let mut replaced: Option<RemoteEntry> = None;
        match fs.stat(&cased_remote_path).await {
            Ok(remote_meta) => {
                effective_overwrite = resolve_overwrite_policy(
                    options.overwrite,
                    &hooks,
                    OverwriteQuery {
                        direction: TransferDirection::Upload,
                        source_path: local_path.to_string_lossy().into_owned(),
                        dest_path: cased_remote_path.clone(),
                        source_size: total_bytes,
                        dest_size: remote_meta.size,
                        source_mtime: local_meta.modified().ok(),
                        dest_mtime: remote_meta.modified,
                    },
                )
                .await?;
                match effective_overwrite {
                    OverwritePolicy::Skip => {
                        emit_progress(
                            progress_tx,
                            item_id,
                            TransferDirection::Upload,
                            local_path.to_string_lossy().into_owned(),
                            effective_remote_path,
                            total_bytes,
                            total_bytes,
                            0,
                            TransferStatus::Completed,
                            None,
                        );
                        return Ok(FileTransferOutcome::Skipped);
                    }
                    OverwritePolicy::NewerOnly => {
                        if is_not_newer_than(local_meta.modified().ok(), remote_meta.modified) {
                            emit_progress(
                                progress_tx,
                                item_id,
                                TransferDirection::Upload,
                                local_path.to_string_lossy().into_owned(),
                                effective_remote_path,
                                total_bytes,
                                total_bytes,
                                0,
                                TransferStatus::Completed,
                                None,
                            );
                            return Ok(FileTransferOutcome::Skipped);
                        }
                    }
                    OverwritePolicy::Resume => {
                        if remote_meta.size >= total_bytes {
                            emit_progress(
                                progress_tx,
                                item_id,
                                TransferDirection::Upload,
                                local_path.to_string_lossy().into_owned(),
                                effective_remote_path,
                                total_bytes,
                                total_bytes,
                                0,
                                TransferStatus::Completed,
                                None,
                            );
                            return Ok(FileTransferOutcome::Skipped);
                        }
                    }
                    OverwritePolicy::Rename => {
                        effective_remote_path =
                            resolve_non_colliding_remote_path(fs, &cased_remote_path).await?;
                    }
                    OverwritePolicy::Overwrite | OverwritePolicy::Ask => {}
                }
                if effective_overwrite != OverwritePolicy::Rename {
                    replaced = Some(remote_meta);
                }
            }
            Err(e @ CoreError::ConnectionLost(_))
            | Err(e @ CoreError::PermissionDenied { .. })
            | Err(e @ CoreError::Cancelled) => return Err(e),
            Err(_) => {}
        }

        let local_mtime = local_meta.modified().ok();
        let ascii =
            options.use_ascii_for_file(&local_path.to_string_lossy(), total_bytes, local_mtime);
        let use_filepart = !ascii
            && allows_remote_filepart(fs.protocol())
            && fits_filepart_suffix(
                effective_remote_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&file_name),
            )
            && options.should_use_filepart(total_bytes, fs.capabilities())
            // Renaming a temporary file over a symbolic link would replace the link.
            && !(replaced.is_some() && is_remote_link(fs, &effective_remote_path).await?);
        let target_write_path = if use_filepart {
            format!("{effective_remote_path}{FILEPART_SUFFIX}")
        } else {
            effective_remote_path.clone()
        };
        let record = if use_filepart {
            Some(ResumeRecord::new(
                fs.protocol(),
                &absolute_local_path(local_path),
                &absolute_remote_path(fs, &target_write_path).await?,
                total_bytes,
                local_mtime,
            ))
        } else {
            None
        };

        // Continue a `.filepart` left by an interrupted transfer of the same version of the source,
        // or, when requested by `OverwritePolicy::Resume`, whatever file has matching contents.
        let mut offset = 0u64;
        let resume_requested = effective_overwrite == OverwritePolicy::Resume;
        if let Some(record) = &record {
            match fs.stat(&target_write_path).await {
                Ok(part) => {
                    if part.size > 0
                        && part.size <= total_bytes
                        && record.allows_resume(resume_requested)
                        && remote_part_matches(fs, &target_write_path, part.size, local_path)
                            .await?
                    {
                        offset = part.size;
                    } else {
                        let _ = fs.remove_file(&target_write_path).await;
                    }
                }
                Err(e @ CoreError::ConnectionLost(_)) | Err(e @ CoreError::Cancelled) => {
                    return Err(e)
                }
                Err(_) => {}
            }
            if offset == 0 {
                record.remove();
            }
        } else if resume_requested && !ascii && fs.capabilities().contains(FsCapabilities::RESUME) {
            if let Some(existing) = &replaced {
                if existing.size > 0
                    && remote_part_matches(fs, &target_write_path, existing.size, local_path)
                        .await?
                {
                    offset = existing.size;
                }
            }
        }

        let mut reader = tokio::fs::File::open(local_path).await?;
        if offset > 0 {
            reader.seek(SeekFrom::Start(offset)).await?;
        }
        let mut writer = if ascii {
            fs.open_write(&target_write_path, offset, offset == 0)
                .await?
        } else {
            fs.open_write_sized(&target_write_path, offset, offset == 0, total_bytes)
                .await?
        };
        if let Some(record) = &record {
            record.save();
        }

        // Renaming the temporary file would replace the permissions of the existing file.
        let kept_mode = replaced
            .as_ref()
            .and_then(|r| r.permissions)
            .map(|p| p.mode())
            .filter(|_| {
                use_filepart
                    && options.upload_chmod.is_none()
                    && !options.preserve_permissions
                    && fs.capabilities().contains(FsCapabilities::CHMOD)
            });
        if let Some(mode) = kept_mode.filter(|mode| mode & 0o077 == 0) {
            // Do not let others read a private file even before it is complete.
            let _ = fs.chmod(&target_write_path, mode | 0o600).await;
        }

        let copy_res = copy_stream(
            &mut reader,
            &mut writer,
            StreamCopyParams {
                item_id,
                direction: TransferDirection::Upload,
                source: local_path.to_string_lossy().into_owned(),
                destination: effective_remote_path.clone(),
                initial_offset: offset,
                total_bytes,
                speed_limit_bps: options.speed_limit_bps,
                speed_limit_override: hooks.speed_limit_override,
                crlf_transform: if ascii {
                    Some(CrlfTransform::ToLf)
                } else {
                    None
                },
                strip_utf8_bom: ascii && options.remove_bom && offset == 0,
                pause_flag: hooks.pause,
                secondary_pause: hooks.secondary_pause,
            },
            progress_tx,
            cancel,
        )
        .await;

        let copy_res = match copy_res {
            Ok(n) => finish_writing(&mut writer).await.map(|()| n),
            Err(err) => Err(err),
        };

        let transferred = match copy_res {
            Ok(n) => {
                drop(writer);
                n
            }
            Err(err) => {
                // Drop writer without calling `shutdown()` so protocol writers abort cleanly.
                drop(writer);
                if let Some(record) = &record {
                    if matches!(err, CoreError::Cancelled) {
                        let _ = fs.remove_file(&target_write_path).await;
                        record.remove();
                    }
                } else if offset == 0
                    && allows_remote_filepart(fs.protocol())
                    && fs.capabilities().contains(FsCapabilities::RESUME)
                {
                    // As in the original, do not leave an incomplete file under the final name.
                    // It would look newer than the source and a synchronization would copy it back.
                    let _ = tokio::time::timeout(Duration::from_secs(15), async {
                        if !is_remote_link(fs, &target_write_path).await? {
                            fs.remove_file(&target_write_path).await?;
                        }
                        CoreResult::Ok(())
                    })
                    .await;
                }
                return Err(err);
            }
        };

        if let Some(record) = &record {
            let mut mode_set = true;
            if let Some(mode) = kept_mode {
                mode_set = fs.chmod(&target_write_path, mode).await.is_ok();
            }
            fs.rename(&target_write_path, &effective_remote_path, true)
                .await?;
            record.remove();
            if let Some(mode) = kept_mode.filter(|_| !mode_set) {
                if let Err(e) = fs.chmod(&effective_remote_path, mode).await {
                    warn!(path = %effective_remote_path, error = %e, "Cannot restore permissions of the overwritten file");
                }
            }
        }

        if options.preserve_timestamp {
            if let Ok(mtime) = local_meta.modified() {
                let _ = fs.set_modified(&effective_remote_path, mtime).await;
            }
        }

        if let Some(mode) = options.upload_chmod {
            let _ = fs.chmod(&effective_remote_path, mode & 0o7777).await;
        } else if options.preserve_permissions && fs.capabilities().contains(FsCapabilities::CHMOD) {
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                local_meta.permissions().mode() & 0o7777
            };
            #[cfg(not(unix))]
            let mode = if local_meta.permissions().readonly() {
                0o444
            } else {
                0o644
            };
            let _ = fs.chmod(&effective_remote_path, mode).await;
        }

        emit_progress(
            progress_tx,
            item_id,
            TransferDirection::Upload,
            local_path.to_string_lossy().into_owned(),
            effective_remote_path,
            total_bytes,
            total_bytes,
            0,
            TransferStatus::Completed,
            None,
        );

        Ok(FileTransferOutcome::Transferred(transferred))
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
        let remote_meta = fs.stat(remote_path).await?;
        let total_bytes = remote_meta.size;

        let cased_local_path = apply_case_to_local_path(local_path, options.filename_case);
        let mut effective_local_path = cased_local_path.clone();
        let mut effective_overwrite = options.overwrite;
        if let Ok(local_meta) = tokio::fs::metadata(&cased_local_path).await {
            effective_overwrite = resolve_overwrite_policy(
                options.overwrite,
                &hooks,
                OverwriteQuery {
                    direction: TransferDirection::Download,
                    source_path: remote_path.to_string(),
                    dest_path: cased_local_path.to_string_lossy().into_owned(),
                    source_size: total_bytes,
                    dest_size: local_meta.len(),
                    source_mtime: remote_meta.modified,
                    dest_mtime: local_meta.modified().ok(),
                },
            )
            .await?;
            match effective_overwrite {
                OverwritePolicy::Skip => {
                    emit_progress(
                        progress_tx,
                        item_id,
                        TransferDirection::Download,
                        remote_path.to_string(),
                        effective_local_path.to_string_lossy().into_owned(),
                        total_bytes,
                        total_bytes,
                        0,
                        TransferStatus::Completed,
                        None,
                    );
                    return Ok(FileTransferOutcome::Skipped);
                }
                OverwritePolicy::NewerOnly => {
                    if is_not_newer_than(remote_meta.modified, local_meta.modified().ok()) {
                        emit_progress(
                            progress_tx,
                            item_id,
                            TransferDirection::Download,
                            remote_path.to_string(),
                            effective_local_path.to_string_lossy().into_owned(),
                            total_bytes,
                            total_bytes,
                            0,
                            TransferStatus::Completed,
                            None,
                        );
                        return Ok(FileTransferOutcome::Skipped);
                    }
                }
                OverwritePolicy::Resume => {
                    if local_meta.len() >= total_bytes {
                        emit_progress(
                            progress_tx,
                            item_id,
                            TransferDirection::Download,
                            remote_path.to_string(),
                            effective_local_path.to_string_lossy().into_owned(),
                            total_bytes,
                            total_bytes,
                            0,
                            TransferStatus::Completed,
                            None,
                        );
                        return Ok(FileTransferOutcome::Skipped);
                    }
                }
                OverwritePolicy::Rename => {
                    effective_local_path = resolve_non_colliding_local_path(&cased_local_path);
                }
                OverwritePolicy::Overwrite | OverwritePolicy::Ask => {}
            }
        }

        if let Some(parent) = effective_local_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        // Write through a symbolic link instead of replacing it by a file.
        let target_path = match tokio::fs::symlink_metadata(&effective_local_path).await {
            Ok(meta) if meta.file_type().is_symlink() => {
                tokio::fs::canonicalize(&effective_local_path)
                    .await
                    .unwrap_or_else(|_| effective_local_path.clone())
            }
            _ => effective_local_path.clone(),
        };
        let ascii = options.use_ascii_for_file(remote_path, total_bytes, remote_meta.modified);
        let use_filepart = !ascii
            && target_path
                .file_name()
                .is_none_or(|name| fits_filepart_suffix(&name.to_string_lossy()))
            && match options.resume {
                ResumeSupport::On => true,
                ResumeSupport::Smart(th) => total_bytes >= th,
                ResumeSupport::Off => false,
            };

        let write_path: PathBuf = if use_filepart {
            PathBuf::from(format!("{}{FILEPART_SUFFIX}", target_path.to_string_lossy()))
        } else {
            target_path.clone()
        };
        let record = if use_filepart {
            Some(ResumeRecord::new(
                fs.protocol(),
                &absolute_remote_path(fs, remote_path).await?,
                &absolute_local_path(&write_path),
                total_bytes,
                remote_meta.modified,
            ))
        } else {
            None
        };

        // Continue a `.filepart` left by an interrupted transfer of the same version of the source,
        // or, when requested by `OverwritePolicy::Resume`, whatever file has matching contents.
        let mut offset = 0u64;
        let mut resumed_reader = None;
        let resume_requested = effective_overwrite == OverwritePolicy::Resume;
        let can_resume = !ascii
            && fs
                .capabilities()
                .intersects(FsCapabilities::RESUME | FsCapabilities::RESUME_DOWNLOAD)
            && record
                .as_ref()
                .map_or(resume_requested, |r| r.allows_resume(resume_requested));
        if can_resume {
            if let Ok(part) = tokio::fs::metadata(&write_path).await {
                if part.is_file() && part.len() > 0 && part.len() <= total_bytes {
                    resumed_reader =
                        open_read_after_local_part(fs, remote_path, &write_path, part.len())
                            .await?;
                    if resumed_reader.is_some() {
                        offset = part.len();
                    }
                }
            }
        }
        if let Some(record) = record.as_ref().filter(|_| offset == 0) {
            clear_readonly_on_windows(&write_path);
            let _ = tokio::fs::remove_file(&write_path).await;
            record.remove();
        }

        if effective_overwrite == OverwritePolicy::Overwrite {
            clear_readonly_on_windows(&write_path);
        }

        let mut reader = match resumed_reader {
            Some(reader) => reader,
            None => fs.open_read(remote_path, 0).await?,
        };
        let mut opts = OpenOptions::new();
        opts.create(true).write(true);
        if offset == 0 {
            opts.truncate(true);
        }
        let mut writer = opts.open(&write_path).await?;
        if offset > 0 {
            writer.seek(SeekFrom::Start(offset)).await?;
        }
        if let Some(record) = &record {
            record.save();
        }

        let copy_res = copy_stream(
            &mut reader,
            &mut writer,
            StreamCopyParams {
                item_id,
                direction: TransferDirection::Download,
                source: remote_path.to_string(),
                destination: effective_local_path.to_string_lossy().into_owned(),
                initial_offset: offset,
                total_bytes,
                speed_limit_bps: options.speed_limit_bps,
                speed_limit_override: hooks.speed_limit_override,
                crlf_transform: if ascii {
                    #[cfg(windows)]
                    {
                        Some(CrlfTransform::ToCrLf)
                    }
                    #[cfg(not(windows))]
                    {
                        Some(CrlfTransform::ToLf)
                    }
                } else {
                    None
                },
                strip_utf8_bom: false,
                pause_flag: hooks.pause,
                secondary_pause: hooks.secondary_pause,
            },
            progress_tx,
            cancel,
        )
        .await;

        let copy_res = match copy_res {
            Ok(n) => finish_writing(&mut writer).await.map(|()| n),
            Err(err) => Err(err),
        };

        let transferred = match copy_res {
            Ok(n) => {
                drop(writer);
                n
            }
            Err(err) => {
                drop(writer);
                if let Some(record) = &record {
                    if matches!(err, CoreError::Cancelled) {
                        let _ = tokio::fs::remove_file(&write_path).await;
                        record.remove();
                    }
                } else if offset == 0 {
                    // As in the original, do not leave an incomplete file under the final name.
                    // It would look newer than the source and a synchronization would copy it back.
                    let _ = tokio::fs::remove_file(&write_path).await;
                }
                return Err(err);
            }
        };

        if let Some(record) = &record {
            if effective_overwrite == OverwritePolicy::Overwrite {
                clear_readonly_on_windows(&target_path);
            }
            // Replaces an existing file.
            tokio::fs::rename(&write_path, &target_path).await?;
            record.remove();
        }

        if options.preserve_timestamp {
            if let Some(mtime) = remote_meta.modified {
                if let Ok(f) = std::fs::File::options().write(true).open(&effective_local_path) {
                    let _ = f.set_modified(mtime);
                }
            }
        }

        if options.preserve_permissions {
            if let Some(perms) = remote_meta.permissions {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &effective_local_path,
                        std::fs::Permissions::from_mode(perms.mode() & 0o7777),
                    );
                }
                #[cfg(not(unix))]
                {
                    if let Ok(meta) = std::fs::metadata(&effective_local_path) {
                        let mut p = meta.permissions();
                        p.set_readonly((perms.mode() & 0o200) == 0);
                        let _ = std::fs::set_permissions(&effective_local_path, p);
                    }
                }
            }
        }

        emit_progress(
            progress_tx,
            item_id,
            TransferDirection::Download,
            remote_path.to_string(),
            effective_local_path.to_string_lossy().into_owned(),
            total_bytes,
            total_bytes,
            0,
            TransferStatus::Completed,
            None,
        );

        Ok(FileTransferOutcome::Transferred(transferred))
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
        mut hooks: TransferHooks,
        delete_source: bool,
    ) -> CoreResult<TransferSummary> {
        if hooks.sticky_overwrite.is_none() {
            hooks.sticky_overwrite = Some(Arc::new(std::sync::Mutex::new(None)));
        }
        options.mask.ensure_valid()?;
        let mask = options
            .mask
            .rooted_at(&[&local_dir.to_string_lossy(), remote_dir]);
        let mut summary = TransferSummary {
            files_transferred: 0,
            bytes_transferred: 0,
            skipped: 0,
        };
        let mut stack = vec![UploadDir {
            local: local_dir.to_path_buf(),
            remote: remote_dir.to_string(),
            rel: String::new(),
            remote_chain: vec![remote_dir.to_string()],
            links: LinkTrail::default(),
        }];
        let mut created_remote_dirs: HashSet<String> = HashSet::new();
        let mut visited_local_dirs: Vec<PathBuf> = Vec::new();

        while let Some(UploadDir {
            local: cur_local,
            remote: cur_remote,
            rel: rel_prefix,
            remote_chain: dir_chain,
            links,
        }) = stack.pop()
        {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            if !options.exclude_empty_dirs
                && (rel_prefix.is_empty() || mask.matches_rel_path(&rel_prefix, true))
            {
                ensure_remote_dir_chain(fs.as_ref(), &dir_chain, &mut created_remote_dirs).await?;
            }
            // Never delete what is stored elsewhere and only reachable by a link.
            let delete_source = delete_source && links.is_empty();
            if delete_source {
                visited_local_dirs.push(cur_local.clone());
            }

            let mut rd = tokio::fs::read_dir(&cur_local).await?;
            while let Some(entry) = rd.next_entry().await? {
                if cancel.is_cancelled() {
                    return Err(CoreError::Cancelled);
                }
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                let node = LocalNode::read(&path).await?;
                let is_link = node.is_link();
                if options.exclude_hidden && is_hidden_local(&name, &node.own) {
                    summary.skipped += 1;
                    continue;
                }
                let Some(meta) = node.target else {
                    warn!(path = %path.display(), "Skipping broken symbolic link");
                    summary.skipped += 1;
                    continue;
                };
                let child_rel = if rel_prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{rel_prefix}/{name}")
                };
                let cased_name = apply_filename_case(&name, options.filename_case);
                let target_remote = join_remote_path(&cur_remote, &cased_name);
                if meta.is_dir() {
                    if !mask.should_descend_dir(&child_rel) {
                        summary.skipped += 1;
                        continue;
                    }
                    let child_links = if is_link {
                        links.follow(&cur_local, &path)
                    } else {
                        Some(links.clone())
                    };
                    let Some(child_links) = child_links else {
                        warn!(path = %path.display(), "Skipping link leading back to its parent directory");
                        summary.skipped += 1;
                        continue;
                    };
                    let mut child_chain = dir_chain.clone();
                    child_chain.push(target_remote.clone());
                    stack.push(UploadDir {
                        local: path,
                        remote: target_remote,
                        rel: child_rel,
                        remote_chain: child_chain,
                        links: child_links,
                    });
                } else if meta.is_file() {
                    if !mask.matches_entry(
                        &child_rel,
                        false,
                        Some(meta.len()),
                        meta.modified().ok(),
                    ) {
                        summary.skipped += 1;
                        continue;
                    }
                    if options.exclude_empty_dirs {
                        ensure_remote_dir_chain(fs.as_ref(), &dir_chain, &mut created_remote_dirs)
                            .await?;
                    }
                    let outcome = Self::upload_file_with_hooks(
                        fs.as_ref(),
                        &path,
                        &target_remote,
                        options,
                        Uuid::new_v4(),
                        progress_tx,
                        cancel.clone(),
                        hooks.clone(),
                    )
                    .await?;
                    match outcome {
                        FileTransferOutcome::Transferred(bytes) => {
                            summary.files_transferred += 1;
                            summary.bytes_transferred += bytes;
                            if delete_source {
                                if !is_link {
                                    clear_readonly_on_windows(&path);
                                }
                                tokio::fs::remove_file(&path).await?;
                            }
                        }
                        FileTransferOutcome::Skipped => {
                            summary.skipped += 1;
                        }
                    }
                }
            }
        }

        if delete_source {
            visited_local_dirs.sort_by(|a, b| {
                b.components()
                    .count()
                    .cmp(&a.components().count())
                    .then_with(|| b.as_os_str().len().cmp(&a.as_os_str().len()))
            });
            for dir in visited_local_dirs {
                // Non-recursive removal: ignores non-empty errors so skipped/masked/symlink
                // entries are never deleted.
                let _ = tokio::fs::remove_dir(&dir).await;
            }
        }

        Ok(summary)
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
        mut hooks: TransferHooks,
        delete_source: bool,
    ) -> CoreResult<TransferSummary> {
        if hooks.sticky_overwrite.is_none() {
            hooks.sticky_overwrite = Some(Arc::new(std::sync::Mutex::new(None)));
        }
        options.mask.ensure_valid()?;
        let mask = options
            .mask
            .rooted_at(&[&local_dir.to_string_lossy(), remote_dir]);
        let mut summary = TransferSummary {
            files_transferred: 0,
            bytes_transferred: 0,
            skipped: 0,
        };
        let mut stack: Vec<(String, PathBuf, String)> =
            vec![(remote_dir.to_string(), local_dir.to_path_buf(), String::new())];
        let mut visited_remote_dirs: Vec<String> = Vec::new();

        while let Some((cur_remote, cur_local, rel_prefix)) = stack.pop() {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            if !options.exclude_empty_dirs
                && (rel_prefix.is_empty() || mask.matches_rel_path(&rel_prefix, true))
            {
                tokio::fs::create_dir_all(&cur_local).await?;
            }
            if delete_source {
                visited_remote_dirs.push(cur_remote.clone());
            }
            let entries = fs.list_dir(&cur_remote).await?;
            // Local names used so far, as more remote names can end up with the same one.
            let mut taken: HashSet<String> = HashSet::new();
            for entry in entries {
                if cancel.is_cancelled() {
                    return Err(CoreError::Cancelled);
                }
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                if !is_safe_remote_entry_name(&entry.name) {
                    warn!(name = %entry.name, dir = %cur_remote, "Skipping unsafe remote name");
                    summary.skipped += 1;
                    continue;
                }
                if options.exclude_hidden && is_hidden_remote(&entry.name) {
                    summary.skipped += 1;
                    continue;
                }
                let child_rel = if rel_prefix.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{rel_prefix}/{}", entry.name)
                };
                let source = if entry.kind == EntryKind::Symlink {
                    match resolve_remote_link(fs.as_ref(), &entry).await? {
                        Some(target) if target.is_file() => target,
                        target => {
                            // Links to directories are not followed by default in the original.
                            warn!(path = %entry.full_path, broken = target.is_none(), "Skipping symbolic link");
                            summary.skipped += 1;
                            continue;
                        }
                    }
                } else {
                    entry.clone()
                };
                let cased_name = apply_filename_case(&entry.name, options.filename_case);
                let safe_name = sanitize_windows_filename(&cased_name);
                let target_local = cur_local.join(safe_name);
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
                    summary.skipped += 1;
                    continue;
                }
                if !taken.insert(local_name_key(&cased_name)) {
                    warn!(path = %entry.full_path, "Skipping remote file with the same local name as another one");
                    summary.skipped += 1;
                    continue;
                }
                if source.is_dir() {
                    stack.push((source.full_path, target_local, child_rel));
                } else {
                    let outcome = Self::download_file_with_hooks(
                        fs.as_ref(),
                        &source.full_path,
                        &target_local,
                        options,
                        Uuid::new_v4(),
                        progress_tx,
                        cancel.clone(),
                        hooks.clone(),
                    )
                    .await?;
                    match outcome {
                        FileTransferOutcome::Transferred(bytes) => {
                            summary.files_transferred += 1;
                            summary.bytes_transferred += bytes;
                            if delete_source {
                                fs.remove_file(&entry.full_path).await?;
                            }
                        }
                        FileTransferOutcome::Skipped => {
                            summary.skipped += 1;
                        }
                    }
                }
            }
        }

        if delete_source {
            visited_remote_dirs.sort_by(|a, b| {
                b.matches('/')
                    .count()
                    .cmp(&a.matches('/').count())
                    .then_with(|| b.len().cmp(&a.len()))
            });
            for dir in visited_remote_dirs {
                match fs.remove_dir(&dir, false).await {
                    Ok(()) => {}
                    Err(e @ CoreError::ConnectionLost(_)) | Err(e @ CoreError::Cancelled) => {
                        return Err(e);
                    }
                    Err(_) => {
                        // Ignore non-empty dir errors so skipped/masked/symlink entries stay intact.
                    }
                }
            }
        }

        Ok(summary)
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

/// Lists everything below `sources`, parents before their contents, with the same names, filters
/// and treatment of links as a download by [`TransferEngine`]. Nothing is written.
///
/// As when downloading, the filters apply to the contents of directories and not to `sources`.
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
        let source = match follow_file_link(fs, root).await? {
            Some(source) if source.is_dir() || source.is_file() => source,
            _ => continue,
        };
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

/// Directory waiting for its contents to be uploaded.
struct UploadDir {
    local: PathBuf,
    remote: String,
    rel: String,
    /// The remote directory with its parents, to be created when needed.
    remote_chain: Vec<String>,
    links: LinkTrail,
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
) -> CoreResult<()>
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

async fn copy_stream<R, W>(
    reader: &mut R,
    writer: &mut W,
    params: StreamCopyParams,
    progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
    cancel: CancellationToken,
) -> CoreResult<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let effective_limit = |override_hook: &Option<Arc<AtomicU64>>, base: Option<u64>| {
        if let Some(hook) = override_hook {
            let override_bps = hook.load(Ordering::Relaxed);
            if override_bps > 0 {
                return Some(override_bps);
            }
        }
        base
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
            res = reader.read(&mut buf[..read_cap]) => res?,
        };
        if n == 0 {
            break;
        }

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
                    .await?;
            }
        }
        write_transformed_bytes(writer, chunk, params.crlf_transform, &mut prev_was_cr).await?;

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
        write_transformed_bytes(writer, &pending, params.crlf_transform, &mut prev_was_cr).await?;
    }

    if prev_was_cr && matches!(params.crlf_transform, Some(CrlfTransform::ToLf)) {
        writer.write_all(b"\r").await?;
    }

    Ok(transferred_this_run)
}

async fn finish_writing<W>(writer: &mut W) -> CoreResult<()>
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
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
    async fn cancelled_upload_removes_filepart() {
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
            // Dragged itself, so the mask does not apply.
            "top.log=1".into(),
        ];
        expected.sort();
        assert_eq!(list(plan), expected);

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
}
