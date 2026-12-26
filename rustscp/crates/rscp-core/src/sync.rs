use crate::error::{CoreError, CoreResult};
use crate::fs::RemoteFileSystem;
use crate::local::{local_name_key, sanitize_windows_filename, LinkTrail, LocalNode};
use crate::masks::FileMask;
use crate::model::{join_remote_path, EntryKind, RemoteEntry, TimePrecision};
use crate::transfer::{
    apply_case_to_local_path, resolve_remote_link, FileTransferOutcome, FilenameCaseMode,
    OverwritePolicy, TransferEngine, TransferOptions, TransferProgress, FILEPART_SUFFIX,
};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncDirection {
    Remote,
    Local,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncCriterion {
    Time,
    Size,
    Both,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncOptions {
    pub direction: SyncDirection,
    pub criterion: SyncCriterion,
    pub delete_extraneous: bool,
    pub mirror: bool,
    pub mask: FileMask,
    pub transfer_options: TransferOptions,
    /// Optional time offset in seconds to apply to remote timestamps (for timezone drift)
    pub time_offset_secs: i64,
    #[serde(default = "default_true")]
    pub recursive: bool,
    #[serde(default)]
    pub existing_only: bool,
    #[serde(default)]
    pub sync_on_start: bool,
    #[serde(default)]
    pub timestamps_only: bool,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            direction: SyncDirection::Remote,
            criterion: SyncCriterion::Time,
            delete_extraneous: false,
            mirror: false,
            mask: FileMask::default(),
            transfer_options: TransferOptions::default(),
            time_offset_secs: 0,
            recursive: true,
            existing_only: false,
            sync_on_start: false,
            timestamps_only: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncActionKind {
    UploadNew,
    UploadUpdate,
    DownloadNew,
    DownloadUpdate,
    DeleteRemote,
    DeleteLocal,
    MkDirRemote,
    MkDirLocal,
    UpdateTimestampRemote,
    UpdateTimestampLocal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncChecklistItem {
    /// Path as spelled on the remote side, if the item exists there. The local path is derived
    /// from it the same way as when downloading.
    pub relative_path: String,
    pub is_dir: bool,
    pub kind: SyncActionKind,
    pub local_size: Option<u64>,
    pub remote_size: Option<u64>,
    pub local_mtime: Option<SystemTime>,
    pub remote_mtime: Option<SystemTime>,
    pub selected: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SyncSummary {
    pub uploaded: u64,
    pub downloaded: u64,
    pub deleted_remote: u64,
    pub deleted_local: u64,
    pub dirs_created: u64,
}

#[derive(Debug, Clone)]
struct EntrySnap {
    /// Relative path as spelled on its side.
    rel: String,
    is_dir: bool,
    size: u64,
    mtime: Option<SystemTime>,
    precision: TimePrecision,
}

pub struct SyncEngine;

impl SyncEngine {
    /// Scan both local and remote trees and return an interactive preview checklist.
    pub async fn compute_checklist(
        fs: &dyn RemoteFileSystem,
        local_root: &Path,
        remote_root: &str,
        options: &SyncOptions,
    ) -> CoreResult<Vec<SyncChecklistItem>> {
        options.mask.ensure_valid()?;
        let mask = options
            .mask
            .rooted_at(&[&local_root.to_string_lossy(), remote_root]);
        let local = collect_local_tree(local_root, &mask, options.recursive).await?;
        let remote =
            collect_remote_tree(fs, remote_root, &mask, options.recursive, &local).await?;

        let all_keys: BTreeSet<&String> =
            local.entries.keys().chain(remote.entries.keys()).collect();
        // A file on one side and a directory on the other; nothing below can be synchronized.
        let mut mismatched: HashSet<&str> = HashSet::new();

        let mut checklist = Vec::new();
        let skip_new = options.existing_only || options.timestamps_only;
        let effective_criterion = if options.timestamps_only {
            SyncCriterion::Time
        } else {
            options.criterion
        };
        let upload_update_kind = if options.timestamps_only {
            SyncActionKind::UpdateTimestampRemote
        } else {
            SyncActionKind::UploadUpdate
        };
        let download_update_kind = if options.timestamps_only {
            SyncActionKind::UpdateTimestampLocal
        } else {
            SyncActionKind::DownloadUpdate
        };

        for key in all_keys {
            // What exists on either side, but is not synchronized, must not look like missing.
            if local.is_blocked(key)
                || remote.is_blocked(key)
                || self_and_ancestors(key).any(|k| mismatched.contains(k))
            {
                continue;
            }
            let l = local.entries.get(key);
            let r = remote.entries.get(key);
            match (l, r) {
                (Some(ls), None) => match options.direction {
                    SyncDirection::Remote | SyncDirection::Both => {
                        if remote.linked_dirs.contains(key) {
                            // As in the original, files are uploaded to the linked directory.
                            if !ls.is_dir {
                                warn!(path = %ls.rel, "Sync conflict: remote directory link has the name of a local file; skipping entry");
                            }
                            continue;
                        }
                        if skip_new {
                            continue;
                        }
                        let rel = remote.rel_for_new(key, &ls.rel);
                        let kind = if ls.is_dir {
                            SyncActionKind::MkDirRemote
                        } else {
                            SyncActionKind::UploadNew
                        };
                        checklist.push(SyncChecklistItem {
                            relative_path: rel,
                            is_dir: ls.is_dir,
                            kind,
                            local_size: Some(ls.size),
                            remote_size: None,
                            local_mtime: ls.mtime,
                            remote_mtime: None,
                            selected: true,
                        });
                    }
                    SyncDirection::Local => {
                        if options.delete_extraneous && !options.timestamps_only {
                            if local.is_linked(key) || remote.is_linked(key) {
                                warn!(path = %ls.rel, "Not deleting local file, as its directory is a link on one of the sides");
                                continue;
                            }
                            checklist.push(SyncChecklistItem {
                                relative_path: ls.rel.clone(),
                                is_dir: ls.is_dir,
                                kind: SyncActionKind::DeleteLocal,
                                local_size: Some(ls.size),
                                remote_size: None,
                                local_mtime: ls.mtime,
                                remote_mtime: None,
                                selected: true,
                            });
                        }
                    }
                },
                (None, Some(rs)) => match options.direction {
                    SyncDirection::Local | SyncDirection::Both => {
                        if skip_new {
                            continue;
                        }
                        let kind = if rs.is_dir {
                            SyncActionKind::MkDirLocal
                        } else {
                            SyncActionKind::DownloadNew
                        };
                        checklist.push(SyncChecklistItem {
                            relative_path: rs.rel.clone(),
                            is_dir: rs.is_dir,
                            kind,
                            local_size: None,
                            remote_size: Some(rs.size),
                            local_mtime: None,
                            remote_mtime: rs.mtime,
                            selected: true,
                        });
                    }
                    SyncDirection::Remote => {
                        if options.delete_extraneous && !options.timestamps_only {
                            checklist.push(SyncChecklistItem {
                                relative_path: rs.rel.clone(),
                                is_dir: rs.is_dir,
                                kind: SyncActionKind::DeleteRemote,
                                local_size: None,
                                remote_size: Some(rs.size),
                                local_mtime: None,
                                remote_mtime: rs.mtime,
                                selected: true,
                            });
                        }
                    }
                },
                (Some(ls), Some(rs)) => {
                    let rel = &rs.rel;
                    if ls.is_dir && rs.is_dir {
                        continue;
                    }
                    if ls.is_dir != rs.is_dir {
                        warn!(
                            path = %rel,
                            local_is_dir = ls.is_dir,
                            remote_is_dir = rs.is_dir,
                            "Sync conflict: file vs directory type mismatch; skipping entry"
                        );
                        mismatched.insert(key);
                        continue;
                    }
                    let diff = compare_entries(ls, rs, effective_criterion, options.time_offset_secs);
                    match (options.direction, diff) {
                        (SyncDirection::Remote, DiffResult::LocalNewer)
                        | (SyncDirection::Remote, DiffResult::Different) => {
                            checklist.push(SyncChecklistItem {
                                relative_path: rel.clone(),
                                is_dir: false,
                                kind: upload_update_kind,
                                local_size: Some(ls.size),
                                remote_size: Some(rs.size),
                                local_mtime: ls.mtime,
                                remote_mtime: rs.mtime,
                                selected: true,
                            });
                        }
                        (SyncDirection::Remote, DiffResult::RemoteNewer) if options.mirror => {
                            checklist.push(SyncChecklistItem {
                                relative_path: rel.clone(),
                                is_dir: false,
                                kind: upload_update_kind,
                                local_size: Some(ls.size),
                                remote_size: Some(rs.size),
                                local_mtime: ls.mtime,
                                remote_mtime: rs.mtime,
                                selected: true,
                            });
                        }
                        (SyncDirection::Local, DiffResult::RemoteNewer)
                        | (SyncDirection::Local, DiffResult::Different) => {
                            checklist.push(SyncChecklistItem {
                                relative_path: rel.clone(),
                                is_dir: false,
                                kind: download_update_kind,
                                local_size: Some(ls.size),
                                remote_size: Some(rs.size),
                                local_mtime: ls.mtime,
                                remote_mtime: rs.mtime,
                                selected: true,
                            });
                        }
                        (SyncDirection::Local, DiffResult::LocalNewer) if options.mirror => {
                            checklist.push(SyncChecklistItem {
                                relative_path: rel.clone(),
                                is_dir: false,
                                kind: download_update_kind,
                                local_size: Some(ls.size),
                                remote_size: Some(rs.size),
                                local_mtime: ls.mtime,
                                remote_mtime: rs.mtime,
                                selected: true,
                            });
                        }
                        (SyncDirection::Both, DiffResult::LocalNewer) => {
                            checklist.push(SyncChecklistItem {
                                relative_path: rel.clone(),
                                is_dir: false,
                                kind: upload_update_kind,
                                local_size: Some(ls.size),
                                remote_size: Some(rs.size),
                                local_mtime: ls.mtime,
                                remote_mtime: rs.mtime,
                                selected: true,
                            });
                        }
                        (SyncDirection::Both, DiffResult::RemoteNewer) => {
                            checklist.push(SyncChecklistItem {
                                relative_path: rel.clone(),
                                is_dir: false,
                                kind: download_update_kind,
                                local_size: Some(ls.size),
                                remote_size: Some(rs.size),
                                local_mtime: ls.mtime,
                                remote_mtime: rs.mtime,
                                selected: true,
                            });
                        }
                        (SyncDirection::Both, DiffResult::Different) => {
                            // Use raw mtime tie-breaker (adjusted for time_offset_secs) so
                            // differing files in bidirectional sync are never silently dropped.
                            let remote_adj = rs
                                .mtime
                                .map(|m| apply_time_offset(m, options.time_offset_secs));
                            let kind = match (ls.mtime, remote_adj) {
                                (Some(lm), Some(rm)) if rm > lm => download_update_kind,
                                (None, Some(_)) => download_update_kind,
                                _ => upload_update_kind,
                            };
                            checklist.push(SyncChecklistItem {
                                relative_path: rel.clone(),
                                is_dir: false,
                                kind,
                                local_size: Some(ls.size),
                                remote_size: Some(rs.size),
                                local_mtime: ls.mtime,
                                remote_mtime: rs.mtime,
                                selected: true,
                            });
                        }
                        _ => {}
                    }
                }
                (None, None) => {}
            }
        }

        // Order: create dirs shallow->deep, then uploads/downloads, then delete files before dirs (dirs deepest-first)
        checklist.sort_by(compare_checklist_order);

        Ok(checklist)
    }

    pub async fn execute_checklist(
        fs: &dyn RemoteFileSystem,
        local_root: &Path,
        remote_root: &str,
        items: &[SyncChecklistItem],
        options: &SyncOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
    ) -> CoreResult<SyncSummary> {
        let mut summary = SyncSummary::default();
        let mut ordered: Vec<&SyncChecklistItem> = items.iter().filter(|i| i.selected).collect();
        ordered.sort_by(|a, b| compare_checklist_order(a, b));
        // What was created by this run, so that it cannot be deleted under another spelling.
        let mut written_local: HashSet<PathBuf> = HashSet::new();
        let mut written_remote: HashSet<String> = HashSet::new();

        for item in ordered {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            validate_remote_rel_path(&item.relative_path)?;
            let local_path =
                existing_local_name(safe_local_sync_path(local_root, &item.relative_path)?);
            let remote_path = join_remote_path(remote_root, &item.relative_path);

            let mut xfer_opts = options.transfer_options.clone();
            match item.kind {
                SyncActionKind::UploadUpdate | SyncActionKind::DownloadUpdate => {
                    xfer_opts.overwrite = OverwritePolicy::Overwrite;
                    // Update the existing file, whatever the case of its name is.
                    xfer_opts.filename_case = FilenameCaseMode::Unchanged;
                }
                // The target was not there when comparing. If it is there now, or if it is in
                // a linked directory, which is not compared, do not replace a newer file.
                SyncActionKind::UploadNew | SyncActionKind::DownloadNew
                    if xfer_opts.overwrite == OverwritePolicy::Overwrite && !options.mirror =>
                {
                    xfer_opts.overwrite = OverwritePolicy::NewerOnly;
                }
                _ => {}
            }

            match item.kind {
                SyncActionKind::MkDirRemote => {
                    match fs.mkdir(&remote_path).await {
                        Ok(()) => {
                            summary.dirs_created += 1;
                        }
                        Err(CoreError::AlreadyExists(_)) => {}
                        Err(CoreError::Io(ref e))
                            if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(e),
                    }
                    written_remote.insert(remote_path.to_lowercase());
                }
                SyncActionKind::MkDirLocal => {
                    tokio::fs::create_dir_all(&local_path).await?;
                    summary.dirs_created += 1;
                    written_local.extend(tokio::fs::canonicalize(&local_path).await);
                }
                SyncActionKind::UploadNew | SyncActionKind::UploadUpdate => {
                    let outcome = TransferEngine::upload_file_detailed(
                        fs,
                        &local_path,
                        &remote_path,
                        &xfer_opts,
                        Uuid::new_v4(),
                        progress_tx,
                        cancel.clone(),
                        None,
                    )
                    .await?;
                    if outcome != FileTransferOutcome::Skipped {
                        summary.uploaded += 1;
                    }
                    written_remote.insert(remote_path.to_lowercase());
                }
                SyncActionKind::DownloadNew | SyncActionKind::DownloadUpdate => {
                    let outcome = TransferEngine::download_file_detailed(
                        fs,
                        &remote_path,
                        &local_path,
                        &xfer_opts,
                        Uuid::new_v4(),
                        progress_tx,
                        cancel.clone(),
                        None,
                    )
                    .await?;
                    if outcome != FileTransferOutcome::Skipped {
                        summary.downloaded += 1;
                    }
                    let written = apply_case_to_local_path(&local_path, xfer_opts.filename_case);
                    written_local.extend(tokio::fs::canonicalize(&written).await);
                }
                SyncActionKind::UpdateTimestampRemote => {
                    let mtime = match item.local_mtime {
                        Some(m) => Some(m),
                        None => tokio::fs::metadata(&local_path)
                            .await
                            .ok()
                            .and_then(|m| m.modified().ok()),
                    };
                    if let Some(m) = mtime {
                        let target_mtime =
                            apply_time_offset(m, options.time_offset_secs.saturating_neg());
                        fs.set_modified(&remote_path, target_mtime).await?;
                    }
                }
                SyncActionKind::UpdateTimestampLocal => {
                    let mtime = match item.remote_mtime {
                        Some(m) => Some(m),
                        None => fs.stat(&remote_path).await.ok().and_then(|e| e.modified),
                    };
                    if let Some(m) = mtime {
                        let target_mtime = apply_time_offset(m, options.time_offset_secs);
                        let p = local_path.clone();
                        tokio::task::spawn_blocking(move || {
                            std::fs::OpenOptions::new()
                                .write(true)
                                .open(&p)?
                                .set_modified(target_mtime)
                        })
                        .await
                        .map_err(|e| CoreError::Io(std::io::Error::other(e)))??;
                    }
                }
                SyncActionKind::DeleteRemote
                    if written_remote.contains(&remote_path.to_lowercase()) =>
                {
                    warn!(path = %remote_path, "Not deleting remote file created by this synchronization");
                }
                SyncActionKind::DeleteLocal
                    if tokio::fs::canonicalize(&local_path)
                        .await
                        .is_ok_and(|path| written_local.contains(&path)) =>
                {
                    warn!(path = %local_path.display(), "Not deleting local file created by this synchronization");
                }
                SyncActionKind::DeleteRemote => {
                    if item.is_dir {
                        match fs.remove_dir(&remote_path, false).await {
                            Ok(()) => {
                                summary.deleted_remote += 1;
                            }
                            Err(ref e) if is_ignorable_rmdir_error(e) => {}
                            Err(e) => return Err(e),
                        }
                    } else {
                        match fs.remove_file(&remote_path).await {
                            Ok(()) => {
                                summary.deleted_remote += 1;
                            }
                            Err(CoreError::NotFound(_)) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
                SyncActionKind::DeleteLocal => {
                    if item.is_dir {
                        match tokio::fs::remove_dir(&local_path).await {
                            Ok(()) => {
                                summary.deleted_local += 1;
                            }
                            Err(ref e)
                                if e.kind() == std::io::ErrorKind::NotFound
                                    || is_local_dir_not_empty(e) => {}
                            Err(e) => return Err(CoreError::Io(e)),
                        }
                    } else {
                        match tokio::fs::remove_file(&local_path).await {
                            Ok(()) => {
                                summary.deleted_local += 1;
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => return Err(CoreError::Io(e)),
                        }
                    }
                }
            }
        }
        Ok(summary)
    }
}

fn action_order(kind: SyncActionKind) -> u8 {
    match kind {
        SyncActionKind::MkDirRemote | SyncActionKind::MkDirLocal => 0,
        SyncActionKind::UploadNew
        | SyncActionKind::UploadUpdate
        | SyncActionKind::DownloadNew
        | SyncActionKind::DownloadUpdate
        | SyncActionKind::UpdateTimestampRemote
        | SyncActionKind::UpdateTimestampLocal => 1,
        SyncActionKind::DeleteRemote | SyncActionKind::DeleteLocal => 2,
    }
}

fn compare_checklist_order(a: &SyncChecklistItem, b: &SyncChecklistItem) -> std::cmp::Ordering {
    action_order(a.kind)
        .cmp(&action_order(b.kind))
        .then_with(|| {
            if matches!(
                a.kind,
                SyncActionKind::DeleteLocal | SyncActionKind::DeleteRemote
            ) {
                // Delete files before directories, and directories deepest-first.
                a.is_dir
                    .cmp(&b.is_dir)
                    .then_with(|| {
                        b.relative_path
                            .matches('/')
                            .count()
                            .cmp(&a.relative_path.matches('/').count())
                    })
                    .then_with(|| b.relative_path.len().cmp(&a.relative_path.len()))
                    .then_with(|| a.relative_path.cmp(&b.relative_path))
            } else {
                a.relative_path
                    .matches('/')
                    .count()
                    .cmp(&b.relative_path.matches('/').count())
                    .then_with(|| a.relative_path.cmp(&b.relative_path))
            }
        })
}

fn is_safe_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

/// Files being transferred are never synchronized.
fn is_partial_transfer_name(name: &str) -> bool {
    name.to_lowercase().ends_with(FILEPART_SUFFIX)
}

/// `a/b/c`, `a/b`, `a`
fn self_and_ancestors(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |p| p.rsplit_once('/').map(|(parent, _)| parent))
}

fn join_rel(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

/// `path` with its last component spelled as on the disk, where the case does not matter.
fn existing_local_name(path: PathBuf) -> PathBuf {
    if !cfg!(windows) {
        return path;
    }
    let real = std::fs::canonicalize(&path).ok();
    match (path.file_name(), real.as_deref().and_then(Path::file_name)) {
        (Some(name), Some(real))
            if name != real
                && name.to_string_lossy().to_lowercase()
                    == real.to_string_lossy().to_lowercase() =>
        {
            path.with_file_name(real)
        }
        _ => path,
    }
}

fn validate_remote_rel_path(relative_path: &str) -> CoreResult<()> {
    if relative_path.is_empty() || relative_path.starts_with('/') || relative_path.contains('\0') {
        return Err(CoreError::InvalidPath(format!(
            "Unsafe relative sync path: {relative_path}"
        )));
    }
    for seg in relative_path.split(['/', '\\']) {
        if seg == ".." {
            return Err(CoreError::InvalidPath(format!(
                "Path traversal rejected in sync path: {relative_path}"
            )));
        }
    }
    Ok(())
}

fn safe_local_sync_path(local_root: &Path, relative_path: &str) -> CoreResult<PathBuf> {
    let mut out = local_root.to_path_buf();
    let mut pushed = false;
    for raw_seg in relative_path.split(['/', '\\']) {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        if raw_seg == ".." || raw_seg.contains('\0') {
            return Err(CoreError::InvalidPath(format!(
                "Unsafe relative sync path: {relative_path}"
            )));
        }
        let sanitized = sanitize_windows_filename(raw_seg);
        if sanitized == "." || sanitized == ".." {
            return Err(CoreError::InvalidPath(format!(
                "Unsafe sanitized sync component in: {relative_path}"
            )));
        }
        let seg_path = Path::new(&sanitized);
        let mut comps = seg_path.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(c)), None) => {
                out.push(c);
                pushed = true;
            }
            _ => {
                return Err(CoreError::InvalidPath(format!(
                    "Non-normal sync path component in: {relative_path}"
                )));
            }
        }
    }
    if !pushed {
        return Err(CoreError::InvalidPath(format!(
            "Empty relative sync path: {relative_path}"
        )));
    }
    Ok(out)
}

fn apply_time_offset(t: SystemTime, offset_secs: i64) -> SystemTime {
    if offset_secs >= 0 {
        t.checked_add(Duration::from_secs(offset_secs as u64))
            .unwrap_or(t)
    } else {
        t.checked_sub(Duration::from_secs(offset_secs.unsigned_abs()))
            .unwrap_or(t)
    }
}

fn is_local_dir_not_empty(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        return false;
    }
    #[cfg(windows)]
    if e.raw_os_error() == Some(145) {
        return true;
    }
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(39) | Some(66) | Some(17)) {
        return true;
    }
    e.to_string().to_ascii_lowercase().contains("not empty")
}

fn is_ignorable_rmdir_error(err: &CoreError) -> bool {
    match err {
        CoreError::NotFound(_) => true,
        CoreError::Io(e) => e.kind() == std::io::ErrorKind::NotFound || is_local_dir_not_empty(e),
        CoreError::Protocol(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("not empty")
                || lower.contains("non-empty")
                || lower.contains("failure")
                || lower.contains("550")
        }
        CoreError::ConnectionLost(_)
        | CoreError::PermissionDenied { .. }
        | CoreError::Cancelled => false,
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffResult {
    Same,
    LocalNewer,
    RemoteNewer,
    Different,
}

fn to_unix_secs(t: Option<SystemTime>) -> Option<i64> {
    t.and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
}

fn compare_entries(
    local: &EntrySnap,
    remote: &EntrySnap,
    criterion: SyncCriterion,
    time_offset_secs: i64,
) -> DiffResult {
    let size_diff = local.size != remote.size;
    let lt = to_unix_secs(local.mtime);
    let rt = to_unix_secs(remote.mtime).map(|t| t + time_offset_secs);

    let time_cmp = match (lt, rt) {
        (Some(l), Some(r)) => remote.precision.compare(l, r) as i32,
        _ => 0,
    };

    match criterion {
        SyncCriterion::Time => {
            if time_cmp > 0 {
                DiffResult::LocalNewer
            } else if time_cmp < 0 {
                DiffResult::RemoteNewer
            } else {
                DiffResult::Same
            }
        }
        SyncCriterion::Size => {
            if size_diff {
                DiffResult::Different
            } else {
                DiffResult::Same
            }
        }
        SyncCriterion::Both => {
            if time_cmp > 0 {
                DiffResult::LocalNewer
            } else if time_cmp < 0 {
                DiffResult::RemoteNewer
            } else if size_diff {
                DiffResult::Different
            } else {
                DiffResult::Same
            }
        }
    }
}

/// One side of the comparison. The keys are relative paths where each name is replaced by its
/// [`local_name_key`], so that they are the same for matching names on both sides.
#[derive(Default)]
struct TreeScan {
    entries: BTreeMap<String, EntrySnap>,
    /// What exists on this side, but is not synchronized: excluded, unreadable or special files,
    /// broken links... The value tells whether it applies also to everything below.
    blocked: HashMap<String, bool>,
    /// Spelling of the paths of directories.
    dirs: HashMap<String, String>,
    /// Directories which are symbolic links. Nothing is deleted in them.
    linked_dirs: HashSet<String>,
}

impl TreeScan {
    fn block_tree(&mut self, key: String) {
        self.blocked.insert(key, true);
    }

    fn is_blocked(&self, key: &str) -> bool {
        self.blocked.contains_key(key)
            || self_and_ancestors(key).any(|k| self.blocked.get(k) == Some(&true))
    }

    fn is_linked(&self, key: &str) -> bool {
        self_and_ancestors(key).any(|k| self.linked_dirs.contains(k))
    }

    /// Path for a new item, in the directories that exist on this side already.
    fn rel_for_new(&self, key: &str, other_rel: &str) -> String {
        let mut new_part = other_rel.len();
        for key in self_and_ancestors(key).skip(1) {
            new_part = other_rel[..new_part].rfind('/').unwrap_or(0);
            if let Some(dir) = self.dirs.get(key) {
                return format!("{dir}{}", &other_rel[new_part..]);
            }
        }
        other_rel.to_string()
    }

    fn add_dir(
        &mut self,
        key: &str,
        rel: &str,
        mtime: Option<SystemTime>,
        mask: &FileMask,
    ) {
        self.dirs.insert(key.to_string(), rel.to_string());
        if mask.matches_rel_path(rel, true) {
            self.entries.insert(
                key.to_string(),
                EntrySnap {
                    rel: rel.to_string(),
                    is_dir: true,
                    size: 0,
                    mtime,
                    precision: TimePrecision::Second,
                },
            );
        } else {
            self.blocked.insert(key.to_string(), false);
        }
    }

    fn add_file(
        &mut self,
        key: String,
        rel: String,
        size: u64,
        mtime: Option<SystemTime>,
        precision: TimePrecision,
        mask: &FileMask,
    ) {
        if mask.matches_entry(&rel, false, Some(size), mtime) {
            self.entries.insert(
                key,
                EntrySnap {
                    rel,
                    is_dir: false,
                    size,
                    mtime,
                    precision,
                },
            );
        } else {
            self.block_tree(key);
        }
    }
}

struct LocalDir {
    path: PathBuf,
    rel: String,
    key: String,
    links: LinkTrail,
}

/// As in the original, a missing or unreadable directory is an error. Only a subdirectory that
/// disappears in the meantime is left out, together with its counterpart.
async fn collect_local_tree(
    root: &Path,
    mask: &FileMask,
    recursive: bool,
) -> CoreResult<TreeScan> {
    match tokio::fs::metadata(root).await {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(CoreError::InvalidPath(format!(
                "Not a directory: {}",
                root.display()
            )))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CoreError::NotFound(root.display().to_string()))
        }
        Err(e) => return Err(e.into()),
    }

    let mut scan = TreeScan::default();
    let mut stack = vec![LocalDir {
        path: root.to_path_buf(),
        rel: String::new(),
        key: String::new(),
        links: LinkTrail::default(),
    }];
    while let Some(dir) = stack.pop() {
        let mut rd = match tokio::fs::read_dir(&dir.path).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !dir.key.is_empty() => {
                warn!(path = %dir.path.display(), "Directory disappeared during synchronization scan; skipping it");
                scan.block_tree(dir.key);
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let mut names: HashSet<String> = HashSet::new();
        while let Some(entry) = rd.next_entry().await? {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_partial_transfer_name(&name) {
                continue;
            }
            let name_key = local_name_key(&name);
            let key = join_rel(&dir.key, &name_key);
            let rel = join_rel(&dir.rel, &name);
            // Names that would be changed when downloading cannot be addressed by a remote path.
            if !is_safe_entry_name(&name)
                || sanitize_windows_filename(&name) != name
                || entry.file_name().to_str().is_none()
                || !names.insert(name_key)
            {
                warn!(path = %path.display(), "Skipping local name that cannot be matched with a remote one");
                scan.block_tree(key);
                continue;
            }
            let node = match LocalNode::read(&path).await {
                Ok(node) => node,
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "Skipping unreadable local file");
                    scan.block_tree(key);
                    continue;
                }
            };
            let is_link = node.is_link();
            let Some(meta) = node.target else {
                warn!(path = %path.display(), "Skipping broken symbolic link");
                scan.block_tree(key);
                continue;
            };
            if meta.is_dir() {
                if !recursive || !mask.should_descend_dir(&rel) {
                    scan.block_tree(key);
                    continue;
                }
                let links = if is_link {
                    let Some(links) = dir.links.follow(&dir.path, &path) else {
                        warn!(path = %path.display(), "Skipping link leading back to its parent directory");
                        scan.block_tree(key);
                        continue;
                    };
                    scan.linked_dirs.insert(key.clone());
                    links
                } else {
                    dir.links.clone()
                };
                scan.add_dir(&key, &rel, meta.modified().ok(), mask);
                stack.push(LocalDir {
                    path,
                    rel,
                    key,
                    links,
                });
            } else if meta.is_file() {
                scan.add_file(key, rel, meta.len(), meta.modified().ok(), TimePrecision::Second, mask);
            } else {
                scan.block_tree(key);
            }
        }
    }
    Ok(scan)
}

/// Lists a remote directory. Some servers answer with an empty listing when it does not exist.
async fn list_existing_dir(
    fs: &dyn RemoteFileSystem,
    dir: &str,
) -> CoreResult<Vec<RemoteEntry>> {
    let mut entries = fs.list_dir(dir).await?;
    entries.retain(|e| !matches!(e.name.as_str(), "" | "." | ".."));
    if entries.is_empty() {
        let entry = fs.stat(dir).await?;
        if !entry.is_dir() && entry.kind != EntryKind::Symlink {
            return Err(CoreError::InvalidPath(format!("Not a directory: {dir}")));
        }
    }
    Ok(entries)
}

/// See [`collect_local_tree`]. The local side is needed to choose among remote names that would be
/// the same locally.
async fn collect_remote_tree(
    fs: &dyn RemoteFileSystem,
    root: &str,
    mask: &FileMask,
    recursive: bool,
    local: &TreeScan,
) -> CoreResult<TreeScan> {
    let mut scan = TreeScan::default();
    let mut stack = vec![(root.to_string(), String::new(), String::new())];
    while let Some((dir, dir_rel, dir_key)) = stack.pop() {
        let listing = match list_existing_dir(fs, &dir).await {
            Ok(entries) => entries,
            Err(CoreError::NotFound(_)) if !dir_key.is_empty() => {
                warn!(dir = %dir, "Remote directory disappeared during synchronization scan; skipping it");
                scan.block_tree(dir_key);
                continue;
            }
            Err(e) => return Err(e),
        };

        let mut by_key: BTreeMap<String, RemoteEntry> = BTreeMap::new();
        for entry in listing {
            if is_partial_transfer_name(&entry.name) {
                continue;
            }
            let key = join_rel(&dir_key, &local_name_key(&entry.name));
            if !is_safe_entry_name(&entry.name) {
                warn!(name = %entry.name, dir = %dir, "Rejected unsafe remote entry name during sync scan");
                scan.block_tree(key);
                continue;
            }
            let local_name = local
                .entries
                .get(&key)
                .map(|l| l.rel.rsplit('/').next().unwrap_or_default());
            // The one spelled as the local name comes first, otherwise in a stable order.
            let rank = |e: &RemoteEntry| {
                (
                    local_name != Some(sanitize_windows_filename(&e.name).as_str()),
                    e.name.clone(),
                )
            };
            match by_key.entry(key) {
                Entry::Vacant(slot) => {
                    slot.insert(entry);
                }
                Entry::Occupied(mut slot) => {
                    let dropped = if rank(&entry) < rank(slot.get()) {
                        slot.insert(entry)
                    } else {
                        entry
                    };
                    warn!(
                        skipped = %dropped.full_path,
                        kept = %slot.get().full_path,
                        "Remote names are the same locally; synchronizing only one of them"
                    );
                }
            }
        }

        for (key, entry) in by_key {
            let rel = join_rel(&dir_rel, &entry.name);
            let is_link = entry.kind == EntryKind::Symlink;
            let target = if is_link {
                match resolve_remote_link(fs, &entry).await? {
                    Some(target) => target,
                    None => {
                        warn!(path = %entry.full_path, "Skipping broken symbolic link");
                        scan.block_tree(key);
                        continue;
                    }
                }
            } else {
                entry
            };
            if target.is_dir() {
                if !recursive || !mask.should_descend_dir(&rel) {
                    scan.block_tree(key);
                } else if is_link {
                    // Not followed by default in the original.
                    warn!(path = %rel, "Skipping symbolic link to remote directory");
                    scan.dirs.insert(key.clone(), rel);
                    scan.linked_dirs.insert(key);
                } else {
                    scan.add_dir(&key, &rel, target.modified, mask);
                    stack.push((target.full_path, rel, key));
                }
            } else if target.is_file() {
                scan.add_file(key, rel, target.size, target.modified, target.time_precision, mask);
            } else {
                scan.block_tree(key);
            }
        }
    }
    Ok(scan)
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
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

fn normalize_watch_event_rel(
    changed: &Path,
    canonical_root: &Path,
    raw_root: &Path,
) -> Option<String> {
    if let Ok(canon) = std::fs::canonicalize(changed) {
        let c = strip_windows_verbatim_prefix(&canon);
        if let Ok(rel) = c.strip_prefix(canonical_root) {
            let s = rel.to_string_lossy().replace('\\', "/");
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    let stripped = strip_windows_verbatim_prefix(changed);
    for root in [canonical_root, raw_root] {
        if let Ok(rel) = stripped.strip_prefix(root) {
            let s = rel.to_string_lossy().replace('\\', "/");
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    #[cfg(windows)]
    {
        let s_str = stripped.to_string_lossy();
        for root in [canonical_root, raw_root] {
            let r_str = root.to_string_lossy();
            let r_trim = r_str.trim_end_matches(['\\', '/']);
            if s_str.len() > r_trim.len()
                && s_str[..r_trim.len()].eq_ignore_ascii_case(r_trim)
                && matches!(s_str.as_bytes().get(r_trim.len()), Some(b'\\') | Some(b'/'))
            {
                let rel = s_str[r_trim.len() + 1..].replace('\\', "/");
                if !rel.is_empty() {
                    return Some(rel);
                }
            }
        }
    }
    None
}

/// Live watcher implementing WinSCP's "Keep Remote Directory Up To Date".
pub struct KeepUpToDateWatcher {
    _watcher: RecommendedWatcher,
    cancel: CancellationToken,
}

impl KeepUpToDateWatcher {
    pub fn start(
        fs: Arc<dyn RemoteFileSystem>,
        local_root: PathBuf,
        remote_root: String,
        options: SyncOptions,
        log_tx: Option<mpsc::UnboundedSender<String>>,
    ) -> CoreResult<Self> {
        let raw_root = strip_windows_verbatim_prefix(&local_root);
        let canonical_root = strip_windows_verbatim_prefix(
            &std::fs::canonicalize(&local_root).unwrap_or_else(|_| local_root.clone()),
        );

        let (fs_tx, mut fs_rx) = mpsc::unbounded_channel::<PathBuf>();
        let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            if let Ok(event) = res {
                match event.kind {
                    EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_) => {
                        for p in event.paths {
                            let _ = fs_tx.send(p);
                        }
                    }
                    _ => {}
                }
            }
        })
        .map_err(|e| CoreError::Protocol(format!("Watcher init failed: {e}")))?;

        let watch_mode = if options.recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };
        watcher
            .watch(&canonical_root, watch_mode)
            .map_err(|e| CoreError::Protocol(format!("Watch failed: {e}")))?;

        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        options.mask.ensure_valid()?;
        let mask = options
            .mask
            .rooted_at(&[&raw_root.to_string_lossy(), &remote_root]);

        tokio::spawn(async move {
            if options.sync_on_start && !cancel_bg.is_cancelled() {
                let mut init_opts = options.clone();
                init_opts.direction = SyncDirection::Remote;
                if let Some(tx) = &log_tx {
                    let _ = tx.send(
                        "[KeepUpToDate] Running initial synchronization on start...".to_string(),
                    );
                }
                match SyncEngine::compute_checklist(
                    fs.as_ref(),
                    &canonical_root,
                    &remote_root,
                    &init_opts,
                )
                .await
                {
                    Ok(checklist) => {
                        match SyncEngine::execute_checklist(
                            fs.as_ref(),
                            &canonical_root,
                            &remote_root,
                            &checklist,
                            &init_opts,
                            None,
                            cancel_bg.clone(),
                        )
                        .await
                        {
                            Ok(summary) => {
                                if let Some(tx) = &log_tx {
                                    let _ = tx.send(format!(
                                        "[KeepUpToDate] Initial sync finished: {} uploaded, {} deleted, {} dirs created",
                                        summary.uploaded,
                                        summary.deleted_remote,
                                        summary.dirs_created
                                    ));
                                }
                            }
                            Err(e) => {
                                if let Some(tx) = &log_tx {
                                    let _ = tx.send(format!(
                                        "[KeepUpToDate] Initial sync error: {e}"
                                    ));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        if let Some(tx) = &log_tx {
                            let _ = tx.send(format!(
                                "[KeepUpToDate] Initial sync scan error: {e}"
                            ));
                        }
                    }
                }
            }

            let mut pending: HashSet<PathBuf> = HashSet::new();
            let debounce = Duration::from_millis(400);
            let max_wait = Duration::from_millis(2000);

            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    maybe_path = fs_rx.recv() => {
                        let Some(path) = maybe_path else { break };
                        pending.insert(path);

                        // True trailing debounce: reset 400ms timer on new events, capped at 2000ms.
                        let first_at = tokio::time::Instant::now();
                        let max_deadline = first_at + max_wait;
                        let mut idle_deadline = (first_at + debounce).min(max_deadline);
                        loop {
                            let rem = idle_deadline
                                .saturating_duration_since(tokio::time::Instant::now());
                            if rem.is_zero() {
                                break;
                            }
                            tokio::select! {
                                _ = cancel_bg.cancelled() => return,
                                _ = tokio::time::sleep(rem) => break,
                                p = fs_rx.recv() => {
                                    if let Some(p) = p {
                                        pending.insert(p);
                                        idle_deadline = (tokio::time::Instant::now() + debounce)
                                            .min(max_deadline);
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }

                        let mut dirs_to_create: HashSet<String> = HashSet::new();
                        let mut files_to_upload: BTreeMap<String, PathBuf> = BTreeMap::new();
                        let mut paths_to_delete: HashSet<String> = HashSet::new();

                        for changed in pending.drain() {
                            let Some(rel_posix) =
                                normalize_watch_event_rel(&changed, &canonical_root, &raw_root)
                            else {
                                continue;
                            };
                            if !options.recursive && rel_posix.contains('/') {
                                continue;
                            }

                            if rel_posix.rsplit('/').next().is_some_and(is_partial_transfer_name) {
                                continue;
                            }

                            match LocalNode::read(&changed).await {
                                Ok(node) => {
                                    let is_link = node.is_link();
                                    let Some(meta) = node.target else {
                                        continue;
                                    };
                                    if meta.is_dir() {
                                        if !options.recursive
                                            || !mask.should_descend_dir(&rel_posix)
                                        {
                                            continue;
                                        }
                                        let mut links = LinkTrail::default();
                                        if is_link {
                                            let parent = changed.parent().unwrap_or(&canonical_root);
                                            match links.follow(parent, &changed) {
                                                Some(followed) => links = followed,
                                                None => continue,
                                            }
                                        }
                                        if !options.existing_only
                                            && mask.matches_rel_path(&rel_posix, true)
                                        {
                                            dirs_to_create.insert(rel_posix.clone());
                                        }
                                        // Recursively walk newly created/pasted directories
                                        let mut walk =
                                            vec![(changed.clone(), rel_posix.clone(), links)];
                                        while let Some((cur_dir, cur_rel, links)) = walk.pop() {
                                            let Ok(mut rd) = tokio::fs::read_dir(&cur_dir).await
                                            else {
                                                continue;
                                            };
                                            while let Ok(Some(entry)) = rd.next_entry().await {
                                                let ep = entry.path();
                                                let ename =
                                                    entry.file_name().to_string_lossy().into_owned();
                                                if !is_safe_entry_name(&ename)
                                                    || is_partial_transfer_name(&ename)
                                                {
                                                    continue;
                                                }
                                                let Ok(enode) = LocalNode::read(&ep).await else {
                                                    continue;
                                                };
                                                let is_link = enode.is_link();
                                                let Some(emeta) = enode.target else {
                                                    continue;
                                                };
                                                let child_rel = format!("{cur_rel}/{ename}");
                                                if emeta.is_dir() {
                                                    if !mask.should_descend_dir(&child_rel) {
                                                        continue;
                                                    }
                                                    let child_links = if is_link {
                                                        links.follow(&cur_dir, &ep)
                                                    } else {
                                                        Some(links.clone())
                                                    };
                                                    let Some(child_links) = child_links else {
                                                        continue;
                                                    };
                                                    if !options.existing_only
                                                        && mask.matches_rel_path(&child_rel, true)
                                                    {
                                                        dirs_to_create.insert(child_rel.clone());
                                                    }
                                                    walk.push((ep, child_rel, child_links));
                                                } else if emeta.is_file()
                                                    && mask.matches_entry(
                                                        &child_rel,
                                                        false,
                                                        Some(emeta.len()),
                                                        emeta.modified().ok(),
                                                    )
                                                {
                                                    files_to_upload.insert(child_rel, ep);
                                                }
                                            }
                                        }
                                    } else if meta.is_file() {
                                        if !mask.matches_entry(
                                            &rel_posix,
                                            false,
                                            Some(meta.len()),
                                            meta.modified().ok(),
                                        ) {
                                            continue;
                                        }
                                        if !options.existing_only {
                                            // Ensure ancestor directories are created before uploading
                                            let mut cur = rel_posix.as_str();
                                            while let Some((parent, _)) = cur.rsplit_once('/') {
                                                if !parent.is_empty()
                                                    && mask.matches_rel_path(parent, true)
                                                {
                                                    dirs_to_create.insert(parent.to_string());
                                                }
                                                cur = parent;
                                            }
                                        }
                                        files_to_upload.insert(rel_posix, changed);
                                    }
                                }
                                // Being unreadable does not mean being deleted.
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                    if options.delete_extraneous {
                                        paths_to_delete.insert(rel_posix);
                                    }
                                }
                                Err(_) => {}
                            }
                        }

                        // 1. Create directories shallow -> deep
                        let mut sorted_dirs: Vec<String> = dirs_to_create.into_iter().collect();
                        sorted_dirs.sort_by(|a, b| {
                            a.matches('/')
                                .count()
                                .cmp(&b.matches('/').count())
                                .then_with(|| a.cmp(b))
                        });
                        for rel_dir in sorted_dirs {
                            if cancel_bg.is_cancelled() {
                                return;
                            }
                            let remote_target = join_remote_path(&remote_root, &rel_dir);
                            match fs.mkdir(&remote_target).await {
                                Ok(()) | Err(CoreError::AlreadyExists(_)) => {}
                                Err(CoreError::Io(ref e))
                                    if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                                Err(e) => {
                                    if let Some(tx) = &log_tx {
                                        let _ = tx.send(format!(
                                            "[KeepUpToDate] Error creating dir {rel_dir}: {e}"
                                        ));
                                    }
                                }
                            }
                        }

                        // 2. Upload files
                        for (rel_posix, local_path) in files_to_upload {
                            if cancel_bg.is_cancelled() {
                                return;
                            }
                            let remote_target = join_remote_path(&remote_root, &rel_posix);
                            if options.existing_only && fs.stat(&remote_target).await.is_err() {
                                continue;
                            }
                            let res = TransferEngine::upload_file(
                                fs.as_ref(),
                                &local_path,
                                &remote_target,
                                &options.transfer_options,
                                Uuid::new_v4(),
                                None,
                                cancel_bg.clone(),
                            )
                            .await;
                            if let Some(tx) = &log_tx {
                                match res {
                                    Ok(n) => {
                                        let _ = tx.send(format!(
                                            "[KeepUpToDate] Uploaded {rel_posix} ({n} bytes)"
                                        ));
                                    }
                                    Err(e) => {
                                        let _ = tx.send(format!(
                                            "[KeepUpToDate] Error uploading {rel_posix}: {e}"
                                        ));
                                    }
                                }
                            }
                        }

                        // 3. Delete deep -> shallow
                        // When the whole directory is gone (e.g. a disconnected drive), keep the remote one.
                        let root_exists = tokio::fs::metadata(&canonical_root)
                            .await
                            .is_ok_and(|meta| meta.is_dir());
                        if options.delete_extraneous && root_exists && !paths_to_delete.is_empty() {
                            let mut sorted_deletes: Vec<String> =
                                paths_to_delete.into_iter().collect();
                            sorted_deletes.sort_by(|a, b| {
                                b.matches('/')
                                    .count()
                                    .cmp(&a.matches('/').count())
                                    .then_with(|| b.len().cmp(&a.len()))
                            });
                            for rel_posix in sorted_deletes {
                                if cancel_bg.is_cancelled() {
                                    return;
                                }
                                let local_target =
                                    canonical_root.join(rel_posix.replace('/', std::path::MAIN_SEPARATOR_STR));
                                match tokio::fs::symlink_metadata(&local_target).await {
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                    // Created again in the meantime
                                    _ => continue,
                                }
                                let remote_target = join_remote_path(&remote_root, &rel_posix);
                                match fs.stat(&remote_target).await {
                                    Ok(remote_meta) => {
                                        let is_dir = remote_meta.is_dir();
                                        if !mask.matches_entry(
                                            &rel_posix,
                                            is_dir,
                                            Some(remote_meta.size),
                                            remote_meta.modified,
                                        ) {
                                            continue;
                                        }
                                        let del_res = if is_dir {
                                            fs.remove_dir(&remote_target, true).await
                                        } else {
                                            fs.remove_file(&remote_target).await
                                        };
                                        if let Some(tx) = &log_tx {
                                            match del_res {
                                                Ok(()) => {
                                                    let _ = tx.send(format!(
                                                        "[KeepUpToDate] Deleted remote {rel_posix}"
                                                    ));
                                                }
                                                Err(e) => {
                                                    let _ = tx.send(format!(
                                                        "[KeepUpToDate] Error deleting remote {rel_posix}: {e}"
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                    Err(CoreError::NotFound(_)) => {}
                                    Err(e) => {
                                        if let Some(tx) = &log_tx {
                                            let _ = tx.send(format!(
                                                "[KeepUpToDate] Error stating remote {rel_posix} for delete: {e}"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            _watcher: watcher,
            cancel,
        })
    }

    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

impl Drop for KeepUpToDateWatcher {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::LocalFileSystem;

    #[tokio::test]
    async fn sync_remote_and_delete_extraneous() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("local");
        let remote = dir.path().join("remote");
        std::fs::create_dir_all(local.join("sub")).unwrap();
        std::fs::create_dir_all(&remote).unwrap();

        std::fs::write(local.join("keep.txt"), b"updated-content").unwrap();
        std::fs::write(local.join("sub").join("nested.txt"), b"nested").unwrap();
        std::fs::write(remote.join("stale.txt"), b"old").unwrap();

        let fs = LocalFileSystem::new(&remote);
        let opts = SyncOptions {
            direction: SyncDirection::Remote,
            criterion: SyncCriterion::Both,
            delete_extraneous: true,
            ..Default::default()
        };

        let checklist = SyncEngine::compute_checklist(
            &fs,
            &local,
            &remote.to_string_lossy(),
            &opts,
        )
        .await
        .unwrap();

        assert!(checklist.iter().any(|i| i.kind == SyncActionKind::UploadNew && i.relative_path == "keep.txt"));
        assert!(checklist.iter().any(|i| i.kind == SyncActionKind::DeleteRemote && i.relative_path == "stale.txt"));

        let summary = SyncEngine::execute_checklist(
            &fs,
            &local,
            &remote.to_string_lossy(),
            &checklist,
            &opts,
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        assert_eq!(summary.uploaded, 2);
        assert_eq!(summary.deleted_remote, 1);
        assert!(!remote.join("stale.txt").exists());
        assert_eq!(
            std::fs::read(remote.join("sub").join("nested.txt")).unwrap(),
            b"nested"
        );
    }

    #[tokio::test]
    async fn sync_rejects_path_traversal_and_preserves_unselected_dir_children() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("local");
        let remote = dir.path().join("remote");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::create_dir_all(remote.join("folder")).unwrap();
        std::fs::write(remote.join("folder").join("keep.txt"), b"keep").unwrap();
        std::fs::write(remote.join("folder").join("drop.txt"), b"drop").unwrap();

        let fs = LocalFileSystem::new(&remote);
        let opts = SyncOptions {
            direction: SyncDirection::Remote,
            criterion: SyncCriterion::Both,
            delete_extraneous: true,
            ..Default::default()
        };

        // Traversal attempt in execute_checklist must fail with InvalidPath
        let evil_item = SyncChecklistItem {
            relative_path: "../escape.txt".into(),
            is_dir: false,
            kind: SyncActionKind::DownloadNew,
            local_size: None,
            remote_size: Some(4),
            local_mtime: None,
            remote_mtime: None,
            selected: true,
        };
        let err = SyncEngine::execute_checklist(
            &fs,
            &local,
            &remote.to_string_lossy(),
            &[evil_item],
            &opts,
            None,
            CancellationToken::new(),
        )
        .await;
        assert!(matches!(err, Err(CoreError::InvalidPath(_))));

        // Unselect keep.txt while keeping folder & drop.txt selected for DeleteRemote:
        // drop.txt is deleted, keep.txt & folder remain intact, deleted_remote == 1.
        let mut checklist = SyncEngine::compute_checklist(
            &fs,
            &local,
            &remote.to_string_lossy(),
            &opts,
        )
        .await
        .unwrap();
        for item in &mut checklist {
            if item.relative_path == "folder/keep.txt" {
                item.selected = false;
            }
        }
        let summary = SyncEngine::execute_checklist(
            &fs,
            &local,
            &remote.to_string_lossy(),
            &checklist,
            &opts,
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        assert_eq!(summary.deleted_remote, 1);
        assert!(!remote.join("folder").join("drop.txt").exists());
        assert!(remote.join("folder").join("keep.txt").exists());
    }

    #[tokio::test]
    async fn sync_both_different_size_not_dropped_and_mirror_forces_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("local");
        let remote = dir.path().join("remote");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::create_dir_all(&remote).unwrap();

        std::fs::write(local.join("diff.txt"), b"local-longer-data").unwrap();
        std::fs::write(remote.join("diff.txt"), b"short").unwrap();

        let fs = LocalFileSystem::new(&remote);
        // SyncDirection::Both with SyncCriterion::Size yields DiffResult::Different
        let both_opts = SyncOptions {
            direction: SyncDirection::Both,
            criterion: SyncCriterion::Size,
            ..Default::default()
        };
        let checklist = SyncEngine::compute_checklist(
            &fs,
            &local,
            &remote.to_string_lossy(),
            &both_opts,
        )
        .await
        .unwrap();
        assert_eq!(checklist.len(), 1);
        assert!(matches!(
            checklist[0].kind,
            SyncActionKind::UploadUpdate | SyncActionKind::DownloadUpdate
        ));

        // Even if transfer_options.overwrite is NewerOnly, checklist-approved UploadUpdate
        // must force Overwrite so mirror/sync fidelity is preserved.
        let mut mirror_opts = SyncOptions {
            direction: SyncDirection::Remote,
            criterion: SyncCriterion::Size,
            mirror: true,
            ..Default::default()
        };
        mirror_opts.transfer_options.overwrite = OverwritePolicy::NewerOnly;
        let m_list = SyncEngine::compute_checklist(
            &fs,
            &local,
            &remote.to_string_lossy(),
            &mirror_opts,
        )
        .await
        .unwrap();
        SyncEngine::execute_checklist(
            &fs,
            &local,
            &remote.to_string_lossy(),
            &m_list,
            &mirror_opts,
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read(remote.join("diff.txt")).unwrap(),
            b"local-longer-data"
        );
    }

    #[tokio::test]
    async fn sync_existing_only_and_timestamps_only() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("local");
        let remote = dir.path().join("remote");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::create_dir_all(&remote).unwrap();

        let older = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let newer = UNIX_EPOCH + Duration::from_secs(1_700_000_500);

        let local_shared = local.join("shared.txt");
        let remote_shared = remote.join("shared.txt");
        std::fs::write(&local_shared, b"local-body").unwrap();
        std::fs::write(&remote_shared, b"remote-body").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&local_shared)
            .unwrap()
            .set_modified(newer)
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&remote_shared)
            .unwrap()
            .set_modified(older)
            .unwrap();

        // Only exists on local -> must be skipped by existing_only & timestamps_only
        std::fs::write(local.join("new_only.txt"), b"brand-new").unwrap();

        let fs = LocalFileSystem::new(&remote);

        // 1. existing_only updates shared.txt without uploading new_only.txt
        let existing_opts = SyncOptions {
            direction: SyncDirection::Remote,
            criterion: SyncCriterion::Time,
            existing_only: true,
            ..Default::default()
        };
        let list = SyncEngine::compute_checklist(
            &fs,
            &local,
            &remote.to_string_lossy(),
            &existing_opts,
        )
        .await
        .unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].relative_path, "shared.txt");
        assert_eq!(list[0].kind, SyncActionKind::UploadUpdate);

        // 2. timestamps_only updates only remote mtime, leaving remote content intact
        let ts_opts = SyncOptions {
            direction: SyncDirection::Remote,
            criterion: SyncCriterion::Time,
            timestamps_only: true,
            ..Default::default()
        };
        let ts_list = SyncEngine::compute_checklist(
            &fs,
            &local,
            &remote.to_string_lossy(),
            &ts_opts,
        )
        .await
        .unwrap();
        assert_eq!(ts_list.len(), 1);
        assert_eq!(ts_list[0].relative_path, "shared.txt");
        assert_eq!(ts_list[0].kind, SyncActionKind::UpdateTimestampRemote);

        SyncEngine::execute_checklist(
            &fs,
            &local,
            &remote.to_string_lossy(),
            &ts_list,
            &ts_opts,
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        // Content was NOT overwritten, new_only.txt was NOT uploaded, and remote mtime now matches local
        assert_eq!(std::fs::read(&remote_shared).unwrap(), b"remote-body");
        assert!(!remote.join("new_only.txt").exists());
        let remote_mtime = std::fs::metadata(&remote_shared).unwrap().modified().unwrap();
        let diff_secs = match remote_mtime.duration_since(newer) {
            Ok(d) => d.as_secs(),
            Err(e) => e.duration().as_secs(),
        };
        assert!(diff_secs <= 2);
    }

    use crate::fs::mem::MemFs;
    use crate::local::link_dir;

    fn deleting(direction: SyncDirection) -> SyncOptions {
        SyncOptions {
            direction,
            criterion: SyncCriterion::Size,
            delete_extraneous: true,
            ..Default::default()
        }
    }

    async fn sync(fs: &MemFs, local: &Path, options: &SyncOptions) -> CoreResult<SyncSummary> {
        let items = SyncEngine::compute_checklist(fs, local, "/dst", options).await?;
        let cancel = CancellationToken::new();
        SyncEngine::execute_checklist(fs, local, "/dst", &items, options, None, cancel).await
    }

    fn deletes(items: &[SyncChecklistItem]) -> usize {
        items
            .iter()
            .filter(|i| {
                matches!(
                    i.kind,
                    SyncActionKind::DeleteLocal | SyncActionKind::DeleteRemote
                )
            })
            .count()
    }

    #[tokio::test]
    async fn missing_root_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("local.txt"), b"local").unwrap();
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.file("/dst/remote.txt", b"remote");

        for direction in [
            SyncDirection::Local,
            SyncDirection::Remote,
            SyncDirection::Both,
        ] {
            let options = deleting(direction);
            let mistyped = dir.path().join("mistyped");
            assert!(matches!(
                SyncEngine::compute_checklist(&fs, &mistyped, "/dst", &options).await,
                Err(CoreError::NotFound(_))
            ));
            assert!(matches!(
                SyncEngine::compute_checklist(&fs, dir.path(), "/mistyped", &options).await,
                Err(CoreError::NotFound(_))
            ));
            let file = dir.path().join("local.txt");
            assert!(SyncEngine::compute_checklist(&fs, &file, "/dst", &options)
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn unlisted_subdirectory_does_not_delete_its_counterpart() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("sub/deep")).unwrap();
        std::fs::write(dir.path().join("sub/deep/keep.txt"), b"keep").unwrap();
        std::fs::write(dir.path().join("extra.txt"), b"extra").unwrap();
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.dir("/dst/sub");

        fs.fail_list("/dst/sub", CoreError::NotFound);
        let summary = sync(&fs, dir.path(), &deleting(SyncDirection::Local))
            .await
            .unwrap();
        assert_eq!(summary.deleted_local, 1);
        assert!(dir.path().join("sub/deep/keep.txt").exists());

        fs.fail_list("/dst/sub", CoreError::PermissionDenied);
        assert!(sync(&fs, dir.path(), &deleting(SyncDirection::Local))
            .await
            .is_err());
        assert!(dir.path().join("sub/deep/keep.txt").exists());
    }

    #[tokio::test]
    async fn file_and_directory_of_the_same_name_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("item")).unwrap();
        std::fs::write(dir.path().join("item/keep.txt"), b"keep").unwrap();
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.file("/dst/item", b"file");
        for direction in [SyncDirection::Local, SyncDirection::Remote] {
            let items =
                SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &deleting(direction))
                    .await
                    .unwrap();
            assert!(items.is_empty(), "{items:?}");
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn names_differing_in_case_are_the_same_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("Docs")).unwrap();
        std::fs::write(dir.path().join("Readme.txt"), b"old").unwrap();
        std::fs::write(dir.path().join("Docs/new.txt"), b"new").unwrap();
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.dir("/dst/docs");
        fs.file("/dst/README.txt", b"remote content");

        let mut options = deleting(SyncDirection::Local);
        options.transfer_options.resume = crate::transfer::ResumeSupport::On;
        options.criterion = SyncCriterion::Size;
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        let kinds: Vec<_> = items
            .iter()
            .map(|i| (i.kind, i.relative_path.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                (SyncActionKind::DownloadUpdate, "README.txt"),
                (SyncActionKind::DeleteLocal, "Docs/new.txt")
            ]
        );
        SyncEngine::execute_checklist(
            &fs,
            dir.path(),
            "/dst",
            &items[..1],
            &options,
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        // Keeps the local spelling.
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"Readme.txt".to_string()), "{names:?}");
        assert_eq!(
            std::fs::read(dir.path().join("Readme.txt")).unwrap(),
            b"remote content"
        );

        // The upload updates the existing remote file and uses the existing remote directory.
        std::fs::write(dir.path().join("Readme.txt"), b"changed").unwrap();
        let mut options = deleting(SyncDirection::Remote);
        options.transfer_options.filename_case = FilenameCaseMode::Lower;
        sync(&fs, dir.path(), &options).await.unwrap();
        assert_eq!(fs.data("/dst/README.txt").unwrap(), b"changed");
        assert!(!fs.exists("/dst/readme.txt"));
        assert_eq!(fs.data("/dst/docs/new.txt").unwrap(), b"new");
        assert!(!fs.exists("/dst/Docs"));
    }

    #[tokio::test]
    async fn names_changed_locally_match_the_original_ones() {
        let dir = tempfile::tempdir().unwrap();
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.dir("/dst/x:y");
        fs.file("/dst/a:b", b"content");
        fs.file("/dst/x:y/c?", b"nested");

        let options = deleting(SyncDirection::Local);
        for (downloaded, content) in [(2, &b"content"[..]), (0, b"content"), (1, b"longer content")]
        {
            fs.file("/dst/a:b", content);
            let summary = sync(&fs, dir.path(), &options).await.unwrap();
            assert_eq!((summary.downloaded, summary.deleted_local), (downloaded, 0));
            assert_eq!(std::fs::read(dir.path().join("a_b")).unwrap(), content);
            assert_eq!(std::fs::read(dir.path().join("x_y/c_")).unwrap(), b"nested");
        }

        std::fs::write(dir.path().join("a_b"), b"local").unwrap();
        std::fs::write(dir.path().join("x_y/new"), b"new").unwrap();
        let summary = sync(&fs, dir.path(), &deleting(SyncDirection::Remote))
            .await
            .unwrap();
        assert_eq!((summary.uploaded, summary.deleted_remote), (2, 0));
        assert_eq!(fs.data("/dst/a:b").unwrap(), b"local");
        assert_eq!(fs.data("/dst/x:y/new").unwrap(), b"new");
        assert!(!fs.exists("/dst/a_b"));
    }

    #[tokio::test]
    async fn colliding_remote_names_do_not_destroy_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.file("/dst/a:b", b"one");
        fs.file("/dst/a_b", b"other");

        let options = deleting(SyncDirection::Local);
        // The other file does not replace it later either.
        for downloaded in [1, 0] {
            let summary = sync(&fs, dir.path(), &options).await.unwrap();
            assert_eq!((summary.downloaded, summary.deleted_local), (downloaded, 0));
            assert_eq!(std::fs::read(dir.path().join("a_b")).unwrap(), b"one");
        }

        let summary = sync(&fs, dir.path(), &deleting(SyncDirection::Remote))
            .await
            .unwrap();
        assert_eq!((summary.uploaded, summary.deleted_remote), (0, 0));
        assert_eq!(fs.data("/dst/a_b").unwrap(), b"other");
    }

    #[tokio::test]
    async fn files_written_by_the_run_are_not_deleted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("up.txt"), b"up").unwrap();
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.file("/dst/down.txt", b"down");
        let item = |relative_path: &str, kind| SyncChecklistItem {
            relative_path: relative_path.into(),
            is_dir: false,
            kind,
            local_size: None,
            remote_size: None,
            local_mtime: None,
            remote_mtime: None,
            selected: true,
        };
        let items = [
            item("down.txt", SyncActionKind::DownloadNew),
            item("./down.txt", SyncActionKind::DeleteLocal),
            item("up.txt", SyncActionKind::UploadNew),
            item("UP.txt", SyncActionKind::DeleteRemote),
        ];
        let summary = SyncEngine::execute_checklist(
            &fs,
            dir.path(),
            "/dst",
            &items,
            &SyncOptions::default(),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!((summary.deleted_local, summary.deleted_remote), (0, 0));
        assert!(dir.path().join("down.txt").exists());
        assert!(fs.exists("/dst/up.txt"));
    }

    #[tokio::test]
    async fn links_block_deletes_and_links_to_files_are_synchronized() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["linked", "linked/sub"] {
            std::fs::create_dir_all(dir.path().join(name)).unwrap();
        }
        for name in ["linked/a.txt", "linked/sub/b.txt", "broken.txt"] {
            std::fs::write(dir.path().join(name), b"local").unwrap();
        }
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.dir("/shared");
        fs.file("/shared/config", b"shared config");
        fs.link("/dst/config", "../shared/config");
        fs.link("/dst/linked", "/shared");
        fs.link("/dst/broken.txt", "missing");
        fs.link("/dst/loop", ".");

        let summary = sync(&fs, dir.path(), &deleting(SyncDirection::Local))
            .await
            .unwrap();
        assert_eq!((summary.downloaded, summary.deleted_local), (1, 0));
        assert_eq!(
            std::fs::read(dir.path().join("config")).unwrap(),
            b"shared config"
        );
        assert!(dir.path().join("linked/sub/b.txt").exists());
        assert!(dir.path().join("broken.txt").exists());

        // Files are uploaded to the linked directory, but newer ones are not replaced.
        fs.file("/shared/a.txt", b"newer remote");
        fs.touch(
            "/shared/a.txt",
            SystemTime::now() + Duration::from_secs(3600),
        );
        let summary = sync(&fs, dir.path(), &deleting(SyncDirection::Remote))
            .await
            .unwrap();
        assert_eq!((summary.uploaded, summary.deleted_remote), (1, 0));
        assert!(fs.is_link("/dst/linked") && fs.is_link("/dst/loop"));
        assert_eq!(fs.data("/shared/a.txt").unwrap(), b"newer remote");
        assert_eq!(fs.data("/shared/sub/b.txt").unwrap(), b"local");
    }

    #[tokio::test]
    async fn local_directory_links_are_followed_but_not_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        let (local, outside) = (dir.path().join("local"), dir.path().join("outside"));
        std::fs::create_dir_all(&local).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("a.txt"), b"outside").unwrap();
        link_dir(&outside, &local.join("data"));
        link_dir(&local, &outside.join("back"));

        let fs = MemFs::new();
        fs.dir("/dst");
        let items = SyncEngine::compute_checklist(
            &fs,
            &local,
            "/dst",
            &deleting(SyncDirection::Local),
        )
        .await
        .unwrap();
        assert_eq!(deletes(&items), 0);

        fs.dir("/dst/data");
        fs.dir("/dst/data/back");
        fs.file("/dst/data/back/keep.txt", b"keep");
        let summary = sync(&fs, &local, &deleting(SyncDirection::Remote))
            .await
            .unwrap();
        assert_eq!((summary.uploaded, summary.deleted_remote), (1, 0));
        assert_eq!(fs.data("/dst/data/a.txt").unwrap(), b"outside");
        assert!(fs.exists("/dst/data/back/keep.txt"));
    }

    #[tokio::test]
    async fn masks_use_size_and_excluded_files_are_not_deleted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("big.log"), vec![b'x'; 5000]).unwrap();
        std::fs::write(dir.path().join("small.log"), b"x").unwrap();
        std::fs::write(dir.path().join("grown.log"), vec![b'x'; 5000]).unwrap();
        std::fs::write(dir.path().join("x.log.filepart"), b"part").unwrap();
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.file("/dst/grown.log", b"x");
        fs.file("/dst/old.log", b"x");
        fs.file("/dst/old.log.filepart", b"part");

        let mut options = deleting(SyncDirection::Remote);
        options.mask = FileMask::parse("*.log<1K");
        let summary = sync(&fs, dir.path(), &options).await.unwrap();
        assert_eq!((summary.uploaded, summary.deleted_remote), (1, 1));
        assert!(fs.exists("/dst/small.log") && !fs.exists("/dst/big.log"));
        assert_eq!(fs.data("/dst/grown.log").unwrap(), b"x");
        assert!(!fs.exists("/dst/old.log"));
        assert!(fs.exists("/dst/old.log.filepart"));

        options.mask = FileMask::parse("*.log<1X");
        assert!(matches!(
            sync(&fs, dir.path(), &options).await,
            Err(CoreError::InvalidConfig(_))
        ));
    }
}
