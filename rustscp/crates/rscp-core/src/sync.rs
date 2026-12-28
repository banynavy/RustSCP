use crate::error::{CoreError, CoreResult};
use crate::fs::{RemoteFileSystem, RepeatPolicy};
use crate::local::{local_name_key, sanitize_windows_filename, LinkTrail, LocalNode};
use crate::masks::FileMask;
use crate::model::{
    join_remote_path, EntryKind, FsCapabilities, Protocol, RemoteEntry, TimePrecision,
};
use crate::recycle::{Moving, RecycleBin};
use crate::report::{ItemAction, ItemReport};
use crate::transfer::{
    absolute_remote_path, apply_case_to_local_path, apply_filename_case, finish_or_cancel, insist, is_hidden_local,
    is_hidden_remote, is_left_download, is_left_upload, is_session_error, is_upload_leftover,
    resolve_remote_link, was_left_incomplete, FileErrorPolicy, FileTransferOutcome,
    FilenameCaseMode, OverwritePolicy, TransferDirection, TransferEngine, TransferHooks,
    TransferOptions, TransferProgress, TransferRest, TransferStatus, FILEPART_SUFFIX,
};
use async_trait::async_trait;
use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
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
    /// Nothing is transferred, only files that are on both sides get the time of the other one.
    /// Unless only the times are compared, those of different sizes are left alone.
    #[serde(default)]
    pub timestamps_only: bool,
    /// Existing files are replaced only by newer ones, whatever else is compared. A file that an
    /// interrupted transfer has left incomplete is replaced as well.
    #[serde(default)]
    pub newer_only: bool,
    /// This directory of the server is neither compared nor changed, although it may be in the
    /// synchronized one. Not a part of saved options, as it belongs to the session.
    #[serde(skip)]
    pub remote_bin: Option<RecycleBin>,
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
            newer_only: false,
            remote_bin: None,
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

/// Deletes a local file, e.g. by moving it to the Recycle Bin. Called on a thread where it may
/// block.
pub type DeleteLocalFn = Arc<dyn Fn(&Path) -> std::io::Result<()> + Send + Sync>;

#[derive(Clone, Default)]
pub struct SyncHooks {
    /// How local files are deleted. Permanently when not set, as in scripts of the original. Not
    /// used for directories, which are deleted only when nothing is left in them.
    pub delete_local: Option<DeleteLocalFn>,
    /// Whether the rest of a checklist is done when an item fails.
    pub on_file_error: FileErrorPolicy,
    /// [`SyncOutcome::rest`] of an earlier run in the same directories on the same server. By that
    /// the files it has left incomplete are completed, although they look newer than their sources.
    pub rest: Option<TransferRest>,
    /// Is told about every item before it starts. How far its file has got comes through the
    /// channel for [`TransferProgress`].
    pub on_item: Option<mpsc::UnboundedSender<SyncItemStart>>,
    /// Is told about everything that was done or has failed. What was not even tried is only in
    /// [`SyncOutcome::undone`].
    pub report: Option<mpsc::UnboundedSender<ItemReport>>,
    /// Takes the remote files that are deleted. Directories are deleted only when nothing is left in
    /// them, so they do not get there. A file that cannot be moved there is not deleted.
    pub recycle_deleted: Option<RecycleBin>,
    /// See [`TransferHooks::recycle_overwritten`].
    pub recycle_overwritten: Option<RecycleBin>,
}

/// Item of a checklist that is just being started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncItemStart {
    /// Its position among the selected items, from 1. Those that are held back are left out.
    pub number: usize,
    /// How many items were selected.
    pub total: usize,
    pub kind: SyncActionKind,
    pub is_dir: bool,
    /// See [`UndoneSyncItem::path`].
    pub path: String,
}

/// Directory that is just being read to compare it, with its full path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScannedDir {
    Local(PathBuf),
    Remote(String),
}

/// Side of a synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IncompleteSide {
    Local,
    Remote,
}

/// File that an interrupted transfer of this process has left incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompleteFile {
    /// As [`SyncChecklistItem::relative_path`], relative to the compared directories.
    pub relative_path: String,
    /// Where it is incomplete. The one on the other side is its source.
    pub side: IncompleteSide,
}

/// Result of [`SyncEngine::compare_directories`].
#[derive(Debug, Clone, Default)]
pub struct SyncComparison {
    pub checklist: Vec<SyncChecklistItem>,
    /// Files that differ, but are not in the checklist: one of the two is incomplete, and with
    /// these options it could not be completed, but only be copied over the good one or get its
    /// time. Synchronizing them in the other direction completes them.
    pub incomplete: Vec<IncompleteFile>,
}

#[derive(Debug, Clone, Default)]
pub struct SyncSummary {
    pub uploaded: u64,
    pub downloaded: u64,
    pub deleted_remote: u64,
    pub deleted_local: u64,
    pub dirs_created: u64,
}

/// Why an item of a checklist was not done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoneReason {
    /// Its own error.
    Failed(String),
    /// This directory, where it belongs, could not be created.
    NoDirectory(String),
    /// It was not deleted, because this has not arrived on the same side. That may be the same file
    /// under a new name.
    NotTransferred(String),
    /// The directory was not deleted, because this in it was not.
    NotEmptied(String),
    /// The synchronization ended before it was done.
    NotReached,
}

impl std::fmt::Display for UndoneReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed(error) => f.write_str(error),
            Self::NoDirectory(dir) => write!(f, "directory {dir} could not be created"),
            Self::NotTransferred(path) => {
                write!(f, "not deleted, because {path} was not transferred")
            }
            Self::NotEmptied(path) => write!(f, "not deleted, because {path} was not deleted"),
            Self::NotReached => f.write_str("the synchronization ended before it was done"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct UndoneSyncItem {
    pub item: SyncChecklistItem,
    /// Full path of the source of the transfer, or of what was to be changed or deleted.
    pub path: String,
    pub reason: UndoneReason,
    /// The target of the transfer may have been left incomplete under its final name. It looks
    /// newer than the source, so another run needs [`SyncOutcome::rest`] to complete it.
    pub half_written: bool,
}

/// Result of [`SyncEngine::run_checklist`].
#[derive(Debug, Default)]
pub struct SyncOutcome {
    /// What was done, also before an error.
    pub summary: SyncSummary,
    /// Selected items that were not done. Running just them again completes the synchronization.
    pub undone: Vec<UndoneSyncItem>,
    /// `None` when all was done, [`CoreError::SomeFilesFailed`] when it went on in spite of errors,
    /// otherwise the error that ended it.
    pub error: Option<CoreError>,
    /// To be passed to the run that does the undone items, see [`SyncHooks::rest`].
    pub rest: TransferRest,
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
        let compared = Self::scan_and_compare(fs, local_root, remote_root, options, None).await?;
        Ok(compared.checklist)
    }

    /// Like [`compute_checklist`](Self::compute_checklist), but ends with [`CoreError::Cancelled`]
    /// as soon as it is cancelled, and tells which directory it reads.
    pub async fn compute_checklist_cancellable(
        fs: &dyn RemoteFileSystem,
        local_root: &Path,
        remote_root: &str,
        options: &SyncOptions,
        cancel: &CancellationToken,
        on_dir: Option<&mpsc::UnboundedSender<ScannedDir>>,
    ) -> CoreResult<Vec<SyncChecklistItem>> {
        let compared =
            Self::compare_directories(fs, local_root, remote_root, options, cancel, on_dir).await?;
        Ok(compared.checklist)
    }

    /// Like [`compute_checklist_cancellable`](Self::compute_checklist_cancellable), but tells also
    /// which files are left out because an interrupted transfer has left them incomplete.
    pub async fn compare_directories(
        fs: &dyn RemoteFileSystem,
        local_root: &Path,
        remote_root: &str,
        options: &SyncOptions,
        cancel: &CancellationToken,
        on_dir: Option<&mpsc::UnboundedSender<ScannedDir>>,
    ) -> CoreResult<SyncComparison> {
        // It only reads, so it can be interrupted anywhere.
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(CoreError::Cancelled),
            result = Self::scan_and_compare(fs, local_root, remote_root, options, on_dir) => result,
        }
    }

    async fn scan_and_compare(
        fs: &dyn RemoteFileSystem,
        local_root: &Path,
        remote_root: &str,
        options: &SyncOptions,
        on_dir: Option<&mpsc::UnboundedSender<ScannedDir>>,
    ) -> CoreResult<SyncComparison> {
        options.mask.ensure_valid()?;
        let mask = options
            .mask
            .rooted_at(&[&local_root.to_string_lossy(), remote_root]);
        let bin = find_bin(fs, remote_root, options).await?;
        let filter = ScanFilter {
            mask: &mask,
            exclude_hidden: options.transfer_options.exclude_hidden,
            bin: bin.as_deref(),
        };
        let local = collect_local_tree(local_root, filter, options.recursive, on_dir).await?;
        let scan =
            collect_remote_tree(fs, remote_root, filter, options.recursive, &local, on_dir);
        let remote = Box::pin(scan).await?;
        let left = find_left_incomplete(fs, local_root, remote_root, &local, &remote);
        let own = Box::pin(left).await?;
        let mut comparison = Self::compare_trees(&local, &remote, options, &own);
        if options.transfer_options.exclude_empty_dirs {
            leave_out_empty_dirs(&mut comparison.checklist, &local, &remote);
        }
        Ok(SyncComparison {
            checklist: comparison.checklist,
            incomplete: comparison.incomplete,
        })
    }

    fn compare_trees(
        local: &TreeScan,
        remote: &TreeScan,
        options: &SyncOptions,
        own: &OwnUploads,
    ) -> Comparison {
        let all_keys: BTreeSet<&String> =
            local.entries.keys().chain(remote.entries.keys()).collect();
        // A file on one side and a directory on the other; nothing below can be synchronized.
        let mut mismatched: HashSet<&str> = HashSet::new();

        let mut checklist = Vec::new();
        let mut remote_newer = Vec::new();
        let mut incomplete = Vec::new();
        let skip_new = options.existing_only || options.timestamps_only;
        // The direction alone decides which of two files is changed, even if it is the newer one.
        let forced = options.mirror || options.timestamps_only;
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
                        // A failed upload may have removed the remote file.
                        if skip_new && !own.interrupted.contains(key) {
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
                        if options.delete_extraneous
                            && !options.timestamps_only
                            && !remote.is_linked(key)
                            && !remote.has_bin_below(key)
                        {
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
                    if let Some(side) = own.untouchable(key, options) {
                        warn!(path = %rel, "Skipping a file that an interrupted transfer has left incomplete");
                        incomplete.push(IncompleteFile {
                            relative_path: rel.clone(),
                            side,
                        });
                        continue;
                    }
                    if options.timestamps_only
                        && options.criterion != SyncCriterion::Time
                        && ls.size != rs.size
                    {
                        // With the same time they would look synchronized.
                        continue;
                    }
                    let known = own.compare(key, ls, rs);
                    let diff = known.unwrap_or_else(|| {
                        compare_entries(ls, rs, effective_criterion, options.time_offset_secs)
                    });
                    let listed = checklist.len();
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
                        (SyncDirection::Remote, DiffResult::RemoteNewer) if forced => {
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
                        (SyncDirection::Remote, DiffResult::RemoteNewer) => {
                            remote_newer.push(key.clone());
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
                        (SyncDirection::Local, DiffResult::LocalNewer) if forced => {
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
                    if options.newer_only {
                        // An incomplete file is not newer, whatever its time is.
                        let newer = known
                            .unwrap_or_else(|| newer_side(ls, rs, options.time_offset_secs));
                        let is_kept = |item: &SyncChecklistItem| match item.kind {
                            SyncActionKind::UploadUpdate
                            | SyncActionKind::UpdateTimestampRemote => {
                                newer == DiffResult::LocalNewer
                            }
                            SyncActionKind::DownloadUpdate
                            | SyncActionKind::UpdateTimestampLocal => {
                                newer == DiffResult::RemoteNewer
                            }
                            _ => true,
                        };
                        if !checklist[listed..].iter().all(is_kept) {
                            checklist.truncate(listed);
                        }
                    }
                }
                (None, None) => {}
            }
        }

        // Order: create dirs shallow->deep, then uploads/downloads, then delete files before dirs (dirs deepest-first)
        checklist.sort_by(compare_checklist_order);

        Comparison {
            checklist,
            remote_newer,
            incomplete,
            mismatched: mismatched.into_iter().map(str::to_string).collect(),
        }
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
        Self::execute_checklist_with_hooks(
            fs,
            local_root,
            remote_root,
            items,
            options,
            progress_tx,
            cancel,
            SyncHooks::default(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn execute_checklist_with_hooks(
        fs: &dyn RemoteFileSystem,
        local_root: &Path,
        remote_root: &str,
        items: &[SyncChecklistItem],
        options: &SyncOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: SyncHooks,
    ) -> CoreResult<SyncSummary> {
        let outcome = Self::run_checklist(
            fs,
            local_root,
            remote_root,
            items,
            options,
            progress_tx,
            cancel,
            hooks,
        )
        .await;
        match outcome.error {
            Some(e) => Err(e),
            None => Ok(outcome.summary),
        }
    }

    /// Does the selected items of a checklist, and tells also after an error what was done and what
    /// was not.
    ///
    /// With [`FileErrorPolicy::GoOn`] only an error that other items would end with as well ends it,
    /// see [`CoreError::ends_transfer`]. After any other one the rest is done, except for what could
    /// make things worse, see [`UndoneReason`].
    #[allow(clippy::too_many_arguments)]
    pub async fn run_checklist(
        fs: &dyn RemoteFileSystem,
        local_root: &Path,
        remote_root: &str,
        items: &[SyncChecklistItem],
        options: &SyncOptions,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
        cancel: CancellationToken,
        hooks: SyncHooks,
    ) -> SyncOutcome {
        let rest = hooks.rest.clone().unwrap_or_default();
        let run = ChecklistRun {
            fs,
            local_root,
            remote_root,
            options,
            progress_tx,
            cancel,
            hooks,
            rest,
            summary: SyncSummary::default(),
            written_local: HashSet::new(),
            written_remote: HashSet::new(),
            local: SideFailures::default(),
            remote: SideFailures::default(),
        };
        run.run(items).await
    }
}

impl SyncActionKind {
    fn changes_remote(self) -> bool {
        match self {
            Self::UploadNew
            | Self::UploadUpdate
            | Self::DeleteRemote
            | Self::MkDirRemote
            | Self::UpdateTimestampRemote => true,
            Self::DownloadNew
            | Self::DownloadUpdate
            | Self::DeleteLocal
            | Self::MkDirLocal
            | Self::UpdateTimestampLocal => false,
        }
    }

    fn deletes(self) -> bool {
        matches!(self, Self::DeleteRemote | Self::DeleteLocal)
    }

    fn transfers(self) -> bool {
        matches!(
            self,
            Self::UploadNew | Self::UploadUpdate | Self::DownloadNew | Self::DownloadUpdate
        )
    }
}

/// What has failed on one side, so that other items must not be done there. The directories are
/// identified by keys of [`TreeScan`].
#[derive(Default)]
struct SideFailures {
    /// Directories that could not be created, with their full paths.
    missing_dirs: HashMap<String, String>,
    /// The first item that has not arrived there.
    not_transferred: Option<String>,
    /// Directories in which something was not deleted, and what it is.
    not_emptied: HashMap<String, String>,
}

/// See [`SyncEngine::run_checklist`].
struct ChecklistRun<'a> {
    fs: &'a dyn RemoteFileSystem,
    local_root: &'a Path,
    remote_root: &'a str,
    options: &'a SyncOptions,
    progress_tx: Option<&'a mpsc::UnboundedSender<TransferProgress>>,
    cancel: CancellationToken,
    hooks: SyncHooks,
    /// Knows the targets that are incomplete.
    rest: TransferRest,
    summary: SyncSummary,
    /// What was created by this run, so that it cannot be deleted under another spelling.
    written_local: HashSet<PathBuf>,
    written_remote: HashSet<String>,
    local: SideFailures,
    remote: SideFailures,
}

impl ChecklistRun<'_> {
    async fn run(mut self, items: &[SyncChecklistItem]) -> SyncOutcome {
        let mut ordered: Vec<&SyncChecklistItem> = items.iter().filter(|i| i.selected).collect();
        ordered.sort_by(|a, b| compare_checklist_order(a, b));
        let mut undone: Vec<UndoneSyncItem> = Vec::new();
        let mut end = None;
        let mut bin = None;
        if !ordered.is_empty() {
            let find = || find_bin(self.fs, self.remote_root, self.options);
            match insist(self.fs, &self.cancel, |_| {}, find).await {
                Ok(found) => bin = found,
                Err(e) => end = Some(e),
            }
        }
        let total = ordered.len();
        for (index, item) in ordered.into_iter().enumerate() {
            // Not among the undone items either, as another run would not know about it any more.
            if self.was_written(item).await {
                warn!(path = %self.shown_path(item), "Not deleting what was created by this synchronization");
                continue;
            }
            if bin.as_deref().is_some_and(|bin| spares_bin(item, bin)) {
                warn!(path = %self.shown_path(item), "Leaving the recycle bin alone");
                continue;
            }
            let mut item = item.clone();
            let mut has_arrived = false;
            let reason = if end.is_some() {
                UndoneReason::NotReached
            } else if self.cancel.is_cancelled() {
                end = Some(CoreError::Cancelled);
                UndoneReason::NotReached
            } else if let Some(reason) = self.held_back(&item) {
                reason
            } else if let Err(e) = self.start(&item, index + 1, total).await {
                let reason = match &e {
                    CoreError::Cancelled => UndoneReason::NotReached,
                    e => UndoneReason::Failed(e.to_string()),
                };
                if let CoreError::PermissionsNotSet { path, .. } = &e {
                    has_arrived = true;
                    if *path == self.remote_path(&item) {
                        // As a new file it would be skipped by another run.
                        item.kind = SyncActionKind::UploadUpdate;
                    }
                }
                if self.hooks.on_file_error == FileErrorPolicy::Stop || e.ends_transfer() {
                    end = Some(e);
                }
                reason
            } else {
                continue;
            };
            let path = self.shown_path(&item);
            if reason != UndoneReason::NotReached {
                debug!(path = %path, reason = %reason, "An item was not synchronized");
                if !has_arrived {
                    self.remember_failure(&item, &path);
                }
            }
            undone.push(UndoneSyncItem {
                half_written: self.is_half_written(&item),
                item,
                path,
                reason,
            });
        }
        let error = end.or_else(|| {
            let failed = undone.iter().map(|u| (u.path.clone(), u.reason.to_string()));
            (!undone.is_empty()).then(|| CoreError::SomeFilesFailed {
                transferred: self.summary.uploaded + self.summary.downloaded,
                failed: failed.collect(),
            })
        });
        SyncOutcome {
            summary: self.summary,
            undone,
            error,
            rest: self.rest,
        }
    }

    fn side(&self, item: &SyncChecklistItem) -> &SideFailures {
        if item.kind.changes_remote() {
            &self.remote
        } else {
            &self.local
        }
    }

    /// Why the item must not be done after what has failed so far.
    fn held_back(&self, item: &SyncChecklistItem) -> Option<UndoneReason> {
        let side = self.side(item);
        let key = path_key(&item.relative_path);
        if !item.kind.deletes() {
            let dir = self_and_ancestors(&key).find_map(|k| side.missing_dirs.get(k));
            return dir.cloned().map(UndoneReason::NoDirectory);
        }
        if let Some(path) = &side.not_transferred {
            return Some(UndoneReason::NotTransferred(path.clone()));
        }
        let left = side.not_emptied.get(&key).filter(|_| item.is_dir);
        left.cloned().map(UndoneReason::NotEmptied)
    }

    fn remember_failure(&mut self, item: &SyncChecklistItem, path: &str) {
        let target = if item.kind.changes_remote() {
            self.remote_path(item)
        } else {
            self.shown_local_path(item)
        };
        let side = if item.kind.changes_remote() {
            &mut self.remote
        } else {
            &mut self.local
        };
        let key = path_key(&item.relative_path);
        match item.kind {
            SyncActionKind::DeleteRemote | SyncActionKind::DeleteLocal => {
                for dir in self_and_ancestors(&key).skip(1) {
                    let left = side.not_emptied.entry(dir.to_string());
                    left.or_insert_with(|| path.to_string());
                }
            }
            SyncActionKind::UpdateTimestampRemote | SyncActionKind::UpdateTimestampLocal => {}
            kind => {
                side.not_transferred.get_or_insert_with(|| path.to_string());
                // For what is in a directory below, the first one that is missing is the reason.
                if matches!(kind, SyncActionKind::MkDirRemote | SyncActionKind::MkDirLocal)
                    && !self_and_ancestors(&key).any(|k| side.missing_dirs.contains_key(k))
                {
                    side.missing_dirs.insert(key, target);
                }
            }
        }
    }

    /// Whether the item is to delete what was created by this run.
    async fn was_written(&self, item: &SyncChecklistItem) -> bool {
        match item.kind {
            SyncActionKind::DeleteRemote => {
                let path = self.remote_path(item).to_lowercase();
                self.written_remote.contains(&path)
            }
            SyncActionKind::DeleteLocal if !self.written_local.is_empty() => {
                let Ok(path) = safe_local_sync_path(self.local_root, &item.relative_path) else {
                    return false;
                };
                tokio::fs::canonicalize(&path)
                    .await
                    .is_ok_and(|path| self.written_local.contains(&path))
            }
            _ => false,
        }
    }

    fn remote_path(&self, item: &SyncChecklistItem) -> String {
        join_remote_path(self.remote_root, &item.relative_path)
    }

    fn shown_local_path(&self, item: &SyncChecklistItem) -> String {
        safe_local_sync_path(self.local_root, &item.relative_path)
            .map_or_else(|_| item.relative_path.clone(), |path| path.display().to_string())
    }

    /// See [`UndoneSyncItem::path`].
    fn shown_path(&self, item: &SyncChecklistItem) -> String {
        match item.kind {
            SyncActionKind::UploadNew
            | SyncActionKind::UploadUpdate
            | SyncActionKind::MkDirRemote
            | SyncActionKind::DeleteLocal
            | SyncActionKind::UpdateTimestampLocal => self.shown_local_path(item),
            SyncActionKind::DownloadNew
            | SyncActionKind::DownloadUpdate
            | SyncActionKind::MkDirLocal
            | SyncActionKind::DeleteRemote
            | SyncActionKind::UpdateTimestampRemote => self.remote_path(item),
        }
    }

    fn local_path(&self, item: &SyncChecklistItem) -> CoreResult<PathBuf> {
        safe_local_sync_path(self.local_root, &item.relative_path).map(existing_local_name)
    }

    /// See [`UndoneSyncItem::half_written`].
    fn is_half_written(&self, item: &SyncChecklistItem) -> bool {
        let rest = &self.rest;
        match item.kind {
            SyncActionKind::UploadNew | SyncActionKind::UploadUpdate => {
                self.local_path(item).is_ok_and(|local| {
                    let source = local.to_string_lossy();
                    rest.is_source_of_half_written(TransferDirection::Upload, &source)
                })
            }
            SyncActionKind::DownloadNew | SyncActionKind::DownloadUpdate => {
                let source = self.remote_path(item);
                rest.is_source_of_half_written(TransferDirection::Download, &source)
            }
            _ => false,
        }
    }

    fn transfer_hooks(&self) -> TransferHooks {
        TransferHooks {
            rest: Some(self.rest.clone()),
            report: self.hooks.report.clone(),
            time_offset_secs: self.options.time_offset_secs,
            recycle_overwritten: self.hooks.recycle_overwritten.clone(),
            ..Default::default()
        }
    }

    /// Tells what has become of an item. Transfers do that on their own.
    fn report(&self, item: &SyncChecklistItem, result: Result<u64, String>) {
        let Some(report) = &self.hooks.report else {
            return;
        };
        let (remote, local) = (self.remote_path(item), self.shown_local_path(item));
        let (action, path, target) = match item.kind {
            SyncActionKind::UploadNew | SyncActionKind::UploadUpdate => {
                (ItemAction::Upload, local, Some(remote))
            }
            SyncActionKind::DownloadNew | SyncActionKind::DownloadUpdate => {
                (ItemAction::Download, remote, Some(local))
            }
            SyncActionKind::MkDirRemote => (ItemAction::MkDirRemote, remote, None),
            SyncActionKind::MkDirLocal => (ItemAction::MkDirLocal, local, None),
            SyncActionKind::DeleteRemote => (ItemAction::DeleteRemote, remote, None),
            SyncActionKind::DeleteLocal => (ItemAction::DeleteLocal, local, None),
            SyncActionKind::UpdateTimestampRemote => (ItemAction::SetTimeRemote, remote, None),
            SyncActionKind::UpdateTimestampLocal => (ItemAction::SetTimeLocal, local, None),
        };
        let _ = report.send(ItemReport {
            action,
            path,
            target,
            result,
        });
    }

    /// Counts a finished transfer. One that was skipped is done as well, because the target is
    /// newer, unless it is only what an interrupted transfer has left.
    fn check_skipped(
        &self,
        item: &SyncChecklistItem,
        outcome: FileTransferOutcome,
        target: &str,
    ) -> CoreResult<u64> {
        if outcome != FileTransferOutcome::Skipped {
            return Ok(1);
        }
        if self.is_half_written(item) {
            let error = CoreError::AlreadyExists(format!(
                "{target}. An interrupted transfer may have left it incomplete, but now its \
                 content is not the beginning of the source, so it was not overwritten"
            ));
            // The transfer itself has only skipped it.
            self.report(item, Err(error.to_string()));
            return Err(error);
        }
        Ok(0)
    }

    /// Waits for an operation on this computer. One that is given up after a cancel may still be
    /// done.
    async fn on_disk<T>(&self, operation: impl Future<Output = T>) -> CoreResult<T> {
        let result = finish_or_cancel(&self.cancel, operation).await;
        result.ok_or(CoreError::Cancelled)
    }

    /// Waits for an operation of the server, but not for a lost connection once it is cancelled.
    /// Until then it is repeated after a lost connection, as transfers are.
    async fn on_server<T, F>(
        &self,
        item: &SyncChecklistItem,
        operation: impl Fn() -> F,
    ) -> CoreResult<T>
    where
        F: Future<Output = CoreResult<T>>,
    {
        let tell = |reason: Option<&str>| self.tell_connection(item, reason);
        insist(self.fs, &self.cancel, tell, operation).await
    }

    /// Tells why an item waits for the connection, or that it goes on.
    fn tell_connection(&self, item: &SyncChecklistItem, reason: Option<&str>) {
        let Some(progress_tx) = self.progress_tx else {
            return;
        };
        let direction = if item.kind.changes_remote() {
            TransferDirection::Upload
        } else {
            TransferDirection::Download
        };
        let _ = progress_tx.send(TransferProgress {
            item_id: Uuid::nil(),
            direction,
            source: self.shown_path(item),
            destination: String::new(),
            bytes_transferred: 0,
            total_bytes: 0,
            speed_bps: 0,
            eta_secs: None,
            status: TransferStatus::Running,
            error: None,
            reconnecting: reason.map(str::to_string),
        });
    }

    async fn start(
        &mut self,
        item: &SyncChecklistItem,
        number: usize,
        total: usize,
    ) -> CoreResult<()> {
        if let Some(on_item) = &self.hooks.on_item {
            let _ = on_item.send(SyncItemStart {
                number,
                total,
                kind: item.kind,
                is_dir: item.is_dir,
                path: self.shown_path(item),
            });
        }
        let result = Box::pin(self.perform(item)).await;
        if let Err(e) = &result {
            if !item.kind.transfers() && !matches!(e, CoreError::Cancelled) {
                self.report(item, Err(e.to_string()));
            }
        }
        result
    }

    async fn perform(&mut self, item: &SyncChecklistItem) -> CoreResult<()> {
        validate_remote_rel_path(&item.relative_path)?;
        let local_path = self.local_path(item)?;
        let remote_path = self.remote_path(item);
        let (fs, options) = (self.fs, self.options);

        let mut xfer_opts = options.transfer_options.clone();
        if options.criterion != SyncCriterion::Size {
            // As in the original; without it the files would differ again the next time.
            xfer_opts.preserve_timestamp = true;
        }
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
                match self.on_server(item, || fs.mkdir(&remote_path)).await {
                    Ok(()) => {
                        self.summary.dirs_created += 1;
                        self.report(item, Ok(0));
                    }
                    Err(CoreError::AlreadyExists(_)) => {}
                    Err(CoreError::Io(ref e))
                        if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e),
                }
                self.written_remote.insert(remote_path.to_lowercase());
            }
            SyncActionKind::MkDirLocal => {
                self.on_disk(tokio::fs::create_dir_all(&local_path))
                    .await?
                    .map_err(|e| local_error(&local_path, e))?;
                self.summary.dirs_created += 1;
                self.report(item, Ok(0));
                self.written_local.extend(tokio::fs::canonicalize(&local_path).await);
            }
            SyncActionKind::UploadNew | SyncActionKind::UploadUpdate => {
                let upload = TransferEngine::upload_file_with_hooks(
                    fs,
                    &local_path,
                    &remote_path,
                    &xfer_opts,
                    Uuid::new_v4(),
                    self.progress_tx,
                    self.cancel.clone(),
                    self.transfer_hooks(),
                );
                let outcome = match Box::pin(upload).await {
                    Err(e @ CoreError::PermissionsNotSet { .. }) => {
                        self.summary.uploaded += 1;
                        self.written_remote.insert(remote_path.to_lowercase());
                        return Err(e);
                    }
                    outcome => outcome?,
                };
                self.summary.uploaded += self.check_skipped(item, outcome, &remote_path)?;
                self.written_remote.insert(remote_path.to_lowercase());
            }
            SyncActionKind::DownloadNew | SyncActionKind::DownloadUpdate => {
                let download = TransferEngine::download_file_with_hooks(
                    fs,
                    &remote_path,
                    &local_path,
                    &xfer_opts,
                    Uuid::new_v4(),
                    self.progress_tx,
                    self.cancel.clone(),
                    self.transfer_hooks(),
                );
                let outcome = Box::pin(download).await?;
                let target = local_path.to_string_lossy();
                self.summary.downloaded += self.check_skipped(item, outcome, &target)?;
                let written = apply_case_to_local_path(&local_path, xfer_opts.filename_case);
                self.written_local.extend(tokio::fs::canonicalize(&written).await);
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
                    self.on_server(item, || fs.set_modified(&remote_path, target_mtime))
                        .await?;
                    self.report(item, Ok(0));
                }
            }
            SyncActionKind::UpdateTimestampLocal => {
                let mtime = match item.remote_mtime {
                    Some(m) => Some(m),
                    None => match self.on_server(item, || fs.stat(&remote_path)).await {
                        Err(e) if is_session_error(&e) => return Err(e),
                        entry => entry.ok().and_then(|e| e.modified),
                    },
                };
                if let Some(m) = mtime {
                    let target_mtime = apply_time_offset(m, options.time_offset_secs);
                    let p = local_path.clone();
                    self.on_disk(tokio::task::spawn_blocking(move || {
                        std::fs::OpenOptions::new()
                            .write(true)
                            .open(&p)?
                            .set_modified(target_mtime)
                    }))
                    .await?
                    .map_err(|e| CoreError::Io(std::io::Error::other(e)))?
                    .map_err(|e| local_error(&local_path, e))?;
                    self.report(item, Ok(0));
                }
            }
            SyncActionKind::DeleteRemote => {
                if item.is_dir {
                    let deleted =
                        self.on_server(item, || fs.remove_dir(&remote_path, false)).await;
                    match deleted {
                        Ok(()) => {
                            self.summary.deleted_remote += 1;
                            self.report(item, Ok(0));
                        }
                        Err(ref e) if is_ignorable_rmdir_error(e) => {}
                        Err(e) => return Err(e),
                    }
                } else {
                    let deleted = match &self.hooks.recycle_deleted {
                        Some(bin) => {
                            let moving = tokio::sync::Mutex::new(Moving::default());
                            let recycle = || {
                                let (path, moving) = (&remote_path, &moving);
                                Box::pin(async move {
                                    recycle_file(fs, bin, path, &mut *moving.lock().await).await
                                })
                            };
                            self.on_server(item, recycle).await
                        }
                        None => self.on_server(item, || fs.remove_file(&remote_path)).await,
                    };
                    match deleted {
                        Ok(()) => {
                            self.summary.deleted_remote += 1;
                            self.report(item, Ok(0));
                        }
                        Err(CoreError::NotFound(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            SyncActionKind::DeleteLocal => {
                if item.is_dir {
                    match self.on_disk(tokio::fs::remove_dir(&local_path)).await? {
                        Ok(()) => {
                            self.summary.deleted_local += 1;
                            self.report(item, Ok(0));
                        }
                        Err(ref e)
                            if e.kind() == std::io::ErrorKind::NotFound
                                || is_local_dir_not_empty(e) => {}
                        Err(e) => return Err(local_error(&local_path, e)),
                    }
                } else {
                    let deleted = match &self.hooks.delete_local {
                        // What the callback fails with is never taken for a missing file.
                        Some(delete) => match tokio::fs::symlink_metadata(&local_path).await {
                            Ok(meta) => {
                                let deleting = delete_local_with(delete, &local_path, &meta);
                                self.on_disk(deleting).await??;
                                Ok(())
                            }
                            Err(e) => Err(e),
                        },
                        None => self.on_disk(tokio::fs::remove_file(&local_path)).await?,
                    };
                    match deleted {
                        Ok(()) => {
                            self.summary.deleted_local += 1;
                            self.report(item, Ok(0));
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(local_error(&local_path, e)),
                    }
                }
            }
        }
        Ok(())
    }
}

/// Whether the item is not done because of the recycle bin with this key: it is in it, or it would
/// delete a directory that has it in it.
fn spares_bin(item: &SyncChecklistItem, bin: &str) -> bool {
    let key = path_key(&item.relative_path);
    is_key_within(&key, bin)
        || (item.kind == SyncActionKind::DeleteRemote && is_key_within(bin, &key.to_lowercase()))
}

/// Moves a file to the recycle bin instead of deleting it, unless it is in there.
async fn recycle_file(
    fs: &dyn RemoteFileSystem,
    bin: &RecycleBin,
    path: &str,
    moving: &mut Moving,
) -> CoreResult<()> {
    if bin.is_exempt(fs, path).await? {
        return fs.remove_file(path).await;
    }
    bin.take_known(fs, path, moving, false).await.map(|_| ())
}

async fn delete_local_with(
    delete: &DeleteLocalFn,
    path: &Path,
    meta: &std::fs::Metadata,
) -> CoreResult<()> {
    if meta.is_dir() {
        // The callback would delete it with everything in it.
        return Err(CoreError::InvalidPath(format!(
            "Not deleting, it has become a directory: {}",
            path.display()
        )));
    }
    let (delete, target) = (Arc::clone(delete), path.to_path_buf());
    tokio::task::spawn_blocking(move || delete(&target))
        .await
        .map_err(|e| CoreError::Io(std::io::Error::other(e)))?
        .map_err(|e| local_error(path, e))
}

/// Error of a local file, with its path.
fn local_error(path: &Path, error: std::io::Error) -> CoreError {
    let text = format!("{}: {error}", path.display());
    CoreError::Io(std::io::Error::new(error.kind(), text))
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

pub(crate) fn apply_time_offset(t: SystemTime, offset_secs: i64) -> SystemTime {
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

/// The checklist, and what is left out of it although it differs, mostly by keys of [`TreeScan`].
struct Comparison {
    checklist: Vec<SyncChecklistItem>,
    /// Remote files that are newer than the local ones to upload.
    remote_newer: Vec<String>,
    /// See [`SyncComparison::incomplete`].
    incomplete: Vec<IncompleteFile>,
    /// A file on one side and a directory on the other.
    mismatched: HashSet<String>,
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

/// Which side is newer by the time. One whose time is not known counts as older.
fn newer_side(local: &EntrySnap, remote: &EntrySnap, time_offset_secs: i64) -> DiffResult {
    match (local.mtime, remote.mtime) {
        (Some(_), None) => DiffResult::LocalNewer,
        (None, Some(_)) => DiffResult::RemoteNewer,
        _ => compare_entries(local, remote, SyncCriterion::Time, time_offset_secs),
    }
}

/// Leaves out directories without files, which are neither created nor deleted. Those in
/// a directory that is deleted go with it.
fn leave_out_empty_dirs(
    checklist: &mut Vec<SyncChecklistItem>,
    local: &TreeScan,
    remote: &TreeScan,
) {
    checklist.retain(|item| {
        let key = path_key(&item.relative_path);
        match item.kind {
            SyncActionKind::MkDirRemote => local.has_files_below(&key),
            SyncActionKind::MkDirLocal => remote.has_files_below(&key),
            SyncActionKind::DeleteRemote if item.is_dir => {
                remote.has_files_below(local.topmost_missing(&key))
            }
            SyncActionKind::DeleteLocal if item.is_dir => {
                local.has_files_below(remote.topmost_missing(&key))
            }
            _ => true,
        }
    });
}

/// What is left alone on both sides.
#[derive(Clone, Copy)]
struct ScanFilter<'a> {
    mask: &'a FileMask,
    exclude_hidden: bool,
    /// See [`find_bin`].
    bin: Option<&'a str>,
}

impl ScanFilter<'_> {
    fn is_in_bin(&self, key: &str) -> bool {
        self.bin.is_some_and(|bin| is_key_within(key, bin))
    }
}

/// Key of [`TreeScan`], in lower case, for the directory that [`SyncOptions::remote_bin`] excludes.
/// `None` when it is not in the synchronized one.
async fn find_bin(
    fs: &dyn RemoteFileSystem,
    remote_root: &str,
    options: &SyncOptions,
) -> CoreResult<Option<String>> {
    let Some(bin) = &options.remote_bin else {
        return Ok(None);
    };
    let dir = bin.locate(fs).await?;
    let root = absolute_remote_path(fs, remote_root).await?;
    if dir.holds(&root) {
        return Err(CoreError::InvalidPath(format!(
            "The recycle bin cannot be synchronized: {remote_root}"
        )));
    }
    Ok(dir.relative_to(&root).map(|rel| path_key(rel).to_lowercase()))
}

/// Whether the item is `dir` or something in it, by keys. `dir` is in lower case.
fn is_key_within(key: &str, dir: &str) -> bool {
    let key = key.to_lowercase();
    key.strip_prefix(dir).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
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
    /// Paths that were deleted on this side, to choose among remote names that would be the same
    /// locally.
    gone: BTreeMap<String, String>,
    /// See [`find_bin`]. Only when whole trees were scanned.
    bin: Option<String>,
}

impl TreeScan {
    /// Whether the recycle bin is in this directory, which cannot be deleted then.
    fn has_bin_below(&self, key: &str) -> bool {
        self.bin.as_deref().is_some_and(|bin| is_key_within(bin, &key.to_lowercase()))
    }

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

    /// Only for directories whose whole trees were scanned.
    fn has_files_below(&self, key: &str) -> bool {
        let below = join_rel(key, "");
        let rest = self.entries.range(below.clone()..);
        rest.take_while(|(k, _)| k.starts_with(&below)).any(|(_, entry)| !entry.is_dir)
    }

    /// The topmost part of the path of a directory that does not exist on this side.
    fn topmost_missing<'k>(&self, key: &'k str) -> &'k str {
        let missing = self_and_ancestors(key).take_while(|k| !self.dirs.contains_key(*k));
        missing.last().unwrap_or(key)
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

/// How much of a directory is scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanDepth {
    /// Its files. Subdirectories do not take part in the synchronization.
    Files,
    /// Its files and the names of its subdirectories.
    Level,
    Tree,
}

impl ScanDepth {
    fn whole(recursive: bool) -> Self {
        if recursive {
            Self::Tree
        } else {
            Self::Files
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
    filter: ScanFilter<'_>,
    recursive: bool,
    on_dir: Option<&mpsc::UnboundedSender<ScannedDir>>,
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

    let start = LocalDir {
        path: root.to_path_buf(),
        rel: String::new(),
        key: String::new(),
        links: LinkTrail::default(),
    };
    scan_local_dirs(start, filter, ScanDepth::whole(recursive), on_dir).await
}

/// A directory below the root that does not exist is blocked in the result.
async fn scan_local_dirs(
    start: LocalDir,
    filter: ScanFilter<'_>,
    depth: ScanDepth,
    on_dir: Option<&mpsc::UnboundedSender<ScannedDir>>,
) -> CoreResult<TreeScan> {
    let mask = filter.mask;
    let mut scan = TreeScan::default();
    let mut stack = vec![start];
    while let Some(dir) = stack.pop() {
        if let Some(on_dir) = on_dir {
            let _ = on_dir.send(ScannedDir::Local(dir.path.clone()));
        }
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
            if filter.is_in_bin(&key) {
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
            if filter.exclude_hidden && is_hidden_local(&name, &node.own) {
                scan.block_tree(key);
                continue;
            }
            let is_link = node.is_link();
            let Some(meta) = node.target else {
                warn!(path = %path.display(), "Skipping broken symbolic link");
                scan.block_tree(key);
                continue;
            };
            if meta.is_dir() {
                if depth == ScanDepth::Files || !mask.should_descend_dir(&rel) {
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
                if depth == ScanDepth::Tree {
                    stack.push(LocalDir {
                        path,
                        rel,
                        key,
                        links,
                    });
                }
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
    filter: ScanFilter<'_>,
    recursive: bool,
    local: &TreeScan,
    on_dir: Option<&mpsc::UnboundedSender<ScannedDir>>,
) -> CoreResult<TreeScan> {
    let start = (root.to_string(), String::new(), String::new());
    scan_remote_dirs(fs, start, filter, ScanDepth::whole(recursive), local, on_dir).await
}

/// Starts in a directory given by its full path, relative path and key. One below the root that
/// does not exist is blocked in the result.
async fn scan_remote_dirs(
    fs: &dyn RemoteFileSystem,
    start: (String, String, String),
    filter: ScanFilter<'_>,
    depth: ScanDepth,
    local: &TreeScan,
    on_dir: Option<&mpsc::UnboundedSender<ScannedDir>>,
) -> CoreResult<TreeScan> {
    let mask = filter.mask;
    let mut scan = TreeScan {
        // Otherwise the item stands for everything in the directory, and that is looked at later.
        bin: filter.bin.filter(|_| depth == ScanDepth::Tree).map(str::to_string),
        ..Default::default()
    };
    let mut stack = vec![start];
    while let Some((dir, dir_rel, dir_key)) = stack.pop() {
        if let Some(on_dir) = on_dir {
            let _ = on_dir.send(ScannedDir::Remote(dir.clone()));
        }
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
                .map(|l| &l.rel)
                .or_else(|| local.gone.get(&key))
                .map(|rel| rel.rsplit('/').next().unwrap_or_default());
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
            if filter.is_in_bin(&key) || (filter.exclude_hidden && is_hidden_remote(&entry.name)) {
                scan.block_tree(key);
                continue;
            }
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
                if depth == ScanDepth::Files || !mask.should_descend_dir(&rel) {
                    scan.block_tree(key);
                } else if is_link {
                    // Not followed by default in the original.
                    warn!(path = %rel, "Skipping symbolic link to remote directory");
                    scan.dirs.insert(key.clone(), rel);
                    scan.linked_dirs.insert(key);
                } else {
                    scan.add_dir(&key, &rel, target.modified, mask);
                    if depth == ScanDepth::Tree {
                        stack.push((target.full_path, rel, key));
                    }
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
    // A link is not what it leads to.
    let is_link = std::fs::symlink_metadata(changed).is_ok_and(|m| m.file_type().is_symlink());
    let real = match (changed.parent(), changed.file_name()) {
        (Some(parent), Some(name)) if is_link => {
            std::fs::canonicalize(parent).map(|parent| parent.join(name))
        }
        _ => std::fs::canonicalize(changed),
    };
    if let Ok(canon) = real {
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

/// Message of [`KeepUpToDateWatcher`] for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchLog {
    Info(String),
    /// Something on the server was changed, so its listing may be out of date.
    Changed(String),
    Error(String),
}

impl std::fmt::Display for WatchLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Info(text) | Self::Changed(text) | Self::Error(text) => f.write_str(text),
        }
    }
}

struct WatchEvent {
    path: PathBuf,
    /// Created or renamed to this name. Changes in a directory before that were not reported.
    appeared: bool,
}

fn watch_events(event: Event) -> Vec<WatchEvent> {
    let appeared = match event.kind {
        EventKind::Create(_) => true,
        EventKind::Modify(ModifyKind::Name(mode)) => mode != RenameMode::From,
        EventKind::Modify(_) | EventKind::Remove(_) => false,
        _ => return Vec::new(),
    };
    event
        .paths
        .into_iter()
        .map(|path| WatchEvent { path, appeared })
        .collect()
}

/// What is to be done in one directory. Files are identified by keys of [`TreeScan`].
#[derive(Debug, Clone, Default)]
struct DirWork {
    /// Path of the directory as spelled locally.
    rel: String,
    /// Compare also its subdirectories.
    tree: bool,
    /// Synchronization on start, which deletes everything that is only on the server.
    initial: bool,
    /// Files that were changed.
    changed: BTreeSet<String>,
    /// What was deleted, with paths.
    removed: BTreeMap<String, String>,
}

impl DirWork {
    fn new(rel: &str) -> Self {
        Self {
            rel: rel.to_string(),
            ..Default::default()
        }
    }

    fn tree(rel: &str, initial: bool) -> Self {
        Self {
            tree: true,
            initial,
            ..Self::new(rel)
        }
    }
}

/// Directories by their keys, so parents come before their subdirectories.
type WatchWork = BTreeMap<String, DirWork>;

fn add_work(queue: &mut WatchWork, key: &str, work: DirWork) {
    match queue.entry(key.to_string()) {
        Entry::Vacant(slot) => {
            slot.insert(work);
        }
        Entry::Occupied(mut slot) => {
            let known = slot.get_mut();
            known.tree |= work.tree;
            known.initial |= work.initial;
            known.changed.extend(work.changed);
            known.removed.extend(work.removed);
        }
    }
}

/// Size and modification time.
type FileState = (u64, Option<SystemTime>);

/// What the watcher knows about remote files from its own uploads. Their times are not enough: a
/// file saved again within two seconds looks unchanged, and where the server does not keep the
/// times, an uploaded file looks newer than the local one.
#[derive(Default)]
struct OwnUploads {
    /// The local and the remote file after the last upload.
    done: HashMap<String, (FileState, FileState)>,
    /// Uploads that failed. The remote file may be incomplete.
    interrupted: HashSet<String>,
    /// Remote files that are incomplete for sure.
    leftovers: HashSet<String>,
    /// Local files left incomplete by a download. The watcher does not have any.
    local_leftovers: HashSet<String>,
    /// The local and the remote file when they were compared, because this process had left the
    /// remote one incomplete. It was replaced since then, so it does not have to be read again.
    replaced: HashMap<String, (FileState, FileState)>,
}

impl OwnUploads {
    /// The side whose file is incomplete if the synchronization cannot complete it. It could only
    /// copy it over the other one, or hide that it is incomplete by changing the time.
    fn untouchable(&self, key: &str, options: &SyncOptions) -> Option<IncompleteSide> {
        let is_kept = |left: &HashSet<String>, source: SyncDirection| {
            (options.timestamps_only || options.direction == source) && left.contains(key)
        };
        if is_kept(&self.leftovers, SyncDirection::Local) {
            Some(IncompleteSide::Remote)
        } else if is_kept(&self.local_leftovers, SyncDirection::Remote) {
            Some(IncompleteSide::Local)
        } else {
            None
        }
    }

    /// `None` when somebody else might have changed the remote file, so the times decide.
    fn compare(&self, key: &str, local: &EntrySnap, remote: &EntrySnap) -> Option<DiffResult> {
        if self.leftovers.contains(key) {
            return Some(DiffResult::LocalNewer);
        }
        if self.local_leftovers.contains(key) {
            return Some(DiffResult::RemoteNewer);
        }
        let (own_local, (remote_size, remote_mtime)) = self.done.get(key)?;
        let same_time = match (to_unix_secs(*remote_mtime), to_unix_secs(remote.mtime)) {
            (Some(exact), Some(listed)) => remote.precision.compare(exact, listed).is_eq(),
            (None, None) => true,
            _ => false,
        };
        if *remote_size != remote.size || !same_time {
            return None;
        }
        Some(if *own_local == (local.size, local.mtime) {
            DiffResult::Same
        } else {
            DiffResult::LocalNewer
        })
    }
}

/// Finds files that transfers of this process have left incomplete. Otherwise they would be copied
/// over the complete ones, because they look newer.
async fn find_left_incomplete(
    fs: &dyn RemoteFileSystem,
    local_root: &Path,
    remote_root: &str,
    local: &TreeScan,
    remote: &TreeScan,
) -> CoreResult<OwnUploads> {
    let mut own = OwnUploads::default();
    for (key, ls) in local.entries.iter().filter(|(_, ls)| !ls.is_dir) {
        let Some(rs) = remote.entries.get(key).filter(|rs| !rs.is_dir) else {
            continue;
        };
        let Ok(local_path) = safe_local_sync_path(local_root, &ls.rel) else {
            continue;
        };
        let remote_path = join_remote_path(remote_root, &rs.rel);
        let was_left =
            |direction| was_left_incomplete(fs, direction, &local_path, &remote_path);
        if was_left(TransferDirection::Upload)
            && is_left_upload(fs, &remote_path, rs.size, &local_path, ls.size).await?
        {
            own.leftovers.insert(key.clone());
        } else if was_left(TransferDirection::Download)
            && is_left_download(fs, &remote_path, rs.size, &local_path, ls.size).await?
        {
            own.local_leftovers.insert(key.clone());
        }
    }
    Ok(own)
}

/// Delay before trying again what has failed.
struct RetryDelay {
    first: Duration,
    max: Duration,
    next: Duration,
}

impl RetryDelay {
    fn new(first: Duration, max: Duration) -> Self {
        Self {
            first,
            max,
            next: first,
        }
    }

    fn reset(&mut self) {
        self.next = self.first;
    }

    fn advance(&mut self) -> Duration {
        let delay = self.next;
        self.next = (delay * 2).min(self.max);
        delay
    }
}

/// Changes in a directory are compared again when its uploads take longer than this, so that files
/// changed on the server in the meantime are not overwritten.
const COMPARISON_VALIDITY: Duration = Duration::from_secs(30);

/// What failures are reported and remembered by, together with a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Step {
    Root,
    Bin,
    Dir,
    File,
    Delete,
}

/// Why the work in a directory ended early.
enum Interrupt {
    /// What failed and why.
    Failed(String, CoreError),
    /// Cancelled, or the server does not respond, so the rest of the batch has to wait.
    Stop,
}

/// Where a local path reported by the system leads.
enum Located {
    Dir,
    File(String, std::fs::Metadata),
    /// The topmost directory or file that does not exist.
    Gone(String),
    Unknown,
}

/// Remote counterpart of a local directory.
#[derive(Debug, Clone, Default)]
struct RemoteDir {
    /// Relative path as spelled on the server.
    rel: String,
    /// It is a symbolic link, or it is in one.
    linked: bool,
}

/// Connection of [`WatchJob`]. Once the login is refused or cancelled while restoring the
/// connection, everything fails without asking the server and the user again.
struct WatchedServer {
    fs: Arc<dyn RemoteFileSystem>,
    refusal: std::sync::Mutex<Option<String>>,
}

impl WatchedServer {
    fn new(fs: Arc<dyn RemoteFileSystem>) -> Self {
        Self {
            fs,
            refusal: Default::default(),
        }
    }

    /// Why the login was refused.
    fn refusal(&self) -> Option<String> {
        self.refusal.lock().expect("refusal lock").clone()
    }

    fn forget_refusal(&self) {
        self.refusal.lock().expect("refusal lock").take();
    }

    async fn call<T>(&self, operation: impl Future<Output = CoreResult<T>>) -> CoreResult<T> {
        if let Some(reason) = self.refusal() {
            return Err(CoreError::AuthFailed(reason));
        }
        let result = operation.await;
        if let Err(e) = &result {
            // The watcher does not cancel single operations, so it was the user who did.
            if is_session_error(e) && !matches!(e, CoreError::ConnectionLost(_)) {
                *self.refusal.lock().expect("refusal lock") = Some(e.to_string());
            }
        }
        result
    }
}

/// What the synchronization needs; the rest is not supported.
#[async_trait]
impl RemoteFileSystem for WatchedServer {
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

    async fn pwd(&self) -> CoreResult<String> {
        self.call(self.fs.pwd()).await
    }

    async fn cd(&self, path: &str) -> CoreResult<String> {
        self.call(self.fs.cd(path)).await
    }

    async fn home_dir(&self) -> CoreResult<Option<String>> {
        self.call(self.fs.home_dir()).await
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        self.call(self.fs.list_dir(path)).await
    }

    async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
        self.call(self.fs.stat(path)).await
    }

    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        self.call(self.fs.lstat(path)).await
    }

    async fn mkdir(&self, path: &str) -> CoreResult<()> {
        self.call(self.fs.mkdir(path)).await
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        self.call(self.fs.remove_file(path)).await
    }

    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
        self.call(self.fs.remove_dir(path, recursive)).await
    }

    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        self.call(self.fs.rename(from, to, overwrite)).await
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        self.call(self.fs.copy_remote(from, to)).await
    }

    async fn read_link(&self, path: &str) -> CoreResult<String> {
        self.call(self.fs.read_link(path)).await
    }

    async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
        self.call(self.fs.chmod(path, mode)).await
    }

    async fn open_read(
        &self,
        path: &str,
        offset: u64,
    ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
        self.call(self.fs.open_read(path, offset)).await
    }

    async fn open_write(
        &self,
        path: &str,
        offset: u64,
        truncate: bool,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        self.call(self.fs.open_write(path, offset, truncate)).await
    }

    async fn open_write_sized(
        &self,
        path: &str,
        offset: u64,
        truncate: bool,
        total_size: u64,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        self.call(self.fs.open_write_sized(path, offset, truncate, total_size))
            .await
    }

    async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
        self.call(self.fs.set_modified(path, mtime)).await
    }
}

/// Work of [`KeepUpToDateWatcher`]. As in the original, a change in a directory leads to comparing
/// the directory with the remote one, without its subdirectories. These are compared only when the
/// directory itself is new. What fails stays in `pending`.
struct WatchJob {
    fs: WatchedServer,
    raw_root: PathBuf,
    local_root: PathBuf,
    remote_root: String,
    options: SyncOptions,
    mask: FileMask,
    log_tx: Option<mpsc::UnboundedSender<WatchLog>>,
    cancel: CancellationToken,
    comparison_validity: Duration,
    hooks: SyncHooks,
    /// See [`find_bin`]. `None` before it was found.
    bin: Option<Option<String>>,

    pending: WatchWork,
    own: OwnUploads,
    /// Failures that were reported and not resolved yet.
    failures: HashMap<(Step, String), HashSet<String>>,
    /// Newer remote files that were reported.
    kept_newer: HashSet<String>,
    /// The login was refused, so `pending` waits for another change and not for the time.
    paused: bool,
    /// Deletes by keys, and the failures each of them waits for. What has failed may be the same
    /// file under a new name.
    held_deletes: HashMap<String, HashSet<(Step, String)>>,

    // For one batch:
    /// Files that were changed, and their directories.
    touched: HashSet<(Step, String)>,
    /// Keys of directories that have appeared.
    appeared: HashSet<String>,
    /// Failures for which the deletes of this batch have to wait: new ones, and those of what was
    /// changed.
    blocking: HashSet<(Step, String)>,
    /// Existing remote directories by keys.
    remote_dirs: HashMap<String, RemoteDir>,
    /// Keys of directories that are not on the server, as long as they are not in `remote_dirs`.
    missing_dirs: HashSet<String>,
    attempted: HashSet<String>,
    deletes: BTreeMap<String, SyncChecklistItem>,
    new_failure: bool,
    summary: SyncSummary,
    /// There are changes made by the initial synchronization that were not reported yet.
    unreported: bool,
}

impl WatchJob {
    fn new(
        fs: Arc<dyn RemoteFileSystem>,
        local_root: &Path,
        remote_root: String,
        mut options: SyncOptions,
        log_tx: Option<mpsc::UnboundedSender<WatchLog>>,
        cancel: CancellationToken,
        hooks: SyncHooks,
    ) -> CoreResult<Self> {
        options.mask.ensure_valid()?;
        options.direction = SyncDirection::Remote;
        if options.criterion != SyncCriterion::Size {
            // As in the original; without it the uploaded files would not match by time.
            options.transfer_options.preserve_timestamp = true;
        }
        let overwrite = &mut options.transfer_options.overwrite;
        if matches!(overwrite, OverwritePolicy::Ask | OverwritePolicy::Resume) {
            // There is nobody to ask. What to replace is known from the comparison, and a file that
            // has appeared since then is replaced only by a newer one.
            *overwrite = OverwritePolicy::Overwrite;
        }
        let raw_root = strip_windows_verbatim_prefix(local_root);
        let mask = options
            .mask
            .rooted_at(&[&raw_root.to_string_lossy(), &remote_root]);
        Ok(Self {
            fs: WatchedServer::new(fs),
            local_root: strip_windows_verbatim_prefix(
                &std::fs::canonicalize(local_root).unwrap_or_else(|_| local_root.to_path_buf()),
            ),
            raw_root,
            remote_root,
            options,
            mask,
            log_tx,
            cancel,
            comparison_validity: COMPARISON_VALIDITY,
            hooks: SyncHooks {
                // One item is done at a time, and its own error decides what happens next.
                on_file_error: FileErrorPolicy::Stop,
                // An incomplete new file must not be taken for the old version.
                rest: hooks.recycle_overwritten.is_some().then(TransferRest::default),
                ..hooks
            },
            bin: None,
            pending: WatchWork::new(),
            own: OwnUploads::default(),
            failures: HashMap::new(),
            kept_newer: HashSet::new(),
            paused: false,
            held_deletes: HashMap::new(),
            touched: HashSet::new(),
            appeared: HashSet::new(),
            blocking: HashSet::new(),
            remote_dirs: HashMap::new(),
            missing_dirs: HashSet::new(),
            attempted: HashSet::new(),
            deletes: BTreeMap::new(),
            new_failure: false,
            summary: SyncSummary::default(),
            unreported: false,
        })
    }

    async fn run(mut self, mut events: mpsc::UnboundedReceiver<WatchEvent>, mut retry: RetryDelay) {
        let cancel = self.cancel.clone();
        if self.options.sync_on_start {
            self.synchronize_all().await;
        }
        while !cancel.is_cancelled() {
            if self.pending.is_empty() || self.new_failure {
                retry.reset();
            }
            let retry_at = (!self.pending.is_empty() && !self.paused)
                .then(|| Instant::now() + retry.advance());
            let batch = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                event = events.recv() => {
                    let Some(event) = event else { return };
                    match collect_batch(event, &mut events, &cancel).await {
                        Some(batch) => batch,
                        None => return,
                    }
                }
                _ = tokio::time::sleep_until(retry_at.unwrap_or_else(Instant::now)),
                    if retry_at.is_some() => Vec::new(),
            };
            self.summary = SyncSummary::default();
            self.process(batch).await;
            if self.unreported {
                self.report_initial("continues", "");
            }
        }
    }

    fn filter(&self) -> ScanFilter<'_> {
        ScanFilter {
            mask: &self.mask,
            exclude_hidden: self.options.transfer_options.exclude_hidden,
            bin: self.bin.as_ref().and_then(Option::as_deref),
        }
    }

    async fn synchronize_all(&mut self) {
        self.info("Running initial synchronization on start...");
        let work = DirWork {
            tree: self.options.recursive,
            ..DirWork::tree("", true)
        };
        add_work(&mut self.pending, "", work);
        self.summary = SyncSummary::default();
        self.process(Vec::new()).await;
        if self.cancel.is_cancelled() {
            return;
        }
        let (state, rest) = if self.pending.is_empty() {
            ("finished", "")
        } else if self.paused {
            ("is not complete", "; the rest waits for the next change")
        } else {
            ("is not complete", "; the rest will be tried again")
        };
        self.report_initial(state, rest);
    }

    /// The initial synchronization is not reported file by file.
    fn report_initial(&mut self, state: &str, rest: &str) {
        self.unreported = false;
        let summary = &self.summary;
        let text = format!(
            "Initial sync {state}: {} uploaded, {} deleted, {} dirs created{rest}",
            summary.uploaded, summary.deleted_remote, summary.dirs_created
        );
        if summary.uploaded + summary.deleted_remote + summary.dirs_created > 0 {
            self.changed(&text);
        } else {
            self.info(&text);
        }
    }

    /// Handles changes, together with what has failed before.
    async fn process(&mut self, events: Vec<WatchEvent>) {
        self.new_failure = false;
        self.remote_dirs.clear();
        self.missing_dirs.clear();
        self.attempted.clear();
        self.blocking.clear();
        let root = self.local_root.display().to_string();
        if !is_local_dir(&self.local_root).await {
            // E.g. a disconnected drive. It does not mean that its contents were deleted.
            let error = CoreError::NotFound(root.clone());
            self.report(Step::Root, "", &format!("reading local directory {root}"), &error);
            return;
        }
        if self.succeeded(Step::Root, "") {
            self.info(&format!("Local directory {root} is available again"));
        }

        let mut changes = WatchWork::new();
        self.add_events(events, &mut changes).await;
        if self.paused && changes.is_empty() {
            return;
        }
        self.paused = false;
        self.fs.forget_refusal();
        self.touched.clear();
        self.appeared.clear();
        for (key, work) in &changes {
            if work.tree {
                self.appeared.insert(key.clone());
            }
            if !work.changed.is_empty() {
                self.touched.insert((Step::Dir, key.clone()));
            }
            let files = work.changed.iter().map(|file| (Step::File, file.clone()));
            self.touched.extend(files);
        }
        let mut queue = std::mem::take(&mut self.pending);
        for (key, work) in changes {
            add_work(&mut queue, &key, work);
        }
        if self.bin.is_none() {
            match find_bin(&self.fs, &self.remote_root, &self.options).await {
                Ok(bin) => self.bin = Some(bin),
                Err(e) => {
                    self.pending = queue;
                    let _ = self.failed(Step::Bin, "", "looking for the recycle bin", e).await;
                    return;
                }
            }
            self.succeeded(Step::Bin, "");
        }
        queue.retain(|key, _| !self.filter().is_in_bin(key));
        let mut stopped = false;
        while let Some((key, work)) = queue.pop_first() {
            match self.sync_dir(&key, &work, &mut queue).await {
                Ok(true) => {
                    if self.succeeded(Step::Dir, &key) {
                        let dir = if key.is_empty() { &root } else { &work.rel };
                        self.info(&format!("Directory {dir} is being synchronized again"));
                    }
                }
                Ok(false) => {
                    // It is gone, together with everything in it.
                    let below = join_rel(&key, "");
                    self.failures
                        .retain(|(_, k), _| *k != key && !k.starts_with(&below));
                }
                Err(Interrupt::Failed(what, error)) => {
                    add_work(&mut self.pending, &key, work);
                    stopped = self.failed(Step::Dir, &key, &what, error).await.is_err();
                }
                Err(Interrupt::Stop) => {
                    add_work(&mut self.pending, &key, work);
                    stopped = true;
                }
            }
            if stopped {
                break;
            }
        }
        for (key, work) in queue {
            add_work(&mut self.pending, &key, work);
        }

        // Deleting comes last. After a rename that means after the upload under the new name, and not
        // before it succeeds.
        let deletes = std::mem::take(&mut self.deletes);
        let mut newly_held = 0;
        for (key, item) in deletes {
            let waits_for = self.held_deletes.entry(key.clone()).or_default();
            let was_held = !waits_for.is_empty();
            waits_for.extend(self.blocking.iter().cloned());
            waits_for.retain(|failure| self.failures.contains_key(failure));
            if stopped || !waits_for.is_empty() {
                newly_held += usize::from(!was_held && !waits_for.is_empty());
                self.keep_removed(&key, &item);
            } else {
                self.held_deletes.remove(&key);
                stopped = self.delete_remote(&key, &item).await.is_err();
            }
        }
        if newly_held > 0 {
            self.info(&format!(
                "{newly_held} item(s) deleted locally will be deleted on the server after what has failed is uploaded"
            ));
        }
        if self.pending.is_empty() {
            self.held_deletes.clear();
        }
        // Not every operation of an upload has to succeed, so it may be known only now.
        if let Some(refusal) = self.fs.refusal().filter(|_| !self.pending.is_empty()) {
            self.pause("connecting to the server", &refusal);
        }
    }

    /// Translates changes to directories to compare.
    async fn add_events(&self, events: Vec<WatchEvent>, queue: &mut WatchWork) {
        let mut known_dirs = HashSet::new();
        let exclude_hidden = self.filter().exclude_hidden;
        for event in events {
            let Some(rel) =
                normalize_watch_event_rel(&event.path, &self.local_root, &self.raw_root)
            else {
                continue;
            };
            if !self.options.recursive && rel.contains('/') {
                continue;
            }
            // The same names are left out when scanning.
            if rel.split('/').any(|name| {
                is_partial_transfer_name(name)
                    || !is_safe_entry_name(name)
                    || sanitize_windows_filename(name) != name
                    || (exclude_hidden && is_hidden_remote(name))
            }) {
                continue;
            }
            match self.locate(&rel, &mut known_dirs).await {
                Located::Dir if self.options.recursive => {
                    let work = DirWork {
                        tree: event.appeared,
                        ..DirWork::new(&rel)
                    };
                    add_work(queue, &path_key(&rel), work);
                }
                Located::File(rel, meta) => {
                    // Do not list the remote directory because of excluded files.
                    let (size, modified) = (Some(meta.len()), meta.modified().ok());
                    if !self.mask.matches_entry(&rel, false, size, modified) {
                        continue;
                    }
                    let mut work = DirWork::new(parent_rel(&rel));
                    work.changed.insert(path_key(&rel));
                    add_work(queue, &path_key(parent_rel(&rel)), work);
                }
                Located::Gone(rel) if self.options.delete_extraneous => {
                    let mut work = DirWork::new(parent_rel(&rel));
                    work.removed.insert(path_key(&rel), rel.clone());
                    add_work(queue, &path_key(parent_rel(&rel)), work);
                }
                _ => {}
            }
        }
    }

    /// Whether a local item is not synchronized because it is hidden.
    fn is_left_out(&self, name: &str, node: &LocalNode) -> bool {
        self.filter().exclude_hidden && is_hidden_local(name, &node.own)
    }

    async fn locate(&self, rel: &str, known_dirs: &mut HashSet<String>) -> Located {
        let ends = rel.match_indices('/').map(|(end, _)| end);
        for end in ends.chain([rel.len()]) {
            let part = &rel[..end];
            if known_dirs.contains(part) {
                continue;
            }
            let name = part.rsplit('/').next().unwrap_or_default();
            match LocalNode::read(&self.local_path(part)).await {
                Ok(node) if self.is_left_out(name, &node) => return Located::Unknown,
                Ok(node) => match node.target {
                    Some(meta) if meta.is_dir() => {
                        known_dirs.insert(part.to_string());
                    }
                    Some(meta) if meta.is_file() => {
                        return Located::File(part.to_string(), meta)
                    }
                    _ => return Located::Unknown,
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Located::Gone(part.to_string())
                }
                // Being unreadable does not mean being deleted.
                Err(_) => return Located::Unknown,
            }
        }
        Located::Dir
    }

    /// Compares a directory with the remote one and uploads what is new or newer. Returns `false`
    /// when the directory is gone or excluded.
    async fn sync_dir(
        &mut self,
        key: &str,
        work: &DirWork,
        queue: &mut WatchWork,
    ) -> Result<bool, Interrupt> {
        if self.cancel.is_cancelled() {
            return Err(Interrupt::Stop);
        }
        let reading = |error: CoreError| {
            let dir = self.local_path(&work.rel);
            Interrupt::Failed(format!("reading local directory {}", dir.display()), error)
        };
        let start = match self.local_dir(key, &work.rel).await {
            Ok(Some(start)) => start,
            Ok(None) => return Ok(false),
            Err(e) => return Err(reading(e.into())),
        };
        let depth = if self.options.recursive {
            ScanDepth::Level
        } else {
            ScanDepth::Files
        };
        let mut local = scan_local_dirs(start, self.filter(), depth, None)
            .await
            .map_err(reading)?;
        if local.is_blocked(key) {
            return Ok(false);
        }
        local.gone = work.removed.clone();

        let adds_new = !self.options.existing_only && !self.options.timestamps_only;
        let exclude_empty_dirs = self.options.transfer_options.exclude_empty_dirs;
        let is_needed = !exclude_empty_dirs || local.entries.values().any(|entry| !entry.is_dir);
        let create = adds_new && is_needed && self.mask.matches_rel_path(&work.rel, true);
        let Some(counterpart) = self.remote_dir(work, create).await? else {
            if work.tree && adds_new {
                // The directory is excluded or has no files, but its subdirectories may differ.
                for (child, rel) in &local.dirs {
                    add_work(queue, child, DirWork::tree(rel, work.initial));
                }
            }
            return Ok(true);
        };
        let path = self.remote_path(&counterpart.rel);
        let listing =
            |error| Interrupt::Failed(format!("listing remote directory {path}"), error);
        let listed_at = Instant::now();
        let start = (path.clone(), counterpart.rel.clone(), key.to_string());
        let mut remote = scan_remote_dirs(&self.fs, start, self.filter(), depth, &local, None)
            .await
            .map_err(listing)?;
        if remote.is_blocked(key) {
            return Err(listing(CoreError::NotFound(path.clone())));
        }
        if self.cancel.is_cancelled() {
            return Err(Interrupt::Stop);
        }
        if !key.is_empty() {
            remote.dirs.insert(key.to_string(), counterpart.rel.clone());
            if counterpart.linked {
                remote.linked_dirs.insert(key.to_string());
            }
        }
        for (child, rel) in &remote.dirs {
            let dir = RemoteDir {
                rel: rel.clone(),
                linked: remote.is_linked(child),
            };
            self.remote_dirs.insert(child.clone(), dir);
        }

        self.find_leftovers(key, work, &local, &remote).await?;
        let comparison = SyncEngine::compare_trees(&local, &remote, &self.options, &self.own);
        self.report_differences(key, work, &local, &remote, &comparison)
            .await?;

        if work.tree {
            for (child, rel) in &local.dirs {
                let excluded = local.blocked.contains_key(child);
                let skipped = remote.blocked.get(child) == Some(&true)
                    || comparison.mismatched.contains(child);
                if !skipped && (remote.dirs.contains_key(child) || (excluded && adds_new)) {
                    add_work(queue, child, DirWork::tree(rel, work.initial));
                }
            }
        }
        for item in comparison.checklist {
            if self.cancel.is_cancelled() {
                return Err(Interrupt::Stop);
            }
            let item_key = path_key(&item.relative_path);
            match (item.kind, local.entries.get(&item_key)) {
                (SyncActionKind::MkDirRemote, Some(dir)) => {
                    // A new directory is uploaded with everything in it.
                    let new = DirWork::tree(&dir.rel, work.initial);
                    if exclude_empty_dirs {
                        // It is created as soon as a file turns up in it.
                        self.missing_dirs.insert(item_key.clone());
                        add_work(queue, &item_key, new);
                        continue;
                    }
                    match self.apply(&item).await {
                        Ok(summary) => {
                            self.report_created(&item.relative_path, &summary, work);
                            let created = RemoteDir {
                                rel: item.relative_path.clone(),
                                linked: counterpart.linked,
                            };
                            self.remote_dirs.insert(item_key.clone(), created);
                            add_work(queue, &item_key, new);
                        }
                        Err(e) => {
                            add_work(&mut self.pending, &item_key, new);
                            let what = creating(&item.relative_path);
                            self.failed(Step::Dir, &item_key, &what, e).await?;
                        }
                    }
                }
                (SyncActionKind::DeleteRemote, _) => {
                    if work.initial || work.removed.contains_key(&item_key) {
                        self.deletes.insert(item_key, item);
                    }
                }
                (_, Some(file)) if self.attempted.insert(item_key.clone()) => {
                    self.upload(key, work, &item, &item_key, file).await?;
                    if listed_at.elapsed() > self.comparison_validity {
                        add_work(queue, key, work.clone());
                        return Ok(true);
                    }
                }
                _ => {}
            }
        }
        Ok(true)
    }

    /// `None` when it does not exist, or when it is not synchronized.
    async fn local_dir(&self, key: &str, rel: &str) -> std::io::Result<Option<LocalDir>> {
        if !self.mask.should_descend_dir(rel) {
            return Ok(None);
        }
        let mut path = self.local_root.clone();
        let mut links = LinkTrail::default();
        for name in rel.split('/').filter(|name| !name.is_empty()) {
            let parent = path.clone();
            path.push(name);
            let node = match LocalNode::read(&path).await {
                Ok(node) => node,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            if self.is_left_out(name, &node) {
                return Ok(None);
            }
            if node.is_link() {
                let Some(followed) = links.follow(&parent, &path) else {
                    return Ok(None);
                };
                links = followed;
            }
            if !node.target.is_some_and(|meta| meta.is_dir()) {
                return Ok(None);
            }
        }
        Ok(Some(LocalDir {
            path,
            rel: rel.to_string(),
            key: key.to_string(),
            links,
        }))
    }

    /// Finds the remote counterpart of a local directory. If `create` is set, a missing one is
    /// created with its parents.
    async fn remote_dir(
        &mut self,
        work: &DirWork,
        create: bool,
    ) -> Result<Option<RemoteDir>, Interrupt> {
        let rel = &work.rel;
        let mut dir = RemoteDir::default();
        let mut key = String::new();
        let mut created = false;
        for name in rel.split('/').filter(|name| !name.is_empty()) {
            key = join_rel(&key, &local_name_key(name));
            if let Some(known) = self.remote_dirs.get(&key) {
                dir = known.clone();
                continue;
            }
            let found = if created || self.missing_dirs.contains(&key) {
                None
            } else {
                self.find_remote_dir(&dir, name).await.map_err(|error| {
                    let path = self.remote_path(&join_rel(&dir.rel, name));
                    Interrupt::Failed(format!("listing remote directory {path}"), error)
                })?
            };
            if self.cancel.is_cancelled() {
                return Err(Interrupt::Stop);
            }
            dir = match found {
                Some(found) => found,
                None if create => {
                    let new = RemoteDir {
                        rel: join_rel(&dir.rel, name),
                        linked: dir.linked,
                    };
                    let item = SyncChecklistItem {
                        relative_path: new.rel.clone(),
                        is_dir: true,
                        kind: SyncActionKind::MkDirRemote,
                        local_size: None,
                        remote_size: None,
                        local_mtime: None,
                        remote_mtime: None,
                        selected: true,
                    };
                    match self.apply(&item).await {
                        Ok(summary) => self.report_created(&new.rel, &summary, work),
                        Err(e) => return Err(Interrupt::Failed(creating(&new.rel), e)),
                    }
                    created = true;
                    new
                }
                None => {
                    self.missing_dirs.insert(key);
                    return Ok(None);
                }
            };
            self.remote_dirs.insert(key.clone(), dir.clone());
        }
        Ok(Some(dir))
    }

    async fn find_remote_dir(
        &self,
        parent: &RemoteDir,
        name: &str,
    ) -> CoreResult<Option<RemoteDir>> {
        let fs = &self.fs;
        let rel = join_rel(&parent.rel, name);
        let found = match fs.lstat(&self.remote_path(&rel)).await {
            Ok(entry) => Some((rel, entry)),
            // It may be spelled differently there.
            Err(CoreError::NotFound(_)) => {
                let key = local_name_key(name);
                list_existing_dir(fs, &self.remote_path(&parent.rel))
                    .await?
                    .into_iter()
                    .filter(|e| is_safe_entry_name(&e.name) && local_name_key(&e.name) == key)
                    .min_by(|a, b| a.name.cmp(&b.name))
                    .map(|entry| (join_rel(&parent.rel, &entry.name), entry))
            }
            Err(e) => return Err(e),
        };
        let Some((rel, entry)) = found else {
            return Ok(None);
        };
        let is_link = entry.kind == EntryKind::Symlink;
        let target = if is_link {
            resolve_remote_link(fs, &entry).await?
        } else {
            Some(entry)
        };
        if !target.is_some_and(|target| target.is_dir()) {
            return Err(CoreError::InvalidPath(format!("Not a directory: {rel}")));
        }
        Ok(Some(RemoteDir {
            rel,
            linked: parent.linked || is_link,
        }))
    }

    /// Recognizes incomplete remote files that seem to be up to date or newer.
    async fn find_leftovers(
        &mut self,
        key: &str,
        work: &DirWork,
        local: &TreeScan,
        remote: &TreeScan,
    ) -> Result<(), Interrupt> {
        self.own
            .interrupted
            .retain(|file| parent_rel(file) != key || local.entries.contains_key(file));
        let mut suspects: BTreeSet<String> = self
            .own
            .interrupted
            .iter()
            .filter(|file| parent_rel(file) == key)
            .cloned()
            .collect();
        // Another transfer of this process may have been interrupted as well, e.g. of the queue.
        let states = |ls: &EntrySnap, rs: &EntrySnap| ((ls.size, ls.mtime), (rs.size, rs.mtime));
        for (file, ls) in local.entries.iter().filter(|(_, ls)| !ls.is_dir) {
            let Some(rs) = remote.entries.get(file) else {
                continue;
            };
            let (local_path, remote_path) = (self.local_path(&ls.rel), self.remote_path(&rs.rel));
            if self.own.replaced.get(file) != Some(&states(ls, rs))
                && was_left_incomplete(
                    &self.fs,
                    TransferDirection::Upload,
                    &local_path,
                    &remote_path,
                )
            {
                suspects.insert(file.clone());
            }
        }
        for file in suspects {
            let (Some(ls), Some(rs)) = (local.entries.get(&file), remote.entries.get(&file)) else {
                continue;
            };
            let options = &self.options;
            let diff = self.own.compare(&file, ls, rs).unwrap_or_else(|| {
                compare_entries(ls, rs, options.criterion, options.time_offset_secs)
            });
            if ls.is_dir
                || rs.is_dir
                || !matches!(diff, DiffResult::Same | DiffResult::RemoteNewer)
            {
                continue;
            }
            let remote_path = self.remote_path(&rs.rel);
            let local_path = self.local_path(&ls.rel);
            let fs = &self.fs;
            match is_upload_leftover(fs, &remote_path, rs.size, &local_path, ls.size).await {
                Ok(true) => {
                    self.own.leftovers.insert(file);
                }
                Ok(false) => {
                    self.own.interrupted.remove(&file);
                    self.own.replaced.insert(file, states(ls, rs));
                }
                Err(e) => {
                    self.attempted.insert(file.clone());
                    self.keep_file(key, work, &file);
                    self.failed(Step::File, &file, &uploading(&rs.rel), e).await?;
                }
            }
        }
        Ok(())
    }

    /// Reports files that were changed, but are not going to be uploaded, and forgets failures of
    /// those that do not have to be uploaded anymore.
    async fn report_differences(
        &mut self,
        key: &str,
        work: &DirWork,
        local: &TreeScan,
        remote: &TreeScan,
        comparison: &Comparison,
    ) -> Result<(), Interrupt> {
        let to_upload: HashSet<String> = comparison
            .checklist
            .iter()
            .map(|item| path_key(&item.relative_path))
            .collect();
        let attempted = &self.attempted;
        self.failures.retain(|(step, file), _| {
            *step != Step::File
                || parent_rel(file) != key
                || to_upload.contains(file)
                || attempted.contains(file)
                || comparison.mismatched.contains(file)
        });
        for file in &comparison.remote_newer {
            let changed = work.changed.contains(file) || (work.tree && !work.initial);
            if changed && !self.attempted.contains(file) {
                self.report_newer(file, &remote.entries[file].rel);
            }
        }
        for file in work.changed.iter().filter(|f| comparison.mismatched.contains(*f)) {
            if self.attempted.insert(file.clone()) {
                self.keep_file(key, work, file);
                let rel = &local.entries[file].rel;
                let what = uploading(rel);
                let error = CoreError::InvalidPath(format!("{rel} is a directory on the server"));
                self.failed(Step::File, file, &what, error).await?;
            }
        }
        Ok(())
    }

    fn report_newer(&mut self, key: &str, rel: &str) {
        if self.kept_newer.insert(key.to_string()) {
            self.info(&format!(
                "Remote file {rel} is newer than the local one and was left as it is"
            ));
        }
    }

    async fn upload(
        &mut self,
        dir_key: &str,
        work: &DirWork,
        item: &SyncChecklistItem,
        key: &str,
        local: &EntrySnap,
    ) -> Result<(), Interrupt> {
        let rel = &item.relative_path;
        let uploads = item.kind != SyncActionKind::UpdateTimestampRemote;
        match self.apply(item).await {
            // It has appeared since the comparison.
            Ok(summary) if uploads && summary.uploaded == 0 => {
                self.failures.remove(&(Step::File, key.to_string()));
                self.report_newer(key, rel);
            }
            result @ (Ok(_) | Err(CoreError::PermissionsNotSet { .. })) => {
                if uploads {
                    self.remember_upload(item, key, local).await;
                }
                if let Err(e) = &result {
                    // The content is there, so it is not a reason to upload it again.
                    self.summary.uploaded += 1;
                    self.log(WatchLog::Error(format!("[KeepUpToDate] Error {e}")));
                }
                let retried = self.succeeded(Step::File, key);
                let after = if retried { " after an earlier failure" } else { "" };
                if !uploads {
                    self.changed(&format!("Changed time of remote {rel}{after}"));
                } else if retried || !work.initial {
                    self.changed(&format!("Uploaded {rel} ({} bytes){after}", local.size));
                } else {
                    self.unreported = true;
                }
            }
            Err(e) => {
                if uploads {
                    self.own.leftovers.remove(key);
                    self.own.interrupted.insert(key.to_string());
                }
                if !self.cancel.is_cancelled() && self.is_gone_locally(rel).await {
                    self.failures.remove(&(Step::File, key.to_string()));
                    return Ok(());
                }
                self.keep_file(dir_key, work, key);
                self.failed(Step::File, key, &uploading(rel), e).await?;
            }
        }
        Ok(())
    }

    async fn remember_upload(&mut self, item: &SyncChecklistItem, key: &str, local: &EntrySnap) {
        self.own.interrupted.remove(key);
        self.own.leftovers.remove(key);
        self.own.replaced.remove(key);
        self.own.done.remove(key);
        self.kept_newer.remove(key);
        let options = &self.options.transfer_options;
        if options.overwrite == OverwritePolicy::Rename {
            // It may have got another name.
            return;
        }
        let mut path = self.remote_path(&item.relative_path);
        if item.kind == SyncActionKind::UploadNew {
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
            path = format!("{dir}/{}", apply_filename_case(name, options.filename_case));
        }
        if let Ok(entry) = self.fs.stat(&path).await {
            if entry.is_file() {
                let states = ((local.size, local.mtime), (entry.size, entry.modified));
                self.own.done.insert(key.to_string(), states);
            }
        }
    }

    /// Deletes what was deleted locally. Excluded files stay on the server, with their directories.
    async fn delete_remote(&mut self, key: &str, item: &SyncChecklistItem) -> Result<(), Interrupt> {
        if self.cancel.is_cancelled() {
            return Err(Interrupt::Stop);
        }
        let rel = &item.relative_path;
        // It may have been created again in the meantime.
        if !self.is_gone_locally(rel).await {
            return Ok(());
        }
        let mut items = Vec::new();
        let mut failure = None;
        if item.is_dir {
            let start = (self.remote_path(rel), rel.clone(), key.to_string());
            let nothing = TreeScan::default();
            let fs = &self.fs;
            let filter = self.filter();
            match scan_remote_dirs(fs, start, filter, ScanDepth::Tree, &nothing, None).await {
                Ok(remote)
                    if self.options.transfer_options.exclude_empty_dirs
                        && !remote.has_files_below(key) =>
                {
                    // Left alone, as when synchronizing once.
                    self.failures.remove(&(Step::Delete, key.to_string()));
                    return Ok(());
                }
                Ok(remote) => {
                    let own = OwnUploads::default();
                    items = SyncEngine::compare_trees(&nothing, &remote, &self.options, &own)
                        .checklist;
                }
                Err(e) => failure = Some(e),
            }
        }
        if failure.is_none() {
            items.push(item.clone());
        }
        let mut deleted = 0;
        let mut deleted_itself = false;
        // Directories in which something was not deleted.
        let mut not_emptied: HashSet<String> = HashSet::new();
        for item in &items {
            let item_key = path_key(&item.relative_path);
            if item.is_dir && not_emptied.contains(&item_key) {
                continue;
            }
            match self.apply(item).await {
                Ok(summary) => {
                    deleted += summary.deleted_remote;
                    deleted_itself = summary.deleted_remote > 0;
                    self.own.done.remove(&item_key);
                }
                Err(e) => {
                    not_emptied.extend(self_and_ancestors(&item_key).map(str::to_string));
                    let stop = self.cancel.is_cancelled() || self.is_server_away(&e).await;
                    failure.get_or_insert(e);
                    if stop {
                        break;
                    }
                }
            }
        }
        if let Some(e) = failure {
            if deleted > 0 {
                self.changed(&format!("Deleted some of the files in remote {rel}"));
            }
            self.keep_removed(key, item);
            return self.failed(Step::Delete, key, &deleting(rel), e).await;
        }
        self.failures.remove(&(Step::Delete, key.to_string()));
        self.kept_newer.remove(key);
        if deleted_itself {
            self.changed(&format!("Deleted remote {rel}"));
        } else if deleted > 0 {
            self.changed(&format!(
                "Deleted files in remote {rel}, except for those that are not synchronized"
            ));
        }
        Ok(())
    }

    /// The path does not exist, although its directory can be read.
    async fn is_gone_locally(&self, rel: &str) -> bool {
        let Ok(path) = safe_local_sync_path(&self.local_root, rel) else {
            return false;
        };
        match tokio::fs::symlink_metadata(&path).await {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return false,
        }
        is_local_dir(path.parent().unwrap_or(&self.local_root)).await
            && is_local_dir(&self.local_root).await
    }

    async fn apply(&mut self, item: &SyncChecklistItem) -> CoreResult<SyncSummary> {
        let (progress_tx, mut progress) = mpsc::unbounded_channel();
        let run = SyncEngine::execute_checklist_with_hooks(
            &self.fs,
            &self.local_root,
            &self.remote_root,
            std::slice::from_ref(item),
            &self.options,
            Some(&progress_tx),
            self.cancel.clone(),
            self.hooks.clone(),
        );
        tokio::pin!(run);
        let rel = &item.relative_path;
        let doing = match item.kind {
            SyncActionKind::MkDirRemote => creating(rel),
            SyncActionKind::DeleteRemote => deleting(rel),
            _ => uploading(rel),
        };
        let mut lost = false;
        let result = loop {
            tokio::select! {
                biased;
                Some(progress) = progress.recv() => {
                    self.report_connection(rel, &doing, &progress, &mut lost);
                }
                result = &mut run => break result,
            }
        };
        while let Ok(progress) = progress.try_recv() {
            self.report_connection(rel, &doing, &progress, &mut lost);
        }
        let summary = result?;
        self.summary.uploaded += summary.uploaded;
        self.summary.deleted_remote += summary.deleted_remote;
        self.summary.dirs_created += summary.dirs_created;
        Ok(summary)
    }

    fn report_connection(
        &self,
        rel: &str,
        doing: &str,
        progress: &TransferProgress,
        lost: &mut bool,
    ) {
        match &progress.reconnecting {
            Some(reason) if !*lost => {
                self.info(&format!("Connection lost while {doing}: {reason}. Reconnecting"));
                *lost = true;
            }
            None if *lost => {
                self.info(&format!("Connection restored, going on with {rel}"));
                *lost = false;
            }
            _ => {}
        }
    }

    fn local_path(&self, rel: &str) -> PathBuf {
        let mut path = self.local_root.clone();
        path.extend(rel.split('/').filter(|name| !name.is_empty()));
        path
    }

    fn remote_path(&self, rel: &str) -> String {
        if rel.is_empty() {
            self.remote_root.clone()
        } else {
            join_remote_path(&self.remote_root, rel)
        }
    }

    fn keep_file(&mut self, dir_key: &str, work: &DirWork, file: &str) {
        let mut again = DirWork::new(&work.rel);
        again.changed.insert(file.to_string());
        add_work(&mut self.pending, dir_key, again);
    }

    fn keep_removed(&mut self, key: &str, item: &SyncChecklistItem) {
        let rel: Vec<String> = item
            .relative_path
            .split('/')
            .map(sanitize_windows_filename)
            .collect();
        let rel = rel.join("/");
        let mut again = DirWork::new(parent_rel(&rel));
        again.removed.insert(key.to_string(), rel.clone());
        add_work(&mut self.pending, parent_rel(key), again);
    }

    fn info(&self, text: &str) {
        self.log(WatchLog::Info(format!("[KeepUpToDate] {text}")));
    }

    fn changed(&self, text: &str) {
        self.log(WatchLog::Changed(format!("[KeepUpToDate] {text}")));
    }

    fn report_created(&mut self, rel: &str, summary: &SyncSummary, work: &DirWork) {
        if summary.dirs_created == 0 {
            // Somebody else has created it meanwhile.
        } else if work.initial {
            self.unreported = true;
        } else {
            self.changed(&format!("Created remote directory {rel}"));
        }
    }

    fn log(&self, entry: WatchLog) {
        if let Some(tx) = &self.log_tx {
            let _ = tx.send(entry);
        }
    }

    /// Reports a failure as an error, but when it only repeats as an information.
    fn report(&mut self, step: Step, key: &str, what: &str, error: &CoreError) {
        let text = format!("{what}: {error}");
        let known = self.failures.entry((step, key.to_string())).or_default();
        let is_new = known.insert(text.clone());
        let failure = (step, key.to_string());
        if matches!(step, Step::Dir | Step::File)
            && (is_new
                || self.touched.contains(&failure)
                || self_and_ancestors(key).any(|k| self.appeared.contains(k)))
        {
            self.blocking.insert(failure);
        }
        if is_new {
            self.new_failure = true;
            self.log(WatchLog::Error(format!("[KeepUpToDate] Error {text}")));
        } else {
            self.info(&format!("Tried again, but there was still an error {text}"));
        }
    }

    /// Stops the attempts by time. Each of them would ask for a password again, or could get the
    /// account blocked.
    fn pause(&mut self, what: &str, refusal: &str) {
        if !std::mem::replace(&mut self.paused, true) {
            self.new_failure = true;
            self.log(WatchLog::Error(format!(
                "[KeepUpToDate] Error {what}: {refusal}. Paused until the next change or restart"
            )));
        }
    }

    /// Reports a failure and finds out whether the rest of the batch can go on.
    async fn failed(
        &mut self,
        step: Step,
        key: &str,
        what: &str,
        error: CoreError,
    ) -> Result<(), Interrupt> {
        if self.cancel.is_cancelled() {
            return Err(Interrupt::Stop);
        }
        let is_full = matches!(error, CoreError::Io(_)) && error.ends_transfer();
        let away = is_full || self.is_server_away(&error).await;
        if let Some(refusal) = self.fs.refusal() {
            let known = self.failures.entry((step, key.to_string())).or_default();
            known.insert(format!("{what}: {refusal}"));
            self.pause(what, &refusal);
            return Err(Interrupt::Stop);
        }
        self.report(step, key, what, &error);
        if away {
            return Err(Interrupt::Stop);
        }
        Ok(())
    }

    /// Without this every file would have to wait until its connection fails.
    async fn is_server_away(&self, error: &CoreError) -> bool {
        !matches!(
            error,
            CoreError::NotFound(_)
                | CoreError::PermissionDenied(_)
                | CoreError::AlreadyExists(_)
                | CoreError::InvalidPath(_)
                | CoreError::UnsupportedCapability(_)
        ) && self.fs.stat(&self.remote_root).await.is_err()
    }

    /// Returns whether it was failing before.
    fn succeeded(&mut self, step: Step, key: &str) -> bool {
        self.failures.remove(&(step, key.to_string())).is_some()
    }
}

fn creating(rel: &str) -> String {
    format!("creating dir {rel}")
}

fn uploading(rel: &str) -> String {
    format!("uploading {rel}")
}

fn deleting(rel: &str) -> String {
    format!("deleting remote {rel}")
}

fn parent_rel(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// Key of [`TreeScan`] for a local or remote relative path.
fn path_key(rel: &str) -> String {
    let names = rel.split('/').filter(|name| !name.is_empty());
    names.map(local_name_key).collect::<Vec<_>>().join("/")
}

async fn is_local_dir(path: &Path) -> bool {
    tokio::fs::metadata(path)
        .await
        .is_ok_and(|meta| meta.is_dir())
}

/// Waits until changes settle for a while, but not forever. `None` when cancelled.
async fn collect_batch(
    first: WatchEvent,
    events: &mut mpsc::UnboundedReceiver<WatchEvent>,
    cancel: &CancellationToken,
) -> Option<Vec<WatchEvent>> {
    let debounce = Duration::from_millis(400);
    let deadline = Instant::now() + Duration::from_millis(2000);
    let mut batch = HashMap::from([(first.path, first.appeared)]);
    loop {
        let idle = (Instant::now() + debounce).min(deadline);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            _ = tokio::time::sleep_until(idle) => break,
            event = events.recv() => match event {
                Some(event) => *batch.entry(event.path).or_default() |= event.appeared,
                None => break,
            },
        }
    }
    Some(
        batch
            .into_iter()
            .map(|(path, appeared)| WatchEvent { path, appeared })
            .collect(),
    )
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
        log_tx: Option<mpsc::UnboundedSender<WatchLog>>,
    ) -> CoreResult<Self> {
        Self::start_with_hooks(fs, local_root, remote_root, options, log_tx, SyncHooks::default())
    }

    /// Of the hooks, `rest` and `on_file_error` are not used.
    pub fn start_with_hooks(
        fs: Arc<dyn RemoteFileSystem>,
        local_root: PathBuf,
        remote_root: String,
        options: SyncOptions,
        log_tx: Option<mpsc::UnboundedSender<WatchLog>>,
        hooks: SyncHooks,
    ) -> CoreResult<Self> {
        let watch_mode = if options.recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };
        let cancel = CancellationToken::new();
        let job =
            WatchJob::new(fs, &local_root, remote_root, options, log_tx, cancel.clone(), hooks)?;

        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            if let Ok(event) = res {
                for event in watch_events(event) {
                    let _ = events_tx.send(event);
                }
            }
        })
        .map_err(|e| CoreError::Protocol(format!("Watcher init failed: {e}")))?;
        watcher
            .watch(&job.local_root, watch_mode)
            .map_err(|e| CoreError::Protocol(format!("Watch failed: {e}")))?;

        let retry = RetryDelay::new(Duration::from_secs(5), Duration::from_secs(60));
        tokio::spawn(job.run(events_rx, retry));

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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;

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

    #[tokio::test]
    async fn timestamps_follow_the_chosen_direction() {
        let (remote, local, both) =
            (SyncDirection::Remote, SyncDirection::Local, SyncDirection::Both);
        let (up, down) =
            (SyncActionKind::UpdateTimestampRemote, SyncActionKind::UpdateTimestampLocal);
        // The local file is from 1 600 000 000.
        let (older, newer) = (1_500_000_000, 1_700_000_000);
        for (direction, remote_secs, expected) in [
            (remote, newer, up),
            (remote, older, up),
            (local, older, down),
            (local, newer, down),
            (both, newer, down),
            (both, older, up),
        ] {
            let (dir, fs) = (tempfile::tempdir().unwrap(), MemFs::new());
            save_old(dir.path(), "a.txt", b"local");
            save_old(dir.path(), "other.txt", b"local");
            fs.dir("/dst");
            for (path, content) in [("/dst/a.txt", "there"), ("/dst/other.txt", "is longer")] {
                fs.file(path, content.as_bytes());
                fs.touch(path, UNIX_EPOCH + Duration::from_secs(remote_secs));
            }
            let options = |criterion, newer_only| SyncOptions {
                direction,
                criterion,
                timestamps_only: true,
                newer_only,
                ..Default::default()
            };
            let compared = |options: SyncOptions| {
                let (fs, dir) = (&fs, dir.path());
                async move {
                    let items = SyncEngine::compute_checklist(fs, dir, "/dst", &options).await;
                    let items = items.unwrap().into_iter();
                    items.map(|i| (i.relative_path, i.kind)).collect::<Vec<_>>()
                }
            };
            let first = ("a.txt".to_string(), expected);
            let second = ("other.txt".to_string(), expected);
            let by_time = compared(options(SyncCriterion::Time, false)).await;
            assert_eq!(by_time, [first.clone(), second]);
            // Files of different sizes are different, whatever their times are.
            for criterion in [SyncCriterion::Both, SyncCriterion::Size] {
                assert_eq!(compared(options(criterion, false)).await, [first.clone()]);
            }
            let source_is_newer = (expected == up) == (remote_secs == older);
            let left = if source_is_newer { vec![first] } else { vec![] };
            assert_eq!(compared(options(SyncCriterion::Both, true)).await, left);

            let options = options(SyncCriterion::Both, false);
            let path = dir.path().join("a.txt");
            let times = || async {
                let there = fs.stat("/dst/a.txt").await.unwrap().modified;
                let here = std::fs::metadata(&path).unwrap().modified().ok();
                (to_unix_secs(here), to_unix_secs(there))
            };
            let before = times().await;
            sync(&fs, dir.path(), &options).await.unwrap();
            let time = if expected == up { before.0 } else { before.1 };
            assert_eq!(times().await, (time, time));
            assert_eq!(fs.data("/dst/a.txt").unwrap(), b"there");
            assert_eq!(std::fs::read(&path).unwrap(), b"local");
        }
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

    #[cfg(windows)]
    fn hide(path: &Path) {
        let hidden = std::process::Command::new("attrib").arg("+h").arg(path).status();
        assert!(hidden.unwrap().success());
    }

    #[tokio::test]
    async fn hidden_files_are_left_alone_on_both_sides() {
        let save_local = |dir: &Path| {
            std::fs::create_dir(dir.join(".git")).unwrap();
            for name in [".env", ".git/config", "a.txt"] {
                std::fs::write(dir.join(name), b"local").unwrap();
            }
        };
        let remote = || {
            let fs = MemFs::new();
            for path in ["/dst", "/dst/.cache"] {
                fs.dir(path);
            }
            for path in ["/dst/.htaccess", "/dst/.cache/x", "/dst/old.txt"] {
                fs.file(path, b"remote");
            }
            fs
        };
        let without_hidden = |direction| {
            let mut options = deleting(direction);
            options.transfer_options.exclude_hidden = true;
            options
        };

        let (dir, fs) = (tempfile::tempdir().unwrap(), remote());
        save_local(dir.path());
        #[cfg(windows)]
        {
            for name in ["desktop.ini", "new.ini"] {
                std::fs::write(dir.path().join(name), b"local").unwrap();
                hide(&dir.path().join(name));
            }
            fs.file("/dst/desktop.ini", b"remote");
        }
        let options = without_hidden(SyncDirection::Remote);
        let summary = sync(&fs, dir.path(), &options).await.unwrap();
        assert_eq!((summary.uploaded, summary.deleted_remote), (1, 1));
        assert_eq!(summary.dirs_created, 0);
        assert!(fs.exists("/dst/a.txt") && !fs.exists("/dst/old.txt"));
        assert!(fs.exists("/dst/.htaccess") && fs.exists("/dst/.cache/x"));
        assert!(!fs.exists("/dst/.env") && !fs.exists("/dst/.git"));
        #[cfg(windows)]
        {
            assert_eq!(fs.data("/dst/desktop.ini").unwrap(), b"remote");
            assert!(!fs.exists("/dst/new.ini"));
        }

        let (dir, fs) = (tempfile::tempdir().unwrap(), remote());
        save_local(dir.path());
        let options = without_hidden(SyncDirection::Local);
        let summary = sync(&fs, dir.path(), &options).await.unwrap();
        assert_eq!((summary.downloaded, summary.deleted_local), (1, 1));
        let exists = |name: &str| dir.path().join(name).exists();
        assert!(exists("old.txt") && !exists("a.txt"));
        assert!(exists(".env") && exists(".git/config"));
        assert!(!exists(".htaccess") && !exists(".cache"));
    }

    #[tokio::test]
    async fn empty_directories_are_not_created_on_request() {
        let (dirs, file) = (["empty", "deep", "deep/none", "full", "full/void"], "full/a.txt");
        // These are only on the side that is changed.
        let (extra_dirs, extra) = (["stale", "stale/er", "old", "old/void"], "old/b.txt");
        for direction in [SyncDirection::Remote, SyncDirection::Local] {
            for exclude_empty_dirs in [true, false] {
                let (dir, fs) = (tempfile::tempdir().unwrap(), MemFs::new());
                fs.dir("/dst");
                let is_upload = direction == SyncDirection::Remote;
                let add = |rel: &str, is_dir: bool, is_local: bool| {
                    let (here, there) = (dir.path().join(rel), format!("/dst/{rel}"));
                    match (is_local, is_dir) {
                        (true, true) => std::fs::create_dir(here).unwrap(),
                        (true, false) => std::fs::write(here, b"content").unwrap(),
                        (false, true) => fs.dir(&there),
                        (false, false) => fs.file(&there, b"content"),
                    }
                };
                for rel in dirs {
                    add(rel, true, is_upload);
                }
                add(file, false, is_upload);
                for rel in extra_dirs {
                    add(rel, true, !is_upload);
                }
                add(extra, false, !is_upload);

                let mut options = deleting(direction);
                options.transfer_options.exclude_empty_dirs = exclude_empty_dirs;
                sync(&fs, dir.path(), &options).await.unwrap();
                let exists = |rel: &str| match is_upload {
                    true => fs.exists(&format!("/dst/{rel}")),
                    false => dir.path().join(rel).exists(),
                };
                for rel in dirs {
                    let expected = rel == "full" || !exclude_empty_dirs;
                    assert_eq!(exists(rel), expected, "{rel} {direction:?}");
                }
                assert!(exists(file));
                // What is empty does not take part in it, unless its parent is deleted.
                assert_eq!(exists("stale/er"), exclude_empty_dirs, "{direction:?}");
                assert_eq!(exists("stale"), exclude_empty_dirs, "{direction:?}");
                assert!(!exists("old"), "{direction:?}");
            }
        }
    }

    #[tokio::test]
    async fn local_files_are_deleted_by_the_caller_or_not_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let (local, bin) = (dir.path().join("local"), dir.path().join("bin"));
        std::fs::create_dir_all(local.join("sub")).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        for name in ["extra.txt", "sub/deep.txt", "kept.txt"] {
            std::fs::write(local.join(name), name).unwrap();
        }
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.file("/dst/kept.txt", b"kept.txt");
        let options = deleting(SyncDirection::Local);
        let items = SyncEngine::compute_checklist(&fs, &local, "/dst", &options)
            .await
            .unwrap();
        assert_eq!((items.len(), deletes(&items)), (3, 3));
        let execute = |delete: DeleteLocalFn| {
            let hooks = SyncHooks {
                delete_local: Some(delete),
                ..Default::default()
            };
            let cancel = CancellationToken::new();
            SyncEngine::execute_checklist_with_hooks(
                &fs, &local, "/dst", &items, &options, None, cancel, hooks,
            )
        };

        // It must not be mistaken for a file that is missing already.
        let failed = execute(Arc::new(|_| Err(std::io::ErrorKind::NotFound.into()))).await;
        assert!(matches!(failed, Err(CoreError::Io(_))), "{failed:?}");
        assert!(local.join("extra.txt").exists() && local.join("sub/deep.txt").exists());

        let target = bin.clone();
        let summary = execute(Arc::new(move |path| {
            std::fs::rename(path, target.join(path.file_name().unwrap()))
        }))
        .await
        .unwrap();
        assert_eq!(summary.deleted_local, 3);
        assert!(!local.join("sub").exists() && local.join("kept.txt").exists());
        assert_eq!(std::fs::read(bin.join("extra.txt")).unwrap(), b"extra.txt");
        assert_eq!(std::fs::read(bin.join("deep.txt")).unwrap(), b"sub/deep.txt");

        // What has disappeared since the comparison is not an error, a directory of that name is.
        execute(Arc::new(|path| panic!("{path:?}"))).await.unwrap();
        std::fs::create_dir(local.join("extra.txt")).unwrap();
        let failed = execute(Arc::new(|path| panic!("{path:?}"))).await;
        assert!(matches!(failed, Err(CoreError::InvalidPath(_))), "{failed:?}");
    }

    #[tokio::test]
    async fn local_files_are_deleted_permanently_without_a_callback() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("extra.txt"), b"extra").unwrap();
        let fs = MemFs::new();
        fs.dir("/dst");
        let summary = sync(&fs, dir.path(), &deleting(SyncDirection::Local)).await;
        assert_eq!(summary.unwrap().deleted_local, 1);
        assert!(!dir.path().join("extra.txt").exists());
    }

    use crate::transfer::hooked::HookedFs;
    use crate::transfer::TransferMode;

    async fn run_items(
        fs: &dyn RemoteFileSystem,
        local: &Path,
        items: &[SyncChecklistItem],
        options: &SyncOptions,
        hooks: SyncHooks,
    ) -> SyncOutcome {
        let cancel = CancellationToken::new();
        SyncEngine::run_checklist(fs, local, "/dst", items, options, None, cancel, hooks).await
    }

    fn go_on() -> SyncHooks {
        SyncHooks {
            on_file_error: FileErrorPolicy::GoOn,
            ..Default::default()
        }
    }

    /// Relative paths of the undone items with short reasons.
    fn undone(outcome: &SyncOutcome) -> Vec<(&str, &'static str)> {
        let short = |reason: &UndoneReason| match reason {
            UndoneReason::Failed(_) => "failed",
            UndoneReason::NoDirectory(_) => "no directory",
            UndoneReason::NotTransferred(_) => "not transferred",
            UndoneReason::NotEmptied(_) => "not emptied",
            UndoneReason::NotReached => "not reached",
        };
        let items = outcome.undone.iter();
        items.map(|u| (u.item.relative_path.as_str(), short(&u.reason))).collect()
    }

    fn items_of(outcome: &SyncOutcome) -> Vec<SyncChecklistItem> {
        outcome.undone.iter().map(|u| u.item.clone()).collect()
    }

    /// `b.txt` was renamed from `old.txt`, which is on the server with a directory more.
    fn renamed_file(fs: &MemFs) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a.txt", "b.txt", "c.txt"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        fs.dir("/dst");
        fs.file("/dst/old.txt", b"b.txt");
        fs.dir("/dst/gone");
        fs.file("/dst/gone/x.txt", b"x");
        dir
    }

    #[tokio::test]
    async fn failed_item_does_not_stop_the_others_when_told_so() {
        let fs = HookedFs::failing("open_write", "/dst/b.txt", CoreError::PermissionDenied);
        let dir = renamed_file(&fs.fs);
        let options = deleting(SyncDirection::Remote);
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();

        let stopped = run_items(&fs, dir.path(), &items, &options, SyncHooks::default()).await;
        assert!(matches!(stopped.error, Some(CoreError::PermissionDenied(_))), "{stopped:?}");
        assert_eq!(stopped.summary.uploaded, 1);
        assert_eq!(undone(&stopped)[..2], [("b.txt", "failed"), ("c.txt", "not reached")]);
        assert_eq!(stopped.undone.len(), items.len() - 1);

        let outcome = run_items(&fs, dir.path(), &items_of(&stopped), &options, go_on()).await;
        assert_eq!(outcome.summary.uploaded, 1);
        assert_eq!(fs.fs.data("/dst/c.txt").unwrap(), b"c.txt");
        // The server keeps the only version it has of the renamed file.
        assert_eq!(
            undone(&outcome),
            [
                ("b.txt", "failed"),
                ("gone/x.txt", "not transferred"),
                ("old.txt", "not transferred"),
                ("gone", "not transferred"),
            ]
        );
        assert_eq!(fs.fs.data("/dst/old.txt").unwrap(), b"b.txt");
        let Some(CoreError::SomeFilesFailed { transferred, failed }) = &outcome.error else {
            panic!("{outcome:?}");
        };
        assert_eq!((*transferred, failed.len()), (1, 4));
        assert_eq!(failed[0].0, dir.path().join("b.txt").display().to_string());
        assert!(failed[2].1.contains("b.txt was not transferred"), "{failed:?}");

        // The undone items are all that is left to do.
        let outcome = run_items(&fs.fs, dir.path(), &items_of(&outcome), &options, go_on()).await;
        assert!(outcome.error.is_none() && outcome.undone.is_empty(), "{outcome:?}");
        assert_eq!((outcome.summary.uploaded, outcome.summary.deleted_remote), (1, 3));
        assert_eq!(fs.fs.data("/dst/b.txt").unwrap(), b"b.txt");
        assert!(!fs.fs.exists("/dst/old.txt") && !fs.fs.exists("/dst/gone"));
    }

    #[tokio::test]
    async fn items_of_a_directory_that_was_not_created_fail_with_it() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("new/deep")).unwrap();
        for name in ["new/a.txt", "new/deep/b.txt", "z.txt"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        let tried = Arc::new(Mutex::new(Vec::new()));
        let fs = HookedFs::new({
            let tried = tried.clone();
            move |op, path| {
                tried.lock().unwrap().push(format!("{op} {path}"));
                let refused = op == "mkdir" && path == "/dst/new";
                let result = if refused {
                    Err(CoreError::PermissionDenied(path.into()))
                } else {
                    Ok(())
                };
                Box::pin(std::future::ready(result))
            }
        });
        fs.fs.dir("/dst");
        let options = SyncOptions::default();
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        tried.lock().unwrap().clear();
        let outcome = run_items(&fs, dir.path(), &items, &options, go_on()).await;
        assert_eq!(
            undone(&outcome),
            [
                ("new", "failed"),
                ("new/deep", "no directory"),
                ("new/a.txt", "no directory"),
                ("new/deep/b.txt", "no directory"),
            ]
        );
        let reason = outcome.undone[3].reason.to_string();
        assert_eq!(reason, "directory /dst/new could not be created");
        assert_eq!(fs.fs.data("/dst/z.txt").unwrap(), b"z.txt");
        let tried = tried.lock().unwrap();
        assert!(!tried.iter().any(|t| t.contains("/dst/new/")), "{tried:?}");
    }

    #[tokio::test]
    async fn errors_of_the_whole_connection_end_a_checklist_at_once() {
        let errors: [fn(String) -> CoreError; 6] = [
            CoreError::ConnectionLost,
            CoreError::AuthFailed,
            |_| CoreError::Cancelled,
            |reason| CoreError::HostKeyMismatch {
                host: "example".into(),
                port: 22,
                reason,
            },
            |text| CoreError::Io(std::io::Error::new(std::io::ErrorKind::StorageFull, text)),
            // As some of the operations report a lost connection.
            |text| CoreError::Io(std::io::Error::new(std::io::ErrorKind::ConnectionReset, text)),
        ];
        for error in errors {
            for operation in ["open_write", "mkdir"] {
                let path = if operation == "mkdir" { "/dst/dir" } else { "/dst/a.txt" };
                let fs = HookedFs::failing(operation, path, error);
                let dir = renamed_file(&fs.fs);
                std::fs::create_dir(dir.path().join("dir")).unwrap();
                let options = deleting(SyncDirection::Remote);
                let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
                    .await
                    .unwrap();
                let outcome = run_items(&fs, dir.path(), &items, &options, go_on()).await;
                let ended = outcome.error.as_ref().unwrap();
                assert!(ended.ends_transfer(), "{ended:?}");
                assert!(!fs.fs.exists("/dst/c.txt") && fs.fs.exists("/dst/old.txt"));
                let done = usize::from(operation == "open_write");
                assert_eq!(outcome.undone.len(), items.len() - done, "{outcome:?}");
                assert_eq!(undone(&outcome)[1].1, "not reached");
            }
        }
    }

    #[tokio::test]
    async fn cancelled_checklist_tells_what_is_left() {
        let fs = MemFs::new();
        let dir = renamed_file(&fs);
        let options = deleting(SyncDirection::Remote);
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let outcome = SyncEngine::run_checklist(
            &fs, dir.path(), "/dst", &items, &options, None, cancel, go_on(),
        )
        .await;
        assert!(matches!(outcome.error, Some(CoreError::Cancelled)));
        assert_eq!(outcome.undone.len(), items.len());
        assert!(!fs.exists("/dst/a.txt") && fs.exists("/dst/old.txt"));

        // Not even a server that does not answer keeps it from ending.
        let fs = HookedFs::new(|op, _| match op {
            "mkdir" => Box::pin(std::future::pending()),
            _ => Box::pin(std::future::ready(Ok(()))),
        });
        fs.fs.dir("/dst");
        std::fs::create_dir(dir.path().join("dir")).unwrap();
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        let cancel = CancellationToken::new();
        let run = SyncEngine::run_checklist(
            &fs, dir.path(), "/dst", &items, &options, None, cancel.clone(), go_on(),
        );
        let stop = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel.cancel();
        };
        let both = async { tokio::join!(run, stop).0 };
        let outcome = tokio::time::timeout(Duration::from_secs(10), both).await.unwrap();
        assert!(matches!(outcome.error, Some(CoreError::Cancelled)));
        assert_eq!(outcome.undone.len(), items.len());
    }

    #[tokio::test]
    async fn local_file_that_cannot_be_deleted_does_not_stop_the_others() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("sub/deep")).unwrap();
        std::fs::create_dir_all(dir.path().join("other")).unwrap();
        for name in ["a.txt", "sub/deep/locked.txt", "other/x.txt", "z.txt"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.file("/dst/new.txt", b"new");
        let options = deleting(SyncDirection::Local);
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        let hooks = SyncHooks {
            delete_local: Some(Arc::new(|path: &Path| {
                if path.ends_with("locked.txt") {
                    return Err(std::io::Error::other("the bin is full"));
                }
                std::fs::remove_file(path)
            })),
            ..go_on()
        };
        let outcome = run_items(&fs, dir.path(), &items, &options, hooks).await;
        assert_eq!(
            undone(&outcome),
            [
                ("sub/deep/locked.txt", "failed"),
                ("sub/deep", "not emptied"),
                ("sub", "not emptied"),
            ]
        );
        let error = outcome.undone[0].reason.to_string();
        assert!(error.contains("locked.txt") && error.contains("the bin is full"), "{error}");
        assert_eq!((outcome.summary.downloaded, outcome.summary.deleted_local), (1, 4));
        assert!(dir.path().join("sub/deep/locked.txt").exists());
        assert!(!dir.path().join("other").exists() && !dir.path().join("z.txt").exists());

        // A failed upload has nothing to do with local deletes, and the other way round.
        let fs = HookedFs::failing("open_read", "/dst/new.txt", CoreError::PermissionDenied);
        fs.fs.dir("/dst");
        fs.fs.file("/dst/new.txt", b"new");
        std::fs::remove_file(dir.path().join("new.txt")).unwrap();
        let mut items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        fs.fs.file("/dst/extra.txt", b"extra");
        let mut extra = items[0].clone();
        extra.relative_path = "extra.txt".into();
        extra.kind = SyncActionKind::DeleteRemote;
        items.push(extra);
        let outcome = run_items(&fs, dir.path(), &items, &options, go_on()).await;
        assert_eq!(undone(&outcome)[0], ("new.txt", "failed"));
        assert!(dir.path().join("sub/deep/locked.txt").exists());
        assert!(!fs.fs.exists("/dst/extra.txt"));
    }

    #[tokio::test]
    async fn remote_directory_with_a_file_that_was_not_deleted_is_left_alone() {
        let removed = Arc::new(Mutex::new(Vec::new()));
        let fs = HookedFs::new({
            let removed = removed.clone();
            move |op, path| {
                let result = match (op, path) {
                    ("remove_file", "/dst/gone/x.txt") => Err(CoreError::PermissionDenied(path.into())),
                    ("remove_dir", _) => {
                        removed.lock().unwrap().push(path.to_string());
                        Ok(())
                    }
                    _ => Ok(()),
                };
                Box::pin(std::future::ready(result))
            }
        });
        let dir = renamed_file(&fs.fs);
        fs.fs.dir("/dst/empty");
        let options = deleting(SyncDirection::Remote);
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        let outcome = run_items(&fs, dir.path(), &items, &options, go_on()).await;
        assert_eq!(undone(&outcome), [("gone/x.txt", "failed"), ("gone", "not emptied")]);
        assert_eq!(*removed.lock().unwrap(), ["/dst/empty"]);
        assert!(!fs.fs.exists("/dst/old.txt"));
    }

    #[tokio::test]
    async fn files_written_by_the_run_are_not_left_to_be_deleted_by_the_next_one() {
        let fs = HookedFs::failing("open_write", "/dst/b.txt", CoreError::PermissionDenied);
        let dir = renamed_file(&fs.fs);
        let options = deleting(SyncDirection::Remote);
        let mut items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        // On a server that ignores the case it is the file that has just been uploaded.
        let mut other_spelling = items[0].clone();
        other_spelling.relative_path = "A.TXT".into();
        other_spelling.kind = SyncActionKind::DeleteRemote;
        items.push(other_spelling);
        for hooks in [go_on(), SyncHooks::default()] {
            let outcome = run_items(&fs, dir.path(), &items, &options, hooks).await;
            assert_eq!(undone(&outcome)[0], ("b.txt", "failed"));
            assert!(!undone(&outcome).iter().any(|(path, _)| *path == "A.TXT"), "{outcome:?}");
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn locked_local_file_does_not_stop_a_synchronization() {
        use std::os::windows::fs::OpenOptionsExt;
        let fs = MemFs::new();
        let dir = renamed_file(&fs);
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.path().join("b.txt"))
            .unwrap();
        let options = SyncOptions::default();
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        let outcome = run_items(&fs, dir.path(), &items, &options, go_on()).await;
        assert_eq!(undone(&outcome), [("b.txt", "failed")]);
        assert!(outcome.undone[0].reason.to_string().contains("b.txt"));
        assert_eq!(fs.data("/dst/c.txt").unwrap(), b"c.txt");
        drop(lock);
        let outcome = run_items(&fs, dir.path(), &items_of(&outcome), &options, go_on()).await;
        assert!(outcome.error.is_none(), "{outcome:?}");
        assert_eq!(fs.data("/dst/b.txt").unwrap(), b"b.txt");
    }

    #[tokio::test]
    async fn checklist_waits_for_the_connection() {
        let options = deleting(SyncDirection::Remote);
        for (operation, path) in [
            ("mkdir", "/dst/dir"),
            ("remove_file", "/dst/gone/x.txt"),
            ("remove_dir", "/dst/gone"),
        ] {
            let losses = AtomicUsize::new(2);
            let mut fs = HookedFs::new(move |op, p| {
                let left = losses.load(Ordering::SeqCst);
                let is_lost = (op, p) == (operation, path) && left > 0;
                let result = if is_lost {
                    losses.store(left - 1, Ordering::SeqCst);
                    let reset = std::io::ErrorKind::ConnectionReset;
                    Err(CoreError::Io(std::io::Error::new(reset, "cable cut")))
                } else {
                    Ok(())
                };
                Box::pin(std::future::ready(result))
            });
            fs.fs.repeat_policy = RepeatPolicy::Times(5);
            let dir = renamed_file(&fs.fs);
            std::fs::create_dir(dir.path().join("dir")).unwrap();
            let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
                .await
                .unwrap();
            let (progress_tx, mut progress) = mpsc::unbounded_channel();
            let outcome = SyncEngine::run_checklist(
                &fs,
                dir.path(),
                "/dst",
                &items,
                &options,
                Some(&progress_tx),
                CancellationToken::new(),
                SyncHooks::default(),
            )
            .await;
            assert!(outcome.error.is_none() && outcome.undone.is_empty(), "{outcome:?}");
            assert!(fs.fs.exists("/dst/dir") && !fs.fs.exists("/dst/gone"));
            assert_eq!((outcome.summary.dirs_created, outcome.summary.deleted_remote), (1, 3));

            let mut told = Vec::new();
            while let Ok(progress) = progress.try_recv() {
                if progress.item_id.is_nil() {
                    told.push((progress.source, progress.reconnecting.is_some()));
                }
            }
            let source = match operation {
                "mkdir" => dir.path().join("dir").display().to_string(),
                _ => path.to_string(),
            };
            let (last, waiting) = told.split_last().unwrap();
            assert_eq!(*last, (source.clone(), false), "{operation}");
            assert!(!waiting.is_empty() && waiting.iter().all(|w| *w == (source.clone(), true)));
        }
    }

    #[tokio::test]
    async fn cancelled_checklist_does_not_wait_for_the_connection() {
        let cancel = CancellationToken::new();
        let (token, tried) = (cancel.clone(), Arc::new(AtomicUsize::new(0)));
        let attempts = tried.clone();
        let mut fs = HookedFs::new(move |op, _| {
            let result = if op == "mkdir" {
                attempts.fetch_add(1, Ordering::SeqCst);
                token.cancel();
                Err(CoreError::ConnectionLost("cable cut".into()))
            } else {
                Ok(())
            };
            Box::pin(std::future::ready(result))
        });
        fs.fs.repeat_policy = RepeatPolicy::Within(Duration::from_secs(3600));
        let dir = renamed_file(&fs.fs);
        std::fs::create_dir(dir.path().join("dir")).unwrap();
        let options = deleting(SyncDirection::Remote);
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        let run = SyncEngine::run_checklist(
            &fs, dir.path(), "/dst", &items, &options, None, cancel, go_on(),
        );
        let outcome = tokio::time::timeout(Duration::from_secs(15), run).await.unwrap();
        assert!(matches!(outcome.error, Some(CoreError::Cancelled)), "{outcome:?}");
        assert_eq!(outcome.undone.len(), items.len());
        assert_eq!(tried.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn upload_without_its_permissions_does_not_hold_back_deletes() {
        let mut options = deleting(SyncDirection::Remote);
        options.transfer_options.upload_chmod = Some(0o600);
        for hooks in [go_on(), SyncHooks::default()] {
            let goes_on = hooks.on_file_error == FileErrorPolicy::GoOn;
            let server = Server::new(MemFs::new());
            server.refuses_modes.store(true, Ordering::SeqCst);
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("a.txt"), b"content").unwrap();
            server.fs.dir("/dst");
            server.fs.file("/dst/old.txt", b"old");
            let items = SyncEngine::compute_checklist(&server, dir.path(), "/dst", &options)
                .await
                .unwrap();
            let outcome = run_items(&server, dir.path(), &items, &options, hooks).await;
            assert_eq!(server.fs.data("/dst/a.txt").unwrap(), b"content");
            assert_eq!(outcome.summary.uploaded, 1);
            assert_eq!(server.fs.exists("/dst/old.txt"), !goes_on);
            assert_eq!(undone(&outcome)[0], ("a.txt", "failed"));
            assert_eq!(outcome.undone.len(), if goes_on { 1 } else { 2 });
            assert!(!outcome.undone[0].half_written);
            let error = outcome.error.as_ref().unwrap();
            assert!(error.to_string().contains("0600"), "{error}");
            assert_eq!(matches!(error, CoreError::PermissionsNotSet { .. }), !goes_on);

            // Another run must not take the file for done just because it is there.
            let left = items_of(&outcome);
            let again = run_items(&server, dir.path(), &left, &options, go_on()).await;
            assert_eq!(undone(&again), [("a.txt", "failed")]);
            server.refuses_modes.store(false, Ordering::SeqCst);
            let left = items_of(&again);
            let again = run_items(&server, dir.path(), &left, &options, go_on()).await;
            assert!(again.error.is_none() && again.undone.is_empty(), "{again:?}");
            assert_eq!(server.fs.mode("/dst/a.txt"), 0o600);
        }
    }

    async fn reported(
        fs: &dyn RemoteFileSystem,
        local: &Path,
        options: &SyncOptions,
    ) -> (SyncOutcome, Vec<ItemReport>) {
        let items = SyncEngine::compute_checklist(fs, local, "/dst", options).await.unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let hooks = SyncHooks {
            report: Some(tx),
            ..go_on()
        };
        let outcome = run_items(fs, local, &items, options, hooks).await;
        let mut reports = Vec::new();
        while let Ok(report) = rx.try_recv() {
            reports.push(report);
        }
        (outcome, reports)
    }

    #[tokio::test]
    async fn finished_items_are_reported() {
        let report = |action, path: &str, target: Option<&str>, bytes| ItemReport {
            action,
            path: path.to_string(),
            target: target.map(str::to_string),
            result: Ok(bytes),
        };
        let dir = tempfile::tempdir().unwrap();
        let local = |name: &str| dir.path().join(name).display().to_string();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub").join("a.txt"), b"local").unwrap();
        let fs = HookedFs::failing("remove_file", "/dst/locked.txt", CoreError::PermissionDenied);
        for path in ["/dst", "/dst/gone", "/dst/kept"] {
            fs.fs.dir(path);
        }
        for path in ["/dst/locked.txt", "/dst/old.txt", "/dst/kept/x.log"] {
            fs.fs.file(path, b"remote");
        }
        let mut options = deleting(SyncDirection::Remote);
        options.mask = FileMask::parse("|*.log");
        let (outcome, mut reports) = reported(&fs, dir.path(), &options).await;
        assert_eq!(undone(&outcome), [("locked.txt", "failed")]);
        let failed = reports.remove(2);
        assert_eq!(failed.action, ItemAction::DeleteRemote);
        assert_eq!(failed.path, "/dst/locked.txt");
        assert_eq!(failed.result, Err(outcome.undone[0].reason.to_string()));
        // Nothing about the directory that was not deleted because of the excluded file.
        let uploaded = dir.path().join("sub").join("a.txt").display().to_string();
        assert_eq!(
            reports,
            [
                report(ItemAction::MkDirRemote, "/dst/sub", None, 0),
                report(ItemAction::Upload, &uploaded, Some("/dst/sub/a.txt"), 5),
                report(ItemAction::DeleteRemote, "/dst/old.txt", None, 0),
                report(ItemAction::DeleteRemote, "/dst/gone", None, 0),
            ]
        );

        // The other way round, with the directories of the server.
        let (_, reports) = reported(&fs.fs, dir.path(), &deleting(SyncDirection::Local)).await;
        let mut actions: Vec<_> = reports.iter().map(|r| (r.action, r.path.clone())).collect();
        assert!(reports.iter().all(|r| r.result.is_ok()), "{reports:?}");
        let downloads = actions.split_off(1);
        assert_eq!(actions, [(ItemAction::MkDirLocal, local("kept"))]);
        assert_eq!(
            downloads,
            [
                (ItemAction::Download, "/dst/locked.txt".to_string()),
                (ItemAction::Download, "/dst/kept/x.log".to_string()),
            ]
        );
        std::fs::write(dir.path().join("extra.txt"), b"extra").unwrap();
        let (_, reports) = reported(&fs.fs, dir.path(), &deleting(SyncDirection::Local)).await;
        assert_eq!(reports, [report(ItemAction::DeleteLocal, &local("extra.txt"), None, 0)]);

        for (direction, action, path) in [
            (SyncDirection::Remote, ItemAction::SetTimeRemote, "/dst/locked.txt".to_string()),
            (SyncDirection::Local, ItemAction::SetTimeLocal, local("locked.txt")),
        ] {
            save_old(dir.path(), "locked.txt", b"remote");
            fs.fs.touch("/dst/locked.txt", at(0));
            let options = SyncOptions {
                direction,
                timestamps_only: true,
                mask: FileMask::parse("locked.txt"),
                ..Default::default()
            };
            let (_, reports) = reported(&fs.fs, dir.path(), &options).await;
            assert_eq!(reports, [report(action, &path, None, 0)]);
        }
    }

    /// Older than the files in `MemFs`.
    fn save_old(dir: &Path, name: &str, content: &[u8]) {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(1_600_000_000)).unwrap();
    }

    fn both_ways() -> SyncOptions {
        SyncOptions {
            direction: SyncDirection::Both,
            ..Default::default()
        }
    }

    fn continuing(rest: &TransferRest) -> SyncHooks {
        SyncHooks {
            rest: Some(rest.clone()),
            ..go_on()
        }
    }

    /// Uploads the names to an FTP server, which does not get more than 20 000 bytes.
    async fn cut_off(
        fs: &mut MemFs,
        dir: &Path,
        names: &[&str],
        refusal: Option<std::io::ErrorKind>,
        options: &SyncOptions,
    ) -> SyncOutcome {
        for name in names {
            save_old(dir, name, &b"some content\r\n".repeat(5_000));
        }
        fs.protocol = Protocol::Ftp;
        fs.dir("/dst");
        let items = SyncEngine::compute_checklist(fs, dir, "/dst", options).await.unwrap();
        assert_eq!(items.len(), names.len());
        match refusal {
            Some(kind) => fs.refuse_writes_after(20_000, kind),
            None => fs.lose_connection_after(Some(20_000), None),
        }
        let outcome = run_items(fs, dir, &items, options, go_on()).await;
        assert_eq!((outcome.undone.len(), outcome.summary.uploaded), (names.len(), 0));
        fs.lose_connection_after(None, None);
        outcome
    }

    #[tokio::test]
    async fn interrupted_upload_is_completed_by_the_next_run() {
        // The connection, or the server has answered with 451.
        for refusal in [None, Some(std::io::ErrorKind::Other)] {
            for mode in [TransferMode::Binary, TransferMode::Ascii] {
                for passes_rest in [true, false] {
                    let (dir, mut fs) = (tempfile::tempdir().unwrap(), MemFs::new());
                    let mut options = both_ways();
                    options.transfer_options.mode = mode;
                    let names = ["a.txt", "b.txt"];
                    let outcome = cut_off(&mut fs, dir.path(), &names, refusal, &options).await;
                    assert_eq!(undone(&outcome)[0], ("a.txt", "failed"));
                    let incomplete: Vec<bool> =
                        outcome.undone.iter().map(|u| u.half_written).collect();
                    assert_eq!(incomplete, [true, refusal.is_some()]);
                    assert_eq!(fs.data("/dst/a.txt").unwrap().len(), 20_000);

                    let hooks = if passes_rest { continuing(&outcome.rest) } else { go_on() };
                    let items = items_of(&outcome);
                    let outcome = run_items(&fs, dir.path(), &items, &options, hooks).await;
                    assert!(outcome.error.is_none() && outcome.undone.is_empty(), "{outcome:?}");
                    assert_eq!(outcome.summary.uploaded, 2);
                    let expected = match mode {
                        TransferMode::Ascii => b"some content\n".repeat(5_000),
                        _ => b"some content\r\n".repeat(5_000),
                    };
                    for name in ["/dst/a.txt", "/dst/b.txt"] {
                        assert!(fs.data(name).unwrap() == expected, "{name} {mode:?} {refusal:?}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn file_replaced_after_an_interruption_is_left_alone() {
        for passes_rest in [true, false] {
            let (dir, mut fs) = (tempfile::tempdir().unwrap(), MemFs::new());
            let options = both_ways();
            let outcome = cut_off(&mut fs, dir.path(), &["a.txt"], None, &options).await;
            fs.file("/dst/a.txt", b"theirs");
            let hooks = if passes_rest { continuing(&outcome.rest) } else { go_on() };
            let items = items_of(&outcome);
            let outcome = run_items(&fs, dir.path(), &items, &options, hooks).await;
            assert_eq!((outcome.summary.uploaded, outcome.undone.len()), (0, usize::from(passes_rest)));
            if let Some(left) = outcome.undone.first() {
                assert!(left.half_written && left.reason.to_string().contains("/dst/a.txt"), "{left:?}");
            }
            assert_eq!(fs.data("/dst/a.txt").unwrap(), b"theirs");
        }
    }

    #[tokio::test]
    async fn comparison_does_not_take_incomplete_files_for_newer_ones() {
        let kinds = |items: &[SyncChecklistItem]| items.iter().map(|i| i.kind).collect::<Vec<_>>();
        let variants = |up: SyncActionKind, down: SyncActionKind, is_upload: bool| {
            let with = |direction, mirror, timestamps_only| SyncOptions {
                direction,
                mirror,
                timestamps_only,
                ..Default::default()
            };
            let (remote, local) = (SyncDirection::Remote, SyncDirection::Local);
            let kind = if is_upload { up } else { down };
            let (completes, spoils) = if is_upload { (remote, local) } else { (local, remote) };
            [
                (with(spoils, false, false), vec![]),
                (with(spoils, true, false), vec![]),
                (with(SyncDirection::Both, false, true), vec![]),
                (with(completes, false, false), vec![kind]),
                (with(SyncDirection::Both, false, false), vec![kind]),
            ]
        };
        let content = b"some content\r\n".repeat(5_000);
        for is_upload in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let local = dir.path().join("a.txt");
            let mut fs = HookedFs::without_hooks();
            if is_upload {
                cut_off(&mut fs.fs, dir.path(), &["a.txt"], None, &both_ways()).await;
            } else {
                fs.fs.dir("/dst");
                fs.fs.file("/dst/a.txt", &content);
                let options = both_ways();
                let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
                    .await
                    .unwrap();
                fs.stalls_after = Some(20_000);
                // Dropped halfway, as when the program does not wait for it.
                let started = async {
                    while !local.exists() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                tokio::select! {
                    outcome = run_items(&fs, dir.path(), &items, &options, go_on()) => {
                        panic!("{outcome:?}")
                    }
                    _ = started => {}
                }
                fs.stalls_after = None;
            }
            let (up, down) = (SyncActionKind::UploadUpdate, SyncActionKind::DownloadUpdate);
            let left = IncompleteFile {
                relative_path: "a.txt".into(),
                side: if is_upload { IncompleteSide::Remote } else { IncompleteSide::Local },
            };
            for (options, expected) in variants(up, down, is_upload) {
                let cancel = CancellationToken::new();
                for newer_only in [true, false] {
                    let options = SyncOptions {
                        newer_only,
                        ..options.clone()
                    };
                    let compared = SyncEngine::compare_directories(
                        &fs, dir.path(), "/dst", &options, &cancel, None,
                    )
                    .await
                    .unwrap();
                    assert_eq!(kinds(&compared.checklist), expected, "{options:?}");
                    // What is not going to be done is not hidden.
                    let left_out = if expected.is_empty() { vec![left.clone()] } else { vec![] };
                    assert_eq!(compared.incomplete, left_out, "{options:?}");
                }
                let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
                    .await
                    .unwrap();
                assert_eq!(kinds(&items), expected, "{options:?}");
                if options.direction == SyncDirection::Both && !expected.is_empty() {
                    let outcome = run_items(&fs, dir.path(), &items, &options, go_on()).await;
                    assert!(outcome.error.is_none(), "{outcome:?}");
                }
            }
            assert!(std::fs::read(&local).unwrap() == content);
            assert!(fs.fs.data("/dst/a.txt").unwrap() == content);
        }
    }

    async fn compared_kinds(fs: &dyn RemoteFileSystem, dir: &Path) -> Vec<SyncActionKind> {
        let items = SyncEngine::compute_checklist(fs, dir, "/dst", &both_ways()).await.unwrap();
        items.iter().map(|item| item.kind).collect()
    }

    #[tokio::test]
    async fn incomplete_files_are_told_apart_by_their_servers() {
        let (dir, options) = (tempfile::tempdir().unwrap(), both_ways());
        let content = b"some content\r\n".repeat(5_000);
        let (mut first, mut second) = (MemFs::new(), MemFs::new());
        (first.server, second.server) = ("first".into(), "second".into());
        cut_off(&mut first, dir.path(), &["a.txt"], None, &options).await;

        // The same directory is synchronized with another server.
        second.protocol = Protocol::Ftp;
        second.dir("/dst");
        let items = SyncEngine::compute_checklist(&second, dir.path(), "/dst", &options)
            .await
            .unwrap();
        let outcome = run_items(&second, dir.path(), &items, &options, go_on()).await;
        assert!(outcome.error.is_none(), "{outcome:?}");
        assert!(second.data("/dst/a.txt").unwrap() == content);
        assert_eq!(compared_kinds(&first, dir.path()).await, [SyncActionKind::UploadUpdate]);

        // There, somebody has shortened the file, which is a new version of it.
        second.file("/dst/a.txt", &content[..20_000]);
        assert_eq!(compared_kinds(&second, dir.path()).await, [SyncActionKind::DownloadUpdate]);

        let items = SyncEngine::compute_checklist(&first, dir.path(), "/dst", &options)
            .await
            .unwrap();
        let outcome = run_items(&first, dir.path(), &items, &options, go_on()).await;
        assert!(outcome.error.is_none(), "{outcome:?}");
        assert!(first.data("/dst/a.txt").unwrap() == content);
        assert_eq!(compared_kinds(&first, dir.path()).await, []);
        assert!(std::fs::read(dir.path().join("a.txt")).unwrap() == content);
    }

    #[tokio::test]
    async fn incomplete_local_file_is_not_copied_to_another_server() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("a.txt");
        let content = b"some content\r\n".repeat(5_000);
        let mut fs = HookedFs::without_hooks();
        fs.fs.server = "first".into();
        fs.fs.dir("/dst");
        fs.fs.file("/dst/a.txt", &content);
        fs.stalls_after = Some(20_000);
        let options = TransferOptions::default();
        let download = TransferEngine::download_file(
            &fs,
            "/dst/a.txt",
            &local,
            &options,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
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

        let mut second = MemFs::new();
        (second.server, second.protocol) = ("second".into(), Protocol::Ftp);
        second.dir("/dst");
        second.file("/dst/a.txt", &content);
        assert_eq!(compared_kinds(&second, dir.path()).await, [SyncActionKind::DownloadUpdate]);
        let items = SyncEngine::compute_checklist(&second, dir.path(), "/dst", &both_ways())
            .await
            .unwrap();
        let outcome = run_items(&second, dir.path(), &items, &both_ways(), go_on()).await;
        assert!(outcome.error.is_none(), "{outcome:?}");
        assert!(std::fs::read(&local).unwrap() == content);
        // It is complete now, whichever server it came from.
        fs.stalls_after = None;
        assert_eq!(compared_kinds(&fs, dir.path()).await, []);
    }

    #[tokio::test]
    async fn only_newer_files_replace_others_on_request() {
        let (dir, fs) = (tempfile::tempdir().unwrap(), MemFs::new());
        fs.dir("/dst");
        // The local ones are from 1 600 000 000.
        for (name, secs) in [
            ("newer.txt", 1_500_000_000),
            ("older.txt", 1_700_000_000),
            ("same.txt", 1_599_999_999),
        ] {
            save_old(dir.path(), name, b"local");
            let path = format!("/dst/{name}");
            fs.file(&path, b"remote content");
            fs.touch(&path, UNIX_EPOCH + Duration::from_secs(secs));
        }
        save_old(dir.path(), "new.txt", b"local");
        let cases: [(_, _, _, i64, &[&str], &[&str]); 4] = [
            (
                SyncDirection::Remote,
                SyncCriterion::Size,
                false,
                0,
                &["new.txt", "newer.txt", "older.txt", "same.txt"],
                &["new.txt", "newer.txt"],
            ),
            // In the time zone of the server, the remote one is newer.
            (
                SyncDirection::Remote,
                SyncCriterion::Size,
                false,
                150_000_000,
                &["new.txt", "newer.txt", "older.txt", "same.txt"],
                &["new.txt"],
            ),
            (
                SyncDirection::Local,
                SyncCriterion::Both,
                true,
                0,
                &["newer.txt", "older.txt", "same.txt"],
                &["older.txt"],
            ),
            (
                SyncDirection::Both,
                SyncCriterion::Both,
                false,
                0,
                &["new.txt", "newer.txt", "older.txt", "same.txt"],
                &["new.txt", "newer.txt", "older.txt"],
            ),
        ];
        for (direction, criterion, mirror, time_offset_secs, all, newer) in cases {
            for (newer_only, expected) in [(false, all), (true, newer)] {
                let options = SyncOptions {
                    direction,
                    criterion,
                    mirror,
                    time_offset_secs,
                    newer_only,
                    ..Default::default()
                };
                let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
                    .await
                    .unwrap();
                let mut names: Vec<_> =
                    items.iter().map(|item| item.relative_path.as_str()).collect();
                names.sort_unstable();
                assert_eq!(names, expected, "{options:?}");
            }
        }
    }

    #[tokio::test]
    async fn transferred_files_match_with_a_time_offset() {
        const HOUR: i64 = 3600;
        let time = |secs: i64| UNIX_EPOCH + Duration::from_secs(secs as u64);
        for offset in [HOUR, -HOUR] {
            let (dir, fs) = (tempfile::tempdir().unwrap(), MemFs::new());
            // The local files are from 1 600 000 000.
            for name in ["up_new.txt", "up.txt", "down.txt"] {
                save_old(dir.path(), name, b"local");
            }
            fs.dir("/dst");
            for (name, secs) in [
                ("up.txt", 1_500_000_000),
                ("down.txt", 1_650_000_000),
                ("down_new.txt", 1_650_000_000),
            ] {
                fs.file(&format!("/dst/{name}"), b"remote content");
                fs.touch(&format!("/dst/{name}"), time(secs));
            }
            let mut options = both_ways();
            options.time_offset_secs = offset;
            let summary = sync(&fs, dir.path(), &options).await.unwrap();
            assert_eq!((summary.uploaded, summary.downloaded), (2, 2), "{offset}");
            let differences = |fs: MemFs| {
                let (path, options) = (dir.path().to_path_buf(), options.clone());
                async move {
                    let items = SyncEngine::compute_checklist(&fs, &path, "/dst", &options).await;
                    items.unwrap().into_iter().map(|i| (i.relative_path, i.kind)).collect::<Vec<_>>()
                }
            };
            assert_eq!(differences(fs.connection()).await, [], "{offset}");

            // Changed half an hour later, which is less than the offset.
            let changed = std::fs::File::options().write(true).open(dir.path().join("up.txt"));
            changed.unwrap().set_modified(time(1_600_000_000 + HOUR / 2)).unwrap();
            fs.touch("/dst/down.txt", time(1_650_000_000 + HOUR / 2));
            let mut found = differences(fs.connection()).await;
            found.sort_by(|a, b| a.0.cmp(&b.0));
            let expected = [
                ("down.txt".to_string(), SyncActionKind::DownloadUpdate),
                ("up.txt".to_string(), SyncActionKind::UploadUpdate),
            ];
            assert_eq!(found, expected, "{offset}");
        }
    }

    #[tokio::test]
    async fn files_compared_by_time_keep_it_whatever_the_transfer_settings_are() {
        for (criterion, keeps_time) in [
            (SyncCriterion::Time, true),
            (SyncCriterion::Both, true),
            (SyncCriterion::Size, false),
        ] {
            let (dir, fs) = (tempfile::tempdir().unwrap(), MemFs::new());
            // The local files are from 1 600 000 000.
            save_old(dir.path(), "up_new.txt", b"new");
            save_old(dir.path(), "up.txt", b"newer");
            save_old(dir.path(), "down.txt", b"old");
            fs.dir("/dst");
            for (name, secs) in [
                ("up.txt", 1_500_000_000),
                ("down.txt", 1_650_000_000),
                ("down_new.txt", 1_650_000_000),
            ] {
                let path = format!("/dst/{name}");
                fs.file(&path, b"remote content");
                fs.touch(&path, UNIX_EPOCH + Duration::from_secs(secs));
            }
            let mut options = both_ways();
            options.criterion = criterion;
            options.transfer_options.preserve_timestamp = false;

            let summary = sync(&fs, dir.path(), &options).await.unwrap();
            assert_eq!((summary.uploaded, summary.downloaded), (2, 2), "{criterion:?}");
            for (name, secs) in [
                ("up_new.txt", 1_600_000_000),
                ("up.txt", 1_600_000_000),
                ("down.txt", 1_650_000_000),
                ("down_new.txt", 1_650_000_000),
            ] {
                let time = Some(UNIX_EPOCH + Duration::from_secs(secs));
                let local = std::fs::metadata(dir.path().join(name)).unwrap().modified().ok();
                let remote = fs.stat(&format!("/dst/{name}")).await.unwrap().modified;
                let is_kept = (local, remote) == (time, time);
                assert_eq!(is_kept, keeps_time, "{criterion:?} {name}: {local:?} {remote:?}");
            }
            let again = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options).await;
            let again = again.unwrap();
            assert!(again.is_empty(), "{criterion:?}: {again:?}");
        }
    }

    #[tokio::test]
    async fn dropped_download_is_completed_by_the_next_run() {
        let content = b"some content\r\n".repeat(5_000);
        for passes_rest in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let local = dir.path().join("a.txt");
            let mut fs = HookedFs::without_hooks();
            fs.fs.dir("/dst");
            fs.fs.file("/dst/a.txt", &content);
            let options = both_ways();
            let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
                .await
                .unwrap();
            fs.stalls_after = Some(20_000);
            let rest = TransferRest::default();
            let started = async {
                while !local.exists() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::select! {
                outcome = run_items(&fs, dir.path(), &items, &options, continuing(&rest)) => {
                    panic!("{outcome:?}")
                }
                _ = started => {}
            }
            fs.stalls_after = None;
            let hooks = if passes_rest { continuing(&rest) } else { go_on() };
            let outcome = run_items(&fs, dir.path(), &items, &options, hooks).await;
            assert!(outcome.error.is_none() && outcome.undone.is_empty(), "{outcome:?}");
            assert_eq!(outcome.summary.downloaded, 1);
            assert!(std::fs::read(&local).unwrap() == content);
        }
    }

    #[tokio::test]
    async fn cancel_ends_waiting_for_the_server_and_lists_what_was_not_done() {
        let options = deleting(SyncDirection::Remote);
        for (operation, path) in [
            ("mkdir", "/dst/dir"),
            ("remove_file", "/dst/gone/x.txt"),
            ("remove_dir", "/dst/gone"),
        ] {
            for finishes in [true, false] {
                let cancel = CancellationToken::new();
                let token = cancel.clone();
                let fs = HookedFs::new(move |op, p| {
                    let (is_held, token) = ((op, p) == (operation, path), token.clone());
                    Box::pin(async move {
                        if is_held {
                            token.cancel();
                            if !finishes {
                                std::future::pending::<()>().await;
                            }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        Ok(())
                    })
                });
                let dir = renamed_file(&fs.fs);
                std::fs::create_dir(dir.path().join("dir")).unwrap();
                let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
                    .await
                    .unwrap();
                let held = items.iter().position(|i| format!("/dst/{}", i.relative_path) == path);
                let done = held.unwrap() + usize::from(finishes);
                let run = SyncEngine::run_checklist(
                    &fs, dir.path(), "/dst", &items, &options, None, cancel, go_on(),
                );
                let outcome = tokio::time::timeout(Duration::from_secs(15), run).await.unwrap();
                let expected: Vec<_> = items[done..]
                    .iter()
                    .map(|i| (i.relative_path.as_str(), "not reached"))
                    .collect();
                assert_eq!(undone(&outcome), expected);
                assert_eq!(outcome.error.is_some(), done < items.len());
                assert!(matches!(outcome.error, None | Some(CoreError::Cancelled)));

                let left = items_of(&outcome);
                let hooks = continuing(&outcome.rest);
                let outcome = run_items(&fs.fs, dir.path(), &left, &options, hooks).await;
                assert!(outcome.error.is_none(), "{outcome:?}");
                assert!(fs.fs.exists("/dst/dir") && fs.fs.exists("/dst/c.txt"));
                assert!(!fs.fs.exists("/dst/gone") && !fs.fs.exists("/dst/old.txt"));
            }
        }
    }

    #[tokio::test]
    async fn cancel_ends_waiting_for_a_local_delete() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a.txt", "b.txt"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        let fs = MemFs::new();
        fs.dir("/dst");
        let options = deleting(SyncDirection::Local);
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let held = Mutex::new(held);
        let hooks = SyncHooks {
            delete_local: Some(Arc::new(move |_: &Path| {
                token.cancel();
                let _ = held.lock().unwrap().recv();
                Ok(())
            })),
            ..go_on()
        };
        let run = SyncEngine::run_checklist(
            &fs, dir.path(), "/dst", &items, &options, None, cancel, hooks,
        );
        let outcome = tokio::time::timeout(Duration::from_secs(15), run).await;
        drop(release);
        let outcome = outcome.unwrap();
        assert!(matches!(outcome.error, Some(CoreError::Cancelled)));
        assert_eq!(undone(&outcome), [("a.txt", "not reached"), ("b.txt", "not reached")]);
        assert_eq!(outcome.summary.deleted_local, 0);
    }

    #[tokio::test]
    async fn comparison_tells_where_it_is_and_can_be_cancelled() {
        for hangs in [false, true] {
            let cancel = CancellationToken::new();
            let token = cancel.clone();
            let fs = HookedFs::new(move |op, path| {
                let is_held = hangs && (op, path) == ("list_dir", "/dst/sub");
                let token = token.clone();
                Box::pin(async move {
                    if is_held {
                        token.cancel();
                        std::future::pending::<()>().await;
                    }
                    Ok(())
                })
            });
            fs.fs.dir("/dst");
            fs.fs.dir("/dst/sub");
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("here")).unwrap();
            let (tx, mut rx) = mpsc::unbounded_channel();
            let options = SyncOptions::default();
            let compared = SyncEngine::compute_checklist_cancellable(
                &fs, dir.path(), "/dst", &options, &cancel, Some(&tx),
            );
            let result = tokio::time::timeout(Duration::from_secs(15), compared).await.unwrap();
            if hangs {
                assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
            } else {
                assert_eq!(result.unwrap().len(), 1);
            }
            let mut seen = Vec::new();
            while let Ok(scanned) = rx.try_recv() {
                seen.push(scanned);
            }
            let expected = [
                ScannedDir::Local(dir.path().to_path_buf()),
                ScannedDir::Local(dir.path().join("here")),
                ScannedDir::Remote("/dst".into()),
                ScannedDir::Remote("/dst/sub".into()),
            ];
            assert_eq!(seen, expected);
        }
    }

    #[tokio::test]
    async fn every_item_is_announced_before_it_starts() {
        let fs = HookedFs::failing("open_write", "/dst/b.txt", CoreError::PermissionDenied);
        let dir = renamed_file(&fs.fs);
        let options = deleting(SyncDirection::Remote);
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
            .await
            .unwrap();
        let run = |fs, items| {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let hooks = SyncHooks {
                on_item: Some(tx),
                ..go_on()
            };
            let (dir, options) = (dir.path(), &options);
            async move {
                let outcome = run_items(fs, dir, items, options, hooks).await;
                let mut started = Vec::new();
                while let Ok(item) = rx.try_recv() {
                    started.push(item);
                }
                (outcome, started)
            }
        };
        let start = |number, total, kind, is_dir, path: &str| SyncItemStart {
            number,
            total,
            kind,
            is_dir,
            path: path.to_string(),
        };
        let local = |name: &str| dir.path().join(name).display().to_string();
        let upload = SyncActionKind::UploadNew;
        // The deletes are held back, because a file was not uploaded.
        let (outcome, started) = run(&fs as &dyn RemoteFileSystem, &items[..]).await;
        assert_eq!(
            started,
            [
                start(1, 6, upload, false, &local("a.txt")),
                start(2, 6, upload, false, &local("b.txt")),
                start(3, 6, upload, false, &local("c.txt")),
            ]
        );

        let left = items_of(&outcome);
        let (_, started) = run(&fs.fs, &left[..]).await;
        let delete = SyncActionKind::DeleteRemote;
        assert_eq!(
            started,
            [
                start(1, 4, upload, false, &local("b.txt")),
                start(2, 4, delete, false, "/dst/gone/x.txt"),
                start(3, 4, delete, false, "/dst/old.txt"),
                start(4, 4, delete, true, "/dst/gone"),
            ]
        );
    }

    /// `MemFs` that can be made to fail and that does not have to let times be set.
    struct Server {
        fs: MemFs,
        away: AtomicBool,
        /// Failed uploads leave incomplete files behind.
        keeps_files: AtomicBool,
        /// Its clock, if it does not let times be set.
        clock: Mutex<Option<SystemTime>>,
        refuses_modes: AtomicBool,
        /// How many times the connection is lost before a path is created or deleted.
        losses: Mutex<HashMap<String, usize>>,
        /// Paths that cannot be listed, created or written.
        broken: Mutex<HashSet<String>>,
        listings: Mutex<Vec<String>>,
        on_write: Mutex<Option<fn(&MemFs, &str)>>,
        /// Number of operations before the connection is lost and the login refused, and how.
        refusal: Mutex<Option<(usize, fn() -> CoreError)>>,
        refused: AtomicUsize,
    }

    impl Server {
        fn new(fs: MemFs) -> Self {
            Self {
                fs,
                away: AtomicBool::new(false),
                keeps_files: AtomicBool::new(false),
                clock: Mutex::default(),
                refuses_modes: AtomicBool::new(false),
                losses: Mutex::default(),
                broken: Mutex::default(),
                listings: Mutex::default(),
                on_write: Mutex::default(),
                refusal: Mutex::default(),
                refused: AtomicUsize::new(0),
            }
        }

        fn set_away(&self, away: bool) {
            self.away.store(away, Ordering::SeqCst);
        }

        fn set_broken(&self, paths: &[&str]) {
            *self.broken.lock().unwrap() = paths.iter().map(|p| p.to_string()).collect();
        }

        fn refuse_after(&self, operations: usize, refusal: fn() -> CoreError) {
            *self.refusal.lock().unwrap() = Some((operations, refusal));
        }

        fn accept(&self) {
            *self.refusal.lock().unwrap() = None;
        }

        fn refused(&self) -> usize {
            self.refused.load(Ordering::SeqCst)
        }

        fn connected(&self) -> CoreResult<()> {
            if let Some((left, refusal)) = &mut *self.refusal.lock().unwrap() {
                if *left == 0 {
                    self.refused.fetch_add(1, Ordering::SeqCst);
                    return Err(refusal());
                }
                *left -= 1;
            }
            if self.away.load(Ordering::SeqCst) {
                return Err(CoreError::ConnectionLost("server is away".into()));
            }
            Ok(())
        }

        fn change(&self, path: &str) -> CoreResult<()> {
            let mut losses = self.losses.lock().unwrap();
            if let Some(left) = losses.get_mut(path).filter(|left| **left > 0) {
                *left -= 1;
                return Err(CoreError::ConnectionLost("cable cut".into()));
            }
            drop(losses);
            self.check(path)
        }

        fn check(&self, path: &str) -> CoreResult<()> {
            self.connected()?;
            if self.broken.lock().unwrap().contains(path) {
                return Err(CoreError::PermissionDenied(path.into()));
            }
            Ok(())
        }
    }

    #[async_trait]
    impl RemoteFileSystem for Server {
        fn protocol(&self) -> Protocol {
            self.fs.protocol()
        }
        fn capabilities(&self) -> FsCapabilities {
            self.fs.capabilities()
        }
        fn repeat_policy(&self) -> RepeatPolicy {
            self.fs.repeat_policy()
        }
        async fn pwd(&self) -> CoreResult<String> {
            self.fs.pwd().await
        }
        async fn cd(&self, path: &str) -> CoreResult<String> {
            self.fs.cd(path).await
        }
        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            self.listings.lock().unwrap().push(path.to_string());
            self.check(path)?;
            self.fs.list_dir(path).await
        }
        async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.connected()?;
            self.fs.stat(path).await
        }
        async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.connected()?;
            self.fs.lstat(path).await
        }
        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            self.change(path)?;
            self.fs.mkdir(path).await
        }
        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.change(path)?;
            if self.keeps_files.load(Ordering::SeqCst) {
                return Err(CoreError::ConnectionLost("simulated drop".into()));
            }
            self.fs.remove_file(path).await
        }
        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
            self.check(path)?;
            self.fs.remove_dir(path, recursive).await
        }
        async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
            self.check(to)?;
            self.fs.rename(from, to, overwrite).await
        }
        async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
            if self.refuses_modes.load(Ordering::SeqCst) {
                return Err(CoreError::PermissionDenied(path.into()));
            }
            self.fs.chmod(path, mode).await
        }
        async fn open_read(
            &self,
            path: &str,
            offset: u64,
        ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
            self.check(path)?;
            self.fs.open_read(path, offset).await
        }
        async fn open_write(
            &self,
            path: &str,
            offset: u64,
            truncate: bool,
        ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
            self.check(path)?;
            if let Some(hook) = *self.on_write.lock().unwrap() {
                hook(&self.fs, path);
            }
            let writer = self.fs.open_write(path, offset, truncate).await?;
            if let Some(now) = *self.clock.lock().unwrap() {
                self.fs.touch(path, now);
            }
            Ok(writer)
        }
        async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
            self.connected()?;
            if self.clock.lock().unwrap().is_some() {
                return Ok(());
            }
            self.fs.set_modified(path, mtime).await
        }
    }

    /// Time relative to the one that files have in `MemFs`.
    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000 + secs)
    }

    struct Watched {
        dir: tempfile::TempDir,
        server: Arc<Server>,
        job: WatchJob,
        log: mpsc::UnboundedReceiver<WatchLog>,
    }

    fn watched(options: SyncOptions) -> Watched {
        watched_on(MemFs::new(), options)
    }

    fn watched_on(fs: MemFs, options: SyncOptions) -> Watched {
        let dir = tempfile::tempdir().unwrap();
        let server = Arc::new(Server::new(fs));
        server.fs.dir("/dst");
        let (log_tx, log) = mpsc::unbounded_channel();
        let job = WatchJob::new(
            server.clone(),
            dir.path(),
            "/dst".into(),
            options,
            Some(log_tx),
            CancellationToken::new(),
            SyncHooks::default(),
        )
        .unwrap();
        Watched {
            dir,
            server,
            job,
            log,
        }
    }

    fn watched_with_delete() -> Watched {
        watched(SyncOptions {
            delete_extraneous: true,
            ..Default::default()
        })
    }

    impl Watched {
        fn local(&self, rel: &str) -> PathBuf {
            self.dir.path().join(rel)
        }

        fn save(&self, rel: &str, content: &str, secs: u64) {
            let path = self.local(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content).unwrap();
            let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_modified(at(secs)).unwrap();
        }

        fn rename(&self, from: &str, to: &str) {
            std::fs::rename(self.local(from), self.local(to)).unwrap();
        }

        /// One batch with paths that were created or renamed to, and with other changed paths.
        async fn batch(&mut self, appeared: &[&str], changed: &[&str]) {
            let event = |rel: &&str, appeared| WatchEvent {
                path: self.local(rel),
                appeared,
            };
            let events = appeared
                .iter()
                .map(|rel| event(rel, true))
                .chain(changed.iter().map(|rel| event(rel, false)))
                .collect();
            self.job.process(events).await;
        }

        async fn retry(&mut self) {
            self.batch(&[], &[]).await;
        }

        fn put_remote(&self, path: &str, content: &str, secs: u64) {
            self.server.fs.file(path, content.as_bytes());
            self.server.fs.touch(path, at(secs));
        }

        fn remote(&self, path: &str) -> String {
            match self.server.fs.data(path) {
                Some(data) => String::from_utf8(data).unwrap(),
                None => "(missing)".into(),
            }
        }

        fn listings(&self) -> Vec<String> {
            std::mem::take(&mut self.server.listings.lock().unwrap())
        }

        fn writes(&self) -> Vec<String> {
            let writes = self.server.fs.take_writes();
            writes.into_iter().map(|(path, _)| path).collect()
        }

        /// Errors and other messages since the last call.
        fn messages(&mut self) -> (Vec<String>, Vec<String>) {
            let (mut errors, mut infos) = (Vec::new(), Vec::new());
            while let Ok(entry) = self.log.try_recv() {
                let list = match entry {
                    WatchLog::Error(_) => &mut errors,
                    WatchLog::Info(_) | WatchLog::Changed(_) => &mut infos,
                };
                list.push(entry.to_string());
            }
            (errors, infos)
        }
    }

    #[tokio::test]
    async fn watcher_keeps_newer_remote_files_when_others_change() {
        let mut w = watched(SyncOptions::default());
        w.server.fs.dir("/dst/sub");
        w.save("sub/theirs.txt", "old", 0);
        w.put_remote("/dst/sub/theirs.txt", "newer on the server", 1000);

        // Windows reports also the directory when something in it changes.
        w.save("sub/new.txt", "new", 2000);
        w.batch(&["sub/new.txt"], &["sub"]).await;
        assert_eq!(w.remote("/dst/sub/new.txt"), "new");

        w.rename("sub/new.txt", "sub/renamed.txt");
        w.batch(&["sub/renamed.txt"], &["sub/new.txt", "sub"]).await;
        assert_eq!(w.remote("/dst/sub/renamed.txt"), "new");
        assert_eq!(w.remote("/dst/sub/new.txt"), "new");

        // Saved to a temporary file that replaces the original one.
        w.save("sub/renamed.txt.tmp", "saved", 3000);
        w.rename("sub/renamed.txt.tmp", "sub/renamed.txt");
        w.batch(&["sub/renamed.txt.tmp", "sub/renamed.txt"], &["sub"])
            .await;
        assert_eq!(w.remote("/dst/sub/renamed.txt"), "saved");

        assert_eq!(w.remote("/dst/sub/theirs.txt"), "newer on the server");
        assert_eq!(w.listings(), ["/dst/sub"; 3]);
        let (errors, infos) = w.messages();
        assert!(errors.is_empty(), "{errors:?}");
        assert!(!infos.join("\n").contains("theirs"), "{infos:?}");

        // Not even when the older local file is saved. It is reported once.
        w.save("sub/theirs.txt", "mine, but older", 500);
        w.batch(&[], &["sub/theirs.txt"]).await;
        w.batch(&[], &["sub/theirs.txt", "sub"]).await;
        assert_eq!(w.remote("/dst/sub/theirs.txt"), "newer on the server");
        let (errors, infos) = w.messages();
        assert_eq!((errors.len(), infos.len()), (0, 1), "{infos:?}");
        assert!(infos[0].contains("theirs.txt is newer"), "{infos:?}");

        w.job.options.mirror = true;
        w.batch(&[], &["sub/theirs.txt"]).await;
        assert_eq!(w.remote("/dst/sub/theirs.txt"), "mine, but older");
    }

    #[tokio::test]
    async fn watcher_recognizes_its_own_uploads() {
        // The server keeps the times, or its clock is ahead.
        for clock in [None, Some(at(5000))] {
            let mut w = watched(SyncOptions::default());
            *w.server.clock.lock().unwrap() = clock;
            w.save("a.txt", "first", 100);
            w.batch(&["a.txt"], &[]).await;
            assert_eq!(w.remote("/dst/a.txt"), "first");

            w.save("a.txt", "again", 101);
            w.batch(&[], &["a.txt"]).await;
            assert_eq!(w.remote("/dst/a.txt"), "again");

            w.writes();
            w.batch(&[], &["a.txt"]).await;
            assert!(w.writes().is_empty());

            w.put_remote("/dst/a.txt", "theirs", 9000);
            w.save("a.txt", "third", 102);
            w.batch(&[], &["a.txt"]).await;
            assert_eq!(w.remote("/dst/a.txt"), "theirs");
        }
    }

    #[tokio::test]
    async fn watcher_retries_when_the_server_comes_back() {
        let mut w = watched(SyncOptions::default());
        w.save("a.txt", "content", 100);
        w.save("sub/b.txt", "content", 100);
        w.server.set_away(true);
        w.batch(&["a.txt", "sub"], &[]).await;
        let (errors, _) = w.messages();
        assert_eq!(errors.len(), 1, "{errors:?}");
        // The other directory does not wait for its own time-out.
        assert_eq!(w.listings(), ["/dst"]);

        w.retry().await;
        let (errors, infos) = w.messages();
        assert_eq!((errors.len(), infos.len()), (0, 1), "{errors:?} {infos:?}");

        w.server.set_away(false);
        w.retry().await;
        assert_eq!(w.remote("/dst/a.txt"), "content");
        assert_eq!(w.remote("/dst/sub/b.txt"), "content");
        assert!(w.job.pending.is_empty(), "{:?}", w.job.pending);
        let (errors, infos) = w.messages();
        assert!(errors.is_empty(), "{errors:?}");
        assert!(infos.join("\n").contains("synchronized again"), "{infos:?}");
    }

    #[tokio::test]
    async fn watcher_retries_a_single_file() {
        let mut w = watched(SyncOptions::default());
        w.save("bad.txt", "content", 100);
        w.save("good.txt", "content", 100);
        w.server.set_broken(&["/dst/bad.txt"]);
        w.batch(&["bad.txt", "good.txt"], &[]).await;
        assert_eq!(w.remote("/dst/good.txt"), "content");
        w.retry().await;
        let (errors, infos) = w.messages();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].starts_with("[KeepUpToDate] Error uploading bad.txt: "));
        assert_eq!(infos.len(), 2, "{infos:?}");

        w.server.set_broken(&[]);
        w.retry().await;
        assert_eq!(w.remote("/dst/bad.txt"), "content");
        assert!(w.job.pending.is_empty());
        let (_, infos) = w.messages();
        assert!(infos[0].contains("Uploaded bad.txt (7 bytes) after an earlier failure"));

        // It is not tried anymore after it disappears.
        w.save("bad.txt", "changed", 200);
        w.server.set_broken(&["/dst/bad.txt"]);
        w.batch(&[], &["bad.txt"]).await;
        assert!(!w.job.pending.is_empty());
        std::fs::remove_file(w.local("bad.txt")).unwrap();
        w.retry().await;
        assert!(w.job.pending.is_empty() && w.job.failures.is_empty());
        assert_eq!(w.remote("/dst/bad.txt"), "content");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn watcher_retries_a_locked_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let mut w = watched(SyncOptions::default());
        w.save("a.txt", "content", 100);
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(w.local("a.txt"))
            .unwrap();
        w.batch(&["a.txt"], &[]).await;
        assert_eq!(w.messages().0.len(), 1);
        drop(lock);
        w.retry().await;
        assert_eq!(w.remote("/dst/a.txt"), "content");
    }

    #[tokio::test]
    async fn watcher_completes_interrupted_uploads() {
        for theirs in [None, Some("cooperation"), Some("co")] {
            let mut w = watched(SyncOptions::default());
            *w.server.clock.lock().unwrap() = Some(at(5000));
            w.server.keeps_files.store(true, Ordering::SeqCst);
            w.server.fs.lose_connection_after(Some(3), None);
            w.save("a.txt", "\u{feff}content\r\nmore\r\n", 100);
            w.batch(&["a.txt"], &[]).await;
            assert_eq!(w.server.fs.data("/dst/a.txt").unwrap().len(), 3);
            assert_eq!(w.messages().0.len(), 1);

            // The incomplete file looks newer than the local one.
            w.server.fs.lose_connection_after(None, None);
            if let Some(theirs) = theirs {
                w.put_remote("/dst/a.txt", theirs, 6000);
            }
            w.retry().await;
            let complete = "\u{feff}content\r\nmore\r\n";
            let expected = match theirs {
                Some("cooperation") => "cooperation",
                _ => complete,
            };
            assert_eq!(w.remote("/dst/a.txt"), expected);
            assert!(w.job.pending.is_empty());
        }
    }

    #[tokio::test]
    async fn watcher_completes_files_left_by_other_transfers() {
        for theirs in [None, Some("their newer version")] {
            let mut fs = MemFs::new();
            fs.protocol = Protocol::Ftp;
            let mut w = watched_on(fs, SyncOptions::default());
            *w.server.clock.lock().unwrap() = Some(at(5000));
            let content = "some content\r\n".repeat(1_000);
            w.save("a.txt", &content, 100);
            w.server.fs.lose_connection_after(Some(5_000), None);
            let options = TransferOptions::default();
            let uploaded = TransferEngine::upload_file(
                &*w.server,
                &w.local("a.txt"),
                "/dst/a.txt",
                &options,
                Uuid::new_v4(),
                None,
                CancellationToken::new(),
            )
            .await;
            assert!(uploaded.is_err());
            assert_eq!(w.remote("/dst/a.txt").len(), 5_000);
            w.server.fs.lose_connection_after(None, None);
            if let Some(theirs) = theirs {
                w.put_remote("/dst/a.txt", theirs, 6000);
            }

            // Any change in the directory leads to comparing it.
            w.save("b.txt", "content", 100);
            w.batch(&["b.txt"], &[]).await;
            assert_eq!(w.remote("/dst/a.txt"), theirs.unwrap_or(&content));
            assert_eq!(w.remote("/dst/b.txt"), "content");
            assert_eq!(w.messages().0, [""; 0]);

            // A file that was replaced is not read again each time.
            w.server.set_broken(&["/dst/a.txt"]);
            w.save("b.txt", "changed", 200);
            w.batch(&[], &["b.txt"]).await;
            assert_eq!(w.messages().0, [""; 0]);
        }
    }

    #[tokio::test]
    async fn watcher_restores_remote_files_removed_by_failed_uploads() {
        let mut w = watched(SyncOptions {
            existing_only: true,
            ..Default::default()
        });
        w.put_remote("/dst/a.txt", "remote", 0);
        w.save("a.txt", "content", 100);
        w.save("other.txt", "content", 100);
        w.server.fs.lose_connection_after(Some(3), None);
        w.batch(&["a.txt"], &[]).await;
        assert!(!w.server.fs.exists("/dst/a.txt"));

        w.server.fs.lose_connection_after(None, None);
        w.retry().await;
        assert_eq!(w.remote("/dst/a.txt"), "content");
        assert!(!w.server.fs.exists("/dst/other.txt"));
    }

    #[tokio::test]
    async fn watcher_uploads_directories_that_appeared() {
        let mut w = watched(SyncOptions::default());
        w.save("new/a.txt", "a", 100);
        w.save("new/deep/b.txt", "b", 100);
        w.save("new/deep/er/c.txt", "c", 100);
        w.batch(&["new"], &[]).await;
        assert_eq!(w.remote("/dst/new/a.txt"), "a");
        assert_eq!(w.remote("/dst/new/deep/b.txt"), "b");
        assert_eq!(w.remote("/dst/new/deep/er/c.txt"), "c");
        assert_eq!(
            w.listings(),
            ["/dst", "/dst/new", "/dst/new/deep", "/dst/new/deep/er"]
        );

        // Its files are compared when there is a directory of this name already.
        w.put_remote("/dst/new/deep/b.txt", "newer b", 1000);
        w.save("new/deep/er/c.txt", "newer c", 1000);
        w.batch(&["new"], &[]).await;
        assert_eq!(w.remote("/dst/new/deep/b.txt"), "newer b");
        assert_eq!(w.remote("/dst/new/deep/er/c.txt"), "newer c");

        // A change in a directory does not concern its subdirectories.
        w.save("new/deep/b.txt", "newest b", 2000);
        w.listings();
        w.batch(&[], &["new"]).await;
        assert_eq!(w.listings(), ["/dst/new"]);
        assert_eq!(w.remote("/dst/new/deep/b.txt"), "newer b");

        // Unless they are missing on the server.
        w.server.fs.remove_dir("/dst/new/deep", true).await.unwrap();
        w.batch(&[], &["new"]).await;
        assert_eq!(w.remote("/dst/new/deep/er/c.txt"), "newer c");
    }

    #[tokio::test]
    async fn watcher_moves_renamed_directories() {
        let mut w = watched(SyncOptions {
            delete_extraneous: true,
            mask: FileMask::parse("|*.log"),
            ..Default::default()
        });
        w.server.fs.dir("/dst/old");
        w.server.fs.dir("/dst/old/deep");
        for path in ["old/a.txt", "old/deep/b.txt", "old/x.log", "other.txt"] {
            w.put_remote(&format!("/dst/{path}"), "remote", 0);
        }
        w.save("new/a.txt", "a", 100);
        w.save("new/deep/b.txt", "b", 100);

        // Nothing is deleted before the file is uploaded under its new name.
        w.server.set_broken(&["/dst/new/a.txt"]);
        w.batch(&["new"], &["old"]).await;
        assert_eq!(w.remote("/dst/new/deep/b.txt"), "b");
        for _ in 0..3 {
            assert_eq!(w.remote("/dst/old/a.txt"), "remote");
            assert_eq!(w.remote("/dst/old/deep/b.txt"), "remote");
            w.retry().await;
        }
        assert!(!w.job.pending.is_empty());

        w.server.set_broken(&[]);
        w.retry().await;
        assert_eq!(w.remote("/dst/new/a.txt"), "a");
        assert_eq!(w.remote("/dst/new/deep/b.txt"), "b");
        assert!(!w.server.fs.exists("/dst/old/a.txt") && !w.server.fs.exists("/dst/old/deep"));
        assert!(w.job.pending.is_empty(), "{:?}", w.job.pending);
        // Only what was deleted locally is deleted, except for excluded files.
        assert!(w.server.fs.exists("/dst/old/x.log") && w.server.fs.exists("/dst/other.txt"));

        w.server.fs.remove_file("/dst/old/x.log").await.unwrap();
        w.batch(&[], &["old"]).await;
        assert!(!w.server.fs.exists("/dst/old"));
    }

    #[tokio::test]
    async fn watcher_deletes_the_old_name_only_after_uploading_the_new_one() {
        let mut w = watched_with_delete();
        for name in ["old.txt", "other.txt", "unrelated.txt", "last.txt"] {
            w.save(name, name, 0);
            w.put_remote(&format!("/dst/{name}"), name, 0);
        }
        w.rename("old.txt", "new.txt");
        w.server.set_broken(&["/dst/new.txt"]);
        w.batch(&["new.txt"], &["old.txt"]).await;
        for _ in 0..3 {
            w.retry().await;
        }
        assert_eq!(w.remote("/dst/old.txt"), "old.txt");
        let (errors, infos) = w.messages();
        assert_eq!(errors.len(), 1, "{errors:?}");
        let held = infos.iter().filter(|i| i.contains("1 item(s) deleted locally")).count();
        assert_eq!(held, 1, "{infos:?}");

        // What is deleted later has nothing to do with it.
        std::fs::remove_file(w.local("unrelated.txt")).unwrap();
        w.batch(&[], &["unrelated.txt"]).await;
        assert!(!w.server.fs.exists("/dst/unrelated.txt") && w.server.fs.exists("/dst/old.txt"));
        // Unless it is the same failure again, for another file that was given this name.
        std::fs::remove_file(w.local("new.txt")).unwrap();
        w.rename("other.txt", "new.txt");
        w.batch(&["new.txt"], &["other.txt"]).await;
        w.retry().await;
        assert!(w.server.fs.exists("/dst/other.txt") && w.server.fs.exists("/dst/old.txt"));

        w.server.set_broken(&[]);
        w.retry().await;
        assert_eq!(w.remote("/dst/new.txt"), "other.txt");
        assert!(!w.server.fs.exists("/dst/old.txt") && !w.server.fs.exists("/dst/other.txt"));
        assert!(w.server.fs.exists("/dst/last.txt"));
        assert!(w.job.pending.is_empty() && w.job.held_deletes.is_empty());
    }

    #[tokio::test]
    async fn watcher_goes_on_with_an_upload_after_the_connection_is_restored() {
        let mut fs = MemFs::new();
        fs.repeat_policy = RepeatPolicy::Times(2);
        let mut w = watched_on(fs, SyncOptions::default());
        w.save("a.txt", "content", 100);
        w.server.fs.drop_connections(&[3], &[]);
        w.batch(&["a.txt"], &[]).await;
        assert_eq!(w.remote("/dst/a.txt"), "content");
        assert!(w.job.pending.is_empty());
        let (errors, infos) = w.messages();
        assert!(errors.is_empty(), "{errors:?}");
        assert!(infos[0].contains("Connection lost while uploading a.txt"), "{infos:?}");
        assert!(infos[1].contains("Connection restored"), "{infos:?}");
        assert!(infos[2].contains("Uploaded a.txt"), "{infos:?}");
    }

    #[tokio::test]
    async fn watcher_stops_when_the_disk_of_the_server_is_full() {
        let mut w = watched_with_delete();
        w.put_remote("/dst/old.txt", "remote", 0);
        w.save("a.txt", "content", 100);
        w.save("sub/b.txt", "content", 100);
        w.server.fs.refuse_writes_after(0, std::io::ErrorKind::StorageFull);
        w.batch(&["a.txt", "sub"], &["old.txt"]).await;
        let (errors, _) = w.messages();
        // Only one of the two files was tried, and nothing is deleted after that.
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(w.server.fs.exists("/dst/old.txt"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn watcher_matches_names_differing_in_case() {
        let mut w = watched_with_delete();
        w.server.fs.dir("/dst/DOCS");
        for name in ["/dst/DOCS/A.txt", "/dst/README.txt", "/dst/Readme.txt"] {
            w.put_remote(name, "remote", 0);
        }
        w.save("docs/a.txt", "local", 100);
        w.batch(&["docs"], &["Docs", "docs/a.txt"]).await;
        assert_eq!(w.remote("/dst/DOCS/A.txt"), "local");
        assert!(!w.server.fs.exists("/dst/docs") && !w.server.fs.exists("/dst/DOCS/a.txt"));

        // The file deleted is the one that belonged to the local file.
        w.batch(&[], &["Readme.txt"]).await;
        assert!(!w.server.fs.exists("/dst/Readme.txt"));
        assert_eq!(w.remote("/dst/README.txt"), "remote");
    }

    #[tokio::test]
    async fn watcher_does_not_take_failed_listing_for_an_empty_one() {
        let mut w = watched_with_delete();
        w.server.fs.dir("/dst/sub");
        w.put_remote("/dst/sub/theirs.txt", "newer", 1000);
        w.put_remote("/dst/sub/deleted.txt", "remote", 0);
        w.save("sub/theirs.txt", "older", 0);
        w.server.set_broken(&["/dst/sub"]);
        for _ in 0..2 {
            w.batch(&[], &["sub", "sub/theirs.txt", "sub/deleted.txt"])
                .await;
            assert!(w.writes().is_empty());
            assert!(w.server.fs.exists("/dst/sub/deleted.txt"));
        }
        assert_eq!(w.messages().0.len(), 1);

        w.server.set_broken(&[]);
        w.retry().await;
        assert_eq!(w.remote("/dst/sub/theirs.txt"), "newer");
        assert!(!w.server.fs.exists("/dst/sub/deleted.txt"));
        assert!(w.job.pending.is_empty());
    }

    #[tokio::test]
    async fn watcher_deletes_only_when_asked_and_never_for_a_missing_root() {
        let mut w = watched(SyncOptions::default());
        w.put_remote("/dst/a.txt", "remote", 0);
        w.batch(&[], &["a.txt"]).await;
        assert!(w.server.fs.exists("/dst/a.txt") && w.listings().is_empty());

        let mut w = watched_with_delete();
        w.put_remote("/dst/a.txt", "remote", 0);
        std::fs::remove_dir(w.dir.path()).unwrap();
        for _ in 0..2 {
            w.batch(&[], &["a.txt"]).await;
            assert!(w.server.fs.exists("/dst/a.txt"));
        }
        assert_eq!(w.messages().0.len(), 1);
        std::fs::create_dir(w.dir.path()).unwrap();
        w.batch(&[], &["a.txt"]).await;
        assert!(!w.server.fs.exists("/dst/a.txt"));
    }

    #[tokio::test]
    async fn watcher_does_not_delete_through_links() {
        let mut w = watched_with_delete();
        w.server.fs.dir("/shared");
        w.server.fs.link("/dst/sub", "/shared");
        w.put_remote("/shared/deleted.txt", "remote", 0);
        w.put_remote("/shared/theirs.txt", "newer", 1000);
        w.save("sub/theirs.txt", "older", 0);
        w.save("sub/new.txt", "new", 0);
        w.batch(&["sub"], &["sub/deleted.txt"]).await;
        assert_eq!(w.remote("/shared/new.txt"), "new");
        assert_eq!(w.remote("/shared/theirs.txt"), "newer");
        assert_eq!(w.remote("/shared/deleted.txt"), "remote");
    }

    #[tokio::test]
    async fn watcher_follows_options_and_masks() {
        let mut w = watched(SyncOptions {
            existing_only: true,
            mask: FileMask::parse("|*.tmp"),
            ..Default::default()
        });
        w.put_remote("/dst/known.txt", "remote", 0);
        for name in ["known.txt", "new.txt", "dir/new.txt", "x.tmp", "y.filepart"] {
            w.save(name, "local", 100);
        }
        w.batch(&["new.txt", "dir", "known.txt"], &[]).await;
        assert_eq!(w.writes(), ["/dst/known.txt"]);
        assert!(!w.server.fs.exists("/dst/dir"));
        w.listings();
        w.batch(&["x.tmp", "y.filepart"], &[]).await;
        assert!(w.writes().is_empty() && w.listings().is_empty());

        let mut w = watched(SyncOptions {
            recursive: false,
            ..Default::default()
        });
        w.save("dir/new.txt", "local", 100);
        w.save("new.txt", "local", 100);
        w.batch(&["dir", "dir/new.txt", "new.txt"], &["dir"]).await;
        assert_eq!(w.writes(), ["/dst/new.txt"]);
    }

    #[tokio::test]
    async fn watcher_leaves_hidden_files_alone() {
        let mut options = SyncOptions {
            delete_extraneous: true,
            ..Default::default()
        };
        options.transfer_options.exclude_hidden = true;
        let mut w = watched(options);
        w.put_remote("/dst/.env", "remote", 0);
        for name in [".env", ".git/index", "sub/.git/index"] {
            w.save(name, "local", 100);
        }
        let events = [".env", ".git", ".git/index", "sub/.git", "sub/.git/index"];
        w.batch(&events, &[]).await;
        assert_eq!((w.writes(), w.listings()), (vec![], vec![]));
        std::fs::remove_file(w.local(".env")).unwrap();
        w.batch(&[], &[".env"]).await;
        assert!(w.listings().is_empty());

        // Nor when something else has changed there.
        w.save("a.txt", "local", 100);
        w.batch(&["a.txt", "sub"], &[".env"]).await;
        assert_eq!(w.writes(), ["/dst/a.txt"]);
        assert!(w.server.fs.exists("/dst/sub") && !w.server.fs.exists("/dst/sub/.git"));
        assert_eq!(w.remote("/dst/.env"), "remote");
        w.job.synchronize_all().await;
        assert_eq!(w.remote("/dst/.env"), "remote");
        assert!(w.writes().is_empty() && w.job.pending.is_empty());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn watcher_leaves_files_with_the_hidden_attribute_alone() {
        let mut options = SyncOptions::default();
        options.transfer_options.exclude_hidden = true;
        let mut w = watched(options);
        for name in ["desktop.ini", "secret/a.txt", "secret/deep/b.txt"] {
            w.save(name, "local", 100);
        }
        hide(&w.local("desktop.ini"));
        hide(&w.local("secret"));
        let events = ["desktop.ini", "secret", "secret/a.txt", "secret/deep"];
        w.batch(&events, &["secret"]).await;
        assert_eq!((w.writes(), w.listings()), (vec![], vec![]));
        w.save("a.txt", "local", 100);
        w.batch(&["a.txt"], &[]).await;
        assert_eq!(w.writes(), ["/dst/a.txt"]);
        assert!(!w.server.fs.exists("/dst/secret"));
    }

    #[tokio::test]
    async fn watcher_creates_directories_only_for_files() {
        let mut options = SyncOptions {
            delete_extraneous: true,
            ..Default::default()
        };
        options.transfer_options.exclude_empty_dirs = true;
        let mut w = watched(options);
        std::fs::create_dir_all(w.local("a/b")).unwrap();
        w.batch(&["a", "a/b"], &["a"]).await;
        assert!(!w.server.fs.exists("/dst/a"));
        w.save("a/b/c.txt", "c", 100);
        w.batch(&["a/b/c.txt"], &["a/b"]).await;
        assert_eq!(w.remote("/dst/a/b/c.txt"), "c");

        std::fs::create_dir_all(w.local("new/void")).unwrap();
        w.save("new/deep/er/d.txt", "d", 100);
        w.batch(&["new"], &[]).await;
        assert_eq!(w.remote("/dst/new/deep/er/d.txt"), "d");
        assert!(!w.server.fs.exists("/dst/new/void"));
        assert!(w.job.pending.is_empty() && w.messages().0.is_empty());

        // As when synchronizing once, what is empty is not deleted either.
        w.server.fs.dir("/dst/void");
        std::fs::remove_dir_all(w.local("new")).unwrap();
        w.batch(&[], &["new", "void"]).await;
        assert!(!w.server.fs.exists("/dst/new") && w.server.fs.exists("/dst/void"));

        std::fs::create_dir_all(w.local("more/void")).unwrap();
        w.save("more/deep/e.txt", "e", 100);
        w.job.synchronize_all().await;
        assert_eq!(w.remote("/dst/more/deep/e.txt"), "e");
        assert!(!w.server.fs.exists("/dst/more/void") && w.server.fs.exists("/dst/void"));
        assert!(w.job.pending.is_empty() && w.messages().0.is_empty());
    }

    #[tokio::test]
    async fn watcher_does_not_upload_again_because_of_permissions() {
        let mut options = SyncOptions {
            delete_extraneous: true,
            ..Default::default()
        };
        options.transfer_options.upload_chmod = Some(0o600);
        let mut w = watched(options);
        w.server.refuses_modes.store(true, Ordering::SeqCst);
        w.put_remote("/dst/old.txt", "content", 0);
        w.save("a.txt", "content", 100);
        w.batch(&["a.txt"], &["old.txt"]).await;
        assert_eq!(w.remote("/dst/a.txt"), "content");
        // The file has got its new name.
        assert!(!w.server.fs.exists("/dst/old.txt"));
        assert_eq!(w.writes().len(), 1);
        assert_eq!(w.job.summary.uploaded, 1);
        let (errors, infos) = w.messages();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("/dst/a.txt") && errors[0].contains("0600"), "{errors:?}");
        assert!(infos[0].contains("Uploaded a.txt"), "{infos:?}");
        assert!(w.job.pending.is_empty() && w.job.failures.is_empty());

        w.retry().await;
        w.batch(&[], &["a.txt"]).await;
        assert!(w.writes().is_empty() && w.messages().0.is_empty());
    }

    #[tokio::test]
    async fn watcher_waits_for_the_connection_in_every_operation() {
        let mut fs = MemFs::new();
        fs.repeat_policy = RepeatPolicy::Times(5);
        let mut w = watched_on(
            fs,
            SyncOptions {
                delete_extraneous: true,
                ..Default::default()
            },
        );
        w.put_remote("/dst/old.txt", "remote", 0);
        w.save("new/a.txt", "content", 100);
        *w.server.losses.lock().unwrap() =
            HashMap::from([("/dst/new".to_string(), 2), ("/dst/old.txt".to_string(), 2)]);
        w.batch(&["new"], &["old.txt"]).await;
        assert_eq!(w.remote("/dst/new/a.txt"), "content");
        assert!(!w.server.fs.exists("/dst/old.txt") && w.job.pending.is_empty());
        let (errors, infos) = w.messages();
        assert!(errors.is_empty(), "{errors:?}");
        for text in ["lost while creating dir new:", "lost while deleting remote old.txt:"] {
            assert_eq!(infos.iter().filter(|i| i.contains(text)).count(), 1, "{infos:?}");
        }
    }

    #[tokio::test]
    async fn watcher_compares_again_during_long_uploads() {
        let mut w = watched(SyncOptions::default());
        w.job.comparison_validity = Duration::ZERO;
        for name in ["a.txt", "b.txt", "c.txt"] {
            w.save(name, "local", 100);
            w.put_remote(&format!("/dst/{name}"), "old", 0);
        }
        *w.server.on_write.lock().unwrap() = Some(|fs, path| {
            if path == "/dst/a.txt" {
                std::thread::sleep(Duration::from_millis(20));
                fs.file("/dst/c.txt", b"theirs");
                fs.touch("/dst/c.txt", at(1000));
            }
        });
        w.batch(&[], &["a.txt", "b.txt", "c.txt"]).await;
        assert_eq!(w.remote("/dst/c.txt"), "theirs");
        assert_eq!(w.writes(), ["/dst/a.txt", "/dst/b.txt"]);
    }

    #[tokio::test]
    async fn watcher_keeps_newer_files_that_appear_after_the_comparison() {
        for overwrite in [
            OverwritePolicy::Overwrite,
            OverwritePolicy::Ask,
            OverwritePolicy::Resume,
        ] {
            let mut options = SyncOptions::default();
            options.transfer_options.overwrite = overwrite;
            let mut w = watched(options);
            w.save("a.txt", "local a", 100);
            w.save("b.txt", "local b", 100);
            *w.server.on_write.lock().unwrap() = Some(|fs, path| {
                if path == "/dst/a.txt" {
                    fs.file("/dst/b.txt", b"theirs");
                    fs.touch("/dst/b.txt", at(1000));
                }
            });
            w.batch(&["a.txt", "b.txt"], &[]).await;
            assert_eq!(w.remote("/dst/a.txt"), "local a");
            assert_eq!(w.remote("/dst/b.txt"), "theirs");
            let (errors, infos) = w.messages();
            assert!(errors.is_empty(), "{errors:?}");
            assert!(infos[1].contains("b.txt is newer"), "{infos:?}");
        }
    }

    #[tokio::test]
    async fn watcher_retries_initial_synchronization() {
        let mut w = watched(SyncOptions {
            delete_extraneous: true,
            sync_on_start: true,
            ..Default::default()
        });
        w.save("a.txt", "a", 100);
        w.save("sub/b.txt", "b", 100);
        w.server.fs.dir("/dst/extra");
        w.put_remote("/dst/extra/x.txt", "extra", 0);
        w.put_remote("/dst/extra.txt", "extra", 0);
        w.server.set_broken(&["/dst/sub/b.txt"]);
        w.job.synchronize_all().await;
        assert_eq!(w.remote("/dst/a.txt"), "a");
        let (errors, infos) = w.messages();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(infos.last().unwrap().contains("Initial sync is not complete: 1 uploaded"));

        // Any of these can be the old name of the file.
        w.retry().await;
        assert!(w.server.fs.exists("/dst/extra/x.txt") && w.server.fs.exists("/dst/extra.txt"));
        w.server.set_broken(&[]);
        w.retry().await;
        assert_eq!(w.remote("/dst/sub/b.txt"), "b");
        assert!(!w.server.fs.exists("/dst/extra") && !w.server.fs.exists("/dst/extra.txt"));
        assert!(w.job.pending.is_empty());
    }

    fn login_refused() -> CoreError {
        CoreError::AuthFailed("wrong password".into())
    }

    #[tokio::test]
    async fn watcher_does_not_ask_again_after_a_refused_login() {
        let host_key_refused = || CoreError::HostKeyMismatch {
            host: "example".into(),
            port: 22,
            reason: "changed".into(),
        };
        let refusals: [fn() -> CoreError; 3] =
            [login_refused, host_key_refused, || CoreError::Cancelled];
        for refusal in refusals {
            // The connection can be lost in any of the operations.
            for operations in 0.. {
                let mut w = watched_with_delete();
                w.put_remote("/dst/old.txt", "remote", 0);
                w.save("a.txt", "content", 100);
                w.save("sub/b.txt", "content", 100);
                w.server.refuse_after(operations, refusal);
                w.batch(&["a.txt", "sub"], &["old.txt"]).await;
                let (errors, _) = w.messages();
                if w.server.refused() == 0 {
                    assert!(operations > 8 && errors.is_empty(), "{operations} {errors:?}");
                    break;
                }
                assert_eq!(w.server.refused(), 1, "{operations}");
                assert_eq!(errors.len(), 1, "{operations} {errors:?}");
                assert!(errors[0].contains(&refusal().to_string()), "{errors:?}");
                assert!(errors[0].ends_with("Paused until the next change or restart"));

                w.retry().await;
                assert_eq!(w.server.refused(), 1, "{operations}");
                assert_eq!(w.messages(), (Vec::new(), Vec::new()));

                // Another change is a reason to try, with everything that waits.
                w.batch(&[], &["a.txt"]).await;
                assert_eq!((w.server.refused(), w.messages().0.len()), (2, 1));
                w.server.accept();
                w.batch(&[], &["a.txt"]).await;
                assert_eq!(w.remote("/dst/a.txt"), "content", "{operations}");
                assert_eq!(w.remote("/dst/sub/b.txt"), "content", "{operations}");
                assert!(!w.server.fs.exists("/dst/old.txt"), "{operations}");
                assert!(w.job.pending.is_empty() && !w.job.paused, "{operations}");
            }
        }
    }

    #[tokio::test]
    async fn watcher_recognizes_a_refused_login_behind_another_error() {
        let mut w = watched(SyncOptions::default());
        w.save("a.txt", "content", 100);
        // Listed, checked twice and opened. The login is refused when cleaning up after the failure.
        w.server.refuse_after(4, login_refused);
        w.server.fs.lose_connection_after(Some(3), None);
        w.batch(&["a.txt"], &[]).await;
        assert_eq!(w.server.refused(), 1);
        let (errors, _) = w.messages();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("wrong password. Paused until"), "{errors:?}");
    }

    #[tokio::test]
    async fn watcher_does_not_retry_a_refused_login_by_timer() {
        let time_limit = Duration::from_secs(20);
        let w = watched(SyncOptions::default());
        w.save("a.txt", "content", 100);
        w.server.refuse_after(0, login_refused);
        let path = w.local("a.txt");
        let Watched {
            dir: _dir,
            server,
            job,
            mut log,
        } = w;
        let cancel = job.cancel.clone();
        let (events, events_rx) = mpsc::unbounded_channel();
        let delay = Duration::from_millis(10);
        let task = tokio::spawn(job.run(events_rx, RetryDelay::new(delay, delay)));
        let event = || WatchEvent {
            path: path.clone(),
            appeared: true,
        };
        assert!(events.send(event()).is_ok());
        let first = tokio::time::timeout(time_limit, log.recv()).await.unwrap();
        assert!(matches!(first, Some(WatchLog::Error(_))), "{first:?}");
        tokio::time::sleep(delay * 20).await;
        assert_eq!(server.refused(), 1);
        assert!(log.try_recv().is_err());

        server.accept();
        assert!(events.send(event()).is_ok());
        let second = tokio::time::timeout(time_limit, log.recv()).await.unwrap();
        assert!(matches!(second, Some(WatchLog::Changed(_))), "{second:?}");
        assert_eq!(server.fs.data("/dst/a.txt").unwrap(), b"content");
        cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn watcher_tells_changes_on_the_server_from_other_messages() {
        let logged = |w: &mut Watched| {
            let (mut changes, mut others) = (Vec::new(), Vec::new());
            while let Ok(entry) = w.log.try_recv() {
                match entry {
                    WatchLog::Changed(text) => changes.push(text.replace("[KeepUpToDate] ", "")),
                    entry => others.push(entry),
                }
            }
            (changes, others)
        };
        let mut w = watched_with_delete();
        w.put_remote("/dst/old.txt", "remote", 0);
        w.put_remote("/dst/theirs.txt", "newer", 1000);
        w.save("theirs.txt", "older", 0);
        w.save("new/a.txt", "a", 100);
        w.batch(&["new"], &["old.txt", "theirs.txt"]).await;
        let (changes, others) = logged(&mut w);
        assert_eq!(
            changes,
            [
                "Created remote directory new",
                "Uploaded new/a.txt (1 bytes)",
                "Deleted remote old.txt",
            ]
        );
        assert!(matches!(&others[..], [WatchLog::Info(text)] if text.contains("is newer")));

        // Where not all of a directory can be deleted, its listing changes as well.
        w.server.fs.dir("/dst/gone");
        for name in ["/dst/gone/x.txt", "/dst/gone/y.txt"] {
            w.put_remote(name, "remote", 0);
        }
        w.server.set_broken(&["/dst/gone/y.txt"]);
        w.batch(&[], &["gone"]).await;
        let (changes, others) = logged(&mut w);
        assert_eq!(changes, ["Deleted some of the files in remote gone"]);
        assert!(matches!(&others[..], [WatchLog::Error(_)]), "{others:?}");

        for (expected, name) in [(1, "a.txt"), (0, "a.txt"), (1, "b.txt")] {
            let mut w = watched(SyncOptions::default());
            w.save("a.txt", "content", 100);
            w.save("b.txt", "content", 100);
            if expected == 0 {
                w.put_remote("/dst/a.txt", "content", 100);
                w.put_remote("/dst/b.txt", "content", 100);
            } else {
                w.server.set_broken(&[&format!("/dst/{name}")]);
            }
            w.job.synchronize_all().await;
            let (changes, _) = logged(&mut w);
            assert_eq!(changes.len(), expected, "{changes:?}");
        }
    }

    #[tokio::test]
    async fn watcher_reports_the_rest_of_the_initial_synchronization() {
        let time_limit = Duration::from_secs(20);
        let w = watched(SyncOptions {
            sync_on_start: true,
            ..Default::default()
        });
        w.save("a.txt", "content", 100);
        w.server.set_away(true);
        let Watched {
            dir: _dir,
            server,
            job,
            mut log,
        } = w;
        let cancel = job.cancel.clone();
        let (_events, events_rx) = mpsc::unbounded_channel();
        let delay = Duration::from_millis(10);
        let task = tokio::spawn(job.run(events_rx, RetryDelay::new(delay, delay)));
        tokio::time::timeout(time_limit, async {
            while !matches!(log.recv().await, Some(WatchLog::Error(_))) {}
            server.set_away(false);
            loop {
                match log.recv().await.unwrap() {
                    WatchLog::Changed(text) => break assert!(text.contains("1 uploaded"), "{text}"),
                    WatchLog::Info(_) | WatchLog::Error(_) => {}
                }
            }
        })
        .await
        .unwrap();
        cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn watcher_retries_by_timer_and_stops_at_once() {
        let time_limit = Duration::from_secs(20);
        for delay in [Duration::from_millis(20), Duration::from_secs(3600)] {
            let w = watched(SyncOptions::default());
            w.save("a.txt", "content", 100);
            w.server.set_away(true);
            let path = w.local("a.txt");
            let Watched {
                dir: _dir,
                server,
                job,
                mut log,
            } = w;
            let cancel = job.cancel.clone();
            let (events, events_rx) = mpsc::unbounded_channel();
            let task = tokio::spawn(job.run(events_rx, RetryDelay::new(delay, delay * 2)));
            let event = WatchEvent {
                path,
                appeared: true,
            };
            assert!(events.send(event).is_ok());
            let first = tokio::time::timeout(time_limit, log.recv()).await.unwrap();
            assert!(matches!(first, Some(WatchLog::Error(_))), "{first:?}");

            server.set_away(false);
            if delay < Duration::from_secs(1) {
                tokio::time::timeout(time_limit, async {
                    while !log.recv().await.unwrap().to_string().contains("Uploaded a.txt") {}
                })
                .await
                .unwrap();
                assert_eq!(server.fs.data("/dst/a.txt").unwrap(), b"content");
            }
            cancel.cancel();
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(server.fs.exists("/dst/a.txt"), delay < Duration::from_secs(1));
        }
    }

    #[test]
    fn retry_delay_doubles_up_to_the_limit() {
        let mut retry = RetryDelay::new(Duration::from_secs(5), Duration::from_secs(60));
        let delays: Vec<u64> = (0..6).map(|_| retry.advance().as_secs()).collect();
        assert_eq!(delays, [5, 10, 20, 40, 60, 60]);
        retry.reset();
        assert_eq!(retry.advance().as_secs(), 5);
    }

    #[test]
    fn only_new_names_count_as_appeared() {
        use notify::event::{CreateKind, DataChange, RemoveKind};
        for (kind, expected) in [
            (EventKind::Create(CreateKind::Any), Some(true)),
            (EventKind::Modify(ModifyKind::Name(RenameMode::To)), Some(true)),
            (EventKind::Modify(ModifyKind::Name(RenameMode::From)), Some(false)),
            (EventKind::Modify(ModifyKind::Any), Some(false)),
            (EventKind::Modify(ModifyKind::Data(DataChange::Any)), Some(false)),
            (EventKind::Remove(RemoveKind::Any), Some(false)),
            (EventKind::Other, None),
        ] {
            let events = watch_events(Event::new(kind).add_path("a.txt".into()));
            assert_eq!(events.first().map(|e| e.appeared), expected, "{kind:?}");
        }
    }

    use crate::transfer::hooked::in_dir;

    const BIN: &str = "/dst/misc/.Trash";

    fn recycling_hooks() -> SyncHooks {
        SyncHooks {
            recycle_deleted: RecycleBin::new(BIN),
            recycle_overwritten: RecycleBin::new(BIN),
            ..Default::default()
        }
    }

    /// Contents of the recycle bin, sorted.
    async fn recycled(fs: &MemFs) -> Vec<Vec<u8>> {
        let mut contents: Vec<_> =
            in_dir(fs, BIN).await.into_iter().map(|(_, content)| content).collect();
        contents.sort();
        contents
    }

    #[tokio::test]
    async fn mirroring_keeps_old_files_in_a_recycle_bin_in_the_same_directory() {
        let dir = tempfile::tempdir().unwrap();
        save_old(dir.path(), "changed.txt", b"new content");
        save_old(dir.path(), "added.txt", b"added");
        // Something of the same name here is not uploaded into the bin either.
        std::fs::create_dir_all(dir.path().join("misc2/.trash")).unwrap();
        let mut options = deleting(SyncDirection::Remote);
        options.mirror = true;
        options.remote_bin = RecycleBin::new(BIN);
        for has_bin in [false, true] {
            let mut fs = HookedFs::without_hooks();
            fs.fs.repeat_policy = RepeatPolicy::Times(1);
            for path in ["/dst", "/dst/misc", "/dst/gone", "/dst/gone/deep"] {
                fs.fs.dir(path);
            }
            fs.fs.file("/dst/changed.txt", b"old");
            fs.fs.file("/dst/gone/deep/a.txt", b"deleted");
            fs.fs.file("/dst/misc/b.txt", b"deleted too");
            let mut expected = vec![b"deleted".to_vec(), b"deleted too".to_vec(), b"old".to_vec()];
            if has_bin {
                fs.fs.dir(BIN);
                fs.fs.file(&format!("{BIN}/earlier"), b"earlier");
                expected.push(b"earlier".to_vec());
            }
            expected.sort();
            // The answer to moving the first one is lost.
            fs.fs.drop_answers_to_rename(1);
            for run in 0..2 {
                let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options)
                    .await
                    .unwrap();
                let paths: Vec<_> = items.iter().map(|i| i.relative_path.as_str()).collect();
                assert!(!paths.iter().any(|p| p.to_lowercase().starts_with("misc/.trash")), "{paths:?}");
                assert!(!paths.contains(&"misc"), "{paths:?}");
                assert_eq!(items.is_empty(), run == 1, "{paths:?}");
                let outcome =
                    run_items(&fs, dir.path(), &items, &options, recycling_hooks()).await;
                assert!(outcome.error.is_none(), "{outcome:?}");
                assert_eq!(recycled(&fs.fs).await, expected, "{has_bin} {run}");
            }
            assert_eq!(fs.fs.data("/dst/changed.txt").unwrap(), b"new content");
            assert_eq!(fs.fs.data("/dst/added.txt").unwrap(), b"added");
            assert!(!fs.fs.exists("/dst/gone") && fs.fs.exists("/dst/misc"));
        }
    }

    #[tokio::test]
    async fn recycle_bin_is_left_alone_in_all_directions() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("misc/.trash/sub")).unwrap();
        save_old(&dir.path().join("misc/.trash"), "mine", b"mine");
        save_old(&dir.path().join("misc/.trash"), "both", b"mine, but another");
        save_old(&dir.path().join("misc/.trash/sub"), "mine", b"mine");
        for direction in [SyncDirection::Remote, SyncDirection::Local, SyncDirection::Both] {
            for has_bin in [false, true] {
                let fs = MemFs::new();
                for path in ["/dst", "/dst/misc"] {
                    fs.dir(path);
                }
                if has_bin {
                    fs.dir(BIN);
                    fs.file(&format!("{BIN}/both"), b"theirs");
                    fs.file(&format!("{BIN}/theirs"), b"theirs");
                }
                let mut options = deleting(direction);
                options.delete_extraneous = direction != SyncDirection::Both;
                options.remote_bin = RecycleBin::new("/dst/misc/../misc/.Trash/");
                let list = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options);
                assert!(list.await.unwrap().is_empty(), "{direction:?} {has_bin}");

                // Nor are items done that were found before the bin was known.
                options.remote_bin = None;
                let items =
                    SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options).await.unwrap();
                assert!(!items.is_empty());
                options.remote_bin = RecycleBin::new(BIN);
                let outcome = run_items(&fs, dir.path(), &items, &options, go_on()).await;
                assert!(outcome.error.is_none() && outcome.undone.is_empty(), "{outcome:?}");
                let left = in_dir(&fs, BIN).await.len();
                assert_eq!(left, if has_bin { 2 } else { 0 }, "{direction:?}");
                let local = dir.path().join("misc/.trash");
                assert_eq!(std::fs::read(local.join("mine")).unwrap(), b"mine");
                assert!(local.join("sub/mine").exists() && !local.join("theirs").exists());
                assert_eq!(std::fs::read(local.join("both")).unwrap(), b"mine, but another");
            }
        }

        // Whoever wants to synchronize it is told that this is not done.
        let fs = MemFs::new();
        fs.dir("/dst");
        fs.dir("/dst/misc");
        fs.dir(BIN);
        let mut options = deleting(SyncDirection::Local);
        options.remote_bin = RecycleBin::new(BIN);
        let error = SyncEngine::compute_checklist(&fs, dir.path(), BIN, &options).await;
        assert!(matches!(error, Err(CoreError::InvalidPath(_))), "{error:?}");
        assert!(dir.path().join("misc").exists());
    }

    #[tokio::test]
    async fn directory_with_the_recycle_bin_is_not_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let fs = MemFs::new();
        // Not created yet, so the directory looks empty.
        for path in ["/dst", "/dst/misc", "/dst/other"] {
            fs.dir(path);
        }
        let mut options = deleting(SyncDirection::Remote);
        let items = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options).await.unwrap();
        assert_eq!(items.len(), 2);
        options.remote_bin = RecycleBin::new(BIN);
        let listed = SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options).await.unwrap();
        assert_eq!(listed.len(), 1);
        run_items(&fs, dir.path(), &items, &options, recycling_hooks()).await;
        assert!(fs.exists("/dst/misc") && !fs.exists("/dst/other"));
    }

    #[tokio::test]
    async fn file_that_cannot_be_recycled_is_not_deleted() {
        let dir = tempfile::tempdir().unwrap();
        for error in [CoreError::PermissionDenied, CoreError::NotFound] {
            let fs = HookedFs::failing("rename", "/dst/a.txt", error);
            fs.fs.dir("/dst");
            fs.fs.dir("/dst/sub");
            for path in ["/dst/a.txt", "/dst/b.txt"] {
                fs.fs.file(path, b"old");
            }
            let options = deleting(SyncDirection::Remote);
            let items =
                SyncEngine::compute_checklist(&fs, dir.path(), "/dst", &options).await.unwrap();
            let hooks = SyncHooks {
                on_file_error: FileErrorPolicy::GoOn,
                recycle_deleted: RecycleBin::new("/trash"),
                ..Default::default()
            };
            let outcome = run_items(&fs, dir.path(), &items, &options, hooks).await;
            assert_eq!(undone(&outcome), [("a.txt", "failed")]);
            assert_eq!(fs.fs.data("/dst/a.txt").unwrap(), b"old");
            assert_eq!(in_dir(&fs.fs, "/trash").await.len(), 1);

            // What is in the bin already is deleted for good.
            let hooks = SyncHooks {
                recycle_deleted: RecycleBin::new("/dst"),
                ..Default::default()
            };
            run_items(&fs, dir.path(), &items, &options, hooks).await.error.ok_or(()).unwrap_err();
            assert!(!fs.fs.exists("/dst/a.txt"));
        }
    }

    #[tokio::test]
    async fn watcher_uses_the_recycle_bin_and_leaves_it_alone() {
        let mut w = watched_with_delete();
        w.job.options.remote_bin = RecycleBin::new(BIN);
        w.job.hooks = SyncHooks {
            rest: Some(TransferRest::default()),
            ..recycling_hooks()
        };
        w.server.fs.dir("/dst/misc");
        w.put_remote("/dst/misc/a.txt", "old", 0);
        w.save("misc/a.txt", "new content", 1000);
        w.save("misc/gone.txt", "deleted", 0);
        w.save("misc/.trash/sub/b.txt", "mine", 1000);
        w.batch(&["misc/gone.txt", "misc/.trash"], &["misc/a.txt", "misc/.trash/sub/b.txt"]).await;
        assert_eq!(w.remote("/dst/misc/a.txt"), "new content");
        assert_eq!(w.remote("/dst/misc/gone.txt"), "deleted");
        assert_eq!(recycled(&w.server.fs).await, [b"old"]);
        assert!(!w.server.fs.exists(&format!("{BIN}/sub")));

        std::fs::remove_file(w.local("misc/gone.txt")).unwrap();
        std::fs::remove_dir_all(w.local("misc/.trash")).unwrap();
        w.batch(&[], &["misc/gone.txt", "misc/.trash", "misc/.trash/sub/b.txt"]).await;
        assert!(!w.server.fs.exists("/dst/misc/gone.txt"));
        assert_eq!(recycled(&w.server.fs).await, [b"deleted".to_vec(), b"old".to_vec()]);

        // The directory stays because of the bin.
        std::fs::remove_dir_all(w.local("misc")).unwrap();
        w.batch(&[], &["misc"]).await;
        assert!(!w.server.fs.exists("/dst/misc/a.txt") && w.server.fs.exists("/dst/misc"));
        assert_eq!(recycled(&w.server.fs).await.len(), 3);
        let (errors, _) = w.messages();
        assert!(errors.is_empty() && w.job.pending.is_empty(), "{errors:?}");
    }

    #[tokio::test]
    async fn watcher_recycles_an_old_version_only_once() {
        let mut fs = MemFs::new();
        fs.protocol = Protocol::Ftp;
        let mut w = watched_on(fs, SyncOptions::default());
        w.job.hooks = SyncHooks {
            rest: Some(TransferRest::default()),
            recycle_overwritten: RecycleBin::new("/trash"),
            ..Default::default()
        };
        w.put_remote("/dst/a.txt", "old", 0);
        w.server.fs.set_mode("/dst/a.txt", 0o640);
        w.save("a.txt", &"new content".repeat(5000), 1000);
        w.server.fs.refuse_writes_after(20_000, std::io::ErrorKind::Other);
        w.batch(&[], &["a.txt"]).await;
        assert_eq!(w.remote("/dst/a.txt").len(), 20_000);
        w.server.fs.lose_connection_after(None, None);
        w.retry().await;
        assert_eq!(w.remote("/dst/a.txt"), "new content".repeat(5000));
        assert_eq!(w.server.fs.mode("/dst/a.txt"), 0o640);
        let old: Vec<_> = in_dir(&w.server.fs, "/trash").await;
        assert!(old.len() == 1 && old[0].1 == b"old", "{old:?}");
    }

    #[tokio::test]
    async fn started_watcher_gets_the_recycle_bin() {
        let dir = tempfile::tempdir().unwrap();
        save_old(dir.path(), "a.txt", b"new content");
        let fs = Arc::new(MemFs::new());
        fs.dir("/dst");
        fs.file("/dst/a.txt", b"old");
        fs.file("/dst/b.txt", b"deleted");
        let options = SyncOptions {
            sync_on_start: true,
            remote_bin: RecycleBin::new("/dst/bin"),
            mirror: true,
            ..deleting(SyncDirection::Remote)
        };
        let hooks = SyncHooks {
            recycle_deleted: RecycleBin::new("/dst/bin"),
            recycle_overwritten: RecycleBin::new("/dst/bin"),
            ..Default::default()
        };
        let (log_tx, mut log) = mpsc::unbounded_channel();
        let _watcher = KeepUpToDateWatcher::start_with_hooks(
            fs.clone(),
            dir.path().to_path_buf(),
            "/dst".into(),
            options,
            Some(log_tx),
            hooks,
        )
        .unwrap();
        let finished = async {
            while !log.recv().await.unwrap().to_string().contains("Initial sync finished") {}
        };
        tokio::time::timeout(Duration::from_secs(20), finished).await.unwrap();
        assert_eq!(fs.data("/dst/a.txt").unwrap(), b"new content");
        let mut old: Vec<_> =
            in_dir(&fs, "/dst/bin").await.into_iter().map(|(_, content)| content).collect();
        old.sort();
        assert_eq!(old, [b"deleted".to_vec(), b"old".to_vec()]);
    }
}
