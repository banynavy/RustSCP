//! A directory of the server that takes what is deleted or overwritten, instead of losing it.

use crate::error::{CoreError, CoreResult};
use crate::fs::RemoteFileSystem;
use crate::model::{
    join_remote_path, normalize_remote_path, parent_remote_path, EntryKind, FsCapabilities,
    Protocol, RemoteEntry, SessionConfig,
};
use crate::names::encode_name;
use crate::transfer::{absolute_remote_path, is_missing, is_session_error, remote, with_note};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tracing::{info, warn};

/// What file systems usually allow, in bytes.
const MAX_NAME: usize = 255;
/// How many files of the same name can get there within a second.
const MAX_SAME_NAMES: u32 = 1000;

/// See [`SessionConfig::recycle_bin_path`]. Names in it are made as in the original:
/// `name-20261228-135415.ext`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleBin {
    /// Absolute, or relative to the home directory of the account. Never empty.
    dir: String,
}

impl RecycleBin {
    /// `None` when `dir` is blank.
    pub fn new(dir: &str) -> Option<Self> {
        let dir = dir.trim();
        (!dir.is_empty()).then(|| Self { dir: dir.to_string() })
    }

    /// Where files that the user deletes in such a session go to. `None` to delete them for good.
    pub fn for_deleted(config: &SessionConfig) -> Option<Self> {
        Self::new(&config.recycle_bin_path).filter(|_| config.recycle_deleted)
    }

    /// Where the old version of a file that is overwritten goes to.
    pub fn for_overwritten(config: &SessionConfig) -> Option<Self> {
        Self::new(&config.recycle_bin_path).filter(|_| config.recycle_overwritten)
    }

    pub fn dir(&self) -> &str {
        &self.dir
    }

    /// Whether `path` is something in the bin. That is not put into it again, but deleted or
    /// overwritten for good. Not the bin itself, see [`is_in`](Self::is_in).
    pub async fn is_exempt(&self, fs: &dyn RemoteFileSystem, path: &str) -> CoreResult<bool> {
        let bin = self.locate(fs).await?;
        let path = remote(absolute_remote_path(fs, path).await)?;
        Ok(bin.relation(&path) == Relation::InBin)
    }

    /// Whether `path` is the bin itself or a directory that has it in it. [`take`](Self::take)
    /// refuses these, and they must not be deleted for good instead.
    pub async fn is_in(&self, fs: &dyn RemoteFileSystem, path: &str) -> CoreResult<bool> {
        let bin = self.locate(fs).await?;
        let path = remote(absolute_remote_path(fs, path).await)?;
        Ok(bin.relation(&path) == Relation::HasBin)
    }

    /// Moves a file, a link (not what it leads to) or a whole directory into the bin, which is
    /// created when it is missing. Never replaces anything there. Returns the new path. After an
    /// error, `path` is still where it was, unless the error tells another place. The bin itself,
    /// a directory that has it in it, and what is in it already are refused.
    pub async fn take(&self, fs: &dyn RemoteFileSystem, path: &str) -> CoreResult<String> {
        self.take_known(fs, path, &mut Moving::default(), true).await
    }

    /// Fails when the bin would be a root or the home directory, as everything would be in it.
    /// Puts a copy of what is in a file now into the bin, before it is written without the transfer
    /// engine. The file stays as it is, with its owner and permissions. Returns the path of the copy,
    /// `None` when there is no file yet, or when it is in the bin. After an error it must not be
    /// written.
    pub async fn keep(&self, fs: &dyn RemoteFileSystem, path: &str) -> CoreResult<Option<String>> {
        match remote(fs.stat(path).await) {
            Ok(entry) if entry.is_dir() => {
                return Err(CoreError::InvalidPath(format!("'{path}' is a directory")));
            }
            Ok(_) => {}
            Err(e) if is_missing(&e) => return Ok(None),
            Err(e) => return Err(e),
        }
        if self.is_exempt(fs, path).await? {
            return Ok(None);
        }
        self.keep_copy(fs, path, path, &mut Moving::default()).await.map(Some)
    }

    pub(crate) async fn locate(&self, fs: &dyn RemoteFileSystem) -> CoreResult<BinDir> {
        let is_local = fs.protocol() == Protocol::Local;
        let is_absolute = if is_local {
            Path::new(&self.dir).is_absolute()
        } else {
            self.dir.starts_with('/')
        };
        let home = home_dir(fs, is_absolute).await?;
        let path = if is_absolute {
            self.dir.clone()
        } else {
            let Some(home) = &home else {
                return Err(CoreError::InvalidPath(format!(
                    "The recycle bin '{}' has to be an absolute path, because the home directory \
                     is not known",
                    self.dir
                )));
            };
            child_path(is_local, home, &self.dir)
        };
        let path = if is_local { path } else { normalize_remote_path(&path) };
        let bin = BinDir {
            key: path_key(is_local, &path),
            path,
            is_local,
        };
        let is_home = home.is_some_and(|home| bin.spelled(&home) == bin.spelled(&bin.path));
        if is_home || bin.is_root() {
            return Err(CoreError::InvalidPath(format!(
                "'{}' cannot be the recycle bin, because it is {}",
                bin.path,
                if is_home { "the home directory" } else { "a root directory" }
            )));
        }
        Ok(bin)
    }

    /// Like [`take`](Self::take). `moving` belongs to this file only and is passed again when it is
    /// repeated after a lost connection, so that a file that was moved is found. An error is
    /// `NotFound` only if the file does not exist.
    pub(crate) async fn take_known(
        &self,
        fs: &dyn RemoteFileSystem,
        path: &str,
        moving: &mut Moving,
        takes_dirs: bool,
    ) -> CoreResult<String> {
        let bin = self.locate(fs).await?;
        let from = remote(absolute_remote_path(fs, path).await)?;
        let reason = match bin.relation(&from) {
            Relation::None => None,
            Relation::InBin => Some("it is in it already"),
            Relation::HasBin => Some("that is the same directory or in it"),
        };
        if let Some(reason) = reason {
            return Err(CoreError::InvalidPath(format!(
                "'{path}' cannot be moved to the recycle bin '{}', because {reason}",
                bin.path
            )));
        }
        let source = remote(fs.lstat(&from).await);
        if let Some(to) = moving.pending().map(str::to_string) {
            match &source {
                Err(e) if is_missing(e) => {
                    let was_moved = exists(fs, &to).await?;
                    moving.to = None;
                    if was_moved {
                        return Ok(to);
                    }
                }
                Err(_) => {}
                // It was not moved. A server that copies it may have left something there.
                Ok(_) => moving.to = None,
            }
        }
        let source = source?;
        if source.kind == EntryKind::Directory && !takes_dirs {
            return Err(CoreError::InvalidPath(format!("'{path}' has become a directory")));
        }
        bin.make(fs).await.map_err(unlike_missing_source)?;
        let is_dir = source.kind == EntryKind::Directory;
        let to = bin.free_name(fs, &from, is_dir).await.map_err(unlike_missing_source)?;
        let new_path = to.path.clone();
        if is_dir && fs.protocol() == Protocol::S3 {
            move_folder(fs, &from, &new_path).await?;
            info!(path = %from, to = %new_path, "Moved to the recycle bin");
            return Ok(new_path);
        }
        moving.to = Some(to);
        let Err(error) = remote(fs.rename(&from, &new_path, false).await) else {
            moving.to = None;
            info!(path = %from, to = %new_path, "Moved to the recycle bin");
            return Ok(new_path);
        };

        // The answer may have been lost, or the file system has asked again and was refused, as it
        // was done already.
        let is_left = exists(fs, &from).await;
        let has_arrived = exists(fs, &new_path).await;
        let note = match (is_left, has_arrived) {
            (Ok(false), Ok(true)) => {
                moving.to = None;
                return Ok(new_path);
            }
            (Ok(true), Ok(false)) => {
                moving.to = None;
                return Err(unlike_missing_source(error));
            }
            (Ok(true), Ok(true)) => {
                moving.to = None;
                format!("A copy of '{from}' may be in '{new_path}'")
            }
            (Ok(false), Ok(false)) => {
                moving.to = None;
                format!("'{from}' is neither there any more nor in '{new_path}'")
            }
            (Err(unknown), _) | (_, Err(unknown)) => {
                let note = format!("It is not known whether '{from}' was moved to '{new_path}'");
                // Then it is worth repeating.
                let error = if is_session_error(&unknown) { unknown } else { error };
                return Err(with_note(unlike_missing_source(error), &note));
            }
        };
        Err(with_note(unlike_missing_source(error), &note))
    }

    /// Puts a copy of a file into the bin, for one that has to stay where it is. `path` is the file
    /// itself, and `name_of` is the path whose name the copy gets. See also
    /// [`take_known`](Self::take_known).
    pub(crate) async fn keep_copy(
        &self,
        fs: &dyn RemoteFileSystem,
        path: &str,
        name_of: &str,
        moving: &mut Moving,
    ) -> CoreResult<String> {
        let bin = self.locate(fs).await?;
        let from = remote(absolute_remote_path(fs, path).await)?;
        let source = remote(fs.stat(&from).await)?;
        bin.make(fs).await.map_err(unlike_missing_source)?;
        if moving.to.is_none() {
            let to = bin.free_name(fs, name_of, false).await.map_err(unlike_missing_source)?;
            moving.to = Some(to);
        }
        // After a lost connection the incomplete copy is replaced.
        let to = moving.pending().unwrap_or_default().to_string();
        let copied = async {
            let is_copied = match remote(fs.copy_remote(&from, &to).await) {
                Err(CoreError::UnsupportedCapability(_)) => false,
                Err(e) => return Err(e),
                Ok(()) => {
                    // A copy of a link would lead to the new content.
                    let is_link = remote(fs.lstat(&to).await)?.kind == EntryKind::Symlink;
                    if is_link {
                        remote(fs.remove_file(&to).await)?;
                    }
                    !is_link
                }
            };
            if !is_copied {
                copy_through_here(fs, &from, &source, &to).await?;
            }
            let copy = remote(fs.stat(&to).await)?;
            if copy.size != source.size {
                return Err(CoreError::Protocol(format!(
                    "Only {} of {} bytes of '{from}' were copied to the recycle bin",
                    copy.size, source.size
                )));
            }
            Ok(())
        };
        match copied.await {
            Ok(()) => {
                moving.to = None;
                info!(path = %from, to = %to, "Copied to the recycle bin");
                Ok(to)
            }
            Err(e) if is_session_error(&e) => Err(e),
            Err(e) => {
                let _ = fs.remove_file(&to).await;
                moving.to = None;
                Err(unlike_missing_source(e))
            }
        }
    }
}

/// S3 has no folders that could be renamed, so what is in one is moved piece by piece. Nothing is
/// deleted: after an error, each file is either in the old place or in the new one.
async fn move_folder(fs: &dyn RemoteFileSystem, from: &str, to: &str) -> CoreResult<()> {
    let mut waiting = vec![(from.to_string(), to.to_string())];
    let mut emptied = Vec::new();
    let mut has_moved = false;
    let moved = async {
        while let Some((dir, new_dir)) = waiting.pop() {
            let entries = remote(fs.list_dir(&dir).await)?;
            if entries.is_empty() {
                remote(fs.mkdir(&new_dir).await)?;
                has_moved = true;
            }
            for entry in entries {
                let new_path = join_remote_path(&new_dir, &entry.name);
                if entry.is_dir() {
                    waiting.push((entry.full_path, new_path));
                } else {
                    remote(fs.rename(&entry.full_path, &new_path, false).await)?;
                    has_moved = true;
                }
            }
            emptied.push(dir);
        }
        // Subfolders come last. A folder without a key of its own is gone with its last file.
        for dir in emptied.iter().rev() {
            match remote(fs.remove_dir(dir, false).await) {
                Err(e) if !is_missing(&e) => return Err(e),
                _ => {}
            }
        }
        Ok(())
    };
    moved.await.map_err(|e| {
        let error = unlike_missing_source(e);
        if has_moved {
            with_note(error, &format!("A part of '{from}' is in '{to}' already"))
        } else {
            error
        }
    })
}

/// For a server that cannot copy files.
async fn copy_through_here(
    fs: &dyn RemoteFileSystem,
    from: &str,
    source: &RemoteEntry,
    to: &str,
) -> CoreResult<()> {
    let mut file = tokio::fs::File::from_std(tempfile::tempfile()?);
    // One after the other, because a connection of FTP can do only one thing at a time.
    {
        let mut reader = remote(fs.open_read(from, 0).await)?;
        let copied = tokio::io::copy(&mut reader, &mut file).await;
        copied.map_err(CoreError::from_remote_stream)?;
    }
    file.flush().await?;
    file.rewind().await?;
    {
        let mut writer = remote(fs.open_write_sized(to, 0, true, source.size).await)?;
        let copied = tokio::io::copy(&mut file, &mut writer).await;
        copied.map_err(CoreError::from_remote_stream)?;
        writer.shutdown().await.map_err(CoreError::from_remote_stream)?;
    }
    // Others must not be able to read more than before.
    if let Some(mode) = source.permissions.map(|permissions| permissions.mode()) {
        if fs.capabilities().contains(FsCapabilities::CHMOD) {
            if let Err(e) = fs.chmod(to, mode).await {
                warn!(path = %to, error = %e, "Cannot set the permissions of a file in the recycle bin");
            }
        }
    }
    if let Some(modified) = source.modified {
        let _ = fs.set_modified(to, modified).await;
    }
    Ok(())
}

/// What is known about a file on its way to the bin.
#[derive(Default)]
pub(crate) struct Moving {
    /// Where it may be already.
    to: Option<NewName>,
}

impl Moving {
    /// Where the file was being moved to when the connection was lost.
    pub(crate) fn pending(&self) -> Option<&str> {
        self.to.as_ref().map(|to| to.path.as_str())
    }
}

/// Names that transfers of this process are going to use. Another one that runs at the same time
/// would find them free as well, and not every server refuses to replace a file.
static NEW_NAMES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

struct NewName {
    path: String,
    key: String,
}

impl NewName {
    fn reserve(fs: &dyn RemoteFileSystem, path: String) -> Option<Self> {
        let key = format!("{:?}\n{}\n{}", fs.protocol(), fs.server_identity(), path.to_lowercase());
        let mut names = NEW_NAMES.lock().unwrap_or_else(PoisonError::into_inner);
        // Not `then_some`: what is dropped takes the lock, and gives the name of another one free.
        if !names.insert(key.clone()) {
            return None;
        }
        Some(Self { path, key })
    }
}

impl Drop for NewName {
    fn drop(&mut self) {
        NEW_NAMES.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.key);
    }
}

/// Home directories by servers and accounts, so that it is not asked for with every file.
static HOMES: Mutex<BTreeMap<String, Option<String>>> = Mutex::new(BTreeMap::new());

/// `None` when it is not known. If it `is_optional`, only the end of the session is an error.
async fn home_dir(fs: &dyn RemoteFileSystem, is_optional: bool) -> CoreResult<Option<String>> {
    let server = fs.server_identity();
    let known = HOMES.lock().unwrap_or_else(PoisonError::into_inner).get(&server).cloned();
    if let Some(home) = known {
        return Ok(home);
    }
    let home = match remote(fs.home_dir().await) {
        Err(e) if is_optional && !is_session_error(&e) => return Ok(None),
        home => home?,
    };
    // Servers without a name cannot be told apart.
    if !server.is_empty() {
        let mut homes = HOMES.lock().unwrap_or_else(PoisonError::into_inner);
        homes.insert(server, home.clone());
    }
    Ok(home)
}

/// How a path relates to the bin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relation {
    None,
    InBin,
    /// It is the bin, or the bin is in it.
    HasBin,
}

/// Where a [`RecycleBin`] is.
#[derive(Debug, Clone)]
pub(crate) struct BinDir {
    path: String,
    key: String,
    is_local: bool,
}

impl BinDir {
    /// The case of letters matters: a path that differs in it may be another directory, whose files
    /// must not be deleted for good. Where it is the same one, they just get into the bin again.
    fn relation(&self, path: &str) -> Relation {
        let (bin, path) = (self.spelled(&self.path), self.spelled(path));
        if is_within(&bin, &path) {
            Relation::HasBin
        } else if is_within(&path, &bin) {
            Relation::InBin
        } else {
            Relation::None
        }
    }

    fn spelled(&self, path: &str) -> String {
        if self.is_local && cfg!(windows) {
            path_key(true, path)
        } else {
            normalize_remote_path(path)
        }
    }

    fn is_root(&self) -> bool {
        // Of a drive or of a share as well.
        let is_drive = self.key.rsplit_once('/').is_some_and(|(up, name)| up.is_empty() && name.ends_with(':'));
        self.key == "/"
            || (self.is_local
                && ((cfg!(windows) && is_drive) || Path::new(&self.path).parent().is_none()))
    }

    /// Whether the absolute path is the bin or something in it, whatever the case of letters.
    pub(crate) fn holds(&self, path: &str) -> bool {
        is_within(&path_key(self.is_local, path), &self.key)
    }

    /// Whether the absolute path is a directory that has the bin in it, whatever the case of letters.
    pub(crate) fn is_below(&self, path: &str) -> bool {
        let path = path_key(self.is_local, path);
        path != self.key && is_within(&self.key, &path)
    }

    /// Path of the bin relative to a directory that has it in it, in lower case.
    pub(crate) fn relative_to(&self, dir: &str) -> Option<&str> {
        if !self.is_below(dir) {
            return None;
        }
        let dir = path_key(self.is_local, dir);
        Some(self.key[dir.len()..].trim_start_matches('/'))
    }

    /// Creates it with its parents, unless it exists.
    async fn make(&self, fs: &dyn RemoteFileSystem) -> CoreResult<()> {
        let is_dir = |entry: &RemoteEntry| matches!(entry.kind, EntryKind::Directory | EntryKind::Symlink);
        let mut missing = Vec::new();
        let mut dir = self.path.clone();
        loop {
            match remote(fs.stat(&dir).await) {
                Ok(entry) if is_dir(&entry) => break,
                Ok(_) => return Err(CoreError::InvalidPath(format!("'{dir}' is not a directory"))),
                Err(e) if is_missing(&e) => {}
                Err(e) if missing.is_empty() || is_session_error(&e) => return Err(e),
                // Parents that may not be looked at can exist nevertheless.
                Err(_) => break,
            }
            let parent = parent_remote_path(&dir);
            let is_last = self.is_local || parent == dir;
            missing.push(std::mem::replace(&mut dir, parent));
            if is_last {
                break;
            }
        }
        for dir in missing.into_iter().rev() {
            let Err(refused) = remote(fs.mkdir(&dir).await) else {
                continue;
            };
            // Another transfer may have created it.
            match remote(fs.stat(&dir).await) {
                Ok(entry) if is_dir(&entry) => {}
                Err(e) if is_session_error(&e) => return Err(e),
                _ => return Err(refused),
            }
        }
        Ok(())
    }

    /// A path for what was `path`, with nothing there.
    async fn free_name(
        &self,
        fs: &dyn RemoteFileSystem,
        path: &str,
        is_dir: bool,
    ) -> CoreResult<NewName> {
        let separators: &[char] = if self.is_local && cfg!(windows) { &['/', '\\'] } else { &['/'] };
        let name = path.trim_end_matches(separators).rsplit(separators).next().unwrap_or_default();
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
        for number in 0..MAX_SAME_NAMES {
            let new_name = name_in_bin(name, is_dir, &stamp, number);
            let new_path = child_path(self.is_local, &self.path, &new_name);
            let Some(reserved) = NewName::reserve(fs, new_path) else {
                continue;
            };
            if !exists(fs, &reserved.path).await? {
                return Ok(reserved);
            }
        }
        Err(CoreError::AlreadyExists(format!(
            "'{name}' has too many versions in the recycle bin '{}'",
            self.path
        )))
    }
}

async fn exists(fs: &dyn RemoteFileSystem, path: &str) -> CoreResult<bool> {
    match remote(fs.lstat(path).await) {
        Ok(_) => Ok(true),
        Err(e) if is_missing(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// That something else is missing must not look as if the file did not exist any more.
fn unlike_missing_source(error: CoreError) -> CoreError {
    if is_missing(&error) {
        CoreError::Protocol(error.to_string())
    } else {
        error
    }
}

fn child_path(is_local: bool, dir: &str, name: &str) -> String {
    if is_local {
        Path::new(dir).join(name).to_string_lossy().into_owned()
    } else {
        join_remote_path(dir, name)
    }
}

/// The same for all spellings of an absolute path. The case is ignored, because some servers do so.
fn path_key(is_local: bool, path: &str) -> String {
    if is_local && cfg!(windows) {
        let path = path.replace('\\', "/");
        let path = path.strip_prefix("//?/").unwrap_or(&path);
        return normalize_remote_path(path.strip_prefix("UNC/").unwrap_or(path)).to_lowercase();
    }
    normalize_remote_path(path).to_lowercase()
}

/// Both are keys.
fn is_within(path: &str, dir: &str) -> bool {
    dir == "/" || path.strip_prefix(dir).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// `name.ext` becomes `name-stamp.ext`. The beginning is cut if that is too long.
fn name_in_bin(name: &str, is_dir: bool, stamp: &str, number: u32) -> String {
    let number = if number == 0 { String::new() } else { format!(" ({number})") };
    let size = |text: &str| encode_name(text).len();
    let (stem, ext) = match name.rfind('.') {
        // Not the dots at the beginning of a hidden file, nor one at the end.
        Some(dot)
            if !is_dir
                && dot + 1 < name.len()
                && !name[..dot].trim_start_matches('.').is_empty()
                && size(&name[dot..]) <= MAX_NAME / 2 =>
        {
            name.split_at(dot)
        }
        _ => (name, ""),
    };
    let end = format!("-{stamp}{number}{ext}");
    let mut room = MAX_NAME.saturating_sub(size(&end));
    let mut new_name = String::with_capacity(stem.len() + end.len());
    for c in stem.chars() {
        // A byte that is not UTF-8 is a single one on the server.
        let Some(left) = room.checked_sub(size(c.encode_utf8(&mut [0; 4]))) else {
            break;
        };
        room = left;
        new_name.push(c);
    }
    new_name + &end
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::mem::MemFs;
    use crate::fs::RepeatPolicy;
    use crate::local::LocalFileSystem;
    use crate::transfer::hooked::{in_dir, HookedFs};
    use std::future::ready;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn bin(dir: &str) -> RecycleBin {
        RecycleBin::new(dir).unwrap()
    }

    #[test]
    fn names_in_the_bin_are_made_as_in_the_original() {
        let name = |name: &str, is_dir, number| name_in_bin(name, is_dir, "20261228-135415", number);
        assert_eq!(name("a.txt", false, 0), "a-20261228-135415.txt");
        assert_eq!(name("a.tar.gz", false, 0), "a.tar-20261228-135415.gz");
        assert_eq!(name("a.txt", false, 2), "a-20261228-135415 (2).txt");
        assert_eq!(name("Makefile", false, 0), "Makefile-20261228-135415");
        assert_eq!(name(".bashrc", false, 0), ".bashrc-20261228-135415");
        assert_eq!(name(".conf.d", false, 0), ".conf-20261228-135415.d");
        assert_eq!(name("..a", false, 0), "..a-20261228-135415");
        assert_eq!(name("end.", false, 0), "end.-20261228-135415");
        assert_eq!(name("site.d", true, 0), "site.d-20261228-135415");
        assert_eq!(name("site.d", true, 1), "site.d-20261228-135415 (1)");
    }

    #[test]
    fn long_names_are_cut_to_what_a_server_allows() {
        let long_ext = format!("a.{}", "x".repeat(250));
        let raw = crate::names::decode_name(&[b"\xb2\xe2".repeat(120), b".txt".to_vec()].concat());
        for old in [&"ế".repeat(84), &format!("{}.txt", "a".repeat(251)), &long_ext, &raw] {
            for number in [0, 999] {
                let new = name_in_bin(old, false, "20261228-135415", number);
                let size = encode_name(&new).len();
                assert!((253..=MAX_NAME).contains(&size), "{size} {new}");
                assert!(new.contains("-20261228-135415"), "{new}");
            }
        }
        assert!(name_in_bin(&raw, false, "20261228-135415", 0).ends_with("-20261228-135415.txt"));
        // Bytes that are not UTF-8 count once.
        let short = crate::names::decode_name(&b"\xb2\xe2".repeat(100));
        assert!(name_in_bin(&short, false, "20261228-135415", 0).starts_with(&short));
    }

    #[tokio::test]
    async fn everything_gets_there_and_nothing_is_replaced() {
        let fs = MemFs::new();
        fs.dir("/www");
        for content in [b"1", b"2", b"3"] {
            fs.file("/www/a.txt", content);
            fs.set_mode("/www/a.txt", 0o600);
            let new = bin("/deep/er/trash/").take(&fs, "/www/a.txt").await.unwrap();
            assert!(new.starts_with("/deep/er/trash/a-") && new.ends_with(".txt"), "{new}");
            assert_eq!((fs.data(&new).unwrap(), fs.mode(&new)), (content.to_vec(), 0o600));
            assert!(!fs.exists("/www/a.txt"));
        }
        assert_eq!(in_dir(&fs, "/deep/er/trash").await.len(), 3);

        fs.file("/www/real", b"content");
        fs.link("/www/link", "real");
        let link = bin("/trash").take(&fs, "/www/link").await.unwrap();
        assert!(fs.is_link(&link) && fs.exists("/www/real"));
        let error = bin("/trash").take(&fs, "/www/link").await.unwrap_err();
        assert!(matches!(error, CoreError::NotFound(_)), "{error}");
        // A file is where the bin should be.
        let error = bin("/www/real").take(&fs, "/trash").await.unwrap_err();
        assert!(matches!(error, CoreError::InvalidPath(_)), "{error}");
        assert!(fs.exists("/trash"));
    }

    #[tokio::test]
    async fn folder_of_s3_is_moved_piece_by_piece_and_nothing_is_lost() {
        let names = ["1", "sub/2", "sub/deep/3"];
        for refused in [None, Some("/b/www/sub/deep/3")] {
            let mut fs = HookedFs::new(move |operation, path| {
                let is_refused = operation == "rename" && Some(path) == refused;
                let refusal = CoreError::PermissionDenied(path.into());
                Box::pin(ready(if is_refused { Err(refusal) } else { Ok(()) }))
            });
            fs.fs.protocol = Protocol::S3;
            for dir in ["/b", "/b/www", "/b/www/sub", "/b/www/sub/deep", "/b/www/empty"] {
                fs.fs.dir(dir);
            }
            for name in names {
                fs.fs.file(&format!("/b/www/{name}"), name.as_bytes());
            }
            let taken = bin("/b/trash").take(&fs, "/b/www").await;
            let Some(refused) = refused else {
                let new = taken.unwrap();
                for name in names {
                    assert_eq!(fs.fs.data(&format!("{new}/{name}")).unwrap(), name.as_bytes());
                }
                assert!(fs.fs.exists(&format!("{new}/empty")) && !fs.fs.exists("/b/www"));
                continue;
            };
            let error = taken.unwrap_err().to_string();
            assert!(error.contains("is in '/b/trash/www-"), "{error}");
            assert_eq!(fs.fs.data(refused).unwrap(), b"sub/deep/3");
        }
    }

    #[tokio::test]
    async fn local_directory_is_moved_as_a_whole() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("site.d/sub")).unwrap();
        std::fs::write(dir.path().join("site.d/sub/a"), b"content").unwrap();
        let fs = LocalFileSystem::new(dir.path());
        let trash = bin(&dir.path().join("x/trash").to_string_lossy());
        let path = dir.path().join("site.d").to_string_lossy().into_owned();
        let new = trash.take(&fs, &path).await.unwrap();
        assert!(Path::new(&new).file_name().unwrap().to_string_lossy().starts_with("site.d-"));
        assert_eq!(std::fs::read(Path::new(&new).join("sub/a")).unwrap(), b"content");
        assert!(!Path::new(&path).exists());
        assert!(trash.is_exempt(&fs, &new).await.unwrap(), "{new}");
        let upper = dir.path().join("x").to_string_lossy().to_uppercase();
        assert_eq!(trash.is_in(&fs, &upper).await.unwrap(), cfg!(windows), "{upper}");
        assert!(!trash.is_exempt(&fs, &upper).await.unwrap(), "{upper}");
        assert!(!trash.is_exempt(&fs, "x/trash2").await.unwrap());
        assert!(trash.is_exempt(&fs, "x/trash/a").await.unwrap());
        assert!(matches!(bin("trash").take(&fs, &new).await, Err(CoreError::InvalidPath(_))));
    }

    #[tokio::test]
    async fn file_that_is_written_directly_leaves_a_copy() {
        let fs = MemFs::new();
        fs.file("/a.txt", b"old");
        fs.link("/link", "a.txt");
        let trash = bin("/trash");
        assert_eq!(trash.keep(&fs, "/new.txt").await.unwrap(), None);
        for path in ["/a.txt", "/link"] {
            let copy = trash.keep(&fs, path).await.unwrap().unwrap();
            assert_eq!(fs.data(&copy).unwrap(), b"old");
            assert!(!fs.is_link(&copy) && fs.data("/a.txt").unwrap() == b"old");
            assert_eq!(trash.keep(&fs, &copy).await.unwrap(), None, "it is in there already");
        }
        // A file is where the bin should be.
        assert!(bin("/a.txt/x").keep(&fs, "/a.txt").await.is_err());
        assert_eq!(fs.data("/a.txt").unwrap(), b"old");
    }

    #[tokio::test]
    async fn directory_that_differs_only_in_case_is_not_the_bin() {
        let fs = MemFs::new();
        fs.dir("/Trash");
        fs.file("/Trash/a.txt", b"a");
        let new = bin("/trash").take(&fs, "/Trash/a.txt").await.unwrap();
        assert!(new.starts_with("/trash/a-"), "{new}");
        assert!(fs.exists("/Trash") && !fs.exists("/Trash/a.txt"));
    }

    #[tokio::test]
    async fn only_what_is_in_the_bin_is_exempt() {
        let mut fs = HookedFs::without_hooks();
        fs.home = Some("/home/me".into());
        for dir in ["/home/me/.trash", ".trash", "./x/../.trash/"] {
            let bin = bin(dir);
            for path in ["/home/me/.trash/a", "/home/me/.trash/a/b/"] {
                assert!(bin.is_exempt(&fs, path).await.unwrap(), "{dir} {path}");
                assert!(!bin.is_in(&fs, path).await.unwrap(), "{dir} {path}");
            }
            for path in ["/", "/home", "/home/me/", "/home/me/.trash", "/home/me/x/../.trash/"] {
                assert!(!bin.is_exempt(&fs, path).await.unwrap(), "{dir} {path}");
                assert!(bin.is_in(&fs, path).await.unwrap(), "{dir} {path}");
            }
            for path in ["/home/me/.trash2", "/home/me/a", "/home/mee", "/.trash", "/home/me/.Trash/a"] {
                assert!(!bin.is_exempt(&fs, path).await.unwrap(), "{dir} {path}");
                assert!(!bin.is_in(&fs, path).await.unwrap(), "{dir} {path}");
            }
        }
        fs.fs.dir("/trash");
        fs.fs.file("/trash/a", b"old");
        for path in ["/trash/a", "/trash", "/"] {
            let error = bin("/trash").take(&fs, path).await.unwrap_err();
            assert!(matches!(error, CoreError::InvalidPath(_)), "{error}");
        }
        assert_eq!(in_dir(&fs.fs, "/trash").await, [("a".to_string(), b"old".to_vec())]);

        // It is not guessed where the home directory is.
        fs.home = None;
        fs.fs.file("/a", b"old");
        assert!(bin(".trash").is_exempt(&fs, "/a").await.is_err());
        assert!(bin(".trash").take(&fs, "/a").await.is_err());
        assert!(fs.fs.exists("/a"));
    }

    #[tokio::test]
    async fn answer_lost_after_the_move_is_no_failure() {
        let mut server = MemFs::new();
        server.repeat_policy = RepeatPolicy::Times(1);
        let server = Arc::new(server);
        let source = Arc::clone(&server);
        let connect = move || -> futures::future::BoxFuture<'static, CoreResult<Arc<dyn RemoteFileSystem>>> {
            let fs: Arc<dyn RemoteFileSystem> = Arc::new(source.connection());
            Box::pin(ready(Ok(fs)))
        };
        let fs = crate::ReconnectingFileSystem::connect(Arc::new(connect)).await.unwrap();
        server.file("/a.txt", b"old");
        server.drop_answers_to_rename(1);
        // The rename is repeated there and does not find the file any more.
        let new = bin("/trash").take(&fs, "/a.txt").await.unwrap();
        assert_eq!(server.data(&new).unwrap(), b"old");
        assert_eq!(in_dir(&server, "/trash").await.len(), 1);
        assert!(!server.exists("/a.txt"));
    }

    #[tokio::test]
    async fn move_without_an_answer_is_told_apart_from_one_that_was_not_done() {
        // Lost before the server has got it.
        let fs = HookedFs::failing("rename", "/a.txt", CoreError::ConnectionLost);
        fs.fs.file("/a.txt", b"old");
        let mut moving = Moving::default();
        let result = bin("/trash").take_known(&fs, "/a.txt", &mut moving, false).await;
        assert!(matches!(result, Err(CoreError::ConnectionLost(_))), "{result:?}");
        assert!(moving.pending().is_none() && fs.fs.exists("/a.txt"));
        assert!(in_dir(&fs.fs, "/trash").await.is_empty());

        // Lost after that, and there is nobody to ask.
        let is_away = Arc::new(AtomicBool::new(false));
        let away = Arc::clone(&is_away);
        let fs = HookedFs::new(move |operation, _| {
            if operation == "rename" {
                away.store(true, Ordering::SeqCst);
            }
            let is_lost = operation == "lstat" && away.load(Ordering::SeqCst);
            let lost = || CoreError::ConnectionLost("simulated drop".into());
            Box::pin(ready(if is_lost { Err(lost()) } else { Ok(()) }))
        });
        fs.fs.file("/a.txt", b"old");
        fs.fs.drop_answers_to_rename(1);
        let error =
            bin("/trash").take_known(&fs, "/a.txt", &mut moving, false).await.unwrap_err();
        let to = moving.pending().unwrap().to_string();
        assert!(matches!(error, CoreError::ConnectionLost(_)), "{error}");
        assert!(error.to_string().contains(&format!("'{to}'")), "{error}");

        // It is found there, and what has its name now is not moved instead.
        is_away.store(false, Ordering::SeqCst);
        let new = bin("/trash").take_known(&fs, "/a.txt", &mut moving, false).await.unwrap();
        assert_eq!(new, to);
        assert!(moving.pending().is_none());
        assert_eq!(in_dir(&fs.fs, "/trash").await.len(), 1);
    }

    #[tokio::test]
    async fn refusal_leaves_the_file_where_it_was() {
        for operation in ["mkdir", "rename", "stat"] {
            // Not even `NotFound` may look as if the file was gone.
            for error in [CoreError::PermissionDenied, CoreError::NotFound] {
                let fs = HookedFs::new(move |op, path| {
                    let is_refused = op == operation && path != "/trash/x";
                    Box::pin(ready(if is_refused { Err(error("refused".into())) } else { Ok(()) }))
                });
                fs.fs.file("/a.txt", b"old");
                match bin("/trash").take(&fs, "/a.txt").await {
                    // Then the directory is only created.
                    Ok(_) => assert_eq!(operation, "stat"),
                    Err(e) => {
                        assert!(!matches!(e, CoreError::NotFound(_)), "{operation}: {e}");
                        assert_eq!(fs.fs.data("/a.txt").unwrap(), b"old");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn names_are_not_shared_by_moves_at_the_same_time() {
        // All of them look for a free name before the first one has moved its file.
        let fs = Arc::new(HookedFs::new(|operation, _| {
            Box::pin(async move {
                if operation == "rename" {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Ok(())
            })
        }));
        fs.fs.dir("/trash");
        let mut moves = Vec::new();
        for number in 0..5 {
            fs.fs.dir(&format!("/{number}"));
            let path = format!("/{number}/index.html");
            fs.fs.file(&path, path.as_bytes());
            let fs = Arc::clone(&fs);
            moves.push(tokio::spawn(async move { bin("/trash").take(fs.as_ref(), &path).await }));
        }
        for result in futures::future::join_all(moves).await {
            result.unwrap().unwrap();
        }
        let mut contents: Vec<_> =
            in_dir(&fs.fs, "/trash").await.into_iter().map(|(_, content)| content).collect();
        contents.sort();
        contents.dedup();
        assert_eq!(contents.len(), 5);
    }

    #[tokio::test]
    async fn copy_is_made_also_where_the_server_cannot_do_it() {
        for copies in [true, false] {
            let mut fs = HookedFs::without_hooks();
            fs.copies = copies;
            let content = vec![7u8; 200_000];
            fs.fs.file("/a.txt", &content);
            fs.fs.set_mode("/a.txt", 0o600);
            fs.fs.link("/link", "a.txt");
            // A copied link would lead to the new content.
            for path in ["/a.txt", "/link"] {
                let mut moving = Moving::default();
                let copy = bin("/trash").keep_copy(&fs, path, path, &mut moving).await.unwrap();
                assert!(moving.pending().is_none() && !fs.fs.is_link(&copy));
                assert!(fs.fs.data(&copy).unwrap() == content, "{copies} {path}");
                assert_eq!(fs.fs.mode(&copy), 0o600);
            }
            assert!(fs.fs.data("/a.txt").unwrap() == content);
        }

        // An incomplete one does not stay, unless the connection is lost.
        for (refusal, left) in [(Some(std::io::ErrorKind::Other), 0), (None, 1)] {
            let fs = HookedFs::without_hooks();
            fs.fs.file("/a.txt", &[7; 1000]);
            match refusal {
                Some(kind) => fs.fs.refuse_writes_after(500, kind),
                None => fs.fs.lose_connection_after(Some(500), None),
            }
            let mut moving = Moving::default();
            let bin = bin("/trash");
            assert!(bin.keep_copy(&fs, "/a.txt", "/a.txt", &mut moving).await.is_err());
            assert_eq!(in_dir(&fs.fs, "/trash").await.len(), left);
            let fs = &fs.fs;
            fs.lose_connection_after(None, None);
            let copy = bin.keep_copy(fs, "/a.txt", "/a.txt", &mut moving).await.unwrap();
            assert_eq!(fs.data(&copy).unwrap(), [7; 1000]);
            assert_eq!(in_dir(fs, "/trash").await.len(), 1);
        }
    }

    #[tokio::test]
    async fn root_or_home_directory_cannot_be_the_bin() {
        let mut fs = HookedFs::without_hooks();
        fs.home = Some("/home/me/".into());
        fs.fs.file("/a", b"old");
        for dir in ["/", "//", "/x/..", ".", "/home/me", "/home/me/", "../me"] {
            for result in [bin(dir).is_exempt(&fs, "/a").await, bin(dir).is_in(&fs, "/a").await] {
                assert!(matches!(result, Err(CoreError::InvalidPath(_))), "{dir}: {result:?}");
            }
            assert!(bin(dir).take(&fs, "/a").await.is_err(), "{dir}");
        }
        assert!(fs.fs.exists("/a"));
        assert!(bin("/home").take(&fs, "/a").await.is_ok());

        let local = LocalFileSystem::new("/");
        let roots: &[&str] =
            if cfg!(windows) { &["C:\\", "c:/", "C:\\x\\..", r"\\?\C:\"] } else { &["/", "/x/.."] };
        for dir in roots {
            assert!(bin(dir).is_exempt(&local, "x").await.is_err(), "{dir}");
        }
    }

    #[tokio::test]
    async fn home_directory_is_asked_for_only_once() {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let mut fs = HookedFs::new(move |operation, _| {
            count.fetch_add(usize::from(operation == "home_dir"), Ordering::SeqCst);
            Box::pin(ready(Ok(())))
        });
        fs.fs.server = "home_directory_is_asked_for_only_once".into();
        fs.home = Some("/home/me".into());
        for dir in ["/trash", ".trash", "/home/me/.trash"] {
            assert!(!bin(dir).is_exempt(&fs, "/a").await.unwrap());
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }
}
