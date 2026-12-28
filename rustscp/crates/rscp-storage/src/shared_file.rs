//! Files that several running copies of the program read and write.

use crate::error::{StorageError, StorageResult};
use crate::sites::atomic_write;
use serde::Serialize;
use serde_json::Value;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// How long a window waits for another one that is writing the same file.
pub(crate) const LOCK_LIMIT: Duration = Duration::from_secs(5);
/// A damaged file is kept under this suffix and the time.
pub(crate) const DAMAGED_SUFFIX: &str = "damaged-";

/// Keeps other processes from writing a file, see [`lock_for_writing`].
pub(crate) struct FileLock {
    file: File,
    /// Others are kept out. Some network drives have no locks.
    pub is_exclusive: bool,
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Windows may take a while to release the lock of a file that was only closed.
        let _ = self.file.unlock();
    }
}

pub(crate) fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(suffix);
    path.with_file_name(name)
}

/// Locks `path` for reading it, merging and writing it back. The lock is on a separate file, because
/// the file itself is replaced by every write.
pub(crate) fn lock_for_writing(path: &Path, limit: Duration) -> StorageResult<FileLock> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(sibling(path, "lock"))?;
    let start = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => {
                return Ok(FileLock {
                    file,
                    is_exclusive: true,
                });
            }
            Err(TryLockError::WouldBlock) if start.elapsed() < limit => {
                sleep(Duration::from_millis(50));
            }
            Err(TryLockError::WouldBlock) => return Err(StorageError::Busy(path.to_path_buf())),
            Err(TryLockError::Error(error)) => {
                // Merging works there too, just not at the very same moment.
                tracing::warn!(path = %path.display(), %error, "Cannot lock the file");
                return Ok(FileLock {
                    file,
                    is_exclusive: false,
                });
            }
        }
    }
}

/// Repeats `action` for a moment while another program, such as an antivirus, has the file open.
pub(crate) fn retry_denied<T>(mut action: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    for _ in 0..10 {
        match action() {
            Err(e)
                if e.kind() == ErrorKind::PermissionDenied
                    || (cfg!(windows) && e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)) =>
            {
                sleep(Duration::from_millis(20));
            }
            finished => return finished,
        }
    }
    action()
}

/// Content of `path`, `None` when there is no such file.
pub(crate) fn read_optional(path: &Path) -> StorageResult<Option<Vec<u8>>> {
    if !path.exists() {
        return Ok(None);
    }
    match retry_denied(|| std::fs::read(path)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Content of `path` as `parse` reads it, `None` when there is no such file. An error has the path.
pub(crate) fn load_file<T>(
    path: &Path,
    parse: impl Fn(&[u8]) -> StorageResult<T>,
) -> StorageResult<Option<T>> {
    read_optional(path)
        .and_then(|content| content.as_deref().map(parse).transpose())
        .map_err(|e| e.in_file(path))
}

/// Keeps a copy of a file that got damaged, before it is written anew.
pub(crate) fn keep_damaged_copy(path: &Path, content: &[u8]) -> StorageResult<()> {
    let time = chrono::Local::now().format("%Y%m%d-%H%M%S-%3f");
    let copy = sibling(path, &format!("{DAMAGED_SUFFIX}{time}"));
    tracing::warn!(path = %path.display(), copy = %copy.display(), "File is damaged, keeping a copy");
    atomic_write(&copy, content)
}

pub(crate) fn same<T: Serialize>(a: &T, b: &T) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// The value of whoever has changed it, `ours` when both did.
pub(crate) fn merge_value<T: Clone + Serialize>(base: &T, ours: &T, theirs: &T) -> T {
    if same(base, ours) {
        theirs.clone()
    } else {
        ours.clone()
    }
}

/// Applies the changes from `base` to `ours` to the list `theirs` that another window has saved.
/// `combine` gets the versions `base`, `ours` and `theirs` of an item that was changed here. An item
/// that was removed here stays if it is not `untouched` since `base`, so that no change gets lost.
pub(crate) fn merge_lists<T, K>(
    base: &[T],
    ours: &[T],
    theirs: &[T],
    key: impl Fn(&T) -> K,
    untouched: impl Fn(&T, &T) -> bool,
    combine: impl Fn(&T, &T, &T) -> T,
) -> Vec<T>
where
    T: Clone + Serialize,
    K: PartialEq,
{
    fn find<'a, T, K: PartialEq>(
        list: &'a [T],
        key: &impl Fn(&T) -> K,
        wanted: &K,
    ) -> Option<&'a T> {
        list.iter().find(|item| key(item) == *wanted)
    }

    let mut merged = Vec::with_capacity(theirs.len());
    for item in theirs {
        let wanted = key(item);
        match (find(base, &key, &wanted), find(ours, &key, &wanted)) {
            (Some(old), Some(new)) if same(old, new) => merged.push(item.clone()),
            (Some(old), Some(new)) => merged.push(combine(old, new, item)),
            (None, Some(new)) => merged.push(new.clone()),
            (Some(old), None) if untouched(old, item) => {}
            (_, None) => merged.push(item.clone()),
        }
    }
    for item in ours {
        let wanted = key(item);
        // Removed by the other window, which wins unless the item was changed here.
        let removed = find(base, &key, &wanted).is_some_and(|old| same(old, item));
        if !removed && find(theirs, &key, &wanted).is_none() {
            merged.push(item.clone());
        }
    }
    merged
}

/// Saves the settings `current`, a JSON object, to a file shared by several windows. Only the
/// top-level fields that differ from `base`, i.e. from what was loaded or saved the last time, are
/// written; the others are left as another window has saved them. Returns the content of the file,
/// which is the next `base`.
pub fn save_shared_settings(path: &Path, base: &Value, current: &Value) -> StorageResult<Value> {
    let _lock = lock_for_writing(path, LOCK_LIMIT)?;
    let mut merged = current.clone();
    if let Some(bytes) = read_optional(path)? {
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(Value::Object(mut file)) => {
                for (name, value) in current.as_object().into_iter().flatten() {
                    if base.get(name) != Some(value) {
                        file.insert(name.clone(), value.clone());
                    }
                }
                merged = Value::Object(file);
            }
            _ => keep_damaged_copy(path, &bytes)?,
        }
    }
    let json = serde_json::to_string_pretty(&merged)
        .map_err(|e| StorageError::Serialization(e.to_string()))?;
    atomic_write(path, json.as_bytes())?;
    Ok(merged)
}

/// For the tests of the stores.
#[cfg(test)]
pub(crate) mod test_files {
    use super::DAMAGED_SUFFIX;
    use std::path::Path;

    /// Contents of the copies that were kept of `path` because it was damaged.
    pub(crate) fn damaged_copies(path: &Path) -> Vec<String> {
        let start = format!("{}.{DAMAGED_SUFFIX}", path.file_name().unwrap().to_str().unwrap());
        std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(&start))
            .map(|entry| std::fs::read_to_string(entry.path()).unwrap())
            .collect()
    }

    /// Opens `path` so that nobody else can, like a backup program does for a moment.
    #[cfg(windows)]
    pub(crate) fn lock_out_others(path: &Path) -> std::fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).share_mode(0).open(path).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lock_excludes_others_and_waits_for_a_limited_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new").join("sites.json");
        let limit = Duration::from_millis(120);
        let held = lock_for_writing(&path, limit).unwrap();
        assert!(matches!(
            lock_for_writing(&path, limit),
            Err(StorageError::Busy(busy)) if busy == path
        ));
        drop(held);
        lock_for_writing(&path, limit).unwrap();
    }

    #[test]
    fn lists_are_merged_by_item() {
        let base = [("a", 1), ("b", 1), ("c", 1), ("d", 1), ("e", 1)];
        // a changed, b removed, c changed, e removed, x added
        let ours = [("a", 2), ("c", 2), ("d", 1), ("x", 1)];
        // a removed, c and e changed, d removed, y added
        let theirs = [("b", 1), ("c", 3), ("e", 3), ("y", 1)];
        let merged = merge_lists(
            &base,
            &ours,
            &theirs,
            |item| item.0,
            |old, item| old == item,
            |_, ours, _| *ours,
        );
        assert_eq!(merged, [("c", 2), ("e", 3), ("y", 1), ("a", 2), ("x", 1)]);
    }

    #[test]
    fn settings_of_two_windows_are_merged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("preferences.json");
        let base = json!({ "theme": "light", "font": 12 });
        let first = json!({ "theme": "dark", "font": 12 });
        let second = json!({ "theme": "light", "font": 14 });
        assert_eq!(save_shared_settings(&path, &base, &first).unwrap(), first);
        let merged = save_shared_settings(&path, &base, &second).unwrap();
        assert_eq!(merged, json!({ "theme": "dark", "font": 14 }));

        std::fs::write(&path, "{ damaged").unwrap();
        save_shared_settings(&path, &base, &second).unwrap();
        let copies = std::fs::read_dir(dir.path())
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains("damaged"))
            .count();
        assert_eq!(copies, 1);
    }
}
