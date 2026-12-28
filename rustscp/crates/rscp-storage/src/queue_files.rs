//! Transfers that were not completed, kept on the disk so that a later run of the program can go on
//! with them. Every session has a file of its own, which it keeps locked as long as it is open. When
//! the program ends, in whatever way, the lock is gone and the file can be claimed.

use crate::error::{StorageError, StorageResult};
use crate::shared_file::{
    keep_damaged_copy, lock_for_writing, read_optional, retry_denied, sibling, FileLock, LOCK_LIMIT,
};
use crate::sites::{atomic_write, SiteStore};
use chrono::{DateTime, Utc};
use rscp_core::SavedQueueItem;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

/// Another window that lists the files locks each of them for a moment, which a claim waits out.
const CLAIM_LIMIT: Duration = Duration::from_millis(500);

/// What one session has not completed. Has no passwords.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedQueue {
    pub saved_at: DateTime<Utc>,
    /// Tells servers and accounts apart. Made by the window, and only compared here.
    pub server_key: String,
    /// The server as it is shown to the user.
    pub title: String,
    /// The saved site by which the session was opened.
    #[serde(default)]
    pub site_id: Option<Uuid>,
    /// Written when the session was closed. Otherwise the program has ended before that, and more
    /// items may have begun than the file tells.
    #[serde(default)]
    pub was_closed: bool,
    #[serde(deserialize_with = "readable_items")]
    pub items: Vec<SavedQueueItem>,
}

/// An item of a kind that only a later version knows does not take the others with it.
fn readable_items<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<SavedQueueItem>, D::Error> {
    let items = Vec::<Value>::deserialize(deserializer)?;
    let readable = |item| {
        serde_json::from_value(item)
            .map_err(|_| tracing::warn!("A saved transfer cannot be read, it is left out"))
            .ok()
    };
    Ok(items.into_iter().filter_map(readable).collect())
}

/// The queue of a file, and whether all of its items could be read.
fn parse(content: &[u8]) -> StorageResult<(SavedQueue, bool)> {
    let value: Value = serde_json::from_slice(content).map_err(StorageError::invalid_json)?;
    let count = value.get("items").and_then(Value::as_array).map_or(0, Vec::len);
    let queue: SavedQueue = serde_json::from_value(value).map_err(StorageError::invalid_json)?;
    if count > 0 && queue.items.is_empty() {
        return Err(StorageError::Serialization("none of the transfers can be read".into()));
    }
    let complete = queue.items.len() == count;
    Ok((queue, complete))
}

fn remove_if_there(path: &Path) -> StorageResult<()> {
    match retry_denied(|| std::fs::remove_file(path)) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Releases a lock, and removes the file of the lock when the file that it was for is gone.
fn release(path: &Path, lock: FileLock) {
    let gone = matches!(path.try_exists(), Ok(false));
    drop(lock);
    if gone {
        let _ = std::fs::remove_file(sibling(path, "lock"));
    }
}

/// The file of a session that is open.
pub struct QueueFile {
    path: PathBuf,
    /// Held from the first save with items on.
    lock: Option<FileLock>,
}

impl QueueFile {
    /// Creates nothing yet.
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(format!("{}.json", Uuid::new_v4())),
            lock: None,
        }
    }

    /// Replaces what was saved, and locks the file from the first time on. Without items the file is
    /// deleted. After an error, what was saved before is still there.
    pub fn save(&mut self, queue: &SavedQueue) -> StorageResult<()> {
        if queue.items.is_empty() {
            return remove_if_there(&self.path);
        }
        let json = serde_json::to_vec_pretty(queue)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        if self.lock.is_none() {
            self.lock = Some(lock_for_writing(&self.path, LOCK_LIMIT)?);
        }
        atomic_write(&self.path, &json)
    }
}

impl Drop for QueueFile {
    fn drop(&mut self) {
        if let Some(lock) = self.lock.take() {
            release(&self.path, lock);
        }
    }
}

/// A file that no session has open any more. Locked until this is dropped, which keeps the file.
pub struct ClaimedQueue {
    pub queue: SavedQueue,
    path: PathBuf,
    lock: FileLock,
    /// The content of the file, when `queue` does not have all of its items.
    incomplete: Option<Vec<u8>>,
}

impl ClaimedQueue {
    /// `None` when another window has it now, or when it is gone.
    pub fn claim(path: &Path) -> StorageResult<Option<Self>> {
        Self::lock_and_read(path, CLAIM_LIMIT)
    }

    fn lock_and_read(path: &Path, limit: Duration) -> StorageResult<Option<Self>> {
        // No lock file is made for a file that is gone.
        if matches!(path.try_exists(), Ok(false)) {
            return Ok(None);
        }
        let lock = match lock_for_writing(path, limit) {
            Ok(lock) => lock,
            Err(StorageError::Busy(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        if !lock.is_exclusive {
            // It cannot be told whether a session still has it open, and two of them must not do the
            // same transfers.
            tracing::warn!(path = %path.display(), "Saved transfers are left alone without a lock");
            return Ok(None);
        }
        // Read only now, the one who had the lock may have changed or removed the file.
        let Some(content) = read_optional(path).map_err(|e| e.in_file(path))? else {
            release(path, lock);
            return Ok(None);
        };
        let (queue, complete) = parse(&content).map_err(|e| e.in_file(path))?;
        Ok(Some(Self {
            queue,
            path: path.to_path_buf(),
            lock,
            incomplete: (!complete).then_some(content),
        }))
    }

    /// Deletes the file, after its items have got to another one or are not wanted any more.
    pub fn remove(self) -> StorageResult<()> {
        if let Some(content) = &self.incomplete {
            // What a later version can read is not lost with the items that were taken over.
            keep_damaged_copy(&self.path, content)?;
        }
        remove_if_there(&self.path)?;
        release(&self.path, self.lock);
        Ok(())
    }
}

pub fn default_queue_dir() -> PathBuf {
    SiteStore::default_config_dir().join("queue")
}

/// Files that no session has open, the oldest first, with their contents. A file that cannot be read
/// is left alone, with a warning in the log.
pub fn list_saved_queues(dir: &Path) -> Vec<(PathBuf, SavedQueue)> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            if error.kind() != ErrorKind::NotFound {
                tracing::warn!(path = %dir.display(), %error, "Cannot look for saved transfers");
            }
            return Vec::new();
        }
    };
    let mut queues = Vec::new();
    for path in entries.flatten().map(|entry| entry.path()) {
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        match ClaimedQueue::lock_and_read(&path, Duration::ZERO) {
            Ok(Some(claimed)) => queues.push((path, claimed.queue)),
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "Saved transfers are left alone"),
        }
    }
    queues.sort_by_key(|(_, queue)| queue.saved_at);
    queues
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_file::test_files::damaged_copies;
    use rscp_core::{QueueTaskKind, TransferOptions};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Command, Stdio};

    fn item(name: &str) -> SavedQueueItem {
        SavedQueueItem {
            task: QueueTaskKind::UploadFile {
                local: PathBuf::from(name),
                remote: format!("/{name}"),
            },
            options: TransferOptions::default(),
            paused: false,
            begun: false,
        }
    }

    fn queue(minute: u32, names: &[&str]) -> SavedQueue {
        SavedQueue {
            saved_at: DateTime::from_timestamp(i64::from(minute) * 60, 0).unwrap(),
            server_key: "sftp://joe@host:22".into(),
            title: "joe@host".into(),
            site_id: None,
            was_closed: true,
            items: names.iter().map(|name| item(name)).collect(),
        }
    }

    fn names(queue: &SavedQueue) -> Vec<String> {
        let name = |item: &SavedQueueItem| match &item.task {
            QueueTaskKind::UploadFile { remote, .. } => remote[1..].to_string(),
            other => panic!("{other:?}"),
        };
        queue.items.iter().map(name).collect()
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut files: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        files.sort();
        files
    }

    #[test]
    fn a_queue_of_an_open_session_is_neither_listed_nor_claimed() {
        let dir = tempfile::tempdir().unwrap();
        let mut open = QueueFile::new(dir.path());
        open.save(&queue(1, &["a"])).unwrap();
        let path = open.path.clone();
        assert!(list_saved_queues(dir.path()).is_empty());
        assert!(ClaimedQueue::claim(&path).unwrap().is_none());

        // The next save replaces what was there, under the same lock.
        open.save(&queue(2, &["a", "b"])).unwrap();
        assert!(ClaimedQueue::claim(&path).unwrap().is_none());
        drop(open);
        let listed = list_saved_queues(dir.path());
        assert_eq!(listed.len(), 1);
        assert_eq!((&listed[0].0, names(&listed[0].1)), (&path, vec!["a".into(), "b".into()]));
        // Listing has not left it locked.
        assert!(ClaimedQueue::claim(&path).unwrap().is_some());
    }

    #[test]
    fn nothing_is_created_without_items_and_an_emptied_queue_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let queues = dir.path().join("queue");
        assert!(list_saved_queues(&queues).is_empty());
        let mut open = QueueFile::new(&queues);
        open.save(&queue(1, &[])).unwrap();
        assert!(!queues.exists());

        open.save(&queue(2, &["a"])).unwrap();
        open.save(&queue(3, &[])).unwrap();
        assert!(!open.path.exists());
        open.save(&queue(4, &["b"])).unwrap();
        assert!(ClaimedQueue::claim(&open.path).unwrap().is_none());
        open.save(&queue(5, &[])).unwrap();
        drop(open);
        assert_eq!(files(&queues), Vec::<String>::new());
    }

    #[test]
    fn only_one_window_gets_a_queue_and_dropping_the_claim_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut open = QueueFile::new(dir.path());
        open.save(&queue(1, &["a"])).unwrap();
        let path = open.path.clone();
        drop(open);

        let first = ClaimedQueue::claim(&path).unwrap().unwrap();
        assert!(ClaimedQueue::claim(&path).unwrap().is_none());
        assert!(list_saved_queues(dir.path()).is_empty());
        drop(first);
        let second = ClaimedQueue::claim(&path).unwrap().unwrap();
        assert_eq!(names(&second.queue), ["a"]);
        second.remove().unwrap();
        assert!(ClaimedQueue::claim(&path).unwrap().is_none());
        assert_eq!(files(dir.path()), Vec::<String>::new());
    }

    #[test]
    fn the_oldest_queue_comes_first_and_a_damaged_file_stays() {
        let dir = tempfile::tempdir().unwrap();
        for (minute, name) in [(3, "c"), (1, "a"), (2, "b")] {
            QueueFile::new(dir.path()).save(&queue(minute, &[name])).unwrap();
        }
        let damaged = dir.path().join("damaged.json");
        std::fs::write(&damaged, "{ damaged").unwrap();
        std::fs::write(dir.path().join("notes.txt"), "not a queue").unwrap();
        let listed: Vec<_> =
            list_saved_queues(dir.path()).iter().map(|(_, queue)| names(queue)[0].clone()).collect();
        assert_eq!(listed, ["a", "b", "c"]);
        assert!(matches!(
            ClaimedQueue::claim(&damaged),
            Err(StorageError::Unreadable { path, .. }) if path == damaged
        ));
        assert_eq!(std::fs::read_to_string(&damaged).unwrap(), "{ damaged");
    }

    #[test]
    fn an_unknown_item_does_not_take_the_others_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("later.json");
        let mut value = serde_json::to_value(queue(1, &["a", "b"])).unwrap();
        let unknown = serde_json::json!({ "task": { "TeleportFile": {} } });
        value["items"].as_array_mut().unwrap().insert(1, unknown);
        let content = value.to_string();
        std::fs::write(&path, &content).unwrap();

        assert_eq!(names(&list_saved_queues(dir.path())[0].1), ["a", "b"]);
        assert!(damaged_copies(&path).is_empty());
        let claimed = ClaimedQueue::claim(&path).unwrap().unwrap();
        assert_eq!(names(&claimed.queue), ["a", "b"]);
        claimed.remove().unwrap();
        assert!(!path.exists());
        assert_eq!(damaged_copies(&path), [content]);

        // A file of which nothing can be read is not taken for an empty queue.
        value["items"] = serde_json::json!([{ "task": { "TeleportFile": {} } }]);
        std::fs::write(&path, value.to_string()).unwrap();
        assert!(list_saved_queues(dir.path()).is_empty());
        assert!(ClaimedQueue::claim(&path).is_err());
        assert!(path.exists());
    }

    /// Directory where the helper below keeps a queue open.
    const OPEN_IN: &str = "RSCP_TEST_QUEUE_DIR";

    /// Helper of the test below: another program, which has a session open until it is ended.
    #[test]
    fn helper_keeps_a_queue_open() {
        let Some(dir) = std::env::var_os(OPEN_IN) else {
            return;
        };
        let mut open = QueueFile::new(Path::new(&dir));
        open.save(&queue(1, &["a"])).unwrap();
        println!("\nsaved");
        std::io::stdout().flush().unwrap();
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
    }

    #[test]
    fn the_queue_of_a_program_that_was_killed_can_be_claimed() {
        let dir = tempfile::tempdir().unwrap();
        let mut other = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "queue_files::tests::helper_keeps_a_queue_open", "--nocapture"])
            .env(OPEN_IN, dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(other.stdout.take().unwrap()).lines();
        let saved = lines.map_while(Result::ok).any(|line| line == "saved");
        let while_open = list_saved_queues(dir.path()).len();
        other.kill().unwrap();
        other.wait().unwrap();

        assert!(saved);
        assert_eq!(while_open, 0);
        let listed = list_saved_queues(dir.path());
        assert_eq!(listed.len(), 1);
        let claimed = ClaimedQueue::claim(&listed[0].0).unwrap().unwrap();
        assert_eq!(names(&claimed.queue), ["a"]);
    }
}
