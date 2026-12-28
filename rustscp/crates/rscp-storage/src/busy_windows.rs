//! Which windows of the program are at work. One of them must not shut the computer down while another
//! one is.

use crate::error::StorageError;
use crate::shared_file::{lock_for_writing, sibling, FileLock};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

/// The mark of one window: a file that is locked as long as it is at work. When the program ends, in
/// whatever way, the lock is gone.
pub struct BusyWindow {
    dir: PathBuf,
    path: PathBuf,
    lock: Option<FileLock>,
}

impl BusyWindow {
    /// `dir` has nothing else in it. Creates nothing yet.
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            path: dir.join(Uuid::new_v4().to_string()),
            lock: None,
        }
    }

    /// To be called whenever it may have changed. Without a mark, which is only logged, the others
    /// do not know about this window.
    pub fn set(&mut self, is_busy: bool) {
        if is_busy && self.lock.is_none() {
            match lock_for_writing(&self.path, Duration::ZERO) {
                Ok(lock) => self.lock = Some(lock),
                Err(error) => tracing::warn!(%error, "Cannot tell other windows about the work"),
            }
        } else if !is_busy && self.lock.take().is_some() {
            let _ = std::fs::remove_file(sibling(&self.path, "lock"));
        }
    }

    /// Whether another window is at work. Also when that cannot be found out.
    pub fn are_others_busy(&self) -> bool {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) => return e.kind() != std::io::ErrorKind::NotFound,
        };
        let own = sibling(&self.path, "lock");
        let marks = entries.flatten().map(|entry| entry.path());
        let mut others = marks
            .filter(|path| *path != own && path.extension().is_some_and(|ext| ext == "lock"));
        others.any(|mark| match lock_for_writing(&mark.with_extension(""), Duration::ZERO) {
            Ok(lock) if lock.is_exclusive => {
                // Left by a window that did not get to its end.
                drop(lock);
                let _ = std::fs::remove_file(&mark);
                false
            }
            Ok(_) | Err(StorageError::Busy(_)) => true,
            Err(error) => {
                tracing::warn!(%error, "Cannot find out whether another window is at work");
                true
            }
        })
    }
}

impl Drop for BusyWindow {
    fn drop(&mut self) {
        self.set(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_knows_whether_another_one_is_at_work() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("busy");
        let (mut a, mut b) = (BusyWindow::new(&dir), BusyWindow::new(&dir));
        assert!(!a.are_others_busy() && !dir.exists());
        a.set(true);
        a.set(true);
        assert!(!a.are_others_busy() && b.are_others_busy());
        b.set(true);
        assert!(a.are_others_busy());
        a.set(false);
        assert!(!b.are_others_busy() && a.are_others_busy());
        drop(b);
        assert!(!a.are_others_busy());

        // As after a crash.
        std::fs::write(dir.join("gone.lock"), "").unwrap();
        assert!(!a.are_others_busy());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }
}
