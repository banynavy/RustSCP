//! Copies of remote files that are on the clipboard. Other programs need real files, so they stay
//! until something else is copied or the program ends. All windows keep them in the same directory.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use uuid::Uuid;

/// In the directory for temporary files.
const ROOT: &str = "rustscp_clipboard";
/// Start of the names that `EditorManager` gives to its directories.
const EDITOR_PREFIX: &str = "rustscp-edit-";
/// Suffix of the file next to a directory that the window using it keeps locked.
const LOCK: &str = "lock";
/// Suffix of a directory that is being deleted.
const DELETED: &str = "deleted";
/// Up to version 0.1.1 there were no locks, so only the age of a directory tells that nobody needs
/// it.
const KEPT_WITHOUT_LOCK: Duration = Duration::from_secs(24 * 60 * 60);

fn beside(dir: &Path, suffix: &str) -> PathBuf {
    let mut name = dir.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(suffix);
    dir.with_file_name(name)
}

/// The directory is moved away first. When that fails, another program is just pasting from it, and
/// it stays as it is.
fn delete_dir(dir: &Path) -> io::Result<()> {
    let doomed = beside(dir, DELETED);
    match std::fs::rename(dir, &doomed) {
        Ok(()) => std::fs::remove_dir_all(&doomed),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// `lock` has to be locked. If the directory cannot be deleted, the file stays, so that a later start
/// of the program sees that it is abandoned.
fn delete_locked_dir(dir: &Path, lock: &File) -> io::Result<()> {
    let deleted = delete_dir(dir);
    if deleted.is_ok() {
        let _ = std::fs::remove_file(beside(dir, LOCK));
    }
    // Windows may take a while to release the lock of a file that was only closed.
    let _ = lock.unlock();
    deleted
}

/// Directory for the files of one copy. It is deleted together with this.
pub(crate) struct Staging {
    dir: PathBuf,
    lock: File,
}

impl Staging {
    fn new(root: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(root)?;
        let dir = root.join(Uuid::new_v4().to_string());
        let lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(beside(&dir, LOCK))?;
        let staging = Self { dir, lock };
        // Before there is the directory, so that it never looks abandoned. Some network drives have
        // no locks.
        if let Err(e @ TryLockError::WouldBlock) = staging.lock.try_lock() {
            return Err(e.into());
        }
        std::fs::create_dir(&staging.dir)?;
        Ok(staging)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = delete_locked_dir(&self.dir, &self.lock);
    }
}

#[derive(Default)]
struct State {
    /// What was copied last.
    current: Option<Staging>,
    is_closed: bool,
}

/// What this window has put on the clipboard. Everything here uses the disk.
#[derive(Clone)]
pub(crate) struct ClipboardFiles {
    /// Directory for temporary files.
    temp: Arc<Path>,
    state: Arc<Mutex<State>>,
}

impl Default for ClipboardFiles {
    fn default() -> Self {
        Self::in_dir(&std::env::temp_dir())
    }
}

impl ClipboardFiles {
    pub fn in_dir(temp: &Path) -> Self {
        Self {
            temp: temp.into(),
            state: Arc::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn root(&self) -> PathBuf {
        self.temp.join(ROOT)
    }

    pub fn stage(&self) -> io::Result<Staging> {
        Staging::new(&self.root())
    }

    /// Lets `put` put the files in `new` on the clipboard, and deletes those of the copy before. When
    /// it fails, these can still be pasted. Returns `false` when the program is ending.
    pub fn publish<E>(&self, new: Staging, put: impl FnOnce() -> Result<(), E>) -> Result<bool, E> {
        let mut state = self.state();
        if state.is_closed {
            return Ok(false);
        }
        put()?;
        let before = state.current.replace(new);
        drop(state);
        drop(before);
        Ok(true)
    }

    /// Takes the files off the clipboard, unless something else is on it, and deletes them. Returns
    /// whether there were any.
    pub fn clear(&self) -> bool {
        let current = self.state().current.take();
        let Some(staging) = current else {
            return false;
        };
        // They are not kept for a clipboard that cannot be emptied now.
        let _ = rscp_win_shell::clear_clipboard_files_in(staging.dir());
        let dir = staging.dir().to_path_buf();
        drop(staging);
        !dir.exists()
    }

    /// [`clear`](Self::clear) at the end of the program.
    pub fn close(&self) {
        self.state().is_closed = true;
        self.clear();
    }

    /// Deletes what was left behind by windows that did not end in an orderly way.
    pub fn remove_left_behind(&self) {
        // Maybe the files are still going to be pasted.
        let Ok(clipboard) = rscp_win_shell::read_clipboard_files() else {
            return;
        };
        remove_abandoned(&self.root(), &clipboard.paths, KEPT_WITHOUT_LOCK);
    }

    /// Deletes all files that other windows do not use, because the user wants it.
    pub fn clean_up(&self) -> CleanedUp {
        let own = usize::from(self.clear());
        let mut cleaned = remove_abandoned(&self.root(), &[], Duration::ZERO);
        cleaned.removed += own;
        cleaned.of_editors = dirs_of_editors(&self.temp);
        cleaned
    }
}

#[derive(Default)]
pub(crate) struct CleanedUp {
    /// How many directories were deleted.
    pub removed: usize,
    pub failed: Vec<(PathBuf, io::Error)>,
    /// Directories with files that were opened in external editors. They are never deleted here, as
    /// the only copy of what the user has changed may be there.
    pub of_editors: Vec<PathBuf>,
}

enum Owner {
    /// The window that has made the directory does not exist any more. Nobody else takes it as long
    /// as this file is locked.
    Gone(File),
    Alive,
    Unknown,
}

fn owner_of(dir: &Path) -> Owner {
    match OpenOptions::new().write(true).open(beside(dir, LOCK)) {
        Ok(lock) => match lock.try_lock() {
            Ok(()) => Owner::Gone(lock),
            Err(TryLockError::WouldBlock) => Owner::Alive,
            Err(TryLockError::Error(_)) => Owner::Unknown,
        },
        Err(e) if e.kind() == ErrorKind::NotFound => Owner::Unknown,
        Err(_) => Owner::Alive,
    }
}

fn is_older_than(path: &Path, age: Duration) -> bool {
    let modified = std::fs::metadata(path).and_then(|meta| meta.modified());
    modified.is_ok_and(|time| time.elapsed().unwrap_or_default() >= age)
}

/// Deletes the directories in `root` that no window uses. Those without a lock have to be older than
/// `kept_without_lock`. Those with files `on_clipboard` stay.
fn remove_abandoned(
    root: &Path,
    on_clipboard: &[PathBuf],
    kept_without_lock: Duration,
) -> CleanedUp {
    let mut cleaned = CleanedUp::default();
    let entries: Vec<_> = match std::fs::read_dir(root) {
        Ok(entries) => entries.flatten().collect(),
        Err(e) if e.kind() == ErrorKind::NotFound => return cleaned,
        Err(e) => {
            cleaned.failed.push((root.to_path_buf(), e));
            return cleaned;
        }
    };
    for entry in entries {
        let (path, name) = (entry.path(), entry.file_name());
        let has_suffix = |suffix: &str| path.extension() == Some(OsStr::new(suffix));
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            // The directory may just be about to be made.
            let is_left = has_suffix(LOCK) && !path.with_extension("").exists();
            if is_left && is_older_than(&path, KEPT_WITHOUT_LOCK) {
                let _ = std::fs::remove_file(&path);
            }
            continue;
        }
        // Paths can be spelled in several ways, but the name is there only once.
        let is_in_it = |file: &PathBuf| {
            file.components().any(|part| part.as_os_str().eq_ignore_ascii_case(&name))
        };
        if on_clipboard.iter().any(is_in_it) {
            continue;
        }
        let deleted = match owner_of(&path) {
            Owner::Gone(lock) => delete_locked_dir(&path, &lock),
            Owner::Unknown if has_suffix(DELETED) || is_older_than(&path, kept_without_lock) => {
                delete_dir(&path)
            }
            Owner::Unknown | Owner::Alive => continue,
        };
        match deleted {
            Ok(()) => cleaned.removed += 1,
            Err(e) => cleaned.failed.push((path, e)),
        }
    }
    cleaned
}

fn has_files(dir: &Path) -> bool {
    // There may be some if it cannot be read.
    let Ok(entries) = std::fs::read_dir(dir) else {
        return true;
    };
    entries.flatten().any(|entry| {
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        !is_dir || has_files(&entry.path())
    })
}

/// Every open session has one, but mostly there is nothing in it.
fn dirs_of_editors(temp: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(temp) else {
        return Vec::new();
    };
    let is_of_editor =
        |entry: &std::fs::DirEntry| entry.file_name().to_string_lossy().starts_with(EDITOR_PREFIX);
    let dirs = entries.flatten().filter(is_of_editor).map(|entry| entry.path());
    let mut dirs: Vec<_> = dirs.filter(|dir| dir.is_dir() && has_files(dir)).collect();
    dirs.sort();
    dirs
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: Duration = KEPT_WITHOUT_LOCK;

    fn names(dir: &Path) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()
    }

    /// Directory with a file, as a window that does not run any more has left it behind. With the
    /// file that is locked as long as that window runs.
    fn left_dir(root: &Path, name: &str, has_lock: bool) -> (PathBuf, Option<File>) {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "text").unwrap();
        let lock = has_lock.then(|| File::create(beside(&dir, LOCK)).unwrap());
        (dir, lock)
    }

    #[test]
    fn next_copy_deletes_the_one_before() {
        let temp = tempfile::tempdir().unwrap();
        let files = ClipboardFiles::in_dir(temp.path());
        let stage = || {
            let staging = files.stage().unwrap();
            let file = staging.dir().join("a.txt");
            std::fs::write(&file, "text").unwrap();
            (staging, file)
        };
        let (first, first_file) = stage();
        assert_eq!(files.publish(first, || Ok::<_, ()>(())), Ok(true));
        let (second, second_file) = stage();
        assert!(first_file.exists(), "it is still on the clipboard");
        assert_eq!(files.publish(second, || Ok::<_, ()>(())), Ok(true));
        assert!(!first_file.exists() && second_file.exists());
        assert_eq!(names(&files.root()).len(), 2, "the directory and its lock");

        // One that does not get there does not count.
        let (third, third_file) = stage();
        assert_eq!(files.publish(third, || Err("busy")), Err("busy"));
        assert!(!third_file.exists() && second_file.exists());

        let (late, late_file) = stage();
        files.close();
        let put = || -> Result<(), ()> { panic!("the program is ending") };
        assert_eq!(files.publish(late, put), Ok(false));
        assert!(!late_file.exists());
        assert!(names(&files.root()).is_empty(), "{:?}", names(&files.root()));
    }

    #[test]
    fn failed_or_cancelled_copy_leaves_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let files = ClipboardFiles::in_dir(temp.path());
        let staging = files.stage().unwrap();
        let sub = staging.dir().join("dir");
        std::fs::create_dir(&sub).unwrap();
        for file in [staging.dir().join("a.filepart"), sub.join("b.txt")] {
            std::fs::write(&file, "text").unwrap();
            let mut permissions = std::fs::metadata(&file).unwrap().permissions();
            permissions.set_readonly(true);
            std::fs::set_permissions(&file, permissions).unwrap();
        }
        drop(staging);
        assert!(names(&files.root()).is_empty(), "{:?}", names(&files.root()));
    }

    #[test]
    fn directory_of_another_window_stays() {
        let temp = tempfile::tempdir().unwrap();
        let files = ClipboardFiles::in_dir(temp.path());
        let root = files.root();
        let (dir, lock) = left_dir(&root, "other", true);
        let lock = lock.unwrap();
        lock.try_lock().unwrap();
        assert_eq!(remove_abandoned(&root, &[], DAY).removed, 0);
        assert_eq!(files.clean_up().removed, 0, "not even when the user wants it");
        assert!(dir.join("a.txt").exists());

        lock.unlock().unwrap();
        drop(lock);
        assert_eq!(remove_abandoned(&root, &[], DAY).removed, 1);
        assert!(names(&root).is_empty(), "{:?}", names(&root));
    }

    #[test]
    fn old_directories_without_a_lock_go_after_a_day() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join(ROOT);
        let (dir, _) = left_dir(&root, "old", false);
        // Its directory is made in the next moment.
        std::fs::write(root.join("new.lock"), "").unwrap();
        assert_eq!(remove_abandoned(&root, &[], DAY).removed, 0);
        assert!(dir.join("a.txt").exists());
        assert_eq!(remove_abandoned(&root, &[], Duration::ZERO).removed, 1);
        assert_eq!(names(&root), ["new.lock"]);

        // The rest of one that could not be deleted at once.
        left_dir(&root, "x.deleted", false);
        assert_eq!(remove_abandoned(&root, &[], DAY).removed, 1);
        assert!(remove_abandoned(&temp.path().join("missing"), &[], DAY).failed.is_empty());
    }

    #[test]
    fn files_on_the_clipboard_stay() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join(ROOT);
        let (kept, _) = left_dir(&root, "0f3c-kept", true);
        let (gone, _) = left_dir(&root, "0f3c-gone", true);
        // Spelled in another way.
        let on_clipboard = [PathBuf::from(r"C:/TEMP~1/0F3C-KEPT/a.txt")];
        assert_eq!(remove_abandoned(&root, &on_clipboard, Duration::ZERO).removed, 1);
        assert!(kept.join("a.txt").exists() && !gone.exists());
    }

    #[cfg(windows)]
    #[test]
    fn files_that_are_being_pasted_stay_complete() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let temp = tempfile::tempdir().unwrap();
        let files = ClipboardFiles::in_dir(temp.path());
        let staging = files.stage().unwrap();
        let dir = staging.dir().to_path_buf();
        for name in ["a.txt", "b.txt"] {
            std::fs::write(dir.join(name), "text").unwrap();
        }
        let mut options = OpenOptions::new();
        let pasted = options.read(true).share_mode(FILE_SHARE_READ).open(dir.join("b.txt")).unwrap();
        drop(staging);
        assert!(dir.join("a.txt").exists() && dir.join("b.txt").exists());
        let cleaned = files.clean_up();
        assert_eq!((cleaned.removed, cleaned.failed.len()), (0, 1));

        drop(pasted);
        assert_eq!(remove_abandoned(&files.root(), &[], DAY).removed, 1);
        assert!(names(&files.root()).is_empty(), "{:?}", names(&files.root()));
    }
}
