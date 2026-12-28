//! The options in `preferences.json`, which all windows share.

use crate::messages::AppPreferences;
use rscp_storage::{save_shared_settings, StorageResult};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// What a window looks like. A running window keeps its own values, so that changing one window
/// does not rearrange the others.
const OF_THE_WINDOW: [&str; 15] = [
    "view_mode",
    "theme",
    "lang",
    "show_hidden_files",
    "show_queue_panel",
    "swap_panels",
    "show_local_tree",
    "show_remote_tree_commander",
    "show_command_line",
    "col_show_size",
    "col_show_changed",
    "col_show_rights",
    "col_show_owner",
    "col_show_ext",
    "col_show_group",
];

pub struct PrefsFile {
    path: PathBuf,
    /// The options of this window when they were read or saved the last time. Only what differs from
    /// them was changed here and gets written.
    base: Value,
}

fn to_json(prefs: &AppPreferences) -> Value {
    serde_json::to_value(prefs).unwrap_or_default()
}

fn read(path: &Path) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

impl PrefsFile {
    pub fn new(path: PathBuf, prefs: &AppPreferences) -> Self {
        Self {
            path,
            base: to_json(prefs),
        }
    }

    pub fn load(path: PathBuf) -> (Self, AppPreferences) {
        let prefs = read(&path)
            .and_then(|file| serde_json::from_value(file).ok())
            .unwrap_or_default();
        (Self::new(path, &prefs), prefs)
    }

    /// Writes the options that were changed in this window.
    pub fn save(&mut self, prefs: &AppPreferences) -> StorageResult<()> {
        let current = to_json(prefs);
        save_shared_settings(&self.path, &self.base, &current)?;
        self.base = current;
        Ok(())
    }

    /// Takes over the options that another window has saved, except for its look and for those with
    /// unsaved changes here. Returns whether there were any.
    pub fn refresh(&mut self, prefs: &mut AppPreferences) -> bool {
        let Some(file) = read(&self.path) else {
            return false;
        };
        let mut changed = false;
        let (mut current, mut base) = (to_json(prefs), self.base.clone());
        for (field, old) in base.as_object_mut().into_iter().flatten() {
            let Some(new) = file.get(field).filter(|new| *new != old) else {
                continue;
            };
            if current[field.as_str()] == *old && !OF_THE_WINDOW.contains(&field.as_str()) {
                current[field.as_str()] = new.clone();
                *old = new.clone();
                changed = true;
            }
        }
        // Values of a later version may not be readable.
        match serde_json::from_value(current) {
            Ok(refreshed) if changed => {
                *prefs = refreshed;
                self.base = base;
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;
    use crate::messages::ViewMode;

    #[test]
    fn two_windows_keep_the_options_of_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("preferences.json");
        let (mut file_a, mut a) = PrefsFile::load(path.clone());
        let (mut file_b, mut b) = PrefsFile::load(path.clone());

        a.confirm_delete = false;
        a.log_file_path = "C:/logs/a.log".into();
        a.view_mode = ViewMode::Explorer;
        file_a.save(&a).unwrap();
        b.lang = Lang::Vi;
        file_b.save(&b).unwrap();

        let (_, stored) = PrefsFile::load(path.clone());
        assert_eq!(stored.log_file_path, "C:/logs/a.log", "lost the change of the other window");
        assert!(!stored.confirm_delete && stored.lang == Lang::Vi);

        // Opening the Preferences dialog shows the saved options, in the layout of this window.
        b.max_concurrent_transfers = 7;
        assert!(file_b.refresh(&mut b) && !file_b.refresh(&mut b));
        assert_eq!(b.log_file_path, "C:/logs/a.log");
        assert!(!b.confirm_delete && b.view_mode == ViewMode::Commander);
        assert_eq!(b.max_concurrent_transfers, 7, "not saved yet");

        // What was only taken over is not a change of this window.
        a.confirm_delete = true;
        file_a.save(&a).unwrap();
        file_b.save(&b).unwrap();
        let (_, stored) = PrefsFile::load(path.clone());
        assert!(stored.confirm_delete && stored.max_concurrent_transfers == 7);
        assert_eq!(stored.view_mode, ViewMode::Explorer);

        // A damaged file does not take the options away.
        std::fs::write(&path, "{ damaged").unwrap();
        assert!(!file_b.refresh(&mut b));
        assert_eq!(b.max_concurrent_transfers, 7);
        b.confirm_copy = false;
        file_b.save(&b).unwrap();
        let (_, stored) = PrefsFile::load(path);
        assert!(!stored.confirm_copy && stored.max_concurrent_transfers == 7);
    }
}
