use crate::error::{StorageError, StorageResult};
use crate::shared_file::{
    keep_damaged_copy, load_file, lock_for_writing, merge_lists, read_optional, LOCK_LIMIT,
};
use crate::sites::SiteStore;
use rscp_core::{default_winscp_custom_commands, CustomCommand};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Default, Serialize, Deserialize)]
struct CustomCommandsFile {
    #[serde(default)]
    version: u8,
    commands: Vec<CustomCommand>,
}

pub struct CustomCommandStore {
    path: PathBuf,
    commands: Vec<CustomCommand>,
    /// The commands when they were loaded or saved the last time. What differs from them was
    /// changed here, the rest may have been changed by another window.
    saved: Vec<CustomCommand>,
}

fn parse_commands(content: &[u8]) -> StorageResult<Vec<CustomCommand>> {
    serde_json::from_slice::<CustomCommandsFile>(content)
        .map(|file| file.commands)
        .map_err(StorageError::invalid_json)
}

impl CustomCommandStore {
    pub fn default_path() -> PathBuf {
        SiteStore::default_config_dir().join("custom_commands.json")
    }

    pub fn load(path: impl Into<PathBuf>) -> StorageResult<Self> {
        let path = path.into();
        let commands =
            load_file(&path, parse_commands)?.unwrap_or_else(default_winscp_custom_commands);
        Ok(Self::with_commands(path, commands))
    }

    /// Like [`Self::load`]. When the file cannot be read, the store has the default commands and the
    /// reason is returned; see [`SiteStore::load_or_empty`] for what saving does then.
    pub fn load_or_empty(path: impl Into<PathBuf>) -> (Self, Option<StorageError>) {
        let path = path.into();
        match Self::load(&path) {
            Ok(store) => (store, None),
            Err(e) => (Self::with_commands(path, default_winscp_custom_commands()), Some(e)),
        }
    }

    fn with_commands(path: PathBuf, commands: Vec<CustomCommand>) -> Self {
        Self {
            path,
            saved: commands.clone(),
            commands,
        }
    }

    pub fn load_default() -> StorageResult<Self> {
        Self::load(Self::default_path())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> &[CustomCommand] {
        &self.commands
    }

    pub fn upsert(&mut self, cmd: CustomCommand) {
        let name_conflict = self
            .commands
            .iter()
            .any(|c| c.id != cmd.id && c.name.eq_ignore_ascii_case(&cmd.name));
        if let Some(existing) = self.commands.iter_mut().find(|c| c.id == cmd.id) {
            if name_conflict {
                let mut updated = cmd;
                updated.name = existing.name.clone();
                *existing = updated;
            } else {
                *existing = cmd;
            }
        } else if let Some(existing) = self
            .commands
            .iter_mut()
            .find(|c| c.name.eq_ignore_ascii_case(&cmd.name))
        {
            let mut updated = cmd;
            updated.id = existing.id;
            *existing = updated;
        } else {
            self.commands.push(cmd);
        }
    }

    pub fn remove(&mut self, id: Uuid) -> bool {
        let before = self.commands.len();
        self.commands.retain(|c| c.id != id);
        self.commands.len() != before
    }

    pub fn move_up(&mut self, id: Uuid) -> bool {
        let Some(idx) = self.commands.iter().position(|c| c.id == id) else {
            return false;
        };
        if idx == 0 {
            return false;
        }
        self.commands.swap(idx, idx - 1);
        true
    }

    pub fn move_down(&mut self, id: Uuid) -> bool {
        let Some(idx) = self.commands.iter().position(|c| c.id == id) else {
            return false;
        };
        if idx + 1 >= self.commands.len() {
            return false;
        }
        self.commands.swap(idx, idx + 1);
        true
    }

    pub fn reset_defaults(&mut self) {
        self.commands = default_winscp_custom_commands();
    }

    /// Writes the changes made here to the file and takes over those of other windows.
    pub fn save(&mut self) -> StorageResult<()> {
        let _lock = lock_for_writing(&self.path, LOCK_LIMIT)?;
        let mut merged = self.commands.clone();
        if let Some(content) = read_optional(&self.path)? {
            match parse_commands(&content) {
                Ok(file) => merged = self.merge(&file),
                Err(_) => keep_damaged_copy(&self.path, &content)?,
            }
        }
        let payload = CustomCommandsFile {
            version: 1,
            commands: merged,
        };
        let json = serde_json::to_string_pretty(&payload)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        crate::sites::atomic_write(&self.path, json.as_bytes())?;
        self.saved = payload.commands.clone();
        self.commands = payload.commands;
        Ok(())
    }

    fn merge(&self, file: &[CustomCommand]) -> Vec<CustomCommand> {
        // The default commands get other ids in every window until the first one saves them.
        let own_id = |command: &CustomCommand| -> Uuid {
            if self.saved.iter().any(|c| c.id == command.id) {
                return command.id;
            }
            self.saved
                .iter()
                .find(|c| {
                    let same_id = CustomCommand {
                        id: command.id,
                        ..(*c).clone()
                    };
                    same_id == *command && !file.iter().any(|f| f.id == c.id)
                })
                .map_or(command.id, |c| c.id)
        };
        let file: Vec<CustomCommand> = file
            .iter()
            .map(|command| CustomCommand {
                id: own_id(command),
                ..command.clone()
            })
            .collect();
        let mut merged = merge_lists(
            &self.saved,
            &self.commands,
            &file,
            |c| c.id,
            |old, now| old == now,
            |_, ours, _| ours.clone(),
        );

        let position = |list: &[CustomCommand], id: Uuid| list.iter().position(|c| c.id == id);
        let kept = |list: &[CustomCommand], other: &[CustomCommand]| -> Vec<Uuid> {
            list.iter()
                .map(|c| c.id)
                .filter(|id| position(other, *id).is_some())
                .collect()
        };
        let moved = kept(&self.commands, &self.saved) != kept(&self.saved, &self.commands);
        if moved {
            // Commands of the other window go to the end.
            merged.sort_by_key(|c| position(&self.commands, c.id).unwrap_or(usize::MAX));
        }
        merged
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_file::test_files::*;

    #[test]
    fn custom_command_store_defaults_crud_and_reset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom_commands.json");

        let mut store = CustomCommandStore::load(&path).unwrap();
        assert_eq!(store.list().len(), 6);

        let custom_id = Uuid::new_v4();
        store.upsert(CustomCommand {
            id: custom_id,
            name: "Line Count".into(),
            command: "wc -l !&".into(),
            shortcut: "Ctrl+Alt+L".into(),
            remote: true,
            apply_to_dirs: false,
            show_results: true,
        });
        assert_eq!(store.list().len(), 7);

        // Update existing by id
        store.upsert(CustomCommand {
            id: custom_id,
            name: "Line Count".into(),
            command: "wc -lc !&".into(),
            shortcut: "Ctrl+Alt+L".into(),
            remote: true,
            apply_to_dirs: false,
            show_results: true,
        });
        assert_eq!(store.list().len(), 7);
        assert_eq!(
            store
                .list()
                .iter()
                .find(|c| c.id == custom_id)
                .unwrap()
                .command,
            "wc -lc !&"
        );

        store.save().unwrap();
        let mut reloaded = CustomCommandStore::load(&path).unwrap();
        assert_eq!(reloaded.list().len(), 7);
        assert!(reloaded.remove(custom_id));
        assert!(!reloaded.remove(custom_id));
        assert_eq!(reloaded.list().len(), 6);

        let first_id = reloaded.list()[0].id;
        assert!(reloaded.remove(first_id));
        assert_eq!(reloaded.list().len(), 5);

        reloaded.reset_defaults();
        assert_eq!(reloaded.list().len(), 6);
    }

    #[test]
    fn custom_command_upsert_avoids_id_name_overwrite_collision() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cc_collision.json");
        let mut store = CustomCommandStore::load(&path).unwrap();
        let id_a = Uuid::new_v4();
        let id_b = Uuid::new_v4();
        store.upsert(CustomCommand {
            id: id_a,
            name: "CmdA".into(),
            command: "echo a".into(),
            shortcut: String::new(),
            remote: true,
            apply_to_dirs: false,
            show_results: true,
        });
        store.upsert(CustomCommand {
            id: id_b,
            name: "CmdB".into(),
            command: "echo b".into(),
            shortcut: String::new(),
            remote: true,
            apply_to_dirs: false,
            show_results: true,
        });
        let count_before = store.list().len();

        // Attempting to rename id_b to "CmdA" must not overwrite id_a or create duplicate IDs
        store.upsert(CustomCommand {
            id: id_b,
            name: "CmdA".into(),
            command: "echo b2".into(),
            shortcut: String::new(),
            remote: true,
            apply_to_dirs: false,
            show_results: true,
        });
        assert_eq!(store.list().len(), count_before);
        assert_eq!(
            store.list().iter().find(|c| c.id == id_a).unwrap().command,
            "echo a"
        );
        let b = store.list().iter().find(|c| c.id == id_b).unwrap();
        assert_eq!(b.command, "echo b2");
        assert_eq!(b.name, "CmdB");
    }

    #[test]
    fn custom_command_move_up_and_down() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cc_move.json");
        let mut store = CustomCommandStore::load(&path).unwrap();
        assert!(store.list().len() >= 3);

        let first = store.list()[0].id;
        let second = store.list()[1].id;
        let last = store.list().last().unwrap().id;

        // Boundary checks
        assert!(!store.move_up(first));
        assert!(!store.move_down(last));
        assert!(!store.move_up(Uuid::new_v4()));
        assert!(!store.move_down(Uuid::new_v4()));

        // Move second up -> becomes index 0
        assert!(store.move_up(second));
        assert_eq!(store.list()[0].id, second);
        assert_eq!(store.list()[1].id, first);

        // Move second down -> back to index 1
        assert!(store.move_down(second));
        assert_eq!(store.list()[0].id, first);
        assert_eq!(store.list()[1].id, second);
    }

    fn command(name: &str) -> CustomCommand {
        CustomCommand {
            id: Uuid::new_v4(),
            name: name.into(),
            command: "true".into(),
            shortcut: String::new(),
            remote: true,
            apply_to_dirs: false,
            show_results: true,
        }
    }

    #[test]
    fn unreadable_file_gives_the_default_commands_on_the_same_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom_commands.json");
        assert!(CustomCommandStore::load_or_empty(&path).1.is_none());
        std::fs::write(&path, "{ damaged").unwrap();
        let (mut store, error) = CustomCommandStore::load_or_empty(&path);
        assert!(matches!(
            error,
            Some(StorageError::Unreadable { path: named, .. }) if named == path
        ));
        assert_eq!((store.list().len(), store.path()), (6, path.as_path()));
        assert!(damaged_copies(&path).is_empty());
        store.upsert(command("One"));
        store.save().unwrap();
        assert_eq!(damaged_copies(&path), ["{ damaged"]);
        assert_eq!(CustomCommandStore::load(&path).unwrap().list().len(), 7);
    }

    #[cfg(windows)]
    #[test]
    fn commands_of_a_file_in_use_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom_commands.json");
        let mut store = CustomCommandStore::load(&path).unwrap();
        store.commands = vec![command("One")];
        store.save().unwrap();

        let other_program = lock_out_others(&path);
        let (mut store, error) = CustomCommandStore::load_or_empty(&path);
        assert!(matches!(error, Some(StorageError::Unreadable { .. })));
        store.upsert(command("Two"));
        assert!(store.save().is_err());
        drop(other_program);

        // The default commands were only a stand-in for those of the file.
        store.save().unwrap();
        let store = CustomCommandStore::load(&path).unwrap();
        let names: Vec<_> = store.list().iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["One", "Two"]);
    }

    #[test]
    fn two_windows_keep_the_commands_of_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom_commands.json");
        // Neither of them has a file yet, so each has its own ids of the default commands.
        let mut first = CustomCommandStore::load(&path).unwrap();
        let mut second = CustomCommandStore::load(&path).unwrap();
        first.upsert(command("One"));
        first.save().unwrap();
        let removed = second.list()[0].clone();
        assert!(second.remove(removed.id));
        second.upsert(command("Two"));
        second.save().unwrap();
        let names = |store: &CustomCommandStore| -> Vec<String> {
            store.list().iter().map(|c| c.name.clone()).collect()
        };
        let saved = names(&CustomCommandStore::load(&path).unwrap());
        assert_eq!(saved, names(&second));
        assert_eq!(saved.len(), 7);
        assert!(saved.contains(&"One".to_string()) && saved.contains(&"Two".to_string()));
        assert!(!saved.contains(&removed.name));

        // A new order is kept as well.
        let mut first = CustomCommandStore::load(&path).unwrap();
        second.upsert(command("Three"));
        second.save().unwrap();
        let moved = first.list()[1].id;
        assert!(first.move_up(moved));
        first.save().unwrap();
        let store = CustomCommandStore::load(&path).unwrap();
        assert_eq!(store.list()[0].id, moved);
        assert_eq!(store.list().len(), 8);
    }
}
