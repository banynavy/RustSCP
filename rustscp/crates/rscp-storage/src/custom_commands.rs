use crate::error::{StorageError, StorageResult};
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
}

impl CustomCommandStore {
    pub fn default_path() -> PathBuf {
        SiteStore::default_config_dir().join("custom_commands.json")
    }

    pub fn load(path: impl Into<PathBuf>) -> StorageResult<Self> {
        let path = path.into();
        if !path.exists() {
            return Ok(Self {
                path,
                commands: default_winscp_custom_commands(),
            });
        }
        let text = std::fs::read_to_string(&path)?;
        let parsed: CustomCommandsFile = serde_json::from_str(&text)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        Ok(Self {
            path,
            commands: parsed.commands,
        })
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

    pub fn save(&self) -> StorageResult<()> {
        let payload = CustomCommandsFile {
            version: 1,
            commands: self.commands.clone(),
        };
        let json = serde_json::to_string_pretty(&payload)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        crate::sites::atomic_write(&self.path, json.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
