//! Named synchronizations, in `sync_profiles.json`, which all windows and `rscp sync` share.

use crate::error::{StorageError, StorageResult};
use crate::shared_file::{
    keep_damaged_copy, load_file, lock_for_writing, merge_lists, read_optional, same, LOCK_LIMIT,
};
use crate::sites::{atomic_write, SiteStore};
use rscp_core::SyncOptions;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncProfile {
    pub id: Uuid,
    /// Never blank, and no two profiles have the same one, whatever its case.
    pub name: String,
    /// The saved site it is for. When that is gone, the one with `site_name` is taken.
    pub site_id: Option<Uuid>,
    /// Name with the folder, as in `SiteEntry::full_name`.
    pub site_name: String,
    pub local_dir: PathBuf,
    pub remote_dir: String,
    pub options: SyncOptions,
    /// Whether local files are deleted to the Recycle Bin.
    #[serde(default)]
    pub use_trash: bool,
}

#[derive(Serialize, Deserialize)]
struct ProfileFile {
    #[serde(default)]
    version: u8,
    profiles: Vec<Value>,
}

/// What a file has.
#[derive(Default)]
struct Content {
    profiles: Vec<SyncProfile>,
    /// Entries that cannot be used, such as those of a later version. They are written back as
    /// they are.
    unreadable: Vec<Value>,
}

fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn sort_by_name(profiles: &mut [SyncProfile]) {
    profiles.sort_by_cached_key(|p| p.name.to_lowercase());
}

fn parse(content: &[u8]) -> StorageResult<Content> {
    let file: ProfileFile =
        serde_json::from_slice(content).map_err(StorageError::invalid_json)?;
    let mut parsed = Content::default();
    for entry in file.profiles {
        let profile = SyncProfile::deserialize(&entry).ok().map(|mut profile| {
            profile.name = profile.name.trim().to_string();
            profile
        });
        let usable = profile.filter(|profile| {
            !profile.name.is_empty()
                && !parsed.profiles.iter().any(|p| same_name(&p.name, &profile.name))
        });
        match usable {
            Some(profile) => parsed.profiles.push(profile),
            None => {
                tracing::warn!("A synchronization profile cannot be used, it is left as it is");
                parsed.unreadable.push(entry);
            }
        }
    }
    sort_by_name(&mut parsed.profiles);
    Ok(parsed)
}

pub struct SyncProfileStore {
    path: PathBuf,
    profiles: Vec<SyncProfile>,
    /// The profiles when they were loaded or saved the last time. What differs from them was
    /// changed here, the rest may have been changed by another window.
    saved: Vec<SyncProfile>,
    unreadable: Vec<Value>,
}

impl SyncProfileStore {
    pub fn default_path() -> PathBuf {
        SiteStore::default_config_dir().join("sync_profiles.json")
    }

    pub fn load(path: impl Into<PathBuf>) -> StorageResult<Self> {
        let path = path.into();
        let content = load_file(&path, parse)?.unwrap_or_default();
        Ok(Self::with_content(path, content))
    }

    /// Like [`Self::load`]. When the file cannot be read, the store is empty and the reason is
    /// returned; see [`SiteStore::load_or_empty`] for what saving does then.
    pub fn load_or_empty(path: impl Into<PathBuf>) -> (Self, Option<StorageError>) {
        let path = path.into();
        match Self::load(&path) {
            Ok(store) => (store, None),
            Err(e) => (Self::with_content(path, Content::default()), Some(e)),
        }
    }

    fn with_content(path: PathBuf, content: Content) -> Self {
        Self {
            path,
            saved: content.profiles.clone(),
            profiles: content.profiles,
            unreadable: content.unreadable,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sorted by name.
    pub fn list(&self) -> &[SyncProfile] {
        &self.profiles
    }

    /// Whatever the case of the name.
    pub fn find_by_name(&self, name: &str) -> Option<&SyncProfile> {
        self.profiles.iter().find(|p| same_name(&p.name, name.trim()))
    }

    /// Adds a profile, or replaces the one with the same name, which keeps its id. A profile without
    /// a name is not taken.
    pub fn upsert(&mut self, mut profile: SyncProfile) {
        profile.name = profile.name.trim().to_string();
        if profile.name.is_empty() {
            tracing::warn!("A synchronization profile needs a name");
            return;
        }
        match self.profiles.iter().position(|p| same_name(&p.name, &profile.name)) {
            Some(index) => {
                profile.id = self.profiles[index].id;
                self.profiles[index] = profile;
            }
            None => {
                // A copy under a new name is a profile of its own.
                if self.profiles.iter().any(|p| p.id == profile.id) {
                    profile.id = Uuid::new_v4();
                }
                self.profiles.push(profile);
            }
        }
        sort_by_name(&mut self.profiles);
    }

    pub fn remove(&mut self, id: Uuid) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != id);
        self.profiles.len() != before
    }

    /// Takes over what other windows have saved, and keeps the changes made here.
    pub fn reload(&mut self) -> StorageResult<()> {
        let Some(file) = load_file(&self.path, parse)? else {
            return Ok(());
        };
        self.profiles = self.merge(&file.profiles);
        self.saved = file.profiles;
        self.unreadable = file.unreadable;
        Ok(())
    }

    /// Writes the changes made here to the file and takes over those of other windows.
    pub fn save(&mut self) -> StorageResult<()> {
        let _lock = lock_for_writing(&self.path, LOCK_LIMIT)?;
        let mut profiles = self.profiles.clone();
        let mut unreadable = self.unreadable.clone();
        if let Some(content) = read_optional(&self.path)? {
            match parse(&content) {
                Ok(file) => {
                    profiles = self.merge(&file.profiles);
                    unreadable = file.unreadable;
                }
                Err(_) => keep_damaged_copy(&self.path, &content)?,
            }
        }
        let mut entries = Vec::with_capacity(profiles.len() + unreadable.len());
        for profile in &profiles {
            let entry = serde_json::to_value(profile)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            entries.push(entry);
        }
        entries.extend(unreadable.iter().cloned());
        let file = ProfileFile {
            version: 1,
            profiles: entries,
        };
        let json = serde_json::to_string_pretty(&file)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        atomic_write(&self.path, json.as_bytes())?;
        self.saved = profiles.clone();
        self.profiles = profiles;
        self.unreadable = unreadable;
        Ok(())
    }

    /// The profiles of the file with the changes made here.
    fn merge(&self, file: &[SyncProfile]) -> Vec<SyncProfile> {
        let merged = merge_lists(
            &self.saved,
            &self.profiles,
            file,
            |p| p.id,
            same,
            |_, ours, _| ours.clone(),
        );
        let changed_here = |profile: &SyncProfile| {
            self.profiles
                .iter()
                .find(|ours| ours.id == profile.id)
                .is_some_and(|ours| !self.saved.iter().any(|old| same(old, ours)))
        };
        // Two windows can have given one name to different profiles. The one saved later stays,
        // under the id that the file has.
        let mut unique: Vec<SyncProfile> = Vec::with_capacity(merged.len());
        for profile in merged {
            match unique.iter_mut().find(|p| same_name(&p.name, &profile.name)) {
                Some(first) if changed_here(&profile) => {
                    let id = first.id;
                    *first = SyncProfile { id, ..profile };
                }
                Some(_) => {}
                None => unique.push(profile),
            }
        }
        sort_by_name(&mut unique);
        unique
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_file::test_files::damaged_copies;

    fn profile(name: &str) -> SyncProfile {
        SyncProfile {
            id: Uuid::new_v4(),
            name: name.into(),
            site_id: None,
            site_name: "Work/web".into(),
            local_dir: PathBuf::from("site"),
            remote_dir: "/var/www".into(),
            options: SyncOptions::default(),
            use_trash: false,
        }
    }

    fn with_dir(name: &str, remote_dir: &str) -> SyncProfile {
        SyncProfile {
            remote_dir: remote_dir.into(),
            ..profile(name)
        }
    }

    fn entries(store: &SyncProfileStore) -> Vec<(&str, &str)> {
        store.list().iter().map(|p| (p.name.as_str(), p.remote_dir.as_str())).collect()
    }

    fn store(path: &Path) -> SyncProfileStore {
        SyncProfileStore::load(path).unwrap()
    }

    #[test]
    fn names_are_trimmed_and_unique_whatever_their_case() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync_profiles.json");
        let mut first = store(&path);
        first.upsert(profile("  Đẩy lên  "));
        first.upsert(profile("backup"));
        first.upsert(profile("   "));
        let id = first.find_by_name("đẩy LÊN").unwrap().id;
        first.upsert(with_dir("ĐẨY LÊN", "/new"));
        assert_eq!(entries(&first), [("backup", "/var/www"), ("ĐẨY LÊN", "/new")]);
        assert_eq!(first.find_by_name(" đẩy lên ").unwrap().id, id);

        // A copy under a new name does not take the place of the original, nor its id.
        let copy = SyncProfile {
            name: "Upload".into(),
            ..first.find_by_name("đẩy lên").unwrap().clone()
        };
        first.upsert(copy);
        let expected = [("backup", "/var/www"), ("Upload", "/new"), ("ĐẨY LÊN", "/new")];
        assert_eq!(entries(&first), expected);
        assert_ne!(first.find_by_name("upload").unwrap().id, id);
        first.save().unwrap();

        let mut again = store(&path);
        assert_eq!(entries(&again), entries(&first));
        assert!(again.remove(id));
        assert!(!again.remove(id));
        again.save().unwrap();
        assert_eq!(entries(&store(&path)), [("backup", "/var/www"), ("Upload", "/new")]);
    }

    #[test]
    fn two_windows_keep_the_changes_of_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync_profiles.json");
        let mut first = store(&path);
        for name in ["edited", "kept", "removed"] {
            first.upsert(profile(name));
        }
        first.save().unwrap();
        let mut second = store(&path);

        first.upsert(with_dir("edited", "/first"));
        let removed = first.find_by_name("removed").unwrap().id;
        first.remove(removed);
        first.upsert(profile("of first"));
        first.save().unwrap();

        // Not saved yet, so that reloading keeps it.
        second.upsert(with_dir("of second", "/second"));
        second.reload().unwrap();
        let expected = [
            ("edited", "/first"),
            ("kept", "/var/www"),
            ("of first", "/var/www"),
            ("of second", "/second"),
        ];
        assert_eq!(entries(&second), expected);
        second.save().unwrap();
        assert_eq!(entries(&store(&path)), expected);

        // The same new name in both: the one saved later stays, under one id.
        let mut third = store(&path);
        let mut fourth = store(&path);
        third.upsert(with_dir("new", "/third"));
        third.save().unwrap();
        fourth.upsert(with_dir("NEW", "/fourth"));
        fourth.save().unwrap();
        let saved = store(&path);
        assert_eq!(saved.list().len(), 5);
        let new = saved.find_by_name("new").unwrap();
        assert_eq!(new.remote_dir, "/fourth");
        assert_eq!(new.id, third.find_by_name("new").unwrap().id);
    }

    #[test]
    fn an_entry_that_cannot_be_read_is_written_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync_profiles.json");
        let mut first = store(&path);
        first.upsert(profile("good"));
        first.save().unwrap();
        let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let later = serde_json::json!({ "name": "later", "options": { "direction": "Sideways" } });
        file["profiles"].as_array_mut().unwrap().push(later.clone());
        std::fs::write(&path, file.to_string()).unwrap();

        let mut second = store(&path);
        assert_eq!(entries(&second), [("good", "/var/www")]);
        second.upsert(profile("other"));
        second.save().unwrap();
        first.upsert(profile("third"));
        first.save().unwrap();
        let file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let written = file["profiles"].as_array().unwrap();
        assert_eq!(written.len(), 4);
        assert_eq!(written.iter().filter(|entry| **entry == later).count(), 1);
    }

    #[test]
    fn a_damaged_file_is_kept_before_it_is_written_anew() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync_profiles.json");
        assert!(SyncProfileStore::load_or_empty(&path).1.is_none());
        std::fs::write(&path, "{ damaged").unwrap();
        assert!(SyncProfileStore::load(&path).is_err());
        let (mut broken, error) = SyncProfileStore::load_or_empty(&path);
        assert!(matches!(error, Some(StorageError::Unreadable { .. })));
        assert!(broken.list().is_empty());
        assert!(broken.reload().is_err());
        assert!(damaged_copies(&path).is_empty());
        broken.upsert(profile("one"));
        broken.save().unwrap();
        assert_eq!(damaged_copies(&path), ["{ damaged"]);
        assert_eq!(entries(&store(&path)), [("one", "/var/www")]);
    }
}
