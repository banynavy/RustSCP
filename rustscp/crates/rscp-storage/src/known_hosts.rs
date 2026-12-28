use crate::error::{StorageError, StorageResult};
use crate::shared_file::{
    keep_damaged_copy, load_file, lock_for_writing, merge_lists, read_optional, LOCK_LIMIT,
};
use crate::sites::SiteStore;
use async_trait::async_trait;
use rscp_core::{HostKeyDecision, HostKeyInfo, HostKeyVerifier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHostRecord {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub sha256_fingerprint: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct KnownHostsFile {
    hosts: BTreeMap<String, KnownHostRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyStatus {
    Trusted,
    Unknown,
    Mismatch { expected_fingerprint: String },
}

type Records = BTreeMap<String, KnownHostRecord>;

#[derive(Default)]
struct State {
    records: Records,
    /// Content of the file when it was loaded or saved the last time. What differs from it was
    /// changed here, the rest may have been changed by another window.
    saved: Records,
}

pub struct KnownHostsStore {
    path: PathBuf,
    state: Mutex<State>,
}

fn parse_records(content: &[u8]) -> StorageResult<Records> {
    serde_json::from_slice::<KnownHostsFile>(content)
        .map(|file| file.hosts)
        .map_err(StorageError::invalid_json)
}

fn normalize_sha256_body(fp: &str) -> Option<&str> {
    let (start, body) = fp.trim().split_at_checked("SHA256:".len())?;
    let body = body.trim_end_matches('=');
    (start.eq_ignore_ascii_case("SHA256:") && !body.is_empty()).then_some(body)
}

fn fingerprints_match_exact(expected: &str, actual: &str) -> bool {
    match (
        normalize_sha256_body(expected),
        normalize_sha256_body(actual),
    ) {
        (Some(exp_body), Some(act_body)) => exp_body == act_body,
        _ => expected.trim() == actual.trim(),
    }
}

/// Match a presented SSH host key against a pinned specification.
///
/// Supports:
/// - `;`-separated candidate specs
/// - WinSCP format `"ssh-ed25519 255 SHA256:..."` (checks algorithm token + SHA256 fingerprint)
/// - Plain `"SHA256:..."` fingerprints
///
/// The `"SHA256:"` prefix is compared case-insensitively, while the Base64 digest body is
/// compared strictly case-sensitively.
pub fn matches_expected_hostkey(expected_spec: &str, info: &HostKeyInfo) -> bool {
    for raw_entry in expected_spec.split(';') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = entry.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        if tokens.len() == 1 {
            if fingerprints_match_exact(tokens[0], &info.sha256_fingerprint) {
                return true;
            }
            continue;
        }

        let Some(fp_token) = tokens
            .iter()
            .rev()
            .copied()
            .find(|t| normalize_sha256_body(t).is_some())
        else {
            continue;
        };

        let first = tokens[0];
        let alg_matches = if normalize_sha256_body(first).is_some()
            || first.chars().all(|c| c.is_ascii_digit())
        {
            true
        } else {
            first.eq_ignore_ascii_case(&info.algorithm)
        };

        if alg_matches && fingerprints_match_exact(fp_token, &info.sha256_fingerprint) {
            return true;
        }
    }
    false
}

impl KnownHostsStore {
    pub fn default_path() -> PathBuf {
        SiteStore::default_config_dir().join("known_hosts.json")
    }

    pub fn load(path: impl Into<PathBuf>) -> StorageResult<Self> {
        let path = path.into();
        let records = load_file(&path, parse_records)?.unwrap_or_default();
        Ok(Self::with_records(path, records))
    }

    /// Like [`Self::load`]. When the file cannot be read, the store is empty and the reason is
    /// returned; see [`SiteStore::load_or_empty`] for what saving does then.
    pub fn load_or_empty(path: impl Into<PathBuf>) -> (Self, Option<StorageError>) {
        let path = path.into();
        match Self::load(&path) {
            Ok(store) => (store, None),
            Err(e) => (Self::with_records(path, Records::new()), Some(e)),
        }
    }

    fn with_records(path: PathBuf, records: Records) -> Self {
        Self {
            path,
            state: Mutex::new(State {
                saved: records.clone(),
                records,
            }),
        }
    }

    pub fn load_default() -> StorageResult<Self> {
        Self::load(Self::default_path())
    }

    fn key_for(host: &str, port: u16, algorithm: &str) -> String {
        format!("{}:{}:{}", host.to_ascii_lowercase(), port, algorithm)
    }

    pub fn check(&self, info: &HostKeyInfo) -> HostKeyStatus {
        let key = Self::key_for(&info.host, info.port, &info.algorithm);
        let guard = self.state.lock().expect("known_hosts lock");
        if let Some(rec) = guard.records.get(&key) {
            return if fingerprints_match_exact(&rec.sha256_fingerprint, &info.sha256_fingerprint) {
                HostKeyStatus::Trusted
            } else {
                HostKeyStatus::Mismatch {
                    expected_fingerprint: rec.sha256_fingerprint.clone(),
                }
            };
        }
        // Prevent algorithm-downgrade MITM: if any key is already pinned for (host, port)
        // under a different algorithm, report Mismatch instead of Unknown.
        let host_lower = info.host.to_ascii_lowercase();
        if let Some(existing) = guard
            .records
            .values()
            .find(|rec| rec.host.to_ascii_lowercase() == host_lower && rec.port == info.port)
        {
            return HostKeyStatus::Mismatch {
                expected_fingerprint: existing.sha256_fingerprint.clone(),
            };
        }
        HostKeyStatus::Unknown
    }

    pub fn trust(&self, info: &HostKeyInfo) -> StorageResult<()> {
        let key = Self::key_for(&info.host, info.port, &info.algorithm);
        {
            let mut guard = self.state.lock().expect("known_hosts lock");
            guard.records.insert(
                key,
                KnownHostRecord {
                    host: info.host.clone(),
                    port: info.port,
                    algorithm: info.algorithm.clone(),
                    sha256_fingerprint: info.sha256_fingerprint.clone(),
                },
            );
        }
        self.save()
    }

    /// Writes the changes made here to the file and takes over those of other windows.
    pub fn save(&self) -> StorageResult<()> {
        let mut state = self.state.lock().expect("known_hosts lock");
        let _lock = lock_for_writing(&self.path, LOCK_LIMIT)?;
        let merged = match read_optional(&self.path)? {
            None => state.records.clone(),
            Some(content) => match parse_records(&content) {
                Ok(file) => {
                    let list = |records: &Records| -> Vec<(String, KnownHostRecord)> {
                        records.clone().into_iter().collect()
                    };
                    merge_lists(
                        &list(&state.saved),
                        &list(&state.records),
                        &list(&file),
                        |(key, _)| key.clone(),
                        |old, now| old == now,
                        |_, ours, _| ours.clone(),
                    )
                    .into_iter()
                    .collect()
                }
                Err(_) => {
                    keep_damaged_copy(&self.path, &content)?;
                    state.records.clone()
                }
            },
        };
        self.write(&merged)?;
        *state = State {
            saved: merged.clone(),
            records: merged,
        };
        Ok(())
    }

    fn write(&self, records: &Records) -> StorageResult<()> {
        let file = KnownHostsFile {
            hosts: records.clone(),
        };
        let json = serde_json::to_string_pretty(&file)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        crate::sites::atomic_write(&self.path, json.as_bytes())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.state.lock().expect("known_hosts lock").records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Forgets all keys, including those that another window has added meanwhile.
    pub fn clear(&self) -> StorageResult<usize> {
        let mut state = self.state.lock().expect("known_hosts lock");
        let _lock = lock_for_writing(&self.path, LOCK_LIMIT)?;
        self.write(&Records::new())?;
        Ok(std::mem::take(&mut *state).records.len())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyPolicy {
    /// Reject unknown keys and mismatches.
    Strict,
    /// Trust-on-first-use: accept and save unknown keys, reject mismatches.
    AcceptNew,
}

/// Host key verifier backed by `KnownHostsStore`, with optional interactive callback.
pub struct StoreHostKeyVerifier {
    store: Arc<KnownHostsStore>,
    policy: VerifyPolicy,
    expected_fingerprint: Option<String>,
}

impl StoreHostKeyVerifier {
    pub fn new(
        store: Arc<KnownHostsStore>,
        policy: VerifyPolicy,
        expected_fingerprint: Option<String>,
    ) -> Self {
        Self {
            store,
            policy,
            expected_fingerprint,
        }
    }
}

#[async_trait]
impl HostKeyVerifier for StoreHostKeyVerifier {
    async fn verify(&self, info: &HostKeyInfo) -> HostKeyDecision {
        if let Some(expected) = &self.expected_fingerprint {
            return if matches_expected_hostkey(expected, info) {
                HostKeyDecision::AcceptOnce
            } else {
                HostKeyDecision::Reject
            };
        }

        match self.store.check(info) {
            HostKeyStatus::Trusted => HostKeyDecision::AcceptOnce,
            HostKeyStatus::Mismatch { .. } => HostKeyDecision::Reject,
            HostKeyStatus::Unknown => match self.policy {
                VerifyPolicy::Strict => HostKeyDecision::Reject,
                VerifyPolicy::AcceptNew => {
                    if let Err(err) = self.store.trust(info) {
                        tracing::warn!(
                            host = %info.host,
                            port = info.port,
                            error = %err,
                            "Failed to persist trusted host key to known_hosts store"
                        );
                    }
                    HostKeyDecision::AcceptAndSave
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_file::test_files::*;

    #[tokio::test]
    async fn tofu_and_mismatch_detection() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(KnownHostsStore::load(dir.path().join("kh.json")).unwrap());
        let verifier = StoreHostKeyVerifier::new(store.clone(), VerifyPolicy::AcceptNew, None);

        let key1 = HostKeyInfo {
            host: "example.com".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: "SHA256:AaBbCcDd".into(),
            key_base64: "AAA".into(),
        };
        assert_eq!(verifier.verify(&key1).await, HostKeyDecision::AcceptAndSave);
        assert_eq!(store.check(&key1), HostKeyStatus::Trusted);

        // Case difference in Base64 body must be treated as Mismatch
        let case_mismatch = HostKeyInfo {
            host: "example.com".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: "SHA256:aabbccdd".into(),
            key_base64: "AAA".into(),
        };
        assert_eq!(verifier.verify(&case_mismatch).await, HostKeyDecision::Reject);

        // Different algorithm for same (host, port) must be Mismatch, NOT Unknown
        let alg_downgrade = HostKeyInfo {
            host: "example.com".into(),
            port: 22,
            algorithm: "ssh-rsa".into(),
            sha256_fingerprint: "SHA256:OtherKey123".into(),
            key_base64: "BBB".into(),
        };
        assert!(matches!(
            store.check(&alg_downgrade),
            HostKeyStatus::Mismatch { .. }
        ));
        assert_eq!(verifier.verify(&alg_downgrade).await, HostKeyDecision::Reject);

        let key2 = HostKeyInfo {
            sha256_fingerprint: "SHA256:bbbb".into(),
            ..key1
        };
        assert_eq!(verifier.verify(&key2).await, HostKeyDecision::Reject);
    }

    #[test]
    fn matches_expected_hostkey_supports_winscp_semicolon_and_case_sensitivity() {
        let info = HostKeyInfo {
            host: "prod.example.com".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: "SHA256:AbCdEf123456".into(),
            key_base64: "AAA".into(),
        };

        assert!(matches_expected_hostkey("SHA256:AbCdEf123456", &info));
        assert!(matches_expected_hostkey("sha256:AbCdEf123456", &info));
        assert!(!matches_expected_hostkey("SHA256:abcdef123456", &info));
        assert!(matches_expected_hostkey(
            "ssh-rsa 2048 SHA256:WrongKey; ssh-ed25519 255 SHA256:AbCdEf123456",
            &info
        ));
        assert!(!matches_expected_hostkey(
            "ssh-rsa 2048 SHA256:AbCdEf123456",
            &info
        ));
        // What the user has typed can contain any letters.
        for spec in ["khóa mới", "sha256ớ", "SHA256:ớ", "SHA256:", "ớ ớớớ 255", ";"] {
            assert!(!matches_expected_hostkey(spec, &info), "{spec}");
        }
        assert!(matches_expected_hostkey("khóa mới; SHA256:AbCdEf123456=", &info));
    }

    #[test]
    fn known_hosts_len_is_empty_and_clear() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kh_clear.json");
        let store = KnownHostsStore::load(&path).unwrap();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);

        let k1 = HostKeyInfo {
            host: "h1.example.com".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: "SHA256:1111".into(),
            key_base64: "AAA".into(),
        };
        let k2 = HostKeyInfo {
            host: "h2.example.com".into(),
            port: 2222,
            algorithm: "ssh-rsa".into(),
            sha256_fingerprint: "SHA256:2222".into(),
            key_base64: "BBB".into(),
        };
        store.trust(&k1).unwrap();
        store.trust(&k2).unwrap();
        assert!(!store.is_empty());
        assert_eq!(store.len(), 2);

        let cleared = store.clear().unwrap();
        assert_eq!(cleared, 2);
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);

        let reloaded = KnownHostsStore::load(&path).unwrap();
        assert!(reloaded.is_empty());
        assert_eq!(reloaded.check(&k1), HostKeyStatus::Unknown);
    }

    fn key(host: &str, fingerprint: &str) -> HostKeyInfo {
        HostKeyInfo {
            host: host.into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: fingerprint.into(),
            key_base64: "AAA".into(),
        }
    }

    #[test]
    fn unreadable_file_gives_an_empty_store_on_the_same_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts.json");
        assert!(KnownHostsStore::load_or_empty(&path).1.is_none());
        std::fs::write(&path, "{ damaged").unwrap();
        let (store, error) = KnownHostsStore::load_or_empty(&path);
        assert!(matches!(
            error,
            Some(StorageError::Unreadable { path: named, .. }) if named == path
        ));
        assert!(store.is_empty());
        assert_eq!(store.path(), path);
        assert!(damaged_copies(&path).is_empty());
        store.trust(&key("one", "SHA256:one")).unwrap();
        assert_eq!(damaged_copies(&path), ["{ damaged"]);
        assert_eq!(KnownHostsStore::load(&path).unwrap().len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn host_keys_of_a_file_in_use_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts.json");
        KnownHostsStore::load(&path).unwrap().trust(&key("one", "SHA256:one")).unwrap();
        let other_program = lock_out_others(&path);
        let (store, error) = KnownHostsStore::load_or_empty(&path);
        assert!(matches!(error, Some(StorageError::Unreadable { .. })));
        assert!(store.trust(&key("two", "SHA256:two")).is_err());
        drop(other_program);
        store.save().unwrap();
        assert_eq!(KnownHostsStore::load(&path).unwrap().len(), 2);
    }

    #[test]
    fn two_windows_keep_the_host_keys_of_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts.json");
        KnownHostsStore::load(&path).unwrap().trust(&key("old", "SHA256:old")).unwrap();

        let first = KnownHostsStore::load(&path).unwrap();
        let second = KnownHostsStore::load(&path).unwrap();
        first.trust(&key("one", "SHA256:one")).unwrap();
        first.trust(&key("old", "SHA256:replaced")).unwrap();
        second.trust(&key("two", "SHA256:two")).unwrap();
        for store in [&second, &KnownHostsStore::load(&path).unwrap()] {
            assert_eq!(store.len(), 3);
            assert_eq!(store.check(&key("one", "SHA256:one")), HostKeyStatus::Trusted);
            assert_eq!(store.check(&key("two", "SHA256:two")), HostKeyStatus::Trusted);
            assert_eq!(store.check(&key("old", "SHA256:replaced")), HostKeyStatus::Trusted);
        }

        // Cleared keys do not come back with the next key that the other window saves.
        assert_eq!(second.clear().unwrap(), 3);
        first.trust(&key("three", "SHA256:three")).unwrap();
        assert_eq!(KnownHostsStore::load(&path).unwrap().len(), 1);
    }
}
