use crate::error::{StorageError, StorageResult};
use crate::sites::SiteStore;
use async_trait::async_trait;
use rscp_core::{HostKeyDecision, HostKeyInfo, HostKeyVerifier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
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

pub struct KnownHostsStore {
    path: PathBuf,
    records: Mutex<BTreeMap<String, KnownHostRecord>>,
}

fn normalize_sha256_body(fp: &str) -> Option<&str> {
    let trimmed = fp.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("SHA256:") {
        let body = trimmed[7..].trim_end_matches('=');
        if !body.is_empty() {
            return Some(body);
        }
    }
    None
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
        if !path.exists() {
            return Ok(Self {
                path,
                records: Mutex::new(BTreeMap::new()),
            });
        }
        let text = std::fs::read_to_string(&path)?;
        let parsed: KnownHostsFile = serde_json::from_str(&text)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        Ok(Self {
            path,
            records: Mutex::new(parsed.hosts),
        })
    }

    pub fn load_default() -> StorageResult<Self> {
        Self::load(Self::default_path())
    }

    fn key_for(host: &str, port: u16, algorithm: &str) -> String {
        format!("{}:{}:{}", host.to_ascii_lowercase(), port, algorithm)
    }

    pub fn check(&self, info: &HostKeyInfo) -> HostKeyStatus {
        let key = Self::key_for(&info.host, info.port, &info.algorithm);
        let guard = self.records.lock().expect("known_hosts lock");
        if let Some(rec) = guard.get(&key) {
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
            let mut guard = self.records.lock().expect("known_hosts lock");
            guard.insert(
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

    pub fn save(&self) -> StorageResult<()> {
        let guard = self.records.lock().expect("known_hosts lock");
        let file = KnownHostsFile {
            hosts: guard.clone(),
        };
        let json = serde_json::to_string_pretty(&file)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        crate::sites::atomic_write(&self.path, json.as_bytes())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.records.lock().expect("known_hosts lock").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) -> StorageResult<usize> {
        let removed = {
            let mut guard = self.records.lock().expect("known_hosts lock");
            let count = guard.len();
            guard.clear();
            count
        };
        self.save()?;
        Ok(removed)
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
}
