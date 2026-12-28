use crate::error::{StorageError, StorageResult};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const MASTER_PASSWORD_SENTINEL: &str = "RUSTSCP_MASTER_OK_V1";

#[cfg(test)]
thread_local! {
    /// Number of keys that this thread has derived. Nothing else here takes noticeable time.
    pub(crate) static DERIVED_KEYS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EncryptedBlob {
    pub version: u8,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct DerivedKey([u8; 32]);

/// Asks the user for the Master Password. The parameter counts the wrong answers so far, an error
/// tells why there is no answer.
pub type MasterPasswordPrompt = dyn Fn(u32) -> Result<String, String> + Send + Sync;

#[derive(Clone)]
struct Keys {
    /// Encrypts every new secret.
    own: Zeroizing<String>,
    /// Version 0.1.0 could store secrets under the machine key although a Master Password was set.
    /// Only for reading those.
    machine: Option<Zeroizing<String>>,
}

struct Prompt {
    verifier: EncryptedBlob,
    machine: Option<Zeroizing<String>>,
    ask: Arc<MasterPasswordPrompt>,
}

/// Authenticated secret vault using Argon2id KDF + AES-256-GCM.
pub struct Vault {
    /// `None` while the vault is locked.
    keys: Mutex<Option<Keys>>,
    prompt: Option<Prompt>,
}

impl Default for Vault {
    fn default() -> Self {
        Self::new_machine_default()
    }
}

impl Vault {
    /// Creates a vault unlocked with a machine/user-scoped secret, returning an error if the
    /// machine secret cannot be initialized or read.
    pub fn try_new_machine_default() -> StorageResult<Self> {
        #[cfg(windows)]
        {
            let secret = Self::load_or_create_dpapi_secret_result()?;
            Ok(Self::with_keys(secret, None))
        }

        #[cfg(not(windows))]
        {
            let secret = Self::load_or_create_unix_secret_result()?;
            Ok(Self::with_keys(secret, None))
        }
    }

    /// Creates a vault unlocked with a machine/user-scoped secret (when no master password is set).
    /// - On Windows: uses a random 32-byte key protected by Windows DPAPI (`vault.dpapi`).
    /// - On macOS/Linux: uses the OS keychain CLI (`security` / `secret-tool`) or a `0o600` random
    ///   32-byte key file (`vault.key`), preserving compatibility with legacy `sites.json` files.
    ///
    /// Never silently downgrades to the predictable environment fallback if an existing vault key
    /// file is already present on disk but fails to read/unprotect — returns a locked vault instead.
    pub fn new_machine_default() -> Self {
        match Self::try_new_machine_default() {
            Ok(vault) => vault,
            Err(err) => {
                #[cfg(windows)]
                let existing_key_path =
                    crate::sites::SiteStore::default_config_dir().join("vault.dpapi");
                #[cfg(not(windows))]
                let existing_key_path =
                    crate::sites::SiteStore::default_config_dir().join("vault.key");

                if existing_key_path.exists() {
                    tracing::error!(
                        path = %existing_key_path.display(),
                        error = %err,
                        "Existing vault key file failed to load; refusing to downgrade to fallback secret"
                    );
                    Self::new_locked()
                } else {
                    tracing::warn!(
                        error = %err,
                        "Unable to initialize persistent machine vault key; using fallback secret"
                    );
                    Self::with_keys(Self::env_fallback_secret(), None)
                }
            }
        }
    }

    /// Vault with the machine key that [`Self::new_machine_default`] has used so far, if it can be
    /// read. Never creates a key.
    pub(crate) fn existing_machine() -> Option<Self> {
        let dir = crate::sites::SiteStore::default_config_dir();
        #[cfg(windows)]
        let stored = {
            let path = dir.join("vault.dpapi");
            path.exists().then(|| Self::read_dpapi_secret_result(&path))
        };
        #[cfg(not(windows))]
        let stored = {
            let path = dir.join("vault.key");
            Self::read_os_keychain_secret()
                .map(Ok)
                .or_else(|| path.exists().then(|| Self::read_existing_key_file(&path)))
        };
        match stored {
            Some(secret) => secret.ok().map(|secret| Self::with_keys(secret, None)),
            None => Some(Self::with_keys(Self::env_fallback_secret(), None)),
        }
    }

    fn read_existing_key_file(key_path: &std::path::Path) -> StorageResult<String> {
        let text = std::fs::read_to_string(key_path).map_err(|e| {
            StorageError::VaultError(format!(
                "Failed to read vault key file '{}': {e}",
                key_path.display()
            ))
        })?;
        let trimmed = text.trim().to_string();
        if trimmed.is_empty() {
            return Err(StorageError::VaultError(format!(
                "Vault key file '{}' is empty",
                key_path.display()
            )));
        }
        Ok(trimmed)
    }

    fn load_or_create_key_file_result(key_path: &std::path::Path) -> StorageResult<String> {
        use std::io::Write;

        if key_path.exists() {
            return Self::read_existing_key_file(key_path);
        }

        if let Some(parent) = key_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                StorageError::VaultError(format!(
                    "Failed to create config dir '{}': {e}",
                    parent.display()
                ))
            })?;
        }

        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let mut encoded = hex::encode(raw);
        raw.zeroize();

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(key_path) {
            Ok(mut file) => {
                if let Err(e) = file
                    .write_all(encoded.as_bytes())
                    .and_then(|()| file.sync_all())
                {
                    drop(file);
                    let _ = std::fs::remove_file(key_path);
                    encoded.zeroize();
                    return Err(StorageError::VaultError(format!(
                        "Failed to write vault key file '{}': {e}",
                        key_path.display()
                    )));
                }
                Ok(encoded)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                encoded.zeroize();
                Self::read_existing_key_file(key_path)
            }
            Err(e) => {
                encoded.zeroize();
                Err(StorageError::VaultError(format!(
                    "Failed to create vault key file '{}': {e}",
                    key_path.display()
                )))
            }
        }
    }

    /// Load an existing random key from `key_path`, or create a new 32-byte random key with strict
    /// owner-only permissions (`0o600` on Unix).
    pub fn load_or_create_key_file(key_path: &std::path::Path) -> Option<String> {
        match Self::load_or_create_key_file_result(key_path) {
            Ok(secret) => Some(secret),
            Err(e) => {
                tracing::warn!(path = %key_path.display(), error = %e, "Failed to load or create vault key file");
                None
            }
        }
    }

    #[cfg(not(windows))]
    fn read_os_keychain_secret() -> Option<String> {
        #[cfg(target_os = "macos")]
        {
            let out = std::process::Command::new("security")
                .args(["find-generic-password", "-s", "RustSCP", "-a", "vault", "-w"])
                .output()
                .ok()?;
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
            None
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let out = std::process::Command::new("secret-tool")
                .args(["lookup", "service", "RustSCP", "key", "vault"])
                .output()
                .ok()?;
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
            None
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    #[cfg(not(windows))]
    fn store_os_keychain_secret(secret: &str) -> bool {
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("security")
                .args([
                    "add-generic-password",
                    "-U",
                    "-s",
                    "RustSCP",
                    "-a",
                    "vault",
                    "-w",
                    secret,
                ])
                .status()
                .is_ok_and(|s| s.success())
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            use std::io::Write;
            use std::process::Stdio;
            if let Ok(mut child) = std::process::Command::new("secret-tool")
                .args([
                    "store",
                    "--label=RustSCP Vault Key",
                    "service",
                    "RustSCP",
                    "key",
                    "vault",
                ])
                .stdin(Stdio::piped())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(secret.as_bytes());
                }
                return child.wait().is_ok_and(|s| s.success());
            }
            false
        }
        #[cfg(not(unix))]
        {
            let _ = secret;
            false
        }
    }

    #[cfg(not(windows))]
    fn load_or_create_unix_secret_result() -> StorageResult<String> {
        use std::sync::Mutex;

        static UNIX_KEY_LOCK: Mutex<()> = Mutex::new(());
        let _guard = UNIX_KEY_LOCK
            .lock()
            .map_err(|_| StorageError::VaultError("Unix vault mutex poisoned".into()))?;

        if let Some(secret) = Self::read_os_keychain_secret() {
            return Ok(secret);
        }

        let key_path = crate::sites::SiteStore::default_config_dir().join("vault.key");
        if key_path.exists() {
            return Self::load_or_create_key_file_result(&key_path);
        }

        // Preserve compatibility with existing non-Windows installs that already saved sites.json
        // using env_fallback_secret().
        if crate::sites::SiteStore::default_path().exists() {
            return Ok(Self::env_fallback_secret());
        }

        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let mut encoded = hex::encode(raw);
        raw.zeroize();

        if Self::store_os_keychain_secret(&encoded) {
            return Ok(encoded);
        }
        encoded.zeroize();

        Self::load_or_create_key_file_result(&key_path)
    }

    fn env_fallback_secret() -> String {
        let user = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "rustscp-user".to_string());
        let host = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "rustscp-host".to_string());
        let mut h = Sha256::new();
        h.update(b"rustscp-machine-vault-v1:");
        h.update(user.as_bytes());
        h.update(b":");
        h.update(host.as_bytes());
        hex::encode(h.finalize())
    }

    #[cfg(windows)]
    fn read_dpapi_secret_result(path: &std::path::Path) -> StorageResult<String> {
        let protected = std::fs::read(path).map_err(|e| {
            StorageError::VaultError(format!(
                "Failed to read DPAPI vault key '{}': {e}",
                path.display()
            ))
        })?;
        let mut raw = rscp_win_shell::dpapi_unprotect(&protected).map_err(|e| {
            StorageError::VaultError(format!(
                "Failed to unprotect DPAPI vault key '{}': {e}",
                path.display()
            ))
        })?;
        if raw.is_empty() {
            return Err(StorageError::VaultError(format!(
                "DPAPI vault key '{}' was empty",
                path.display()
            )));
        }
        let encoded = hex::encode(&raw);
        raw.zeroize();
        Ok(encoded)
    }

    #[cfg(windows)]
    fn load_or_create_dpapi_secret_at(path: &std::path::Path) -> StorageResult<String> {
        use std::io::Write;

        if path.exists() {
            return Self::read_dpapi_secret_result(path);
        }

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                StorageError::VaultError(format!(
                    "Failed to create config dir '{}' for DPAPI vault key: {e}",
                    parent.display()
                ))
            })?;
        }

        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let protected = match rscp_win_shell::dpapi_protect(&raw) {
            Ok(bytes) => bytes,
            Err(e) => {
                raw.zeroize();
                return Err(StorageError::VaultError(format!(
                    "Failed to DPAPI-protect new vault key: {e}"
                )));
            }
        };

        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(mut file) => {
                if let Err(e) = file.write_all(&protected).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = std::fs::remove_file(path);
                    raw.zeroize();
                    return Err(StorageError::VaultError(format!(
                        "Failed to write DPAPI vault key '{}': {e}",
                        path.display()
                    )));
                }
                let encoded = hex::encode(raw);
                raw.zeroize();
                Ok(encoded)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                raw.zeroize();
                Self::read_dpapi_secret_result(path)
            }
            Err(e) => {
                raw.zeroize();
                Err(StorageError::VaultError(format!(
                    "Failed to create DPAPI vault key '{}': {e}",
                    path.display()
                )))
            }
        }
    }

    #[cfg(windows)]
    fn load_or_create_dpapi_secret_result() -> StorageResult<String> {
        use std::sync::Mutex;

        static DPAPI_LOCK: Mutex<()> = Mutex::new(());
        let _guard = DPAPI_LOCK
            .lock()
            .map_err(|_| StorageError::VaultError("DPAPI vault mutex poisoned".into()))?;

        let path = crate::sites::SiteStore::default_config_dir().join("vault.dpapi");
        Self::load_or_create_dpapi_secret_at(&path)
    }

    fn with_keys(own: impl Into<String>, machine: Option<Zeroizing<String>>) -> Self {
        Self {
            keys: Mutex::new(Some(Keys {
                own: Zeroizing::new(own.into()),
                machine,
            })),
            prompt: None,
        }
    }

    pub fn new_locked() -> Self {
        Self {
            keys: Mutex::new(None),
            prompt: None,
        }
    }

    pub fn from_master_password(master_password: impl Into<String>) -> Self {
        Self::with_keys(master_password, None)
    }

    /// Vault of a Master Password that reads secrets under the key of `machine` as well.
    pub(crate) fn from_master_password_and(password: &str, machine: Option<&Self>) -> Self {
        Self::with_keys(password, machine.and_then(Self::own_key))
    }

    /// Locked vault that calls `ask` when a secret is needed, until the answer fits `verifier`.
    pub(crate) fn asking(
        verifier: EncryptedBlob,
        machine: Option<&Self>,
        ask: Arc<MasterPasswordPrompt>,
    ) -> Self {
        Self {
            keys: Mutex::new(None),
            prompt: Some(Prompt {
                verifier,
                machine: machine.and_then(Self::own_key),
                ask,
            }),
        }
    }

    /// Takes any string for the key, also when it is not the Master Password of the sites or when
    /// they have none. New secrets would then be lost behind that string.
    #[deprecated(note = "use SiteStore::unlock_vault, which checks the Master Password")]
    pub fn unlock(&mut self, master_password: impl Into<String>) {
        self.lock();
        *self.lock_keys() = Some(Keys {
            own: Zeroizing::new(master_password.into()),
            machine: None,
        });
    }

    pub fn lock(&mut self) {
        // The keys are wiped when they are dropped.
        *self.lock_keys() = None;
    }

    pub fn is_unlocked(&self) -> bool {
        self.lock_keys().is_some()
    }

    fn lock_keys(&self) -> MutexGuard<'_, Option<Keys>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn own_key(&self) -> Option<Zeroizing<String>> {
        self.lock_keys().as_ref().map(|keys| keys.own.clone())
    }

    /// Whether both are unlocked and encrypt with the same key.
    pub(crate) fn has_key_of(&self, other: &Self) -> bool {
        self.own_key().is_some_and(|key| other.own_key().is_some_and(|other| *key == *other))
    }

    /// The key that is used for reading only, as a vault of its own.
    pub(crate) fn machine_fallback(&self) -> Option<Self> {
        let machine = self.lock_keys().as_ref()?.machine.clone()?;
        Some(Self::with_keys(machine.as_str(), None))
    }

    /// Keys of the vault. Asks for the Master Password when the vault is locked and able to ask.
    fn keys(&self) -> StorageResult<Keys> {
        let mut keys = self.lock_keys();
        if let Some(keys) = keys.as_ref() {
            return Ok(keys.clone());
        }
        let prompt = self.prompt.as_ref().ok_or(StorageError::VaultLocked)?;
        let mut wrong_answers = 0;
        loop {
            let answer =
                (prompt.ask)(wrong_answers).map_err(StorageError::MasterPasswordUnavailable)?;
            let answer = Zeroizing::new(answer);
            if prompt.verifier.is_verifier_of(&answer) {
                let unlocked = Keys {
                    own: answer,
                    machine: prompt.machine.clone(),
                };
                *keys = Some(unlocked.clone());
                return Ok(unlocked);
            }
            wrong_answers += 1;
        }
    }

    /// Fails like [`Self::encrypt`] does while the vault is locked.
    pub(crate) fn require_unlocked(&self) -> StorageResult<()> {
        self.keys().map(|_| ())
    }

    /// Blob that tells whether a password is the one of this vault.
    pub(crate) fn verifier(&self) -> StorageResult<EncryptedBlob> {
        self.encrypt(MASTER_PASSWORD_SENTINEL)
    }

    pub(crate) fn matches_verifier(&self, verifier: &EncryptedBlob) -> bool {
        self.decrypt_own(verifier)
            .is_ok_and(|plain| *plain == MASTER_PASSWORD_SENTINEL)
    }

    fn derive_key(secret: &str, salt: &[u8]) -> StorageResult<DerivedKey> {
        #[cfg(test)]
        DERIVED_KEYS.set(DERIVED_KEYS.get() + 1);
        let mut key = [0u8; 32];
        Argon2::default()
            .hash_password_into(secret.as_bytes(), salt, &mut key)
            .map_err(|e| StorageError::EncryptionFailed(e.to_string()))?;
        Ok(DerivedKey(key))
    }

    pub fn encrypt(&self, plaintext: &str) -> StorageResult<EncryptedBlob> {
        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce_bytes);

        let key = Self::derive_key(&self.keys()?.own, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key.0)
            .map_err(|e| StorageError::EncryptionFailed(e.to_string()))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| StorageError::EncryptionFailed(e.to_string()))?;

        Ok(EncryptedBlob {
            version: 1,
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(ciphertext),
        })
    }

    pub fn decrypt(&self, blob: &EncryptedBlob) -> StorageResult<String> {
        let keys = self.keys()?;
        let mut plain = Self::decrypt_with(&keys.own, blob);
        if let (Err(StorageError::DecryptionFailed), Some(machine)) = (&plain, &keys.machine) {
            plain = Self::decrypt_with(machine, blob);
        }
        plain.map(|mut plain| std::mem::take(&mut *plain))
    }

    /// Decrypts a secret under the key that this vault encrypts with, and no other.
    pub(crate) fn decrypt_own(&self, blob: &EncryptedBlob) -> StorageResult<Zeroizing<String>> {
        Self::decrypt_with(&self.keys()?.own, blob)
    }

    fn decrypt_with(secret: &str, blob: &EncryptedBlob) -> StorageResult<Zeroizing<String>> {
        let salt = B64
            .decode(&blob.salt_b64)
            .map_err(|_| StorageError::DecryptionFailed)?;
        let nonce_bytes = B64
            .decode(&blob.nonce_b64)
            .map_err(|_| StorageError::DecryptionFailed)?;
        let ciphertext = B64
            .decode(&blob.ciphertext_b64)
            .map_err(|_| StorageError::DecryptionFailed)?;

        if nonce_bytes.len() != NONCE_LEN {
            return Err(StorageError::DecryptionFailed);
        }

        // A salt of a wrong length cannot be used either.
        let key = Self::derive_key(secret, &salt).map_err(|_| StorageError::DecryptionFailed)?;
        let cipher = Aes256Gcm::new_from_slice(&key.0)
            .map_err(|_| StorageError::DecryptionFailed)?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plain = cipher
            .decrypt(nonce, ciphertext.as_ref())
            .map_err(|_| StorageError::DecryptionFailed)?;

        String::from_utf8(plain)
            .map(Zeroizing::new)
            .map_err(|_| StorageError::DecryptionFailed)
    }
}

impl EncryptedBlob {
    pub(crate) fn is_verifier_of(&self, password: &str) -> bool {
        Vault::from_master_password(password).matches_verifier(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(deprecated)]
    fn vault_encrypt_decrypt_and_wrong_password() {
        let mut vault = Vault::new_locked();
        assert!(!vault.is_unlocked());
        vault.unlock("super-secret-master");
        let blob = vault.encrypt("my-ssh-password-123").unwrap();
        let plain = vault.decrypt(&blob).unwrap();
        assert_eq!(plain, "my-ssh-password-123");

        let mut wrong = Vault::new_locked();
        wrong.unlock("wrong-master");
        assert!(wrong.decrypt(&blob).is_err());
    }

    #[test]
    fn key_file_creates_and_persists_random_secret() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("vault.key");
        let first = Vault::load_or_create_key_file(&key_path).expect("create key");
        assert_eq!(first.len(), 64);
        let second = Vault::load_or_create_key_file(&key_path).expect("reload key");
        assert_eq!(first, second);
    }

    #[test]
    fn key_file_does_not_overwrite_existing_empty_or_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("vault.key");
        std::fs::write(&key_path, "   ").unwrap();
        assert!(Vault::load_or_create_key_file(&key_path).is_none());
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), "   ");
    }

    #[test]
    #[allow(deprecated)]
    fn vault_reunlock_replaces_previous_secret() {
        let mut vault = Vault::new_locked();
        vault.unlock("first-secret");
        let blob1 = vault.encrypt("payload").unwrap();
        vault.unlock("second-secret");
        assert!(vault.decrypt(&blob1).is_err());
        let blob2 = vault.encrypt("payload").unwrap();
        assert_eq!(vault.decrypt(&blob2).unwrap(), "payload");
    }

    #[test]
    fn locked_vault_asks_until_the_answer_fits_and_reads_machine_secrets() {
        let machine = Vault::from_master_password("machine");
        let master = Vault::from_master_password("master");
        let old_secret = machine.encrypt("stored by 0.1.0").unwrap();
        let verifier = master.verifier().unwrap();

        let ask: Arc<MasterPasswordPrompt> = Arc::new(|wrong| {
            Ok(["typo", "master"][wrong as usize].to_string())
        });
        let vault = Vault::asking(verifier.clone(), Some(&machine), ask);
        assert!(!vault.is_unlocked());
        assert_eq!(vault.decrypt(&old_secret).unwrap(), "stored by 0.1.0");
        assert!(vault.is_unlocked());
        assert!(vault.decrypt_own(&old_secret).is_err());
        // The next secret needs no further answer and goes under the Master Password.
        let new_secret = vault.encrypt("new").unwrap();
        assert_eq!(*master.decrypt_own(&new_secret).unwrap(), "new");

        let ask: Arc<MasterPasswordPrompt> = Arc::new(|_| Err("nobody is here".into()));
        let vault = Vault::asking(verifier, None, ask);
        let error = vault.encrypt("new").unwrap_err();
        assert!(matches!(&error, StorageError::MasterPasswordUnavailable(_)));
        assert!(error.to_string().contains("nobody is here"));
        assert!(matches!(
            Vault::new_locked().decrypt(&new_secret),
            Err(StorageError::VaultLocked)
        ));
    }
}
