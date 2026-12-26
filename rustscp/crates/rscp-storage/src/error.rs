use thiserror::Error;

pub type StorageResult<T> = Result<T, StorageError>;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Vault is locked; unlock with master password first")]
    VaultLocked,

    #[error("Invalid master password or corrupted ciphertext")]
    DecryptionFailed,

    #[error("Encryption error: {0}")]
    EncryptionFailed(String),

    #[error("Site not found: {0}")]
    SiteNotFound(String),

    #[error("Site already exists: {0}")]
    DuplicateSite(String),

    #[error("Vault error: {0}")]
    VaultError(String),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
