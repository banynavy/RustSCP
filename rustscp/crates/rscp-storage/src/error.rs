use std::path::{Path, PathBuf};
use thiserror::Error;

pub type StorageResult<T> = Result<T, StorageError>;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Vault is locked; unlock with master password first")]
    VaultLocked,

    /// The locked vault could not ask for the Master Password; holds the reason.
    #[error("The password is protected by the Master Password, which cannot be asked for: {0}")]
    MasterPasswordUnavailable(String),

    #[error("No Master Password is set, there is nothing to unlock")]
    NoMasterPassword,

    #[error("The Master Password is incorrect")]
    WrongMasterPassword,

    /// Nothing was written and the changes are still in memory. When `has_master_password()` is
    /// false now, it was removed and `unlock_vault` does not need any password.
    #[error("The Master Password was changed or removed in another window; the changes are not saved yet, unlock the vault again")]
    MasterPasswordChanged,

    #[error("The password cannot be empty")]
    EmptyPassword,

    /// The passwords of the sites could not be read on another computer.
    #[error("The saved passwords can be opened on this computer only; choose a password for the exported file or export without passwords")]
    ExportPasswordNeeded,

    #[error("The passwords in the file are protected; enter the password of the file")]
    ImportPasswordNeeded,

    #[error("The password does not open the file")]
    WrongImportPassword,

    #[error("File '{}' is being written by another window, try again", .0.display())]
    Busy(PathBuf),

    /// The file is damaged, or another program does not let it be read.
    #[error("File '{}' cannot be read: {reason}", .path.display())]
    Unreadable { path: PathBuf, reason: String },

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

impl StorageError {
    /// Error of a JSON file. The text of `error` can quote a value from the file, which may be a
    /// password that somebody has typed into it.
    pub(crate) fn invalid_json(error: serde_json::Error) -> Self {
        Self::Serialization(if error.is_data() {
            format!("unexpected content at line {} column {}", error.line(), error.column())
        } else {
            error.to_string()
        })
    }

    /// `self`, which came up while `path` was loaded, together with the name of the file.
    pub(crate) fn in_file(self, path: &Path) -> Self {
        Self::Unreadable {
            path: path.to_path_buf(),
            reason: match self {
                Self::Serialization(reason) => reason,
                Self::Io(e) => e.to_string(),
                other => other.to_string(),
            },
        }
    }

    /// The error of a lock once more, for another file that needed it.
    pub(crate) fn again(&self) -> Self {
        match self {
            Self::Busy(path) => Self::Busy(path.clone()),
            Self::Io(e) => Self::Io(std::io::Error::new(e.kind(), e.to_string())),
            other => Self::VaultError(other.to_string()),
        }
    }
}
