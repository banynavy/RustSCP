use thiserror::Error;

pub type CoreResult<T> = Result<T, CoreError>;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("Authentication failed: {0}")]
    AuthFailed(String),

    #[error("Host key verification failed for {host}:{port}: {reason}")]
    HostKeyMismatch {
        host: String,
        port: u16,
        reason: String,
    },

    #[error("Path not found: {0}")]
    NotFound(String),

    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    #[error("Already exists: {0}")]
    AlreadyExists(String),

    #[error("Connection lost: {0}")]
    ConnectionLost(String),

    #[error("Operation cancelled")]
    Cancelled,

    #[error("Unsupported capability: {0}")]
    UnsupportedCapability(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Invalid path: {0}")]
    InvalidPath(String),

    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
