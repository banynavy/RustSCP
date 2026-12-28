use std::io::ErrorKind;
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

    /// The file is complete on the server.
    #[error("{path} was uploaded, but its permissions could not be set to {mode:04o}: {reason}")]
    PermissionsNotSet {
        path: String,
        mode: u32,
        reason: String,
    },

    /// Some items failed and the rest was transferred.
    #[error("{}", describe_failures(.transferred, .failed))]
    SomeFilesFailed {
        transferred: u64,
        /// Path of the source and the reason, for every item. A directory stands for everything in
        /// it.
        failed: Vec<(String, String)>,
    },
}

impl CoreError {
    /// Error of a stream returned by `RemoteFileSystem::open_read` or `open_write`. Tells a lost
    /// connection from a refusal by the server.
    pub fn from_remote_stream(error: std::io::Error) -> Self {
        if error.get_ref().is_some_and(|inner| inner.is::<CoreError>()) {
            let kind = error.kind();
            return match error.into_inner().map(|inner| inner.downcast::<CoreError>()) {
                Some(Ok(inner)) => match *inner {
                    Self::Io(error) => Self::from_remote_stream(error),
                    other => other,
                },
                _ => Self::Io(kind.into()),
            };
        }
        match error.kind() {
            ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::TimedOut
            | ErrorKind::UnexpectedEof => Self::ConnectionLost(error.to_string()),
            _ => Self::Io(error),
        }
    }

    /// Tells what the error is about, unless its text does that already. It stays the same kind of
    /// error.
    pub fn about(self, path: &str) -> Self {
        let named = |text: String| {
            if text.contains(path) {
                text
            } else {
                format!("{path}: {text}")
            }
        };
        match self {
            Self::NotFound(text) => Self::NotFound(named(text)),
            Self::PermissionDenied(text) => Self::PermissionDenied(named(text)),
            Self::AlreadyExists(text) => Self::AlreadyExists(named(text)),
            Self::ConnectionLost(text) => Self::ConnectionLost(named(text)),
            Self::UnsupportedCapability(text) => Self::UnsupportedCapability(named(text)),
            Self::Protocol(text) => Self::Protocol(named(text)),
            Self::InvalidPath(text) => Self::InvalidPath(named(text)),
            Self::InvalidConfig(text) => Self::InvalidConfig(named(text)),
            Self::Io(error) => {
                let (kind, text) = (error.kind(), error.to_string());
                if text.contains(path) {
                    Self::Io(error)
                } else {
                    Self::Io(std::io::Error::new(kind, named(text)))
                }
            }
            Self::AuthFailed(_)
            | Self::HostKeyMismatch { .. }
            | Self::Cancelled
            | Self::PermissionsNotSet { .. }
            | Self::SomeFilesFailed { .. } => self,
        }
    }

    /// Whether other files would fail as well, so that it makes no sense to go on with them: there
    /// is no connection, a disk is full, or the user has cancelled it.
    pub fn ends_transfer(&self) -> bool {
        match self {
            Self::ConnectionLost(_)
            | Self::AuthFailed(_)
            | Self::HostKeyMismatch { .. }
            | Self::Cancelled => true,
            Self::Io(e) => matches!(e.kind(), ErrorKind::StorageFull | ErrorKind::QuotaExceeded),
            _ => false,
        }
    }
}

fn describe_failures(transferred: &u64, failed: &[(String, String)]) -> String {
    const SHOWN: usize = 3;
    let mut text = format!(
        "{} item(s) failed, {transferred} file(s) transferred",
        failed.len()
    );
    for (i, (path, reason)) in failed.iter().take(SHOWN).enumerate() {
        text.push_str(if i == 0 { ": " } else { "; " });
        if !reason.contains(path.as_str()) {
            text.push_str(path);
            text.push_str(": ");
        }
        text.push_str(reason);
    }
    if failed.len() > SHOWN {
        text.push_str(&format!("; and {} more", failed.len() - SHOWN));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Error;

    #[test]
    fn lost_connection_is_told_from_a_refusal() {
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::NotConnected,
            ErrorKind::TimedOut,
            ErrorKind::UnexpectedEof,
        ] {
            let error = CoreError::from_remote_stream(Error::new(kind, "gone"));
            assert!(matches!(&error, CoreError::ConnectionLost(reason) if reason == "gone"));
        }
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::StorageFull,
            ErrorKind::QuotaExceeded,
            ErrorKind::NotFound,
            ErrorKind::Other,
        ] {
            let error = CoreError::from_remote_stream(Error::new(kind, "refused"));
            assert!(matches!(&error, CoreError::Io(e) if e.kind() == kind));
        }

        let inner = CoreError::PermissionDenied("/a".into());
        let error = CoreError::from_remote_stream(Error::new(ErrorKind::BrokenPipe, inner));
        assert!(matches!(&error, CoreError::PermissionDenied(path) if path == "/a"));
        let inner = CoreError::Io(Error::new(ErrorKind::TimedOut, "late"));
        let error = CoreError::from_remote_stream(Error::other(inner));
        assert!(matches!(&error, CoreError::ConnectionLost(reason) if reason == "late"));
    }

    #[test]
    fn path_is_added_once_and_keeps_the_kind() {
        let path = "/home/b.txt";
        let error = CoreError::PermissionDenied("refused".into()).about(path);
        assert!(matches!(&error, CoreError::PermissionDenied(_)));
        assert_eq!(error.to_string(), "Permission denied: /home/b.txt: refused");
        let text = error.to_string();
        assert_eq!(error.about(path).to_string(), text);

        let error = CoreError::Io(Error::new(ErrorKind::StorageFull, "full")).about(path);
        assert!(matches!(&error, CoreError::Io(e) if e.kind() == ErrorKind::StorageFull));
        assert_eq!(error.to_string(), "I/O error: /home/b.txt: full");
        let error = CoreError::ConnectionLost("reset".into()).about(path);
        assert!(matches!(&error, CoreError::ConnectionLost(_)) && error.ends_transfer());

        // These are not about a path, or tell it in another way.
        assert!(matches!(CoreError::Cancelled.about(path), CoreError::Cancelled));
        let error = CoreError::AuthFailed("wrong password".into()).about(path);
        assert_eq!(error.to_string(), "Authentication failed: wrong password");
        let not_set = CoreError::PermissionsNotSet {
            path: "/a".into(),
            mode: 0o600,
            reason: "refused".into(),
        };
        assert!(!not_set.ends_transfer());
        let expected = "/a was uploaded, but its permissions could not be set to 0600: refused";
        assert_eq!(not_set.about(path).to_string(), expected);
    }

    #[test]
    fn partial_failure_names_the_number_and_the_first_files() {
        let failed: Vec<_> = (1..=5)
            .map(|i| (format!("/f{i}"), format!("reason {i}")))
            .chain([("/g".to_string(), "Permission denied: /g".to_string())])
            .collect();
        let text = CoreError::SomeFilesFailed {
            transferred: 7,
            failed: failed[..5].to_vec(),
        }
        .to_string();
        assert_eq!(
            text,
            "5 item(s) failed, 7 file(s) transferred: /f1: reason 1; /f2: reason 2; \
             /f3: reason 3; and 2 more"
        );
        let text = CoreError::SomeFilesFailed {
            transferred: 0,
            failed: failed[5..].to_vec(),
        }
        .to_string();
        assert_eq!(text, "1 item(s) failed, 0 file(s) transferred: Permission denied: /g");
    }
}
