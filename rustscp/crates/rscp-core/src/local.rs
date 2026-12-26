use crate::error::{CoreError, CoreResult};
use crate::fs::RemoteFileSystem;
use crate::model::{
    CommandOutput, EntryKind, FilePermissions, FsCapabilities, Protocol, RemoteEntry,
};
use async_trait::async_trait;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::SystemTime;
use tokio::fs::OpenOptions;
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWrite, SeekFrom};

/// Sanitize a remote file name so it can be safely written on Windows and POSIX hosts.
pub fn sanitize_windows_filename(name: &str) -> String {
    let mut cleaned: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if (c as u32) < 32 => '_',
            other => other,
        })
        .collect();

    while cleaned.ends_with(' ') || cleaned.ends_with('.') {
        cleaned.pop();
    }
    if cleaned.is_empty() {
        return "_".to_string();
    }

    let upper = cleaned.to_ascii_uppercase();
    let stem = upper.split('.').next().unwrap_or(&upper);
    let reserved = matches!(
        stem,
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if reserved {
        format!("_{cleaned}")
    } else {
        cleaned
    }
}

/// Key for matching a remote or local name with names in a local directory. As in the original,
/// names are compared as they would be spelled locally and, on Windows, ignoring the case.
pub(crate) fn local_name_key(name: &str) -> String {
    let local = sanitize_windows_filename(name);
    if cfg!(windows) {
        local.to_lowercase()
    } else {
        local
    }
}

/// What a local directory item is after following a symbolic link or junction.
pub(crate) struct LocalNode {
    /// Attributes of the item itself.
    pub own: std::fs::Metadata,
    /// Attributes of what it leads to; `None` for a broken link.
    pub target: Option<std::fs::Metadata>,
}

impl LocalNode {
    pub(crate) async fn read(path: &Path) -> std::io::Result<Self> {
        let own = tokio::fs::symlink_metadata(path).await?;
        let target = if own.file_type().is_symlink() {
            tokio::fs::metadata(path).await.ok()
        } else {
            Some(own.clone())
        };
        Ok(Self { own, target })
    }

    pub(crate) fn is_link(&self) -> bool {
        self.own.file_type().is_symlink()
    }
}

/// Directory links followed on the way to a local directory. The original follows them, but
/// relies on the path length limit to stop at a link that leads back to one of its parents.
#[derive(Debug, Clone, Default)]
pub(crate) struct LinkTrail(Vec<PathBuf>);

impl LinkTrail {
    /// Trail for the contents of the directory link `link` found in the directory `parent`.
    /// `None` when following it would never end.
    pub(crate) fn follow(&self, parent: &Path, link: &Path) -> Option<Self> {
        let target = std::fs::canonicalize(link).ok()?;
        let mut trail = self.0.clone();
        trail.push(std::fs::canonicalize(parent).ok()?);
        if trail.iter().any(|dir| dir.starts_with(&target)) {
            return None;
        }
        Some(Self(trail))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Apply Windows extended-length path prefix (`\\?\` or `\\?\UNC\`) when needed for paths > 248 chars.
pub fn to_extended_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if s.starts_with(r"\\?\") {
            if s.contains('/') {
                return PathBuf::from(s.replace('/', r"\"));
            }
            return path.to_path_buf();
        }
        if s.len() > 248 && path.is_absolute() {
            let norm = s.replace('/', r"\");
            if let Some(unc_rest) = norm.strip_prefix(r"\\") {
                return PathBuf::from(format!(r"\\?\UNC\{unc_rest}"));
            }
            return PathBuf::from(format!(r"\\?\{norm}"));
        }
    }
    path.to_path_buf()
}

fn strip_extended_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Enumerate available Windows drive roots (e.g. `C:\`, `D:\`). On non-Windows returns `["/"]`.
pub fn list_windows_drives() -> Vec<String> {
    #[cfg(windows)]
    {
        let mut drives = Vec::new();
        for letter in b'A'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            if Path::new(&root).exists() {
                drives.push(root);
            }
        }
        drives
    }
    #[cfg(not(windows))]
    {
        vec!["/".to_string()]
    }
}

pub struct LocalFileSystem {
    cwd: RwLock<PathBuf>,
}

impl LocalFileSystem {
    pub fn new(initial_dir: impl Into<PathBuf>) -> Self {
        let dir = initial_dir.into();
        let resolved = strip_extended_prefix(&std::fs::canonicalize(&dir).unwrap_or(dir));
        Self {
            cwd: RwLock::new(resolved),
        }
    }

    pub fn current_dir() -> Self {
        let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self::new(dir)
    }

    fn resolve(&self, path: &str) -> PathBuf {
        let p = Path::new(path);
        if p.is_absolute() {
            to_extended_path(p)
        } else {
            let cwd = self.cwd.read().expect("cwd lock poisoned").clone();
            to_extended_path(&cwd.join(p))
        }
    }

    fn metadata_to_entry(path: &Path, meta: &std::fs::Metadata) -> RemoteEntry {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let kind = if meta.file_type().is_symlink() {
            EntryKind::Symlink
        } else if meta.is_dir() {
            EntryKind::Directory
        } else if meta.is_file() {
            EntryKind::File
        } else {
            EntryKind::Other
        };

        #[cfg(unix)]
        let permissions = {
            use std::os::unix::fs::PermissionsExt;
            Some(FilePermissions::new(meta.permissions().mode()))
        };
        #[cfg(not(unix))]
        let permissions = Some(FilePermissions::new(if meta.permissions().readonly() {
            0o444
        } else if meta.is_dir() {
            0o755
        } else {
            0o644
        }));

        let symlink_target = if kind == EntryKind::Symlink {
            std::fs::read_link(path)
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        };

        RemoteEntry {
            name,
            full_path: path.to_string_lossy().into_owned(),
            kind,
            size: if meta.is_dir() { 0 } else { meta.len() },
            modified: meta.modified().ok(),
            permissions,
            owner: None,
            group: None,
            symlink_target,
            time_precision: Default::default(),
        }
    }
}

#[async_trait]
impl RemoteFileSystem for LocalFileSystem {
    fn protocol(&self) -> Protocol {
        Protocol::Local
    }

    fn capabilities(&self) -> FsCapabilities {
        FsCapabilities::READ_DIR
            | FsCapabilities::UPLOAD
            | FsCapabilities::DOWNLOAD
            | FsCapabilities::RESUME
            | FsCapabilities::RESUME_DOWNLOAD
            | FsCapabilities::RENAME
            | FsCapabilities::DELETE
            | FsCapabilities::MKDIR
            | FsCapabilities::REMOTE_COPY
            | FsCapabilities::CHECKSUM
            | FsCapabilities::PARALLEL_TRANSFERS
            | FsCapabilities::PRESERVE_TIMESTAMP
            | FsCapabilities::TEXT_MODE
    }

    async fn pwd(&self) -> CoreResult<String> {
        let cwd = self.cwd.read().expect("cwd lock poisoned").clone();
        Ok(cwd.to_string_lossy().into_owned())
    }

    async fn cd(&self, path: &str) -> CoreResult<String> {
        let resolved = self.resolve(path);
        let meta = tokio::fs::metadata(&resolved)
            .await
            .map_err(|_| CoreError::NotFound(resolved.to_string_lossy().into_owned()))?;
        if !meta.is_dir() {
            return Err(CoreError::InvalidPath(format!(
                "Not a directory: {}",
                resolved.display()
            )));
        }
        let canon = tokio::fs::canonicalize(&resolved).await.unwrap_or(resolved);
        let mut cwd = self.cwd.write().expect("cwd lock poisoned");
        *cwd = canon.clone();
        Ok(canon.to_string_lossy().into_owned())
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let target = if path.is_empty() || path == "." {
            self.cwd.read().expect("cwd lock poisoned").clone()
        } else {
            self.resolve(path)
        };
        let mut rd = tokio::fs::read_dir(&target).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CoreError::NotFound(target.to_string_lossy().into_owned())
            } else {
                CoreError::Io(e)
            }
        })?;

        let mut entries = Vec::new();
        while let Some(item) = rd.next_entry().await? {
            let p = item.path();
            match tokio::fs::symlink_metadata(&p).await {
                Ok(meta) => entries.push(Self::metadata_to_entry(&p, &meta)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                // It exists, so it must not be missing in the listing.
                Err(_) => entries.push(RemoteEntry {
                    name: item.file_name().to_string_lossy().into_owned(),
                    full_path: p.to_string_lossy().into_owned(),
                    kind: EntryKind::Other,
                    size: 0,
                    modified: None,
                    permissions: None,
                    owner: None,
                    group: None,
                    symlink_target: None,
                    time_precision: Default::default(),
                }),
            }
        }
        entries.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }

    async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path);
        let meta = match tokio::fs::metadata(&target).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Fall back to symlink_metadata so broken symlinks can still be inspected.
                tokio::fs::symlink_metadata(&target).await.map_err(|se| {
                    if se.kind() == std::io::ErrorKind::NotFound {
                        CoreError::NotFound(target.to_string_lossy().into_owned())
                    } else {
                        CoreError::Io(se)
                    }
                })?
            }
            Err(e) => return Err(CoreError::Io(e)),
        };
        Ok(Self::metadata_to_entry(&target, &meta))
    }

    async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path);
        let meta = tokio::fs::symlink_metadata(&target).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CoreError::NotFound(target.to_string_lossy().into_owned())
            } else {
                CoreError::Io(e)
            }
        })?;
        Ok(Self::metadata_to_entry(&target, &meta))
    }

    async fn mkdir(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path);
        tokio::fs::create_dir_all(&target).await?;
        Ok(())
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path);
        tokio::fs::remove_file(&target).await?;
        Ok(())
    }

    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
        let target = self.resolve(path);
        if recursive {
            tokio::fs::remove_dir_all(&target).await?;
        } else {
            tokio::fs::remove_dir(&target).await?;
        }
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        let src = self.resolve(from);
        let dst = self.resolve(to);

        // Verify source exists before touching destination.
        tokio::fs::symlink_metadata(&src).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CoreError::NotFound(src.to_string_lossy().into_owned())
            } else {
                CoreError::Io(e)
            }
        })?;

        if src == dst {
            return Ok(());
        }

        // Case-only rename on Windows NTFS/FAT: rename directly without removing `dst`.
        #[cfg(windows)]
        if src
            .to_string_lossy()
            .eq_ignore_ascii_case(&dst.to_string_lossy())
        {
            tokio::fs::rename(&src, &dst).await?;
            return Ok(());
        }

        match tokio::fs::symlink_metadata(&dst).await {
            Ok(dst_meta) => {
                if !overwrite {
                    return Err(CoreError::AlreadyExists(dst.to_string_lossy().into_owned()));
                }
                if dst_meta.file_type().is_symlink() {
                    if let Err(e) = tokio::fs::remove_file(&dst).await {
                        #[cfg(windows)]
                        {
                            if tokio::fs::remove_dir(&dst).await.is_err() {
                                return Err(CoreError::Io(e));
                            }
                        }
                        #[cfg(not(windows))]
                        return Err(CoreError::Io(e));
                    }
                } else if dst_meta.is_dir() {
                    tokio::fs::remove_dir(&dst).await?;
                } else {
                    tokio::fs::remove_file(&dst).await?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(CoreError::Io(e)),
        }

        tokio::fs::rename(&src, &dst).await?;
        Ok(())
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        let src = self.resolve(from);
        let dst = self.resolve(to);
        tokio::fs::copy(&src, &dst).await?;
        Ok(())
    }

    async fn exec(&self, command: &str) -> CoreResult<CommandOutput> {
        let cwd = strip_extended_prefix(&self.cwd.read().expect("cwd lock poisoned"));
        #[cfg(windows)]
        let output = tokio::process::Command::new("cmd")
            .args(["/C", command])
            .current_dir(cwd)
            .output()
            .await?;
        #[cfg(not(windows))]
        let output = tokio::process::Command::new("sh")
            .args(["-c", command])
            .current_dir(cwd)
            .output()
            .await?;
        Ok(CommandOutput {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            exit_code: output.status.code(),
        })
    }

    async fn open_read(
        &self,
        path: &str,
        offset: u64,
    ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
        let target = self.resolve(path);
        let mut f = tokio::fs::File::open(&target).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CoreError::NotFound(target.to_string_lossy().into_owned())
            } else {
                CoreError::Io(e)
            }
        })?;
        if offset > 0 {
            f.seek(SeekFrom::Start(offset)).await?;
        }
        Ok(Box::new(f))
    }

    async fn open_write(
        &self,
        path: &str,
        offset: u64,
        truncate: bool,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let target = self.resolve(path);
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).write(true);
        if truncate && offset == 0 {
            opts.truncate(true);
        }
        let mut f = opts.open(&target).await?;
        if offset > 0 {
            f.seek(SeekFrom::Start(offset)).await?;
        }
        Ok(Box::new(f))
    }

    async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
        let p = self.resolve(path);
        tokio::task::spawn_blocking(move || {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&p)?
                .set_modified(mtime)
        })
        .await
        .map_err(|e| CoreError::Io(std::io::Error::other(e)))??;
        Ok(())
    }
}

/// Creates a link to a directory; on Windows a junction, which does not need any privileges.
#[cfg(test)]
pub(crate) fn link_dir(target: &Path, link: &Path) {
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([link, target])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_windows_names() {
        assert_eq!(sanitize_windows_filename("normal.txt"), "normal.txt");
        assert_eq!(sanitize_windows_filename("a:b*c?.txt"), "a_b_c_.txt");
        assert_eq!(sanitize_windows_filename("CON"), "_CON");
        assert_eq!(sanitize_windows_filename("nul.txt"), "_nul.txt");
        assert_eq!(sanitize_windows_filename("trailing. "), "trailing");
    }

    #[tokio::test]
    async fn local_fs_crud() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        fs.mkdir("sub").await.unwrap();
        {
            use tokio::io::AsyncWriteExt;
            let mut w = fs.open_write("sub/test.txt", 0, true).await.unwrap();
            w.write_all(b"rustscp").await.unwrap();
            w.flush().await.unwrap();
        }
        let entries = fs.list_dir("sub").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "test.txt");
        assert_eq!(entries[0].size, 7);

        fs.rename("sub/test.txt", "sub/renamed.txt", true)
            .await
            .unwrap();
        assert!(fs.stat("sub/renamed.txt").await.is_ok());
        fs.remove_dir("sub", true).await.unwrap();
        assert!(fs.stat("sub").await.is_err());
    }

    #[test]
    fn extended_path_handles_unc_and_strip() {
        #[cfg(windows)]
        {
            let long_seg = "a".repeat(260);
            let unc = PathBuf::from(format!(r"\\server\share\{long_seg}"));
            let ext = to_extended_path(&unc);
            assert_eq!(
                ext.to_string_lossy(),
                format!(r"\\?\UNC\server\share\{long_seg}")
            );
            assert_eq!(strip_extended_prefix(&ext), unc);

            let drive = PathBuf::from(format!(r"C:\dir\{long_seg}"));
            let ext_drive = to_extended_path(&drive);
            assert_eq!(
                ext_drive.to_string_lossy(),
                format!(r"\\?\C:\dir\{long_seg}")
            );
            assert_eq!(strip_extended_prefix(&ext_drive), drive);
        }
    }

    #[tokio::test]
    async fn rename_safety_missing_src_and_case_only() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        std::fs::write(dir.path().join("keep.txt"), b"important").unwrap();

        // Missing source must NOT delete existing destination even with overwrite = true
        let err = fs.rename("missing.txt", "keep.txt", true).await;
        assert!(matches!(err, Err(CoreError::NotFound(_))));
        assert_eq!(std::fs::read(dir.path().join("keep.txt")).unwrap(), b"important");

        // Self-rename is a safe no-op
        fs.rename("keep.txt", "keep.txt", true).await.unwrap();
        assert_eq!(std::fs::read(dir.path().join("keep.txt")).unwrap(), b"important");

        // Case-only rename on Windows must not delete the file
        #[cfg(windows)]
        {
            fs.rename("keep.txt", "Keep.txt", true).await.unwrap();
            assert_eq!(std::fs::read(dir.path().join("Keep.txt")).unwrap(), b"important");
        }
    }

    #[tokio::test]
    async fn local_exec_strips_extended_prefix_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        let out = fs.exec("echo ok").await.unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(out.stdout.to_lowercase().contains("ok"));
    }

    #[test]
    fn link_trail_stops_at_loops() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        link_dir(&b, &a.join("to_b"));
        link_dir(&a, &b.join("to_a"));
        link_dir(dir.path(), &a.join("up"));

        let top = LinkTrail::default();
        assert!(top.follow(&a, &a.join("up")).is_none());
        let in_b = top.follow(&a, &a.join("to_b")).unwrap();
        assert!(in_b.follow(&a.join("to_b"), &a.join("to_b/to_a")).is_none());
        assert!(top.follow(&a, &a.join("missing")).is_none());
    }
}
