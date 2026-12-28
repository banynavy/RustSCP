use crate::error::{CoreError, CoreResult};
use crate::fs::RemoteFileSystem;
use crate::masks::FileMask;
use crate::model::{EntryKind, FilePermissions, ModeChange, RemoteEntry};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use tracing::warn;

const MAX_CONTENT_SEARCH_BYTES: u64 = 16 * 1024 * 1024;

fn is_permission_denied(err: &CoreError) -> bool {
    match err {
        CoreError::PermissionDenied { .. } => true,
        CoreError::Io(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
        _ => false,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindOptions {
    pub mask: FileMask,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub recursive: bool,
    #[serde(default)]
    pub text_query: Option<String>,
    #[serde(default)]
    pub case_sensitive: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirSizeSummary {
    pub total_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
}

/// Search for files under `root` matching `opts` (file mask, size bounds, recursion,
/// and optional text content query), respecting cancellation via `cancel`.
pub async fn find_remote_files(
    fs: &dyn RemoteFileSystem,
    root: &str,
    opts: &FindOptions,
    cancel: CancellationToken,
) -> CoreResult<Vec<RemoteEntry>> {
    if cancel.is_cancelled() {
        return Err(CoreError::Cancelled);
    }

    let text_query = opts
        .text_query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let text_query_lower = text_query.map(str::to_lowercase);

    opts.mask.ensure_valid()?;
    let mask = opts.mask.rooted_at(&[root]);
    let mut results = Vec::new();
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();

    queue.push_back((root.to_string(), String::new()));
    visited.insert(root.to_string());

    while let Some((dir, rel_prefix)) = queue.pop_front() {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }

        let entries = match fs.list_dir(&dir).await {
            Ok(e) => e,
            Err(ref e) if is_permission_denied(e) => {
                warn!(dir = %dir, error = %e, "Skipping unreadable directory during find");
                continue;
            }
            Err(e) => return Err(e),
        };
        for entry in entries {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            if entry.kind == EntryKind::Symlink {
                continue;
            }

            let rel = if rel_prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{rel_prefix}/{}", entry.name)
            };
            if entry.is_dir() {
                if opts.recursive
                    && mask.should_descend_dir(&rel)
                    && visited.insert(entry.full_path.clone())
                {
                    queue.push_back((entry.full_path, rel));
                }
                continue;
            }
            if !entry.is_file() {
                continue;
            }

            if !mask.matches_entry(&rel, false, Some(entry.size), entry.modified) {
                continue;
            }
            if opts.min_size.is_some_and(|min| entry.size < min) {
                continue;
            }
            if opts.max_size.is_some_and(|max| entry.size > max) {
                continue;
            }

            if let Some(query) = text_query {
                if entry.size > MAX_CONTENT_SEARCH_BYTES {
                    continue;
                }
                let reader = tokio::select! {
                    _ = cancel.cancelled() => return Err(CoreError::Cancelled),
                    res = fs.open_read(&entry.full_path, 0) => match res {
                        Ok(r) => r,
                        Err(_) => continue,
                    },
                };
                let mut buf = Vec::new();
                let mut limited = reader.take(MAX_CONTENT_SEARCH_BYTES);
                let read_res = tokio::select! {
                    _ = cancel.cancelled() => return Err(CoreError::Cancelled),
                    res = limited.read_to_end(&mut buf) => res,
                };
                if read_res.is_err() {
                    continue;
                }
                if buf[..buf.len().min(1024)].contains(&0u8) {
                    continue;
                }
                let text = String::from_utf8_lossy(&buf);
                let matched = if opts.case_sensitive {
                    text.contains(query)
                } else if let Some(ref lower_q) = text_query_lower {
                    text.to_lowercase().contains(lower_q.as_str())
                } else {
                    false
                };
                if !matched {
                    continue;
                }
            }

            results.push(entry);
        }
    }

    Ok(results)
}

/// Recursively compute total bytes, file count, and directory count for `paths`.
pub async fn calculate_remote_dir_size(
    fs: &dyn RemoteFileSystem,
    paths: &[String],
    cancel: CancellationToken,
) -> CoreResult<DirSizeSummary> {
    if cancel.is_cancelled() {
        return Err(CoreError::Cancelled);
    }

    let mut summary = DirSizeSummary::default();
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();

    for path in paths {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let entry = fs.lstat(path).await?;
        if entry.kind == EntryKind::Symlink {
            continue;
        }
        if entry.is_dir() {
            let target = if entry.full_path.is_empty() {
                path.clone()
            } else {
                entry.full_path
            };
            if visited.insert(target.clone()) {
                summary.dir_count += 1;
                queue.push_back(target);
            }
        } else if entry.is_file() {
            summary.file_count += 1;
            summary.total_bytes = summary.total_bytes.saturating_add(entry.size);
        }
    }

    while let Some(dir) = queue.pop_front() {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let entries = match fs.list_dir(&dir).await {
            Ok(e) => e,
            Err(ref e) if is_permission_denied(e) => {
                warn!(dir = %dir, error = %e, "Skipping unreadable directory during size calculation");
                continue;
            }
            Err(e) => return Err(e),
        };
        for entry in entries {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            if entry.kind == EntryKind::Symlink {
                continue;
            }
            if entry.is_dir() {
                if visited.insert(entry.full_path.clone()) {
                    summary.dir_count += 1;
                    queue.push_back(entry.full_path);
                }
            } else if entry.is_file() {
                summary.file_count += 1;
                summary.total_bytes = summary.total_bytes.saturating_add(entry.size);
            }
        }
    }

    Ok(summary)
}

/// Add execute (`+X`) bits for owner/group/other wherever the corresponding read bit is set.
pub fn apply_dir_execute_bits(mode: u32) -> u32 {
    let mut m = mode & 0o7777;
    if (m & 0o400) != 0 {
        m |= 0o100;
    }
    if (m & 0o040) != 0 {
        m |= 0o010;
    }
    if (m & 0o004) != 0 {
        m |= 0o001;
    }
    m
}

/// Apply `change` to the permissions of `items` (and recursively to descendants when `recursive` is
/// true). Each item comes with the permissions that the caller has seen, which are used only when
/// the server does not tell the current ones.
/// Skips symlinks and applies `chmod` to directories in post-order (after traversing children)
/// so tightening permissions never blocks listing subdirectories.
/// Changing only some of the bits is an error where the current permissions are not known. Then
/// nothing is changed among the `items`, or in the directory that was just listed.
/// Returns the total number of items updated.
pub async fn chmod_recursive(
    fs: &dyn RemoteFileSystem,
    items: &[(String, Option<u32>)],
    change: ModeChange,
    recursive: bool,
    add_x_to_dirs: bool,
    cancel: CancellationToken,
) -> CoreResult<u64> {
    if cancel.is_cancelled() {
        return Err(CoreError::Cancelled);
    }

    let new_mode = |path: &str, is_dir: bool, current: Option<u32>| {
        if current.is_none() && !change.is_exact() {
            return Err(CoreError::UnsupportedCapability(format!(
                "changing only some of the permissions of {path}, because the server does not tell \
                 the current ones"
            )));
        }
        let mode = change.apply(current.unwrap_or_default());
        Ok(if is_dir && add_x_to_dirs {
            apply_dir_execute_bits(mode)
        } else {
            mode
        })
    };

    let mut updated = 0u64;
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    let mut files_to_chmod = Vec::new();
    let mut dirs_to_chmod = Vec::new();

    for (path, seen_mode) in items {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let entry = fs.lstat(path).await?;
        if entry.kind == EntryKind::Symlink {
            continue;
        }
        let is_dir = entry.is_dir();
        let is_file = entry.is_file();
        let current = entry.permissions.map(FilePermissions::mode).or(*seen_mode);
        let target = if entry.full_path.is_empty() {
            path.clone()
        } else {
            entry.full_path
        };
        if is_dir {
            if visited.insert(target.clone()) {
                dirs_to_chmod.push((target.clone(), new_mode(&target, true, current)?));
                if recursive {
                    queue.push_back(target);
                }
            }
        } else if is_file {
            let mode = new_mode(&target, false, current)?;
            files_to_chmod.push((target, mode));
        }
    }

    loop {
        for (file, mode) in files_to_chmod.drain(..) {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            fs.chmod(&file, mode).await?;
            updated += 1;
        }
        let Some(dir) = queue.pop_front() else {
            break;
        };
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        for entry in fs.list_dir(&dir).await? {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            if entry.kind == EntryKind::Symlink {
                continue;
            }
            let current = entry.permissions.map(FilePermissions::mode);
            if entry.is_dir() {
                if visited.insert(entry.full_path.clone()) {
                    let mode = new_mode(&entry.full_path, true, current)?;
                    dirs_to_chmod.push((entry.full_path.clone(), mode));
                    queue.push_back(entry.full_path);
                }
            } else if entry.is_file() {
                let mode = new_mode(&entry.full_path, false, current)?;
                files_to_chmod.push((entry.full_path, mode));
            }
        }
    }

    // Apply directory permissions in reverse BFS order (strictly post-order: children before parents).
    for (dir, mode) in dirs_to_chmod.into_iter().rev() {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        fs.chmod(&dir, mode).await?;
        updated += 1;
    }

    Ok(updated)
}

/// Apply `chown` to `paths` (and recursively to descendants when `recursive` is true).
/// Skips symlinks and applies `chown` to directories in post-order (children before parents).
/// Returns the total number of items updated.
pub async fn chown_recursive(
    fs: &dyn RemoteFileSystem,
    paths: &[String],
    owner: Option<&str>,
    group: Option<&str>,
    recursive: bool,
    cancel: CancellationToken,
) -> CoreResult<u64> {
    if cancel.is_cancelled() {
        return Err(CoreError::Cancelled);
    }

    let owner = owner.map(str::trim).filter(|s| !s.is_empty());
    let group = group.map(str::trim).filter(|s| !s.is_empty());
    if owner.is_none() && group.is_none() {
        return Ok(0);
    }

    let mut updated = 0u64;
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    let mut dirs_to_chown = Vec::new();

    for path in paths {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let entry = fs.lstat(path).await?;
        if entry.kind == EntryKind::Symlink {
            continue;
        }
        let is_dir = entry.is_dir();
        let is_file = entry.is_file();
        let target = if entry.full_path.is_empty() {
            path.clone()
        } else {
            entry.full_path
        };
        if is_dir {
            if visited.insert(target.clone()) {
                dirs_to_chown.push(target.clone());
                if recursive {
                    queue.push_back(target);
                }
            }
        } else if is_file {
            fs.chown(&target, owner, group).await?;
            updated += 1;
        }
    }

    while let Some(dir) = queue.pop_front() {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let entries = fs.list_dir(&dir).await?;
        for entry in entries {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            if entry.kind == EntryKind::Symlink {
                continue;
            }
            if entry.is_dir() {
                if visited.insert(entry.full_path.clone()) {
                    dirs_to_chown.push(entry.full_path.clone());
                    queue.push_back(entry.full_path);
                }
            } else if entry.is_file() {
                fs.chown(&entry.full_path, owner, group).await?;
                updated += 1;
            }
        }
    }

    for dir in dirs_to_chown.into_iter().rev() {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        fs.chown(&dir, owner, group).await?;
        updated += 1;
    }

    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::mem::MemFs;
    use crate::local::LocalFileSystem;
    use crate::model::{FsCapabilities, Protocol};
    use async_trait::async_trait;
    use std::sync::Mutex;
    use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

    async fn write_bytes(fs: &LocalFileSystem, path: &str, data: &[u8]) {
        let mut w = fs.open_write(path, 0, true).await.unwrap();
        w.write_all(data).await.unwrap();
        w.flush().await.unwrap();
    }

    struct ChmodRecordingFs {
        inner: LocalFileSystem,
        calls: Mutex<Vec<(String, u32)>>,
        /// The server does not tell permissions.
        hides_modes: bool,
    }

    impl ChmodRecordingFs {
        fn new(inner: LocalFileSystem) -> Self {
            Self {
                inner,
                calls: Mutex::new(Vec::new()),
                hides_modes: false,
            }
        }

        fn recorded(&self) -> Vec<(String, u32)> {
            self.calls.lock().expect("chmod calls lock").clone()
        }

        fn shown(&self, mut entry: RemoteEntry) -> RemoteEntry {
            if self.hides_modes {
                entry.permissions = None;
            }
            entry
        }
    }

    #[async_trait]
    impl RemoteFileSystem for ChmodRecordingFs {
        fn protocol(&self) -> Protocol {
            self.inner.protocol()
        }

        fn capabilities(&self) -> FsCapabilities {
            self.inner.capabilities() | FsCapabilities::CHMOD
        }

        async fn pwd(&self) -> CoreResult<String> {
            self.inner.pwd().await
        }

        async fn cd(&self, path: &str) -> CoreResult<String> {
            self.inner.cd(path).await
        }

        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            let entries = self.inner.list_dir(path).await?;
            Ok(entries.into_iter().map(|entry| self.shown(entry)).collect())
        }

        async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
            Ok(self.shown(self.inner.stat(path).await?))
        }

        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            self.inner.mkdir(path).await
        }

        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.inner.remove_file(path).await
        }

        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
            self.inner.remove_dir(path, recursive).await
        }

        async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
            self.inner.rename(from, to, overwrite).await
        }

        async fn chmod(&self, path: &str, mode: u32) -> CoreResult<()> {
            self.calls
                .lock()
                .expect("chmod calls lock")
                .push((path.to_string(), mode));
            Ok(())
        }

        async fn open_read(
            &self,
            path: &str,
            offset: u64,
        ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
            self.inner.open_read(path, offset).await
        }

        async fn open_write(
            &self,
            path: &str,
            offset: u64,
            truncate: bool,
        ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
            self.inner.open_write(path, offset, truncate).await
        }
    }

    #[tokio::test]
    async fn find_files_recursive_with_mask_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());

        write_bytes(&fs, "a.rs", &[b'x'; 25]).await;
        write_bytes(&fs, "tiny.rs", &[b'x'; 4]).await;
        write_bytes(&fs, "notes.txt", &[b'x'; 50]).await;
        fs.mkdir("sub/nested").await.unwrap();
        write_bytes(&fs, "sub/b.rs", &[b'x'; 40]).await;
        write_bytes(&fs, "sub/nested/huge.rs", &[b'x'; 250]).await;
        fs.mkdir("target").await.unwrap();
        write_bytes(&fs, "target/generated.rs", &[b'x'; 30]).await;

        let root = fs.pwd().await.unwrap();
        let opts = FindOptions {
            mask: FileMask::parse("*.rs | target/"),
            min_size: Some(10),
            max_size: Some(100),
            recursive: true,
            text_query: None,
            case_sensitive: false,
        };

        let found = find_remote_files(&fs, &root, &opts, CancellationToken::new())
            .await
            .unwrap();
        let mut names: Vec<String> = found.into_iter().map(|e| e.name).collect();
        names.sort();
        assert_eq!(names, ["a.rs", "b.rs"]);

        let non_recursive = FindOptions {
            recursive: false,
            ..opts.clone()
        };
        let top_only = find_remote_files(&fs, &root, &non_recursive, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(top_only.len(), 1);
        assert_eq!(top_only[0].name, "a.rs");

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let res = find_remote_files(&fs, &root, &opts, cancelled).await;
        assert!(matches!(res, Err(CoreError::Cancelled)));
    }

    #[tokio::test]
    async fn find_applies_paths_and_conditions_of_masks() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());
        fs.mkdir("web/tmp").await.unwrap();
        write_bytes(&fs, "web/tmp/big.log", &[b'x'; 3000]).await;
        write_bytes(&fs, "web/tmp/small.log", &[b'x'; 10]).await;
        write_bytes(&fs, "web/big.log", &[b'x'; 3000]).await;
        let root = fs.pwd().await.unwrap();

        let find = |mask: &str| FindOptions {
            mask: FileMask::parse(mask),
            recursive: true,
            ..Default::default()
        };
        let found = find_remote_files(
            &fs,
            &root,
            &find("*/tmp/*.log>2K<2999-01-01"),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "big.log");

        let invalid =
            find_remote_files(&fs, &root, &find("*.log>5X"), CancellationToken::new()).await;
        assert!(matches!(invalid, Err(CoreError::InvalidConfig(_))));
    }

    #[tokio::test]
    async fn find_files_by_text_content_case_sensitivity() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());

        write_bytes(&fs, "lower.txt", b"hello rustscp world").await;
        write_bytes(&fs, "upper.txt", b"HELLO RUSTSCP WORLD").await;
        write_bytes(&fs, "other.txt", b"nothing to see here").await;
        write_bytes(&fs, "binary.bin", b"hello\0binary payload").await;

        let root = fs.pwd().await.unwrap();

        let ci_opts = FindOptions {
            recursive: true,
            text_query: Some("rustscp".into()),
            case_sensitive: false,
            ..Default::default()
        };
        let mut ci_names: Vec<String> =
            find_remote_files(&fs, &root, &ci_opts, CancellationToken::new())
                .await
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
        ci_names.sort();
        assert_eq!(ci_names, ["lower.txt", "upper.txt"]);

        let cs_opts = FindOptions {
            recursive: true,
            text_query: Some("RUSTSCP".into()),
            case_sensitive: true,
            ..Default::default()
        };
        let cs_names: Vec<String> =
            find_remote_files(&fs, &root, &cs_opts, CancellationToken::new())
                .await
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
        assert_eq!(cs_names, ["upper.txt"]);
    }

    #[tokio::test]
    async fn calculate_remote_dir_size_nested() {
        let dir = tempfile::tempdir().unwrap();
        let fs = LocalFileSystem::new(dir.path());

        write_bytes(&fs, "root.bin", &[1u8; 100]).await;
        fs.mkdir("a/b").await.unwrap();
        write_bytes(&fs, "a/one.txt", &[2u8; 250]).await;
        write_bytes(&fs, "a/b/two.txt", &[3u8; 50]).await;

        let root = fs.pwd().await.unwrap();
        let summary = calculate_remote_dir_size(&fs, &[root], CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(
            summary,
            DirSizeSummary {
                total_bytes: 400,
                file_count: 3,
                dir_count: 3, // root, a, a/b
            }
        );

        let single_file =
            calculate_remote_dir_size(&fs, &["root.bin".into()], CancellationToken::new())
                .await
                .unwrap();
        assert_eq!(
            single_file,
            DirSizeSummary {
                total_bytes: 100,
                file_count: 1,
                dir_count: 0,
            }
        );
    }

    #[tokio::test]
    async fn chmod_recursive_with_add_x() {
        assert_eq!(apply_dir_execute_bits(0o644), 0o755);
        assert_eq!(apply_dir_execute_bits(0o640), 0o750);
        assert_eq!(apply_dir_execute_bits(0o600), 0o700);
        assert_eq!(apply_dir_execute_bits(0o000), 0o000);

        let dir = tempfile::tempdir().unwrap();
        let local = LocalFileSystem::new(dir.path());
        local.mkdir("sub").await.unwrap();
        write_bytes(&local, "top.txt", b"a").await;
        write_bytes(&local, "sub/nested.txt", b"b").await;

        let root = local.pwd().await.unwrap();
        let fs = ChmodRecordingFs::new(local);

        let updated = chmod_recursive(
            &fs,
            &[(root.clone(), None)],
            ModeChange::exact(0o644),
            true,
            true,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(updated, 4);

        let calls = fs.recorded();
        assert_eq!(calls.len(), 4);
        let dir_modes: Vec<u32> = calls
            .iter()
            .filter(|(p, _)| !p.ends_with(".txt"))
            .map(|(_, m)| *m)
            .collect();
        let file_modes: Vec<u32> = calls
            .iter()
            .filter(|(p, _)| p.ends_with(".txt"))
            .map(|(_, m)| *m)
            .collect();
        assert_eq!(dir_modes, vec![0o755, 0o755]);
        assert_eq!(file_modes, vec![0o644, 0o644]);

        let non_rec = chmod_recursive(
            &fs,
            &[(root, None)],
            ModeChange::exact(0o644),
            false,
            false,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(non_rec, 1);
    }

    #[tokio::test]
    async fn chmod_recursive_post_order_and_skips_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalFileSystem::new(dir.path());
        local.mkdir("sub/deep").await.unwrap();
        write_bytes(&local, "top.txt", b"a").await;
        write_bytes(&local, "sub/deep/leaf.txt", b"b").await;

        let root = local.pwd().await.unwrap();
        let fs = ChmodRecordingFs::new(local);

        let updated = chmod_recursive(
            &fs,
            &[(root.clone(), None)],
            ModeChange::exact(0o644),
            true,
            false,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(updated, 5);

        let calls = fs.recorded();
        let pos_leaf = calls.iter().position(|(p, _)| p.ends_with("leaf.txt")).unwrap();
        let pos_deep = calls.iter().position(|(p, _)| p.ends_with("deep")).unwrap();
        let pos_sub = calls.iter().position(|(p, _)| p.ends_with("sub")).unwrap();
        let pos_root = calls.iter().position(|(p, _)| p == &root).unwrap();
        // Post-order: files first, then deepest dir, then parent dir, then root last!
        assert!(pos_leaf < pos_deep);
        assert!(pos_deep < pos_sub);
        assert!(pos_sub < pos_root);
    }

    #[tokio::test]
    async fn partial_change_keeps_the_other_bits_of_each_file() {
        let chmod = |fs: MemFs, items: Vec<(String, Option<u32>)>, change, recursive, add_x| async move {
            let cancel = CancellationToken::new();
            let updated = chmod_recursive(&fs, &items, change, recursive, add_x, cancel);
            (updated.await.unwrap(), fs)
        };
        let files = [("/a", 0o600), ("/b", 0o644), ("/c", 0o755), ("/d", 0o4711)];
        let group_may_write = ModeChange {
            set: 0o020,
            clear: 0,
        };
        let fs = MemFs::new();
        for (path, mode) in files {
            fs.file(path, b"");
            fs.set_mode(path, mode);
        }
        // What the server tells is newer than what the caller has seen.
        let items = files.map(|(path, _)| (path.to_string(), Some(0o777))).to_vec();
        let (updated, fs) = chmod(fs, items, group_may_write, false, false).await;
        assert_eq!(updated, 4);
        assert_eq!(files.map(|(path, _)| fs.mode(path)), [0o620, 0o664, 0o775, 0o4731]);

        let fs = MemFs::new();
        for (path, mode) in [("/dir", 0o744), ("/dir/sub", 0o700)] {
            fs.dir(path);
            fs.set_mode(path, mode);
        }
        for (path, mode) in [("/dir/a", 0o600), ("/dir/sub/b", 0o755)] {
            fs.file(path, b"");
            fs.set_mode(path, mode);
        }
        let paths = ["/dir", "/dir/sub", "/dir/a", "/dir/sub/b"];
        let items = vec![("/dir".to_string(), None)];
        let (updated, fs) = chmod(fs, items.clone(), group_may_write, true, false).await;
        assert_eq!(updated, 4);
        assert_eq!(paths.map(|path| fs.mode(path)), [0o764, 0o720, 0o620, 0o775]);

        // The directories may be entered by who may read them, the files are not affected by that.
        let nobody_else_writes = ModeChange {
            set: 0,
            clear: 0o022,
        };
        let (_, fs) = chmod(fs, items, nobody_else_writes, true, true).await;
        assert_eq!(paths.map(|path| fs.mode(path)), [0o755, 0o700, 0o600, 0o755]);
    }

    #[tokio::test]
    async fn partial_change_needs_known_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalFileSystem::new(dir.path());
        local.mkdir("sub").await.unwrap();
        for path in ["a.txt", "b.txt", "sub/c.txt"] {
            write_bytes(&local, path, b"a").await;
        }
        let root = local.pwd().await.unwrap();
        let mut fs = ChmodRecordingFs::new(local);
        fs.hides_modes = true;
        let change = ModeChange {
            set: 0o020,
            clear: 0o001,
        };
        let cases: [(&[(&str, Option<u32>)], bool, &str); 3] = [
            (&[("a.txt", None)], false, "a.txt"),
            // Not even the one that is known is changed then.
            (&[("a.txt", Some(0o600)), ("b.txt", None)], false, "b.txt"),
            (&[("sub", Some(0o755))], true, "c.txt"),
        ];
        for (items, recursive, unknown) in cases {
            let items: Vec<_> = items.iter().map(|(p, mode)| (p.to_string(), *mode)).collect();
            let cancel = CancellationToken::new();
            let refused = chmod_recursive(&fs, &items, change, recursive, false, cancel).await;
            let error = refused.unwrap_err().to_string();
            assert!(error.contains(unknown), "{error}");
            assert_eq!(fs.recorded(), []);
        }

        let seen = [("a.txt".to_string(), Some(0o601))];
        let updated =
            chmod_recursive(&fs, &seen, change, false, false, CancellationToken::new()).await;
        assert_eq!(updated.unwrap(), 1);
        assert_eq!(fs.recorded()[0].1, 0o620);

        let all = [(root, None)];
        let exact = ModeChange::exact(0o640);
        let updated = chmod_recursive(&fs, &all, exact, true, true, CancellationToken::new()).await;
        assert_eq!(updated.unwrap(), 5);
        let modes: Vec<u32> = fs.recorded()[1..].iter().map(|(_, mode)| *mode).collect();
        assert_eq!(modes, [0o640, 0o640, 0o640, 0o750, 0o750]);
    }

    struct DeniedSubdirFs {
        inner: LocalFileSystem,
        denied_name: String,
    }

    #[async_trait]
    impl RemoteFileSystem for DeniedSubdirFs {
        fn protocol(&self) -> Protocol {
            self.inner.protocol()
        }
        fn capabilities(&self) -> FsCapabilities {
            self.inner.capabilities()
        }
        async fn pwd(&self) -> CoreResult<String> {
            self.inner.pwd().await
        }
        async fn cd(&self, path: &str) -> CoreResult<String> {
            self.inner.cd(path).await
        }
        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            if path.ends_with(&self.denied_name) {
                return Err(CoreError::PermissionDenied(path.to_string()));
            }
            let mut entries = self.inner.list_dir(path).await?;
            // Inject a synthetic symlink entry to ensure find/size ignore symlinks
            if path == self.inner.pwd().await.unwrap() {
                entries.push(RemoteEntry {
                    name: "escape_link".into(),
                    full_path: "/etc/passwd".into(),
                    kind: EntryKind::Symlink,
                    size: 9999,
                    modified: None,
                    permissions: None,
                    owner: None,
                    group: None,
                    symlink_target: Some("/etc/passwd".into()),
                    time_precision: Default::default(),
                });
            }
            Ok(entries)
        }
        async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.inner.stat(path).await
        }
        async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.inner.lstat(path).await
        }
        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            self.inner.mkdir(path).await
        }
        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.inner.remove_file(path).await
        }
        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
            self.inner.remove_dir(path, recursive).await
        }
        async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
            self.inner.rename(from, to, overwrite).await
        }
        async fn open_read(
            &self,
            path: &str,
            offset: u64,
        ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
            self.inner.open_read(path, offset).await
        }
        async fn open_write(
            &self,
            path: &str,
            offset: u64,
            truncate: bool,
        ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
            self.inner.open_write(path, offset, truncate).await
        }
    }

    #[tokio::test]
    async fn find_and_size_continue_past_permission_denied_and_skip_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalFileSystem::new(dir.path());
        local.mkdir("secret").await.unwrap();
        local.mkdir("public").await.unwrap();
        write_bytes(&local, "secret/hidden.txt", b"secret").await;
        write_bytes(&local, "public/visible.txt", b"hello").await;

        let root = local.pwd().await.unwrap();
        let fs = DeniedSubdirFs {
            inner: local,
            denied_name: "secret".into(),
        };

        let opts = FindOptions {
            recursive: true,
            ..Default::default()
        };
        let found = find_remote_files(&fs, &root, &opts, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "visible.txt");

        let size = calculate_remote_dir_size(&fs, &[root], CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(size.file_count, 1);
        assert_eq!(size.total_bytes, 5);
    }

    struct ChownRecordingFs {
        inner: LocalFileSystem,
        #[allow(clippy::type_complexity)]
        calls: Mutex<Vec<(String, Option<String>, Option<String>)>>,
    }

    impl ChownRecordingFs {
        fn new(inner: LocalFileSystem) -> Self {
            Self {
                inner,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn recorded(&self) -> Vec<(String, Option<String>, Option<String>)> {
            self.calls.lock().expect("chown calls lock").clone()
        }
    }

    #[async_trait]
    impl RemoteFileSystem for ChownRecordingFs {
        fn protocol(&self) -> Protocol {
            self.inner.protocol()
        }
        fn capabilities(&self) -> FsCapabilities {
            self.inner.capabilities()
        }
        async fn pwd(&self) -> CoreResult<String> {
            self.inner.pwd().await
        }
        async fn cd(&self, path: &str) -> CoreResult<String> {
            self.inner.cd(path).await
        }
        async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
            let mut entries = self.inner.list_dir(path).await?;
            if path == self.inner.pwd().await.unwrap() {
                entries.push(RemoteEntry {
                    name: "skip_link".into(),
                    full_path: "/etc/hosts".into(),
                    kind: EntryKind::Symlink,
                    size: 0,
                    modified: None,
                    permissions: None,
                    owner: None,
                    group: None,
                    symlink_target: Some("/etc/hosts".into()),
                    time_precision: Default::default(),
                });
            }
            Ok(entries)
        }
        async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.inner.stat(path).await
        }
        async fn lstat(&self, path: &str) -> CoreResult<RemoteEntry> {
            self.inner.lstat(path).await
        }
        async fn mkdir(&self, path: &str) -> CoreResult<()> {
            self.inner.mkdir(path).await
        }
        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.inner.remove_file(path).await
        }
        async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
            self.inner.remove_dir(path, recursive).await
        }
        async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
            self.inner.rename(from, to, overwrite).await
        }
        async fn chown(
            &self,
            path: &str,
            owner: Option<&str>,
            group: Option<&str>,
        ) -> CoreResult<()> {
            self.calls.lock().expect("chown calls lock").push((
                path.to_string(),
                owner.map(str::to_string),
                group.map(str::to_string),
            ));
            Ok(())
        }
        async fn open_read(
            &self,
            path: &str,
            offset: u64,
        ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
            self.inner.open_read(path, offset).await
        }
        async fn open_write(
            &self,
            path: &str,
            offset: u64,
            truncate: bool,
        ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
            self.inner.open_write(path, offset, truncate).await
        }
    }

    #[tokio::test]
    async fn chown_recursive_applies_post_order_skips_symlinks_and_respects_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalFileSystem::new(dir.path());
        local.mkdir("sub").await.unwrap();
        write_bytes(&local, "a.txt", b"1").await;
        write_bytes(&local, "sub/b.txt", b"2").await;

        let root = local.pwd().await.unwrap();
        let fs = ChownRecordingFs::new(local);

        let count = chown_recursive(
            &fs,
            std::slice::from_ref(&root),
            Some("deploy"),
            Some("www-data"),
            true,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(count, 4);

        let calls = fs.recorded();
        assert!(calls.iter().all(|(p, o, g)| {
            !p.contains("hosts")
                && o.as_deref() == Some("deploy")
                && g.as_deref() == Some("www-data")
        }));
        let pos_b = calls.iter().position(|(p, _, _)| p.ends_with("b.txt")).unwrap();
        let pos_sub = calls.iter().position(|(p, _, _)| p.ends_with("sub")).unwrap();
        let pos_root = calls.iter().position(|(p, _, _)| p == &root).unwrap();
        assert!(pos_b < pos_sub);
        assert!(pos_sub < pos_root);

        let non_rec = chown_recursive(
            &fs,
            std::slice::from_ref(&root),
            Some("1000"),
            None,
            false,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(non_rec, 1);

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            chown_recursive(&fs, &[root], Some("deploy"), None, true, cancelled).await,
            Err(CoreError::Cancelled)
        ));
    }
}
