use crate::error::{CoreError, CoreResult};
use crate::fs::RemoteFileSystem;
use crate::local::sanitize_windows_filename;
use crate::transfer::{TransferEngine, TransferOptions};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct EditedFileRecord {
    pub local_temp_path: PathBuf,
    pub remote_path: String,
}

#[derive(Debug, Clone)]
struct TrackedEntry {
    remote_path: String,
    last_synced: Option<(SystemTime, u64)>,
    options: TransferOptions,
}

fn canonicalize_editor_path(path: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        let s = canon.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    canon
}

fn file_stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

/// Manages editing remote files via external editors: downloads into a session temp dir,
/// watches for saves (debounced), and automatically re-uploads to the remote host.
pub struct EditorManager {
    // `_watcher` MUST be declared before `temp_dir` so the OS watch handle is closed
    // before `TempDir` removes the temporary directory on Windows.
    _watcher: Option<RecommendedWatcher>,
    temp_dir: TempDir,
    temp_root_canonical: PathBuf,
    tracked: Arc<Mutex<HashMap<PathBuf, TrackedEntry>>>,
    cancel: CancellationToken,
}

impl EditorManager {
    pub fn new(
        fs: Arc<dyn RemoteFileSystem>,
        log_tx: Option<mpsc::UnboundedSender<String>>,
    ) -> CoreResult<Self> {
        let temp_dir = TempDir::new()?;
        let temp_root_canonical = canonicalize_editor_path(temp_dir.path());
        let tracked: Arc<Mutex<HashMap<PathBuf, TrackedEntry>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (tx, mut rx) = mpsc::unbounded_channel::<PathBuf>();

        let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            if let Ok(event) = res {
                if matches!(event.kind, EventKind::Modify(_) | EventKind::Create(_)) {
                    for p in event.paths {
                        let _ = tx.send(p);
                    }
                }
            }
        })
        .map_err(|e| CoreError::Protocol(format!("Editor watcher failed: {e}")))?;

        watcher
            .watch(&temp_root_canonical, RecursiveMode::Recursive)
            .map_err(|e| CoreError::Protocol(format!("Editor watch failed: {e}")))?;

        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let tracked_bg = tracked.clone();

        tokio::spawn(async move {
            let mut pending: HashSet<PathBuf> = HashSet::new();
            let debounce = Duration::from_millis(300);
            let max_wait = Duration::from_millis(1500);

            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    maybe_path = rx.recv() => {
                        let Some(path) = maybe_path else { break };
                        pending.insert(canonicalize_editor_path(&path));

                        let first_at = tokio::time::Instant::now();
                        let max_deadline = first_at + max_wait;
                        let mut idle_deadline = (first_at + debounce).min(max_deadline);

                        loop {
                            let rem = idle_deadline
                                .saturating_duration_since(tokio::time::Instant::now());
                            if rem.is_zero() {
                                break;
                            }
                            tokio::select! {
                                _ = cancel_bg.cancelled() => return,
                                _ = tokio::time::sleep(rem) => break,
                                p = rx.recv() => {
                                    if let Some(p) = p {
                                        pending.insert(canonicalize_editor_path(&p));
                                        idle_deadline = (tokio::time::Instant::now() + debounce)
                                            .min(max_deadline);
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }

                        for changed in pending.drain() {
                            if cancel_bg.is_cancelled() {
                                return;
                            }
                            let current_stamp = file_stamp(&changed);
                            let upload_info = {
                                let guard = tracked_bg.lock().expect("tracked lock");
                                guard.get(&changed).and_then(|entry| {
                                    if entry.last_synced.is_some()
                                        && current_stamp == entry.last_synced
                                    {
                                        None
                                    } else {
                                        Some((entry.remote_path.clone(), entry.options.clone()))
                                    }
                                })
                            };

                            let Some((remote_path, upload_opts)) = upload_info else {
                                continue;
                            };

                            let res = TransferEngine::upload_file(
                                fs.as_ref(),
                                &changed,
                                &remote_path,
                                &upload_opts,
                                Uuid::new_v4(),
                                None,
                                cancel_bg.clone(),
                            )
                            .await;

                            match res {
                                Ok(n) => {
                                    let updated_stamp = file_stamp(&changed).or(current_stamp);
                                    if let Ok(mut guard) = tracked_bg.lock() {
                                        if let Some(entry) = guard.get_mut(&changed) {
                                            entry.last_synced = updated_stamp;
                                        }
                                    }
                                    if let Some(ltx) = &log_tx {
                                        let _ = ltx.send(format!(
                                            "[Editor] Auto-uploaded {} ({n} bytes)",
                                            remote_path
                                        ));
                                    }
                                }
                                Err(e) => {
                                    if let Some(ltx) = &log_tx {
                                        let _ = ltx.send(format!(
                                            "[Editor] Failed to upload {}: {e}",
                                            remote_path
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            _watcher: Some(watcher),
            temp_dir,
            temp_root_canonical,
            tracked,
            cancel,
        })
    }

    pub async fn checkout_for_edit(
        &self,
        fs: &dyn RemoteFileSystem,
        remote_path: &str,
    ) -> CoreResult<EditedFileRecord> {
        self.checkout_for_edit_with_options(fs, remote_path, &TransferOptions::default())
            .await
    }

    pub async fn checkout_for_edit_with_options(
        &self,
        fs: &dyn RemoteFileSystem,
        remote_path: &str,
        options: &TransferOptions,
    ) -> CoreResult<EditedFileRecord> {
        let filename = remote_path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("file.txt");
        let safe = sanitize_windows_filename(filename);
        let sub = self.temp_root_canonical.join(Uuid::new_v4().to_string());
        tokio::fs::create_dir_all(&sub).await?;
        let local_temp_path = sub.join(safe);

        TransferEngine::download_file(
            fs,
            remote_path,
            &local_temp_path,
            options,
            Uuid::new_v4(),
            None,
            CancellationToken::new(),
        )
        .await?;

        let canonical_file = canonicalize_editor_path(&local_temp_path);
        let initial_stamp = file_stamp(&canonical_file);
        self.tracked.lock().expect("tracked lock").insert(
            canonical_file.clone(),
            TrackedEntry {
                remote_path: remote_path.to_string(),
                last_synced: initial_stamp,
                options: options.clone(),
            },
        );

        let _ = &self.temp_dir;
        Ok(EditedFileRecord {
            local_temp_path: canonical_file,
            remote_path: remote_path.to_string(),
        })
    }

    pub fn open_with_system_editor(&self, local_path: &std::path::Path) -> CoreResult<()> {
        open_system_editor(local_path)
    }
}

fn open_system_editor(local_path: &Path) -> CoreResult<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;

        let verb: Vec<u16> = std::ffi::OsStr::new("open")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let file: Vec<u16> = local_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        const SW_SHOWNORMAL: i32 = 1;
        let rc = unsafe {
            ShellExecuteW(
                std::mem::zeroed(),
                verb.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        } as isize;
        if rc <= 32 {
            return Err(CoreError::Io(std::io::Error::other(format!(
                "ShellExecuteW failed with code {rc}"
            ))));
        }
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(local_path).spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(local_path)
            .spawn()?;
    }
    Ok(())
}

fn parse_editor_command_line(cmd: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut has_token = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' if !in_single => {
                in_double = !in_double;
                has_token = true;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                has_token = true;
            }
            '\\' if in_double && chars.peek() == Some(&'"') => {
                current.push('"');
                let _ = chars.next();
                has_token = true;
            }
            c if c.is_whitespace() && !in_double && !in_single => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        tokens.push(current);
    }
    tokens
}

/// Open `local_path` in the configured external editor command (or the OS default editor if
/// `editor_cmd` is `None`/blank). Supports WinSCP's `!^!` file path placeholder; if absent,
/// appends `local_path` as the final argument. Spawns directly without `cmd.exe` or `sh`.
pub fn open_with_configured_editor(local_path: &Path, editor_cmd: Option<&str>) -> CoreResult<()> {
    let Some(cmd_str) = editor_cmd.map(str::trim).filter(|s| !s.is_empty()) else {
        return open_system_editor(local_path);
    };

    let tokens = parse_editor_command_line(cmd_str);
    let Some((exe, raw_args)) = tokens.split_first() else {
        return open_system_editor(local_path);
    };

    let path_str = local_path.to_string_lossy();
    let mut substituted = false;
    let mut cmd = std::process::Command::new(exe);
    for arg in raw_args {
        if arg.contains("!^!") {
            substituted = true;
            cmd.arg(arg.replace("!^!", &path_str));
        } else {
            cmd.arg(arg);
        }
    }
    if !substituted {
        cmd.arg(local_path);
    }
    cmd.spawn()?;
    Ok(())
}

impl Drop for EditorManager {
    fn drop(&mut self) {
        self.cancel.cancel();
        self._watcher.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_editor_command_handles_quoted_windows_paths_and_placeholder() {
        let tokens = parse_editor_command_line(
            r#""C:\Program Files\Notepad++\notepad++.exe" -multiInst "!^!""#,
        );
        assert_eq!(
            tokens,
            vec![
                r"C:\Program Files\Notepad++\notepad++.exe",
                "-multiInst",
                "!^!",
            ]
        );
    }
}
