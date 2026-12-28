//! Copies files of the server to the clipboard, from where other programs can paste them.

use super::*;
use rscp_win_shell::WinShellResult;

/// No window shows how far this work is, so the user is told when a file waits for the connection.
fn tell_waiting(
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) -> mpsc::UnboundedSender<TransferProgress> {
    let (tx, mut rx) = mpsc::unbounded_channel::<TransferProgress>();
    let (ev_tx, ctx) = (ev_tx.clone(), ctx.clone());
    tokio::spawn(async move {
        let mut told = String::new();
        while let Some(progress) = rx.recv().await {
            let source = progress.source;
            // Only once, however often it is tried again.
            let Some(reason) = progress.reconnecting.filter(|_| source != told) else {
                continue;
            };
            let message = format!(
                "The connection was lost. {source} is copied to the clipboard once it is restored: \
                 {reason}"
            );
            send_log(&ev_tx, &ctx, LogLevel::Warn, message);
            told = source;
        }
    });
    tx
}

/// What cannot be looked up is taken for a file, so that the error tells about it.
async fn download(
    job: &SessionJob,
    path: &str,
    into: &Path,
    progress: &mpsc::UnboundedSender<TransferProgress>,
) -> CoreResult<PathBuf> {
    let name = path.trim_end_matches('/').rsplit('/').next();
    let name = name.filter(|name| !name.is_empty()).unwrap_or("file");
    let target = into.join(sanitize_windows_filename(name));
    let (fs, options, cancel) = (&job.fs, TransferOptions::default(), job.cancel.clone());
    let progress = Some(progress);
    match job.run(directory_behind_link(fs.as_ref(), path)).await {
        Ok(Some(dir)) => {
            let fs = Arc::clone(fs);
            let work = TransferEngine::download_dir_recursive(
                fs, &dir, &target, &options, progress, cancel,
            );
            Box::pin(work).await?;
        }
        Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
        Ok(None) | Err(_) => {
            let (fs, id) = (fs.as_ref(), Uuid::new_v4());
            let work =
                TransferEngine::download_file(fs, path, &target, &options, id, progress, cancel);
            Box::pin(work).await?;
        }
    }
    Ok(target)
}

/// Downloads the files and lets `put` put them on the clipboard. Nothing is left of them on the disk
/// when that is not done.
pub(super) async fn copy(
    sessions: &SessionMap,
    tab_id: Uuid,
    remote_paths: Vec<String>,
    put: impl FnOnce(&[PathBuf]) -> WinShellResult<()> + Send + 'static,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let clipboard = sessions.lock().await.clipboard.clone();
    let Ok(job) = session_job(sessions, tab_id, None).await else {
        return;
    };
    if remote_paths.is_empty() {
        return;
    }
    let _work = OtherWork::begin(ev_tx, ctx);
    let stage = {
        let clipboard = clipboard.clone();
        tokio::task::spawn_blocking(move || clipboard.stage())
    };
    let staging = match stage.await.unwrap_or_else(|e| Err(std::io::Error::other(e))) {
        Ok(staging) => staging,
        Err(e) => {
            let message = format!("Failed to prepare clipboard staging dir: {e}");
            return send_log(ev_tx, ctx, LogLevel::Error, message);
        }
    };
    let progress = tell_waiting(ev_tx, ctx);
    let mut copied = Vec::with_capacity(remote_paths.len());
    for remote_path in &remote_paths {
        match download(&job, remote_path, staging.dir(), &progress).await {
            Ok(local_path) => copied.push(local_path),
            Err(CoreError::Cancelled) => {
                copied.clear();
                break;
            }
            Err(e) => {
                let mut message = format!("Failed to stage {remote_path} for clipboard: {e}");
                let is_over = e.ends_transfer();
                if is_over {
                    let (count, all) = (remote_paths.len() - copied.len(), remote_paths.len());
                    message += &format!(". {count} of {all} item(s) were not copied.");
                }
                send_log(ev_tx, ctx, LogLevel::Error, message);
                if is_over {
                    break;
                }
            }
        }
    }
    let count = copied.len();
    // Deleting what is not needed can take a while. The session waits for it, too.
    let published = tokio::task::spawn_blocking(move || {
        if copied.is_empty() {
            drop(staging);
            return Ok(false);
        }
        clipboard.publish(staging, || put(&copied))
    });
    let (level, message) = match published.await {
        Ok(Ok(true)) => (
            LogLevel::Success,
            format!("Copied {count} item(s) to Explorer clipboard (Ctrl+V to paste)."),
        ),
        Ok(Ok(false)) => return,
        Ok(Err(e)) => (LogLevel::Error, format!("Clipboard copy failed: {e}")),
        Err(e) => (LogLevel::Error, format!("Clipboard copy failed: {e}")),
    };
    send_log(ev_tx, ctx, level, message);
}
