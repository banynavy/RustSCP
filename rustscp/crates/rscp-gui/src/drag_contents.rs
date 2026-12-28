//! Remote files dragged to Explorer or another program: listed and read from the server on demand.

use crate::backend::send_log;
use crate::messages::{AppEvent, LogLevel};
use rscp_core::{
    plan_download, CoreError, PlannedDownload, RemoteEntry, RemoteFileSystem, TransferOptions,
};
use rscp_win_shell::{DragContents, DragFile};
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, OnceCell};
use tokio_util::sync::CancellationToken;

struct Listing {
    fs: Arc<dyn RemoteFileSystem>,
    sources: Vec<RemoteEntry>,
    options: TransferOptions,
    cancel: CancellationToken,
    plan: OnceCell<Result<Vec<PlannedDownload>, CoreError>>,
}

impl Listing {
    async fn plan(&self) -> &Result<Vec<PlannedDownload>, CoreError> {
        self.plan
            .get_or_init(|| {
                plan_download(self.fs.as_ref(), &self.sources, &self.options, &self.cancel)
            })
            .await
    }
}

/// The files of one drag. Dropping it stops the listing and the reads that are still running.
pub struct RemoteDragContents {
    listing: Arc<Listing>,
    runtime: Handle,
    event_tx: mpsc::UnboundedSender<AppEvent>,
    ctx: egui::Context,
}

impl RemoteDragContents {
    pub fn new(
        fs: Arc<dyn RemoteFileSystem>,
        sources: Vec<RemoteEntry>,
        options: TransferOptions,
        event_tx: mpsc::UnboundedSender<AppEvent>,
        ctx: egui::Context,
    ) -> Self {
        Self {
            listing: Arc::new(Listing {
                fs,
                sources,
                options,
                cancel: CancellationToken::new(),
                plan: OnceCell::new(),
            }),
            runtime: Handle::current(),
            event_tx,
            ctx,
        }
    }

    /// Lists the directories ahead of the drop, which then does not have to wait for it.
    pub fn start_listing(&self) {
        let listing = Arc::clone(&self.listing);
        self.runtime.spawn(async move {
            listing.plan().await;
        });
    }

    fn log(&self, level: LogLevel, message: String) {
        send_log(&self.event_tx, &self.ctx, level, message);
    }
}

impl Drop for RemoteDragContents {
    fn drop(&mut self) {
        self.listing.cancel.cancel();
    }
}

impl DragContents for RemoteDragContents {
    fn files(&self) -> Option<Vec<DragFile>> {
        let preserve_time = self.listing.options.preserve_timestamp;
        match self.runtime.block_on(self.listing.plan()) {
            Ok(plan) if plan.is_empty() => {
                self.log(
                    LogLevel::Error,
                    "There is nothing to copy: the transfer settings leave out the dragged files, or \
                     they are links that lead nowhere."
                        .into(),
                );
                None
            }
            Ok(plan) => Some(
                plan.iter()
                    .map(|item| DragFile {
                        path: item.local_path.to_string_lossy().replace('/', "\\"),
                        is_dir: item.is_dir,
                        size: (!item.is_dir).then_some(item.size),
                        modified: item.modified.filter(|_| preserve_time),
                    })
                    .collect(),
            ),
            Err(CoreError::Cancelled) => None,
            Err(e) => {
                self.log(LogLevel::Error, format!("Cannot list the dragged files: {e}"));
                None
            }
        }
    }

    fn open(&self, index: usize) -> Option<Box<dyn Read + Send>> {
        let plan = self.runtime.block_on(self.listing.plan()).as_ref().ok()?;
        let path = &plan.get(index)?.remote_path;
        match self.runtime.block_on(self.listing.fs.open_read(path, 0)) {
            Ok(stream) => Some(Box::new(BlockingReader {
                stream,
                runtime: self.runtime.clone(),
                cancel: self.listing.cancel.clone(),
                limit_bps: self.listing.options.speed_limit_bps.filter(|bps| *bps > 0),
                started: Instant::now(),
                delivered: 0,
            })),
            Err(e) => {
                self.log(LogLevel::Error, format!("Cannot read {path}: {e}"));
                None
            }
        }
    }

    fn failed(&self, message: &str) {
        self.log(LogLevel::Error, format!("Dragging files out failed: {message}"));
    }

    fn finished(&self, ok: bool) {
        if ok {
            self.log(LogLevel::Success, "The dragged files were copied.".into());
        } else {
            self.log(
                LogLevel::Warn,
                "The drop target did not copy all dragged files.".into(),
            );
        }
    }
}

/// Lets a COM thread wait for data from the server.
struct BlockingReader {
    stream: Box<dyn AsyncRead + Unpin + Send>,
    runtime: Handle,
    cancel: CancellationToken,
    limit_bps: Option<u64>,
    started: Instant,
    delivered: u64,
}

impl Read for BlockingReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let (stream, cancel) = (&mut self.stream, &self.cancel);
        let n = self.runtime.block_on(async {
            tokio::select! {
                _ = cancel.cancelled() => Err(std::io::Error::other("cancelled")),
                read = stream.read(buffer) => read,
            }
        })?;
        self.delivered += n as u64;
        if let Some(limit) = self.limit_bps {
            let due = Duration::from_secs_f64(self.delivered as f64 / limit as f64);
            std::thread::sleep(due.saturating_sub(self.started.elapsed()));
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscp_core::LocalFileSystem;

    #[test]
    fn dragged_directory_is_listed_and_read_on_demand() {
        let dir = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        std::fs::create_dir_all(dir.path().join("docs/sub")).unwrap();
        std::fs::write(dir.path().join("docs/sub/a.bin"), &data).unwrap();
        std::fs::write(dir.path().join("docs/skip.log"), b"x").unwrap();

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (event_tx, mut events) = mpsc::unbounded_channel();
        let fs: Arc<dyn RemoteFileSystem> = Arc::new(LocalFileSystem::new(dir.path()));
        let contents = runtime.block_on(async {
            let root = fs.pwd().await.unwrap();
            let sources = fs.list_dir(&root).await.unwrap();
            let options = TransferOptions {
                mask: rscp_core::FileMask::parse("|*.log"),
                speed_limit_bps: Some(100_000_000),
                ..Default::default()
            };
            RemoteDragContents::new(fs.clone(), sources, options, event_tx, Default::default())
        });
        contents.start_listing();

        // The methods are called outside of the runtime, as COM does.
        let files = contents.files().unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(names, ["docs", r"docs\sub", r"docs\sub\a.bin"]);
        assert_eq!(files[2].size, Some(200_000));
        assert!(files[2].modified.is_some());
        let mut read = Vec::new();
        contents.open(2).unwrap().read_to_end(&mut read).unwrap();
        assert!(read == data);
        assert!(events.try_recv().is_err(), "nothing to report");

        // Without a file it is told why.
        let nothing = runtime.block_on(async {
            let root = fs.pwd().await.unwrap();
            let sources = fs.list_dir(&root).await.unwrap();
            let options = TransferOptions {
                mask: rscp_core::FileMask::parse("|docs/"),
                ..Default::default()
            };
            let event_tx = contents.event_tx.clone();
            RemoteDragContents::new(fs.clone(), sources, options, event_tx, Default::default())
        });
        assert!(nothing.files().is_none());
        assert!(matches!(
            events.try_recv(),
            Ok(AppEvent::Log { level: LogLevel::Error, message }) if message.contains("leave out")
        ));

        // Whoever still holds a stream after the drag has ended does not wait forever.
        let mut reader = contents.open(2).unwrap();
        drop(contents);
        // What has arrived already can be read, but a part never looks like the whole file.
        let mut read = Vec::new();
        assert!(reader.read_to_end(&mut read).is_err() || read == data);
    }
}
