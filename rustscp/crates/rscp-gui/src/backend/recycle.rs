//! The recycle bin that a session has on its server.

use super::*;
use crate::messages::SessionBin;
use rscp_core::{join_remote_path, RecycleBin, SessionConfig};

/// As the settings were when the session was opened, whatever is changed in the site after that.
#[derive(Clone, Default)]
pub(super) struct SessionBins {
    /// The directory, also when nothing is put there.
    dir: Option<RecycleBin>,
    pub deleted: Option<RecycleBin>,
    pub overwritten: Option<RecycleBin>,
}

impl SessionBins {
    pub fn of(config: &SessionConfig) -> Self {
        Self {
            dir: RecycleBin::new(&config.recycle_bin_path),
            deleted: RecycleBin::for_deleted(config),
            overwritten: RecycleBin::for_overwritten(config),
        }
    }

    /// What a synchronization leaves alone, whatever gets there.
    pub fn any(&self) -> Option<RecycleBin> {
        self.deleted.clone().or_else(|| self.overwritten.clone())
    }

    /// Tells the window where files go to, so that it can say so before it deletes any.
    pub async fn describe(&self, fs: &dyn RemoteFileSystem) -> Option<SessionBin> {
        let dir = self.dir.as_ref()?.dir();
        Some(SessionBin {
            dir: dir.to_string(),
            path: locate(fs, dir).await,
            takes_deleted: self.deleted.is_some(),
        })
    }
}

/// Absolute path of the bin, as the core finds it. `None` when it cannot be known.
async fn locate(fs: &dyn RemoteFileSystem, dir: &str) -> Option<String> {
    if fs.protocol() == Protocol::Local {
        if Path::new(dir).is_absolute() {
            return Some(dir.to_string());
        }
        let home = fs.home_dir().await.ok()??;
        return Some(Path::new(&home).join(dir).to_string_lossy().into_owned());
    }
    if dir.starts_with('/') {
        return Some(normalize_remote_path(dir));
    }
    let home = fs.home_dir().await.ok()??;
    Some(normalize_remote_path(&join_remote_path(&home, dir)))
}

/// Tells the window where the bin is and whether it was created already.
pub(super) async fn look_up(
    sessions: &SessionMap,
    tab_id: Uuid,
    server: Option<ServerIdentity>,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let Some(job) = job_or_refuse(sessions, tab_id, server.as_ref(), ev_tx, ctx).await else {
        return;
    };
    let Some(bin) = &job.bins.dir else {
        return;
    };
    let fs = job.fs.as_ref();
    let located = job.run(async { Ok(locate(fs, bin.dir()).await) }).await;
    let (path, found) = match located {
        Err(_) => return,
        Ok(None) => (
            bin.dir().to_string(),
            Err("the home directory is not known".to_string()),
        ),
        Ok(Some(path)) => match job.run(fs.stat(&path)).await {
            Ok(entry) if entry.is_dir() => (path, Ok(true)),
            Ok(_) => (path, Err("it is not a directory".to_string())),
            Err(CoreError::NotFound(_)) => (path, Ok(false)),
            Err(CoreError::Cancelled) => return,
            Err(e) => (path, Err(e.to_string())),
        },
    };
    let _ = ev_tx.send(AppEvent::RecycleBinLookedUp {
        tab_id,
        server: job.server.clone(),
        path,
        found,
    });
    ctx.request_repaint();
}

#[cfg(test)]
mod tests {
    use super::super::tests::{
        count, identity, local_site, sync_failure, sync_scope, wait_until, work_end, Harness,
    };
    use super::*;
    use crate::messages::{RemoteDeletion, RemoteWorkEnd, SyncFailure, SyncRun};
    use crate::relocate::tests::FakeServer;
    use rscp_core::{SyncChecklistItem, SyncDirection, TransferRest};
    use tokio::sync::Semaphore;

    const BIN: &str = "/trash";

    fn bins(dir: &str) -> SessionBins {
        SessionBins::of(&SessionConfig {
            recycle_deleted: true,
            recycle_overwritten: true,
            recycle_bin_path: dir.into(),
            ..Default::default()
        })
    }

    /// A session of server `a` that keeps everything in `dir`.
    async fn connected(server: FakeServer, dir: &str) -> (Harness, Arc<FakeServer>) {
        let h = Harness::new();
        let fs = Arc::new(server);
        h.connect("a", &fs).await;
        h.sessions.lock().await.get_mut(&h.tab_id).unwrap().use_bins(bins(dir));
        (h, fs)
    }

    fn delete(h: &Harness, items: &[(&str, bool)], deletion: RemoteDeletion) -> UiCommand {
        UiCommand::DeleteRemote {
            id: Uuid::new_v4(),
            tab_id: h.tab_id,
            server: Some(identity("a")),
            items: items.iter().map(|(path, is_dir)| (path.to_string(), *is_dir)).collect(),
            deletion,
        }
    }

    fn to_bin(dir: &str) -> RemoteDeletion {
        RemoteDeletion::ToBin(dir.into())
    }

    /// Texts of the files in the directory and below it, sorted.
    fn texts_in(fs: &FakeServer, dir: &str) -> Vec<String> {
        let below = format!("{dir}/");
        let files = fs.files.lock().unwrap();
        let inside = files.iter().filter(|(path, _)| path.starts_with(&below));
        let mut texts: Vec<_> = inside
            .filter_map(|(_, content)| content.clone())
            .map(|content| String::from_utf8(content).unwrap())
            .collect();
        texts.sort();
        texts
    }

    fn errors(events: &[AppEvent]) -> Vec<&str> {
        logged(events, LogLevel::Error)
    }

    fn logged(events: &[AppEvent], wanted: LogLevel) -> Vec<&str> {
        let lines = events.iter().filter_map(|e| match e {
            AppEvent::Log { level, message } if *level == wanted => Some(message.as_str()),
            _ => None,
        });
        lines.collect()
    }

    #[tokio::test]
    async fn deleted_files_go_to_the_bin_unless_the_user_wants_it_otherwise() {
        let server = FakeServer::new(&[("/a", "a"), ("/b", "b"), ("/d/", ""), ("/d/c", "c")]);
        let (mut h, fs) = connected(server, BIN).await;
        let events = h.run(delete(&h, &[("/a", false), ("/d", true)], to_bin(BIN))).await;
        assert!(errors(&events).is_empty(), "{:?}", errors(&events));
        assert_eq!(texts_in(&fs, BIN), ["a", "c"]);
        assert!(fs.text("/a").is_none() && fs.text("/d/c").is_none());
        let moved = logged(&events, LogLevel::Info);
        assert!(moved.iter().any(|line| line.starts_with("Moved /a to /trash/a-")), "{moved:?}");
        let ends: Vec<_> = events.into_iter().filter_map(work_end).map(|(_, end)| end).collect();
        assert_eq!(ends, [RemoteWorkEnd::Finished]);

        // Shift+F8, although the session has a bin.
        h.run(delete(&h, &[("/b", false)], RemoteDeletion::ForGood)).await;
        assert!(fs.text("/b").is_none());
        assert_eq!(texts_in(&fs, BIN), ["a", "c"]);
    }

    #[tokio::test]
    async fn saved_document_leaves_its_old_version_in_the_bin() {
        let (mut h, fs) = connected(FakeServer::new(&[("/f", "old"), ("/file", "x")]), BIN).await;
        let remote = || DocOrigin::Remote(identity("a"));
        let save = h.save(remote(), "/f", "new");
        assert_eq!(h.save_result(save).await, Ok(()));
        assert_eq!((fs.text("/f").as_deref(), texts_in(&fs, BIN)), (Some("new"), vec!["old".into()]));
        let save = h.save(remote(), "/fresh", "text");
        assert_eq!(h.save_result(save).await, Ok(()));
        assert_eq!(texts_in(&fs, BIN), ["old"]);

        // A file is where the bin should be.
        h.sessions.lock().await.get_mut(&h.tab_id).unwrap().use_bins(bins("/file"));
        let save = h.save(remote(), "/f", "newer");
        let result = h.save_result(save).await;
        assert!(matches!(&result, Err(EditorFailure::Other(e)) if e.contains("recycle bin")), "{result:?}");
        assert_eq!(fs.text("/f").as_deref(), Some("new"));
    }

    #[tokio::test]
    async fn nothing_is_lost_when_the_bin_cannot_be_used() {
        const FILES: [(&str, &str); 4] = [("/a", "a"), ("/d/", ""), ("/d/c", "c"), ("/file", "x")];
        let items = [("/a", false), ("/d", true)];
        // A file is where the bin should be; and it is not known where the home directory is.
        for dir in ["/file", "bin"] {
            let (mut h, fs) = connected(FakeServer::new(&FILES), dir).await;
            let before = fs.files.lock().unwrap().clone();
            let events = h.run(delete(&h, &items, to_bin(dir))).await;
            assert_eq!(errors(&events).len(), 2, "{dir}");
            assert_eq!(*fs.files.lock().unwrap(), before, "{dir}");
            let told = |e: &AppEvent| matches!(e, AppEvent::RemoteWorkProgress { done: 2, .. });
            assert_eq!(count(&events, told), 1, "{dir}");
            assert_eq!(events.into_iter().find_map(work_end).unwrap().1, RemoteWorkEnd::Finished);
        }

        // Moving is refused.
        let server = FakeServer::new(&FILES);
        server.refused.lock().unwrap().push("/a".into());
        let (mut h, fs) = connected(server, BIN).await;
        let events = h.run(delete(&h, &items, to_bin(BIN))).await;
        let refused = errors(&events);
        assert!(refused.len() == 1 && refused[0].contains("/a"), "{refused:?}");
        assert_eq!(fs.text("/a").as_deref(), Some("a"));
        assert_eq!(texts_in(&fs, BIN), ["c"]);

        // The user was told about a bin that the session does not have any more.
        for (now, told) in [("", BIN), ("/other", BIN)] {
            let (mut h, fs) = connected(FakeServer::new(&FILES), now).await;
            let before = fs.files.lock().unwrap().clone();
            let events = h.run(delete(&h, &items, to_bin(told))).await;
            assert_eq!(errors(&events).len(), 1);
            assert_eq!(*fs.files.lock().unwrap(), before, "{now}");
        }

        // The connection is lost before it is known what is exempt.
        let mut server = FakeServer::new(&FILES);
        server.unreachable = Some("~".into());
        let (mut h, fs) = connected(server, "bin").await;
        let before = fs.files.lock().unwrap().clone();
        let events = h.run(delete(&h, &items, to_bin("bin"))).await;
        let end = events.into_iter().find_map(work_end).unwrap().1;
        let RemoteWorkEnd::Stopped {
            partly,
            not_begun: 2,
            reason: Some(_),
        } = end
        else {
            panic!("{end:?}");
        };
        assert!(partly.is_empty());
        assert_eq!(*fs.files.lock().unwrap(), before);
    }

    #[tokio::test]
    async fn only_what_is_in_the_bin_is_deleted_for_good() {
        for dir in ["/w/bin", "w/bin"] {
            let mut server = FakeServer::new(&[
                ("/w/", ""),
                ("/w/a", "a"),
                ("/w/bin/", ""),
                ("/w/bin/old", "old"),
                ("/w/z", "z"),
            ]);
            server.home = Some("/".into());
            let (mut h, fs) = connected(server, dir).await;
            let around = [("/w", true), ("/w/bin", true)];
            let events = h.run(delete(&h, &around, to_bin(dir))).await;
            assert_eq!(errors(&events).len(), 2, "{dir}");
            assert_eq!(texts_in(&fs, "/w"), ["a", "old", "z"], "{dir}");
            let items = [("/w/a", false), ("/w/bin/old", false), ("/w/z", false)];
            let events = h.run(delete(&h, &items, to_bin(dir))).await;
            assert!(errors(&events).is_empty(), "{:?}", errors(&events));
            assert_eq!(texts_in(&fs, "/w"), ["a", "z"], "{dir}");
            assert_eq!(texts_in(&fs, "/w/bin"), ["a", "z"], "{dir}");

            // Shift+F8 deletes the bin as well.
            h.run(delete(&h, &around[1..], RemoteDeletion::ForGood)).await;
            assert!(texts_in(&fs, "/w").is_empty(), "{dir}");
        }
    }

    #[tokio::test]
    async fn stopping_does_not_interrupt_a_file_on_its_way() {
        let names: Vec<_> = (0..40).map(|n| format!("/f{n}")).collect();
        let mut server = FakeServer::new(&[]);
        for name in &names {
            server.put(name, name);
        }
        let gate = Arc::new(Semaphore::new(0));
        server.rename_gate = Some(gate.clone());
        let (mut h, fs) = connected(server, BIN).await;
        let items: Vec<_> = names.iter().map(|name| (name.as_str(), false)).collect();
        let command = delete(&h, &items, to_bin(BIN));
        let UiCommand::DeleteRemote { id, .. } = &command else {
            unreachable!();
        };
        let id = *id;
        let work = tokio::spawn(h.start(command));
        wait_until("files are moved", || fs.count("rename") == 16).await;
        h.start(UiCommand::StopRemoteWork { id }).await;
        gate.add_permits(100);
        let (_, end) = h.next(work_end).await;
        let expected = RemoteWorkEnd::Stopped {
            partly: Vec::new(),
            not_begun: 24,
            reason: None,
        };
        assert_eq!(end, expected);
        work.await.unwrap();
        assert_eq!(texts_in(&fs, BIN).len(), 16);
        assert_eq!(fs.files.lock().unwrap().values().flatten().count(), 40);
    }

    #[tokio::test]
    async fn old_versions_of_transferred_files_are_kept() {
        let files = [("/q", "old q"), ("/f", "old f"), ("/m", "old m"), ("/n", "new m")];
        let (mut h, fs) = connected(FakeServer::new(&files), BIN).await;
        let local = h.dir.path().join("local");
        std::fs::write(&local, "new").unwrap();
        let options = TransferOptions {
            overwrite: rscp_core::OverwritePolicy::Overwrite,
            ..Default::default()
        };
        h.start(UiCommand::Upload {
            tab_id: h.tab_id,
            server: None,
            local: local.clone(),
            remote: "/q".into(),
            is_dir: false,
            options: options.clone(),
            batch: TransferBatch::new(),
        })
        .await;
        h.wait_for_queue().await;
        assert_eq!(fs.text("/q").as_deref(), Some("new"));
        assert_eq!(texts_in(&fs, BIN), ["old q"]);

        h.run(UiCommand::ForegroundTransfer {
            tab_id: h.tab_id,
            server: None,
            item_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source: local.to_string_lossy().into_owned(),
            destination: "/f".into(),
            is_dir: false,
            is_link: false,
            delete_source: false,
            options,
            batch: TransferBatch::new(),
            rest: TransferRest::default(),
        })
        .await;
        assert_eq!(fs.text("/f").as_deref(), Some("new"));
        assert_eq!(texts_in(&fs, BIN), ["old f", "old q"]);

        let rename = UiCommand::RenameRemote {
            id: Uuid::new_v4(),
            tab_id: h.tab_id,
            server: None,
            items: vec![("/n".into(), "/m".into())],
        };
        let (events, _) = h.run_answering(rename, &[OverwriteChoice::Overwrite]).await;
        assert_eq!(fs.text("/m").as_deref(), Some("new m"));
        assert_eq!(texts_in(&fs, BIN), ["old f", "old m", "old q"]);
        let moved = logged(&events, LogLevel::Info);
        assert!(moved.iter().any(|line| line.starts_with("Moved /m to /trash/m-")), "{moved:?}");
    }

    #[tokio::test]
    async fn synchronization_leaves_the_bin_in_its_directory_alone() {
        let files = [
            ("/r/", ""),
            ("/r/gone", "gone"),
            ("/r/x", "old and longer"),
            ("/r/bin/", ""),
            ("/r/bin/kept", "kept"),
        ];
        let (mut h, fs) = connected(FakeServer::new(&files), "/r/bin").await;
        let local_root = h.dir.path().join("local");
        std::fs::create_dir(&local_root).unwrap();
        std::fs::write(local_root.join("x"), "new").unwrap();
        let mut scope = sync_scope(&h, local_root);
        scope.options = SyncOptions {
            direction: SyncDirection::Remote,
            criterion: rscp_core::SyncCriterion::Size,
            delete_extraneous: true,
            // The window does not decide about this.
            remote_bin: RecycleBin::new("/elsewhere"),
            ..Default::default()
        };
        let preview = UiCommand::SyncPreview {
            id: Uuid::new_v4(),
            scope: scope.clone(),
            server: None,
        };
        let found = h.run(preview).await.into_iter().find_map(|e| match e {
            AppEvent::SyncChecklistReady { found, .. } => Some(found.checklist),
            _ => None,
        });
        let items: Vec<SyncChecklistItem> = found.expect("checklist");
        let names: Vec<_> = items.iter().map(|item| item.relative_path.as_str()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.contains(&"gone") && names.contains(&"x"), "{names:?}");
        h.run(UiCommand::SyncExecute {
            id: Uuid::new_v4(),
            run: SyncRun {
                scope,
                server: identity("a"),
                use_trash: false,
            },
            items,
            rest: TransferRest::default(),
        })
        .await;
        assert_eq!(texts_in(&fs, "/r/bin"), ["gone", "kept", "old and longer"]);
        assert_eq!(fs.text("/r/x").as_deref(), Some("new"));
        assert!(fs.text("/r/gone").is_none());
    }

    #[tokio::test]
    async fn keep_up_to_date_keeps_old_versions() {
        let files = [("/r/", ""), ("/r/x", "old and longer"), ("/r/bin/", ""), ("/r/bin/k", "k")];
        let (mut h, fs) = connected(FakeServer::new(&files), "/r/bin").await;
        let local_root = h.dir.path().join("local");
        std::fs::create_dir(&local_root).unwrap();
        std::fs::write(local_root.join("x"), "new").unwrap();
        h.run(UiCommand::ToggleKeepUpToDate {
            tab_id: h.tab_id,
            server: None,
            enable: true,
            local_root,
            remote_root: "/r".into(),
            options: SyncOptions {
                criterion: rscp_core::SyncCriterion::Size,
                delete_extraneous: true,
                sync_on_start: true,
                ..Default::default()
            },
        })
        .await;
        wait_until("the file is uploaded", || fs.text("/r/x").as_deref() == Some("new")).await;
        assert_eq!(texts_in(&fs, "/r/bin"), ["k", "old and longer"]);
    }

    #[tokio::test]
    async fn comparison_needs_the_local_directory_and_the_server_it_is_for() {
        let mut h = Harness::new();
        let fs = Arc::new(FakeServer::new(&[("/r/", ""), ("/r/x", "x")]));
        h.connect("a", &fs).await;
        let missing = h.dir.path().join("missing");
        let id = Uuid::new_v4();
        let preview = |server: &str, local: PathBuf| UiCommand::SyncPreview {
            id,
            scope: sync_scope(&h, local),
            server: Some(identity(server)),
        };
        let (wrong_dir, wrong_server) =
            (preview("a", missing.clone()), preview("b", h.dir.path().to_path_buf()));
        let events = h.run(wrong_dir).await;
        let failure = events.into_iter().find_map(sync_failure);
        assert_eq!(failure, Some((id, SyncFailure::NoLocalDir(missing))));
        let failure = h.run(wrong_server).await.into_iter().find_map(sync_failure);
        assert!(matches!(failure, Some((_, SyncFailure::OtherServer { .. }))));
        assert_eq!(fs.count("list"), 0);

        // The core refuses it as well, whoever asks: everything on the server would be deleted.
        let missing = h.dir.path().join("missing");
        let options = SyncOptions {
            delete_extraneous: true,
            ..Default::default()
        };
        let compared = rscp_core::SyncEngine::compute_checklist(&*fs, &missing, "/r", &options);
        assert!(matches!(compared.await, Err(CoreError::NotFound(_))));
    }

    /// From the settings of the site to the files on the disk.
    #[tokio::test]
    async fn session_has_the_bin_of_its_settings() {
        let mut h = Harness::new();
        let (tab_id, root) = (h.tab_id, h.dir.path().join("root"));
        let bin = root.join("bin").to_string_lossy().into_owned();
        std::fs::create_dir(&root).unwrap();
        for name in ["a.txt", "b.txt"] {
            std::fs::write(root.join(name), "old").unwrap();
        }
        let config = SessionConfig {
            recycle_deleted: true,
            recycle_overwritten: true,
            recycle_bin_path: format!(" {bin} "),
            ..local_site(&root)
        };
        let events = h.run(UiCommand::Connect { tab_id, config, site_id: None }).await;
        let told = events.iter().find_map(|e| match e {
            AppEvent::Connected { recycle_bin, .. } => Some(recycle_bin.clone()),
            _ => None,
        });
        let expected = SessionBin {
            dir: bin.clone(),
            path: Some(bin.clone()),
            takes_deleted: true,
        };
        assert_eq!(told, Some(Some(expected)));
        let look_up = || UiCommand::OpenRecycleBin { tab_id, server: None };
        let found = |events: Vec<AppEvent>| {
            events.into_iter().find_map(|e| match e {
                AppEvent::RecycleBinLookedUp { found, path, .. } => Some((path, found)),
                _ => None,
            })
        };
        assert_eq!(found(h.run(look_up()).await), Some((bin.clone(), Ok(false))));

        let path = root.join("a.txt").to_string_lossy().into_owned();
        h.run(UiCommand::DeleteRemote {
            id: Uuid::new_v4(),
            tab_id,
            server: None,
            items: vec![(path, false)],
            deletion: to_bin(&bin),
        })
        .await;
        let local = root.join("new");
        std::fs::write(&local, "new").unwrap();
        h.start(UiCommand::Upload {
            tab_id,
            server: None,
            local,
            remote: root.join("b.txt").to_string_lossy().into_owned(),
            is_dir: false,
            options: TransferOptions {
                overwrite: rscp_core::OverwritePolicy::Overwrite,
                ..Default::default()
            },
            batch: TransferBatch::new(),
        })
        .await;
        h.wait_for_queue().await;
        assert!(!root.join("a.txt").exists());
        assert_eq!(std::fs::read_to_string(root.join("b.txt")).unwrap(), "new");
        let kept: Vec<_> = std::fs::read_dir(&bin).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(kept.len(), 2, "{kept:?}");
        assert!(kept.iter().all(|path| std::fs::read_to_string(path).unwrap() == "old"));
        assert_eq!(found(h.run(look_up()).await), Some((bin, Ok(true))));

        // Without a path nothing is kept, whatever else is set.
        let config = SessionConfig {
            recycle_deleted: true,
            ..local_site(&root)
        };
        let events = h.run(UiCommand::Connect { tab_id, config, site_id: None }).await;
        let is_told =
            |e: &AppEvent| matches!(e, AppEvent::Connected { recycle_bin: None, .. });
        assert_eq!(count(&events, is_told), 1);
        assert!(h.sessions.lock().await[&tab_id].bins.any().is_none());
    }

    #[tokio::test]
    async fn work_that_no_window_shows_is_told_from_its_begin_to_its_end() {
        let mut h = Harness::new();
        let file = h.dir.path().join("file");
        std::fs::write(&file, "x").unwrap();
        let events = h
            .run(UiCommand::DeleteLocal {
                tab_id: h.tab_id,
                items: vec![(file.clone(), false)],
                use_trash: false,
            })
            .await;
        assert!(!file.exists());
        assert!(matches!(events.first(), Some(AppEvent::OtherWorkBegun)));
        assert!(matches!(events.last(), Some(AppEvent::OtherWorkEnded)));
        assert_eq!(count(&events, |e| matches!(e, AppEvent::OtherWorkEnded)), 1);
    }
}
