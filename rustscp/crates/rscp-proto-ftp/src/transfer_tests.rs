//! Transfers and commands on servers that break off, keep silent or answer in unusual ways.

use super::*;
use futures::future::join_all;
use std::io::ErrorKind;
use std::sync::atomic::AtomicUsize;
use std::time::UNIX_EPOCH;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;

/// Time limit of the sessions here.
const LIMIT: Duration = Duration::from_millis(600);
/// More than the pipe and the buffer of a paused download can take.
const LARGE: usize = 330_000;

/// What the server does with the data connection of `RETR`.
enum Download {
    Send(Vec<u8>),
    /// Sends until the client closes the connection.
    Endless,
    /// Sends this many bytes and then nothing more.
    Stall(usize),
    /// Sends everything, but never confirms it.
    Unconfirmed(usize),
}

/// What it does with the one of `STOR`.
enum Upload {
    Store {
        confirm_after: Duration,
    },
    /// Closes the connection after so many bytes, with this reply.
    Refuse(usize, &'static str),
    /// Reads this many bytes and then nothing more.
    Stall(usize),
    Unconfirmed,
}

/// Reads commands only while no transfer is running.
struct Server {
    /// Never gets an answer. "220" stands for the greeting.
    silent: &'static str,
    download: Download,
    upload: Upload,
    /// Refuses the next `STOR` so, but only after it has created the file.
    refusal: std::sync::Mutex<Option<&'static str>>,
    is_created: AtomicBool,
    /// Reply to `ABOR`; none if it is empty.
    abor: &'static str,
    /// Replies to other commands, given by their names or as whole lines.
    replies: &'static [(&'static str, &'static str)],
    listing: &'static str,
    /// Reply after the listing; without one the data connection stays open.
    listing_end: &'static str,
    stored: std::sync::Mutex<Vec<u8>>,
    commands: std::sync::Mutex<Vec<String>>,
    sessions: AtomicUsize,
    /// A transfer has ended.
    done: Notify,
    /// The client has closed a control connection.
    closed: Notify,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            silent: "",
            download: Download::Endless,
            upload: Upload::Store {
                confirm_after: Duration::ZERO,
            },
            refusal: Default::default(),
            is_created: AtomicBool::new(false),
            abor: "225 No transfer to ABOR.",
            replies: &[],
            listing: "type=file;size=5; hello.txt\r\n",
            listing_end: "226 done",
            stored: Default::default(),
            commands: Default::default(),
            sessions: AtomicUsize::new(0),
            done: Notify::new(),
            closed: Notify::new(),
        }
    }
}

impl Server {
    async fn listen(self) -> (Arc<Self>, SessionConfig) {
        let server = Arc::new(self);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = SessionConfig {
            protocol: Protocol::Ftp,
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            auth: AuthMethod::Anonymous,
            timeout_secs: 5,
            keepalive_secs: 0,
            ..Default::default()
        };
        let accepting = server.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let server = accepting.clone();
                tokio::spawn(async move {
                    let _ = server.serve(socket).await;
                    server.closed.notify_one();
                });
            }
        });
        (server, config)
    }

    async fn start(self) -> (Arc<Self>, FtpFileSystem) {
        let (server, config) = self.listen().await;
        let fs = FtpFileSystem::connect_within(&config, LIMIT).await.unwrap();
        (server, fs)
    }

    fn sent(&self, name: &str) -> usize {
        let commands = self.commands.lock().unwrap();
        commands.iter().filter(|c| c.starts_with(name)).count()
    }

    async fn serve(&self, socket: TcpStream) -> std::io::Result<()> {
        self.sessions.fetch_add(1, Ordering::Relaxed);
        let (reader, mut control) = socket.into_split();
        let mut lines = BufReader::new(reader).lines();
        let mut passive: Option<TcpListener> = None;
        // Data connections that stay open.
        let mut held = Vec::new();
        let mut cwd = "/".to_string();
        if self.silent != "220" {
            control.write_all(b"220 ready\r\n").await?;
        }
        while let Some(line) = lines.next_line().await? {
            self.commands.lock().unwrap().push(line.clone());
            let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
            if command == self.silent {
                continue;
            }
            let fixed = self.replies.iter().find(|(name, _)| *name == command || *name == line);
            let refusal = match command {
                "STOR" => self.refusal.lock().unwrap().take(),
                _ => None,
            };
            let reply = match command {
                _ if fixed.is_some() => fixed.unwrap().1.to_string(),
                _ if refusal.is_some() => {
                    self.is_created.store(true, Ordering::Relaxed);
                    refusal.unwrap().to_string()
                }
                "USER" => "331 password please".into(),
                "PASS" => "230 logged in".into(),
                "FEAT" => "211-Features\r\n MLST type*;size*;\r\n MFMT\r\n211 End".into(),
                "PWD" => format!("257 \"{cwd}\""),
                "CWD" => {
                    cwd = argument.to_string();
                    "250 ok".into()
                }
                "PASV" => {
                    let listener = TcpListener::bind("127.0.0.1:0").await?;
                    let port = listener.local_addr()?.port();
                    passive = Some(listener);
                    format!("227 ok (127,0,0,1,{},{})", port / 256, port % 256)
                }
                "MLSD" | "RETR" | "STOR" => {
                    let (mut data, _) = passive.take().unwrap().accept().await?;
                    control.write_all(b"150 go on\r\n").await?;
                    let end = match command {
                        "MLSD" => {
                            data.write_all(self.listing.as_bytes()).await?;
                            self.listing_end
                        }
                        "RETR" => self.send(&mut data).await?,
                        _ => self.store(&mut data).await?,
                    };
                    if end.is_empty() {
                        held.push(data);
                        continue;
                    }
                    drop(data);
                    self.done.notify_one();
                    if end == "-" {
                        continue;
                    }
                    end.into()
                }
                "MLST" if self.is_created.load(Ordering::Relaxed) => format!(
                    "250-Listing\r\n type=file;size=0;modify=20270101000000; {argument}\r\n250 End"
                ),
                "MLST" => "550 No such file or directory.".into(),
                "RNFR" => "350 go on".into(),
                "MKD" => "257 created".into(),
                "MFMT" => "213 set".into(),
                "DELE" | "RMD" | "RNTO" => "250 done".into(),
                "ABOR" if self.abor.is_empty() => continue,
                "ABOR" => self.abor.into(),
                _ => "200 ok".into(),
            };
            control.write_all(format!("{reply}\r\n").as_bytes()).await?;
        }
        Ok(())
    }

    /// Returns the reply, "-" for none, and nothing if the data connection stays open.
    async fn send(&self, data: &mut TcpStream) -> std::io::Result<&'static str> {
        Ok(match &self.download {
            Download::Send(content) => {
                data.write_all(content).await?;
                "226 Transfer complete."
            }
            Download::Endless => {
                while data.write_all(&[7; 8192]).await.is_ok() {}
                "426 Failure writing network stream."
            }
            Download::Stall(size) => {
                data.write_all(&vec![7; *size]).await?;
                ""
            }
            Download::Unconfirmed(size) => {
                data.write_all(&vec![7; *size]).await?;
                "-"
            }
        })
    }

    async fn store(&self, data: &mut TcpStream) -> std::io::Result<&'static str> {
        Ok(match &self.upload {
            Upload::Store { confirm_after } => {
                let mut content = Vec::new();
                data.read_to_end(&mut content).await?;
                *self.stored.lock().unwrap() = content;
                tokio::time::sleep(*confirm_after).await;
                "226 Transfer complete."
            }
            Upload::Refuse(size, reply) => {
                data.read_exact(&mut vec![0; *size]).await?;
                reply
            }
            Upload::Stall(size) => {
                data.read_exact(&mut vec![0; *size]).await?;
                ""
            }
            Upload::Unconfirmed => {
                data.read_to_end(&mut Vec::new()).await?;
                "-"
            }
        })
    }
}

/// Nothing here may wait for the server without a limit.
async fn in_time<T>(test: impl Future<Output = T>) -> T {
    let result = tokio::time::timeout(Duration::from_secs(10), test).await;
    result.expect("hangs")
}

fn is_lost<T>(result: &CoreResult<T>) -> bool {
    matches!(result, Err(CoreError::ConnectionLost(_)))
}

/// The session goes on, and the next replies belong to the next commands.
async fn assert_in_step(server: &Server, fs: &FtpFileSystem) {
    for dir in ["/first", "/second"] {
        assert_eq!(fs.cd(dir).await.unwrap(), dir);
    }
    fs.mkdir("/third").await.unwrap();
    assert_eq!(server.sessions.load(Ordering::Relaxed), 1);
}

/// The control connection is closed, and nothing is sent any more.
async fn assert_lost(server: &Server, fs: &FtpFileSystem) {
    // Waits for the end of a transfer that is being stopped.
    let next = fs.cd("/unused").await;
    assert!(is_lost(&next), "{next:?}");
    server.closed.notified().await;
    let before = server.sent("");
    assert!(is_lost(&fs.mkdir("/a").await));
    assert_eq!(server.sent(""), before);
    assert_eq!(server.sent("CWD /unused"), 0);
}

#[tokio::test]
async fn stopped_download_keeps_the_replies_in_step() {
    // Whether everything was sent, and confirmed with 226, before the client has stopped.
    for (complete, abor) in [
        (false, "226 Abort successful."),
        (false, "225 No transfer to ABOR."),
        (true, "226 Abort successful."),
        (true, "225 No transfer to ABOR."),
        (true, "500 Unknown command."),
    ] {
        in_time(async {
            let download = if complete {
                Download::Send(vec![7; LARGE])
            } else {
                Download::Endless
            };
            let server = Server {
                download,
                abor,
                ..Default::default()
            };
            let (server, fs) = server.start().await;
            let mut reader = fs.open_read("/file", 0).await.unwrap();
            reader.read_exact(&mut [0; 10]).await.unwrap();
            if complete {
                server.done.notified().await;
            }
            drop(reader);
            assert_in_step(&server, &fs).await;
            assert_eq!(server.sent("ABOR"), 1);
        })
        .await;
    }
}

#[tokio::test]
async fn stopped_upload_keeps_the_replies_in_step() {
    for abor in ["226 Abort successful.", "225 No transfer to ABOR."] {
        in_time(async {
            let server = Server {
                abor,
                ..Default::default()
            };
            let (server, fs) = server.start().await;
            let mut writer = fs.open_write("/file", 0, true).await.unwrap();
            writer.write_all(b"beginning").await.unwrap();
            drop(writer);
            assert_in_step(&server, &fs).await;
            assert_eq!(server.sent("ABOR"), 1);
        })
        .await;
    }
}

#[tokio::test]
async fn file_created_by_a_refused_upload_does_not_count_as_a_newer_one() {
    let source = std::env::temp_dir().join(format!("rscp-ftp-refused-{}", std::process::id()));
    std::fs::write(&source, "content").unwrap();
    let file = std::fs::File::options().write(true).open(&source).unwrap();
    file.set_modified(UNIX_EPOCH + Duration::from_secs(1_600_000_000)).unwrap();
    drop(file);
    let options = rscp_core::TransferOptions {
        overwrite: rscp_core::OverwritePolicy::NewerOnly,
        ..Default::default()
    };
    // The TLS handshake has failed after 150, or an older session still has the file open.
    for refusal in ["425 Unable to build data connection.", "550 The file is in use."] {
        in_time(async {
            let server = Server {
                refusal: std::sync::Mutex::new(Some(refusal)),
                replies: &[("SIZE", "550 No such file."), ("CWD", "550 No such directory.")],
                ..Default::default()
            };
            let (server, fs) = server.start().await;
            let upload = || {
                let cancel = CancellationToken::new();
                let id = Default::default();
                rscp_core::TransferEngine::upload_file(
                    &fs, &source, "/file", &options, id, None, cancel,
                )
            };
            assert!(Box::pin(upload()).await.is_err());
            assert_eq!(fs.stat("/file").await.unwrap().size, 0);
            assert_eq!(Box::pin(upload()).await.unwrap(), 7, "{refusal}");
            assert_eq!(*server.stored.lock().unwrap(), b"content");
        })
        .await;
    }
    std::fs::remove_file(&source).unwrap();
}

#[tokio::test]
async fn write_only_directory_takes_uploads() {
    use rscp_core::{OverwriteChoice, OverwritePolicy, TransferEngine, TransferHooks};
    let dir = std::env::temp_dir().join(format!("rscp-ftp-write-only-{}", std::process::id()));
    let source = dir.join("a.zip");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&source, "content").unwrap();
    in_time(async {
        const DENIED: &str = "550 Access is denied.";
        let server = Server {
            replies: &[
                ("MLST", DENIED),
                ("SIZE", DENIED),
                ("CWD /incoming/a.zip", "550 No such directory."),
                ("MLSD", "550 '/incoming' cannot be listed"),
                ("LIST", DENIED),
                ("MKD", DENIED),
                ("MFMT", DENIED),
            ],
            ..Default::default()
        };
        let (server, fs) = server.start().await;
        let fs: Arc<dyn RemoteFileSystem> = Arc::new(fs);
        let take_stored = || std::mem::take(&mut *server.stored.lock().unwrap());
        for (overwrite, uploads) in [
            (OverwritePolicy::Overwrite, true),
            (OverwritePolicy::Ask, true),
            (OverwritePolicy::Skip, false),
            (OverwritePolicy::NewerOnly, false),
            (OverwritePolicy::Resume, false),
            (OverwritePolicy::Rename, false),
        ] {
            let options = rscp_core::TransferOptions {
                overwrite,
                ..Default::default()
            };
            let asked = Arc::new(AtomicUsize::new(0));
            let questions = asked.clone();
            let hooks = TransferHooks {
                overwrite_prompt: Some(Arc::new(move |query| {
                    assert!(query.dest_unknown);
                    questions.fetch_add(1, Ordering::Relaxed);
                    Box::pin(std::future::ready(OverwriteChoice::Overwrite))
                })),
                ..Default::default()
            };
            let (id, cancel) = (Default::default(), CancellationToken::new());
            let upload = TransferEngine::upload_file_with_hooks(
                fs.as_ref(),
                &source,
                "/incoming/a.zip",
                &options,
                id,
                None,
                cancel,
                hooks,
            );
            let result = Box::pin(upload).await;
            if uploads {
                assert!(result.is_ok(), "{overwrite:?} {result:?}");
                assert_eq!(take_stored(), b"content", "{overwrite:?}");
            } else {
                let refused = matches!(result, Err(CoreError::PermissionDenied(_)));
                assert!(refused, "{overwrite:?} {result:?}");
            }
            let questions = usize::from(overwrite == OverwritePolicy::Ask);
            assert_eq!(asked.load(Ordering::Relaxed), questions, "{overwrite:?}");
        }
        assert_eq!(server.sent("STOR"), 2);

        // With its files, into the same directory.
        let (options, cancel) = (Default::default(), CancellationToken::new());
        let upload = TransferEngine::upload_dir_recursive(
            fs.clone(),
            &dir,
            "/incoming",
            &options,
            None,
            cancel,
        );
        Box::pin(upload).await.unwrap();
        assert_eq!(take_stored(), b"content");
        assert_eq!(server.sent("STOR /incoming/a.zip"), 3);
    })
    .await;
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn servers_are_told_apart() {
    in_time(async {
        let (_first, one) = Server::default().start().await;
        let (_second, other) = Server::default().start().await;
        assert!(!one.server_identity().is_empty());
        assert_ne!(one.server_identity(), other.server_identity());
    })
    .await;
}

#[tokio::test]
async fn sessions_of_one_site_do_not_wait_for_each_other() {
    in_time(async {
        let (server, config) = Server::default().listen().await;
        let connect = || FtpFileSystem::connect_within(&config, LIMIT);
        let (panel, queue) = futures::try_join!(connect(), connect()).unwrap();

        let mut reader = queue.open_read("/file", 0).await.unwrap();
        reader.read_exact(&mut [0; 10]).await.unwrap();
        assert_eq!(panel.list_dir("/").await.unwrap().len(), 1);
        assert_eq!(panel.cd("/dir").await.unwrap(), "/dir");
        assert_eq!(queue.pwd().await.unwrap(), "/");
        panel.close().await.unwrap();
        // The transfer goes on, also without the other session.
        reader.read_exact(&mut vec![0; LARGE]).await.unwrap();
        assert_eq!(server.sessions.load(Ordering::Relaxed), 2);
    })
    .await;
}

#[tokio::test]
async fn unconfirmed_end_of_a_transfer_closes_the_connection() {
    in_time(async {
        let server = Server {
            abor: "",
            ..Default::default()
        };
        let (server, fs) = server.start().await;
        drop(fs.open_read("/file", 0).await.unwrap());
        assert_lost(&server, &fs).await;
    })
    .await;
}

#[tokio::test]
async fn silence_during_a_download_is_an_error() {
    for download in [Download::Stall(1000), Download::Unconfirmed(1000)] {
        in_time(async {
            let server = Server {
                download,
                ..Default::default()
            };
            let (server, fs) = server.start().await;
            let mut reader = fs.open_read("/file", 0).await.unwrap();
            let mut content = Vec::new();
            let error = reader.read_to_end(&mut content).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::TimedOut, "{error}");
            assert_eq!(content.len(), 1000);
            assert_lost(&server, &fs).await;
        })
        .await;
    }
}

#[tokio::test]
async fn silence_during_an_upload_is_an_error() {
    in_time(async {
        let server = Server {
            upload: Upload::Stall(1000),
            ..Default::default()
        };
        let (server, fs) = server.start().await;
        let mut writer = fs.open_write("/file", 0, true).await.unwrap();
        let error = loop {
            if let Err(error) = writer.write_all(&[7; 65536]).await {
                break error;
            }
        };
        assert_eq!(error.kind(), ErrorKind::TimedOut, "{error}");
        assert_lost(&server, &fs).await;
    })
    .await;

    // Without the reply nobody knows whether the server has stored the file.
    in_time(async {
        let server = Server {
            upload: Upload::Unconfirmed,
            ..Default::default()
        };
        let (server, fs) = server.start().await;
        let mut writer = fs.open_write("/file", 0, true).await.unwrap();
        writer.write_all(&[7; 1000]).await.unwrap();
        let error = writer.shutdown().await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut, "{error}");
        assert_lost(&server, &fs).await;
    })
    .await;
}

#[tokio::test]
async fn silence_after_a_command_ends_the_session() {
    async fn run(command: &'static str) {
        let server = Server {
            silent: command,
            ..Default::default()
        };
        let (server, fs) = server.start().await;
        let result = match command {
            "MLST" => fs.stat("/a").await.map(drop),
            "DELE" => fs.remove_file("/a").await,
            "RMD" => fs.remove_dir("/a", false).await,
            "MKD" => fs.mkdir("/a").await,
            "RNFR" | "RNTO" => fs.rename("/a", "/b", false).await,
            "SITE" => fs.chmod("/a", 0o644).await,
            "MFMT" => fs.set_modified("/a", UNIX_EPOCH).await,
            "PASV" | "MLSD" => fs.list_dir("/").await.map(drop),
            "RETR" => fs.open_read("/a", 0).await.map(drop),
            "REST" => fs.open_read("/a", 5).await.map(drop),
            "STOR" => fs.open_write("/a", 0, true).await.map(drop),
            _ => unreachable!(),
        };
        assert!(is_lost(&result), "{command}: {result:?}");
        assert_eq!(server.sent(command), 1);
        assert_lost(&server, &fs).await;
    }
    let commands = [
        "MLST", "DELE", "RMD", "MKD", "RNFR", "RNTO", "SITE", "MFMT", "PASV", "MLSD", "RETR",
        "REST", "STOR",
    ];
    in_time(join_all(commands.map(run))).await;
}

#[tokio::test]
async fn silence_while_connecting_is_an_error() {
    async fn run(command: &'static str) {
        let server = Server {
            silent: command,
            ..Default::default()
        };
        let (server, mut config) = server.listen().await;
        config.ftp_post_login_cmds = vec!["OPTS UTF8 ON".into()];
        let result = FtpFileSystem::connect_within(&config, LIMIT).await.map(drop);
        assert!(is_lost(&result), "{command}: {result:?}");
        server.closed.notified().await;
    }
    let commands = ["220", "USER", "PASS", "TYPE", "FEAT", "OPTS", "PWD"];
    in_time(join_all(commands.map(run))).await;
}

#[tokio::test]
async fn multiline_reply_to_a_command_of_the_user_is_read_completely() {
    in_time(async {
        let server = Server {
            replies: &[("STAT", "211-Status\r\n fine\r\n211 End")],
            ..Default::default()
        };
        let (server, mut config) = server.listen().await;
        config.ftp_post_login_cmds = vec!["STAT".into()];
        let fs = FtpFileSystem::connect_within(&config, LIMIT).await.unwrap();
        assert_in_step(&server, &fs).await;
    })
    .await;
}

#[tokio::test]
async fn pauses_of_the_local_side_do_not_count() {
    let content: Vec<u8> = (0..600_000u32).map(|i| i as u8).collect();
    in_time(async {
        let server = Server {
            download: Download::Send(content.clone()),
            ..Default::default()
        };
        let (server, fs) = server.start().await;

        let mut reader = fs.open_read("/file", 0).await.unwrap();
        let mut read = vec![0; 10];
        reader.read_exact(&mut read).await.unwrap();
        tokio::time::sleep(LIMIT * 2).await;
        reader.read_to_end(&mut read).await.unwrap();
        assert!(read == content);
        drop(reader);

        let mut writer = fs.open_write("/file", 0, true).await.unwrap();
        writer.write_all(&content[..10]).await.unwrap();
        tokio::time::sleep(LIMIT * 2).await;
        writer.write_all(&content[10..]).await.unwrap();
        writer.shutdown().await.unwrap();
        assert!(*server.stored.lock().unwrap() == content);
        assert_in_step(&server, &fs).await;
    })
    .await;
}

#[tokio::test]
async fn refused_upload_tells_the_reason() {
    for (reply, kind) in [
        ("552 Exceeded storage allocation.", ErrorKind::QuotaExceeded),
        ("452 Insufficient storage.", ErrorKind::StorageFull),
        ("451 Write error: No space left on device", ErrorKind::StorageFull),
        ("552 Transfer aborted. File too large", ErrorKind::Other),
        ("550 Permission denied.", ErrorKind::PermissionDenied),
        ("451 Local error in processing.", ErrorKind::Other),
        ("426 Failure reading network stream.", ErrorKind::ConnectionAborted),
    ] {
        in_time(async {
            let server = Server {
                upload: Upload::Refuse(1000, reply),
                ..Default::default()
            };
            let (server, fs) = server.start().await;
            // In the middle of the file, and after its last byte.
            for middle in [true, false] {
                let mut writer = fs.open_write("/file", 0, true).await.unwrap();
                writer.write_all(&[7; 1000]).await.unwrap();
                let error = loop {
                    let result = if middle {
                        writer.write_all(&[7; 65536]).await
                    } else {
                        writer.shutdown().await
                    };
                    match result {
                        Ok(()) => assert!(middle, "{reply}"),
                        Err(error) => break error,
                    }
                };
                assert_eq!(error.kind(), kind, "{error}");
                assert!(error.to_string().contains(&reply[4..]), "{error}");
                let error = CoreError::from_remote_stream(error);
                let expected = match (&error, kind) {
                    (CoreError::ConnectionLost(_), ErrorKind::ConnectionAborted)
                    | (CoreError::PermissionDenied(_), ErrorKind::PermissionDenied)
                    | (CoreError::Protocol(_), ErrorKind::Other) => true,
                    (CoreError::Io(e), kind) => e.kind() == kind,
                    _ => false,
                };
                assert!(expected, "{error:?}");
                drop(writer);
                assert_in_step(&server, &fs).await;
            }
        })
        .await;
    }
}

#[tokio::test]
async fn incomplete_listing_is_an_error() {
    in_time(async {
        let server = Server {
            listing_end: "",
            ..Default::default()
        };
        let (server, fs) = server.start().await;
        let listed = fs.list_dir("/").await;
        assert!(is_lost(&listed), "{listed:?}");
        assert_lost(&server, &fs).await;
    })
    .await;

    in_time(async {
        let server = Server {
            listing_end: "451 Read error.",
            ..Default::default()
        };
        let (server, fs) = server.start().await;
        let error = fs.list_dir("/").await.unwrap_err();
        assert!(matches!(&error, CoreError::Protocol(_)), "{error}");
        assert_in_step(&server, &fs).await;
    })
    .await;
}

#[tokio::test]
async fn closing_does_not_wait_for_long() {
    in_time(async {
        let (_server, fs) = Server::default().start().await;
        let reader = fs.open_read("/file", 0).await.unwrap();
        // A paused transfer holds the connection.
        fs.close().await.unwrap();
        drop(reader);

        let silent = Server {
            silent: "QUIT",
            ..Default::default()
        };
        let (server, config) = silent.listen().await;
        let limit = Duration::from_secs(600);
        let fs = FtpFileSystem::connect_within(&config, limit).await.unwrap();
        fs.close().await.unwrap();
        assert_lost(&server, &fs).await;
    })
    .await;
}

#[tokio::test]
async fn upload_that_nobody_waits_for_does_not_start() {
    in_time(async {
        let (server, fs) = Server::default().start().await;
        let reader = fs.open_read("/file", 0).await.unwrap();
        let waiting = fs.open_write("/precious", 0, true);
        let waiting = tokio::time::timeout(LIMIT / 4, waiting).await;
        assert!(waiting.is_err());
        drop(reader);
        assert_in_step(&server, &fs).await;
        assert_eq!(server.sent("STOR"), 0);
    })
    .await;
}

#[tokio::test]
async fn upload_goes_on_after_its_last_byte() {
    in_time(async {
        let server = Server {
            upload: Upload::Store {
                confirm_after: LIMIT / 4,
            },
            ..Default::default()
        };
        let (server, fs) = server.start().await;
        let mut writer = fs.open_write("/file", 0, true).await.unwrap();
        writer.write_all(&[7; 200_000]).await.unwrap();
        let ending = tokio::time::timeout(LIMIT / 20, writer.shutdown()).await;
        assert!(ending.is_err());
        drop(writer);
        assert_in_step(&server, &fs).await;
        assert_eq!(server.stored.lock().unwrap().len(), 200_000);
        assert_eq!(server.sent("ABOR"), 0);
    })
    .await;
}

#[test]
fn large_uploads_get_more_time_for_the_confirmation() {
    let limit = Duration::from_secs(30);
    assert_eq!(confirmation_limit(limit, 1000), limit);
    let large = confirmation_limit(limit, 5 << 30);
    assert!(large > limit * 10, "{large:?}");
    assert!(confirmation_limit(limit, u64::MAX) < Duration::from_secs(3600));
    assert_eq!(confirmation_limit(Duration::MAX, 5 << 30), Duration::MAX);
}

#[tokio::test]
async fn data_encryption_is_requested_but_not_required() {
    in_time(async {
        let refusing = Server {
            replies: &[("PROT", "502 Command not implemented.")],
            ..Default::default()
        };
        let (server, fs) = refusing.start().await;
        fs.stream.lock().await.protect_data().await.unwrap();
        assert_eq!((server.sent("PBSZ 0"), server.sent("PROT P")), (1, 1));
        assert_in_step(&server, &fs).await;

        let silent = Server {
            silent: "PROT",
            ..Default::default()
        };
        let (server, fs) = silent.start().await;
        assert!(fs.stream.lock().await.protect_data().await.is_err());
        assert_lost(&server, &fs).await;
    })
    .await;
}

#[test]
fn size_limit_of_a_file_is_told_from_a_full_account() {
    for (reply, kind) in [
        ("552 Transfer aborted. File too large", ErrorKind::Other),
        ("552 File size exceeds the limit of 10 MB.", ErrorKind::Other),
        ("552 MaxStoreFileSize reached.", ErrorKind::Other),
        ("552 Requested file action aborted.", ErrorKind::QuotaExceeded),
        ("552 This exceeds the storage allocation.", ErrorKind::QuotaExceeded),
        ("552 File too large: not enough disk space.", ErrorKind::QuotaExceeded),
        ("552 File size exceeds your quota.", ErrorKind::QuotaExceeded),
    ] {
        let reply = Response::new(Status::ExceededStorage, reply.as_bytes().to_vec());
        assert_eq!(refusal_kind(&reply), kind, "{reply}");
    }
}

/// Whether a `ClientHello` offers TLS 1.3.
#[cfg(windows)]
fn offers_tls_1_3(hello: &[u8]) -> bool {
    /// Takes a value off that comes after its length.
    fn take<'a>(rest: &mut &'a [u8], length_size: usize) -> &'a [u8] {
        let (length, tail) = rest.split_at(length_size);
        let length = length.iter().fold(0, |sum, byte| (sum << 8) | usize::from(*byte));
        let (value, tail) = tail.split_at(length);
        *rest = tail;
        value
    }
    // After the headers of record and message, the version and the random number.
    let mut rest = &hello[5 + 4 + 2 + 32..];
    for length_size in [1, 2, 1] {
        take(&mut rest, length_size);
    }
    let mut extensions = take(&mut rest, 2);
    while let [kind_high, kind_low, tail @ ..] = extensions {
        extensions = tail;
        let value = take(&mut extensions, 2);
        if [*kind_high, *kind_low] == [0, 43] {
            return value[1..].chunks(2).any(|version| version == [3, 4]);
        }
    }
    false
}

#[cfg(windows)]
#[tokio::test]
async fn tls_1_3_is_offered_only_to_servers_that_refuse_1_2() {
    // Gives `answer` to every `ClientHello` and closes the connection.
    async fn run(answer: &'static [u8]) -> (CoreError, Vec<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = SessionConfig {
            protocol: Protocol::FtpsImplicit,
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            auth: AuthMethod::Anonymous,
            accept_invalid_certs: true,
            ..Default::default()
        };
        let hellos = Arc::new(std::sync::Mutex::new(Vec::new()));
        let received = hellos.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut hello = vec![0; 5];
                socket.read_exact(&mut hello).await.unwrap();
                let length = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
                hello.resize(5 + length, 0);
                socket.read_exact(&mut hello[5..]).await.unwrap();
                received.lock().unwrap().push(hello);
                socket.write_all(answer).await.unwrap();
                socket.shutdown().await.unwrap();
                let _ = socket.read_to_end(&mut Vec::new()).await;
            }
        });
        let error = FtpFileSystem::connect(&config).await.err().unwrap();
        let hellos = hellos.lock().unwrap().clone();
        (error, hellos)
    }
    in_time(async {
        // protocol_version, handshake_failure and insufficient_security
        let refusals: [&[u8]; 3] =
            [&[21, 3, 3, 0, 2, 2, 70], &[21, 3, 3, 0, 2, 2, 40], &[21, 3, 3, 0, 2, 2, 71]];
        for answer in refusals {
            let (error, hellos) = run(answer).await;
            assert_eq!(hellos.len(), 2, "{answer:?}: {error}");
            assert!(!offers_tls_1_3(&hellos[0]));
            assert!(matches!(error, CoreError::Protocol(_)), "{error:?}");
            assert!(error.to_string().contains("accepts none of the TLS versions"), "{error}");
        }

        // unknown_ca, internal_error and no TLS at all: another version does not help.
        let others: [&[u8]; 3] =
            [&[21, 3, 3, 0, 2, 2, 48], &[21, 3, 3, 0, 2, 2, 80], b"220 ready\r\n"];
        for answer in others {
            let (error, hellos) = run(answer).await;
            assert_eq!(hellos.len(), 1, "{answer:?}: {error}");
            assert!(matches!(error, CoreError::Protocol(_)), "{error:?}");
            assert!(!error.to_string().contains("TLS versions"), "{error}");
        }
        let (error, hellos) = run(b"").await;
        assert_eq!(hellos.len(), 1, "{error}");
        assert!(matches!(error, CoreError::ConnectionLost(_)), "{error:?}");
    })
    .await;
}

#[tokio::test]
async fn tls_handshake_has_a_time_limit() {
    in_time(async {
        // It accepts the connection and never answers. The other server of these tests would take the
        // handshake for lines of text, and hang up.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_, mut config) = Server::default().listen().await;
        config.port = listener.local_addr().unwrap().port();
        config.protocol = Protocol::FtpsImplicit;
        let result = FtpFileSystem::connect_within(&config, LIMIT).await.map(drop);
        assert!(is_lost(&result), "{result:?}");
    })
    .await;
}
