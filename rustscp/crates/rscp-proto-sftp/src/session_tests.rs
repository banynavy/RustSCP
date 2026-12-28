//! The file systems against an SSH server on this computer that is slow, silent or refuses, over a
//! network that can stop.

use crate::ssh::{connect_ssh_with_known_keys, KnownKeyTypes};
use crate::{ScpFileSystem, SftpFileSystem};
use rscp_core::reconnect::FsFactory;
use rscp_core::{
    encode_name, AuthMethod, CommandChunk, CoreError, HostKeyDecision, HostKeyInfo,
    HostKeyVerifier, Protocol, ReconnectingFileSystem, RemoteFileSystem, SessionConfig,
};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{decode_secret_key, HashAlg, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, ChannelMsg, Sig};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use russh_sftp::server::StatusReply;
use std::collections::HashMap;
use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Notify};
use tokio_util::sync::CancellationToken;

/// Keys made for these tests only.
const RSA_KEY: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn
NhAAAAAwEAAQAAAQEAoCB2sXKJSGA+YB9eT0KYE3I/Oox7aeXmEqkryp5kOZoMk6AOdiYS
rvirDufCbP06yN6zUjD7uJ+cjrtTLhW4ubNa1qF8PMt//LyjlB2ko95psdl4klQdVgdcAJ
8qqbjGxp685WitDz2HTrcF939yU49NxAVGM062Bzn7x883/7nsTf1GGZqzRWjJ79Wie8Fm
/0xEdkNrNc2XnZH87dFih8RF7hNhFhplJPNQEREbEUPmkiCKg3MlBKgaw7tVpmuXlDR5WH
ulLCg0AsdKo3y03QkZzX5t1hJim7JAk8zmfoO19s2rDkAGNaGnQklM0U+OLwmVTBjR/94L
sO8X2wV1GwAAA8CRmltqkZpbagAAAAdzc2gtcnNhAAABAQCgIHaxcolIYD5gH15PQpgTcj
86jHtp5eYSqSvKnmQ5mgyToA52JhKu+KsO58Js/TrI3rNSMPu4n5yOu1MuFbi5s1rWoXw8
y3/8vKOUHaSj3mmx2XiSVB1WB1wAnyqpuMbGnrzlaK0PPYdOtwX3f3JTj03EBUYzTrYHOf
vHzzf/uexN/UYZmrNFaMnv1aJ7wWb/TER2Q2s1zZedkfzt0WKHxEXuE2EWGmUk81ARERsR
Q+aSIIqDcyUEqBrDu1Wma5eUNHlYe6UsKDQCx0qjfLTdCRnNfm3WEmKbskCTzOZ+g7X2za
sOQAY1oadCSUzRT44vCZVMGNH/3guw7xfbBXUbAAAAAwEAAQAAAQAaXA29+1lfGTzbbP6E
9LT9Kob/F+YvEiH0O3YShk2Ab/wXBzeqOm1D8XqTWxKWB3+4VnTVmGuvwlKu6mZwhTHiHA
TdpTrC9UsN623QMasLMM9ccCzZhdBIe7CpB4qp4tmSE8qLx1YJ1rqh+h4Y1pmW6NXH6Yhb
ZN8xRFnO1C1nQszaxCiUytqxcVlC0HIu/qRsqXfUV4m4FGu/UpFsgY0KOxCkH3rftjwcr1
n7a368o0Cv7WSt+nC2gmsQOmlc3EJCtdrYnRISiu1FqwXL95578RK/QHkBw5ezvQcSk4gS
EokYhbebjO1kXEezm8X86eb2ZmXoMY7tOxTXrJbLOTHpAAAAgFXog66Kl5kCwCaxAvO5bU
3mtdjumZYS4h0B3JibDjX7ChGvAfzXgzk1GDiTVr46aIK1Z1+UB9X+4aQmeURgS0j2E20Y
HIe52woTX3TrorDHmKwiJe4pdv25q6nxcXxJhXlusERF9wt05bIiOsHeso/M7Vyem3jsbb
gOABqiEpM4AAAAgQDMF3hGXTPGc2V9bYVGVyvMG3+DdWoo0wV7gxuIXHWHY6P3BX60vVui
FYnnWsFksOxdfIF2iAn7T6/kawSqN89+J+q0L3o1dptjqabNN1/MjhBEFcvoTUVFBtEFiO
e3TKHUyd3BATKZUyAw94LEvYBF0OaHz+XnpltdyUDOupiiKQAAAIEAyNpqS66CoQXiKBHA
KLY2lZRGVFpVcYVKyhEI6qQzQTFXO2MRG6ebFvGrGUXiUXEndvmYd41II7dvLP5s5+860c
w+0WGf+iEjISGVDzCLGBXX2Nqb/B1CWW4W39yM03fSKsH4rdUWOuqnDBuLKM0WjjsCbg9U
ySJUHAZsXglNLaMAAAAJdGVzdCBvbmx5AQI=
-----END OPENSSH PRIVATE KEY-----
";
const ECDSA_KEY: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQRDh2W+4ycatHlvyjGKUyU6cUb5Jw7Z
PEjXzvAeoEa+IyWuQtsen+KX03+ZTGKnUI+yBHk8iz6+bpqdlCAAzD+WAAAAqKfFiIanxY
iGAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEOHZb7jJxq0eW/K
MYpTJTpxRvknDtk8SNfO8B6gRr4jJa5C2x6f4pfTf5lMYqdQj7IEeTyLPr5ump2UIADMP5
YAAAAgMzx9jT5FHYGWZzU4/x2zOmfXuj0r5uv6lkI2GN7dC6gAAAAJdGVzdCBvbmx5AQID
BAUGBw==
-----END OPENSSH PRIVATE KEY-----
";

/// Data in one answer to a read request.
const PART: usize = 8 * 1024;

/// A name in GBK, which is not valid UTF-8.
const GBK_NAME: &[u8] = b"\xCE\xE4\xC1\xD6.txt";

/// What the SFTP file system runs to see whether there is a shell.
const PROBE: &str = "echo RustSCP''-shell";

/// An SFTP server that is started for every command, which nobody looks at.
#[derive(Clone, Copy, PartialEq)]
enum Forced {
    /// Ends with its input, like `internal-sftp`.
    Sftp,
    /// Does not even react to that.
    Deaf,
}

#[derive(Default)]
struct World {
    forced: Option<Forced>,
    /// Time that the server needs for every SFTP read or write.
    delay: Duration,
    /// Length of the files.
    length: usize,
    /// Free space on the disk of the server.
    space: usize,
    /// SFTP requests are not answered any more.
    silent: AtomicBool,
    /// Bytes received by SFTP or a command.
    received: AtomicUsize,
    commands: Mutex<Vec<String>>,
    /// SFTP requests with their paths, commands and the input of a configured shell, byte by byte.
    seen: Mutex<Vec<Vec<u8>>>,
    /// SFTP requests that change something other than the content of files.
    changes: Mutex<Vec<String>>,
    /// Bytes sent by the command `flood`.
    printed: AtomicUsize,
    /// `steps` was told to end.
    terminated: AtomicBool,
    /// Lets the command `stuck` read its input, and `steps` go on.
    release: Notify,
    closed: Notify,
}

impl World {
    async fn work(&self) {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
    }

    fn see(&self, parts: &[&[u8]]) {
        self.seen.lock().unwrap().push(parts.join(&b' '));
    }

    /// Whether something was received whose text is `parts`, one after the other.
    fn has_seen(&self, parts: &[&[u8]]) -> bool {
        self.seen.lock().unwrap().contains(&parts.concat())
    }
}

fn content(offset: usize, length: usize) -> Vec<u8> {
    (offset..offset + length).map(|i| (i % 251) as u8).collect()
}

struct Files(Arc<World>, Option<String>);

/// What is in the directories of the server.
fn tree(dir: &str) -> Vec<File> {
    if dir == "/gbk" {
        let attrs = FileAttributes {
            permissions: Some(0o120777),
            ..FileAttributes::empty()
        };
        return vec![File::new(GBK_NAME, attrs)];
    }
    let entries: &[(&str, u32)] = match dir {
        "/tree" => &[
            ("run.sh", 0o100755),
            ("key", 0o100600),
            ("current", 0o120777),
            ("broken", 0o120777),
            ("pipe", 0o010644),
            ("sub", 0o042750),
        ],
        "/tree/sub" => &[("a", 0o104755)],
        _ => &[],
    };
    let file = |(name, mode): &(&str, u32)| {
        let attrs = FileAttributes {
            size: Some(1),
            permissions: Some(*mode),
            mtime: Some(1_000),
            ..FileAttributes::empty()
        };
        File::new(*name, attrs)
    };
    entries.iter().map(file).collect()
}

impl Files {
    fn note(&self, change: String) {
        self.0.changes.lock().unwrap().push(change);
    }

    async fn answer(&self, id: u32) -> Result<Status, StatusReply> {
        if self.0.silent.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }
}

impl russh_sftp::server::Handler for Files {
    type Error = StatusReply;

    fn unimplemented(&self) -> StatusReply {
        StatusCode::OpUnsupported.into()
    }

    async fn init(&mut self, _: u32, _: HashMap<String, String>) -> Result<Version, StatusReply> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, StatusReply> {
        self.answer(id).await?;
        let path = if path == "." { "/home/user".into() } else { path };
        let files = vec![File::dummy(path)];
        Ok(Name { id, files })
    }

    /// Knows no file, so that every name is free.
    async fn lstat(&mut self, _id: u32, path: SftpString) -> Result<Attrs, StatusReply> {
        self.0.see(&[b"lstat", path.as_bytes()]);
        Err(StatusCode::NoSuchFile.into())
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, StatusReply> {
        self.0.see(&[b"stat", path.as_bytes()]);
        self.answer(id).await?;
        let is_dir = path == "/tree" || path.as_bytes() == [b"/", GBK_NAME].concat();
        let mode = if is_dir { 0o040755 } else { 0o100644 };
        let attrs = FileAttributes {
            size: Some(self.0.length as u64),
            permissions: Some(mode),
            ..FileAttributes::empty()
        };
        Ok(Attrs { id, attrs })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, StatusReply> {
        self.0.see(&[b"setstat", path.as_bytes()]);
        if let Some(mode) = attrs.permissions {
            self.note(format!("chmod {:o} {path}", mode & 0o7777));
        }
        if let Some(time) = attrs.mtime {
            self.note(format!("touch {time} {path}"));
        }
        self.answer(id).await
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, StatusReply> {
        self.0.see(&[b"mkdir", path.as_bytes()]);
        self.note(format!("mkdir {path}"));
        self.answer(id).await
    }

    async fn remove(&mut self, id: u32, path: SftpString) -> Result<Status, StatusReply> {
        self.0.see(&[b"remove", path.as_bytes()]);
        self.answer(id).await
    }

    async fn rename(
        &mut self,
        id: u32,
        from: SftpString,
        to: SftpString,
    ) -> Result<Status, StatusReply> {
        self.0.see(&[b"rename", from.as_bytes(), to.as_bytes()]);
        self.answer(id).await
    }

    async fn readlink(&mut self, id: u32, path: SftpString) -> Result<Name, StatusReply> {
        self.0.see(&[b"readlink", path.as_bytes()]);
        if path.to_string().ends_with("broken") {
            return Err(StatusCode::PermissionDenied.into());
        }
        let is_gbk = path.as_bytes().ends_with(GBK_NAME);
        let target: &[u8] = if is_gbk { GBK_NAME } else { b"releases/12" };
        let files = vec![File::dummy(target)];
        Ok(Name { id, files })
    }

    async fn symlink(
        &mut self,
        id: u32,
        linkpath: SftpString,
        targetpath: SftpString,
    ) -> Result<Status, StatusReply> {
        self.0.see(&[b"symlink", linkpath.as_bytes(), targetpath.as_bytes()]);
        self.note(format!("symlink {linkpath} {targetpath}"));
        self.answer(id).await
    }

    async fn readdir(&mut self, id: u32, _handle: SftpHandle) -> Result<Name, StatusReply> {
        self.answer(id).await?;
        let files = self.1.take().map(|dir| tree(&dir)).unwrap_or_default();
        if files.is_empty() {
            return Err(StatusCode::Eof.into());
        }
        Ok(Name { id, files })
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, StatusReply> {
        self.answer(id).await?;
        self.1 = Some(path.to_string());
        let handle = SftpHandle::from("directory".to_string());
        Ok(Handle { id, handle })
    }

    async fn open(
        &mut self,
        id: u32,
        path: SftpString,
        flags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, StatusReply> {
        let request: &[u8] = if flags.contains(OpenFlags::WRITE) { b"create" } else { b"open" };
        self.0.see(&[request, path.as_bytes()]);
        self.answer(id).await?;
        let handle = SftpHandle::from("file".to_string());
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, StatusReply> {
        self.answer(id).await?;
        self.0.work().await;
        let offset = offset as usize;
        if offset >= self.0.length {
            return Err(StatusCode::Eof.into());
        }
        let length = (len as usize).min(PART).min(self.0.length - offset);
        let data = content(offset, length);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, StatusReply> {
        self.answer(id).await?;
        self.0.work().await;
        assert_eq!(data, content(offset as usize, data.len()));
        if self.0.received.fetch_add(data.len(), Ordering::SeqCst) + data.len() > self.0.space {
            return Err(StatusCode::Failure.with_message("No space left on device"));
        }
        self.answer(id).await
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, StatusReply> {
        self.answer(id).await
    }
}

/// What the server does for a command.
async fn run_command(world: Arc<World>, command: String, mut channel: Channel<Msg>) {
    let finish = async |channel: &Channel<Msg>, stderr: &str, code: u32| {
        if !stderr.is_empty() {
            let _ = channel.extended_data(1, stderr.as_bytes()).await;
        }
        let _ = channel.exit_status(code).await;
        let _ = channel.eof().await;
        let _ = channel.close().await;
    };
    if let Some(forced) = world.forced {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Eof if forced == Forced::Sftp => {
                    return finish(&channel, "", 0).await;
                }
                ChannelMsg::Close => return,
                _ => {}
            }
        }
        return;
    }
    let is = |name: &str| command.contains(name);

    if is(PROBE) {
        let _ = channel.data(&b"Welcome!\nRustSCP-shell\n"[..]).await;
        finish(&channel, "", 0).await;
    } else if is("ls -la") {
        let line = b"-rw-r--r-- 1 a b 5 2025-12-25 09:05:30.000000000 +0700 ";
        let _ = channel.data(&[line, GBK_NAME, b"\n"].concat()[..]).await;
        finish(&channel, "", 0).await;
    } else if is("readlink") {
        let _ = channel.data(&[GBK_NAME, b"\n"].concat()[..]).await;
        finish(&channel, "", 0).await;
    } else if is("own-shell") {
        let mut input = Vec::new();
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => input.extend_from_slice(&data),
                ChannelMsg::Eof => break,
                _ => {}
            }
        }
        world.see(&[&input]);
        let _ = channel.data(&b"RustSCP: this is begin-of-output\n"[..]).await;
        finish(&channel, "", 0).await;
    } else if is("no-cp") {
        finish(&channel, "sh: cp: not found\n", 127).await;
    } else if is("barred") {
        finish(&channel, "sh: cp: Permission denied\n", 126).await;
    } else if is("refused") {
        // Never reads its input, as `cat` that was not started.
        finish(&channel, "sh: /refused: Permission denied\n", 1).await;
        world.closed.notified().await;
    } else if is("full") {
        while world.received.load(Ordering::SeqCst) < world.space {
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) => {
                    world.received.fetch_add(data.len(), Ordering::SeqCst);
                }
                None | Some(ChannelMsg::Eof | ChannelMsg::Close) => return,
                // The request to run the command comes here as well.
                Some(_) => {}
            }
        }
        finish(&channel, "cat: write error: No space left on device\n", 1).await;
        world.closed.notified().await;
    } else if is("stuck") {
        world.release.notified().await;
        while !matches!(channel.wait().await, Some(ChannelMsg::Close) | None) {}
        world.closed.notify_one();
    } else if is("steps") {
        // The first letter with an accent is cut.
        let text = "một bước".as_bytes();
        let _ = channel.data(&text[..2]).await;
        let _ = channel.extended_data(1, &b"warning"[..]).await;
        let _ = channel.data(&text[2..]).await;
        loop {
            tokio::select! {
                () = world.release.notified() => break,
                msg = channel.wait() => match msg {
                    Some(ChannelMsg::Signal { signal: Sig::TERM }) => {
                        world.terminated.store(true, Ordering::SeqCst);
                    }
                    None | Some(ChannelMsg::Close) => {
                        world.closed.notify_one();
                        return;
                    }
                    Some(_) => {}
                },
            }
        }
        let _ = channel.data(&b"end"[..]).await;
        finish(&channel, "late", 3).await;
    } else if is("flood") {
        let part = [b'x'; 32 * 1024];
        while channel.data(&part[..]).await.is_ok() {
            world.printed.fetch_add(part.len(), Ordering::SeqCst);
        }
    } else if is("cat > ") {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    world.received.fetch_add(data.len(), Ordering::SeqCst);
                }
                ChannelMsg::Eof => break,
                _ => {}
            }
        }
        finish(&channel, "", 0).await;
    } else if is("cat -- ") {
        for offset in (0..world.length).step_by(PART) {
            let data = content(offset, PART.min(world.length - offset));
            if channel.data(&data[..]).await.is_err() {
                return;
            }
            world.work().await;
        }
        if is("broken") {
            finish(&channel, "cat: read error: Input/output error\n", 1).await;
        } else if is("vanishing") {
            let _ = channel.close().await;
        } else if is("unclosed") {
            let _ = channel.exit_status(0).await;
            let _ = channel.eof().await;
            world.closed.notified().await;
        } else {
            finish(&channel, "", 0).await;
        }
    } else if is("quiet") {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let _ = channel.data(&b"done"[..]).await;
        finish(&channel, "", 0).await;
    } else if is("hang") {
        std::future::pending::<()>().await;
    } else {
        finish(&channel, "", 0).await;
    }
}

#[derive(Clone)]
struct TestServer(Arc<World>);

impl russh::server::Server for TestServer {
    type Handler = TestSession;

    fn new_client(&mut self, _: Option<SocketAddr>) -> TestSession {
        TestSession {
            world: self.0.clone(),
            channels: HashMap::new(),
        }
    }
}

struct TestSession {
    world: Arc<World>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl russh::server::Handler for TestSession {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        _: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = self.channels.remove(&id).unwrap();
        session.channel_success(id)?;
        russh_sftp::server::run(channel.into_stream(), Files(self.world.clone(), None)).await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = self.channels.remove(&id).unwrap();
        let command = String::from_utf8_lossy(data).into_owned();
        self.world.commands.lock().unwrap().push(command.clone());
        self.world.see(&[data]);
        session.channel_success(id)?;
        tokio::spawn(run_command(self.world.clone(), command, channel));
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Network {
    Works,
    /// Nothing gets through and nobody is told.
    Frozen,
    Cut,
}

async fn forward(
    mut from: OwnedReadHalf,
    mut to: OwnedWriteHalf,
    mut network: watch::Receiver<Network>,
) {
    let mut buf = vec![0; 16 * 1024];
    loop {
        let read = tokio::select! {
            read = from.read(&mut buf) => read,
            _ = network.wait_for(|n| *n == Network::Cut) => return,
        };
        let Ok(length @ 1..) = read else {
            return;
        };
        if network.wait_for(|n| *n != Network::Frozen).await.is_err()
            || *network.borrow() == Network::Cut
            || to.write_all(&buf[..length]).await.is_err()
        {
            return;
        }
    }
}

struct Setup {
    world: Arc<World>,
    network: watch::Sender<Network>,
    port: u16,
}

impl Setup {
    async fn new(world: World) -> Self {
        Self::with_keys(world, vec![ed25519_key()]).await
    }

    async fn with_keys(world: World, keys: Vec<PrivateKey>) -> Self {
        let world = Arc::new(world);
        let mut config = russh::server::Config::default();
        config.keys = keys;
        config.auth_rejection_time = Duration::from_millis(1);
        // The server must not wait for a command that has stopped reading its input.
        config.channel_buffer_size = 10_000;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = listener.local_addr().unwrap().port();
        let mut server = TestServer(world.clone());
        tokio::spawn(async move {
            let _ = server.run_on_socket(Arc::new(config), &listener).await;
        });

        let entry = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = entry.local_addr().unwrap().port();
        let network = watch::Sender::new(Network::Works);
        let state = network.subscribe();
        tokio::spawn(async move {
            while let Ok((client, _)) = entry.accept().await {
                let server = TcpStream::connect(("127.0.0.1", server_port)).await.unwrap();
                let (client_read, client_write) = client.into_split();
                let (server_read, server_write) = server.into_split();
                tokio::spawn(forward(client_read, server_write, state.clone()));
                tokio::spawn(forward(server_read, client_write, state.clone()));
            }
        });
        Self {
            world,
            network,
            port,
        }
    }

    fn config(&self, timeout_secs: u64) -> SessionConfig {
        SessionConfig {
            protocol: Protocol::Sftp,
            host: "127.0.0.1".into(),
            port: self.port,
            username: "user".into(),
            auth: AuthMethod::Password("password".into()),
            initial_remote_dir: Some("/".into()),
            // The replies to these must not count as answers.
            keepalive_secs: 1,
            timeout_secs,
            ..Default::default()
        }
    }

    async fn sftp(&self, timeout_secs: u64) -> SftpFileSystem {
        let config = self.config(timeout_secs);
        SftpFileSystem::connect(&config, Arc::new(Recorder::default())).await.unwrap()
    }

    async fn scp(&self, timeout_secs: u64) -> ScpFileSystem {
        let config = self.config(timeout_secs);
        ScpFileSystem::connect(&config, Arc::new(Recorder::default())).await.unwrap()
    }
}

/// Accepts any key and remembers it.
#[derive(Default)]
struct Recorder(Mutex<Vec<HostKeyInfo>>);

#[async_trait::async_trait]
impl HostKeyVerifier for Recorder {
    async fn verify(&self, info: &HostKeyInfo) -> HostKeyDecision {
        self.0.lock().unwrap().push(info.clone());
        HostKeyDecision::AcceptOnce
    }
}

fn ed25519_key() -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]))
}

fn fingerprint(key: &PrivateKey) -> String {
    key.public_key().fingerprint(HashAlg::Sha256).to_string()
}

async fn within<F: Future>(seconds: u64, operation: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(seconds), operation)
        .await
        .expect("still waiting")
}

async fn upload(fs: &dyn RemoteFileSystem, path: &str, length: usize) -> std::io::Result<()> {
    let mut writer = fs.open_write(path, 0, true).await.unwrap();
    writer.write_all(&content(0, length)).await?;
    writer.flush().await?;
    writer.shutdown().await
}

async fn download(fs: &dyn RemoteFileSystem, path: &str) -> (Vec<u8>, std::io::Result<usize>) {
    let mut data = Vec::new();
    let mut reader = fs.open_read(path, 0).await.unwrap();
    let result = reader.read_to_end(&mut data).await;
    (data, result)
}

/// Writes until that fails.
async fn first_error<W: AsyncWrite + Unpin>(writer: &mut W) -> std::io::Error {
    loop {
        if let Err(error) = writer.write_all(b"data").await {
            return error;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The last of 16 requests waits for its answer longer than the time limit.
#[tokio::test]
async fn slow_sftp_transfers_are_not_lost() {
    let setup = Setup::new(World {
        delay: Duration::from_millis(200),
        length: 20 * PART,
        space: usize::MAX,
        ..World::default()
    })
    .await;
    let (downloader, uploader) = (setup.sftp(2).await, setup.sftp(2).await);
    let length = 20 * 32_000;
    let start = Instant::now();
    let ((data, result), sent) =
        within(30, async { tokio::join!(download(&downloader, "/a"), upload(&uploader, "/b", length)) })
            .await;
    result.unwrap();
    sent.unwrap();
    assert!(start.elapsed() > Duration::from_secs(3));
    assert!(data == content(0, 20 * PART));
    assert_eq!(setup.world.received.load(Ordering::SeqCst), length);
}

#[tokio::test]
async fn silent_sftp_server_ends_everything_that_waits() {
    let setup = Setup::new(World {
        length: 1000 * PART,
        ..World::default()
    })
    .await;
    let fs = setup.sftp(2).await;
    let mut reader = fs.open_read("/a", 0).await.unwrap();
    let mut writer = fs.open_write("/b", 0, true).await.unwrap();
    reader.read_exact(&mut [0; PART]).await.unwrap();
    setup.world.silent.store(true, Ordering::SeqCst);

    let start = Instant::now();
    let reading = async {
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap_err()
    };
    let writing = async {
        let written = writer.write_all(&content(0, 4 * 1024 * 1024)).await;
        written.and(writer.shutdown().await).unwrap_err()
    };
    let (read, written, stat, listing, command) = within(10, async {
        tokio::join!(reading, writing, fs.stat("/c"), fs.list_dir("/"), fs.exec("hang"))
    })
    .await;
    assert!(start.elapsed() >= Duration::from_secs(2), "{:?}", start.elapsed());
    for error in [read, written] {
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        assert!(error.to_string().contains("not responded for 2 seconds"), "{error}");
        let error = CoreError::from_remote_stream(error);
        assert!(matches!(error, CoreError::ConnectionLost(_)), "{error:?}");
    }
    for error in [stat.unwrap_err(), listing.unwrap_err(), command.unwrap_err()] {
        assert!(matches!(error, CoreError::ConnectionLost(_)), "{error:?}");
    }

    // The session stays lost, and that is noticed at once.
    within(1, async {
        for error in [
            fs.stat("/c").await.unwrap_err(),
            fs.mkdir("/c").await.unwrap_err(),
            fs.rename("/c", "/d", true).await.unwrap_err(),
            fs.set_modified("/c", std::time::SystemTime::now()).await.unwrap_err(),
            fs.home_dir().await.unwrap_err(),
            fs.exec("echo").await.unwrap_err(),
            fs.open_read("/c", 0).await.err().unwrap(),
            fs.open_write("/c", 0, true).await.err().unwrap(),
        ] {
            assert!(matches!(error, CoreError::ConnectionLost(_)), "{error:?}");
        }
        fs.close().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn home_is_known_in_a_session_with_a_directory() {
    let setup = Setup::new(World::default()).await;
    let fs = setup.sftp(30).await;
    assert_eq!(fs.pwd().await.unwrap(), "/");
    assert_eq!(fs.home_dir().await.unwrap().as_deref(), Some("/home/user"));
    fs.cd("/tree").await.unwrap();
    assert_eq!(fs.home_dir().await.unwrap().as_deref(), Some("/home/user"));
}

#[tokio::test]
async fn paused_transfers_go_on() {
    let setup = Setup::new(World {
        length: 400 * PART,
        space: usize::MAX,
        ..World::default()
    })
    .await;
    let pause = Duration::from_secs(5);
    let (sftp, scp) = (setup.sftp(2).await, setup.scp(2).await);
    let paused = |fs: &'static str, connection: Arc<dyn RemoteFileSystem>| async move {
        let mut reader = connection.open_read("/a", 0).await.unwrap();
        let mut writer = connection.open_write("/b", 0, true).await.unwrap();
        let mut start = vec![0; PART];
        reader.read_exact(&mut start).await.unwrap();
        writer.write_all(&content(0, 300_000)).await.unwrap();
        tokio::time::sleep(pause).await;
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap_or_else(|e| panic!("{fs}: {e}"));
        writer.write_all(&content(300_000, 300_000)).await.unwrap();
        writer.shutdown().await.unwrap_or_else(|e| panic!("{fs}: {e}"));
        start.extend(rest);
        assert!(start == content(0, 400 * PART), "{fs}");
    };
    within(20, async {
        tokio::join!(paused("SFTP", Arc::new(sftp)), paused("SCP", Arc::new(scp)))
    })
    .await;
    assert_eq!(setup.world.received.load(Ordering::SeqCst), 2 * 600_000);
}

#[tokio::test]
async fn quiet_command_goes_on_until_the_network_stops() {
    let setup = Setup::new(World::default()).await;
    let fs = setup.scp(2).await;
    let output = within(10, fs.exec("quiet")).await.unwrap();
    assert_eq!((output.stdout.as_str(), output.exit_code), ("done", Some(0)));

    setup.network.send_replace(Network::Frozen);
    let cancel = CancellationToken::new();
    let (lost, cancelled, ()) = within(6, async {
        tokio::join!(
            fs.exec("quiet"),
            async {
                let start = Instant::now();
                let result = fs.exec_cancellable("quiet", cancel.clone()).await;
                assert!(start.elapsed() < Duration::from_millis(1500));
                result
            },
            async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                cancel.cancel();
            }
        )
    })
    .await;
    assert!(matches!(lost, Err(CoreError::ConnectionLost(_))), "{lost:?}");
    assert!(matches!(cancelled, Err(CoreError::Cancelled)), "{cancelled:?}");
    within(1, fs.close()).await.unwrap();
}

/// Output and error output until the output ends with `end`, or all of it.
async fn printed_until(
    output: &mut mpsc::Receiver<CommandChunk>,
    end: Option<&str>,
) -> (String, String) {
    let (mut stdout, mut stderr) = (String::new(), String::new());
    while end.is_none_or(|end| !stdout.ends_with(end)) {
        match output.recv().await {
            Some(CommandChunk::Stdout(text)) => stdout.push_str(&text),
            Some(CommandChunk::Stderr(text)) => stderr.push_str(&text),
            None => break,
        }
    }
    (stdout, stderr)
}

#[tokio::test]
async fn command_output_arrives_before_the_command_ends() {
    let setup = Setup::new(World::default()).await;
    let connections: [Arc<dyn RemoteFileSystem>; 2] =
        [Arc::new(setup.sftp(30).await), Arc::new(setup.scp(30).await)];
    for fs in connections {
        let (tx, mut output) = mpsc::channel(4);
        let receive = async {
            let (stdout, stderr) = printed_until(&mut output, Some("bước")).await;
            assert_eq!((stdout.as_str(), stderr.as_str()), ("một bước", "warning"));
            setup.world.release.notify_one();
            let (stdout, stderr) = printed_until(&mut output, None).await;
            assert_eq!((stdout.as_str(), stderr.as_str()), ("end", "late"));
        };
        let run = fs.exec_streaming("steps", CancellationToken::new(), tx);
        let (result, ()) = within(20, async { tokio::join!(run, receive) }).await;
        let result = result.unwrap();
        assert_eq!(result.exit_code, Some(3));
        assert!(result.stdout.is_empty() && result.stderr.is_empty());
    }
    let commands = setup.world.commands.lock().unwrap().clone();
    assert_eq!(commands.iter().filter(|c| *c == "cd '/' || exit 1\nsteps").count(), 2);
}

#[tokio::test]
async fn streamed_command_can_be_quiet_for_longer_than_the_time_limit() {
    let setup = Setup::new(World::default()).await;
    let fs = setup.sftp(2).await;
    let (tx, mut output) = mpsc::channel(4);
    let result = within(20, fs.exec_streaming("quiet", CancellationToken::new(), tx)).await;
    assert_eq!(result.unwrap().exit_code, Some(0));
    assert_eq!(printed_until(&mut output, None).await.0, "done");

    // Nobody listens any more, but the command goes on.
    let (tx, output) = mpsc::channel(1);
    drop(output);
    setup.world.release.notify_one();
    let result = within(20, fs.exec_streaming("steps", CancellationToken::new(), tx)).await;
    assert_eq!(result.unwrap().exit_code, Some(3));
}

#[tokio::test]
async fn cancelled_command_is_told_to_end() {
    let setup = Setup::new(World::default()).await;
    let fs = setup.scp(30).await;
    for streaming in [true, false] {
        let cancel = CancellationToken::new();
        let (tx, mut output) = mpsc::channel(4);
        let run = async {
            if streaming {
                fs.exec_streaming("steps", cancel.clone(), tx).await
            } else {
                fs.exec_cancellable("steps", cancel.clone()).await
            }
        };
        let stop = async {
            if streaming {
                printed_until(&mut output, Some("bước")).await;
            } else {
                while setup.world.commands.lock().unwrap().len() < 2 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            cancel.cancel();
        };
        let (result, ()) = within(20, async { tokio::join!(run, stop) }).await;
        assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
        within(20, setup.world.closed.notified()).await;
        assert!(setup.world.terminated.swap(false, Ordering::SeqCst), "{streaming}");
    }
    // The session is still there.
    assert_eq!(within(20, fs.exec("echo")).await.unwrap().exit_code, Some(0));
}

#[tokio::test]
async fn streamed_command_is_not_repeated_after_a_lost_connection() {
    for (network, timeout_secs) in [(Network::Cut, 30), (Network::Frozen, 2)] {
        let setup = Setup::new(World::default()).await;
        let factory: FsFactory = Arc::new(|| panic!("connected again"));
        let fs = Arc::new(setup.sftp(timeout_secs).await);
        let fs = ReconnectingFileSystem::from_existing(fs, factory);
        let (tx, mut output) = mpsc::channel(4);
        let lose = async {
            // What was printed before is not lost.
            assert_eq!(printed_until(&mut output, Some("bước")).await.0, "một bước");
            setup.network.send_replace(network);
            printed_until(&mut output, None).await
        };
        let run = fs.exec_streaming("steps", CancellationToken::new(), tx);
        let (result, rest) = within(20, async { tokio::join!(run, lose) }).await;
        assert!(matches!(result, Err(CoreError::ConnectionLost(_))), "{result:?}");
        assert_eq!(rest, (String::new(), String::new()));
        assert_eq!(setup.world.commands.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn command_waits_for_a_slow_receiver() {
    let setup = Setup::new(World::default()).await;
    let fs = setup.sftp(30).await;
    let cancel = CancellationToken::new();
    let (tx, mut output) = mpsc::channel(1);
    let receive = async {
        let mut printed = 0;
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let now = setup.world.printed.load(Ordering::SeqCst);
            if now > 0 && now == printed {
                break;
            }
            printed = now;
        }
        assert!(printed < 16 * 1024 * 1024, "{printed}");
        // Nothing else has to wait.
        fs.stat("/a").await.unwrap();
        let mut received = 0;
        while received <= printed {
            match output.recv().await {
                Some(CommandChunk::Stdout(text)) => received += text.len(),
                other => panic!("{other:?}"),
            }
        }
        cancel.cancel();
    };
    let run = fs.exec_streaming("flood", cancel.clone(), tx);
    let (result, ()) = within(60, async { tokio::join!(run, receive) }).await;
    assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
}

#[tokio::test]
async fn cut_connection_is_told_from_a_refusal() {
    let setup = Setup::new(World {
        delay: Duration::from_millis(20),
        length: 10_000 * PART,
        space: usize::MAX,
        ..World::default()
    })
    .await;
    let connections: [Arc<dyn RemoteFileSystem>; 2] =
        [Arc::new(setup.sftp(30).await), Arc::new(setup.scp(30).await)];
    let mut transfers = Vec::new();
    for fs in connections {
        let mut reader = fs.open_read("/a", 0).await.unwrap();
        let mut writer = fs.open_write("/b", 0, true).await.unwrap();
        reader.read_exact(&mut [0; 1000]).await.unwrap();
        writer.write_all(&content(0, 1000)).await.unwrap();
        transfers.push((fs, reader, writer));
    }
    setup.network.send_replace(Network::Cut);
    for (fs, mut reader, mut writer) in transfers {
        let mut rest = Vec::new();
        let read = within(5, reader.read_to_end(&mut rest)).await.unwrap_err();
        let written = within(5, writer.shutdown()).await.unwrap_err();
        for error in [read, written] {
            assert_eq!(error.kind(), ErrorKind::ConnectionReset, "{:?} {error}", fs.protocol());
        }
        // Again, instead of a success.
        assert!(within(5, writer.shutdown()).await.is_err() || fs.protocol() == Protocol::Sftp);
        assert!(within(5, reader.read(&mut [0; 10])).await.is_err());
        let error = within(5, fs.exec("echo")).await.unwrap_err();
        assert!(matches!(error, CoreError::ConnectionLost(_)), "{error:?}");
    }
}

#[tokio::test]
async fn copy_does_not_wait_for_a_server_that_runs_no_commands() {
    let length = 3 * PART + 1;
    for forced in [Forced::Sftp, Forced::Deaf] {
        let setup = Setup::new(World {
            forced: Some(forced),
            length,
            space: usize::MAX,
            ..World::default()
        })
        .await;
        // The probe takes longer than the server may be silent.
        let mut config = setup.config(2);
        config.keepalive_secs = 0;
        let connecting = SftpFileSystem::connect(&config, Arc::new(Recorder::default()));
        let fs = connecting.await.unwrap();
        for copies in 1..=2 {
            within(20, fs.copy_remote("/a", "/b")).await.unwrap();
            assert_eq!(setup.world.received.load(Ordering::SeqCst), copies * length);
        }
        let refused = within(20, fs.chown("/a", Some("bob"), None)).await;
        assert!(matches!(refused, Err(CoreError::UnsupportedCapability(_))), "{refused:?}");
        assert_eq!(*setup.world.commands.lock().unwrap(), [PROBE]);
        within(20, fs.stat("/a")).await.unwrap();
    }
}

#[tokio::test]
async fn copy_without_a_shell_tells_what_is_missing() {
    let setup = Setup::new(World {
        forced: Some(Forced::Sftp),
        length: 1,
        space: usize::MAX,
        ..World::default()
    })
    .await;
    let fs = setup.sftp(30).await;
    let partly = within(20, fs.copy_remote("/tree", "/new")).await.unwrap_err().to_string();
    assert!(partly.contains("/tree/broken, /tree/pipe."), "{partly}");
    assert_eq!(setup.world.received.load(Ordering::SeqCst), 3);

    let changes = setup.world.changes.lock().unwrap().clone();
    let at = |change: &str| {
        let found = changes.iter().position(|c| c == change);
        found.unwrap_or_else(|| panic!("no '{change}' in {changes:?}"))
    };
    assert!(changes.iter().any(|c| c.starts_with("symlink ") && c.contains("releases/12")));
    // Private from the beginning, and without the rights of the old owner.
    assert!(at("chmod 600 /new/key") < at("touch 1000 /new/key"));
    at("chmod 755 /new/run.sh");
    at("chmod 755 /new/sub/a");
    // Directories get theirs when nothing is created in them any more.
    assert!(at("chmod 2750 /new/sub") > at("touch 1000 /new/sub/a"));
    assert!(at("touch 1000 /new/sub") > at("touch 1000 /new/run.sh"));
}

#[tokio::test]
async fn copy_is_done_by_a_command_where_there_is_a_shell() {
    let setup = Setup::new(World::default()).await;
    let fs = setup.sftp(30).await;
    for _ in 0..2 {
        within(20, fs.copy_remote("/a", "/b")).await.unwrap();
    }
    within(20, fs.chown("/a", Some("bob"), None)).await.unwrap();
    // The failure of the command is not a reason to try it in another way.
    let refused = within(20, fs.copy_remote("/refused", "/b")).await;
    let reason = "Permission denied";
    let is_told = matches!(&refused, Err(CoreError::Protocol(e)) if e.contains(reason));
    assert!(is_told, "{refused:?}");
    let copy = "cp -p -R -- '/a' '/b'";
    let commands = setup.world.commands.lock().unwrap().clone();
    let refused = "cp -p -R -- '/refused' '/b'";
    assert_eq!(commands, [PROBE, copy, copy, "chown -- 'bob' '/a'", refused]);
    assert_eq!(setup.world.received.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn copy_goes_on_without_cp() {
    let length = 3 * PART + 1;
    let setup = Setup::new(World {
        length,
        space: usize::MAX,
        ..World::default()
    })
    .await;
    let fs = setup.sftp(30).await;
    for (copies, from) in [(1, "/no-cp"), (2, "/barred")] {
        within(20, fs.copy_remote(from, "/b")).await.unwrap();
        assert_eq!(setup.world.received.load(Ordering::SeqCst), copies * length);
    }
}

#[tokio::test]
async fn names_in_other_encodings_can_be_used() {
    let setup = Setup::new(World {
        length: 10,
        space: usize::MAX,
        ..World::default()
    })
    .await;
    let fs = setup.sftp(30).await;
    let has_seen = |parts: &[&[u8]]| {
        assert!(setup.world.has_seen(parts), "{parts:?} {:?}", setup.world.seen);
    };

    let listed = within(20, fs.list_dir("/gbk")).await.unwrap();
    let [link] = listed.as_slice() else {
        panic!("{listed:?}");
    };
    assert_eq!(encode_name(&link.name).as_ref(), GBK_NAME);
    has_seen(&[b"readlink /gbk/", GBK_NAME]);
    let target = link.symlink_target.as_deref().unwrap();
    assert_eq!(encode_name(target).as_ref(), GBK_NAME);

    let path = link.full_path.as_str();
    let other = format!("{path}.bak");
    within(20, async {
        assert_eq!(fs.stat(path).await.unwrap().name, link.name);
        assert_eq!(fs.read_link(path).await.unwrap(), link.name);
        download(&fs, path).await.1.unwrap();
        upload(&fs, path, 10).await.unwrap();
        fs.chmod(path, 0o600).await.unwrap();
        fs.mkdir(path).await.unwrap();
        assert!(matches!(fs.lstat(path).await, Err(CoreError::NotFound(_))));
        fs.rename(path, &other, false).await.unwrap();
        fs.symlink(target, &other).await.unwrap();
        fs.remove_file(path).await.unwrap();
        fs.copy_remote(path, &other).await.unwrap();
        fs.chown(path, Some("bob"), None).await.unwrap();
    })
    .await;
    for request in ["stat", "open", "create", "setstat", "mkdir", "lstat", "remove"] {
        has_seen(&[request.as_bytes(), b" /gbk/", GBK_NAME]);
    }
    has_seen(&[b"lstat /gbk/", GBK_NAME, b".bak"]);
    has_seen(&[b"rename /gbk/", GBK_NAME, b" /gbk/", GBK_NAME, b".bak"]);
    has_seen(&[b"symlink /gbk/", GBK_NAME, b".bak ", GBK_NAME]);
    has_seen(&[b"cp -p -R -- '/gbk/", GBK_NAME, b"' '/gbk/", GBK_NAME, b".bak'"]);
    has_seen(&[b"chown -- 'bob' '/gbk/", GBK_NAME, b"'"]);

    // In a directory with such a name.
    let dir = format!("/{}", link.name);
    within(20, async {
        assert_eq!(fs.cd(&dir).await.unwrap(), dir);
        fs.chmod("a", 0o600).await.unwrap();
        fs.exec("id").await.unwrap();
    })
    .await;
    has_seen(&[b"setstat /", GBK_NAME, b"/a"]);
    has_seen(&[b"cd '/", GBK_NAME, b"' || exit 1\nid"]);
}

#[tokio::test]
async fn scp_names_in_other_encodings_can_be_used() {
    let setup = Setup::new(World {
        length: 10,
        space: usize::MAX,
        ..World::default()
    })
    .await;
    let fs = setup.scp(30).await;
    let has_seen = |parts: &[&[u8]]| {
        assert!(setup.world.has_seen(parts), "{parts:?} {:?}", setup.world.seen);
    };

    let listed = within(20, fs.list_dir("/gbk")).await.unwrap();
    let [file] = listed.as_slice() else {
        panic!("{listed:?}");
    };
    assert_eq!(encode_name(&file.name).as_ref(), GBK_NAME);
    let path = file.full_path.as_str();
    within(20, async {
        download(&fs, path).await.1.unwrap();
        upload(&fs, path, 10).await.unwrap();
        fs.remove_file(path).await.unwrap();
        let target = fs.read_link(path).await.unwrap();
        assert_eq!(encode_name(&target).as_ref(), GBK_NAME);
    })
    .await;
    for command in ["cat -- ", "cat > ", "rm -f -- ", "readlink -- "] {
        has_seen(&[command.as_bytes(), b"'/gbk/", GBK_NAME, b"'"]);
    }

    let mut config = setup.config(30);
    config.scp_shell = Some("own-shell".into());
    let connecting = ScpFileSystem::connect(&config, Arc::new(Recorder::default()));
    let fs = within(20, connecting).await.unwrap();
    within(20, fs.remove_file(path)).await.unwrap();
    let started = b"echo 'RustSCP: this is begin-of-output'\n";
    has_seen(&[started, b"rm -f -- '/gbk/", GBK_NAME, b"'\n"]);
}

#[tokio::test]
async fn connection_lost_before_a_copy_is_told() {
    for network in [Network::Frozen, Network::Cut] {
        let setup = Setup::new(World::default()).await;
        let fs = setup.sftp(2).await;
        setup.network.send_replace(network);
        let lost = within(20, fs.copy_remote("/a", "/b")).await;
        assert!(matches!(lost, Err(CoreError::ConnectionLost(_))), "{lost:?}");
    }
}

#[tokio::test]
async fn full_disk_ends_an_sftp_upload() {
    let setup = Setup::new(World {
        space: 100_000,
        ..World::default()
    })
    .await;
    let error = within(10, upload(&setup.sftp(30).await, "/a", 3_000_000)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageFull);
    assert_eq!(error.to_string(), "No space left on device");
}

#[tokio::test]
async fn refused_scp_upload_ends_with_the_reason() {
    let setup = Setup::new(World {
        space: 1_000_000,
        ..World::default()
    })
    .await;
    let fs = setup.scp(30).await;
    // Below and above what fits into the pipe and the window of the channel.
    for length in [10, 200_000, 5_000_000] {
        let error = within(10, upload(&fs, "/refused", length)).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("sh: /refused: Permission denied"), "{error}");
    }
    let error = within(10, upload(&fs, "/full", 5_000_000)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageFull);
    assert!(error.to_string().contains("cat: write error: No space left"), "{error}");

    // The failure is noticed also while there is nothing to send, and told again and again.
    let mut writer = fs.open_write("/refused", 0, true).await.unwrap();
    for _ in 0..2 {
        let error = within(5, first_error(&mut writer)).await;
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert_eq!(writer.shutdown().await.unwrap_err().kind(), ErrorKind::PermissionDenied);
    }

    // The file that could not be opened is still there and must not be deleted.
    let before = setup.world.commands.lock().unwrap().len();
    drop(writer);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(setup.world.commands.lock().unwrap().len(), before);
    drop(fs.open_write("/refused", 0, true).await.unwrap());
    tokio::time::sleep(Duration::from_millis(500)).await;
    let commands = setup.world.commands.lock().unwrap().clone();
    let mut deletions = commands.iter().filter(|c| c.contains("rm "));
    assert!(deletions.all(|c| c.starts_with("test -w '/refused' && ")), "{commands:?}");

    upload(&fs, "/ok", 3_000_000).await.unwrap();
}

#[tokio::test]
async fn blocked_scp_upload_can_be_cancelled_and_is_not_endless() {
    let setup = Setup::new(World::default()).await;
    let fs = setup.scp(30).await;
    let blocked = tokio::time::timeout(Duration::from_secs(1), upload(&fs, "/stuck", 5_000_000));
    assert!(blocked.await.is_err());
    // The writer is gone with the future.
    setup.world.release.notify_one();
    within(5, setup.world.closed.notified()).await;
    within(5, async {
        while !setup.world.commands.lock().unwrap().iter().any(|c| c.contains("rm -f -- '/stuck'")) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    // The server replies to keepalives, but it does not take in any data.
    let fs = setup.scp(2).await;
    let error = within(8, upload(&fs, "/stuck", 5_000_000)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn scp_download_that_ends_early_is_an_error() {
    let setup = Setup::new(World {
        length: 50 * PART + 1,
        ..World::default()
    })
    .await;
    let fs = setup.scp(30).await;
    let whole = content(0, 50 * PART + 1);
    let (data, result) = within(10, download(&fs, "/broken")).await;
    assert!(data == whole);
    let error = result.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Other);
    assert!(error.to_string().contains("cat: read error: Input/output error"), "{error}");

    // Closed without telling whether it was successful.
    let (_, result) = within(10, download(&fs, "/vanishing")).await;
    assert_eq!(result.unwrap_err().kind(), ErrorKind::Other);
    // Successful, but the channel stays open.
    let (data, result) = within(10, download(&fs, "/unclosed")).await;
    result.unwrap();
    assert!(data == whole);
}

#[tokio::test]
async fn known_type_of_host_key_is_preferred() {
    let rsa = decode_secret_key(RSA_KEY, None).unwrap();
    let ecdsa = decode_secret_key(ECDSA_KEY, None).unwrap();
    let keys = vec![ed25519_key(), ecdsa.clone(), rsa.clone()];
    let setup = Setup::with_keys(World::default(), keys).await;
    let connect = async |expected: &str, known: &'static [&'static str]| {
        let mut config = setup.config(30);
        config.expected_hostkey = Some(expected.to_string()).filter(|key| !key.is_empty());
        let recorder = Arc::new(Recorder::default());
        let port = setup.port;
        let known = KnownKeyTypes::new(move |host, asked_port| {
            assert_eq!((host, asked_port), ("127.0.0.1", port));
            known.iter().map(|name| name.to_string()).collect()
        });
        let connection =
            within(20, connect_ssh_with_known_keys(&config, recorder.clone(), &known)).await?;
        // The same key again in a rekey.
        connection.handle.rekey_soon().await.unwrap();
        for _ in 0..3 {
            assert_eq!(connection.exec("echo").await?.exit_code, Some(0));
        }
        let seen = std::mem::take(&mut *recorder.0.lock().unwrap());
        Ok::<_, CoreError>(seen.into_iter().map(|key| key.algorithm).collect::<Vec<_>>())
    };

    let (rsa, ecdsa) = (fingerprint(&rsa), fingerprint(&ecdsa));
    for expected in [
        format!("ssh-rsa 2048 {rsa}"),
        format!("rsa-sha2-256 {rsa}"),
        format!("ecdsa-sha2-nistp256 256 {ecdsa}"),
        format!("ssh-dss 1024 SHA256:gone;ecdsa-sha2-nistp256 {ecdsa}"),
        // Without the type of the key.
        rsa.clone(),
        ecdsa.clone(),
        fingerprint(&ed25519_key()),
        format!("SHA256:gone;{}", rsa.trim_start_matches("SHA256:")),
    ] {
        assert!(connect(&expected, &[]).await.unwrap().is_empty(), "{expected}");
    }
    // Other known keys are less important than the expected one.
    let expected = format!("ssh-rsa 2048 {rsa}");
    assert!(connect(&expected, &["ssh-ed25519"]).await.unwrap().is_empty());

    assert_eq!(connect("", &[]).await.unwrap(), ["ssh-ed25519"]);
    assert_eq!(connect("", &["ssh-rsa"]).await.unwrap(), ["ssh-rsa"]);
    let known: &[&str] = &["ecdsa-sha2-nistp256"];
    assert_eq!(connect("", known).await.unwrap(), ["ecdsa-sha2-nistp256"]);
    assert_eq!(connect("", &["ssh-dss"]).await.unwrap(), ["ssh-ed25519"]);

    // A key that does not match is never accepted.
    let wrong = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
    for (expected, presented) in [
        (wrong.to_string(), vec!["ssh-ed25519 ", "ecdsa-sha2-nistp256 ", "ssh-rsa "]),
        (format!("ssh-rsa 2048 {wrong}"), vec!["ssh-rsa "]),
        (format!("ssh-ed25519 255 {rsa}"), vec!["ssh-ed25519 "]),
    ] {
        match connect(&expected, &[]).await {
            Err(CoreError::HostKeyMismatch { reason, .. }) => {
                let (_, got) = reason.split_once(", got ").unwrap();
                assert_eq!(got.split(", ").count(), presented.len(), "{reason}");
                assert!(presented.iter().all(|key| got.contains(key)), "{reason}");
            }
            other => panic!("{expected}: {other:?}"),
        }
    }
}
