//! FTPS with a server that accepts only data connections that resume the TLS session of the control
//! connection, and with servers that know no other version than TLS 1.3 or do not encrypt data
//! connections. It is written in Python; without that nothing is tested.
#![cfg(windows)]

use rscp_core::{AuthMethod, CoreError, Protocol, RemoteFileSystem, SessionConfig};
use rscp_proto_ftp::FtpFileSystem;
use std::future::Future;
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MODES: [(&str, Protocol); 2] =
    [("explicit", Protocol::FtpsExplicit), ("implicit", Protocol::FtpsImplicit)];

/// Fingerprints of the certificate in `ftps_server.pem`.
const SHA_256: &str = "46:f8:47:5a:78:86:53:7c:8f:a1:b6:65:98:ce:b4:ca:\
                       22:87:81:f4:09:fa:e6:98:df:2b:6e:26:56:bd:ef:31";
const SHA_1: &str = "5A-11-53-23-45-C2-0E-EA-ED-FB-11-D7-9D-3E-6C-26-C5-37-D2-01";

struct Server {
    process: Child,
    config: SessionConfig,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// `None` only if there is no Python. `option` may be empty.
fn start_server((mode, protocol): (&str, Protocol), option: &str) -> Option<Server> {
    /// Windows runs a program with the name of Python that only opens the Microsoft Store.
    const NOT_INSTALLED: i32 = 9009;
    let tests = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let spawned = Command::new("python")
        .args(["-I", "-u"])
        .arg(tests.join("ftps_server.py"))
        .arg(mode)
        .arg(tests.join("ftps_server.pem"))
        .arg(option)
        // The server ends with it, even if the test is killed.
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut process = match spawned {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            eprintln!("skipped: no Python");
            return None;
        }
        spawned => spawned.expect("Python cannot be started"),
    };
    // The server would stop at a full pipe.
    let mut stderr = process.stderr.take().unwrap();
    let messages = std::thread::spawn(move || {
        let mut messages = Vec::new();
        let _ = stderr.read_to_end(&mut messages);
        String::from_utf8_lossy(&messages).into_owned()
    });
    let mut line = String::new();
    let output = BufReader::new(process.stdout.take().unwrap()).read_line(&mut line);
    let port = line.strip_prefix("ready ").and_then(|port| port.trim().parse().ok());
    let Some(port) = port else {
        drop(process.stdin.take());
        let status = process.wait().unwrap();
        if status.code() == Some(NOT_INSTALLED) && line.is_empty() {
            eprintln!("skipped: no Python");
            return None;
        }
        let messages = messages.join().unwrap();
        panic!("The server did not start ({status}): {output:?} {line:?}\n{messages}");
    };
    let config = SessionConfig {
        protocol,
        host: "127.0.0.1".into(),
        port,
        auth: AuthMethod::Anonymous,
        timeout_secs: 5,
        accept_invalid_certs: true,
        ..Default::default()
    };
    Some(Server { process, config })
}

async fn in_time<T>(test: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), test).await.expect("hangs")
}

/// Uploads a file, lists it and downloads it again.
async fn transfer(fs: &FtpFileSystem) {
    let content: Vec<u8> = (0..300_000u32).map(|i| (i / 7) as u8).collect();
    for _ in 0..2 {
        let mut writer = fs.open_write("/file", 0, true).await.unwrap();
        writer.write_all(&content).await.unwrap();
        writer.shutdown().await.unwrap();

        let listed = fs.list_dir("/").await.unwrap();
        let listed: Vec<_> = listed.iter().map(|e| (e.name.as_str(), e.size)).collect();
        assert_eq!(listed, [("file", content.len() as u64)]);

        let mut read = Vec::new();
        let mut reader = fs.open_read("/file", 0).await.unwrap();
        reader.read_to_end(&mut read).await.unwrap();
        assert!(read == content);
    }
    fs.close().await.unwrap();
}

#[tokio::test]
async fn data_connections_resume_the_tls_session() {
    for mode in MODES {
        let Some(mut server) = start_server(mode, "") else { return };
        in_time(async {
            transfer(&FtpFileSystem::connect(&server.config).await.unwrap()).await;

            // The certificate is self-signed.
            server.config.accept_invalid_certs = false;
            let error = FtpFileSystem::connect(&server.config).await.err().unwrap();
            assert!(matches!(&error, CoreError::Protocol(_)), "{error}");
            assert!(error.to_string().contains("Secure error"), "{error}");
            assert!(!error.to_string().contains("TLS versions"), "{error}");
        })
        .await;
    }
}

#[tokio::test]
async fn sessions_side_by_side_resume_their_own_tls_sessions() {
    for mode in MODES {
        let Some(server) = start_server(mode, "") else { return };
        in_time(async {
            let connect = || FtpFileSystem::connect(&server.config);
            let (one, other) = futures::try_join!(connect(), connect()).unwrap();
            tokio::join!(transfer(&one), transfer(&other));
        })
        .await;
    }
}

#[tokio::test]
async fn pinned_certificate_is_accepted() {
    for mode in MODES {
        let Some(mut server) = start_server(mode, "") else { return };
        server.config.accept_invalid_certs = false;
        for pin in [SHA_256, SHA_1] {
            server.config.expected_hostkey = Some(pin.into());
            in_time(async {
                transfer(&FtpFileSystem::connect(&server.config).await.unwrap()).await
            })
            .await;
        }
    }
}

#[tokio::test]
async fn other_certificate_is_refused_before_the_login() {
    let other = SHA_256.replace("46", "47");
    for mode in MODES {
        let Some(mut server) = start_server(mode, "") else { return };
        in_time(async {
            server.config.accept_invalid_certs = false;
            // "*" is up to the scripts, which turn the check off themselves.
            for pin in [None, Some("*"), Some(other.as_str())] {
                server.config.expected_hostkey = pin.map(str::to_string);
                let error = FtpFileSystem::connect(&server.config).await.err().unwrap();
                assert!(matches!(&error, CoreError::Protocol(_)), "{error:?}");
                assert!(error.to_string().contains(SHA_256), "{error}");
            }

            server.config.accept_invalid_certs = true;
            let fs = FtpFileSystem::connect(&server.config).await.unwrap();
            let mut commands = String::new();
            let mut reader = fs.open_read("/commands", 0).await.unwrap();
            reader.read_to_string(&mut commands).await.unwrap();
            let logins = commands.split(' ').filter(|c| ["USER", "PASS"].contains(c));
            assert_eq!(logins.count(), 2, "{commands}");
        })
        .await;
    }
}

/// Windows 10 has no TLS 1.3 for programs.
fn has_tls_1_3() -> bool {
    let output = Command::new("cmd").args(["/c", "ver"]).output().unwrap();
    // "Microsoft Windows [Version 10.0.19045.1]"
    let version = String::from_utf8_lossy(&output.stdout).into_owned();
    let build = version.split('.').nth(2).and_then(|build| build.parse::<u32>().ok());
    build.unwrap_or_else(|| panic!("{version}")) >= 20348
}

#[tokio::test]
async fn server_that_knows_only_tls_1_3() {
    for mode in MODES {
        let Some(server) = start_server(mode, "tls1.3") else { return };
        in_time(async {
            match FtpFileSystem::connect(&server.config).await {
                Ok(fs) => transfer(&fs).await,
                Err(error) => {
                    assert!(!has_tls_1_3(), "{error}");
                    assert!(matches!(&error, CoreError::Protocol(_)), "{error:?}");
                    let text = error.to_string();
                    assert!(text.contains("accepts none of the TLS versions"), "{text}");
                    assert!(text.contains("TLS 1.3"), "{text}");
                }
            }
        })
        .await;
    }
}

#[tokio::test]
async fn server_that_does_not_encrypt_data_is_named_as_the_reason() {
    fn check<T>(result: Result<T, CoreError>) {
        let error = result.err().expect("nothing is encrypted");
        assert!(matches!(&error, CoreError::Protocol(_)), "{error:?}");
        let text = error.to_string();
        assert!(text.contains("refuses to encrypt data connections"), "{text}");
        assert!(text.contains("PROT is not supported here."), "{text}");
    }
    let [explicit, implicit] = MODES;
    let Some(server) = start_server(implicit, "no-prot") else { return };
    in_time(async {
        let fs = FtpFileSystem::connect(&server.config).await.unwrap();
        for _ in 0..2 {
            check(fs.open_write("/file", 0, true).await);
            // The handshake did not take the place of the content.
            assert_eq!(fs.stat("/file").await.unwrap().size, 11);
            check(fs.list_dir("/").await);
            check(fs.open_read("/file", 0).await);
            check(fs.open_read("/empty", 0).await);
        }
    })
    .await;

    let Some(server) = start_server(explicit, "no-prot") else { return };
    in_time(async { check(FtpFileSystem::connect(&server.config).await) }).await;
}

#[tokio::test]
async fn server_that_encrypts_data_without_being_asked() {
    let Some(server) = start_server(MODES[1], "needless-prot") else { return };
    in_time(async { transfer(&FtpFileSystem::connect(&server.config).await.unwrap()).await }).await;
}
