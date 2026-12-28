//! Starts `server.py`, for the tests of the WebDAV crate and of the S3 crate, which includes this
//! file by its path.

use rscp_core::ProxyConfig;
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub struct Server {
    process: Child,
    output: BufReader<ChildStdout>,
    pub port: u16,
    /// Of its certificate, which is self-signed, by SHA-256.
    pub fingerprint: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Server {
    /// `None` only if there is no Python.
    pub fn start() -> Option<Self> {
        /// Windows runs a program with the name of Python that only opens the Microsoft Store.
        const NOT_INSTALLED: i32 = 9009;
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let spawned = Command::new("python")
            .args(["-I", "-u"])
            .arg(crates.join("rscp-proto-webdav/tests/https_server/server.py"))
            .arg(crates.join("rscp-proto-ftp/tests/ftps_server.pem"))
            // The server ends with it, even if the test is killed.
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn();
        let mut process = match spawned {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                eprintln!("skipped: no Python");
                return None;
            }
            spawned => spawned.expect("Python cannot be started"),
        };
        let mut output = BufReader::new(process.stdout.take().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let mut words = line.split_whitespace();
        let (Some("ready"), Some(port), Some(fingerprint)) =
            (words.next(), words.next(), words.next())
        else {
            drop(process.stdin.take());
            let status = process.wait().unwrap();
            if status.code() == Some(NOT_INSTALLED) && line.is_empty() {
                eprintln!("skipped: no Python");
                return None;
            }
            panic!("The server did not start ({status}): {line:?}");
        };
        let (port, fingerprint) = (port.parse().unwrap(), fingerprint.to_string());
        Some(Self { process, output, port, fingerprint })
    }

    /// Ends the server. Returns the requests that it has got, each with `login` or `anonymous`.
    pub fn stop(mut self) -> Vec<String> {
        drop(self.process.stdin.take());
        let mut requests = String::new();
        self.output.read_to_string(&mut requests).unwrap();
        requests.lines().map(str::to_string).collect()
    }
}

/// HTTP proxy that lets every client connect to every server.
pub async fn start_proxy() -> ProxyConfig {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(byte) = client.read_u8().await else {
                        return;
                    };
                    head.push(byte);
                }
                let head = String::from_utf8(head).unwrap();
                let target = head.strip_prefix("CONNECT ").and_then(|rest| rest.split(' ').next());
                let answer: &[u8] = match TcpStream::connect(target.unwrap()).await {
                    Ok(mut server) => {
                        let _ = client.write_all(b"HTTP/1.1 200 Connected\r\n\r\n").await;
                        let _ = copy_bidirectional(&mut client, &mut server).await;
                        return;
                    }
                    Err(_) => b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                };
                let _ = client.write_all(answer).await;
            });
        }
    });
    ProxyConfig::HttpConnect {
        host: "127.0.0.1".into(),
        port,
        username: None,
        password: None,
    }
}
