//! Certificates that are trusted by their fingerprint. The server is written in Python; without that
//! nothing is tested.
#![cfg(windows)]

mod https_server;

use https_server::{start_proxy, Server};
use rscp_core::{AuthMethod, CoreError, CoreResult, Protocol, RemoteFileSystem, SessionConfig};
use rscp_proto_webdav::WebDavFileSystem;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn config(port: u16, fingerprint: &str) -> SessionConfig {
    SessionConfig {
        protocol: Protocol::WebDavs,
        host: "127.0.0.1".into(),
        port,
        username: "user".into(),
        auth: AuthMethod::Password("secret".into()),
        expected_hostkey: Some(fingerprint.into()),
        ..Default::default()
    }
}

async fn connect(config: &SessionConfig) -> CoreResult<WebDavFileSystem> {
    let connecting = WebDavFileSystem::connect(config);
    tokio::time::timeout(Duration::from_secs(60), connecting).await.expect("hangs")
}

#[tokio::test]
async fn pinned_certificate_is_accepted() {
    let Some(server) = Server::start() else { return };
    let other = "ab".repeat(32);
    // The second one is a line of openssl.
    for right in [
        format!("{other};{}", server.fingerprint),
        format!("sha256 Fingerprint={}", server.fingerprint),
    ] {
        let fs = connect(&config(server.port, &right)).await.unwrap();
        assert!(fs.list_dir("/").await.unwrap().is_empty(), "{right}");
    }
    assert_eq!(server.stop(), ["PROPFIND login"; 4]);
}

#[tokio::test]
async fn password_is_not_sent_to_another_server() {
    let Some(server) = Server::start() else { return };
    for wrong in [
        "ab".repeat(32),
        // Nothing to compare: not entered yet, copied with too much around it, or of an SSH host
        // key, for example of a site that had another protocol.
        String::new(),
        format!("Fingerprint of the server: {}", server.fingerprint),
        format!("SHA256:{}", "A".repeat(43)),
    ] {
        let error = connect(&config(server.port, &wrong)).await.err().unwrap();
        assert!(matches!(error, CoreError::Protocol(_)), "{wrong}: {error:?}");
        let shown = error.to_string().replace(':', "");
        assert!(shown.contains(&server.fingerprint), "{wrong}: {error}");
    }
    assert_eq!(server.stop(), [""; 0]);
}

/// Server without TLS that gives all its clients the same answer. Counts them.
async fn start_plain_server(answer: String) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let clients = Arc::new(AtomicUsize::new(0));
    let counted = clients.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            let answer = answer.clone();
            tokio::spawn(async move {
                let _ = client.read(&mut [0; 4096]).await;
                let _ = client.write_all(answer.as_bytes()).await;
                let _ = client.shutdown().await;
                // Closing with unread data would reset the connection.
                let _ = client.read_to_end(&mut Vec::new()).await;
            });
        }
    });
    (port, clients)
}

#[tokio::test]
async fn certificate_is_looked_at_only_if_it_was_refused() {
    // The connection ends during the handshake, which is no reason to connect again.
    let (port, clients) = start_plain_server(String::new()).await;
    let error = connect(&config(port, "")).await.err().unwrap();
    assert!(matches!(error, CoreError::ConnectionLost(_)), "{error:?}");
    assert_eq!(clients.load(Ordering::SeqCst), 1);

    // A fingerprint would not help here: it is not the server of the session that is refused.
    let Some(server) = Server::start() else { return };
    let (port, _) = start_plain_server(format!(
        "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:{}/\r\nContent-Length: 0\r\n\
         Connection: close\r\n\r\n",
        server.port
    ))
    .await;
    let mut config = config(port, "");
    config.protocol = Protocol::WebDav;
    let error = connect(&config).await.err().unwrap();
    assert!(matches!(error, CoreError::ConnectionLost(_)), "{error:?}");
    assert_eq!(server.stop(), [""; 0]);
}

#[tokio::test]
async fn pin_needs_a_connection_that_shows_the_certificate() {
    let Some(server) = Server::start() else { return };
    let mut config = config(server.port, &server.fingerprint);
    config.proxy = start_proxy().await;
    let error = connect(&config).await.err().unwrap();
    assert!(matches!(error, CoreError::InvalidConfig(_)), "{error:?}");
    assert!(error.to_string().contains("SOCKS5"), "{error}");
    // Nor can it be told.
    let without_pin = SessionConfig { expected_hostkey: None, ..config.clone() };
    let error = connect(&without_pin).await.err().unwrap();
    assert!(matches!(error, CoreError::ConnectionLost(_)), "{error:?}");

    // The proxy is not the reason if there is no server.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    config.port = closed.port();
    let error = connect(&config).await.err().unwrap();
    assert!(matches!(error, CoreError::ConnectionLost(_)), "{error:?}");
    assert_eq!(server.stop(), ["HEAD anonymous"]);
}
