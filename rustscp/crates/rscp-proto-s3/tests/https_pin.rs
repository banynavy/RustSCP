//! Certificates that are trusted by their fingerprint. The server is written in Python; without that
//! nothing is tested.
#![cfg(windows)]

#[path = "../../rscp-proto-webdav/tests/https_server/mod.rs"]
mod https_server;

use https_server::{start_proxy, Server};
use rscp_core::{
    AuthMethod, CoreError, CoreResult, Protocol, ProxyConfig, RemoteFileSystem, SessionConfig,
};
use rscp_proto_s3::S3FileSystem;
use std::time::Duration;

/// Names of the buckets on the server, in a new session.
async fn list(
    server: &Server,
    fingerprint: &str,
    proxy: ProxyConfig,
) -> CoreResult<Vec<String>> {
    let config = SessionConfig {
        protocol: Protocol::S3,
        // The login in the address must not get to another server either.
        s3_endpoint: Some(format!("https://user:secret@127.0.0.1:{}", server.port)),
        auth: AuthMethod::AwsCredentials {
            access_key: "AKEXAMPLE".into(),
            secret_key: "secret".into(),
            session_token: None,
        },
        expected_hostkey: Some(fingerprint.into()),
        proxy,
        ..Default::default()
    };
    let listing = async {
        let fs = S3FileSystem::connect(&config).await?;
        fs.list_dir("/").await
    };
    let listed = tokio::time::timeout(Duration::from_secs(60), listing).await.expect("hangs")?;
    Ok(listed.into_iter().map(|entry| entry.name).collect())
}

#[tokio::test]
async fn pinned_certificate_is_accepted() {
    let Some(server) = Server::start() else { return };
    let listed = list(&server, &server.fingerprint, ProxyConfig::None).await.unwrap();
    assert_eq!(listed, ["bucket"]);
    assert_eq!(server.stop(), ["GET login"]);
}

#[tokio::test]
async fn login_is_not_sent_to_another_server() {
    let Some(server) = Server::start() else { return };
    let wrong = "ab".repeat(32);
    // Without a readable one, there is nothing to compare.
    for wrong in [&wrong, "", &format!("Fingerprint of the server: {}", server.fingerprint)] {
        let error = list(&server, wrong, ProxyConfig::None).await.unwrap_err();
        assert!(matches!(error, CoreError::Protocol(_)), "{wrong}: {error:?}");
        let shown = error.to_string().replace(':', "");
        assert!(shown.contains(&server.fingerprint), "{wrong}: {error}");
    }

    let error = list(&server, &wrong, start_proxy().await).await.unwrap_err();
    assert!(matches!(error, CoreError::InvalidConfig(_)), "{error:?}");
    // Only to see that the certificate is the reason.
    assert_eq!(server.stop(), ["HEAD anonymous"]);
}
