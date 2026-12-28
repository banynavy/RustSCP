//! `open -filezilla` with a mock FTP server. The only test of its process, as it changes the
//! environment.

use rscp_core::{AcceptAllHostKeyVerifier, CoreError};
use rscp_script::ScriptEngine;
use rscp_storage::Vault;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;

/// Refuses the first login and returns its password.
fn password_of_login(listener: TcpListener) -> String {
    let (stream, _) = listener.accept().unwrap();
    let mut replies = stream.try_clone().unwrap();
    replies.write_all(b"220 ready\r\n").unwrap();
    for line in BufReader::new(stream).lines() {
        let line = line.unwrap();
        if let Some(password) = line.strip_prefix("PASS ") {
            replies.write_all(b"530 refused\r\n").unwrap();
            return password.to_string();
        }
        let reply: &[u8] = if line.starts_with("USER ") {
            b"331 password\r\n"
        } else {
            b"502 no\r\n"
        };
        replies.write_all(reply).unwrap();
    }
    panic!("no password was sent");
}

#[tokio::test]
async fn filezilla_site_does_not_need_the_master_password() {
    let dir = tempfile::tempdir().unwrap();
    for variable in ["APPDATA", "HOME", "RUSTSCP_CONFIG_DIR"] {
        std::env::set_var(variable, dir.path());
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3><Servers><Server>
    <Host>127.0.0.1</Host><Port>{port}</Port><Protocol>0</Protocol><User>joe</User>
    <Pass encoding="base64">c2VjcmV0</Pass><Logontype>1</Logontype><Name>mock</Name>
</Server></Servers></FileZilla3>"#
    );
    for folder in ["FileZilla", ".config/filezilla"] {
        std::fs::create_dir_all(dir.path().join(folder)).unwrap();
        std::fs::write(dir.path().join(folder).join("sitemanager.xml"), &xml).unwrap();
    }

    let server = std::thread::spawn(move || password_of_login(listener));
    let verifier = Arc::new(AcceptAllHostKeyVerifier);
    let mut engine = ScriptEngine::new(verifier, None, Vault::new_locked(), None);
    let result = engine.execute_line("open -filezilla mock").await;
    // The server has refused it, and not the vault.
    match result {
        Err(CoreError::AuthFailed(reason)) => assert!(reason.contains("530"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(server.join().unwrap(), "secret");

    let result = engine.execute_line("open -filezilla joe:s3cret@h").await;
    let error = result.unwrap_err().to_string();
    assert!(error.contains("joe:***@h"), "{error}");
}
