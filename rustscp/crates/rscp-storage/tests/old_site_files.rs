//! Site files of earlier versions are read in full, and those versions can read what is saved now.
//!
//! The files in `data` have the format of `SiteFile` in versions 0.1.0 and 0.1.1. Their secrets are
//! under the Master Password `fixture master`.

use rscp_core::{AuthMethod, Protocol, ProxyConfig, SessionConfig};
use rscp_storage::sites::StoredAuthKind;
use rscp_storage::{SiteEntry, SiteStore, Vault};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

const FILE_0_1_0: &str = include_str!("data/sites-0.1.0.json");
const FILE_0_1_1: &str = include_str!("data/sites-0.1.1.json");
const MASTER: &str = "fixture master";

fn store_with(dir: &tempfile::TempDir, content: &str) -> SiteStore {
    let path = dir.path().join("sites.json");
    std::fs::write(&path, content).unwrap();
    SiteStore::load(path).unwrap()
}

fn config(store: &SiteStore, name: &str) -> SessionConfig {
    let vault = Vault::from_master_password(MASTER);
    store.find_by_name(name).unwrap().to_session_config(&vault).unwrap()
}

#[test]
fn file_of_version_0_1_0_is_read_in_full() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_with(&dir, FILE_0_1_0);
    assert!(store.has_master_password() && store.verify_master_password(MASTER));
    assert_eq!(store.workspaces()[0].tabs[0].remote_dir.as_deref(), Some("/var/www"));
    assert_eq!(store.shared_bookmarks(), ["/var/log"]);
    assert_eq!(store.shared_location_profiles()[0].name, "Web");
    let template = store.default_site_template().unwrap();
    assert_eq!((template.username.as_str(), template.timeout_secs), ("deploy", 60));
    assert!(template.extra_password.is_none());

    let site = store.find_by_name("Prod/web").unwrap();
    assert_eq!(site.bookmarks, ["/var/www", "/etc"]);
    assert_eq!(site.location_profiles[0].remote_dir, "/var/log");
    let web = config(&store, "Prod/web");
    assert!(matches!(&web.auth, AuthMethod::Password(pw) if pw == "web password"));
    assert_eq!((web.extra_password, web.note.as_str()), (None, "Ghi chú"));
    assert_eq!(web.expected_hostkey.as_deref(), Some("SHA256:AbCdEf"));

    let site = store.find_by_name("Prod/key").unwrap();
    assert_eq!(site.auth_kind, StoredAuthKind::PrivateKey);
    let key = config(&store, "Prod/key");
    assert!(matches!(
        &key.auth,
        AuthMethod::PrivateKey { path, passphrase: Some(phrase) }
            if path == Path::new(r"C:\keys\id_ed25519.ppk") && phrase == "key passphrase"
    ));
    assert_eq!(key.extra_password, None);

    let bucket = config(&store, "bucket");
    assert!(matches!(
        &bucket.auth,
        AuthMethod::AwsCredentials { access_key, secret_key, session_token: Some(token) }
            if (access_key.as_str(), secret_key.as_str(), token.as_str())
                == ("AKIA1", "s3 secret", "s3 token")
    ));

    let ftp = config(&store, "ftp");
    assert_eq!((ftp.protocol, ftp.ftp_passive), (Protocol::FtpsExplicit, false));
    assert!(matches!(&ftp.auth, AuthMethod::Password(pw) if pw == "ftp password"));
    assert!(matches!(
        &ftp.proxy,
        ProxyConfig::Socks5 { password: Some(pw), .. } if pw == "proxy password"
    ));
    assert!(matches!(
        &ftp.ssh_tunnel.unwrap().auth,
        AuthMethod::Password(pw) if pw == "tunnel password"
    ));
}

#[test]
fn file_of_version_0_1_1_is_read_in_full() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_with(&dir, FILE_0_1_1);
    assert!(store.verify_master_password(MASTER));
    let web = config(&store, "Prod/web");
    assert!(matches!(&web.auth, AuthMethod::Password(pw) if pw == "web password"));
    // That version keeps the password of a site that got a key, without using it.
    let both = config(&store, "both");
    assert!(matches!(&both.auth, AuthMethod::PrivateKey { passphrase: None, .. }));
    assert_eq!(both.extra_password.as_deref(), Some("old password"));
}

fn object(value: &Value) -> &Map<String, Value> {
    value.as_object().unwrap()
}

fn assert_same_fields(new: &Value, old: &Value) {
    let names = |value: &Value| -> Vec<String> { object(value).keys().cloned().collect() };
    assert_eq!(names(new), names(old));
}

/// The old versions read what they write themselves. So nothing may look different to them: sites
/// that were not touched, and the fields of those that use something they do not know.
#[test]
fn earlier_versions_can_read_what_is_saved() {
    let vault = Vault::from_master_password(MASTER);
    let key = |passphrase: Option<&str>| AuthMethod::PrivateKey {
        path: PathBuf::from("id.ppk"),
        passphrase: passphrase.map(str::to_string),
    };
    for content in [FILE_0_1_0, FILE_0_1_1] {
        let dir = tempfile::tempdir().unwrap();
        let mut store = store_with(&dir, content);
        let with_both = SessionConfig {
            name: "new".into(),
            host: "new.local".into(),
            username: "joe".into(),
            auth: key(None),
            extra_password: Some("extra-secret".into()),
            ..Default::default()
        };
        store.upsert(SiteEntry::from_config(&with_both, "", &vault).unwrap()).unwrap();
        store.set_default_site_template(Some(SessionConfig {
            auth: key(Some("template-secret")),
            ..with_both
        }));
        store.save().unwrap();

        let text = std::fs::read_to_string(store.path()).unwrap();
        for secret in ["extra-secret", "template-secret", MASTER] {
            assert!(!text.contains(secret), "{secret} written in plaintext");
        }
        let new: Value = serde_json::from_str(&text).unwrap();
        let old: Value = serde_json::from_str(content).unwrap();
        for (field, value) in object(&old) {
            match field.as_str() {
                "version" => assert_eq!(new[field], 2),
                "secrets_unified" => {}
                "default_site_template" => assert_same_fields(&new[field], value),
                "sites" => {
                    let (sites, before) = (new[field].as_array().unwrap(), value.as_array().unwrap());
                    let (added, untouched) = sites.split_last().unwrap();
                    assert_eq!(untouched, before);
                    assert_same_fields(added, &before[0]);
                    assert_eq!(added["auth_kind"], "PrivateKey");
                    assert_eq!(added["private_key_path"], "id.ppk");
                    assert_same_fields(&added["encrypted_password"], &before[0]["encrypted_password"]);
                }
                _ => assert_eq!(&new[field], value, "{field}"),
            }
        }
        let added: Vec<_> = object(&new).keys().filter(|name| old.get(name).is_none()).collect();
        assert!(added.is_empty(), "{added:?}");

        let backup = dir.path().join("sites.json.before-0.1.1");
        assert_eq!(backup.exists(), content == FILE_0_1_0);
    }
}
