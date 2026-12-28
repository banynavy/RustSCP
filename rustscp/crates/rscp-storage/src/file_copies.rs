//! Copies that are kept of the site file: the last one of version 0.1.0 and the damaged ones. Their
//! secrets have to follow a new Master Password, or they could be read without it.

use crate::error::{StorageError, StorageResult};
use crate::shared_file::{read_optional, sibling, DAMAGED_SUFFIX};
use crate::sites::{atomic_write, SiteFile, OLD_VERSION_SUFFIX};
use crate::vault::{EncryptedBlob, Vault};
use std::collections::HashMap;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};

/// What took the place of each secret, `None` for those that stay as they are.
pub(crate) type Outcomes = HashMap<EncryptedBlob, Option<EncryptedBlob>>;

/// Names of the secrets that old versions wrote in plaintext into the template for new sites.
const PLAIN_SECRETS: [&str; 6] =
    ["Password", "BearerToken", "password", "passphrase", "secret_key", "session_token"];

const VERIFIER: &[u8] = b"\"master_password_verifier\"";
/// Tells, as in the site file, that all secrets are under the Master Password of the verifier. So a
/// finished copy is known without decrypting anything.
const UNIFIED: &[u8] = b"\"secrets_unified\"";

/// What happens to a secret in a copy.
#[derive(Clone)]
enum Fate {
    /// It is under the Master Password already.
    Protected,
    Renewed(EncryptedBlob),
    /// The site file has it as well, with secrets that could not be opened. The user is told about
    /// those sites, but maybe this is one of them.
    Doubtful,
    /// None of the keys opens it.
    Unopened,
}

/// Re-encrypts the secrets that `keys` open in the copies of the site file `path` for `target`, the
/// vault of its Master Password. `file` is the content of the site file, and `outcomes` tells about
/// the secrets there. Returns the copies that may still have secrets which open without that Master
/// Password, and why.
///
/// The caller holds the lock of the site file, which is not touched here. Without the lock nothing
/// is written, and its error in `writable` is the reason for the copies that would need it.
pub(crate) fn protect_copies(
    path: &Path,
    file: &SiteFile,
    keys: &[&Vault],
    target: &Vault,
    outcomes: &mut Outcomes,
    writable: Result<(), &StorageError>,
) -> Vec<(PathBuf, StorageError)> {
    let Some(verifier) = &file.master_password_verifier else {
        return Vec::new();
    };
    let copies = match find_copies(path) {
        Ok(copies) => copies,
        Err(error) => return vec![(sibling(path, OLD_VERSION_SUFFIX), error.into())],
    };
    if copies.is_empty() {
        return Vec::new();
    }
    let mut distinct_keys: Vec<&Vault> = Vec::new();
    for key in keys.iter().copied().chain([target]) {
        // A locked vault would perhaps ask for the Master Password.
        if key.is_unlocked() && !distinct_keys.iter().any(|known| known.has_key_of(key)) {
            distinct_keys.push(key);
        }
    }
    let mut fates = HashMap::from([(verifier.clone(), Fate::Protected)]);
    for (blob, outcome) in outcomes.iter() {
        let fate = match outcome {
            Some(renewed) => {
                fates.insert(renewed.clone(), Fate::Protected);
                Fate::Renewed(renewed.clone())
            }
            None if file.secrets_unified => Fate::Protected,
            None => Fate::Doubtful,
        };
        fates.insert(blob.clone(), fate);
    }
    let mut renew = |blob: &EncryptedBlob| -> StorageResult<Fate> {
        if let Some(fate) = fates.get(blob) {
            return Ok(fate.clone());
        }
        let opened =
            distinct_keys.iter().find_map(|key| Some((*key, key.decrypt_own(blob).ok()?)));
        let fate = match opened {
            Some((key, _)) if key.has_key_of(target) => Fate::Protected,
            Some((_, plain)) => {
                let renewed = target.encrypt(&plain)?;
                outcomes.insert(blob.clone(), Some(renewed.clone()));
                Fate::Renewed(renewed)
            }
            None => Fate::Unopened,
        };
        fates.insert(blob.clone(), fate.clone());
        Ok(fate)
    };
    let mut unprotected = Vec::new();
    for copy in copies {
        if let Err(error) = protect_copy(&copy, verifier, &mut renew, writable) {
            tracing::warn!(copy = %copy.display(), %error, "Copy of the site file may have readable secrets");
            unprotected.push((copy, error));
        }
    }
    unprotected
}

fn find_copies(path: &Path) -> io::Result<Vec<PathBuf>> {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    let prefixes = [OLD_VERSION_SUFFIX, DAMAGED_SUFFIX].map(|suffix| format!("{name}.{suffix}"));
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut copies = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if prefixes.iter().any(|prefix| name.starts_with(prefix.as_str()))
            && !name.ends_with(".lock")
            && entry.path().is_file()
        {
            copies.push(entry.path());
        }
    }
    copies.sort();
    Ok(copies)
}

type Renew<'a> = dyn FnMut(&EncryptedBlob) -> StorageResult<Fate> + 'a;

fn protect_copy(
    copy: &Path,
    verifier: &EncryptedBlob,
    renew: &mut Renew,
    writable: Result<(), &StorageError>,
) -> StorageResult<()> {
    let Some(old) = read_optional(copy)? else {
        return Ok(());
    };
    let new = renew_copy(&old, verifier, renew)?;
    if new.text != old {
        let written =
            writable.map_err(StorageError::again).and_then(|()| atomic_write(copy, &new.text));
        match written {
            // The secrets are protected, it only takes the time to find that out again.
            Err(error) if !new.secrets_changed => {
                tracing::debug!(copy = %copy.display(), %error, "Cannot mark the copy as protected");
            }
            written => written?,
        }
    }
    if new.exposed {
        return Err(StorageError::DecryptionFailed);
    }
    Ok(())
}

struct RenewedCopy {
    text: Vec<u8>,
    secrets_changed: bool,
    /// There is a secret that stays as it is and is not under the Master Password, or nobody can
    /// tell because it has to be repaired by hand first.
    exposed: bool,
}

/// Protects the text of a copy with the Master Password that `verifier` belongs to.
fn renew_copy(
    old: &[u8],
    verifier: &EncryptedBlob,
    renew: &mut Renew,
) -> StorageResult<RenewedCopy> {
    let own_verifier = stored_verifier(old);
    let own = own_verifier.as_ref().map(|(_, blob)| blob);
    let is_unified = find_value(old, UNIFIED).is_some_and(|i| old[i..].starts_with(b"true"));
    if is_unified && own == Some(verifier) {
        return Ok(RenewedCopy {
            text: old.to_vec(),
            secrets_changed: false,
            exposed: false,
        });
    }
    // Under another Master Password that is not known: no need to try every secret.
    let is_foreign = match own.filter(|_| is_unified) {
        Some(own) => matches!(renew(own)?, Fate::Unopened),
        None => false,
    };
    let verifier_start = own_verifier.as_ref().map(|(range, _)| range.start);
    let secrets = renew_secrets(old, verifier_start, &mut |blob| {
        if is_foreign {
            Ok(Fate::Unopened)
        } else {
            renew(blob)
        }
    })?;

    let mut text = secrets.text;
    blank_plain_secrets(&mut text);
    let secrets_changed = text != old;
    let exposed = secrets.any_unopened || secrets.any_damaged;
    let is_complete = secrets.any && !exposed && !secrets.any_doubtful;
    // The verifier of another Master Password stays as long as there may be secrets under that.
    let replaces_verifier = is_complete
        || (secrets.any_renewed
            && match own {
                Some(own) => !matches!(renew(own)?, Fate::Unopened),
                None => true,
            });
    if replaces_verifier {
        set_verifier(&mut text, verifier)?;
        set_unified(&mut text, is_complete);
    }
    Ok(RenewedCopy {
        text,
        secrets_changed,
        exposed,
    })
}

struct RenewedSecrets {
    text: Vec<u8>,
    any: bool,
    any_renewed: bool,
    any_doubtful: bool,
    any_unopened: bool,
    /// There is a secret that nobody can decrypt without repairing it by hand.
    any_damaged: bool,
}

/// Replaces the secrets in the text of a file, which does not have to be valid JSON. The blob at
/// `verifier_start` is none of them.
fn renew_secrets(
    text: &[u8],
    verifier_start: Option<usize>,
    renew: &mut Renew,
) -> StorageResult<RenewedSecrets> {
    const MARK: &[u8] = b"\"ciphertext_b64\"";
    let mut result = RenewedSecrets {
        text: Vec::with_capacity(text.len()),
        any: false,
        any_renewed: false,
        any_doubtful: false,
        any_unopened: false,
        any_damaged: false,
    };
    let mut done = 0;
    while let Some(mark) = find(text, MARK, done) {
        let mark_end = mark + MARK.len();
        // There are no other braces within a secret.
        let start = text[done..mark].iter().rposition(|b| *b == b'{').map_or(mark, |i| done + i);
        let brace = find(text, b"}", mark_end);
        let end = brace.map_or(text.len(), |i| i + 1);
        if verifier_start == Some(start) {
            result.text.extend_from_slice(&text[done..end]);
            done = end;
            continue;
        }
        let object = &text[start..end];
        let whole = parse_blob(object, if brace.is_some() { "" } else { "}" });
        let is_whole = whole.is_some();
        // Only the closing quote may be missing at the end of the file.
        let fate = match whole.or_else(|| parse_blob(object, "\"}")) {
            Some(blob) => Some(renew(&blob)?),
            None => None,
        };
        result.any = true;
        let (keep_until, next) = match &fate {
            Some(Fate::Renewed(_)) => (start, end),
            Some(Fate::Protected) => (end, end),
            Some(Fate::Doubtful) => {
                result.any_doubtful = true;
                (end, end)
            }
            Some(Fate::Unopened) if is_whole => {
                result.any_unopened = true;
                (end, end)
            }
            // Stays, as it can perhaps be repaired.
            _ if brace.is_some() => {
                result.any_damaged = true;
                (mark_end, mark_end)
            }
            // The file ends within the ciphertext. The rest of it opens nothing any more, but part of
            // the password could be calculated from it.
            _ => (mark_end, end),
        };
        result.text.extend_from_slice(&text[done..keep_until]);
        if let Some(Fate::Renewed(new)) = &fate {
            result.text.extend(to_json(new)?);
            result.any_renewed = true;
        }
        done = next;
    }
    result.text.extend_from_slice(&text[done..]);
    Ok(result)
}

/// Reads a secret of which `missing_end` was cut off. A file may be filled up with zeros after that.
fn parse_blob(object: &[u8], missing_end: &str) -> Option<EncryptedBlob> {
    let last = object.iter().rposition(|b| *b != 0 && !b.is_ascii_whitespace())?;
    serde_json::from_slice(&[&object[..=last], missing_end.as_bytes()].concat()).ok()
}

fn blank_plain_secrets(text: &mut Vec<u8>) {
    for name in PLAIN_SECRETS {
        let name = format!("\"{name}\"");
        let mut from = 0;
        while let Some(at) = find(text, name.as_bytes(), from) {
            from = at + name.len();
            let Some(quote) = value_after(text, from).filter(|i| text[*i] == b'"') else {
                continue;
            };
            let mut end = quote + 1;
            while end < text.len() && text[end] != b'"' {
                end += if text[end] == b'\\' { 2 } else { 1 };
            }
            let end = end.min(text.len());
            text.drain(quote + 1..end);
        }
    }
}

/// The verifier in the text and where it is, if it can be read.
fn stored_verifier(text: &[u8]) -> Option<(Range<usize>, EncryptedBlob)> {
    let start = find_value(text, VERIFIER).filter(|i| text[*i] == b'{')?;
    let end = find(text, b"}", start)? + 1;
    Some((start..end, parse_blob(&text[start..end], "")?))
}

/// Without the verifier, nobody would ask for the Master Password when the copy is used.
fn set_verifier(text: &mut Vec<u8>, verifier: &EncryptedBlob) -> StorageResult<()> {
    let json = to_json(verifier)?;
    if let Some((old, _)) = stored_verifier(text) {
        text.splice(old, json);
    } else if let Some(value) = find_value(text, VERIFIER) {
        // One that is damaged stays.
        if text[value..].starts_with(b"null") {
            text.splice(value..value + 4, json);
        }
    } else if let Some(brace) = skip_space(text, 0).filter(|i| text[*i] == b'{') {
        text.splice(brace + 1..brace + 1, [VERIFIER, b":", &json, b","].concat());
    }
    Ok(())
}

fn set_unified(text: &mut Vec<u8>, unified: bool) {
    let new: &[u8] = if unified { b"true" } else { b"false" };
    if let Some(value) = find_value(text, UNIFIED) {
        let values: [&[u8]; 2] = [b"true", b"false"];
        if let Some(old) = values.into_iter().find(|old| text[value..].starts_with(old)) {
            text.splice(value..value + old.len(), new.iter().copied());
        }
    } else if let Some((verifier, _)) = stored_verifier(text).filter(|_| unified) {
        text.splice(verifier.end..verifier.end, [b",", UNIFIED, b":", new].concat());
    }
}

fn to_json(blob: &EncryptedBlob) -> StorageResult<Vec<u8>> {
    serde_json::to_vec(blob).map_err(|e| StorageError::Serialization(e.to_string()))
}

fn find(text: &[u8], wanted: &[u8], from: usize) -> Option<usize> {
    text[from..].windows(wanted.len()).position(|part| part == wanted).map(|i| from + i)
}

fn skip_space(text: &[u8], from: usize) -> Option<usize> {
    text[from..].iter().position(|b| !b.is_ascii_whitespace()).map(|i| from + i)
}

/// Where the value of the first setting with this name in quotes starts.
fn find_value(text: &[u8], name: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = find(text, name, from) {
        from = at + name.len();
        // Otherwise this is a text.
        if let Some(value) = value_after(text, from) {
            return Some(value);
        }
    }
    None
}

/// Where the value of the setting starts whose name ends at `name_end`.
fn value_after(text: &[u8], name_end: usize) -> Option<usize> {
    let colon = skip_space(text, name_end).filter(|i| text[*i] == b':')?;
    skip_space(text, colon + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn blob(secret: &str) -> EncryptedBlob {
        EncryptedBlob {
            version: 1,
            salt_b64: format!("salt+{secret}/=="),
            nonce_b64: "nonce".into(),
            ciphertext_b64: format!("cipher+{secret}/=="),
        }
    }

    /// `old...` gets re-encrypted, `new...` and the verifier are under the Master Password, and
    /// everything else is under an unknown key. Returns the text and whether it is exposed.
    fn protect(text: &str) -> (String, bool) {
        let renewed = renew_copy(text.as_bytes(), &blob("verifier"), &mut |found| {
            let secret = found.salt_b64.trim_start_matches("salt+").trim_end_matches("/==");
            assert_ne!(secret, "untouched");
            Ok(match secret.strip_prefix("old") {
                _ if *found != blob(secret) => Fate::Unopened,
                Some(name) => Fate::Renewed(blob(&format!("new{name}"))),
                None if secret.starts_with("new") || secret == "verifier" => Fate::Protected,
                None if secret == "doubtful" => Fate::Doubtful,
                None => Fate::Unopened,
            })
        })
        .unwrap();
        (String::from_utf8(renewed.text).unwrap(), renewed.exposed)
    }

    fn file(secrets: [&str; 2], plain: &str, verifier: Value) -> Value {
        json!({
            "version": 1,
            "sites": [
                {
                    "name": "master_password_verifier",
                    "auth_kind": "Password",
                    "encrypted_password": blob(secrets[0]),
                },
                {
                    "note": "{ \"password\": \"kept\", \"ciphertext_b64\": \"kept\" }",
                    "encrypted_password": null,
                    "encrypted_tunnel_secret": blob(secrets[1]),
                },
            ],
            "default_site_template": {
                "auth": { "Password": plain },
                "proxy": { "Socks5": { "username": "joe", "password": plain } },
                "ssh_tunnel": { "auth": { "PrivateKey": { "path": "id", "passphrase": null } } },
            },
            "master_password_verifier": verifier,
        })
    }

    fn unified(mut file: Value) -> Value {
        file["secrets_unified"] = json!(true);
        file
    }

    fn assert_protected(old: &Value, new: &Value, exposed: bool) {
        for text in [old.to_string(), serde_json::to_string_pretty(old).unwrap()] {
            let (text, is_exposed) = protect(&text);
            assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), *new);
            assert_eq!(is_exposed, exposed, "{text}");
        }
    }

    #[test]
    fn only_the_secrets_of_a_copy_change() {
        let verifier = || json!(blob("verifier"));
        let new = unified(file(["new1", "new2"], "", verifier()));
        assert_protected(&file(["old1", "old2"], "pw \\\" }", Value::Null), &new, false);
        // Every secret is under the new Master Password, so no other one is needed.
        for other in ["old", "unknown"] {
            let old = file(["old1", "old2"], "", json!(blob(other)));
            assert_protected(&old, &new, false);
        }
        // Older files have no verifier.
        let old = json!({ "sites": [blob("old")] });
        let sites = json!({ "sites": [blob("new")], "master_password_verifier": verifier() });
        assert_protected(&old, &unified(sites), false);

        // Nothing to do, not even in the format. The secrets are not looked at.
        let done = unified(file(["untouched", "untouched"], "", verifier()));
        let done = serde_json::to_string_pretty(&done).unwrap();
        assert_eq!(protect(&done), (done, false));
        // Finished by a version without the mark.
        assert_protected(&file(["new1", "new2"], "", verifier()), &new, false);
        let empty = json!({ "sites": [], "master_password_verifier": blob("unknown") });
        assert_protected(&empty, &empty, false);
    }

    #[test]
    fn copy_with_secrets_that_stay_open_is_never_finished() {
        let verifier = || json!(blob("verifier"));
        for (other, exposed) in [("unknown", true), ("doubtful", false)] {
            let new = file(["new1", other], "", verifier());
            assert_protected(&file(["old1", other], "pw", Value::Null), &new, exposed);
            assert_protected(&file(["old1", other], "", json!(blob("old"))), &new, exposed);
            assert_protected(&new, &new, exposed);
            // Those of another Master Password need its verifier.
            let old = file(["old1", other], "", json!(blob("unknown")));
            let new = file(["new1", other], "", json!(blob("unknown")));
            assert_protected(&old, &new, exposed);
        }

        // Finished for a Master Password that is not known any more.
        let foreign = unified(file(["untouched", "untouched"], "", json!(blob("unknown"))));
        assert_protected(&foreign, &foreign, true);
        // Finished for the one before, but damaged since then.
        let old = unified(file(["old1", "old2"], "", json!(blob("old")))).to_string();
        let (quoted, unquoted) = ("\"cipher+old2/==\"", "cipher+old2/==");
        let (text, exposed) = protect(&old.replace(quoted, unquoted));
        let mut new = unified(file(["new1", "old2"], "", verifier()));
        new["secrets_unified"] = json!(false);
        let repaired = text.replace(unquoted, quoted);
        assert_eq!(serde_json::from_str::<Value>(&repaired).unwrap(), new);
        assert!(exposed);
    }

    #[test]
    fn secrets_of_a_damaged_copy_change_as_well() {
        let secret = |name: &str| serde_json::to_string(&blob(name)).unwrap();
        let verifier = format!("\"master_password_verifier\":{},", secret("verifier"));
        let start = |name: &str| format!("\"sites\": [ oops, {}, ", secret(name));
        let new_start = format!("{{{verifier}{}", start("new1"));
        let finished = format!("{{{verifier}\"secrets_unified\":true,{}", start("new1"));
        for (name, kept) in [("old2", "new2"), ("new2", "new2")] {
            let old = secret(name);
            for (cut_off, zeros) in [(1, ""), (2, ""), (1, "\n\0\0\0")] {
                let text = format!("{{{}{}{zeros}", start("old1"), &old[..old.len() - cut_off]);
                let (text, exposed) = protect(&text);
                let kept = secret(kept);
                assert!(text.starts_with(&format!("{finished}{}", &kept[..kept.len() - 2])));
                assert!(!exposed, "{text}");
            }
        }

        // The end of the file is within a secret under an unknown key or within a ciphertext.
        let unknown = secret("unknown");
        let unknown = &unknown[..unknown.len() - 1];
        let text = format!("{{{}{unknown}", start("old1"));
        assert_eq!(protect(&text), (format!("{new_start}{unknown}"), true));
        let text = format!("{{{}{}", start("old1"), &unknown[..unknown.len() - 6]);
        let (text, exposed) = protect(&text);
        assert!(text.ends_with("\"nonce_b64\":\"nonce\",\"ciphertext_b64\"") && !exposed, "{text}");

        // A damaged secret in the middle stays, and those after it are found.
        let broken = secret("old2").replace(":\"cipher", ":cipher");
        let text = format!("{{{}{broken}, {}", start("old1"), secret("old3"));
        assert_eq!(protect(&text), (format!("{new_start}{broken}, {}", secret("new3")), true));
    }

    #[test]
    fn copies_are_told_from_the_file_itself() {
        let dir = tempfile::tempdir().unwrap();
        let copies = ["sites.json.before-0.1.1", "sites.json.damaged-20261226-101010-123"];
        for name in copies.into_iter().chain([
            "sites.json",
            "sites.json.lock",
            "sites.json.before-0.1.1.lock",
            "sites.json.tmp.1",
            "sites.json.bak",
            "known_hosts.json.damaged-20261226-101010-123",
        ]) {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        let found = find_copies(&dir.path().join("sites.json")).unwrap();
        assert_eq!(found, copies.map(|name| dir.path().join(name)));
    }
}
