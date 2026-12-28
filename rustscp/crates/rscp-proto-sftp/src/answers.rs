//! Credentials typed by the user: telling passwords from one-time codes, and replaying the answers
//! when a dropped session is re-established.

use async_trait::async_trait;
use rscp_core::{
    AuthPromptKind, AuthPromptRequest, HostKeyDecision, HostKeyInfo, HostKeyVerifier,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// What a server prompt asks for, without the account it refers to
/// (`Password for bob@otp-gateway:` asks for a password, whatever the host is called).
fn prompt_subject(label: &str) -> String {
    let lower = label.to_lowercase();
    match lower.split_once(" for ") {
        Some((subject, _)) => subject.to_string(),
        None => lower,
    }
}

/// `true` when a server prompt asks for a second factor rather than for the account password.
pub(crate) fn is_one_time_code_prompt(label: &str) -> bool {
    const PARTS: &[&str] = &[
        "one-time",
        "one time",
        "onetime",
        "code",
        "token",
        "verification",
        "authenticator",
        "factor",
        "challenge",
        "response",
        "securid",
        "yubikey",
    ];
    const WORDS: &[&str] = &["otp", "totp", "hotp", "oath", "pin", "sms", "2fa", "mfa", "duo"];

    let subject = prompt_subject(label);
    PARTS.iter().any(|part| subject.contains(part))
        || subject
            .split(|c: char| !c.is_alphanumeric())
            .any(|word| WORDS.contains(&word))
}

/// `true` only when the prompt clearly asks for the account password, so its answer may be reused.
fn is_password_prompt(label: &str) -> bool {
    prompt_subject(label).contains("password") && !is_one_time_code_prompt(label)
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct AnswerKey {
    kind: AuthPromptKind,
    host: String,
    port: u16,
    username: String,
    key_file: String,
}

impl AnswerKey {
    /// `None` for prompts whose answer must not be reused.
    fn for_request(request: &AuthPromptRequest) -> Option<Self> {
        let kind = match request.kind {
            AuthPromptKind::KeyboardInteractive => match request.fields.as_slice() {
                // Many servers ask for the plain password this way.
                [field] if !field.echo && is_password_prompt(&field.label) => {
                    AuthPromptKind::Password
                }
                _ => return None,
            },
            other => other,
        };
        let key_file = if kind == AuthPromptKind::Passphrase {
            request.instructions.clone()
        } else {
            String::new()
        };
        Some(Self {
            kind,
            host: request.host.clone(),
            port: request.port,
            username: request.username.clone(),
            key_file,
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// User names, passwords and passphrases typed during one session. Kept in memory only and
/// dropped with the session; one-time codes are never stored.
#[derive(Clone, Default)]
pub struct AnswerCache(Arc<Mutex<HashMap<AnswerKey, String>>>);

/// Verifier for one connection attempt that answers prompts from an [`AnswerCache`] before asking
/// the user. Every cached answer is used once per attempt: a second prompt for the same credential
/// means the server refused it.
pub struct ReplayingVerifier {
    inner: Arc<dyn HostKeyVerifier>,
    cache: AnswerCache,
    asked: Mutex<HashSet<AnswerKey>>,
    cancelled: AtomicBool,
    /// Only the answers in the cache are given, and they stay there.
    quiet: bool,
}

impl ReplayingVerifier {
    pub fn new(inner: Arc<dyn HostKeyVerifier>, cache: AnswerCache) -> Self {
        Self {
            inner,
            cache,
            asked: Mutex::new(HashSet::new()),
            cancelled: AtomicBool::new(false),
            quiet: false,
        }
    }

    /// For a further connection next to one that is logged in. The user is not asked for anything
    /// that is not in the cache, only `inner` still decides about host keys. A refusal says nothing
    /// about the answers, because the server may just have too many connections.
    pub fn without_questions(inner: Arc<dyn HostKeyVerifier>, cache: AnswerCache) -> Self {
        Self {
            quiet: true,
            ..Self::new(inner, cache)
        }
    }

    /// Forgets the answers used in this attempt after the server refused the login, so that the
    /// next reconnect asks again. A login the user cancelled (for example at the one-time code)
    /// says nothing about the password, which therefore stays cached.
    pub fn login_refused(&self) {
        if self.quiet || self.cancelled.load(Ordering::Relaxed) {
            return;
        }
        let mut answers = lock(&self.cache.0);
        for key in lock(&self.asked).iter() {
            answers.remove(key);
        }
    }

    async fn ask_user(&self, request: &AuthPromptRequest) -> Option<Vec<String>> {
        if self.quiet {
            return None;
        }
        let answers = self.inner.prompt_credentials(request).await;
        if answers.is_none() {
            self.cancelled.store(true, Ordering::Relaxed);
        }
        answers
    }
}

#[async_trait]
impl HostKeyVerifier for ReplayingVerifier {
    async fn verify(&self, info: &HostKeyInfo) -> HostKeyDecision {
        self.inner.verify(info).await
    }

    async fn prompt_credentials(&self, request: &AuthPromptRequest) -> Option<Vec<String>> {
        let Some(key) = AnswerKey::for_request(request) else {
            return self.ask_user(request).await;
        };
        if lock(&self.asked).insert(key.clone()) {
            if let Some(answer) = lock(&self.cache.0).get(&key) {
                return Some(vec![answer.clone()]);
            }
        } else if !self.quiet {
            lock(&self.cache.0).remove(&key);
        }
        let answers = self.ask_user(request).await;
        if let Some([answer]) = answers.as_deref() {
            lock(&self.cache.0).insert(key, answer.clone());
        }
        answers
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscp_core::AuthPromptField;
    use std::collections::VecDeque;

    struct Scripted {
        answers: Mutex<VecDeque<Option<&'static str>>>,
    }

    impl Scripted {
        fn new(answers: &[Option<&'static str>]) -> Arc<Self> {
            Arc::new(Self {
                answers: Mutex::new(answers.iter().copied().collect()),
            })
        }

        fn left(&self) -> usize {
            lock(&self.answers).len()
        }
    }

    #[async_trait]
    impl HostKeyVerifier for Scripted {
        async fn verify(&self, _info: &HostKeyInfo) -> HostKeyDecision {
            HostKeyDecision::AcceptOnce
        }

        async fn prompt_credentials(&self, _request: &AuthPromptRequest) -> Option<Vec<String>> {
            let next = lock(&self.answers).pop_front().expect("unexpected prompt");
            next.map(|answer| vec![answer.to_string()])
        }
    }

    fn request(kind: AuthPromptKind, label: &str) -> AuthPromptRequest {
        AuthPromptRequest {
            kind,
            host: "server".into(),
            port: 22,
            username: "bob".into(),
            instructions: String::new(),
            fields: vec![AuthPromptField {
                label: label.into(),
                echo: false,
            }],
            attempt: 0,
        }
    }

    #[test]
    fn one_time_codes_are_told_from_passwords() {
        for label in [
            "Verification code: ",
            "One-time password (OATH) for `bob': ",
            "Enter PASSCODE: ",
            "Password + OTP:",
            "Duo two-factor login for bob",
            "PIN:",
        ] {
            assert!(is_one_time_code_prompt(label), "{label}");
            assert!(!is_password_prompt(label), "{label}");
        }
        for label in ["Password: ", "bob's password:", "Password for bob@otp-gateway:"] {
            assert!(!is_one_time_code_prompt(label), "{label}");
            assert!(is_password_prompt(label), "{label}");
        }
        // A localized password prompt still gets the stored password, but is not cached.
        assert!(!is_one_time_code_prompt("Passwort: "));
        assert!(!is_password_prompt("Response: "));
    }

    #[tokio::test]
    async fn typed_password_is_replayed_once_per_connection() {
        let user = Scripted::new(&[Some("first"), Some("second")]);
        let cache = AnswerCache::default();
        let password = request(AuthPromptKind::Password, "Password");

        let initial = ReplayingVerifier::new(user.clone(), cache.clone());
        assert_eq!(initial.prompt_credentials(&password).await.unwrap(), ["first"]);

        // Reconnect: the cached answer is used, also when the server asks by keyboard-interactive.
        let again = ReplayingVerifier::new(user.clone(), cache.clone());
        let by_server = request(AuthPromptKind::KeyboardInteractive, "Password: ");
        assert_eq!(again.prompt_credentials(&by_server).await.unwrap(), ["first"]);
        assert_eq!(user.left(), 1);
        // Asked again within the same connection: the server refused it.
        assert_eq!(again.prompt_credentials(&password).await.unwrap(), ["second"]);

        let third = ReplayingVerifier::new(user.clone(), cache.clone());
        assert_eq!(third.prompt_credentials(&password).await.unwrap(), ["second"]);
    }

    #[tokio::test]
    async fn quiet_verifier_never_asks_and_never_forgets() {
        // Any further question fails the test.
        let user = Scripted::new(&[Some("secret")]);
        let cache = AnswerCache::default();
        let password = request(AuthPromptKind::Password, "Password");
        let initial = ReplayingVerifier::new(user.clone(), cache.clone());
        initial.prompt_credentials(&password).await.unwrap();

        for _connection in 0..2 {
            let quiet = ReplayingVerifier::without_questions(user.clone(), cache.clone());
            assert_eq!(quiet.prompt_credentials(&password).await.unwrap(), ["secret"]);
            assert!(quiet.prompt_credentials(&password).await.is_none());
            for (kind, label) in [
                (AuthPromptKind::KeyboardInteractive, "Verification code: "),
                (AuthPromptKind::Passphrase, "Passphrase"),
            ] {
                assert!(quiet.prompt_credentials(&request(kind, label)).await.is_none());
            }
            quiet.login_refused();
        }

        let reconnect = ReplayingVerifier::new(user.clone(), cache.clone());
        assert_eq!(reconnect.prompt_credentials(&password).await.unwrap(), ["secret"]);
    }

    #[tokio::test]
    async fn one_time_codes_are_never_replayed_and_cancelling_keeps_the_password() {
        let user = Scripted::new(&[Some("secret"), Some("123456"), None, Some("654321")]);
        let cache = AnswerCache::default();
        let password = request(AuthPromptKind::Password, "Password");
        let code = request(AuthPromptKind::KeyboardInteractive, "Verification code: ");

        let initial = ReplayingVerifier::new(user.clone(), cache.clone());
        initial.prompt_credentials(&password).await.unwrap();
        initial.prompt_credentials(&code).await.unwrap();

        let cancelled = ReplayingVerifier::new(user.clone(), cache.clone());
        assert_eq!(cancelled.prompt_credentials(&password).await.unwrap(), ["secret"]);
        assert!(cancelled.prompt_credentials(&code).await.is_none());
        cancelled.login_refused();

        let refused = ReplayingVerifier::new(user.clone(), cache.clone());
        assert_eq!(refused.prompt_credentials(&password).await.unwrap(), ["secret"]);
        assert_eq!(refused.prompt_credentials(&code).await.unwrap(), ["654321"]);
        refused.login_refused();
        assert!(lock(&cache.0).is_empty());
    }
}
