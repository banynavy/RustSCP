//! What the user is asked for on the console while a program that may be a scheduled task runs.

use async_trait::async_trait;
use rscp_core::{
    AuthPromptKind, AuthPromptRequest, HostKeyDecision, HostKeyInfo, HostKeyVerifier,
};
use rscp_script::{decode_script, AnswerLimit};
use rscp_storage::{HostKeyStatus, KnownHostsStore, MasterPasswordPrompt};
use std::collections::HashSet;
use std::io::{self, BufRead, IsTerminal};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Asks a question and returns the line that was typed, which is shown meanwhile only if the
/// parameter is `true`. An error tells why there is no answer.
pub type AskFn = Arc<dyn Fn(&str, bool) -> Result<String, String> + Send + Sync>;

/// Questions on the console, each of which waits as long as `limit` tells.
pub fn console_questions(limit: AnswerLimit) -> AskFn {
    Arc::new(move |question, echo| read_answer(question, echo, &limit))
}

/// Asks for a Master Password on the console, which `question` tells apart from other ones.
pub fn master_password_prompt(
    question: &'static str,
    never_ask: bool,
    limit: AnswerLimit,
) -> Arc<MasterPasswordPrompt> {
    const MAX_ATTEMPTS: u32 = 3;
    Arc::new(move |wrong_answers| {
        if never_ask {
            return Err("interactive input is turned off (/nointeractiveinput)".into());
        }
        if wrong_answers > 0 {
            eprintln!("The Master Password is incorrect.");
        }
        if wrong_answers >= MAX_ATTEMPTS {
            return Err(format!("{MAX_ATTEMPTS} incorrect passwords were entered"));
        }
        match read_answer(question, false, &limit)? {
            password if password.is_empty() => Err("no password was entered".into()),
            password => Ok(password),
        }
    })
}

/// Takes a Master Password from the first line of a file instead of asking for it.
pub fn master_password_from_file(path: PathBuf) -> Arc<MasterPasswordPrompt> {
    Arc::new(move |wrong_answers| {
        if wrong_answers > 0 {
            return Err("the Master Password in the file is incorrect".into());
        }
        // The name is not in the message, it could be the password given by mistake.
        let text = std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| decode_script(&bytes).map_err(|e| e.to_string()))
            .map_err(|e| format!("the file with the Master Password cannot be read: {e}"))?;
        match text.lines().next() {
            Some(password) if !password.is_empty() => Ok(password.to_string()),
            _ => Err("the first line of the file with the Master Password is empty".into()),
        }
    })
}

/// Asks the user about host keys that `keys` refuses only because they are not known, and for what
/// is missing to log in.
pub struct ConsoleVerifier {
    keys: Arc<dyn HostKeyVerifier>,
    /// Where accepted keys are saved. Without it, there are no questions about them.
    known_hosts: Option<Arc<KnownHostsStore>>,
    ask: AskFn,
    /// Host, port and fingerprint of keys that are not saved. A lost connection is not worth
    /// another question.
    accepted_once: Mutex<HashSet<(String, u16, String)>>,
    /// Logins that the user has given something for.
    asked: Mutex<HashSet<(AuthPromptKind, String, u16, String)>>,
}

impl ConsoleVerifier {
    pub fn new(
        keys: Arc<dyn HostKeyVerifier>,
        known_hosts: Option<Arc<KnownHostsStore>>,
        ask: AskFn,
    ) -> Self {
        Self {
            keys,
            known_hosts,
            ask,
            accepted_once: Mutex::default(),
            asked: Mutex::default(),
        }
    }
}

#[async_trait]
impl HostKeyVerifier for ConsoleVerifier {
    async fn verify(&self, info: &HostKeyInfo) -> HostKeyDecision {
        let decision = self.keys.verify(info).await;
        let Some(store) = self.known_hosts.clone() else {
            return decision;
        };
        if decision != HostKeyDecision::Reject {
            return decision;
        }
        let key = (info.host.clone(), info.port, info.sha256_fingerprint.clone());
        if self.accepted_once.lock().expect("keys lock").contains(&key) {
            return HostKeyDecision::AcceptOnce;
        }
        match saved_status(&store, info) {
            HostKeyStatus::Trusted => return HostKeyDecision::AcceptOnce,
            HostKeyStatus::Mismatch {
                expected_fingerprint,
            } => {
                eprintln!("{}", printable(&changed_key_warning(info, &expected_fingerprint)));
                return HostKeyDecision::Reject;
            }
            HostKeyStatus::Unknown => {}
        }
        let (ask, info) = (self.ask.clone(), info.clone());
        let decision = tokio::task::spawn_blocking(move || ask_about_key(&ask, &store, &info))
            .await
            .unwrap_or(HostKeyDecision::Reject);
        if decision == HostKeyDecision::AcceptOnce {
            self.accepted_once.lock().expect("keys lock").insert(key);
        }
        decision
    }

    async fn prompt_credentials(&self, request: &AuthPromptRequest) -> Option<Vec<String>> {
        let kind = match request.kind {
            // Many servers take the same password both ways, one after the other.
            AuthPromptKind::KeyboardInteractive => AuthPromptKind::Password,
            kind => kind,
        };
        let login = (kind, request.host.clone(), request.port, request.username.clone());
        {
            let mut asked = self.asked.lock().expect("logins lock");
            // Like in the original, nobody is asked for a better password than the stored one.
            if request.attempt > 0 && !asked.contains(&login) {
                return None;
            }
            asked.insert(login);
        }
        let (ask, request) = (self.ask.clone(), request.clone());
        let answers = tokio::task::spawn_blocking(move || ask_credentials(&ask, &request)).await;
        answers.ok().flatten()
    }
}

/// Status of a key, also by what was accepted in another window since `store` was loaded.
fn saved_status(store: &KnownHostsStore, info: &HostKeyInfo) -> HostKeyStatus {
    let status = store.check(info);
    match KnownHostsStore::load(store.path()).map(|saved| saved.check(info)) {
        Ok(saved) if status == HostKeyStatus::Unknown || saved == HostKeyStatus::Trusted => saved,
        _ => status,
    }
}

fn changed_key_warning(info: &HostKeyInfo, expected_fingerprint: &str) -> String {
    format!(
        "WARNING: The host key of {}:{} is not the one that was accepted before. Either the \
         administrator has changed it, or another computer pretends to be the server.\n  \
         Accepted before: {expected_fingerprint}\n  \
         Got now: {} {}\n\
         The connection is refused. Once you have made sure that the new key is right, accept it \
         in the window of RustSCP. A script can also give the fingerprint of the key that it \
         expects, by -hostkey= of the command 'open' or by ;fingerprint= after the user name in a \
         session URL.",
        info.host, info.port, info.algorithm, info.sha256_fingerprint
    )
}

fn ask_about_key(ask: &AskFn, store: &KnownHostsStore, info: &HostKeyInfo) -> HostKeyDecision {
    let mut question = format!(
        "The host key of {}:{} is not known yet. Make sure that it is the one of your server:\n  \
         {} {}\n",
        info.host, info.port, info.algorithm, info.sha256_fingerprint
    );
    loop {
        question.push_str("(A)ccept and save, accept (O)nce, (C)ancel: ");
        let answer = match ask(&printable(&question), true) {
            Ok(answer) => answer,
            Err(reason) => {
                eprintln!("The host key was not accepted: {reason}.");
                return HostKeyDecision::Reject;
            }
        };
        match answer.trim().to_ascii_lowercase().as_str() {
            "a" | "accept" => {
                return match store.trust(info) {
                    Ok(()) => HostKeyDecision::AcceptAndSave,
                    Err(e) => {
                        eprintln!("The host key is accepted only now, it could not be saved: {e}");
                        HostKeyDecision::AcceptOnce
                    }
                }
            }
            "o" | "once" => return HostKeyDecision::AcceptOnce,
            "c" | "cancel" => return HostKeyDecision::Reject,
            _ => question.clear(),
        }
    }
}

fn ask_credentials(ask: &AskFn, request: &AuthPromptRequest) -> Option<Vec<String>> {
    let account = format!("{}@{}", request.username, request.host);
    let mut intro = match request.kind {
        // It has only the path of the key, which is in the question.
        AuthPromptKind::Passphrase => String::new(),
        // The server can ask anything, so it is told first who is asking.
        AuthPromptKind::KeyboardInteractive => format!("{account}\n{}", request.instructions),
        AuthPromptKind::UserName | AuthPromptKind::Password => request.instructions.clone(),
    };
    if request.attempt > 0 {
        intro = format!("The last answer was refused.\n{intro}");
    }
    let mut answers = Vec::new();
    for field in &request.fields {
        let label = match request.kind {
            AuthPromptKind::UserName => format!("User name for {}:", request.host),
            AuthPromptKind::Password => format!("Password for {account}:"),
            AuthPromptKind::Passphrase => format!("Passphrase for key {}:", request.instructions),
            AuthPromptKind::KeyboardInteractive => field.label.trim_end().to_string(),
        };
        let intro = std::mem::take(&mut intro);
        let question = match intro.trim() {
            "" => format!("{label} "),
            intro => format!("{intro}\n{label} "),
        };
        match ask(&printable(&question), field.echo) {
            Ok(answer) if !answer.is_empty() => answers.push(answer),
            Ok(_) => {
                eprintln!("Nothing was entered.");
                return None;
            }
            Err(reason) => {
                eprintln!("Nothing was entered: {reason}.");
                return None;
            }
        }
    }
    Some(answers)
}

/// Texts of a server must not control the terminal.
fn printable(text: &str) -> String {
    text.chars().filter(|ch| *ch == '\n' || !ch.is_control()).collect()
}

/// Asks on the console and reads a line from it.
fn read_answer(question: &str, echo: bool, limit: &AnswerLimit) -> Result<String, String> {
    const NO_CONSOLE: &str = "the standard input is redirected or is not an interactive console";
    if !io::stdin().is_terminal() {
        return Err(NO_CONSOLE.into());
    }
    let hidden = if echo { None } else { Some(HiddenInput::start().ok_or(NO_CONSOLE)?) };
    // The standard output may be redirected.
    eprint!("{question}");
    let mut line = String::new();
    let read = limit.wait().map(|()| io::stdin().lock().read_line(&mut line));
    // Otherwise the console has shown the end of the line.
    if hidden.is_some() || read.is_err() {
        eprintln!();
    }
    drop(hidden);
    match read {
        Ok(Ok(n)) if n > 0 => Ok(line.trim_end_matches(['\r', '\n']).to_string()),
        Ok(_) => Err("the standard input was closed".into()),
        Err(reason) => Err(format!(
            "{reason}. Run it in a console and type the answer there. Use /nointeractiveinput if \
             it should not wait for that"
        )),
    }
}

/// The console does not show what is typed until this is dropped.
struct HiddenInput;

#[cfg(windows)]
mod mode {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicU32, Ordering};

    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const ENABLE_PROCESSED_INPUT: u32 = 0x1;
    const ENABLE_LINE_INPUT: u32 = 0x2;
    const ENABLE_ECHO_INPUT: u32 = 0x4;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(kind: u32) -> *mut c_void;
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    static ORIGINAL_MODE: AtomicU32 = AtomicU32::new(0);

    /// Ctrl-C ends the program, but the mode of the console would outlive it.
    unsafe extern "system" fn restore_on_break(_event: u32) -> i32 {
        // SAFETY: both functions accept any handle and only return an error for an invalid one.
        unsafe { SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), ORIGINAL_MODE.load(Ordering::SeqCst)) };
        0
    }

    /// Returns `false` when the standard input is not a console.
    pub fn hide_input() -> bool {
        let mut mode = 0;
        // SAFETY: `mode` is valid for the call, the handler is a function that is never unloaded,
        // and an invalid handle only makes the functions fail.
        unsafe {
            let handle = GetStdHandle(STD_INPUT_HANDLE);
            if GetConsoleMode(handle, &mut mode) == 0 {
                return false;
            }
            ORIGINAL_MODE.store(mode, Ordering::SeqCst);
            SetConsoleCtrlHandler(Some(restore_on_break), 1);
            let hidden = (mode | ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT) & !ENABLE_ECHO_INPUT;
            if SetConsoleMode(handle, hidden) == 0 {
                show_input();
                return false;
            }
        }
        true
    }

    pub fn show_input() {
        // SAFETY: see `hide_input`.
        unsafe {
            restore_on_break(0);
            SetConsoleCtrlHandler(Some(restore_on_break), 0);
        }
    }
}

#[cfg(windows)]
impl HiddenInput {
    fn start() -> Option<Self> {
        mode::hide_input().then_some(Self)
    }
}

#[cfg(windows)]
impl Drop for HiddenInput {
    fn drop(&mut self) {
        mode::show_input();
    }
}

#[cfg(not(windows))]
impl HiddenInput {
    fn stty(setting: &str) -> bool {
        std::process::Command::new("stty")
            .arg(setting)
            .status()
            .is_ok_and(|status| status.success())
    }

    fn start() -> Option<Self> {
        Self::stty("-echo").then_some(Self)
    }
}

#[cfg(not(windows))]
impl Drop for HiddenInput {
    fn drop(&mut self) {
        Self::stty("echo");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscp_core::{AcceptAllHostKeyVerifier, AuthPromptField};
    use rscp_storage::{StoreHostKeyVerifier, VerifyPolicy};

    /// Temporary directory of one test, deleted in the end.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let name = format!("rscp_console_{name}_{}", std::process::id());
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn known_hosts(&self) -> KnownHostsStore {
            KnownHostsStore::load(self.0.join("known_hosts.json")).unwrap()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    type Questions = Arc<Mutex<Vec<(String, bool)>>>;

    /// Gives one answer after the other. Then nobody is there any more.
    fn user(answers: &[&str]) -> (AskFn, Questions) {
        let answers: Vec<String> = answers.iter().rev().map(|a| a.to_string()).collect();
        let answers = Mutex::new(answers);
        let questions = Questions::default();
        let asked = questions.clone();
        let ask = move |question: &str, echo: bool| {
            asked.lock().unwrap().push((question.to_string(), echo));
            answers.lock().unwrap().pop().ok_or_else(|| "nobody is here".to_string())
        };
        (Arc::new(ask), questions)
    }

    fn verifier(store: KnownHostsStore, ask: AskFn) -> ConsoleVerifier {
        let store = Arc::new(store);
        let keys = StoreHostKeyVerifier::new(store.clone(), VerifyPolicy::Strict, None);
        ConsoleVerifier::new(Arc::new(keys), Some(store), ask)
    }

    fn key(fingerprint: &str) -> HostKeyInfo {
        HostKeyInfo {
            host: "example.com".into(),
            port: 2222,
            algorithm: "ssh-ed25519".into(),
            sha256_fingerprint: fingerprint.into(),
            key_base64: String::new(),
        }
    }

    fn login(kind: AuthPromptKind, attempt: u32) -> AuthPromptRequest {
        AuthPromptRequest {
            kind,
            host: "example.com".into(),
            port: 2222,
            username: "joe".into(),
            instructions: String::new(),
            fields: vec![AuthPromptField {
                label: "Password".into(),
                echo: false,
            }],
            attempt,
        }
    }

    #[tokio::test]
    async fn unknown_host_key_is_asked_and_saved() {
        let info = key("SHA256:one");
        for (answers, first, second, asked, is_saved) in [
            (
                &["A"][..],
                HostKeyDecision::AcceptAndSave,
                HostKeyDecision::AcceptOnce,
                1,
                true,
            ),
            // Not an answer.
            (
                &["", "yes?", "once"],
                HostKeyDecision::AcceptOnce,
                HostKeyDecision::AcceptOnce,
                3,
                false,
            ),
            (&["c"], HostKeyDecision::Reject, HostKeyDecision::Reject, 2, false),
            (&[], HostKeyDecision::Reject, HostKeyDecision::Reject, 2, false),
        ] {
            let dir = Dir::new("unknown");
            let (ask, questions) = user(answers);
            let verifier = verifier(dir.known_hosts(), ask);
            assert_eq!(verifier.verify(&info).await, first, "{answers:?}");
            assert_eq!(verifier.verify(&info).await, second, "{answers:?}");
            let saved = dir.known_hosts().check(&info);
            assert_eq!(saved == HostKeyStatus::Trusted, is_saved, "{answers:?}");
            let questions = questions.lock().unwrap();
            assert_eq!(questions.len(), asked, "{questions:?}");
            let (question, echo) = &questions[0];
            assert!(question.contains("example.com:2222") && question.contains("SHA256:one"));
            assert!(echo);
        }
    }

    #[tokio::test]
    async fn changed_host_key_is_refused_without_a_question() {
        let dir = Dir::new("changed");
        let store = dir.known_hosts();
        store.trust(&key("SHA256:one")).unwrap();
        let (ask, questions) = user(&["a"]);
        let verifier = verifier(store, ask);
        assert_eq!(verifier.verify(&key("SHA256:one")).await, HostKeyDecision::AcceptOnce);
        assert_eq!(verifier.verify(&key("SHA256:two")).await, HostKeyDecision::Reject);

        // It was accepted in another window meanwhile.
        dir.known_hosts().trust(&key("SHA256:two")).unwrap();
        assert_eq!(verifier.verify(&key("SHA256:two")).await, HostKeyDecision::AcceptOnce);
        assert!(questions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn no_host_key_question_without_a_store() {
        let dir = Dir::new("no_store");
        let store = Arc::new(dir.known_hosts());
        let keys = StoreHostKeyVerifier::new(store, VerifyPolicy::Strict, None);
        let (ask, questions) = user(&["a", "secret"]);
        let verifier = ConsoleVerifier::new(Arc::new(keys), None, ask.clone());
        assert_eq!(verifier.verify(&key("SHA256:one")).await, HostKeyDecision::Reject);
        let verifier = ConsoleVerifier::new(Arc::new(AcceptAllHostKeyVerifier), None, ask);
        assert_eq!(verifier.verify(&key("SHA256:one")).await, HostKeyDecision::AcceptOnce);
        assert!(questions.lock().unwrap().is_empty());

        // Passwords are still asked for.
        let request = login(AuthPromptKind::Password, 0);
        assert_eq!(verifier.prompt_credentials(&request).await.unwrap(), ["a"]);
    }

    #[tokio::test]
    async fn refused_stored_password_is_not_asked_for_again() {
        let dir = Dir::new("refused");
        let (ask, questions) = user(&["first", "second", ""]);
        let verifier = verifier(dir.known_hosts(), ask);
        let password = |attempt| login(AuthPromptKind::Password, attempt);
        assert!(verifier.prompt_credentials(&password(1)).await.is_none());
        assert!(questions.lock().unwrap().is_empty());

        // What the user has mistyped is another matter, also when the server asks another way.
        let by_server = login(AuthPromptKind::KeyboardInteractive, 0);
        assert_eq!(verifier.prompt_credentials(&by_server).await.unwrap(), ["first"]);
        assert_eq!(verifier.prompt_credentials(&password(1)).await.unwrap(), ["second"]);
        // An empty line cancels the login, and so does nobody.
        assert!(verifier.prompt_credentials(&password(2)).await.is_none());
        assert!(verifier.prompt_credentials(&password(2)).await.is_none());
        assert_eq!(questions.lock().unwrap().len(), 4);

        // The passphrase in the settings of another login is as wrong as before.
        let passphrase = login(AuthPromptKind::Passphrase, 1);
        assert!(verifier.prompt_credentials(&passphrase).await.is_none());
        assert_eq!(questions.lock().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn server_prompts_keep_their_order_and_echo() {
        let dir = Dir::new("prompts");
        let (ask, questions) = user(&["blue", "123456", "k3y"]);
        let verifier = verifier(dir.known_hosts(), ask);
        let field = |label: &str, echo| AuthPromptField {
            label: label.into(),
            echo,
        };
        let request = AuthPromptRequest {
            instructions: "Two \u{1b}[2Jquestions\nfor you".into(),
            fields: vec![field("Color? ", true), field("Code\u{7}:", false)],
            ..login(AuthPromptKind::KeyboardInteractive, 0)
        };
        assert_eq!(verifier.prompt_credentials(&request).await.unwrap(), ["blue", "123456"]);

        let request = AuthPromptRequest {
            instructions: "C:\\keys\\id.ppk".into(),
            ..login(AuthPromptKind::Passphrase, 0)
        };
        assert_eq!(verifier.prompt_credentials(&request).await.unwrap(), ["k3y"]);
        let expected = [
            ("joe@example.com\nTwo [2Jquestions\nfor you\nColor? ", true),
            ("Code: ", false),
            ("Passphrase for key C:\\keys\\id.ppk: ", false),
        ];
        let questions = questions.lock().unwrap();
        let asked: Vec<_> = questions.iter().map(|(text, echo)| (text.as_str(), *echo)).collect();
        assert_eq!(asked, expected);
    }

    #[test]
    fn master_password_comes_from_a_file() {
        let dir = Dir::new("master");
        let file = dir.0.join("password.txt");
        let ask = master_password_from_file(file.clone());
        let error = ask(0).unwrap_err();
        assert!(error.contains("cannot be read") && !error.contains("password.txt"), "{error}");

        std::fs::write(&file, "\u{feff}m\u{1ead}t kh\u{1ea9}u \r\nsecond line\r\n").unwrap();
        assert_eq!(ask(0).unwrap(), "m\u{1ead}t kh\u{1ea9}u ");
        // The question would come again and again otherwise.
        let error = ask(1).unwrap_err();
        assert!(error.contains("incorrect") && !error.contains("kh"), "{error}");

        for content in [&b"\r\nsecond line"[..], b"", b"t0p\xffs3cret"] {
            std::fs::write(&file, content).unwrap();
            let error = ask(0).unwrap_err();
            assert!(!error.contains("second") && !error.contains("t0p"), "{error}");
        }
    }

    #[test]
    fn master_password_is_not_asked_for_without_interactive_input() {
        let ask = master_password_prompt("Master Password: ", true, AnswerLimit::default());
        assert!(ask(0).unwrap_err().contains("/nointeractiveinput"));
    }
}
