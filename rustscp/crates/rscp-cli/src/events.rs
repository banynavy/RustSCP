//! Diagnostic events of RustSCP and of the libraries that it uses.

use crate::SessionFileLogger;
use rscp_script::mask_session_url;
use std::fmt::{Debug, Write};
use std::io::{self, IsTerminal};
use std::sync::Arc;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

/// Events of the libraries that `/loglevel=2` adds, by the start of their target.
///
/// Before anything is added here, read all that the library writes there. For example,
/// `russh::sshbuffer` tells the length of the packet with the password, `russh::keys` what an agent
/// is to sign, and `reqwest::connect` whole requests at the level `TRACE`.
const LIBRARY_EVENTS: &[(&str, Level)] = &[
    ("suppaftp::async_ftp::tokio_ftp", Level::DEBUG),
    // The commands and the replies to them.
    ("suppaftp::async_ftp::tokio_ftp::control", Level::TRACE),
    ("russh::client", Level::DEBUG),
    ("russh::negotiation", Level::DEBUG),
    ("russh_sftp::client", Level::DEBUG),
    ("reqwest::connect", Level::DEBUG),
    ("hyper_util::client::legacy::connect", Level::DEBUG),
];

/// Commands of FTP whose parameters are secret, `PSWD` being one of `SITE`.
const SECRET_COMMANDS: [&str; 4] = ["PASS", "ACCT", "AUTH", "PSWD"];

/// Prints events as `RUST_LOG` tells, apart from the output of the commands. The session log gets
/// them by its own level.
pub fn start(session_log: &Arc<SessionFileLogger>, log_level: i32) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let mut printed = tracing_subscriber::fmt::layer().with_writer(io::stderr);
    if !io::stderr().is_terminal() {
        printed.set_ansi(false);
    }
    tracing_subscriber::registry()
        .with(printed.with_filter(filter))
        .with(logged_events(session_log, log_level))
        .init();
}

/// Events for the session log, if there is one: with the level 1 those of RustSCP, with 2 those of
/// the libraries for the protocols as well.
fn logged_events<S>(session_log: &Arc<SessionFileLogger>, log_level: i32) -> Option<impl Layer<S>>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    if log_level < 1 || session_log.file.is_none() {
        return None;
    }
    let mut targets = Targets::new().with_target("rscp", Level::DEBUG);
    if log_level >= 2 {
        targets = targets.with_targets(LIBRARY_EVENTS.iter().copied());
    }
    Some(EventLog(session_log.clone()).with_filter(targets))
}

struct EventLog(Arc<SessionFileLogger>);

impl<S: Subscriber> Layer<S> for EventLog {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut parts = EventParts::default();
        event.record(&mut parts);
        let target = parts.target.as_deref().unwrap_or(event.metadata().target());
        let text = loggable_text(target, &parts.text);
        self.0.log(event.metadata().level().as_str(), &format!("{target}: {text}"));
    }
}

#[derive(Default)]
struct EventParts {
    /// Events that come from the crate `log` have the real target in a field.
    target: Option<String>,
    text: String,
}

impl Visit for EventParts {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "log.target" => self.target = Some(value.to_string()),
            _ => self.record_debug(field, &format_args!("{value}")),
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        match field.name() {
            "message" => self.text.insert_str(0, &format!("{value:?}")),
            name if name.starts_with("log.") => {}
            name => {
                let _ = write!(self.text, " {name}={value:?}");
            }
        }
    }
}

/// Text of an event without raw data and without passwords.
fn loggable_text(target: &str, text: &str) -> String {
    if target.starts_with("russh") {
        // Words such as `auth` are not commands here.
        return without_bytes(text);
    }
    // Replies of an FTP server are lists of bytes.
    let reply = text.strip_prefix("CC IN: ").and_then(parse_bytes);
    let text = match reply {
        Some(bytes) => format!("CC IN: {}", String::from_utf8_lossy(&bytes).trim_end()),
        None => text.to_string(),
    };
    let mask_url = |word: &str| {
        if word.contains("://") {
            return mask_session_url(word);
        }
        word.to_string()
    };
    let mask_line = |line: &str| {
        let words = mask_command(line);
        words.split(' ').map(mask_url).collect::<Vec<_>>().join(" ")
    };
    text.lines().map(mask_line).collect::<Vec<_>>().join("\n")
}

/// Bytes as `{:?}` writes them, for example `[13, 10]`.
fn parse_bytes(list: &str) -> Option<Vec<u8>> {
    let numbers = list.strip_prefix('[')?.strip_suffix(']')?;
    numbers.split(", ").map(|number| number.parse().ok()).collect()
}

/// Replaces lists of bytes by their length.
fn without_bytes(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('[') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest.find(']').map_or(rest.len(), |end| end + 1);
        rest = match parse_bytes(&rest[..end]) {
            Some(bytes) => {
                out.push_str(&format!("[{} bytes]", bytes.len()));
                &rest[end..]
            }
            None => {
                out.push('[');
                &rest[1..]
            }
        };
    }
    out + rest
}

/// Masks everything after a command of [`SECRET_COMMANDS`]. A server can repeat the command in its
/// reply, so it can be anywhere in the line.
fn mask_command(line: &str) -> String {
    let upper = line.to_ascii_uppercase();
    let is_part = |ch: Option<char>| ch.is_some_and(char::is_alphanumeric);
    let end_of = |command: &str| {
        let ends = upper.match_indices(command).filter_map(|(start, _)| {
            let (before, after) = (&upper[..start], &upper[start + command.len()..]);
            let is_word = !is_part(before.chars().next_back()) && !is_part(after.chars().next());
            is_word.then_some(start + command.len())
        });
        ends.min()
    };
    match SECRET_COMMANDS.into_iter().filter_map(end_of).min() {
        Some(end) if end < line.len() => format!("{} ***", &line[..end]),
        _ => line.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LogLimits;

    #[test]
    fn secrets_and_raw_data_are_not_logged() {
        let ftp = "suppaftp::async_ftp::tokio_ftp::control";
        let reply = |text: &str| format!("CC IN: {:?}", text.as_bytes());
        for (target, text, expected) in [
            (ftp, "CC OUT: USER joe".to_string(), "CC OUT: USER joe"),
            (ftp, "CC OUT: PASS s3cret pass".into(), "CC OUT: PASS ***"),
            (ftp, "CC OUT: SITE PSWD s3cret new".into(), "CC OUT: SITE PSWD ***"),
            (ftp, "CC OUT: ACCT s3cret".into(), "CC OUT: ACCT ***"),
            (ftp, reply("331 Password needed.\r\n"), "CC IN: 331 Password needed."),
            (ftp, reply("500 'pass s3cret': unknown\r\n"), "CC IN: 500 'pass ***"),
            (ftp, reply("230 ế [1]\r\n"), "CC IN: 230 ế [1]"),
            ("suppaftp::async_ftp::tokio_ftp", "Put file a[1].txt".into(), "Put file a[1].txt"),
            ("rscp_core::x", "Lost reason=500 PASS s3cret".into(), "Lost reason=500 PASS ***"),
            ("russh::client::encrypted", "enc: auth written".into(), "enc: auth written"),
            (
                "russh::client::encrypted",
                "unknown message: Some((60, [115, 51])) [a, [1]] [] [".into(),
                "unknown message: Some((60, [2 bytes])) [a, [1 bytes]] [] [",
            ),
        ] {
            assert_eq!(loggable_text(target, &text), expected);
        }
        let text = loggable_text("rscp_core::x", "to=ftp://joe:s3cret@h/a or");
        assert!(text.contains("joe") && text.ends_with(" or"), "{text}");
        assert!(!text.contains("s3cret"), "{text}");
    }

    #[test]
    fn log_level_chooses_events_for_the_log() {
        let dir = std::env::temp_dir().join(format!("rscp_cli_events_{}", std::process::id()));
        let logged = |level: i32| {
            let path = dir.join(format!("{level}.log"));
            let log = SessionFileLogger::open(Some(&path), LogLimits::default()).unwrap();
            let events = logged_events(&Arc::new(log), level);
            let subscriber = tracing_subscriber::registry().with(events);
            tracing::subscriber::with_default(subscriber, || {
                tracing::debug!(target: "rscp_core::x", path = %"/a", name = "b", "one");
                tracing::warn!(target: "rscp_proto_ftp", "two\nthree");
                tracing::trace!(target: "rscp_core::x", "not logged");
                tracing::debug!(target: "russh::client::kex", "kex");
                tracing::trace!(target: "russh::client", "not logged");
                tracing::debug!(target: "russh::sshbuffer", "not logged");
                tracing::debug!(target: "russh::keys::agent::client", "not logged");
                tracing::debug!(target: "russh_sftp::protocol", "not logged");
                tracing::trace!(
                    target: "suppaftp::async_ftp::tokio_ftp::control",
                    "CC OUT: PASS s3cret"
                );
                tracing::trace!(target: "suppaftp::async_ftp::tokio_ftp", "not logged");
                tracing::debug!(target: "reqwest::connect", "connecting");
                tracing::trace!(target: "reqwest::connect::verbose", "not logged");
                tracing::error!(target: "other", "not logged");
            });
            let text = std::fs::read_to_string(&path).unwrap();
            // Without the time.
            let lines = text.lines().map(|line| line.split_once("] ").unwrap().1.to_string());
            lines.collect::<Vec<_>>()
        };
        let levels = [-1, 0, 1, 2].map(logged);
        let _ = std::fs::remove_dir_all(&dir);
        let of_rustscp = [
            "[DEBUG] rscp_core::x: one path=/a name=b",
            "[WARN] rscp_proto_ftp: two",
            "[WARN] three",
        ];
        let of_libraries = [
            "[DEBUG] russh::client::kex: kex",
            "[TRACE] suppaftp::async_ftp::tokio_ftp::control: CC OUT: PASS ***",
            "[DEBUG] reqwest::connect: connecting",
        ];
        assert!(levels[0].is_empty() && levels[1].is_empty(), "{levels:?}");
        assert_eq!(levels[2], of_rustscp);
        assert_eq!(levels[3], [of_rustscp, of_libraries].concat());
    }
}
