use crate::engine::describe_failure;
use chrono::{DateTime, Utc};
use rscp_core::{
    join_remote_path, sanitize_windows_filename, CommandOutput, EntryKind, FilePermissions,
    ItemAction, ItemReport, RemoteEntry, SyncActionKind, SyncChecklistItem,
};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

const END: &str = "</session>\n";

/// Log of the actions of a session, in the schema of WinSCP
/// (`xmlns="http://winscp.net/schema/session/1.0"`). Its readers go by the names and by the order of
/// the elements, so it has only what the original writes as well.
///
/// Errors are given as text, one message for each line of it.
pub struct XmlSessionLogger {
    path: Option<PathBuf>,
    started_at: DateTime<Utc>,
    session_name: Option<String>,
    events: Vec<String>,
    written: Mutex<Option<Written>>,
}

/// What the file has got so far.
struct Written {
    head: String,
    events: usize,
    length: u64,
}

impl XmlSessionLogger {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            started_at: Utc::now(),
            session_name: None,
            events: Vec::new(),
            written: Mutex::default(),
        }
    }

    /// Name of the session that the log is about. There can be only one, so that of the first
    /// session stays.
    pub fn set_session_name(&mut self, name: &str) {
        self.session_name.get_or_insert_with(|| name.to_string());
    }

    /// Records an upload of which only the result is known. See also [`Self::record_item`].
    pub fn record_upload(&mut self, local: &str, remote: &str, ok: bool, err: Option<&str>) {
        self.record_transfer("upload", local, remote, ok, err);
    }

    /// Like [`Self::record_upload`].
    pub fn record_download(&mut self, remote: &str, local: &str, ok: bool, err: Option<&str>) {
        self.record_transfer("download", remote, local, ok, err);
    }

    fn record_transfer(&mut self, tag: &str, from: &str, to: &str, ok: bool, err: Option<&str>) {
        let action = Action::new(tag).param("filename", from);
        let action = if to.is_empty() { action } else { action.param("destination", to) };
        self.end(action, failure(ok, err));
    }

    /// Records what has become of an item of a transfer or of a synchronization. The schema has
    /// nothing for what is done on this computer, and a report does not tell which time was set, so
    /// of these only failures are recorded.
    pub fn record_item(&mut self, report: &ItemReport) {
        let error = report.result.as_ref().err().map(|e| describe_failure(&report.path, e));
        let tag = match report.action {
            ItemAction::Upload => "upload",
            ItemAction::Download => "download",
            ItemAction::MkDirRemote => "mkdir",
            ItemAction::DeleteRemote => "rm",
            ItemAction::MkDirLocal
            | ItemAction::DeleteLocal
            | ItemAction::SetTimeRemote
            | ItemAction::SetTimeLocal => {
                if let Some(error) = error {
                    self.record_failure(&error);
                }
                return;
            }
        };
        let mut action = Action::new(tag).param("filename", &report.path);
        if let Some(target) = &report.target {
            action = action.param("destination", target);
            if let Ok(size) = report.result {
                action = action.param("size", &size.to_string());
            }
        }
        self.end(action, error.as_deref());
    }

    /// Records an action that has only a path, such as `mkdir`.
    pub fn record_op(&mut self, tag: &str, target: &str, ok: bool, err: Option<&str>) {
        self.end(Action::new(tag).param("filename", target), failure(ok, err));
    }

    /// `recursive` for a directory that is deleted with everything in it.
    pub fn record_rm(&mut self, path: &str, recursive: bool, error: Option<&str>) {
        let action = if recursive { Action::recursive("rm") } else { Action::new("rm") };
        self.end(action.param("filename", path), error);
    }

    pub fn record_chmod(&mut self, path: &str, mode: u32, error: Option<&str>) {
        let permissions = FilePermissions::new(mode).to_rwx_string();
        let action = Action::new("chmod").param("filename", path);
        self.end(action.param("permissions", &permissions), error);
    }

    /// Records `mv` or `cp`.
    pub fn record_move(&mut self, tag: &str, from: &str, to: &str, error: Option<&str>) {
        let action = Action::new(tag).param("filename", from);
        self.end(action.param("destination", to), error);
    }

    /// Records a command that was run in the directory `cwd`, without what it has printed.
    pub fn record_call(&mut self, command: &str, cwd: &str, ok: bool) {
        self.end(Action::call(command, cwd), failure(ok, None));
    }

    /// Records a command with its output, or the reason why it could not be run. It has failed as
    /// well when it ended with another exit code than zero.
    pub fn record_call_details(
        &mut self,
        command: &str,
        cwd: &str,
        result: Result<&CommandOutput, &str>,
    ) {
        let mut action = Action::call(command, cwd);
        let output = match result {
            Ok(output) => output,
            Err(error) => return self.end(action, Some(error)),
        };
        for (name, text) in [("output", &output.stdout), ("erroroutput", &output.stderr)] {
            if !text.is_empty() {
                action = action.param(name, &text.lines().collect::<Vec<_>>().join("\n"));
            }
        }
        if let Some(code) = output.exit_code {
            action = action.param("exitcode", &code.to_string());
        }
        let error = output.exit_code.filter(|code| *code != 0).map(|code| {
            match output.stderr.trim() {
                "" => format!("Exit code {code}"),
                stderr => stderr.to_string(),
            }
        });
        self.end(action, error.as_deref());
    }

    /// Records a listing of the directory `dir`, which can be filtered, or why there is none.
    pub fn record_ls(&mut self, dir: &str, result: Result<&[RemoteEntry], &str>) {
        let mut action = Action::new("ls").param("destination", dir);
        if let Ok(entries) = result {
            action.xml.push_str("    <files>\n");
            for entry in entries {
                push_file(&mut action.xml, "      ", entry, true);
            }
            action.xml.push_str("    </files>\n");
        }
        self.end(action, result.err());
    }

    pub fn record_stat(&mut self, path: &str, result: Result<&RemoteEntry, &str>) {
        let mut action = Action::new("stat").param("filename", path);
        if let Ok(entry) = result {
            push_file(&mut action.xml, "    ", entry, false);
        }
        self.end(action, result.err());
    }

    pub fn record_checksum(&mut self, path: &str, algorithm: &str, result: Result<&str, &str>) {
        let mut action = Action::new("checksum").param("filename", path);
        if let Ok(checksum) = result {
            action = action.param("algorithm", algorithm).param("checksum", checksum);
        }
        self.end(action, result.err());
    }

    /// Records the current directory on the server.
    pub fn record_cwd(&mut self, dir: &str) {
        self.end(Action::new("cwd").param("cwd", dir), None);
    }

    /// Records a difference between two directories that a synchronization would remove.
    pub fn record_difference(
        &mut self,
        item: &SyncChecklistItem,
        local_dir: &Path,
        remote_dir: &str,
    ) {
        let (kind, is_local, is_remote) = match item.kind {
            SyncActionKind::UploadNew | SyncActionKind::MkDirRemote => ("uploadnew", true, false),
            SyncActionKind::DownloadNew | SyncActionKind::MkDirLocal => {
                ("downloadnew", false, true)
            }
            SyncActionKind::UploadUpdate | SyncActionKind::UpdateTimestampRemote => {
                ("uploadupdate", true, true)
            }
            SyncActionKind::DownloadUpdate | SyncActionKind::UpdateTimestampLocal => {
                ("downloadupdate", true, true)
            }
            SyncActionKind::DeleteRemote => ("deleteremote", false, true),
            SyncActionKind::DeleteLocal => ("deletelocal", true, false),
        };
        let names = item.relative_path.split(['/', '\\']).map(sanitize_windows_filename);
        let local = names.fold(local_dir.to_path_buf(), |dir, name| dir.join(name));
        let local = local.to_string_lossy().into_owned();
        let remote = join_remote_path(remote_dir, &item.relative_path);
        let sides = [
            (is_local, local, item.local_size, item.local_mtime),
            (is_remote, remote, item.remote_size, item.remote_mtime),
        ];
        let mut action = Action::new("difference").param("action", kind);
        for (_, path, size, modified) in sides.into_iter().filter(|(is_there, ..)| *is_there) {
            action = action
                .param("type", if item.is_dir { "D" } else { "-" })
                .param("filename", &path);
            if let Some(size) = size.filter(|_| !item.is_dir) {
                action = action.param("size", &size.to_string());
            }
            if let Some(modified) = modified {
                action = action.param("modification", &timestamp(modified));
            }
        }
        self.end(action, None);
    }

    /// Records the error that a command has ended with. It must not hold the command itself, as
    /// that can have a password.
    pub fn record_failure(&mut self, message: &str) {
        let mut xml = "  <failure>\n".to_string();
        push_messages(&mut xml, "    ", message);
        xml.push_str("  </failure>\n");
        self.events.push(xml);
    }

    fn end(&mut self, action: Action<'_>, error: Option<&str>) {
        self.events.push(action.end(error));
    }

    fn head(&self) -> String {
        let name = self.session_name.as_deref().unwrap_or("nosession");
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<session xmlns=\"http://winscp.net/schema/session/1.0\" name=\"{}\" start=\"{}\">\n",
            xml_escape(name),
            timestamp(self.started_at.into())
        )
    }

    pub fn render(&self) -> String {
        self.head() + &self.events.concat() + END
    }

    /// Writes the log to its file. If that is as the last flush has left it, only what is new is
    /// added to it.
    pub fn flush(&self) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let mut written = self.written.lock().unwrap_or_else(PoisonError::into_inner);
        let head = self.head();
        let last = written.take().filter(|last| {
            let length = std::fs::metadata(path).map(|meta| meta.len());
            last.head == head && length.is_ok_and(|length| length == last.length)
        });
        let added = last.and_then(|last| {
            if last.events == self.events.len() {
                return Some(last.length);
            }
            let start = last.length - END.len() as u64;
            let text = self.events[last.events..].concat() + END;
            write_at(path, start, &text).ok()?;
            Some(start + text.len() as u64)
        });
        let length = match added {
            Some(length) => length,
            None => {
                let text = self.render();
                replace_file(path, &text)?;
                text.len() as u64
            }
        };
        *written = Some(Written {
            head,
            events: self.events.len(),
            length,
        });
        Ok(())
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

/// Element of the log that is being put together.
struct Action<'a> {
    tag: &'a str,
    xml: String,
}

impl<'a> Action<'a> {
    fn new(tag: &'a str) -> Self {
        Self {
            tag,
            xml: format!("  <{tag}>\n"),
        }
    }

    fn recursive(tag: &'a str) -> Self {
        Self {
            tag,
            xml: format!("  <{tag} recursive=\"true\">\n"),
        }
    }

    fn call(command: &str, cwd: &str) -> Self {
        Self::new("call").param("command", command).param("destination", cwd)
    }

    fn param(mut self, name: &str, value: &str) -> Self {
        push_param(&mut self.xml, "    ", name, value);
        self
    }

    fn end(mut self, error: Option<&str>) -> String {
        let mut messages = String::new();
        push_messages(&mut messages, "      ", error.unwrap_or_default());
        self.xml.push_str(&match (error, messages.as_str()) {
            (None, _) => "    <result success=\"true\" />\n".to_string(),
            (Some(_), "") => "    <result success=\"false\" />\n".to_string(),
            _ => format!("    <result success=\"false\">\n{messages}    </result>\n"),
        });
        self.xml.push_str(&format!("  </{}>\n", self.tag));
        self.xml
    }
}

fn failure(ok: bool, error: Option<&str>) -> Option<&str> {
    (!ok).then(|| error.unwrap_or_default())
}

fn push_param(xml: &mut String, indent: &str, name: &str, value: &str) {
    xml.push_str(&match value {
        "" => format!("{indent}<{name} />\n"),
        _ => format!("{indent}<{name} value=\"{}\" />\n", xml_escape(value)),
    });
}

fn push_messages(xml: &mut String, indent: &str, text: &str) {
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        xml.push_str(&format!("{indent}<message>{}</message>\n", xml_escape(line)));
    }
}

/// `TSessionActionRecord::RecordFile`
fn push_file(xml: &mut String, indent: &str, entry: &RemoteEntry, with_name: bool) {
    let kind = match entry.kind {
        EntryKind::Directory => "D",
        EntryKind::Symlink => "L",
        EntryKind::File | EntryKind::Other => "-",
    };
    let known = |text: &Option<String>| text.clone().filter(|text| !text.is_empty());
    let params = [
        ("filename", with_name.then(|| entry.name.clone())),
        ("type", Some(kind.to_string())),
        ("size", (!entry.is_dir()).then(|| entry.size.to_string())),
        ("modification", entry.modified.map(timestamp)),
        ("permissions", entry.permissions.map(FilePermissions::to_rwx_string)),
        ("owner", known(&entry.owner)),
        ("group", known(&entry.group)),
    ];
    xml.push_str(&format!("{indent}<file>\n"));
    for (name, value) in params {
        if let Some(value) = value {
            push_param(xml, &format!("{indent}  "), name, &value);
        }
    }
    xml.push_str(&format!("{indent}</file>\n"));
}

/// `StandardTimestamp`
fn timestamp(time: SystemTime) -> String {
    DateTime::<Utc>::from(time).format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

fn write_at(path: &Path, position: u64, text: &str) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.seek(SeekFrom::Start(position))?;
    file.write_all(text.as_bytes())
}

/// Writes the whole file, so that nobody can see only a part of it.
fn replace_file(path: &Path, text: &str) -> std::io::Result<()> {
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty());
    if let Some(parent) = parent {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "session.xml".to_string());
    let tmp_name = format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4());
    let tmp_path = parent.map_or_else(|| PathBuf::from(&tmp_name), |parent| parent.join(&tmp_name));
    let replaced =
        std::fs::write(&tmp_path, text).and_then(|()| std::fs::rename(&tmp_path, path));
    if replaced.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    replaced
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            '\u{00}'..='\u{1F}' | '\u{FFFE}' | '\u{FFFF}' => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use quick_xml::events::Event;
    use std::time::Duration;

    #[test]
    fn xml_escape_strips_illegal_control_chars_and_escapes_whitespace() {
        let raw = "a&b<c>d\"e'f\t\r\n\x00\x07\x0B\x0C\x1B[31mred\x1B[0m\u{FFFE}\u{FFFF}";
        let escaped = xml_escape(raw);
        assert_eq!(
            escaped,
            "a&amp;b&lt;c&gt;d&quot;e&apos;f&#9;&#13;&#10;[31mred[0m"
        );
    }

    /// What is in the log apart from its first two lines and the last one.
    fn body(logger: &XmlSessionLogger) -> String {
        let text = logger.render();
        let events = text.splitn(3, '\n').nth(2).unwrap();
        events.strip_suffix(END).unwrap().to_string()
    }

    fn entry(name: &str, kind: EntryKind) -> RemoteEntry {
        RemoteEntry {
            name: name.into(),
            full_path: format!("/home/{name}"),
            kind,
            size: 1234567,
            modified: Some(SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_250)),
            permissions: Some(FilePermissions::new(0o755)),
            owner: Some("joe".into()),
            group: Some("users".into()),
            symlink_target: None,
            time_precision: Default::default(),
        }
    }

    #[test]
    fn listing_follows_the_schema() {
        let mut logger = XmlSessionLogger::new(None);
        let unknown = RemoteEntry {
            modified: None,
            permissions: None,
            owner: None,
            group: Some(String::new()),
            ..entry("a<b.txt", EntryKind::File)
        };
        let link = entry("link", EntryKind::Symlink);
        let entries = [entry("dir", EntryKind::Directory), unknown, link.clone()];
        logger.record_ls("/home", Ok(&entries));
        logger.record_stat("/home/link", Ok(&link));
        logger.record_ls("/none", Ok(&[]));
        let expected = r#"  <ls>
    <destination value="/home" />
    <files>
      <file>
        <filename value="dir" />
        <type value="D" />
        <modification value="2023-11-14T22:13:20.250Z" />
        <permissions value="rwxr-xr-x" />
        <owner value="joe" />
        <group value="users" />
      </file>
      <file>
        <filename value="a&lt;b.txt" />
        <type value="-" />
        <size value="1234567" />
      </file>
      <file>
        <filename value="link" />
        <type value="L" />
        <size value="1234567" />
        <modification value="2023-11-14T22:13:20.250Z" />
        <permissions value="rwxr-xr-x" />
        <owner value="joe" />
        <group value="users" />
      </file>
    </files>
    <result success="true" />
  </ls>
  <stat>
    <filename value="/home/link" />
    <file>
      <type value="L" />
      <size value="1234567" />
      <modification value="2023-11-14T22:13:20.250Z" />
      <permissions value="rwxr-xr-x" />
      <owner value="joe" />
      <group value="users" />
    </file>
    <result success="true" />
  </stat>
  <ls>
    <destination value="/none" />
    <files>
    </files>
    <result success="true" />
  </ls>
"#;
        assert_eq!(body(&logger), expected);
    }

    #[test]
    fn actions_follow_the_schema() {
        let mut logger = XmlSessionLogger::new(None);
        let report = |action, target: Option<&str>, result| ItemReport {
            action,
            path: "/from".into(),
            target: target.map(str::to_string),
            result,
        };
        logger.record_item(&report(ItemAction::Upload, Some("/to"), Ok(5)));
        logger.record_item(&report(ItemAction::MkDirRemote, None, Ok(0)));
        logger.record_item(&report(ItemAction::DeleteLocal, None, Ok(0)));
        logger.record_item(&report(ItemAction::DeleteLocal, None, Err("in use".into())));
        logger.record_rm("/dir", true, None);
        logger.record_chmod("/a", 0o640, None);
        logger.record_move("mv", "/a", "/b", None);
        logger.record_checksum("/a", "sha-1", Ok("abc"));
        logger.record_cwd("/");
        let output = CommandOutput {
            stdout: "one\r\ntwo\r\n".into(),
            stderr: "bad".into(),
            exit_code: Some(2),
        };
        logger.record_call_details("run", "/home", Ok(&output));
        logger.record_upload("queued", "", true, None);
        let expected = r#"  <upload>
    <filename value="/from" />
    <destination value="/to" />
    <size value="5" />
    <result success="true" />
  </upload>
  <mkdir>
    <filename value="/from" />
    <result success="true" />
  </mkdir>
  <failure>
    <message>/from: in use</message>
  </failure>
  <rm recursive="true">
    <filename value="/dir" />
    <result success="true" />
  </rm>
  <chmod>
    <filename value="/a" />
    <permissions value="rw-r-----" />
    <result success="true" />
  </chmod>
  <mv>
    <filename value="/a" />
    <destination value="/b" />
    <result success="true" />
  </mv>
  <checksum>
    <filename value="/a" />
    <algorithm value="sha-1" />
    <checksum value="abc" />
    <result success="true" />
  </checksum>
  <cwd>
    <cwd value="/" />
    <result success="true" />
  </cwd>
  <call>
    <command value="run" />
    <destination value="/home" />
    <output value="one&#10;two" />
    <erroroutput value="bad" />
    <exitcode value="2" />
    <result success="false">
      <message>bad</message>
    </result>
  </call>
  <upload>
    <filename value="queued" />
    <result success="true" />
  </upload>
"#;
        assert_eq!(body(&logger), expected);
    }

    #[test]
    fn differences_follow_the_schema() {
        let mut logger = XmlSessionLogger::new(None);
        let time = |secs| Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs));
        let item = |kind, is_dir| SyncChecklistItem {
            relative_path: "sub/a".into(),
            is_dir,
            kind,
            local_size: Some(1),
            remote_size: Some(2),
            local_mtime: time(1),
            remote_mtime: time(2),
            selected: true,
        };
        let local_dir = Path::new("local");
        logger.record_difference(&item(SyncActionKind::UploadUpdate, false), local_dir, "/home");
        logger.record_difference(&item(SyncActionKind::MkDirLocal, true), local_dir, "/home");
        let local = local_dir.join("sub").join("a").display().to_string();
        let expected = r#"  <difference>
    <action value="uploadupdate" />
    <type value="-" />
    <filename value="LOCAL" />
    <size value="1" />
    <modification value="1970-01-01T00:00:01.000Z" />
    <type value="-" />
    <filename value="/home/sub/a" />
    <size value="2" />
    <modification value="1970-01-01T00:00:02.000Z" />
    <result success="true" />
  </difference>
  <difference>
    <action value="downloadnew" />
    <type value="D" />
    <filename value="/home/sub/a" />
    <modification value="1970-01-01T00:00:02.000Z" />
    <result success="true" />
  </difference>
"#;
        assert_eq!(body(&logger), expected.replace("LOCAL", &local));
    }

    #[test]
    fn failure_has_messages() {
        let mut logger = XmlSessionLogger::new(None);
        logger.record_op("mkdir", "/a", false, Some("one <1>\r\n\ntwo"));
        logger.record_op("mkdir", "/a", false, None);
        logger.record_failure("x & y\nz");
        let expected = r#"  <mkdir>
    <filename value="/a" />
    <result success="false">
      <message>one &lt;1&gt;</message>
      <message>two</message>
    </result>
  </mkdir>
  <mkdir>
    <filename value="/a" />
    <result success="false" />
  </mkdir>
  <failure>
    <message>x &amp; y</message>
    <message>z</message>
  </failure>
"#;
        assert_eq!(body(&logger), expected);
    }

    #[test]
    fn session_keeps_its_name_and_the_time_of_its_start() {
        let mut logger = XmlSessionLogger::new(None);
        logger.started_at = DateTime::from_timestamp(1, 500_000_000).unwrap();
        let start = |logger: &XmlSessionLogger| logger.render().lines().nth(1).unwrap().to_string();
        let expected = |name: &str| {
            format!("<session xmlns=\"http://winscp.net/schema/session/1.0\" name=\"{name}\" start=\"1970-01-01T00:00:01.500Z\">")
        };
        assert_eq!(start(&logger), expected("nosession"));
        logger.set_session_name("joe & co");
        logger.set_session_name("second");
        assert_eq!(start(&logger), expected("joe &amp; co"));
    }

    fn assert_well_formed(text: &str) {
        let mut reader = quick_xml::Reader::from_str(text);
        let mut open = 0;
        loop {
            match reader.read_event().unwrap_or_else(|e| panic!("{e}: {text}")) {
                Event::Start(_) => open += 1,
                Event::End(_) => open -= 1,
                Event::Eof => break,
                _ => {}
            }
        }
        assert_eq!(open, 0, "{text}");
    }

    #[test]
    fn flush_appends_only_what_is_new() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("logs").join("session.xml");
        let mut logger = XmlSessionLogger::new(Some(path.clone()));
        let read = || std::fs::read_to_string(&path).unwrap();
        let check = |logger: &XmlSessionLogger| {
            logger.flush().unwrap();
            assert_eq!(read(), logger.render());
            assert_well_formed(&read());
        };
        check(&logger);
        logger.record_op("mkdir", "/ế", true, None);
        check(&logger);
        // The first part of the file is not written again: this change stays.
        std::fs::write(&path, read().replace("mkdir", "MKDIR")).unwrap();
        logger.record_failure("gone");
        logger.flush().unwrap();
        assert!(read().contains("<MKDIR>") && read().ends_with("</failure>\n</session>\n"));
        assert_well_formed(&read());

        // Somebody has cut or deleted it.
        let whole = read();
        std::fs::write(&path, &whole[..whole.len() / 2]).unwrap();
        check(&logger);
        std::fs::remove_file(&path).unwrap();
        logger.record_cwd("/");
        check(&logger);
        logger.set_session_name("joe@host");
        check(&logger);

        let files = std::fs::read_dir(path.parent().unwrap()).unwrap();
        assert_eq!(files.count(), 1, "no temporary file is left");
    }
}
