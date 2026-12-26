use chrono::{DateTime, Utc};
use std::path::{Path, PathBuf};

/// Generates WinSCP-compatible XML session logs (`xmlns="http://winscp.net/schema/session/1.0"`).
pub struct XmlSessionLogger {
    path: Option<PathBuf>,
    started_at: DateTime<Utc>,
    events: Vec<String>,
}

impl XmlSessionLogger {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            started_at: Utc::now(),
            events: Vec::new(),
        }
    }

    pub fn record_upload(&mut self, local: &str, remote: &str, ok: bool, err: Option<&str>) {
        self.events.push(format!(
            "  <upload>\n    <filename value=\"{}\" />\n    <destination value=\"{}\" />\n    <result success=\"{}\"{} />\n  </upload>",
            xml_escape(local),
            xml_escape(remote),
            ok,
            err_attr(err)
        ));
    }

    pub fn record_download(&mut self, remote: &str, local: &str, ok: bool, err: Option<&str>) {
        self.events.push(format!(
            "  <download>\n    <filename value=\"{}\" />\n    <destination value=\"{}\" />\n    <result success=\"{}\"{} />\n  </download>",
            xml_escape(remote),
            xml_escape(local),
            ok,
            err_attr(err)
        ));
    }

    pub fn record_op(&mut self, tag: &str, target: &str, ok: bool, err: Option<&str>) {
        self.events.push(format!(
            "  <{tag}>\n    <filename value=\"{}\" />\n    <result success=\"{}\"{} />\n  </{tag}>",
            xml_escape(target),
            ok,
            err_attr(err)
        ));
    }

    /// Records `mv` or `cp`.
    pub fn record_move(&mut self, tag: &str, from: &str, to: &str, ok: bool, err: Option<&str>) {
        self.events.push(format!(
            "  <{tag}>\n    <filename value=\"{}\" />\n    <destination value=\"{}\" />\n    <result success=\"{}\"{} />\n  </{tag}>",
            xml_escape(from),
            xml_escape(to),
            ok,
            err_attr(err)
        ));
    }

    pub fn record_call(&mut self, command: &str, output: &str, ok: bool) {
        self.record_call_details(command, output, "", if ok { Some(0) } else { Some(1) }, ok);
    }

    pub fn record_call_details(
        &mut self,
        command: &str,
        stdout: &str,
        stderr: &str,
        exit_code: Option<i32>,
        ok: bool,
    ) {
        let mut block = format!(
            "  <call>\n    <command value=\"{}\" />\n    <output value=\"{}\" />\n",
            xml_escape(command),
            xml_escape(stdout),
        );
        if !stderr.is_empty() {
            block.push_str(&format!(
                "    <erroroutput value=\"{}\" />\n",
                xml_escape(stderr)
            ));
        }
        if let Some(code) = exit_code {
            block.push_str(&format!("    <exitcode value=\"{code}\" />\n"));
        }
        let err_msg = if !ok {
            let msg = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else if let Some(code) = exit_code {
                format!("Exit code {code}")
            } else {
                "Command failed".to_string()
            };
            err_attr(Some(&msg))
        } else {
            String::new()
        };
        block.push_str(&format!(
            "    <result success=\"{ok}\"{err_msg} />\n  </call>"
        ));
        self.events.push(block);
    }

    pub fn render(&self) -> String {
        let started = self.started_at.to_rfc3339();
        let mut out = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<session xmlns=\"http://winscp.net/schema/session/1.0\" name=\"RustSCP\" start=\"{started}\">\n"
        );
        for ev in &self.events {
            out.push_str(ev);
            out.push('\n');
        }
        out.push_str("</session>\n");
        out
    }

    pub fn flush(&self) -> std::io::Result<()> {
        if let Some(p) = &self.path {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let file_name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "session.xml".to_string());
            let tmp_name = format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4());
            let tmp_path = match p.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
                _ => PathBuf::from(tmp_name),
            };
            std::fs::write(&tmp_path, self.render())?;
            if let Err(e) = std::fs::rename(&tmp_path, p) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

fn err_attr(err: Option<&str>) -> String {
    match err {
        Some(e) => format!(" message=\"{}\"", xml_escape(e)),
        None => String::new(),
    }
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
            c if matches!(c as u32, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F) => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escape_strips_illegal_control_chars_and_escapes_whitespace() {
        let raw = "a&b<c>d\"e'f\t\r\n\x00\x07\x0B\x0C\x1B[31mred\x1B[0m";
        let escaped = xml_escape(raw);
        assert_eq!(
            escaped,
            "a&amp;b&lt;c&gt;d&quot;e&apos;f&#9;&#13;&#10;[31mred[0m"
        );
        assert!(!escaped.contains('\x1B'));
        assert!(!escaped.contains('\x00'));
    }

    #[test]
    fn xml_logger_keeps_fixed_started_at_and_flushes_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let xml_path = dir.path().join("session.xml");
        let mut logger = XmlSessionLogger::new(Some(xml_path.clone()));
        let r1 = logger.render();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let r2 = logger.render();
        assert_eq!(r1, r2, "started_at must not drift between renders");

        logger.record_call_details("ls /missing", "", "No such file", Some(2), false);
        logger.flush().unwrap();

        let written = std::fs::read_to_string(&xml_path).unwrap();
        assert!(written.contains("<erroroutput value=\"No such file\" />"));
        assert!(written.contains("<exitcode value=\"2\" />"));
        assert!(written.contains("success=\"false\""));

        // Ensure no leftover .tmp files exist in parent dir
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["session.xml".to_string()]);
    }
}
