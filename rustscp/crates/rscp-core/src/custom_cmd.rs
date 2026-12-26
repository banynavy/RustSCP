use serde::{Deserialize, Serialize};
use uuid::Uuid;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomCommand {
    pub id: Uuid,
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub shortcut: String,
    #[serde(default = "default_true")]
    pub remote: bool,
    #[serde(default = "default_true")]
    pub apply_to_dirs: bool,
    #[serde(default = "default_true")]
    pub show_results: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomCommandPrompt {
    pub prompt: String,
    pub default_value: String,
}

/// POSIX single-quote shell escaping (`'` -> `'\''`).
pub fn posix_shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Quote an argument safely for Windows `cmd.exe` and Win32 command-line parsing.
pub fn windows_cmd_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut pending_backslashes = 0usize;
    for ch in s.chars() {
        match ch {
            '\\' => {
                pending_backslashes += 1;
            }
            '"' => {
                for _ in 0..(pending_backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                pending_backslashes = 0;
            }
            '%' => {
                for _ in 0..pending_backslashes {
                    out.push('\\');
                }
                pending_backslashes = 0;
                out.push_str("\"^%\"");
            }
            other => {
                for _ in 0..pending_backslashes {
                    out.push('\\');
                }
                pending_backslashes = 0;
                out.push(other);
            }
        }
    }
    for _ in 0..(pending_backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn quote_for_target(s: &str, remote: bool) -> String {
    if remote {
        posix_shell_quote(s)
    } else {
        #[cfg(windows)]
        {
            windows_cmd_quote(s)
        }
        #[cfg(not(windows))]
        {
            posix_shell_quote(s)
        }
    }
}

fn file_stem(name: &str) -> &str {
    let base_start = name.rfind(['/', '\\']).map_or(0, |i| i + 1);
    match name[base_start..].rfind('.') {
        Some(rel_idx) if rel_idx > 0 => &name[..base_start + rel_idx],
        _ => name,
    }
}

/// Extract interactive `!?Prompt?Default!` and `!?Prompt!` placeholders from a command template,
/// skipping escaped `!!` sequences.
pub fn extract_custom_prompts(template: &str) -> Vec<CustomCommandPrompt> {
    let mut prompts = Vec::new();
    let bytes = template.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let Some(rel) = template[i..].find('!') else {
            break;
        };
        i += rel;
        if i + 1 >= bytes.len() {
            break;
        }
        match bytes[i + 1] {
            b'!' | b'/' | b'&' | b'.' => {
                i += 2;
            }
            b'?' => {
                if let Some(end_rel) = template[i + 2..].find('!') {
                    let inner = &template[i + 2..i + 2 + end_rel];
                    let (prompt, default_value) = match inner.split_once('?') {
                        Some((p, d)) => (p.to_string(), d.to_string()),
                        None => (inner.to_string(), String::new()),
                    };
                    prompts.push(CustomCommandPrompt {
                        prompt,
                        default_value,
                    });
                    i += 2 + end_rel + 1;
                } else {
                    break;
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    prompts
}

/// Expand WinSCP-style custom command patterns (`!!`, `!?Prompt?Default!`, `!/`, `!&`, `!.`, `!`)
/// for remote POSIX shells.
pub fn expand_custom_command(
    template: &str,
    current_remote_dir: &str,
    selected_names: &[String],
    prompt_answers: &[String],
) -> String {
    expand_custom_command_for_target(
        template,
        current_remote_dir,
        selected_names,
        prompt_answers,
        true,
    )
}

/// Expand WinSCP-style custom command patterns using POSIX quoting when `remote == true`
/// and host-native quoting (`cmd.exe` on Windows, POSIX elsewhere) when `remote == false`.
pub fn expand_custom_command_for_target(
    template: &str,
    cwd: &str,
    selected: &[String],
    answers: &[String],
    remote: bool,
) -> String {
    let mut out = String::with_capacity(template.len());
    let bytes = template.as_bytes();
    let mut i = 0;
    let mut prompt_idx = 0;

    while i < bytes.len() {
        let Some(rel) = template[i..].find('!') else {
            out.push_str(&template[i..]);
            break;
        };
        out.push_str(&template[i..i + rel]);
        i += rel;

        if i + 1 >= bytes.len() {
            if let Some(first) = selected.first() {
                out.push_str(&quote_for_target(first, remote));
            }
            break;
        }

        match bytes[i + 1] {
            b'!' => {
                out.push('!');
                i += 2;
            }
            b'?' => {
                if let Some(end_rel) = template[i + 2..].find('!') {
                    let inner = &template[i + 2..i + 2 + end_rel];
                    let default_value = inner.split_once('?').map_or("", |(_, d)| d);
                    let value = answers
                        .get(prompt_idx)
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(default_value);
                    out.push_str(value);
                    prompt_idx += 1;
                    i += 2 + end_rel + 1;
                } else {
                    out.push_str(&template[i..]);
                    break;
                }
            }
            b'/' => {
                out.push_str(&quote_for_target(cwd, remote));
                i += 2;
            }
            b'&' => {
                for (idx, name) in selected.iter().enumerate() {
                    if idx > 0 {
                        out.push(' ');
                    }
                    out.push_str(&quote_for_target(name, remote));
                }
                i += 2;
            }
            b'.' => {
                if let Some(first) = selected.first() {
                    out.push_str(&quote_for_target(file_stem(first), remote));
                }
                i += 2;
            }
            _ => {
                if let Some(first) = selected.first() {
                    out.push_str(&quote_for_target(first, remote));
                }
                i += 1;
            }
        }
    }

    out
}

/// Classic default WinSCP custom commands.
pub fn default_winscp_custom_commands() -> Vec<CustomCommand> {
    let defs = [
        (
            "Archive (.tar.gz)",
            "tar -czf \"!?Archive name?archive.tar.gz!\" -- !&",
        ),
        ("Extract (.tar.gz)", "tar -xzf !"),
        ("Disk Usage (du -sh)", "du -sh -- !&"),
        ("Tail 100 lines", "tail -n 100 -- !"),
        ("Search text (grep)", "grep -rn \"!?Search pattern?!\" !/"),
        ("File Details (stat)", "stat -- !"),
    ];

    defs.into_iter()
        .map(|(name, command)| CustomCommand {
            id: Uuid::new_v4(),
            name: name.to_string(),
            command: command.to_string(),
            shortcut: String::new(),
            remote: true,
            apply_to_dirs: true,
            show_results: true,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_prompts_handles_defaults_and_escapes() {
        let tpl = "echo !! && tar -czf \"!?Archive name?archive.tar.gz!\" && grep \"!?Pattern!\" !&";
        let prompts = extract_custom_prompts(tpl);
        assert_eq!(
            prompts,
            vec![
                CustomCommandPrompt {
                    prompt: "Archive name".into(),
                    default_value: "archive.tar.gz".into(),
                },
                CustomCommandPrompt {
                    prompt: "Pattern".into(),
                    default_value: String::new(),
                },
            ]
        );
    }

    #[test]
    fn expand_custom_command_quotes_special_chars() {
        let selected = vec![
            "report final.pdf".to_string(),
            "bob's notes.txt".to_string(),
        ];

        let archived = expand_custom_command(
            "tar -czf \"!?Archive name?archive.tar.gz!\" !&",
            "/srv/my dir",
            &selected,
            &[],
        );
        assert_eq!(
            archived,
            "tar -czf \"archive.tar.gz\" 'report final.pdf' 'bob'\\''s notes.txt'"
        );

        let custom_ans = expand_custom_command(
            "grep -rn \"!?Search pattern?!\" !/",
            "/srv/it's here",
            &selected,
            &["TODO".into()],
        );
        assert_eq!(custom_ans, "grep -rn \"TODO\" '/srv/it'\\''s here'");

        let stem_and_escape = expand_custom_command(
            "echo !! && cp ! !..bak",
            "/tmp",
            &selected,
            &[],
        );
        assert_eq!(
            stem_and_escape,
            "echo ! && cp 'report final.pdf' 'report final'.bak"
        );

        let no_sel = expand_custom_command("stat !", "/tmp", &[], &[]);
        assert_eq!(no_sel, "stat ");
    }

    #[test]
    fn default_commands_include_six_classics() {
        let defaults = default_winscp_custom_commands();
        assert_eq!(defaults.len(), 6);
        assert_eq!(defaults[0].name, "Archive (.tar.gz)");
        assert!(defaults[0].command.contains(" -- !&"));
        assert!(defaults[2].command.contains(" -- !&"));
        assert!(defaults[3].command.contains(" -- !"));
        assert_eq!(defaults[5].name, "File Details (stat)");
        assert!(defaults[5].command.contains(" -- !"));
        assert!(defaults.iter().all(|c| c.remote && c.show_results));
    }

    #[test]
    fn windows_cmd_quoting_handles_metacharacters() {
        assert_eq!(windows_cmd_quote("simple.txt"), "\"simple.txt\"");
        assert_eq!(windows_cmd_quote("a&calc.exe"), "\"a&calc.exe\"");
        assert_eq!(windows_cmd_quote("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(windows_cmd_quote(r"C:\dir\"), r#""C:\dir\\""#);
        assert_eq!(windows_cmd_quote("%PATH%"), "\"\"^%\"PATH\"^%\"\"");

        let local_expanded = expand_custom_command_for_target(
            "dir !/",
            r"C:\my dir",
            &["file name.txt".into()],
            &[],
            false,
        );
        #[cfg(windows)]
        assert_eq!(local_expanded, r#"dir "C:\my dir""#);
        #[cfg(not(windows))]
        assert_eq!(local_expanded, r"dir 'C:\my dir'");
    }
}
