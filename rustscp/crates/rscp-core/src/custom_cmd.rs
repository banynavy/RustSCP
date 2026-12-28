//! Custom commands: templates with patterns that stand for files, directories and answers.
//!
//! | Pattern | Meaning |
//! |---|---|
//! | `!` | name of the file; the command runs once for every selected file |
//! | `!.` | the same without the extension, unless a letter or digit follows: `!.bak` is `!` and `.bak` |
//! | `!&` | names of all the files, separated by spaces; the command runs once |
//! | `!/` | current directory |
//! | `!?Prompt?Default!` | answer of the user; with `\?` before the default, it is never escaped |
//! | `!!` | exclamation mark |
//!
//! A value outside quotes becomes one argument. Inside quotes of the template it becomes a part of
//! the argument there, as in `"./!"`. If the quotes seem to hold a whole command for another shell,
//! as in `sh -c "rm -rf !"`, it becomes one argument of that command. That can as well be a plain
//! text such as `"Copy of !"`, so a name gets quotes of its own there only if a shell needs them.

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::mem::take;
use thiserror::Error;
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

/// Why a custom command cannot be run.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CustomCommandError {
    /// A pattern that the original knows, such as `!u`.
    #[error("The pattern '{0}' is not supported. Write '!!' for an exclamation mark.")]
    Unsupported(String),
    #[error("The pattern '{0}' has no '!' at its end.")]
    Unterminated(String),
    /// `"!&"`, which would make one argument of all the files.
    #[error("The list of files '!&' cannot be in quotes. The names in it are quoted already.")]
    QuotedList,
    /// Shells disagree about quotes there.
    #[error("A pattern cannot be inside $'...' or \"${{...}}\".")]
    Misplaced,
    /// `sh -c "cat dir/!"` with a name that the inner shell would not take literally.
    #[error(
        "The name '{0}' has characters that are special to a shell, and the pattern is inside a \
         command for another shell. Put quotes around the path there, as in sh -c \"cat 'dir/!'\"."
    )]
    InnerShell(String),
    #[error("The command needs files, and none are selected.")]
    NoFiles,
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
    format!("\"{}\"", windows_quoted_content(s, true, 0, true))
}

/// `value` for a place inside quotes of a program argument. `cmd.exe` does not know `\"`, so it can
/// take that place for unquoted text (`cmd_quoted` is `false`). `backslashes` counts those just
/// before the value.
fn windows_quoted_content(
    value: &str,
    cmd_quoted: bool,
    mut backslashes: usize,
    quote_follows: bool,
) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for ch in value.chars() {
        // Backslashes before a quote are doubled, whatever the quote is for.
        if ch == '"' || (ch == '%' && cmd_quoted) {
            out.push_str(&"\\".repeat(backslashes));
        }
        backslashes = if ch == '\\' { backslashes + 1 } else { 0 };
        match ch {
            // Outside the quotes for a moment, where `^` works.
            '"' if cmd_quoted => out.push_str("\"\\^\"\""),
            '%' if cmd_quoted => out.push_str("\"^%\""),
            '"' => out.push_str("\\^\""),
            '%' | '^' | '&' | '|' | '<' | '>' | '(' | ')' if !cmd_quoted => {
                out.push('^');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    if quote_follows {
        out.push_str(&"\\".repeat(backslashes));
    }
    out
}

fn file_stem(name: &str) -> &str {
    let base_start = name.rfind(['/', '\\']).map_or(0, |i| i + 1);
    match name[base_start..].rfind('.') {
        Some(rel_idx) if rel_idx > 0 => &name[..base_start + rel_idx],
        _ => name,
    }
}

#[derive(Debug, Clone, Copy)]
struct Prompt<'a> {
    label: &'a str,
    default: &'a str,
    /// The answer can be several arguments even inside quotes.
    as_typed: bool,
}

#[derive(Debug, Clone, Copy)]
enum Token<'a> {
    Text(&'a str),
    File,
    Stem,
    List,
    Dir,
    Prompt(Prompt<'a>),
}

/// Part of a template, with what is around it.
struct Part<'a> {
    token: Token<'a>,
    before: &'a str,
    after: &'a str,
}

/// Reads the first token of a template that is not empty. Returns also its length.
fn read_token(rest: &str, remote: bool) -> Result<(Token<'_>, usize), CustomCommandError> {
    let Some(pattern) = rest.strip_prefix('!') else {
        let end = rest.find('!').unwrap_or(rest.len());
        return Ok((Token::Text(&rest[..end]), end));
    };
    let unsupported = |name: &str| Err(CustomCommandError::Unsupported(name.to_string()));
    let mut chars = pattern.chars();
    let token = match chars.next().unwrap_or(' ').to_ascii_lowercase() {
        '!' => Token::Text("!"),
        '/' => Token::Dir,
        '&' => Token::List,
        '.' if !chars.next().is_some_and(char::is_alphanumeric) => Token::Stem,
        '?' => {
            let Some(end) = pattern.find('!') else {
                return Err(CustomCommandError::Unterminated(rest.to_string()));
            };
            let text = &pattern[1..end];
            let (label, default) = text.split_once('?').unwrap_or((text, ""));
            let typed_label = label.strip_suffix('\\').filter(|_| text.contains('?'));
            let prompt = Prompt {
                label: typed_label.unwrap_or(label),
                default,
                as_typed: typed_label.is_some(),
            };
            return Ok((Token::Prompt(prompt), end + 2));
        }
        // Patterns of the original for the session, its password among them.
        's' | 'e' | '@' | 'u' | 'p' | 'k' | '#' | 'n' => return unsupported(&rest[..2]),
        '`' => {
            let end = pattern[1..].find('`').map_or(2, |end| end + 3);
            return unsupported(&rest[..end]);
        }
        '^' if !remote || pattern.starts_with("^!") => return unsupported("!^!"),
        '\\' if !remote => return unsupported("!\\"),
        _ => return Ok((Token::File, 1)),
    };
    Ok((token, 2))
}

/// The only reader of templates.
fn read_template(template: &str, remote: bool) -> Result<Vec<Part<'_>>, CustomCommandError> {
    let mut parts = Vec::new();
    let mut start = 0;
    while start < template.len() {
        let (token, length) = read_token(&template[start..], remote)?;
        parts.push(Part {
            token,
            before: &template[..start],
            after: &template[start + length..],
        });
        start += length;
    }
    Ok(parts)
}

/// The prompts of a command template in the order of their answers. None if the template has an
/// error, which [`validate_custom_command`] tells.
pub fn extract_custom_prompts(template: &str) -> Vec<CustomCommandPrompt> {
    let parts = read_template(template, true).unwrap_or_default();
    parts
        .iter()
        .filter_map(|part| match part.token {
            Token::Prompt(prompt) => Some(CustomCommandPrompt {
                prompt: prompt.label.to_string(),
                default_value: prompt.default.to_string(),
            }),
            _ => None,
        })
        .collect()
}

/// Whether the command works with the selected files (`!`, `!.` or `!&`), so that it cannot be run
/// without any. `false` if the template has an error, which [`validate_custom_command`] tells.
pub fn custom_command_needs_files(template: &str) -> bool {
    let parts = read_template(template, true).unwrap_or_default();
    parts
        .iter()
        .any(|part| matches!(part.token, Token::File | Token::Stem | Token::List))
}

/// Finds errors that do not depend on the selected files.
pub fn validate_custom_command(template: &str, remote: bool) -> Result<(), CustomCommandError> {
    let parts = read_template(template, remote)?;
    expand(&parts, "/", &["file".to_string()], &[], remote).map(|_| ())
}

/// What the text at some place of a shell command belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Nest {
    /// Commands up to this character: `)` or the `}` of `${`.
    Commands(Option<char>),
    Comment,
    Single,
    /// `$'...'`, where only some shells know escape sequences.
    Ansi,
    Double,
    /// `${...}` inside double quotes.
    Expansion,
}

/// Stands for a file or a directory in the text of a word.
const NAME: char = '\0';
/// Stands for an answer, or for what the shell puts in place of `$x`.
const UNKNOWN: char = '\u{FFFC}';

/// What a pattern stands for.
#[derive(Debug, Clone, Copy)]
enum Value<'a> {
    Name(&'a str),
    List(&'a [String]),
    /// Text of the user, which an inner shell may interpret.
    Answer(&'a str),
}

fn separates_words(ch: char) -> bool {
    ch.is_whitespace() || ";&|<>()".contains(ch)
}

/// Whether a file or a directory is a word of its own in a command, with something before it.
fn has_name_as_word(text: &str) -> bool {
    let after = text.chars().skip(1);
    text.chars().zip(after).any(|(before, ch)| ch == NAME && separates_words(before))
}

/// Whether a shell does not take the name literally without quotes.
fn needs_shell_quotes(name: &str, starts_word: bool) -> bool {
    name.chars().any(|ch| {
        separates_words(ch) || ch.is_control() || "\\'\"`$*?[]{}!^".contains(ch)
    }) || (starts_word && name.contains(['#', '~', '=']))
}

/// `name` in quotes that hold a command for another shell, or only a text such as `Copy of !`. It
/// gets quotes of its own only if that shell could take it for something else without them.
/// `before` is the word so far, `after` all that follows.
fn name_in_quotes(name: &str, before: &str, starts_command: bool, after: &str) -> String {
    const RESERVED: [&str; 17] = [
        "case", "coproc", "do", "done", "elif", "else", "esac", "fi", "for", "function", "if", "in",
        "select", "then", "time", "until", "while",
    ];
    let rest = after.split(separates_words).next().unwrap_or_default();
    let word = format!("{before}{name}{rest}");
    // `2>` redirects something else than `'2'>`.
    let is_descriptor = after[rest.len()..].starts_with(['<', '>'])
        && word.chars().all(|ch| ch.is_ascii_digit());
    // Such as `~!`, `x=!`, `[!]` and `{!..9}`.
    let is_in_pattern = before.contains(['~', '=', '[', '{']);
    let is_syntax = starts_command && (RESERVED.contains(&word.as_str()) || rest.contains('='));
    if name.is_empty()
        || needs_shell_quotes(name, true)
        || is_descriptor
        || is_in_pattern
        || is_syntax
    {
        posix_shell_quote(name)
    } else {
        name.to_string()
    }
}

/// How sure it is that a word of a command is a command for another shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellSign {
    None,
    /// The word follows an option such as `-c`, which has other meanings, too.
    Option,
    Shell,
}

/// A simple command that is being read.
#[derive(Debug, Clone, Default)]
struct SimpleCommand {
    /// The words that are complete, without their quotes.
    words: Vec<String>,
    /// The word that is being read, the same way.
    word: String,
    /// Where the open quotes begin in it.
    quotes: usize,
    /// Counts the words that have ended here, also those of other commands.
    ended: usize,
}

impl SimpleCommand {
    /// Words before a command.
    const INTRODUCTIONS: [&str; 12] = [
        "if", "then", "elif", "else", "while", "until", "do", "!", "{", "time", "command",
        "builtin",
    ];

    /// Whether the word that is being read can be the first one of a command.
    fn is_start(&self) -> bool {
        self.words.iter().all(|word| Self::INTRODUCTIONS.contains(&word.as_str()))
    }

    fn end_word(&mut self) {
        self.ended += 1;
        if !self.word.is_empty() {
            self.words.push(take(&mut self.word));
        }
    }

    fn end(&mut self) {
        self.end_word();
        self.words.clear();
    }

    /// Whether the open quotes hold a command, by what is before them.
    fn sign(&self) -> ShellSign {
        const SHELLS: [&str; 10] =
            ["sh", "ash", "bash", "csh", "dash", "fish", "ksh", "mksh", "tcsh", "zsh"];
        fn program(word: &str) -> &str {
            word.rsplit('/').next().unwrap_or(word)
        }

        let mut words: Vec<&str> = self.words.iter().map(String::as_str).collect();
        let mut first =
            words.iter().skip_while(|w| w.contains('=') || Self::INTRODUCTIONS.contains(w));
        if first.next() == Some(&"eval") || is_command_of_ssh(&words) {
            return ShellSign::Shell;
        }
        // The option can also be in one word with the quotes.
        let start = &self.word[..self.quotes];
        let is_in_word = start.starts_with('-');
        let option = if is_in_word { start } else { words.pop().unwrap_or_default() };
        let is_letters = |letters: &str| letters.chars().all(|ch| ch.is_ascii_alphabetic());
        let is_c = option.strip_prefix('-').is_some_and(|o| o.ends_with('c') && is_letters(o));
        if option == "-exec" || !(is_c || matches!(option, "--command" | "--command=")) {
            return ShellSign::None;
        }
        // Other options can be before it, as in `bash -o pipefail -c`.
        let is_option = |word: &str| word.starts_with(['-', '+']);
        while let [rest @ .., last] = &words[..] {
            let has_value = rest.last().is_some_and(|w| is_option(w) && w.ends_with(['o', 'O']));
            if !is_option(last) && !has_value {
                break;
            }
            words.pop();
        }
        let is_shell = words.last().is_some_and(|word| SHELLS.contains(&program(word)))
            || words.iter().any(|word| matches!(program(word), "su" | "runuser"));
        if is_shell { ShellSign::Shell } else { ShellSign::Option }
    }
}

/// Whether the word after these ones is a part of the command that `ssh` runs on another server.
fn is_command_of_ssh(words: &[&str]) -> bool {
    let is_program = |word: &str, name: &str| word.rsplit('/').next() == Some(name);
    let Some(at) = words.iter().position(|word| is_program(word, "ssh")) else {
        return false;
    };
    if words[..at].iter().any(|word| is_program(word, "rsync")) {
        return false;
    }
    let mut arguments = words[at + 1..].iter();
    while let Some(argument) = arguments.next() {
        let Some(letters) = argument.strip_prefix('-') else {
            // The server.
            return true;
        };
        let value = letters.find(|ch: char| "BbcDEeFIiJLlmOoPpQRSWw".contains(ch));
        if value.is_some_and(|value| value + 1 == letters.len()) {
            arguments.next();
        }
    }
    false
}

/// Commands for a POSIX shell: the whole text, or what is between backquotes in another one.
#[derive(Debug, Clone)]
struct ShellLevel {
    nests: Vec<Nest>,
    /// The command outside the nests, and one for each nest with commands or an expansion.
    commands: Vec<SimpleCommand>,
    /// After a backslash.
    escaped: bool,
    /// After a `$`.
    dollar: bool,
    /// After a `$` and letters, which can go on.
    variable: bool,
    word_start: bool,
}

impl ShellLevel {
    fn new() -> Self {
        Self {
            nests: Vec::new(),
            commands: vec![SimpleCommand::default()],
            escaped: false,
            dollar: false,
            variable: false,
            word_start: true,
        }
    }

    fn nest(&self) -> Nest {
        self.nests.last().copied().unwrap_or(Nest::Commands(None))
    }

    fn command(&mut self) -> &mut SimpleCommand {
        let last = self.commands.len() - 1;
        &mut self.commands[last]
    }

    fn open(&mut self, nest: Nest) {
        match nest {
            Nest::Commands(_) | Nest::Expansion => self.commands.push(SimpleCommand::default()),
            Nest::Single | Nest::Ansi | Nest::Double => {
                let command = self.command();
                command.quotes = command.word.len();
            }
            Nest::Comment => {}
        }
        self.nests.push(nest);
    }

    fn close(&mut self) {
        if let Some(Nest::Commands(_) | Nest::Expansion) = self.nests.pop() {
            self.commands.pop();
        }
    }

    /// Goes over a character. Returns `true` when backquotes begin.
    fn feed(&mut self, ch: char) -> bool {
        let dollar = take(&mut self.dollar);
        let word_start = take(&mut self.word_start);
        self.variable = (dollar || self.variable) && (ch.is_ascii_alphanumeric() || ch == '_');
        if take(&mut self.escaped) {
            if self.nest() == Nest::Double && !"\\$`\"\n".contains(ch) {
                self.command().word.push('\\');
            }
            if ch != '\n' {
                self.command().word.push(ch);
            }
            return false;
        }
        match (self.nest(), ch) {
            (Nest::Single | Nest::Ansi, '\'') => self.close(),
            (Nest::Single, _) => self.command().word.push(ch),
            (Nest::Comment, '\n') => {
                self.close();
                self.command().end();
                self.word_start = true;
            }
            (Nest::Comment, _) => {}
            (_, '\\') => self.escaped = true,
            (Nest::Ansi, _) => self.command().word.push(ch),
            (_, '`') => {
                self.command().word.push(UNKNOWN);
                return true;
            }
            (_, '$') => {
                self.dollar = !dollar;
                self.command().word.push(UNKNOWN);
            }
            (_, '(') if dollar => {
                self.open(Nest::Commands(Some(')')));
                self.word_start = true;
            }
            (Nest::Double | Nest::Expansion, '{') if dollar => self.open(Nest::Expansion),
            (Nest::Double, '"') | (Nest::Expansion, '}') => self.close(),
            (Nest::Expansion, '"') => self.open(Nest::Double),
            (Nest::Double | Nest::Expansion, _) => self.command().word.push(ch),
            (Nest::Commands(_), '{') if dollar => self.open(Nest::Commands(Some('}'))),
            (Nest::Commands(_), '\'') => {
                self.open(if dollar { Nest::Ansi } else { Nest::Single });
            }
            (Nest::Commands(_), '"') => self.open(Nest::Double),
            (Nest::Commands(Some(end)), _) if ch == end => self.close(),
            (Nest::Commands(_), '(') => {
                self.command().end();
                self.open(Nest::Commands(Some(')')));
                self.word_start = true;
            }
            (Nest::Commands(end), '#') if word_start && end != Some('}') => {
                self.open(Nest::Comment);
            }
            (Nest::Commands(_), _) => {
                self.word_start = ch.is_whitespace() || ";&|<>".contains(ch);
                match ch {
                    '\n' | ';' | '&' | '|' | ')' => self.command().end(),
                    _ if self.word_start => self.command().end_word(),
                    _ => self.command().word.push(ch),
                }
            }
        }
        false
    }

    /// `value` so that the shell takes it literally at this place, and `others` as more words if it
    /// is outside quotes. `inner_after` is what follows if all this is in quotes of another line.
    fn literal(
        &mut self,
        value: &str,
        others: &[String],
        inner_after: Option<&str>,
    ) -> Result<String, CustomCommandError> {
        if value.is_empty() && self.escaped {
            return Ok(String::new());
        }
        let escaped = take(&mut self.escaped);
        // A `$` in front must not make a variable or a command of the value.
        let apart = if take(&mut self.dollar) | take(&mut self.variable) { "\"\"" } else { "" };
        self.word_start = false;
        let more = |quote: &dyn Fn(&str) -> String| -> String {
            others.iter().map(|other| format!(" {}", quote(other))).collect()
        };
        Ok(match self.nest() {
            Nest::Comment => {
                let in_line = |text: &str| text.replace('\n', " ");
                in_line(value) + &more(&in_line)
            }
            Nest::Ansi | Nest::Expansion => return Err(CustomCommandError::Misplaced),
            Nest::Single => value.replace('\'', "'\\''"),
            Nest::Double => {
                let own_backslash = if escaped { "\\" } else { "" };
                format!("{apart}{own_backslash}{}", with_backslashes(value, "\\$`\""))
            }
            Nest::Commands(_) => {
                let command = self.command();
                let quote = |text: &str, before: &str, starts_command| match inner_after {
                    Some(after) => name_in_quotes(text, before, starts_command, after),
                    None => posix_shell_quote(text),
                };
                let mut rest = value.chars();
                let word = match rest.next() {
                    // The backslash works for the first character, except that it hides a line
                    // break.
                    Some(first) if escaped && first != '\n' => {
                        format!("{first}{}", posix_shell_quote(rest.as_str()))
                    }
                    _ if escaped => format!("\n{}", posix_shell_quote(value)),
                    _ => format!("{apart}{}", quote(value, &command.word, command.is_start())),
                };
                word + &more(&|other| quote(other, "", false))
            }
        })
    }
}

fn with_backslashes(value: &str, special: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if special.contains(ch) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Follows the quotes of a command line for a POSIX shell.
#[derive(Debug, Clone)]
struct ShellLine {
    /// Each level but the last one is inside backquotes, which contain the next level.
    levels: Vec<ShellLevel>,
    /// It is what quotes of another line hold.
    is_inner: bool,
}

impl ShellLine {
    /// The beginning of a line.
    fn new(text: &str) -> Self {
        let mut line = Self {
            levels: vec![ShellLevel::new()],
            is_inner: false,
        };
        line.feed_text(text);
        line
    }

    /// The beginning of what quotes of another line hold.
    fn in_quotes(text: &str) -> Self {
        Self {
            is_inner: true,
            ..Self::new(text)
        }
    }

    fn feed_text(&mut self, text: &str) {
        for ch in text.chars() {
            self.feed(0, ch);
        }
    }

    fn feed(&mut self, at: usize, ch: char) {
        let is_last = at + 1 == self.levels.len();
        let level = &mut self.levels[at];
        if is_last {
            if level.feed(ch) {
                self.levels.push(ShellLevel::new());
            }
            return;
        }
        // The shell removes some backslashes before it reads what is between the backquotes.
        let quoted = matches!(level.nest(), Nest::Double | Nest::Expansion);
        if take(&mut level.escaped) {
            if !matches!(ch, '\\' | '`' | '$') && !(quoted && ch == '"') {
                self.feed(at + 1, '\\');
            }
            self.feed(at + 1, ch);
        } else if ch == '\\' {
            level.escaped = true;
        } else if ch == '`' {
            self.levels.truncate(at + 1);
        } else {
            self.feed(at + 1, ch);
        }
    }

    /// Whether no quotes or brackets are open.
    fn is_complete(&self) -> bool {
        self.levels.len() == 1 && matches!(self.levels[0].nests[..], [] | [Nest::Comment])
    }

    /// `after` is the text that follows, with a [`NAME`] for each file or directory.
    fn literal(&mut self, value: Value, after: &str) -> Result<String, CustomCommandError> {
        let last = self.levels.len() - 1;
        let mut backslashes = Vec::new();
        for at in 0..last {
            let escaped = take(&mut self.levels[at].escaped);
            if escaped {
                self.feed(at + 1, '\\');
            }
            backslashes.push(escaped);
        }
        let level = &mut self.levels[last];
        let in_quotes = matches!(level.nest(), Nest::Single | Nest::Double);
        if level.escaped && in_quotes && !matches!(value, Value::Name("") | Value::Answer("")) {
            // It does not escape the value.
            level.command().word.push('\\');
        }
        let (first, others): (Cow<str>, &[String]) = match value {
            Value::Answer(answer) => (answer.into(), &[]),
            _ if in_quotes => (self.names_in_quotes(value, after)?.into(), &[]),
            Value::Name(name) => (name.into(), &[]),
            Value::List(names) => match names.split_first() {
                Some((name, others)) => (name.into(), others),
                None => return Err(CustomCommandError::NoFiles),
            },
        };
        let level = &mut self.levels[last];
        let mut text = level.literal(&first, others, self.is_inner.then_some(after))?;
        let is_answer = matches!(value, Value::Answer(_));
        level.command().word.push(if is_answer { UNKNOWN } else { NAME });
        for escaped in backslashes.into_iter().rev() {
            text = with_backslashes(&text, "\\`$");
            if escaped {
                // Makes a pair with the one of the template.
                text.insert(0, '\\');
            }
        }
        Ok(text)
    }

    /// The rest of the word after a name in quotes, and the length of its part in these quotes.
    fn rest_of_word(&self, after: &str) -> (String, usize) {
        let mut line = self.clone();
        let at = line.levels.len() - 1;
        let level = &mut line.levels[at];
        level.escaped = false;
        level.dollar = false;
        level.variable = false;
        let (nests, commands) = (level.nests.len(), level.commands.len());
        let ended = level.command().ended;
        let mut length = level.command().word.len();

        let mut rest = String::new();
        let mut in_quotes = None;
        for ch in after.chars() {
            line.feed(0, ch);
            let Some(level) = line.levels.get(at) else {
                break;
            };
            let command = level.commands.get(commands - 1).filter(|c| c.ended == ended);
            let Some(command) = command else {
                break;
            };
            rest.push_str(&command.word[length..]);
            length = command.word.len();
            if level.nests.len() < nests {
                in_quotes.get_or_insert(rest.len());
            }
        }
        let in_quotes = in_quotes.unwrap_or(rest.len());
        (rest, in_quotes)
    }

    /// What the open quotes have to contain for files or a directory. If they hold a command for
    /// another shell, that one has to take the names literally, too.
    fn names_in_quotes(&self, value: Value, after: &str) -> Result<String, CustomCommandError> {
        let level = &self.levels[self.levels.len() - 1];
        let command = &level.commands[level.commands.len() - 1];
        let (rest, rest_in_quotes) = self.rest_of_word(after);
        let mut inner = Self::in_quotes(&command.word);
        // Otherwise it is a text with an apostrophe.
        let is_complete = Self::new(&format!("{}{NAME}{rest}", command.word)).is_complete();
        let name = match value {
            Value::Name(name) => name,
            Value::List(_) if is_complete => return inner.literal(value, &rest),
            Value::List(names) => {
                let names = names.iter().map(|name| name_in_quotes(name, "", false, &rest));
                return Ok(names.collect::<Vec<_>>().join(" "));
            }
            Value::Answer(answer) => return Ok(answer.to_string()),
        };
        let quoted = format!(
            "{}{NAME}{}",
            &command.word[command.quotes..],
            &rest[..rest_in_quotes]
        );
        let literal = inner.literal(value, &rest);
        if is_complete && has_name_as_word(&quoted) {
            return literal;
        }

        // The pattern is only a part of a word there, so the quotes can as well hold a plain text
        // such as "my dir/!".
        let is_same = match &literal {
            Ok(text) if text == name => true,
            // After a variable.
            Ok(text) if text.starts_with("\"\"") => false,
            Err(CustomCommandError::InnerShell(_)) => return literal,
            _ => !needs_shell_quotes(name, command.word.is_empty()),
        };
        let has_words = command.word.contains(separates_words) || rest.contains(separates_words);
        let is_command = match command.sign() {
            ShellSign::None => false,
            ShellSign::Option => has_words,
            ShellSign::Shell => true,
        };
        if is_command && !is_same {
            return Err(CustomCommandError::InnerShell(name.to_string()));
        }
        Ok(name.to_string())
    }
}

/// Follows the quotes of a command line for `cmd.exe` and the program that it starts.
#[derive(Debug, Default)]
struct WindowsLine {
    /// The command line of the program so far.
    text: String,
    /// Inside quotes for `cmd.exe`.
    cmd_quoted: bool,
    /// Inside quotes for the program.
    arg_quoted: bool,
    /// After a `^`.
    caret: bool,
    backslashes: usize,
}

impl WindowsLine {
    fn feed(&mut self, ch: char) {
        if !self.cmd_quoted && !self.caret && ch == '^' {
            self.caret = true;
            return;
        }
        let escaped = take(&mut self.caret) || self.cmd_quoted;
        if !escaped && matches!(ch, '&' | '|' | '\n') {
            // Another program.
            *self = Self::default();
            return;
        }
        self.text.push(ch);
        if ch == '"' {
            if self.cmd_quoted || !escaped {
                self.cmd_quoted = !self.cmd_quoted;
            }
            if self.backslashes % 2 == 0 {
                self.arg_quoted = !self.arg_quoted;
            }
        }
        self.backslashes = if ch == '\\' { self.backslashes + 1 } else { 0 };
    }

    /// `value` as an argument, or as a part of the argument whose quotes are open.
    fn literal(&mut self, value: &str, after: &str) -> String {
        if !self.arg_quoted {
            return self.quoted(value);
        }
        let after = after.trim_start_matches('\\');
        let after = after.strip_prefix('^').filter(|_| !self.cmd_quoted).unwrap_or(after);
        let quote_follows = after.starts_with('"');
        let text = windows_quoted_content(value, self.cmd_quoted, self.backslashes, quote_follows);
        let trailing = value.chars().rev().take_while(|ch| *ch == '\\').count();
        self.backslashes = match trailing {
            _ if quote_follows => 0,
            count if count == value.len() => self.backslashes + count,
            count => count,
        };
        self.after_caret(text)
    }

    /// `value` with quotes of its own.
    fn quoted(&mut self, value: &str) -> String {
        let backslashes = "\\".repeat(take(&mut self.backslashes));
        // A quote ends the quotes that are open for `cmd.exe`.
        let inside = !self.cmd_quoted && !self.caret;
        let content = windows_quoted_content(value, inside, 0, true);
        let quote = if self.caret { "^\"" } else { "\"" };
        self.after_caret(format!("{backslashes}{quote}{content}{quote}"))
    }

    /// A `^` of the template works for the first character.
    fn after_caret(&mut self, text: String) -> String {
        if text.is_empty() || !take(&mut self.caret) {
            return text;
        }
        text.strip_prefix('^').map(str::to_string).unwrap_or(text)
    }

    /// The number of quotes in a command that is for another `cmd.exe`, as in `cmd /c "del !"`.
    /// That one removes the first and the last of them. 0 if there is no such command.
    fn quotes_of_inner_command(&self) -> usize {
        let mut rest = self.text.trim_start();
        let mut is_cmd = false;
        while !rest.is_empty() {
            let mut quoted = false;
            let end = rest.find(|ch: char| {
                quoted ^= ch == '"';
                ch.is_whitespace() && !quoted
            });
            // It is as long as in the text.
            let word = rest[..end.unwrap_or(rest.len())].to_ascii_lowercase();
            let is_switch = is_cmd && word.starts_with('/');
            let run = ["/c", "/k", "/r"].iter().filter_map(|name| word.find(name)).min();
            if let Some(at) = run.filter(|_| is_switch) {
                let command = rest[at + 2..].trim_start();
                let is_quoted = command.starts_with('"');
                return if is_quoted { command.matches('"').count() } else { 0 };
            }
            let program = word.trim_start_matches(['(', '@']).trim_matches('"');
            let program = program.rsplit(['\\', '/']).next().unwrap_or(program);
            is_cmd = is_switch || matches!(program, "cmd" | "cmd.exe" | "%comspec%");
            rest = rest[word.len()..].trim_start();
        }
        0
    }

    /// The path of a file or a directory. `is_enclosed` tells whether it is between two quotes.
    fn name(&mut self, name: &str, is_enclosed: bool, after: &str) -> String {
        let inner = match self.quotes_of_inner_command() {
            _ if self.caret => return self.literal(name, after),
            // Outside quotes for the inner one.
            count if count % 2 == 1 && (count == 1 || !is_enclosed) => windows_cmd_quote(name),
            count if count % 2 == 0 && count > 0 && is_enclosed => {
                windows_quoted_content(name, true, 0, true)
            }
            _ => return self.literal(name, after),
        };
        self.through_cmd(&inner)
    }

    fn list(&mut self, names: &[String]) -> String {
        let is_inner = !self.caret && self.quotes_of_inner_command() % 2 == 1;
        let quote = |name: &String| match is_inner {
            true => self.through_cmd(&windows_cmd_quote(name)),
            false => self.quoted(name),
        };
        names.iter().map(quote).collect::<Vec<_>>().join(" ")
    }

    /// Text that another `cmd.exe` gets unchanged from this one.
    fn through_cmd(&mut self, text: &str) -> String {
        let mut out = "\\".repeat(take(&mut self.backslashes));
        let mut quoted = self.cmd_quoted;
        for ch in text.chars() {
            if ch == '"' {
                quoted = !quoted;
            } else if !quoted && "^&|<>()%".contains(ch) {
                out.push('^');
            }
            out.push(ch);
        }
        out
    }
}

/// A command that is being put together.
struct CommandLine {
    text: String,
    quotes: Quotes,
}

enum Quotes {
    Shell(ShellLine),
    Windows(WindowsLine),
}

impl CommandLine {
    fn new(remote: bool) -> Self {
        let quotes = if remote || !cfg!(windows) {
            Quotes::Shell(ShellLine::new(""))
        } else {
            Quotes::Windows(WindowsLine::default())
        };
        Self {
            text: String::new(),
            quotes,
        }
    }

    fn is_quoted(&self) -> bool {
        match &self.quotes {
            Quotes::Shell(line) => line.levels.last().is_some_and(|level| {
                !matches!(level.nest(), Nest::Commands(_) | Nest::Comment)
            }),
            Quotes::Windows(line) => line.cmd_quoted || line.arg_quoted,
        }
    }

    /// Text whose special characters work.
    fn push_text(&mut self, text: &str) {
        match &mut self.quotes {
            Quotes::Shell(line) => line.feed_text(text),
            Quotes::Windows(line) => text.chars().for_each(|ch| line.feed(ch)),
        }
        self.text.push_str(text);
    }

    /// `after` is what follows in the template, with a [`NAME`] for each file or directory.
    fn push_value(
        &mut self,
        value: Value,
        part: &Part,
        after: &str,
    ) -> Result<(), CustomCommandError> {
        let mut around = ['"', '\''].into_iter();
        let is_enclosed =
            around.any(|quote| part.before.ends_with(quote) && part.after.starts_with(quote));
        if matches!(value, Value::List(_)) && is_enclosed && self.is_quoted() {
            return Err(CustomCommandError::QuotedList);
        }
        let text = match (&mut self.quotes, value) {
            (Quotes::Shell(line), _) => line.literal(value, after)?,
            (Quotes::Windows(line), Value::Answer(answer)) => line.literal(answer, part.after),
            (Quotes::Windows(line), Value::Name(name)) => line.name(name, is_enclosed, part.after),
            (Quotes::Windows(line), Value::List(names)) => {
                if is_enclosed && line.quotes_of_inner_command() > 0 {
                    return Err(CustomCommandError::QuotedList);
                }
                line.list(names)
            }
        };
        self.text.push_str(&text);
        Ok(())
    }
}

fn expand(
    parts: &[Part],
    cwd: &str,
    files: &[String],
    answers: &[String],
    remote: bool,
) -> Result<String, CustomCommandError> {
    let mut answers = answers.iter();
    let texts: Vec<&str> = parts
        .iter()
        .map(|part| match part.token {
            Token::Text(text) => text,
            Token::Prompt(prompt) => {
                let answer = answers.next().filter(|answer| !answer.is_empty());
                answer.map_or(prompt.default, String::as_str)
            }
            Token::File | Token::Stem | Token::List | Token::Dir => "",
        })
        .collect();
    // What follows each part.
    let mut rests = vec![String::new()];
    for (part, text) in parts.iter().zip(&texts).skip(1).rev() {
        let mut rest = match part.token {
            Token::Text(_) | Token::Prompt(Prompt { as_typed: true, .. }) => text.to_string(),
            Token::Prompt(_) => UNKNOWN.to_string(),
            Token::File | Token::Stem | Token::List | Token::Dir => NAME.to_string(),
        };
        rest.push_str(&rests[rests.len() - 1]);
        rests.push(rest);
    }
    rests.reverse();

    let mut line = CommandLine::new(remote);
    let file = files.first().map_or("", String::as_str);
    for (index, part) in parts.iter().enumerate() {
        let after = &rests[index];
        match part.token {
            Token::Text(text) => line.push_text(text),
            Token::File => line.push_value(Value::Name(file), part, after)?,
            Token::Stem => line.push_value(Value::Name(file_stem(file)), part, after)?,
            Token::List => line.push_value(Value::List(files), part, after)?,
            Token::Dir => {
                let next = parts.get(index + 1).map(|next| next.token);
                if remote && matches!(next, Some(Token::File | Token::Stem)) {
                    // `!/!` is the full path of the file.
                    let dir = format!("{}/", cwd.trim_end_matches('/'));
                    line.push_value(Value::Name(&dir), part, after)?;
                } else {
                    line.push_value(Value::Name(cwd), part, after)?;
                }
            }
            Token::Prompt(prompt) => {
                if prompt.as_typed || !line.is_quoted() {
                    line.push_text(texts[index]);
                } else {
                    line.push_value(Value::Answer(texts[index]), part, after)?;
                }
            }
        }
    }
    Ok(line.text)
}

/// The commands that a template makes, to be run one after another: one for each selected file if
/// it contains `!` or `!.`, a single one if it contains `!&` or no file at all. Next to `!&`, `!`
/// is the first file. Remote commands are for a POSIX shell, local ones for the shell of this
/// computer.
pub fn expand_custom_commands_for_target(
    template: &str,
    cwd: &str,
    selected: &[String],
    answers: &[String],
    remote: bool,
) -> Result<Vec<String>, CustomCommandError> {
    let parts = read_template(template, remote)?;
    let has_list = parts.iter().any(|part| matches!(part.token, Token::List));
    let has_file = parts.iter().any(|part| matches!(part.token, Token::File | Token::Stem));
    if (has_list || has_file) && selected.is_empty() {
        // Nothing may take the place of the files, e.g. in `rm -rf /data/!`.
        return Err(CustomCommandError::NoFiles);
    }
    if has_file && !has_list {
        let files = selected.iter().map(std::slice::from_ref);
        files.map(|file| expand(&parts, cwd, file, answers, remote)).collect()
    } else {
        Ok(vec![expand(&parts, cwd, selected, answers, remote)?])
    }
}

/// [`expand_custom_command_for_target`] for remote POSIX shells.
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

/// Like [`expand_custom_commands_for_target`], but all in one command line. It is empty if there is
/// an error, so that nothing is run.
pub fn expand_custom_command_for_target(
    template: &str,
    cwd: &str,
    selected: &[String],
    answers: &[String],
    remote: bool,
) -> String {
    let commands = expand_custom_commands_for_target(template, cwd, selected, answers, remote);
    let separator = if remote || !cfg!(windows) { "\n" } else { " & " };
    commands.unwrap_or_default().join(separator)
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
            &selected[..1],
            &[],
        );
        assert_eq!(
            stem_and_escape,
            "echo ! && cp 'report final.pdf' 'report final'.bak"
        );

        // An empty command is not run.
        let no_sel = expand_custom_command("rm -rf /data/!", "/tmp", &[], &[]);
        assert_eq!(no_sel, "");
        assert_eq!(expand_custom_command("ls !u", "/tmp", &selected, &[]), "");
        let both = expand_custom_command("stat !", "/tmp", &selected, &[]);
        assert_eq!(both, "stat 'report final.pdf'\nstat 'bob'\\''s notes.txt'");
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    fn remote(template: &str, files: &[&str]) -> Result<Vec<String>, CustomCommandError> {
        expand_custom_commands_for_target(template, "/srv/my dir", &names(files), &[], true)
    }

    /// The only command for one file.
    fn remote_one(template: &str, file: &str) -> String {
        let mut commands = remote(template, &[file]).unwrap();
        assert_eq!(commands.len(), 1, "{template}");
        commands.remove(0)
    }

    #[test]
    fn command_runs_once_for_each_file_or_once_for_the_list() {
        let files = ["a", "b c", "d.txt"];
        assert_eq!(remote("gzip !", &files).unwrap(), ["gzip 'a'", "gzip 'b c'", "gzip 'd.txt'"]);
        assert_eq!(remote("ls !.", &files).unwrap(), ["ls 'a'", "ls 'b c'", "ls 'd'"]);
        assert_eq!(remote("tar -c !&", &files).unwrap(), ["tar -c 'a' 'b c' 'd.txt'"]);
        assert_eq!(remote("tar -cf !.tar !&", &files).unwrap(), ["tar -cf 'a'.tar 'a' 'b c' 'd.txt'"]);
        assert_eq!(remote("ls !/ !!", &files).unwrap(), ["ls '/srv/my dir' !"]);
        assert_eq!(remote("uptime", &[]).unwrap(), ["uptime"]);
        for template in ["rm -rf /data/!", "rm -rf !&", "rm !.", "rm \"!\""] {
            assert_eq!(remote(template, &[]), Err(CustomCommandError::NoFiles), "{template}");
        }

        let answers = names(&["/x", ""]);
        let template = "mv ! !?To?!; echo !?What?done!";
        let commands =
            expand_custom_commands_for_target(template, "/", &names(&["a", "b"]), &answers, true);
        assert_eq!(commands.unwrap(), ["mv 'a' /x; echo done", "mv 'b' /x; echo done"]);
    }

    #[test]
    fn dot_belongs_to_the_extension_when_a_letter_or_digit_follows() {
        for (template, command) in [
            ("cp ! !.bak", "cp 'a.txt' 'a.txt'.bak"),
            ("cp ! !.1", "cp 'a.txt' 'a.txt'.1"),
            ("cp ! \"!.bak\"", "cp 'a.txt' \"a.txt.bak\""),
            ("cp ! !.ảnh", "cp 'a.txt' 'a.txt'.ảnh"),
            ("cp ! !..bak", "cp 'a.txt' 'a'.bak"),
            ("cp ! \"!..bak\"", "cp 'a.txt' \"a.bak\""),
            ("mkdir !.", "mkdir 'a'"),
            ("mkdir !. ok", "mkdir 'a' ok"),
        ] {
            assert_eq!(remote_one(template, "a.txt"), command);
        }
    }

    /// Commands that the original has by default, among others.
    #[test]
    fn quotes_of_the_template_are_used() {
        for (template, file, command) in [
            ("\"./!\"", "run me", "\"./run me\""),
            ("touch \"!\"", "it's", "touch \"it's\""),
            ("touch \"!\"", "$(id) `id` \"\\", "touch \"\\$(id) \\`id\\` \\\"\\\\\""),
            ("touch '!'", "it's $(id)", "touch 'it'\\''s $(id)'"),
            ("touch \"a '!'\"", "it's $x", "touch \"a 'it's \\$x'\""),
            ("touch 'a \"!\"'", "it's $x", "touch 'a \"it'\\''s $x\"'"),
            ("tar -xz --directory=\"!?Dir?.!\" -f \"!\"", "$a", "tar -xz --directory=\".\" -f \"\\$a\""),
            // Quotes that are escaped or already closed.
            ("echo \\\"!", "a b", "echo \\\"'a b'"),
            ("echo \"\\\"!\"", "a$b", "echo \"\\\"a\\$b\""),
            ("echo \"x\"!'y'", "a b", "echo \"x\"'a b''y'"),
            ("echo '\\'!", "a b", "echo '\\''a b'"),
            // Commands inside quotes have quotes of their own.
            ("echo \"$(basename ! .c)\"", "a$b", "echo \"$(basename 'a$b' .c)\""),
            ("echo \"$(basename \"!\")-!\"", "a$b", "echo \"$(basename \"a\\$b\")-a\\$b\""),
            ("echo `basename ! .c`", "a`$\\", "echo `basename 'a\\`\\$\\\\' .c`"),
            ("echo \"`basename \"!\"`\"", "a$b", "echo \"`basename \"a\\\\\\$b\"`\""),
            ("ls # it's\nls !", "a b", "ls # it's\nls 'a b'"),
            // What stands before the value must not work for it.
            ("echo \\!", "$a b", "echo \\$'a b'"),
            ("echo \"\\!\"", "$a", "echo \"\\\\\\$a\""),
            ("echo $!", "(id)", "echo $\"\"'(id)'"),
            ("echo \"$!\"", "(id)", "echo \"$\"\"(id)\""),
            ("echo \"$HOME!\"", "x", "echo \"$HOME\"\"x\""),
            ("cat \"!/!\"", "a", "cat \"/srv/my dir/a\""),
            ("cat !/!", "a", "cat '/srv/my dir/''a'"),
        ] {
            assert_eq!(remote_one(template, file), command, "{template}");
        }
    }

    #[test]
    fn list_of_files_in_quotes_is_for_another_shell() {
        let files = ["it's", "$b"];
        assert_eq!(
            remote("sh -c 'ls !& | wc'", &files).unwrap(),
            ["sh -c 'ls '\\''it'\\''\\'\\'''\\''s'\\'' '\\''$b'\\'' | wc'"]
        );
        assert_eq!(
            remote("sh -c \"ls !& | wc\"", &files).unwrap(),
            ["sh -c \"ls 'it'\\\\''s' '\\$b' | wc\""]
        );
        for template in ["rm \"!&\"", "rm '!&'"] {
            assert_eq!(remote(template, &files), Err(CustomCommandError::QuotedList));
        }
        assert_eq!(remote("rm \"a\"!&\"b\"", &["c"]).unwrap(), ["rm \"a\"'c'\"b\""]);
    }

    #[test]
    fn names_are_words_of_a_command_for_another_shell() {
        for (template, file, command) in [
            ("sh -c \"cat !\"", "Old Files", "sh -c \"cat 'Old Files'\""),
            ("sh -c \"cat !\"", "a;b", "sh -c \"cat 'a;b'\""),
            ("sh -c \"cat !\"", "$(id)", "sh -c \"cat '\\$(id)'\""),
            ("sh -c \"cat !\"", "it's", "sh -c \"cat 'it'\\\\''s'\""),
            ("sudo sh -c \"rm -rf !\"", "Old Files", "sudo sh -c \"rm -rf 'Old Files'\""),
            ("sudo sh -c \"rm -rf !\"", "a;b", "sudo sh -c \"rm -rf 'a;b'\""),
            ("sudo sh -c \"rm -rf !\"", "$(id)", "sudo sh -c \"rm -rf '\\$(id)'\""),
            ("sh -c 'cat !'", "Old Files", "sh -c 'cat '\\''Old Files'\\'''"),
            ("sh -c 'cat !'", "$(id);", "sh -c 'cat '\\''$(id);'\\'''"),
            ("ssh host \"cat !. | wc\"", "a b.c", "ssh host \"cat 'a b' | wc\""),
            ("watch \"ls x&&(ls !)\"", "a b", "watch \"ls x&&(ls 'a b')\""),
            ("sh -c \"cd !/ && ls <!\"", "a b", "sh -c \"cd '/srv/my dir' && ls <'a b'\""),
            // The other names in the same quotes are for the same shell.
            ("sh -c \"ls !/!\"", "a b", "sh -c \"ls '/srv/my dir/''a b'\""),
            ("sh -c \"cp ! x/!.bak\"", "a b", "sh -c \"cp 'a b' x/'a b'.bak\""),
            ("sh -c \"ls x/! !\"", "a b", "sh -c \"ls x/'a b' 'a b'\""),
            ("sh -c \"ls !; ls 'x/!'\"", "it's", "sh -c \"ls 'it'\\\\''s'; ls 'x/it'\\\\''s'\""),
            // More shells.
            ("sh -c \"sh -c 'cat !'\"", "a b", "sh -c \"sh -c 'cat '\\\\''a b'\\\\'''\""),
            ("sh -c 'sh -c \"cat !\"'", "a b", "sh -c 'sh -c \"cat '\\''a b'\\''\"'"),
            ("echo \"$(sh -c \"cat !\")\"", "$x", "echo \"$(sh -c \"cat '\\$x'\")\""),
            ("echo `sh -c \"cat !\"`", "$x", "echo `sh -c \"cat '\\\\\\$x'\"`"),
        ] {
            assert_eq!(remote_one(template, file), command, "{template}");
        }
        assert_eq!(
            remote("sh -c \"sh -c 'ls !&'\"", &["a b", "c"]).unwrap(),
            ["sh -c \"sh -c 'ls '\\\\''a b'\\\\'' c'\""]
        );
    }

    #[test]
    fn names_in_a_text_of_several_words_get_no_quotes_without_need() {
        for (template, command) in [
            ("cp \"!\" \"Copy of !\"", "cp \"a.txt\" \"Copy of a.txt\""),
            ("mv '!' 'old !'", "mv 'a.txt' 'old a.txt'"),
            ("mv \"!\" \"old !..bak\"", "mv \"a.txt\" \"old a.bak\""),
            ("cp ! \"Backup (!)\"", "cp 'a.txt' \"Backup (a.txt)\""),
            ("cp ! \"$(echo \"Copy of !\")\"", "cp 'a.txt' \"$(echo \"Copy of a.txt\")\""),
            ("cp ! \"Copy of !/!\"", "cp 'a.txt' \"Copy of '/srv/my dir/'a.txt\""),
            ("echo \"Files: !&\"", "echo \"Files: a.txt\""),
            ("echo \"Bob's files: !&\"", "echo \"Bob's files: a.txt\""),
            // The same for commands.
            ("sh -c \"rm !\"", "sh -c \"rm a.txt\""),
            ("sh -c 'cp ! x/!.bak'", "sh -c 'cp a.txt x/a.txt.bak'"),
            ("ssh host \"sh -c 'rm !'\"", "ssh host \"sh -c 'rm a.txt'\""),
        ] {
            assert_eq!(remote_one(template, "a.txt"), command, "{template}");
        }
        assert_eq!(remote_one("cp \"!\" \"Copy of !\"", "a b"), "cp \"a b\" \"Copy of 'a b'\"");
        assert_eq!(remote("sh -c \"rm !&\"", &["a", "b c"]).unwrap(), ["sh -c \"rm a 'b c'\""]);
        assert_eq!(remote("echo \"Files: !&\"", &["a", "b"]).unwrap(), ["echo \"Files: a b\""]);
    }

    /// They have no special character, but another meaning at some places.
    #[test]
    fn names_that_are_syntax_of_an_inner_shell_get_quotes() {
        for (template, file, command) in [
            ("sh -c \"cat !>x\"", "2", "sh -c \"cat '2'>x\""),
            ("sh -c \"cat !2>x\"", "1", "sh -c \"cat '1'2>x\""),
            ("sh -c \"cat ! >x\"", "2", "sh -c \"cat 2 >x\""),
            ("sh -c \"cd x; !\"", "time", "sh -c \"cd x; 'time'\""),
            ("sh -c \"cd x && ! y\"", "if", "sh -c \"cd x && 'if' y\""),
            ("sh -c \"cd x; !=5\"", "a", "sh -c \"cd x; 'a'=5\""),
            ("sh -c \"cd x; cat !\"", "time", "sh -c \"cd x; cat time\""),
            ("sh -c \"cp ! ~!\"", "bob", "sh -c \"cp bob ~'bob'\""),
            ("sh -c \"ls ! [!]\"", "a-c", "sh -c \"ls a-c ['a-c']\""),
            ("sh -c \"ls ! \\$x!\"", "a", "sh -c \"ls a \\$x\\\"\\\"a\""),
        ] {
            assert_eq!(remote_one(template, file), command, "{template}");
        }
    }

    /// Passes command lines to a real shell, if there is one here.
    #[test]
    fn shells_get_the_values_unchanged() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let plain = ["a.txt", "2", "time", "-n", "/x:y,z@1%+"];
        let special = [
            "a b", "it's", "$(id)", "`id`", "a;b&c", "~", "a=b", "#x", "*", "\\", "\"", "a\nb",
        ];
        let mut script = String::new();
        let mut expected = String::new();
        let mut add = |template: &str, file: &str, output: &str| {
            script.push_str(&remote_one(template, file));
            script.push('\n');
            expected.push_str(&output.replace("FILE", file));
        };
        add("printf '<%s>' 'Backup x(!).bak'", "a.txt", "<Backup x(FILE).bak>");
        for file in plain {
            add("printf '<%s>' \"Copy of !\"", file, "<Copy of FILE>");
        }
        for file in plain.into_iter().chain(special) {
            add("printf '<%s>' \"./!\" !", file, "<./FILE><FILE>");
            add("sh -c \"printf '<%s>' ! x/!.bak\"", file, "<FILE><x/FILE.bak>");
            add("sh -c 'printf \"<%s>\" \"!\" ! ~!'", file, "<FILE><FILE><~FILE>");
        }
        let shell = Command::new("sh").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn();
        let Ok(mut shell) = shell else {
            return;
        };
        shell.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
        let output = shell.wait_with_output().unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout), expected, "{script}");
    }

    #[test]
    fn names_in_a_text_are_not_for_another_shell() {
        // An apostrophe does not make a command.
        assert_eq!(remote_one("cp ! \"Bob's !\"", "a b"), "cp 'a b' \"Bob's a b\"");
        for template in [
            "\"!\"", "\"./!\"", "\"!/!\"", "\"x-!\"", "\"my dir/!\"", "\"!.bak\"", "cp ! \"my dir/!\"",
            "wc -c \"!\"", "gcc -c \"src/!\"", "grep -c \"a b\" \"my dir/!\"", "sh \"my dir/!\"",
            "sh -c 'cat \"$1\"' _ \"my dir/!\"", "ssh -i \"my keys/!\" host ls", "ssh -vp 22 \"!\"",
            "find -exec \"my dir/!\" \\;", "eval ls; ls \"my dir/!\"", "rsync -e ssh a \"my dir/!\"",
            "sh -c \"cat '!'\"", "sh -c \"cat 'my dir/!'\"", "sh -c \"cat \\\"my dir/!\\\"\"",
        ] {
            let expected = template.replace("!/", "/srv/my dir/").replace("cp !", "cp 'a b'");
            let command = remote_one(template, "a b");
            assert_eq!(command, expected.replace('!', "a b"), "{template}");
        }
    }

    #[test]
    fn names_that_an_inner_shell_would_interpret_are_refused_inside_words() {
        for template in [
            "sh -c \"cat dir/!\"", "sudo bash -lc \"cat dir/!\"", "bash -o pipefail -c 'ls dir/!'",
            "/bin/sh -c\"ls dir/!\"", "su - bob -c \"ls dir/!\"", "su bob --command=\"ls dir/!\"",
            "flock x -c \"ls dir/!\"", "eval \"ls dir/!\"", "if a; then eval \"ls dir/!\"; fi",
            "ssh host \"ls dir/!\"", "ssh -p 22 -v host \"ls dir/!\"", "sh -c \"! x\"", "sh -c \"./!\"",
            "sh -c \"sh -c 'ls dir/!'\"", "sh -c \"ls dir/!.\"",
        ] {
            for file in ["a b", "a;b", "$(id)", "a'b", "a*", "a&b"] {
                let refused = CustomCommandError::InnerShell(file.to_string());
                assert_eq!(remote(template, &[file]), Err(refused), "{template}");
            }
            // The two forms mean the same for this one.
            let command = remote_one(template, "Ảnh_1");
            assert_eq!(command, template.replace("!.", "!").replace('!', "Ảnh_1"));
            assert_eq!(validate_custom_command(template, true), Ok(()));
        }
        // Quotes for the inner shell protect most names, but not from the same quotes.
        let template = "sh -c \"cat 'dir/!'\"";
        assert_eq!(remote_one(template, "a;b"), "sh -c \"cat 'dir/a;b'\"");
        assert!(matches!(remote(template, &["it's"]), Err(CustomCommandError::InnerShell(_))));
        let template = "sh -c 'cat '\"'\"'!'\"'\"";
        assert_eq!(remote_one(template, "a b"), "sh -c 'cat '\"'\"'a b'\"'\"");
        assert!(matches!(remote(template, &["it's"]), Err(CustomCommandError::InnerShell(_))));
        // It is not the end of a variable.
        assert!(remote("sh -c \"ls \\$x!\"", &["a"]).is_err());
        assert_eq!(remote_one("sh -c \"ls \\$x/!\"", "a"), "sh -c \"ls \\$x/a\"");
    }

    #[test]
    fn unsupported_patterns_are_named_and_never_run() {
        for pattern in [
            "!s", "!S", "!e", "!E", "!@", "!u", "!U", "!p", "!P", "!k", "!K", "!#", "!n", "!N",
            "!^!", "!`date`",
        ] {
            for template in [pattern.to_string(), format!("cp ! \"{pattern}\"")] {
                for remote in [true, false] {
                    let error = validate_custom_command(&template, remote).unwrap_err();
                    assert_eq!(error, CustomCommandError::Unsupported(pattern.into()));
                    assert!(error.to_string().contains(pattern));
                }
                assert!(remote(&template, &["a"]).is_err());
                assert!(extract_custom_prompts(&template).is_empty());
            }
        }
        // Only local commands of the original know this one, the local directory.
        assert!(validate_custom_command("dir \"!\\\"", false).is_err());
        assert_eq!(remote_one("echo !\\ x", "a"), "echo 'a'\\ x");
        // Any other character is no pattern.
        assert_eq!(remote_one("echo !x!-!", "a"), "echo 'a'x'a'-'a'");
        assert_eq!(remote_one("echo !!s", "a"), "echo !s");

        for template in ["grep !?Text", "grep \"!?Text?default\" x"] {
            let error = validate_custom_command(template, true).unwrap_err();
            assert!(matches!(&error, CustomCommandError::Unterminated(text) if text.contains("!?Text")));
            assert!(remote(template, &["a"]).is_err());
        }
        for template in ["echo $'!'", "echo \"${x:-!}\""] {
            assert_eq!(remote(template, &["a"]), Err(CustomCommandError::Misplaced));
        }
    }

    #[test]
    fn answers_are_escaped_only_inside_quotes() {
        let run = |template: &str, answer: &str| {
            let files = names(&["a b"]);
            let answers = names(&[answer]);
            expand_custom_commands_for_target(template, "/", &files, &answers, true).unwrap()
        };
        assert_eq!(run("grep \"!?Text?!\" !", "$x \"y\""), ["grep \"\\$x \\\"y\\\"\" 'a b'"]);
        assert_eq!(run("grep '!?Text?!' !", "it's"), ["grep 'it'\\''s' 'a b'"]);
        assert_eq!(run("ls !?Options?-l! !", "-a $HOME"), ["ls -a $HOME 'a b'"]);
        // Also in a command for another shell.
        assert_eq!(run("sh -c \"ls !?Options?! !\"", "-a $x"), ["sh -c \"ls -a \\$x 'a b'\""]);
        assert_eq!(run("sh -c \"ls dir/!?Name?!\"", "a b"), ["sh -c \"ls dir/a b\""]);
        // With the pattern of the original for an answer that is not escaped.
        assert_eq!(run("sh -c \"ls !?Options\\?-l!\"", "$x"), ["sh -c \"ls $x\""]);
        // An answer that is not escaped can open quotes, too.
        assert_eq!(run("echo !?Text?!-!", "\"$"), ["echo \"$-a b"]);
        // It is not read as a template.
        assert_eq!(run("echo !?Text?! !", "!&!!"), ["echo !&!! 'a b'"]);

        let prompts = extract_custom_prompts("a !?Options\\?-l! \"!?No default!\" !! !?? ?!");
        let texts: Vec<_> = prompts
            .iter()
            .map(|prompt| (prompt.prompt.as_str(), prompt.default_value.as_str()))
            .collect();
        assert_eq!(texts, [("Options", "-l"), ("No default", ""), ("", " ?")]);
    }

    #[test]
    fn need_of_files_is_told() {
        for template in ["!", "a !", "! b", "!&", "!.", "!!!", "!/!", "!?a?b!!", "\u{1EC7}!x", "\"!\""] {
            assert!(custom_command_needs_files(template), "{template}");
        }
        for template in ["", "a", "!!", "!/", "!?a?b!", "!?a!", "!! !/ !?a?b!", "!?a", "!u"] {
            assert!(!custom_command_needs_files(template), "{template}");
        }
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

        let expanded: Vec<_> = defaults
            .iter()
            .map(|command| {
                assert_eq!(validate_custom_command(&command.command, true), Ok(()));
                remote(&command.command, &["it's $1", "b"]).unwrap()
            })
            .collect();
        assert_eq!(expanded[0], ["tar -czf \"archive.tar.gz\" -- 'it'\\''s $1' 'b'"]);
        assert_eq!(expanded[1], ["tar -xzf 'it'\\''s $1'", "tar -xzf 'b'"]);
        assert_eq!(expanded[2], ["du -sh -- 'it'\\''s $1' 'b'"]);
        assert_eq!(expanded[3].len(), 2);
        assert_eq!(expanded[4], ["grep -rn \"\" '/srv/my dir'"]);
        assert_eq!(expanded[5], ["stat -- 'it'\\''s $1'", "stat -- 'b'"]);
    }

    #[test]
    fn windows_cmd_quoting_handles_metacharacters() {
        assert_eq!(windows_cmd_quote("simple.txt"), "\"simple.txt\"");
        assert_eq!(windows_cmd_quote("a&calc.exe"), "\"a&calc.exe\"");
        // `cmd.exe` takes every quote for the end of the quotes, so it must not see one there.
        assert_eq!(windows_cmd_quote("\"&calc"), r#"""\^""&calc""#);
        assert_eq!(windows_cmd_quote(r"C:\%A"), r#""C:\\"^%"A""#);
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

    /// Passes command lines to the real `cmd.exe` and splits what it makes of them as programs do.
    #[cfg(windows)]
    #[test]
    fn windows_programs_get_the_values_unchanged() {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

        fn arguments(command: &str) -> Vec<String> {
            let output = std::process::Command::new("cmd.exe")
                .raw_arg(format!("/S /C \"{command}\""))
                .output()
                .unwrap();
            let line: Vec<u16> = String::from_utf8(output.stdout)
                .unwrap()
                .trim_end_matches(['\r', '\n'])
                .encode_utf16()
                .chain([0])
                .collect();
            let mut count = 0;
            // SAFETY: `line` is null-terminated. The result holds `count` null-terminated strings;
            // it is not freed, which does not matter in a test.
            unsafe {
                let list = CommandLineToArgvW(line.as_ptr(), &mut count);
                (0..count as usize)
                    .map(|index| {
                        let text = *list.add(index);
                        let length = (0..).take_while(|i| *text.add(*i) != 0).count();
                        String::from_utf16(std::slice::from_raw_parts(text, length)).unwrap()
                    })
                    .collect()
            }
        }

        // `echo p` prints the command line of the program `p`.
        let templates = [
            ("echo p !", "@"),
            ("echo p \"!\"", "@"),
            ("echo p \"!\" \"Copy of !\"", "@|Copy of @"),
            ("echo p \"./! x\" !", "./@ x|@"),
            ("echo p \"say \\\"! x\\\"\" !", "say \"@ x\"|@"),
            ("echo p ^\"! x^\" !", "@ x|@"),
            ("echo p ^! \"!\"", "@|@"),
            ("echo p \"C:\\x\\!\" x", "C:\\x\\@|x"),
            // The inner one removes the first and the last quote.
            ("cmd /c \"echo p !\"", "@"),
            ("cmd.exe /d /S /C \"echo p x ! y\"", "x|@|y"),
            ("cmd /c \"echo p \"!\"\"", "@"),
            ("cmd /c \"\"%COMSPEC%\" /c echo p \"!\" x\"", "@|x"),
        ];
        let files = [
            "a b", "R&D", "%PATH%", "50%", "C:\\dir\\", "\\%OS%\\", "a^b (1)", "&echo pwned&", "it's;,=",
        ];
        for (template, expected) in templates {
            let commands =
                expand_custom_commands_for_target(template, "C:\\", &names(&files), &[], false);
            for (command, file) in commands.unwrap().iter().zip(files) {
                let expected = format!("p|{}", expected.replace('@', file));
                assert_eq!(arguments(command).join("|"), expected, "{command}");
            }
        }
        // Answers can contain quotes.
        for answer in ["\" & echo pwned & \"", "a\\\"&b", "\"%PATH%\"", "say \"hi\""] {
            let template = "echo p \"!?Text?! x\" \"!?Text?!\"";
            let answers = names(&[answer, answer]);
            let commands = expand_custom_commands_for_target(template, "", &[], &answers, false);
            let expected = ["p".to_string(), format!("{answer} x"), answer.to_string()];
            assert_eq!(arguments(&commands.unwrap()[0]), expected);
        }

        let listed = |template: &str| {
            let files = names(&["C:\\R&D\\", "C:\\a b"]);
            expand_custom_commands_for_target(template, "C:\\", &files, &[], false)
        };
        assert_eq!(arguments(&listed("echo p !&").unwrap()[0]), ["p", "C:\\R&D\\", "C:\\a b"]);
        let nested = &listed("cmd /S /C \"echo p !&\"").unwrap()[0];
        assert_eq!(arguments(nested), ["p", "C:\\R&D\\", "C:\\a b"]);
        assert_eq!(listed("type \"!&\""), Err(CustomCommandError::QuotedList));
        assert_eq!(listed("cmd /c \"type \"!&\"\""), Err(CustomCommandError::QuotedList));
        let joined = expand_custom_command_for_target("type !", "", &names(&["a", "b"]), &[], false);
        assert_eq!(joined, "type \"a\" & type \"b\"");
    }
}
