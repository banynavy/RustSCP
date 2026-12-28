mod notify;
mod power;

use std::path::{Path, PathBuf};
use thiserror::Error;

pub type WinShellResult<T> = Result<T, WinShellError>;

#[derive(Debug, Error)]
pub enum WinShellError {
    #[error("DPAPI protect failed (Win32 error {0})")]
    DpapiProtect(u32),

    #[error("DPAPI unprotect failed (Win32 error {0})")]
    DpapiUnprotect(u32),

    #[error("Clipboard operation failed: {0}")]
    Clipboard(String),

    #[error("Failed to open path in shell: {0}")]
    ShellOpen(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Unsupported on this platform: {0}")]
    UnsupportedPlatform(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Encrypt bytes using Windows DPAPI scoped to the current user (`CRYPTPROTECT_UI_FORBIDDEN`).
pub fn dpapi_protect(plaintext: &[u8]) -> WinShellResult<Vec<u8>> {
    imp::dpapi_protect(plaintext)
}

/// Decrypt bytes previously protected by [`dpapi_protect`].
pub fn dpapi_unprotect(ciphertext: &[u8]) -> WinShellResult<Vec<u8>> {
    imp::dpapi_unprotect(ciphertext)
}

/// Open a directory in Windows Explorer or select a file in its parent folder.
pub fn open_in_explorer(path: &Path) -> WinShellResult<()> {
    imp::open_in_explorer(path)
}

/// Copy one or more local file/directory paths onto the OS clipboard.
pub fn copy_files_to_clipboard_hdrop(paths: &[PathBuf]) -> WinShellResult<()> {
    imp::copy_files_to_clipboard_hdrop(paths)
}

/// Move a local file or directory to the OS Recycle Bin / Trash.
pub fn move_to_trash(path: &Path) -> WinShellResult<()> {
    imp::move_to_trash(path)
}

/// What the computer does when all work is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    Suspend,
    ShutDown,
}

/// Begins it and returns. Programs with unsaved documents can stop the shutdown.
pub fn start_power_action(action: PowerAction) -> WinShellResult<()> {
    power::start(action)
}

/// Shows a message of the system next to the clock. `on_click` is called on another thread when the
/// user clicks it, where the system tells that. Returns at once.
pub fn show_notification(
    title: &str,
    text: &str,
    is_error: bool,
    on_click: Option<Box<dyn FnOnce() + Send>>,
) -> WinShellResult<()> {
    notify::show(title, text, is_error, on_click)
}

/// Open a local file or directory with the OS default registered application, as a double click in
/// Explorer does: a program is run, and for a type without an application Windows asks which one to
/// use. The error can be shown to the user; nothing is reported when the user has refused a question
/// of Windows. Such a question blocks the call, so it does not belong on the window thread.
pub fn open_path_with_default_app(path: &Path) -> WinShellResult<()> {
    imp::open_path_with_default_app(path)
}

/// Quote a single argument according to MSVC `CommandLineToArgvW` rules.
pub fn quote_windows_cmdline_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Escape `;` in every argument for Windows Terminal (`wt.exe`), which splits subcommands on `;`
/// even inside quotes and after `--`.
#[cfg(any(windows, test))]
pub(crate) fn escape_wt_args(args: &[String]) -> Vec<String> {
    args.iter().map(|a| a.replace(';', r"\;")).collect()
}

/// Normalize a Windows filesystem path for Win32 shell APIs (`SHFileOperationW`, Explorer,
/// `CF_HDROP`, `ShellExecuteW`): strip `\\?\` while preserving `\\?\UNC\` as `\\`, convert `/`
/// to `\`, and collapse `.` and `..` path segments.
#[cfg(any(windows, test))]
pub(crate) fn normalize_windows_shell_path(path: &Path) -> PathBuf {
    // A name that is not valid Unicode would become the name of another file.
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    let is_unc = raw.get(..8).is_some_and(|p| p.eq_ignore_ascii_case(r"\\?\UNC\"));
    let stripped = if is_unc {
        format!(r"\\{}", &raw[8..])
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    };
    let replaced = stripped.replace('/', r"\");

    let (prefix, rest) = if let Some(after_unc) = replaced.strip_prefix(r"\\") {
        let mut parts = after_unc.splitn(3, '\\');
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        let tail = parts.next().unwrap_or("");
        if !server.is_empty() && !share.is_empty() {
            (format!(r"\\{server}\{share}"), tail)
        } else {
            (r"\\".to_string(), after_unc)
        }
    } else {
        let bytes = replaced.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            if bytes.len() >= 3 && bytes[2] == b'\\' {
                (replaced[..3].to_string(), &replaced[3..])
            } else {
                (replaced[..2].to_string(), &replaced[2..])
            }
        } else if let Some(after_root) = replaced.strip_prefix('\\') {
            (r"\".to_string(), after_root)
        } else {
            (String::new(), replaced.as_str())
        }
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('\\') {
        match seg {
            "" | "." => {}
            ".." => {
                if !stack.is_empty() && stack.last().copied() != Some("..") {
                    stack.pop();
                } else if prefix.is_empty() {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }

    if prefix.is_empty() {
        if stack.is_empty() {
            PathBuf::from(replaced)
        } else {
            PathBuf::from(stack.join(r"\"))
        }
    } else if stack.is_empty() {
        PathBuf::from(prefix)
    } else if prefix.ends_with('\\') {
        PathBuf::from(format!("{prefix}{}", stack.join(r"\")))
    } else {
        PathBuf::from(format!(r"{prefix}\{}", stack.join(r"\")))
    }
}

/// Path of a local item for Win32 shell APIs, see [`normalize_windows_shell_path`].
#[cfg(any(windows, test))]
pub(crate) fn absolute_shell_path(path: &Path) -> std::io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(normalize_windows_shell_path(path))
    } else {
        Ok(normalize_windows_shell_path(&std::env::current_dir()?.join(path)))
    }
}

fn contains_forbidden_control(s: &str) -> bool {
    s.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
}

fn validate_ssh_terminal_inputs(
    host: &str,
    username: &str,
    private_key: Option<&Path>,
    jump_host: Option<(&str, u16, &str)>,
    remote_dir: Option<&str>,
) -> WinShellResult<()> {
    let trimmed_host = host.trim();
    if trimmed_host.is_empty() {
        return Err(WinShellError::InvalidInput(
            "SSH host cannot be empty".into(),
        ));
    }
    if contains_forbidden_control(host) || host.starts_with('-') || trimmed_host.starts_with('-') {
        return Err(WinShellError::InvalidInput(
            "Invalid SSH host (control characters or leading '-' not allowed)".into(),
        ));
    }
    if contains_forbidden_control(username)
        || username.starts_with('-')
        || username.trim().starts_with('-')
    {
        return Err(WinShellError::InvalidInput(
            "Invalid SSH username (control characters or leading '-' not allowed)".into(),
        ));
    }
    if let Some(key) = private_key {
        if contains_forbidden_control(&key.to_string_lossy()) {
            return Err(WinShellError::InvalidInput(
                "Invalid SSH private key path".into(),
            ));
        }
    }
    if let Some((jhost, _jport, juser)) = jump_host {
        if contains_forbidden_control(jhost)
            || jhost.starts_with('-')
            || jhost.trim().starts_with('-')
        {
            return Err(WinShellError::InvalidInput(
                "Invalid SSH jump host (control characters or leading '-' not allowed)".into(),
            ));
        }
        if contains_forbidden_control(juser)
            || juser.starts_with('-')
            || juser.trim().starts_with('-')
        {
            return Err(WinShellError::InvalidInput(
                "Invalid SSH jump username (control characters or leading '-' not allowed)".into(),
            ));
        }
    }
    if let Some(dir) = remote_dir {
        if contains_forbidden_control(dir) {
            return Err(WinShellError::InvalidInput(
                "Invalid SSH remote directory (control characters not allowed)".into(),
            ));
        }
    }
    Ok(())
}

/// Build POSIX-safe OpenSSH arguments for an interactive SSH terminal session.
pub fn build_ssh_args(
    host: &str,
    port: u16,
    username: &str,
    private_key: Option<&Path>,
    jump_host: Option<(&str, u16, &str)>,
    remote_dir: Option<&str>,
) -> Vec<String> {
    let mut args = Vec::new();
    if port != 0 && port != 22 {
        args.push("-p".to_string());
        args.push(port.to_string());
    }
    if let Some(key) = private_key {
        if !key.as_os_str().is_empty() {
            args.push("-i".to_string());
            args.push(key.to_string_lossy().into_owned());
        }
    }
    if let Some((jhost, jport, juser)) = jump_host {
        if !jhost.is_empty() {
            let formatted_host = if jhost.contains(':') && !jhost.starts_with('[') {
                format!("[{jhost}]")
            } else {
                jhost.to_string()
            };
            let mut jump = if juser.is_empty() {
                formatted_host
            } else {
                format!("{juser}@{formatted_host}")
            };
            if jport != 0 && jport != 22 {
                jump.push_str(&format!(":{jport}"));
            }
            args.push("-J".to_string());
            args.push(jump);
        }
    }

    let target = if username.is_empty() {
        host.to_string()
    } else {
        format!("{username}@{host}")
    };

    if let Some(dir) = remote_dir.map(str::trim).filter(|d| !d.is_empty()) {
        let quoted = format!("'{}'", dir.replace('\'', r"'\''"));
        args.push("-t".to_string());
        args.push("--".to_string());
        args.push(target);
        args.push(format!(
            "cd {quoted} 2>/dev/null && exec ${{SHELL:-sh}} -l || exec ${{SHELL:-sh}} -l"
        ));
    } else {
        args.push("--".to_string());
        args.push(target);
    }

    args
}

/// Open an external interactive OS terminal running OpenSSH with PTY support.
pub fn open_ssh_terminal(
    host: &str,
    port: u16,
    username: &str,
    private_key: Option<&Path>,
    jump_host: Option<(&str, u16, &str)>,
    remote_dir: Option<&str>,
) -> WinShellResult<()> {
    validate_ssh_terminal_inputs(host, username, private_key, jump_host, remote_dir)?;
    let args = build_ssh_args(host, port, username, private_key, jump_host, remote_dir);
    imp::open_ssh_terminal(&args)
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Sanitize a display name into a safe Windows shortcut filename (without `.lnk`).
pub fn sanitize_shortcut_name(name: &str) -> String {
    let cleaned: String = name
        .trim()
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            _ => c,
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c: char| c == '.' || c.is_whitespace());
    if trimmed.is_empty() {
        "RustSCP Site".to_string()
    } else if is_windows_reserved_device_name(trimmed) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

/// Create a Windows Desktop `.lnk` shortcut launching `exe_path` with `args`.
pub fn create_desktop_shortcut(
    shortcut_name: &str,
    exe_path: &Path,
    args: &str,
    description: &str,
) -> WinShellResult<PathBuf> {
    imp::create_desktop_shortcut(shortcut_name, exe_path, args, description)
}

/// Read plain text from the OS clipboard.
pub fn read_clipboard_text() -> WinShellResult<String> {
    imp::read_clipboard_text()
}

/// One item dragged to another program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DragFile {
    /// Path below the drop target, separated by backslashes. Directories precede their contents.
    pub path: String,
    pub is_dir: bool,
    pub size: Option<u64>,
    pub modified: Option<std::time::SystemTime>,
}

/// Files dragged to another program, provided on demand. All methods are called on background
/// threads and may block.
pub trait DragContents: Send + Sync + 'static {
    /// The complete list, asked for once. `None` cancels the drop; the reason has been reported.
    fn files(&self) -> Option<Vec<DragFile>>;
    /// Opens a file of that list. `None` cancels the drop; the reason has been reported.
    fn open(&self, index: usize) -> Option<Box<dyn std::io::Read + Send>>;
    /// Something went wrong that only the drop target would tell otherwise.
    fn failed(&self, message: &str);
    /// The target has finished copying.
    fn finished(&self, ok: bool);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragOutcome {
    /// The target accepted the files. It may still be copying them.
    Dropped,
    Cancelled,
    /// The mouse is back over the window with the button held; the program goes on dragging.
    ReturnedToWindow,
}

#[cfg(windows)]
mod drag_out;
#[cfg(windows)]
pub use drag_out::{cursor_outside_window, drag_files_out};

/// Dragging files out is available on Windows only.
#[cfg(not(windows))]
pub fn cursor_outside_window(_window: isize) -> bool {
    false
}

#[cfg(not(windows))]
pub fn drag_files_out(
    _window: isize,
    _contents: std::sync::Arc<dyn DragContents>,
) -> WinShellResult<DragOutcome> {
    Err(WinShellError::InvalidInput(
        "Dragging files to other programs is only available on Windows".into(),
    ))
}

/// Files currently on the OS clipboard (Explorer "Copy" / "Cut").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClipboardFiles {
    pub paths: Vec<PathBuf>,
    /// `true` when the files were cut, so pasting should move them.
    pub is_cut: bool,
}

/// Read the list of files on the OS clipboard; empty when it holds no files.
pub fn read_clipboard_files() -> WinShellResult<ClipboardFiles> {
    imp::read_clipboard_files()
}

/// Empty the OS clipboard if it holds files and every one of them is inside `dir`; `true` when it
/// did. Anything else on the clipboard stays. Always `false` outside Windows.
pub fn clear_clipboard_files_in(dir: &Path) -> WinShellResult<bool> {
    imp::clear_clipboard_files_in(dir)
}

/// Text of bytes in the ANSI code page of Windows, for showing names which are not UTF-8.
/// Elsewhere every byte is one Latin-1 character.
pub fn decode_ansi(bytes: &[u8]) -> String {
    imp::decode_ansi(bytes)
}

/// Copy or move local items into `dest_dir` through the OS shell, which shows its own progress
/// and asks about conflicts. Returns `false` when the user cancelled.
pub fn shell_copy_into(sources: &[PathBuf], dest_dir: &Path, move_items: bool) -> WinShellResult<bool> {
    if sources.is_empty() {
        return Err(WinShellError::InvalidInput("no file paths provided".into()));
    }
    if !dest_dir.is_dir() {
        return Err(WinShellError::InvalidInput(format!(
            "Target is not a directory: {}",
            dest_dir.display()
        )));
    }
    imp::shell_copy_into(sources, dest_dir, move_items)
}

/// Mouse position in physical screen pixels, also valid while another program is dragging.
pub fn cursor_screen_pos() -> Option<(i32, i32)> {
    imp::cursor_screen_pos()
}

/// Run a local command line the way `cmd.exe` would (`sh -c` elsewhere).
/// The command line is passed verbatim, so quoted paths with spaces keep working.
pub fn local_shell_command(command_line: &str) -> std::process::Command {
    imp::local_shell_command(command_line)
}

/// Start a user-chosen terminal program. PuTTY gets its own switches, any other program gets
/// OpenSSH arguments. PuTTY is refused with a jump host, which it would silently go around.
#[allow(clippy::too_many_arguments)]
pub fn open_custom_terminal(
    program: &Path,
    host: &str,
    port: u16,
    username: &str,
    private_key: Option<&Path>,
    jump_host: Option<(&str, u16, &str)>,
    remote_dir: Option<&str>,
) -> WinShellResult<()> {
    validate_ssh_terminal_inputs(host, username, private_key, jump_host, remote_dir)?;
    let args = if is_putty_program(program) {
        if jump_host.is_some_and(|(jump, ..)| !jump.is_empty()) {
            return Err(WinShellError::InvalidInput(
                "PuTTY cannot be started with an SSH tunnel".into(),
            ));
        }
        build_putty_args(host, port, username, private_key)
    } else {
        build_ssh_args(host, port, username, private_key, jump_host, remote_dir)
    };
    std::process::Command::new(program)
        .args(&args)
        .spawn()
        .map(|_| ())
        .map_err(|e| {
            WinShellError::ShellOpen(format!("Failed to launch {}: {e}", program.display()))
        })
}

/// Whether a terminal program is PuTTY, which takes other switches than OpenSSH.
pub fn is_putty_program(program: &Path) -> bool {
    program
        .file_stem()
        .map(|s| s.to_string_lossy().to_lowercase())
        .is_some_and(|s| s.contains("putty"))
}

fn is_ppk_key(key: &Path) -> bool {
    const HEADER: &[u8] = b"PuTTY-User-Key-File-";
    let named_so = key
        .extension()
        .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("ppk"));
    named_so || {
        let mut start = [0; HEADER.len()];
        std::fs::File::open(key)
            .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut start))
            .is_ok_and(|()| start == HEADER)
    }
}

/// PuTTY command line. A key in OpenSSH format is left out because PuTTY only reads `.ppk`.
pub fn build_putty_args(
    host: &str,
    port: u16,
    username: &str,
    private_key: Option<&Path>,
) -> Vec<String> {
    let mut args = vec!["-ssh".to_string()];
    if port != 0 {
        args.push("-P".to_string());
        args.push(port.to_string());
    }
    if !username.is_empty() {
        args.push("-l".to_string());
        args.push(username.to_string());
    }
    if let Some(key) = private_key.filter(|key| is_ppk_key(key)) {
        args.push("-i".to_string());
        args.push(key.to_string_lossy().into_owned());
    }
    args.push(host.to_string());
    args
}

/// Encode a slice of paths into a double-null-terminated UTF-16 buffer (required by Win32 shell APIs).
#[cfg(windows)]
pub(crate) fn encode_double_null_utf16(paths: &[PathBuf]) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut utf16 = Vec::new();
    for p in paths {
        utf16.extend(p.as_os_str().encode_wide());
        utf16.push(0);
    }
    utf16.push(0);
    utf16
}

/// Format a UNIX timestamp (seconds since 1970-01-01T00:00:00Z) as `YYYY-MM-DDTHH:MM:SS` in UTC.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
pub(crate) fn format_utc_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;

    // Howard Hinnant's civil_from_days algorithm (Unix epoch 1970-01-01 = day 0)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}")
}

#[cfg(windows)]
mod imp {
    use super::{WinShellError, WinShellResult};
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use windows::Win32::Storage::FileSystem::GetShortPathNameW;
    use windows::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows_core::PCWSTR;
    use windows_sys::Win32::Foundation::{
        GetLastError, GlobalFree, LocalFree, SetLastError, ERROR_CANCELLED,
        ERROR_FILENAME_EXCED_RANGE, POINT,
    };
    use windows_sys::Win32::Globalization::{
        CompareStringOrdinal, MultiByteToWideChar, CP_ACP, CSTR_EQUAL,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, RegisterClipboardFormatW,
        SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GHND,
    };
    use windows_sys::Win32::System::Ole::{CF_HDROP, CF_UNICODETEXT};
    use windows_sys::Win32::UI::Shell::{
        DragQueryFileW, SHFileOperationW, ShellExecuteW, DROPFILES, FOF_ALLOWUNDO,
        FOF_NOCONFIRMATION, FOF_NOCONFIRMMKDIR, FOF_NOERRORUI, FOF_RENAMEONCOLLISION, FOF_SILENT,
        FOF_WANTNUKEWARNING, FO_COPY, FO_DELETE, FO_MOVE, SE_ERR_NOASSOC, SHFILEOPSTRUCTW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;

    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SW_SHOWNORMAL: i32 = 1;

    fn open_clipboard_with_retry() -> WinShellResult<()> {
        for attempt in 0..5 {
            // SAFETY: Passing null HWND opens the clipboard associated with the current task.
            if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
                return Ok(());
            }
            if attempt < 4 {
                std::thread::sleep(Duration::from_millis(15));
            }
        }
        let err = unsafe { GetLastError() };
        Err(WinShellError::Clipboard(format!(
            "OpenClipboard failed after retries (Win32 error {err})"
        )))
    }

    pub fn dpapi_protect(plaintext: &[u8]) -> WinShellResult<Vec<u8>> {
        let len = u32::try_from(plaintext.len())
            .map_err(|_| WinShellError::InvalidInput("plaintext exceeds u32::MAX bytes".into()))?;

        let input = CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: plaintext.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        // SAFETY: `input` points to valid bytes for `len`; `output` is initialized and freed via `LocalFree`.
        unsafe {
            let ok = CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            );
            if ok == 0 {
                return Err(WinShellError::DpapiProtect(GetLastError()));
            }
            let result = if output.cbData == 0 || output.pbData.is_null() {
                Vec::new()
            } else {
                std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
            };
            if !output.pbData.is_null() {
                LocalFree(output.pbData.cast());
            }
            Ok(result)
        }
    }

    pub fn dpapi_unprotect(ciphertext: &[u8]) -> WinShellResult<Vec<u8>> {
        let len = u32::try_from(ciphertext.len()).map_err(|_| {
            WinShellError::InvalidInput("ciphertext exceeds u32::MAX bytes".into())
        })?;

        let input = CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: ciphertext.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        // SAFETY: `input` points to valid bytes for `len`; `output` is initialized, zeroized, and freed via `LocalFree`.
        unsafe {
            let ok = CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            );
            if ok == 0 {
                return Err(WinShellError::DpapiUnprotect(GetLastError()));
            }
            let result = if output.cbData == 0 || output.pbData.is_null() {
                Vec::new()
            } else {
                std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
            };
            if !output.pbData.is_null() {
                if output.cbData > 0 {
                    std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
                }
                LocalFree(output.pbData.cast());
            }
            Ok(result)
        }
    }

    pub fn open_in_explorer(path: &Path) -> WinShellResult<()> {
        let normalized = super::absolute_shell_path(path)?;
        let mut cmd = std::process::Command::new("explorer.exe");
        if normalized.is_dir() {
            cmd.arg(&normalized);
        } else {
            let quoted = super::quote_windows_cmdline_arg(&normalized.to_string_lossy());
            cmd.raw_arg(format!("/select,{quoted}"));
        }
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| WinShellError::ShellOpen(e.to_string()))
    }

    /// Longest path of a program or a working directory. Documents can have longer ones.
    const MAX_SHELL_PATH: usize = 258;

    fn fits_shell(path: &Path) -> bool {
        path.as_os_str().encode_wide().count() <= MAX_SHELL_PATH
    }

    /// With the prefix that makes Windows take the path as it is.
    fn verbatim(path: &Path) -> PathBuf {
        let (prefix, rest) = match path.to_str().and_then(|p| p.strip_prefix(r"\\")) {
            Some(rest) => (r"\\?\UNC\", rest.as_ref()),
            None => (r"\\?\", path.as_os_str()),
        };
        let mut out = OsString::from(prefix);
        out.push(rest);
        out.into()
    }

    /// The path made of 8.3 names, if the volume has them and it is short enough.
    fn short_path(path: &Path) -> Option<PathBuf> {
        let long: Vec<u16> = verbatim(path).as_os_str().encode_wide().chain([0]).collect();
        let mut short = vec![0u16; long.len().max(1024)];
        // SAFETY: `long` is null-terminated and outlives the call.
        let len = unsafe { GetShortPathNameW(PCWSTR(long.as_ptr()), Some(&mut short)) } as usize;
        let short = short.get(..len).filter(|name| !name.is_empty())?;
        let short = PathBuf::from(OsString::from_wide(short));
        Some(super::normalize_windows_shell_path(&short)).filter(|p| fits_shell(p))
    }

    /// The path that makes the shell open just this item. When a name has no extension, the shell
    /// prefers a program: for `report` it would run `report.exe` of the same directory.
    pub(super) fn unambiguous(path: &Path) -> WinShellResult<PathBuf> {
        const PROGRAMS: [&str; 6] = ["pif", "com", "exe", "bat", "lnk", "cmd"];
        if path.extension().is_some_and(|extension| !extension.is_empty()) {
            return Ok(path.to_path_buf());
        }
        let mut programs = PROGRAMS.iter().map(|extension| path.with_extension(extension));
        let Some(program) = programs.find(|program| program.exists()) else {
            return Ok(path.to_path_buf());
        };
        if path.is_dir() {
            Ok(path.join(""))
        } else if path.as_os_str().encode_wide().take(2).eq([u16::from(b'\\'); 2]) {
            // On a network path, the prefix does not help.
            Err(WinShellError::ShellOpen(format!(
                "{}: Windows would run {} instead",
                path.display(),
                program.display()
            )))
        } else {
            Ok(verbatim(path))
        }
    }

    /// Directory of the file, as in the original, or `None` if it cannot be a working directory.
    pub(super) fn working_directory(path: &Path) -> Option<PathBuf> {
        let parent = path.parent()?;
        if fits_shell(parent) {
            Some(parent.to_path_buf())
        } else {
            short_path(parent)
        }
    }

    /// Returns the code of the shell and the Win32 error.
    fn shell_execute(verb: Option<&str>, file: &Path, directory: Option<&Path>) -> (usize, u32) {
        let wide = |text: &std::ffi::OsStr| text.encode_wide().chain([0]).collect::<Vec<u16>>();
        let verb = verb.map(|verb| wide(verb.as_ref()));
        let directory = directory.map(|directory| wide(directory.as_os_str()));
        let file = wide(file.as_os_str());
        let pointer = |text: &Option<Vec<u16>>| text.as_ref().map_or(std::ptr::null(), |t| t.as_ptr());
        // SAFETY: All texts are null-terminated and outlive the call.
        unsafe {
            SetLastError(0);
            let code = ShellExecuteW(
                std::ptr::null_mut(),
                pointer(&verb),
                file.as_ptr(),
                std::ptr::null(),
                pointer(&directory),
                SW_SHOWNORMAL,
            );
            (code as usize, GetLastError())
        }
    }

    pub(super) fn shell_problem(path: &Path, code: usize, error: u32) -> WinShellError {
        let reason = match (code, error) {
            (code, _) if code == SE_ERR_NOASSOC as usize => {
                "no program is associated with this type of file".to_string()
            }
            // Codes from here on are not Win32 errors.
            (code @ 26.., 0) => format!("the shell has failed with code {code}"),
            (code, 0) => std::io::Error::from_raw_os_error(code as i32).to_string(),
            (_, error) => std::io::Error::from_raw_os_error(error as i32).to_string(),
        };
        WinShellError::ShellOpen(format!("{}: {reason}", path.display()))
    }

    fn open_in_shell(path: &Path) -> WinShellResult<()> {
        let file = unambiguous(path)?;
        let directory = working_directory(path);
        let run = |verb, file: &Path| shell_execute(verb, file, directory.as_deref());
        // The default action, which is not "open" for every type.
        let (mut code, mut error) = run(None, &file);
        if code <= 32 && error == ERROR_FILENAME_EXCED_RANGE {
            if let Some(short) = short_path(path) {
                (code, error) = run(None, &short);
            }
        }
        if code == SE_ERR_NOASSOC as usize {
            let asked = run(Some("openas"), &file);
            if asked.0 > 32 || asked.1 == ERROR_CANCELLED {
                return Ok(());
            }
        }
        if code > 32 || error == ERROR_CANCELLED {
            Ok(())
        } else {
            Err(shell_problem(path, code, error))
        }
    }

    pub fn open_path_with_default_app(path: &Path) -> WinShellResult<()> {
        let path = super::absolute_shell_path(path)?;
        // Some shell extensions need a single-threaded apartment, and the caller can have another.
        let opening = std::thread::spawn(move || {
            // SAFETY: Paired with `CoUninitialize` on the same thread.
            let com = unsafe {
                CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)
            };
            let result = open_in_shell(&path);
            if com.is_ok() {
                // SAFETY: See above.
                unsafe { CoUninitialize() };
            }
            result
        });
        opening
            .join()
            .unwrap_or_else(|_| Err(WinShellError::ShellOpen("the shell has failed".into())))
    }

    /// Paths of a `CF_HDROP`, with the double null terminator required by `DROPFILES`.
    pub(super) fn dropped_paths(paths: &[PathBuf]) -> WinShellResult<Vec<u16>> {
        let paths: Vec<PathBuf> = paths
            .iter()
            .map(|path| super::absolute_shell_path(path))
            .collect::<std::io::Result<_>>()?;
        Ok(super::encode_double_null_utf16(&paths))
    }

    pub fn copy_files_to_clipboard_hdrop(paths: &[PathBuf]) -> WinShellResult<()> {
        if paths.is_empty() {
            return Err(WinShellError::InvalidInput("no file paths provided".into()));
        }

        let utf16 = dropped_paths(paths)?;
        let header_size = std::mem::size_of::<DROPFILES>();
        let header_size_u32 = u32::try_from(header_size)
            .map_err(|_| WinShellError::InvalidInput("DROPFILES header overflow".into()))?;
        let data_bytes = utf16
            .len()
            .checked_mul(std::mem::size_of::<u16>())
            .ok_or_else(|| WinShellError::InvalidInput("clipboard payload size overflow".into()))?;
        let total_size = header_size
            .checked_add(data_bytes)
            .ok_or_else(|| WinShellError::InvalidInput("clipboard buffer size overflow".into()))?;

        // SAFETY: Global memory is allocated for `header_size + data_bytes`, populated via
        // unaligned/byte writes, unlocked before transferring ownership to `SetClipboardData`,
        // and freed on every error path.
        unsafe {
            let hmem = GlobalAlloc(GHND, total_size);
            if hmem.is_null() {
                return Err(WinShellError::Clipboard(format!(
                    "GlobalAlloc failed (Win32 error {})",
                    GetLastError()
                )));
            }

            let ptr = GlobalLock(hmem);
            if ptr.is_null() {
                let err = GetLastError();
                GlobalFree(hmem);
                return Err(WinShellError::Clipboard(format!(
                    "GlobalLock failed (Win32 error {err})"
                )));
            }

            let header = DROPFILES {
                pFiles: header_size_u32,
                pt: POINT { x: 0, y: 0 },
                fNC: 0,
                fWide: 1,
            };
            std::ptr::write_unaligned(ptr.cast::<DROPFILES>(), header);
            let dst = ptr.cast::<u8>().add(header_size);
            std::ptr::copy_nonoverlapping(utf16.as_ptr().cast::<u8>(), dst, data_bytes);
            GlobalUnlock(hmem);

            if let Err(err) = open_clipboard_with_retry() {
                GlobalFree(hmem);
                return Err(err);
            }

            if EmptyClipboard() == 0 {
                let err = GetLastError();
                CloseClipboard();
                GlobalFree(hmem);
                return Err(WinShellError::Clipboard(format!(
                    "EmptyClipboard failed (Win32 error {err})"
                )));
            }

            if SetClipboardData(u32::from(CF_HDROP), hmem).is_null() {
                let err = GetLastError();
                CloseClipboard();
                GlobalFree(hmem);
                return Err(WinShellError::Clipboard(format!(
                    "SetClipboardData failed (Win32 error {err})"
                )));
            }

            // Clipboard now owns `hmem`; do not free it.
            CloseClipboard();
        }

        Ok(())
    }

    pub fn move_to_trash(path: &Path) -> WinShellResult<()> {
        if std::fs::symlink_metadata(path).is_err() {
            return Err(WinShellError::InvalidInput(format!(
                "Path does not exist: {}",
                path.display()
            )));
        }
        let normalized = super::absolute_shell_path(path)?;
        let utf16 = super::encode_double_null_utf16(&[normalized]);

        let mut op = SHFILEOPSTRUCTW {
            hwnd: std::ptr::null_mut(),
            wFunc: FO_DELETE,
            pFrom: utf16.as_ptr(),
            pTo: std::ptr::null(),
            fFlags: (FOF_ALLOWUNDO
                | FOF_NOCONFIRMATION
                | FOF_SILENT
                | FOF_NOERRORUI
                | FOF_WANTNUKEWARNING) as u16,
            fAnyOperationsAborted: 0,
            hNameMappings: std::ptr::null_mut(),
            lpszProgressTitle: std::ptr::null(),
        };

        // SAFETY: `pFrom` points to a valid double-null-terminated UTF-16 buffer for the duration
        // of `SHFileOperationW`, and `pTo`/`lpszProgressTitle` are null.
        let res = unsafe { SHFileOperationW(&mut op) };
        if res != 0 {
            return Err(WinShellError::ShellOpen(format!(
                "SHFileOperationW failed with code {res}"
            )));
        }
        if op.fAnyOperationsAborted != 0 {
            return Err(WinShellError::ShellOpen(
                "Recycle Bin operation was aborted".into(),
            ));
        }
        Ok(())
    }

    pub fn open_ssh_terminal(args: &[String]) -> WinShellResult<()> {
        // Prefer Windows Terminal (`wt.exe`), escaping every `;` so wt.exe cannot split subcommands.
        let wt_args = super::escape_wt_args(args);
        let mut wt = std::process::Command::new("wt.exe");
        wt.args(["new-tab", "--", "ssh.exe"]).args(&wt_args);
        if wt.spawn().is_ok() {
            return Ok(());
        }

        // Direct fallback to OpenSSH in a new console window (zero cmd.exe).
        let mut ssh = std::process::Command::new("ssh.exe");
        ssh.args(args).creation_flags(CREATE_NEW_CONSOLE);
        ssh.spawn()
            .map(|_| ())
            .map_err(|e| WinShellError::ShellOpen(format!("Failed to launch SSH terminal: {e}")))
    }

    pub fn create_desktop_shortcut(
        shortcut_name: &str,
        exe_path: &Path,
        args: &str,
        description: &str,
    ) -> WinShellResult<PathBuf> {
        const STATIC_SCRIPT: &str = concat!(
            "$ErrorActionPreference = 'Stop'; ",
            "$ws = New-Object -ComObject WScript.Shell; ",
            "$desktop = $ws.SpecialFolders('Desktop'); ",
            "if ([string]::IsNullOrWhiteSpace($desktop)) { throw 'Desktop SpecialFolder unavailable' }; ",
            "$lnk = Join-Path $desktop ($env:RSCP_SC_NAME + '.lnk'); ",
            "$sc = $ws.CreateShortcut($lnk); ",
            "$sc.TargetPath = $env:RSCP_SC_TARGET; ",
            "$sc.Arguments = $env:RSCP_SC_ARGS; ",
            "$sc.WorkingDirectory = $env:RSCP_SC_WORKDIR; ",
            "$sc.IconLocation = ($env:RSCP_SC_TARGET + ',0'); ",
            "$sc.Description = $env:RSCP_SC_DESC; ",
            "$sc.Save(); ",
            "[Console]::Out.WriteLine($lnk)"
        );

        let safe_name = super::sanitize_shortcut_name(shortcut_name);
        let target = exe_path.to_string_lossy().into_owned();
        let work_dir = exe_path
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let out = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                STATIC_SCRIPT,
            ])
            .env("RSCP_SC_NAME", &safe_name)
            .env("RSCP_SC_TARGET", &target)
            .env("RSCP_SC_ARGS", args)
            .env("RSCP_SC_WORKDIR", &work_dir)
            .env("RSCP_SC_DESC", description)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| WinShellError::ShellOpen(format!("powershell.exe failed: {e}")))?;

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(WinShellError::ShellOpen(format!(
                "Failed to create desktop shortcut (exit {}): {}",
                out.status,
                stderr.trim()
            )));
        }

        let printed = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !printed.is_empty() {
            Ok(PathBuf::from(printed))
        } else {
            let user_profile = std::env::var("USERPROFILE").map_err(|_| {
                WinShellError::ShellOpen("USERPROFILE environment variable is not set".into())
            })?;
            Ok(PathBuf::from(user_profile)
                .join("Desktop")
                .join(format!("{safe_name}.lnk")))
        }
    }

    /// Paths of the `CF_HDROP` on the clipboard.
    ///
    /// # Safety
    /// The clipboard has to be open.
    unsafe fn clipboard_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        // The handle stays owned by the clipboard; it is only read here.
        let hdrop = GetClipboardData(u32::from(CF_HDROP));
        if !hdrop.is_null() {
            let count = DragQueryFileW(hdrop, u32::MAX, std::ptr::null_mut(), 0);
            for idx in 0..count {
                let len = DragQueryFileW(hdrop, idx, std::ptr::null_mut(), 0);
                if len == 0 {
                    continue;
                }
                let mut buf = vec![0u16; len as usize + 1];
                let written = DragQueryFileW(hdrop, idx, buf.as_mut_ptr(), len + 1);
                buf.truncate(written as usize);
                paths.push(PathBuf::from(OsString::from_wide(&buf)));
            }
        }
        paths
    }

    /// Whether `path` is somewhere inside `dir`, both normalized. Names are compared as the file
    /// system does, ignoring case.
    pub(super) fn is_inside(path: &Path, dir: &Path) -> bool {
        let same = |a: &std::ffi::OsStr, b: &std::ffi::OsStr| {
            let a: Vec<u16> = a.encode_wide().collect();
            let b: Vec<u16> = b.encode_wide().collect();
            // SAFETY: Each pointer is valid for the length passed with it.
            let order = unsafe {
                CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1)
            };
            order == CSTR_EQUAL
        };
        let mut names = path.components();
        dir.components().all(|expected| {
            names
                .next()
                .is_some_and(|name| same(name.as_os_str(), expected.as_os_str()))
        }) && names.next().is_some()
    }

    pub fn clear_clipboard_files_in(dir: &Path) -> WinShellResult<bool> {
        let dir = super::absolute_shell_path(dir)?;
        open_clipboard_with_retry()?;

        // SAFETY: The clipboard stays open from the check to the emptying, so no other program can
        // put something else on it in between.
        unsafe {
            let paths = clipboard_paths();
            let ours = !paths.is_empty()
                && paths
                    .iter()
                    .all(|path| is_inside(&super::normalize_windows_shell_path(path), &dir));
            let result = if !ours {
                Ok(false)
            } else if EmptyClipboard() != 0 {
                Ok(true)
            } else {
                Err(WinShellError::Clipboard(format!(
                    "EmptyClipboard failed (Win32 error {})",
                    GetLastError()
                )))
            };
            CloseClipboard();
            result
        }
    }

    pub fn decode_ansi(bytes: &[u8]) -> String {
        let len = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
        // SAFETY: `bytes` is valid for `len`, and the output for the size passed with it. Nothing
        // is written when the size is zero, and no bytes give zero.
        unsafe {
            let size = MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len, std::ptr::null_mut(), 0);
            let mut wide = vec![0u16; size as usize];
            let written =
                MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), size);
            wide.truncate(written as usize);
            String::from_utf16_lossy(&wide)
        }
    }

    pub fn read_clipboard_files() -> WinShellResult<super::ClipboardFiles> {
        const DROPEFFECT_MOVE: u32 = 2;
        let effect_name: Vec<u16> = "Preferred DropEffect\0".encode_utf16().collect();
        open_clipboard_with_retry()?;

        // SAFETY: The clipboard is open until `CloseClipboard` below. Handles returned by
        // `GetClipboardData` stay owned by the clipboard; they are only read here.
        unsafe {
            let mut out = super::ClipboardFiles {
                paths: clipboard_paths(),
                is_cut: false,
            };
            if !GetClipboardData(u32::from(CF_HDROP)).is_null() {
                let effect = GetClipboardData(RegisterClipboardFormatW(effect_name.as_ptr()));
                if !effect.is_null() && GlobalSize(effect) >= std::mem::size_of::<u32>() {
                    let ptr = GlobalLock(effect);
                    if !ptr.is_null() {
                        out.is_cut =
                            std::ptr::read_unaligned(ptr.cast::<u32>()) & DROPEFFECT_MOVE != 0;
                        GlobalUnlock(effect);
                    }
                }
            }
            CloseClipboard();
            Ok(out)
        }
    }

    pub fn shell_copy_into(
        sources: &[PathBuf],
        dest_dir: &Path,
        move_items: bool,
    ) -> WinShellResult<bool> {
        let from: Vec<PathBuf> = sources
            .iter()
            .map(|p| super::normalize_windows_shell_path(p))
            .collect();
        let to = super::normalize_windows_shell_path(dest_dir);
        // Copying an item into its own folder makes "name - Copy", as Explorer does.
        let same_folder = from.iter().all(|p| p.parent() == Some(to.as_path()));
        if same_folder && move_items {
            return Ok(true);
        }
        let from16 = super::encode_double_null_utf16(&from);
        let to16 = super::encode_double_null_utf16(&[to]);
        let mut flags = FOF_ALLOWUNDO | FOF_NOCONFIRMMKDIR;
        if same_folder {
            flags |= FOF_RENAMEONCOLLISION;
        }
        let mut op = SHFILEOPSTRUCTW {
            hwnd: std::ptr::null_mut(),
            wFunc: if move_items { FO_MOVE } else { FO_COPY },
            pFrom: from16.as_ptr(),
            pTo: to16.as_ptr(),
            fFlags: flags as u16,
            fAnyOperationsAborted: 0,
            hNameMappings: std::ptr::null_mut(),
            lpszProgressTitle: std::ptr::null(),
        };
        // SAFETY: `pFrom` and `pTo` point to double-null-terminated UTF-16 buffers that live until
        // the call returns.
        let res = unsafe { SHFileOperationW(&mut op) };
        const ERROR_CANCELLED: i32 = 1223;
        if res == ERROR_CANCELLED || op.fAnyOperationsAborted != 0 {
            return Ok(false);
        }
        if res != 0 {
            return Err(WinShellError::ShellOpen(format!(
                "SHFileOperationW failed with code {res}"
            )));
        }
        Ok(true)
    }

    pub fn cursor_screen_pos() -> Option<(i32, i32)> {
        let mut pt = POINT { x: 0, y: 0 };
        // SAFETY: `pt` is a valid, writable POINT.
        (unsafe { GetCursorPos(&mut pt) } != 0).then_some((pt.x, pt.y))
    }

    pub fn local_shell_command(command_line: &str) -> std::process::Command {
        let mut cmd = std::process::Command::new("cmd.exe");
        // `/S` strips exactly the outer quotes; `raw_arg` keeps inner quotes untouched.
        cmd.raw_arg("/S /C \"")
            .raw_arg(command_line)
            .raw_arg("\"")
            .creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    pub fn read_clipboard_text() -> WinShellResult<String> {
        open_clipboard_with_retry()?;

        // SAFETY: Clipboard is open; every exit path calls `CloseClipboard`, and any locked
        // `HGLOBAL` is unlocked before closing.
        unsafe {
            let hdata = GetClipboardData(u32::from(CF_UNICODETEXT));
            if hdata.is_null() {
                CloseClipboard();
                return Ok(String::new());
            }

            let size_bytes = GlobalSize(hdata);
            let max_units = size_bytes / std::mem::size_of::<u16>();
            let ptr = GlobalLock(hdata);
            if ptr.is_null() {
                let err = GetLastError();
                CloseClipboard();
                return Err(WinShellError::Clipboard(format!(
                    "GlobalLock failed (Win32 error {err})"
                )));
            }

            let mut units = Vec::new();
            let base = ptr.cast::<u16>();
            for i in 0..max_units {
                let ch = std::ptr::read_unaligned(base.add(i));
                if ch == 0 {
                    break;
                }
                units.push(ch);
            }

            GlobalUnlock(hdata);
            CloseClipboard();
            Ok(String::from_utf16_lossy(&units))
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{WinShellError, WinShellResult};
    use std::path::{Path, PathBuf};

    pub fn dpapi_protect(_plaintext: &[u8]) -> WinShellResult<Vec<u8>> {
        Err(WinShellError::UnsupportedPlatform(
            "DPAPI is only available on Windows".into(),
        ))
    }

    pub fn dpapi_unprotect(_ciphertext: &[u8]) -> WinShellResult<Vec<u8>> {
        Err(WinShellError::UnsupportedPlatform(
            "DPAPI is only available on Windows".into(),
        ))
    }

    pub fn open_in_explorer(path: &Path) -> WinShellResult<()> {
        #[cfg(target_os = "macos")]
        {
            let mut cmd = std::process::Command::new("open");
            if path.is_dir() {
                cmd.arg(path);
            } else {
                cmd.arg("-R").arg(path);
            }
            cmd.spawn()
                .map(|_| ())
                .map_err(|e| WinShellError::ShellOpen(e.to_string()))
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let target = if path.is_dir() {
                path
            } else {
                path.parent().unwrap_or(path)
            };
            std::process::Command::new("xdg-open")
                .arg(target)
                .spawn()
                .map(|_| ())
                .map_err(|e| WinShellError::ShellOpen(e.to_string()))
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(WinShellError::UnsupportedPlatform(
                "open_in_explorer is not supported on this platform".into(),
            ))
        }
    }

    pub fn open_path_with_default_app(path: &Path) -> WinShellResult<()> {
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open")
                .arg(path)
                .spawn()
                .map(|_| ())
                .map_err(|e| WinShellError::ShellOpen(e.to_string()))
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::process::Command::new("xdg-open")
                .arg(path)
                .spawn()
                .map(|_| ())
                .map_err(|e| WinShellError::ShellOpen(e.to_string()))
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(WinShellError::UnsupportedPlatform(
                "open_path_with_default_app is not supported on this platform".into(),
            ))
        }
    }

    pub fn copy_files_to_clipboard_hdrop(paths: &[PathBuf]) -> WinShellResult<()> {
        if paths.is_empty() {
            return Err(WinShellError::InvalidInput("no file paths provided".into()));
        }

        #[cfg(target_os = "macos")]
        {
            let escaped = |p: &Path| {
                p.to_string_lossy()
                    .replace(['\r', '\n'], "")
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
            };
            let script = if paths.len() == 1 {
                format!(r#"set the clipboard to POSIX file "{}""#, escaped(&paths[0]))
            } else {
                let items: Vec<String> = paths
                    .iter()
                    .map(|p| format!(r#"POSIX file "{}""#, escaped(p)))
                    .collect();
                format!("set the clipboard to {{{}}}", items.join(", "))
            };
            let status = std::process::Command::new("osascript")
                .args(["-e", &script])
                .status()
                .map_err(|e| WinShellError::Clipboard(format!("osascript failed: {e}")))?;
            if status.success() {
                return Ok(());
            }
            return Err(WinShellError::Clipboard(format!(
                "osascript exited with status {status}"
            )));
        }

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            use std::io::Write;
            use std::process::Stdio;

            let mut uri_list = String::new();
            for p in paths {
                let abs = if p.is_absolute() {
                    p.clone()
                } else {
                    std::env::current_dir()
                        .map(|d| d.join(p))
                        .unwrap_or_else(|_| p.clone())
                };
                uri_list.push_str("file://");
                for b in abs.to_string_lossy().as_bytes() {
                    match b {
                        b'A'..=b'Z'
                        | b'a'..=b'z'
                        | b'0'..=b'9'
                        | b'-'
                        | b'_'
                        | b'.'
                        | b'~'
                        | b'/' => {
                            uri_list.push(*b as char);
                        }
                        other => uri_list.push_str(&format!("%{other:02X}")),
                    }
                }
                uri_list.push_str("\r\n");
            }

            let candidates: &[(&str, &[&str])] = &[
                ("wl-copy", &["--type", "text/uri-list"]),
                ("xclip", &["-selection", "clipboard", "-t", "text/uri-list"]),
            ];
            for (bin, args) in candidates {
                if let Ok(mut child) = std::process::Command::new(bin)
                    .args(*args)
                    .stdin(Stdio::piped())
                    .spawn()
                {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(uri_list.as_bytes());
                    }
                    if child.wait().is_ok_and(|s| s.success()) {
                        return Ok(());
                    }
                }
            }

            return Err(WinShellError::Clipboard(
                "No clipboard utility found (install wl-copy or xclip)".into(),
            ));
        }

        #[cfg(not(unix))]
        {
            let _ = paths;
            Err(WinShellError::UnsupportedPlatform(
                "File clipboard is not supported on this platform".into(),
            ))
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn copy_entry_no_follow(src: &Path, dst: &Path) -> std::io::Result<()> {
        let meta = std::fs::symlink_metadata(src)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = std::fs::read_link(src)?;
            std::os::unix::fs::symlink(target, dst)?;
        } else if ft.is_dir() {
            std::fs::create_dir(dst)?;
            for entry in std::fs::read_dir(src)? {
                let entry = entry?;
                copy_entry_no_follow(&entry.path(), &dst.join(entry.file_name()))?;
            }
        } else {
            std::fs::copy(src, dst)?;
        }
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn remove_entry_no_follow(path: &Path) -> std::io::Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_dir() {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        }
    }

    pub fn move_to_trash(path: &Path) -> WinShellResult<()> {
        if std::fs::symlink_metadata(path).is_err() {
            return Err(WinShellError::InvalidInput(format!(
                "Path does not exist: {}",
                path.display()
            )));
        }

        #[cfg(target_os = "macos")]
        {
            let home = std::env::var_os("HOME").ok_or_else(|| {
                WinShellError::ShellOpen("HOME environment variable is not set".into())
            })?;
            let trash_dir = PathBuf::from(home).join(".Trash");
            std::fs::create_dir_all(&trash_dir)?;
            let base_name = path
                .file_name()
                .ok_or_else(|| WinShellError::InvalidInput("Invalid file name".into()))?
                .to_string_lossy()
                .into_owned();
            let mut dest = trash_dir.join(&base_name);
            let mut idx = 1u32;
            while std::fs::symlink_metadata(&dest).is_ok() {
                dest = trash_dir.join(format!("{base_name}.{idx}"));
                idx += 1;
            }
            std::fs::rename(path, &dest)
                .map_err(|e| WinShellError::ShellOpen(format!("Failed to move to Trash: {e}")))?;
            Ok(())
        }

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let trash_root = std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME")
                        .map(|h| PathBuf::from(h).join(".local").join("share"))
                })
                .ok_or_else(|| {
                    WinShellError::ShellOpen("Cannot determine FreeDesktop Trash directory".into())
                })?
                .join("Trash");

            let files_dir = trash_root.join("files");
            let info_dir = trash_root.join("info");
            std::fs::create_dir_all(&files_dir)?;
            std::fs::create_dir_all(&info_dir)?;

            // Do NOT call canonicalize(): symlinks must be trashed themselves, not their targets.
            let abs = if path.is_absolute() {
                path.to_path_buf()
            } else {
                std::env::current_dir()?.join(path)
            };
            let base_name = abs
                .file_name()
                .ok_or_else(|| WinShellError::InvalidInput("Invalid file name".into()))?
                .to_string_lossy()
                .into_owned();

            let mut target_name = base_name.clone();
            let mut idx = 1u32;
            while std::fs::symlink_metadata(files_dir.join(&target_name)).is_ok()
                || info_dir.join(format!("{target_name}.trashinfo")).exists()
            {
                target_name = format!("{base_name}.{idx}");
                idx += 1;
            }

            let mut encoded_path = String::new();
            for b in abs.to_string_lossy().as_bytes() {
                match b {
                    b'A'..=b'Z'
                    | b'a'..=b'z'
                    | b'0'..=b'9'
                    | b'-'
                    | b'_'
                    | b'.'
                    | b'~'
                    | b'/' => {
                        encoded_path.push(*b as char);
                    }
                    other => encoded_path.push_str(&format!("%{other:02X}")),
                }
            }

            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let deletion_date = super::format_utc_iso8601(secs);
            let trashinfo = format!(
                "[Trash Info]\nPath={encoded_path}\nDeletionDate={deletion_date}\n"
            );
            let info_path = info_dir.join(format!("{target_name}.trashinfo"));
            let dest_path = files_dir.join(&target_name);
            std::fs::write(&info_path, trashinfo)?;

            if let Err(rename_err) = std::fs::rename(&abs, &dest_path) {
                // EXDEV (18 on Linux): fallback to copy + unlink without following symlinks.
                if rename_err.raw_os_error() == Some(18) {
                    if let Err(copy_err) = copy_entry_no_follow(&abs, &dest_path)
                        .and_then(|()| remove_entry_no_follow(&abs))
                    {
                        let _ = remove_entry_no_follow(&dest_path);
                        let _ = std::fs::remove_file(&info_path);
                        return Err(WinShellError::ShellOpen(format!(
                            "Failed to move to Trash across filesystems: {copy_err}"
                        )));
                    }
                } else {
                    let _ = std::fs::remove_file(&info_path);
                    return Err(WinShellError::ShellOpen(format!(
                        "Failed to move to Trash: {rename_err}"
                    )));
                }
            }
            Ok(())
        }

        #[cfg(not(unix))]
        {
            Err(WinShellError::UnsupportedPlatform(
                "move_to_trash is not supported on this platform".into(),
            ))
        }
    }

    pub fn open_ssh_terminal(args: &[String]) -> WinShellResult<()> {
        #[cfg(target_os = "macos")]
        {
            let shell_escape = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
            let mut cmd_str = String::from("ssh");
            for a in args {
                cmd_str.push(' ');
                cmd_str.push_str(&shell_escape(a));
            }
            let apple_escaped = cmd_str
                .replace(['\r', '\n'], "")
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            let script = format!(
                r#"tell application "Terminal"
    do script "{apple_escaped}"
    activate
end tell"#
            );
            std::process::Command::new("osascript")
                .args(["-e", &script])
                .spawn()
                .map(|_| ())
                .map_err(|e| WinShellError::ShellOpen(format!("Failed to open Terminal.app: {e}")))
        }

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let candidates: &[(&str, &[&str])] = &[
                ("x-terminal-emulator", &["-e", "ssh"]),
                ("gnome-terminal", &["--", "ssh"]),
                ("konsole", &["-e", "ssh"]),
                ("xfce4-terminal", &["-x", "ssh"]),
                ("alacritty", &["-e", "ssh"]),
                ("kitty", &["ssh"]),
                ("xterm", &["-e", "ssh"]),
            ];
            for (bin, prefix) in candidates {
                let mut cmd = std::process::Command::new(bin);
                cmd.args(*prefix).args(args);
                if cmd.spawn().is_ok() {
                    return Ok(());
                }
            }
            Err(WinShellError::ShellOpen(
                "No supported terminal emulator found (tried x-terminal-emulator, gnome-terminal, konsole, xfce4-terminal, alacritty, kitty, xterm)".into(),
            ))
        }

        #[cfg(not(unix))]
        {
            let _ = args;
            Err(WinShellError::UnsupportedPlatform(
                "open_ssh_terminal is not supported on this platform".into(),
            ))
        }
    }

    pub fn create_desktop_shortcut(
        _shortcut_name: &str,
        _exe_path: &Path,
        _args: &str,
        _description: &str,
    ) -> WinShellResult<PathBuf> {
        Err(WinShellError::UnsupportedPlatform(
            "create_desktop_shortcut is only available on Windows".into(),
        ))
    }

    pub fn read_clipboard_files() -> WinShellResult<super::ClipboardFiles> {
        Ok(super::ClipboardFiles::default())
    }

    pub fn clear_clipboard_files_in(_dir: &Path) -> WinShellResult<bool> {
        Ok(false)
    }

    pub fn decode_ansi(bytes: &[u8]) -> String {
        bytes.iter().copied().map(char::from).collect()
    }

    pub fn shell_copy_into(
        sources: &[PathBuf],
        dest_dir: &Path,
        move_items: bool,
    ) -> WinShellResult<bool> {
        for src in sources {
            let Some(name) = src.file_name() else {
                continue;
            };
            let dst = dest_dir.join(name);
            if std::fs::symlink_metadata(&dst).is_ok() {
                return Err(WinShellError::InvalidInput(format!(
                    "Target already exists: {}",
                    dst.display()
                )));
            }
            if move_items && std::fs::rename(src, &dst).is_ok() {
                continue;
            }
            copy_entry_no_follow(src, &dst)?;
            if move_items {
                remove_entry_no_follow(src)?;
            }
        }
        Ok(true)
    }

    pub fn cursor_screen_pos() -> Option<(i32, i32)> {
        None
    }

    pub fn local_shell_command(command_line: &str) -> std::process::Command {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", command_line]);
        cmd
    }

    pub fn read_clipboard_text() -> WinShellResult<String> {
        Ok(String::new())
    }
}

#[cfg(test)]
mod common_tests {
    use super::*;

    #[test]
    fn build_ssh_args_formats_port_key_jump_and_remote_dir() {
        let args = build_ssh_args(
            "10.0.0.5",
            2222,
            "deploy",
            Some(Path::new("/keys/id_ed25519")),
            Some(("bastion.example.com", 2200, "jump")),
            Some("/var/www/app's dir"),
        );
        assert_eq!(args[0], "-p");
        assert_eq!(args[1], "2222");
        assert_eq!(args[2], "-i");
        assert_eq!(args[3], "/keys/id_ed25519");
        assert_eq!(args[4], "-J");
        assert_eq!(args[5], "jump@bastion.example.com:2200");
        assert_eq!(args[6], "-t");
        assert_eq!(args[7], "--");
        assert_eq!(args[8], "deploy@10.0.0.5");
        assert!(args[9].contains(r"cd '/var/www/app'\''s dir'"));
        assert!(!args[9].contains(';'));
        assert!(args[9].contains("&& exec ${SHELL:-sh} -l || exec ${SHELL:-sh} -l"));
    }

    #[test]
    fn build_ssh_args_minimal_defaults_and_ipv6_jump() {
        let args = build_ssh_args("example.com", 22, "root", None, None, None);
        assert_eq!(args, vec!["--", "root@example.com"]);

        let ipv6_args = build_ssh_args(
            "10.0.0.5",
            22,
            "ops",
            None,
            Some(("2001:db8::1", 2222, "jump")),
            None,
        );
        assert_eq!(ipv6_args[0], "-J");
        assert_eq!(ipv6_args[1], "jump@[2001:db8::1]:2222");
        assert_eq!(ipv6_args[2], "--");
        assert_eq!(ipv6_args[3], "ops@10.0.0.5");
    }

    #[test]
    fn open_ssh_terminal_rejects_option_injection_and_control_chars() {
        assert!(open_ssh_terminal("-oProxyCommand=calc", 22, "u", None, None, None).is_err());
        assert!(open_ssh_terminal("example.com", 22, "-oPermitLocalCommand=yes", None, None, None).is_err());
        assert!(
            open_ssh_terminal("example.com", 22, "u", None, Some(("-oProxyCommand=x", 22, "j")), None)
                .is_err()
        );
        assert!(open_ssh_terminal("example.com\ncalc", 22, "u", None, None, None).is_err());
        assert!(open_ssh_terminal("example.com", 22, "u", None, None, Some("/tmp\r\nid")).is_err());
    }

    #[test]
    fn escape_wt_args_escapes_semicolons() {
        let raw = vec![
            "--".to_string(),
            "user@host".to_string(),
            "cd '/a;b' && exec sh".to_string(),
        ];
        let escaped = escape_wt_args(&raw);
        assert_eq!(escaped[2], r"cd '/a\;b' && exec sh");
    }

    #[test]
    fn putty_gets_its_own_switches_and_only_ppk_keys() {
        assert!(is_putty_program(Path::new(r"C:\Tools\PuTTY.exe")));
        assert!(!is_putty_program(Path::new("alacritty.exe")));
        assert_eq!(
            build_putty_args("h", 2222, "u", Some(Path::new("k.ppk"))),
            ["-ssh", "-P", "2222", "-l", "u", "-i", "k.ppk", "h"]
        );
        assert_eq!(
            build_putty_args("h", 22, "", Some(Path::new("id_rsa"))),
            ["-ssh", "-P", "22", "h"]
        );
    }

    #[test]
    fn a_key_in_putty_format_is_given_to_putty_whatever_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let ppk = dir.path().join("key.txt");
        std::fs::write(&ppk, "PuTTY-User-Key-File-3: ssh-ed25519\r\n").unwrap();
        let openssh = dir.path().join("id_ed25519");
        std::fs::write(&openssh, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();
        let args = build_putty_args("h", 22, "", Some(&ppk));
        assert_eq!(args[3..], ["-i", ppk.to_str().unwrap(), "h"]);
        assert!(!build_putty_args("h", 22, "", Some(&openssh)).contains(&"-i".to_string()));
    }

    #[test]
    fn custom_terminal_refuses_putty_with_a_jump_host() {
        let dir = tempfile::tempdir().unwrap();
        // There is no such program: starting it would give another error.
        let putty = dir.path().join("putty.exe");
        let jump = Some(("bastion.example.com", 22, "jump"));
        let error = open_custom_terminal(&putty, "h", 22, "u", None, jump, None).unwrap_err();
        assert!(matches!(error, WinShellError::InvalidInput(_)), "{error}");
    }

    #[test]
    fn local_shell_command_keeps_quoted_arguments() {
        let out = local_shell_command(r#"echo "a b" "c d""#).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        if cfg!(windows) {
            assert_eq!(text.trim(), r#""a b" "c d""#);
        } else {
            assert_eq!(text.trim(), "a b c d");
        }
    }

    #[test]
    fn quote_windows_cmdline_arg_matches_msvc_rules() {
        assert_eq!(quote_windows_cmdline_arg("simple"), "\"simple\"");
        assert_eq!(quote_windows_cmdline_arg(r"C:\Program Files\"), r#""C:\Program Files\\""#);
        assert_eq!(quote_windows_cmdline_arg(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quote_windows_cmdline_arg(r#"a\\b"#), r#""a\\b""#);
        assert_eq!(quote_windows_cmdline_arg(r#"say "hi""#), r#""say \"hi\"""#);
    }

    #[test]
    fn normalize_windows_shell_path_preserves_unc_and_collapses_dots() {
        assert_eq!(
            normalize_windows_shell_path(Path::new(r"\\?\UNC\server\share\dir\..\file.txt")),
            PathBuf::from(r"\\server\share\file.txt")
        );
        assert_eq!(
            normalize_windows_shell_path(Path::new(r"\\?\C:\Users\Admin\.\docs\..\a.txt")),
            PathBuf::from(r"C:\Users\Admin\a.txt")
        );
        assert_eq!(
            normalize_windows_shell_path(Path::new("C:/Temp/sub/file.txt")),
            PathBuf::from(r"C:\Temp\sub\file.txt")
        );
    }

    #[test]
    fn normalize_windows_shell_path_takes_any_characters() {
        // The first two have a character across the eighth byte.
        for path in [
            r"D:\Trường học",
            r"D:\中文资料\文件.txt",
            r"D:\Tài liệu\báo cáo.txt",
            r"C:\Dữ liệu\Trường học\ảnh 😀.png",
            r"\\máy chủ\chung\Trường",
            r"\\中文\资料",
            r"D:\中",
            "ổ",
            "中文资料",
            "",
        ] {
            assert_eq!(normalize_windows_shell_path(Path::new(path)), PathBuf::from(path));
            // Every length, so that some character is cut wherever a fixed length ends.
            for (end, _) in path.char_indices() {
                normalize_windows_shell_path(Path::new(&path[..end]));
            }
        }
        assert_eq!(
            normalize_windows_shell_path(Path::new(r"\\?\D:\Trường học\.\x\..\中.txt")),
            PathBuf::from(r"D:\Trường học\中.txt")
        );
        assert_eq!(
            normalize_windows_shell_path(Path::new(r"\\?\unc\máy\chung\Trường")),
            PathBuf::from(r"\\máy\chung\Trường")
        );
    }

    #[test]
    fn format_utc_iso8601_computes_real_dates() {
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00");
        assert_eq!(format_utc_iso8601(1_700_000_000), "2023-11-14T22:13:20");
        // Leap day 2024-02-29T12:34:56Z = 1709210096
        assert_eq!(format_utc_iso8601(1_709_210_096), "2024-02-29T12:34:56");
    }

    #[test]
    fn move_to_trash_rejects_missing_path() {
        let missing = std::env::temp_dir().join("rustscp_definitely_does_not_exist_987654321");
        assert!(move_to_trash(&missing).is_err());
    }

    #[test]
    fn sanitize_shortcut_name_strips_invalid_chars_and_guards_reserved_names() {
        assert_eq!(
            sanitize_shortcut_name("root@10.0.0.1:22/web"),
            "root@10.0.0.1_22_web"
        );
        assert_eq!(sanitize_shortcut_name("   ...   "), "RustSCP Site");
        assert_eq!(sanitize_shortcut_name("CON"), "_CON");
        assert_eq!(sanitize_shortcut_name("nul.txt"), "_nul.txt");
        assert_eq!(sanitize_shortcut_name("com1.prod"), "_com1.prod");
        assert_eq!(sanitize_shortcut_name("LPT9"), "_LPT9");
        assert_eq!(sanitize_shortcut_name("connect"), "connect");
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_and_tamper_rejection() {
        let plaintext = b"rustscp-dpapi-vault-secret-32bytes!";
        let protected = dpapi_protect(plaintext).expect("dpapi_protect should succeed");
        assert!(!protected.is_empty());
        assert_ne!(protected.as_slice(), plaintext);

        let recovered = dpapi_unprotect(&protected).expect("dpapi_unprotect should succeed");
        assert_eq!(recovered.as_slice(), plaintext);

        let mut tampered = protected.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xFF;
        assert!(
            dpapi_unprotect(&tampered).is_err(),
            "mutating a ciphertext byte must cause decryption to fail"
        );
    }

    /// What the clipboard, the Recycle Bin and the default application are given.
    #[test]
    fn paths_for_the_shell_keep_vietnamese_and_chinese_names() {
        for path in [r"D:\Trường học\bài.txt", r"D:\中文资料", r"D:\R&D %PATH%^\a;b,c.txt"] {
            let path = PathBuf::from(path);
            assert_eq!(absolute_shell_path(&path).unwrap(), path);
            let dropped = imp::dropped_paths(&[path.clone(), path.clone()]).unwrap();
            let text = String::from_utf16(&dropped).unwrap();
            let name = path.to_str().unwrap();
            assert_eq!(text, format!("{name}\0{name}\0\0"));
        }
        let relative = absolute_shell_path(Path::new(r"Trường\中")).unwrap();
        assert!(relative.is_absolute() && relative.ends_with(r"Trường\中"), "{relative:?}");
    }

    #[test]
    fn a_program_never_takes_the_place_of_the_opened_item() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("Trường học 中文");
        std::fs::create_dir_all(root.join("thư mục")).unwrap();
        for name in ["thư mục.exe", "report", "report.cmd", "report.txt", "report.txt.cmd", "one"] {
            std::fs::write(root.join(name), b"").unwrap();
        }
        let opened = |name: &str| imp::unambiguous(&root.join(name)).unwrap().into_os_string();
        assert_eq!(opened("report"), format!(r"\\?\{}", root.join("report").display()).as_str());
        assert_eq!(opened("thư mục"), format!(r"{}\", root.join("thư mục").display()).as_str());
        for name in ["report.cmd", "report.txt", "one", "missing"] {
            assert_eq!(opened(name), root.join(name).into_os_string());
        }
    }

    #[test]
    fn directory_of_the_file_becomes_the_working_directory() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let short = normalize_windows_shell_path(&root.join("R&D").join("Trường.txt"));
        assert_eq!(imp::working_directory(&short).as_deref(), short.parent());

        let long = (0..4).fold(root, |path, _| path.join("dài".repeat(20)));
        std::fs::create_dir_all(&long).unwrap();
        let file = normalize_windows_shell_path(&long.join("a.txt"));
        assert!(file.as_os_str().len() > 260);
        // Without short names on the volume there is none.
        if let Some(directory) = imp::working_directory(&file) {
            assert!(directory.to_str().unwrap().chars().count() <= 258);
            let expected = std::fs::canonicalize(&long).unwrap();
            assert_eq!(std::fs::canonicalize(directory).unwrap(), expected);
        }
    }

    #[test]
    fn failure_to_open_is_explained() {
        let path = Path::new(r"D:\Trường học\bài.xyz");
        let text = |code, error| imp::shell_problem(path, code, error).to_string();
        assert!(text(31, 1155).contains("no program is associated"));
        assert!(text(31, 0).contains(r"D:\Trường học\bài.xyz"));
        assert!(text(2, 2).contains("os error 2"));
        assert!(text(5, 0).contains("os error 5"));
        assert!(text(28, 0).contains("code 28"));
    }

    #[test]
    fn only_items_below_a_directory_are_inside_it() {
        let inside = |path: &str, dir: &str| imp::is_inside(Path::new(path), Path::new(dir));
        assert!(inside(r"C:\Temp\Clip\1\a.txt", r"c:\temp\CLIP"));
        assert!(inside(r"D:\TRƯỜNG HỌC\bài.txt", r"d:\trường học\"));
        assert!(inside(r"\\Server\Share\clip\a", r"\\server\share\clip"));
        assert!(!inside(r"C:\Temp\Clip", r"C:\Temp\Clip"));
        assert!(!inside(r"C:\Temp\Clipboard\a.txt", r"C:\Temp\Clip"));
        assert!(!inside(r"C:\Temp\a.txt", r"C:\Temp\Clip"));
        assert!(!inside(r"D:\Temp\Clip\a.txt", r"C:\Temp\Clip"));
    }

    /// Replaces what is on the clipboard of the user.
    #[test]
    #[ignore = "uses the clipboard of the desktop"]
    fn clipboard_is_emptied_only_when_all_its_files_are_in_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let ours = dir.path().join("ours");
        std::fs::create_dir(&ours).unwrap();
        let inside = ours.join("a.txt");
        let outside = dir.path().join("b.txt");
        std::fs::write(&inside, b"a").unwrap();
        std::fs::write(&outside, b"b").unwrap();

        copy_files_to_clipboard_hdrop(&[inside.clone(), outside]).unwrap();
        assert!(!clear_clipboard_files_in(&ours).unwrap());
        assert_eq!(read_clipboard_files().unwrap().paths.len(), 2);

        copy_files_to_clipboard_hdrop(&[inside]).unwrap();
        let other_case = PathBuf::from(ours.to_str().unwrap().to_uppercase());
        assert!(clear_clipboard_files_in(&other_case).unwrap());
        assert!(read_clipboard_files().unwrap().paths.is_empty());
        assert!(!clear_clipboard_files_in(&ours).unwrap());
    }

    #[test]
    fn ansi_bytes_are_read_in_the_code_page_of_windows() {
        assert_eq!(decode_ansi(b""), "");
        assert_eq!(decode_ansi(b"report 1.txt"), "report 1.txt");
        // SAFETY: No arguments.
        match unsafe { windows_sys::Win32::Globalization::GetACP() } {
            1252 | 1258 => assert_eq!(decode_ansi(b"caf\xE9"), "café"),
            936 => assert_eq!(decode_ansi(b"\xCE\xE4\xC1\xD6"), "武林"),
            _ => assert!(!decode_ansi(b"\xE9").is_empty()),
        }
    }

    #[test]
    fn double_null_utf16_ends_with_two_zeroes() {
        let buf = encode_double_null_utf16(&[PathBuf::from(r"C:\Temp\demo.txt")]);
        assert!(buf.len() > 2);
        assert_eq!(buf[buf.len() - 1], 0);
        assert_eq!(buf[buf.len() - 2], 0);
        assert_ne!(buf[buf.len() - 3], 0);
    }
}
