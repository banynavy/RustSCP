//! Messages of the system next to the clock.

use crate::WinShellResult;

pub(crate) fn show(
    title: &str,
    text: &str,
    is_error: bool,
    on_click: Option<Box<dyn FnOnce() + Send>>,
) -> WinShellResult<()> {
    #[cfg(windows)]
    {
        tray::spawn(title, text, is_error, on_click).map(drop)
    }
    #[cfg(target_os = "macos")]
    {
        // Neither macOS nor `notify-send` tells about a click.
        drop(on_click);
        let _ = is_error;
        let (program, args) = mac_command(title, text);
        spawn_reaped(program, &args)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        drop(on_click);
        let (program, args) = linux_command(title, text, is_error);
        spawn_reaped(program, &args)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (title, text, is_error, on_click);
        Err(crate::WinShellError::UnsupportedPlatform(
            "notifications".into(),
        ))
    }
}

/// The texts are arguments of the script, never part of it, so nothing in them is run.
#[cfg(any(target_os = "macos", test))]
fn mac_command(title: &str, text: &str) -> (&'static str, Vec<String>) {
    let args = [
        "-e",
        "on run argv",
        "-e",
        "display notification (item 2 of argv) with title (item 1 of argv)",
        "-e",
        "end run",
        "--",
        title,
        text,
    ];
    ("osascript", args.map(String::from).to_vec())
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn linux_command(title: &str, text: &str, is_error: bool) -> (&'static str, Vec<String>) {
    let mut args = vec!["--app-name=RustSCP".to_string()];
    if is_error {
        args.extend(["-u".to_string(), "critical".to_string()]);
    }
    // A file name may begin with a dash.
    args.extend(["--", title, text].map(String::from));
    ("notify-send", args)
}

/// Starts a program without waiting for it. A thread collects it, so that no zombie stays behind.
#[cfg(unix)]
pub(crate) fn spawn_reaped(program: &str, args: &[String]) -> WinShellResult<()> {
    use std::process::{Command, Stdio};

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    std::thread::Builder::new().spawn(move || child.wait())?;
    Ok(())
}

/// Windows shows the balloon of a tray icon as a notification. Unlike a toast it needs no
/// registered application id, but the icon and its window live as long as the message.
#[cfg(windows)]
mod tray {
    use crate::{WinShellError, WinShellResult};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::mpsc;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_CLASS_ALREADY_EXISTS, HWND, LPARAM, LRESULT, WPARAM,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        ExtractIconExW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP,
        NIIF_ERROR, NIIF_INFO, NIIF_RESPECT_QUIET_TIME, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NIM_SETVERSION, NIN_BALLOONHIDE, NIN_BALLOONTIMEOUT, NIN_BALLOONUSERCLICK, NOTIFYICONDATAW,
        NOTIFYICON_VERSION_4,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow, DispatchMessageW, GetMessageW,
        LoadIconW, PostMessageW, RegisterClassExW, SetTimer, HICON, HWND_MESSAGE, IDI_APPLICATION,
        MSG, WM_APP, WM_TIMER, WNDCLASSEXW,
    };

    /// What the shell sends about the icon.
    const CALLBACK: u32 = WM_APP + 1;
    /// The balloon is over; `wparam` is 1 when it was clicked.
    const DONE: u32 = WM_APP + 2;
    /// Every message has a window of its own, so one id serves them all.
    const ICON_ID: u32 = 1;
    /// The shell does not always report the end of a balloon, e.g. during quiet hours.
    const GIVE_UP_AFTER_MS: u32 = 30_000;
    /// The caller is the window thread: a failure that takes longer than this goes unreported.
    const REPORT_WITHIN: Duration = Duration::from_millis(200);

    /// The thread ends with `true` when it has taken its icon away again.
    pub(super) fn spawn(
        title: &str,
        text: &str,
        is_error: bool,
        on_click: Option<Box<dyn FnOnce() + Send>>,
    ) -> WinShellResult<JoinHandle<bool>> {
        let (title, text) = (title.to_owned(), text.to_owned());
        let (ready, report) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("notification".into())
            .spawn(move || {
                let mut icon = match TrayIcon::show(&title, &text, is_error) {
                    Ok(icon) => icon,
                    Err(error) => {
                        let _ = ready.send(Err(error));
                        return false;
                    }
                };
                let _ = ready.send(Ok(()));
                let clicked = icon.wait();
                let removed = icon.remove();
                // Before the callback, which may take as long as it likes.
                drop(icon);
                if let Some(on_click) = on_click.filter(|_| clicked) {
                    on_click();
                }
                removed
            })?;
        match report.recv_timeout(REPORT_WITHIN) {
            Ok(Err(error)) => Err(error),
            _ => Ok(thread),
        }
    }

    struct TrayIcon {
        window: HWND,
        /// The icon of the program; null when it has none.
        own_icon: HICON,
        added: bool,
    }

    impl TrayIcon {
        fn show(title: &str, text: &str, is_error: bool) -> WinShellResult<Self> {
            let mut this = Self {
                window: message_window()?,
                own_icon: program_icon(),
                added: false,
            };

            let mut data = this.data();
            data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
            data.uCallbackMessage = CALLBACK;
            data.hIcon = if this.own_icon.is_null() {
                // SAFETY: a stock icon of the system, which is never destroyed.
                unsafe { LoadIconW(null_mut(), IDI_APPLICATION) }
            } else {
                this.own_icon
            };
            fill_utf16(&mut data.szTip, "RustSCP");
            notify_icon(NIM_ADD, &data)?;
            this.added = true;

            // Version 4 defines what the callback carries.
            data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            notify_icon(NIM_SETVERSION, &data)?;

            let mut data = this.data();
            data.uFlags = NIF_INFO | NIF_SHOWTIP;
            fill_utf16(&mut data.szInfoTitle, title);
            // An empty text takes the balloon away instead of showing one.
            fill_utf16(&mut data.szInfo, if text.is_empty() { " " } else { text });
            data.dwInfoFlags = info_flags(is_error);
            notify_icon(NIM_MODIFY, &data)?;

            // SAFETY: the window is alive, and destroying it ends the timer.
            if unsafe { SetTimer(this.window, 1, GIVE_UP_AFTER_MS, None) } == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(this)
        }

        fn data(&self) -> NOTIFYICONDATAW {
            // SAFETY: a plain C structure for which all zeroes means "not set".
            let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
            data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            data.hWnd = self.window;
            data.uID = ICON_ID;
            data
        }

        /// Runs the message loop until the balloon is over. `true` when it was clicked.
        fn wait(&self) -> bool {
            // SAFETY: a plain C structure which `GetMessageW` fills.
            let mut message: MSG = unsafe { std::mem::zeroed() };
            // SAFETY: the loop runs on the thread which has created the window.
            while unsafe { GetMessageW(&mut message, null_mut(), 0, 0) } > 0 {
                match message.message {
                    DONE => return message.wParam != 0,
                    WM_TIMER => break,
                    // SAFETY: the message has just been received.
                    _ => unsafe {
                        DispatchMessageW(&message);
                    },
                }
            }
            false
        }

        fn remove(&mut self) -> bool {
            if !std::mem::take(&mut self.added) {
                return false;
            }
            notify_icon(NIM_DELETE, &self.data()).is_ok()
        }
    }

    impl Drop for TrayIcon {
        fn drop(&mut self) {
            self.remove();
            // SAFETY: both are owned by this value and used on the thread which has made them.
            unsafe {
                DestroyWindow(self.window);
                if !self.own_icon.is_null() {
                    DestroyIcon(self.own_icon);
                }
            }
        }
    }

    fn notify_icon(command: u32, data: &NOTIFYICONDATAW) -> WinShellResult<()> {
        // SAFETY: `data` is a complete structure with its size set.
        if unsafe { Shell_NotifyIconW(command, data) } == 0 {
            // The shell sets no error code.
            return Err(WinShellError::Io(std::io::Error::other(
                "the taskbar did not accept the notification",
            )));
        }
        Ok(())
    }

    fn message_window() -> WinShellResult<HWND> {
        let class: Vec<u16> = "RustSCP.Notification\0".encode_utf16().collect();
        // SAFETY: the class name is NUL-terminated and outlives both calls, and the window
        // procedure is a function of this module.
        unsafe {
            let instance = GetModuleHandleW(null());
            let mut definition: WNDCLASSEXW = std::mem::zeroed();
            definition.cbSize = std::mem::size_of::<WNDCLASSEXW>() as u32;
            definition.lpfnWndProc = Some(window_proc);
            definition.hInstance = instance;
            definition.lpszClassName = class.as_ptr();
            // The class stays for the next message.
            if RegisterClassExW(&definition) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
                return Err(std::io::Error::last_os_error().into());
            }
            let window = CreateWindowExW(
                0,
                class.as_ptr(),
                null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                null_mut(),
                instance,
                null(),
            );
            if window.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(window)
        }
    }

    unsafe extern "system" fn window_proc(
        window: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if message == CALLBACK {
            // The event is in the low word.
            if let Some(clicked) = balloon_end(lparam as u32 & 0xffff) {
                // Posted, because the shell may send this while no message is being awaited.
                PostMessageW(window, DONE, WPARAM::from(clicked), 0);
            }
            return 0;
        }
        DefWindowProcW(window, message, wparam, lparam)
    }

    /// Whether the event ends the balloon, and if so whether by a click.
    fn balloon_end(event: u32) -> Option<bool> {
        match event {
            NIN_BALLOONUSERCLICK => Some(true),
            NIN_BALLOONTIMEOUT | NIN_BALLOONHIDE => Some(false),
            _ => None,
        }
    }

    fn program_icon() -> HICON {
        let mut small: HICON = null_mut();
        if let Ok(path) = std::env::current_exe() {
            let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            // SAFETY: the path is NUL-terminated and there is room for the one icon asked for.
            unsafe { ExtractIconExW(path.as_ptr(), 0, null_mut(), &mut small, 1) };
        }
        small
    }

    fn info_flags(is_error: bool) -> u32 {
        let kind = if is_error { NIIF_ERROR } else { NIIF_INFO };
        kind | NIIF_RESPECT_QUIET_TIME
    }

    /// Fills a text field of `NOTIFYICONDATAW`, NUL-terminated. A long text is cut between
    /// characters, so that a pair of surrogates stays whole.
    fn fill_utf16(field: &mut [u16], text: &str) {
        let room = field.len().saturating_sub(1);
        let mut used = 0;
        for c in text.chars() {
            let end = used + c.len_utf16();
            if end > room {
                break;
            }
            c.encode_utf16(&mut field[used..end]);
            used = end;
        }
        if let Some(terminator) = field.get_mut(used) {
            *terminator = 0;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The field as the system reads it.
        fn filled(size: usize, text: &str) -> String {
            let mut field = vec![0xffff; size];
            fill_utf16(&mut field, text);
            let end = field.iter().position(|&u| u == 0).expect("terminator");
            String::from_utf16(&field[..end]).expect("whole characters")
        }

        #[test]
        fn a_text_which_fits_is_kept_whole() {
            assert_eq!(filled(6, "hello"), "hello");
            assert_eq!(filled(4, "a😀"), "a😀");
        }

        #[test]
        fn a_long_text_leaves_room_for_the_terminator() {
            assert_eq!(filled(4, "hello"), "hel");
        }

        #[test]
        fn an_emoji_at_the_limit_is_left_out_whole() {
            assert_eq!(filled(4, "ab😀c"), "ab");
            assert_eq!(filled(2, "😀"), "");
        }

        #[test]
        fn only_a_click_counts_as_a_click() {
            assert_eq!(balloon_end(NIN_BALLOONUSERCLICK), Some(true));
            assert_eq!(balloon_end(NIN_BALLOONTIMEOUT), Some(false));
            assert_eq!(balloon_end(NIN_BALLOONHIDE), Some(false));
            assert_eq!(balloon_end(0x0200), None);
        }

        #[test]
        fn an_error_is_marked_and_quiet_hours_are_respected() {
            assert_eq!(info_flags(true), NIIF_ERROR | NIIF_RESPECT_QUIET_TIME);
            assert_eq!(info_flags(false), NIIF_INFO | NIIF_RESPECT_QUIET_TIME);
        }

        #[test]
        #[ignore = "shows a notification"]
        fn the_icon_is_removed_after_the_notification() {
            let thread = spawn("RustSCP test 😀", "This message goes away by itself.", false, None)
                .expect("shown");
            assert!(thread.join().expect("thread"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_gets_the_texts_as_arguments_of_the_script() {
        let (program, args) = mac_command("-Zq\"", "\" & do shell script \"x");
        assert_eq!(program, "osascript");
        assert_eq!(args[args.len() - 3..], ["--", "-Zq\"", "\" & do shell script \"x"]);
        assert!(args[..args.len() - 3].iter().all(|a| !a.contains("Zq")));
    }

    #[test]
    fn linux_marks_an_error_as_critical_before_the_texts() {
        let (program, args) = linux_command("-title", "text", true);
        assert_eq!(program, "notify-send");
        assert_eq!(
            args,
            ["--app-name=RustSCP", "-u", "critical", "--", "-title", "text"]
        );
        let (_, args) = linux_command("title", "text", false);
        assert_eq!(args, ["--app-name=RustSCP", "--", "title", "text"]);
    }
}
