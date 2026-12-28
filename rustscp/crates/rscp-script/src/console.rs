//! Questions asked on the console.

use crate::engine::{ErrorChoice, ErrorPromptFn};
use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long questions wait for somebody to answer them, forever by default. Clones are the same.
#[derive(Debug, Clone, Default)]
pub struct AnswerLimit(Arc<Mutex<Option<Duration>>>);

impl AnswerLimit {
    /// For commands of a script, the same as in the original. A scheduled task can have a console
    /// that nobody sees.
    pub const SCRIPT: Duration = Duration::from_secs(10);

    pub fn new(limit: Option<Duration>) -> Self {
        Self(Arc::new(Mutex::new(limit)))
    }

    pub fn set(&self, limit: Option<Duration>) {
        *self.0.lock().expect("limit lock") = limit;
    }

    pub fn get(&self) -> Option<Duration> {
        *self.0.lock().expect("limit lock")
    }

    /// Waits until somebody begins to type on the console, who then has any time to finish. The
    /// error is for the case that nobody does.
    pub fn wait(&self) -> Result<(), String> {
        match self.get() {
            Some(limit) if !input::wait_for_typing(limit) => {
                Err(format!("nobody has answered within {} seconds", limit.as_secs()))
            }
            _ => Ok(()),
        }
    }
}

/// Question for [`crate::ScriptEngine::set_error_prompt`]. `None` when nobody types the commands, as
/// the next one would be taken for the answer.
pub fn console_error_prompt(limit: AnswerLimit) -> Option<ErrorPromptFn> {
    io::stdin().is_terminal().then(|| -> ErrorPromptFn {
        Arc::new(move |_| {
            let limit = limit.clone();
            Box::pin(async move {
                tokio::task::spawn_blocking(move || {
                    ask(|| limit.wait(), &mut io::stdin().lock(), &mut io::stdout())
                })
                .await
                .unwrap_or(ErrorChoice::Abort)
            })
        })
    })
}

fn ask(
    wait: impl Fn() -> Result<(), String>,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> ErrorChoice {
    loop {
        let _ = write!(output, "(R)etry, (S)kip, Skip a(l)l, (A)bort: ");
        let _ = output.flush();
        if let Err(reason) = wait() {
            let _ = writeln!(
                output,
                "\nThe command ends, because {reason}. To skip files that fail, use 'option batch \
                 continue'. With /nointeractiveinput there are no questions."
            );
            return ErrorChoice::Abort;
        }
        let mut answer = String::new();
        if !matches!(input.read_line(&mut answer), Ok(n) if n > 0) {
            return ErrorChoice::Abort;
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "r" | "retry" => return ErrorChoice::Retry,
            "s" | "skip" => return ErrorChoice::Skip,
            "l" | "skip all" => return ErrorChoice::SkipAll,
            "a" | "abort" => return ErrorChoice::Abort,
            _ => {}
        }
    }
}

#[cfg(windows)]
mod input {
    use super::*;
    use std::ffi::c_void;

    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const KEY_EVENT: u16 = 1;
    const VK_MENU: u16 = 0x12;

    /// `INPUT_RECORD` with a `KEY_EVENT_RECORD`, which no other event exceeds.
    #[repr(C)]
    #[derive(Default)]
    struct InputRecord {
        event_type: u16,
        key_down: i32,
        repeat_count: u16,
        key_code: u16,
        scan_code: u16,
        character: u16,
        control_keys: u32,
    }

    impl InputRecord {
        fn is_typing(&self) -> bool {
            // A character entered by its code comes when Alt is released.
            self.event_type == KEY_EVENT
                && self.character != 0
                && (self.key_down != 0 || self.key_code == VK_MENU)
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(kind: u32) -> *mut c_void;
        fn PeekConsoleInputW(
            handle: *mut c_void,
            records: *mut InputRecord,
            size: u32,
            count: *mut u32,
        ) -> i32;
        fn ReadConsoleInputW(
            handle: *mut c_void,
            records: *mut InputRecord,
            size: u32,
            count: *mut u32,
        ) -> i32;
        fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    }

    /// Returns `false` when nobody types on the console within `limit`. What is typed stays there.
    /// It needs no thread, which would go on reading and take the answer to a later question.
    pub fn wait_for_typing(limit: Duration) -> bool {
        let start = Instant::now();
        let mut record = InputRecord::default();
        let mut count = 0;
        loop {
            // SAFETY: there is space for the one record that is asked for, and `count` is valid for
            // the calls. An invalid handle only makes the functions fail.
            unsafe {
                let handle = GetStdHandle(STD_INPUT_HANDLE);
                if PeekConsoleInputW(handle, &mut record, 1, &mut count) == 0 {
                    // Not a console but the window of a terminal such as mintty, so not hidden.
                    return true;
                }
                if count > 0 {
                    if record.is_typing() {
                        return true;
                    }
                    // Movement of the mouse, a released key and the like would end every wait.
                    ReadConsoleInputW(handle, &mut record, 1, &mut count);
                }
                let left = limit.saturating_sub(start.elapsed());
                if left.is_zero() {
                    return false;
                }
                if count == 0 {
                    let left = u32::try_from(left.as_millis()).unwrap_or(u32::MAX - 1);
                    WaitForSingleObject(handle, left.saturating_add(1).min(u32::MAX - 1));
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod input {
    use super::*;
    use std::ffi::{c_int, c_short};

    #[cfg(target_os = "linux")]
    type Count = std::ffi::c_ulong;
    #[cfg(not(target_os = "linux"))]
    type Count = std::ffi::c_uint;

    const POLLIN: c_short = 1;

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        revents: c_short,
    }

    extern "C" {
        fn poll(fds: *mut PollFd, count: Count, milliseconds: c_int) -> c_int;
    }

    /// Returns `false` when nobody types a line on the terminal within `limit`.
    pub fn wait_for_typing(limit: Duration) -> bool {
        let start = Instant::now();
        loop {
            let left = limit.saturating_sub(start.elapsed());
            let milliseconds = c_int::try_from(left.as_millis()).unwrap_or(c_int::MAX);
            let mut input = PollFd {
                fd: 0,
                events: POLLIN,
                revents: 0,
            };
            // SAFETY: `input` is the one item that is announced, and it is valid for the call.
            let ready = unsafe { poll(&mut input, 1, milliseconds) };
            let interrupted =
                ready < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted;
            if ready != 0 && !interrupted {
                return true;
            }
            if left.is_zero() {
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_understood_and_the_end_of_input_aborts() {
        for (input, expected, asked) in [
            ("s\n", ErrorChoice::Skip, 1),
            ("what?\n\nR\r\n", ErrorChoice::Retry, 3),
            ("skip all\n", ErrorChoice::SkipAll, 1),
            ("l\n", ErrorChoice::SkipAll, 1),
            ("Abort\n", ErrorChoice::Abort, 1),
            ("", ErrorChoice::Abort, 1),
        ] {
            let mut output = Vec::new();
            assert_eq!(ask(|| Ok(()), &mut input.as_bytes(), &mut output), expected, "{input:?}");
            let output = String::from_utf8(output).unwrap();
            assert_eq!(output.matches("(S)kip").count(), asked, "{input:?}");
        }
    }

    #[test]
    fn question_without_an_answer_ends_the_command() {
        let mut output = Vec::new();
        let late = || Err("nobody is here".to_string());
        // The input is not read, not even when the answer comes too late.
        let mut input = &b"r\n"[..];
        assert_eq!(ask(late, &mut input, &mut output), ErrorChoice::Abort);
        assert_eq!(input, b"r\n");
        let output = String::from_utf8(output).unwrap();
        for text in ["nobody is here", "option batch continue", "/nointeractiveinput"] {
            assert!(output.contains(text), "{output}");
        }
    }
}
