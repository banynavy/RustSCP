//! Suspending the computer and shutting it down.

use crate::{PowerAction, WinShellError, WinShellResult};

pub(crate) fn start(action: PowerAction) -> WinShellResult<()> {
    // No test of this crate may put the machine to sleep or switch it off.
    if cfg!(test) {
        return Err(WinShellError::UnsupportedPlatform("power in a test".into()));
    }
    #[cfg(windows)]
    {
        win::start(action)
    }
    #[cfg(target_os = "macos")]
    {
        let (program, args) = mac_command(action);
        crate::notify::spawn_reaped(program, &args)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let (program, args) = linux_command(action);
        crate::notify::spawn_reaped(program, &args)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = action;
        Err(WinShellError::UnsupportedPlatform("power".into()))
    }
}

#[cfg(any(target_os = "macos", test))]
fn mac_command(action: PowerAction) -> (&'static str, Vec<String>) {
    let script = match action {
        PowerAction::Suspend => "tell application \"System Events\" to sleep",
        PowerAction::ShutDown => "tell application \"System Events\" to shut down",
    };
    ("osascript", vec!["-e".into(), script.into()])
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn linux_command(action: PowerAction) -> (&'static str, Vec<String>) {
    let verb = match action {
        PowerAction::Suspend => "suspend",
        PowerAction::ShutDown => "poweroff",
    };
    ("systemctl", vec![verb.into()])
}

#[cfg(windows)]
mod win {
    use super::{PowerAction, WinShellResult};
    use std::io::Error;
    use std::ptr::{null, null_mut};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_NOT_ALL_ASSIGNED, HANDLE,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SE_SHUTDOWN_NAME,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Power::SetSuspendState;
    use windows_sys::Win32::System::Shutdown::{
        ExitWindowsEx, EWX_POWEROFF, EWX_SHUTDOWN, SHTDN_REASON_FLAG_PLANNED,
        SHTDN_REASON_MAJOR_OTHER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// No force flag: a program with an unsaved document can still stop the shutdown.
    const SHUTDOWN_FLAGS: u32 = EWX_POWEROFF | EWX_SHUTDOWN;
    const SHUTDOWN_REASON: u32 = SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_FLAG_PLANNED;
    /// A refusal comes at once; a suspension returns only when the computer wakes up.
    const REPORT_WITHIN: Duration = Duration::from_millis(500);

    pub(super) fn start(action: PowerAction) -> WinShellResult<()> {
        enable_shutdown_privilege()?;
        match action {
            PowerAction::Suspend => suspend(),
            PowerAction::ShutDown => {
                // SAFETY: takes no pointers.
                if unsafe { ExitWindowsEx(SHUTDOWN_FLAGS, SHUTDOWN_REASON) } == 0 {
                    return Err(Error::last_os_error().into());
                }
                Ok(())
            }
        }
    }

    fn suspend() -> WinShellResult<()> {
        let (result, report) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("suspend".into())
            .spawn(move || {
                // SAFETY: takes no pointers. Sleep, not hibernation; wake events stay on.
                let outcome = if unsafe { SetSuspendState(0, 0, 0) } == 0 {
                    Err(Error::last_os_error())
                } else {
                    Ok(())
                };
                let _ = result.send(outcome);
            })?;
        match report.recv_timeout(REPORT_WITHIN) {
            Ok(Err(error)) => Err(error.into()),
            _ => Ok(()),
        }
    }

    /// Both ways need the privilege, which every user has but which is off until asked for.
    fn enable_shutdown_privilege() -> WinShellResult<()> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the pseudo handle of this process, and a place for the token handle.
        let opened = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            )
        };
        if opened == 0 {
            return Err(Error::last_os_error().into());
        }
        // SAFETY: the structure holds the one privilege its count names, and the token is open
        // until the end of the block.
        let result = unsafe {
            let mut privileges: TOKEN_PRIVILEGES = std::mem::zeroed();
            privileges.PrivilegeCount = 1;
            privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            // The call succeeds also when it could not enable the privilege; only the last
            // error tells.
            if LookupPrivilegeValueW(null(), SE_SHUTDOWN_NAME, &mut privileges.Privileges[0].Luid)
                == 0
                || AdjustTokenPrivileges(token, 0, &privileges, 0, null_mut(), null_mut()) == 0
                || GetLastError() == ERROR_NOT_ALL_ASSIGNED
            {
                Err(Error::last_os_error().into())
            } else {
                Ok(())
            }
        };
        // SAFETY: opened above.
        unsafe { CloseHandle(token) };
        result
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use windows_sys::Win32::System::Shutdown::{EWX_FORCE, EWX_FORCEIFHUNG, EWX_REBOOT};

        #[test]
        fn a_shutdown_does_not_force_programs_to_close() {
            assert_eq!(SHUTDOWN_FLAGS & (EWX_FORCE | EWX_FORCEIFHUNG | EWX_REBOOT), 0);
            assert_eq!(SHUTDOWN_FLAGS, EWX_POWEROFF | EWX_SHUTDOWN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_asks_system_events() {
        let (program, args) = mac_command(PowerAction::Suspend);
        assert_eq!(program, "osascript");
        assert_eq!(args, ["-e", "tell application \"System Events\" to sleep"]);
        let (_, args) = mac_command(PowerAction::ShutDown);
        assert_eq!(args, ["-e", "tell application \"System Events\" to shut down"]);
    }

    #[test]
    fn linux_asks_systemd() {
        assert_eq!(
            linux_command(PowerAction::Suspend),
            ("systemctl", vec!["suspend".to_string()])
        );
        assert_eq!(
            linux_command(PowerAction::ShutDown),
            ("systemctl", vec!["poweroff".to_string()])
        );
    }
}
