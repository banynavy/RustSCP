//! Commands of the user, typed or custom ones, on the server and on this computer. The window is
//! always told that they have ended.

use super::*;
use crate::console::CommandOutputLog;
use crate::messages::{CommandEnd, CommandPlace};
use rscp_core::join_remote_path;
use rscp_core::local::{run_detached_command, run_local_command};
use std::sync::{MutexGuard, PoisonError};

/// How late the window may show what a command prints.
const REPAINT_PAUSE: Duration = Duration::from_millis(100);

#[derive(Clone, Default)]
struct Control {
    /// Stops also the command that is running.
    stop: CancellationToken,
    /// No other command is begun.
    last: CancellationToken,
    /// A local command whose results nobody wants goes on when RustSCP ends.
    is_independent: bool,
}

/// Those that are running.
#[derive(Clone, Default)]
pub(super) struct CommandRuns {
    controls: Arc<StdMutex<HashMap<Uuid, Control>>>,
    /// Local commands that end together with RustSCP.
    local: TaskTracker,
}

impl CommandRuns {
    fn controls(&self) -> MutexGuard<'_, HashMap<Uuid, Control>> {
        self.controls.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn stop(&self, id: Uuid, after_current: bool) {
        // Requests are carried out at once, so this one may come before the commands have begun.
        // Then they find these tokens.
        let control = self.controls().entry(id).or_default().clone();
        if after_current {
            control.last.cancel();
        } else {
            control.stop.cancel();
        }
    }

    /// From now on they can be stopped, with this token.
    fn begin(&self, id: Uuid, stop: CancellationToken, is_independent: bool) -> Control {
        let mut controls = self.controls();
        let asked = controls.remove(&id).unwrap_or_default();
        if asked.stop.is_cancelled() {
            stop.cancel();
        }
        let control = Control {
            stop,
            last: asked.last,
            is_independent,
        };
        controls.insert(id, control.clone());
        control
    }

    /// Stops the local commands before the program ends. Those of a session end with that.
    pub(super) async fn shut_down(&self) {
        for control in self.controls().values() {
            control.last.cancel();
            if !control.is_independent {
                control.stop.cancel();
            }
        }
        self.local.close();
        let _ = tokio::time::timeout(STOP_LIMIT, self.local.wait()).await;
    }
}

/// Commands of one user action. However they end, also by a panic, the window gets to know it.
struct Running<'a> {
    id: Uuid,
    runs: CommandRuns,
    /// The one that is running.
    index: Option<usize>,
    ev_tx: &'a mpsc::UnboundedSender<AppEvent>,
    ctx: &'a egui::Context,
}

impl Running<'_> {
    fn tell(&self, event: AppEvent) {
        let _ = self.ev_tx.send(event);
        self.ctx.request_repaint();
    }

    fn begin(&mut self, index: usize) -> CommandOutputLog {
        let output = CommandOutputLog::default();
        self.index = Some(index);
        self.tell(AppEvent::CommandBegun {
            id: self.id,
            index,
            output: output.clone(),
        });
        output
    }

    fn end(&mut self, end: CommandEnd) {
        if let Some(index) = self.index.take() {
            let id = self.id;
            self.tell(AppEvent::CommandEnded { id, index, end });
        }
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.runs.controls().remove(&self.id);
        self.end(CommandEnd::Aborted);
        self.tell(AppEvent::CommandsOver { id: self.id });
    }
}

/// Where the commands are run, with what keeps them from being forgotten.
enum Place {
    Remote { job: SessionJob, dir: String },
    Local { dir: PathBuf, _running: Option<TaskTrackerToken> },
}

pub(super) struct Request {
    pub id: Uuid,
    pub tab_id: Uuid,
    pub place: CommandPlace,
    pub commands: Vec<String>,
    pub shows_results: bool,
}

pub(super) async fn run(
    sessions: &SessionMap,
    request: Request,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) {
    let Request {
        id,
        tab_id,
        place,
        commands,
        shows_results,
    } = request;
    let runs = sessions.lock().await.command_runs.clone();
    let mut running = Running {
        id,
        runs: runs.clone(),
        index: None,
        ev_tx,
        ctx,
    };
    let (place, control) = match place {
        CommandPlace::Remote { server, dir } => {
            let job = job_or_refuse(sessions, tab_id, server.as_ref(), ev_tx, ctx).await;
            let Some(job) = job else {
                return;
            };
            let control = runs.begin(id, job.cancel.clone(), false);
            (Place::Remote { job, dir }, control)
        }
        CommandPlace::Local { dir } => {
            let _running = shows_results.then(|| runs.local.token());
            let control = runs.begin(id, CancellationToken::new(), !shows_results);
            (Place::Local { dir, _running }, control)
        }
    };
    for (index, command) in commands.iter().enumerate() {
        if control.stop.is_cancelled() || control.last.is_cancelled() {
            break;
        }
        let output = running.begin(index);
        let result = match &place {
            Place::Remote { job, dir } => {
                let work = run_remote(sessions, tab_id, job, dir, command, &output, ev_tx, ctx);
                Box::pin(work).await
            }
            Place::Local { dir, .. } => {
                let kept = shows_results.then_some(&output);
                Box::pin(run_local(dir, command, &control.stop, kept, ctx)).await
            }
        };
        // The others would fail in the same way.
        let is_useless =
            matches!(result, Err(CoreError::ConnectionLost(_) | CoreError::UnsupportedCapability(_)));
        let end = match result {
            Ok(exit_code) => CommandEnd::Exited(exit_code),
            // Closing the session can look like a lost connection.
            Err(_) if control.stop.is_cancelled() => CommandEnd::Stopped,
            Err(CoreError::ConnectionLost(e)) => CommandEnd::ConnectionLost(e),
            Err(e) => CommandEnd::Failed(e.to_string()),
        };
        note_in_log_file(command, &end, (!shows_results).then_some(&output));
        if matches!(place, Place::Remote { .. }) {
            let success = end == CommandEnd::Exited(Some(0));
            xml_log_action("call", command, None, success, None);
        } else {
            let _ = ev_tx.send(AppEvent::TransferCompleted {
                tab_id,
                refresh_local: true,
                refresh_remote: false,
            });
        }
        running.end(end);
        if is_useless {
            break;
        }
    }
}

/// The output only if it is not shown.
fn note_in_log_file(command: &str, end: &CommandEnd, output: Option<&CommandOutputLog>) {
    const LONGEST: usize = 2000;
    let (level, how) = match end {
        CommandEnd::Exited(Some(0)) => (LogLevel::Info, "finished".to_string()),
        CommandEnd::Exited(Some(code)) => (LogLevel::Warn, format!("exit code {code}")),
        CommandEnd::Exited(None) => (LogLevel::Warn, "ended without an exit code".into()),
        CommandEnd::Stopped => (LogLevel::Warn, "stopped".into()),
        CommandEnd::ConnectionLost(e) => (LogLevel::Error, format!("connection lost: {e}")),
        CommandEnd::Failed(e) => (LogLevel::Error, format!("not run: {e}")),
        CommandEnd::Aborted => (LogLevel::Error, "aborted".into()),
    };
    let printed = output.map(|output| output.tail(LONGEST)).unwrap_or_default();
    let line = format!("Command {command}: {how}\n{printed}");
    write_file_log_line(level, line.trim_end());
}

/// Does the work, and keeps what it sends as output.
async fn keep_output<T>(
    work: impl FnOnce(mpsc::Sender<rscp_core::CommandChunk>) -> T,
    output: &CommandOutputLog,
    ctx: &egui::Context,
) -> CoreResult<Option<i32>>
where
    T: Future<Output = CoreResult<rscp_core::CommandOutput>>,
{
    let (chunks, mut printed) = mpsc::channel(16);
    let keep = async {
        while let Some(chunk) = printed.recv().await {
            output.push(chunk);
            ctx.request_repaint_after(REPAINT_PAUSE);
        }
    };
    let (result, ()) = tokio::join!(work(chunks), keep);
    result.map(|ended| ended.exit_code)
}

/// Without an `output` the command goes on when RustSCP ends. Pipes for what it prints would break
/// then, which kills many programs.
async fn run_local(
    dir: &Path,
    command: &str,
    stop: &CancellationToken,
    output: Option<&CommandOutputLog>,
    ctx: &egui::Context,
) -> CoreResult<Option<i32>> {
    let mut shell = rscp_win_shell::local_shell_command(command);
    shell.current_dir(dir);
    let Some(output) = output else {
        return run_detached_command(shell, stop.clone()).await;
    };
    keep_output(|chunks| run_local_command(shell, stop.clone(), chunks), output, ctx).await
}

#[allow(clippy::too_many_arguments)]
async fn run_remote(
    sessions: &SessionMap,
    tab_id: Uuid,
    job: &SessionJob,
    dir: &str,
    command: &str,
    output: &CommandOutputLog,
    ev_tx: &mpsc::UnboundedSender<AppEvent>,
    ctx: &egui::Context,
) -> CoreResult<Option<i32>> {
    if let Some(target) = target_of_cd(command) {
        // In a shell of its own it would have no effect.
        let goes = async {
            let entered = job.fs.cd(&join_remote_path(dir, target)).await;
            if entered.is_ok() {
                refresh_if_still_open(sessions, &job.fs, tab_id, ev_tx).await;
            }
            entered
        };
        let (text, exit_code) = match job.run(goes).await {
            Ok(entered) => (format!("Changed directory to {entered}\n"), 0),
            Err(e @ (CoreError::Cancelled | CoreError::ConnectionLost(_))) => return Err(e),
            Err(e) => (format!("cd: {e}\n"), 1),
        };
        output.push(if exit_code == 0 {
            rscp_core::CommandChunk::Stdout(text)
        } else {
            rscp_core::CommandChunk::Stderr(text)
        });
        return Ok(Some(exit_code));
    }
    // The session goes wherever the panel goes, also while the commands are running.
    let work = |chunks| job.fs.exec_streaming_in(dir, command, job.cancel.clone(), chunks);
    keep_output(work, output, ctx).await
}

/// Directory of a command that does nothing but going there.
fn target_of_cd(command: &str) -> Option<&str> {
    let trimmed = command.trim();
    let is_simple_cd = (trimmed == "cd" || trimmed.starts_with("cd "))
        && !trimmed.contains([';', '&', '|', '\n', '`', '$']);
    is_simple_cd.then(|| {
        let target = trimmed.strip_prefix("cd").unwrap_or("").trim();
        match target.trim_matches('"').trim_matches('\'') {
            "" | "~" => "/",
            target => target,
        }
    })
}
