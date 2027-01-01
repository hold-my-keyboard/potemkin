//! POSIX/Bash shell evaluator backed strictly by `potemkin-vfs` and virtual processes (`P2.3`–`P2.4`).

pub(crate) mod arith;
pub(crate) mod builtins;
pub(crate) mod eval;
pub(crate) mod expand;
pub(crate) mod glob;
pub(crate) mod state;
pub(crate) mod test_eval;

pub use state::resolve_vfs_path;

use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;

use crate::proc::{
    CancellationToken, FdTable, PipeReader, VirtualFd, VirtualProcessGuard, VirtualProcessTable,
    bounded_pipe,
};
use crate::registry::CommandRegistry;
use crate::shell::eval::{eval_script_in_state, run_exit_trap};
use crate::shell::state::ShellState;
use crate::wasm::{OutputChannel, OutputDeltaCallback, RuntimeTelemetryProvider};
use crate::{ExecOutput, ExitStatus, ProcessContext, RuntimeError};

/// Potemkin-native async POSIX/Bash shell engine using `brush-parser 0.5.0` ASTs over
/// `potemkin-vfs`, `FdTable`, `VirtualProcessTable`, and [`CommandRegistry`].
#[derive(Clone, Default)]
pub struct ShellEngine {
    registry: Arc<CommandRegistry>,
    telemetry: Option<Arc<RuntimeTelemetryProvider>>,
}

impl std::fmt::Debug for ShellEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellEngine").finish_non_exhaustive()
    }
}

impl ShellEngine {
    /// Construct a standalone [`ShellEngine`] with an empty [`CommandRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a [`ShellEngine`] wired to a unified [`CommandRegistry`].
    pub fn with_registry(registry: Arc<CommandRegistry>) -> Self {
        Self {
            registry,
            telemetry: None,
        }
    }

    /// Attach a live [`RuntimeTelemetryProvider`] updated as virtual processes run.
    pub fn with_telemetry(mut self, telemetry: Arc<RuntimeTelemetryProvider>) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    /// Borrow the underlying [`CommandRegistry`].
    pub fn registry(&self) -> &Arc<CommandRegistry> {
        &self.registry
    }

    /// Execute a POSIX/Bash script inside `ctx`, enforcing `wall_timeout`, `max_output_bytes`,
    /// `max_processes`, `max_subshell_depth`, and cooperative cancellation.
    pub async fn eval(
        &self,
        ctx: &ProcessContext,
        script: &str,
    ) -> Result<ExecOutput, RuntimeError> {
        self.eval_with_io(ctx, script, Vec::new(), None).await
    }

    /// Execute a POSIX/Bash script with optional initial `stdin` bytes and live streaming callback.
    pub async fn eval_with_io(
        &self,
        ctx: &ProcessContext,
        script: &str,
        stdin_bytes: Vec<u8>,
        delta_cb: Option<OutputDeltaCallback>,
    ) -> Result<ExecOutput, RuntimeError> {
        if ctx.cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        let started_at = Instant::now();
        let proc_table = Arc::new(VirtualProcessTable::new(
            self.telemetry.clone(),
            ctx.events.clone(),
        ));

        let mut session_fds = ctx.fd_table.clone();

        // Wire session stdin if it is still the placeholder `VirtualFd::Stdin`.
        let stdin_feeder = if matches!(session_fds.get(0), Some(VirtualFd::Stdin)) {
            let (tx, rx) = bounded_pipe(32);
            session_fds.set(0, VirtualFd::PipeReader(rx));
            if !stdin_bytes.is_empty() {
                Some(tokio::spawn(async move {
                    for chunk in stdin_bytes.chunks(16 * 1024) {
                        if tx.write(chunk).await.is_err() {
                            break;
                        }
                    }
                }))
            } else {
                drop(tx);
                None
            }
        } else {
            None
        };

        // Wire bounded capture drains for stdout/stderr when pointing at default `Stdout`/`Stderr`.
        let capture = SharedOutputCapture::new(ctx.limits.max_output_bytes, delta_cb);
        let drain_stop = Arc::new(Notify::new());

        let stdout_drain = if matches!(session_fds.get(1), Some(VirtualFd::Stdout) | None) {
            let (tx, rx) = bounded_pipe(64);
            session_fds.set(1, VirtualFd::PipeWriter(tx));
            Some(spawn_capture_drain(
                rx,
                capture.clone(),
                OutputChannel::Stdout,
                Arc::clone(&drain_stop),
            ))
        } else {
            None
        };

        let stderr_drain = if matches!(session_fds.get(2), Some(VirtualFd::Stderr) | None) {
            let (tx, rx) = bounded_pipe(64);
            session_fds.set(2, VirtualFd::PipeWriter(tx));
            Some(spawn_capture_drain(
                rx,
                capture.clone(),
                OutputChannel::Stderr,
                Arc::clone(&drain_stop),
            ))
        } else {
            None
        };

        let root_pid = proc_table.ensure_registered(
            ctx.pid,
            ctx.ppid,
            ctx.uid,
            ctx.gid,
            ctx.umask,
            ctx.cwd.clone(),
            if ctx.argv0.is_empty() {
                "/bin/bash"
            } else {
                &ctx.argv0
            },
            &ctx.args,
            &session_fds,
            &ctx.limits,
        )?;
        let root_guard = VirtualProcessGuard::new(Arc::clone(&proc_table), root_pid);

        let mut shell_ctx = ctx.clone();
        shell_ctx.fd_table = session_fds;

        let mut state = ShellState::from_context(
            &shell_ctx,
            Arc::clone(&proc_table),
            Arc::clone(&self.registry),
            root_pid,
        );
        drop(shell_ctx);

        let cancel = ctx.cancel.clone();
        let deadline = ctx
            .limits
            .wall_timeout
            .and_then(|d| tokio::time::Instant::now().checked_add(d));
        let script_owned = script.to_owned();

        let registry_for_task = Arc::clone(&self.registry);
        let (done_tx, done_rx) = oneshot::channel();
        let eval_handle = tokio::spawn(crate::python_bridge::with_active_registry(
            registry_for_task,
            async move {
                let mut res = eval_script_in_state(&mut state, &script_owned).await;
                if res.is_ok() {
                    let _ = run_exit_trap(&mut state).await;
                    if let Ok(code) = &mut res {
                        *code = state.last_status;
                    }
                }
                drop(state);
                let _ = done_tx.send(res);
            },
        ));

        let eval_res = tokio::select! {
            _ = cancel.cancelled() => {
                eval_handle.abort();
                Err(RuntimeError::Cancelled)
            }
            _ = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                cancel.cancel();
                eval_handle.abort();
                Err(RuntimeError::Timeout)
            }
            rx_res = done_rx => {
                match rx_res {
                    Ok(r) => r,
                    Err(_) => Err(RuntimeError::Cancelled),
                }
            }
        };

        if let Some(feeder) = stdin_feeder {
            feeder.abort();
        }
        finish_capture_drains(
            stdout_drain,
            stderr_drain,
            &drain_stop,
            deadline,
            &cancel,
            eval_res.is_ok(),
        )
        .await;
        proc_table.abort_all_bg_jobs();

        let final_code = match &eval_res {
            Ok(code) => *code,
            Err(_) => 1,
        };
        root_guard.finish(final_code);

        let code = eval_res?;
        let (stdout, stderr, truncated) = capture.finish();
        Ok(ExecOutput {
            status: ExitStatus(code),
            stdout,
            stderr,
            truncated,
            duration: started_at.elapsed(),
        })
    }
}

#[derive(Clone)]
struct SharedOutputCapture {
    inner: Arc<Mutex<CaptureInner>>,
    delta_cb: Option<OutputDeltaCallback>,
}

struct CaptureInner {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    max_bytes: Option<usize>,
    truncated: bool,
}

impl SharedOutputCapture {
    fn new(max_bytes: Option<usize>, delta_cb: Option<OutputDeltaCallback>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CaptureInner {
                stdout: Vec::new(),
                stderr: Vec::new(),
                max_bytes,
                truncated: false,
            })),
            delta_cb,
        }
    }

    fn push(&self, channel: OutputChannel, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut slice_copy = None;
        if let Ok(mut guard) = self.inner.lock() {
            let take = match guard.max_bytes {
                Some(cap) => {
                    let total = guard.stdout.len().saturating_add(guard.stderr.len());
                    let rem = cap.saturating_sub(total);
                    if rem == 0 {
                        guard.truncated = true;
                        0
                    } else {
                        let t = data.len().min(rem);
                        if t < data.len() {
                            guard.truncated = true;
                        }
                        t
                    }
                }
                None => data.len(),
            };
            if take > 0 {
                let slice = &data[..take];
                match channel {
                    OutputChannel::Stdout => guard.stdout.extend_from_slice(slice),
                    OutputChannel::Stderr => guard.stderr.extend_from_slice(slice),
                }
                if self.delta_cb.is_some() {
                    slice_copy = Some(slice.to_vec());
                }
            }
        }
        if let (Some(cb), Some(bytes)) = (&self.delta_cb, slice_copy) {
            cb(channel, &bytes);
        }
    }

    fn finish(&self) -> (Vec<u8>, Vec<u8>, bool) {
        self.inner
            .lock()
            .map(|g| (g.stdout.clone(), g.stderr.clone(), g.truncated))
            .unwrap_or_default()
    }
}

/// Persistent shell session preserving working directory, shell variables, functions, aliases,
/// and traps across sequential `eval` calls.
pub struct ShellSession {
    state: ShellState,
    telemetry: Option<Arc<RuntimeTelemetryProvider>>,
}

impl ShellSession {
    /// Create a new interactive/persistent [`ShellSession`] from `ctx`.
    pub fn new(
        ctx: &ProcessContext,
        registry: Arc<CommandRegistry>,
        telemetry: Option<Arc<RuntimeTelemetryProvider>>,
    ) -> Result<Self, RuntimeError> {
        let proc_table = Arc::new(VirtualProcessTable::new(
            telemetry.clone(),
            ctx.events.clone(),
        ));
        let root_pid = proc_table.ensure_registered(
            ctx.pid,
            ctx.ppid,
            ctx.uid,
            ctx.gid,
            ctx.umask,
            ctx.cwd.clone(),
            if ctx.argv0.is_empty() {
                "/bin/bash"
            } else {
                &ctx.argv0
            },
            &ctx.args,
            &ctx.fd_table,
            &ctx.limits,
        )?;
        let state = ShellState::from_context(ctx, proc_table, registry, root_pid);
        Ok(Self { state, telemetry })
    }

    /// Borrow current shell state.
    pub fn state(&self) -> &ShellState {
        &self.state
    }

    /// Evaluate a script within this persistent session, capturing stdout/stderr per call.
    pub async fn eval(&mut self, script: &str) -> Result<ExecOutput, RuntimeError> {
        let started_at = Instant::now();
        let _ = &self.telemetry;

        let capture = SharedOutputCapture::new(self.state.limits.max_output_bytes, None);
        let prev_fds = self.state.fd_table.clone();
        let drain_stop = Arc::new(Notify::new());

        let (out_tx, out_rx) = bounded_pipe(64);
        let (err_tx, err_rx) = bounded_pipe(64);
        let mut run_fds = FdTable::new();
        run_fds.set(0, VirtualFd::DevNull);
        run_fds.set(1, VirtualFd::PipeWriter(out_tx));
        run_fds.set(2, VirtualFd::PipeWriter(err_tx));
        self.state.fd_table = run_fds;

        let out_drain = spawn_capture_drain(
            out_rx,
            capture.clone(),
            OutputChannel::Stdout,
            Arc::clone(&drain_stop),
        );
        let err_drain = spawn_capture_drain(
            err_rx,
            capture.clone(),
            OutputChannel::Stderr,
            Arc::clone(&drain_stop),
        );

        let deadline = self
            .state
            .limits
            .wall_timeout
            .and_then(|d| tokio::time::Instant::now().checked_add(d));
        let cancel = self.state.cancel.clone();
        let session_reg = Arc::clone(&self.state.registry);

        let res = tokio::select! {
            _ = cancel.cancelled() => Err(RuntimeError::Cancelled),
            _ = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                cancel.cancel();
                Err(RuntimeError::Timeout)
            }
            r = crate::python_bridge::with_active_registry(
                session_reg,
                eval_script_in_state(&mut self.state, script),
            ) => r,
        };

        self.state.fd_table = prev_fds;
        if res.is_err() {
            self.state.proc_table.abort_all_bg_jobs();
        }
        finish_capture_drains(
            Some(out_drain),
            Some(err_drain),
            &drain_stop,
            deadline,
            &cancel,
            res.is_ok(),
        )
        .await;

        let code = res?;
        let (stdout, stderr, truncated) = capture.finish();
        Ok(ExecOutput {
            status: ExitStatus(code),
            stdout,
            stderr,
            truncated,
            duration: started_at.elapsed(),
        })
    }
}

impl Drop for ShellSession {
    fn drop(&mut self) {
        self.state.proc_table.abort_all_bg_jobs();
        self.state
            .proc_table
            .finish_process(self.state.root_pid, self.state.last_status);
    }
}

fn spawn_capture_drain(
    rx: PipeReader,
    cap: SharedOutputCapture,
    channel: OutputChannel,
    stop_notify: Arc<Notify>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                maybe_chunk = rx.read() => {
                    match maybe_chunk {
                        Some(chunk) => cap.push(channel, &chunk),
                        None => break,
                    }
                }
                _ = stop_notify.notified() => {
                    while let Some(chunk) = rx.try_read() {
                        cap.push(channel, &chunk);
                    }
                    break;
                }
            }
        }
    })
}

async fn finish_capture_drains(
    stdout_drain: Option<JoinHandle<()>>,
    stderr_drain: Option<JoinHandle<()>>,
    stop_notify: &Notify,
    deadline: Option<tokio::time::Instant>,
    cancel: &CancellationToken,
    foreground_ok: bool,
) {
    if !foreground_ok {
        if let Some(d) = stdout_drain {
            d.abort();
        }
        if let Some(d) = stderr_drain {
            d.abort();
        }
        return;
    }

    // Yield once so writers already queued on the pipe are observed before stopping drains
    // that still have detached background/coproc PipeWriter clones open.
    tokio::task::yield_now().await;
    stop_notify.notify_waiters();

    for drain in [stdout_drain, stderr_drain].into_iter().flatten() {
        let mut handle = drain;
        tokio::select! {
            _ = &mut handle => {}
            _ = cancel.cancelled() => {
                handle.abort();
            }
            _ = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                handle.abort();
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
