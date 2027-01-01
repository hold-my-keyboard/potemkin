use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use potemkin_vfs::{ProcessContextInfo, VfsPath, VirtualFdInfo, VirtualProcessInfo};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

use crate::proc::FdTable;
use crate::wasm::RuntimeTelemetryProvider;
use crate::{ExecLimits, RuntimeError, RuntimeEvent, RuntimeEventSink};

/// Snapshot of a tracked virtual process inside [`VirtualProcessTable`].
#[derive(Clone, Debug)]
pub struct VirtualProcessRecord {
    pub info: VirtualProcessInfo,
    pub umask: u32,
    pub open_fds: Vec<VirtualFdInfo>,
    pub subshell_depth: usize,
    pub started_at: Instant,
}

/// Lifecycle state of a background shell job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BgJobState {
    Running,
    Done(i32),
}

/// Snapshot metadata for a background job (`&`).
#[derive(Clone, Debug)]
pub struct BgJobInfo {
    pub job_id: usize,
    pub pid: u32,
    pub cmdline: String,
    pub state: BgJobState,
}

struct BgJobEntry {
    job_id: usize,
    pid: u32,
    cmdline: String,
    state: BgJobState,
    handle: Option<Arc<AsyncMutex<Option<JoinHandle<i32>>>>>,
}

/// Virtual process table tracking active virtual PIDs, hierarchy, limits, telemetry, and jobs.
pub struct VirtualProcessTable {
    next_pid: AtomicU32,
    next_job_id: AtomicUsize,
    processes: RwLock<BTreeMap<u32, VirtualProcessRecord>>,
    bg_jobs: RwLock<BTreeMap<u32, BgJobEntry>>,
    telemetry: Option<Arc<RuntimeTelemetryProvider>>,
    events: Option<Arc<dyn RuntimeEventSink>>,
}

impl Default for VirtualProcessTable {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl std::fmt::Debug for VirtualProcessTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualProcessTable")
            .field("active_count", &self.active_count())
            .finish_non_exhaustive()
    }
}

impl VirtualProcessTable {
    /// Create a new virtual process table optionally wired to telemetry and event sinks.
    pub fn new(
        telemetry: Option<Arc<RuntimeTelemetryProvider>>,
        events: Option<Arc<dyn RuntimeEventSink>>,
    ) -> Self {
        Self {
            next_pid: AtomicU32::new(1),
            next_job_id: AtomicUsize::new(1),
            processes: RwLock::new(BTreeMap::new()),
            bg_jobs: RwLock::new(BTreeMap::new()),
            telemetry,
            events,
        }
    }

    /// Return the attached telemetry provider if configured.
    pub fn telemetry(&self) -> Option<&Arc<RuntimeTelemetryProvider>> {
        self.telemetry.as_ref()
    }

    /// Return the current number of active virtual processes.
    pub fn active_count(&self) -> usize {
        self.processes.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Allocate and register a new virtual process, enforcing `limits.max_processes` and
    /// `limits.max_subshell_depth`.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_process(
        &self,
        ppid: u32,
        uid: u32,
        gid: u32,
        umask: u32,
        cwd: VfsPath,
        program: &str,
        argv: &[String],
        fd_table: &FdTable,
        subshell_depth: usize,
        limits: &ExecLimits,
    ) -> Result<u32, RuntimeError> {
        if let Some(max_depth) = limits.max_subshell_depth
            && subshell_depth > max_depth
        {
            return Err(RuntimeError::ProcessLimit);
        }

        let open_fds = fd_table.to_virtual_fd_infos();
        let cmdline = if argv.is_empty() {
            program.to_owned()
        } else {
            argv.join(" ")
        };

        let pid = {
            let mut guard = self
                .processes
                .write()
                .map_err(|_| RuntimeError::Io(std::io::Error::other("process table poisoned")))?;
            if let Some(max_procs) = limits.max_processes
                && guard.len() >= max_procs.max(1)
            {
                return Err(RuntimeError::ProcessLimit);
            }
            let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
            let info = VirtualProcessInfo {
                pid,
                ppid,
                uid,
                gid,
                state: 'R',
                cmdline: cmdline.clone(),
                cwd: cwd.clone(),
            };
            guard.insert(
                pid,
                VirtualProcessRecord {
                    info: info.clone(),
                    umask,
                    open_fds: open_fds.clone(),
                    subshell_depth,
                    started_at: Instant::now(),
                },
            );
            if let Some(telemetry) = &self.telemetry {
                telemetry.register_process(info);
                telemetry.set_open_fds(pid, open_fds);
            }
            pid
        };

        if let Some(events) = &self.events {
            let emitted_argv = if argv.is_empty() {
                vec![program.to_owned()]
            } else {
                argv.to_vec()
            };
            events.emit(RuntimeEvent::ProcessStarted {
                pid,
                program: program.to_owned(),
                argv: emitted_argv,
            });
        }

        Ok(pid)
    }

    /// Ensure an externally-chosen PID (such as a root `ProcessContext::pid`) is tracked, or
    /// allocate one if zero/colliding.
    #[allow(clippy::too_many_arguments)]
    pub fn ensure_registered(
        &self,
        preferred_pid: u32,
        ppid: u32,
        uid: u32,
        gid: u32,
        umask: u32,
        cwd: VfsPath,
        program: &str,
        argv: &[String],
        fd_table: &FdTable,
        limits: &ExecLimits,
    ) -> Result<u32, RuntimeError> {
        let open_fds = fd_table.to_virtual_fd_infos();
        let cmdline = if argv.is_empty() {
            program.to_owned()
        } else {
            argv.join(" ")
        };

        let pid = {
            let mut guard = self
                .processes
                .write()
                .map_err(|_| RuntimeError::Io(std::io::Error::other("process table poisoned")))?;
            if preferred_pid != 0 && !guard.contains_key(&preferred_pid) {
                if let Some(max_procs) = limits.max_processes
                    && guard.len() >= max_procs.max(1)
                {
                    return Err(RuntimeError::ProcessLimit);
                }
                let _ = self
                    .next_pid
                    .fetch_max(preferred_pid.saturating_add(1), Ordering::Relaxed);
                let info = VirtualProcessInfo {
                    pid: preferred_pid,
                    ppid,
                    uid,
                    gid,
                    state: 'R',
                    cmdline,
                    cwd,
                };
                guard.insert(
                    preferred_pid,
                    VirtualProcessRecord {
                        info: info.clone(),
                        umask,
                        open_fds: open_fds.clone(),
                        subshell_depth: 0,
                        started_at: Instant::now(),
                    },
                );
                if let Some(telemetry) = &self.telemetry {
                    telemetry.register_process(info);
                    telemetry.set_open_fds(preferred_pid, open_fds);
                }
                preferred_pid
            } else {
                drop(guard);
                return self.spawn_process(
                    ppid, uid, gid, umask, cwd, program, argv, fd_table, 0, limits,
                );
            }
        };

        if let Some(events) = &self.events {
            let emitted_argv = if argv.is_empty() {
                vec![program.to_owned()]
            } else {
                argv.to_vec()
            };
            events.emit(RuntimeEvent::ProcessStarted {
                pid,
                program: program.to_owned(),
                argv: emitted_argv,
            });
        }

        Ok(pid)
    }

    /// Update live process metadata (cwd/uid/gid/umask/fds) for an active PID.
    pub fn update_process(
        &self,
        pid: u32,
        uid: u32,
        gid: u32,
        umask: u32,
        cwd: &VfsPath,
        fd_table: &FdTable,
    ) {
        let open_fds = fd_table.to_virtual_fd_infos();
        if let Ok(mut guard) = self.processes.write()
            && let Some(rec) = guard.get_mut(&pid)
        {
            rec.info.uid = uid;
            rec.info.gid = gid;
            rec.info.cwd = cwd.clone();
            rec.umask = umask;
            rec.open_fds = open_fds.clone();
            if let Some(telemetry) = &self.telemetry {
                telemetry.register_process(rec.info.clone());
                telemetry.set_open_fds(pid, open_fds);
            }
        }
    }

    /// Unregister a completed virtual process and emit `ProcessExited`.
    pub fn finish_process(&self, pid: u32, exit_code: i32) {
        if let Ok(mut guard) = self.processes.write() {
            guard.remove(&pid);
        }
        if let Some(telemetry) = &self.telemetry {
            telemetry.unregister_process(pid);
        }
        if let Some(events) = &self.events {
            events.emit(RuntimeEvent::ProcessExited {
                pid,
                code: exit_code,
            });
        }
    }

    /// Snapshot all active virtual processes.
    pub fn snapshot_processes(&self) -> Vec<VirtualProcessInfo> {
        self.processes
            .read()
            .map(|g| g.values().map(|r| r.info.clone()).collect())
            .unwrap_or_default()
    }

    /// Snapshot full records for all active virtual processes.
    pub fn snapshot_records(&self) -> Vec<VirtualProcessRecord> {
        self.processes
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Build a [`ProcessContextInfo`] for VFS operations.
    pub fn context_info(
        pid: u32,
        uid: u32,
        gid: u32,
        umask: u32,
        cwd: &VfsPath,
        fd_table: &FdTable,
    ) -> ProcessContextInfo {
        ProcessContextInfo {
            pid,
            uid,
            gid,
            umask,
            cwd: cwd.clone(),
            open_fds: fd_table.to_virtual_fd_infos(),
        }
    }

    /// Register a background job handle so `wait` and `jobs` can inspect and await it.
    pub fn register_bg_job(&self, pid: u32, cmdline: String, handle: JoinHandle<i32>) -> usize {
        let job_id = self.next_job_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.bg_jobs.write() {
            if guard.len() >= 256 {
                guard.retain(|_, entry| {
                    matches!(entry.state, BgJobState::Running)
                        && entry
                            .handle
                            .as_ref()
                            .and_then(|h| h.try_lock().ok())
                            .and_then(|g| g.as_ref().map(|jh| !jh.is_finished()))
                            .unwrap_or(false)
                });
            }
            guard.insert(
                pid,
                BgJobEntry {
                    job_id,
                    pid,
                    cmdline,
                    state: BgJobState::Running,
                    handle: Some(Arc::new(AsyncMutex::new(Some(handle)))),
                },
            );
        }
        job_id
    }

    /// Abort all tracked background jobs and clear the job table.
    pub fn abort_all_bg_jobs(&self) {
        let entries: Vec<BgJobEntry> = if let Ok(mut guard) = self.bg_jobs.write() {
            std::mem::take(&mut *guard).into_values().collect()
        } else {
            return;
        };
        for entry in entries {
            if let Some(h_arc) = entry.handle
                && let Ok(mut h_guard) = h_arc.try_lock()
                && let Some(jh) = h_guard.take()
            {
                jh.abort();
            }
        }
    }

    /// Return snapshots of currently known background jobs.
    pub fn list_bg_jobs(&self) -> Vec<BgJobInfo> {
        let Ok(mut guard) = self.bg_jobs.write() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(guard.len());
        for entry in guard.values_mut() {
            if let Some(h_arc) = &entry.handle
                && let Ok(h_guard) = h_arc.try_lock()
                && let Some(h) = h_guard.as_ref()
                && h.is_finished()
            {
                // Keep state Running until awaited via wait_job so wait returns real exit code.
            }
            out.push(BgJobInfo {
                job_id: entry.job_id,
                pid: entry.pid,
                cmdline: entry.cmdline.clone(),
                state: entry.state,
            });
        }
        out.sort_by_key(|j| j.job_id);
        out
    }

    /// Wait for a specific background job PID (or all jobs if `pid` is `None`), reaping done entries.
    pub async fn wait_bg(&self, target_pid: Option<u32>) -> i32 {
        match target_pid {
            Some(pid) => {
                let removed = self.bg_jobs.write().ok().and_then(|mut g| g.remove(&pid));
                let Some(entry) = removed else {
                    return 127;
                };
                if let Some(handle_arc) = entry.handle {
                    let mut h_guard = handle_arc.lock().await;
                    if let Some(jh) = h_guard.take() {
                        return jh.await.unwrap_or(1);
                    }
                }
                match entry.state {
                    BgJobState::Done(c) => c,
                    BgJobState::Running => 0,
                }
            }
            None => {
                let entries: Vec<BgJobEntry> = self
                    .bg_jobs
                    .write()
                    .map(|mut g| std::mem::take(&mut *g).into_values().collect())
                    .unwrap_or_default();
                let mut entries = entries;
                entries.sort_by_key(|e| e.job_id);
                let mut last_code = 0;
                for entry in entries {
                    if let Some(handle_arc) = entry.handle {
                        let mut h_guard = handle_arc.lock().await;
                        if let Some(jh) = h_guard.take() {
                            last_code = jh.await.unwrap_or(1);
                            continue;
                        }
                    }
                    last_code = match entry.state {
                        BgJobState::Done(c) => c,
                        BgJobState::Running => 0,
                    };
                }
                last_code
            }
        }
    }
}

/// RAII guard unregistering a virtual process when dropped if not already finished explicitly.
pub struct VirtualProcessGuard {
    table: Arc<VirtualProcessTable>,
    pid: u32,
    finished: bool,
}

impl VirtualProcessGuard {
    pub fn new(table: Arc<VirtualProcessTable>, pid: u32) -> Self {
        Self {
            table,
            pid,
            finished: false,
        }
    }

    pub fn finish(mut self, exit_code: i32) {
        self.finished = true;
        self.table.finish_process(self.pid, exit_code);
    }
}

impl Drop for VirtualProcessGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.table.finish_process(self.pid, 1);
        }
    }
}
