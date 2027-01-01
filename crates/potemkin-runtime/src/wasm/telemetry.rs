//! Live runtime telemetry provider wired into `potemkin_vfs::SystemTelemetryProvider`.

use std::collections::BTreeMap;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use potemkin_vfs::{SystemTelemetryProvider, VirtualFdInfo, VirtualProcessInfo};

use crate::ExecLimits;

/// Live telemetry provider reflecting configured [`ExecLimits`], active Wasm linear memory,
/// virtual processes, and open virtual file descriptors.
pub struct RuntimeTelemetryProvider {
    max_memory_bytes: AtomicU64,
    used_memory_bytes: AtomicU64,
    cpu_count: u32,
    boot_time: Instant,
    processes: RwLock<BTreeMap<u32, VirtualProcessInfo>>,
    open_fds: RwLock<BTreeMap<u32, Vec<VirtualFdInfo>>>,
}

/// Default reported `/proc/meminfo` ceiling when `ExecLimits::max_memory_bytes` is `None`
/// (standard 32-bit WebAssembly linear memory address space: 4 GiB).
const WASM32_MAX_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;

impl RuntimeTelemetryProvider {
    /// Create a new telemetry provider initialized from [`ExecLimits`].
    pub fn new(limits: &ExecLimits) -> Self {
        let reported_max = limits
            .max_memory_bytes
            .map(|n| n as u64)
            .unwrap_or(WASM32_MAX_MEMORY_BYTES);
        Self {
            max_memory_bytes: AtomicU64::new(reported_max),
            used_memory_bytes: AtomicU64::new(0),
            cpu_count: u32::try_from(limits.worker_threads.max(1)).unwrap_or(u32::MAX),
            boot_time: Instant::now(),
            processes: RwLock::new(BTreeMap::new()),
            open_fds: RwLock::new(BTreeMap::new()),
        }
    }

    /// Update configured memory limit ceiling.
    pub fn set_max_memory_bytes(&self, max_bytes: u64) {
        self.max_memory_bytes.store(max_bytes, Ordering::Relaxed);
    }

    /// Add `delta` bytes to tracked active Wasm memory usage.
    pub fn add_used_memory(&self, delta: u64) {
        self.used_memory_bytes.fetch_add(delta, Ordering::Relaxed);
    }

    /// Subtract `delta` bytes from tracked active Wasm memory usage (saturating at zero).
    pub fn sub_used_memory(&self, delta: u64) {
        let _ = self
            .used_memory_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(delta))
            });
    }

    /// Register or update an active virtual process entry.
    pub fn register_process(&self, info: VirtualProcessInfo) {
        if let Ok(mut guard) = self.processes.write() {
            guard.insert(info.pid, info);
        }
    }

    /// Remove a finished virtual process and its open fd snapshot.
    pub fn unregister_process(&self, pid: u32) {
        if let Ok(mut guard) = self.processes.write() {
            guard.remove(&pid);
        }
        if let Ok(mut guard) = self.open_fds.write() {
            guard.remove(&pid);
        }
    }

    /// Replace the live open fd snapshot for `pid`.
    pub fn set_open_fds(&self, pid: u32, fds: Vec<VirtualFdInfo>) {
        if let Ok(mut guard) = self.open_fds.write() {
            guard.insert(pid, fds);
        }
    }
}

impl Default for RuntimeTelemetryProvider {
    fn default() -> Self {
        Self::new(&ExecLimits::default())
    }
}

impl std::fmt::Debug for RuntimeTelemetryProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeTelemetryProvider")
            .field(
                "max_memory_bytes",
                &self.max_memory_bytes.load(Ordering::Relaxed),
            )
            .field(
                "used_memory_bytes",
                &self.used_memory_bytes.load(Ordering::Relaxed),
            )
            .field("cpu_count", &self.cpu_count)
            .finish_non_exhaustive()
    }
}

impl SystemTelemetryProvider for RuntimeTelemetryProvider {
    fn memory_limits(&self) -> (u64, u64) {
        (
            self.max_memory_bytes.load(Ordering::Relaxed),
            self.used_memory_bytes.load(Ordering::Relaxed),
        )
    }

    fn cpu_count(&self) -> u32 {
        self.cpu_count
    }

    fn uptime_secs(&self) -> f64 {
        self.boot_time.elapsed().as_secs_f64()
    }

    fn processes(&self) -> Vec<VirtualProcessInfo> {
        self.processes
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    fn open_fds(&self, pid: u32) -> Vec<VirtualFdInfo> {
        self.open_fds
            .read()
            .ok()
            .and_then(|g| g.get(&pid).cloned())
            .unwrap_or_default()
    }
}
