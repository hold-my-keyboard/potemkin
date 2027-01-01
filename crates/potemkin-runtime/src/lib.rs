//! Wasmtime sandbox engine, WASI p1/p2 virtual adapters, shell, virtual processes, and host bridges.

pub mod audio_cmd;
pub mod bridge;
pub mod bridges;
pub mod proc;
pub mod python_bridge;
pub mod registry;
pub mod shell;
pub mod wasm;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use potemkin_net::{NetError, NetworkPolicy, SecretResolver};
use potemkin_vault::{SandboxVault, VaultError};
use potemkin_vfs::{VfsError, VfsPath, VirtualRoot};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

pub use audio_cmd::register_audio_commands;
pub use bridge::{HostBridgePolicy, HostCommandBridge};
pub use proc::{CancellationToken, FdTable, PipeReader, PipeWriter, VirtualFd, bounded_pipe};
pub use registry::CommandRegistry;
pub use shell::builtins::register_chmod_command;
pub use wasm::{
    OutputChannel, OutputDeltaCallback, RuntimeTelemetryProvider, WasmCommandProvider, WasmEngine,
    WasmFormat, WasmRunner, detect_wasm_format,
};

/// POSIX process exit status wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExitStatus(pub i32);

impl ExitStatus {
    pub fn success() -> Self {
        Self(0)
    }

    pub fn code(&self) -> i32 {
        self.0
    }

    pub fn is_success(&self) -> bool {
        self.0 == 0
    }
}

/// Configurable resource ceilings enforced on guest invocations and process trees.
///
/// Every cap is `Option<...>` so callers can disable any or all limits (`None`) or pick a preset
/// such as [`ExecLimits::unbounded`] (the default), [`ExecLimits::conservative`], or
/// [`ExecLimits::audio_safe`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecLimits {
    /// Maximum Wasm linear memory bytes per guest store (`None` = Wasm32 spec 4 GiB ceiling only).
    pub max_memory_bytes: Option<usize>,
    /// Maximum wall-clock duration per invocation (`None` = run until completion or cancellation).
    pub wall_timeout: Option<Duration>,
    /// Maximum combined buffered stdout/stderr bytes (`None` = unlimited).
    pub max_output_bytes: Option<usize>,
    /// Maximum concurrent virtual processes (`None` = unlimited).
    pub max_processes: Option<usize>,
    /// Maximum subshell/nested-spawn depth (`None` = unlimited).
    pub max_subshell_depth: Option<usize>,
    /// Concurrent Wasm worker permits.
    pub worker_threads: usize,
}

impl Default for ExecLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl ExecLimits {
    /// No artificial RAM, timeout, output, process, or subshell depth caps.
    ///
    /// Note: standard 32-bit WebAssembly guests remain subject to the Wasm32 4 GiB linear memory
    /// address space ceiling.
    pub fn unbounded() -> Self {
        Self {
            max_memory_bytes: None,
            wall_timeout: None,
            max_output_bytes: None,
            max_processes: None,
            max_subshell_depth: None,
            worker_threads: 4,
        }
    }

    /// Opt-in balanced caps (256 MiB RAM, 30s timeout, 4 MiB output, 64 procs, depth 16).
    pub fn conservative() -> Self {
        Self {
            max_memory_bytes: Some(256 * 1024 * 1024),
            wall_timeout: Some(Duration::from_secs(30)),
            max_output_bytes: Some(4 * 1024 * 1024),
            max_processes: Some(64),
            max_subshell_depth: Some(16),
            worker_threads: 2,
        }
    }

    /// Conservative resource profile safe for host real-time audio & UI threads (e.g., Faber Studio).
    pub fn audio_safe() -> Self {
        Self {
            max_memory_bytes: Some(128 * 1024 * 1024),
            wall_timeout: Some(Duration::from_secs(15)),
            max_output_bytes: Some(1024 * 1024),
            max_processes: Some(32),
            max_subshell_depth: Some(8),
            worker_threads: 1,
        }
    }

    /// Set or disable (`None`) the per-guest Wasm linear memory ceiling.
    pub fn with_max_memory_bytes(mut self, limit: Option<usize>) -> Self {
        self.max_memory_bytes = limit;
        self
    }

    /// Set or disable (`None`) the per-invocation wall-clock timeout.
    pub fn with_wall_timeout(mut self, limit: Option<Duration>) -> Self {
        self.wall_timeout = limit;
        self
    }

    /// Set or disable (`None`) the combined stdout/stderr capture limit.
    pub fn with_max_output_bytes(mut self, limit: Option<usize>) -> Self {
        self.max_output_bytes = limit;
        self
    }

    /// Set or disable (`None`) the virtual process count limit.
    pub fn with_max_processes(mut self, limit: Option<usize>) -> Self {
        self.max_processes = limit;
        self
    }

    /// Set or disable (`None`) the subshell/nested-spawn depth limit.
    pub fn with_max_subshell_depth(mut self, limit: Option<usize>) -> Self {
        self.max_subshell_depth = limit;
        self
    }

    /// Set the number of concurrent Wasm worker permits.
    pub fn with_worker_threads(mut self, threads: usize) -> Self {
        self.worker_threads = threads.max(1);
        self
    }
}

/// Request parameters for executing a command inside the sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecRequest {
    pub program: String,
    pub argv0: String,
    pub args: Vec<String>,
    pub cwd: VfsPath,
    pub env: BTreeMap<String, String>,
    pub stdin: Vec<u8>,
}

/// Buffered output from a completed command or script execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
    pub duration: Duration,
}

/// Structured runtime lifecycle events emitted to [`RuntimeEventSink`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeEvent {
    ProcessStarted {
        pid: u32,
        program: String,
        argv: Vec<String>,
    },
    ProcessExited {
        pid: u32,
        code: i32,
    },
    VfsChanged {
        path: VfsPath,
        kind: String,
    },
    BridgeInvoked {
        bridge: String,
        exit_code: i32,
    },
}

/// Sink receiving live execution lifecycle events from virtual processes.
pub trait RuntimeEventSink: Send + Sync {
    fn emit(&self, event: RuntimeEvent);
}

/// Virtual process execution context passed to [`CommandProvider::execute`].
#[derive(Clone)]
pub struct ProcessContext {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub umask: u32,
    pub cwd: VfsPath,
    pub env: BTreeMap<String, String>,
    pub argv0: String,
    pub args: Vec<String>,
    pub fd_table: FdTable,
    pub vfs: Arc<VirtualRoot>,
    pub net: Arc<dyn NetworkPolicy>,
    pub vault: Arc<SandboxVault>,
    pub events: Option<Arc<dyn RuntimeEventSink>>,
    pub limits: ExecLimits,
    pub cancel: CancellationToken,
}

impl std::fmt::Debug for ProcessContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessContext")
            .field("pid", &self.pid)
            .field("ppid", &self.ppid)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("cwd", &self.cwd)
            .field("argv0", &self.argv0)
            .field("args", &self.args)
            .finish_non_exhaustive()
    }
}

/// Errors produced by runtime execution, Wasmtime, or host bridges.
#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("VFS error: {0}")]
    Vfs(#[from] VfsError),
    #[error("network error: {0}")]
    Net(#[from] NetError),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("Wasm execution error: {0}")]
    Wasm(String),
    #[error("execution timed out")]
    Timeout,
    #[error("memory limit exceeded")]
    MemoryLimit,
    #[error("execution cancelled")]
    Cancelled,
    #[error("virtual process limit exceeded")]
    ProcessLimit,
    #[error("host bridge denied: {0}")]
    BridgeDenied(String),
    #[error("command not found: {0}")]
    CommandNotFound(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Unified command provider implemented by built-ins, Wasm guests, and host bridge adapters.
#[async_trait]
pub trait CommandProvider: Send + Sync {
    fn name(&self) -> &str;
    async fn execute(&self, ctx: ProcessContext) -> Result<ExitStatus, RuntimeError>;
}

/// Adapter exposing [`SandboxVault`] secret reconstruction to `potemkin-net` without crate cycles.
pub struct VaultSecretResolver {
    vault: Arc<SandboxVault>,
}

impl VaultSecretResolver {
    pub fn new(vault: Arc<SandboxVault>) -> Self {
        Self { vault }
    }
}

#[async_trait]
impl SecretResolver for VaultSecretResolver {
    async fn resolve_for_host(
        &self,
        handle: &str,
        host: &str,
    ) -> Result<Zeroizing<String>, NetError> {
        self.vault
            .reconstruct_for_host(handle, host)
            .map_err(|e| NetError::SecretResolution(e.to_string()))
    }
}
