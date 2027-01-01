//! Provider-agnostic AI tool definitions, streaming redacted events, and session lifecycle.

mod net_audit;
mod redact;
mod snapshot;
mod tools;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use potemkin_audio::{AudioBackend, AudioPolicy, NullAudioBackend};
use potemkin_net::{DefaultDenyPolicy, NetAuditEvent, NetAuditOutcome, NetworkPolicy};
use potemkin_packs::{PackError, PackLoader, PackManifest};
use potemkin_runtime::proc::resolve_guest_env;
use potemkin_runtime::python_bridge::{
    mount_sitecustomize, python_default_env, with_active_registry,
};
use potemkin_runtime::shell::ShellEngine;
use potemkin_runtime::{
    CancellationToken, CommandRegistry, ExecLimits, ExecOutput, FdTable, HostCommandBridge,
    OutputChannel, OutputDeltaCallback, ProcessContext, RuntimeError, RuntimeEvent,
    RuntimeEventSink, RuntimeTelemetryProvider, VirtualFd, WasmEngine, bounded_pipe,
    register_audio_commands, register_chmod_command,
};
use potemkin_vault::{EnvPolicy, SandboxVault, SecretMetadata, SecretRedactor, VaultError};
use potemkin_vfs::{
    FileType, HostMount, HostMountMode, MemoryMount, OpenFlags, ProcessContextInfo,
    SystemTelemetryProvider, VfsError, VfsMount, VfsPath, VirtualRoot,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::broadcast;

use crate::net_audit::AuditingNetworkPolicy;
use crate::redact::{
    StreamRedactorState, current_redactor, redact_bytes, redact_harness_error,
    redact_runtime_error, refresh_redactor,
};

/// JSON-schema tool descriptor exposed to LLM / agent frameworks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters_schema: serde_json::Value,
}

/// Structured, redacted execution event emitted by [`HarnessSession`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExecEvent {
    ProcessStarted {
        pid: u32,
        program: String,
        argv: Vec<String>,
    },
    StdoutDelta {
        pid: u32,
        data: String,
    },
    StderrDelta {
        pid: u32,
        data: String,
    },
    ProcessExited {
        pid: u32,
        code: i32,
    },
    VfsChanged {
        path: VfsPath,
        kind: String,
    },
    NetEvent {
        event: NetAuditEvent,
    },
    BridgeInvoked {
        bridge: String,
        exit_code: i32,
    },
    Error {
        message: String,
    },
}

impl ExecEvent {
    /// Scrub every text field through `redactor` before emitting outside the harness.
    pub fn redacted(self, redactor: &SecretRedactor) -> Self {
        match self {
            Self::ProcessStarted { pid, program, argv } => Self::ProcessStarted {
                pid,
                program: redactor.redact_str(&program),
                argv: argv.into_iter().map(|a| redactor.redact_str(&a)).collect(),
            },
            Self::StdoutDelta { pid, data } => Self::StdoutDelta {
                pid,
                data: redactor.redact_str(&data),
            },
            Self::StderrDelta { pid, data } => Self::StderrDelta {
                pid,
                data: redactor.redact_str(&data),
            },
            Self::ProcessExited { pid, code } => Self::ProcessExited { pid, code },
            Self::VfsChanged { path, kind } => {
                let redacted_path =
                    VfsPath::new(&redactor.redact_str(path.as_str())).unwrap_or(path);
                Self::VfsChanged {
                    path: redacted_path,
                    kind: redactor.redact_str(&kind),
                }
            }
            Self::NetEvent { mut event } => {
                event.kind = redactor.redact_str(&event.kind);
                event.target = redactor.redact_str(&event.target);
                if let NetAuditOutcome::Denied { reason } = event.outcome {
                    event.outcome = NetAuditOutcome::Denied {
                        reason: redactor.redact_str(&reason),
                    };
                }
                Self::NetEvent { event }
            }
            Self::BridgeInvoked { bridge, exit_code } => Self::BridgeInvoked {
                bridge: redactor.redact_str(&bridge),
                exit_code,
            },
            Self::Error { message } => Self::Error {
                message: redactor.redact_str(&message),
            },
        }
    }
}

/// Host directory mount access mode requested by [`SessionConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MountKind {
    ReadOnly,
    ReadWrite,
}

/// Host mount specification in [`SessionConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    pub vfs_path: VfsPath,
    pub host_path: PathBuf,
    pub kind: MountKind,
}

/// Storage backend for the sandbox's default writable directories (`/home/<user>`, `/tmp`, `/var`,
/// `/workspace`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxStorage {
    /// Disk-backed sandbox rooted at a real host directory (`<root>/home`, `<root>/tmp`,
    /// `<root>/var`, `<root>/workspace`). Zero RAM spent on stored files; bounded only by real
    /// disk space.
    DiskBacked { root: PathBuf, create_dirs: bool },
    /// Ephemeral in-memory mounts for `/home` and `/tmp` with configurable quotas (`None` = no
    /// artificial byte/inode cap).
    InMemory {
        home_max_bytes: Option<u64>,
        home_max_inodes: Option<u64>,
        tmp_max_bytes: Option<u64>,
        tmp_max_inodes: Option<u64>,
    },
}

impl Default for SandboxStorage {
    fn default() -> Self {
        Self::InMemory {
            home_max_bytes: None,
            home_max_inodes: None,
            tmp_max_bytes: None,
            tmp_max_inodes: None,
        }
    }
}

/// Configuration for constructing a [`HarnessSession`].
pub struct SessionConfig {
    pub user: String,
    pub limits: ExecLimits,
    pub storage: SandboxStorage,
    pub mounts: Vec<MountSpec>,
    pub network: Arc<dyn NetworkPolicy>,
    pub env_policy: EnvPolicy,
    pub vault: Arc<SandboxVault>,
    pub packs: Vec<PackManifest>,
    pub pack_dirs: Vec<(PathBuf, PackManifest)>,
    pub cache_dir: Option<PathBuf>,
    pub host_bridges: BTreeMap<String, Arc<dyn HostCommandBridge>>,
    pub audio_backend: Arc<dyn AudioBackend>,
    pub audio_policy: AudioPolicy,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            user: String::from("user"),
            limits: ExecLimits::default(),
            storage: SandboxStorage::default(),
            mounts: Vec::new(),
            network: Arc::new(DefaultDenyPolicy::new()),
            env_policy: EnvPolicy::default(),
            vault: Arc::new(SandboxVault::new()),
            packs: Vec::new(),
            pack_dirs: Vec::new(),
            cache_dir: None,
            host_bridges: BTreeMap::new(),
            audio_backend: Arc::new(NullAudioBackend),
            audio_policy: AudioPolicy::default(),
        }
    }
}

impl std::fmt::Debug for SessionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionConfig")
            .field("user", &self.user)
            .field("limits", &self.limits)
            .field("mounts", &self.mounts)
            .field("packs", &self.packs.len())
            .field("pack_dirs", &self.pack_dirs.len())
            .field("cache_dir", &self.cache_dir)
            .field(
                "host_bridges",
                &self.host_bridges.keys().collect::<Vec<_>>(),
            )
            .field("audio_policy", &self.audio_policy)
            .finish_non_exhaustive()
    }
}

/// Errors produced by [`HarnessSession`] operations.
#[derive(Debug, Error)]
pub enum HarnessError {
    #[error("VFS error: {0}")]
    Vfs(#[from] VfsError),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("runtime error: {0}")]
    Runtime(#[from] RuntimeError),
    #[error("pack error: {0}")]
    Pack(#[from] PackError),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("unknown tool: {0}")]
    UnknownTool(String),
    #[error("invalid tool arguments: {0}")]
    InvalidArgs(String),
    #[error("unsupported harness operation: {0}")]
    Unsupported(String),
}

/// High-level AI session managing VFS mounts, tools, redacted events, and snapshots (Phase 6 `P6.7`).
pub struct HarnessSession {
    config: SessionConfig,
    events_tx: broadcast::Sender<ExecEvent>,
    vfs: Arc<VirtualRoot>,
    home_fs: Option<Arc<MemoryMount>>,
    tmp_fs: Option<Arc<MemoryMount>>,
    audited_net: Arc<dyn NetworkPolicy>,
    registry: Arc<CommandRegistry>,
    shell: ShellEngine,
    fallback_redactor: Arc<RwLock<SecretRedactor>>,
    default_cwd: VfsPath,
    default_uid: u32,
    default_gid: u32,
    next_pid: AtomicU32,
    next_cancel_id: AtomicU64,
    active_cancellations: Arc<Mutex<BTreeMap<u64, CancellationToken>>>,
    shut_down: AtomicBool,
}

impl HarnessSession {
    pub fn new(config: SessionConfig) -> Result<Self, HarnessError> {
        if config.vault.is_locked() {
            return Err(HarnessError::Vault(VaultError::Locked));
        }
        let initial_redactor = config.vault.redactor()?;
        let fallback_redactor = Arc::new(RwLock::new(initial_redactor));

        let res = Self::new_inner(config, Arc::clone(&fallback_redactor));
        match res {
            Ok(session) => Ok(session),
            Err(err) => {
                let r = fallback_redactor
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| SecretRedactor::new());
                Err(redact_harness_error(err, &r))
            }
        }
    }

    fn new_inner(
        config: SessionConfig,
        fallback_redactor: Arc<RwLock<SecretRedactor>>,
    ) -> Result<Self, HarnessError> {
        let (events_tx, _) = broadcast::channel(256);

        let telemetry = Arc::new(RuntimeTelemetryProvider::new(&config.limits));
        let vfs = Arc::new(VirtualRoot::faux_linux(
            &config.user,
            Arc::clone(&telemetry) as Arc<dyn SystemTelemetryProvider>,
        )?);

        let (default_uid, default_gid) = if config.user == "root" {
            (0, 0)
        } else {
            (1000, 1000)
        };
        let root_ctx = ProcessContextInfo {
            pid: 1,
            uid: 0,
            gid: 0,
            umask: 0,
            cwd: VfsPath::root(),
            open_fds: Vec::new(),
        };

        let home_vfs_path = if config.user == "root" {
            VfsPath::new("/root")?
        } else {
            VfsPath::new(&format!("/home/{}", config.user))?
        };
        let tmp_vfs_path = VfsPath::new("/tmp")?;
        let sitecustomize_vfs_path = VfsPath::new("/usr/local/lib/python3.14")?;

        let user_overrides_home = config.mounts.iter().any(|m| m.vfs_path == home_vfs_path);
        let user_overrides_tmp = config.mounts.iter().any(|m| m.vfs_path == tmp_vfs_path);
        let user_overrides_sitecustomize = config
            .mounts
            .iter()
            .any(|m| m.vfs_path == sitecustomize_vfs_path);

        let (home_fs, tmp_fs) = match &config.storage {
            SandboxStorage::DiskBacked { root, create_dirs } => {
                let workspace_vfs_path = VfsPath::new("/workspace")?;
                let var_vfs_path = VfsPath::new("/var")?;
                let defaults = [
                    ("home", home_vfs_path.clone(), true),
                    ("tmp", tmp_vfs_path.clone(), false),
                    ("var", var_vfs_path, false),
                    ("workspace", workspace_vfs_path, false),
                ];
                for (subdir, vfs_path, is_home) in defaults {
                    if config.mounts.iter().any(|m| m.vfs_path == vfs_path) {
                        continue;
                    }
                    let host_dir = root.join(subdir);
                    if *create_dirs {
                        std::fs::create_dir_all(&host_dir)
                            .map_err(|e| HarnessError::Vfs(VfsError::Io(e.to_string())))?;
                    }
                    let host = Arc::new(
                        HostMount::open_path(&host_dir, HostMountMode::ReadWrite)?
                            .with_default_owner(default_uid, default_gid),
                    );
                    if is_home {
                        seed_home_mount_if_missing(
                            &vfs,
                            &root_ctx,
                            &home_vfs_path,
                            host.as_ref(),
                            default_uid,
                            default_gid,
                        )?;
                    }
                    vfs.mount(vfs_path, host)?;
                }
                (None, None)
            }
            SandboxStorage::InMemory {
                home_max_bytes,
                home_max_inodes,
                tmp_max_bytes,
                tmp_max_inodes,
            } => {
                let home_fs = if !user_overrides_home {
                    let mem = match (home_max_bytes, home_max_inodes) {
                        (None, None) => Arc::new(MemoryMount::unbounded()),
                        (b, i) => Arc::new(MemoryMount::with_quotas(
                            b.unwrap_or(u64::MAX),
                            i.unwrap_or(u64::MAX),
                        )),
                    };
                    seed_home_mount(
                        &vfs,
                        &root_ctx,
                        &home_vfs_path,
                        &mem,
                        default_uid,
                        default_gid,
                    )?;
                    vfs.mount(home_vfs_path.clone(), Arc::clone(&mem) as Arc<dyn VfsMount>)?;
                    Some(mem)
                } else {
                    None
                };

                let tmp_fs = if !user_overrides_tmp {
                    let mem = match (tmp_max_bytes, tmp_max_inodes) {
                        (None, None) => Arc::new(MemoryMount::unbounded_with_type("tmpfs")),
                        (b, i) => Arc::new(MemoryMount::with_quotas_and_type(
                            b.unwrap_or(u64::MAX),
                            i.unwrap_or(u64::MAX),
                            "tmpfs",
                        )),
                    };
                    mem.set_mode(&VfsPath::root(), 0o1777)?;
                    vfs.mount(tmp_vfs_path, Arc::clone(&mem) as Arc<dyn VfsMount>)?;
                    Some(mem)
                } else {
                    None
                };
                (home_fs, tmp_fs)
            }
        };

        for m in &config.mounts {
            if let Some(parent) = m.vfs_path.parent()
                && parent.as_str() != "/"
            {
                ensure_vfs_dir_if_writable(&vfs, &root_ctx, &parent)?;
            }
            match m.kind {
                MountKind::ReadOnly => {
                    let host =
                        Arc::new(HostMount::open_path(&m.host_path, HostMountMode::ReadOnly)?);
                    vfs.mount(m.vfs_path.clone(), host)?;
                }
                MountKind::ReadWrite => {
                    let host = Arc::new(
                        HostMount::open_path(&m.host_path, HostMountMode::ReadWrite)?
                            .with_default_owner(default_uid, default_gid),
                    );
                    vfs.mount(m.vfs_path.clone(), host)?;
                }
            }
        }

        if !user_overrides_sitecustomize {
            mount_sitecustomize(&vfs)?;
        }

        let effective_cache_dir = config
            .cache_dir
            .clone()
            .or_else(|| std::env::var_os("POTEMKIN_CACHE_DIR").map(PathBuf::from));
        let engine = WasmEngine::with_cache(effective_cache_dir.as_deref(), 64)?;
        let registry = Arc::new(CommandRegistry::new());

        register_audio_commands(
            &registry,
            Arc::clone(&config.audio_backend),
            config.audio_policy.clone(),
        );
        let usr_bin = VfsPath::new("/usr/bin")?;
        ensure_vfs_dir_if_writable(&vfs, &root_ctx, &usr_bin)?;
        for cmd_name in ["aplay", "play", "speaker-test", "arecord"] {
            let stub_path = usr_bin.join(cmd_name)?;
            if vfs.stat_with_ctx(&root_ctx, &stub_path, false).is_err() {
                match vfs.open_with_ctx(
                    &root_ctx,
                    &stub_path,
                    OpenFlags {
                        write: true,
                        create: true,
                        mode: 0o755,
                        ..Default::default()
                    },
                ) {
                    Ok(_) | Err(VfsError::ReadOnly(_)) => {}
                    Err(e) => return Err(HarnessError::Vfs(e)),
                }
            }
        }

        for (name, bridge) in &config.host_bridges {
            registry.register_bridge(name.clone(), Arc::clone(bridge));
            if let Ok(stub_path) = usr_bin.join(name)
                && vfs.stat_with_ctx(&root_ctx, &stub_path, false).is_err()
            {
                let _ = vfs.open_with_ctx(
                    &root_ctx,
                    &stub_path,
                    OpenFlags {
                        write: true,
                        create: true,
                        mode: 0o755,
                        ..Default::default()
                    },
                );
            }
        }

        let mut loader = match &effective_cache_dir {
            Some(dir) => PackLoader::with_cache_dir(dir),
            None => PackLoader::new(),
        };
        loader = loader.with_worker_threads(config.limits.worker_threads);

        for (pack_dir, manifest) in &config.pack_dirs {
            loader.load_from_dir(pack_dir, manifest, &engine, &vfs, &registry)?;
        }

        for manifest in &config.packs {
            if manifest.binaries.is_empty() && manifest.overlays.is_empty() {
                continue;
            }
            let pack_dir = discover_pack_dir(&manifest.id).ok_or_else(|| {
                HarnessError::Unsupported(format!(
                    "could not locate pack '{}' on disk (set POTEMKIN_PACKS_DIR or use SessionConfig.pack_dirs)",
                    manifest.id
                ))
            })?;
            loader.load_from_dir(&pack_dir, manifest, &engine, &vfs, &registry)?;
        }

        // Register virtual chmod AFTER packs so real VirtualRoot mode changes win over WASI p1
        // uutils chmod (which lacks a POSIX chmod syscall).
        register_chmod_command(&registry);

        // Ensure `/bin/bash` and `/bin/sh` stubs exist when the Wasm `bash` pack is loaded.
        if registry.resolve_provider("bash").is_some() {
            let bin_dir = VfsPath::new("/bin")?;
            ensure_vfs_dir_if_writable(&vfs, &root_ctx, &bin_dir)?;
            for sh_name in ["bash", "sh"] {
                let p = bin_dir.join(sh_name)?;
                if vfs.stat_with_ctx(&root_ctx, &p, false).is_err() {
                    let _ = vfs.symlink_with_ctx(&root_ctx, "/usr/bin/bash", &p);
                }
            }
        }

        let workspace_path = VfsPath::new("/workspace")?;
        let user_ctx = ProcessContextInfo {
            pid: 2,
            uid: default_uid,
            gid: default_gid,
            umask: 0o022,
            cwd: VfsPath::root(),
            open_fds: Vec::new(),
        };
        let default_cwd = if vfs.stat_with_ctx(&user_ctx, &workspace_path, true).is_ok() {
            workspace_path
        } else {
            home_vfs_path
        };

        // Attach VFS change callback after initial bootstrap mounts/packs so events only reflect
        // session activity.
        let events_tx_vfs = events_tx.clone();
        let vault_for_vfs = Arc::clone(&config.vault);
        let fallback_for_vfs = Arc::clone(&fallback_redactor);
        vfs.set_change_callback(Arc::new(move |path, kind| {
            let redactor = current_redactor(&vault_for_vfs, &fallback_for_vfs);
            let ev = ExecEvent::VfsChanged {
                path: path.clone(),
                kind: kind.to_owned(),
            }
            .redacted(&redactor);
            let _ = events_tx_vfs.send(ev);
        }))?;

        let audited_net: Arc<dyn NetworkPolicy> = Arc::new(AuditingNetworkPolicy::new(
            Arc::clone(&config.network),
            events_tx.clone(),
            Arc::clone(&config.vault),
            Arc::clone(&fallback_redactor),
        ));

        let shell = ShellEngine::with_registry(Arc::clone(&registry)).with_telemetry(telemetry);

        Ok(Self {
            config,
            events_tx,
            vfs,
            home_fs,
            tmp_fs,
            audited_net,
            registry,
            shell,
            fallback_redactor,
            default_cwd,
            default_uid,
            default_gid,
            next_pid: AtomicU32::new(10),
            next_cancel_id: AtomicU64::new(1),
            active_cancellations: Arc::new(Mutex::new(BTreeMap::new())),
            shut_down: AtomicBool::new(false),
        })
    }

    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// Borrow the sandbox virtual filesystem root (for inspection UIs / host checks).
    pub fn vfs(&self) -> &Arc<VirtualRoot> {
        &self.vfs
    }

    /// Borrow the active execution resource limits.
    pub fn limits(&self) -> &ExecLimits {
        &self.config.limits
    }

    /// Return the default working directory inside the sandbox.
    pub fn default_cwd(&self) -> &VfsPath {
        &self.default_cwd
    }

    pub(crate) fn fallback_redactor(&self) -> &RwLock<SecretRedactor> {
        &self.fallback_redactor
    }

    pub(crate) fn default_proc_info(&self) -> ProcessContextInfo {
        ProcessContextInfo {
            pid: 1,
            uid: self.default_uid,
            gid: self.default_gid,
            umask: 0o022,
            cwd: self.default_cwd.clone(),
            open_fds: Vec::new(),
        }
    }

    /// Cancel all currently executing commands/scripts in this session (e.g., interactive Ctrl-C).
    pub fn cancel_active(&self) {
        if let Ok(guard) = self.active_cancellations.lock() {
            for token in guard.values() {
                token.cancel();
            }
        }
    }

    pub fn tool_definitions(&self) -> Vec<ToolDefinition> {
        tools::standard_tool_definitions()
    }

    pub async fn call_tool(
        &self,
        name: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, HarnessError> {
        tools::dispatch_call_tool(self, name, args).await
    }

    pub async fn exec_bash(&self, script: &str) -> Result<ExecOutput, HarnessError> {
        // When `bash.wasm` is loaded into the registry, execute the shell itself inside Wasmtime.
        if let Some(bash_provider) = self.registry.resolve_provider("bash") {
            return self
                .exec_provider_with_args(
                    bash_provider,
                    "/bin/bash",
                    vec![String::from("-c"), script.to_owned()],
                    false,
                )
                .await;
        }

        let redactor = refresh_redactor(&self.config.vault, &self.fallback_redactor)?;

        if self.shut_down.load(Ordering::SeqCst) {
            let err = HarnessError::Runtime(RuntimeError::Cancelled);
            return Err(redact_harness_error(err, &redactor));
        }

        let env = match self.resolve_session_env() {
            Ok(e) => e,
            Err(e) => return Err(redact_harness_error(e, &redactor)),
        };

        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let (cancel, _cancel_guard) = self.register_cancellation();

        let stream_state = StreamRedactorState::new(pid, &redactor, self.events_tx.clone());
        let stream_for_delta = Arc::clone(&stream_state);
        let delta_cb: OutputDeltaCallback = Arc::new(move |channel, chunk| {
            if let Ok(mut guard) = stream_for_delta.lock() {
                guard.push(channel, chunk);
            }
        });

        let event_sink: Arc<dyn RuntimeEventSink> = Arc::new(HarnessEventSink {
            events_tx: self.events_tx.clone(),
            vault: Arc::clone(&self.config.vault),
            fallback_redactor: Arc::clone(&self.fallback_redactor),
            stream_state: Arc::clone(&stream_state),
            defer_root_exit: false,
        });

        let ctx = ProcessContext {
            pid,
            ppid: 1,
            uid: self.default_uid,
            gid: self.default_gid,
            umask: 0o022,
            cwd: self.default_cwd.clone(),
            env,
            argv0: String::from("/bin/bash"),
            args: Vec::new(),
            fd_table: FdTable::new(),
            vfs: Arc::clone(&self.vfs),
            net: Arc::clone(&self.audited_net),
            vault: Arc::clone(&self.config.vault),
            events: Some(event_sink),
            limits: self.config.limits.clone(),
            cancel,
        };

        let eval_res = self
            .shell
            .eval_with_io(&ctx, script, Vec::new(), Some(delta_cb))
            .await;

        let fresh_redactor = current_redactor(&self.config.vault, &self.fallback_redactor);

        if let Ok(mut guard) = stream_state.lock() {
            guard.flush_tails();
            if eval_res.is_err() && guard.mark_root_exited() {
                let _ = self
                    .events_tx
                    .send(ExecEvent::ProcessExited { pid, code: 1 });
            }
        }

        match eval_res {
            Ok(mut out) => {
                out.stdout = redact_bytes(&out.stdout, &fresh_redactor);
                out.stderr = redact_bytes(&out.stderr, &fresh_redactor);
                Ok(out)
            }
            Err(err) => {
                let redacted_err = redact_runtime_error(err, &fresh_redactor);
                let ev = ExecEvent::Error {
                    message: redacted_err.to_string(),
                }
                .redacted(&fresh_redactor);
                let _ = self.events_tx.send(ev);
                Err(HarnessError::Runtime(redacted_err))
            }
        }
    }

    pub async fn exec_python(&self, code: &str) -> Result<ExecOutput, HarnessError> {
        let redactor = refresh_redactor(&self.config.vault, &self.fallback_redactor)?;

        if self.shut_down.load(Ordering::SeqCst) {
            return Err(redact_harness_error(
                HarnessError::Runtime(RuntimeError::Cancelled),
                &redactor,
            ));
        }

        let Some(provider) = self
            .registry
            .resolve_provider("python3")
            .or_else(|| self.registry.resolve_provider("python"))
        else {
            let err = HarnessError::Runtime(RuntimeError::CommandNotFound("python3".to_owned()));
            let redacted = redact_harness_error(err, &redactor);
            let _ = self.events_tx.send(
                ExecEvent::Error {
                    message: redacted.to_string(),
                }
                .redacted(&redactor),
            );
            return Err(redacted);
        };

        self.exec_provider_with_args(
            provider,
            "python3",
            vec![String::from("-c"), code.to_owned()],
            true,
        )
        .await
    }

    async fn exec_provider_with_args(
        &self,
        provider: Arc<dyn potemkin_runtime::CommandProvider>,
        argv0: &str,
        args: Vec<String>,
        add_python_env: bool,
    ) -> Result<ExecOutput, HarnessError> {
        let redactor = refresh_redactor(&self.config.vault, &self.fallback_redactor)?;
        if self.shut_down.load(Ordering::SeqCst) {
            return Err(redact_harness_error(
                HarnessError::Runtime(RuntimeError::Cancelled),
                &redactor,
            ));
        }

        let env = match self.resolve_session_env() {
            Ok(mut e) => {
                e.insert("PWD".to_owned(), self.default_cwd.as_str().to_owned());
                if add_python_env {
                    for (k, v) in python_default_env(&self.config.user) {
                        e.entry(k).or_insert(v);
                    }
                }
                e
            }
            Err(e) => return Err(redact_harness_error(e, &redactor)),
        };

        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let (cancel, _cancel_guard) = self.register_cancellation();
        let started_at = Instant::now();

        let stream_state = StreamRedactorState::new(pid, &redactor, self.events_tx.clone());
        let capture = Arc::new(Mutex::new(PythonCapture {
            stdout: Vec::new(),
            stderr: Vec::new(),
            max_bytes: self.config.limits.max_output_bytes,
            truncated: false,
            stream_state: Arc::clone(&stream_state),
        }));

        let (out_tx, out_rx) = bounded_pipe(64);
        let (err_tx, err_rx) = bounded_pipe(64);
        let mut fd_table = FdTable::new();
        fd_table.set(0, VirtualFd::DevNull);
        fd_table.set(1, VirtualFd::PipeWriter(out_tx));
        fd_table.set(2, VirtualFd::PipeWriter(err_tx));

        let cap_out = Arc::clone(&capture);
        let out_drain = tokio::spawn(async move {
            while let Some(chunk) = out_rx.read().await {
                if let Ok(mut guard) = cap_out.lock() {
                    guard.push(OutputChannel::Stdout, &chunk);
                }
            }
        });
        let cap_err = Arc::clone(&capture);
        let err_drain = tokio::spawn(async move {
            while let Some(chunk) = err_rx.read().await {
                if let Ok(mut guard) = cap_err.lock() {
                    guard.push(OutputChannel::Stderr, &chunk);
                }
            }
        });

        let event_sink: Arc<dyn RuntimeEventSink> = Arc::new(HarnessEventSink {
            events_tx: self.events_tx.clone(),
            vault: Arc::clone(&self.config.vault),
            fallback_redactor: Arc::clone(&self.fallback_redactor),
            stream_state: Arc::clone(&stream_state),
            defer_root_exit: true,
        });

        let ctx = ProcessContext {
            pid,
            ppid: 1,
            uid: self.default_uid,
            gid: self.default_gid,
            umask: 0o022,
            cwd: self.default_cwd.clone(),
            env,
            argv0: argv0.to_owned(),
            args,
            fd_table,
            vfs: Arc::clone(&self.vfs),
            net: Arc::clone(&self.audited_net),
            vault: Arc::clone(&self.config.vault),
            events: Some(event_sink),
            limits: self.config.limits.clone(),
            cancel: cancel.clone(),
        };

        let timeout_dur = self.config.limits.wall_timeout;
        let registry_for_exec = Arc::clone(&self.registry);
        let exec_res = tokio::select! {
            _ = cancel.cancelled() => Err(RuntimeError::Cancelled),
            _ = async {
                match timeout_dur {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                cancel.cancel();
                Err(RuntimeError::Timeout)
            }
            res = with_active_registry(registry_for_exec, provider.execute(ctx)) => res,
        };

        if exec_res.is_ok() {
            let _ = out_drain.await;
            let _ = err_drain.await;
        } else {
            out_drain.abort();
            err_drain.abort();
        }

        let fresh_redactor = current_redactor(&self.config.vault, &self.fallback_redactor);
        let exit_code = match &exec_res {
            Ok(st) => st.code(),
            Err(_) => 1,
        };

        if let Ok(mut guard) = stream_state.lock() {
            guard.flush_tails();
            if guard.mark_root_exited() {
                let _ = self.events_tx.send(ExecEvent::ProcessExited {
                    pid,
                    code: exit_code,
                });
            }
        }

        match exec_res {
            Ok(status) => {
                let (stdout, stderr, truncated) = capture
                    .lock()
                    .map(|g| (g.stdout.clone(), g.stderr.clone(), g.truncated))
                    .unwrap_or_default();
                Ok(ExecOutput {
                    status,
                    stdout: redact_bytes(&stdout, &fresh_redactor),
                    stderr: redact_bytes(&stderr, &fresh_redactor),
                    truncated,
                    duration: started_at.elapsed(),
                })
            }
            Err(err) => {
                let redacted_err = redact_runtime_error(err, &fresh_redactor);
                let ev = ExecEvent::Error {
                    message: redacted_err.to_string(),
                }
                .redacted(&fresh_redactor);
                let _ = self.events_tx.send(ev);
                Err(HarnessError::Runtime(redacted_err))
            }
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<ExecEvent> {
        self.events_tx.subscribe()
    }

    pub fn secret_metadata(&self) -> Result<Vec<SecretMetadata>, HarnessError> {
        let redactor = refresh_redactor(&self.config.vault, &self.fallback_redactor)?;
        self.config
            .vault
            .secret_metadata()
            .map_err(|e| redact_harness_error(HarnessError::Vault(e), &redactor))
    }

    pub fn snapshot(&self) -> Result<Vec<u8>, HarnessError> {
        let redactor = refresh_redactor(&self.config.vault, &self.fallback_redactor)?;
        let bytes = snapshot::export_harness_snapshot(
            &self.config.user,
            &self.vfs,
            self.home_fs.as_ref(),
            self.tmp_fs.as_ref(),
        )
        .map_err(|e| redact_harness_error(e, &redactor))?;

        self.config
            .vault
            .put_blob("harness.snapshot", &bytes)
            .map_err(|e| redact_harness_error(HarnessError::Vault(e), &redactor))?;

        Ok(bytes)
    }

    pub fn restore(&self, data: &[u8]) -> Result<(), HarnessError> {
        let redactor = refresh_redactor(&self.config.vault, &self.fallback_redactor)?;
        snapshot::import_harness_snapshot(
            data,
            &self.vfs,
            self.home_fs.as_ref(),
            self.tmp_fs.as_ref(),
        )
        .map_err(|e| redact_harness_error(e, &redactor))
    }

    pub async fn shutdown(&self) -> Result<(), HarnessError> {
        self.shut_down.store(true, Ordering::SeqCst);
        self.cancel_active();
        Ok(())
    }

    fn resolve_session_env(&self) -> Result<BTreeMap<String, String>, HarnessError> {
        let mut env = resolve_guest_env(
            &self.config.user,
            Some(&self.config.env_policy),
            &self.config.vault,
            &BTreeMap::new(),
        )?;
        if self.registry.resolve_provider("python3").is_some()
            || self.registry.resolve_provider("python").is_some()
        {
            for (k, v) in python_default_env(&self.config.user) {
                env.entry(k).or_insert(v);
            }
        }
        Ok(env)
    }

    fn register_cancellation(&self) -> (CancellationToken, ActiveCancelGuard) {
        let id = self.next_cancel_id.fetch_add(1, Ordering::Relaxed);
        let token = CancellationToken::new();
        if let Ok(mut guard) = self.active_cancellations.lock() {
            guard.insert(id, token.clone());
        }
        (
            token,
            ActiveCancelGuard {
                id,
                map: Arc::clone(&self.active_cancellations),
            },
        )
    }
}

impl std::fmt::Debug for HarnessSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HarnessSession")
            .field("config", &self.config)
            .field("default_cwd", &self.default_cwd)
            .finish_non_exhaustive()
    }
}

struct ActiveCancelGuard {
    id: u64,
    map: Arc<Mutex<BTreeMap<u64, CancellationToken>>>,
}

impl Drop for ActiveCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.id);
        }
    }
}

struct PythonCapture {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    max_bytes: Option<usize>,
    truncated: bool,
    stream_state: Arc<Mutex<StreamRedactorState>>,
}

impl PythonCapture {
    fn push(&mut self, channel: OutputChannel, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let take = match self.max_bytes {
            Some(cap) => {
                let total = self.stdout.len().saturating_add(self.stderr.len());
                let rem = cap.saturating_sub(total);
                if rem == 0 {
                    self.truncated = true;
                    return;
                }
                let t = data.len().min(rem);
                if t < data.len() {
                    self.truncated = true;
                }
                t
            }
            None => data.len(),
        };
        let slice = &data[..take];
        match channel {
            OutputChannel::Stdout => self.stdout.extend_from_slice(slice),
            OutputChannel::Stderr => self.stderr.extend_from_slice(slice),
        }
        if let Ok(mut guard) = self.stream_state.lock() {
            guard.push(channel, slice);
        }
    }
}

struct HarnessEventSink {
    events_tx: broadcast::Sender<ExecEvent>,
    vault: Arc<SandboxVault>,
    fallback_redactor: Arc<RwLock<SecretRedactor>>,
    stream_state: Arc<Mutex<StreamRedactorState>>,
    defer_root_exit: bool,
}

impl RuntimeEventSink for HarnessEventSink {
    fn emit(&self, event: RuntimeEvent) {
        let redactor = current_redactor(&self.vault, &self.fallback_redactor);
        match event {
            RuntimeEvent::ProcessStarted { pid, program, argv } => {
                let ev = ExecEvent::ProcessStarted { pid, program, argv }.redacted(&redactor);
                let _ = self.events_tx.send(ev);
            }
            RuntimeEvent::ProcessExited { pid, code } => {
                if let Ok(mut guard) = self.stream_state.lock()
                    && pid == guard.root_pid()
                {
                    if self.defer_root_exit {
                        return;
                    }
                    guard.flush_tails();
                    if !guard.mark_root_exited() {
                        return;
                    }
                }
                let ev = ExecEvent::ProcessExited { pid, code }.redacted(&redactor);
                let _ = self.events_tx.send(ev);
            }
            RuntimeEvent::VfsChanged { .. } => {
                // VirtualRoot::set_change_callback already emits ExecEvent::VfsChanged for all
                // VFS mutations (shell, Wasm, host bridges, and tool calls), avoiding duplicates.
            }
            RuntimeEvent::BridgeInvoked { bridge, exit_code } => {
                let ev = ExecEvent::BridgeInvoked { bridge, exit_code }.redacted(&redactor);
                let _ = self.events_tx.send(ev);
            }
        }
    }
}

fn ensure_vfs_dir_if_writable(
    vfs: &VirtualRoot,
    root_ctx: &ProcessContextInfo,
    dir: &VfsPath,
) -> Result<(), VfsError> {
    if dir.as_str() == "/" {
        return Ok(());
    }
    let mut cur = VfsPath::root();
    for seg in dir.as_str().split('/').filter(|s| !s.is_empty()) {
        cur = cur.join(seg)?;
        match vfs.stat_with_ctx(root_ctx, &cur, true) {
            Ok(meta) => {
                if meta.file_type != FileType::Dir {
                    return Err(VfsError::NotADirectory(cur.to_string()));
                }
            }
            Err(VfsError::NotFound(_)) => match vfs.mkdir_with_ctx(root_ctx, &cur, 0o755) {
                Ok(()) | Err(VfsError::AlreadyExists(_)) => {}
                Err(VfsError::ReadOnly(_)) => return Ok(()),
                Err(e) => return Err(e),
            },
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn seed_home_mount_if_missing(
    vfs: &VirtualRoot,
    root_ctx: &ProcessContextInfo,
    home_vfs_path: &VfsPath,
    dest: &HostMount,
    uid: u32,
    gid: u32,
) -> Result<(), VfsError> {
    copy_vfs_subtree_to_host_if_missing(
        vfs,
        root_ctx,
        home_vfs_path,
        &VfsPath::root(),
        dest,
        uid,
        gid,
    )
}

fn copy_vfs_subtree_to_host_if_missing(
    vfs: &VirtualRoot,
    root_ctx: &ProcessContextInfo,
    src_abs: &VfsPath,
    dst_rel: &VfsPath,
    dest: &HostMount,
    uid: u32,
    gid: u32,
) -> Result<(), VfsError> {
    let Ok(entries) = vfs.read_dir_with_ctx(root_ctx, src_abs) else {
        return Ok(());
    };
    for entry in entries {
        let src_child = src_abs.join(&entry.name)?;
        let dst_child = dst_rel.join(&entry.name)?;
        let meta = vfs.stat_with_ctx(root_ctx, &src_child, false)?;
        match meta.file_type {
            FileType::Dir => {
                match dest.mkdir(&dst_child, meta.mode) {
                    Ok(()) | Err(VfsError::AlreadyExists(_)) => {}
                    Err(e) => return Err(e),
                }
                let _ = dest.set_owner(&dst_child, uid, gid);
                copy_vfs_subtree_to_host_if_missing(
                    vfs, root_ctx, &src_child, &dst_child, dest, uid, gid,
                )?;
            }
            FileType::File => {
                if dest.stat(&dst_child, false).is_ok() {
                    continue;
                }
                let mut src_f = vfs.open_with_ctx(
                    root_ctx,
                    &src_child,
                    OpenFlags {
                        read: true,
                        ..Default::default()
                    },
                )?;
                let mut bytes = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = src_f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&buf[..n]);
                }
                let mut dst_f = dest.open(
                    &dst_child,
                    OpenFlags {
                        read: true,
                        write: true,
                        create: true,
                        truncate: true,
                        ..Default::default()
                    },
                )?;
                let mut written = 0usize;
                while written < bytes.len() {
                    let n = dst_f.write(&bytes[written..])?;
                    if n == 0 {
                        break;
                    }
                    written += n;
                }
                let _ = dest.set_mode(&dst_child, meta.mode);
                let _ = dest.set_owner(&dst_child, uid, gid);
            }
            _ => {}
        }
    }
    Ok(())
}

fn seed_home_mount(
    vfs: &VirtualRoot,
    root_ctx: &ProcessContextInfo,
    home_vfs_path: &VfsPath,
    dest: &MemoryMount,
    uid: u32,
    gid: u32,
) -> Result<(), VfsError> {
    dest.set_owner(&VfsPath::root(), uid, gid)?;
    dest.set_mode(&VfsPath::root(), 0o755)?;
    copy_vfs_subtree_to_mem(
        vfs,
        root_ctx,
        home_vfs_path,
        &VfsPath::root(),
        dest,
        uid,
        gid,
    )
}

fn copy_vfs_subtree_to_mem(
    vfs: &VirtualRoot,
    root_ctx: &ProcessContextInfo,
    src_abs: &VfsPath,
    dst_rel: &VfsPath,
    dest: &MemoryMount,
    uid: u32,
    gid: u32,
) -> Result<(), VfsError> {
    let Ok(entries) = vfs.read_dir_with_ctx(root_ctx, src_abs) else {
        return Ok(());
    };
    for entry in entries {
        let src_child = src_abs.join(&entry.name)?;
        let dst_child = dst_rel.join(&entry.name)?;
        let meta = vfs.stat_with_ctx(root_ctx, &src_child, false)?;
        match meta.file_type {
            FileType::Dir => {
                match dest.mkdir(&dst_child, meta.mode) {
                    Ok(()) | Err(VfsError::AlreadyExists(_)) => {}
                    Err(e) => return Err(e),
                }
                dest.set_owner(&dst_child, uid, gid)?;
                copy_vfs_subtree_to_mem(vfs, root_ctx, &src_child, &dst_child, dest, uid, gid)?;
            }
            FileType::File => {
                let mut src_f = vfs.open_with_ctx(
                    root_ctx,
                    &src_child,
                    OpenFlags {
                        read: true,
                        ..Default::default()
                    },
                )?;
                let mut bytes = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = src_f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&buf[..n]);
                }
                let mut dst_f = dest.open(
                    &dst_child,
                    OpenFlags {
                        write: true,
                        create: true,
                        truncate: true,
                        mode: meta.mode,
                        ..Default::default()
                    },
                )?;
                if !bytes.is_empty() {
                    dst_f.write(&bytes)?;
                }
                dst_f.flush()?;
                dest.set_mode(&dst_child, meta.mode)?;
                dest.set_owner(&dst_child, uid, gid)?;
            }
            FileType::Symlink => {
                if let Ok(target) = vfs.readlink_with_ctx(root_ctx, &src_child) {
                    let _ = dest.symlink(&target, &dst_child);
                    let _ = dest.set_owner(&dst_child, uid, gid);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Auto-discover a pack directory on disk by `pack_id` across `POTEMKIN_PACKS_DIR`,
/// workspace `packs/cache/dist/<id>`, `./packs/<id>`, and executable-relative paths.
pub fn discover_pack_dir(pack_id: &str) -> Option<PathBuf> {
    if pack_id.is_empty()
        || pack_id.contains('/')
        || pack_id.contains('\\')
        || pack_id.contains('\0')
    {
        return None;
    }

    let mut candidates = Vec::new();
    if let Some(env_dir) = std::env::var_os("POTEMKIN_PACKS_DIR") {
        let base = PathBuf::from(env_dir);
        candidates.push(base.join(pack_id));
        candidates.push(base);
    }
    candidates.push(
        PathBuf::from("packs")
            .join("cache")
            .join("dist")
            .join(pack_id),
    );
    candidates.push(PathBuf::from("packs").join(pack_id));
    candidates.push(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("packs")
            .join("cache")
            .join("dist")
            .join(pack_id),
    );
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push(exe_dir.join("packs").join(pack_id));
        candidates.push(
            exe_dir
                .join("..")
                .join("share")
                .join("potemkin")
                .join("packs")
                .join(pack_id),
        );
    }

    for cand in candidates {
        let manifest_path = cand.join("manifest.json");
        if manifest_path.is_file()
            && let Ok(bytes) = std::fs::read(&manifest_path)
            && let Ok(manifest) = PackLoader::parse_manifest(&bytes)
            && manifest.id == pack_id
        {
            return Some(cand);
        }
    }
    None
}
