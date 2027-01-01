//! Ergonomic embedder facade for Potemkin faux-Linux sandboxes and AI harnesses.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use potemkin_harness::discover_pack_dir;
use potemkin_vault::EnvPolicy;
use thiserror::Error;
use tokio::sync::broadcast;

#[cfg(all(feature = "system-audio", not(target_arch = "wasm32")))]
pub use potemkin_audio::CpalAudioBackend;
pub use potemkin_audio::{
    AudioBackend, AudioDeviceInfo, AudioDeviceKind, AudioError, AudioPolicy, AudioStreamSpec,
    CaptureAudioBackend, CapturedAudioClip, NullAudioBackend, PlaybackStats, decode_wav,
    encode_wav, generate_sine_wave,
};
pub use potemkin_harness::{
    ExecEvent, HarnessError, HarnessSession, MountKind, MountSpec, SandboxStorage, SessionConfig,
    ToolDefinition,
};
pub use potemkin_net::{AllowlistPolicy, DefaultDenyPolicy, NetworkPolicy};
pub use potemkin_packs::{PackError, PackLoader, PackManifest};
pub use potemkin_runtime::bridges;
pub use potemkin_runtime::bridges::{
    BlenderBridge, BlenderBridgeConfig, ExternalBinaryBridge, FaberRpcBridge, FaberRpcClient,
    MockFaberRpcClient,
};
pub use potemkin_runtime::{
    CommandProvider, ExecLimits, ExecOutput, ExitStatus, HostBridgePolicy, HostCommandBridge,
    RuntimeError,
};
pub use potemkin_vault::{
    GlobalProfile, SandboxVault, SecretMetadata, SecretRedactor, SecretVisibility, VaultError,
    VaultLockMode,
};
pub use potemkin_vfs::{Metadata, VfsError, VfsPath, VirtualRoot};

/// Errors produced by [`PotemkinBuilder`] or [`PotemkinSession`].
#[derive(Debug, Error)]
pub enum PotemkinError {
    #[error("VFS error: {0}")]
    Vfs(#[from] VfsError),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("harness error: {0}")]
    Harness(#[from] HarnessError),
}

impl From<PackError> for PotemkinError {
    fn from(err: PackError) -> Self {
        Self::Harness(HarnessError::Pack(err))
    }
}

/// Declarative Wasm tool pack preset or directory source for [`PotemkinBuilder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pack {
    Bash,
    Coreutils,
    Text,
    Archive,
    Python3,
    AudioTools,
    Ffmpeg,
    Dir(PathBuf),
    Manifest(PackManifest),
}

/// Type alias for [`Pack`].
pub type PackPreset = Pack;

impl Pack {
    /// Core POSIX userland pack (`uutils-coreutils`).
    pub fn coreutils() -> Self {
        Self::Coreutils
    }

    /// Real Bash-compatible shell pack (`brush-core` + `brush-builtins` compiled to `bash.wasm`).
    pub fn bash() -> Self {
        Self::Bash
    }

    /// Text processing & search pack (`find`, `xargs`, `grep`, `sed`, `awk`, `diff`, `jq`).
    pub fn text() -> Self {
        Self::Text
    }

    /// Archive compression pack (`tar`, `gzip`, `gunzip`, `zcat`, `zip`, `unzip`).
    pub fn archive() -> Self {
        Self::Archive
    }

    /// CPython 3.14 WASI runtime & stdlib pack (`python3`, `python`).
    pub fn python3() -> Self {
        Self::Python3
    }

    /// Pure-Rust audio inspection & processing CLI pack (`symphonia`/`hound`/`rubato`).
    pub fn audio_tools() -> Self {
        Self::AudioTools
    }

    /// Optional FFmpeg WASI pack.
    pub fn ffmpeg() -> Self {
        Self::Ffmpeg
    }

    /// Load a pack from a local directory containing `manifest.json` and artifacts.
    pub fn from_dir(dir: impl Into<PathBuf>) -> Self {
        Self::Dir(dir.into())
    }

    /// Load a pack from an already-parsed [`PackManifest`] (auto-discovering its directory).
    pub fn manifest(manifest: PackManifest) -> Self {
        Self::Manifest(manifest)
    }

    fn preset_id(&self) -> Option<&'static str> {
        match self {
            Self::Bash => Some("bash"),
            Self::Coreutils => Some("coreutils"),
            Self::Text => Some("text"),
            Self::Archive => Some("archive"),
            Self::Python3 => Some("python"),
            Self::AudioTools => Some("audio"),
            Self::Ffmpeg => Some("ffmpeg"),
            Self::Dir(_) | Self::Manifest(_) => None,
        }
    }
}

impl From<PackManifest> for Pack {
    fn from(manifest: PackManifest) -> Self {
        Self::Manifest(manifest)
    }
}

/// Convenience constructors for common [`NetworkPolicy`] configurations.
#[derive(Debug, Default)]
pub struct NetworkPresets;

impl NetworkPresets {
    /// Default-deny policy blocking all outbound DNS, socket, and HTTP/HTTPS traffic.
    pub fn offline() -> DefaultDenyPolicy {
        DefaultDenyPolicy::new()
    }

    /// Allowlist policy permitting traffic only to the specified domains (exact hosts like
    /// `"api.example.com"` or wildcard subdomains like `"*.example.com"`), with SSRF protection
    /// enabled against loopback, link-local, and private IP ranges.
    pub fn allow_domains<I, S>(domains: I) -> AllowlistPolicy
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut policy = AllowlistPolicy::new();
        for domain in domains {
            let trimmed = domain.as_ref().trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with("*.") {
                policy = policy.allow_wildcard_domain(trimmed);
            } else if let Some(stripped) = trimmed.strip_prefix('.') {
                policy = policy.allow_wildcard_domain(stripped);
            } else {
                policy = policy.allow_host(trimmed);
            }
        }
        policy
    }
}

/// Entry point for constructing Potemkin sandbox sessions.
#[derive(Debug, Default)]
pub struct Potemkin;

impl Potemkin {
    /// Start configuring a new sandbox session.
    pub fn builder() -> PotemkinBuilder {
        PotemkinBuilder::new()
    }
}

struct PendingMount {
    vfs_raw: String,
    host_path: PathBuf,
    kind: MountKind,
}

struct PendingSecret {
    name: String,
    value: String,
    visibility: SecretVisibility,
}

/// Fluent builder configuring mounts, env/secrets, network policy, packs, and host bridges.
pub struct PotemkinBuilder {
    user: String,
    mounts: Vec<PendingMount>,
    global_profile: Option<GlobalProfile>,
    vault: Option<Arc<SandboxVault>>,
    env_overrides: Vec<(String, String)>,
    host_env_picks: Vec<(String, String)>,
    secrets: Vec<PendingSecret>,
    network: Option<Arc<dyn NetworkPolicy>>,
    limits: ExecLimits,
    storage: SandboxStorage,
    packs: Vec<PackManifest>,
    pack_presets: Vec<Pack>,
    cache_dir: Option<PathBuf>,
    host_bridges: BTreeMap<String, Arc<dyn HostCommandBridge>>,
    audio_backend: Option<Arc<dyn AudioBackend>>,
    audio_policy: AudioPolicy,
}

impl Default for PotemkinBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PotemkinBuilder {
    pub fn new() -> Self {
        Self {
            user: String::from("user"),
            mounts: Vec::new(),
            global_profile: None,
            vault: None,
            env_overrides: Vec::new(),
            host_env_picks: Vec::new(),
            secrets: Vec::new(),
            network: None,
            limits: ExecLimits::default(),
            storage: SandboxStorage::default(),
            packs: Vec::new(),
            pack_presets: Vec::new(),
            cache_dir: None,
            host_bridges: BTreeMap::new(),
            audio_backend: None,
            audio_policy: AudioPolicy::default(),
        }
    }

    pub fn user(mut self, name: impl Into<String>) -> Self {
        self.user = name.into();
        self
    }

    pub fn mount_ro(mut self, vfs: impl Into<String>, host: impl AsRef<Path>) -> Self {
        self.mounts.push(PendingMount {
            vfs_raw: vfs.into(),
            host_path: host.as_ref().to_path_buf(),
            kind: MountKind::ReadOnly,
        });
        self
    }

    pub fn mount_rw(mut self, vfs: impl Into<String>, host: impl AsRef<Path>) -> Self {
        self.mounts.push(PendingMount {
            vfs_raw: vfs.into(),
            host_path: host.as_ref().to_path_buf(),
            kind: MountKind::ReadWrite,
        });
        self
    }

    pub fn with_global_profile(mut self, profile: GlobalProfile) -> Self {
        self.global_profile = Some(profile);
        self
    }

    pub fn with_vault(mut self, vault: Arc<SandboxVault>) -> Self {
        self.vault = Some(vault);
        self
    }

    pub fn env(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.env_overrides.push((key.into(), val.into()));
        self
    }

    pub fn env_from_host(mut self, key: impl Into<String>) -> Self {
        let k = key.into();
        self.host_env_picks.push((k.clone(), k));
        self
    }

    pub fn env_map_from_host(
        mut self,
        host_key: impl Into<String>,
        guest_key: impl Into<String>,
    ) -> Self {
        self.host_env_picks
            .push((host_key.into(), guest_key.into()));
        self
    }

    pub fn secret(
        mut self,
        name: impl Into<String>,
        val: impl Into<String>,
        visibility: SecretVisibility,
    ) -> Self {
        self.secrets.push(PendingSecret {
            name: name.into(),
            value: val.into(),
            visibility,
        });
        self
    }

    pub fn network<P: NetworkPolicy + 'static>(mut self, policy: P) -> Self {
        self.network = Some(Arc::new(policy));
        self
    }

    pub fn network_arc(mut self, policy: Arc<dyn NetworkPolicy>) -> Self {
        self.network = Some(policy);
        self
    }

    pub fn limits(mut self, limits: ExecLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Back the sandbox's writable system dirs (`/home/<user>`, `/tmp`, `/var`, `/workspace`)
    /// directly on a real host directory so files use zero RAM and persist across sessions.
    pub fn sandbox_dir(mut self, root: impl AsRef<Path>) -> Self {
        self.storage = SandboxStorage::DiskBacked {
            root: root.as_ref().to_path_buf(),
            create_dirs: true,
        };
        self
    }

    /// Explicitly configure sandbox storage ([`SandboxStorage::DiskBacked`] or
    /// [`SandboxStorage::InMemory`]).
    pub fn storage(mut self, storage: SandboxStorage) -> Self {
        self.storage = storage;
        self
    }

    /// Disable all artificial execution caps (RAM, timeout, output, process, and subshell depth).
    pub fn unbounded(mut self) -> Self {
        self.limits = ExecLimits::unbounded();
        self
    }

    /// Set or disable (`None`) the per-guest Wasm linear memory ceiling.
    pub fn max_memory_bytes(mut self, limit: Option<usize>) -> Self {
        self.limits.max_memory_bytes = limit;
        self
    }

    /// Set or disable (`None`) the per-invocation wall-clock timeout.
    pub fn wall_timeout(mut self, limit: Option<std::time::Duration>) -> Self {
        self.limits.wall_timeout = limit;
        self
    }

    /// Set or disable (`None`) the combined stdout/stderr capture limit.
    pub fn max_output_bytes(mut self, limit: Option<usize>) -> Self {
        self.limits.max_output_bytes = limit;
        self
    }

    /// Set or disable (`None`) the virtual process count limit.
    pub fn max_processes(mut self, limit: Option<usize>) -> Self {
        self.limits.max_processes = limit;
        self
    }

    /// Set or disable (`None`) the subshell/nested-spawn depth limit.
    pub fn max_subshell_depth(mut self, limit: Option<usize>) -> Self {
        self.limits.max_subshell_depth = limit;
        self
    }

    /// Set the number of concurrent Wasm worker permits.
    pub fn worker_threads(mut self, threads: usize) -> Self {
        self.limits.worker_threads = threads.max(1);
        self
    }

    pub fn with_pack(mut self, pack: PackManifest) -> Self {
        self.packs.push(pack);
        self
    }

    /// Add a [`Pack`] preset or directory pack source.
    pub fn with_pack_preset(mut self, pack: Pack) -> Self {
        self.pack_presets.push(pack);
        self
    }

    /// Load a Wasm tool pack from a directory containing `manifest.json` and `.wasm`/`.tar` files.
    pub fn with_pack_from_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.pack_presets.push(Pack::from_dir(dir.as_ref()));
        self
    }

    /// Configure a persistent `.cwasm` compilation cache directory for faster cold starts.
    pub fn with_cache_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.cache_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    pub fn with_host_bridge<B: HostCommandBridge + 'static>(
        mut self,
        name: impl Into<String>,
        bridge: B,
    ) -> Self {
        self.host_bridges.insert(name.into(), Arc::new(bridge));
        self
    }

    pub fn with_host_bridge_arc(
        mut self,
        name: impl Into<String>,
        bridge: Arc<dyn HostCommandBridge>,
    ) -> Self {
        self.host_bridges.insert(name.into(), bridge);
        self
    }

    /// Attach a custom [`AudioBackend`] for virtual `/usr/bin/{aplay,play,speaker-test,arecord}`.
    pub fn audio_backend<B: AudioBackend + 'static>(mut self, backend: B) -> Self {
        self.audio_backend = Some(Arc::new(backend));
        self
    }

    /// Attach a shared [`AudioBackend`] instance.
    pub fn audio_backend_arc(mut self, backend: Arc<dyn AudioBackend>) -> Self {
        self.audio_backend = Some(backend);
        self
    }

    /// Configure the [`AudioPolicy`] controlling playback, mic capture (default-deny), and gain.
    pub fn audio_policy(mut self, policy: AudioPolicy) -> Self {
        self.audio_policy = policy;
        self
    }

    /// Connect the sandbox's virtual audio commands to the host's default speakers/microphone via
    /// `cpal`.
    #[cfg(all(feature = "system-audio", not(target_arch = "wasm32")))]
    pub fn with_system_audio(mut self) -> Self {
        self.audio_backend = Some(Arc::new(CpalAudioBackend::new()));
        self
    }

    pub async fn build(self) -> Result<PotemkinSession, PotemkinError> {
        let mut mounts = Vec::with_capacity(self.mounts.len());
        for m in self.mounts {
            mounts.push(MountSpec {
                vfs_path: VfsPath::new(&m.vfs_raw)?,
                host_path: m.host_path,
                kind: m.kind,
            });
        }

        let mut env_policy = EnvPolicy::new(self.user.clone());
        if let Some(profile) = self.global_profile {
            env_policy = env_policy.with_global_profile(profile);
        }
        for (k, v) in self.env_overrides {
            env_policy = env_policy.env(k, v);
        }
        for (host_k, guest_k) in self.host_env_picks {
            env_policy = env_policy.env_map_from_host(host_k, guest_k);
        }

        let vault = self.vault.unwrap_or_else(|| Arc::new(SandboxVault::new()));
        if vault.is_locked() {
            return Err(PotemkinError::Vault(VaultError::Locked));
        }
        for s in self.secrets {
            vault.set(&s.name, &s.value, s.visibility)?;
        }

        let mut packs = self.packs;
        let mut pack_dirs = Vec::new();
        for preset in self.pack_presets {
            match preset {
                Pack::Dir(dir) => {
                    let manifest_bytes = std::fs::read(dir.join("manifest.json")).map_err(|e| {
                        PotemkinError::Harness(HarnessError::Pack(PackError::Io(e)))
                    })?;
                    let manifest = PackLoader::parse_manifest(&manifest_bytes)?;
                    pack_dirs.push((dir, manifest));
                }
                Pack::Manifest(m) => {
                    packs.push(m);
                }
                other => {
                    let id = other.preset_id().unwrap_or("unknown");
                    let dir = discover_pack_dir(id).ok_or_else(|| {
                        PotemkinError::Harness(HarnessError::Unsupported(format!(
                            "pack preset '{id}' not found in POTEMKIN_PACKS_DIR or packs/cache/dist/{id}"
                        )))
                    })?;
                    let manifest_bytes = std::fs::read(dir.join("manifest.json")).map_err(|e| {
                        PotemkinError::Harness(HarnessError::Pack(PackError::Io(e)))
                    })?;
                    let manifest = PackLoader::parse_manifest(&manifest_bytes)?;
                    pack_dirs.push((dir, manifest));
                }
            }
        }

        let config = SessionConfig {
            user: self.user,
            limits: self.limits,
            storage: self.storage,
            mounts,
            network: self
                .network
                .unwrap_or_else(|| Arc::new(DefaultDenyPolicy::new())),
            env_policy,
            vault,
            packs,
            pack_dirs,
            cache_dir: self.cache_dir,
            host_bridges: self.host_bridges,
            audio_backend: self
                .audio_backend
                .unwrap_or_else(|| Arc::new(NullAudioBackend)),
            audio_policy: self.audio_policy,
        };

        let harness = HarnessSession::new(config)?;
        Ok(PotemkinSession { harness })
    }
}

/// Active Potemkin sandbox session wrapping [`HarnessSession`].
#[derive(Debug)]
pub struct PotemkinSession {
    harness: HarnessSession,
}

impl PotemkinSession {
    pub fn harness(&self) -> &HarnessSession {
        &self.harness
    }

    pub async fn exec_bash(&self, script: &str) -> Result<ExecOutput, PotemkinError> {
        Ok(self.harness.exec_bash(script).await?)
    }

    pub async fn exec_python(&self, code: &str) -> Result<ExecOutput, PotemkinError> {
        Ok(self.harness.exec_python(code).await?)
    }

    pub fn tool_definitions(&self) -> Vec<ToolDefinition> {
        self.harness.tool_definitions()
    }

    pub async fn call_tool(
        &self,
        name: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, PotemkinError> {
        Ok(self.harness.call_tool(name, args).await?)
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<ExecEvent> {
        self.harness.subscribe_events()
    }

    pub fn cancel_active(&self) {
        self.harness.cancel_active();
    }

    pub fn secret_metadata(&self) -> Result<Vec<SecretMetadata>, PotemkinError> {
        Ok(self.harness.secret_metadata()?)
    }

    pub fn snapshot(&self) -> Result<Vec<u8>, PotemkinError> {
        Ok(self.harness.snapshot()?)
    }

    pub fn restore(&self, data: &[u8]) -> Result<(), PotemkinError> {
        Ok(self.harness.restore(data)?)
    }

    pub fn vfs(&self) -> &Arc<VirtualRoot> {
        self.harness.vfs()
    }

    pub fn limits(&self) -> &ExecLimits {
        self.harness.limits()
    }

    pub async fn shutdown(&self) -> Result<(), PotemkinError> {
        Ok(self.harness.shutdown().await?)
    }
}
