//! Modular Wasm tool pack manifests, SHA-256 verification, `.cwasm` caching,
//! read-only overlay mounting, and lazy multi-call `argv[0]` command dispatch.

mod archive;

use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use potemkin_runtime::{
    CommandProvider, CommandRegistry, ExitStatus, ProcessContext, RuntimeError, WasmEngine,
    WasmFormat, WasmRunner, detect_wasm_format,
};
use potemkin_vfs::{FileType, OpenFlags, ProcessContextInfo, VfsError, VfsPath, VirtualRoot};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// WASI ABI target for a pack binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WasiTarget {
    Wasip1,
    Wasip2,
}

/// Binary artifact entry inside a [`PackManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackBinary {
    pub id: String,
    pub rel_path: String,
    pub sha256: String,
    pub target: WasiTarget,
    pub symlinks: Vec<String>,
}

/// Read-only filesystem overlay archive entry inside a [`PackManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackOverlay {
    pub vfs_mount_point: VfsPath,
    pub archive_rel_path: String,
    pub sha256: String,
}

/// Manifest describing a modular Wasm tool pack (`coreutils`, `python`, `audio`, `ffmpeg`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackManifest {
    pub id: String,
    pub version: String,
    pub license: String,
    pub binaries: Vec<PackBinary>,
    pub overlays: Vec<PackOverlay>,
}

/// Summary report returned by [`PackLoader::load_from_dir_with_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackLoadReport {
    pub pack_id: String,
    pub registered_commands: Vec<String>,
    pub cwasm_cache_hits: usize,
    pub cwasm_cache_misses: usize,
    pub mounted_overlays: Vec<VfsPath>,
}

/// Errors produced when loading, verifying, or mounting tool packs.
#[derive(Debug, Error)]
pub enum PackError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid pack manifest JSON: {0}")]
    ManifestParse(#[from] serde_json::Error),
    #[error("SHA-256 mismatch for {artifact}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        artifact: String,
        expected: String,
        actual: String,
    },
    #[error("invalid pack path: {0}")]
    InvalidPath(String),
    #[error("invalid pack overlay archive: {0}")]
    InvalidArchive(String),
    #[error("VFS error: {0}")]
    Vfs(#[from] VfsError),
    #[error("runtime error: {0}")]
    Runtime(#[from] potemkin_runtime::RuntimeError),
    #[error("unsupported pack operation: {0}")]
    Unsupported(String),
}

/// Verifies and mounts [`PackManifest`] artifacts into a sandbox (Phase 3 `P3.1`–`P3.3`).
#[derive(Clone, Debug)]
pub struct PackLoader {
    cache_dir: Option<PathBuf>,
    worker_threads: usize,
}

impl Default for PackLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl PackLoader {
    /// Construct a [`PackLoader`] with no disk `.cwasm` cache directory.
    pub fn new() -> Self {
        Self {
            cache_dir: None,
            worker_threads: 2,
        }
    }

    /// Construct a [`PackLoader`] storing precompiled `.cwasm` artifacts under `cache_dir`.
    pub fn with_cache_dir(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: Some(cache_dir.into()),
            worker_threads: 2,
        }
    }

    /// Configure the Wasm worker concurrency budget for registered [`CommandProvider`]s.
    pub fn with_worker_threads(mut self, worker_threads: usize) -> Self {
        self.worker_threads = worker_threads.max(1);
        self
    }

    /// Return the configured `.cwasm` cache directory, if any.
    pub fn cache_dir(&self) -> Option<&Path> {
        self.cache_dir.as_deref()
    }

    /// Parse a JSON [`PackManifest`].
    pub fn parse_manifest(json_bytes: &[u8]) -> Result<PackManifest, PackError> {
        Ok(serde_json::from_slice(json_bytes)?)
    }

    /// Verify exact SHA-256 digest (hex-encoded) of `bytes` for `artifact`.
    pub fn verify_sha256(
        artifact: &str,
        bytes: &[u8],
        expected_hex: &str,
    ) -> Result<(), PackError> {
        let digest = Sha256::digest(bytes);
        let actual = hex::encode(digest);
        if actual.eq_ignore_ascii_case(expected_hex) {
            Ok(())
        } else {
            Err(PackError::ChecksumMismatch {
                artifact: artifact.to_owned(),
                expected: expected_hex.to_owned(),
                actual,
            })
        }
    }

    /// Verify, precompile/cache `.cwasm`, mount overlays & symlinks, and register lazy
    /// multi-call [`CommandProvider`]s for every binary and applet in `manifest`.
    pub fn load_from_dir(
        &self,
        pack_dir: &Path,
        manifest: &PackManifest,
        engine: &WasmEngine,
        vfs: &VirtualRoot,
        registry: &CommandRegistry,
    ) -> Result<(), PackError> {
        let _ = self.load_from_dir_with_report(pack_dir, manifest, engine, vfs, registry)?;
        Ok(())
    }

    /// Same as [`PackLoader::load_from_dir`], returning a [`PackLoadReport`] with cache & mount details.
    pub fn load_from_dir_with_report(
        &self,
        pack_dir: &Path,
        manifest: &PackManifest,
        engine: &WasmEngine,
        vfs: &VirtualRoot,
        registry: &CommandRegistry,
    ) -> Result<PackLoadReport, PackError> {
        let canonical_pack_dir = std::fs::canonicalize(pack_dir)?;

        // Phase 1: Validate all manifest paths/symlinks, read artifacts, and verify SHA-256 digests
        // before mutating VFS or CommandRegistry.
        let mut verified_binaries = Vec::with_capacity(manifest.binaries.len());
        for bin in &manifest.binaries {
            validate_binary_id(&bin.id)?;
            let rel = validate_rel_path("binary.rel_path", &bin.rel_path)?;
            let mut parsed_symlinks = Vec::with_capacity(bin.symlinks.len());
            for sym in &bin.symlinks {
                parsed_symlinks.push(parse_symlink_spec(sym)?);
            }

            let bytes = read_confined_file(&canonical_pack_dir, &rel)?;
            Self::verify_sha256(&bin.id, &bytes, &bin.sha256)?;

            let format = detect_wasm_format(&bytes)?;
            let target_matches = match (bin.target, format) {
                (WasiTarget::Wasip1, WasmFormat::CoreModule)
                | (WasiTarget::Wasip2, WasmFormat::Component) => true,
                (WasiTarget::Wasip1, WasmFormat::Component)
                | (WasiTarget::Wasip2, WasmFormat::CoreModule) => false,
            };
            if !target_matches {
                return Err(PackError::Runtime(potemkin_runtime::RuntimeError::Wasm(
                    format!(
                        "binary `{}` target {:?} does not match detected Wasm format {:?}",
                        bin.id, bin.target, format
                    ),
                )));
            }

            verified_binaries.push(VerifiedBinary {
                id: bin.id.clone(),
                sha256_lower: bin.sha256.to_ascii_lowercase(),
                format,
                bytes: Arc::<[u8]>::from(bytes),
                symlinks: parsed_symlinks,
            });
        }

        let mut verified_overlays = Vec::with_capacity(manifest.overlays.len());
        for overlay in &manifest.overlays {
            let rel = validate_rel_path("overlay.archive_rel_path", &overlay.archive_rel_path)?;
            let bytes = read_confined_file(&canonical_pack_dir, &rel)?;
            Self::verify_sha256(&overlay.archive_rel_path, &bytes, &overlay.sha256)?;
            let ro_mount = archive::load_overlay_mount(&overlay.archive_rel_path, &bytes)?;
            verified_overlays.push((overlay.vfs_mount_point.clone(), Arc::new(ro_mount)));
        }

        let mut report = PackLoadReport {
            pack_id: manifest.id.clone(),
            ..Default::default()
        };

        // Phase 2: Precompile & cache `.cwasm` artifacts (hitting cache on subsequent loads).
        for bin in &verified_binaries {
            let cache_hit = self.ensure_cwasm_cached(engine, bin)?;
            if cache_hit {
                report.cwasm_cache_hits += 1;
            } else if self.cache_dir.is_some() {
                report.cwasm_cache_misses += 1;
            }
        }

        let root_ctx = ProcessContextInfo {
            pid: 1,
            uid: 0,
            gid: 0,
            umask: 0,
            cwd: VfsPath::root(),
            open_fds: Vec::new(),
        };

        // Phase 3: Mount read-only overlays.
        for (mount_point, ro_mount) in verified_overlays {
            if let Some(parent) = mount_point.parent()
                && parent.as_str() != "/"
            {
                ensure_vfs_dir_if_writable(vfs, &root_ctx, &parent)?;
            }
            vfs.mount(mount_point.clone(), ro_mount)?;
            report.mounted_overlays.push(mount_point);
        }

        // Phase 4: Mount executable stubs, VFS symlinks, and lazy multi-call CommandProviders.
        let shared_runner = Arc::new(WasmRunner::new(engine.clone(), self.worker_threads));
        let usr_bin = VfsPath::new("/usr/bin")?;
        ensure_vfs_dir_if_writable(vfs, &root_ctx, &usr_bin)?;

        for bin in verified_binaries {
            let bin_vfs_path = usr_bin.join(&bin.id)?;
            write_executable_stub(vfs, &root_ctx, &bin_vfs_path, &bin.bytes)?;

            let primary_provider: Arc<dyn CommandProvider> = Arc::new(PackCommandProvider {
                applet_name: bin.id.clone(),
                wasm_bytes: Arc::clone(&bin.bytes),
                runner: Arc::clone(&shared_runner),
            });
            registry.register_provider(primary_provider);
            report.registered_commands.push(bin.id.clone());

            for (link_vfs_path, applet_name) in bin.symlinks {
                if let Some(parent) = link_vfs_path.parent()
                    && parent.as_str() != "/"
                {
                    ensure_vfs_dir_if_writable(vfs, &root_ctx, &parent)?;
                }
                if link_vfs_path != bin_vfs_path {
                    if vfs.stat_with_ctx(&root_ctx, &link_vfs_path, false).is_ok() {
                        vfs.unlink_with_ctx(&root_ctx, &link_vfs_path)?;
                    }
                    vfs.symlink_with_ctx(&root_ctx, bin_vfs_path.as_str(), &link_vfs_path)?;
                }

                let applet_provider: Arc<dyn CommandProvider> = Arc::new(PackCommandProvider {
                    applet_name: applet_name.clone(),
                    wasm_bytes: Arc::clone(&bin.bytes),
                    runner: Arc::clone(&shared_runner),
                });
                registry.register_provider(applet_provider);
                report.registered_commands.push(applet_name);
            }
        }

        Ok(report)
    }

    fn ensure_cwasm_cached(
        &self,
        engine: &WasmEngine,
        bin: &VerifiedBinary,
    ) -> Result<bool, PackError> {
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        let Some(cache_dir) = &self.cache_dir else {
            // Fall back to WasmEngine's own configured cache_dir if present.
            let _ = engine.write_cwasm_cache(&bin.bytes)?;
            return Ok(false);
        };

        std::fs::create_dir_all(cache_dir)?;
        let filename = format!("{}_{}.cwasm", engine.engine_fingerprint(), bin.sha256_lower);
        let dest = cache_dir.join(&filename);
        if dest.exists() {
            if is_valid_cwasm_file(&dest, bin.format) {
                return Ok(true);
            }
            let _ = std::fs::remove_file(&dest);
        }

        let serialized = match bin.format {
            WasmFormat::CoreModule => engine
                .compile_module(&bin.bytes)?
                .serialize()
                .map_err(|e| potemkin_runtime::RuntimeError::Wasm(e.to_string()))?,
            WasmFormat::Component => engine
                .compile_component(&bin.bytes)?
                .serialize()
                .map_err(|e| potemkin_runtime::RuntimeError::Wasm(e.to_string()))?,
        };
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = cache_dir.join(format!("{filename}.tmp.{}.{seq}", std::process::id()));
        std::fs::write(&tmp, serialized)?;
        std::fs::rename(&tmp, &dest)?;
        Ok(false)
    }
}

struct VerifiedBinary {
    id: String,
    sha256_lower: String,
    format: WasmFormat,
    bytes: Arc<[u8]>,
    symlinks: Vec<(VfsPath, String)>,
}

struct PackCommandProvider {
    applet_name: String,
    wasm_bytes: Arc<[u8]>,
    runner: Arc<WasmRunner>,
}

impl CommandProvider for PackCommandProvider {
    fn name(&self) -> &str {
        &self.applet_name
    }

    fn execute<'life0, 'async_trait>(
        &'life0 self,
        mut ctx: ProcessContext,
    ) -> Pin<Box<dyn Future<Output = Result<ExitStatus, RuntimeError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            ctx.argv0 = normalize_applet_argv0(&ctx.argv0, &self.applet_name);
            let out = self
                .runner
                .run_bytes(&self.wasm_bytes, &ctx, Vec::new(), None)
                .await?;
            Ok(out.status)
        })
    }
}

fn is_valid_cwasm_file(path: &Path, expected_format: WasmFormat) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return false;
    }
    // ELFCLASS64, ELFOSABI_WASMTIME (200), EI_ABIVERSION (0)
    if bytes[4] != 2 || bytes[7] != 200 || bytes[8] != 0 {
        return false;
    }
    let little_endian = match bytes[5] {
        1 => true,
        2 => false,
        _ => return false,
    };
    let read_u16 = |off: usize| -> Option<u16> {
        let arr: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
        Some(if little_endian {
            u16::from_le_bytes(arr)
        } else {
            u16::from_be_bytes(arr)
        })
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let arr: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
        Some(if little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        })
    };
    let read_u64 = |off: usize| -> Option<u64> {
        let arr: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
        Some(if little_endian {
            u64::from_le_bytes(arr)
        } else {
            u64::from_be_bytes(arr)
        })
    };

    let Some(e_flags) = read_u32(48) else {
        return false;
    };
    let expected_flag = match expected_format {
        WasmFormat::CoreModule => 1u32 << 0,
        WasmFormat::Component => 1u32 << 1,
    };
    if (e_flags & expected_flag) == 0 {
        return false;
    }

    let (Some(e_shoff), Some(e_shentsize), Some(e_shnum)) =
        (read_u64(40), read_u16(58), read_u16(60))
    else {
        return false;
    };
    if e_shentsize < 64 || e_shnum == 0 {
        return false;
    }
    let Some(sh_bytes) = u64::from(e_shentsize).checked_mul(u64::from(e_shnum)) else {
        return false;
    };
    let Some(sh_end) = e_shoff.checked_add(sh_bytes) else {
        return false;
    };
    if sh_end > bytes.len() as u64 {
        return false;
    }

    bytes.windows(16).any(|w| w == b".wasmtime.engine")
}

fn normalize_applet_argv0(argv0: &str, applet_name: &str) -> String {
    if argv0.is_empty() {
        return applet_name.to_owned();
    }
    if argv0.contains('/') {
        let base = argv0.rsplit('/').next().unwrap_or(applet_name);
        if base.is_empty() {
            return applet_name.to_owned();
        }
        return base.to_owned();
    }
    argv0.to_owned()
}

fn validate_binary_id(id: &str) -> Result<(), PackError> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains('/')
        || id.contains('\\')
        || id.contains('\0')
        || id.chars().any(char::is_whitespace)
    {
        return Err(PackError::InvalidPath(format!("invalid binary id: {id:?}")));
    }
    Ok(())
}

fn validate_rel_path(field: &str, raw: &str) -> Result<PathBuf, PackError> {
    if raw.is_empty() {
        return Err(PackError::InvalidPath(format!("{field} cannot be empty")));
    }
    if raw.contains('\0') || raw.contains('\\') {
        return Err(PackError::InvalidPath(format!(
            "{field} contains invalid path characters: {raw:?}"
        )));
    }
    if raw.starts_with('/') {
        return Err(PackError::InvalidPath(format!(
            "{field} must be relative, got absolute path: {raw:?}"
        )));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(PackError::InvalidPath(format!(
            "{field} cannot contain Windows drive prefix: {raw:?}"
        )));
    }

    let mut clean = PathBuf::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(PackError::InvalidPath(format!(
                "{field} contains invalid path segment in {raw:?}"
            )));
        }
        clean.push(seg);
    }

    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(PackError::InvalidPath(format!(
                "{field} must contain only normal relative components: {raw:?}"
            )));
        }
    }

    Ok(clean)
}

fn parse_symlink_spec(raw: &str) -> Result<(VfsPath, String), PackError> {
    let rel = validate_rel_path("binary.symlinks", raw)?;
    let _ = rel;
    let vfs_path = if raw.contains('/') {
        VfsPath::new(&format!("/{raw}"))?
    } else {
        VfsPath::new(&format!("/usr/bin/{raw}"))?
    };
    let applet_name = vfs_path
        .file_name()
        .ok_or_else(|| PackError::InvalidPath(format!("missing applet name in {raw:?}")))?
        .to_owned();
    Ok((vfs_path, applet_name))
}

fn read_confined_file(canonical_pack_dir: &Path, rel: &Path) -> Result<Vec<u8>, PackError> {
    let joined = canonical_pack_dir.join(rel);
    let canonical_target = std::fs::canonicalize(&joined)?;
    if !canonical_target.starts_with(canonical_pack_dir) {
        return Err(PackError::InvalidPath(format!(
            "artifact escapes pack directory: {}",
            rel.display()
        )));
    }
    Ok(std::fs::read(&canonical_target)?)
}

fn ensure_vfs_dir_if_writable(
    vfs: &VirtualRoot,
    root_ctx: &ProcessContextInfo,
    dir: &VfsPath,
) -> Result<(), PackError> {
    if dir.as_str() == "/" {
        return Ok(());
    }
    let mut cur = VfsPath::root();
    for seg in dir.as_str().split('/').filter(|s| !s.is_empty()) {
        cur = cur.join(seg)?;
        match vfs.stat_with_ctx(root_ctx, &cur, true) {
            Ok(meta) => {
                if meta.file_type != FileType::Dir {
                    return Err(PackError::Vfs(VfsError::NotADirectory(cur.to_string())));
                }
            }
            Err(VfsError::NotFound(_)) => match vfs.mkdir_with_ctx(root_ctx, &cur, 0o755) {
                Ok(()) | Err(VfsError::AlreadyExists(_)) => {}
                Err(VfsError::ReadOnly(_)) => return Ok(()),
                Err(e) => return Err(PackError::Vfs(e)),
            },
            Err(e) => return Err(PackError::Vfs(e)),
        }
    }
    Ok(())
}

fn write_executable_stub(
    vfs: &VirtualRoot,
    root_ctx: &ProcessContextInfo,
    bin_path: &VfsPath,
    wasm_bytes: &[u8],
) -> Result<(), PackError> {
    if let Ok(meta) = vfs.stat_with_ctx(root_ctx, bin_path, false)
        && meta.file_type == FileType::Symlink
    {
        vfs.unlink_with_ctx(root_ctx, bin_path)?;
    }
    let stub = &wasm_bytes[..wasm_bytes.len().min(8)];
    let mut file = vfs.open_with_ctx(
        root_ctx,
        bin_path,
        OpenFlags {
            write: true,
            create: true,
            truncate: true,
            mode: 0o755,
            ..Default::default()
        },
    )?;
    let _ = file.write(stub)?;
    drop(file);
    vfs.set_mode_with_ctx(root_ctx, bin_path, 0o755)?;
    Ok(())
}
