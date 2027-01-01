//! Reference Blender headless CLI bridge (`blender -b <scene.blend> ...`, `P6.5`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use potemkin_vfs::VfsPath;

use super::external::{ArgSchema, ExternalBinaryBridge, FlagRule, FlagValueRule, PositionalRule};
use crate::{ExecOutput, HostBridgePolicy, HostCommandBridge, RuntimeError};

const BLENDER_RENDER_FORMATS: &[&str] = &[
    "TGA",
    "RAWTGA",
    "JPEG",
    "IRIS",
    "IRIZ",
    "AVIRAW",
    "AVIJPEG",
    "PNG",
    "BMP",
    "HDR",
    "TIFF",
    "OPEN_EXR",
    "OPEN_EXR_MULTILAYER",
    "FFMPEG",
    "MPEG",
    "CINEON",
    "DPX",
    "DDS",
    "JP2",
    "WEBP",
];

/// Configuration for [`BlenderBridge`].
#[derive(Clone, Debug)]
pub struct BlenderBridgeConfig {
    pub executable_override: Option<PathBuf>,
    pub extra_search_dirs: Vec<PathBuf>,
    pub allowed_vfs_mounts: Vec<VfsPath>,
    pub allow_python_scripts: bool,
    pub scrubbed_env_allowlist: Vec<String>,
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

impl Default for BlenderBridgeConfig {
    fn default() -> Self {
        let default_mounts: Vec<VfsPath> = ["/workspace", "/home"]
            .into_iter()
            .filter_map(|raw| VfsPath::new(raw).ok())
            .collect();

        Self {
            executable_override: None,
            extra_search_dirs: Vec::new(),
            allowed_vfs_mounts: default_mounts,
            allow_python_scripts: false,
            scrubbed_env_allowlist: Vec::new(),
            timeout: Duration::from_secs(120),
            max_output_bytes: 1024 * 1024,
        }
    }
}

impl BlenderBridgeConfig {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin an explicit `blender` binary path instead of searching `PATH` / standard install dirs.
    pub fn executable(mut self, path: impl Into<PathBuf>) -> Self {
        self.executable_override = Some(path.into());
        self
    }

    /// Append an extra host search directory for `blender` discovery.
    pub fn extra_search_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.extra_search_dirs.push(dir.into());
        self
    }

    /// Set permitted sandbox VFS mount prefixes (defaults to `["/workspace", "/home"]`).
    pub fn allowed_vfs_mounts(mut self, mounts: Vec<VfsPath>) -> Self {
        self.allowed_vfs_mounts = mounts;
        self
    }

    /// Opt in to Blender Python execution flags (`--python`, `-P`, `--python-expr`,
    /// `--python-console`, `--enable-autoexec`). Defaults to `false` (denied).
    pub fn allow_python_scripts(mut self, allow: bool) -> Self {
        self.allow_python_scripts = allow;
        self
    }

    /// Set the scrubbed host env variable allowlist forwarded from sandbox env.
    pub fn scrubbed_env_allowlist(mut self, allowlist: Vec<String>) -> Self {
        self.scrubbed_env_allowlist = allowlist;
        self
    }

    /// Set invocation wall timeout (defaults to 120s).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set maximum captured stdout/stderr bytes (defaults to 1 MiB).
    pub fn max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    /// Build the locked-down [`HostBridgePolicy`] for Blender headless rendering.
    pub fn build_policy(&self) -> HostBridgePolicy {
        let mut allowed_flags: Vec<String> = [
            "-b",
            "--background",
            "-o",
            "--render-output",
            "-f",
            "--render-frame",
            "-F",
            "--render-format",
            "-a",
            "--render-anim",
            "-E",
            "--engine",
            "-t",
            "--threads",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let mut denied_flags: Vec<String> = ["--python-text", "--python-use-system-env", "-y"]
            .into_iter()
            .map(String::from)
            .collect();

        let python_flags = [
            "--python-expr",
            "--python",
            "-P",
            "--python-console",
            "--enable-autoexec",
        ];

        if self.allow_python_scripts {
            allowed_flags.extend(python_flags.into_iter().map(String::from));
        } else {
            denied_flags.extend(python_flags.into_iter().map(String::from));
        }

        HostBridgePolicy {
            allowed_subcommands: Vec::new(),
            allowed_flags,
            denied_flags,
            allowed_vfs_mounts: self.allowed_vfs_mounts.clone(),
            stage_temp_dir: true,
            scrubbed_env_allowlist: self.scrubbed_env_allowlist.clone(),
            timeout: self.timeout,
            max_output_bytes: self.max_output_bytes,
        }
    }

    /// Build the [`ArgSchema`] enforcing `-b` headless flags and a `.blend` scene file.
    pub fn build_arg_schema(&self) -> ArgSchema {
        let mut schema = ArgSchema::new()
            .reject_unknown_flags(true)
            .with_flag_rule(FlagRule::new(["-b", "--background"], FlagValueRule::None))
            .with_flag_rule(FlagRule::new(["-a", "--render-anim"], FlagValueRule::None))
            .with_flag_rule(FlagRule::new(
                ["-o", "--render-output"],
                FlagValueRule::Path,
            ))
            .with_flag_rule(FlagRule::new(
                ["-f", "--render-frame"],
                FlagValueRule::NonEmpty,
            ))
            .with_flag_rule(FlagRule::new(
                ["-F", "--render-format"],
                FlagValueRule::OneOf(
                    BLENDER_RENDER_FORMATS
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect(),
                ),
            ))
            .with_flag_rule(FlagRule::new(["-E", "--engine"], FlagValueRule::NonEmpty))
            .with_flag_rule(FlagRule::new(
                ["-t", "--threads"],
                FlagValueRule::Integer {
                    min: Some(0),
                    max: Some(1024),
                },
            ))
            .with_positional_rule(PositionalRule::PathWithExtensions(vec![String::from(
                "blend",
            )]))
            .with_positional_bounds(1, Some(1));

        if self.allow_python_scripts {
            schema = schema
                .with_flag_rule(FlagRule::new(["-P", "--python"], FlagValueRule::Path))
                .with_flag_rule(FlagRule::new(["--python-expr"], FlagValueRule::NonEmpty))
                .with_flag_rule(FlagRule::new(["--python-console"], FlagValueRule::None))
                .with_flag_rule(FlagRule::new(["--enable-autoexec"], FlagValueRule::None));
        }

        schema
    }
}

/// Headless Blender [`HostCommandBridge`] wrapping [`ExternalBinaryBridge`].
#[derive(Clone, Debug)]
pub struct BlenderBridge {
    inner: ExternalBinaryBridge,
}

impl BlenderBridge {
    /// Discover `blender` across `config.extra_search_dirs`, platform install paths, and `PATH`.
    pub fn discover(config: BlenderBridgeConfig) -> Result<Self, RuntimeError> {
        let policy = config.build_policy();
        let schema = config.build_arg_schema();

        let inner = if let Some(explicit) = &config.executable_override {
            ExternalBinaryBridge::new("blender", explicit, policy)?
        } else {
            let mut search_dirs = config.extra_search_dirs;
            search_dirs.extend(default_blender_search_dirs());
            ExternalBinaryBridge::discover("blender", "blender", &search_dirs, policy)?
        }
        .with_schema(schema);

        Ok(Self { inner })
    }

    /// Construct a [`BlenderBridge`] bound to an explicit executable path.
    pub fn from_binary_path(
        executable: impl AsRef<Path>,
        config: BlenderBridgeConfig,
    ) -> Result<Self, RuntimeError> {
        let policy = config.build_policy();
        let schema = config.build_arg_schema();
        let inner = ExternalBinaryBridge::new("blender", executable, policy)?.with_schema(schema);
        Ok(Self { inner })
    }

    /// Borrow the underlying [`ExternalBinaryBridge`].
    pub fn external(&self) -> &ExternalBinaryBridge {
        &self.inner
    }

    /// Canonical host path to the discovered `blender` binary.
    pub fn executable(&self) -> &Path {
        self.inner.executable()
    }
}

#[async_trait]
impl HostCommandBridge for BlenderBridge {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn policy(&self) -> &HostBridgePolicy {
        self.inner.policy()
    }

    async fn invoke(
        &self,
        args: &[String],
        staged_cwd: &Path,
        env: &BTreeMap<String, String>,
        stdin: &[u8],
    ) -> Result<ExecOutput, RuntimeError> {
        if !args.iter().any(|arg| arg == "-b" || arg == "--background") {
            return Err(RuntimeError::BridgeDenied(
                "blender bridge requires '-b' or '--background' headless mode".to_owned(),
            ));
        }

        self.inner.invoke(args, staged_cwd, env, stdin).await
    }
}

fn default_blender_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    #[cfg(target_os = "macos")]
    {
        dirs.push(PathBuf::from("/Applications/Blender.app/Contents/MacOS"));
    }

    #[cfg(target_os = "windows")]
    {
        let root = PathBuf::from(r"C:\Program Files\Blender Foundation");
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    dirs.push(entry.path());
                }
            }
        }
        dirs.push(root);
    }

    #[cfg(target_os = "linux")]
    {
        dirs.push(PathBuf::from("/usr/local/bin"));
        dirs.push(PathBuf::from("/usr/bin"));
        dirs.push(PathBuf::from("/snap/bin"));
    }

    dirs
}
