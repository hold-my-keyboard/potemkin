//! CLI parsing, encrypted vault inspection/unlocking, LLM config resolution, and sandbox
//! session builder (`P7.3`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand};
use potemkin::{
    DefaultDenyPolicy, ExecLimits, FaberRpcBridge, MockFaberRpcClient, NetworkPresets, Pack,
    PackLoader, Potemkin, PotemkinSession, SandboxVault,
};

use crate::llm::{LlmConfig, LlmError, LlmProviderKind};

/// Command-line arguments for `potemkin-tui`.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "potemkin-tui",
    version,
    about = "Interactive Potemkin faux-Linux TUI & AI harness"
)]
pub struct Cli {
    /// Host workspace directory to mount at /workspace (read-write unless `--ro-mount` is set).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Mount `/workspace` read-only instead of read-write.
    #[arg(long = "ro-mount")]
    pub ro_mount: bool,
    /// Allowed outbound hostnames or wildcard domains (comma-separated or repeatable).
    #[arg(long = "allow-host", value_delimiter = ',')]
    pub allow_hosts: Vec<String>,
    /// Wasm tool packs to load (comma-separated or repeatable: coreutils, text, archive, python3, audio, ffmpeg).
    #[arg(long = "pack", value_delimiter = ',')]
    pub packs: Vec<String>,
    /// Host command bridges to enable (comma-separated or repeatable: faber).
    #[arg(long = "bridge", value_delimiter = ',')]
    pub bridges: Vec<String>,
    /// Encrypted SandboxVault file path to open or unlock.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Virtual POSIX username inside the sandbox.
    #[arg(long, default_value = "user")]
    pub user: String,
    /// LLM provider: openai, anthropic, local, or mock.
    #[arg(long)]
    pub provider: Option<String>,
    /// LLM model identifier override.
    #[arg(long)]
    pub model: Option<String>,
    /// Custom OpenAI-compatible or Anthropic base URL.
    #[arg(long)]
    pub base_url: Option<String>,
    /// Host environment variable name holding the LLM API key (never exposed inside the sandbox).
    #[arg(long)]
    pub api_key_env: Option<String>,
    /// Enforce conservative audio/UI-safe execution limits (`ExecLimits::audio_safe()`).
    #[arg(long)]
    pub audio_safe: bool,
    /// Route sandbox audio commands (`aplay`, `play`, `speaker-test`, `arecord`) to host audio
    /// devices via `cpal`.
    #[arg(long = "system-audio")]
    pub system_audio: bool,
    /// Back `/home/<user>`, `/tmp`, `/var`, and `/workspace` directly on a real host directory
    /// (zero RAM storage for files, persists across sessions).
    #[arg(long = "sandbox-dir")]
    pub sandbox_dir: Option<PathBuf>,
    /// Optional per-guest Wasm linear memory limit in MiB (default: unbounded up to Wasm32 4 GiB).
    #[arg(long = "max-memory-mb")]
    pub max_memory_mb: Option<usize>,
    /// Optional wall-clock command timeout in seconds (default: unbounded).
    #[arg(long = "timeout-secs")]
    pub timeout_secs: Option<u64>,
    /// Optional combined stdout/stderr capture limit in MiB (default: unbounded).
    #[arg(long = "max-output-mb")]
    pub max_output_mb: Option<usize>,
    /// Optional maximum concurrent virtual processes (default: unbounded).
    #[arg(long = "max-processes")]
    pub max_processes: Option<usize>,
    /// Optional maximum subshell nesting depth (default: unbounded).
    #[arg(long = "max-subshell-depth")]
    pub max_subshell_depth: Option<usize>,
    /// Number of concurrent Wasm worker permits.
    #[arg(long = "worker-threads")]
    pub worker_threads: Option<usize>,
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

/// Optional subcommands for non-interactive sandbox execution.
#[derive(Debug, Clone, Subcommand)]
pub enum CliCommand {
    /// Execute a bash script inside the sandbox, print output, and exit.
    Exec {
        #[arg(trailing_var_arg = true, required = true)]
        script: Vec<String>,
    },
}

/// Result of inspecting a `--vault` path before session startup.
#[derive(Debug)]
pub enum VaultOpenStatus {
    Ready(Arc<SandboxVault>),
    NeedsPassphrase(PathBuf),
}

/// Inspect a vault file on disk without prompting for credentials yet.
///
/// If `path` does not exist yet, returns an empty unlocked [`SandboxVault`] ready for use.
pub fn inspect_vault(path: &Path) -> Result<VaultOpenStatus, LlmError> {
    if !path.exists() {
        return Ok(VaultOpenStatus::Ready(Arc::new(SandboxVault::new())));
    }
    let vault = SandboxVault::open_locked(path)?;
    if vault.is_locked() {
        Ok(VaultOpenStatus::NeedsPassphrase(path.to_path_buf()))
    } else {
        Ok(VaultOpenStatus::Ready(Arc::new(vault)))
    }
}

/// Decrypt an encrypted [`SandboxVault`] container on disk using `passphrase`.
pub fn unlock_vault_with_passphrase(
    path: &Path,
    passphrase: &[u8],
) -> Result<Arc<SandboxVault>, LlmError> {
    let vault = SandboxVault::open_encrypted(path, passphrase)?;
    Ok(Arc::new(vault))
}

/// Resolve host-side LLM provider configuration from CLI flags and host environment variables.
///
/// API keys are read strictly in the host `potemkin-tui` process and are NEVER forwarded into
/// [`potemkin::PotemkinBuilder`].
pub fn resolve_llm_config(cli: &Cli) -> LlmConfig {
    resolve_llm_config_with_env(cli, |name| std::env::var(name).ok())
}

fn resolve_llm_config_with_env<F>(cli: &Cli, get_env: F) -> LlmConfig
where
    F: Fn(&str) -> Option<String>,
{
    let non_empty_env = |name: &str| get_env(name).filter(|v| !v.is_empty());

    let kind = match cli
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("openai") => LlmProviderKind::OpenAi,
        Some("anthropic") => LlmProviderKind::Anthropic,
        Some("local" | "local-openai" | "ollama" | "vllm") => LlmProviderKind::LocalOpenAi,
        Some("mock") => LlmProviderKind::Mock,
        Some(_) => {
            if cli.base_url.is_some() {
                LlmProviderKind::LocalOpenAi
            } else {
                LlmProviderKind::OpenAi
            }
        }
        None => {
            if cli.base_url.is_some() {
                LlmProviderKind::LocalOpenAi
            } else if non_empty_env("OPENAI_API_KEY").is_some() {
                LlmProviderKind::OpenAi
            } else if non_empty_env("ANTHROPIC_API_KEY").is_some() {
                LlmProviderKind::Anthropic
            } else {
                LlmProviderKind::Mock
            }
        }
    };

    let base_url = cli.base_url.clone().unwrap_or_else(|| match kind {
        LlmProviderKind::OpenAi => String::from("https://api.openai.com/v1"),
        LlmProviderKind::Anthropic => String::from("https://api.anthropic.com"),
        LlmProviderKind::LocalOpenAi => String::from("http://localhost:11434/v1"),
        LlmProviderKind::Mock => String::from("mock://local"),
    });

    let model = cli.model.clone().unwrap_or_else(|| match kind {
        LlmProviderKind::OpenAi => String::from("gpt-4o-mini"),
        LlmProviderKind::Anthropic => String::from("claude-sonnet-4-20250514"),
        LlmProviderKind::LocalOpenAi => String::from("llama3.2"),
        LlmProviderKind::Mock => String::from("potemkin-mock-v1"),
    });

    let api_key = if let Some(env_name) = cli.api_key_env.as_deref().filter(|s| !s.is_empty()) {
        non_empty_env(env_name)
    } else {
        match kind {
            LlmProviderKind::OpenAi => non_empty_env("OPENAI_API_KEY"),
            LlmProviderKind::Anthropic => non_empty_env("ANTHROPIC_API_KEY"),
            LlmProviderKind::LocalOpenAi | LlmProviderKind::Mock => None,
        }
    };

    LlmConfig {
        kind,
        base_url,
        model,
        api_key,
    }
}

/// Construct a [`PotemkinSession`] from parsed [`Cli`] flags and an optional unlocked vault.
///
/// Guarantees zero raw host environment inheritance: host LLM API keys are never added to the
/// guest sandbox environment.
pub async fn build_session_from_cli(
    cli: &Cli,
    vault: Option<Arc<SandboxVault>>,
) -> Result<PotemkinSession, String> {
    let mut builder = Potemkin::builder().user(&cli.user);

    if let Some(ws) = &cli.workspace {
        builder = if cli.ro_mount {
            builder.mount_ro("/workspace", ws)
        } else {
            builder.mount_rw("/workspace", ws)
        };
    }

    if let Some(v) = vault {
        builder = builder.with_vault(v);
    }

    if cli.allow_hosts.is_empty() {
        builder = builder.network(DefaultDenyPolicy::new());
    } else {
        builder = builder.network(NetworkPresets::allow_domains(&cli.allow_hosts));
    }

    let mut limits = if cli.audio_safe {
        ExecLimits::audio_safe()
    } else {
        ExecLimits::unbounded()
    };
    if let Some(mb) = cli.max_memory_mb {
        limits.max_memory_bytes = Some(mb.saturating_mul(1024 * 1024));
    }
    if let Some(secs) = cli.timeout_secs {
        limits.wall_timeout = Some(std::time::Duration::from_secs(secs));
    }
    if let Some(mb) = cli.max_output_mb {
        limits.max_output_bytes = Some(mb.saturating_mul(1024 * 1024));
    }
    if let Some(p) = cli.max_processes {
        limits.max_processes = Some(p);
    }
    if let Some(d) = cli.max_subshell_depth {
        limits.max_subshell_depth = Some(d);
    }
    if let Some(w) = cli.worker_threads {
        limits.worker_threads = w.max(1);
    }
    builder = builder.limits(limits);

    if let Some(dir) = &cli.sandbox_dir {
        builder = builder.sandbox_dir(dir);
    }

    if cli.system_audio {
        builder = builder.with_system_audio();
    }

    if cli.packs.is_empty() {
        if pack_exists_on_disk("bash") {
            builder = builder.with_pack_preset(Pack::bash());
        }
        if pack_exists_on_disk("coreutils") {
            builder = builder.with_pack_preset(Pack::coreutils());
        }
    } else {
        for raw in &cli.packs {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pack = match trimmed.to_ascii_lowercase().as_str() {
                "bash" | "sh" => Pack::bash(),
                "coreutils" => Pack::coreutils(),
                "text" => Pack::text(),
                "archive" => Pack::archive(),
                "python" | "python3" => Pack::python3(),
                "audio" | "audio-tools" => Pack::audio_tools(),
                "ffmpeg" => Pack::ffmpeg(),
                _ => {
                    let candidate = Path::new(trimmed);
                    if candidate.join("manifest.json").is_file() {
                        Pack::from_dir(candidate)
                    } else {
                        return Err(format!("unknown pack '{trimmed}'"));
                    }
                }
            };
            builder = builder.with_pack_preset(pack);
        }
    }

    for raw in &cli.bridges {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "faber" => {
                let rpc = Arc::new(MockFaberRpcClient::new());
                builder = builder.with_host_bridge("faber", FaberRpcBridge::new(rpc));
            }
            other => {
                return Err(format!("unknown host bridge '{other}' (supported: faber)"));
            }
        }
    }

    builder.build().await.map_err(|e| e.to_string())
}

fn pack_exists_on_disk(pack_id: &str) -> bool {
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
            return true;
        }
    }
    false
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use potemkin::{SecretVisibility, VaultLockMode};
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn cli_parses_workspace_ro_mount_allow_host_pack_bridge_vault_and_exec() {
        let cli = Cli::try_parse_from([
            "potemkin-tui",
            "--workspace",
            "/tmp/project",
            "--ro-mount",
            "--allow-host",
            "api.openai.com,*.example.com",
            "--allow-host",
            "api.anthropic.com",
            "--pack",
            "coreutils,text",
            "--bridge",
            "faber",
            "--vault",
            "/tmp/test.vault",
            "--user",
            "producer",
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-20250514",
            "--api-key-env",
            "MY_CUSTOM_API_KEY",
            "--audio-safe",
            "exec",
            "echo",
            "hello world",
        ])
        .unwrap();

        assert_eq!(cli.workspace, Some(PathBuf::from("/tmp/project")));
        assert!(cli.ro_mount);
        assert_eq!(
            cli.allow_hosts,
            vec!["api.openai.com", "*.example.com", "api.anthropic.com"]
        );
        assert_eq!(cli.packs, vec!["coreutils", "text"]);
        assert_eq!(cli.bridges, vec!["faber"]);
        assert_eq!(cli.vault, Some(PathBuf::from("/tmp/test.vault")));
        assert_eq!(cli.user, "producer");
        assert_eq!(cli.provider.as_deref(), Some("anthropic"));
        assert_eq!(cli.model.as_deref(), Some("claude-sonnet-4-20250514"));
        assert_eq!(cli.api_key_env.as_deref(), Some("MY_CUSTOM_API_KEY"));
        assert!(cli.audio_safe);
        match cli.command {
            Some(CliCommand::Exec { script }) => {
                assert_eq!(script, vec!["echo", "hello world"]);
            }
            None => panic!("expected Exec subcommand"),
        }
    }

    #[test]
    fn resolve_llm_config_reads_api_key_from_host_env_only() {
        let cli = Cli::try_parse_from([
            "potemkin-tui",
            "--provider",
            "openai",
            "--api-key-env",
            "CUSTOM_LLM_SECRET",
        ])
        .unwrap();

        let cfg = resolve_llm_config_with_env(&cli, |k| {
            if k == "CUSTOM_LLM_SECRET" {
                Some("sk-host-only-secret-12345".to_owned())
            } else {
                None
            }
        });
        assert_eq!(cfg.kind, LlmProviderKind::OpenAi);
        assert_eq!(cfg.api_key.as_deref(), Some("sk-host-only-secret-12345"));

        // Local OpenAI endpoint needs no API key.
        let local_cli = Cli::try_parse_from([
            "potemkin-tui",
            "--provider",
            "local",
            "--base-url",
            "http://127.0.0.1:11434/v1",
            "--model",
            "qwen2.5-coder",
        ])
        .unwrap();
        let local_cfg = resolve_llm_config_with_env(&local_cli, |_| Some("ignored".to_owned()));
        assert_eq!(local_cfg.kind, LlmProviderKind::LocalOpenAi);
        assert_eq!(local_cfg.base_url, "http://127.0.0.1:11434/v1");
        assert_eq!(local_cfg.model, "qwen2.5-coder");
        assert_eq!(local_cfg.api_key, None);
    }

    #[tokio::test]
    async fn build_session_from_cli_never_leaks_host_api_keys_to_guest_env() {
        let ws = TempDir::new().unwrap();
        std::fs::write(ws.path().join("hello.txt"), b"hi").unwrap();

        let cli = Cli::try_parse_from([
            "potemkin-tui",
            "--workspace",
            ws.path().to_str().unwrap(),
            "--user",
            "tester",
            "--provider",
            "openai",
            "--api-key-env",
            "PATH",
            "--bridge",
            "faber",
            "--audio-safe",
            "--timeout-secs",
            "60",
        ])
        .unwrap();

        // Even when `api_key_env` points at a populated host env var (like PATH), `resolve_llm_config`
        // keeps it in host memory while `build_session_from_cli` isolates guest env.
        let host_cfg = resolve_llm_config(&cli);
        assert!(host_cfg.api_key.is_some());
        let host_secret_value = host_cfg.api_key.unwrap();

        let vault = Arc::new(SandboxVault::new());
        vault
            .set(
                "MY_PROTECTED_TOKEN",
                "super-secret-value-xyz",
                SecretVisibility::ProtectedSecret {
                    description: Some("test token".to_owned()),
                    allowed_hosts: vec!["api.example.com".to_owned()],
                    allowed_bridges: Vec::new(),
                },
            )
            .unwrap();

        let session = build_session_from_cli(&cli, Some(vault)).await.unwrap();
        let out = session
            .exec_bash("env; cat /proc/self/environ; faber status --json")
            .await
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.is_success());
        assert!(!stdout.contains(&host_secret_value));
        assert!(!stdout.contains("super-secret-value-xyz"));
        assert!(!stdout.contains("OPENAI_API_KEY="));
        assert!(!stdout.contains("ANTHROPIC_API_KEY="));
        assert!(stdout.contains("USER=tester"));
        assert!(stdout.contains("engine_version"));
    }

    #[tokio::test]
    async fn build_session_defaults_to_rw_and_respects_ro_mount() {
        let ws = TempDir::new().unwrap();
        std::fs::write(ws.path().join("seed.txt"), b"initial").unwrap();

        let rw_cli =
            Cli::try_parse_from(["potemkin-tui", "--workspace", ws.path().to_str().unwrap()])
                .unwrap();
        assert!(!rw_cli.ro_mount);
        let rw_session = build_session_from_cli(&rw_cli, None).await.unwrap();
        let out = rw_session
            .exec_bash("echo updated > /workspace/created.txt")
            .await
            .unwrap();
        assert!(out.status.is_success());
        assert_eq!(
            std::fs::read_to_string(ws.path().join("created.txt")).unwrap(),
            "updated\n"
        );

        let ro_cli = Cli::try_parse_from([
            "potemkin-tui",
            "--workspace",
            ws.path().to_str().unwrap(),
            "--ro-mount",
        ])
        .unwrap();
        assert!(ro_cli.ro_mount);
        let ro_session = build_session_from_cli(&ro_cli, None).await.unwrap();
        let ro_out = ro_session
            .exec_bash("echo blocked > /workspace/seed.txt")
            .await
            .unwrap();
        assert!(!ro_out.status.is_success());
        assert_eq!(
            std::fs::read_to_string(ws.path().join("seed.txt")).unwrap(),
            "initial"
        );
    }

    #[test]
    fn inspect_and_unlock_encrypted_vault_roundtrip() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("sandbox.vault");

        // Non-existent vault path initializes ready empty vault.
        match inspect_vault(&vault_path).unwrap() {
            VaultOpenStatus::Ready(v) => assert!(!v.is_locked()),
            VaultOpenStatus::NeedsPassphrase(_) => panic!("expected Ready for new vault path"),
        }

        // Persist an encrypted vault and verify inspect_vault requests passphrase.
        let vault = SandboxVault::new();
        vault
            .set("GREETING", "hello", SecretVisibility::GuestVisible)
            .unwrap();
        vault
            .save_encrypted(&vault_path, VaultLockMode::EncryptedPassphrase, b"hunter2")
            .unwrap();

        match inspect_vault(&vault_path).unwrap() {
            VaultOpenStatus::NeedsPassphrase(p) => assert_eq!(p, vault_path),
            VaultOpenStatus::Ready(_) => panic!("expected NeedsPassphrase for encrypted vault"),
        }

        assert!(unlock_vault_with_passphrase(&vault_path, b"wrong").is_err());
        let unlocked = unlock_vault_with_passphrase(&vault_path, b"hunter2").unwrap();
        assert!(!unlocked.is_locked());
        let env = unlocked.get_guest_env().unwrap();
        assert_eq!(env.get("GREETING").map(String::as_str), Some("hello"));
    }

    #[tokio::test]
    async fn sandbox_dir_and_limit_override_flags_work() {
        let dir = TempDir::new().unwrap();
        let sb_root = dir.path().join("disk-sb");

        let cli = Cli::try_parse_from([
            "potemkin-tui",
            "--sandbox-dir",
            sb_root.to_str().unwrap(),
            "--max-memory-mb",
            "512",
            "--timeout-secs",
            "120",
            "--max-output-mb",
            "16",
            "--max-processes",
            "128",
            "--max-subshell-depth",
            "32",
            "--worker-threads",
            "4",
        ])
        .unwrap();

        let session = build_session_from_cli(&cli, None).await.unwrap();
        assert_eq!(session.limits().max_memory_bytes, Some(512 * 1024 * 1024));
        assert_eq!(
            session.limits().wall_timeout,
            Some(std::time::Duration::from_secs(120))
        );
        assert_eq!(session.limits().max_output_bytes, Some(16 * 1024 * 1024));
        assert_eq!(session.limits().max_processes, Some(128));
        assert_eq!(session.limits().max_subshell_depth, Some(32));
        assert_eq!(session.limits().worker_threads, 4);

        let out = session
            .exec_bash("echo persisted > /tmp/big_work.txt")
            .await
            .unwrap();
        assert!(out.status.is_success());
        assert_eq!(
            std::fs::read_to_string(sb_root.join("tmp").join("big_work.txt")).unwrap(),
            "persisted\n"
        );
    }
}
