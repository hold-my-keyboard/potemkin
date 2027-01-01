use std::collections::BTreeMap;
use std::error::Error;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use potemkin::{
    ExecLimits, ExecOutput, ExitStatus, HostBridgePolicy, HostCommandBridge, NetworkPresets,
    Potemkin, RuntimeError, SecretVisibility, VfsPath,
};

/// Example in-process bridge simulating Faber Studio project/audio commands.
struct DemoFaberBridge {
    policy: HostBridgePolicy,
}

impl DemoFaberBridge {
    fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            policy: HostBridgePolicy {
                allowed_subcommands: vec!["render-meta".to_owned()],
                allowed_flags: vec!["--out".to_owned(), "--token".to_owned()],
                denied_flags: vec!["--unsafe-host".to_owned()],
                allowed_vfs_mounts: vec![VfsPath::new("/workspace")?],
                stage_temp_dir: true,
                scrubbed_env_allowlist: Vec::new(),
                timeout: Duration::from_secs(5),
                max_output_bytes: 64 * 1024,
            },
        })
    }
}

impl HostCommandBridge for DemoFaberBridge {
    fn name(&self) -> &str {
        "faber"
    }

    fn policy(&self) -> &HostBridgePolicy {
        &self.policy
    }

    fn invoke<'life0, 'life1, 'life2, 'life3, 'life4, 'async_trait>(
        &'life0 self,
        args: &'life1 [String],
        _staged_cwd: &'life2 Path,
        _env: &'life3 BTreeMap<String, String>,
        _stdin: &'life4 [u8],
    ) -> Pin<Box<dyn Future<Output = Result<ExecOutput, RuntimeError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        'life4: 'async_trait,
        Self: 'async_trait,
    {
        let args = args.to_vec();
        Box::pin(async move {
            let out_path = args
                .iter()
                .position(|a| a == "--out")
                .and_then(|i| args.get(i + 1));
            if let Some(path) = out_path {
                std::fs::write(path, "project=faber-demo\nsample_rate=48000\n")?;
            }
            let token_seen = args
                .iter()
                .position(|a| a == "--token")
                .and_then(|i| args.get(i + 1))
                .cloned()
                .unwrap_or_default();

            Ok(ExecOutput {
                status: ExitStatus::success(),
                stdout: format!("faber_bridge: ok (echoed_token={token_seen})\n").into_bytes(),
                stderr: Vec::new(),
                truncated: false,
                duration: Duration::from_millis(1),
            })
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let project_dir = tempfile::tempdir()?;
    let samples_dir = tempfile::tempdir()?;
    std::fs::write(samples_dir.path().join("kick.wav.txt"), "48khz-24bit\n")?;
    std::fs::write(
        project_dir.path().join("arrangement.json"),
        "{\"bpm\":124}\n",
    )?;

    let secret_value = "faber-live-secret-998877";
    let session = Potemkin::builder()
        .user("faber")
        .limits(ExecLimits::audio_safe())
        .network(NetworkPresets::offline())
        .mount_rw("/workspace", project_dir.path())
        .mount_ro("/samples", samples_dir.path())
        .secret(
            "FABER_CLOUD_KEY",
            secret_value,
            SecretVisibility::ProtectedSecret {
                description: Some("Faber Cloud mastering token".to_owned()),
                allowed_hosts: vec!["api.faber.example".to_owned()],
                allowed_bridges: vec!["faber".to_owned()],
            },
        )
        .with_host_bridge("faber", DemoFaberBridge::new()?)
        .build()
        .await?;

    let mut events = session.subscribe_events();

    // 1. Expose only metadata + opaque handle to the AI.
    let meta = session.secret_metadata()?;
    println!("Secret handle visible to AI: {}", meta[0].handle);

    // 2. Run bridge inside scoped /workspace; staged output syncs back and echoed secret is redacted.
    let out = session
        .exec_bash(
            "faber render-meta --out /workspace/mix.meta --token '{{POTEMKIN_SECRET:FABER_CLOUD_KEY}}'",
        )
        .await?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(secret_value));
    assert!(stdout.contains("[REDACTED:FABER_CLOUD_KEY]"));
    println!("Bridge output (scrubbed): {}", stdout.trim());
    assert!(project_dir.path().join("mix.meta").exists());

    // 3. Snapshot checkpoint for sandbox-internal /home and /tmp before experimental edit, then restore.
    let checkpoint = session.snapshot()?;
    session
        .call_tool(
            "write_file",
            serde_json::json!({
                "path": "/home/faber/experimental.txt",
                "content": "discard me"
            }),
        )
        .await?;
    assert!(
        session
            .call_tool(
                "read_file",
                serde_json::json!({ "path": "/home/faber/experimental.txt" })
            )
            .await
            .is_ok()
    );
    session.restore(&checkpoint)?;
    assert!(
        session
            .call_tool(
                "read_file",
                serde_json::json!({ "path": "/home/faber/experimental.txt" })
            )
            .await
            .is_err()
    );

    // 4. List workspace files via tool call.
    let listed = session
        .call_tool("list_files", serde_json::json!({ "path": "/workspace" }))
        .await?;
    println!("list_files tool output: {listed}");

    // Confirm no streamed ExecEvent leaked the raw secret.
    while let Ok(ev) = events.try_recv() {
        let serialized = serde_json::to_string(&ev)?;
        assert!(!serialized.contains(secret_value));
    }

    session.shutdown().await?;
    Ok(())
}
