//! Reference Faber Studio in-process RPC bridge example (`P6.4`).
//!
//! Demonstrates exposing `/usr/bin/faber` (`status`, `probe`, `tracks`, `render`) strictly
//! in-process without spawning any OS process, while syncing rendered stems back into a
//! read-write `/workspace` mount.

use std::sync::Arc;

use potemkin::{ExecLimits, Potemkin, VfsPath};
use potemkin_runtime::bridges::{FaberRpcBridge, MockFaberRpcClient};
use tempfile::TempDir;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host_workspace = TempDir::new()?;
    std::fs::write(
        host_workspace.path().join("song.faber"),
        br#"{"title":"Neon Horizon","bpm":124.0,"sample_rate_hz":48000,"duration_secs":24.0}"#,
    )?;

    let rpc_client = Arc::new(MockFaberRpcClient::new());
    let faber_bridge = FaberRpcBridge::new(rpc_client.clone());

    let session = Potemkin::builder()
        .user("producer")
        .mount_rw("/workspace", host_workspace.path())
        .limits(ExecLimits::audio_safe())
        .with_host_bridge("faber", faber_bridge)
        .build()
        .await?;

    let output = session
        .exec_bash(
            r#"
set -e
faber status --json
faber probe /workspace/song.faber
faber tracks /workspace/song.faber
faber render /workspace/song.faber --track drums --out /workspace/stems/drums.wav --format wav
"#,
        )
        .await?;

    println!("exit_code={}", output.status.code());
    println!("stdout:\n{}", String::from_utf8_lossy(&output.stdout));
    if !output.stderr.is_empty() {
        eprintln!("stderr:\n{}", String::from_utf8_lossy(&output.stderr));
    }

    let stem_path = VfsPath::new("/workspace/stems/drums.wav")?;
    let (mount, rel) = session.vfs().resolve_mount(&stem_path)?;
    let meta = mount.stat(&rel, true)?;
    println!("VFS stem verified: {stem_path} ({} bytes)", meta.len);
    println!(
        "In-process RPC calls recorded: {}",
        rpc_client.calls().len()
    );

    session.shutdown().await?;
    Ok(())
}
