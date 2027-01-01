//! Reference Blender headless bridge example (`P6.5`).
//!
//! Demonstrates wrapping `blender` with `BlenderBridge` locked down to background rendering
//! (`-b <scene.blend> -F PNG -f 1`) while blocking arbitrary Python execution flags
//! (`--python-expr`, `--python`, `-P`, `--python-console`, `--enable-autoexec`) by default.

use std::path::{Path, PathBuf};

use potemkin::{Potemkin, VfsPath};
use potemkin_runtime::bridges::{BlenderBridge, BlenderBridgeConfig};
use tempfile::TempDir;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host_workspace = TempDir::new()?;
    std::fs::write(host_workspace.path().join("scene.blend"), b"BLENDER-v300")?;

    let fallback_bin_dir = TempDir::new()?;
    let cfg = BlenderBridgeConfig::default();
    let bridge = match BlenderBridge::discover(cfg.clone()) {
        Ok(found) => {
            println!("Discovered host blender: {}", found.executable().display());
            found
        }
        Err(_) => {
            let mock_bin = create_fallback_mock_blender(fallback_bin_dir.path())?;
            println!(
                "Host blender not on PATH; using mock executable at {}",
                mock_bin.display()
            );
            BlenderBridge::from_binary_path(mock_bin, cfg)?
        }
    };

    let session = Potemkin::builder()
        .user("artist")
        .mount_rw("/workspace", host_workspace.path())
        .with_host_bridge("blender", bridge)
        .build()
        .await?;

    // 1. Allowed headless render invocation.
    let render_out = session
        .exec_bash("blender -b /workspace/scene.blend -F PNG -f 1")
        .await?;
    println!(
        "headless render exit_code={} stdout={}",
        render_out.status.code(),
        String::from_utf8_lossy(&render_out.stdout).trim()
    );
    if !render_out.stderr.is_empty() {
        println!(
            "headless render stderr={}",
            String::from_utf8_lossy(&render_out.stderr).trim()
        );
    }

    let scene_path = VfsPath::new("/workspace/scene.blend")?;
    let (mount, rel) = session.vfs().resolve_mount(&scene_path)?;
    let meta = mount.stat(&rel, true)?;
    println!("VFS scene verified: {scene_path} ({} bytes)", meta.len);

    // 2. Arbitrary Python execution flag is denied by default policy.
    match session
        .exec_bash("blender -b /workspace/scene.blend --python-expr 'import os'")
        .await
    {
        Ok(out) => {
            println!(
                "blocked python flag exit_code={} stderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Err(err) => {
            println!("blocked python flag error={err}");
        }
    }

    session.shutdown().await?;
    Ok(())
}

fn create_fallback_mock_blender(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("blender");
        std::fs::write(
            &path,
            "#!/bin/sh\necho \"mock-blender $*\"\nprintf '\\211PNG\\r\\n\\032\\n' > frame_0001.png\n",
        )?;
        let mut perms = std::fs::metadata(&path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms)?;
        Ok(path)
    }
    #[cfg(windows)]
    {
        let path = dir.join("blender.cmd");
        std::fs::write(&path, "@echo off\r\necho mock-blender %*\r\n")?;
        Ok(path)
    }
}
