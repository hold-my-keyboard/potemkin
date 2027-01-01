#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use potemkin_net::DefaultDenyPolicy;
use potemkin_vault::{SandboxVault, SecretVisibility, format_secret_handle};
use potemkin_vfs::{
    DefaultTelemetryProvider, HostMount, HostMountMode, MemoryMount, OpenFlags, ProcessContextInfo,
    VfsMount, VfsPath, VirtualRoot,
};
use tempfile::TempDir;

use super::external::discover_executable_with_env;
use super::{
    ArgSchema, BlenderBridge, BlenderBridgeConfig, ExternalBinaryBridge, FaberMockCall,
    FaberRpcBridge, FlagRule, FlagValueRule, MockFaberRpcClient, PositionalRule,
    discover_executable,
};
use crate::bridge::{BridgeCommandProvider, HostBridgePolicy};
use crate::proc::{CancellationToken, FdTable, VirtualFd, bounded_pipe};
use crate::{
    CommandProvider, ExecLimits, HostCommandBridge, ProcessContext, RuntimeError, RuntimeEvent,
    RuntimeEventSink,
};

struct RecordingSink {
    events: std::sync::Mutex<Vec<RuntimeEvent>>,
}

impl RecordingSink {
    fn new() -> Self {
        Self {
            events: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<RuntimeEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl RuntimeEventSink for RecordingSink {
    fn emit(&self, event: RuntimeEvent) {
        self.events.lock().unwrap().push(event);
    }
}

fn make_ctx(
    vfs: Arc<VirtualRoot>,
    vault: Arc<SandboxVault>,
    cwd: VfsPath,
    args: Vec<String>,
) -> ProcessContext {
    ProcessContext {
        pid: 42,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd,
        env: BTreeMap::new(),
        argv0: "bridge-test".to_owned(),
        args,
        fd_table: FdTable::new(),
        vfs,
        net: Arc::new(DefaultDenyPolicy::new()),
        vault,
        events: None,
        limits: ExecLimits::default(),
        cancel: CancellationToken::new(),
    }
}

fn setup_vfs_with_workspace() -> (Arc<VirtualRoot>, Arc<MemoryMount>) {
    let vfs =
        Arc::new(VirtualRoot::faux_linux("user", Arc::new(DefaultTelemetryProvider)).unwrap());
    let workspace = Arc::new(MemoryMount::new());
    workspace.set_owner(&VfsPath::root(), 1000, 1000).unwrap();
    vfs.mount(VfsPath::new("/workspace").unwrap(), workspace.clone())
        .unwrap();
    (vfs, workspace)
}

fn setup_vfs_with_host_rw(host_dir: &Path) -> Arc<VirtualRoot> {
    let vfs =
        Arc::new(VirtualRoot::faux_linux("user", Arc::new(DefaultTelemetryProvider)).unwrap());
    let mount = Arc::new(HostMount::open_path(host_dir, HostMountMode::ReadWrite).unwrap());
    vfs.mount(VfsPath::new("/workspace").unwrap(), mount)
        .unwrap();
    vfs
}

fn write_vfs_file(vfs: &VirtualRoot, path: &str, content: &[u8]) {
    let ctx = ProcessContextInfo {
        pid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd: VfsPath::new("/workspace").unwrap(),
        open_fds: Vec::new(),
    };
    let vfs_path = VfsPath::new(path).unwrap();
    let mut f = vfs
        .open_with_ctx(
            &ctx,
            &vfs_path,
            OpenFlags {
                write: true,
                create: true,
                truncate: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
    f.write(content).unwrap();
    f.flush().unwrap();
}

fn read_vfs_file(vfs: &VirtualRoot, path: &str) -> Vec<u8> {
    let ctx = ProcessContextInfo {
        pid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd: VfsPath::new("/workspace").unwrap(),
        open_fds: Vec::new(),
    };
    let vfs_path = VfsPath::new(path).unwrap();
    let mut f = vfs
        .open_with_ctx(
            &ctx,
            &vfs_path,
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

async fn run_provider_capturing_output(
    provider: &BridgeCommandProvider,
    mut ctx: ProcessContext,
    stdin_bytes: &[u8],
) -> Result<(i32, String, String), RuntimeError> {
    let (in_w, in_r) = bounded_pipe(64 * 1024);
    let (out_w, out_r) = bounded_pipe(256 * 1024);
    let (err_w, err_r) = bounded_pipe(256 * 1024);

    if !stdin_bytes.is_empty() {
        in_w.write(stdin_bytes).await.unwrap();
    }
    drop(in_w);

    ctx.fd_table.set(0, VirtualFd::PipeReader(in_r));
    ctx.fd_table.set(1, VirtualFd::PipeWriter(out_w));
    ctx.fd_table.set(2, VirtualFd::PipeWriter(err_w));

    let status = provider.execute(ctx).await?;
    let stdout = drain_pipe(out_r).await;
    let stderr = drain_pipe(err_r).await;
    Ok((
        status.code(),
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    ))
}

async fn drain_pipe(reader: crate::PipeReader) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = reader.read().await {
        out.extend_from_slice(&chunk);
    }
    out
}

/// Create a tiny cross-platform executable helper script for testing [`ExternalBinaryBridge`]
/// without leaking or depending on host `PATH` inside the script.
fn create_test_helper_binary(dir: &Path, name: &str, unix_body: &str, win_body: &str) -> PathBuf {
    #[cfg(unix)]
    {
        let _ = win_body;
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        let script = format!("#!/bin/sh\n{unix_body}\n");
        std::fs::write(&path, script).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let _ = unix_body;
        let path = dir.join(format!("{name}.cmd"));
        let script = format!("@echo off\r\n{win_body}\r\n");
        std::fs::write(&path, script).unwrap();
        path
    }
}

#[test]
fn discover_executable_handles_extra_dirs_path_pathext_and_permissions() {
    let temp = TempDir::new().unwrap();
    let dir_a = temp.path().join("extra");
    let dir_b = temp.path().join("path_bin");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    // Directory named like binary must be ignored.
    std::fs::create_dir_all(dir_a.join("mytool")).unwrap();

    // Non-executable file on Unix must be skipped/rejected.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let non_exec = dir_a.join("nonexec");
        std::fs::write(&non_exec, b"not executable").unwrap();
        let mut perms = std::fs::metadata(&non_exec).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&non_exec, perms).unwrap();
        let err = discover_executable_with_env(
            "nonexec",
            std::slice::from_ref(&dir_a),
            None,
            None,
            false,
        )
        .unwrap_err();
        assert!(matches!(err, RuntimeError::CommandNotFound(_)));
    }

    // Binary in PATH found via split_paths.
    let tool_in_path = create_test_helper_binary(&dir_b, "potemkin-probe", "exit 0", "exit /b 0");
    let path_env = OsString::from(dir_b.as_os_str());
    let discovered = discover_executable_with_env(
        "potemkin-probe",
        &[],
        Some(path_env.as_os_str()),
        None,
        cfg!(windows),
    )
    .unwrap();
    assert_eq!(discovered, std::fs::canonicalize(&tool_in_path).unwrap());

    // Extra search dir takes priority over PATH.
    let tool_in_extra = create_test_helper_binary(&dir_a, "potemkin-probe", "exit 0", "exit /b 0");
    let discovered_extra = discover_executable_with_env(
        "potemkin-probe",
        std::slice::from_ref(&dir_a),
        Some(path_env.as_os_str()),
        None,
        cfg!(windows),
    )
    .unwrap();
    assert_eq!(
        discovered_extra,
        std::fs::canonicalize(&tool_in_extra).unwrap()
    );

    // Explicit Windows PATHEXT resolution test (verified even when running on Linux).
    let win_dir = temp.path().join("win");
    std::fs::create_dir_all(&win_dir).unwrap();
    let cmd_file = win_dir.join("blender.CMD");
    std::fs::write(&cmd_file, b"@echo off\r\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&cmd_file).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&cmd_file, perms).unwrap();
    }
    let pathext = OsString::from(".EXE;.CMD");
    let found_win =
        discover_executable_with_env("blender", &[win_dir], None, Some(pathext.as_os_str()), true)
            .unwrap();
    assert_eq!(found_win, std::fs::canonicalize(&cmd_file).unwrap());

    // Missing executable returns CommandNotFound; NUL/empty returns BridgeDenied.
    assert!(matches!(
        discover_executable("definitely-missing-potemkin-bin-xyz", &[]).unwrap_err(),
        RuntimeError::CommandNotFound(_)
    ));
    assert!(matches!(
        discover_executable("", &[]).unwrap_err(),
        RuntimeError::BridgeDenied(_)
    ));
}

#[tokio::test]
async fn external_binary_bridge_clears_host_env_reconstructs_and_redacts_secrets() {
    let temp = TempDir::new().unwrap();
    let bin = create_test_helper_binary(
        temp.path(),
        "env_dump",
        // Pure POSIX shell builtins only (works with completely empty env_clear()).
        r#"
echo "ARGS=$*"
export
read -r line || true
echo "STDIN=$line"
echo "LEAK_TEST=$API_KEY"
echo "CREATED=ok" > out_from_bin.txt
"#,
        r#"
echo ARGS=%*
set
set /p line=
echo STDIN=%line%
echo LEAK_TEST=%API_KEY%
echo CREATED=ok> out_from_bin.txt
"#,
    );

    let (vfs, workspace) = setup_vfs_with_workspace();
    let vault = Arc::new(SandboxVault::new());
    vault
        .set(
            "MY_API_KEY",
            "super_secret_bridge_token_987",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: Vec::new(),
                allowed_bridges: vec!["env_dump".to_owned()],
            },
        )
        .unwrap();

    let policy = HostBridgePolicy {
        allowed_subcommands: Vec::new(),
        allowed_flags: vec!["--mode".to_owned()],
        denied_flags: Vec::new(),
        allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
        stage_temp_dir: true,
        scrubbed_env_allowlist: vec!["API_KEY".to_owned(), "SAFE_FLAG".to_owned()],
        timeout: Duration::from_secs(10),
        max_output_bytes: 64 * 1024,
    };

    let schema = ArgSchema::new()
        .reject_unknown_flags(true)
        .with_flag_rule(FlagRule::new(
            ["--mode"],
            FlagValueRule::OneOf(vec!["fast".to_owned(), "full".to_owned()]),
        ));

    let bridge = Arc::new(
        ExternalBinaryBridge::new("env_dump", &bin, policy)
            .unwrap()
            .with_schema(schema),
    );
    let provider = BridgeCommandProvider::new(bridge);

    let mut ctx = make_ctx(
        vfs.clone(),
        vault,
        VfsPath::new("/workspace").unwrap(),
        vec!["--mode".to_owned(), "fast".to_owned()],
    );
    ctx.env
        .insert("API_KEY".to_owned(), format_secret_handle("MY_API_KEY"));
    ctx.env.insert("SAFE_FLAG".to_owned(), "enabled".to_owned());
    ctx.env.insert(
        "UNLISTED_SANDBOX_VAR".to_owned(),
        "must_not_pass".to_owned(),
    );

    let (code, stdout, stderr) = run_provider_capturing_output(&provider, ctx, b"hello-stdin\n")
        .await
        .unwrap();
    assert_eq!(code, 0, "stderr was: {stderr}");
    assert!(stdout.contains("ARGS=--mode fast"), "stdout: {stdout}");
    assert!(stdout.contains("STDIN=hello-stdin"), "stdout: {stdout}");
    assert!(stdout.contains("SAFE_FLAG"), "stdout: {stdout}");

    // Must not contain unlisted sandbox var or raw host env vars (like CARGO_MANIFEST_DIR).
    assert!(!stdout.contains("UNLISTED_SANDBOX_VAR"));
    assert!(!stdout.contains("CARGO_MANIFEST_DIR"));

    // Raw secret was reconstructed for the child (LEAK_TEST=...) and scrubbed on output!
    assert!(!stdout.contains("super_secret_bridge_token_987"));
    assert!(stdout.contains("[REDACTED:MY_API_KEY]"), "stdout: {stdout}");

    // File written by child in staged_cwd synced back to MemoryMount.
    let meta = workspace
        .stat(&VfsPath::new("/out_from_bin.txt").unwrap(), true)
        .unwrap();
    assert!(meta.len > 0);
    assert!(
        String::from_utf8_lossy(&read_vfs_file(&vfs, "/workspace/out_from_bin.txt"))
            .contains("CREATED=ok")
    );
}

#[tokio::test]
async fn external_binary_bridge_caps_output_and_enforces_arg_schema() {
    let temp = TempDir::new().unwrap();
    let bin = create_test_helper_binary(
        temp.path(),
        "noisy",
        "i=0; while [ $i -lt 200 ]; do printf '0123456789ABCDEF'; i=$((i+1)); done",
        "for /L %%i in (1,1,200) do @<nul set /p =0123456789ABCDEF",
    );

    let policy = HostBridgePolicy {
        max_output_bytes: 128,
        ..Default::default()
    };
    let schema = ArgSchema::new()
        .reject_unknown_flags(true)
        .with_flag_rule(FlagRule::new(
            ["-n"],
            FlagValueRule::Integer {
                min: Some(1),
                max: Some(10),
            },
        ))
        .with_positional_rule(PositionalRule::PathWithExtensions(vec!["txt".to_owned()]))
        .with_positional_bounds(1, Some(1));

    let bridge = ExternalBinaryBridge::new("noisy", &bin, policy)
        .unwrap()
        .with_schema(schema);

    // Schema validation failures.
    assert!(matches!(
        bridge
            .invoke(
                &["-n".to_owned(), "99".to_owned(), "a.txt".to_owned()],
                temp.path(),
                &BTreeMap::new(),
                &[]
            )
            .await
            .unwrap_err(),
        RuntimeError::BridgeDenied(_)
    ));
    assert!(matches!(
        bridge
            .invoke(
                &["-n".to_owned(), "5".to_owned(), "a.bin".to_owned()],
                temp.path(),
                &BTreeMap::new(),
                &[]
            )
            .await
            .unwrap_err(),
        RuntimeError::BridgeDenied(_)
    ));

    // Output capping on valid invocation.
    let out = bridge
        .invoke(
            &["-n".to_owned(), "5".to_owned(), "ok.txt".to_owned()],
            temp.path(),
            &BTreeMap::new(),
            &[],
        )
        .await
        .unwrap();
    assert!(out.status.is_success());
    assert!(out.truncated);
    assert_eq!(out.stdout.len(), 128);
}

#[tokio::test]
async fn faber_rpc_bridge_dispatches_in_process_and_syncs_stems() {
    let (vfs, workspace) = setup_vfs_with_workspace();
    write_vfs_file(
        &vfs,
        "/workspace/song.faber",
        br#"{"title":"Midnight Synth","bpm":128.0,"sample_rate_hz":48000,"duration_secs":32.5}"#,
    );

    let client = Arc::new(MockFaberRpcClient::new());
    let bridge = Arc::new(FaberRpcBridge::new(client.clone()));
    let provider = BridgeCommandProvider::new(bridge);
    let vault = Arc::new(SandboxVault::new());
    let sink = Arc::new(RecordingSink::new());

    // 1. status --json
    let mut ctx_status = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec!["status".to_owned(), "--json".to_owned()],
    );
    ctx_status.events = Some(sink.clone());
    let (code, stdout, _) = run_provider_capturing_output(&provider, ctx_status, &[])
        .await
        .unwrap();
    assert_eq!(code, 0);
    assert!(stdout.contains("0.9.0-mock"));

    // 2. probe /workspace/song.faber --json
    let ctx_probe = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![
            "probe".to_owned(),
            "/workspace/song.faber".to_owned(),
            "--json".to_owned(),
        ],
    );
    let (code, stdout, _) = run_provider_capturing_output(&provider, ctx_probe, &[])
        .await
        .unwrap();
    assert_eq!(code, 0);
    assert!(stdout.contains("Midnight Synth"));
    assert!(stdout.contains("128.0"));

    // 3. render /workspace/song.faber --track drums --out /workspace/stems/drums.wav
    let ctx_render = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![
            "render".to_owned(),
            "/workspace/song.faber".to_owned(),
            "--track".to_owned(),
            "drums".to_owned(),
            "--out".to_owned(),
            "/workspace/stems/drums.wav".to_owned(),
            "--format".to_owned(),
            "wav".to_owned(),
        ],
    );
    let (code, stdout, _) = run_provider_capturing_output(&provider, ctx_render, &[])
        .await
        .unwrap();
    assert_eq!(code, 0);
    assert!(stdout.contains("rendered 480 frames"));

    // Rendered WAV file must now exist in MemoryMount via VFS sync-back.
    let wav = read_vfs_file(&vfs, "/workspace/stems/drums.wav");
    assert!(wav.starts_with(b"RIFF"));
    assert_eq!(&wav[8..12], b"WAVE");
    let meta = workspace
        .stat(&VfsPath::new("/stems/drums.wav").unwrap(), true)
        .unwrap();
    assert_eq!(meta.len, wav.len() as u64);

    // Verify in-process calls recorded without spawning any OS process.
    let calls = client.calls();
    assert!(matches!(calls.first(), Some(FaberMockCall::Status)));
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, FaberMockCall::ProbeProject(_)))
    );
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, FaberMockCall::RenderStem(_)))
    );

    // Verify audit event emitted.
    assert!(sink.snapshot().iter().any(
        |ev| matches!(ev, RuntimeEvent::BridgeInvoked { bridge, exit_code: 0 } if bridge == "faber")
    ));

    // 4. Disallowed subcommand & disallowed VFS mount must fail with BridgeDenied.
    let ctx_bad_sub = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec!["bounce-all".to_owned()],
    );
    assert!(matches!(
        run_provider_capturing_output(&provider, ctx_bad_sub, &[])
            .await
            .unwrap_err(),
        RuntimeError::BridgeDenied(_)
    ));

    let ctx_bad_mount = make_ctx(
        vfs,
        vault,
        VfsPath::new("/workspace").unwrap(),
        vec!["probe".to_owned(), "/etc/passwd".to_owned()],
    );
    assert!(matches!(
        run_provider_capturing_output(&provider, ctx_bad_mount, &[])
            .await
            .unwrap_err(),
        RuntimeError::BridgeDenied(_)
    ));
}

#[tokio::test]
async fn blender_bridge_blocks_python_flags_by_default_and_allows_headless_render() {
    let temp = TempDir::new().unwrap();
    let mock_blender = create_test_helper_binary(
        temp.path(),
        "blender",
        r#"
echo "BLENDER_ARGS=$*"
# Create a dummy rendered PNG in cwd to exercise staging sync-back.
printf '\211PNG\r\n\032\n' > render_0001.png
"#,
        r#"
echo BLENDER_ARGS=%*
echo PNG> render_0001.png
"#,
    );

    let host_ws = TempDir::new().unwrap();
    let vfs = setup_vfs_with_host_rw(host_ws.path());
    write_vfs_file(&vfs, "/workspace/scene.blend", b"BLENDER-v300");
    write_vfs_file(&vfs, "/workspace/script.py", b"print('hi')");
    let vault = Arc::new(SandboxVault::new());

    // Default config: Python flags DENIED.
    let default_bridge = Arc::new(
        BlenderBridge::from_binary_path(&mock_blender, BlenderBridgeConfig::default()).unwrap(),
    );
    let provider = BridgeCommandProvider::new(default_bridge);

    for bad_args in [
        vec!["-b", "/workspace/scene.blend", "--python-expr", "import os"],
        vec!["-b", "/workspace/scene.blend", "-P", "/workspace/script.py"],
        vec![
            "-b",
            "/workspace/scene.blend",
            "--python",
            "/workspace/script.py",
        ],
        vec!["-b", "/workspace/scene.blend", "--python-console"],
        vec!["-b", "/workspace/scene.blend", "--enable-autoexec"],
        vec!["-b", "/workspace/scene.blend", "-y"],
        vec!["/workspace/scene.blend"], // missing -b / --background
        vec!["-b", "/workspace/scene.blend", "-F", "UNKNOWN_FMT"],
    ] {
        let ctx = make_ctx(
            vfs.clone(),
            vault.clone(),
            VfsPath::new("/workspace").unwrap(),
            bad_args.into_iter().map(str::to_owned).collect(),
        );
        let err = run_provider_capturing_output(&provider, ctx, &[])
            .await
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::BridgeDenied(_)),
            "expected BridgeDenied, got {err:?}"
        );
    }

    // Valid headless render: `-b /workspace/scene.blend -F PNG -f 1`.
    let ctx_ok = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![
            "-b".to_owned(),
            "/workspace/scene.blend".to_owned(),
            "-F".to_owned(),
            "PNG".to_owned(),
            "-f".to_owned(),
            "1".to_owned(),
        ],
    );
    let (code, stdout, stderr) = run_provider_capturing_output(&provider, ctx_ok, &[])
        .await
        .unwrap();
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("BLENDER_ARGS=-b "), "stdout: {stdout}");
    assert!(stdout.contains("-F PNG -f 1"), "stdout: {stdout}");
    assert!(read_vfs_file(&vfs, "/workspace/render_0001.png").starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(host_ws.path().join("render_0001.png").is_file());

    // Opt-in allow_python_scripts(true) permits `-P /workspace/script.py`.
    let py_cfg = BlenderBridgeConfig::default()
        .extra_search_dir(temp.path())
        .allow_python_scripts(true);
    let py_bridge = Arc::new(BlenderBridge::discover(py_cfg).unwrap());
    let py_provider = BridgeCommandProvider::new(py_bridge);

    let ctx_py = make_ctx(
        vfs,
        vault,
        VfsPath::new("/workspace").unwrap(),
        vec![
            "-b".to_owned(),
            "/workspace/scene.blend".to_owned(),
            "-P".to_owned(),
            "/workspace/script.py".to_owned(),
        ],
    );
    let (code, stdout, stderr) = run_provider_capturing_output(&py_provider, ctx_py, &[])
        .await
        .unwrap();
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("script.py"), "stdout: {stdout}");
}

#[tokio::test]
async fn blender_bridge_rejects_inline_python_flags_and_allows_anim_render_flags() {
    let temp = TempDir::new().unwrap();
    let mock_blender = create_test_helper_binary(
        temp.path(),
        "blender",
        r#"echo "ANIM_OK=$*""#,
        r#"echo ANIM_OK=%*"#,
    );

    let (vfs, _workspace) = setup_vfs_with_workspace();
    write_vfs_file(&vfs, "/workspace/anim.blend", b"BLENDER-v300");
    let vault = Arc::new(SandboxVault::new());

    let bridge = Arc::new(
        BlenderBridge::from_binary_path(&mock_blender, BlenderBridgeConfig::default()).unwrap(),
    );
    let provider = BridgeCommandProvider::new(bridge);

    // Inline `=` Python flags must also be blocked.
    for inline_bad in [
        vec!["-b", "/workspace/anim.blend", "--python-expr=import os"],
        vec![
            "-b",
            "/workspace/anim.blend",
            "--python=/workspace/script.py",
        ],
        vec!["-b", "/workspace/anim.blend", "-P=/workspace/script.py"],
    ] {
        let ctx = make_ctx(
            vfs.clone(),
            vault.clone(),
            VfsPath::new("/workspace").unwrap(),
            inline_bad.into_iter().map(str::to_owned).collect(),
        );
        assert!(matches!(
            run_provider_capturing_output(&provider, ctx, &[])
                .await
                .unwrap_err(),
            RuntimeError::BridgeDenied(_)
        ));
    }

    // Full animation flags: -b <scene.blend> -a -E CYCLES -t 4 -o /workspace/out/frame_
    let ctx_anim = make_ctx(
        vfs,
        vault,
        VfsPath::new("/workspace").unwrap(),
        vec![
            "-b".to_owned(),
            "/workspace/anim.blend".to_owned(),
            "-a".to_owned(),
            "-E".to_owned(),
            "CYCLES".to_owned(),
            "-t".to_owned(),
            "4".to_owned(),
            "-o".to_owned(),
            "/workspace/out/frame_".to_owned(),
        ],
    );
    let (code, stdout, stderr) = run_provider_capturing_output(&provider, ctx_anim, &[])
        .await
        .unwrap();
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("-a -E CYCLES -t 4 -o"));
}

#[tokio::test]
async fn faber_rpc_bridge_tracks_relative_paths_and_rejects_traversal() {
    let (vfs, _workspace) = setup_vfs_with_workspace();
    write_vfs_file(&vfs, "/workspace/beat.faber", b"{}");
    let vault = Arc::new(SandboxVault::new());

    let client = Arc::new(MockFaberRpcClient::new());
    let bridge = Arc::new(FaberRpcBridge::new(client));
    let provider = BridgeCommandProvider::new(bridge);

    let ctx_tracks = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![
            "tracks".to_owned(),
            "beat.faber".to_owned(),
            "--json".to_owned(),
        ],
    );
    let (code, stdout, _) = run_provider_capturing_output(&provider, ctx_tracks, &[])
        .await
        .unwrap();
    assert_eq!(code, 0);
    assert!(stdout.contains("Drums Bus"));

    // Path traversal escaping allowed mounts must be denied.
    let ctx_escape = make_ctx(
        vfs,
        vault,
        VfsPath::new("/workspace").unwrap(),
        vec!["probe".to_owned(), "../etc/passwd".to_owned()],
    );
    assert!(matches!(
        run_provider_capturing_output(&provider, ctx_escape, &[])
            .await
            .unwrap_err(),
        RuntimeError::BridgeDenied(_)
    ));
}

#[tokio::test]
async fn external_binary_bridge_kills_timed_out_child_and_reports_nonzero_exit() {
    let temp = TempDir::new().unwrap();
    let slow_bin = create_test_helper_binary(
        temp.path(),
        "slow_bin",
        // Pure POSIX shell: `while` spin / `sleep` if available; `read` blocks on FIFO/sleep?
        // Actually on Linux `/bin/sleep` is in /bin, or reading from a closed/non-EOF? Wait:
        // `exec 3<&0; while read -r _; do :; done`? No, stdin is closed immediately.
        // Call `/bin/sleep 5` if present, else busy loop with shell counter.
        "if [ -x /bin/sleep ]; then /bin/sleep 5; else i=0; while [ $i -lt 5000000 ]; do i=$((i+1)); done; fi",
        "ping -n 6 127.0.0.1 > nul",
    );
    let fail_bin = create_test_helper_binary(
        temp.path(),
        "fail_bin",
        "echo 'boom' >&2; exit 42",
        "echo boom 1>&2 & exit /b 42",
    );

    let (vfs, _workspace) = setup_vfs_with_workspace();
    let vault = Arc::new(SandboxVault::new());

    // Non-zero exit propagation.
    let fail_bridge = Arc::new(
        ExternalBinaryBridge::new(
            "fail_bin",
            &fail_bin,
            HostBridgePolicy {
                allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let fail_provider = BridgeCommandProvider::new(fail_bridge);
    let ctx_fail = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        Vec::new(),
    );
    let (code, _, stderr) = run_provider_capturing_output(&fail_provider, ctx_fail, &[])
        .await
        .unwrap();
    assert_eq!(code, 42);
    assert!(stderr.contains("boom"));

    // Timeout enforcement.
    let slow_bridge = Arc::new(
        ExternalBinaryBridge::new(
            "slow_bin",
            &slow_bin,
            HostBridgePolicy {
                allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
                timeout: Duration::from_millis(50),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let slow_provider = BridgeCommandProvider::new(slow_bridge);
    let ctx_slow = make_ctx(vfs, vault, VfsPath::new("/workspace").unwrap(), Vec::new());
    let err = run_provider_capturing_output(&slow_provider, ctx_slow, &[])
        .await
        .unwrap_err();
    assert!(matches!(err, RuntimeError::Timeout));
}
