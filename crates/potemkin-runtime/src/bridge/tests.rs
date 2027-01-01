#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use potemkin_net::DefaultDenyPolicy;
use potemkin_vault::{SandboxVault, SecretVisibility, format_secret_handle};
use potemkin_vfs::{
    DefaultTelemetryProvider, HostMount, HostMountMode, MemoryMount, OpenFlags, ProcessContextInfo,
    VfsError, VfsMount, VfsPath, VirtualRoot,
};

use super::{BridgeCommandProvider, HostBridgePolicy, HostCommandBridge};
use crate::proc::{CancellationToken, FdTable, VirtualFd, bounded_pipe};
use crate::{
    CommandProvider, ExecLimits, ExecOutput, ExitStatus, ProcessContext, RuntimeError,
    RuntimeEvent, RuntimeEventSink,
};

#[derive(Default)]
struct RecordingSink {
    events: Mutex<Vec<RuntimeEvent>>,
}

impl RecordingSink {
    fn snapshot(&self) -> Vec<RuntimeEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl RuntimeEventSink for RecordingSink {
    fn emit(&self, event: RuntimeEvent) {
        self.events.lock().unwrap().push(event);
    }
}

#[derive(Clone, Debug)]
struct RecordedCall {
    args: Vec<String>,
}

type BridgeHandler = Arc<
    dyn Fn(&[String], &Path, &BTreeMap<String, String>, &[u8]) -> Result<ExecOutput, RuntimeError>
        + Send
        + Sync,
>;

struct MockBridge {
    name: String,
    policy: HostBridgePolicy,
    calls: Mutex<Vec<RecordedCall>>,
    handler: BridgeHandler,
    delay: Duration,
}

impl MockBridge {
    fn new(name: &str, policy: HostBridgePolicy, handler: BridgeHandler) -> Self {
        Self {
            name: name.to_owned(),
            policy,
            calls: Mutex::new(Vec::new()),
            handler,
            delay: Duration::ZERO,
        }
    }

    fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl HostCommandBridge for MockBridge {
    fn name(&self) -> &str {
        &self.name
    }

    fn policy(&self) -> &HostBridgePolicy {
        &self.policy
    }

    async fn invoke(
        &self,
        args: &[String],
        staged_cwd: &Path,
        env: &BTreeMap<String, String>,
        stdin: &[u8],
    ) -> Result<ExecOutput, RuntimeError> {
        self.calls.lock().unwrap().push(RecordedCall {
            args: args.to_vec(),
        });
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        (self.handler)(args, staged_cwd, env, stdin)
    }
}

fn default_ok_output() -> ExecOutput {
    ExecOutput {
        status: ExitStatus::success(),
        stdout: Vec::new(),
        stderr: Vec::new(),
        truncated: false,
        duration: Duration::from_millis(1),
    }
}

fn make_ctx(
    vfs: Arc<VirtualRoot>,
    vault: Arc<SandboxVault>,
    cwd: VfsPath,
    args: Vec<String>,
) -> ProcessContext {
    ProcessContext {
        pid: 10,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd,
        env: BTreeMap::new(),
        argv0: "test-bridge".to_owned(),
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

fn vfs_write_file(mount: &dyn VfsMount, rel: &str, data: &[u8]) {
    let mut f = mount
        .open(
            &VfsPath::new(rel).unwrap(),
            OpenFlags {
                write: true,
                create: true,
                truncate: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
    f.write(data).unwrap();
    f.flush().unwrap();
    mount
        .set_owner(&VfsPath::new(rel).unwrap(), 1000, 1000)
        .unwrap();
}

fn vfs_as_mount(vfs: &VirtualRoot, mount_point: &str) -> Arc<dyn VfsMount> {
    vfs.resolve_mount(&VfsPath::new(mount_point).unwrap())
        .unwrap()
        .0
}

fn vfs_read_file(mount: &dyn VfsMount, rel: &str) -> Vec<u8> {
    let mut f = mount
        .open(
            &VfsPath::new(rel).unwrap(),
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

#[tokio::test]
async fn flag_and_subcommand_policy_validation() {
    let (vfs, _) = setup_vfs_with_workspace();
    let vault = Arc::new(SandboxVault::new());
    let policy = HostBridgePolicy {
        allowed_subcommands: vec!["render".to_owned(), "inspect".to_owned()],
        allowed_flags: vec!["-b".to_owned(), "--format".to_owned()],
        denied_flags: vec!["--python-expr".to_owned(), "-P".to_owned()],
        allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
        stage_temp_dir: false,
        ..Default::default()
    };

    let bridge = Arc::new(MockBridge::new(
        "blender",
        policy,
        Arc::new(|_, _, _, _| Ok(default_ok_output())),
    ));
    let provider = BridgeCommandProvider::new(bridge.clone());
    assert_eq!(provider.name(), "blender");
    assert_eq!(provider.bridge().name(), "blender");

    // Allowed flags (including --flag=val) + allowed subcommand
    let ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![
            "-b".to_owned(),
            "--format=json".to_owned(),
            "render".to_owned(),
        ],
    );
    assert_eq!(provider.execute(ctx).await.unwrap(), ExitStatus::success());
    assert_eq!(bridge.calls().len(), 1);

    // Denied flag (exact)
    let ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec!["render".to_owned(), "--python-expr".to_owned()],
    );
    assert!(matches!(
        provider.execute(ctx).await,
        Err(RuntimeError::BridgeDenied(_))
    ));

    // Denied flag (--flag=val prefix)
    let ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![
            "render".to_owned(),
            "--python-expr=import os; os.system('id')".to_owned(),
        ],
    );
    assert!(matches!(
        provider.execute(ctx).await,
        Err(RuntimeError::BridgeDenied(_))
    ));

    // Denied flag cannot be smuggled past `--`
    let ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![
            "render".to_owned(),
            "--".to_owned(),
            "--python-expr=1".to_owned(),
        ],
    );
    assert!(matches!(
        provider.execute(ctx).await,
        Err(RuntimeError::BridgeDenied(_))
    ));

    // Denied short flag attached form (-P/tmp/evil.py when -P is denied)
    let ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec!["render".to_owned(), "-P/tmp/evil.py".to_owned()],
    );
    assert!(matches!(
        provider.execute(ctx).await,
        Err(RuntimeError::BridgeDenied(_))
    ));

    // Unlisted flag when allowed_flags is non-empty
    let ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec!["render".to_owned(), "--unknown".to_owned()],
    );
    assert!(matches!(
        provider.execute(ctx).await,
        Err(RuntimeError::BridgeDenied(_))
    ));

    // Disallowed subcommand
    let ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec!["shell".to_owned()],
    );
    assert!(matches!(
        provider.execute(ctx).await,
        Err(RuntimeError::BridgeDenied(_))
    ));

    // Missing subcommand when allowed_subcommands is non-empty
    let ctx = make_ctx(
        vfs,
        vault,
        VfsPath::new("/workspace").unwrap(),
        vec!["-b".to_owned()],
    );
    assert!(matches!(
        provider.execute(ctx).await,
        Err(RuntimeError::BridgeDenied(_))
    ));
}

#[tokio::test]
async fn vfs_path_outside_allowed_mounts_and_escapes_rejected() {
    let (vfs, workspace) = setup_vfs_with_workspace();
    workspace
        .symlink("/etc/passwd", &VfsPath::new("/leak_link").unwrap())
        .unwrap();
    let vault = Arc::new(SandboxVault::new());
    let policy = HostBridgePolicy {
        allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
        stage_temp_dir: false,
        ..Default::default()
    };

    let bridge = Arc::new(MockBridge::new(
        "tool",
        policy,
        Arc::new(|_, _, _, _| Ok(default_ok_output())),
    ));
    let provider = BridgeCommandProvider::new(bridge.clone());

    let denied_cases: Vec<(VfsPath, Vec<String>)> = vec![
        // cwd outside allowed mounts
        (VfsPath::new("/etc").unwrap(), vec!["status".to_owned()]),
        // absolute path outside allowed mounts
        (
            VfsPath::new("/workspace").unwrap(),
            vec!["/etc/passwd".to_owned()],
        ),
        // relative traversal escaping allowed mount
        (
            VfsPath::new("/workspace").unwrap(),
            vec!["../etc/passwd".to_owned()],
        ),
        // --flag=/outside/path
        (
            VfsPath::new("/workspace").unwrap(),
            vec!["--input=/etc/passwd".to_owned()],
        ),
        // VFS symlink inside /workspace pointing to /etc/passwd
        (
            VfsPath::new("/workspace").unwrap(),
            vec!["/workspace/leak_link".to_owned()],
        ),
        // Windows / host path injection attempts
        (
            VfsPath::new("/workspace").unwrap(),
            vec!["C:\\Windows\\System32\\cmd.exe".to_owned()],
        ),
        (
            VfsPath::new("/workspace").unwrap(),
            vec!["\\\\?\\C:\\secret".to_owned()],
        ),
        (
            VfsPath::new("/workspace").unwrap(),
            vec!["foo\0bar".to_owned()],
        ),
    ];

    for (cwd, args) in denied_cases {
        let ctx = make_ctx(vfs.clone(), vault.clone(), cwd, args.clone());
        let res = provider.execute(ctx).await;
        assert!(
            matches!(res, Err(RuntimeError::BridgeDenied(_))),
            "expected BridgeDenied for args {args:?}, got {res:?}"
        );
    }
    assert_eq!(bridge.calls().len(), 0);

    // Non-path literals like "4/4" or "https://example.com/a/b" are allowed untouched.
    let ctx = make_ctx(
        vfs,
        vault,
        VfsPath::new("/workspace").unwrap(),
        vec!["4/4".to_owned(), "https://example.com/a/b".to_owned()],
    );
    assert!(provider.execute(ctx).await.is_ok());
    assert_eq!(
        bridge.calls()[0].args,
        vec!["4/4".to_owned(), "https://example.com/a/b".to_owned()]
    );
}

#[tokio::test]
async fn staging_roundtrip_syncs_changes_and_emits_vfs_events() {
    let (vfs, workspace) = setup_vfs_with_workspace();
    vfs_write_file(&*workspace, "/input.txt", b"original");
    vfs_write_file(&*workspace, "/delete_me.txt", b"bye");

    let vault = Arc::new(SandboxVault::new());
    let sink = Arc::new(RecordingSink::default());
    let policy = HostBridgePolicy {
        allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
        stage_temp_dir: true,
        ..Default::default()
    };

    let bridge = Arc::new(MockBridge::new(
        "processor",
        policy,
        Arc::new(|args, staged_cwd, _, _| {
            assert!(staged_cwd.ends_with("workspace"));
            let input_path = Path::new(&args[0]);
            assert_eq!(std::fs::read(input_path).unwrap(), b"original");
            std::fs::write(input_path, b"modified").unwrap();
            std::fs::create_dir_all(staged_cwd.join("sub")).unwrap();
            std::fs::write(staged_cwd.join("sub/created.txt"), b"fresh").unwrap();
            std::fs::remove_file(staged_cwd.join("delete_me.txt")).unwrap();
            Ok(default_ok_output())
        }),
    ));

    let provider = BridgeCommandProvider::new(bridge.clone());
    let mut ctx = make_ctx(
        vfs.clone(),
        vault,
        VfsPath::new("/workspace").unwrap(),
        vec!["input.txt".to_owned()],
    );
    ctx.events = Some(sink.clone());

    let status = provider.execute(ctx).await.unwrap();
    assert!(status.is_success());

    // Translated path passed to bridge must be inside a temp dir, not raw `/workspace/input.txt`.
    let call = &bridge.calls()[0];
    assert_ne!(call.args[0], "input.txt");
    assert!(Path::new(&call.args[0]).ends_with("workspace/input.txt"));

    // Mounted workspace reflects modified, created, and deleted files.
    assert_eq!(vfs_read_file(&*workspace, "/input.txt"), b"modified");
    assert_eq!(vfs_read_file(&*workspace, "/sub/created.txt"), b"fresh");
    assert!(
        workspace
            .stat(&VfsPath::new("/delete_me.txt").unwrap(), false)
            .is_err()
    );

    let events = sink.snapshot();
    assert!(events.iter().any(|e| matches!(
        e,
        RuntimeEvent::VfsChanged { path, kind } if path.as_str() == "/workspace/input.txt" && kind == "write"
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        RuntimeEvent::VfsChanged { path, kind } if path.as_str() == "/workspace/sub/created.txt" && kind == "create"
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        RuntimeEvent::VfsChanged { path, kind } if path.as_str() == "/workspace/delete_me.txt" && kind == "unlink"
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        RuntimeEvent::BridgeInvoked { bridge, exit_code: 0 } if bridge == "processor"
    )));
}

#[tokio::test]
async fn readonly_mount_staging_allows_reads_and_rejects_mutations() {
    let host_dir = tempfile::TempDir::new().unwrap();
    std::fs::write(host_dir.path().join("readonly.txt"), b"immutable").unwrap();

    let vfs =
        Arc::new(VirtualRoot::faux_linux("user", Arc::new(DefaultTelemetryProvider)).unwrap());
    let ro_mount =
        Arc::new(HostMount::open_path(host_dir.path(), HostMountMode::ReadOnly).unwrap());
    vfs.mount(VfsPath::new("/data").unwrap(), ro_mount).unwrap();

    let vault = Arc::new(SandboxVault::new());
    let policy = HostBridgePolicy {
        allowed_vfs_mounts: vec![VfsPath::new("/data").unwrap()],
        stage_temp_dir: true,
        ..Default::default()
    };

    // Reading only succeeds cleanly.
    let reader_bridge = Arc::new(MockBridge::new(
        "ro-reader",
        policy.clone(),
        Arc::new(|args, _, _, _| {
            assert_eq!(std::fs::read(&args[0]).unwrap(), b"immutable");
            Ok(default_ok_output())
        }),
    ));
    let reader = BridgeCommandProvider::new(reader_bridge);
    let ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/data").unwrap(),
        vec!["/data/readonly.txt".to_owned()],
    );
    assert!(reader.execute(ctx).await.is_ok());

    // Attempting to write to staged ReadOnly mount fails on sync-back with VfsError::ReadOnly.
    let writer_bridge = Arc::new(MockBridge::new(
        "ro-writer",
        policy,
        Arc::new(|_, staged_cwd, _, _| {
            std::fs::write(staged_cwd.join("evil.txt"), b"mutated").unwrap();
            Ok(default_ok_output())
        }),
    ));
    let writer = BridgeCommandProvider::new(writer_bridge);
    let ctx = make_ctx(
        vfs,
        vault,
        VfsPath::new("/data").unwrap(),
        vec!["/data/readonly.txt".to_owned()],
    );
    let err = writer.execute(ctx).await.unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::Vfs(VfsError::ReadOnly(_)) | RuntimeError::BridgeDenied(_)
        ),
        "expected ReadOnly/BridgeDenied error, got {err:?}"
    );
    assert!(!host_dir.path().join("evil.txt").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn host_symlink_created_in_staging_dir_is_rejected() {
    let (vfs, _) = setup_vfs_with_workspace();
    let vault = Arc::new(SandboxVault::new());
    let policy = HostBridgePolicy {
        allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
        stage_temp_dir: true,
        ..Default::default()
    };

    let bridge = Arc::new(MockBridge::new(
        "symlink-creator",
        policy,
        Arc::new(|_, staged_cwd, _, _| {
            std::os::unix::fs::symlink("/etc/passwd", staged_cwd.join("escape")).unwrap();
            Ok(default_ok_output())
        }),
    ));
    let provider = BridgeCommandProvider::new(bridge);
    let ctx = make_ctx(
        vfs.clone(),
        vault,
        VfsPath::new("/workspace").unwrap(),
        vec![],
    );
    let res = provider.execute(ctx).await;
    assert!(matches!(res, Err(RuntimeError::BridgeDenied(_))));
    let vfs_ctx = ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0,
        cwd: VfsPath::root(),
        open_fds: vec![],
    };
    assert!(
        vfs.stat_with_ctx(&vfs_ctx, &VfsPath::new("/workspace/escape").unwrap(), false)
            .is_err()
    );
}

#[tokio::test]
async fn scrubbed_env_and_secret_reconstruction_and_redaction() {
    let (vfs, _) = setup_vfs_with_workspace();
    let vault = Arc::new(SandboxVault::new());
    let faber_secret = "sk-faber-super-secret-token-98765";
    let net_only_secret = "sk-net-only-secret-12345";

    vault
        .set(
            "FABER_KEY",
            faber_secret,
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec![],
                allowed_bridges: vec!["faber".to_owned()],
            },
        )
        .unwrap();
    vault
        .set(
            "NET_KEY",
            net_only_secret,
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec!["api.example.com".to_owned()],
                allowed_bridges: vec!["other-bridge".to_owned()],
            },
        )
        .unwrap();

    let policy = HostBridgePolicy {
        allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
        stage_temp_dir: false,
        scrubbed_env_allowlist: vec!["ALLOWED_ENV".to_owned(), "API_TOKEN".to_owned()],
        max_output_bytes: 128,
        ..Default::default()
    };

    let hex_secret: String = faber_secret
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let hex_secret_for_handler = hex_secret.clone();
    let bridge = Arc::new(MockBridge::new(
        "faber",
        policy,
        Arc::new(move |args, staged_cwd, env, _| {
            assert_eq!(staged_cwd, Path::new("/workspace"));
            // Scrubbed env must contain ONLY allowlisted keys, never LEAKY_ENV or host env.
            assert_eq!(env.len(), 2);
            assert_eq!(env.get("ALLOWED_ENV").unwrap(), "safe-val");
            assert_eq!(env.get("API_TOKEN").unwrap(), faber_secret);
            assert_eq!(args[0], format!("Bearer {faber_secret}"));

            // Echo raw + hex secret into stdout/stderr to verify SecretRedactor scrubs both.
            Ok(ExecOutput {
                status: ExitStatus(7),
                stdout: format!("ok raw={faber_secret} hex={hex_secret_for_handler}").into_bytes(),
                stderr: format!("err {faber_secret}").into_bytes(),
                truncated: false,
                duration: Duration::from_millis(1),
            })
        }),
    ));
    let provider = BridgeCommandProvider::new(bridge);

    let (out_w, out_r) = bounded_pipe(16);
    let (err_w, err_r) = bounded_pipe(16);
    let sink = Arc::new(RecordingSink::default());

    let mut ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![format!("Bearer {}", format_secret_handle("FABER_KEY"))],
    );
    ctx.env
        .insert("ALLOWED_ENV".to_owned(), "safe-val".to_owned());
    ctx.env
        .insert("API_TOKEN".to_owned(), format_secret_handle("FABER_KEY"));
    ctx.env
        .insert("LEAKY_ENV".to_owned(), "must-not-appear".to_owned());
    let out_fd = ctx.fd_table.alloc(VirtualFd::PipeWriter(out_w));
    ctx.fd_table.dup2(out_fd, 1).unwrap();
    let err_fd = ctx.fd_table.alloc(VirtualFd::PipeWriter(err_w));
    ctx.fd_table.dup2(err_fd, 2).unwrap();
    ctx.events = Some(sink.clone());

    let status = provider.execute(ctx).await.unwrap();
    assert_eq!(status, ExitStatus(7));

    let stdout = out_r.read().await.unwrap();
    let stderr = err_r.read().await.unwrap();
    let stdout_str = String::from_utf8(stdout.to_vec()).unwrap();
    let stderr_str = String::from_utf8(stderr.to_vec()).unwrap();

    assert!(!stdout_str.contains(faber_secret));
    assert!(!stdout_str.contains(&hex_secret));
    assert!(stdout_str.contains("[REDACTED:FABER_KEY]"));
    assert!(!stderr_str.contains(faber_secret));
    assert_eq!(stderr_str, "err [REDACTED:FABER_KEY]");

    assert!(sink.snapshot().iter().any(|e| matches!(
        e,
        RuntimeEvent::BridgeInvoked { bridge, exit_code: 7 } if bridge == "faber"
    )));

    // Unauthorized bridge secret reconstruction must fail.
    let mut unauth_ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![format_secret_handle("NET_KEY")],
    );
    unauth_ctx.env.clear();
    let err = provider.execute(unauth_ctx).await.unwrap_err();
    assert!(matches!(
        err,
        RuntimeError::BridgeDenied(_)
            | RuntimeError::Vault(potemkin_vault::VaultError::UnauthorizedTarget { .. })
    ));

    // Error message returned by bridge must also be scrubbed by SecretRedactor.
    let leak_err_bridge = Arc::new(MockBridge::new(
        "faber",
        HostBridgePolicy {
            allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
            stage_temp_dir: false,
            ..Default::default()
        },
        Arc::new(move |_, _, _, _| Err(RuntimeError::Wasm(format!("boom: {faber_secret}")))),
    ));
    let leak_provider = BridgeCommandProvider::new(leak_err_bridge);
    let ctx = make_ctx(vfs, vault, VfsPath::new("/workspace").unwrap(), vec![]);
    let err = leak_provider.execute(ctx).await.unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains(faber_secret));
    assert!(msg.contains("[REDACTED:FABER_KEY]"));
}

#[tokio::test]
async fn fd_io_truncation_timeout_and_cancellation() {
    let (vfs, _) = setup_vfs_with_workspace();
    let vault = Arc::new(SandboxVault::new());

    // 1. Stdin PipeReader + output truncation + DevNull/Stdout handling
    let policy = HostBridgePolicy {
        allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
        stage_temp_dir: false,
        max_output_bytes: 5,
        timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let bridge = Arc::new(MockBridge::new(
        "echo",
        policy,
        Arc::new(|_, _, _, stdin| {
            let mut out = stdin.to_vec();
            out.extend_from_slice(b"-123456789");
            Ok(ExecOutput {
                status: ExitStatus::success(),
                stdout: out,
                stderr: b"abcdefg".to_vec(),
                truncated: false,
                duration: Duration::from_millis(1),
            })
        }),
    ));
    let provider = BridgeCommandProvider::new(bridge);

    let (in_w, in_r) = bounded_pipe(4);
    in_w.write(b"hi").await.unwrap();
    drop(in_w);
    let (out_w, out_r) = bounded_pipe(4);

    let mut ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![],
    );
    let in_fd = ctx.fd_table.alloc(VirtualFd::PipeReader(in_r));
    ctx.fd_table.dup2(in_fd, 0).unwrap();
    let out_fd = ctx.fd_table.alloc(VirtualFd::PipeWriter(out_w));
    ctx.fd_table.dup2(out_fd, 1).unwrap();
    let null_fd = ctx.fd_table.alloc(VirtualFd::DevNull);
    ctx.fd_table.dup2(null_fd, 2).unwrap();

    assert!(provider.execute(ctx).await.is_ok());
    let stdout = out_r.read().await.unwrap();
    assert_eq!(stdout.as_ref(), b"hi-12");

    // 2. DevZero on fd 0 returns empty stdin cleanly, and VfsFile on fd 0/1 works end-to-end
    vfs_write_file(
        &*vfs_as_mount(&vfs, "/workspace"),
        "/in_fd.txt",
        b"from-vfs-fd",
    );
    let vfs_ctx = ProcessContextInfo {
        pid: 10,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd: VfsPath::new("/workspace").unwrap(),
        open_fds: vec![],
    };
    let in_vfs_file = vfs
        .open_with_ctx(
            &vfs_ctx,
            &VfsPath::new("/workspace/in_fd.txt").unwrap(),
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .unwrap();
    let out_vfs_file = vfs
        .open_with_ctx(
            &vfs_ctx,
            &VfsPath::new("/workspace/out_fd.txt").unwrap(),
            OpenFlags {
                write: true,
                create: true,
                truncate: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();

    let mut ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![],
    );
    let in_fd = ctx
        .fd_table
        .alloc(VirtualFd::VfsFile(Arc::new(Mutex::new(in_vfs_file))));
    ctx.fd_table.dup2(in_fd, 0).unwrap();
    let out_fd = ctx
        .fd_table
        .alloc(VirtualFd::VfsFile(Arc::new(Mutex::new(out_vfs_file))));
    ctx.fd_table.dup2(out_fd, 1).unwrap();
    assert!(provider.execute(ctx).await.is_ok());

    let recorded_out = vfs_read_file(&*vfs_as_mount(&vfs, "/workspace"), "/out_fd.txt");
    assert_eq!(recorded_out, b"from-");

    // DevZero on fd 0 returns empty stdin cleanly; VirtualFd::Stdout/Stderr do not touch host stdio.
    let mut ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![],
    );
    let zero_fd = ctx.fd_table.alloc(VirtualFd::DevZero);
    ctx.fd_table.dup2(zero_fd, 0).unwrap();
    assert!(provider.execute(ctx).await.is_ok());

    // 3. Timeout enforcement
    let slow_bridge = Arc::new(
        MockBridge::new(
            "slow",
            HostBridgePolicy {
                allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
                stage_temp_dir: false,
                timeout: Duration::from_millis(30),
                ..Default::default()
            },
            Arc::new(|_, _, _, _| Ok(default_ok_output())),
        )
        .with_delay(Duration::from_millis(500)),
    );
    let slow_provider = BridgeCommandProvider::new(slow_bridge);
    let ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec![],
    );
    assert!(matches!(
        slow_provider.execute(ctx).await,
        Err(RuntimeError::Timeout)
    ));

    // 4. Cooperative cancellation preemption
    let cancel_bridge = Arc::new(
        MockBridge::new(
            "cancel",
            HostBridgePolicy {
                allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
                stage_temp_dir: false,
                timeout: Duration::from_secs(10),
                ..Default::default()
            },
            Arc::new(|_, _, _, _| Ok(default_ok_output())),
        )
        .with_delay(Duration::from_secs(5)),
    );
    let cancel_provider = BridgeCommandProvider::new(cancel_bridge);
    let ctx = make_ctx(vfs, vault, VfsPath::new("/workspace").unwrap(), vec![]);
    let cancel_handle = ctx.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel_handle.cancel();
    });
    assert!(matches!(
        cancel_provider.execute(ctx).await,
        Err(RuntimeError::Cancelled)
    ));
}

#[tokio::test]
async fn in_mount_symlinks_stage_and_resolve_while_byte_cap_enforced() {
    let (vfs, workspace) = setup_vfs_with_workspace();
    workspace
        .mkdir(&VfsPath::new("/sub").unwrap(), 0o755)
        .unwrap();
    vfs_write_file(&*workspace, "/sub/target.txt", b"via_symlink");
    workspace
        .symlink(
            "/workspace/sub/target.txt",
            &VfsPath::new("/link.txt").unwrap(),
        )
        .unwrap();

    let vault = Arc::new(SandboxVault::new());
    let policy = HostBridgePolicy {
        allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
        stage_temp_dir: true,
        ..Default::default()
    };

    let bridge = Arc::new(MockBridge::new(
        "sym_tool",
        policy,
        Arc::new(|args, staged_cwd, _, _| {
            let arg_bytes = std::fs::read(&args[0])?;
            let link_bytes = std::fs::read(staged_cwd.join("link.txt"))?;
            assert_eq!(arg_bytes, b"via_symlink");
            assert_eq!(link_bytes, b"via_symlink");
            Ok(ExecOutput {
                status: ExitStatus::success(),
                stdout: b"symlink_ok\n".to_vec(),
                stderr: Vec::new(),
                truncated: false,
                duration: Duration::from_millis(1),
            })
        }),
    ));
    let provider = BridgeCommandProvider::new(bridge);

    let ctx = make_ctx(
        vfs.clone(),
        vault.clone(),
        VfsPath::new("/workspace").unwrap(),
        vec!["/workspace/link.txt".to_owned()],
    );
    assert_eq!(provider.execute(ctx).await.unwrap(), ExitStatus::success());
    // Original VFS symlink must remain intact as a symlink.
    let vfs_ctx = ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    };
    assert_eq!(
        vfs.stat_with_ctx(
            &vfs_ctx,
            &VfsPath::new("/workspace/link.txt").unwrap(),
            false
        )
        .unwrap()
        .file_type,
        potemkin_vfs::FileType::Symlink
    );

    // Staging byte cap enforcement (exceeding `max_memory_bytes` fails with BridgeDenied).
    vfs_write_file(&*workspace, "/big.bin", &vec![b'x'; 4096]);
    let mut cap_ctx = make_ctx(vfs, vault, VfsPath::new("/workspace").unwrap(), vec![]);
    cap_ctx.limits.max_memory_bytes = Some(2048);
    assert!(matches!(
        provider.execute(cap_ctx).await,
        Err(RuntimeError::BridgeDenied(_))
    ));
}
