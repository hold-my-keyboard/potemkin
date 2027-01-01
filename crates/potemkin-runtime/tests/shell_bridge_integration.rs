#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use potemkin_net::DefaultDenyPolicy;
use potemkin_runtime::bridge::BridgeCommandProvider;
use potemkin_runtime::proc::resolve_guest_env;
use potemkin_runtime::shell::{ShellEngine, ShellSession};
use potemkin_runtime::{
    CancellationToken, CommandProvider, CommandRegistry, ExecLimits, ExecOutput, ExitStatus,
    FdTable, HostBridgePolicy, HostCommandBridge, ProcessContext, RuntimeError, RuntimeEvent,
    RuntimeEventSink, RuntimeTelemetryProvider, WasmEngine, WasmRunner,
};
use potemkin_vault::{EnvPolicy, SandboxVault, SecretVisibility};
use potemkin_vfs::{
    HostMount, HostMountMode, MemoryMount, OpenFlags, ProcessContextInfo, SystemTelemetryProvider,
    VfsMount, VfsPath, VirtualRoot,
};

const GUEST_SRC: &str = r#"
use std::io::{self, Read};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let first = args.get(1).map(String::as_str).unwrap_or("");
    if first == "prefix" {
        let tag = args.get(2).map(String::as_str).unwrap_or("wasm");
        let mut input = String::new();
        io::stdin().read_to_string(&mut input).expect("read stdin");
        for line in input.lines() {
            println!("{tag}:{line}");
        }
    } else if first == "spin" {
        let mut x = 1u64;
        loop {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            std::hint::black_box(x);
        }
    } else if first == "env_check" {
        let mut vars: Vec<(String, String)> = std::env::vars().collect();
        vars.sort();
        for (k, v) in vars {
            println!("WENV:{k}={v}");
        }
    } else if first.ends_with("wasm_tool") {
        let joined = args[1..].join("|");
        println!("SHEBANG_WASM:{joined}");
    } else {
        eprintln!("unknown guest invocation: {args:?}");
        std::process::exit(2);
    }
}
"#;

struct CompiledShellGuests {
    wasip1: Vec<u8>,
    wasip2: Vec<u8>,
}

fn compile_shell_guests() -> &'static CompiledShellGuests {
    static GUESTS: OnceLock<CompiledShellGuests> = OnceLock::new();
    GUESTS.get_or_init(|| {
        let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("potemkin_shell_bridge_fixtures");
        std::fs::create_dir_all(&cache_dir).expect("create shell_bridge fixture cache dir");

        let src_path = cache_dir.join("shell_bridge_guest.rs");
        let existing = std::fs::read_to_string(&src_path).ok();
        if existing.as_deref() != Some(GUEST_SRC) {
            std::fs::write(&src_path, GUEST_SRC).expect("write shell_bridge_guest.rs");
        }

        let p1_path = cache_dir.join("shell_bridge_guest_p1.wasm");
        let p2_path = cache_dir.join("shell_bridge_guest_p2.wasm");
        compile_if_needed(&src_path, &p1_path, "wasm32-wasip1");
        compile_if_needed(&src_path, &p2_path, "wasm32-wasip2");

        CompiledShellGuests {
            wasip1: std::fs::read(&p1_path).expect("read p1 wasm"),
            wasip2: std::fs::read(&p2_path).expect("read p2 wasm"),
        }
    })
}

fn compile_if_needed(src: &Path, out: &Path, target: &str) {
    let needs_rebuild = match (std::fs::metadata(src), std::fs::metadata(out)) {
        (Ok(s), Ok(o)) => match (s.modified(), o.modified()) {
            (Ok(sm), Ok(om)) => sm > om,
            _ => true,
        },
        _ => true,
    };
    if !needs_rebuild {
        return;
    }
    let tmp = out.with_extension("wasm.tmp");
    let status = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("--target")
        .arg(target)
        .arg("-O")
        .arg(src)
        .arg("-o")
        .arg(&tmp)
        .status()
        .expect("invoke rustc for shell_bridge wasm guest");
    assert!(status.success(), "rustc --target {target} failed");
    std::fs::rename(&tmp, out).expect("rename compiled shell_bridge wasm guest");
}

#[derive(Default)]
struct RecordingEventSink {
    events: Mutex<Vec<RuntimeEvent>>,
}

impl RecordingEventSink {
    fn snapshot(&self) -> Vec<RuntimeEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl RuntimeEventSink for RecordingEventSink {
    fn emit(&self, event: RuntimeEvent) {
        self.events.lock().unwrap().push(event);
    }
}

struct SyncTestBridge {
    name: String,
    policy: HostBridgePolicy,
    invocations: Mutex<Vec<Vec<String>>>,
}

impl SyncTestBridge {
    fn new(name: &str, policy: HostBridgePolicy) -> Self {
        Self {
            name: name.to_owned(),
            policy,
            invocations: Mutex::new(Vec::new()),
        }
    }

    fn invocation_count(&self) -> usize {
        self.invocations.lock().unwrap().len()
    }
}

#[async_trait]
impl HostCommandBridge for SyncTestBridge {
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
        self.invocations.lock().unwrap().push(args.to_vec());

        // Verify staged VFS workspace is populated on host TempDir.
        let staged_seed = std::fs::read_to_string(staged_cwd.join("seed.txt"))?;
        assert_eq!(staged_seed, "initial-line\n");

        // Verify secret handle reconstruction in scrubbed env.
        let token = env
            .get("BRIDGE_AUTH")
            .cloned()
            .unwrap_or_else(|| "missing-auth".to_owned());
        assert_eq!(token, "sk-bridge-secret-998877");

        // Find `--out=<host_staged_path>` and write combined output into it so sync_back
        // propagates the new file into the workspace mount.
        let out_arg = args
            .iter()
            .find_map(|a| a.strip_prefix("--out="))
            .expect("missing --out=<path> arg");
        let stdin_str = String::from_utf8_lossy(stdin).trim().to_owned();
        let file_payload = format!("staged={}|pipe={stdin_str}\n", staged_seed.trim());
        std::fs::write(out_arg, file_payload.as_bytes())?;

        // Deliberately echo the reconstructed secret to stdout to verify BridgeCommandProvider
        // redacts it before returning to the shell pipeline.
        let out_text = format!("bridge:{stdin_str}|echo_secret={token}\n");
        Ok(ExecOutput {
            status: ExitStatus::success(),
            stdout: out_text.into_bytes(),
            stderr: Vec::new(),
            truncated: false,
            duration: Duration::from_millis(1),
        })
    }
}

fn write_vfs_file(vfs: &VirtualRoot, path: &str, data: &[u8], mode: u32, uid: u32, gid: u32) {
    let root_ctx = ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    };
    let vp = VfsPath::new(path).unwrap();
    let mut f = vfs
        .open_with_ctx(
            &root_ctx,
            &vp,
            OpenFlags {
                write: true,
                create: true,
                truncate: true,
                mode,
                ..Default::default()
            },
        )
        .unwrap();
    f.write(data).unwrap();
    f.flush().unwrap();
    vfs.set_mode_with_ctx(&root_ctx, &vp, mode).unwrap();
    vfs.set_owner_with_ctx(&root_ctx, &vp, uid, gid).unwrap();
}

fn read_mount_file(mount: &dyn VfsMount, path: &str) -> Vec<u8> {
    let mut f = mount
        .open(
            &VfsPath::new(path).unwrap(),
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

struct TestHarness {
    shell: ShellEngine,
    ctx: ProcessContext,
    vfs: Arc<VirtualRoot>,
    ws_mount: Arc<MemoryMount>,
    registry: Arc<CommandRegistry>,
    events: Arc<RecordingEventSink>,
}

fn build_env_harness(limits: ExecLimits, ro_host_dir: Option<&Path>) -> TestHarness {
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(
        VirtualRoot::faux_linux(
            "alice",
            Arc::clone(&telemetry) as Arc<dyn SystemTelemetryProvider>,
        )
        .unwrap(),
    );

    let ws_mount = Arc::new(MemoryMount::new());
    ws_mount.set_owner(&VfsPath::root(), 1000, 1000).unwrap();
    vfs.mount(VfsPath::new("/workspace").unwrap(), ws_mount.clone())
        .unwrap();

    if let Some(ro_dir) = ro_host_dir {
        let ro_mount = Arc::new(HostMount::open_path(ro_dir, HostMountMode::ReadOnly).unwrap());
        vfs.mount(VfsPath::new("/ro").unwrap(), ro_mount).unwrap();
    }

    write_vfs_file(
        &vfs,
        "/workspace/seed.txt",
        b"initial-line\n",
        0o644,
        1000,
        1000,
    );

    let vault = Arc::new(SandboxVault::new());
    vault
        .set("GUEST_TAG", "alpha", SecretVisibility::GuestVisible)
        .unwrap();
    vault
        .set(
            "BRIDGE_TOKEN",
            "sk-bridge-secret-998877",
            SecretVisibility::ProtectedSecret {
                description: Some("phase2 bridge secret".to_owned()),
                allowed_hosts: vec![],
                allowed_bridges: vec!["sync_tool".to_owned()],
            },
        )
        .unwrap();

    let policy = EnvPolicy::new("alice");
    let env = resolve_guest_env("alice", Some(&policy), &vault, &BTreeMap::new()).unwrap();

    let guests = compile_shell_guests();
    let wasm_engine = WasmEngine::new().unwrap();
    let wasm_runner =
        WasmRunner::new(wasm_engine, limits.worker_threads).with_telemetry(telemetry.clone());

    let registry = Arc::new(CommandRegistry::new());
    registry.register_wasm("w1_p1", guests.wasip1.clone(), wasm_runner.clone());
    registry.register_wasm("w2_p2", guests.wasip2.clone(), wasm_runner);

    let events = Arc::new(RecordingEventSink::default());
    let shell_engine = ShellEngine::with_registry(Arc::clone(&registry)).with_telemetry(telemetry);

    let ctx = ProcessContext {
        pid: 10,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd: VfsPath::new("/workspace").unwrap(),
        env,
        argv0: "/bin/bash".to_owned(),
        args: Vec::new(),
        fd_table: FdTable::new(),
        vfs: Arc::clone(&vfs),
        net: Arc::new(DefaultDenyPolicy::new()),
        vault,
        events: Some(Arc::clone(&events) as Arc<dyn RuntimeEventSink>),
        limits,
        cancel: CancellationToken::new(),
    };

    TestHarness {
        shell: shell_engine,
        ctx,
        vfs,
        ws_mount,
        registry,
        events,
    }
}

#[tokio::test]
async fn multi_stage_pipe_wasm_builtin_wasm_bridge_cow_and_redaction() {
    let TestHarness {
        shell,
        ctx,
        ws_mount,
        registry,
        events,
        ..
    } = build_env_harness(ExecLimits::default(), None);

    let bridge = Arc::new(SyncTestBridge::new(
        "sync_tool",
        HostBridgePolicy {
            allowed_subcommands: vec!["process".to_owned()],
            allowed_flags: vec!["--out".to_owned()],
            denied_flags: vec!["--eval".to_owned()],
            allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
            stage_temp_dir: true,
            scrubbed_env_allowlist: vec!["BRIDGE_AUTH".to_owned()],
            timeout: Duration::from_secs(10),
            max_output_bytes: 64 * 1024,
        },
    ));
    registry.register_bridge("sync_tool", bridge.clone());

    let out = shell
        .eval(
            &ctx,
            r#"
            w1_p1 prefix p1 < /workspace/seed.txt \
              | while read line; do echo "builtin:$line"; done \
              | w2_p2 prefix p2 \
              | BRIDGE_AUTH='{{POTEMKIN_SECRET:BRIDGE_TOKEN}}' sync_tool process --out=/workspace/bridge_out.txt
            "#,
        )
        .await
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.is_success(),
        "pipeline failed with {:?}, stderr: {stderr}",
        out.status
    );
    assert_eq!(bridge.invocation_count(), 1);
    assert!(
        stdout.contains("bridge:p2:builtin:p1:initial-line|echo_secret=[REDACTED:BRIDGE_TOKEN]"),
        "unexpected pipeline stdout: {stdout}"
    );
    assert!(
        !stdout.contains("sk-bridge-secret-998877"),
        "raw secret leaked in stdout: {stdout}"
    );

    // Bridge-created file synced back into workspace mount.
    let synced_out =
        String::from_utf8(read_mount_file(ws_mount.as_ref(), "/bridge_out.txt")).unwrap();
    assert_eq!(
        synced_out,
        "staged=initial-line|pipe=p2:builtin:p1:initial-line\n"
    );

    let recorded = events.snapshot();
    assert!(
        recorded
            .iter()
            .any(|e| matches!(e, RuntimeEvent::BridgeInvoked { bridge, exit_code: 0 } if bridge == "sync_tool"))
    );
    assert!(
        recorded
            .iter()
            .any(|e| matches!(e, RuntimeEvent::ProcessStarted { .. }))
    );
    assert!(
        recorded
            .iter()
            .any(|e| matches!(e, RuntimeEvent::VfsChanged { .. }))
    );
}

#[tokio::test]
async fn subshell_isolation_preserves_parent_cwd_env_and_umask() {
    let TestHarness {
        shell,
        ctx,
        registry,
        ..
    } = build_env_harness(ExecLimits::default(), None);

    let mut session = ShellSession::new(&ctx, registry, None).unwrap();
    let out = session
        .eval(
            r#"
            export FOO=parent_val
            umask 022
            (
                cd /tmp
                export FOO=subshell_val
                export ONLY_SUB=1
                umask 077
                echo "sub:$(pwd):$(umask):$FOO:$ONLY_SUB"
            )
            echo "parent:$(pwd):$(umask):$FOO:${ONLY_SUB:-unset}"
            "#,
        )
        .await
        .unwrap();

    assert!(out.status.is_success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "sub:/tmp:0077:subshell_val:1");
    assert_eq!(lines[1], "parent:/workspace:0022:parent_val:unset");
    assert_eq!(shell.registry().list_providers().len(), 2);
}

#[tokio::test]
async fn shebang_execution_env_wasm_and_bash_scripts() {
    let TestHarness {
        shell, ctx, vfs, ..
    } = build_env_harness(ExecLimits::default(), None);

    write_vfs_file(
        &vfs,
        "/usr/local/bin/wasm_tool",
        b"#!/usr/bin/env w2_p2\n# dispatched to wasm32-wasip2\n",
        0o755,
        0,
        0,
    );
    write_vfs_file(
        &vfs,
        "/tmp/greet.sh",
        b"#!/bin/bash\necho \"SH:$0|$1|$2|$@\"\n",
        0o755,
        1000,
        1000,
    );

    let out = shell
        .eval(
            &ctx,
            r#"
            wasm_tool arg_one arg_two
            /tmp/greet.sh alpha beta
            "#,
        )
        .await
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.is_success(), "stderr: {stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines[0],
        "SHEBANG_WASM:/usr/local/bin/wasm_tool|arg_one|arg_two"
    );
    assert_eq!(lines[1], "SH:/tmp/greet.sh|alpha|beta|alpha beta");
}

#[tokio::test]
async fn mid_pipeline_cancellation_and_wall_timeout_preemption() {
    // 1. Mid-pipeline cooperative cancellation across active multi-stage pipeline
    let TestHarness {
        shell: shell_cancel,
        ctx: ctx_cancel,
        ..
    } = build_env_harness(ExecLimits::default(), None);
    let token = ctx_cancel.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        token.cancel();
    });
    let t0 = Instant::now();
    let cancel_res = shell_cancel
        .eval(
            &ctx_cancel,
            "w1_p1 spin | while read line; do echo \"$line\"; done",
        )
        .await;
    assert!(
        matches!(cancel_res, Err(RuntimeError::Cancelled)),
        "expected Cancelled, got {cancel_res:?}"
    );
    assert!(t0.elapsed() < Duration::from_secs(3));

    // 2. Wall timeout preemption across pipeline containing infinite Wasm stage
    let timeout_limits = ExecLimits {
        wall_timeout: Some(Duration::from_millis(90)),
        ..ExecLimits::default()
    };
    let TestHarness {
        shell: shell_to,
        ctx: ctx_to,
        ..
    } = build_env_harness(timeout_limits, None);
    let t1 = Instant::now();
    let to_res = shell_to
        .eval(&ctx_to, "echo seed | w2_p2 spin | while read x; do :; done")
        .await;
    assert!(
        matches!(to_res, Err(RuntimeError::Timeout)),
        "expected Timeout, got {to_res:?}"
    );
    assert!(t1.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn security_sudo_ro_erofs_bridge_policy_denials_and_zero_host_env() {
    let ro_dir = tempfile::tempdir().unwrap();
    std::fs::write(ro_dir.path().join("locked.txt"), b"immutable").unwrap();

    let TestHarness {
        shell,
        ctx,
        registry,
        ..
    } = build_env_harness(ExecLimits::default(), Some(ro_dir.path()));

    let bridge = Arc::new(SyncTestBridge::new(
        "sync_tool",
        HostBridgePolicy {
            allowed_subcommands: vec!["process".to_owned()],
            allowed_flags: vec!["--out".to_owned()],
            denied_flags: vec!["--eval".to_owned()],
            allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
            stage_temp_dir: true,
            ..Default::default()
        },
    ));
    registry.register_bridge("sync_tool", bridge.clone());

    // 1. Virtual sudo cannot bypass ReadOnly HostMount (EROFS)
    let ro_out = shell
        .eval(
            &ctx,
            r#"
            if sudo -s 'echo pwned > /ro/locked.txt' 2>/dev/null; then
                echo "ro_write_failed"
            else
                echo "ro_write_erofs"
            fi
            if sudo -s 'echo pwned > /ro/created.txt' 2>/dev/null; then
                echo "ro_create_failed"
            else
                echo "ro_create_erofs"
            fi
            "#,
        )
        .await
        .unwrap();
    assert!(ro_out.status.is_success());
    let ro_stdout = String::from_utf8_lossy(&ro_out.stdout);
    assert_eq!(
        ro_stdout.lines().collect::<Vec<_>>(),
        ["ro_write_erofs", "ro_create_erofs"]
    );
    assert_eq!(
        std::fs::read_to_string(ro_dir.path().join("locked.txt")).unwrap(),
        "immutable"
    );
    assert!(!ro_dir.path().join("created.txt").exists());

    // 2. HostCommandBridge rejects disallowed flag `--eval` and disallowed mount `/etc/passwd`
    // Direct provider checks return RuntimeError::BridgeDenied
    let provider = BridgeCommandProvider::new(bridge.clone());
    let mut bad_flag_ctx = ctx.clone();
    bad_flag_ctx.args = vec!["process".to_owned(), "--eval=bad".to_owned()];
    assert!(matches!(
        provider.execute(bad_flag_ctx).await,
        Err(RuntimeError::BridgeDenied(_))
    ));

    let mut bad_path_ctx = ctx.clone();
    bad_path_ctx.args = vec!["process".to_owned(), "/etc/passwd".to_owned()];
    assert!(matches!(
        provider.execute(bad_path_ctx).await,
        Err(RuntimeError::BridgeDenied(_))
    ));

    // Shell invocation of denied bridge args exits non-zero and never invokes host bridge
    let bad_flag_shell = shell
        .eval(&ctx, "sync_tool process --eval=rm_rf")
        .await
        .unwrap();
    assert_eq!(bad_flag_shell.status.code(), 1);
    assert!(String::from_utf8_lossy(&bad_flag_shell.stderr).contains("host bridge denied"));

    let bad_path_shell = shell
        .eval(&ctx, "sync_tool process /etc/passwd")
        .await
        .unwrap();
    assert_eq!(bad_path_shell.status.code(), 1);
    assert!(String::from_utf8_lossy(&bad_path_shell.stderr).contains("host bridge denied"));
    assert_eq!(bridge.invocation_count(), 0);

    // 3. Zero raw host std::env inheritance in both shell and Wasm guest
    let env_out = shell
        .eval(
            &ctx,
            r#"
            echo "SH_CARGO=${CARGO_MANIFEST_DIR:-unset}"
            echo "SH_RUSTUP=${RUSTUP_HOME:-unset}"
            echo "SH_GUEST_TAG=$GUEST_TAG"
            w2_p2 env_check
            "#,
        )
        .await
        .unwrap();
    assert!(env_out.status.is_success());
    let env_stdout = String::from_utf8_lossy(&env_out.stdout);
    assert!(env_stdout.contains("SH_CARGO=unset"));
    assert!(env_stdout.contains("SH_RUSTUP=unset"));
    assert!(env_stdout.contains("SH_GUEST_TAG=alpha"));
    assert!(env_stdout.contains("WENV:GUEST_TAG=alpha"));
    assert!(!env_stdout.contains("BRIDGE_TOKEN"));
    assert!(!env_stdout.contains("sk-bridge-secret-998877"));
    assert!(!env_stdout.contains("WENV:CARGO_MANIFEST_DIR="));
    assert!(!env_stdout.contains("WENV:RUSTUP_HOME="));
    assert!(!env_stdout.contains("WENV:CARGO_HOME="));
}
