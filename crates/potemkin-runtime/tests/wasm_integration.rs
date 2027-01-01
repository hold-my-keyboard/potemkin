#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use potemkin_net::{
    AllowlistPolicy, DefaultDenyPolicy, NetAuditOutcome, NetworkPolicy, RecordingAuditSink,
};
use potemkin_runtime::{
    CancellationToken, ExecLimits, FdTable, OutputChannel, ProcessContext, RuntimeError,
    RuntimeEvent, RuntimeEventSink, RuntimeTelemetryProvider, WasmEngine, WasmRunner,
};
use potemkin_vault::SandboxVault;
use potemkin_vfs::{
    HostMount, HostMountMode, MemoryMount, SystemTelemetryProvider, VfsMount, VfsPath, VirtualRoot,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct CompiledFixtures {
    wasip1: Vec<u8>,
    wasip2: Vec<u8>,
}

fn compile_fixtures() -> &'static CompiledFixtures {
    static FIXTURES: OnceLock<CompiledFixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("guest_tool.rs");
        let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("potemkin_wasm_fixtures");
        std::fs::create_dir_all(&cache_dir).expect("create fixture cache dir");

        let p1_path = cache_dir.join("guest_tool_p1.wasm");
        let p2_path = cache_dir.join("guest_tool_p2.wasm");

        compile_if_needed(&src, &p1_path, "wasm32-wasip1");
        compile_if_needed(&src, &p2_path, "wasm32-wasip2");

        CompiledFixtures {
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
        .expect("invoke rustc for wasm fixture");
    assert!(status.success(), "rustc --target {target} failed");
    std::fs::rename(&tmp, out).expect("rename compiled wasm fixture");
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

fn base_ctx(
    vfs: Arc<VirtualRoot>,
    net: Arc<dyn NetworkPolicy>,
    vault: Arc<SandboxVault>,
    args: &[&str],
    limits: ExecLimits,
) -> ProcessContext {
    let mut env = BTreeMap::new();
    env.insert("HOME".to_owned(), "/home/user".to_owned());
    env.insert("USER".to_owned(), "user".to_owned());
    env.insert("POTEMKIN_TEST".to_owned(), "sandbox_ok".to_owned());
    ProcessContext {
        pid: 42,
        ppid: 1,
        uid: 0,
        gid: 0,
        umask: 0o022,
        cwd: VfsPath::root(),
        env,
        argv0: "guest_tool".to_owned(),
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        fd_table: FdTable::new(),
        vfs,
        net,
        vault,
        events: None,
        limits,
        cancel: CancellationToken::new(),
    }
}

fn setup_vfs_with_ro(ro_host_dir: &Path) -> (Arc<VirtualRoot>, Arc<MemoryMount>, Arc<MemoryMount>) {
    let root_mem = Arc::new(MemoryMount::new());
    root_mem
        .mkdir(&VfsPath::new("/workspace").unwrap(), 0o755)
        .unwrap();
    root_mem
        .mkdir(&VfsPath::new("/ro").unwrap(), 0o755)
        .unwrap();
    root_mem
        .mkdir(&VfsPath::new("/home").unwrap(), 0o755)
        .unwrap();
    root_mem
        .mkdir(&VfsPath::new("/home/user").unwrap(), 0o755)
        .unwrap();

    let ws_mem = Arc::new(MemoryMount::new());
    ws_mem
        .symlink("hello.txt", &VfsPath::new("/pre_link.txt").unwrap())
        .unwrap();

    let ro_mount = Arc::new(HostMount::open_path(ro_host_dir, HostMountMode::ReadOnly).unwrap());

    let vfs = Arc::new(VirtualRoot::new());
    vfs.mount(VfsPath::root(), root_mem.clone()).unwrap();
    vfs.mount(VfsPath::new("/workspace").unwrap(), ws_mem.clone())
        .unwrap();
    vfs.mount(VfsPath::new("/ro").unwrap(), ro_mount).unwrap();
    (vfs, root_mem, ws_mem)
}

#[test]
fn engine_lru_and_cwasm_disk_cache() {
    let fixtures = compile_fixtures();
    let dir = tempfile::tempdir().unwrap();
    let engine = WasmEngine::with_cache(Some(dir.path()), 1).unwrap();

    let _m1 = engine.compile_module(&fixtures.wasip1).unwrap();
    assert_eq!(engine.cached_modules_len(), 1);
    let _c1 = engine.compile_component(&fixtures.wasip2).unwrap();
    assert_eq!(engine.cached_components_len(), 1);

    let p1_cwasm = engine.write_cwasm_cache(&fixtures.wasip1).unwrap().unwrap();
    let p2_cwasm = engine.write_cwasm_cache(&fixtures.wasip2).unwrap().unwrap();
    assert!(p1_cwasm.exists());
    assert!(p2_cwasm.exists());
    let p1_name = p1_cwasm.file_name().unwrap().to_string_lossy();
    assert!(p1_name.starts_with(engine.engine_fingerprint()));
    assert!(p1_name.ends_with(".cwasm"));
}

#[tokio::test]
async fn wasip1_vfs_memory_cow_and_ro_erofs() {
    let fixtures = compile_fixtures();
    run_vfs_suite(&fixtures.wasip1).await;
}

#[tokio::test]
async fn wasip2_vfs_memory_cow_and_ro_erofs() {
    let fixtures = compile_fixtures();
    run_vfs_suite(&fixtures.wasip2).await;
}

async fn run_vfs_suite(wasm_bytes: &[u8]) {
    let ro_dir = tempfile::tempdir().unwrap();
    std::fs::write(ro_dir.path().join("secret.txt"), b"readonly-data").unwrap();

    let (vfs, _root_mem, ws_mem) = setup_vfs_with_ro(ro_dir.path());
    let events = Arc::new(RecordingEventSink::default());
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, 2);

    // 1) Read/write/append/stat/hardlink/symlink/readdir/rename/unlink/rmdir against MemoryMount
    let mut ctx = base_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        &["vfs_rw"],
        ExecLimits::default(),
    );
    ctx.events = Some(events.clone());

    let out = runner
        .run_bytes(wasm_bytes, &ctx, Vec::new(), None)
        .await
        .unwrap();
    assert!(
        out.status.is_success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "vfs_rw:ok");

    // Verify MemoryMount captured hello.txt mutation cleanly.
    let hello_meta = ws_mem
        .stat(&VfsPath::new("/hello.txt").unwrap(), true)
        .unwrap();
    assert_eq!(hello_meta.len, 15);

    // 2) ReadOnly HostMount enforces EROFS even under virtual uid=0
    let ctx_ro = base_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        &["vfs_ro"],
        ExecLimits::default(),
    );
    let out_ro = runner
        .run_bytes(wasm_bytes, &ctx_ro, Vec::new(), None)
        .await
        .unwrap();
    assert!(
        out_ro.status.is_success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_ro.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_ro.stdout).trim(),
        "vfs_ro:erofs"
    );
    assert_eq!(
        std::fs::read_to_string(ro_dir.path().join("secret.txt")).unwrap(),
        "readonly-data"
    );
    assert!(!ro_dir.path().join("new.txt").exists());

    // 3) Path escape attempt stays inside VFS
    let ctx_esc = base_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        &["vfs_escape"],
        ExecLimits::default(),
    );
    let out_esc = runner
        .run_bytes(wasm_bytes, &ctx_esc, Vec::new(), None)
        .await
        .unwrap();
    assert!(out_esc.status.is_success());
    assert_eq!(
        String::from_utf8_lossy(&out_esc.stdout).trim(),
        "vfs_escape:contained"
    );

    // 4) RuntimeEventSink observed ProcessStarted, VfsChanged, ProcessExited
    let recorded = events.snapshot();
    assert!(
        recorded
            .iter()
            .any(|e| matches!(e, RuntimeEvent::ProcessStarted { pid: 42, .. }))
    );
    assert!(
        recorded
            .iter()
            .any(|e| matches!(e, RuntimeEvent::VfsChanged { .. }))
    );
    assert!(
        recorded
            .iter()
            .any(|e| matches!(e, RuntimeEvent::ProcessExited { pid: 42, code: 0 }))
    );
}

#[tokio::test]
async fn wasip1_and_wasip2_zero_host_env_leakage() {
    let fixtures = compile_fixtures();
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, 2);

    for wasm in [&fixtures.wasip1, &fixtures.wasip2] {
        let vfs = Arc::new(VirtualRoot::new());
        vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
            .unwrap();
        let ctx = base_ctx(
            vfs,
            Arc::new(DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
            &["env_echo"],
            ExecLimits::default(),
        );
        let out = runner
            .run_bytes(wasm, &ctx, b"hello-stdin".to_vec(), None)
            .await
            .unwrap();
        assert!(out.status.is_success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("ENV:POTEMKIN_TEST=sandbox_ok"));
        assert!(text.contains("STDIN:hello-stdin"));
        assert!(!text.contains("ENV:CARGO_MANIFEST_DIR="));
        assert!(!text.contains("ENV:RUSTUP_HOME="));
    }
}

#[tokio::test]
async fn wasip2_sockets_policy_ssrf_block_and_allow() {
    let fixtures = compile_fixtures();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 16];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n > 0 {
                let _ = stream.write_all(b"pong").await;
            }
        }
    });

    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, 2);
    let vfs = Arc::new(VirtualRoot::new());
    vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
        .unwrap();
    let target = addr.to_string();

    // 1) DefaultDenyPolicy blocks TCP connect
    let ctx_deny = base_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        &["net_tcp_connect", &target],
        ExecLimits::default(),
    );
    let out_deny = runner
        .run_bytes(&fixtures.wasip2, &ctx_deny, Vec::new(), None)
        .await
        .unwrap();
    assert!(out_deny.status.is_success());
    let stdout_deny = String::from_utf8_lossy(&out_deny.stdout);
    assert!(
        stdout_deny.starts_with("tcp:err:"),
        "expected denied TCP, got: {stdout_deny}"
    );

    // 2) AllowlistPolicy with CIDR 127.0.0.1/32 WITHOUT allow_private_ips STILL blocks SSRF
    let audit_ssrf = Arc::new(RecordingAuditSink::new());
    let ssrf_policy = Arc::new(
        AllowlistPolicy::new()
            .allow_cidr("127.0.0.1/32".parse().unwrap())
            .with_audit_sink(audit_ssrf.clone()),
    );
    let ctx_ssrf = base_ctx(
        Arc::clone(&vfs),
        ssrf_policy,
        Arc::new(SandboxVault::new()),
        &["net_tcp_connect", &target],
        ExecLimits::default(),
    );
    let out_ssrf = runner
        .run_bytes(&fixtures.wasip2, &ctx_ssrf, Vec::new(), None)
        .await
        .unwrap();
    assert!(out_ssrf.status.is_success());
    let stdout_ssrf = String::from_utf8_lossy(&out_ssrf.stdout);
    assert!(
        stdout_ssrf.starts_with("tcp:err:"),
        "expected SSRF block, got: {stdout_ssrf}"
    );
    assert!(
        audit_ssrf
            .events()
            .iter()
            .any(|e| matches!(e.outcome, NetAuditOutcome::Denied { .. }))
    );

    // 3) AllowlistPolicy with allow_private_ips(true) allows TCP echo
    let audit_allow = Arc::new(RecordingAuditSink::new());
    let allow_policy = Arc::new(
        AllowlistPolicy::new()
            .allow_cidr("127.0.0.1/32".parse().unwrap())
            .allow_private_ips(true)
            .with_audit_sink(audit_allow.clone()),
    );
    let ctx_allow = base_ctx(
        Arc::clone(&vfs),
        allow_policy,
        Arc::new(SandboxVault::new()),
        &["net_tcp_connect", &target],
        ExecLimits::default(),
    );
    let out_allow = runner
        .run_bytes(&fixtures.wasip2, &ctx_allow, Vec::new(), None)
        .await
        .unwrap();
    assert!(out_allow.status.is_success());
    assert_eq!(
        String::from_utf8_lossy(&out_allow.stdout).trim(),
        "tcp:ok:pong"
    );
    assert!(
        audit_allow
            .events()
            .iter()
            .any(|e| matches!(e.outcome, NetAuditOutcome::Allowed))
    );

    let _ = server_task.await;
}

#[tokio::test]
async fn wasip1_and_wasip2_infinite_loop_preempted_by_epoch_timeout() {
    let fixtures = compile_fixtures();
    let engine = WasmEngine::new().unwrap();
    // Pre-warm LRU module/component cache so elapsed time measures preemption latency cleanly.
    let _ = engine.compile_module(&fixtures.wasip1).unwrap();
    let _ = engine.compile_component(&fixtures.wasip2).unwrap();
    let runner = WasmRunner::new(engine, 2);

    for wasm in [&fixtures.wasip1, &fixtures.wasip2] {
        let vfs = Arc::new(VirtualRoot::new());
        vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
            .unwrap();
        let limits = ExecLimits {
            wall_timeout: Some(Duration::from_millis(80)),
            ..ExecLimits::default()
        };
        let ctx = base_ctx(
            vfs,
            Arc::new(DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
            &["spin_loop"],
            limits,
        );
        let start = Instant::now();
        let err = runner
            .run_bytes(wasm, &ctx, Vec::new(), None)
            .await
            .unwrap_err();
        assert!(matches!(err, RuntimeError::Timeout), "got: {err:?}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}

#[tokio::test]
async fn wasip2_infinite_loop_cooperative_cancel() {
    let fixtures = compile_fixtures();
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, 2);
    let vfs = Arc::new(VirtualRoot::new());
    vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
        .unwrap();

    let ctx = base_ctx(
        vfs,
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        &["spin_loop"],
        ExecLimits::default(),
    );
    let cancel = ctx.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        cancel.cancel();
    });

    let err = runner
        .run_bytes(&fixtures.wasip2, &ctx, Vec::new(), None)
        .await
        .unwrap_err();
    assert!(matches!(err, RuntimeError::Cancelled), "got: {err:?}");
}

#[tokio::test]
async fn wasip1_and_wasip2_oom_caught_by_store_limits() {
    let fixtures = compile_fixtures();
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, 2);

    for wasm in [&fixtures.wasip1, &fixtures.wasip2] {
        let vfs = Arc::new(VirtualRoot::new());
        vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
            .unwrap();
        let limits = ExecLimits {
            max_memory_bytes: Some(16 * 1024 * 1024),
            ..ExecLimits::default()
        };
        let ctx = base_ctx(
            vfs,
            Arc::new(DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
            &["oom_alloc"],
            limits,
        );
        let err = runner
            .run_bytes(wasm, &ctx, Vec::new(), None)
            .await
            .unwrap_err();
        assert!(matches!(err, RuntimeError::MemoryLimit), "got: {err:?}");
    }
}

#[tokio::test]
async fn bounded_stdout_truncation_streaming_and_telemetry() {
    let fixtures = compile_fixtures();
    let limits = ExecLimits {
        max_output_bytes: Some(1024),
        ..ExecLimits::audio_safe()
    };
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    assert_eq!(
        telemetry.memory_limits().0,
        limits.max_memory_bytes.unwrap() as u64
    );
    assert_eq!(telemetry.cpu_count(), 1);
    assert!(telemetry.uptime_secs() >= 0.0);

    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, limits.worker_threads).with_telemetry(telemetry.clone());
    let vfs = Arc::new(VirtualRoot::new());
    vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
        .unwrap();
    let ctx = base_ctx(
        vfs,
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        &["flood_stdout"],
        limits,
    );

    let streamed = Arc::new(Mutex::new(0usize));
    let streamed_clone = Arc::clone(&streamed);
    let cb = Arc::new(move |ch: OutputChannel, chunk: &[u8]| {
        if ch == OutputChannel::Stdout {
            *streamed_clone.lock().unwrap() += chunk.len();
        }
    });

    let out = runner
        .run_bytes(&fixtures.wasip2, &ctx, Vec::new(), Some(cb))
        .await
        .unwrap();
    assert!(out.status.is_success());
    assert!(out.truncated);
    assert_eq!(out.stdout.len(), 1024);
    assert_eq!(*streamed.lock().unwrap(), 1024);
    assert!(telemetry.processes().is_empty());
    assert!(telemetry.open_fds(42).is_empty());
}

#[tokio::test]
async fn non_root_cwd_absolute_and_relative_paths_plus_dev_null_on_p1_and_p2() {
    let fixtures = compile_fixtures();
    let limits = ExecLimits::audio_safe();
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, limits.worker_threads).with_telemetry(telemetry);

    for (label, wasm) in [("wasip1", &fixtures.wasip1), ("wasip2", &fixtures.wasip2)] {
        let vfs = Arc::new(
            VirtualRoot::faux_linux("user", Arc::new(RuntimeTelemetryProvider::new(&limits)))
                .unwrap(),
        );
        let ws = Arc::new(MemoryMount::new());
        {
            let mut f = ws
                .open(
                    &VfsPath::new("/relative.txt").unwrap(),
                    potemkin_vfs::OpenFlags {
                        write: true,
                        create: true,
                        truncate: true,
                        mode: 0o644,
                        ..Default::default()
                    },
                )
                .unwrap();
            f.write(b"relative-ok").unwrap();
            f.flush().unwrap();
        }
        vfs.mount(VfsPath::new("/workspace").unwrap(), ws.clone())
            .unwrap();

        let mut ctx = base_ctx(
            vfs,
            Arc::new(DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
            &["cwd_and_dev_null"],
            limits.clone(),
        );
        ctx.cwd = VfsPath::new("/workspace").unwrap();

        let stderr_cap = Arc::new(Mutex::new(Vec::<u8>::new()));
        let stderr_clone = Arc::clone(&stderr_cap);
        let cb = Arc::new(move |ch: OutputChannel, chunk: &[u8]| {
            if ch == OutputChannel::Stderr {
                stderr_clone.lock().unwrap().extend_from_slice(chunk);
            }
        });
        let out = runner
            .run_bytes(wasm, &ctx, Vec::new(), Some(cb))
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "{label} failed: {e:?}, stderr={}",
                    String::from_utf8_lossy(&stderr_cap.lock().unwrap())
                )
            });
        assert!(
            out.status.is_success(),
            "{label} failed: status={:?}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("cwd_and_dev_null:ok"),
            "{label} stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[tokio::test]
async fn non_root_uid_creates_nested_dirs_files_and_symlinks_with_guest_owner() {
    let fixtures = compile_fixtures();
    let limits = ExecLimits::audio_safe();
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, limits.worker_threads);

    for (label, wasm) in [("wasip1", &fixtures.wasip1), ("wasip2", &fixtures.wasip2)] {
        let vfs = Arc::new(VirtualRoot::new());
        let ws = Arc::new(MemoryMount::new());
        ws.set_mode(&VfsPath::root(), 0o777).unwrap();
        vfs.mount(VfsPath::new("/workspace").unwrap(), ws.clone())
            .unwrap();

        let mut ctx = base_ctx(
            vfs.clone(),
            Arc::new(DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
            &["uid_nested_ops"],
            limits.clone(),
        );
        ctx.uid = 1000;
        ctx.gid = 1000;
        ctx.cwd = VfsPath::new("/workspace").unwrap();

        let out = runner
            .run_bytes(wasm, &ctx, Vec::new(), None)
            .await
            .unwrap();
        assert!(
            out.status.is_success(),
            "{label} failed: status={:?}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("uid_nested_ops:ok"),
            "{label} stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );

        let dir_meta = ws.stat(&VfsPath::new("/work").unwrap(), true).unwrap();
        assert_eq!((dir_meta.uid, dir_meta.gid), (1000, 1000), "{label} /work");

        let sub_meta = ws.stat(&VfsPath::new("/work/src").unwrap(), true).unwrap();
        assert_eq!(
            (sub_meta.uid, sub_meta.gid),
            (1000, 1000),
            "{label} /work/src"
        );

        let file_meta = ws
            .stat(&VfsPath::new("/work/src/main.rs").unwrap(), true)
            .unwrap();
        assert_eq!(
            (file_meta.uid, file_meta.gid),
            (1000, 1000),
            "{label} /work/src/main.rs"
        );

        let link_lstat = ws
            .stat(&VfsPath::new("/work/src/link.rs").unwrap(), false)
            .unwrap();
        assert_eq!(link_lstat.file_type, potemkin_vfs::FileType::Symlink);
        assert_eq!(
            ws.readlink(&VfsPath::new("/work/src/link.rs").unwrap())
                .unwrap(),
            "main.rs"
        );
        let link_target_meta = ws
            .stat(&VfsPath::new("/work/src/link.rs").unwrap(), true)
            .unwrap();
        assert_eq!(
            (link_target_meta.uid, link_target_meta.gid),
            (1000, 1000),
            "{label} /work/src/link.rs target"
        );
    }
}

#[tokio::test]
async fn readdir_merges_child_mountpoints_and_synthetic_dirs_on_p1_and_p2() {
    let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("potemkin_wasm_fixtures");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let src = cache_dir.join("readdir_mounts_guest.rs");
    std::fs::write(
        &src,
        r##"
use std::fs;

fn sorted_names(path: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(path)
        .unwrap_or_else(|e| panic!("read_dir({path}): {e}"))
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn main() {
    let root_entries = sorted_names("/");
    assert!(root_entries.contains(&"workspace".to_owned()), "root={root_entries:?}");
    assert!(root_entries.contains(&"usr".to_owned()), "root={root_entries:?}");

    let usr_entries = sorted_names("/usr");
    assert!(usr_entries.contains(&"lib".to_owned()), "usr={usr_entries:?}");

    let py_entries = sorted_names("/usr/lib/python3.14");
    assert!(py_entries.contains(&"site.py".to_owned()), "py={py_entries:?}");
    assert!(py_entries.contains(&"test".to_owned()), "py={py_entries:?}");

    let test_entries = sorted_names("/usr/lib/python3.14/test");
    assert!(test_entries.contains(&"__init__.py".to_owned()), "test={test_entries:?}");
    assert_eq!(
        fs::read_to_string("/usr/lib/python3.14/test/__init__.py").unwrap(),
        "# test pkg\n"
    );
    println!("readdir_mounts:ok");
}
"##,
    )
    .unwrap();

    let p1_out = cache_dir.join("readdir_mounts_p1.wasm");
    let p2_out = cache_dir.join("readdir_mounts_p2.wasm");
    compile_if_needed(&src, &p1_out, "wasm32-wasip1");
    compile_if_needed(&src, &p2_out, "wasm32-wasip2");
    let p1_bytes = std::fs::read(&p1_out).unwrap();
    let p2_bytes = std::fs::read(&p2_out).unwrap();

    let limits = ExecLimits::audio_safe();
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, limits.worker_threads);

    for (label, wasm) in [("wasip1", &p1_bytes), ("wasip2", &p2_bytes)] {
        let vfs = Arc::new(VirtualRoot::new());
        vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
            .unwrap();
        vfs.mount(
            VfsPath::new("/workspace").unwrap(),
            Arc::new(MemoryMount::new()),
        )
        .unwrap();

        let py_base = Arc::new(MemoryMount::new());
        {
            let mut f = py_base
                .open(
                    &VfsPath::new("/site.py").unwrap(),
                    potemkin_vfs::OpenFlags {
                        write: true,
                        create: true,
                        truncate: true,
                        mode: 0o644,
                        ..Default::default()
                    },
                )
                .unwrap();
            f.write(b"# site\n").unwrap();
            f.flush().unwrap();
        }
        vfs.mount(VfsPath::new("/usr/lib/python3.14").unwrap(), py_base)
            .unwrap();

        let py_test = Arc::new(MemoryMount::new());
        {
            let mut f = py_test
                .open(
                    &VfsPath::new("/__init__.py").unwrap(),
                    potemkin_vfs::OpenFlags {
                        write: true,
                        create: true,
                        truncate: true,
                        mode: 0o644,
                        ..Default::default()
                    },
                )
                .unwrap();
            f.write(b"# test pkg\n").unwrap();
            f.flush().unwrap();
        }
        vfs.mount(VfsPath::new("/usr/lib/python3.14/test").unwrap(), py_test)
            .unwrap();

        let ctx = base_ctx(
            vfs,
            Arc::new(DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
            &[],
            limits.clone(),
        );
        let out = runner
            .run_bytes(wasm, &ctx, Vec::new(), None)
            .await
            .unwrap();
        assert!(
            out.status.is_success(),
            "{label} failed: status={:?}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("readdir_mounts:ok"),
            "{label} stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[tokio::test]
async fn posix_edge_cases_ro_enoent_trailing_slash_dev_seek_and_deep_stack() {
    let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("potemkin_wasm_fixtures");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let src = cache_dir.join("posix_edge_guest.rs");
    std::fs::write(
        &src,
        r##"
use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom};

#[inline(never)]
fn recurse(depth: u32, acc: u64) -> u64 {
    if depth == 0 {
        acc
    } else {
        std::hint::black_box(recurse(depth - 1, acc.wrapping_add(depth as u64)))
            .wrapping_add(1)
    }
}

fn main() {
    // 1. Deep call recursion (> 512 KiB native Wasm call stack, exceeds Wasmtime default)
    let sum = recurse(15_000, 0);
    assert!(sum > 0);

    // 2. Unlink / rmdir nonexistent on ReadOnly mount -> NotFound (ENOENT), not EROFS
    let unlink_err = fs::remove_file("/ro/missing.txt").expect_err("unlink missing on ro");
    assert_eq!(unlink_err.kind(), io::ErrorKind::NotFound, "got {unlink_err:?}");
    let rmdir_err = fs::remove_dir("/ro/missing_dir").expect_err("rmdir missing on ro");
    assert_eq!(rmdir_err.kind(), io::ErrorKind::NotFound, "got {rmdir_err:?}");

    // 3. Trailing slash on nonexistent path with O_CREAT must fail ENOENT and not create file
    let create_trailing = OpenOptions::new()
        .write(true)
        .create(true)
        .open("/workspace/does_not_exist/");
    let err = create_trailing.expect_err("O_CREAT with trailing slash must fail");
    assert_eq!(err.kind(), io::ErrorKind::NotFound, "got {err:?}");
    assert!(!std::path::Path::new("/workspace/does_not_exist").exists());

    // Trailing slash on existing regular file must fail ENOTDIR
    fs::write("/workspace/regular.txt", b"hi").unwrap();
    let file_slash_err = fs::metadata("/workspace/regular.txt/").expect_err("file/ must fail");
    assert_eq!(
        file_slash_err.kind(),
        io::ErrorKind::NotADirectory,
        "got {file_slash_err:?}"
    );

    // 4. Seeking /dev/null on wasip1 must fail with ESPIPE (NotSeekable)
    if cfg!(target_env = "p1") {
        let mut dev_null = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap();
        let seek_err = dev_null
            .seek(SeekFrom::Start(0))
            .expect_err("seek /dev/null must return ESPIPE");
        assert_eq!(seek_err.raw_os_error(), Some(70), "expected ESPIPE(70), got {seek_err:?}");
    }

    println!("posix_edge:ok");
}
"##,
    )
    .unwrap();

    let p1_out = cache_dir.join("posix_edge_p1.wasm");
    let p2_out = cache_dir.join("posix_edge_p2.wasm");
    compile_if_needed(&src, &p1_out, "wasm32-wasip1");
    compile_if_needed(&src, &p2_out, "wasm32-wasip2");
    let p1_bytes = std::fs::read(&p1_out).unwrap();
    let p2_bytes = std::fs::read(&p2_out).unwrap();

    let limits = ExecLimits::audio_safe();
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, limits.worker_threads);

    for (label, wasm) in [("wasip1", &p1_bytes), ("wasip2", &p2_bytes)] {
        let ro_dir = tempfile::tempdir().unwrap();
        let vfs = Arc::new(
            VirtualRoot::faux_linux("user", Arc::new(RuntimeTelemetryProvider::new(&limits)))
                .unwrap(),
        );
        vfs.mount(
            VfsPath::new("/workspace").unwrap(),
            Arc::new(MemoryMount::new()),
        )
        .unwrap();
        vfs.mount(
            VfsPath::new("/ro").unwrap(),
            Arc::new(HostMount::open_path(ro_dir.path(), HostMountMode::ReadOnly).unwrap()),
        )
        .unwrap();

        let ctx = base_ctx(
            vfs,
            Arc::new(DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
            &[],
            limits.clone(),
        );
        let out = runner
            .run_bytes(wasm, &ctx, Vec::new(), None)
            .await
            .unwrap();
        assert!(
            out.status.is_success(),
            "{label} failed: status={:?}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("posix_edge:ok"),
            "{label} stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[tokio::test]
async fn wasip1_huge_iovec_and_poll_nsubscriptions_rejected_without_oom() {
    let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("potemkin_wasm_fixtures");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let src = cache_dir.join("malicious_lengths_guest.rs");
    std::fs::write(
        &src,
        r##"
#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_write(fd: i32, iovs_ptr: i32, iovs_len: i32, nwritten_ptr: i32) -> i32;
    fn fd_read(fd: i32, iovs_ptr: i32, iovs_len: i32, nread_ptr: i32) -> i32;
    fn poll_oneoff(in_ptr: i32, out_ptr: i32, nsubs: i32, nevents_ptr: i32) -> i32;
    fn random_get(buf_ptr: i32, buf_len: i32) -> i32;
}

#[repr(C)]
struct Ciovec {
    buf: u32,
    len: u32,
}

fn main() {
    let iov_huge = Ciovec { buf: 0, len: u32::MAX };
    let mut n = 0u32;
    let rc_w = unsafe { fd_write(1, (&raw const iov_huge) as i32, 1, (&raw mut n) as i32) };
    assert_ne!(rc_w, 0, "huge fd_write iovec must fail cleanly");

    let rc_r = unsafe { fd_read(0, (&raw const iov_huge) as i32, 1, (&raw mut n) as i32) };
    assert_ne!(rc_r, 0, "huge fd_read iovec must fail cleanly");

    let dummy_in = [0u8; 48];
    let mut dummy_out = [0u8; 32];
    let mut nevents = 0u32;
    let rc_poll = unsafe {
        poll_oneoff(
            dummy_in.as_ptr() as i32,
            dummy_out.as_mut_ptr() as i32,
            1_000_000,
            (&raw mut nevents) as i32,
        )
    };
    assert_eq!(rc_poll, 28, "expected EINVAL(28) for huge nsubscriptions, got {rc_poll}");

    let rc_rand = unsafe { random_get(0, i32::MAX) };
    assert_ne!(rc_rand, 0, "huge out-of-bounds random_get must fail cleanly");

    println!("malicious_lengths:ok");
}
"##,
    )
    .unwrap();

    let p1_out = cache_dir.join("malicious_lengths_p1.wasm");
    compile_if_needed(&src, &p1_out, "wasm32-wasip1");
    let wasm = std::fs::read(&p1_out).unwrap();

    let limits = ExecLimits::audio_safe();
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, limits.worker_threads);
    let vfs = Arc::new(VirtualRoot::new());
    vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
        .unwrap();
    let ctx = base_ctx(
        vfs,
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        &[],
        limits,
    );
    let out = runner
        .run_bytes(&wasm, &ctx, Vec::new(), None)
        .await
        .unwrap();
    assert!(
        out.status.is_success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("malicious_lengths:ok"),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[tokio::test]
async fn blocking_poll_oneoff_sleep_interrupted_by_timeout_and_cancel() {
    let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("potemkin_wasm_fixtures");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let src = cache_dir.join("blocking_sleep_guest.rs");
    std::fs::write(
        &src,
        r##"
use std::time::Duration;

fn main() {
    std::thread::sleep(Duration::from_secs(10));
    println!("sleep:finished");
}
"##,
    )
    .unwrap();

    let p1_out = cache_dir.join("blocking_sleep_p1.wasm");
    let p2_out = cache_dir.join("blocking_sleep_p2.wasm");
    compile_if_needed(&src, &p1_out, "wasm32-wasip1");
    compile_if_needed(&src, &p2_out, "wasm32-wasip2");
    let p1_bytes = std::fs::read(&p1_out).unwrap();
    let p2_bytes = std::fs::read(&p2_out).unwrap();

    let engine = WasmEngine::new().unwrap();
    let _ = engine.compile_module(&p1_bytes).unwrap();
    let _ = engine.compile_component(&p2_bytes).unwrap();
    let runner = WasmRunner::new(engine, 2);

    for (label, wasm) in [("wasip1", &p1_bytes), ("wasip2", &p2_bytes)] {
        let vfs = Arc::new(VirtualRoot::new());
        vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
            .unwrap();

        // 1) wall_timeout interrupts 10s sleep promptly
        let timeout_limits = ExecLimits {
            wall_timeout: Some(Duration::from_millis(100)),
            ..ExecLimits::audio_safe()
        };
        let ctx_t = base_ctx(
            Arc::clone(&vfs),
            Arc::new(DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
            &[],
            timeout_limits,
        );
        let start = Instant::now();
        let err = runner
            .run_bytes(wasm, &ctx_t, Vec::new(), None)
            .await
            .unwrap_err();
        assert!(matches!(err, RuntimeError::Timeout), "{label}: got {err:?}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{label}: sleep timeout took {:?}",
            start.elapsed()
        );

        // 2) CancellationToken interrupts 10s sleep promptly
        let cancel_limits = ExecLimits {
            wall_timeout: Some(Duration::from_secs(10)),
            ..ExecLimits::audio_safe()
        };
        let ctx_c = base_ctx(
            vfs,
            Arc::new(DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
            &[],
            cancel_limits,
        );
        let tok = ctx_c.cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            tok.cancel();
        });
        let start_c = Instant::now();
        let err_c = runner
            .run_bytes(wasm, &ctx_c, Vec::new(), None)
            .await
            .unwrap_err();
        assert!(
            matches!(err_c, RuntimeError::Cancelled),
            "{label}: got {err_c:?}"
        );
        assert!(
            start_c.elapsed() < Duration::from_secs(2),
            "{label}: sleep cancel took {:?}",
            start_c.elapsed()
        );
    }
}

#[tokio::test]
async fn wasip2_udp_under_default_deny_policy_is_blocked_without_host_bind() {
    let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("potemkin_wasm_fixtures");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let src = cache_dir.join("udp_deny_guest.rs");
    std::fs::write(
        &src,
        r##"
use std::net::UdpSocket;

fn main() {
    match UdpSocket::bind("0.0.0.0:0") {
        Ok(sock) => {
            let send_res = sock.send_to(b"hello", "1.1.1.1:53");
            assert!(send_res.is_err(), "UDP send under DefaultDeny must fail");
            let conn_res = sock.connect("1.1.1.1:53");
            assert!(conn_res.is_err(), "UDP connect under DefaultDeny must fail");
            println!("udp_deny:blocked_at_stream");
        }
        Err(_) => {
            println!("udp_deny:blocked_at_bind");
        }
    }
}
"##,
    )
    .unwrap();

    let p2_out = cache_dir.join("udp_deny_p2.wasm");
    compile_if_needed(&src, &p2_out, "wasm32-wasip2");
    let wasm = std::fs::read(&p2_out).unwrap();

    let limits = ExecLimits::audio_safe();
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, limits.worker_threads);
    let vfs = Arc::new(VirtualRoot::new());
    vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
        .unwrap();
    let ctx = base_ctx(
        vfs,
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        &[],
        limits,
    );
    let out = runner
        .run_bytes(&wasm, &ctx, Vec::new(), None)
        .await
        .unwrap();
    assert!(
        out.status.is_success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("udp_deny:blocked_at_"),
        "unexpected stdout={stdout}"
    );
}
