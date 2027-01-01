#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use potemkin_net::{
    AllowlistPolicy, ConnectionLimits, DefaultDenyPolicy, NetAuditOutcome, NetLimits,
    NetworkPolicy, RecordingAuditSink,
};
use potemkin_runtime::proc::resolve_guest_env;
use potemkin_runtime::python_bridge::{
    mount_sitecustomize, python_default_env, with_active_registry,
};
use potemkin_runtime::{
    CancellationToken, CommandRegistry, ExecLimits, FdTable, ProcessContext, RuntimeError,
    RuntimeEvent, RuntimeEventSink, RuntimeTelemetryProvider, WasmEngine, WasmRunner,
};
use potemkin_vault::{EnvPolicy, SandboxVault, SecretRedactor, SecretVisibility};
use potemkin_vfs::{
    HostMount, HostMountMode, MemoryMount, OpenFlags, ProcessContextInfo, VfsError, VfsMount,
    VfsPath, VirtualRoot,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const BRIDGE_GUEST_SRC: &str = r##"
use std::fs;
use std::io::{self, Read};

#[link(wasm_import_module = "potemkin_proc")]
unsafe extern "C" {
    fn host_spawn(req_ptr: *const u8, req_len: i32, out_len_ptr: *mut u32) -> i32;
    fn host_read_result(handle: i32, out_ptr: *mut u8, out_cap: i32) -> i32;
}

#[link(wasm_import_module = "potemkin_net")]
unsafe extern "C" {
    fn host_http_request(req_ptr: *const u8, req_len: i32, out_len_ptr: *mut u32) -> i32;
    fn host_net_read(handle: i32, out_ptr: *mut u8, out_cap: i32) -> i32;
    fn host_socket_connect(
        host_ptr: *const u8,
        host_len: i32,
        port: i32,
        out_err_ptr: *mut i32,
    ) -> i32;
    fn host_socket_send(sock_id: i32, data_ptr: *const u8, data_len: i32) -> i32;
    fn host_socket_recv(sock_id: i32, out_ptr: *mut u8, out_cap: i32) -> i32;
    fn host_socket_close(sock_id: i32) -> i32;
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    match cmd {
        "spawn_raw" => {
            let mut req = Vec::new();
            io::stdin().read_to_end(&mut req).expect("read stdin");
            let mut out_len: u32 = 0;
            let handle = unsafe { host_spawn(req.as_ptr(), req.len() as i32, &mut out_len) };
            if handle < 0 {
                println!("SPAWN_ERR:{handle}");
                return;
            }
            let mut buf = vec![0u8; out_len as usize];
            let n = unsafe { host_read_result(handle, buf.as_mut_ptr(), buf.len() as i32) };
            if n < 0 {
                println!("READ_ERR:{n}");
                return;
            }
            let text = String::from_utf8_lossy(&buf[..n as usize]);
            println!("SPAWN_OK:{handle}:{text}");
        }
        "spawn_invalid_read" => {
            let mut buf = [0u8; 64];
            let rc = unsafe { host_read_result(999, buf.as_mut_ptr(), buf.len() as i32) };
            println!("INVALID_READ:{rc}");
        }
        "spawn_small_buf" => {
            let mut req = Vec::new();
            io::stdin().read_to_end(&mut req).expect("read stdin");
            let mut out_len: u32 = 0;
            let handle = unsafe { host_spawn(req.as_ptr(), req.len() as i32, &mut out_len) };
            assert!(handle >= 0);
            let mut tiny = [0u8; 2];
            let rc_small = unsafe { host_read_result(handle, tiny.as_mut_ptr(), 2) };
            let mut full = vec![0u8; out_len as usize];
            let rc_full = unsafe { host_read_result(handle, full.as_mut_ptr(), full.len() as i32) };
            println!("SMALL_BUF:{rc_small}:FULL:{rc_full}");
        }
        "child_echo" => {
            let mut stdin_buf = String::new();
            let _ = io::stdin().read_to_string(&mut stdin_buf);
            let pwd = std::env::var("PWD").unwrap_or_default();
            let custom = std::env::var("PY_CHILD_VAR").unwrap_or_else(|_| "unset".to_owned());
            let has_cargo = std::env::var("CARGO_MANIFEST_DIR").is_ok();
            let secret_val = std::env::var("TEST_SECRET_ENV").unwrap_or_else(|_| "none".to_owned());
            println!("CHILD_OK|cwd={pwd}|custom={custom}|cargo={has_cargo}|secret={secret_val}|stdin={stdin_buf}");
        }
        "child_ro_write" => {
            match fs::write("/ro/hack.txt", b"nope") {
                Ok(()) => println!("UNEXPECTED_RO_WRITE"),
                Err(e) => {
                    assert_eq!(e.kind(), io::ErrorKind::ReadOnlyFilesystem);
                    println!("CHILD_EROFS");
                }
            }
        }
        "child_recursive_spawn" => {
            let req = br#"{"program":"pychild","args":["child_echo"],"cwd":null,"env":null,"stdin_b64":""}"#;
            let mut out_len: u32 = 0;
            let handle = unsafe { host_spawn(req.as_ptr(), req.len() as i32, &mut out_len) };
            if handle < 0 {
                println!("REC_ERR:{handle}");
                return;
            }
            let mut buf = vec![0u8; out_len as usize];
            let n = unsafe { host_read_result(handle, buf.as_mut_ptr(), buf.len() as i32) };
            println!("REC_OK:{}:{}", n, String::from_utf8_lossy(&buf[..n.max(0) as usize]));
        }
        "child_spin" => {
            let mut x = 1u64;
            loop {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                std::hint::black_box(x);
            }
        }
        "spawn_cancel_probe" => {
            let mut req = Vec::new();
            io::stdin().read_to_end(&mut req).expect("read stdin");
            let mut out_len: u32 = 0;
            let rc = unsafe { host_spawn(req.as_ptr(), req.len() as i32, &mut out_len) };
            // Spin until host epoch interruption terminates the cancelled parent guest deterministically.
            let mut x = (rc as u64).wrapping_add(1);
            loop {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                std::hint::black_box(x);
            }
        }
        "http_raw" => {
            let mut req = Vec::new();
            io::stdin().read_to_end(&mut req).expect("read stdin");
            let mut out_len: u32 = 0;
            let handle = unsafe { host_http_request(req.as_ptr(), req.len() as i32, &mut out_len) };
            if handle < 0 {
                println!("HTTP_ERR:{handle}");
                return;
            }
            let mut buf = vec![0u8; out_len as usize];
            let n = unsafe { host_net_read(handle, buf.as_mut_ptr(), buf.len() as i32) };
            if n < 0 {
                println!("HTTP_READ_ERR:{n}");
                return;
            }
            let text = String::from_utf8_lossy(&buf[..n as usize]);
            println!("HTTP_OK:{text}");
        }
        "tcp_roundtrip" => {
            let host = args.get(2).map(String::as_str).unwrap_or("127.0.0.1");
            let port: i32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(80);
            let payload = args.get(4).map(String::as_str).unwrap_or("ping");
            let mut out_err: i32 = -1;
            let sock = unsafe {
                host_socket_connect(host.as_ptr(), host.len() as i32, port, &mut out_err)
            };
            if sock < 0 {
                println!("TCP_CONN_ERR:{sock}:{out_err}");
                return;
            }
            let sent = unsafe { host_socket_send(sock, payload.as_ptr(), payload.len() as i32) };
            if sent < 0 {
                println!("TCP_SEND_ERR:{sent}");
                let _ = unsafe { host_socket_close(sock) };
                return;
            }
            let mut buf = [0u8; 256];
            let recvd = unsafe { host_socket_recv(sock, buf.as_mut_ptr(), buf.len() as i32) };
            let closed = unsafe { host_socket_close(sock) };
            assert_eq!(closed, 0);
            if recvd < 0 {
                println!("TCP_RECV_ERR:{recvd}");
                return;
            }
            println!(
                "TCP_OK:{}",
                String::from_utf8_lossy(&buf[..recvd as usize])
            );
        }
        "tcp_quota_flood" => {
            let host = args.get(2).map(String::as_str).unwrap_or("127.0.0.1");
            let port: i32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(80);
            let mut out_err: i32 = 0;
            let sock = unsafe {
                host_socket_connect(host.as_ptr(), host.len() as i32, port, &mut out_err)
            };
            assert!(sock >= 0, "connect failed: {sock} {out_err}");
            let chunk = [b'A'; 512];
            let mut err_code = 0;
            for _ in 0..32 {
                let rc = unsafe { host_socket_send(sock, chunk.as_ptr(), chunk.len() as i32) };
                if rc < 0 {
                    err_code = rc;
                    break;
                }
            }
            let _ = unsafe { host_socket_close(sock) };
            println!("TCP_QUOTA:{err_code}");
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
"##;

fn compile_bridge_guest() -> &'static Vec<u8> {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("potemkin_python_bridge_fixtures");
        std::fs::create_dir_all(&cache_dir).expect("create fixture cache dir");

        let src_path = cache_dir.join("python_bridge_guest.rs");
        let existing = std::fs::read_to_string(&src_path).ok();
        if existing.as_deref() != Some(BRIDGE_GUEST_SRC) {
            std::fs::write(&src_path, BRIDGE_GUEST_SRC).expect("write python_bridge_guest.rs");
        }

        let wasm_path = cache_dir.join("python_bridge_guest.wasm");
        let needs_rebuild = match (std::fs::metadata(&src_path), std::fs::metadata(&wasm_path)) {
            (Ok(s), Ok(o)) => match (s.modified(), o.modified()) {
                (Ok(sm), Ok(om)) => sm > om,
                _ => true,
            },
            _ => true,
        };
        if needs_rebuild {
            let tmp = wasm_path.with_extension("wasm.tmp");
            let status = Command::new("rustc")
                .arg("--edition")
                .arg("2021")
                .arg("--target")
                .arg("wasm32-wasip1")
                .arg("-O")
                .arg(&src_path)
                .arg("-o")
                .arg(&tmp)
                .status()
                .expect("invoke rustc for wasm32-wasip1 guest");
            assert!(status.success(), "rustc wasm32-wasip1 failed");
            std::fs::rename(&tmp, &wasm_path).expect("rename compiled guest");
        }
        std::fs::read(&wasm_path).expect("read compiled guest wasm")
    })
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

fn setup_sandbox(ro_dir: Option<&Path>) -> (Arc<VirtualRoot>, Arc<SandboxVault>) {
    let limits = ExecLimits::audio_safe();
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(VirtualRoot::faux_linux("alice", telemetry).unwrap());

    let ws = Arc::new(MemoryMount::new());
    ws.mkdir(&VfsPath::new("/sub").unwrap(), 0o755).unwrap();
    ws.set_owner(&VfsPath::root(), 1000, 1000).unwrap();
    ws.set_owner(&VfsPath::new("/sub").unwrap(), 1000, 1000)
        .unwrap();
    vfs.mount(VfsPath::new("/workspace").unwrap(), ws).unwrap();

    if let Some(dir) = ro_dir {
        let root_ctx = ProcessContextInfo {
            pid: 1,
            uid: 0,
            gid: 0,
            umask: 0,
            cwd: VfsPath::root(),
            open_fds: Vec::new(),
        };
        vfs.mkdir_with_ctx(&root_ctx, &VfsPath::new("/ro").unwrap(), 0o755)
            .unwrap();
        let ro_mount = Arc::new(HostMount::open_path(dir, HostMountMode::ReadOnly).unwrap());
        vfs.mount(VfsPath::new("/ro").unwrap(), ro_mount).unwrap();
    }

    let vault = Arc::new(SandboxVault::new());
    (vfs, vault)
}

fn make_ctx(
    vfs: Arc<VirtualRoot>,
    net: Arc<dyn NetworkPolicy>,
    vault: Arc<SandboxVault>,
    args: &[&str],
    limits: ExecLimits,
    env: BTreeMap<String, String>,
) -> ProcessContext {
    ProcessContext {
        pid: 10,
        ppid: 1,
        uid: 0,
        gid: 0,
        umask: 0o022,
        cwd: VfsPath::new("/workspace").unwrap(),
        env,
        argv0: "pyhost".to_owned(),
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

#[tokio::test]
async fn proc_bridge_shell_and_child_wasm_no_deadlock_audio_safe() {
    let guest = compile_bridge_guest();
    let ro_dir = tempfile::tempdir().unwrap();
    std::fs::write(ro_dir.path().join("seed.txt"), b"keep").unwrap();

    let (vfs, vault) = setup_sandbox(Some(ro_dir.path()));
    let limits = ExecLimits::audio_safe();
    assert_eq!(limits.worker_threads, 1);

    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let engine = WasmEngine::new().unwrap();
    let registry = Arc::new(CommandRegistry::new());
    let runner = WasmRunner::new(engine, limits.worker_threads)
        .with_telemetry(telemetry)
        .with_registry(Arc::clone(&registry));
    registry.register_wasm("pychild", guest.clone(), runner.clone());

    let events = Arc::new(RecordingEventSink::default());
    let mut env = python_default_env("alice");
    env.insert("PY_CHILD_VAR".to_owned(), "inherited_ok".to_owned());

    // 1. Direct CommandRegistry child Wasm spawn under worker_threads = 1 (no deadlock!)
    let mut ctx1 = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["spawn_raw"],
        limits.clone(),
        env.clone(),
    );
    ctx1.events = Some(events.clone());

    let req1 = serde_json::json!({
        "program": "pychild",
        "args": ["child_echo"],
        "cwd": "/workspace/sub",
        "env": null,
        "stdin_b64": BASE64.encode(b"direct-stdin"),
    })
    .to_string();
    let out1 = runner
        .run_bytes(guest, &ctx1, req1.into_bytes(), None)
        .await
        .unwrap();
    assert!(out1.status.is_success());
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    let json_str1 = stdout1
        .trim()
        .split_once(':')
        .and_then(|(_, rest)| rest.split_once(':'))
        .map(|(_, j)| j)
        .expect("SPAWN_OK prefix");
    let resp1: serde_json::Value = serde_json::from_str(json_str1).unwrap();
    assert_eq!(resp1["code"], 0);
    let child_out1 = String::from_utf8(
        BASE64
            .decode(resp1["stdout_b64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert!(child_out1.contains("cwd=/workspace/sub"));
    assert!(child_out1.contains("custom=inherited_ok"));
    assert!(child_out1.contains("cargo=false"));
    assert!(child_out1.contains("stdin=direct-stdin"));

    // 2. ShellEngine (/bin/sh -c) invoking pwd + pipeline with child Wasm under worker_threads = 1
    let req2 = serde_json::json!({
        "program": "/bin/sh",
        "args": ["-c", "pwd && echo from-shell-pipe | pychild child_echo"],
        "cwd": "/workspace/sub",
        "env": {"PY_CHILD_VAR": "custom_override", "PATH": "/usr/bin:/bin"},
        "stdin_b64": "",
    })
    .to_string();
    let out2 = runner
        .run_bytes(guest, &ctx1, req2.into_bytes(), None)
        .await
        .unwrap();
    assert!(out2.status.is_success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let json_str2 = stdout2
        .trim()
        .split_once(':')
        .and_then(|(_, rest)| rest.split_once(':'))
        .map(|(_, j)| j)
        .expect("SPAWN_OK prefix");
    let resp2: serde_json::Value = serde_json::from_str(json_str2).unwrap();
    assert_eq!(resp2["code"], 0);
    let child_out2 = String::from_utf8(
        BASE64
            .decode(resp2["stdout_b64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert!(child_out2.contains("/workspace/sub"));
    assert!(child_out2.contains("custom=custom_override"));
    assert!(child_out2.contains("stdin=from-shell-pipe"));

    // 3. ReadOnly HostMount EROFS inheritance even under uid = 0
    let req3 = serde_json::json!({
        "program": "pychild",
        "args": ["child_ro_write"],
        "cwd": null,
        "env": null,
        "stdin_b64": "",
    })
    .to_string();
    let out3 = runner
        .run_bytes(guest, &ctx1, req3.into_bytes(), None)
        .await
        .unwrap();
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    let json_str3 = stdout3
        .trim()
        .split_once(':')
        .and_then(|(_, rest)| rest.split_once(':'))
        .map(|(_, j)| j)
        .expect("SPAWN_OK prefix");
    let resp3: serde_json::Value = serde_json::from_str(json_str3).unwrap();
    assert_eq!(resp3["code"], 0);
    let child_out3 = String::from_utf8(
        BASE64
            .decode(resp3["stdout_b64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(child_out3.trim(), "CHILD_EROFS");
    assert!(!ro_dir.path().join("hack.txt").exists());

    // 4. RuntimeEventSink observed nested child ProcessStarted / ProcessExited
    let recorded = events.snapshot();
    assert!(
        recorded
            .iter()
            .filter(|e| matches!(e, RuntimeEvent::ProcessStarted { .. }))
            .count()
            >= 4
    );
}

#[tokio::test]
async fn proc_bridge_enforces_limits_timeout_cancellation_and_errors() {
    let guest = compile_bridge_guest();
    let (vfs, vault) = setup_sandbox(None);
    let engine = WasmEngine::new().unwrap();
    let registry = Arc::new(CommandRegistry::new());
    let runner = WasmRunner::new(engine, 1).with_registry(Arc::clone(&registry));
    registry.register_wasm("pychild", guest.clone(), runner.clone());

    // 1. max_processes = 1 rejects nested spawn (-EAGAIN = -6)
    let limits_p1 = ExecLimits {
        max_processes: Some(1),
        ..ExecLimits::audio_safe()
    };
    let ctx_p1 = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["child_recursive_spawn"],
        limits_p1,
        BTreeMap::new(),
    );
    let out_p1 = runner
        .run_bytes(guest, &ctx_p1, Vec::new(), None)
        .await
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out_p1.stdout).trim(), "REC_ERR:-6");

    // 2. max_processes = 2, max_subshell_depth = 1 allows 1 child, rejects grandchild
    let limits_p2 = ExecLimits {
        max_processes: Some(2),
        max_subshell_depth: Some(1),
        ..ExecLimits::audio_safe()
    };
    let ctx_p2 = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["spawn_raw"],
        limits_p2,
        BTreeMap::new(),
    );
    let req_rec = serde_json::json!({
        "program": "pychild",
        "args": ["child_recursive_spawn"],
        "cwd": null,
        "env": null,
        "stdin_b64": "",
    })
    .to_string();
    let out_p2 = runner
        .run_bytes(guest, &ctx_p2, req_rec.into_bytes(), None)
        .await
        .unwrap();
    let stdout_p2 = String::from_utf8_lossy(&out_p2.stdout);
    let json_p2 = stdout_p2
        .trim()
        .split_once(':')
        .and_then(|(_, r)| r.split_once(':'))
        .map(|(_, j)| j)
        .unwrap();
    let resp_p2: serde_json::Value = serde_json::from_str(json_p2).unwrap();
    let rec_out = String::from_utf8(
        BASE64
            .decode(resp_p2["stdout_b64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rec_out.trim(), "REC_ERR:-6");

    // 3. wall_timeout preempts spinning child Wasm (-ETIMEDOUT = -73)
    let limits_to = ExecLimits {
        wall_timeout: Some(Duration::from_millis(80)),
        ..ExecLimits::audio_safe()
    };
    let ctx_to = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["spawn_raw"],
        limits_to,
        BTreeMap::new(),
    );
    let req_spin = serde_json::json!({
        "program": "pychild",
        "args": ["child_spin"],
        "cwd": null,
        "env": null,
        "stdin_b64": "",
    })
    .to_string();
    let started = Instant::now();
    let res_to = runner
        .run_bytes(guest, &ctx_to, req_spin.clone().into_bytes(), None)
        .await;
    assert!(started.elapsed() < Duration::from_secs(2));
    match res_to {
        Err(RuntimeError::Timeout) => {}
        Ok(out) => {
            let s = String::from_utf8_lossy(&out.stdout);
            assert_eq!(s.trim(), "SPAWN_ERR:-73");
        }
        Err(other) => panic!("unexpected timeout error: {other:?}"),
    }

    // 4. Deterministic cooperative CancellationToken aborts parent/child execution
    struct CancelOnChildStartSink(CancellationToken);
    impl RuntimeEventSink for CancelOnChildStartSink {
        fn emit(&self, event: RuntimeEvent) {
            if let RuntimeEvent::ProcessStarted { argv, .. } = event
                && argv.iter().any(|a| a == "child_spin")
            {
                self.0.cancel();
            }
        }
    }

    let mut ctx_cancel = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["spawn_cancel_probe"],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    ctx_cancel.events = Some(Arc::new(CancelOnChildStartSink(ctx_cancel.cancel.clone())));
    let err_cancel = runner
        .run_bytes(guest, &ctx_cancel, req_spin.clone().into_bytes(), None)
        .await
        .unwrap_err();
    assert!(
        matches!(err_cancel, RuntimeError::Cancelled),
        "expected Cancelled, got {err_cancel:?}"
    );

    // 4b. Per-spawn `timeout_ms` cancels spinning child with -ETIMEDOUT (-73) without killing parent
    let ctx_sub_to = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["spawn_raw"],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    let req_sub_to = serde_json::json!({
        "program": "pychild",
        "args": ["child_spin"],
        "cwd": null,
        "env": null,
        "stdin_b64": "",
        "timeout_ms": 50,
    })
    .to_string();
    let started_sub_to = Instant::now();
    let out_sub_to = runner
        .run_bytes(guest, &ctx_sub_to, req_sub_to.into_bytes(), None)
        .await
        .expect("parent guest must stay alive when child timeout_ms fires");
    assert!(started_sub_to.elapsed() < Duration::from_secs(2));
    assert_eq!(
        String::from_utf8_lossy(&out_sub_to.stdout).trim(),
        "SPAWN_ERR:-73"
    );

    // 5. Invalid program, invalid cwd, invalid handle, small buffer
    let ctx_err = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["spawn_raw"],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    let req_missing = serde_json::json!({
        "program": "no_such_command",
        "args": [],
        "cwd": null,
        "env": null,
        "stdin_b64": "",
    })
    .to_string();
    let out_missing = runner
        .run_bytes(guest, &ctx_err, req_missing.into_bytes(), None)
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out_missing.stdout).trim(),
        "SPAWN_ERR:-44"
    );

    let ctx_bad_read = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["spawn_invalid_read"],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    let out_bad_read = runner
        .run_bytes(guest, &ctx_bad_read, Vec::new(), None)
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out_bad_read.stdout).trim(),
        "INVALID_READ:-8"
    );

    let ctx_small = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["spawn_small_buf"],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    let req_ok = serde_json::json!({
        "program": "/bin/sh",
        "args": ["-c", "echo hi"],
        "cwd": null,
        "env": null,
        "stdin_b64": "",
    })
    .to_string();
    let out_small = runner
        .run_bytes(guest, &ctx_small, req_ok.into_bytes(), None)
        .await
        .unwrap();
    let small_str = String::from_utf8_lossy(&out_small.stdout);
    assert!(
        small_str.contains("SMALL_BUF:-42:FULL:"),
        "got: {small_str}"
    );
}

#[tokio::test]
async fn net_bridge_http_allow_secret_injection_ssrf_and_deny() {
    let guest = compile_bridge_guest();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let body = if req_text.contains("x-api-key: super-secret-python-42") {
                    "authed-python-ok"
                } else {
                    "missing-secret"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        }
    });

    let (vfs, vault) = setup_sandbox(None);
    vault
        .set(
            "PY_API_KEY",
            "super-secret-python-42",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec!["127.0.0.1".to_owned()],
                allowed_bridges: Vec::new(),
            },
        )
        .unwrap();

    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, 1);

    let req_json = serde_json::json!({
        "method": "GET",
        "url": format!("http://127.0.0.1:{}/hello", addr.port()),
        "headers": [["x-api-key", "{{POTEMKIN_SECRET:PY_API_KEY}}"]],
        "body_b64": "",
    })
    .to_string();

    // 1. DefaultDenyPolicy blocks HTTP
    let ctx_deny = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["http_raw"],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    let out_deny = runner
        .run_bytes(guest, &ctx_deny, req_json.clone().into_bytes(), None)
        .await
        .unwrap();
    let deny_val: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&out_deny.stdout)
            .trim()
            .strip_prefix("HTTP_OK:")
            .unwrap(),
    )
    .unwrap();
    assert!(deny_val["error"].as_str().is_some());
    assert_eq!(deny_val["errno"], 2); // WASI_EACCES

    // 2. AllowlistPolicy for 127.0.0.1/32 WITHOUT allow_private_ips STILL blocks SSRF
    let ssrf_audit = Arc::new(RecordingAuditSink::new());
    let ssrf_policy = Arc::new(
        AllowlistPolicy::new()
            .allow_cidr("127.0.0.1/32".parse().unwrap())
            .with_audit_sink(ssrf_audit.clone()),
    );
    let ctx_ssrf = make_ctx(
        Arc::clone(&vfs),
        ssrf_policy,
        Arc::clone(&vault),
        &["http_raw"],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    let out_ssrf = runner
        .run_bytes(guest, &ctx_ssrf, req_json.clone().into_bytes(), None)
        .await
        .unwrap();
    let ssrf_val: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&out_ssrf.stdout)
            .trim()
            .strip_prefix("HTTP_OK:")
            .unwrap(),
    )
    .unwrap();
    assert!(ssrf_val["error"].as_str().is_some());
    assert!(
        ssrf_audit
            .events()
            .iter()
            .any(|e| matches!(e.outcome, NetAuditOutcome::Denied { .. }))
    );

    // 3. AllowlistPolicy WITH allow_private_ips(true) succeeds and injects reconstructed secret
    let allow_audit = Arc::new(RecordingAuditSink::new());
    let allow_policy = Arc::new(
        AllowlistPolicy::new()
            .allow_cidr("127.0.0.1/32".parse().unwrap())
            .allow_private_ips(true)
            .with_audit_sink(allow_audit.clone()),
    );
    let ctx_allow = make_ctx(
        Arc::clone(&vfs),
        allow_policy,
        Arc::clone(&vault),
        &["http_raw"],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    let out_allow = runner
        .run_bytes(guest, &ctx_allow, req_json.into_bytes(), None)
        .await
        .unwrap();
    let ok_val: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&out_allow.stdout)
            .trim()
            .strip_prefix("HTTP_OK:")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ok_val["status"], 200);
    let resp_body =
        String::from_utf8(BASE64.decode(ok_val["body_b64"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(resp_body, "authed-python-ok");
    assert!(
        allow_audit
            .events()
            .iter()
            .any(|e| matches!(e.outcome, NetAuditOutcome::Allowed))
    );

    server_task.abort();
}

#[tokio::test]
async fn net_bridge_tcp_socket_roundtrip_ssrf_block_and_quota() {
    let guest = compile_bridge_guest();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n > 0 && &buf[..n] == b"ping" {
                    let _ = stream.write_all(b"pong").await;
                }
            }
        }
    });

    let (vfs, vault) = setup_sandbox(None);
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, 1);
    let port_str = addr.port().to_string();

    // 1. DefaultDenyPolicy blocks TCP connect and writes errno to out_err_ptr
    let ctx_deny = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["tcp_roundtrip", "127.0.0.1", &port_str, "ping"],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    let out_deny = runner
        .run_bytes(guest, &ctx_deny, Vec::new(), None)
        .await
        .unwrap();
    let deny_txt = String::from_utf8_lossy(&out_deny.stdout).trim().to_owned();
    assert_eq!(deny_txt, "TCP_CONN_ERR:-2:2");

    // 2. AllowlistPolicy without allow_private_ips blocks 127.0.0.1 via SSRF
    let ssrf_audit = Arc::new(RecordingAuditSink::new());
    let ssrf_policy = Arc::new(
        AllowlistPolicy::new()
            .allow_cidr("127.0.0.1/32".parse().unwrap())
            .with_audit_sink(ssrf_audit.clone()),
    );
    let ctx_ssrf = make_ctx(
        Arc::clone(&vfs),
        ssrf_policy,
        Arc::clone(&vault),
        &["tcp_roundtrip", "127.0.0.1", &port_str, "ping"],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    let out_ssrf = runner
        .run_bytes(guest, &ctx_ssrf, Vec::new(), None)
        .await
        .unwrap();
    let ssrf_txt = String::from_utf8_lossy(&out_ssrf.stdout).trim().to_owned();
    assert!(ssrf_txt.starts_with("TCP_CONN_ERR:-"), "got: {ssrf_txt}");
    assert!(
        ssrf_audit
            .events()
            .iter()
            .any(|e| matches!(e.outcome, NetAuditOutcome::Denied { .. }))
    );

    // 3. AllowlistPolicy with allow_private_ips allows echo roundtrip & audits
    let allow_audit = Arc::new(RecordingAuditSink::new());
    let allow_policy = Arc::new(
        AllowlistPolicy::new()
            .allow_cidr("127.0.0.1/32".parse().unwrap())
            .allow_private_ips(true)
            .with_audit_sink(allow_audit.clone()),
    );
    let ctx_allow = make_ctx(
        Arc::clone(&vfs),
        allow_policy,
        Arc::clone(&vault),
        &["tcp_roundtrip", "127.0.0.1", &port_str, "ping"],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    let out_allow = runner
        .run_bytes(guest, &ctx_allow, Vec::new(), None)
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out_allow.stdout).trim(),
        "TCP_OK:pong"
    );
    assert!(
        allow_audit
            .events()
            .iter()
            .any(|e| e.kind == "tcp_connect" && matches!(e.outcome, NetAuditOutcome::Allowed))
    );
    assert!(
        allow_audit
            .events()
            .iter()
            .any(|e| e.kind == "tcp_send" && e.tx_bytes == 4)
    );
    assert!(
        allow_audit
            .events()
            .iter()
            .any(|e| e.kind == "tcp_recv" && e.rx_bytes == 4)
    );

    // 4. TX byte cap enforcement triggers ENOBUFS (-42) and QuotaExceeded audit
    let quota_audit = Arc::new(RecordingAuditSink::new());
    let quota_limits = NetLimits {
        connection: ConnectionLimits {
            max_tx_bytes: 1024,
            ..ConnectionLimits::default()
        },
        ..NetLimits::default()
    };
    let quota_policy = Arc::new(
        AllowlistPolicy::new()
            .with_limits(quota_limits)
            .allow_cidr("127.0.0.1/32".parse().unwrap())
            .allow_private_ips(true)
            .with_audit_sink(quota_audit.clone()),
    );
    let ctx_quota = make_ctx(
        Arc::clone(&vfs),
        quota_policy,
        Arc::clone(&vault),
        &["tcp_quota_flood", "127.0.0.1", &port_str],
        ExecLimits::audio_safe(),
        BTreeMap::new(),
    );
    let out_quota = runner
        .run_bytes(guest, &ctx_quota, Vec::new(), None)
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out_quota.stdout).trim(),
        "TCP_QUOTA:-42"
    );
    assert!(
        quota_audit
            .events()
            .iter()
            .any(|e| matches!(e.outcome, NetAuditOutcome::QuotaExceeded))
    );

    server_task.abort();
}

#[tokio::test]
async fn python_default_env_sitecustomize_ro_mount_and_secret_redaction() {
    // 1. Verify python_default_env
    let py_env = python_default_env("alice");
    assert_eq!(py_env.get("PYTHONHOME").map(String::as_str), Some("/usr"));
    assert_eq!(
        py_env.get("PYTHONPATH").map(String::as_str),
        Some(
            "/usr/local/lib/python3.14:/usr/lib/python3.14:/home/alice/.local/lib/python3.14/site-packages"
        )
    );
    assert_eq!(
        py_env.get("PYTHONDONTWRITEBYTECODE").map(String::as_str),
        Some("1")
    );
    assert_eq!(py_env.get("PYTHONUTF8").map(String::as_str), Some("1"));

    // 2. Verify mount_sitecustomize mounts read-only at /usr/local/lib/python3.14/sitecustomize.py
    let (vfs, vault) = setup_sandbox(None);
    mount_sitecustomize(&vfs).unwrap();

    // Ensure /usr/lib/python3.14 can still be mounted independently (zero collision!)
    let stdlib_overlay = Arc::new(MemoryMount::new());
    stdlib_overlay
        .open(
            &VfsPath::new("/os.py").unwrap(),
            OpenFlags {
                write: true,
                create: true,
                mode: 0o444,
                ..Default::default()
            },
        )
        .unwrap();
    vfs.mount(VfsPath::new("/usr/lib/python3.14").unwrap(), stdlib_overlay)
        .unwrap();

    let root_ctx = ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    };
    let site_path = VfsPath::new("/usr/local/lib/python3.14/sitecustomize.py").unwrap();
    let meta = vfs.stat_with_ctx(&root_ctx, &site_path, true).unwrap();
    assert!(meta.readonly);

    let mut f = vfs
        .open_with_ctx(
            &root_ctx,
            &site_path,
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut contents = String::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        contents.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(contents.contains("subprocess.Popen"));
    assert!(contents.contains("subprocess.run"));
    assert!(contents.contains("os.system"));
    assert!(contents.contains("os.popen"));
    assert!(contents.contains("socket.create_connection"));
    assert!(contents.contains("http.client.HTTPSConnection"));
    assert!(contents.contains("urllib.request.urlopen"));

    // Read-only enforcement even under uid = 0
    let write_err = vfs
        .open_with_ctx(
            &root_ctx,
            &site_path,
            OpenFlags {
                write: true,
                ..Default::default()
            },
        )
        .err()
        .expect("writing sitecustomize.py must fail");
    assert!(matches!(write_err, VfsError::ReadOnly(_)));
    let unlink_err = vfs.unlink_with_ctx(&root_ctx, &site_path).unwrap_err();
    assert!(matches!(unlink_err, VfsError::ReadOnly(_)));

    // 3. Verify SecretRedactor + resolve_guest_env never leaks host env or ProtectedSecret raw
    vault
        .set(
            "TEST_SECRET_ENV",
            "top_secret_token_9876",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec!["api.example.com".to_owned()],
                allowed_bridges: Vec::new(),
            },
        )
        .unwrap();
    let mut policy = EnvPolicy::new("alice");
    for (k, v) in python_default_env("alice") {
        policy = policy.env(k, v);
    }
    let guest_env = resolve_guest_env("alice", Some(&policy), &vault, &BTreeMap::new()).unwrap();
    assert!(!guest_env.contains_key("CARGO_MANIFEST_DIR"));
    assert!(
        !guest_env
            .values()
            .any(|v| v.contains("top_secret_token_9876"))
    );

    let guest = compile_bridge_guest();
    let engine = WasmEngine::new().unwrap();
    let registry = Arc::new(CommandRegistry::new());
    let runner = WasmRunner::new(engine, 1).with_registry(Arc::clone(&registry));
    registry.register_wasm("pychild", guest.clone(), runner.clone());

    let ctx = make_ctx(
        Arc::clone(&vfs),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        &["spawn_raw"],
        ExecLimits::audio_safe(),
        guest_env,
    );
    let req = serde_json::json!({
        "program": "pychild",
        "args": ["child_echo"],
        "cwd": null,
        "env": null,
        "stdin_b64": "",
    })
    .to_string();
    let out = runner
        .run_bytes(guest, &ctx, req.into_bytes(), None)
        .await
        .unwrap();
    let mut redactor = SecretRedactor::new();
    redactor
        .register_secret("TEST_SECRET_ENV", "top_secret_token_9876")
        .unwrap();
    let scrubbed = redactor.redact_str(&String::from_utf8_lossy(&out.stdout));
    assert!(!scrubbed.contains("top_secret_token_9876"));
    assert_eq!(
        redactor.redact_str("leaked=top_secret_token_9876"),
        "leaked=[REDACTED:TEST_SECRET_ENV]"
    );
}

#[test]
fn sitecustomize_python_shims_behavior_with_mock_potemkin() {
    // Exercise sitecustomize.py directly using host python3 with a mock `_potemkin` module
    // if python3 is present on the host.
    let Ok(check) = Command::new("python3").arg("--version").output() else {
        return;
    };
    if !check.status.success() {
        return;
    }

    let site_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("python_bridge")
        .join("sitecustomize.py");
    let test_script = r#"
import base64
import errno
import http.client
import importlib.util
import json
import os
import socket
import subprocess
import sys
import types
import urllib.error
import urllib.request

calls = []
sock_state = {"next_id": 1, "recv_buf": b"pong"}

mock = types.ModuleType("_potemkin")

def mock_spawn(req_json):
    req = json.loads(req_json)
    calls.append(("spawn", req))
    if req.get("timeout_ms") is not None and req["program"] == "/bin/sh" and "sleep" in req["args"][1]:
        raise OSError(errno.ETIMEDOUT, "timed out")
    stdin_bytes = base64.b64decode(req["stdin_b64"])
    if req["program"] == "/bin/sh" and req["args"][:1] == ["-c"]:
        cmd = req["args"][1]
        if cmd == "fail":
            return json.dumps({"code": 2, "stdout_b64": "", "stderr_b64": base64.b64encode(b"bad\n").decode()})
        out = f"SH:{cmd}:{stdin_bytes.decode()}".encode()
        return json.dumps({"code": 0, "stdout_b64": base64.b64encode(out).decode(), "stderr_b64": ""})
    return json.dumps({"code": 0, "stdout_b64": base64.b64encode(stdin_bytes).decode(), "stderr_b64": ""})

def mock_http_request(req_json):
    req = json.loads(req_json)
    calls.append(("http", req))
    if "blocked" in req["url"]:
        return json.dumps({"error": "denied by policy", "errno": errno.EACCES})
    body = f"{req['method']}:{req['url']}".encode()
    return json.dumps({
        "status": 200,
        "headers": [["Content-Type", "text/plain"]],
        "body_b64": base64.b64encode(body).decode(),
    })

def mock_socket_connect(host, port):
    calls.append(("connect", host, port))
    if host == "127.0.0.1":
        raise OSError(errno.EACCES, "SSRF blocked")
    sid = sock_state["next_id"]
    sock_state["next_id"] += 1
    return sid

def mock_socket_send(sid, data):
    calls.append(("send", sid, bytes(data)))
    return len(data)

def mock_socket_recv(sid, cap):
    calls.append(("recv", sid, cap))
    out = sock_state["recv_buf"][:cap]
    sock_state["recv_buf"] = sock_state["recv_buf"][cap:]
    return out

def mock_socket_close(sid):
    calls.append(("close", sid))
    return None

mock.spawn = mock_spawn
mock.http_request = mock_http_request
mock.socket_connect = mock_socket_connect
mock.socket_send = mock_socket_send
mock.socket_recv = mock_socket_recv
mock.socket_close = mock_socket_close
sys.modules["_potemkin"] = mock

spec = importlib.util.spec_from_file_location("sitecustomize", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# Test subprocess.run + shell=True + input + capture_output + text
cp = subprocess.run("echo hi", shell=True, input="abc", capture_output=True, text=True, check=True)
assert cp.stdout == "SH:echo hi:abc", cp.stdout

# Test subprocess.run check=True raising CalledProcessError
try:
    subprocess.run("fail", shell=True, capture_output=True, text=True, check=True)
    raise AssertionError("expected CalledProcessError")
except subprocess.CalledProcessError as exc:
    assert exc.returncode == 2
    assert exc.stderr == "bad\n"

# Test Popen with stdin=PIPE and communicate
p = subprocess.Popen(["cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
out, err = p.communicate(b"pipe-bytes")
assert out == b"pipe-bytes" and err is None and p.returncode == 0

# Test Popen.stdin.close() before stdout.read() and wait() (bytes + text)
p2 = subprocess.Popen(["cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
p2.stdin.write(b"closed-stdin-bytes")
p2.stdin.close()
assert p2.stdout.read() == b"closed-stdin-bytes"
assert p2.wait() == 0

p3 = subprocess.Popen(["cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p3.stdin.write("closed-stdin-text")
p3.stdin.close()
assert p3.stdout.read() == "closed-stdin-text"
assert p3.wait() == 0

# Test subprocess.run(..., timeout=...), Popen.wait(timeout=...), Popen.communicate(timeout=...)
try:
    subprocess.run("sleep 10", shell=True, timeout=0.05)
    raise AssertionError("expected TimeoutExpired on run")
except subprocess.TimeoutExpired as exc:
    assert exc.timeout == 0.05

try:
    subprocess.Popen(["/bin/sh", "-c", "sleep 10"]).wait(timeout=0.05)
    raise AssertionError("expected TimeoutExpired on Popen.wait")
except subprocess.TimeoutExpired as exc:
    assert exc.timeout == 0.05

try:
    subprocess.Popen(["/bin/sh", "-c", "sleep 10"], stdout=subprocess.PIPE).communicate(timeout=0.05)
    raise AssertionError("expected TimeoutExpired on Popen.communicate")
except subprocess.TimeoutExpired as exc:
    assert exc.timeout == 0.05

assert any(c[0] == "spawn" and c[1].get("timeout_ms") == 50 for c in calls)

# Test os.system and os.popen
assert os.system("echo ok") == 0
with os.popen("echo popen") as f:
    assert f.read() == "SH:echo popen:"

# Test socket + create_connection + SSRF error
try:
    socket.create_connection(("127.0.0.1", 80))
    raise AssertionError("expected OSError")
except OSError as exc:
    assert exc.errno == errno.EACCES

with socket.create_connection(("example.com", 9000)) as s:
    s.sendall(b"ping")
    assert s.recv(16) == b"pong"

# Test http.client.HTTPSConnection
conn = http.client.HTTPSConnection("api.example.com")
conn.request("POST", "/v1/items", body=b"{}", headers={"X-Test": "1"})
resp = conn.getresponse()
assert resp.status == 200
assert resp.read() == b"POST:https://api.example.com/v1/items"

# Test urllib.request.urlopen (HTTPS + blocked)
with urllib.request.urlopen("https://api.example.com/hello") as uresp:
    assert uresp.status == 200
    assert uresp.read() == b"GET:https://api.example.com/hello"

try:
    urllib.request.urlopen("https://blocked.example.com/")
    raise AssertionError("expected URLError")
except urllib.error.URLError:
    pass

try:
    urllib.request.urlopen("HTTP://blocked.example.com/")
    raise AssertionError("expected URLError for uppercase HTTP://")
except urllib.error.URLError:
    pass

print("PYTHON_SHIMS_OK")
"#;

    let out = Command::new("python3")
        .arg("-B")
        .arg("-c")
        .arg(test_script)
        .arg(&site_path)
        .output()
        .expect("run python3 shim test");
    assert!(
        out.status.success(),
        "python3 shim test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "SH:echo ok:PYTHON_SHIMS_OK"
    );
}

#[tokio::test]
async fn proc_bridge_uses_with_active_registry_fallback_without_explicit_runner_registry() {
    let guest = compile_bridge_guest();
    let (vfs, vault) = setup_sandbox(None);
    let limits = ExecLimits::audio_safe();
    let engine = WasmEngine::new().unwrap();
    let registry = Arc::new(CommandRegistry::new());
    // Construct WasmRunner WITHOUT `.with_registry(...)` (simulating PackLoader)
    let runner = WasmRunner::new(engine, limits.worker_threads);
    registry.register_wasm("pychild", guest.clone(), runner.clone());

    let ctx = make_ctx(
        vfs,
        Arc::new(DefaultDenyPolicy::new()),
        vault,
        &["spawn_raw"],
        limits,
        python_default_env("alice"),
    );
    let req = serde_json::json!({
        "program": "pychild",
        "args": ["child_echo"],
        "cwd": null,
        "env": null,
        "stdin_b64": BASE64.encode(b"fallback-reg"),
    })
    .to_string();

    let out = with_active_registry(
        Arc::clone(&registry),
        runner.run_bytes(guest, &ctx, req.into_bytes(), None),
    )
    .await
    .unwrap();
    assert!(out.status.is_success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json_str = stdout
        .trim()
        .split_once(':')
        .and_then(|(_, rest)| rest.split_once(':'))
        .map(|(_, j)| j)
        .expect("SPAWN_OK prefix");
    let resp: serde_json::Value = serde_json::from_str(json_str).unwrap();
    assert_eq!(resp["code"], 0);
    let child_out =
        String::from_utf8(BASE64.decode(resp["stdout_b64"].as_str().unwrap()).unwrap()).unwrap();
    assert!(child_out.contains("stdin=fallback-reg"));
}
