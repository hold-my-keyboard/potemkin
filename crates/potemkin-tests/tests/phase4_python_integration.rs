#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use potemkin_net::{
    AllowlistPolicy, DefaultDenyPolicy, NetAuditOutcome, NetworkPolicy, RecordingAuditSink,
};
use potemkin_packs::PackLoader;
use potemkin_runtime::proc::resolve_guest_env;
use potemkin_runtime::python_bridge::{mount_sitecustomize, python_default_env};
use potemkin_runtime::shell::ShellEngine;
use potemkin_runtime::{
    CancellationToken, CommandRegistry, ExecLimits, FdTable, ProcessContext, RuntimeError,
    RuntimeTelemetryProvider, WasmEngine, WasmRunner,
};
use potemkin_vault::{EnvPolicy, SandboxVault, SecretVisibility};
use potemkin_vfs::{
    HostMount, HostMountMode, MemoryMount, OpenFlags, ProcessContextInfo, SystemTelemetryProvider,
    VfsMount, VfsPath, VirtualRoot,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn pack_dist_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packs")
        .join("cache")
        .join("dist")
}

fn python_packs_available(dist_dir: &Path) -> bool {
    dist_dir.join("coreutils").join("manifest.json").exists()
        && dist_dir.join("text").join("manifest.json").exists()
        && dist_dir.join("python").join("manifest.json").exists()
}

fn shared_cwasm_cache(dist_dir: &Path) -> &'static Path {
    static CACHE: OnceLock<PathBuf> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let dir = option_env!("CARGO_TARGET_TMPDIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join("potemkin_phase4_cwasm_cache");
            std::fs::create_dir_all(&dir).unwrap();

            // Warm `.cwasm` cache once under OnceLock so concurrent tests hit precompiled modules.
            let engine = WasmEngine::with_cache(Some(&dir), 64).unwrap();
            let vfs = Arc::new(VirtualRoot::new());
            vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
                .unwrap();
            let reg = CommandRegistry::new();
            let loader = PackLoader::with_cache_dir(&dir);
            for pack_name in ["coreutils", "text", "python"] {
                let pdir = dist_dir.join(pack_name);
                let manifest_bytes = std::fs::read(pdir.join("manifest.json")).unwrap();
                let manifest = PackLoader::parse_manifest(&manifest_bytes).unwrap();
                loader
                    .load_from_dir(&pdir, &manifest, &engine, &vfs, &reg)
                    .unwrap();
            }
            dir
        })
        .as_path()
}

struct PySandbox {
    shell: ShellEngine,
    ctx: ProcessContext,
    vfs: Arc<VirtualRoot>,
    ws_mount: Arc<HostMount>,
    ws_dir: tempfile::TempDir,
    registry: Arc<CommandRegistry>,
    vault: Arc<SandboxVault>,
    python_wasm: Vec<u8>,
}

fn setup_python_sandbox(
    dist_dir: &Path,
    limits: ExecLimits,
    net: Arc<dyn NetworkPolicy>,
    vault: Arc<SandboxVault>,
) -> PySandbox {
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(
        VirtualRoot::faux_linux(
            "alice",
            Arc::clone(&telemetry) as Arc<dyn SystemTelemetryProvider>,
        )
        .unwrap(),
    );

    let ws_dir = tempfile::tempdir().unwrap();
    let ws_mount = Arc::new(HostMount::open_path(ws_dir.path(), HostMountMode::ReadWrite).unwrap());
    vfs.mount(VfsPath::new("/workspace").unwrap(), ws_mount.clone())
        .unwrap();

    let cache_dir = shared_cwasm_cache(dist_dir);
    let wasm_engine = WasmEngine::with_cache(Some(cache_dir), 64).unwrap();
    let registry = Arc::new(CommandRegistry::new());
    let loader = PackLoader::with_cache_dir(cache_dir).with_worker_threads(limits.worker_threads);

    for pack_name in ["coreutils", "text", "python"] {
        let pdir = dist_dir.join(pack_name);
        let manifest_bytes = std::fs::read(pdir.join("manifest.json")).unwrap();
        let manifest = PackLoader::parse_manifest(&manifest_bytes).unwrap();
        let report = loader
            .load_from_dir_with_report(&pdir, &manifest, &wasm_engine, &vfs, &registry)
            .unwrap();
        assert_eq!(report.pack_id, pack_name);
        assert!(!report.registered_commands.is_empty());
    }

    mount_sitecustomize(&vfs).unwrap();

    let python_wasm = std::fs::read(dist_dir.join("python").join("python3.wasm")).unwrap();

    let mut policy = EnvPolicy::new("alice");
    for (k, v) in python_default_env("alice") {
        policy = policy.env(k, v);
    }
    let env = resolve_guest_env("alice", Some(&policy), &vault, &BTreeMap::new()).unwrap();

    let shell = ShellEngine::with_registry(Arc::clone(&registry)).with_telemetry(telemetry);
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
        net,
        vault: Arc::clone(&vault),
        events: None,
        limits,
        cancel: CancellationToken::new(),
    };

    PySandbox {
        shell,
        ctx,
        vfs,
        ws_mount,
        ws_dir,
        registry,
        vault,
        python_wasm,
    }
}

fn write_vfs_file(vfs: &VirtualRoot, path: &str, data: &[u8], mode: u32) {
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
    vfs.set_owner_with_ctx(&root_ctx, &vp, 1000, 1000).unwrap();
}

fn read_mount_text(mount: &dyn VfsMount, rel_path: &str) -> String {
    let mut f = mount
        .open(
            &VfsPath::new(rel_path).unwrap(),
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
    String::from_utf8(out).unwrap()
}

#[tokio::test]
async fn p4_7_bash_python_bidirectional_pipes_and_shebang() {
    let dist_dir = pack_dist_dir();
    if !python_packs_available(&dist_dir) {
        eprintln!(
            "SKIPPED P4.7: packs not built at {} (missing python/coreutils/text manifest.json)",
            dist_dir.display()
        );
        return;
    }

    let sb = setup_python_sandbox(
        &dist_dir,
        ExecLimits::default(),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
    );

    write_vfs_file(
        &sb.vfs,
        "/usr/local/bin/py_tool",
        b"#!/usr/bin/env python3\nimport sys\nprint('SHEBANG_PY:' + '|'.join(sys.argv))\n",
        0o755,
    );

    let out = sb
        .shell
        .eval(
            &sb.ctx,
            r#"
            printf '3\n1\n2\n' | python3 -c "import sys; print(sorted(int(x) for x in sys.stdin))" | grep 2
            py_tool alpha beta
            "#,
        )
        .await
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.is_success(),
        "bash <-> python pipeline failed with {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "[1, 2, 3]");
    assert_eq!(lines[1], "SHEBANG_PY:/usr/local/bin/py_tool|alpha|beta");
}

#[tokio::test]
async fn p4_7_python_subprocess_bridge_and_audio_safe_no_deadlock() {
    let dist_dir = pack_dist_dir();
    if !python_packs_available(&dist_dir) {
        eprintln!(
            "SKIPPED P4.7 subprocess: packs not built at {}",
            dist_dir.display()
        );
        return;
    }

    // Exercise audio_safe() with worker_threads: 1 to prove zero semaphore deadlock.
    let limits = ExecLimits::audio_safe();
    assert_eq!(limits.worker_threads, 1);

    let sb = setup_python_sandbox(
        &dist_dir,
        limits,
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
    );

    let py_script = r#"
import subprocess
r1 = subprocess.run(["grep", "needle"], input="hay\nneedle\n", text=True, capture_output=True, check=True)
r2 = subprocess.run(["sh", "-c", "echo via_sh | wc -c"], text=True, capture_output=True, check=True)
r3 = subprocess.run(["python3", "-c", "print('nested_py_ok')"], text=True, capture_output=True, check=True)
print("GREP:" + r1.stdout.strip())
print("WC:" + r2.stdout.strip())
print("NESTED:" + r3.stdout.strip())
"#;
    write_vfs_file(
        &sb.vfs,
        "/workspace/sub_test.py",
        py_script.as_bytes(),
        0o644,
    );

    let out = sb
        .shell
        .eval(&sb.ctx, "python3 /workspace/sub_test.py")
        .await
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.is_success(),
        "python subprocess bridge failed with {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "GREP:needle");
    assert_eq!(lines[1], "WC:7");
    assert_eq!(lines[2], "NESTED:nested_py_ok");
}

#[tokio::test]
async fn p4_7_python_rw_workspace_and_zero_host_env_leak() {
    let dist_dir = pack_dist_dir();
    if !python_packs_available(&dist_dir) {
        eprintln!(
            "SKIPPED P4.7 RW/env: packs not built at {}",
            dist_dir.display()
        );
        return;
    }

    let vault = Arc::new(SandboxVault::new());
    vault
        .set(
            "GUEST_PY_CANARY",
            "visible_py_ok",
            SecretVisibility::GuestVisible,
        )
        .unwrap();
    vault
        .set(
            "PY_API_KEY",
            "secret-must-not-appear-in-os-environ",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec!["127.0.0.1".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .unwrap();

    let sb = setup_python_sandbox(
        &dist_dir,
        ExecLimits::default(),
        Arc::new(DefaultDenyPolicy::new()),
        vault,
    );

    let py_script = r#"
import os
with open("/workspace/py_out.txt", "w", encoding="utf-8") as f:
    f.write("hello-from-cpython\n")
with open("/workspace/py_out.txt", "a", encoding="utf-8") as f:
    f.write("second-line\n")
for k in sorted(os.environ):
    print(f"ENV:{k}={os.environ[k]}")
"#;
    write_vfs_file(
        &sb.vfs,
        "/workspace/env_cow.py",
        py_script.as_bytes(),
        0o644,
    );

    let out = sb
        .shell
        .eval(&sb.ctx, "python3 /workspace/env_cow.py")
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.is_success(),
        "python env/CoW test failed with {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );

    assert!(stdout.contains("ENV:HOME=/home/alice"));
    assert!(stdout.contains("ENV:USER=alice"));
    assert!(stdout.contains("ENV:PYTHONHOME=/usr"));
    assert!(stdout.contains("ENV:PYTHONDONTWRITEBYTECODE=1"));
    assert!(stdout.contains("ENV:PYTHONUTF8=1"));
    assert!(stdout.contains("ENV:GUEST_PY_CANARY=visible_py_ok"));
    assert!(!stdout.contains("PY_API_KEY"));
    assert!(!stdout.contains("secret-must-not-appear-in-os-environ"));
    assert!(!stdout.contains("ENV:CARGO_MANIFEST_DIR="));
    assert!(!stdout.contains("ENV:CARGO_HOME="));
    assert!(!stdout.contains("ENV:RUSTUP_HOME="));

    let rw_txt = read_mount_text(sb.ws_mount.as_ref(), "/py_out.txt");
    assert_eq!(rw_txt, "hello-from-cpython\nsecond-line\n");
    assert_eq!(
        std::fs::read_to_string(sb.ws_dir.path().join("py_out.txt")).unwrap(),
        "hello-from-cpython\nsecond-line\n"
    );
}

#[tokio::test]
async fn p4_7_python_net_policy_ssrf_secret_injection_and_redaction() {
    let dist_dir = pack_dist_dir();
    if !python_packs_available(&dist_dir) {
        eprintln!(
            "SKIPPED P4.7 net: packs not built at {}",
            dist_dir.display()
        );
        return;
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET ") {
                    let key_line = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("x-api-key:"))
                        .unwrap_or("");
                    let body = format!("echoed:{key_line}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if &buf[..n] == b"pyping" {
                    let _ = stream.write_all(b"pypong").await;
                }
            });
        }
    });

    let secret_val = "super-secret-py-98765";
    let vault = Arc::new(SandboxVault::new());
    vault
        .set(
            "PY_API_KEY",
            secret_val,
            SecretVisibility::ProtectedSecret {
                description: Some("python net test secret".to_owned()),
                allowed_hosts: vec!["127.0.0.1".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .unwrap();

    let port = addr.port();

    // 1. DefaultDenyPolicy blocks urllib.request and socket
    let sb_deny = setup_python_sandbox(
        &dist_dir,
        ExecLimits::default(),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::clone(&vault),
    );
    let deny_py = format!(
        r#"
import urllib.request, urllib.error, socket
try:
    urllib.request.urlopen("http://127.0.0.1:{port}/echo")
    print("UNEXPECTED_HTTP_OK")
except (urllib.error.URLError, OSError):
    print("DENY_HTTP:OK")
try:
    socket.create_connection(("127.0.0.1", {port}))
    print("UNEXPECTED_SOCK_OK")
except OSError:
    print("DENY_SOCK:OK")
"#
    );
    write_vfs_file(
        &sb_deny.vfs,
        "/workspace/deny_net.py",
        deny_py.as_bytes(),
        0o644,
    );
    let out_deny = sb_deny
        .shell
        .eval(&sb_deny.ctx, "python3 /workspace/deny_net.py")
        .await
        .unwrap();
    let stdout_deny = String::from_utf8_lossy(&out_deny.stdout);
    let stderr_deny = String::from_utf8_lossy(&out_deny.stderr);
    assert!(
        out_deny.status.is_success(),
        "deny_net failed: {stderr_deny}"
    );
    assert_eq!(
        stdout_deny.lines().collect::<Vec<_>>(),
        ["DENY_HTTP:OK", "DENY_SOCK:OK"]
    );

    // 2. AllowlistPolicy for 127.0.0.1/32 WITHOUT allow_private_ips STILL blocks SSRF
    let ssrf_audit = Arc::new(RecordingAuditSink::new());
    let ssrf_policy: Arc<dyn NetworkPolicy> = Arc::new(
        AllowlistPolicy::new()
            .allow_cidr("127.0.0.1/32".parse().unwrap())
            .with_audit_sink(ssrf_audit.clone()),
    );
    let sb_ssrf = setup_python_sandbox(
        &dist_dir,
        ExecLimits::default(),
        ssrf_policy,
        Arc::clone(&vault),
    );
    let ssrf_py = format!(
        r#"
import http.client
conn = http.client.HTTPConnection("127.0.0.1", {port})
try:
    conn.request("GET", "/echo")
    conn.getresponse()
    print("UNEXPECTED_SSRF_OK")
except OSError:
    print("SSRF_BLOCKED:OK")
"#
    );
    write_vfs_file(
        &sb_ssrf.vfs,
        "/workspace/ssrf_net.py",
        ssrf_py.as_bytes(),
        0o644,
    );
    let out_ssrf = sb_ssrf
        .shell
        .eval(&sb_ssrf.ctx, "python3 /workspace/ssrf_net.py")
        .await
        .unwrap();
    assert!(out_ssrf.status.is_success());
    assert_eq!(
        String::from_utf8_lossy(&out_ssrf.stdout).trim(),
        "SSRF_BLOCKED:OK"
    );
    assert!(
        ssrf_audit
            .events()
            .iter()
            .any(|e| matches!(e.outcome, NetAuditOutcome::Denied { .. }))
    );

    // 3. AllowlistPolicy WITH allow_private_ips(true) allows urllib, http.client, and socket,
    //    injecting {{POTEMKIN_SECRET:PY_API_KEY}} and scrubbing echoed secret via SecretRedactor.
    let allow_audit = Arc::new(RecordingAuditSink::new());
    let allow_policy: Arc<dyn NetworkPolicy> = Arc::new(
        AllowlistPolicy::new()
            .allow_cidr("127.0.0.1/32".parse().unwrap())
            .allow_private_ips(true)
            .with_audit_sink(allow_audit.clone()),
    );
    let sb_allow = setup_python_sandbox(
        &dist_dir,
        ExecLimits::default(),
        allow_policy,
        Arc::clone(&vault),
    );
    let allow_py = format!(
        r#"
import urllib.request, http.client, socket

req = urllib.request.Request(
    "http://127.0.0.1:{port}/echo",
    headers={{"x-api-key": "{{{{POTEMKIN_SECRET:PY_API_KEY}}}}"}},
)
with urllib.request.urlopen(req) as r:
    print("URLLIB:" + r.status.__str__() + ":" + r.read().decode("utf-8"))

conn = http.client.HTTPConnection("127.0.0.1", {port})
conn.request("GET", "/echo", headers={{"x-api-key": "{{{{POTEMKIN_SECRET:PY_API_KEY}}}}"}})
resp = conn.getresponse()
print("HTTPCLIENT:" + str(resp.status) + ":" + resp.read().decode("utf-8"))

with socket.create_connection(("127.0.0.1", {port})) as s:
    s.sendall(b"pyping")
    print("SOCKET:" + s.recv(16).decode("utf-8"))
"#
    );
    write_vfs_file(
        &sb_allow.vfs,
        "/workspace/allow_net.py",
        allow_py.as_bytes(),
        0o644,
    );
    let out_allow = sb_allow
        .shell
        .eval(&sb_allow.ctx, "python3 /workspace/allow_net.py")
        .await
        .unwrap();
    let raw_stdout = String::from_utf8_lossy(&out_allow.stdout);
    let stderr_allow = String::from_utf8_lossy(&out_allow.stderr);
    assert!(
        out_allow.status.is_success(),
        "allow_net failed: {stderr_allow}"
    );
    assert!(raw_stdout.contains(secret_val), "stdout: {raw_stdout}");
    assert!(raw_stdout.contains("SOCKET:pypong"), "stdout: {raw_stdout}");

    let redactor = sb_allow.vault.redactor().unwrap();
    let scrubbed = redactor.redact_str(&raw_stdout);
    assert!(!scrubbed.contains(secret_val));
    assert!(scrubbed.contains("URLLIB:200:echoed:x-api-key: [REDACTED:PY_API_KEY]"));
    assert!(scrubbed.contains("HTTPCLIENT:200:echoed:x-api-key: [REDACTED:PY_API_KEY]"));
    assert!(
        allow_audit
            .events()
            .iter()
            .any(|e| matches!(e.outcome, NetAuditOutcome::Allowed))
    );

    server_task.abort();
}

#[tokio::test]
async fn p4_7_python_timeout_and_oom_preemption() {
    let dist_dir = pack_dist_dir();
    if !python_packs_available(&dist_dir) {
        eprintln!(
            "SKIPPED P4.7 safety: packs not built at {}",
            dist_dir.display()
        );
        return;
    }

    // 1. Infinite loop preempted cleanly by wall_timeout -> RuntimeError::Timeout
    let to_limits = ExecLimits {
        wall_timeout: Some(Duration::from_millis(150)),
        ..ExecLimits::default()
    };
    let sb_to = setup_python_sandbox(
        &dist_dir,
        to_limits,
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
    );
    let t0 = Instant::now();
    let to_err = sb_to
        .shell
        .eval(&sb_to.ctx, r#"python3 -c "while True: pass""#)
        .await
        .unwrap_err();
    assert!(
        matches!(to_err, RuntimeError::Timeout),
        "expected RuntimeError::Timeout, got {to_err:?}"
    );
    assert!(t0.elapsed() < Duration::from_secs(5));

    // 2. Massive allocation stopped cleanly by ExecLimits::max_memory_bytes without crashing host
    let oom_limits = ExecLimits {
        max_memory_bytes: Some(64 * 1024 * 1024),
        wall_timeout: Some(Duration::from_secs(10)),
        ..ExecLimits::default()
    };
    let sb_oom = setup_python_sandbox(
        &dist_dir,
        oom_limits.clone(),
        Arc::new(DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
    );

    let mut oom_ctx = sb_oom.ctx.clone();
    oom_ctx.argv0 = "python3".to_owned();
    oom_ctx.args = vec![
        "-c".to_owned(),
        "b = bytearray(512 * 1024 * 1024)".to_owned(),
    ];
    let runner = WasmRunner::new(
        WasmEngine::with_cache(Some(shared_cwasm_cache(&dist_dir)), 64).unwrap(),
        1,
    )
    .with_registry(sb_oom.registry);
    let oom_res = runner
        .run_bytes(&sb_oom.python_wasm, &oom_ctx, Vec::new(), None)
        .await;
    match oom_res {
        Err(RuntimeError::MemoryLimit) => {}
        Ok(out) => {
            // If CPython's malloc gracefully receives NULL from StoreLimits, it raises MemoryError
            // and exits non-zero rather than trapping or allocating 512 MiB on the host.
            assert!(!out.status.is_success());
            let err_txt = String::from_utf8_lossy(&out.stderr);
            assert!(
                err_txt.contains("MemoryError"),
                "expected MemoryError on graceful OOM, got status={:?} stderr={err_txt}",
                out.status
            );
        }
        Err(other) => panic!("unexpected error on OOM: {other:?}"),
    }
}
