#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use base64::Engine as _;
use http_body_util::Full;
use hyper::body::Bytes;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use potemkin_net::{
    AllowlistPolicy, DnsResolver, HttpClient, NetAuditOutcome, NetError, NetworkPolicy,
    RecordingAuditSink,
};
use potemkin_runtime::{
    CancellationToken, ExecLimits, FdTable, ProcessContext, RuntimeEvent, RuntimeEventSink,
    RuntimeTelemetryProvider, VaultSecretResolver, WasmEngine, WasmRunner,
};
use potemkin_vault::{
    EnvPolicy, GlobalProfile, RedactorStream, SandboxVault, SecretRedactor, SecretVisibility,
    VaultError, VaultLockMode,
};
use potemkin_vfs::{
    FileType, HostMount, HostMountMode, MemoryMount, OpenFlags, PosixErrno, ProcessContextInfo,
    SystemTelemetryProvider, VfsError, VfsMount, VfsPath, VfsSnapshot, VirtualRoot,
};
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const GUEST_SOURCE: &str = r#"
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("noop");
    match cmd {
        "phase1_vfs_and_env" => run_phase1_vfs_and_env(),
        "tcp_echo" => {
            let target = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:80");
            run_tcp_echo(target);
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}

fn run_phase1_vfs_and_env() {
    // 1. Read faux-Linux synthetic files
    let mounts = fs::read_to_string("/proc/mounts").expect("read /proc/mounts");
    assert!(mounts.contains("/workspace"), "missing /workspace in /proc/mounts: {mounts}");
    assert!(mounts.contains("/ro"), "missing /ro in /proc/mounts: {mounts}");

    let meminfo = fs::read_to_string("/proc/meminfo").expect("read /proc/meminfo");
    assert!(meminfo.contains("MemTotal:"), "missing MemTotal in /proc/meminfo");

    let sudoers = fs::read_to_string("/etc/sudoers").expect("read /etc/sudoers");
    assert!(sudoers.contains("NOPASSWD: ALL"), "missing NOPASSWD in /etc/sudoers");

    // 2. /dev/null write + EOF read
    fs::write("/dev/null", b"discarded-payload").expect("write /dev/null");
    let dev_null_read = fs::read("/dev/null").expect("read /dev/null");
    assert!(dev_null_read.is_empty(), "/dev/null must read EOF");

    // 3. Read/write/append/rename inside ReadWrite /workspace
    let base_val = fs::read_to_string("/workspace/seed.txt").expect("read /workspace/seed.txt");
    assert_eq!(base_val, "seed-from-base\n");
    fs::write("/workspace/guest_created.txt", b"written-by-wasm\n").expect("write guest_created");
    fs::write("/workspace/seed.txt", b"mutated-by-wasm\n").expect("overwrite seed.txt");
    fs::rename("/workspace/guest_created.txt", "/workspace/guest_renamed.txt")
        .expect("rename in /workspace");

    // 4. ReadOnly HostMount enforces EROFS even when virtual uid=0
    let ro_data = fs::read_to_string("/ro/host_ro.txt").expect("read /ro/host_ro.txt");
    assert_eq!(ro_data, "host-ro-content");
    let ro_write_err =
        fs::write("/ro/escape_write.txt", b"nope").expect_err("write to /ro must fail");
    assert_eq!(ro_write_err.kind(), io::ErrorKind::ReadOnlyFilesystem);
    let ro_unlink_err =
        fs::remove_file("/ro/host_ro.txt").expect_err("unlink in /ro must fail");
    assert_eq!(ro_unlink_err.kind(), io::ErrorKind::ReadOnlyFilesystem);

    // 5. Path traversal stays contained
    assert!(fs::read_to_string("/workspace/../../../../etc/definitely_missing").is_err());

    // 6. Emit sorted env so host can verify EnvPolicy resolution and zero std::env leakage
    let mut vars: Vec<(String, String)> = std::env::vars().collect();
    vars.sort();
    for (k, v) in vars {
        println!("ENV:{k}={v}");
    }
    println!("PHASE1_GUEST:OK");
}

fn run_tcp_echo(target: &str) {
    match TcpStream::connect(target) {
        Ok(mut stream) => {
            if let Err(e) = stream.write_all(b"ping") {
                println!("TCP:ERR:{:?}", e.kind());
                return;
            }
            let _ = stream.flush();
            let mut buf = [0u8; 64];
            match stream.read(&mut buf) {
                Ok(n) => println!("TCP:OK:{}", String::from_utf8_lossy(&buf[..n])),
                Err(e) => println!("TCP:ERR:{:?}", e.kind()),
            }
        }
        Err(e) => println!("TCP:ERR:{:?}", e.kind()),
    }
}
"#;

struct CompiledPhase1Guests {
    wasip1: Vec<u8>,
    wasip2: Vec<u8>,
}

fn compile_phase1_guests() -> &'static CompiledPhase1Guests {
    static GUESTS: OnceLock<CompiledPhase1Guests> = OnceLock::new();
    GUESTS.get_or_init(|| {
        let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("potemkin_phase1_integration_fixtures");
        std::fs::create_dir_all(&cache_dir).expect("create phase1 fixture cache dir");

        let src_path = cache_dir.join("phase1_guest.rs");
        let existing = std::fs::read_to_string(&src_path).ok();
        if existing.as_deref() != Some(GUEST_SOURCE) {
            std::fs::write(&src_path, GUEST_SOURCE).expect("write phase1_guest.rs");
        }

        let p1_path = cache_dir.join("phase1_guest_p1.wasm");
        let p2_path = cache_dir.join("phase1_guest_p2.wasm");
        compile_if_needed(&src_path, &p1_path, "wasm32-wasip1");
        compile_if_needed(&src_path, &p2_path, "wasm32-wasip2");

        CompiledPhase1Guests {
            wasip1: std::fs::read(&p1_path).expect("read phase1_guest_p1.wasm"),
            wasip2: std::fs::read(&p2_path).expect("read phase1_guest_p2.wasm"),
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
        .expect("invoke rustc for phase1 wasm guest");
    assert!(status.success(), "rustc --target {target} failed");
    std::fs::rename(&tmp, out).expect("rename compiled phase1 wasm guest");
}

#[derive(Default)]
struct RecordingEvents {
    events: Mutex<Vec<RuntimeEvent>>,
}

impl RecordingEvents {
    fn snapshot(&self) -> Vec<RuntimeEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl RuntimeEventSink for RecordingEvents {
    fn emit(&self, event: RuntimeEvent) {
        self.events.lock().unwrap().push(event);
    }
}

struct MockDnsResolver {
    records: HashMap<String, Vec<IpAddr>>,
}

impl MockDnsResolver {
    fn new() -> Self {
        Self {
            records: HashMap::new(),
        }
    }

    fn insert(&mut self, host: &str, ips: Vec<IpAddr>) {
        self.records.insert(host.to_ascii_lowercase(), ips);
    }
}

impl DnsResolver for MockDnsResolver {
    fn resolve<'life0, 'life1, 'async_trait>(
        &'life0 self,
        host: &'life1 str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, NetError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let key = host.to_ascii_lowercase();
        let res = self
            .records
            .get(&key)
            .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
            .ok_or_else(|| NetError::DnsResolution(format!("no mock DNS entry for {host}")));
        Box::pin(async move { res })
    }
}

fn read_vfs_bytes(mount: &dyn VfsMount, path: &str) -> Result<Vec<u8>, VfsError> {
    let mut f = mount.open(
        &VfsPath::new(path)?,
        OpenFlags {
            read: true,
            ..Default::default()
        },
    )?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn write_vfs_bytes(mount: &dyn VfsMount, path: &str, data: &[u8]) -> Result<(), VfsError> {
    let mut f = mount.open(
        &VfsPath::new(path)?,
        OpenFlags {
            write: true,
            create: true,
            truncate: true,
            mode: 0o644,
            ..Default::default()
        },
    )?;
    f.write(data)?;
    f.flush()?;
    Ok(())
}

// ============================================================================
// 1. EnvPolicy + GlobalProfile + SandboxVault AEAD + VfsSnapshot persistence
// ============================================================================

#[test]
fn vault_env_profile_aead_and_vfs_snapshot_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let profile_path = dir.path().join("global_profile.json");
    let vault_path = dir.path().join("sandbox.vault");

    let mut profile = GlobalProfile::new();
    profile.set_var("EDITOR", "/usr/bin/nano");
    profile.set_var("GLOBAL_ONLY", "from_global_profile");
    profile.save_to_path(&profile_path).unwrap();
    let loaded_profile = GlobalProfile::load_from_path(&profile_path).unwrap();
    assert_eq!(loaded_profile, profile);

    let secret_value = "sk-phase1-integration-secret-987654321";
    let vault = SandboxVault::new();
    vault
        .set("SANDBOX_MODE", "mem_mount", SecretVisibility::GuestVisible)
        .unwrap();
    vault
        .set("EDITOR", "/usr/bin/vi", SecretVisibility::GuestVisible)
        .unwrap();
    vault
        .set(
            "TEST_KEY",
            secret_value,
            SecretVisibility::ProtectedSecret {
                description: Some("phase1 integration token".to_owned()),
                allowed_hosts: vec!["api.allowed.test".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .unwrap();

    // Seed MemoryMount, apply edits/deletes, and snapshot into vault blob.
    let mem_ws = MemoryMount::new();
    write_vfs_bytes(&mem_ws, "/base.txt", b"initial-base\n").unwrap();
    write_vfs_bytes(&mem_ws, "/obsolete.txt", b"remove-me\n").unwrap();
    write_vfs_bytes(&mem_ws, "/base.txt", b"edited-in-vfs\n").unwrap();
    write_vfs_bytes(&mem_ws, "/vfs_note.txt", b"vault-protected-vfs-note\n").unwrap();
    mem_ws
        .unlink(&VfsPath::new("/obsolete.txt").unwrap())
        .unwrap();

    let snapshot = mem_ws.export_snapshot().unwrap();
    let snap_bytes = serde_json::to_vec(&snapshot).unwrap();
    vault.put_blob("vfs_snapshot", &snap_bytes).unwrap();

    let passphrase = b"correct-horse-battery-staple";
    vault
        .save_encrypted(&vault_path, VaultLockMode::EncryptedPassphrase, passphrase)
        .unwrap();

    // Verify ciphertext file on disk leaks zero plaintext secrets, KV names, or VFS payloads.
    let disk_bytes = std::fs::read(&vault_path).unwrap();
    for needle in [
        secret_value.as_bytes(),
        b"SANDBOX_MODE",
        b"mem_mount",
        b"vault-protected-vfs-note",
        b"vfs_note.txt",
        b"vfs_snapshot",
        b"edited-in-vfs",
    ] {
        assert!(
            !disk_bytes.windows(needle.len()).any(|w| w == needle),
            "plaintext leak found on disk for {:?}",
            String::from_utf8_lossy(needle)
        );
    }

    // Wrong passphrase fails with InvalidCredentials.
    let wrong = SandboxVault::open_encrypted(&vault_path, b"wrong-passphrase");
    assert!(matches!(wrong, Err(VaultError::InvalidCredentials)));

    // Open locked -> verify locked errors -> unlock with passphrase -> verify full restoration.
    let locked_vault = SandboxVault::open_locked(&vault_path).unwrap();
    assert!(locked_vault.is_locked());
    assert!(matches!(
        locked_vault.get_blob("vfs_snapshot"),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        locked_vault.get_guest_env(),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        locked_vault.unlock_passphrase(b"wrong-passphrase"),
        Err(VaultError::InvalidCredentials)
    ));
    assert!(locked_vault.is_locked());

    locked_vault.unlock_passphrase(passphrase).unwrap();
    assert!(!locked_vault.is_locked());

    // Restore VfsSnapshot into a fresh MemoryMount.
    let restored_blob = locked_vault
        .get_blob("vfs_snapshot")
        .unwrap()
        .expect("restored vfs_snapshot blob");
    let restored_snap: VfsSnapshot = serde_json::from_slice(&restored_blob).unwrap();

    let restored_mem = MemoryMount::new();
    restored_mem.import_snapshot(&restored_snap).unwrap();

    assert_eq!(
        read_vfs_bytes(&restored_mem, "/base.txt").unwrap(),
        b"edited-in-vfs\n"
    );
    assert_eq!(
        read_vfs_bytes(&restored_mem, "/vfs_note.txt").unwrap(),
        b"vault-protected-vfs-note\n"
    );
    assert_eq!(
        restored_mem
            .stat(&VfsPath::new("/obsolete.txt").unwrap(), false)
            .unwrap_err()
            .errno(),
        PosixErrno::Enoent
    );

    // Verify 3-tier EnvPolicy resolution and zero host std::env inheritance.
    let resolved_env = EnvPolicy::new("faber")
        .with_global_profile(loaded_profile)
        .env("EXPLICIT_OVERRIDE", "explicit_ok")
        .resolve(Some(&locked_vault))
        .unwrap();

    assert_eq!(resolved_env.get("HOME").unwrap(), "/home/faber");
    assert_eq!(resolved_env.get("USER").unwrap(), "faber");
    assert_eq!(
        resolved_env.get("PATH").unwrap(),
        "/usr/local/bin:/usr/bin:/bin"
    );
    assert_eq!(
        resolved_env.get("GLOBAL_ONLY").unwrap(),
        "from_global_profile"
    );
    // Sandbox GuestVisible overrides GlobalProfile.
    assert_eq!(resolved_env.get("EDITOR").unwrap(), "/usr/bin/vi");
    assert_eq!(resolved_env.get("SANDBOX_MODE").unwrap(), "mem_mount");
    assert_eq!(
        resolved_env.get("EXPLICIT_OVERRIDE").unwrap(),
        "explicit_ok"
    );
    // ProtectedSecret must NEVER appear in guest env.
    assert!(!resolved_env.contains_key("TEST_KEY"));
    assert!(!resolved_env.values().any(|v| v.contains(secret_value)));
    // Host Cargo/Rust env vars must NEVER leak implicitly.
    for host_var in [
        "CARGO_MANIFEST_DIR",
        "CARGO_PKG_NAME",
        "RUSTUP_HOME",
        "CARGO_HOME",
    ] {
        assert!(
            !resolved_env.contains_key(host_var),
            "host env var {host_var} leaked into EnvPolicy::resolve"
        );
    }
    if let Ok(host_path) = std::env::var("PATH")
        && host_path != "/usr/local/bin:/usr/bin:/bin"
    {
        assert_ne!(resolved_env.get("PATH").unwrap(), &host_path);
    }
}

// ============================================================================
// 2. VirtualRoot::faux_linux + ReadWrite/ReadOnly HostMount + Telemetry + WASI
// ============================================================================

#[tokio::test]
async fn faux_linux_telemetry_rw_ro_erofs_and_zero_env_leak_on_wasip1_and_wasip2() {
    let guests = compile_phase1_guests();
    let limits = ExecLimits::audio_safe();
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    assert_eq!(
        telemetry.memory_limits().0,
        limits.max_memory_bytes.unwrap() as u64
    );
    assert_eq!(telemetry.cpu_count(), 1);

    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, limits.worker_threads).with_telemetry(telemetry.clone());

    for wasm_bytes in [&guests.wasip1, &guests.wasip2] {
        let rw_dir = tempfile::tempdir().unwrap();
        std::fs::write(rw_dir.path().join("seed.txt"), b"seed-from-base\n").unwrap();
        let ro_dir = tempfile::tempdir().unwrap();
        std::fs::write(ro_dir.path().join("host_ro.txt"), b"host-ro-content").unwrap();

        let vfs = Arc::new(VirtualRoot::faux_linux("faber", telemetry.clone()).unwrap());
        let events = Arc::new(RecordingEvents::default());
        let vfs_events = Arc::clone(&events);
        vfs.set_change_callback(Arc::new(move |_path, _kind| {
            // Exercise VfsChangeCallback wiring on VirtualRoot.
            let _ = &vfs_events;
        }))
        .unwrap();

        // Mount ReadWrite HostMount at /workspace and ReadOnly HostMount at /ro.
        let rw_mount =
            Arc::new(HostMount::open_path(rw_dir.path(), HostMountMode::ReadWrite).unwrap());
        let ro_mount =
            Arc::new(HostMount::open_path(ro_dir.path(), HostMountMode::ReadOnly).unwrap());

        vfs.mount(VfsPath::new("/workspace").unwrap(), rw_mount.clone())
            .unwrap();
        vfs.mount(VfsPath::new("/ro").unwrap(), ro_mount).unwrap();

        // Direct host-side sanity check of /proc/mounts, /proc/meminfo, /dev/null, /etc/sudoers.
        let root_proc_ctx = ProcessContextInfo {
            pid: 1,
            uid: 0,
            gid: 0,
            umask: 0o022,
            cwd: VfsPath::root(),
            open_fds: vec![],
        };
        let proc_mounts = read_vfs_file(&vfs, &root_proc_ctx, "/proc/mounts");
        assert!(proc_mounts.contains("/workspace"));
        assert!(proc_mounts.contains("/ro"));
        let proc_meminfo = read_vfs_file(&vfs, &root_proc_ctx, "/proc/meminfo");
        let expected_kb = (limits.max_memory_bytes.unwrap() as u64) / 1024;
        assert!(
            proc_meminfo.contains("MemTotal:")
                && proc_meminfo.contains(&format!("{expected_kb} kB")),
            "unexpected /proc/meminfo: {proc_meminfo}"
        );
        let sudoers = read_vfs_file(&vfs, &root_proc_ctx, "/etc/sudoers");
        assert!(sudoers.contains("faber ALL=(ALL:ALL) NOPASSWD: ALL"));

        // Configure SandboxVault + EnvPolicy (zero raw std::env leakage).
        let vault = Arc::new(SandboxVault::new());
        vault
            .set(
                "CANARY_VISIBLE",
                "sandbox_visible_ok",
                SecretVisibility::GuestVisible,
            )
            .unwrap();
        vault
            .set(
                "SECRET_CANARY",
                "never-in-guest-env-1234",
                SecretVisibility::ProtectedSecret {
                    description: None,
                    allowed_hosts: vec!["api.allowed.test".to_owned()],
                    allowed_bridges: vec![],
                },
            )
            .unwrap();

        let guest_env = EnvPolicy::new("faber")
            .env("POTEMKIN_PHASE1", "integrated")
            .resolve(Some(&vault))
            .unwrap();

        let ctx = ProcessContext {
            pid: 100,
            ppid: 1,
            uid: 0,
            gid: 0,
            umask: 0o022,
            cwd: VfsPath::new("/workspace").unwrap(),
            env: guest_env,
            argv0: "phase1_guest".to_owned(),
            args: vec!["phase1_vfs_and_env".to_owned()],
            fd_table: FdTable::new(),
            vfs: Arc::clone(&vfs),
            net: Arc::new(potemkin_net::DefaultDenyPolicy::new()),
            vault: Arc::clone(&vault),
            events: Some(events.clone()),
            limits: limits.clone(),
            cancel: CancellationToken::new(),
        };

        let captured_stderr = Arc::new(Mutex::new(Vec::<u8>::new()));
        let captured_clone = Arc::clone(&captured_stderr);
        let delta_cb = Arc::new(move |ch: potemkin_runtime::OutputChannel, chunk: &[u8]| {
            if ch == potemkin_runtime::OutputChannel::Stderr {
                captured_clone.lock().unwrap().extend_from_slice(chunk);
            }
        });
        let out = runner
            .run_bytes(wasm_bytes, &ctx, Vec::new(), Some(delta_cb))
            .await
            .unwrap_or_else(|e| {
                let err_txt =
                    String::from_utf8_lossy(&captured_stderr.lock().unwrap()).into_owned();
                panic!("run_bytes failed: {e:?}; guest stderr: {err_txt}");
            });
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.is_success(),
            "guest exited with {:?}, stderr: {stderr}",
            out.status
        );
        assert!(stdout.contains("PHASE1_GUEST:OK"), "stdout: {stdout}");
        assert!(stdout.contains("ENV:HOME=/home/faber"));
        assert!(stdout.contains("ENV:USER=faber"));
        assert!(stdout.contains("ENV:CANARY_VISIBLE=sandbox_visible_ok"));
        assert!(stdout.contains("ENV:POTEMKIN_PHASE1=integrated"));
        assert!(!stdout.contains("SECRET_CANARY"));
        assert!(!stdout.contains("never-in-guest-env-1234"));
        assert!(!stdout.contains("ENV:CARGO_MANIFEST_DIR="));
        assert!(!stdout.contains("ENV:CARGO_HOME="));
        assert!(!stdout.contains("ENV:RUSTUP_HOME="));

        // Verify ReadOnly host directory remained completely untouched.
        assert_eq!(
            std::fs::read_to_string(ro_dir.path().join("host_ro.txt")).unwrap(),
            "host-ro-content"
        );
        assert!(!ro_dir.path().join("escape_write.txt").exists());

        // Verify ReadWrite host directory captured mutations.
        assert_eq!(
            read_vfs_bytes(rw_mount.as_ref(), "/seed.txt").unwrap(),
            b"mutated-by-wasm\n"
        );
        assert_eq!(
            read_vfs_bytes(rw_mount.as_ref(), "/guest_renamed.txt").unwrap(),
            b"written-by-wasm\n"
        );
        assert_eq!(
            std::fs::read_to_string(rw_dir.path().join("seed.txt")).unwrap(),
            "mutated-by-wasm\n"
        );
        assert_eq!(
            std::fs::read_to_string(rw_dir.path().join("guest_renamed.txt")).unwrap(),
            "written-by-wasm\n"
        );

        let recorded = events.snapshot();
        assert!(
            recorded
                .iter()
                .any(|e| matches!(e, RuntimeEvent::ProcessStarted { pid: 100, .. }))
        );
        assert!(
            recorded
                .iter()
                .any(|e| matches!(e, RuntimeEvent::VfsChanged { .. }))
        );
        assert!(
            recorded
                .iter()
                .any(|e| matches!(e, RuntimeEvent::ProcessExited { pid: 100, code: 0 }))
        );
    }
}

fn read_vfs_file(vfs: &VirtualRoot, ctx: &ProcessContextInfo, path: &str) -> String {
    let mut f = vfs
        .open_with_ctx(
            ctx,
            &VfsPath::new(path).unwrap(),
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = f.read(&mut tmp).unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

// ============================================================================
// 3. HttpClient + AllowlistPolicy + VaultSecretResolver + SecretRedactor + WASI
// ============================================================================

#[tokio::test]
async fn http_client_secret_resolver_ssrf_and_streaming_redactor_e2e() {
    let secret_val = "potemkin-secret-token-42/99+ab";
    let vault = Arc::new(SandboxVault::new());
    vault
        .set(
            "TEST_KEY",
            secret_val,
            SecretVisibility::ProtectedSecret {
                description: Some("echo test secret".to_owned()),
                allowed_hosts: vec!["api.allowed.test".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .unwrap();

    // Local TCP mock server that checks reconstructed secret and echoes raw/Base64/hex/etc.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&req_buf[..n]);
                if req_text.contains("GET /echo") {
                    let prefix = "authorization: Bearer ";
                    let lower = req_text.to_ascii_lowercase();
                    let found_auth = lower.find("authorization: bearer ").map(|idx| {
                        let rest = &req_text[idx + prefix.len()..];
                        rest.lines().next().unwrap_or("").trim().to_owned()
                    });
                    let token = found_auth.unwrap_or_default();
                    let b64_std =
                        base64::engine::general_purpose::STANDARD.encode(token.as_bytes());
                    let b64_nopad =
                        base64::engine::general_purpose::STANDARD_NO_PAD.encode(token.as_bytes());
                    let b64_url =
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token.as_bytes());
                    let hex_low = hex::encode(token.as_bytes());
                    let hex_up = hex::encode_upper(token.as_bytes());
                    let pct = utf8_percent_encode(&token, NON_ALPHANUMERIC).to_string();
                    let json_val = serde_json::to_string(&token).unwrap_or_default();
                    let body = format!(
                        "{{\"raw\":\"{token}\",\"b64\":\"{b64_std}\",\"b64_np\":\"{b64_nopad}\",\
                         \"b64_url\":\"{b64_url}\",\"hex_l\":\"{hex_low}\",\"hex_u\":\"{hex_up}\",\
                         \"pct\":\"{pct}\",\"json\":{json_val}}}"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else {
                    // WASI TCP echo path
                    if n > 0 && &req_buf[..n] == b"ping" {
                        let _ = stream.write_all(b"pong").await;
                    }
                }
            });
        }
    });

    let mut dns = MockDnsResolver::new();
    dns.insert("api.allowed.test", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    dns.insert("unapproved.test", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let dns = Arc::new(dns);

    let resolver = Arc::new(VaultSecretResolver::new(Arc::clone(&vault)));

    // (a) SSRF guard blocks 127.0.0.1 when allow_private_ips is false (default).
    let ssrf_audit = Arc::new(RecordingAuditSink::new());
    let ssrf_policy: Arc<dyn NetworkPolicy> = Arc::new(
        AllowlistPolicy::new()
            .allow_host("api.allowed.test")
            .with_audit_sink(ssrf_audit.clone()),
    );
    let ssrf_client = HttpClient::new(ssrf_policy)
        .with_dns_resolver(dns.clone())
        .with_secret_resolver(resolver.clone());
    let ssrf_req = http::Request::builder()
        .method("GET")
        .uri(format!(
            "http://api.allowed.test:{}/echo",
            server_addr.port()
        ))
        .header("authorization", "Bearer {{POTEMKIN_SECRET:TEST_KEY}}")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ssrf_err = ssrf_client.send(ssrf_req).await.unwrap_err();
    assert!(
        matches!(ssrf_err, NetError::SsrfBlocked(ip) if ip == IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "expected SsrfBlocked(127.0.0.1), got {ssrf_err:?}"
    );
    assert!(
        ssrf_audit
            .events()
            .iter()
            .any(|e| matches!(e.outcome, NetAuditOutcome::Denied { .. }))
    );

    // (b) Unapproved host rejects handle reconstruction (UnauthorizedTarget) before sending.
    let unapproved_policy: Arc<dyn NetworkPolicy> = Arc::new(
        AllowlistPolicy::new()
            .allow_host("api.allowed.test")
            .allow_host("unapproved.test")
            .allow_private_ips(true),
    );
    let client = HttpClient::new(unapproved_policy)
        .with_dns_resolver(dns)
        .with_secret_resolver(resolver);

    assert!(matches!(
        vault.reconstruct_for_host("{{POTEMKIN_SECRET:TEST_KEY}}", "unapproved.test"),
        Err(VaultError::UnauthorizedTarget { .. })
    ));

    let bad_host_req = http::Request::builder()
        .method("GET")
        .uri(format!(
            "http://unapproved.test:{}/echo",
            server_addr.port()
        ))
        .header("authorization", "Bearer {{POTEMKIN_SECRET:TEST_KEY}}")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let bad_host_err = client.send(bad_host_req).await.unwrap_err();
    assert!(
        matches!(bad_host_err, NetError::SecretResolution(ref msg) if msg.contains("not authorized")),
        "expected UnauthorizedTarget secret resolution error, got {bad_host_err:?}"
    );

    // (c) Approved host reconstructs handle, server echoes raw/Base64/hex/pct/json,
    //     and SecretRedactor + RedactorStream scrub every variant into [REDACTED:TEST_KEY].
    let good_req = http::Request::builder()
        .method("GET")
        .uri(format!(
            "http://api.allowed.test:{}/echo",
            server_addr.port()
        ))
        .header("authorization", "Bearer {{POTEMKIN_SECRET:TEST_KEY}}")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.send(good_req).await.unwrap();
    assert_eq!(resp.status, http::StatusCode::OK);

    let body_text = std::str::from_utf8(&resp.body).unwrap();
    assert!(body_text.contains(secret_val));

    let redactor: SecretRedactor = vault.redactor().unwrap();
    let scrubbed_full = redactor.redact_str(body_text);

    // Streaming redaction across tiny 3-byte chunks exercises overlap window & EOF tail flush.
    let mut stream: RedactorStream = redactor.stream();
    let mut scrubbed_stream = String::new();
    for chunk in resp.body.chunks(3) {
        scrubbed_stream.push_str(&stream.push_bytes(chunk));
    }
    scrubbed_stream.push_str(&stream.finish());

    assert_eq!(scrubbed_stream, scrubbed_full);

    let b64_std = base64::engine::general_purpose::STANDARD.encode(secret_val.as_bytes());
    let b64_nopad = base64::engine::general_purpose::STANDARD_NO_PAD.encode(secret_val.as_bytes());
    let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_val.as_bytes());
    let hex_low = hex::encode(secret_val.as_bytes());
    let hex_up = hex::encode_upper(secret_val.as_bytes());
    let pct = utf8_percent_encode(secret_val, NON_ALPHANUMERIC).to_string();

    for leaked_variant in [
        secret_val,
        b64_std.as_str(),
        b64_nopad.as_str(),
        b64_url.as_str(),
        hex_low.as_str(),
        hex_up.as_str(),
        pct.as_str(),
    ] {
        assert!(
            !scrubbed_stream.contains(leaked_variant),
            "variant `{leaked_variant}` leaked in scrubbed output: {scrubbed_stream}"
        );
    }
    let redaction_count = scrubbed_stream.matches("[REDACTED:TEST_KEY]").count();
    assert_eq!(
        redaction_count, 8,
        "expected all 8 echoed variants redacted, got {redaction_count}: {scrubbed_stream}"
    );

    // (d) Also confirm real wasm32-wasip2 guest enforces AllowlistPolicy + SSRF on TCP socket.
    let guests = compile_phase1_guests();
    let engine = WasmEngine::new().unwrap();
    let runner = WasmRunner::new(engine, 2);
    let vfs = Arc::new(VirtualRoot::new());
    vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
        .unwrap();

    let tcp_allow_policy: Arc<dyn NetworkPolicy> = Arc::new(
        AllowlistPolicy::new()
            .allow_cidr("127.0.0.1/32".parse().unwrap())
            .allow_private_ips(true),
    );
    let target = server_addr.to_string();
    let ctx = ProcessContext {
        pid: 200,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd: VfsPath::root(),
        env: EnvPolicy::new("faber").resolve(Some(&vault)).unwrap(),
        argv0: "phase1_guest".to_owned(),
        args: vec!["tcp_echo".to_owned(), target],
        fd_table: FdTable::new(),
        vfs,
        net: tcp_allow_policy,
        vault,
        events: None,
        limits: ExecLimits::default(),
        cancel: CancellationToken::new(),
    };
    let wasm_out = runner
        .run_bytes(&guests.wasip2, &ctx, Vec::new(), None)
        .await
        .unwrap();
    assert!(wasm_out.status.is_success());
    assert_eq!(
        String::from_utf8_lossy(&wasm_out.stdout).trim(),
        "TCP:OK:pong"
    );

    let _ = server_task.await;
}

// ============================================================================
// 4. proptest property suites: VfsPath normalization & HostMount/MemoryMount model
// ============================================================================

#[derive(Clone, Debug)]
enum VfsOp {
    Write(usize, Vec<u8>),
    Unlink(usize),
    Rename(usize, usize),
    Mkdir(usize),
    Rmdir(usize),
}

fn vfs_op_strategy() -> impl Strategy<Value = VfsOp> {
    prop_oneof![
        (0usize..8, prop::collection::vec(any::<u8>(), 0..32))
            .prop_map(|(i, b)| VfsOp::Write(i, b)),
        (0usize..8).prop_map(VfsOp::Unlink),
        (0usize..8, 0usize..8).prop_map(|(a, b)| VfsOp::Rename(a, b)),
        (0usize..8).prop_map(VfsOp::Mkdir),
        (0usize..8).prop_map(VfsOp::Rmdir),
    ]
}

fn collect_tree_state(
    mount: &dyn VfsMount,
    dir: &VfsPath,
    out: &mut BTreeMap<String, (FileType, u32, Vec<u8>)>,
) {
    let entries = mount.read_dir(dir).unwrap();
    for entry in entries {
        let p = dir.join(&entry.name).unwrap();
        let meta = mount.stat(&p, false).unwrap();
        let payload = match meta.file_type {
            FileType::File => read_vfs_bytes(mount, p.as_str()).unwrap(),
            FileType::Symlink => mount.readlink(&p).unwrap().into_bytes(),
            _ => Vec::new(),
        };
        out.insert(p.as_str().to_owned(), (meta.file_type, meta.mode, payload));
        if meta.file_type == FileType::Dir {
            collect_tree_state(mount, &p, out);
        }
    }
}

fn assert_trees_equal(a: &dyn VfsMount, b: &dyn VfsMount) {
    let mut map_a = BTreeMap::new();
    let mut map_b = BTreeMap::new();
    collect_tree_state(a, &VfsPath::root(), &mut map_a);
    collect_tree_state(b, &VfsPath::root(), &mut map_b);
    assert_eq!(map_a, map_b);
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(128)
    })]

    #[test]
    fn prop_vfs_path_normalization_invariants(
        segments in prop::collection::vec(
            prop_oneof![
                Just("".to_owned()),
                Just(".".to_owned()),
                Just("..".to_owned()),
                "[a-zA-Z0-9_.:-]{1,12}",
            ],
            0..12
        )
    ) {
        let raw = format!("/{}", segments.join("/"));
        let p = VfsPath::new(&raw).unwrap();
        let s = p.as_str();

        prop_assert!(s.starts_with('/'));
        prop_assert!(!s.contains('\0'));
        prop_assert!(!s.contains('\\'));
        prop_assert!(!s.contains("//"));
        if s != "/" {
            prop_assert!(!s.ends_with('/'));
            let parent = p.parent().unwrap();
            let name = p.file_name().unwrap();
            let rel_name = if name.len() >= 2
                && name.as_bytes()[0].is_ascii_alphabetic()
                && name.as_bytes()[1] == b':'
            {
                format!("./{name}")
            } else {
                name.to_owned()
            };
            prop_assert_eq!(parent.join(&rel_name).unwrap(), p.clone());
        } else {
            prop_assert_eq!(p.parent(), None);
            prop_assert_eq!(p.file_name(), None);
        }
        // Idempotent re-normalization
        prop_assert_eq!(VfsPath::new(s).unwrap(), p);
    }

    #[test]
    fn prop_vfs_path_rejects_windows_and_invalid_inputs(
        drive in prop::char::range('A', 'Z'),
        tail in "[a-zA-Z0-9_/-]{0,16}"
    ) {
        let win_drive = format!("{drive}:{tail}");
        let bad_backslash = format!("/bad\\{tail}");
        let bad_nul = format!("/bad\0{tail}");
        let bad_unc_win = format!("\\\\?\\{drive}:\\{tail}");
        let bad_unc_posix = format!("//?/{tail}");
        prop_assert!(VfsPath::new(&win_drive).is_err());
        prop_assert!(VfsPath::root().join(&win_drive).is_err());
        prop_assert!(VfsPath::new(&bad_backslash).is_err());
        prop_assert!(VfsPath::new(&bad_nul).is_err());
        prop_assert!(VfsPath::new(&bad_unc_win).is_err());
        prop_assert!(VfsPath::new(&bad_unc_posix).is_err());
        if !tail.is_empty() && !tail.starts_with('/') {
            prop_assert!(VfsPath::new(&tail).is_err());
        }
    }

    #[test]
    fn prop_host_rw_mount_and_memory_snapshot_match_reference(
        ops in prop::collection::vec(vfs_op_strategy(), 1..40)
    ) {
        let paths = ["/a", "/b", "/c", "/d1", "/d1/x", "/d1/y", "/d2", "/d2/z"];
        let dir = tempfile::tempdir().unwrap();
        let host_rw = HostMount::open_path(dir.path(), HostMountMode::ReadWrite).unwrap();
        let reference = MemoryMount::new();

        for m in [&host_rw as &dyn VfsMount, &reference] {
            m.mkdir(&VfsPath::new("/d1").unwrap(), 0o755).unwrap();
            write_vfs_bytes(m, "/a", b"seed-a").unwrap();
            write_vfs_bytes(m, "/d1/x", b"seed-x").unwrap();
        }

        for op in ops {
            match op {
                VfsOp::Write(i, data) => {
                    let p = paths[i];
                    let r_host = write_vfs_bytes(&host_rw, p, &data).is_ok();
                    let r_ref = write_vfs_bytes(&reference, p, &data).is_ok();
                    prop_assert_eq!(r_host, r_ref);
                }
                VfsOp::Unlink(i) => {
                    let vp = VfsPath::new(paths[i]).unwrap();
                    let r_host = host_rw.unlink(&vp).is_ok();
                    let r_ref = reference.unlink(&vp).is_ok();
                    prop_assert_eq!(r_host, r_ref);
                }
                VfsOp::Rename(i, j) => {
                    let vp1 = VfsPath::new(paths[i]).unwrap();
                    let vp2 = VfsPath::new(paths[j]).unwrap();
                    let r_host = host_rw.rename(&vp1, &vp2).is_ok();
                    let r_ref = reference.rename(&vp1, &vp2).is_ok();
                    prop_assert_eq!(r_host, r_ref);
                }
                VfsOp::Mkdir(i) => {
                    let vp = VfsPath::new(paths[i]).unwrap();
                    let r_host = host_rw.mkdir(&vp, 0o755).is_ok();
                    let r_ref = reference.mkdir(&vp, 0o755).is_ok();
                    prop_assert_eq!(r_host, r_ref);
                }
                VfsOp::Rmdir(i) => {
                    let vp = VfsPath::new(paths[i]).unwrap();
                    let r_host = host_rw.rmdir(&vp).is_ok();
                    let r_ref = reference.rmdir(&vp).is_ok();
                    prop_assert_eq!(r_host, r_ref);
                }
            }
        }

        // Compare file types and payloads (HostMount synthesizes host mode bits so compare FileType + payload).
        let mut host_map = BTreeMap::new();
        let mut ref_map = BTreeMap::new();
        collect_tree_state(&host_rw, &VfsPath::root(), &mut host_map);
        collect_tree_state(&reference, &VfsPath::root(), &mut ref_map);
        let host_norm: BTreeMap<_, _> = host_map
            .into_iter()
            .map(|(k, (ft, _m, p))| (k, (ft, p)))
            .collect();
        let ref_norm: BTreeMap<_, _> = ref_map
            .into_iter()
            .map(|(k, (ft, _m, p))| (k, (ft, p)))
            .collect();
        prop_assert_eq!(host_norm, ref_norm);

        let snap = reference.export_snapshot().unwrap();
        let restored = MemoryMount::new();
        restored.import_snapshot(&snap).unwrap();
        assert_trees_equal(&restored, &reference);
    }
}
