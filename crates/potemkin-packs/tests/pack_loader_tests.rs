#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};

use potemkin_net::DefaultDenyPolicy;
use potemkin_packs::{PackBinary, PackError, PackLoader, PackManifest, PackOverlay, WasiTarget};
use potemkin_runtime::shell::ShellEngine;
use potemkin_runtime::{
    CancellationToken, CommandRegistry, ExecLimits, FdTable, ProcessContext,
    RuntimeTelemetryProvider, WasmEngine,
};
use potemkin_vault::SandboxVault;
use potemkin_vfs::{
    FileType, MemoryMount, OpenFlags, PosixErrno, ProcessContextInfo, VfsMount, VfsPath,
    VfsSnapshot, VirtualRoot,
};
use sha2::{Digest, Sha256};

struct CompiledPackFixtures {
    wasip1: Vec<u8>,
    wasip2: Vec<u8>,
}

fn compile_fixtures() -> &'static CompiledPackFixtures {
    static FIXTURES: OnceLock<CompiledPackFixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("multicall_guest.rs");
        let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("potemkin_packs_fixtures");
        std::fs::create_dir_all(&cache_dir).expect("create fixture cache dir");

        let p1_path = cache_dir.join("multicall_guest_p1.wasm");
        let p2_path = cache_dir.join("multicall_guest_p2.wasm");
        compile_if_needed(&src, &p1_path, "wasm32-wasip1");
        compile_if_needed(&src, &p2_path, "wasm32-wasip2");

        CompiledPackFixtures {
            wasip1: std::fs::read(&p1_path).expect("read p1 fixture"),
            wasip2: std::fs::read(&p2_path).expect("read p2 fixture"),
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
    std::fs::rename(&tmp, out).expect("rename compiled fixture");
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

enum TarEntrySpec<'a> {
    Dir(&'a str, u32),
    File(&'a str, &'a [u8], u32),
    Symlink(&'a str, &'a str),
}

fn build_ustar_tar(entries: &[TarEntrySpec<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let mut header = [0u8; 512];
        let (name, mode, size, typeflag, linkname, payload): (&str, u32, usize, u8, &str, &[u8]) =
            match entry {
                TarEntrySpec::Dir(p, m) => (p, *m, 0, b'5', "", &[]),
                TarEntrySpec::File(p, data, m) => (p, *m, data.len(), b'0', "", data),
                TarEntrySpec::Symlink(p, target) => (p, 0o777, 0, b'2', target, &[]),
            };
        let name_bytes = name.as_bytes();
        assert!(name_bytes.len() <= 100, "test tar name <= 100 bytes");
        header[..name_bytes.len()].copy_from_slice(name_bytes);

        write_octal(&mut header[100..108], u64::from(mode));
        write_octal(&mut header[108..116], 0);
        write_octal(&mut header[116..124], 0);
        write_octal(&mut header[124..136], size as u64);
        write_octal(&mut header[136..148], 1_700_000_000);
        header[148..156].fill(b' ');
        header[156] = typeflag;

        let link_bytes = linkname.as_bytes();
        assert!(link_bytes.len() <= 100);
        header[157..157 + link_bytes.len()].copy_from_slice(link_bytes);

        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");

        let csum: u64 = header.iter().map(|&b| u64::from(b)).sum();
        let csum_str = format!("{csum:06o}\0 ");
        header[148..156].copy_from_slice(csum_str.as_bytes());

        out.extend_from_slice(&header);
        if !payload.is_empty() {
            out.extend_from_slice(payload);
            let rem = payload.len() % 512;
            if rem != 0 {
                out.resize(out.len() + (512 - rem), 0);
            }
        }
    }
    // Two zero blocks mark end of archive.
    out.resize(out.len() + 1024, 0);
    out
}

fn write_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let formatted = format!("{val:0width$o}");
    let bytes = formatted.as_bytes();
    let start = bytes.len().saturating_sub(width);
    dst[..width].copy_from_slice(&bytes[start..]);
    dst[width] = 0;
}

fn setup_sandbox() -> (Arc<VirtualRoot>, CommandRegistry, ProcessContext) {
    let limits = ExecLimits::default();
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(VirtualRoot::faux_linux("tester", telemetry).expect("faux_linux"));
    let registry = CommandRegistry::new();
    let mut env = BTreeMap::new();
    env.insert("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned());
    env.insert("HOME".to_owned(), "/home/tester".to_owned());

    let ctx = ProcessContext {
        pid: 10,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd: VfsPath::new("/home/tester").unwrap(),
        env,
        argv0: "/bin/bash".to_owned(),
        args: Vec::new(),
        fd_table: FdTable::new(),
        vfs: Arc::clone(&vfs),
        net: Arc::new(DefaultDenyPolicy::new()),
        vault: Arc::new(SandboxVault::new()),
        events: None,
        limits: ExecLimits::default(),
        cancel: CancellationToken::new(),
    };
    (vfs, registry, ctx)
}

fn root_vfs_ctx() -> ProcessContextInfo {
    ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    }
}

fn write_test_pack(
    pack_dir: &Path,
    wasm_bytes: &[u8],
    target: WasiTarget,
    symlinks: Vec<&str>,
    tar_bytes: &[u8],
) -> PackManifest {
    let bin_dir = pack_dir.join("bin");
    let overlay_dir = pack_dir.join("overlays");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&overlay_dir).unwrap();

    std::fs::write(bin_dir.join("multicall.wasm"), wasm_bytes).unwrap();
    std::fs::write(overlay_dir.join("data.tar"), tar_bytes).unwrap();

    let manifest = PackManifest {
        id: "testpack".to_owned(),
        version: "0.1.0".to_owned(),
        license: "MIT".to_owned(),
        binaries: vec![PackBinary {
            id: "multicall".to_owned(),
            rel_path: "bin/multicall.wasm".to_owned(),
            sha256: sha256_hex(wasm_bytes),
            target,
            symlinks: symlinks.into_iter().map(str::to_owned).collect(),
        }],
        overlays: vec![PackOverlay {
            vfs_mount_point: VfsPath::new("/usr/share/testpack").unwrap(),
            archive_rel_path: "overlays/data.tar".to_owned(),
            sha256: sha256_hex(tar_bytes),
        }],
    };
    let json = serde_json::to_vec_pretty(&manifest).unwrap();
    PackLoader::parse_manifest(&json).unwrap()
}

#[tokio::test]
async fn wasip1_pack_loads_caches_cwasm_mounts_ro_overlay_and_dispatches_argv0() {
    let fixtures = compile_fixtures();
    let pack_dir = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();

    let tar_bytes = build_ustar_tar(&[
        TarEntrySpec::Dir("./", 0o755),
        TarEntrySpec::Dir("./sub", 0o755),
        TarEntrySpec::File("./hello.txt", b"hello from ro tar overlay\n", 0o444),
        TarEntrySpec::File("./sub/nested.txt", b"nested-data\n", 0o644),
        TarEntrySpec::Symlink("./hello_link.txt", "hello.txt"),
    ]);

    let manifest = write_test_pack(
        pack_dir.path(),
        &fixtures.wasip1,
        WasiTarget::Wasip1,
        vec!["greet", "readoverlay", "bin/altgreet"],
        &tar_bytes,
    );

    let engine = WasmEngine::with_cache(Some(cache_dir.path()), 8).unwrap();
    let (vfs, registry, ctx) = setup_sandbox();
    let loader = PackLoader::with_cache_dir(cache_dir.path());

    // First load: precompiles `.cwasm` cache (cache miss).
    let report1 = loader
        .load_from_dir_with_report(pack_dir.path(), &manifest, &engine, &vfs, &registry)
        .unwrap();
    assert_eq!(report1.cwasm_cache_misses, 1);
    assert_eq!(report1.cwasm_cache_hits, 0);
    assert_eq!(
        report1.mounted_overlays,
        vec![VfsPath::new("/usr/share/testpack").unwrap()]
    );

    let expected_cwasm = cache_dir.path().join(format!(
        "{}_{}.cwasm",
        engine.engine_fingerprint(),
        manifest.binaries[0].sha256
    ));
    assert!(
        expected_cwasm.exists(),
        "expected .cwasm at {expected_cwasm:?}"
    );
    let cwasm_mtime_1 = std::fs::metadata(&expected_cwasm)
        .unwrap()
        .modified()
        .unwrap();

    // Verify VFS stub & symlinks.
    let root = root_vfs_ctx();
    let stub_meta = vfs
        .stat_with_ctx(&root, &VfsPath::new("/usr/bin/multicall").unwrap(), false)
        .unwrap();
    assert_eq!(stub_meta.file_type, FileType::File);
    assert_eq!(stub_meta.mode & 0o777, 0o755);

    for link in ["/usr/bin/greet", "/usr/bin/readoverlay", "/bin/altgreet"] {
        let lp = VfsPath::new(link).unwrap();
        let meta = vfs.stat_with_ctx(&root, &lp, false).unwrap();
        assert_eq!(meta.file_type, FileType::Symlink);
        assert_eq!(
            vfs.readlink_with_ctx(&root, &lp).unwrap(),
            "/usr/bin/multicall"
        );
    }

    // Verify overlay is mounted read-only even for uid=0.
    let overlay_file = VfsPath::new("/usr/share/testpack/hello.txt").unwrap();
    let overlay_meta = vfs.stat_with_ctx(&root, &overlay_file, true).unwrap();
    assert!(overlay_meta.readonly);

    let err = vfs
        .open_with_ctx(
            &root,
            &VfsPath::new("/usr/share/testpack/new.txt").unwrap(),
            OpenFlags {
                write: true,
                create: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .err()
        .expect("writing to overlay must fail");
    assert_eq!(err.errno(), PosixErrno::Erofs);

    let link_meta = vfs
        .stat_with_ctx(
            &root,
            &VfsPath::new("/usr/share/testpack/hello_link.txt").unwrap(),
            true,
        )
        .unwrap();
    assert_eq!(link_meta.len, b"hello from ro tar overlay\n".len() as u64);

    // Execute via ShellEngine to verify multi-call argv[0] dispatch + overlay read/EROFS.
    let shell = ShellEngine::with_registry(Arc::new(registry));

    let out_greet = shell.eval(&ctx, "greet alpha beta").await.unwrap();
    assert_eq!(out_greet.status.code(), 0);
    assert_eq!(
        String::from_utf8_lossy(&out_greet.stdout).trim(),
        "APPLET:greet:greet:alpha beta"
    );

    let out_abs = shell.eval(&ctx, "/usr/bin/greet gamma").await.unwrap();
    assert_eq!(out_abs.status.code(), 0);
    assert_eq!(
        String::from_utf8_lossy(&out_abs.stdout).trim(),
        "APPLET:greet:greet:gamma"
    );

    let out_bin = shell.eval(&ctx, "altgreet delta").await.unwrap();
    assert_eq!(out_bin.status.code(), 0);
    assert_eq!(
        String::from_utf8_lossy(&out_bin.stdout).trim(),
        "APPLET:altgreet:altgreet:delta"
    );

    let out_primary = shell.eval(&ctx, "multicall direct").await.unwrap();
    assert_eq!(out_primary.status.code(), 0);
    assert_eq!(
        String::from_utf8_lossy(&out_primary.stdout).trim(),
        "PRIMARY:multicall:direct"
    );

    let out_overlay = shell
        .eval(
            &ctx,
            "readoverlay /usr/share/testpack/hello_link.txt /usr/share/testpack/tamper.txt",
        )
        .await
        .unwrap();
    assert_eq!(out_overlay.status.code(), 0);
    assert_eq!(
        String::from_utf8_lossy(&out_overlay.stdout).trim(),
        "OVERLAY:hello from ro tar overlay\nRO_WRITE_BLOCKED"
    );

    // Second load hits `.cwasm` cache without rewriting the file.
    let (vfs2, registry2, _ctx2) = setup_sandbox();
    let engine2 = WasmEngine::with_cache(Some(cache_dir.path()), 8).unwrap();
    let report2 = loader
        .load_from_dir_with_report(pack_dir.path(), &manifest, &engine2, &vfs2, &registry2)
        .unwrap();
    assert_eq!(report2.cwasm_cache_hits, 1);
    assert_eq!(report2.cwasm_cache_misses, 0);
    let cwasm_mtime_2 = std::fs::metadata(&expected_cwasm)
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(cwasm_mtime_1, cwasm_mtime_2);
}

#[tokio::test]
async fn wasip2_component_pack_and_json_overlay_work_end_to_end() {
    let fixtures = compile_fixtures();
    let pack_dir = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();

    // Build a JSON VfsSnapshot overlay to test JSON overlay support too.
    let mem = MemoryMount::new();
    {
        let mut f = mem
            .open(
                &VfsPath::new("/config.txt").unwrap(),
                OpenFlags {
                    write: true,
                    create: true,
                    mode: 0o444,
                    ..Default::default()
                },
            )
            .unwrap();
        std::io::Write::write_all(&mut WriteAdapter(&mut *f), b"json-overlay-ok\n").unwrap();
    }
    let snapshot: VfsSnapshot = mem.export_snapshot().unwrap();
    let snapshot_bytes = serde_json::to_vec(&snapshot).unwrap();

    let bin_dir = pack_dir.path().join("bin");
    let overlay_dir = pack_dir.path().join("overlays");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&overlay_dir).unwrap();
    std::fs::write(bin_dir.join("comp.wasm"), &fixtures.wasip2).unwrap();
    std::fs::write(overlay_dir.join("cfg.json"), &snapshot_bytes).unwrap();

    let manifest = PackManifest {
        id: "p2pack".to_owned(),
        version: "0.1.0".to_owned(),
        license: "Apache-2.0".to_owned(),
        binaries: vec![PackBinary {
            id: "multicall".to_owned(),
            rel_path: "bin/comp.wasm".to_owned(),
            sha256: sha256_hex(&fixtures.wasip2),
            target: WasiTarget::Wasip2,
            symlinks: vec!["greet".to_owned(), "readoverlay".to_owned()],
        }],
        overlays: vec![PackOverlay {
            vfs_mount_point: VfsPath::new("/opt/p2cfg").unwrap(),
            archive_rel_path: "overlays/cfg.json".to_owned(),
            sha256: sha256_hex(&snapshot_bytes),
        }],
    };

    let engine = WasmEngine::with_cache(Some(cache_dir.path()), 8).unwrap();
    let (vfs, registry, ctx) = setup_sandbox();
    let loader = PackLoader::with_cache_dir(cache_dir.path());
    loader
        .load_from_dir(pack_dir.path(), &manifest, &engine, &vfs, &registry)
        .unwrap();

    let shell = ShellEngine::with_registry(Arc::new(registry));
    let out = shell
        .eval(&ctx, "greet p2 && readoverlay /opt/p2cfg/config.txt")
        .await
        .unwrap();
    assert_eq!(out.status.code(), 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "APPLET:greet:greet:p2\nOVERLAY:json-overlay-ok"
    );
}

struct WriteAdapter<'a>(&'a mut dyn potemkin_vfs::VfsFile);

impl std::io::Write for WriteAdapter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf).map_err(std::io::Error::other)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush().map_err(std::io::Error::other)
    }
}

#[tokio::test]
async fn lazy_instantiation_compiles_once_across_many_symlinks() {
    let fixtures = compile_fixtures();
    let pack_dir = tempfile::tempdir().unwrap();
    let tar_bytes = build_ustar_tar(&[TarEntrySpec::File("./a.txt", b"ok\n", 0o444)]);

    let mut symlinks = vec!["greet", "readoverlay"];
    let extra: Vec<String> = (0..25).map(|i| format!("applet_{i}")).collect();
    for s in &extra {
        symlinks.push(s.as_str());
    }

    let manifest = write_test_pack(
        pack_dir.path(),
        &fixtures.wasip1,
        WasiTarget::Wasip1,
        symlinks,
        &tar_bytes,
    );

    // No cache_dir => zero compilation at load time!
    let engine = WasmEngine::new().unwrap();
    let (vfs, registry, ctx) = setup_sandbox();
    let loader = PackLoader::new();
    loader
        .load_from_dir(pack_dir.path(), &manifest, &engine, &vfs, &registry)
        .unwrap();

    assert_eq!(
        engine.cached_modules_len(),
        0,
        "load_from_dir without cache_dir must not eagerly compile Wasm"
    );
    assert!(registry.get_provider("applet_24").is_some());

    let shell = ShellEngine::with_registry(Arc::new(registry));
    let out1 = shell.eval(&ctx, "greet first").await.unwrap();
    assert_eq!(out1.status.code(), 0);
    assert_eq!(engine.cached_modules_len(), 1);

    let out2 = shell
        .eval(&ctx, "readoverlay /usr/share/testpack/a.txt")
        .await
        .unwrap();
    assert_eq!(out2.status.code(), 0);
    assert_eq!(
        engine.cached_modules_len(),
        1,
        "all applets share one compiled module in WasmEngine LRU"
    );
}

#[test]
fn tampered_sha256_fails_with_checksum_mismatch_and_leaves_sandbox_clean() {
    let fixtures = compile_fixtures();
    let pack_dir = tempfile::tempdir().unwrap();
    let tar_bytes = build_ustar_tar(&[TarEntrySpec::File("./f.txt", b"hi", 0o444)]);
    let mut manifest = write_test_pack(
        pack_dir.path(),
        &fixtures.wasip1,
        WasiTarget::Wasip1,
        vec!["greet"],
        &tar_bytes,
    );

    // Tamper binary bytes on disk after manifest generation.
    let mut tampered = fixtures.wasip1.clone();
    tampered[0] ^= 0xff;
    std::fs::write(pack_dir.path().join("bin/multicall.wasm"), &tampered).unwrap();

    let engine = WasmEngine::new().unwrap();
    let (vfs, registry, _ctx) = setup_sandbox();
    let loader = PackLoader::new();
    let err = loader
        .load_from_dir(pack_dir.path(), &manifest, &engine, &vfs, &registry)
        .unwrap_err();
    assert!(matches!(err, PackError::ChecksumMismatch { .. }));
    assert!(registry.get_provider("greet").is_none());

    // Restore valid binary, tamper overlay SHA-256 instead.
    std::fs::write(pack_dir.path().join("bin/multicall.wasm"), &fixtures.wasip1).unwrap();
    manifest.overlays[0].sha256 = "0".repeat(64);
    let err2 = loader
        .load_from_dir(pack_dir.path(), &manifest, &engine, &vfs, &registry)
        .unwrap_err();
    assert!(matches!(err2, PackError::ChecksumMismatch { .. }));
    assert!(
        registry.get_provider("multicall").is_none(),
        "failed overlay checksum must abort before registering binaries"
    );
}

#[test]
fn rejects_path_traversal_in_manifest_and_tar_entries() {
    let fixtures = compile_fixtures();
    let pack_dir = tempfile::tempdir().unwrap();
    let tar_bytes = build_ustar_tar(&[TarEntrySpec::File("./f.txt", b"ok", 0o444)]);
    let base = write_test_pack(
        pack_dir.path(),
        &fixtures.wasip1,
        WasiTarget::Wasip1,
        vec!["greet"],
        &tar_bytes,
    );

    let engine = WasmEngine::new().unwrap();
    let (vfs, registry, _ctx) = setup_sandbox();
    let loader = PackLoader::new();

    for bad_rel in [
        "../escape.wasm",
        "bin/../../escape.wasm",
        "/etc/passwd",
        "bin\\escape.wasm",
        "C:escape.wasm",
        "",
    ] {
        let mut m = base.clone();
        m.binaries[0].rel_path = bad_rel.to_owned();
        let err = loader
            .load_from_dir(pack_dir.path(), &m, &engine, &vfs, &registry)
            .unwrap_err();
        assert!(
            matches!(err, PackError::InvalidPath(_)),
            "expected InvalidPath for rel_path={bad_rel:?}, got {err:?}"
        );

        let mut m2 = base.clone();
        m2.overlays[0].archive_rel_path = bad_rel.to_owned();
        let err2 = loader
            .load_from_dir(pack_dir.path(), &m2, &engine, &vfs, &registry)
            .unwrap_err();
        assert!(
            matches!(err2, PackError::InvalidPath(_)),
            "expected InvalidPath for archive_rel_path={bad_rel:?}, got {err2:?}"
        );

        let mut m3 = base.clone();
        m3.binaries[0].symlinks = vec![bad_rel.to_owned()];
        let err3 = loader
            .load_from_dir(pack_dir.path(), &m3, &engine, &vfs, &registry)
            .unwrap_err();
        assert!(
            matches!(err3, PackError::InvalidPath(_)),
            "expected InvalidPath for symlink={bad_rel:?}, got {err3:?}"
        );
    }

    // Also reject `..` inside a tar archive entry.
    let bad_tar = build_ustar_tar(&[TarEntrySpec::File("../evil.txt", b"pwn", 0o644)]);
    let mut m_tar = base.clone();
    std::fs::write(pack_dir.path().join("overlays/data.tar"), &bad_tar).unwrap();
    m_tar.overlays[0].sha256 = sha256_hex(&bad_tar);
    let err_tar = loader
        .load_from_dir(pack_dir.path(), &m_tar, &engine, &vfs, &registry)
        .unwrap_err();
    assert!(matches!(err_tar, PackError::InvalidPath(_)));

    // Reject host symlink escaping pack_dir.
    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        let outside_wasm = outside.path().join("outside.wasm");
        std::fs::write(&outside_wasm, &fixtures.wasip1).unwrap();
        let escape_link = pack_dir.path().join("bin/escape_link.wasm");
        std::os::unix::fs::symlink(&outside_wasm, &escape_link).unwrap();

        let mut m_sym = base;
        m_sym.binaries[0].rel_path = "bin/escape_link.wasm".to_owned();
        let err_sym = loader
            .load_from_dir(pack_dir.path(), &m_sym, &engine, &vfs, &registry)
            .unwrap_err();
        assert!(matches!(err_sym, PackError::InvalidPath(_)));
    }
}

#[test]
fn rejects_corrupt_tar_and_wasi_target_mismatch() {
    let fixtures = compile_fixtures();
    let pack_dir = tempfile::tempdir().unwrap();
    let mut tar_bytes = build_ustar_tar(&[TarEntrySpec::File("./f.txt", b"ok", 0o444)]);
    // Corrupt tar checksum byte.
    tar_bytes[0] ^= 0x01;

    let manifest = write_test_pack(
        pack_dir.path(),
        &fixtures.wasip1,
        WasiTarget::Wasip1,
        vec!["greet"],
        &tar_bytes,
    );
    let engine = WasmEngine::new().unwrap();
    let (vfs, registry, _ctx) = setup_sandbox();
    let loader = PackLoader::new();
    let err = loader
        .load_from_dir(pack_dir.path(), &manifest, &engine, &vfs, &registry)
        .unwrap_err();
    assert!(matches!(err, PackError::InvalidArchive(_)));

    // Valid tar, mismatched WasiTarget (Wasip1 binary declared as Wasip2).
    let valid_tar = build_ustar_tar(&[TarEntrySpec::File("./f.txt", b"ok", 0o444)]);
    let mismatch_manifest = write_test_pack(
        pack_dir.path(),
        &fixtures.wasip1,
        WasiTarget::Wasip2,
        vec!["greet"],
        &valid_tar,
    );
    let err2 = loader
        .load_from_dir(
            pack_dir.path(),
            &mismatch_manifest,
            &engine,
            &vfs,
            &registry,
        )
        .unwrap_err();
    assert!(matches!(err2, PackError::Runtime(_)));
}

#[tokio::test]
async fn corrupt_cwasm_cache_is_detected_replaced_and_still_executes() {
    let fixtures = compile_fixtures();
    let pack_dir = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    let tar_bytes = build_ustar_tar(&[TarEntrySpec::File("./f.txt", b"ok", 0o444)]);
    let manifest = write_test_pack(
        pack_dir.path(),
        &fixtures.wasip1,
        WasiTarget::Wasip1,
        vec!["greet"],
        &tar_bytes,
    );

    let engine = WasmEngine::with_cache(Some(cache_dir.path()), 8).unwrap();
    let cwasm_path = cache_dir.path().join(format!(
        "{}_{}.cwasm",
        engine.engine_fingerprint(),
        manifest.binaries[0].sha256
    ));
    std::fs::write(&cwasm_path, b"corrupt-garbage-not-cwasm").unwrap();

    let (vfs, registry, ctx) = setup_sandbox();
    let loader = PackLoader::with_cache_dir(cache_dir.path());
    let report = loader
        .load_from_dir_with_report(pack_dir.path(), &manifest, &engine, &vfs, &registry)
        .unwrap();
    assert_eq!(
        report.cwasm_cache_hits, 0,
        "corrupt .cwasm must not count as a cache hit"
    );
    assert_eq!(report.cwasm_cache_misses, 1);

    // Subsequent load sees valid repaired .cwasm and hits cache.
    let (vfs2, registry2, _ctx2) = setup_sandbox();
    let report2 = loader
        .load_from_dir_with_report(pack_dir.path(), &manifest, &engine, &vfs2, &registry2)
        .unwrap();
    assert_eq!(report2.cwasm_cache_hits, 1);
    assert_eq!(report2.cwasm_cache_misses, 0);

    let shell = ShellEngine::with_registry(Arc::new(registry));
    let out = shell.eval(&ctx, "greet recovered").await.unwrap();
    assert_eq!(out.status.code(), 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "APPLET:greet:greet:recovered"
    );
}
