#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use potemkin_net::DefaultDenyPolicy;
use potemkin_packs::{PackLoader, PackManifest};
use potemkin_runtime::proc::resolve_guest_env;
use potemkin_runtime::shell::ShellEngine;
use potemkin_runtime::{
    CancellationToken, CommandRegistry, ExecLimits, FdTable, ProcessContext,
    RuntimeTelemetryProvider, WasmEngine,
};
use potemkin_vault::{EnvPolicy, SandboxVault};
use potemkin_vfs::{
    FileType, HostMount, HostMountMode, MemoryMount, OpenFlags, PosixErrno, ProcessContextInfo,
    SystemTelemetryProvider, VfsMount, VfsPath, VirtualRoot,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct ExpectedSkipsFile {
    version: String,
    suite: String,
    #[serde(default)]
    skip: Vec<SkipSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct SkipSpec {
    id: String,
    category: String,
    rationale: String,
}

#[derive(Debug, Deserialize)]
struct CaseSuiteFile {
    #[serde(default)]
    case: Vec<CaseSpec>,
}

#[derive(Debug, Clone, Deserialize)]
struct SetupDir {
    path: String,
    mode: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct SetupFile {
    path: String,
    content: String,
    mode: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct SetupSymlink {
    target: String,
    link: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ExpectedFile {
    path: String,
    exists: Option<bool>,
    content: Option<String>,
    is_symlink: Option<bool>,
    symlink_target: Option<String>,
    min_nlink: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct CaseSpec {
    id: String,
    util: String,
    description: String,
    #[serde(default = "default_mount_mode")]
    mount: String,
    #[serde(default)]
    setup_dirs: Vec<SetupDir>,
    #[serde(default)]
    setup_files: Vec<SetupFile>,
    #[serde(default)]
    setup_symlinks: Vec<SetupSymlink>,
    script: String,
    expected_exit: Option<i32>,
    expected_stdout: Option<String>,
    #[serde(default)]
    expected_stdout_lines: Option<Vec<String>>,
    #[serde(default)]
    expected_stdout_contains: Vec<String>,
    #[serde(default)]
    expected_stderr_contains: Vec<String>,
    #[serde(default)]
    expected_files: Vec<ExpectedFile>,
}

fn default_mount_mode() -> String {
    "memory".to_owned()
}

#[derive(Debug, Serialize)]
struct CaseResult {
    id: String,
    util: String,
    description: String,
    status: String,
    exit_code: Option<i32>,
    duration_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    rationale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct ConformanceReport {
    suite: String,
    skips_version: String,
    packs_loaded: Vec<String>,
    total_cases: usize,
    passed: usize,
    skipped: usize,
    failed: usize,
    unexpected_failures: usize,
    results: Vec<CaseResult>,
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn pack_dist_dir() -> PathBuf {
    workspace_root().join("packs").join("cache").join("dist")
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("conformance")
        .join("coreutils")
}

fn cwasm_cache_dir() -> PathBuf {
    workspace_root()
        .join("target")
        .join("conformance")
        .join("cwasm_cache")
}

fn report_output_path() -> PathBuf {
    workspace_root()
        .join("target")
        .join("conformance")
        .join("coreutils_report.json")
}

fn packs_available(dist_dir: &Path) -> bool {
    ["coreutils", "text", "archive"]
        .iter()
        .all(|p| dist_dir.join(p).join("manifest.json").exists())
}

struct SharedWasmInfra {
    engine: WasmEngine,
    loader: PackLoader,
    manifests: Vec<(String, PathBuf, PackManifest)>,
}

static SHARED_INFRA: OnceLock<SharedWasmInfra> = OnceLock::new();

fn shared_infra(dist_dir: &Path) -> &'static SharedWasmInfra {
    SHARED_INFRA.get_or_init(|| {
        let cache_dir = cwasm_cache_dir();
        std::fs::create_dir_all(&cache_dir).unwrap();
        let engine = WasmEngine::with_cache(Some(&cache_dir), 64).unwrap();
        let loader = PackLoader::with_cache_dir(&cache_dir).with_worker_threads(8);
        let mut manifests = Vec::new();
        for pack_name in ["coreutils", "text", "archive"] {
            let pdir = dist_dir.join(pack_name);
            let manifest_bytes = std::fs::read(pdir.join("manifest.json")).unwrap();
            let manifest = PackLoader::parse_manifest(&manifest_bytes).unwrap();
            manifests.push((pack_name.to_owned(), pdir, manifest));
        }
        SharedWasmInfra {
            engine,
            loader,
            manifests,
        }
    })
}

struct CaseSandbox {
    shell: ShellEngine,
    ctx: ProcessContext,
    vfs: Arc<VirtualRoot>,
    _ro_dir: Option<tempfile::TempDir>,
}

fn setup_case_sandbox(infra: &SharedWasmInfra, mount_mode: &str) -> CaseSandbox {
    let limits = ExecLimits::default();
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
    vfs.mount(VfsPath::new("/workspace").unwrap(), ws_mount)
        .unwrap();

    let ro_dir = if mount_mode == "ro" {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("seeded.txt"), b"immutable-ro-data").unwrap();
        let host_ro = Arc::new(HostMount::open_path(tmp.path(), HostMountMode::ReadOnly).unwrap());
        vfs.mount(VfsPath::new("/ro").unwrap(), host_ro).unwrap();
        Some(tmp)
    } else {
        None
    };

    let registry = Arc::new(CommandRegistry::new());
    for (pack_name, pdir, manifest) in &infra.manifests {
        let report = infra
            .loader
            .load_from_dir_with_report(pdir, manifest, &infra.engine, &vfs, &registry)
            .unwrap();
        assert_eq!(&report.pack_id, pack_name);
    }

    let vault = Arc::new(SandboxVault::new());
    let policy = EnvPolicy::new("alice");
    let env = resolve_guest_env("alice", Some(&policy), &vault, &BTreeMap::new()).unwrap();

    let shell = ShellEngine::with_registry(registry).with_telemetry(telemetry);
    let ctx = ProcessContext {
        pid: 100,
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
        events: None,
        limits,
        cancel: CancellationToken::new(),
    };

    CaseSandbox {
        shell,
        ctx,
        vfs,
        _ro_dir: ro_dir,
    }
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

fn ensure_dir(vfs: &VirtualRoot, ctx: &ProcessContextInfo, dir: &VfsPath, mode: u32) {
    if dir.as_str() == "/" {
        return;
    }
    let mut cur = VfsPath::root();
    for seg in dir.as_str().split('/').filter(|s| !s.is_empty()) {
        cur = cur.join(seg).unwrap();
        if vfs.stat_with_ctx(ctx, &cur, true).is_err() {
            vfs.mkdir_with_ctx(ctx, &cur, mode).unwrap();
            vfs.set_owner_with_ctx(ctx, &cur, 1000, 1000).unwrap();
        }
    }
}

fn seed_case_fixtures(vfs: &VirtualRoot, case: &CaseSpec) {
    let root_ctx = root_vfs_ctx();
    for d in &case.setup_dirs {
        let vp = VfsPath::new(&d.path).unwrap();
        ensure_dir(vfs, &root_ctx, &vp, d.mode.unwrap_or(0o755));
        if let Some(m) = d.mode {
            vfs.set_mode_with_ctx(&root_ctx, &vp, m).unwrap();
        }
    }
    for f in &case.setup_files {
        let vp = VfsPath::new(&f.path).unwrap();
        if let Some(parent) = vp.parent() {
            ensure_dir(vfs, &root_ctx, &parent, 0o755);
        }
        let mode = f.mode.unwrap_or(0o644);
        let mut handle = vfs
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
        handle.write(f.content.as_bytes()).unwrap();
        handle.flush().unwrap();
        vfs.set_mode_with_ctx(&root_ctx, &vp, mode).unwrap();
        vfs.set_owner_with_ctx(&root_ctx, &vp, 1000, 1000).unwrap();
    }
    for s in &case.setup_symlinks {
        let vp = VfsPath::new(&s.link).unwrap();
        if let Some(parent) = vp.parent() {
            ensure_dir(vfs, &root_ctx, &parent, 0o755);
        }
        vfs.symlink_with_ctx(&root_ctx, &s.target, &vp).unwrap();
        let _ = vfs.set_owner_with_ctx(&root_ctx, &vp, 1000, 1000);
    }
}

fn read_vfs_file_str(vfs: &VirtualRoot, path: &VfsPath) -> Result<String, String> {
    let ctx = root_vfs_ctx();
    let mut f = vfs
        .open_with_ctx(
            &ctx,
            path,
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .map_err(|e| format!("open {path}: {e}"))?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {path}: {e}"))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(out).map_err(|e| format!("utf8 {path}: {e}"))
}

fn verify_case_outcome(
    case: &CaseSpec,
    vfs: &VirtualRoot,
    exit_code: i32,
    stdout: &str,
    stderr: &str,
) -> Result<(), String> {
    if let Some(expected_code) = case.expected_exit
        && exit_code != expected_code
    {
        return Err(format!(
            "exit code mismatch: expected {expected_code}, got {exit_code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        ));
    }

    if let Some(exact) = &case.expected_stdout
        && stdout != exact
    {
        return Err(format!(
            "stdout exact mismatch:\nexpected:\n{exact:?}\ngot:\n{stdout:?}\nstderr:\n{stderr}"
        ));
    }

    if let Some(expected_lines) = &case.expected_stdout_lines {
        let actual_lines: Vec<String> = stdout.lines().map(ToOwned::to_owned).collect();
        if &actual_lines != expected_lines {
            return Err(format!(
                "stdout lines mismatch:\nexpected: {expected_lines:?}\ngot:      {actual_lines:?}\nstderr:\n{stderr}"
            ));
        }
    }

    for needle in &case.expected_stdout_contains {
        if !stdout.contains(needle) {
            return Err(format!(
                "stdout missing substring {needle:?}\nactual stdout:\n{stdout}\nstderr:\n{stderr}"
            ));
        }
    }

    for needle in &case.expected_stderr_contains {
        if !stderr.contains(needle) {
            return Err(format!(
                "stderr missing substring {needle:?}\nactual stderr:\n{stderr}"
            ));
        }
    }

    let root_ctx = root_vfs_ctx();
    for ef in &case.expected_files {
        let vp = VfsPath::new(&ef.path).map_err(|e| format!("invalid path {}: {e}", ef.path))?;
        let lstat = vfs.stat_with_ctx(&root_ctx, &vp, false);
        if let Some(should_exist) = ef.exists {
            if should_exist && lstat.is_err() {
                return Err(format!("expected {} to exist, but stat failed", ef.path));
            }
            if !should_exist && lstat.is_ok() {
                return Err(format!("expected {} NOT to exist, but it exists", ef.path));
            }
        }
        if let Some(is_sym) = ef.is_symlink {
            let meta = lstat
                .as_ref()
                .map_err(|e| format!("stat {}: {e}", ef.path))?;
            let actual_sym = meta.file_type == FileType::Symlink;
            if actual_sym != is_sym {
                return Err(format!(
                    "{} symlink check mismatch: expected {is_sym}, got {:?}",
                    ef.path, meta.file_type
                ));
            }
        }
        if let Some(expected_target) = &ef.symlink_target {
            let target = vfs
                .readlink_with_ctx(&root_ctx, &vp)
                .map_err(|e| format!("readlink {}: {e}", ef.path))?;
            if &target != expected_target {
                return Err(format!(
                    "{} symlink target mismatch: expected {expected_target:?}, got {target:?}",
                    ef.path
                ));
            }
        }
        if let Some(min_nlink) = ef.min_nlink {
            let meta = lstat
                .as_ref()
                .map_err(|e| format!("stat {}: {e}", ef.path))?;
            if meta.nlink < min_nlink {
                return Err(format!(
                    "{} nlink mismatch: expected >= {min_nlink}, got {}",
                    ef.path, meta.nlink
                ));
            }
        }
        if let Some(expected_content) = &ef.content {
            let actual = read_vfs_file_str(vfs, &vp)?;
            if &actual != expected_content {
                return Err(format!(
                    "{} content mismatch:\nexpected: {expected_content:?}\ngot:      {actual:?}",
                    ef.path
                ));
            }
        }
    }

    Ok(())
}

fn load_skips(path: &Path) -> ExpectedSkipsFile {
    let raw = std::fs::read_to_string(path).unwrap();
    toml::from_str(&raw).unwrap()
}

fn load_cases(cases_dir: &Path) -> Vec<CaseSpec> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(cases_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    files.sort();

    let mut all = Vec::new();
    let mut seen_ids = BTreeSet::new();
    for file in files {
        let raw = std::fs::read_to_string(&file).unwrap();
        let parsed: CaseSuiteFile = toml::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", file.display()));
        for case in parsed.case {
            assert!(
                seen_ids.insert(case.id.clone()),
                "duplicate conformance case id: {}",
                case.id
            );
            all.push(case);
        }
    }
    all
}

#[tokio::test]
async fn coreutils_conformance_suite() {
    let dist_dir = pack_dist_dir();
    if !packs_available(&dist_dir) {
        eprintln!(
            "SKIPPED coreutils conformance: packs not built at {}",
            dist_dir.display()
        );
        return;
    }

    let fdir = fixtures_dir();
    let skips_file = load_skips(&fdir.join("expected_skips.toml"));
    assert_eq!(skips_file.suite, "coreutils");

    let skip_map: BTreeMap<String, SkipSpec> = skips_file
        .skip
        .iter()
        .map(|s| (s.id.clone(), s.clone()))
        .collect();

    let cases = load_cases(&fdir.join("cases"));
    assert!(
        !cases.is_empty(),
        "no conformance cases loaded from {}",
        fdir.display()
    );

    let infra = shared_infra(&dist_dir);

    let mut results = Vec::new();
    let mut passed = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    let mut unexpected_failures = 0usize;

    // Record versioned WASI/kernel-impossible skips in the report.
    for s in &skips_file.skip {
        if !cases.iter().any(|c| c.id == s.id) {
            skipped += 1;
            results.push(CaseResult {
                id: s.id.clone(),
                util: s.category.clone(),
                description: format!("Known WASI/kernel skip: {}", s.id),
                status: "skip".to_owned(),
                exit_code: None,
                duration_ms: 0,
                rationale: Some(s.rationale.clone()),
                error: None,
            });
        }
    }

    for case in &cases {
        if let Some(skip) = skip_map.get(&case.id) {
            skipped += 1;
            results.push(CaseResult {
                id: case.id.clone(),
                util: case.util.clone(),
                description: case.description.clone(),
                status: "skip".to_owned(),
                exit_code: None,
                duration_ms: 0,
                rationale: Some(skip.rationale.clone()),
                error: None,
            });
            continue;
        }

        let start = Instant::now();
        let sb = setup_case_sandbox(infra, &case.mount);
        seed_case_fixtures(&sb.vfs, case);

        let eval_res = sb.shell.eval(&sb.ctx, &case.script).await;
        let duration_ms = start.elapsed().as_millis();

        match eval_res {
            Ok(out) => {
                let code = out.status.code();
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                match verify_case_outcome(case, &sb.vfs, code, &stdout, &stderr) {
                    Ok(()) => {
                        passed += 1;
                        results.push(CaseResult {
                            id: case.id.clone(),
                            util: case.util.clone(),
                            description: case.description.clone(),
                            status: "pass".to_owned(),
                            exit_code: Some(code),
                            duration_ms,
                            rationale: None,
                            error: None,
                        });
                    }
                    Err(err_msg) => {
                        failed += 1;
                        unexpected_failures += 1;
                        results.push(CaseResult {
                            id: case.id.clone(),
                            util: case.util.clone(),
                            description: case.description.clone(),
                            status: "fail".to_owned(),
                            exit_code: Some(code),
                            duration_ms,
                            rationale: None,
                            error: Some(err_msg),
                        });
                    }
                }
            }
            Err(e) => {
                failed += 1;
                unexpected_failures += 1;
                results.push(CaseResult {
                    id: case.id.clone(),
                    util: case.util.clone(),
                    description: case.description.clone(),
                    status: "fail".to_owned(),
                    exit_code: None,
                    duration_ms,
                    rationale: None,
                    error: Some(format!("shell eval error: {e}")),
                });
            }
        }
    }

    let report = ConformanceReport {
        suite: "coreutils".to_owned(),
        skips_version: skips_file.version,
        packs_loaded: infra
            .manifests
            .iter()
            .map(|(id, _, m)| format!("{id}@{}", m.version))
            .collect(),
        total_cases: results.len(),
        passed,
        skipped,
        failed,
        unexpected_failures,
        results,
    };

    let report_path = report_output_path();
    if let Some(parent) = report_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let json = serde_json::to_string_pretty(&report).unwrap();
    std::fs::write(&report_path, &json).unwrap();

    eprintln!(
        "Coreutils conformance: total={}, passed={}, skipped={}, failed={}, report={}",
        report.total_cases,
        report.passed,
        report.skipped,
        report.failed,
        report_path.display()
    );

    if unexpected_failures > 0 {
        let failure_details: Vec<String> = report
            .results
            .iter()
            .filter(|r| r.status == "fail")
            .map(|r| {
                format!(
                    "[{}] {}: {}",
                    r.util,
                    r.id,
                    r.error.as_deref().unwrap_or("")
                )
            })
            .collect();
        panic!(
            "{unexpected_failures} unexpected coreutils conformance failures:\n{}",
            failure_details.join("\n---\n")
        );
    }
}

#[test]
fn vfs_erofs_exdev_eloop_and_nlink_invariants() {
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&ExecLimits::default()));
    let vfs = VirtualRoot::faux_linux(
        "alice",
        Arc::clone(&telemetry) as Arc<dyn SystemTelemetryProvider>,
    )
    .unwrap();

    let ro_dir = tempfile::tempdir().unwrap();
    std::fs::write(ro_dir.path().join("locked.txt"), b"ro").unwrap();
    let ro_mount = Arc::new(HostMount::open_path(ro_dir.path(), HostMountMode::ReadOnly).unwrap());
    vfs.mount(VfsPath::new("/ro").unwrap(), ro_mount).unwrap();

    let ws = Arc::new(MemoryMount::new());
    vfs.mount(VfsPath::new("/workspace").unwrap(), ws).unwrap();

    let root_ctx = root_vfs_ctx();
    let ro_file = VfsPath::new("/ro/locked.txt").unwrap();

    // Even virtual uid=0 MUST fail with EROFS on ReadOnly mounts for chmod/chown/utimes/unlink/open(write).
    assert_eq!(
        vfs.set_mode_with_ctx(&root_ctx, &ro_file, 0o777)
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        vfs.set_owner_with_ctx(&root_ctx, &ro_file, 1000, 1000)
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        vfs.set_times_with_ctx(&root_ctx, &ro_file, Some(100), Some(100))
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        vfs.unlink_with_ctx(&root_ctx, &ro_file)
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );

    // Cross-mount rename/link MUST return EXDEV.
    let ws_file = VfsPath::new("/workspace/a.txt").unwrap();
    let mut f = vfs
        .open_with_ctx(
            &root_ctx,
            &ws_file,
            OpenFlags {
                write: true,
                create: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
    f.write(b"abc").unwrap();
    f.flush().unwrap();

    let tmp_file = VfsPath::new("/tmp/b.txt").unwrap();
    assert_eq!(
        vfs.rename_with_ctx(&root_ctx, &ws_file, &tmp_file)
            .unwrap_err()
            .errno(),
        PosixErrno::Exdev
    );
    assert_eq!(
        vfs.link_with_ctx(&root_ctx, &ws_file, &tmp_file)
            .unwrap_err()
            .errno(),
        PosixErrno::Exdev
    );

    // Hardlink nlink accounting and unlink preservation.
    let ws_link = VfsPath::new("/workspace/a_hard.txt").unwrap();
    vfs.link_with_ctx(&root_ctx, &ws_file, &ws_link).unwrap();
    assert_eq!(
        vfs.stat_with_ctx(&root_ctx, &ws_file, false).unwrap().nlink,
        2
    );
    vfs.unlink_with_ctx(&root_ctx, &ws_file).unwrap();
    assert_eq!(
        vfs.stat_with_ctx(&root_ctx, &ws_link, false).unwrap().nlink,
        1
    );
}

#[test]
fn vfs_dangling_symlink_create_and_cross_mount_invariants() {
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&ExecLimits::default()));
    let vfs = VirtualRoot::faux_linux(
        "alice",
        Arc::clone(&telemetry) as Arc<dyn SystemTelemetryProvider>,
    )
    .unwrap();

    let ws = Arc::new(MemoryMount::new());
    vfs.mount(VfsPath::new("/workspace").unwrap(), ws).unwrap();

    let host_dir = tempfile::tempdir().unwrap();
    let host_rw =
        Arc::new(HostMount::open_path(host_dir.path(), HostMountMode::ReadWrite).unwrap());
    vfs.mount(VfsPath::new("/host").unwrap(), host_rw).unwrap();

    let root_ctx = root_vfs_ctx();

    // 1. Dangling symlink on MemoryMount: O_CREAT creates target, preserves symlink.
    vfs.mkdir_with_ctx(&root_ctx, &VfsPath::new("/workspace/sub").unwrap(), 0o755)
        .unwrap();
    let mem_link = VfsPath::new("/workspace/dangling").unwrap();
    vfs.symlink_with_ctx(&root_ctx, "sub/target.txt", &mem_link)
        .unwrap();
    assert_eq!(
        vfs.open_with_ctx(
            &root_ctx,
            &mem_link,
            OpenFlags {
                write: true,
                create: true,
                create_new: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .err()
        .unwrap()
        .errno(),
        PosixErrno::Eexist
    );
    let mut f = vfs
        .open_with_ctx(
            &root_ctx,
            &mem_link,
            OpenFlags {
                write: true,
                create: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
    f.write(b"via-mem-dangling").unwrap();
    f.flush().unwrap();
    assert_eq!(
        vfs.stat_with_ctx(&root_ctx, &mem_link, false)
            .unwrap()
            .file_type,
        FileType::Symlink
    );
    assert_eq!(
        read_vfs_file_str(&vfs, &VfsPath::new("/workspace/sub/target.txt").unwrap()).unwrap(),
        "via-mem-dangling"
    );

    // 2. Dangling symlink on HostMount: O_CREAT creates target, preserves symlink.
    let host_link = VfsPath::new("/host/dangling").unwrap();
    vfs.symlink_with_ctx(&root_ctx, "real_host.txt", &host_link)
        .unwrap();
    let mut hf = vfs
        .open_with_ctx(
            &root_ctx,
            &host_link,
            OpenFlags {
                write: true,
                create: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
    hf.write(b"via-host-dangling").unwrap();
    hf.flush().unwrap();
    assert_eq!(
        vfs.stat_with_ctx(&root_ctx, &host_link, false)
            .unwrap()
            .file_type,
        FileType::Symlink
    );
    assert_eq!(
        read_vfs_file_str(&vfs, &VfsPath::new("/host/real_host.txt").unwrap()).unwrap(),
        "via-host-dangling"
    );

    // 3. Cross-mount dangling symlink (/workspace/to_tmp -> /tmp/created_via_link.txt):
    let cross_link = VfsPath::new("/workspace/to_tmp").unwrap();
    vfs.symlink_with_ctx(&root_ctx, "/tmp/created_via_link.txt", &cross_link)
        .unwrap();
    let mut cf = vfs
        .open_with_ctx(
            &root_ctx,
            &cross_link,
            OpenFlags {
                write: true,
                create: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
    cf.write(b"cross-mount-ok").unwrap();
    cf.flush().unwrap();
    assert_eq!(
        vfs.stat_with_ctx(&root_ctx, &cross_link, false)
            .unwrap()
            .file_type,
        FileType::Symlink
    );
    assert_eq!(
        read_vfs_file_str(&vfs, &cross_link).unwrap(),
        "cross-mount-ok"
    );
    assert_eq!(
        read_vfs_file_str(&vfs, &VfsPath::new("/tmp/created_via_link.txt").unwrap()).unwrap(),
        "cross-mount-ok"
    );

    // 4. Symlink loop returns ELOOP.
    let loop_a = VfsPath::new("/workspace/loop_a").unwrap();
    let loop_b = VfsPath::new("/workspace/loop_b").unwrap();
    vfs.symlink_with_ctx(&root_ctx, "/workspace/loop_b", &loop_a)
        .unwrap();
    vfs.symlink_with_ctx(&root_ctx, "/workspace/loop_a", &loop_b)
        .unwrap();
    assert_eq!(
        vfs.stat_with_ctx(&root_ctx, &loop_a, true)
            .unwrap_err()
            .errno(),
        PosixErrno::Eloop
    );
}
