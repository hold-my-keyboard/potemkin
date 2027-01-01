#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use potemkin_net::DefaultDenyPolicy;
use potemkin_packs::PackLoader;
use potemkin_runtime::proc::resolve_guest_env;
use potemkin_runtime::shell::ShellEngine;
use potemkin_runtime::{
    CancellationToken, CommandRegistry, ExecLimits, FdTable, ProcessContext,
    RuntimeTelemetryProvider, WasmEngine,
};
use potemkin_vault::{EnvPolicy, SandboxVault};
use potemkin_vfs::{
    DirEntry, MemoryMount, Metadata, OpenFlags, ProcessContextInfo, SystemTelemetryProvider,
    VfsError, VfsFile, VfsMount, VfsPath, VirtualRoot,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct ExpectedSkipsFile {
    #[serde(default)]
    skip: Vec<ExpectedSkipEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct ExpectedSkipEntry {
    id: String,
    category: String,
    rationale: String,
    #[serde(default = "default_true")]
    execute: bool,
}

#[derive(Debug, Deserialize)]
struct CaseSuiteFile {
    suite: String,
    #[serde(default)]
    spec_refs: Vec<String>,
    #[serde(default = "default_core")]
    tier: String,
    #[serde(default)]
    case: Vec<ShellCase>,
}

#[derive(Debug, Clone, Deserialize)]
struct ShellCase {
    id: String,
    name: String,
    #[serde(default)]
    spec: String,
    script: String,
    #[serde(default)]
    stdin: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default = "default_uid")]
    uid: u32,
    #[serde(default = "default_cwd")]
    cwd: String,
    #[serde(default)]
    requires_packs: bool,
    #[serde(default)]
    setup_dirs: Vec<String>,
    #[serde(default)]
    setup_files: BTreeMap<String, String>,
    #[serde(default)]
    setup_modes: BTreeMap<String, u32>,
    #[serde(default)]
    setup_symlinks: BTreeMap<String, String>,
    #[serde(default)]
    expected_status: Option<i32>,
    #[serde(default)]
    expected_stdout: Option<String>,
    #[serde(default)]
    expected_stdout_contains: Option<Vec<String>>,
    #[serde(default)]
    expected_stdout_not_contains: Option<Vec<String>>,
    #[serde(default)]
    expected_stderr: Option<String>,
    #[serde(default)]
    expected_stderr_contains: Option<Vec<String>>,
    #[serde(default)]
    expected_stderr_empty: Option<bool>,
    #[serde(default)]
    expected_files: Option<BTreeMap<String, String>>,
}

fn default_true() -> bool {
    true
}

fn default_core() -> String {
    "core".to_owned()
}

fn default_uid() -> u32 {
    1000
}

fn default_cwd() -> String {
    "/workspace".to_owned()
}

#[derive(Debug, Serialize)]
struct ConformanceReport {
    suite: String,
    tier: String,
    packs_loaded: bool,
    total_cases: usize,
    passed: usize,
    expected_skips: usize,
    unexpected_failures: usize,
    unexpected_passes: usize,
    duration_ms: u128,
    categories: BTreeMap<String, CategorySummary>,
    results: Vec<CaseResult>,
}

#[derive(Debug, Default, Serialize)]
struct CategorySummary {
    total: usize,
    passed: usize,
    skipped: usize,
    failed: usize,
}

#[derive(Debug, Serialize)]
struct CaseResult {
    id: String,
    suite: String,
    name: String,
    spec: String,
    outcome: String, // "passed" | "expected_skip" | "unexpected_failure" | "unexpected_pass"
    #[serde(skip_serializing_if = "Option::is_none")]
    rationale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_detail: Option<String>,
    duration_ms: u128,
}

struct ReadOnlyMemoryMount(MemoryMount);

impl VfsMount for ReadOnlyMemoryMount {
    fn open(&self, rel: &VfsPath, flags: OpenFlags) -> Result<Box<dyn VfsFile>, VfsError> {
        if flags.write || flags.create || flags.create_new || flags.truncate || flags.append {
            return Err(VfsError::ReadOnly("read-only mount".to_owned()));
        }
        self.0.open(rel, flags)
    }

    fn stat(&self, rel: &VfsPath, follow_symlinks: bool) -> Result<Metadata, VfsError> {
        self.0.stat(rel, follow_symlinks)
    }

    fn read_dir(&self, rel: &VfsPath) -> Result<Vec<DirEntry>, VfsError> {
        self.0.read_dir(rel)
    }

    fn mkdir(&self, _rel: &VfsPath, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("read-only mount".to_owned()))
    }

    fn unlink(&self, _rel: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("read-only mount".to_owned()))
    }

    fn rmdir(&self, _rel: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("read-only mount".to_owned()))
    }

    fn rename(&self, _from: &VfsPath, _to: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("read-only mount".to_owned()))
    }

    fn link(&self, _existing: &VfsPath, _new_link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("read-only mount".to_owned()))
    }

    fn symlink(&self, _target: &str, _link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("read-only mount".to_owned()))
    }

    fn readlink(&self, rel: &VfsPath) -> Result<String, VfsError> {
        self.0.readlink(rel)
    }

    fn set_mode(&self, _rel: &VfsPath, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("read-only mount".to_owned()))
    }

    fn set_owner(&self, _rel: &VfsPath, _uid: u32, _gid: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("read-only mount".to_owned()))
    }

    fn set_times(&self, _rel: &VfsPath, _a: Option<i64>, _m: Option<i64>) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("read-only mount".to_owned()))
    }

    fn is_readonly(&self) -> bool {
        true
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("conformance")
        .join("shell")
}

fn pack_dist_dir() -> PathBuf {
    workspace_root().join("packs").join("cache").join("dist")
}

fn packs_available(dist_dir: &Path) -> bool {
    dist_dir.join("coreutils").join("manifest.json").exists()
        && dist_dir.join("text").join("manifest.json").exists()
}

fn load_expected_skips(path: &Path) -> HashMap<String, ExpectedSkipEntry> {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let parsed: ExpectedSkipsFile =
        toml::from_str(&raw).unwrap_or_else(|e| panic!("invalid {}: {e}", path.display()));
    let mut map = HashMap::new();
    for entry in parsed.skip {
        assert!(
            !entry.rationale.trim().is_empty(),
            "expected_skips entry '{}' must include a non-empty rationale",
            entry.id
        );
        assert!(
            !entry.category.trim().is_empty(),
            "expected_skips entry '{}' must include a non-empty category",
            entry.id
        );
        let prev = map.insert(entry.id.clone(), entry);
        assert!(prev.is_none(), "duplicate skip id in expected_skips.toml");
    }
    map
}

fn load_case_suites(cases_dir: &Path) -> Vec<CaseSuiteFile> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(cases_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", cases_dir.display()))
        .filter_map(|res| res.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("toml"))
        .collect();
    files.sort();
    assert!(
        !files.is_empty(),
        "no fixture suites found under {}",
        cases_dir.display()
    );

    let mut suites = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    for path in files {
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let suite: CaseSuiteFile = toml::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid fixture {}: {e}", path.display()));
        for c in &suite.case {
            assert!(
                seen_ids.insert(c.id.clone()),
                "duplicate conformance case id '{}' in {}",
                c.id,
                path.display()
            );
        }
        suites.push(suite);
    }
    suites
}

struct SharedPackContext {
    wasm_engine: WasmEngine,
    loader: PackLoader,
    dist_dir: PathBuf,
    _cache_dir: tempfile::TempDir,
}

impl SharedPackContext {
    fn try_new() -> Option<Self> {
        let dist_dir = pack_dist_dir();
        if !packs_available(&dist_dir) {
            return None;
        }
        let cache_dir = tempfile::tempdir().ok()?;
        let wasm_engine = WasmEngine::with_cache(Some(cache_dir.path()), 64).ok()?;
        let loader = PackLoader::with_cache_dir(cache_dir.path()).with_worker_threads(2);
        Some(Self {
            wasm_engine,
            loader,
            dist_dir,
            _cache_dir: cache_dir,
        })
    }

    fn mount_into(&self, vfs: &Arc<VirtualRoot>, registry: &Arc<CommandRegistry>) {
        for pack_name in ["coreutils", "text"] {
            let pdir = self.dist_dir.join(pack_name);
            let manifest_bytes = std::fs::read(pdir.join("manifest.json")).unwrap();
            let manifest = PackLoader::parse_manifest(&manifest_bytes).unwrap();
            self.loader
                .load_from_dir_with_report(&pdir, &manifest, &self.wasm_engine, vfs, registry)
                .unwrap();
        }
    }
}

async fn run_single_case(
    case: &ShellCase,
    packs: Option<&SharedPackContext>,
) -> Result<(), String> {
    let limits = ExecLimits::default();
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(
        VirtualRoot::faux_linux(
            "alice",
            Arc::clone(&telemetry) as Arc<dyn SystemTelemetryProvider>,
        )
        .map_err(|e| format!("faux_linux: {e}"))?,
    );

    let ws = Arc::new(MemoryMount::new());
    ws.set_owner(&VfsPath::root(), 1000, 1000)
        .map_err(|e| format!("set_owner ws: {e}"))?;
    vfs.mount(VfsPath::new("/workspace").unwrap(), ws)
        .map_err(|e| format!("mount /workspace: {e}"))?;

    let ro_mem = MemoryMount::with_quotas_and_type(1024 * 1024, 256, "romfs");
    {
        let mut f = ro_mem
            .open(
                &VfsPath::new("/locked.txt").unwrap(),
                OpenFlags {
                    write: true,
                    create: true,
                    mode: 0o644,
                    ..Default::default()
                },
            )
            .map_err(|e| format!("seed ro: {e}"))?;
        f.write(b"immutable\n")
            .map_err(|e| format!("write ro: {e}"))?;
    }
    vfs.mount(
        VfsPath::new("/mnt/ro").unwrap(),
        Arc::new(ReadOnlyMemoryMount(ro_mem)),
    )
    .map_err(|e| format!("mount /mnt/ro: {e}"))?;

    let registry = Arc::new(CommandRegistry::new());
    if case.requires_packs
        && let Some(pack_ctx) = packs
    {
        pack_ctx.mount_into(&vfs, &registry);
    }

    let setup_ctx = ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0o022,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    };
    for d in &case.setup_dirs {
        let vp = VfsPath::new(d).map_err(|e| format!("bad setup_dir {d}: {e}"))?;
        let mut cur = VfsPath::root();
        for seg in vp.as_str().split('/').filter(|s| !s.is_empty()) {
            cur = cur.join(seg).map_err(|e| format!("join {seg}: {e}"))?;
            if vfs.stat_with_ctx(&setup_ctx, &cur, true).is_err() {
                vfs.mkdir_with_ctx(&setup_ctx, &cur, 0o755)
                    .map_err(|e| format!("mkdir {cur}: {e}"))?;
                vfs.set_owner_with_ctx(&setup_ctx, &cur, 1000, 1000)
                    .map_err(|e| format!("chown {cur}: {e}"))?;
            }
        }
    }
    for (fpath, content) in &case.setup_files {
        let vp = VfsPath::new(fpath).map_err(|e| format!("bad setup_file {fpath}: {e}"))?;
        if let Some(parent) = vp.parent() {
            let mut cur = VfsPath::root();
            for seg in parent.as_str().split('/').filter(|s| !s.is_empty()) {
                cur = cur.join(seg).map_err(|e| format!("join {seg}: {e}"))?;
                if vfs.stat_with_ctx(&setup_ctx, &cur, true).is_err() {
                    vfs.mkdir_with_ctx(&setup_ctx, &cur, 0o755)
                        .map_err(|e| format!("mkdir {cur}: {e}"))?;
                    vfs.set_owner_with_ctx(&setup_ctx, &cur, 1000, 1000)
                        .map_err(|e| format!("chown {cur}: {e}"))?;
                }
            }
        }
        let mut f = vfs
            .open_with_ctx(
                &setup_ctx,
                &vp,
                OpenFlags {
                    write: true,
                    create: true,
                    truncate: true,
                    mode: 0o644,
                    ..Default::default()
                },
            )
            .map_err(|e| format!("open setup_file {fpath}: {e}"))?;
        f.write(content.as_bytes())
            .map_err(|e| format!("write setup_file {fpath}: {e}"))?;
        f.flush().map_err(|e| format!("flush {fpath}: {e}"))?;
        vfs.set_owner_with_ctx(&setup_ctx, &vp, 1000, 1000)
            .map_err(|e| format!("chown {fpath}: {e}"))?;
    }
    for (link_path, target) in &case.setup_symlinks {
        let vp =
            VfsPath::new(link_path).map_err(|e| format!("bad setup_symlink {link_path}: {e}"))?;
        vfs.symlink_with_ctx(&setup_ctx, target, &vp)
            .map_err(|e| format!("symlink {link_path} -> {target}: {e}"))?;
    }
    for (mpath, mode) in &case.setup_modes {
        let vp = VfsPath::new(mpath).map_err(|e| format!("bad setup_mode {mpath}: {e}"))?;
        let (m, rel) = vfs
            .resolve_mount(&vp)
            .map_err(|e| format!("resolve {mpath}: {e}"))?;
        m.set_mode(&rel, *mode)
            .map_err(|e| format!("chmod {mpath}: {e}"))?;
    }

    let vault = Arc::new(SandboxVault::new());
    let policy = EnvPolicy::new("alice");
    let env = resolve_guest_env("alice", Some(&policy), &vault, &case.env)
        .map_err(|e| format!("resolve_guest_env: {e}"))?;

    let cwd = VfsPath::new(&case.cwd).map_err(|e| format!("invalid cwd {}: {e}", case.cwd))?;
    let gid = if case.uid == 0 { 0 } else { 1000 };

    let ctx = ProcessContext {
        pid: 10,
        ppid: 1,
        uid: case.uid,
        gid,
        umask: 0o022,
        cwd,
        env,
        argv0: "/bin/bash".to_owned(),
        args: case.args.clone(),
        fd_table: FdTable::new(),
        vfs: Arc::clone(&vfs),
        net: Arc::new(DefaultDenyPolicy::new()),
        vault,
        events: None,
        limits,
        cancel: CancellationToken::new(),
    };

    let engine = ShellEngine::with_registry(registry).with_telemetry(telemetry);
    let stdin_bytes = case
        .stdin
        .as_ref()
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_default();
    let out = engine
        .eval_with_io(&ctx, &case.script, stdin_bytes, None)
        .await
        .map_err(|e| format!("runtime error: {e}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let code = out.status.code();

    let expected_code = case.expected_status.unwrap_or(0);
    if code != expected_code {
        return Err(format!(
            "exit status mismatch: expected {expected_code}, got {code}\nstdout: {stdout:?}\nstderr: {stderr:?}"
        ));
    }

    if let Some(exp_out) = &case.expected_stdout
        && &stdout != exp_out
    {
        return Err(format!(
            "stdout mismatch:\n  expected: {exp_out:?}\n  actual:   {stdout:?}\n  stderr:   {stderr:?}"
        ));
    }

    if let Some(subs) = &case.expected_stdout_contains {
        for sub in subs {
            if !stdout.contains(sub) {
                return Err(format!(
                    "stdout missing substring {sub:?}\n  actual stdout: {stdout:?}\n  stderr: {stderr:?}"
                ));
            }
        }
    }

    if let Some(subs) = &case.expected_stdout_not_contains {
        for sub in subs {
            if stdout.contains(sub) {
                return Err(format!(
                    "stdout unexpectedly contained {sub:?}\n  actual stdout: {stdout:?}"
                ));
            }
        }
    }

    if let Some(exp_err) = &case.expected_stderr
        && &stderr != exp_err
    {
        return Err(format!(
            "stderr mismatch:\n  expected: {exp_err:?}\n  actual:   {stderr:?}"
        ));
    }

    if let Some(subs) = &case.expected_stderr_contains {
        for sub in subs {
            if !stderr.contains(sub) {
                return Err(format!(
                    "stderr missing substring {sub:?}\n  actual stderr: {stderr:?}"
                ));
            }
        }
    }

    if case.expected_stderr_empty == Some(true) && !stderr.is_empty() {
        return Err(format!("expected empty stderr, got: {stderr:?}"));
    }

    if let Some(expected_files) = &case.expected_files {
        let root_info = ProcessContextInfo {
            pid: 1,
            uid: 0,
            gid: 0,
            umask: 0,
            cwd: VfsPath::root(),
            open_fds: Vec::new(),
        };
        for (path_str, expected_content) in expected_files {
            let vp = VfsPath::new(path_str).map_err(|e| format!("bad vfs path {path_str}: {e}"))?;
            let mut f = vfs
                .open_with_ctx(
                    &root_info,
                    &vp,
                    OpenFlags {
                        read: true,
                        ..Default::default()
                    },
                )
                .map_err(|e| format!("failed to open expected file {path_str}: {e}"))?;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = f
                    .read(&mut chunk)
                    .map_err(|e| format!("read {path_str}: {e}"))?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let actual_content = String::from_utf8_lossy(&buf).into_owned();
            if &actual_content != expected_content {
                return Err(format!(
                    "file {path_str} mismatch:\n  expected: {expected_content:?}\n  actual:   {actual_content:?}"
                ));
            }
        }
    }

    Ok(())
}

async fn execute_conformance_tier(include_heavy: bool) -> ConformanceReport {
    let started = Instant::now();
    let fdir = fixtures_dir();
    let skips = load_expected_skips(&fdir.join("expected_skips.toml"));
    let suites = load_case_suites(&fdir.join("cases"));

    // Verify all skip IDs reference known cases so expected_skips.toml never drifts silently.
    let all_case_ids: std::collections::HashSet<String> = suites
        .iter()
        .flat_map(|s| s.case.iter().map(|c| c.id.clone()))
        .collect();
    for skip_id in skips.keys() {
        assert!(
            all_case_ids.contains(skip_id),
            "expected_skips.toml references unknown case id '{skip_id}'"
        );
    }

    let packs = if include_heavy {
        SharedPackContext::try_new()
    } else {
        None
    };

    let mut report = ConformanceReport {
        suite: "potemkin-shell-conformance".to_owned(),
        tier: if include_heavy {
            "full".to_owned()
        } else {
            "core".to_owned()
        },
        packs_loaded: packs.is_some(),
        total_cases: 0,
        passed: 0,
        expected_skips: 0,
        unexpected_failures: 0,
        unexpected_passes: 0,
        duration_ms: 0,
        categories: BTreeMap::new(),
        results: Vec::new(),
    };

    for suite in &suites {
        if !include_heavy && suite.tier == "heavy" {
            continue;
        }
        let _ = &suite.spec_refs;

        for case in &suite.case {
            report.total_cases += 1;
            let cat = report.categories.entry(suite.suite.clone()).or_default();
            cat.total += 1;
            let case_start = Instant::now();

            if let Some(skip) = skips.get(&case.id) {
                if !skip.execute {
                    report.expected_skips += 1;
                    cat.skipped += 1;
                    report.results.push(CaseResult {
                        id: case.id.clone(),
                        suite: suite.suite.clone(),
                        name: case.name.clone(),
                        spec: case.spec.clone(),
                        outcome: "expected_skip".to_owned(),
                        rationale: Some(format!("[{}] {}", skip.category, skip.rationale)),
                        failure_detail: None,
                        duration_ms: case_start.elapsed().as_millis(),
                    });
                    continue;
                }
                match run_single_case(case, packs.as_ref()).await {
                    Ok(()) => {
                        report.unexpected_passes += 1;
                        cat.passed += 1;
                        report.results.push(CaseResult {
                            id: case.id.clone(),
                            suite: suite.suite.clone(),
                            name: case.name.clone(),
                            spec: case.spec.clone(),
                            outcome: "unexpected_pass".to_owned(),
                            rationale: Some(skip.rationale.clone()),
                            failure_detail: None,
                            duration_ms: case_start.elapsed().as_millis(),
                        });
                    }
                    Err(detail) => {
                        report.expected_skips += 1;
                        cat.skipped += 1;
                        report.results.push(CaseResult {
                            id: case.id.clone(),
                            suite: suite.suite.clone(),
                            name: case.name.clone(),
                            spec: case.spec.clone(),
                            outcome: "expected_skip".to_owned(),
                            rationale: Some(skip.rationale.clone()),
                            failure_detail: Some(detail),
                            duration_ms: case_start.elapsed().as_millis(),
                        });
                    }
                }
                continue;
            }

            if case.requires_packs && packs.is_none() {
                report.expected_skips += 1;
                cat.skipped += 1;
                report.results.push(CaseResult {
                    id: case.id.clone(),
                    suite: suite.suite.clone(),
                    name: case.name.clone(),
                    spec: case.spec.clone(),
                    outcome: "expected_skip".to_owned(),
                    rationale: Some(
                        "Wasm coreutils/text packs not built at packs/cache/dist/".to_owned(),
                    ),
                    failure_detail: None,
                    duration_ms: case_start.elapsed().as_millis(),
                });
                continue;
            }

            match run_single_case(case, packs.as_ref()).await {
                Ok(()) => {
                    report.passed += 1;
                    cat.passed += 1;
                    report.results.push(CaseResult {
                        id: case.id.clone(),
                        suite: suite.suite.clone(),
                        name: case.name.clone(),
                        spec: case.spec.clone(),
                        outcome: "passed".to_owned(),
                        rationale: None,
                        failure_detail: None,
                        duration_ms: case_start.elapsed().as_millis(),
                    });
                }
                Err(detail) => {
                    report.unexpected_failures += 1;
                    cat.failed += 1;
                    report.results.push(CaseResult {
                        id: case.id.clone(),
                        suite: suite.suite.clone(),
                        name: case.name.clone(),
                        spec: case.spec.clone(),
                        outcome: "unexpected_failure".to_owned(),
                        rationale: None,
                        failure_detail: Some(detail),
                        duration_ms: case_start.elapsed().as_millis(),
                    });
                }
            }
        }
    }

    report.duration_ms = started.elapsed().as_millis();
    report
}

fn write_report(report: &ConformanceReport) -> PathBuf {
    let target_path = match std::env::var("POTEMKIN_CONFORMANCE_REPORT") {
        Ok(val) if !val.trim().is_empty() => PathBuf::from(val),
        _ => workspace_root()
            .join("target")
            .join("conformance")
            .join("shell_report.json"),
    };
    if let Some(parent) = target_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let json = serde_json::to_string_pretty(report).unwrap();
    let tmp_path = target_path.with_extension(format!("json.tmp.{}", std::process::id()));
    std::fs::write(&tmp_path, json).unwrap();
    std::fs::rename(&tmp_path, &target_path).unwrap();
    target_path
}

fn assert_report_ok(report: &ConformanceReport, report_path: &Path) {
    eprintln!(
        "Shell conformance [{}]: total={} passed={} expected_skips={} unexpected_failures={} unexpected_passes={} packs_loaded={} ({} ms) -> {}",
        report.tier,
        report.total_cases,
        report.passed,
        report.expected_skips,
        report.unexpected_failures,
        report.unexpected_passes,
        report.packs_loaded,
        report.duration_ms,
        report_path.display()
    );

    if report.unexpected_failures > 0 {
        let mut msg = format!(
            "{} unexpected shell conformance failure(s):\n",
            report.unexpected_failures
        );
        for res in &report.results {
            if res.outcome == "unexpected_failure" {
                msg.push_str(&format!(
                    "\n--- {} ({}) ---\n{}\n",
                    res.id,
                    res.name,
                    res.failure_detail.as_deref().unwrap_or("<no detail>")
                ));
            }
        }
        panic!("{msg}");
    }
}

#[tokio::test]
async fn shell_conformance_core_suite() {
    let include_heavy = std::env::var("POTEMKIN_CONFORMANCE").as_deref() == Ok("1");
    let report = execute_conformance_tier(include_heavy).await;
    let report_path = write_report(&report);
    assert_report_ok(&report, &report_path);
}

#[tokio::test]
#[ignore = "full shell conformance suite including Wasm coreutils/text packs (run with --include-ignored or POTEMKIN_CONFORMANCE=1)"]
async fn shell_conformance_full_with_packs() {
    let report = execute_conformance_tier(true).await;
    let report_path = write_report(&report);
    assert_report_ok(&report, &report_path);
}
