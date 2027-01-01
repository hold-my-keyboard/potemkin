#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use potemkin_net::DefaultDenyPolicy;
use potemkin_packs::PackLoader;
use potemkin_runtime::proc::resolve_guest_env;
use potemkin_runtime::python_bridge::{
    mount_sitecustomize, python_default_env, with_active_registry,
};
use potemkin_runtime::{
    CancellationToken, CommandRegistry, ExecLimits, FdTable, ProcessContext,
    RuntimeTelemetryProvider, WasmEngine, WasmRunner,
};
use potemkin_vault::{EnvPolicy, SandboxVault};
use potemkin_vfs::{FileType, MemoryMount, ProcessContextInfo, VfsMount, VfsPath, VirtualRoot};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct ExpectedSkipsFile {
    meta: SuiteMeta,
    core_subset: CoreSubset,
    #[serde(default)]
    skip: Vec<ExpectedSkipEntry>,
    #[serde(default)]
    skip_subtest: Vec<ExpectedSkipSubtest>,
}

#[derive(Debug, Clone, Deserialize)]
struct ExpectedSkipSubtest {
    module: String,
    pattern: String,
    category: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct SuiteMeta {
    cpython_version: String,
    target: String,
    runner: String,
}

#[derive(Debug, Deserialize)]
struct CoreSubset {
    modules: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ExpectedSkipEntry {
    module: String,
    category: String,
    reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ModuleOutcome {
    Passed,
    SkippedCpython,
    SkippedExpected,
    Failed,
    TimedOut,
    RuntimeError,
}

#[derive(Debug, Clone, Serialize)]
struct ModuleReport {
    module: String,
    outcome: ModuleOutcome,
    exit_code: Option<i32>,
    duration_ms: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ignored_subtests: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skip_category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skip_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_excerpt: Option<String>,
}

#[derive(Debug, Serialize)]
struct ConformanceSummary {
    total_modules: usize,
    passed: usize,
    skipped_cpython: usize,
    skipped_expected: usize,
    unexpected_failures: usize,
}

#[derive(Debug, Serialize)]
struct ConformanceReport {
    suite: String,
    cpython_version: String,
    target: String,
    runner: String,
    duration_ms: u64,
    summary: ConformanceSummary,
    results: Vec<ModuleReport>,
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn pack_dist_dir() -> PathBuf {
    workspace_root().join("packs").join("cache").join("dist")
}

fn fixture_skips_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("conformance")
        .join("cpython")
        .join("cpython_expected_skips.toml")
}

fn report_output_dir() -> PathBuf {
    workspace_root().join("target").join("conformance")
}

fn cpython_test_packs_available(dist_dir: &Path) -> bool {
    dist_dir.join("python").join("manifest-test.json").exists()
        && dist_dir.join("python").join("python3.wasm").exists()
        && dist_dir.join("python").join("stdlib.tar").exists()
        && dist_dir.join("python").join("lib_test.tar").exists()
}

fn load_expected_skips() -> ExpectedSkipsFile {
    let raw = std::fs::read_to_string(fixture_skips_path()).unwrap();
    toml::from_str(&raw).unwrap()
}

fn shared_cwasm_cache(dist_dir: &Path) -> &'static Path {
    static CACHE: OnceLock<PathBuf> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let dir = option_env!("CARGO_TARGET_TMPDIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join("potemkin_cpython_conformance_cwasm_cache");
            std::fs::create_dir_all(&dir).unwrap();

            let engine = WasmEngine::with_cache(Some(&dir), 64).unwrap();
            let vfs = Arc::new(VirtualRoot::new());
            vfs.mount(VfsPath::root(), Arc::new(MemoryMount::new()))
                .unwrap();
            let reg = CommandRegistry::new();
            let loader = PackLoader::with_cache_dir(&dir);

            for pack_name in ["coreutils", "text"] {
                let pdir = dist_dir.join(pack_name);
                let mpath = pdir.join("manifest.json");
                if mpath.exists() {
                    let bytes = std::fs::read(&mpath).unwrap();
                    let manifest = PackLoader::parse_manifest(&bytes).unwrap();
                    loader
                        .load_from_dir(&pdir, &manifest, &engine, &vfs, &reg)
                        .unwrap();
                }
            }
            let py_dir = dist_dir.join("python");
            let py_manifest_bytes = std::fs::read(py_dir.join("manifest-test.json")).unwrap();
            let py_manifest = PackLoader::parse_manifest(&py_manifest_bytes).unwrap();
            loader
                .load_from_dir(&py_dir, &py_manifest, &engine, &vfs, &reg)
                .unwrap();

            dir
        })
        .as_path()
}

struct SandboxTemplate {
    vfs: Arc<VirtualRoot>,
    registry: Arc<CommandRegistry>,
    engine: WasmEngine,
    python_wasm: Arc<[u8]>,
    base_env: BTreeMap<String, String>,
    vault: Arc<SandboxVault>,
    limits: ExecLimits,
}

fn build_sandbox_template(dist_dir: &Path, limits: ExecLimits) -> SandboxTemplate {
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(VirtualRoot::faux_linux("alice", telemetry).unwrap());

    let cache_dir = shared_cwasm_cache(dist_dir);
    let engine = WasmEngine::with_cache(Some(cache_dir), 64).unwrap();
    let registry = Arc::new(CommandRegistry::new());
    let loader = PackLoader::with_cache_dir(cache_dir).with_worker_threads(limits.worker_threads);

    for pack_name in ["coreutils", "text"] {
        let pdir = dist_dir.join(pack_name);
        let mpath = pdir.join("manifest.json");
        if mpath.exists() {
            let bytes = std::fs::read(&mpath).unwrap();
            let manifest = PackLoader::parse_manifest(&bytes).unwrap();
            loader
                .load_from_dir(&pdir, &manifest, &engine, &vfs, &registry)
                .unwrap();
        }
    }

    let py_dir = dist_dir.join("python");
    let py_manifest_bytes = std::fs::read(py_dir.join("manifest-test.json")).unwrap();
    let py_manifest = PackLoader::parse_manifest(&py_manifest_bytes).unwrap();
    loader
        .load_from_dir(&py_dir, &py_manifest, &engine, &vfs, &registry)
        .unwrap();

    mount_sitecustomize(&vfs).unwrap();

    let python_wasm: Arc<[u8]> = Arc::from(std::fs::read(py_dir.join("python3.wasm")).unwrap());

    let vault = Arc::new(SandboxVault::new());
    let mut env_policy = EnvPolicy::new("alice");
    for (k, v) in python_default_env("alice") {
        env_policy = env_policy.env(k, v);
    }
    env_policy = env_policy.env("TMPDIR", "/tmp");
    let base_env = resolve_guest_env("alice", Some(&env_policy), &vault, &BTreeMap::new()).unwrap();

    SandboxTemplate {
        vfs,
        registry,
        engine,
        python_wasm,
        base_env,
        vault,
        limits,
    }
}

fn reset_writable_mounts(vfs: &VirtualRoot) {
    let tmp_fs = Arc::new(MemoryMount::with_quotas_and_type(
        128 * 1024 * 1024,
        32_768,
        "tmpfs",
    ));
    tmp_fs.set_mode(&VfsPath::root(), 0o1777).unwrap();
    vfs.mount(VfsPath::new("/tmp").unwrap(), tmp_fs).unwrap();

    let var_tmp_fs = Arc::new(MemoryMount::with_quotas_and_type(
        64 * 1024 * 1024,
        16_384,
        "tmpfs",
    ));
    var_tmp_fs.set_mode(&VfsPath::root(), 0o1777).unwrap();
    vfs.mount(VfsPath::new("/var/tmp").unwrap(), var_tmp_fs)
        .unwrap();

    let home_fs = Arc::new(MemoryMount::with_quotas_and_type(
        128 * 1024 * 1024,
        32_768,
        "potemkin-home",
    ));
    home_fs.set_mode(&VfsPath::root(), 0o755).unwrap();
    home_fs.set_owner(&VfsPath::root(), 1000, 1000).unwrap();
    for sub in [".local", ".local/bin", ".config", ".cache"] {
        let p = VfsPath::new(&format!("/{sub}")).unwrap();
        home_fs.mkdir(&p, 0o755).unwrap();
        home_fs.set_owner(&p, 1000, 1000).unwrap();
    }
    vfs.mount(VfsPath::new("/home/alice").unwrap(), home_fs)
        .unwrap();
}

async fn run_python_module(
    sb: &SandboxTemplate,
    module: &str,
    subtest_ignores: &[ExpectedSkipSubtest],
) -> ModuleReport {
    reset_writable_mounts(&sb.vfs);

    let mut env = sb.base_env.clone();
    env.insert("PWD".to_owned(), "/home/alice".to_owned());

    let mut args = vec!["-m".to_owned(), "test".to_owned(), "-v".to_owned()];
    let mut ignored_subtests = Vec::with_capacity(subtest_ignores.len());
    for ig in subtest_ignores {
        args.push("-i".to_owned());
        args.push(ig.pattern.clone());
        ignored_subtests.push(format!("{} ({}): {}", ig.pattern, ig.category, ig.reason));
    }
    args.push(module.to_owned());

    let ctx = ProcessContext {
        pid: 100,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd: VfsPath::new("/home/alice").unwrap(),
        env,
        argv0: "python3".to_owned(),
        args,
        fd_table: FdTable::new(),
        vfs: Arc::clone(&sb.vfs),
        net: Arc::new(DefaultDenyPolicy::new()),
        vault: Arc::clone(&sb.vault),
        events: None,
        limits: sb.limits.clone(),
        cancel: CancellationToken::new(),
    };

    let runner = WasmRunner::new(sb.engine.clone(), sb.limits.worker_threads)
        .with_registry(Arc::clone(&sb.registry));
    let start = Instant::now();
    let res = with_active_registry(
        Arc::clone(&sb.registry),
        runner.run_bytes(&sb.python_wasm, &ctx, Vec::new(), None),
    )
    .await;
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    match res {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let code = out.status.code();
            if out.status.is_success() {
                let is_cpython_skip = stdout.contains(&format!("{module} skipped"))
                    || (stdout.contains("Tests skipped:")
                        && !stdout.contains("Tests passed:")
                        && !stdout.contains("OK"));
                ModuleReport {
                    module: module.to_owned(),
                    outcome: if is_cpython_skip {
                        ModuleOutcome::SkippedCpython
                    } else {
                        ModuleOutcome::Passed
                    },
                    exit_code: Some(code),
                    duration_ms,
                    ignored_subtests,
                    skip_category: None,
                    skip_reason: None,
                    failure_excerpt: None,
                }
            } else if code == 4 && stdout.contains("skipped (resource denied)") {
                ModuleReport {
                    module: module.to_owned(),
                    outcome: ModuleOutcome::SkippedCpython,
                    exit_code: Some(code),
                    duration_ms,
                    ignored_subtests,
                    skip_category: Some("cpython_resource_denied".to_owned()),
                    skip_reason: Some(
                        "CPython regrtest skipped module because an optional test resource (network/audio/curses/largefile/cpu) is disabled."
                            .to_owned(),
                    ),
                    failure_excerpt: None,
                }
            } else {
                let combined = format!("--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}");
                let excerpt = tail_excerpt(&combined, 4000);
                ModuleReport {
                    module: module.to_owned(),
                    outcome: ModuleOutcome::Failed,
                    exit_code: Some(code),
                    duration_ms,
                    ignored_subtests,
                    skip_category: None,
                    skip_reason: None,
                    failure_excerpt: Some(excerpt),
                }
            }
        }
        Err(potemkin_runtime::RuntimeError::Timeout) => ModuleReport {
            module: module.to_owned(),
            outcome: ModuleOutcome::TimedOut,
            exit_code: None,
            duration_ms,
            ignored_subtests,
            skip_category: None,
            skip_reason: None,
            failure_excerpt: Some("RuntimeError::Timeout".to_owned()),
        },
        Err(e) => ModuleReport {
            module: module.to_owned(),
            outcome: ModuleOutcome::RuntimeError,
            exit_code: None,
            duration_ms,
            ignored_subtests,
            skip_category: None,
            skip_reason: None,
            failure_excerpt: Some(format!("{e}")),
        },
    }
}

fn tail_excerpt(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut start = text.len() - max_bytes;
    while !text.is_char_boundary(start) && start < text.len() {
        start += 1;
    }
    format!("...[truncated]...\n{}", &text[start..])
}

fn write_report_atomic(path: &Path, report: &ConformanceReport) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let json = serde_json::to_string_pretty(report).unwrap();
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    std::fs::write(&tmp, json).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

fn discover_lib_test_modules(vfs: &VirtualRoot) -> Vec<String> {
    let root_ctx = ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    };
    let entries = vfs
        .read_dir_with_ctx(
            &root_ctx,
            &VfsPath::new("/usr/lib/python3.14/test").unwrap(),
        )
        .unwrap();
    let mut mods = BTreeSet::new();
    for entry in entries {
        let name = entry.name.as_str();
        if let Some(stem) = name.strip_suffix(".py") {
            if stem.starts_with("test_") && entry.file_type == FileType::File {
                mods.insert(stem.to_owned());
            }
        } else if name.starts_with("test_") && entry.file_type == FileType::Dir {
            mods.insert(name.to_owned());
        }
    }
    mods.into_iter().collect()
}

fn default_limits(default_timeout_secs: u64) -> ExecLimits {
    let timeout_secs = std::env::var("POTEMKIN_CONFORMANCE_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default_timeout_secs)
        .max(1);
    ExecLimits {
        max_memory_bytes: Some(512 * 1024 * 1024),
        wall_timeout: Some(Duration::from_secs(timeout_secs)),
        max_output_bytes: Some(16 * 1024 * 1024),
        max_processes: Some(64),
        max_subshell_depth: Some(8),
        worker_threads: 4,
    }
}

fn group_subtest_skips(
    entries: &[ExpectedSkipSubtest],
) -> BTreeMap<String, Vec<ExpectedSkipSubtest>> {
    let mut map: BTreeMap<String, Vec<ExpectedSkipSubtest>> = BTreeMap::new();
    for entry in entries {
        map.entry(entry.module.clone())
            .or_default()
            .push(entry.clone());
    }
    map
}

#[tokio::test]
async fn cpython_core_conformance_subset() {
    let dist_dir = pack_dist_dir();
    if !cpython_test_packs_available(&dist_dir) {
        eprintln!(
            "SKIPPED CPython conformance core subset: manifest-test.json / python3.wasm not found at {}",
            dist_dir.display()
        );
        return;
    }

    let cfg = load_expected_skips();
    let skip_map: BTreeMap<String, ExpectedSkipEntry> = cfg
        .skip
        .iter()
        .cloned()
        .map(|s| (s.module.clone(), s))
        .collect();
    let subtest_map = group_subtest_skips(&cfg.skip_subtest);

    let sb = build_sandbox_template(&dist_dir, default_limits(60));
    let start_all = Instant::now();
    let mut results = Vec::with_capacity(cfg.core_subset.modules.len());

    for module in &cfg.core_subset.modules {
        if let Some(skip) = skip_map.get(module) {
            results.push(ModuleReport {
                module: module.clone(),
                outcome: ModuleOutcome::SkippedExpected,
                exit_code: None,
                duration_ms: 0,
                ignored_subtests: Vec::new(),
                skip_category: Some(skip.category.clone()),
                skip_reason: Some(skip.reason.clone()),
                failure_excerpt: None,
            });
            continue;
        }
        let ignores = subtest_map.get(module).map(Vec::as_slice).unwrap_or(&[]);
        let rep = run_python_module(&sb, module, ignores).await;
        eprintln!(
            "[cpython-core] {} -> {:?} ({} ms)",
            rep.module, rep.outcome, rep.duration_ms
        );
        results.push(rep);
    }

    let report = build_report(&cfg.meta, "core_subset", start_all.elapsed(), results);
    let out_dir = report_output_dir();
    write_report_atomic(&out_dir.join("cpython_core_report.json"), &report);
    if std::env::var("POTEMKIN_CONFORMANCE").as_deref() != Ok("1") {
        write_report_atomic(&out_dir.join("cpython_report.json"), &report);
    }

    let failures: Vec<&ModuleReport> = report
        .results
        .iter()
        .filter(|r| {
            matches!(
                r.outcome,
                ModuleOutcome::Failed | ModuleOutcome::TimedOut | ModuleOutcome::RuntimeError
            )
        })
        .collect();
    assert!(
        failures.is_empty(),
        "CPython core subset had {} unexpected failures:\n{}",
        failures.len(),
        failures
            .iter()
            .map(|f| format!(
                "=== {} ({:?}, exit={:?}) ===\n{}",
                f.module,
                f.outcome,
                f.exit_code,
                f.failure_excerpt.as_deref().unwrap_or("")
            ))
            .collect::<Vec<_>>()
            .join("\n\n")
    );
}

#[tokio::test]
#[ignore = "Full CPython Lib/test conformance suite; run with POTEMKIN_CONFORMANCE=1 and --include-ignored"]
async fn cpython_full_lib_test_conformance() {
    if std::env::var("POTEMKIN_CONFORMANCE").as_deref() != Ok("1") {
        eprintln!("SKIPPED full CPython conformance: set POTEMKIN_CONFORMANCE=1 to run");
        return;
    }

    let dist_dir = pack_dist_dir();
    if !cpython_test_packs_available(&dist_dir) {
        panic!(
            "CPython test pack missing at {}; build packs/python first",
            dist_dir.display()
        );
    }

    let cfg = load_expected_skips();
    let skip_map: BTreeMap<String, ExpectedSkipEntry> = cfg
        .skip
        .iter()
        .cloned()
        .map(|s| (s.module.clone(), s))
        .collect();
    let subtest_map = Arc::new(group_subtest_skips(&cfg.skip_subtest));

    let sb = build_sandbox_template(&dist_dir, default_limits(360));
    let mut all_modules = discover_lib_test_modules(&sb.vfs);
    if let Ok(filter_raw) = std::env::var("POTEMKIN_CONFORMANCE_FILTER") {
        let wanted: BTreeSet<String> = filter_raw
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        if !wanted.is_empty() {
            all_modules.retain(|m| wanted.contains(m));
        }
    }
    eprintln!(
        "[cpython-full] Discovered {} Lib/test modules ({} in expected_skips, {} modules with subtest ignores)",
        all_modules.len(),
        skip_map.len(),
        subtest_map.len()
    );

    let start_all = Instant::now();
    let total = all_modules.len();
    let mut skipped_results = Vec::new();
    let mut pending_items = Vec::new();

    for (idx, module) in all_modules.iter().enumerate() {
        if let Some(skip) = skip_map.get(module) {
            skipped_results.push((
                idx,
                ModuleReport {
                    module: module.clone(),
                    outcome: ModuleOutcome::SkippedExpected,
                    exit_code: None,
                    duration_ms: 0,
                    ignored_subtests: Vec::new(),
                    skip_category: Some(skip.category.clone()),
                    skip_reason: Some(skip.reason.clone()),
                    failure_excerpt: None,
                },
            ));
        } else {
            pending_items.push((idx, module.clone()));
        }
    }
    // Run longest modules (e.g. test_tarfile, test_pickle) first so parallel workers balance cleanly.
    pending_items.sort_by_key(|(idx, m)| {
        let prio = match m.as_str() {
            "test_tarfile" => 0,
            "test_pickle" => 1,
            "test_pathlib" => 2,
            "test___all__" => 3,
            _ => 4,
        };
        (prio, *idx)
    });
    let pending_queue: std::collections::VecDeque<(usize, String)> = pending_items.into();

    let worker_count = std::env::var("POTEMKIN_CONFORMANCE_WORKERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(6)
        .clamp(1, 16);
    let queue = Arc::new(tokio::sync::Mutex::new(pending_queue));
    let collected = Arc::new(tokio::sync::Mutex::new(skipped_results));
    let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let total_run = total - collected.lock().await.len();

    let mut handles = Vec::with_capacity(worker_count);
    for worker_id in 0..worker_count {
        let dist = dist_dir.clone();
        let queue = Arc::clone(&queue);
        let collected = Arc::clone(&collected);
        let completed = Arc::clone(&completed);
        let subtest_map = Arc::clone(&subtest_map);
        handles.push(tokio::spawn(async move {
            let worker_sb = build_sandbox_template(&dist, default_limits(360));
            loop {
                let next_item = {
                    let mut q = queue.lock().await;
                    q.pop_front()
                };
                let Some((idx, module)) = next_item else {
                    break;
                };
                let ignores = subtest_map.get(&module).map(Vec::as_slice).unwrap_or(&[]);
                let rep = run_python_module(&worker_sb, &module, ignores).await;
                let done_num = completed.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                eprintln!(
                    "[cpython-full w{worker_id} {done_num}/{total_run}] {} -> {:?} ({} ms)",
                    rep.module, rep.outcome, rep.duration_ms
                );
                collected.lock().await.push((idx, rep));
            }
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    let mut indexed = collected.lock().await.clone();
    indexed.sort_by_key(|(idx, _)| *idx);
    let results: Vec<ModuleReport> = indexed.into_iter().map(|(_, r)| r).collect();

    let report = build_report(&cfg.meta, "full_lib_test", start_all.elapsed(), results);
    write_report_atomic(&report_output_dir().join("cpython_report.json"), &report);

    eprintln!(
        "[cpython-full] SUMMARY: total={} passed={} skipped_cpython={} skipped_expected={} unexpected_failures={}",
        report.summary.total_modules,
        report.summary.passed,
        report.summary.skipped_cpython,
        report.summary.skipped_expected,
        report.summary.unexpected_failures
    );

    let failures: Vec<&ModuleReport> = report
        .results
        .iter()
        .filter(|r| {
            matches!(
                r.outcome,
                ModuleOutcome::Failed | ModuleOutcome::TimedOut | ModuleOutcome::RuntimeError
            )
        })
        .collect();
    assert!(
        failures.is_empty(),
        "CPython full Lib/test had {} unexpected failures:\n{}",
        failures.len(),
        failures
            .iter()
            .map(|f| format!(
                "=== {} ({:?}, exit={:?}) ===\n{}",
                f.module,
                f.outcome,
                f.exit_code,
                f.failure_excerpt.as_deref().unwrap_or("")
            ))
            .collect::<Vec<_>>()
            .join("\n\n")
    );
}

fn build_report(
    meta: &SuiteMeta,
    suite: &str,
    elapsed: Duration,
    results: Vec<ModuleReport>,
) -> ConformanceReport {
    let mut passed = 0usize;
    let mut skipped_cpython = 0usize;
    let mut skipped_expected = 0usize;
    let mut unexpected_failures = 0usize;

    for r in &results {
        match r.outcome {
            ModuleOutcome::Passed => passed += 1,
            ModuleOutcome::SkippedCpython => skipped_cpython += 1,
            ModuleOutcome::SkippedExpected => skipped_expected += 1,
            ModuleOutcome::Failed | ModuleOutcome::TimedOut | ModuleOutcome::RuntimeError => {
                unexpected_failures += 1;
            }
        }
    }

    ConformanceReport {
        suite: suite.to_owned(),
        cpython_version: meta.cpython_version.clone(),
        target: meta.target.clone(),
        runner: meta.runner.clone(),
        duration_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        summary: ConformanceSummary {
            total_modules: results.len(),
            passed,
            skipped_cpython,
            skipped_expected,
            unexpected_failures,
        },
        results,
    }
}
