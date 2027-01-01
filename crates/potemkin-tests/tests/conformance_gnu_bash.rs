#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Real upstream GNU Bash 5.2.37 test runner (`tests/*.tests` vs `tests/*.right`).
//!
//! Fetches corpus via `./scripts/fetch-conformance.sh` into `packs/cache/conformance/gnu-bash/tests/`.
//! Writes `packs/cache/conformance/gnu_bash_report.json`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use potemkin_net::DefaultDenyPolicy;
use potemkin_packs::PackLoader;
use potemkin_runtime::proc::resolve_guest_env;
use potemkin_runtime::shell::ShellEngine;
use potemkin_runtime::{
    CancellationToken, CommandRegistry, ExecLimits, FdTable, ProcessContext,
    RuntimeTelemetryProvider, WasmEngine,
};
use potemkin_vault::{EnvPolicy, SandboxVault};
use potemkin_vfs::{HostMount, HostMountMode, MemoryMount, VfsMount, VfsPath, VirtualRoot};
use serde::Serialize;

const GNU_BASH_SUITES: &[&str] = &[
    "alias",
    "appendop",
    "arith-for",
    "array",
    "assoc",
    "braces",
    "case",
    "cond",
    "dollar",
    "dstack",
    "exp",
    "func",
    "glob",
    "heredoc",
    "herestr",
    "ifs",
    "invert",
    "more-exp",
    "new-exp",
    "nquote",
    "posix2",
    "posixexp",
    "posixpipe",
    "quote",
    "redir",
    "set-e",
    "strip",
    "test",
    "tilde",
    "type",
    "varenv",
];

#[derive(Debug, Serialize)]
struct BashSuiteResult {
    suite: String,
    matched: bool,
    exit_code: Option<i32>,
    duration_ms: u128,
    expected_lines: usize,
    actual_lines: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_diff: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct BashReport {
    total_suites: usize,
    matched: usize,
    mismatched: usize,
    duration_ms: u128,
    results: Vec<BashSuiteResult>,
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn gnu_bash_tests_dir() -> PathBuf {
    workspace_root()
        .join("packs")
        .join("cache")
        .join("conformance")
        .join("gnu-bash")
        .join("tests")
}

fn pack_dist_dir() -> PathBuf {
    workspace_root().join("packs").join("cache").join("dist")
}

type SharedRegistryBase = Arc<(WasmEngine, Arc<CommandRegistry>)>;

fn shared_registry_base() -> Option<SharedRegistryBase> {
    static CACHE: OnceLock<Option<SharedRegistryBase>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let dist = pack_dist_dir();
            if !dist.join("coreutils").join("manifest.json").exists() {
                return None;
            }
            let engine = WasmEngine::with_cache(None, 64).ok()?;
            let loader = PackLoader::new().with_worker_threads(2);
            let dummy_vfs = VirtualRoot::faux_linux(
                "user",
                Arc::new(RuntimeTelemetryProvider::new(&ExecLimits::default())),
            )
            .ok()?;
            let reg = Arc::new(CommandRegistry::new());
            for pack_id in ["bash", "coreutils", "text"] {
                let pdir = dist.join(pack_id);
                if pdir.join("manifest.json").exists() {
                    let bytes = std::fs::read(pdir.join("manifest.json")).ok()?;
                    let manifest = PackLoader::parse_manifest(&bytes).ok()?;
                    let _ = loader.load_from_dir(&pdir, &manifest, &engine, &dummy_vfs, &reg);
                }
            }
            potemkin_runtime::register_chmod_command(&reg);
            Some(Arc::new((engine, reg)))
        })
        .clone()
}

fn first_line_diff(expected: &str, actual: &str) -> Option<String> {
    let e_lines: Vec<&str> = expected.lines().collect();
    let a_lines: Vec<&str> = actual.lines().collect();
    let max = e_lines.len().max(a_lines.len());
    for i in 0..max {
        let e = e_lines.get(i).copied();
        let a = a_lines.get(i).copied();
        if e != a {
            return Some(format!("line {}: exp={e:?} got={a:?}", i + 1));
        }
    }
    None
}

#[tokio::test]
async fn gnu_bash_upstream_conformance_suite() {
    let tests_dir = gnu_bash_tests_dir();
    if !tests_dir.exists() {
        eprintln!(
            "SKIPPED: GNU Bash tests not cached at {}. Run ./scripts/fetch-conformance.sh",
            tests_dir.display()
        );
        return;
    }

    let base = shared_registry_base();
    let started = Instant::now();
    let mut results = Vec::new();
    let mut matched_count = 0usize;

    let full = std::env::var("POTEMKIN_FULL_CONFORMANCE").as_deref() == Ok("1");
    let default_subset: &[&str] = &["invert", "strip", "case", "tilde"];
    let suites_to_run: &[&str] = if full {
        GNU_BASH_SUITES
    } else {
        default_subset
    };

    for &suite in suites_to_run {
        let script_path = tests_dir.join(format!("{suite}.tests"));
        let right_path = tests_dir.join(format!("{suite}.right"));
        let (Ok(script), Ok(right)) = (
            std::fs::read_to_string(&script_path),
            std::fs::read_to_string(&right_path),
        ) else {
            continue;
        };

        let t0 = Instant::now();
        let limits = ExecLimits {
            wall_timeout: Some(Duration::from_secs(10)),
            max_output_bytes: Some(1024 * 1024),
            max_processes: Some(64),
            max_subshell_depth: Some(16),
            ..ExecLimits::unbounded()
        };
        let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
        let vfs = Arc::new(VirtualRoot::faux_linux("user", telemetry.clone()).unwrap());
        let tmp_mem = Arc::new(MemoryMount::unbounded_with_type("tmpfs"));
        let _ = tmp_mem.set_mode(&VfsPath::root(), 0o1777);
        let _ = vfs.mount(VfsPath::new("/tmp").unwrap(), tmp_mem);
        let tests_mount = HostMount::open_path(&tests_dir, HostMountMode::ReadOnly).unwrap();
        let _ = vfs.mount(VfsPath::new("/tests").unwrap(), Arc::new(tests_mount));

        let reg = match &base {
            Some(b) => {
                let bin_fs = Arc::new(MemoryMount::new());
                for name in b.1.list_providers() {
                    if let Ok(p) = VfsPath::new(&format!("/{name}")) {
                        let _ = bin_fs.open(
                            &p,
                            potemkin_vfs::OpenFlags {
                                write: true,
                                create: true,
                                mode: 0o755,
                                ..Default::default()
                            },
                        );
                    }
                }
                let _ = vfs.mount(VfsPath::new("/usr/bin").unwrap(), bin_fs);
                let root_ctx = potemkin_vfs::ProcessContextInfo {
                    pid: 1,
                    uid: 0,
                    gid: 0,
                    umask: 0,
                    cwd: VfsPath::root(),
                    open_fds: Vec::new(),
                };
                for sh in ["/bin/bash", "/bin/sh"] {
                    let _ = vfs.symlink_with_ctx(
                        &root_ctx,
                        "/usr/bin/bash",
                        &VfsPath::new(sh).unwrap(),
                    );
                }
                Arc::clone(&b.1)
            }
            None => Arc::new(CommandRegistry::new()),
        };
        let vault = Arc::new(SandboxVault::new());
        let env_policy = EnvPolicy::new("user");
        let mut env = resolve_guest_env("user", Some(&env_policy), &vault, &BTreeMap::new())
            .unwrap_or_default();
        env.insert("THIS_SH".to_owned(), "/bin/bash".to_owned());
        env.insert("LC_ALL".to_owned(), "C".to_owned());
        env.insert("PWD".to_owned(), "/tests".to_owned());

        let mut ctx = ProcessContext {
            pid: 1,
            ppid: 0,
            uid: 1000,
            gid: 1000,
            umask: 0o022,
            cwd: VfsPath::new("/tests").unwrap(),
            env,
            argv0: "/bin/bash".to_owned(),
            args: Vec::new(),
            fd_table: FdTable::new(),
            vfs,
            net: Arc::new(DefaultDenyPolicy::new()),
            vault,
            events: None,
            limits,
            cancel: CancellationToken::new(),
        };

        let force_host = std::env::var("POTEMKIN_SHELL_ENGINE").as_deref() == Ok("host");
        let eval_res = if !force_host && let Some(bash_provider) = reg.resolve_provider("bash") {
            let started_suite = Instant::now();
            let (out_tx, out_rx) = potemkin_runtime::bounded_pipe(64);
            let (err_tx, err_rx) = potemkin_runtime::bounded_pipe(64);
            ctx.fd_table.set(0, potemkin_runtime::VirtualFd::DevNull);
            ctx.fd_table
                .set(1, potemkin_runtime::VirtualFd::PipeWriter(out_tx));
            ctx.fd_table
                .set(2, potemkin_runtime::VirtualFd::PipeWriter(err_tx));
            ctx.args = vec!["-c".to_owned(), script.clone()];
            let out_task = tokio::spawn(async move {
                let mut buf = Vec::new();
                while let Some(c) = out_rx.read().await {
                    buf.extend_from_slice(&c);
                }
                buf
            });
            let err_task = tokio::spawn(async move {
                let mut buf = Vec::new();
                while let Some(c) = err_rx.read().await {
                    buf.extend_from_slice(&c);
                }
                buf
            });
            let timeout_dur = ctx.limits.wall_timeout;
            let cancel = ctx.cancel.clone();
            let res = tokio::select! {
                _ = cancel.cancelled() => Err(potemkin_runtime::RuntimeError::Cancelled),
                _ = async {
                    match timeout_dur {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    cancel.cancel();
                    Err(potemkin_runtime::RuntimeError::Timeout)
                }
                r = potemkin_runtime::python_bridge::with_active_registry(
                    reg,
                    bash_provider.execute(ctx),
                ) => r,
            };
            let stdout = if res.is_ok() {
                out_task.await.unwrap_or_default()
            } else {
                out_task.abort();
                Vec::new()
            };
            let stderr = if res.is_ok() {
                err_task.await.unwrap_or_default()
            } else {
                err_task.abort();
                Vec::new()
            };
            res.map(|status| potemkin_runtime::ExecOutput {
                status,
                stdout,
                stderr,
                truncated: false,
                duration: started_suite.elapsed(),
            })
        } else {
            let shell = ShellEngine::with_registry(reg).with_telemetry(telemetry);
            shell.eval(&ctx, &script).await
        };

        match eval_res {
            Ok(out) => {
                let actual = String::from_utf8_lossy(&out.stdout).into_owned();
                let diff = first_line_diff(&right, &actual);
                let ok = diff.is_none();
                if ok {
                    matched_count += 1;
                }
                results.push(BashSuiteResult {
                    suite: suite.to_owned(),
                    matched: ok,
                    exit_code: Some(out.status.code()),
                    duration_ms: t0.elapsed().as_millis(),
                    expected_lines: right.lines().count(),
                    actual_lines: actual.lines().count(),
                    first_diff: diff,
                    error: None,
                });
            }
            Err(err) => {
                results.push(BashSuiteResult {
                    suite: suite.to_owned(),
                    matched: false,
                    exit_code: None,
                    duration_ms: t0.elapsed().as_millis(),
                    expected_lines: right.lines().count(),
                    actual_lines: 0,
                    first_diff: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    let total = results.len();
    let report = BashReport {
        total_suites: total,
        matched: matched_count,
        mismatched: total - matched_count,
        duration_ms: started.elapsed().as_millis(),
        results,
    };

    let report_path = workspace_root()
        .join("packs")
        .join("cache")
        .join("conformance")
        .join("gnu_bash_report.json");
    if let Ok(json) = serde_json::to_string_pretty(&report) {
        let _ = std::fs::write(&report_path, json);
    }

    eprintln!(
        "\n=== GNU BASH 5.2.37 REPORT ({} ms) ===\nSuites: {} | Exact Match: {} | Diff/Error: {}\nReport: {}",
        report.duration_ms,
        report.total_suites,
        report.matched,
        report.mismatched,
        report_path.display()
    );
    for r in &report.results {
        let tag = if r.matched { "PASS" } else { "DIFF" };
        let detail = r
            .first_diff
            .as_deref()
            .or(r.error.as_deref())
            .unwrap_or("exact match");
        eprintln!(
            "  [{tag}] {:<14} ({:>4} ms) {detail}",
            r.suite, r.duration_ms
        );
    }
}
