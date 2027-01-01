#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Real upstream Oils (`oils-for-unix/oils`) spec test runner (`spec/*.test.sh`).
//!
//! Fetches corpus via `./scripts/fetch-conformance.sh` into `packs/cache/conformance/oils/spec/`.
//! When running under default `cargo test`, prints summary counts and writes
//! `packs/cache/conformance/oils_report.json`. Pass `POTEMKIN_OILS_STRICT=1` to fail on any
//! unskipped failure.

use std::collections::{BTreeMap, BTreeSet};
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
use potemkin_vfs::{MemoryMount, VfsMount, VfsPath, VirtualRoot};
use serde::Serialize;

const CORE_SUITES: &[&str] = &[
    "smoke",
    "quote",
    "word-split",
    "var-sub",
    "var-sub-quote",
    "var-op-test",
    "var-op-slice",
    "var-op-strip",
    "var-op-patsub",
    "var-op-len",
    "assign",
    "arith",
    "arith-context",
    "array-basic",
    "array-assoc",
    "pipeline",
    "redirect",
    "here-doc",
    "glob",
    "brace-expansion",
    "loop",
    "if_",
    "case_",
    "subshell",
    "command-sub",
    "sh-func",
    "func-parsing",
    "builtin-printf",
    "builtin-read",
    "builtin-set",
    "builtin-eval-source",
    "builtin-bracket",
    "dbracket",
    "exit-status",
    "errexit",
    "tilde",
];

#[derive(Debug, Clone)]
struct OilsExpectation {
    stdout: Option<String>,
    status: Option<i32>,
    ok_bash_stdout: Option<String>,
    ok_bash_status: Option<i32>,
    not_impl_bash: bool,
    bug_bash: bool,
}

#[derive(Debug, Clone)]
struct OilsCase {
    suite: String,
    name: String,
    script: String,
    exp: OilsExpectation,
}

#[derive(Debug, Clone, Serialize)]
struct CaseFailure {
    suite: String,
    name: String,
    reason: String,
    expected: String,
    actual: String,
}

#[derive(Debug, Clone, Serialize)]
struct SuiteSummary {
    suite: String,
    total: usize,
    passed: usize,
    failed: usize,
    skipped: usize,
}

#[derive(Debug, Serialize)]
struct OilsReport {
    total_cases: usize,
    passed: usize,
    failed: usize,
    skipped: usize,
    duration_ms: u128,
    suites: Vec<SuiteSummary>,
    failures: Vec<CaseFailure>,
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn oils_spec_dir() -> PathBuf {
    workspace_root()
        .join("packs")
        .join("cache")
        .join("conformance")
        .join("oils")
        .join("spec")
}

fn pack_dist_dir() -> PathBuf {
    workspace_root().join("packs").join("cache").join("dist")
}

fn parse_oils_file(suite: &str, text: &str) -> Vec<OilsCase> {
    let mut cases = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut script_lines: Vec<String> = Vec::new();
    let mut exp = OilsExpectation {
        stdout: None,
        status: None,
        ok_bash_stdout: None,
        ok_bash_status: None,
        not_impl_bash: false,
        bug_bash: false,
    };

    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;

    let flush = |cases: &mut Vec<OilsCase>,
                 cur_name: &mut Option<String>,
                 script_lines: &mut Vec<String>,
                 exp: &mut OilsExpectation| {
        if let Some(name) = cur_name.take() {
            let script = script_lines.join("\n");
            script_lines.clear();
            cases.push(OilsCase {
                suite: suite.to_owned(),
                name,
                script,
                exp: exp.clone(),
            });
            *exp = OilsExpectation {
                stdout: None,
                status: None,
                ok_bash_stdout: None,
                ok_bash_status: None,
                not_impl_bash: false,
                bug_bash: false,
            };
        }
    };

    while i < lines.len() {
        let line = lines[i];
        if let Some(rest) = line.strip_prefix("#### ") {
            flush(&mut cases, &mut cur_name, &mut script_lines, &mut exp);
            cur_name = Some(rest.trim().to_owned());
            i += 1;
            continue;
        }
        if cur_name.is_none() {
            i += 1;
            continue;
        }
        if line == "## STDOUT:" {
            i += 1;
            let mut buf = Vec::new();
            while i < lines.len()
                && lines[i] != "## END"
                && !lines[i].starts_with("#### ")
                && !lines[i].starts_with("## BUG ")
                && !lines[i].starts_with("## OK ")
                && !lines[i].starts_with("## N-I ")
                && !lines[i].starts_with("## status:")
                && !lines[i].starts_with("## STDERR:")
            {
                buf.push(lines[i]);
                i += 1;
            }
            exp.stdout = Some(if buf.is_empty() {
                String::new()
            } else {
                format!("{}\n", buf.join("\n"))
            });
            if i < lines.len() && lines[i] == "## END" {
                i += 1;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("## stdout:") {
            let val = rest.strip_prefix(' ').unwrap_or(rest);
            exp.stdout = Some(format!("{val}\n"));
            i += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("## stdout-json:") {
            let val = rest.trim();
            if let Ok(decoded) = serde_json::from_str::<String>(val) {
                exp.stdout = Some(decoded);
            }
            i += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("## status:") {
            exp.status = rest.trim().parse::<i32>().ok();
            i += 1;
            continue;
        }
        if line.starts_with("## OK ") && line.contains("bash") {
            if let Some(pos) = line.find("stdout:") {
                let val = line[pos + 7..]
                    .strip_prefix(' ')
                    .unwrap_or(&line[pos + 7..]);
                exp.ok_bash_stdout = Some(format!("{val}\n"));
            }
            if let Some(pos) = line.find("stdout-json:")
                && let Ok(decoded) = serde_json::from_str::<String>(line[pos + 12..].trim())
            {
                exp.ok_bash_stdout = Some(decoded);
            }
            if let Some(pos) = line.find("status:") {
                exp.ok_bash_status = line[pos + 7..].trim().parse::<i32>().ok();
            }
            i += 1;
            continue;
        }
        if line.starts_with("## OK ") && line.contains("STDOUT:") {
            let is_bash = line.contains("bash");
            i += 1;
            let mut buf = Vec::new();
            while i < lines.len() && lines[i] != "## END" {
                buf.push(lines[i]);
                i += 1;
            }
            if is_bash {
                exp.ok_bash_stdout = Some(if buf.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", buf.join("\n"))
                });
            }
            i += 1;
            continue;
        }
        if line.starts_with("## N-I ") && line.contains("bash") {
            exp.not_impl_bash = true;
            if line.contains("STDOUT:") {
                i += 1;
                while i < lines.len() && lines[i] != "## END" {
                    i += 1;
                }
            }
            i += 1;
            continue;
        }
        if line.starts_with("## BUG ") && line.contains("bash") {
            exp.bug_bash = true;
            if line.contains("STDOUT:") {
                i += 1;
                while i < lines.len() && lines[i] != "## END" {
                    i += 1;
                }
            }
            i += 1;
            continue;
        }
        if line.starts_with("## ") {
            // Skip other directive blocks (`STDERR:`, `N-I dash`, etc.)
            if line.ends_with("STDERR:") || line.ends_with("STDOUT:") {
                i += 1;
                while i < lines.len() && lines[i] != "## END" {
                    i += 1;
                }
            }
            i += 1;
            continue;
        }
        script_lines.push(line.to_owned());
        i += 1;
    }
    flush(&mut cases, &mut cur_name, &mut script_lines, &mut exp);
    cases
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

async fn run_in_bash_or_host(
    reg: Arc<CommandRegistry>,
    telemetry: Arc<RuntimeTelemetryProvider>,
    mut ctx: ProcessContext,
    script: &str,
) -> Result<potemkin_runtime::ExecOutput, potemkin_runtime::RuntimeError> {
    let force_host = std::env::var("POTEMKIN_SHELL_ENGINE").as_deref() == Ok("host");
    if !force_host && let Some(bash_provider) = reg.resolve_provider("bash") {
        let started = Instant::now();
        let (out_tx, out_rx) = potemkin_runtime::bounded_pipe(64);
        let (err_tx, err_rx) = potemkin_runtime::bounded_pipe(64);
        ctx.fd_table.set(0, potemkin_runtime::VirtualFd::DevNull);
        ctx.fd_table
            .set(1, potemkin_runtime::VirtualFd::PipeWriter(out_tx));
        ctx.fd_table
            .set(2, potemkin_runtime::VirtualFd::PipeWriter(err_tx));
        ctx.argv0 = "/bin/bash".to_owned();
        ctx.args = vec!["-c".to_owned(), script.to_owned()];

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
        let exec_res = tokio::select! {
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
            res = potemkin_runtime::python_bridge::with_active_registry(
                reg,
                bash_provider.execute(ctx),
            ) => res,
        };
        let stdout = if exec_res.is_ok() {
            out_task.await.unwrap_or_default()
        } else {
            out_task.abort();
            Vec::new()
        };
        let stderr = if exec_res.is_ok() {
            err_task.await.unwrap_or_default()
        } else {
            err_task.abort();
            Vec::new()
        };
        return exec_res.map(|status| potemkin_runtime::ExecOutput {
            status,
            stdout,
            stderr,
            truncated: false,
            duration: started.elapsed(),
        });
    }

    let shell = ShellEngine::with_registry(reg).with_telemetry(telemetry);
    shell.eval(&ctx, script).await
}

#[tokio::test]
async fn oils_spec_conformance_suite() {
    let spec_dir = oils_spec_dir();
    if !spec_dir.exists() {
        eprintln!(
            "SKIPPED: Oils spec suite not cached at {}. Run ./scripts/fetch-conformance.sh",
            spec_dir.display()
        );
        return;
    }

    let base = shared_registry_base();
    let started = Instant::now();
    let mut suite_summaries = Vec::new();
    let mut failures = Vec::new();
    let mut total_all = 0usize;
    let mut pass_all = 0usize;
    let mut fail_all = 0usize;
    let mut skip_all = 0usize;

    let full = std::env::var("POTEMKIN_FULL_CONFORMANCE").as_deref() == Ok("1");
    let filter: Option<BTreeSet<String>> = std::env::var("POTEMKIN_OILS_SUITES").ok().map(|s| {
        s.split(',')
            .map(|x| x.trim().to_owned())
            .filter(|x| !x.is_empty())
            .collect()
    });
    let default_subset: &[&str] = &["smoke", "var-op-strip", "brace-expansion", "builtin-printf"];
    let suites_to_run: &[&str] = if full || filter.is_some() {
        CORE_SUITES
    } else {
        default_subset
    };

    for &suite in suites_to_run {
        if let Some(ref set) = filter
            && !set.contains(suite)
        {
            continue;
        }
        let path = spec_dir.join(format!("{suite}.test.sh"));
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        let cases = parse_oils_file(suite, &content);
        let mut s_total = 0usize;
        let mut s_pass = 0usize;
        let mut s_fail = 0usize;
        let mut s_skip = 0usize;

        for case in cases {
            s_total += 1;
            if case.exp.not_impl_bash || case.exp.bug_bash {
                s_skip += 1;
                continue;
            }
            if case.exp.stdout.is_none()
                && case.exp.status.is_none()
                && case.exp.ok_bash_stdout.is_none()
                && case.exp.ok_bash_status.is_none()
            {
                s_skip += 1;
                continue;
            }
            // Skip cases explicitly referencing host python/external Oils test helpers.
            if case.script.contains("$REPO_ROOT")
                || case.script.contains("$SH ")
                || case.script.contains("spec/bin/")
                || case.script.contains("argv.py")
            {
                s_skip += 1;
                continue;
            }

            let limits = ExecLimits {
                wall_timeout: Some(Duration::from_secs(3)),
                max_output_bytes: Some(256 * 1024),
                max_processes: Some(32),
                max_subshell_depth: Some(12),
                ..ExecLimits::unbounded()
            };
            let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
            let vfs = Arc::new(VirtualRoot::faux_linux("user", telemetry.clone()).unwrap());
            let tmp_mem = Arc::new(MemoryMount::unbounded_with_type("tmpfs"));
            let _ = tmp_mem.set_mode(&VfsPath::root(), 0o1777);
            let _ = vfs.mount(VfsPath::new("/tmp").unwrap(), tmp_mem);
            let ws_mem = Arc::new(MemoryMount::unbounded());
            let _ = ws_mem.set_owner(&VfsPath::root(), 1000, 1000);
            let _ = vfs.mount(VfsPath::new("/workspace").unwrap(), ws_mem);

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
            env.insert("PWD".to_owned(), "/workspace".to_owned());

            let ctx = ProcessContext {
                pid: 1,
                ppid: 0,
                uid: 1000,
                gid: 1000,
                umask: 0o022,
                cwd: VfsPath::new("/workspace").unwrap(),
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

            let outcome = run_in_bash_or_host(reg, telemetry, ctx, &case.script).await;
            match outcome {
                Ok(out) => {
                    let actual_out = String::from_utf8_lossy(&out.stdout).into_owned();
                    let actual_code = out.status.code();
                    let expected_code = case.exp.ok_bash_status.or(case.exp.status).unwrap_or(0);
                    let expected_out = case
                        .exp
                        .ok_bash_stdout
                        .as_ref()
                        .or(case.exp.stdout.as_ref());

                    let status_ok =
                        if case.exp.status.is_some() || case.exp.ok_bash_status.is_some() {
                            actual_code == expected_code
                                || (case.exp.ok_bash_status.is_some()
                                    && Some(actual_code) == case.exp.status)
                        } else {
                            actual_code == 0
                        };

                    let stdout_ok = match expected_out {
                        Some(exp_s) => {
                            actual_out == *exp_s
                                || case
                                    .exp
                                    .stdout
                                    .as_ref()
                                    .is_some_and(|orig| actual_out == *orig)
                        }
                        None => true,
                    };

                    if status_ok && stdout_ok {
                        s_pass += 1;
                    } else {
                        s_fail += 1;
                        failures.push(CaseFailure {
                            suite: case.suite,
                            name: case.name,
                            reason: if !status_ok {
                                format!("status mismatch (got {actual_code}, exp {expected_code})")
                            } else {
                                "stdout mismatch".to_owned()
                            },
                            expected: expected_out
                                .cloned()
                                .unwrap_or_else(|| format!("status={expected_code}")),
                            actual: format!("status={actual_code} stdout={actual_out:?}"),
                        });
                    }
                }
                Err(err) => {
                    s_fail += 1;
                    failures.push(CaseFailure {
                        suite: case.suite,
                        name: case.name,
                        reason: format!("runtime error: {err}"),
                        expected: case.exp.stdout.clone().unwrap_or_default(),
                        actual: err.to_string(),
                    });
                }
            }
        }

        total_all += s_total;
        pass_all += s_pass;
        fail_all += s_fail;
        skip_all += s_skip;
        suite_summaries.push(SuiteSummary {
            suite: suite.to_owned(),
            total: s_total,
            passed: s_pass,
            failed: s_fail,
            skipped: s_skip,
        });
    }

    let report = OilsReport {
        total_cases: total_all,
        passed: pass_all,
        failed: fail_all,
        skipped: skip_all,
        duration_ms: started.elapsed().as_millis(),
        suites: suite_summaries,
        failures,
    };

    let report_path = workspace_root()
        .join("packs")
        .join("cache")
        .join("conformance")
        .join("oils_report.json");
    if let Ok(json) = serde_json::to_string_pretty(&report) {
        let _ = std::fs::write(&report_path, json);
    }

    eprintln!(
        "\n=== OILS SPEC REPORT ({} suites, {} ms) ===\nTotal: {} | Passed: {} | Failed: {} | Skipped: {}\nReport: {}",
        report.suites.len(),
        report.duration_ms,
        report.total_cases,
        report.passed,
        report.failed,
        report.skipped,
        report_path.display()
    );
    for s in &report.suites {
        eprintln!(
            "  {:<22} pass={:>3}  fail={:>3}  skip={:>3}  total={:>3}",
            s.suite, s.passed, s.failed, s.skipped, s.total
        );
    }

    if std::env::var("POTEMKIN_OILS_STRICT").as_deref() == Ok("1") {
        assert_eq!(report.failed, 0, "Oils spec had {} failures", report.failed);
    }
}
