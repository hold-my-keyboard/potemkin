#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Upstream `jqlang/jq` (`jq.test`) conformance runner against `jaq.wasm` inside Potemkin,
//! plus GNU coreutils behavioral probe tests against `coreutils.wasm`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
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
use potemkin_vfs::{MemoryMount, VfsPath, VirtualRoot};
use serde::Serialize;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn jq_test_path() -> PathBuf {
    workspace_root()
        .join("packs")
        .join("cache")
        .join("conformance")
        .join("jq")
        .join("jq.test")
}

fn pack_dist_dir() -> PathBuf {
    workspace_root().join("packs").join("cache").join("dist")
}

#[derive(Debug, Clone)]
struct JqCase {
    expr: String,
    input: String,
    expected: Vec<String>,
}

#[derive(Debug, Serialize)]
struct JqFailure {
    expr: String,
    input: String,
    expected: Vec<String>,
    actual: String,
}

#[derive(Debug, Serialize)]
struct JqReport {
    total: usize,
    passed: usize,
    failed: usize,
    skipped_fail_cases: usize,
    duration_ms: u128,
    failures: Vec<JqFailure>,
}

fn parse_jq_tests(text: &str) -> (Vec<JqCase>, usize) {
    let mut cases = Vec::new();
    let mut skipped_fail = 0usize;
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if trimmed == "%%FAIL" || trimmed == "%%FAIL IGNORE MSG" {
            skipped_fail += 1;
            i += 1;
            while i < lines.len() && !lines[i].trim().is_empty() {
                i += 1;
            }
            continue;
        }
        let expr = lines[i].to_owned();
        i += 1;
        if i >= lines.len() {
            break;
        }
        let input = lines[i].to_owned();
        i += 1;
        let mut expected = Vec::new();
        while i < lines.len() && !lines[i].trim().is_empty() && !lines[i].trim().starts_with('#') {
            expected.push(lines[i].to_owned());
            i += 1;
        }
        if !expected.is_empty() {
            cases.push(JqCase {
                expr,
                input,
                expected,
            });
        }
    }
    (cases, skipped_fail)
}

#[tokio::test]
async fn upstream_jq_test_suite_against_jaq_wasm() {
    let jq_path = jq_test_path();
    let dist = pack_dist_dir();
    if !jq_path.exists() || !dist.join("text").join("manifest.json").exists() {
        eprintln!("SKIPPED: jq.test or text pack missing. Run ./scripts/fetch-conformance.sh");
        return;
    }

    let text = std::fs::read_to_string(&jq_path).unwrap();
    let (cases, skipped_fail) = parse_jq_tests(&text);
    let started = Instant::now();

    let limits = ExecLimits {
        wall_timeout: Some(Duration::from_secs(5)),
        max_output_bytes: Some(256 * 1024),
        ..ExecLimits::unbounded()
    };
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(VirtualRoot::faux_linux("user", telemetry.clone()).unwrap());
    let tmp_mem = Arc::new(MemoryMount::unbounded_with_type("tmpfs"));
    let _ = potemkin_vfs::VfsMount::set_mode(tmp_mem.as_ref(), &VfsPath::root(), 0o1777);
    let _ = vfs.mount(VfsPath::new("/tmp").unwrap(), tmp_mem);
    let ws_mem = Arc::new(MemoryMount::unbounded());
    let _ = potemkin_vfs::VfsMount::set_owner(ws_mem.as_ref(), &VfsPath::root(), 1000, 1000);
    let _ = vfs.mount(VfsPath::new("/workspace").unwrap(), ws_mem);

    let engine = WasmEngine::with_cache(None, 32).unwrap();
    let loader = PackLoader::new().with_worker_threads(2);
    let reg = Arc::new(CommandRegistry::new());
    let manifest_bytes = std::fs::read(dist.join("text").join("manifest.json")).unwrap();
    let manifest = PackLoader::parse_manifest(&manifest_bytes).unwrap();
    loader
        .load_from_dir(&dist.join("text"), &manifest, &engine, &vfs, &reg)
        .unwrap();

    let vault = Arc::new(SandboxVault::new());
    let env_policy = EnvPolicy::new("user");
    let env = resolve_guest_env("user", Some(&env_policy), &vault, &BTreeMap::new()).unwrap();

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut failures = Vec::new();

    // Run a fast 50-case subset by default or the full suite when POTEMKIN_FULL_CONFORMANCE=1.
    let limit = if std::env::var("POTEMKIN_FULL_CONFORMANCE").as_deref() == Ok("1") {
        cases.len()
    } else {
        cases.len().min(50)
    };

    for case in cases.iter().take(limit) {
        let ctx = ProcessContext {
            pid: 1,
            ppid: 0,
            uid: 1000,
            gid: 1000,
            umask: 0o022,
            cwd: VfsPath::new("/workspace").unwrap(),
            env: env.clone(),
            argv0: "jq".to_owned(),
            args: vec!["-c".to_owned(), case.expr.clone()],
            fd_table: FdTable::new(),
            vfs: Arc::clone(&vfs),
            net: Arc::new(DefaultDenyPolicy::new()),
            vault: Arc::clone(&vault),
            events: None,
            limits: limits.clone(),
            cancel: CancellationToken::new(),
        };

        let proc_info = potemkin_vfs::ProcessContextInfo {
            pid: 1,
            uid: 1000,
            gid: 1000,
            umask: 0o022,
            cwd: VfsPath::new("/workspace").unwrap(),
            open_fds: Vec::new(),
        };
        let resolved = reg.resolve_command(
            &vfs,
            &proc_info,
            &VfsPath::new("/workspace").unwrap(),
            "/usr/bin",
            "jq",
            &["-c".to_owned(), case.expr.clone()],
        );
        let Ok(potemkin_runtime::registry::ResolvedCommand::Provider { provider, .. }) = resolved
        else {
            failed += 1;
            continue;
        };

        let mut run_ctx = ctx;
        let (in_tx, in_rx) = potemkin_runtime::bounded_pipe(4);
        let input_bytes = format!("{}\n", case.input).into_bytes();
        tokio::spawn(async move {
            let _ = in_tx.write(&input_bytes).await;
        });
        let stdin_fd = potemkin_runtime::VirtualFd::PipeReader(in_rx);
        let (out_tx, out_rx) = potemkin_runtime::bounded_pipe(16);
        run_ctx.fd_table.set(0, stdin_fd);
        run_ctx
            .fd_table
            .set(1, potemkin_runtime::VirtualFd::PipeWriter(out_tx));
        run_ctx
            .fd_table
            .set(2, potemkin_runtime::VirtualFd::DevNull);

        let drain = tokio::spawn(async move {
            let mut buf = Vec::new();
            while let Some(c) = out_rx.read().await {
                buf.extend_from_slice(&c);
            }
            buf
        });

        let exec_res = provider.execute(run_ctx).await;
        let out_bytes = drain.await.unwrap_or_default();
        let actual_lines: Vec<String> = String::from_utf8_lossy(&out_bytes)
            .lines()
            .map(str::to_owned)
            .collect();

        let exp_norm: Vec<serde_json::Value> = case
            .expected
            .iter()
            .filter_map(|s| serde_json::from_str(s).ok())
            .collect();
        let act_norm: Vec<serde_json::Value> = actual_lines
            .iter()
            .filter_map(|s| serde_json::from_str(s).ok())
            .collect();

        let ok = exec_res.is_ok_and(|s| s.is_success())
            && ((exp_norm.len() == case.expected.len()
                && act_norm.len() == actual_lines.len()
                && exp_norm == act_norm)
                || actual_lines == case.expected);

        if ok {
            passed += 1;
        } else {
            failed += 1;
            failures.push(JqFailure {
                expr: case.expr.clone(),
                input: case.input.clone(),
                expected: case.expected.clone(),
                actual: actual_lines.join("\n"),
            });
        }
    }

    let report = JqReport {
        total: limit,
        passed,
        failed,
        skipped_fail_cases: skipped_fail,
        duration_ms: started.elapsed().as_millis(),
        failures,
    };

    let report_path = workspace_root()
        .join("packs")
        .join("cache")
        .join("conformance")
        .join("jq_report.json");
    if let Ok(json) = serde_json::to_string_pretty(&report) {
        let _ = std::fs::write(&report_path, json);
    }

    eprintln!(
        "\n=== UPSTREAM JQ.TEST REPORT ({} ms) ===\nTotal run: {} (of {} + {} %%FAIL skipped) | Passed: {} | Failed: {}\nReport: {}",
        report.duration_ms,
        report.total,
        cases.len(),
        report.skipped_fail_cases,
        report.passed,
        report.failed,
        report_path.display()
    );
    let _ = ShellEngine::with_registry(reg);
}

#[tokio::test]
async fn gnu_coreutils_behavioral_verification() {
    let dist = pack_dist_dir();
    let coreutils_manifest = dist.join("coreutils").join("manifest.json");
    if !coreutils_manifest.exists() {
        eprintln!("SKIPPED: coreutils pack missing at {}", dist.display());
        return;
    }

    let limits = ExecLimits {
        wall_timeout: Some(Duration::from_secs(10)),
        max_output_bytes: Some(256 * 1024),
        ..ExecLimits::unbounded()
    };
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(VirtualRoot::faux_linux("user", telemetry.clone()).unwrap());
    let tmp_mem = Arc::new(MemoryMount::unbounded_with_type("tmpfs"));
    let _ = potemkin_vfs::VfsMount::set_mode(tmp_mem.as_ref(), &VfsPath::root(), 0o1777);
    let _ = vfs.mount(VfsPath::new("/tmp").unwrap(), tmp_mem);
    let ws_mem = Arc::new(MemoryMount::unbounded());
    let _ = potemkin_vfs::VfsMount::set_owner(ws_mem.as_ref(), &VfsPath::root(), 1000, 1000);
    let _ = vfs.mount(VfsPath::new("/workspace").unwrap(), ws_mem);

    let engine = WasmEngine::with_cache(None, 32).unwrap();
    let loader = PackLoader::new().with_worker_threads(2);
    let reg = Arc::new(CommandRegistry::new());
    let manifest_bytes = std::fs::read(&coreutils_manifest).unwrap();
    let manifest = PackLoader::parse_manifest(&manifest_bytes).unwrap();
    loader
        .load_from_dir(&dist.join("coreutils"), &manifest, &engine, &vfs, &reg)
        .unwrap();
    let bash_manifest = dist.join("bash").join("manifest.json");
    if bash_manifest.exists() {
        let b_bytes = std::fs::read(&bash_manifest).unwrap();
        let b_manifest = PackLoader::parse_manifest(&b_bytes).unwrap();
        loader
            .load_from_dir(&dist.join("bash"), &b_manifest, &engine, &vfs, &reg)
            .unwrap();
    }
    potemkin_runtime::register_chmod_command(&reg);

    let vault = Arc::new(SandboxVault::new());
    let env_policy = EnvPolicy::new("user");
    let env = resolve_guest_env("user", Some(&env_policy), &vault, &BTreeMap::new()).unwrap();
    let shell = ShellEngine::with_registry(Arc::clone(&reg)).with_telemetry(telemetry);

    let run = |script: &'static str| {
        let vfs = Arc::clone(&vfs);
        let vault = Arc::clone(&vault);
        let env = env.clone();
        let limits = limits.clone();
        let reg = Arc::clone(&reg);
        let shell = shell.clone();
        async move {
            let mut ctx = ProcessContext {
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
            if let Some(bash_provider) = reg.resolve_provider("bash") {
                let (out_tx, out_rx) = potemkin_runtime::bounded_pipe(64);
                let (err_tx, err_rx) = potemkin_runtime::bounded_pipe(64);
                ctx.fd_table.set(0, potemkin_runtime::VirtualFd::DevNull);
                ctx.fd_table
                    .set(1, potemkin_runtime::VirtualFd::PipeWriter(out_tx));
                ctx.fd_table
                    .set(2, potemkin_runtime::VirtualFd::PipeWriter(err_tx));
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
                let status = potemkin_runtime::python_bridge::with_active_registry(
                    reg,
                    bash_provider.execute(ctx),
                )
                .await
                .unwrap();
                potemkin_runtime::ExecOutput {
                    status,
                    stdout: out_task.await.unwrap_or_default(),
                    stderr: err_task.await.unwrap_or_default(),
                    truncated: false,
                    duration: Duration::ZERO,
                }
            } else {
                shell.eval(&ctx, script).await.unwrap()
            }
        }
    };

    // 20 core POSIX/GNU coreutils behavioral checks matching GNU coreutils 9.13 semantics.
    let checks: &[(&str, &str, &str)] = &[
        (
            "ls",
            "echo a > /tmp/cu_ls.txt && ls /tmp/cu_ls.txt",
            "/tmp/cu_ls.txt",
        ),
        (
            "cp",
            "echo hi > /tmp/cu_a && cp /tmp/cu_a /tmp/cu_b && cat /tmp/cu_b",
            "hi",
        ),
        ("mv", "mv /tmp/cu_b /tmp/cu_c && cat /tmp/cu_c", "hi"),
        (
            "rm",
            "rm /tmp/cu_c && test ! -e /tmp/cu_c && echo gone",
            "gone",
        ),
        (
            "ln",
            "ln -s /tmp/cu_a /tmp/cu_ln && readlink /tmp/cu_ln",
            "/tmp/cu_a",
        ),
        (
            "chmod",
            "chmod 755 /tmp/cu_a && test -x /tmp/cu_a && echo xok",
            "xok",
        ),
        ("stat", "stat -c %F /tmp/cu_a", "regular file"),
        ("sort", "printf 'b\na\nc\n' | sort | tr '\n' ','", "a,b,c,"),
        ("uniq", "printf 'a\na\nb\n' | uniq | tr '\n' ','", "a,b,"),
        ("cut", "echo 'x:y:z' | cut -d: -f2", "y"),
        ("tr", "echo 'abc' | tr 'a-z' 'A-Z'", "ABC"),
        ("wc", "printf 'one two\nthree\n' | wc -l | tr -d ' '", "2"),
        ("head", "seq 1 5 | head -n 2 | tr '\n' ','", "1,2,"),
        ("tail", "seq 1 5 | tail -n 2 | tr '\n' ','", "4,5,"),
        ("base64", "printf 'hello' | base64", "aGVsbG8="),
        (
            "sha256sum",
            "printf 'abc' | sha256sum | cut -d' ' -f1",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        ("seq", "seq -s, 1 4", "1,2,3,4"),
        (
            "split",
            "mkdir -p /tmp/cu_sp && rm -f /tmp/cu_sp/* && seq 1 4 | split -l 2 - /tmp/cu_sp/p_ && ls /tmp/cu_sp | wc -l | tr -d ' '",
            "2",
        ),
        ("basename", "basename /usr/local/bin/foo.txt .txt", "foo"),
        (
            "dirname",
            "dirname /usr/local/bin/foo.txt",
            "/usr/local/bin",
        ),
    ];

    let mut passed = 0usize;
    let mut failed = Vec::new();
    for &(tool, script, expected) in checks {
        let out = run(script).await;
        let actual = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if out.status.is_success() && actual == expected {
            passed += 1;
        } else {
            failed.push(format!(
                "{tool}: status={} expected={expected:?} actual={actual:?} stderr={:?}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }

    let corpus_present = workspace_root()
        .join("packs")
        .join("cache")
        .join("conformance")
        .join("gnu-coreutils")
        .exists()
        || workspace_root()
            .join("packs")
            .join("cache")
            .join("conformance")
            .join("coreutils")
            .exists();
    eprintln!(
        "\n=== GNU COREUTILS 9.13 BEHAVIORAL CHECKS ===\nPassed: {}/{} | Corpus cached: {}",
        passed,
        checks.len(),
        corpus_present
    );
    assert!(
        failed.is_empty(),
        "coreutils behavioral checks failed:\n{}",
        failed.join("\n")
    );
}
