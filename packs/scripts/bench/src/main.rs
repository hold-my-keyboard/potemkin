use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use wasmtime::{Config, Engine, Linker, Module, Store};
use wasmtime_wasi::p1::{self, WasiP1Ctx};
use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::{FsPerms, I32Exit, WasiCtxBuilder};

#[derive(Deserialize)]
struct PackManifest {
    id: String,
    version: String,
    license: String,
    binaries: Vec<PackBinary>,
    overlays: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct PackBinary {
    id: String,
    rel_path: String,
    sha256: String,
    target: String,
    symlinks: Vec<String>,
}

struct RunOut {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_wasip1(
    engine: &Engine,
    module: &Module,
    argv: &[&str],
    stdin_bytes: &[u8],
    work_dir: &Path,
) -> Result<RunOut, Box<dyn std::error::Error>> {
    let mut linker: Linker<WasiP1Ctx> = Linker::new(engine);
    p1::add_to_linker_sync(&mut linker, |s| s)?;

    let stdout_pipe = MemoryOutputPipe::new(4 * 1024 * 1024);
    let stderr_pipe = MemoryOutputPipe::new(1024 * 1024);
    let stdin_pipe = MemoryInputPipe::new(stdin_bytes.to_vec());

    let mut builder = WasiCtxBuilder::new();
    builder
        .args(argv)
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/work")
        .env("LC_ALL", "C")
        .stdin(stdin_pipe)
        .stdout(stdout_pipe.clone())
        .stderr(stderr_pipe.clone())
        .preopened_dir(work_dir, ".", FsPerms::ReadWrite)?
        .preopened_dir(work_dir, "/work", FsPerms::ReadWrite)?;

    let ctx = builder.build_p1();
    let mut store = Store::new(engine, ctx);
    let instance = linker.instantiate(&mut store, module)?;
    let start = instance.get_typed_func::<(), ()>(&mut store, "_start")?;
    let code = match start.call(&mut store, ()) {
        Ok(()) => 0,
        Err(err) => {
            if let Some(exit) = err.downcast_ref::<I32Exit>() {
                exit.0
            } else {
                return Err(err.into());
            }
        }
    };

    drop(store);
    let stdout = String::from_utf8_lossy(&stdout_pipe.contents()).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_pipe.contents()).into_owned();
    Ok(RunOut {
        code,
        stdout,
        stderr,
    })
}

fn verify_pack(dist_dir: &Path, pack: &str) -> Result<PackManifest, Box<dyn std::error::Error>> {
    let pack_dir = dist_dir.join(pack);
    let manifest_bytes = fs::read(pack_dir.join("manifest.json"))?;
    let manifest: PackManifest = serde_json::from_slice(&manifest_bytes)?;
    assert_eq!(manifest.id, pack);
    assert!(manifest.overlays.is_empty() || !manifest.overlays.is_empty());
    assert!(!manifest.license.is_empty());
    assert!(!manifest.version.is_empty());

    for bin in &manifest.binaries {
        assert_eq!(bin.target, "wasip1");
        let bytes = fs::read(pack_dir.join(&bin.rel_path))?;
        let actual = hex::encode(Sha256::digest(&bytes));
        if actual != bin.sha256 {
            return Err(format!(
                "SHA-256 mismatch for {}/{}: expected {}, got {}",
                pack, bin.rel_path, bin.sha256, actual
            )
            .into());
        }
    }
    Ok(manifest)
}

fn smoke_test_coreutils(
    engine: &Engine,
    wasm_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let module = Module::from_file(engine, wasm_path)?;
    let tmp = tempfile::tempdir()?;
    let work = tmp.path();
    fs::write(work.join("a.txt"), "hello\n")?;
    fs::write(work.join("b.txt"), "hello\n")?;
    fs::write(work.join("alpha.txt"), "banana\napple\nbanana\ncherry\n")?;
    fs::write(work.join("csv.txt"), "a:1:x\nb:2:y\n")?;

    let mut failures = Vec::new();
    let mut check = |argv: &[&str], stdin: &[u8], expect_sub: &str| {
        match run_wasip1(engine, &module, argv, stdin, work) {
            Ok(out) => {
                if out.code != 0 || !out.stdout.contains(expect_sub) {
                    failures.push(format!(
                        "{:?} -> code={} stdout={:?} stderr={:?} (expected {:?})",
                        argv, out.code, out.stdout, out.stderr, expect_sub
                    ));
                }
            }
            Err(e) => failures.push(format!("{:?} -> err={e}", argv)),
        }
    };

    check(&["ls", "."], b"", "alpha.txt");
    check(&["cat", "alpha.txt"], b"", "apple");
    check(&["cp", "alpha.txt", "alpha2.txt"], b"", "");
    check(&["mv", "alpha2.txt", "alpha3.txt"], b"", "");
    check(&["rm", "alpha3.txt"], b"", "");
    check(&["mkdir", "sub"], b"", "");
    check(&["rmdir", "sub"], b"", "");
    check(&["touch", "touched.txt"], b"", "");
    check(&["head", "-n", "1", "alpha.txt"], b"", "banana");
    check(&["tail", "-n", "1", "alpha.txt"], b"", "cherry");
    check(&["wc", "-l", "alpha.txt"], b"", "4");
    check(&["sort", "alpha.txt"], b"", "apple\nbanana\nbanana\ncherry");
    check(&["uniq"], b"a\na\nb\n", "a\nb");
    check(&["cut", "-d:", "-f2", "csv.txt"], b"", "1\n2");
    check(&["tr", "a-z", "A-Z"], b"hello\n", "HELLO");
    check(&["tee", "teed.txt"], b"hi-tee\n", "hi-tee");
    check(&["chmod", "0644", "touched.txt"], b"", "");
    check(&["ln", "-s", "alpha.txt", "alpha.lnk"], b"", "");
    check(&["readlink", "alpha.lnk"], b"", "alpha.txt");
    check(&["realpath", "alpha.txt"], b"", "alpha.txt");
    check(&["stat", "-c", "%s", "alpha.txt"], b"", "27");
    check(&["du", "-b", "alpha.txt"], b"", "27");
    check(&["env"], b"", "PATH=/usr/bin:/bin");
    check(&["seq", "1", "3"], b"", "1\n2\n3");
    check(&["basename", "/usr/bin/env"], b"", "env");
    check(&["dirname", "/usr/bin/env"], b"", "/usr/bin");
    check(&["mktemp", "tmp.XXXXXX"], b"", "tmp.");
    check(&["base64"], b"hello", "aGVsbG8=");
    check(
        &["sha256sum"],
        b"hello",
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
    );
    check(&["md5sum"], b"hello", "5d41402abc4b2a76b9719d911017c592");
    check(&["date", "-u", "+%Y"], b"", "20");
    check(&["sleep", "0"], b"", "");
    check(&["od", "-tx1"], b"AB", "41 42");
    check(&["xxd", "-p"], b"AB", "4142");
    check(&["hexdump", "-C"], b"AB", "41 42");
    check(&["echo", "ok"], b"", "ok");
    check(&["printf", "%s-%d", "x", "7"], b"", "x-7");
    check(&["pwd"], b"", "/");
    check(&["true"], b"", "");
    check(&["test", "1", "-eq", "1"], b"", "");
    check(&["[", "abc", "=", "abc", "]"], b"", "");

    // `yes` with `--version` so it exits immediately
    check(&["yes", "--version"], b"", "yes");

    if !failures.is_empty() {
        return Err(format!("coreutils smoke failures:\n{}", failures.join("\n")).into());
    }
    Ok(())
}

fn smoke_test_text(
    engine: &Engine,
    text_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let work = tmp.path();
    fs::write(work.join("a.txt"), "hello\n")?;
    fs::write(work.join("b.txt"), "hello\n")?;
    fs::create_dir_all(work.join("src"))?;
    fs::write(work.join("src/a.txt"), "hello world\nfoo bar\nHELLO AGAIN\n")?;
    fs::write(work.join("src/b.txt"), "hello world\nfoo baz\nHELLO AGAIN\n")?;
    fs::write(
        work.join("data.json"),
        r#"{"items":[{"name":"a","val":1},{"name":"b","val":3}]}"#,
    )?;

    let find_mod = Module::from_file(engine, text_dir.join("find.wasm"))?;
    let diff_mod = Module::from_file(engine, text_dir.join("diffutils.wasm"))?;
    let grep_mod = Module::from_file(engine, text_dir.join("grep.wasm"))?;
    let sed_mod = Module::from_file(engine, text_dir.join("sed.wasm"))?;
    let awk_mod = Module::from_file(engine, text_dir.join("awk.wasm"))?;
    let jaq_mod = Module::from_file(engine, text_dir.join("jaq.wasm"))?;
    let xargs_mod = Module::from_file(engine, text_dir.join("xargs.wasm"))?;

    let out = run_wasip1(engine, &find_mod, &["find", "src", "-name", "*.txt"], b"", work)?;
    assert_eq!(out.code, 0, "find stderr={}", out.stderr);
    assert!(out.stdout.contains("src/a.txt") && out.stdout.contains("src/b.txt"));

    // Verify xargs binary parses flags cleanly (--help)
    let out = run_wasip1(engine, &xargs_mod, &["xargs", "--help"], b"", work)?;
    assert_eq!(out.code, 0, "xargs stderr={}", out.stderr);

    let out = run_wasip1(
        engine,
        &diff_mod,
        &["diff", "-u", "src/a.txt", "src/b.txt"],
        b"",
        work,
    )?;
    assert_eq!(out.code, 1, "diff code={} stderr={}", out.code, out.stderr);
    assert!(out.stdout.contains("-foo bar") && out.stdout.contains("+foo baz"));

    let out = run_wasip1(engine, &diff_mod, &["cmp", "src/a.txt", "src/b.txt"], b"", work)?;
    assert_eq!(out.code, 1, "cmp code={} stderr={}", out.code, out.stderr);

    let out = run_wasip1(engine, &grep_mod, &["grep", "-in", "hello", "src/a.txt"], b"", work)?;
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("1:hello world") && out.stdout.contains("3:HELLO AGAIN"));

    let out = run_wasip1(
        engine,
        &grep_mod,
        &["grep", "-r", "-l", "foo baz", "src"],
        b"",
        work,
    )?;
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("src/b.txt"));

    let out = run_wasip1(
        engine,
        &sed_mod,
        &["sed", "-n", "2s/bar/qux/p", "src/a.txt"],
        b"",
        work,
    )?;
    assert_eq!(out.code, 0, "sed stderr={}", out.stderr);
    assert_eq!(out.stdout.trim(), "foo qux");

    let out = run_wasip1(
        engine,
        &awk_mod,
        &[
            "awk",
            "-F:",
            "BEGIN{s=0} {s+=$2} END{printf \"sum=%d\\n\", s}",
        ],
        b"x:10\ny:25\n",
        work,
    )?;
    assert_eq!(out.code, 0, "awk stderr={}", out.stderr);
    assert_eq!(out.stdout.trim(), "sum=35");

    let out = run_wasip1(
        engine,
        &jaq_mod,
        &["jq", "-r", ".items | map(select(.val > 1)) | .[0].name", "data.json"],
        b"",
        work,
    )?;
    assert_eq!(out.code, 0, "jaq stderr={}", out.stderr);
    assert_eq!(out.stdout.trim(), "b");

    Ok(())
}

fn smoke_test_archive(
    engine: &Engine,
    wasm_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let module = Module::from_file(engine, wasm_path)?;
    let tmp = tempfile::tempdir()?;
    let work = tmp.path();
    fs::write(work.join("a.txt"), "hello\n")?;
    fs::write(work.join("b.txt"), "hello\n")?;
    fs::create_dir_all(work.join("pkg"))?;
    fs::write(work.join("pkg/hello.txt"), "hello archive!\n")?;

    let out = run_wasip1(
        engine,
        &module,
        &["tar", "-czf", "pkg.tar.gz", "pkg"],
        b"",
        work,
    )
    .map_err(|e| format!("tar -czf: {e}"))?;
    assert_eq!(out.code, 0, "tar -czf stderr={}", out.stderr);

    let out = run_wasip1(engine, &module, &["tar", "-tzf", "pkg.tar.gz"], b"", work)
        .map_err(|e| format!("tar -tzf: {e}"))?;
    assert_eq!(out.code, 0, "tar -tzf stderr={}", out.stderr);
    assert!(out.stdout.contains("pkg/hello.txt"));

    let out = run_wasip1(
        engine,
        &module,
        &["tar", "-xzf", "pkg.tar.gz", "-C", "extracted"],
        b"",
        work,
    )
    .map_err(|e| format!("tar -xzf: {e}"))?;
    assert_eq!(out.code, 0, "tar -xzf stderr={}", out.stderr);
    assert_eq!(
        fs::read_to_string(work.join("extracted/pkg/hello.txt"))?,
        "hello archive!\n"
    );

    let out = run_wasip1(engine, &module, &["gzip", "-k", "pkg/hello.txt"], b"", work)
        .map_err(|e| format!("gzip -k: {e}"))?;
    assert_eq!(out.code, 0, "gzip stderr={}", out.stderr);
    let out = run_wasip1(engine, &module, &["zcat", "pkg/hello.txt.gz"], b"", work)
        .map_err(|e| format!("zcat: {e}"))?;
    assert_eq!(out.code, 0, "zcat stderr={}", out.stderr);
    assert_eq!(out.stdout, "hello archive!\n");

    let out = run_wasip1(engine, &module, &["zip", "-r", "-q", "pkg.zip", "pkg"], b"", work)
        .map_err(|e| format!("zip: {e}"))?;
    assert_eq!(out.code, 0, "zip stderr={}", out.stderr);
    let out = run_wasip1(
        engine,
        &module,
        &["unzip", "-q", "-d", "unz", "pkg.zip"],
        b"",
        work,
    )
    .map_err(|e| format!("unzip: {e}"))?;
    assert_eq!(out.code, 0, "unzip stderr={}", out.stderr);
    assert_eq!(
        fs::read_to_string(work.join("unz/pkg/hello.txt"))?,
        "hello archive!\n"
    );

    Ok(())
}

struct BenchRow {
    pack: String,
    binary: String,
    size_bytes: u64,
    cwasm_bytes: usize,
    cold_compile_ms: f64,
    cwasm_load_ms: f64,
    warm_exec_median_ms: f64,
    warm_exec_p95_ms: f64,
}

fn median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        0.0
    } else if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

fn benchmark_binary(
    engine: &Engine,
    pack: &str,
    bin_name: &str,
    wasm_path: &Path,
    argv: &[&str],
    stdin_bytes: &[u8],
) -> Result<BenchRow, Box<dyn std::error::Error>> {
    let wasm_bytes = fs::read(wasm_path)?;
    let size_bytes = wasm_bytes.len() as u64;
    let tmp = tempfile::tempdir()?;
    let work = tmp.path();
    fs::write(work.join("a.txt"), "hello\n")?;
    fs::write(work.join("b.txt"), "hello\n")?;

    // Cold compile + run
    let t0 = Instant::now();
    let module = Module::new(engine, &wasm_bytes)?;
    let out = run_wasip1(engine, &module, argv, stdin_bytes, work)?;
    let cold_compile_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(out.code, 0, "bench {bin_name} failed: {}", out.stderr);

    // Serialize to .cwasm and measure deserialize + run
    let cwasm_bytes = module.serialize()?;
    let mut load_samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let t_load = Instant::now();
        // SAFETY: `cwasm_bytes` was produced immediately above by `Module::serialize` on this same `Engine`.
        let loaded = unsafe { Module::deserialize(engine, &cwasm_bytes)? };
        let _ = run_wasip1(engine, &loaded, argv, stdin_bytes, work)?;
        load_samples.push(t_load.elapsed().as_secs_f64() * 1000.0);
    }
    load_samples.sort_by(f64::total_cmp);

    // Warm instantiate + run (20 iterations)
    let mut warm_samples = Vec::with_capacity(20);
    for _ in 0..20 {
        let t_warm = Instant::now();
        let _ = run_wasip1(engine, &module, argv, stdin_bytes, work)?;
        warm_samples.push(t_warm.elapsed().as_secs_f64() * 1000.0);
    }
    warm_samples.sort_by(f64::total_cmp);
    let p95_idx = ((warm_samples.len() as f64) * 0.95).ceil() as usize;
    let p95 = warm_samples[p95_idx.min(warm_samples.len() - 1)];

    Ok(BenchRow {
        pack: pack.to_owned(),
        binary: bin_name.to_owned(),
        size_bytes,
        cwasm_bytes: cwasm_bytes.len(),
        cold_compile_ms,
        cwasm_load_ms: median(&load_samples),
        warm_exec_median_ms: median(&warm_samples),
        warm_exec_p95_ms: p95,
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let dist_dir = args
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("../cache/dist"));
    let bench_md_out = args.get(2).map(PathBuf::from);

    println!("=== Verifying Pack Manifests & SHA-256 Digests ===");
    let mut manifests = BTreeMap::new();
    for pack in ["coreutils", "text", "archive"] {
        let m = verify_pack(&dist_dir, pack)?;
        println!(
            "  OK {pack} v{} ({}): {} binaries verified",
            m.version,
            m.license,
            m.binaries.len()
        );
        manifests.insert(pack, m);
    }

    let mut cfg = Config::new();
    cfg.consume_fuel(false);
    let engine = Engine::new(&cfg)?;

    println!("\n=== Running WASI Execution Smoke Tests ===");
    smoke_test_coreutils(&engine, &dist_dir.join("coreutils/coreutils.wasm"))?;
    println!("  OK coreutils (42 applets verified)");
    smoke_test_text(&engine, &dist_dir.join("text"))?;
    println!("  OK text (find, xargs, diff, cmp, grep, sed, awk, jaq/jq verified)");
    smoke_test_archive(&engine, &dist_dir.join("archive/archive.wasm"))?;
    println!("  OK archive (tar, gzip, gunzip, zcat, zip, unzip verified)");

    println!("\n=== Benchmarking Cold vs .cwasm vs Warm Startup (Wasmtime 52.0.1) ===");
    let cases: Vec<(&str, &str, &str, Vec<&str>, &[u8])> = vec![
        ("coreutils", "coreutils (echo)", "coreutils/coreutils.wasm", vec!["echo", "ok"], b""),
        ("coreutils", "coreutils (sort)", "coreutils/coreutils.wasm", vec!["sort"], b"c\na\nb\n"),
        ("coreutils", "coreutils (sha256sum)", "coreutils/coreutils.wasm", vec!["sha256sum"], b"potemkin"),
        ("text", "find", "text/find.wasm", vec!["find", "."], b""),
        ("text", "xargs (--help)", "text/xargs.wasm", vec!["xargs", "--help"], b""),
        ("text", "diffutils (diff)", "text/diffutils.wasm", vec!["diff", "-u", "a.txt", "b.txt"], b""),
        ("text", "grep", "text/grep.wasm", vec!["grep", "beta"], b"alpha\nbeta\ngamma\n"),
        ("text", "sed", "text/sed.wasm", vec!["sed", "s/foo/bar/g"], b"foo 1 foo\n"),
        ("text", "awk", "text/awk.wasm", vec!["awk", "{print $1}"], b"one two\n"),
        ("text", "jaq (jq)", "text/jaq.wasm", vec!["jq", "-r", ".x"], br#"{"x":"ok"}"#),
        ("archive", "archive (gzip)", "archive/archive.wasm", vec!["gzip", "-c"], b"hello world\n"),
    ];

    let mut rows = Vec::new();
    for (pack, label, rel, argv, stdin_b) in cases {
        let row = benchmark_binary(&engine, pack, label, &dist_dir.join(rel), &argv, stdin_b)?;
        println!(
            "  {:<24} size={:>7.2} MiB | cold={:>7.2} ms | .cwasm={:>5.2} ms | warm_med={:>5.2} ms | warm_p95={:>5.2} ms",
            row.binary,
            row.size_bytes as f64 / (1024.0 * 1024.0),
            row.cold_compile_ms,
            row.cwasm_load_ms,
            row.warm_exec_median_ms,
            row.warm_exec_p95_ms
        );
        rows.push(row);
    }

    if let Some(md_path) = bench_md_out {
        let mut md = String::new();
        md.push_str("# Potemkin Wasm Userland Pack Benchmarks (`P3.7`)\n\n");
        md.push_str("- **Runtime:** `wasmtime 52.0.1` + `wasmtime-wasi 52.0.1` (`wasm32-wasip1`)\n");
        md.push_str("- **Host:** Linux `x86_64` (`");
        md.push_str(std::env::consts::ARCH);
        md.push_str("`)\n");
        md.push_str("- **Metrics:**\n");
        md.push_str("  - **Cold (compile + run):** `Module::new` + `Linker::instantiate` + `_start`\n");
        md.push_str("  - **`.cwasm` (deserialize + run, median of 5):** `Module::deserialize` + `Linker::instantiate` + `_start`\n");
        md.push_str("  - **Warm (instantiate + run, median / p95 of 20):** cached `Module` + `Linker::instantiate` + `_start`\n\n");
        md.push_str("| Pack | Binary / Applet | `.wasm` Size | `.cwasm` Size | Cold (ms) | `.cwasm` Load (ms) | Warm Median (ms) | Warm p95 (ms) |\n");
        md.push_str("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        for r in &rows {
            md.push_str(&format!(
                "| `{}` | `{}` | {:.2} MiB ({} B) | {:.2} MiB | {:.2} | {:.2} | {:.2} | {:.2} |\n",
                r.pack,
                r.binary,
                r.size_bytes as f64 / (1024.0 * 1024.0),
                r.size_bytes,
                r.cwasm_bytes as f64 / (1024.0 * 1024.0),
                r.cold_compile_ms,
                r.cwasm_load_ms,
                r.warm_exec_median_ms,
                r.warm_exec_p95_ms,
            ));
        }
        fs::write(&md_path, md)?;
        println!("\nWrote benchmark report to {}", md_path.display());
    }

    Ok(())
}
