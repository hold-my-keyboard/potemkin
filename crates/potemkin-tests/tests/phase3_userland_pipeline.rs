#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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
    HostMount, HostMountMode, OpenFlags, ProcessContextInfo, SystemTelemetryProvider, VfsMount,
    VfsPath, VirtualRoot,
};

fn pack_dist_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packs")
        .join("cache")
        .join("dist")
}

fn packs_available(dist_dir: &Path) -> bool {
    dist_dir.join("coreutils").join("manifest.json").exists()
        && dist_dir.join("text").join("manifest.json").exists()
        && dist_dir.join("archive").join("manifest.json").exists()
}

struct PackSandbox {
    shell: ShellEngine,
    ctx: ProcessContext,
    vfs: Arc<VirtualRoot>,
    rw_ws: Arc<HostMount>,
    rw_dir: tempfile::TempDir,
    _cache_dir: tempfile::TempDir,
}

fn setup_pack_sandbox(dist_dir: &Path) -> PackSandbox {
    let limits = ExecLimits::default();
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(
        VirtualRoot::faux_linux(
            "alice",
            Arc::clone(&telemetry) as Arc<dyn SystemTelemetryProvider>,
        )
        .unwrap(),
    );

    let rw_dir = tempfile::tempdir().unwrap();
    let rw_ws = Arc::new(HostMount::open_path(rw_dir.path(), HostMountMode::ReadWrite).unwrap());
    vfs.mount(VfsPath::new("/workspace").unwrap(), rw_ws.clone())
        .unwrap();

    let cache_dir = tempfile::tempdir().unwrap();
    let wasm_engine = WasmEngine::with_cache(Some(cache_dir.path()), 64).unwrap();
    let registry = Arc::new(CommandRegistry::new());
    let loader = PackLoader::with_cache_dir(cache_dir.path()).with_worker_threads(2);

    for pack_name in ["coreutils", "text", "archive"] {
        let pdir = dist_dir.join(pack_name);
        let manifest_bytes = std::fs::read(pdir.join("manifest.json")).unwrap();
        let manifest = PackLoader::parse_manifest(&manifest_bytes).unwrap();
        let report = loader
            .load_from_dir_with_report(&pdir, &manifest, &wasm_engine, &vfs, &registry)
            .unwrap();
        assert_eq!(report.pack_id, pack_name);
        assert!(
            !report.registered_commands.is_empty(),
            "pack {pack_name} registered zero commands"
        );
    }

    let vault = Arc::new(SandboxVault::new());
    let policy = EnvPolicy::new("alice");
    let env = resolve_guest_env("alice", Some(&policy), &vault, &BTreeMap::new()).unwrap();

    let shell = ShellEngine::with_registry(registry).with_telemetry(telemetry);
    let ctx = ProcessContext {
        pid: 10,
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

    PackSandbox {
        shell,
        ctx,
        vfs,
        rw_ws,
        rw_dir,
        _cache_dir: cache_dir,
    }
}

fn seed_file(vfs: &VirtualRoot, path: &str, bytes: &[u8]) {
    let root_ctx = ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    };
    let vp = VfsPath::new(path).unwrap();
    if let Some(parent) = vp.parent() {
        ensure_dir(vfs, &root_ctx, &parent);
    }
    let mut f = vfs
        .open_with_ctx(
            &root_ctx,
            &vp,
            OpenFlags {
                write: true,
                create: true,
                truncate: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
    f.write(bytes).unwrap();
    f.flush().unwrap();
    vfs.set_owner_with_ctx(&root_ctx, &vp, 1000, 1000).unwrap();
}

fn ensure_dir(vfs: &VirtualRoot, ctx: &ProcessContextInfo, dir: &VfsPath) {
    if dir.as_str() == "/" {
        return;
    }
    let mut cur = VfsPath::root();
    for seg in dir.as_str().split('/').filter(|s| !s.is_empty()) {
        cur = cur.join(seg).unwrap();
        if vfs.stat_with_ctx(ctx, &cur, true).is_err() {
            vfs.mkdir_with_ctx(ctx, &cur, 0o755).unwrap();
            vfs.set_owner_with_ctx(ctx, &cur, 1000, 1000).unwrap();
        }
    }
}

fn read_mount_text(mount: &dyn VfsMount, rel_path: &str) -> String {
    let mut f = mount
        .open(
            &VfsPath::new(rel_path).unwrap(),
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(out).unwrap()
}

#[tokio::test]
async fn p3_8_pure_wasm_find_xargs_grep_sort_uniq_jq_pipeline() {
    let dist_dir = pack_dist_dir();
    if !packs_available(&dist_dir) {
        eprintln!(
            "SKIPPED P3.8: packs not built at {} (missing coreutils/text/archive manifest.json)",
            dist_dir.display()
        );
        return;
    }

    let sb = setup_pack_sandbox(&dist_dir);

    seed_file(
        &sb.vfs,
        "/workspace/data/a/one.json",
        br#"{"kind":"alpha","n":1}
{"kind":"beta","n":2}
{"other":"skip"}
"#,
    );
    seed_file(
        &sb.vfs,
        "/workspace/data/b/two.json",
        br#"{"kind":"beta","n":2}
{"kind":"gamma","n":4}
"#,
    );
    seed_file(
        &sb.vfs,
        "/workspace/data/b/ignored.txt",
        br#"{"kind":"should_not_match","n":99}
"#,
    );
    seed_file(
        &sb.vfs,
        "/workspace/data/c/sub/three.json",
        br#"{"kind":"delta","n":6}
"#,
    );

    // Confirm all pipeline tools resolve inside the virtual Wasm root (/usr/bin/*), zero host bins.
    let which_out = sb
        .shell
        .eval(&sb.ctx, "which find grep sort uniq jq")
        .await
        .unwrap();
    assert!(which_out.status.is_success());
    let which_lines: Vec<&str> = std::str::from_utf8(&which_out.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(
        which_lines,
        [
            "/usr/bin/find",
            "/usr/bin/grep",
            "/usr/bin/sort",
            "/usr/bin/uniq",
            "/usr/bin/jq"
        ]
    );

    // Execute the full Phase 3 gate pipeline: find | xargs grep | sort | uniq | jq
    let out = sb
        .shell
        .eval(
            &sb.ctx,
            r#"find /workspace/data -type f -name '*.json' | xargs grep -h '"kind"' | sort | uniq | jq -r '.kind'"#,
        )
        .await
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.is_success(),
        "P3.8 pipeline failed with {:?}, stderr: {stderr}",
        out.status
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, ["alpha", "beta", "delta", "gamma"]);
}

#[tokio::test]
async fn coreutils_text_and_archive_roundtrip_over_rw_mount() {
    let dist_dir = pack_dist_dir();
    if !packs_available(&dist_dir) {
        eprintln!(
            "SKIPPED P3.8 roundtrip: packs not built at {} (missing coreutils/text/archive manifest.json)",
            dist_dir.display()
        );
        return;
    }

    let sb = setup_pack_sandbox(&dist_dir);

    seed_file(
        &sb.vfs,
        "/workspace/in/lines.txt",
        b"line1\nline2\nline3\nline4\nline5\nline6\n",
    );
    seed_file(&sb.vfs, "/workspace/in/v1.txt", b"foo one\nshared\n");
    seed_file(&sb.vfs, "/workspace/in/v2.txt", b"foo two\nshared\n");
    seed_file(&sb.vfs, "/workspace/in/csv.txt", b"a,10\nb,20\nc,30\n");

    let out = sb
        .shell
        .eval(
            &sb.ctx,
            r#"
            set -e
            mkdir -p /workspace/work/src /workspace/work/extracted /workspace/work/unzipped
            cp /workspace/in/lines.txt /workspace/work/src/copied.txt
            cp /workspace/in/v1.txt /workspace/work/src/temp.txt
            mv /workspace/work/src/temp.txt /workspace/work/src/moved.txt
            cp /workspace/work/src/moved.txt /workspace/work/src/to_delete.txt
            rm /workspace/work/src/to_delete.txt

            head_val=$(head -n 2 /workspace/work/src/copied.txt | tr '\n' ',')
            tail_val=$(tail -n 2 /workspace/work/src/copied.txt | tr '\n' ',')
            wc_val=$(wc -l < /workspace/work/src/copied.txt | tr -d ' ')
            cut_val=$(cut -d, -f2 /workspace/in/csv.txt | tr '\n' '+')
            upper_val=$(printf "hello" | tr 'a-z' 'A-Z')
            sha_val=$(sha256sum /workspace/in/v1.txt | cut -d' ' -f1)
            b64_rt=$(printf "potemkin-wasm" | base64 | base64 -d)
            sed_val=$(sed 's/foo/bar/g' /workspace/in/v1.txt | head -n 1)
            awk_sum=$(awk -F, '{sum += $2} END {print sum}' /workspace/in/csv.txt)

            set +e
            diff -u /workspace/in/v1.txt /workspace/in/v2.txt > /workspace/work/v.diff
            diff_rc=$?
            set -e

            # Archive roundtrips: tar -czf/-xzf, gzip/gunzip, zip/unzip
            tar -czf /workspace/work/bundle.tar.gz -C /workspace/work src
            tar -xzf /workspace/work/bundle.tar.gz -C /workspace/work/extracted

            cp /workspace/in/v1.txt /workspace/work/gz_sample.txt
            gzip /workspace/work/gz_sample.txt
            gunzip /workspace/work/gz_sample.txt.gz

            zip -r /workspace/work/bundle.zip /workspace/work/src
            unzip -q /workspace/work/bundle.zip -d /workspace/work/unzipped

            echo "HEAD=$head_val"
            echo "TAIL=$tail_val"
            echo "WC=$wc_val"
            echo "CUT=$cut_val"
            echo "TR=$upper_val"
            echo "SHA_LEN=${#sha_val}"
            echo "B64=$b64_rt"
            echo "SED=$sed_val"
            echo "AWK=$awk_sum"
            echo "DIFF_RC=$diff_rc"
            "#,
        )
        .await
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.is_success(),
        "coreutils/text/archive roundtrip failed with {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );

    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines.contains(&"HEAD=line1,line2,"), "stdout: {stdout}");
    assert!(lines.contains(&"TAIL=line5,line6,"), "stdout: {stdout}");
    assert!(lines.contains(&"WC=6"), "stdout: {stdout}");
    assert!(lines.contains(&"CUT=10+20+30+"), "stdout: {stdout}");
    assert!(lines.contains(&"TR=HELLO"), "stdout: {stdout}");
    assert!(lines.contains(&"SHA_LEN=64"), "stdout: {stdout}");
    assert!(lines.contains(&"B64=potemkin-wasm"), "stdout: {stdout}");
    assert!(lines.contains(&"SED=bar one"), "stdout: {stdout}");
    assert!(lines.contains(&"AWK=60"), "stdout: {stdout}");
    assert!(lines.contains(&"DIFF_RC=1"), "stdout: {stdout}");

    // Verify diff output, tar extraction, gunzip restoration, and unzip extraction on RW mount.
    let v_diff = read_mount_text(sb.rw_ws.as_ref(), "/work/v.diff");
    assert!(v_diff.contains("-foo one") && v_diff.contains("+foo two"));

    let tar_extracted = read_mount_text(sb.rw_ws.as_ref(), "/work/extracted/src/moved.txt");
    assert_eq!(tar_extracted, "foo one\nshared\n");

    let gunzipped = read_mount_text(sb.rw_ws.as_ref(), "/work/gz_sample.txt");
    assert_eq!(gunzipped, "foo one\nshared\n");

    // Verify unzip restored copied.txt under /workspace/work/unzipped
    let unzip_find = sb
        .shell
        .eval(
            &sb.ctx,
            "find /workspace/work/unzipped -type f -name 'copied.txt'",
        )
        .await
        .unwrap();
    assert!(unzip_find.status.is_success());
    assert!(
        String::from_utf8_lossy(&unzip_find.stdout).contains("copied.txt"),
        "unzipped copied.txt missing: {}",
        String::from_utf8_lossy(&unzip_find.stdout)
    );

    // Verify HostMount(ReadWrite) persisted created archives and diff to the host directory.
    assert!(sb.rw_dir.path().join("work/bundle.tar.gz").is_file());
    assert!(sb.rw_dir.path().join("work/bundle.zip").is_file());
    assert!(sb.rw_dir.path().join("work/v.diff").is_file());
}
