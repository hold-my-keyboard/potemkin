#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};

use potemkin_net::DefaultDenyPolicy;
use potemkin_packs::PackLoader;
use potemkin_runtime::proc::resolve_guest_env;
use potemkin_runtime::python_bridge::{mount_sitecustomize, python_default_env};
use potemkin_runtime::shell::ShellEngine;
use potemkin_runtime::{
    CancellationToken, CommandRegistry, ExecLimits, FdTable, ProcessContext,
    RuntimeTelemetryProvider, WasmEngine, WasmRunner,
};
use potemkin_vault::{EnvPolicy, SandboxVault};
use potemkin_vfs::{
    FileType, HostMount, HostMountMode, MemoryMount, OpenFlags, ProcessContextInfo,
    SystemTelemetryProvider, VfsMount, VfsPath, VirtualRoot,
};
use serde::{Deserialize, Serialize};

const PARITY_GUEST_SOURCE: &str = r#"
use std::fs;
use std::io::{self, Read};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let tag = args.get(1).map(String::as_str).unwrap_or("P");
    let cmd = args.get(2).map(String::as_str).unwrap_or("pipe");
    match cmd {
        "pipe" => {
            let mut input = String::new();
            io::stdin().read_to_string(&mut input).expect("read stdin");
            for line in input.lines() {
                println!("{tag}:{}", line.to_ascii_uppercase());
            }
        }
        "mutate" => {
            fs::write("/workspace/wasm_added.txt", b"wasm-created\n").expect("write wasm_added");
            fs::remove_file("/workspace/remove_me.txt").expect("remove remove_me");
            println!("{tag}:MUTATED");
        }
        other => {
            eprintln!("unknown parity subcommand: {other}");
            std::process::exit(2);
        }
    }
}
"#;

struct ParityGuests {
    wasip1: Vec<u8>,
    wasip2: Vec<u8>,
}

fn compile_parity_guests() -> &'static ParityGuests {
    static GUESTS: OnceLock<ParityGuests> = OnceLock::new();
    GUESTS.get_or_init(|| {
        let cache_dir = option_env!("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("potemkin_parity_golden_fixtures");
        std::fs::create_dir_all(&cache_dir).expect("create parity fixture cache dir");

        let src_path = cache_dir.join("parity_guest.rs");
        let existing = std::fs::read_to_string(&src_path).ok();
        if existing.as_deref() != Some(PARITY_GUEST_SOURCE) {
            std::fs::write(&src_path, PARITY_GUEST_SOURCE).expect("write parity_guest.rs");
        }

        let p1_path = cache_dir.join("parity_guest_p1.wasm");
        let p2_path = cache_dir.join("parity_guest_p2.wasm");
        compile_if_needed(&src_path, &p1_path, "wasm32-wasip1");
        compile_if_needed(&src_path, &p2_path, "wasm32-wasip2");

        ParityGuests {
            wasip1: std::fs::read(&p1_path).expect("read parity_guest_p1.wasm"),
            wasip2: std::fs::read(&p2_path).expect("read parity_guest_p2.wasm"),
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
        .expect("invoke rustc for parity wasm guest");
    assert!(status.success(), "rustc --target {target} failed");
    std::fs::rename(&tmp, out).expect("rename compiled parity wasm guest");
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WorkspaceEntrySnapshot {
    path: String,
    kind: String,
    size: u64,
    text: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ParityTranscriptSnapshot {
    schema_version: u32,
    exit_code: i32,
    stdout: String,
    stderr: String,
    workspace_tree: Vec<WorkspaceEntrySnapshot>,
}

fn fixtures_parity_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("parity")
}

fn pack_dist_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packs")
        .join("cache")
        .join("dist")
}

fn assert_matches_golden(fixture_name: &str, actual: &ParityTranscriptSnapshot) {
    assert!(
        !actual.stdout.contains("\r\n"),
        "stdout must use LF, never CRLF: {:?}",
        actual.stdout
    );
    assert!(
        !actual.stderr.contains("\r\n"),
        "stderr must use LF, never CRLF: {:?}",
        actual.stderr
    );

    // Ensure zero host username or host temp/manifest path leakage in outputs.
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    assert!(!actual.stdout.contains(manifest_dir));
    assert!(!actual.stderr.contains(manifest_dir));

    let path = fixtures_parity_dir().join(format!("{fixture_name}.json"));
    if std::env::var("POTEMKIN_UPDATE_PARITY").as_deref() == Ok("1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut json = serde_json::to_string_pretty(actual).unwrap();
        json.push('\n');
        std::fs::write(&path, json).unwrap();
        return;
    }

    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "missing golden fixture {}: {e} (run with POTEMKIN_UPDATE_PARITY=1 to generate)",
            path.display()
        )
    });
    let expected: ParityTranscriptSnapshot = serde_json::from_str(&raw).unwrap();
    assert_eq!(actual.schema_version, expected.schema_version);
    assert_eq!(actual.exit_code, expected.exit_code, "exit_code mismatch");
    assert_eq!(actual.stdout, expected.stdout, "stdout parity mismatch");
    assert_eq!(actual.stderr, expected.stderr, "stderr parity mismatch");
    assert_eq!(
        actual.workspace_tree, expected.workspace_tree,
        "workspace_tree parity mismatch"
    );
}

fn seed_file(mount: &dyn VfsMount, path: &str, bytes: &[u8]) {
    let vp = VfsPath::new(path).unwrap();
    if let Some(parent) = vp.parent()
        && parent != VfsPath::root()
    {
        let mut cur = VfsPath::root();
        for seg in parent.as_str().split('/').filter(|s| !s.is_empty()) {
            cur = cur.join(seg).unwrap();
            if mount.stat(&cur, false).is_err() {
                mount.mkdir(&cur, 0o755).unwrap();
                mount.set_owner(&cur, 1000, 1000).unwrap();
            }
        }
    }
    let mut f = mount
        .open(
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
    mount.set_owner(&vp, 1000, 1000).unwrap();
}

fn read_vfs_text(mount: &dyn VfsMount, path: &str) -> String {
    let mut f = mount
        .open(
            &VfsPath::new(path).unwrap(),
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

fn collect_workspace_tree(mount: &dyn VfsMount) -> Vec<WorkspaceEntrySnapshot> {
    fn walk(mount: &dyn VfsMount, dir: &VfsPath, out: &mut Vec<WorkspaceEntrySnapshot>) {
        let mut entries = mount.read_dir(dir).unwrap();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let child = dir.join(&entry.name).unwrap();
            let meta = mount.stat(&child, false).unwrap();
            let (kind, text) = match meta.file_type {
                FileType::File => (
                    "File".to_owned(),
                    Some(read_vfs_text(mount, child.as_str())),
                ),
                FileType::Dir => ("Dir".to_owned(), None),
                FileType::Symlink => ("Symlink".to_owned(), Some(mount.readlink(&child).unwrap())),
                other => (format!("{other:?}"), None),
            };
            out.push(WorkspaceEntrySnapshot {
                path: child.as_str().to_owned(),
                kind,
                size: if meta.file_type == FileType::Dir {
                    0
                } else {
                    meta.len
                },
                text,
            });
            if meta.file_type == FileType::Dir {
                walk(mount, &child, out);
            }
        }
    }

    let mut out = Vec::new();
    walk(mount, &VfsPath::root(), &mut out);
    out
}

struct ParitySandbox {
    shell: ShellEngine,
    ctx: ProcessContext,
    vfs: Arc<VirtualRoot>,
    workspace: Arc<MemoryMount>,
    registry: Arc<CommandRegistry>,
    _cache_dir: Option<tempfile::TempDir>,
}

fn setup_base_parity_sandbox(
    limits: ExecLimits,
    packs: &[&str],
    enable_python_env: bool,
) -> ParitySandbox {
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(
        VirtualRoot::faux_linux(
            "parity",
            Arc::clone(&telemetry) as Arc<dyn SystemTelemetryProvider>,
        )
        .unwrap(),
    );

    let workspace = Arc::new(MemoryMount::with_quotas(1024 * 1024, 1024));
    workspace.set_owner(&VfsPath::root(), 1000, 1000).unwrap();
    vfs.mount(VfsPath::new("/workspace").unwrap(), workspace.clone())
        .unwrap();

    let registry = Arc::new(CommandRegistry::new());
    let cache_dir = if packs.is_empty() {
        None
    } else {
        let dir = tempfile::tempdir().unwrap();
        let engine = WasmEngine::with_cache(Some(dir.path()), 64).unwrap();
        let loader =
            PackLoader::with_cache_dir(dir.path()).with_worker_threads(limits.worker_threads);
        let dist_dir = pack_dist_dir();
        for pack_name in packs {
            let pdir = dist_dir.join(pack_name);
            let manifest_bytes = std::fs::read(pdir.join("manifest.json")).unwrap();
            let manifest = PackLoader::parse_manifest(&manifest_bytes).unwrap();
            loader
                .load_from_dir(&pdir, &manifest, &engine, &vfs, &registry)
                .unwrap();
        }
        if packs.contains(&"python") {
            mount_sitecustomize(&vfs).unwrap();
        }
        Some(dir)
    };

    let vault = Arc::new(SandboxVault::new());
    let mut policy = EnvPolicy::new("parity");
    if enable_python_env {
        for (k, v) in python_default_env("parity") {
            policy = policy.env(k, v);
        }
    }
    let env = resolve_guest_env("parity", Some(&policy), &vault, &BTreeMap::new()).unwrap();

    let shell = ShellEngine::with_registry(Arc::clone(&registry)).with_telemetry(telemetry);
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

    ParitySandbox {
        shell,
        ctx,
        vfs,
        workspace,
        registry,
        _cache_dir: cache_dir,
    }
}

#[tokio::test]
async fn parity_shell_builtins_sudo_telemetry_wasm_and_vfs() {
    let guests = compile_parity_guests();
    let limits = ExecLimits::default();
    let sb = setup_base_parity_sandbox(limits.clone(), &[], false);

    // Mount ReadOnly and ReadWrite HostMounts to confirm deterministic telemetry + behavior.
    let host_tmp = tempfile::tempdir().unwrap();
    let ro_dir = host_tmp.path().join("ro");
    let rw_dir = host_tmp.path().join("rw");
    std::fs::create_dir_all(&ro_dir).unwrap();
    std::fs::create_dir_all(&rw_dir).unwrap();
    std::fs::write(ro_dir.join("ro.txt"), b"readonly-host-seed\n").unwrap();
    let ro_mount = Arc::new(HostMount::open_path(&ro_dir, HostMountMode::ReadOnly).unwrap());
    let rw_mount = Arc::new(HostMount::open_path(&rw_dir, HostMountMode::ReadWrite).unwrap());
    sb.vfs
        .mount(VfsPath::new("/mnt/ro").unwrap(), ro_mount)
        .unwrap();
    sb.vfs
        .mount(VfsPath::new("/mnt/rw").unwrap(), rw_mount.clone())
        .unwrap();

    seed_file(sb.workspace.as_ref(), "/seed.txt", b"alpha\nbeta\n");
    seed_file(sb.workspace.as_ref(), "/remove_me.txt", b"obsolete\n");

    let runner = WasmRunner::new(WasmEngine::new().unwrap(), limits.worker_threads);
    sb.registry
        .register_wasm("parity_wasm_p1", guests.wasip1.clone(), runner.clone());
    sb.registry
        .register_wasm("parity_wasm_p2", guests.wasip2.clone(), runner);

    let out = sb
        .shell
        .eval(
            &sb.ctx,
            r#"
set -e
uname -a
id
sudo id
sudo -l
df
lsblk
while IFS= read -r line; do
    printf 'OS:%s\n' "$line"
done < /etc/os-release
while IFS= read -r line; do
    printf 'RO:%s\n' "$line"
done < /mnt/ro/ro.txt
printf 'rw-written\n' > /mnt/rw/rw.txt
while IFS= read -r line; do
    printf 'RW:%s\n' "$line"
done < /mnt/rw/rw.txt
printf 'ARITH=%d\n' $((6 * 7))
parity_wasm_p1 P1 pipe <<'EOF' | parity_wasm_p2 P2 pipe
hello
world
EOF
printf 'updated-seed\n' > /workspace/seed.txt
printf 'created-by-shell\n' > /workspace/shell_added.txt
parity_wasm_p1 P1 mutate
"#,
        )
        .await
        .unwrap();

    let snapshot = ParityTranscriptSnapshot {
        schema_version: 1,
        exit_code: out.status.code(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
        workspace_tree: collect_workspace_tree(sb.workspace.as_ref()),
    };
    assert_matches_golden("shell_faux_linux_and_vfs", &snapshot);

    assert_eq!(
        read_vfs_text(sb.workspace.as_ref(), "/seed.txt"),
        "updated-seed\n"
    );
    assert_eq!(
        read_vfs_text(sb.workspace.as_ref(), "/shell_added.txt"),
        "created-by-shell\n"
    );
    assert_eq!(
        read_vfs_text(sb.workspace.as_ref(), "/wasm_added.txt"),
        "wasm-created\n"
    );
    assert!(
        sb.workspace
            .stat(&VfsPath::new("/remove_me.txt").unwrap(), false)
            .is_err()
    );
    assert_eq!(
        std::fs::read_to_string(rw_dir.join("rw.txt")).unwrap(),
        "rw-written\n"
    );
}

#[tokio::test]
async fn parity_coreutils_and_text_pack_pipeline() {
    let dist_dir = pack_dist_dir();
    if !dist_dir.join("coreutils").join("manifest.json").exists()
        || !dist_dir.join("text").join("manifest.json").exists()
    {
        eprintln!(
            "SKIPPED P5.8 coreutils/text parity: packs not built at {}",
            dist_dir.display()
        );
        return;
    }

    let sb = setup_base_parity_sandbox(ExecLimits::default(), &["coreutils", "text"], false);

    seed_file(
        sb.workspace.as_ref(),
        "/in/a.json",
        br#"{"kind":"alpha","n":1}
{"kind":"beta","n":2}
"#,
    );
    seed_file(
        sb.workspace.as_ref(),
        "/in/b.json",
        br#"{"kind":"beta","n":2}
{"kind":"gamma","n":3}
"#,
    );
    seed_file(sb.workspace.as_ref(), "/in/v1.txt", b"foo one\nshared\n");
    seed_file(sb.workspace.as_ref(), "/in/v2.txt", b"foo two\nshared\n");
    seed_file(sb.workspace.as_ref(), "/in/to_delete.txt", b"bye\n");

    let out = sb
        .shell
        .eval(
            &sb.ctx,
            r#"
set -e
mkdir -p /workspace/out
find /workspace/in -type f -name '*.json' | xargs grep -h '"kind"' | sort | uniq | jq -r '.kind'
cp /workspace/in/v1.txt /workspace/out/copy.txt
mv /workspace/out/copy.txt /workspace/out/moved.txt
rm /workspace/in/to_delete.txt
sed 's/foo/bar/g' /workspace/in/v1.txt | head -n 1
printf 'potemkin-parity' | base64 | base64 -d
printf '\n'
sha256sum /workspace/in/v1.txt
set +e
diff /workspace/in/v1.txt /workspace/in/v2.txt
printf 'DIFF_RC=%d\n' $?
set -e
cat /etc/hostname
"#,
        )
        .await
        .unwrap();

    let snapshot = ParityTranscriptSnapshot {
        schema_version: 1,
        exit_code: out.status.code(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
        workspace_tree: collect_workspace_tree(sb.workspace.as_ref()),
    };
    assert_matches_golden("coreutils_text_pipeline", &snapshot);

    assert_eq!(
        read_vfs_text(sb.workspace.as_ref(), "/out/moved.txt"),
        "foo one\nshared\n"
    );
    assert!(
        sb.workspace
            .stat(&VfsPath::new("/in/to_delete.txt").unwrap(), false)
            .is_err()
    );
}

#[tokio::test]
async fn parity_python3_bash_subprocess_and_vfs() {
    let dist_dir = pack_dist_dir();
    if !dist_dir.join("coreutils").join("manifest.json").exists()
        || !dist_dir.join("text").join("manifest.json").exists()
        || !dist_dir.join("python").join("manifest.json").exists()
    {
        eprintln!(
            "SKIPPED P5.8 python3 parity: packs not built at {}",
            dist_dir.display()
        );
        return;
    }

    let sb = setup_base_parity_sandbox(
        ExecLimits::default(),
        &["coreutils", "text", "python"],
        true,
    );

    seed_file(sb.workspace.as_ref(), "/seed.txt", b"before\n");
    seed_file(sb.workspace.as_ref(), "/remove_me.txt", b"remove\n");

    let py_script = r#"
import hashlib, json, os, subprocess, sys

lines = [line.strip() for line in sys.stdin if line.strip()]
grep_res = subprocess.run(
    ["grep", "beta"],
    input="\n".join(lines) + "\n",
    text=True,
    capture_output=True,
    check=True,
)
with open("/workspace/seed.txt", "w", encoding="utf-8") as f:
    f.write("after-python\n")
os.remove("/workspace/remove_me.txt")
report = {
    "cwd": os.getcwd(),
    "platform": sys.platform,
    "matched": grep_res.stdout.strip(),
    "sha256": hashlib.sha256(b"potemkin-python-parity").hexdigest(),
}
encoded = json.dumps(report, sort_keys=True)
with open("/workspace/py_report.json", "w", encoding="utf-8") as f:
    f.write(encoded + "\n")
print(encoded)
"#;

    let root_ctx = ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    };
    let mut f = sb
        .vfs
        .open_with_ctx(
            &root_ctx,
            &VfsPath::new("/tmp/parity_job.py").unwrap(),
            OpenFlags {
                write: true,
                create: true,
                truncate: true,
                mode: 0o644,
                ..Default::default()
            },
        )
        .unwrap();
    f.write(py_script.as_bytes()).unwrap();
    f.flush().unwrap();

    let out = sb
        .shell
        .eval(
            &sb.ctx,
            r#"
set -e
printf 'alpha\nbeta\ngamma\n' | python3 /tmp/parity_job.py
cat /workspace/py_report.json
"#,
        )
        .await
        .unwrap();

    let snapshot = ParityTranscriptSnapshot {
        schema_version: 1,
        exit_code: out.status.code(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
        workspace_tree: collect_workspace_tree(sb.workspace.as_ref()),
    };
    assert_matches_golden("python3_parity", &snapshot);

    assert_eq!(
        read_vfs_text(sb.workspace.as_ref(), "/seed.txt"),
        "after-python\n"
    );
    assert!(
        sb.workspace
            .stat(&VfsPath::new("/remove_me.txt").unwrap(), false)
            .is_err()
    );
}
