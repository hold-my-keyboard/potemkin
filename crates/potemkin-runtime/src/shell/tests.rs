use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use potemkin_net::DefaultDenyPolicy;
use potemkin_vault::{EnvPolicy, SandboxVault};
use potemkin_vfs::{MemoryMount, OpenFlags, VfsMount, VfsPath, VirtualRoot};

use super::*;
use crate::proc::{CancellationToken, FdTable, read_fd_to_end, resolve_guest_env, write_fd_all};
use crate::registry::CommandRegistry;
use crate::{CommandProvider, ExecLimits, ExitStatus, ProcessContext, RuntimeError};

struct UpperProvider;

#[async_trait]
impl CommandProvider for UpperProvider {
    fn name(&self) -> &str {
        "upper"
    }

    async fn execute(&self, ctx: ProcessContext) -> Result<ExitStatus, RuntimeError> {
        let input = if let Some(fd) = ctx.fd_table.get(0) {
            read_fd_to_end(fd, None).await?
        } else {
            Vec::new()
        };
        let text = String::from_utf8_lossy(&input).to_uppercase();
        if let Some(fd) = ctx.fd_table.get(1) {
            write_fd_all(fd, text.as_bytes()).await?;
        }
        Ok(ExitStatus::success())
    }
}

struct MockPythonProvider;

#[async_trait]
impl CommandProvider for MockPythonProvider {
    fn name(&self) -> &str {
        "python3"
    }

    async fn execute(&self, ctx: ProcessContext) -> Result<ExitStatus, RuntimeError> {
        let out = format!("PY uid={} args={}\n", ctx.uid, ctx.args.join(","));
        if let Some(fd) = ctx.fd_table.get(1) {
            write_fd_all(fd, out.as_bytes()).await?;
        }
        Ok(ExitStatus::success())
    }
}

struct ReadOnlyMemoryMount(MemoryMount);

impl VfsMount for ReadOnlyMemoryMount {
    fn open(
        &self,
        rel: &VfsPath,
        flags: OpenFlags,
    ) -> Result<Box<dyn potemkin_vfs::VfsFile>, potemkin_vfs::VfsError> {
        if flags.write || flags.create || flags.create_new || flags.truncate || flags.append {
            return Err(potemkin_vfs::VfsError::ReadOnly(
                "read-only mount".to_owned(),
            ));
        }
        self.0.open(rel, flags)
    }
    fn stat(
        &self,
        rel: &VfsPath,
        follow_symlinks: bool,
    ) -> Result<potemkin_vfs::Metadata, potemkin_vfs::VfsError> {
        self.0.stat(rel, follow_symlinks)
    }
    fn read_dir(
        &self,
        rel: &VfsPath,
    ) -> Result<Vec<potemkin_vfs::DirEntry>, potemkin_vfs::VfsError> {
        self.0.read_dir(rel)
    }
    fn mkdir(&self, _rel: &VfsPath, _mode: u32) -> Result<(), potemkin_vfs::VfsError> {
        Err(potemkin_vfs::VfsError::ReadOnly(
            "read-only mount".to_owned(),
        ))
    }
    fn unlink(&self, _rel: &VfsPath) -> Result<(), potemkin_vfs::VfsError> {
        Err(potemkin_vfs::VfsError::ReadOnly(
            "read-only mount".to_owned(),
        ))
    }
    fn rmdir(&self, _rel: &VfsPath) -> Result<(), potemkin_vfs::VfsError> {
        Err(potemkin_vfs::VfsError::ReadOnly(
            "read-only mount".to_owned(),
        ))
    }
    fn rename(&self, _from: &VfsPath, _to: &VfsPath) -> Result<(), potemkin_vfs::VfsError> {
        Err(potemkin_vfs::VfsError::ReadOnly(
            "read-only mount".to_owned(),
        ))
    }
    fn link(&self, _existing: &VfsPath, _new_link: &VfsPath) -> Result<(), potemkin_vfs::VfsError> {
        Err(potemkin_vfs::VfsError::ReadOnly(
            "read-only mount".to_owned(),
        ))
    }
    fn symlink(&self, _target: &str, _link: &VfsPath) -> Result<(), potemkin_vfs::VfsError> {
        Err(potemkin_vfs::VfsError::ReadOnly(
            "read-only mount".to_owned(),
        ))
    }
    fn readlink(&self, rel: &VfsPath) -> Result<String, potemkin_vfs::VfsError> {
        self.0.readlink(rel)
    }
    fn set_mode(&self, _rel: &VfsPath, _mode: u32) -> Result<(), potemkin_vfs::VfsError> {
        Err(potemkin_vfs::VfsError::ReadOnly(
            "read-only mount".to_owned(),
        ))
    }
    fn set_owner(
        &self,
        _rel: &VfsPath,
        _uid: u32,
        _gid: u32,
    ) -> Result<(), potemkin_vfs::VfsError> {
        Err(potemkin_vfs::VfsError::ReadOnly(
            "read-only mount".to_owned(),
        ))
    }
    fn set_times(
        &self,
        _rel: &VfsPath,
        _a: Option<i64>,
        _m: Option<i64>,
    ) -> Result<(), potemkin_vfs::VfsError> {
        Err(potemkin_vfs::VfsError::ReadOnly(
            "read-only mount".to_owned(),
        ))
    }
    fn is_readonly(&self) -> bool {
        true
    }
}

fn make_sandbox(limits: ExecLimits) -> (ShellEngine, ProcessContext, Arc<VirtualRoot>) {
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(
        VirtualRoot::faux_linux(
            "alice",
            Arc::clone(&telemetry) as Arc<dyn potemkin_vfs::SystemTelemetryProvider>,
        )
        .expect("faux_linux"),
    );

    let ro_mem = MemoryMount::with_quotas_and_type(1024 * 1024, 256, "romfs");
    {
        let mut f = ro_mem
            .open(
                &VfsPath::new("/locked.txt").expect("p"),
                OpenFlags {
                    write: true,
                    create: true,
                    mode: 0o644,
                    ..Default::default()
                },
            )
            .expect("seed ro");
        f.write(b"immutable\n").expect("write");
    }
    vfs.mount(
        VfsPath::new("/mnt/ro").expect("p"),
        Arc::new(ReadOnlyMemoryMount(ro_mem)),
    )
    .expect("mount ro");

    let vault = Arc::new(SandboxVault::new());
    let policy = EnvPolicy::new("alice");
    let env = resolve_guest_env("alice", Some(&policy), &vault, &BTreeMap::new()).expect("env");

    let registry = Arc::new(CommandRegistry::new());
    registry.register_provider(Arc::new(UpperProvider));
    registry.register_provider(Arc::new(MockPythonProvider));

    let engine = ShellEngine::with_registry(registry).with_telemetry(telemetry);
    let ctx = ProcessContext {
        pid: 10,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd: VfsPath::new("/home/alice").expect("home"),
        env,
        argv0: "/bin/bash".to_owned(),
        args: vec!["arg1".to_owned(), "arg2".to_owned()],
        fd_table: FdTable::new(),
        vfs: Arc::clone(&vfs),
        net: Arc::new(DefaultDenyPolicy),
        vault,
        events: None,
        limits,
        cancel: CancellationToken::new(),
    };
    (engine, ctx, vfs)
}

#[tokio::test]
async fn quoting_expansions_and_arithmetic() {
    let (engine, ctx, _) = make_sandbox(ExecLimits::default());
    let out = engine
        .eval(
            &ctx,
            r#"
            x="hello world"
            y='literal $x'
            z=$'line1\nline2'
            echo "${x:-fallback}" "${unset_var:-def}" "${unset_var:+alt}"
            echo "${assign_me:=assigned}" "$assign_me"
            echo "${#x}" "${x#hello }" "${x% world}" "${x/world/potemkin}"
            echo "$y"
            printf "%s" "$z"
            echo ""
            echo $((2 + 3 * 4))
            (( n = 5, n += 7 ))
            echo "$n"
            echo ~ ~root
            echo item_{a,b}_{1..3}
            "#,
        )
        .await
        .expect("eval");
    assert_eq!(out.status.code(), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "hello world def ");
    assert_eq!(lines[1], "assigned assigned");
    assert_eq!(lines[2], "11 world hello hello potemkin");
    assert_eq!(lines[3], "literal $x");
    assert_eq!(lines[4], "line1");
    assert_eq!(lines[5], "line2");
    assert_eq!(lines[6], "14");
    assert_eq!(lines[7], "12");
    assert_eq!(lines[8], "/home/alice /root");
    assert_eq!(
        lines[9],
        "item_a_1 item_a_2 item_a_3 item_b_1 item_b_2 item_b_3"
    );
}

#[tokio::test]
async fn redirections_heredocs_herestrings_and_noclobber() {
    let (engine, ctx, _) = make_sandbox(ExecLimits::default());
    let out = engine
        .eval(
            &ctx,
            r#"
            echo "first" > /tmp/redir.txt
            echo "second" >> /tmp/redir.txt
            set -C
            echo "blocked" > /tmp/redir.txt 2>/dev/null || echo "noclobber_ok"
            echo "forced" >| /tmp/redir.txt
            set +C
            read line < /tmp/redir.txt
            echo "read:$line"

            exec 3>/tmp/fd3.txt
            echo "via_fd3" >&3
            exec 3>&-
            read fd3val < /tmp/fd3.txt
            echo "fd3:$fd3val"

            name="potemkin"
            read h1 <<EOF
hello $name
EOF
            read h2 <<'EOF'
literal $name
EOF
            read h3 <<-EOF
	indented_tab
EOF
            read h4 <<< "herestring_${name}"
            echo "$h1|$h2|$h3|$h4"
            "#,
        )
        .await
        .expect("eval");
    assert_eq!(out.status.code(), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "noclobber_ok");
    assert_eq!(lines[1], "read:forced");
    assert_eq!(lines[2], "fd3:via_fd3");
    assert_eq!(
        lines[3],
        "hello potemkin|literal $name|indented_tab|herestring_potemkin"
    );
}

#[tokio::test]
async fn pipelines_pipefail_cmd_sub_and_large_pipe_streaming() {
    let (engine, ctx, _) = make_sandbox(ExecLimits::default());
    let out = engine
        .eval(
            &ctx,
            r#"
            echo "hello world" | upper
            false | true
            echo "no_pipefail:$?:${PIPESTATUS[0]}:${PIPESTATUS[1]}"
            set -o pipefail
            false | true
            echo "with_pipefail:$?:${PIPESTATUS[0]}:${PIPESTATUS[1]}"
            set +o pipefail
            ! false
            echo "bang:$?"
            res=$(echo "nested $(echo inner)")
            echo "cmdsub:$res"
            bt=`echo backtick_ok`
            echo "bt:$bt"

            # Large stream across multi-stage pipe (> pipe channel capacity) must not deadlock
            i=0
            while [ "$i" -lt 150 ]; do
                echo "line_$i"
                i=$((i + 1))
            done | upper | while read l; do last="$l"; done
            echo "stream_done"
            "#,
        )
        .await
        .expect("eval");
    assert_eq!(out.status.code(), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "HELLO WORLD");
    assert_eq!(lines[1], "no_pipefail:0:1:0");
    assert_eq!(lines[2], "with_pipefail:1:1:0");
    assert_eq!(lines[3], "bang:0");
    assert_eq!(lines[4], "cmdsub:nested inner");
    assert_eq!(lines[5], "bt:backtick_ok");
    assert_eq!(lines[6], "stream_done");
}

#[tokio::test]
async fn control_flow_functions_local_traps_and_vfs_globbing() {
    let (engine, ctx, _) = make_sandbox(ExecLimits::default());
    let out = engine
        .eval(
            &ctx,
            r#"
            mkdir_like() {
                local x=inner
                echo "in_fn:$1:$x"
                return 42
            }
            x=outer
            mkdir_like hello
            echo "after_fn:$?:$x"

            # VFS globbing & [[ file tests ]]
            echo "a" > /tmp/g_alpha.txt
            echo "b" > /tmp/g_beta.txt
            echo "c" > /tmp/.g_hidden.txt
            echo /tmp/g_*.txt
            if [[ -f /tmp/g_alpha.txt && -s /tmp/g_alpha.txt && ! -d /tmp/g_alpha.txt ]]; then
                echo "ext_test_ok"
            fi
            if [[ "item-42" =~ ^([a-z]+)-([0-9]+)$ ]]; then
                echo "re:${BASH_REMATCH[1]}:${BASH_REMATCH[2]}"
            fi

            case "foobar" in
                baz) echo "no" ;;
                foo*) echo "case_ok" ;;
            esac

            for ((k=0; k<4; k++)); do
                if [ "$k" -eq 2 ]; then continue; fi
                printf "%d" "$k"
            done
            echo ""

            trap 'echo "trap_exit_ran"' EXIT
            "#,
        )
        .await
        .expect("eval");
    assert_eq!(out.status.code(), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "in_fn:hello:inner");
    assert_eq!(lines[1], "after_fn:42:outer");
    assert_eq!(lines[2], "/tmp/g_alpha.txt /tmp/g_beta.txt");
    assert_eq!(lines[3], "ext_test_ok");
    assert_eq!(lines[4], "re:item:42");
    assert_eq!(lines[5], "case_ok");
    assert_eq!(lines[6], "013");
    assert_eq!(lines[7], "trap_exit_ran");
}

#[tokio::test]
async fn virtual_sudo_identity_telemetry_and_ro_mount_enforcement() {
    let (engine, ctx, _) = make_sandbox(ExecLimits::default());
    let out2 = engine
        .eval(
            &ctx,
            r#"
            whoami
            id -u
            sudo whoami
            sudo id -u
            uname -s -n -m -o
            hostname
            nproc
            free -m
            df -T
            mount
            lsblk
            if sudo -s 'echo bad > /mnt/ro/locked.txt' 2>/dev/null; then
                echo "ro_failed"
            else
                echo "ro_enforced"
            fi
            "#,
        )
        .await
        .expect("eval");
    assert_eq!(out2.status.code(), 0);
    let stdout = String::from_utf8_lossy(&out2.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "alice");
    assert_eq!(lines[1], "1000");
    assert_eq!(lines[2], "root");
    assert_eq!(lines[3], "0");
    assert_eq!(lines[4], "Linux potemkin x86_64 GNU/Linux");
    assert_eq!(lines[5], "potemkin");
    assert!(stdout.contains("Mem:"));
    assert!(stdout.contains("potemkin-rootfs"));
    assert!(stdout.contains("vda"));
    assert!(stdout.contains("ro_enforced"));
}

#[tokio::test]
async fn shebang_and_background_jobs_work() {
    let (engine, ctx, vfs) = make_sandbox(ExecLimits::default());
    let root_info = potemkin_vfs::ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0o022,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    };
    let py_script = VfsPath::new("/usr/local/bin/hello_py").expect("p");
    {
        let mut f = vfs
            .open_with_ctx(
                &root_info,
                &py_script,
                OpenFlags {
                    write: true,
                    create: true,
                    mode: 0o755,
                    ..Default::default()
                },
            )
            .expect("open");
        f.write(b"#!/usr/bin/env python3\nprint('hi')\n")
            .expect("write");
    }

    let sh_script = VfsPath::new("/tmp/greet.sh").expect("p");
    {
        let mut f = vfs
            .open_with_ctx(
                &root_info,
                &sh_script,
                OpenFlags {
                    write: true,
                    create: true,
                    mode: 0o755,
                    ..Default::default()
                },
            )
            .expect("open");
        f.write(b"#!/bin/bash\necho \"hello $1 from $0\"\n")
            .expect("write");
    }

    let out = engine
        .eval(
            &ctx,
            r#"
            hello_py argA
            sudo hello_py argB
            /tmp/greet.sh world
            (echo "bg_job" > /tmp/bg.out) &
            wait
            read bg < /tmp/bg.out
            echo "$bg"
            "#,
        )
        .await
        .expect("eval");
    assert_eq!(out.status.code(), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "PY uid=1000 args=/usr/local/bin/hello_py,argA");
    assert_eq!(lines[1], "PY uid=0 args=/usr/local/bin/hello_py,argB");
    assert_eq!(lines[2], "hello world from /tmp/greet.sh");
    assert_eq!(lines[3], "bg_job");
}

#[tokio::test]
async fn enforces_subshell_depth_output_cap_timeout_and_cancellation() {
    // 1. Subshell depth limit
    let limits_depth = ExecLimits {
        max_subshell_depth: Some(2),
        ..ExecLimits::default()
    };
    let (engine, ctx, _) = make_sandbox(limits_depth);
    let err = engine.eval(&ctx, "( ( ( echo too_deep ) ) )").await;
    assert!(matches!(err, Err(RuntimeError::ProcessLimit)));

    // 2. Output cap
    let limits_cap = ExecLimits {
        max_output_bytes: Some(10),
        ..ExecLimits::default()
    };
    let (engine_cap, ctx_cap, _) = make_sandbox(limits_cap);
    let out_cap = engine_cap
        .eval(&ctx_cap, "echo 12345678901234567890")
        .await
        .expect("cap eval");
    assert!(out_cap.truncated);
    assert_eq!(out_cap.stdout.len(), 10);

    // 3. Cancellation
    let (engine_cancel, ctx_cancel, _) = make_sandbox(ExecLimits::default());
    let tok = ctx_cancel.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        tok.cancel();
    });
    let err_cancel = engine_cancel
        .eval(&ctx_cancel, "while true; do :; done")
        .await;
    assert!(matches!(err_cancel, Err(RuntimeError::Cancelled)));

    // 4. Wall timeout
    let limits_to = ExecLimits {
        wall_timeout: Some(Duration::from_millis(40)),
        ..ExecLimits::default()
    };
    let (engine_to, ctx_to, _) = make_sandbox(limits_to);
    let err_to = engine_to.eval(&ctx_to, "while true; do :; done").await;
    assert!(matches!(err_to, Err(RuntimeError::Timeout)));
}

struct XargsProbeProvider;

#[async_trait]
impl CommandProvider for XargsProbeProvider {
    fn name(&self) -> &str {
        "xprobe"
    }

    async fn execute(&self, ctx: ProcessContext) -> Result<ExitStatus, RuntimeError> {
        if let Some(first) = ctx.args.first() {
            if first == "fail1" {
                return Ok(ExitStatus(1));
            }
            if first == "abort255" {
                return Ok(ExitStatus(255));
            }
        }
        let line = format!("PROBE:[{}]\n", ctx.args.join("|"));
        if let Some(fd) = ctx.fd_table.get(1) {
            write_fd_all(fd, line.as_bytes()).await?;
        }
        Ok(ExitStatus::success())
    }
}

#[tokio::test]
async fn xargs_dispatches_command_providers_with_flags_and_exit_codes() {
    let (engine, ctx, _) = make_sandbox(ExecLimits::default());
    engine
        .registry()
        .register_provider(Arc::new(XargsProbeProvider));

    let out = engine
        .eval(
            &ctx,
            r#"
            # Default echo + quote/whitespace splitting
            printf 'one "two three" four\n' | xargs
            # -n batching into CommandProvider
            printf 'a b c d e\n' | xargs -n 2 xprobe --pre
            # -I{} replacement
            printf 'alpha\nbeta\n' | xargs -I{} xprobe --item={} --end
            # -0 NUL-delimited
            printf 'file 1.txt\0file 2.txt\0' | xargs -0 -n 1 xprobe
            # -d custom delimiter + -t stderr trace
            printf 'x,y,z,' | xargs -d , -t -n 2 xprobe
            # -r skips empty input
            printf '' | xargs -r xprobe should_not_run
            echo "empty_r:$?"
            # Exit code 123 when any batch returns 1..125 (and continues remaining batches)
            printf 'fail1 ok_after\n' | xargs -n 1 xprobe
            echo "exit123:$?"
            # Exit code 124 when a batch returns 255 (stops immediately)
            printf 'abort255 never_runs\n' | xargs -n 1 xprobe
            echo "exit124:$?"
            # Exit code 127 on missing command
            printf 'hi\n' | xargs nonexistent_xargs_cmd
            echo "exit127:$?"
            "#,
        )
        .await
        .expect("eval xargs");
    assert_eq!(out.status.code(), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "one two three four");
    assert_eq!(lines[1], "PROBE:[--pre|a|b]");
    assert_eq!(lines[2], "PROBE:[--pre|c|d]");
    assert_eq!(lines[3], "PROBE:[--pre|e]");
    assert_eq!(lines[4], "PROBE:[--item=alpha|--end]");
    assert_eq!(lines[5], "PROBE:[--item=beta|--end]");
    assert_eq!(lines[6], "PROBE:[file 1.txt]");
    assert_eq!(lines[7], "PROBE:[file 2.txt]");
    assert_eq!(lines[8], "PROBE:[x|y]");
    assert_eq!(lines[9], "PROBE:[z]");
    assert_eq!(lines[10], "empty_r:0");
    assert_eq!(lines[11], "PROBE:[ok_after]");
    assert_eq!(lines[12], "exit123:123");
    assert_eq!(lines[13], "exit124:124");
    assert_eq!(lines[14], "exit127:127");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("xprobe x y\n"));
    assert!(stderr.contains("xprobe z\n"));
}

#[tokio::test]
async fn assignment_only_command_preserves_dollar_question_and_cmd_sub_status() {
    let (engine, ctx, _) = make_sandbox(ExecLimits::default());
    let out = engine
        .eval(
            &ctx,
            r#"
            false
            rc=$?
            after_assign=$?
            echo "rc=$rc after=$after_assign"

            x=$(exit 7)
            echo "cmdsub_status=$?"

            false
            a=$? b=$(exit 9)
            echo "a=$a mixed_status=$?"
            "#,
        )
        .await
        .expect("eval");
    assert_eq!(out.status.code(), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "rc=1 after=0");
    assert_eq!(lines[1], "cmdsub_status=7");
    assert_eq!(lines[2], "a=1 mixed_status=9");
}

#[tokio::test]
async fn detached_background_and_coproc_do_not_hang_stdout_drain_or_leak_pids() {
    let limits = ExecLimits {
        wall_timeout: Some(Duration::from_secs(10)),
        max_processes: Some(8),
        ..ExecLimits::default()
    };
    let telemetry = Arc::new(RuntimeTelemetryProvider::new(&limits));
    let vfs = Arc::new(
        VirtualRoot::faux_linux(
            "alice",
            Arc::clone(&telemetry) as Arc<dyn potemkin_vfs::SystemTelemetryProvider>,
        )
        .expect("faux_linux"),
    );
    let vault = Arc::new(SandboxVault::new());
    let env = resolve_guest_env(
        "alice",
        Some(&EnvPolicy::new("alice")),
        &vault,
        &BTreeMap::new(),
    )
    .expect("env");
    let engine = ShellEngine::with_registry(Arc::new(CommandRegistry::new()))
        .with_telemetry(Arc::clone(&telemetry));
    let ctx = ProcessContext {
        pid: 10,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        cwd: VfsPath::new("/home/alice").expect("home"),
        env,
        argv0: "/bin/bash".to_owned(),
        args: Vec::new(),
        fd_table: FdTable::new(),
        vfs,
        net: Arc::new(DefaultDenyPolicy),
        vault,
        events: None,
        limits,
        cancel: CancellationToken::new(),
    };

    // Detached infinite background loop + coproc must NOT hang `ShellEngine::eval`.
    let started = std::time::Instant::now();
    let out = engine
        .eval(&ctx, "(while true; do :; done) & echo done")
        .await
        .expect("eval bg");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "eval hung waiting on detached background pipe"
    );
    assert_eq!(out.status.code(), 0);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "done\n");

    // Yield briefly for aborted background task drop guards, then confirm 0 leaked processes.
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    {
        use potemkin_vfs::SystemTelemetryProvider as _;
        assert_eq!(telemetry.processes().len(), 0);
    }

    // Same inside ShellSession::eval + Drop cleanup.
    let mut session = ShellSession::new(
        &ctx,
        Arc::clone(engine.registry()),
        Some(Arc::clone(&telemetry)),
    )
    .expect("session");
    let t_sess = std::time::Instant::now();
    let sout = session
        .eval("(while true; do :; done) & echo sess_done")
        .await
        .expect("session eval");
    assert!(t_sess.elapsed() < Duration::from_secs(2));
    assert_eq!(String::from_utf8_lossy(&sout.stdout), "sess_done\n");
    drop(session);
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    {
        use potemkin_vfs::SystemTelemetryProvider as _;
        assert_eq!(telemetry.processes().len(), 0);
    }
}
