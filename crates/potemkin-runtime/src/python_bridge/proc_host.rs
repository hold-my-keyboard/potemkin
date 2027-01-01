use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use potemkin_vfs::{FileType, OpenFlags, ProcessContextInfo, VfsPath};
use serde::{Deserialize, Serialize};
use wasmtime::{Caller, Linker};

use super::{
    NestedEventSink, PythonBridgeHost, WASI_EACCES, WASI_EAGAIN, WASI_EBADF, WASI_ECANCELED,
    WASI_EFAULT, WASI_EHOSTUNREACH, WASI_EINVAL, WASI_EIO, WASI_EISDIR, WASI_ENAMETOOLONG,
    WASI_ENOBUFS, WASI_ENOENT, WASI_ENOEXEC, WASI_ENOMEM, WASI_ENOTDIR, WASI_EPERM, WASI_ETIMEDOUT,
    current_active_registry, get_memory, read_guest_bytes, register_nested_event_sink, write_u32,
};
use crate::proc::{FdTable, VirtualFd, bounded_pipe, materialize_bytes_fd};
use crate::registry::{CommandResolveError, ResolvedCommand};
use crate::shell::ShellEngine;
use crate::wasm::OutputChannel;
use crate::wasm::stdio::BoundedCapture;
use crate::{ExecOutput, ExitStatus, ProcessContext, RuntimeError, RuntimeEvent};

const MAX_SPAWN_REQ_BYTES: usize = 16 * 1024 * 1024;
const MAX_PENDING_RESULTS: usize = 1024;

static NEXT_SPAWN_PID: AtomicU32 = AtomicU32::new(100_000);

#[derive(Deserialize)]
struct SpawnRequest {
    program: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    stdin_b64: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    uid: Option<u32>,
    #[serde(default)]
    gid: Option<u32>,
}

#[derive(Serialize)]
struct SpawnResponse {
    code: i32,
    stdout_b64: String,
    stderr_b64: String,
}

pub(crate) fn add_proc_to_linker<T: PythonBridgeHost>(
    linker: &mut Linker<T>,
) -> Result<(), wasmtime::Error> {
    const M: &str = "potemkin_proc";

    linker.func_wrap_async(
        M,
        "host_spawn",
        |mut caller: Caller<'_, T>, (req_ptr, req_len, out_len_ptr): (i32, i32, i32)| {
            Box::new(async move {
                let mem = get_memory(&mut caller)?;
                if caller.data().python_bridge().cancel.is_cancelled() {
                    return Ok(-WASI_ECANCELED);
                }

                let raw =
                    match read_guest_bytes(&mem, &caller, req_ptr, req_len, MAX_SPAWN_REQ_BYTES) {
                        Ok(b) => b,
                        Err(e) => return Ok(-e),
                    };

                let Ok(text) = std::str::from_utf8(&raw) else {
                    return Ok(-WASI_EINVAL);
                };
                let Ok(req) = serde_json::from_str::<SpawnRequest>(text) else {
                    return Ok(-WASI_EINVAL);
                };
                if req.program.is_empty() {
                    return Ok(-WASI_EINVAL);
                }

                let Ok(stdin_bytes) = BASE64.decode(req.stdin_b64.as_bytes()) else {
                    return Ok(-WASI_EINVAL);
                };

                let bridge = caller.data().python_bridge().clone_handle_context();

                if bridge.proc_result_count >= MAX_PENDING_RESULTS {
                    return Ok(-WASI_ENOBUFS);
                }

                let resp = match execute_spawn(bridge, req, stdin_bytes).await {
                    Ok(out) => SpawnResponse {
                        code: out.status.code(),
                        stdout_b64: BASE64.encode(&out.stdout),
                        stderr_b64: BASE64.encode(&out.stderr),
                    },
                    Err(errno) => return Ok(-errno),
                };

                let Ok(json_bytes) = serde_json::to_vec(&resp) else {
                    return Ok(-WASI_EIO);
                };
                let Ok(json_len_u32) = u32::try_from(json_bytes.len()) else {
                    return Ok(-WASI_ENAMETOOLONG);
                };

                let handle = match caller
                    .data_mut()
                    .python_bridge_mut()
                    .insert_proc_result(json_bytes)
                {
                    Ok(h) => h,
                    Err(e) => return Ok(-e),
                };

                if write_u32(&mem, &mut caller, out_len_ptr, json_len_u32).is_err() {
                    let _ = caller
                        .data_mut()
                        .python_bridge_mut()
                        .take_proc_result(handle);
                    return Ok(-WASI_EFAULT);
                }

                Ok(handle)
            })
        },
    )?;

    linker.func_wrap(
        M,
        "host_read_result",
        |mut caller: Caller<'_, T>,
         handle: i32,
         out_ptr: i32,
         out_cap: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            if handle < 0 {
                return Ok(-WASI_EBADF);
            }
            let Ok(off) = u32::try_from(out_ptr) else {
                return Ok(-WASI_EFAULT);
            };
            let Ok(cap) = u32::try_from(out_cap) else {
                return Ok(-WASI_EINVAL);
            };

            let Some(bytes) = caller.data().python_bridge().peek_proc_result(handle) else {
                return Ok(-WASI_EBADF);
            };
            if (cap as usize) < bytes.len() {
                return Ok(-WASI_ENOBUFS);
            }
            let Ok(written_i32) = i32::try_from(bytes.len()) else {
                return Ok(-WASI_ENAMETOOLONG);
            };
            if mem.write(&mut caller, off as usize, &bytes).is_err() {
                return Ok(-WASI_EFAULT);
            }
            let _ = caller
                .data_mut()
                .python_bridge_mut()
                .take_proc_result(handle);
            Ok(written_i32)
        },
    )?;

    linker.func_wrap(
        M,
        "host_getpid",
        |caller: Caller<'_, T>| -> wasmtime::Result<i32> {
            Ok(i32::try_from(caller.data().python_bridge().pid).unwrap_or(1))
        },
    )?;

    linker.func_wrap(
        M,
        "host_stat",
        |mut caller: Caller<'_, T>,
         path_ptr: i32,
         path_len: i32,
         follow: i32,
         out_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let raw = match read_guest_bytes(&mem, &caller, path_ptr, path_len, 64 * 1024) {
                Ok(b) => b,
                Err(e) => return Ok(-e),
            };
            let Ok(path_str) = std::str::from_utf8(&raw) else {
                return Ok(-WASI_EINVAL);
            };
            let bridge = caller.data().python_bridge().clone_handle_context();
            let Ok(vfs_path) = crate::shell::resolve_vfs_path(&bridge.cwd, path_str) else {
                return Ok(-WASI_EINVAL);
            };
            let proc_info = ProcessContextInfo {
                pid: bridge.pid,
                uid: bridge.uid,
                gid: bridge.gid,
                umask: bridge.umask,
                cwd: bridge.cwd.clone(),
                open_fds: Vec::new(),
            };
            let meta = match bridge.vfs.stat_with_ctx(&proc_info, &vfs_path, follow != 0) {
                Ok(m) => m,
                Err(potemkin_vfs::VfsError::NotFound(_)) => return Ok(-WASI_ENOENT),
                Err(potemkin_vfs::VfsError::PermissionDenied(_)) => return Ok(-WASI_EACCES),
                Err(potemkin_vfs::VfsError::NotADirectory(_)) => return Ok(-WASI_ENOTDIR),
                Err(_) => return Ok(-WASI_EIO),
            };
            let ftype: u32 = match meta.file_type {
                FileType::File => 1,
                FileType::Dir => 2,
                FileType::Symlink => 3,
                FileType::CharDevice => 4,
                FileType::BlockDevice => 5,
                FileType::Fifo => 6,
            };
            let mut out = [0u8; 40];
            out[0..4].copy_from_slice(&meta.mode.to_le_bytes());
            out[4..8].copy_from_slice(&meta.uid.to_le_bytes());
            out[8..12].copy_from_slice(&meta.gid.to_le_bytes());
            out[12..16].copy_from_slice(&ftype.to_le_bytes());
            out[16..24].copy_from_slice(&meta.ino.to_le_bytes());
            out[24..32].copy_from_slice(&1u64.to_le_bytes());
            out[32..36].copy_from_slice(&bridge.uid.to_le_bytes());
            out[36..40].copy_from_slice(&bridge.gid.to_le_bytes());
            let Ok(off) = u32::try_from(out_ptr) else {
                return Ok(-WASI_EFAULT);
            };
            if mem.write(&mut caller, off as usize, &out).is_err() {
                return Ok(-WASI_EFAULT);
            }
            Ok(0)
        },
    )?;

    Ok(())
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn execute_spawn(
    bridge: super::SpawnContext,
    req: SpawnRequest,
    stdin_bytes: Vec<u8>,
) -> Result<ExecOutput, i32> {
    if bridge.cancel.is_cancelled() {
        return Err(WASI_ECANCELED);
    }

    let remaining_parent = bridge
        .limits
        .wall_timeout
        .map(|limit| limit.saturating_sub(bridge.started_at.elapsed()));
    if let Some(rem) = remaining_parent
        && rem.is_zero()
    {
        return Err(WASI_ETIMEDOUT);
    }
    let effective_timeout: Option<Duration> = match (req.timeout_ms, remaining_parent) {
        (Some(0), _) => return Err(WASI_ETIMEDOUT),
        (Some(ms), Some(rem)) => Some(Duration::from_millis(ms).min(rem)),
        (Some(ms), None) => Some(Duration::from_millis(ms)),
        (None, rem) => rem,
    };

    let child_depth = bridge.spawn_depth.saturating_add(1);
    let _slot_guard = bridge
        .process_budget
        .try_acquire_child(child_depth)
        .map_err(|()| WASI_EAGAIN)?;

    let child_cwd = resolve_child_cwd(&bridge, req.cwd.as_deref())?;
    let mut child_env = match req.env {
        Some(e) => e,
        None => bridge.env.clone(),
    };
    child_env
        .entry("PWD".to_owned())
        .or_insert_with(|| child_cwd.as_str().to_owned());
    if req.cwd.is_some() {
        child_env.insert("PWD".to_owned(), child_cwd.as_str().to_owned());
    }
    let child_pid = NEXT_SPAWN_PID.fetch_add(1, Ordering::Relaxed);

    let nested_concrete = Arc::new(NestedEventSink::new(
        bridge.events.clone(),
        Arc::clone(&bridge.process_budget),
        child_depth,
    ));
    let nested_sink: Arc<dyn crate::RuntimeEventSink> = nested_concrete.clone();
    let _sink_guard = register_nested_event_sink(&nested_concrete, &nested_sink);

    // Isolate child cancellation so child timeout (`ShellEngine` calling `cancel.cancel()`)
    // does not kill the parent Python VM, while parent cancellation propagates down immediately.
    let child_cancel = crate::CancellationToken::new();
    let parent_cancel = bridge.cancel.clone();
    let child_cancel_for_link = child_cancel.clone();
    let _cancel_link_guard = AbortOnDrop(tokio::spawn(async move {
        parent_cancel.cancelled().await;
        child_cancel_for_link.cancel();
    }));

    let mut child_limits = bridge.limits.clone();
    child_limits.wall_timeout = effective_timeout;

    let mut child_ctx = ProcessContext {
        pid: child_pid,
        ppid: bridge.pid,
        uid: req.uid.unwrap_or(bridge.uid),
        gid: req.gid.unwrap_or(bridge.gid),
        umask: bridge.umask,
        cwd: child_cwd.clone(),
        env: child_env,
        argv0: req.program.clone(),
        args: req.args.clone(),
        fd_table: FdTable::new(),
        vfs: Arc::clone(&bridge.vfs),
        net: Arc::clone(&bridge.net),
        vault: Arc::clone(&bridge.vault),
        events: Some(Arc::clone(&nested_sink)),
        limits: child_limits,
        cancel: child_cancel.clone(),
    };

    let registry = bridge
        .registry
        .clone()
        .or_else(current_active_registry)
        .unwrap_or_else(|| Arc::new(crate::CommandRegistry::new()));

    // Check explicit shell invocation (`/bin/sh`, `/bin/bash`, `sh`, `bash`).
    // If a Wasm `bash` provider (`bash.wasm`) is registered, let normal resolution run it inside
    // Wasmtime instead of falling back to the host-side `ShellEngine`.
    let has_wasm_bash = registry.resolve_provider("bash").is_some();
    if !has_wasm_bash
        && let Some(shell_script) = extract_shell_invocation(&req.program, &req.args, &child_ctx)
    {
        let mut engine = ShellEngine::with_registry(registry);
        if let Some(tel) = &bridge.telemetry {
            engine = engine.with_telemetry(Arc::clone(tel));
        }
        let mut script_ctx = child_ctx;
        script_ctx.args = shell_script.positional_args;
        if let Some(argv0) = shell_script.argv0_override {
            script_ctx.argv0 = argv0;
        }
        let res = tokio::select! {
            _ = bridge.cancel.cancelled() => Err(RuntimeError::Cancelled),
            _ = async {
                match effective_timeout {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                child_cancel.cancel();
                Err(RuntimeError::Timeout)
            }
            out = engine.eval_with_io(&script_ctx, &shell_script.script, stdin_bytes, None) => out,
        };
        return res.map_err(|e| {
            if bridge.cancel.is_cancelled() {
                WASI_ECANCELED
            } else {
                map_runtime_err(&e)
            }
        });
    }

    let proc_info = ProcessContextInfo {
        pid: child_ctx.pid,
        uid: child_ctx.uid,
        gid: child_ctx.gid,
        umask: child_ctx.umask,
        cwd: child_cwd.clone(),
        open_fds: Vec::new(),
    };
    let path_env = child_ctx.env.get("PATH").map(String::as_str).unwrap_or("");

    let resolved = registry
        .resolve_command(
            &child_ctx.vfs,
            &proc_info,
            &child_cwd,
            path_env,
            &req.program,
            &req.args,
        )
        .map_err(|e| map_resolve_err(&e))?;

    match resolved {
        ResolvedCommand::Script {
            vfs_path,
            contents,
            argv0,
            args: script_args,
        } => {
            let mut engine = ShellEngine::with_registry(registry);
            if let Some(tel) = &bridge.telemetry {
                engine = engine.with_telemetry(Arc::clone(tel));
            }
            child_ctx.argv0 = if argv0.is_empty() {
                vfs_path.as_str().to_owned()
            } else {
                argv0
            };
            child_ctx.args = script_args;
            let res = tokio::select! {
                _ = bridge.cancel.cancelled() => Err(RuntimeError::Cancelled),
                _ = async {
                    match effective_timeout {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    child_cancel.cancel();
                    Err(RuntimeError::Timeout)
                }
                out = engine.eval_with_io(&child_ctx, &contents, stdin_bytes, None) => out,
            };
            res.map_err(|e| {
                if bridge.cancel.is_cancelled() {
                    WASI_ECANCELED
                } else {
                    map_runtime_err(&e)
                }
            })
        }
        ResolvedCommand::Provider {
            provider,
            argv0,
            args: resolved_args,
            ..
        } => {
            let started_at = Instant::now();
            child_ctx.argv0 = argv0;
            child_ctx.args = resolved_args;

            let stdin_fd = if stdin_bytes.is_empty() {
                VirtualFd::DevNull
            } else {
                materialize_bytes_fd(stdin_bytes)
            };

            let capture = BoundedCapture::new(child_ctx.limits.max_output_bytes, None);
            let (out_tx, out_rx) = bounded_pipe(64);
            let (err_tx, err_rx) = bounded_pipe(64);

            let mut fds = FdTable::new();
            fds.set(0, stdin_fd);
            fds.set(1, VirtualFd::PipeWriter(out_tx));
            fds.set(2, VirtualFd::PipeWriter(err_tx));
            child_ctx.fd_table = fds;

            let cap_out = capture.clone();
            let out_drain = tokio::spawn(async move {
                while let Some(chunk) = out_rx.read().await {
                    cap_out.push(OutputChannel::Stdout, &chunk);
                }
            });
            let cap_err = capture.clone();
            let err_drain = tokio::spawn(async move {
                while let Some(chunk) = err_rx.read().await {
                    cap_err.push(OutputChannel::Stderr, &chunk);
                }
            });

            if let Some(sink) = &child_ctx.events {
                let mut argv = Vec::with_capacity(1 + child_ctx.args.len());
                argv.push(child_ctx.argv0.clone());
                argv.extend(child_ctx.args.iter().cloned());
                sink.emit(RuntimeEvent::ProcessStarted {
                    pid: child_ctx.pid,
                    program: child_ctx.argv0.clone(),
                    argv,
                });
            }

            let provider_pid = child_ctx.pid;
            let events_for_exit = child_ctx.events.clone();

            let exec_res = tokio::select! {
                _ = bridge.cancel.cancelled() => Err(RuntimeError::Cancelled),
                _ = async {
                    match effective_timeout {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    child_cancel.cancel();
                    Err(RuntimeError::Timeout)
                }
                res = provider.execute(child_ctx) => res,
            };

            // Dropping `child_ctx` above closed the PipeWriter halves so drains terminate.
            let _ = out_drain.await;
            let _ = err_drain.await;

            let status = match exec_res {
                Ok(st) => st,
                Err(e) => {
                    if let Some(sink) = &events_for_exit {
                        sink.emit(RuntimeEvent::ProcessExited {
                            pid: provider_pid,
                            code: 1,
                        });
                    }
                    return Err(if bridge.cancel.is_cancelled() {
                        WASI_ECANCELED
                    } else {
                        map_runtime_err(&e)
                    });
                }
            };

            if let Some(sink) = &events_for_exit {
                sink.emit(RuntimeEvent::ProcessExited {
                    pid: provider_pid,
                    code: status.code(),
                });
            }

            let (stdout, stderr, truncated) = capture.finish();
            Ok(ExecOutput {
                status: ExitStatus(status.code()),
                stdout,
                stderr,
                truncated,
                duration: started_at.elapsed(),
            })
        }
    }
}

struct ShellInvocation {
    script: String,
    argv0_override: Option<String>,
    positional_args: Vec<String>,
}

fn is_shell_program(program: &str) -> bool {
    matches!(program, "/bin/sh" | "/bin/bash" | "sh" | "bash")
}

fn extract_shell_invocation(
    program: &str,
    args: &[String],
    ctx: &ProcessContext,
) -> Option<ShellInvocation> {
    if !is_shell_program(program) {
        return None;
    }

    if args.is_empty() {
        return Some(ShellInvocation {
            script: String::new(),
            argv0_override: None,
            positional_args: Vec::new(),
        });
    }

    // Check `-c` or combined short flags ending in `c` (e.g. `-ec`, `-lc`, or `-e -c`)
    let mut idx = 0usize;
    let mut errexit = false;
    let mut saw_c = false;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "-c" {
            saw_c = true;
            idx += 1;
            break;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            let flags = &arg[1..];
            if flags
                .chars()
                .all(|c| matches!(c, 'e' | 'x' | 'u' | 'l' | 'c'))
            {
                if flags.contains('e') {
                    errexit = true;
                }
                if flags.contains('c') {
                    saw_c = true;
                    idx += 1;
                    break;
                }
                idx += 1;
                continue;
            }
        }
        break;
    }

    if saw_c {
        let body = args.get(idx).cloned().unwrap_or_default();
        let script = if errexit {
            format!("set -e\n{body}")
        } else {
            body
        };
        let argv0_override = args.get(idx + 1).cloned();
        let positional_args = if args.len() > idx + 2 {
            args[idx + 2..].to_vec()
        } else {
            Vec::new()
        };
        return Some(ShellInvocation {
            script,
            argv0_override,
            positional_args,
        });
    }

    // Non-`-c` script file argument (`sh path/to/script.sh [args...]`)
    let script_arg = &args[idx];
    let script_path = if script_arg.starts_with('/') {
        VfsPath::new(script_arg).ok()?
    } else {
        ctx.cwd.join(script_arg).ok()?
    };
    let proc_info = ProcessContextInfo {
        pid: ctx.pid,
        uid: ctx.uid,
        gid: ctx.gid,
        umask: ctx.umask,
        cwd: ctx.cwd.clone(),
        open_fds: Vec::new(),
    };
    let mut file = ctx
        .vfs
        .open_with_ctx(
            &proc_info,
            &script_path,
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .ok()?;
    let mut bytes = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = file.read(&mut buf) {
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
        if bytes.len() > 4 * 1024 * 1024 {
            break;
        }
    }
    let body = String::from_utf8(bytes).ok()?;
    let script = if errexit {
        format!("set -e\n{body}")
    } else {
        body
    };
    Some(ShellInvocation {
        script,
        argv0_override: Some(script_arg.clone()),
        positional_args: args[idx + 1..].to_vec(),
    })
}

fn resolve_child_cwd(
    bridge: &super::SpawnContext,
    requested: Option<&str>,
) -> Result<VfsPath, i32> {
    let path = match requested {
        None | Some("") => bridge.cwd.clone(),
        Some(raw) if raw.starts_with('/') => VfsPath::new(raw).map_err(|_| WASI_EINVAL)?,
        Some(raw) => bridge.cwd.join(raw).map_err(|_| WASI_EINVAL)?,
    };

    let proc_info = ProcessContextInfo {
        pid: bridge.pid,
        uid: bridge.uid,
        gid: bridge.gid,
        umask: bridge.umask,
        cwd: bridge.cwd.clone(),
        open_fds: Vec::new(),
    };
    let meta = bridge
        .vfs
        .stat_with_ctx(&proc_info, &path, true)
        .map_err(|e| super::map_vfs_errno(&e))?;
    if meta.file_type != FileType::Dir {
        return Err(WASI_ENOTDIR);
    }
    Ok(path)
}

fn map_resolve_err(err: &CommandResolveError) -> i32 {
    match err {
        CommandResolveError::NotFound(_) => WASI_ENOENT,
        CommandResolveError::PermissionDenied(_) => WASI_EACCES,
        CommandResolveError::IsADirectory(_) => WASI_EISDIR,
        CommandResolveError::ExecFormatError(_) => WASI_ENOEXEC,
    }
}

fn map_runtime_err(err: &RuntimeError) -> i32 {
    match err {
        RuntimeError::Vfs(e) => super::map_vfs_errno(e),
        RuntimeError::Net(e) => match e {
            potemkin_net::NetError::Denied { .. } | potemkin_net::NetError::SsrfBlocked(_) => {
                WASI_EACCES
            }
            potemkin_net::NetError::Timeout => WASI_ETIMEDOUT,
            potemkin_net::NetError::QuotaExceeded(_) => WASI_ENOBUFS,
            potemkin_net::NetError::RateLimited => WASI_EAGAIN,
            _ => WASI_EHOSTUNREACH,
        },
        RuntimeError::Vault(_) => WASI_EACCES,
        RuntimeError::Wasm(_) => WASI_ENOEXEC,
        RuntimeError::Timeout => WASI_ETIMEDOUT,
        RuntimeError::MemoryLimit => WASI_ENOMEM,
        RuntimeError::Cancelled => WASI_ECANCELED,
        RuntimeError::ProcessLimit => WASI_EAGAIN,
        RuntimeError::BridgeDenied(_) => WASI_EPERM,
        RuntimeError::CommandNotFound(_) => WASI_ENOENT,
        RuntimeError::Io(_) => WASI_EIO,
    }
}
