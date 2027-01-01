//! Host command bridge trait, policy, and VFS staging adapter (Phase 2 `P2.6`).

mod policy;
mod staging;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use potemkin_vfs::{ProcessContextInfo, VfsPath};
use zeroize::Zeroize as _;

use crate::proc::{CancellationToken, FdTable, VirtualFd};
use crate::{CommandProvider, ExecOutput, ExitStatus, ProcessContext, RuntimeError, RuntimeEvent};

use policy::{
    ClassifiedArg, build_scrubbed_env, reconstruct_secrets_in_args_and_env,
    redact_and_truncate_output, redact_runtime_error, validate_and_classify_args,
    validate_arg_policy,
};
use staging::StagedWorkspace;

/// Policy governing an opt-in [`HostCommandBridge`].
#[derive(Clone, Debug)]
pub struct HostBridgePolicy {
    pub allowed_subcommands: Vec<String>,
    pub allowed_flags: Vec<String>,
    pub denied_flags: Vec<String>,
    pub allowed_vfs_mounts: Vec<VfsPath>,
    pub stage_temp_dir: bool,
    pub scrubbed_env_allowlist: Vec<String>,
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

impl Default for HostBridgePolicy {
    fn default() -> Self {
        Self {
            allowed_subcommands: Vec::new(),
            allowed_flags: Vec::new(),
            denied_flags: Vec::new(),
            allowed_vfs_mounts: Vec::new(),
            stage_temp_dir: true,
            scrubbed_env_allowlist: Vec::new(),
            timeout: Duration::from_secs(30),
            max_output_bytes: 1024 * 1024,
        }
    }
}

/// Opt-in host command / IPC bridge exposed inside the sandbox under `/usr/bin/<name>`.
#[async_trait]
pub trait HostCommandBridge: Send + Sync {
    fn name(&self) -> &str;
    fn policy(&self) -> &HostBridgePolicy;
    async fn invoke(
        &self,
        args: &[String],
        staged_cwd: &Path,
        env: &BTreeMap<String, String>,
        stdin: &[u8],
    ) -> Result<ExecOutput, RuntimeError>;
}

/// [`CommandProvider`] adapter wrapping a [`HostCommandBridge`] with argument policy validation,
/// VFS path translation & temp staging, scrubbed environment + scoped secret reconstruction,
/// timeout/cancellation enforcement, output redaction, and audit events.
pub struct BridgeCommandProvider {
    bridge: Arc<dyn HostCommandBridge>,
}

impl BridgeCommandProvider {
    /// Wrap a [`HostCommandBridge`] in a sandbox [`CommandProvider`].
    pub fn new(bridge: Arc<dyn HostCommandBridge>) -> Self {
        Self { bridge }
    }

    /// Borrow the underlying [`HostCommandBridge`].
    pub fn bridge(&self) -> &Arc<dyn HostCommandBridge> {
        &self.bridge
    }
}

impl std::fmt::Debug for BridgeCommandProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeCommandProvider")
            .field("name", &self.bridge.name())
            .field("policy", self.bridge.policy())
            .finish()
    }
}

#[async_trait]
impl CommandProvider for BridgeCommandProvider {
    fn name(&self) -> &str {
        self.bridge.name()
    }

    async fn execute(&self, ctx: ProcessContext) -> Result<ExitStatus, RuntimeError> {
        if ctx.cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        let policy = self.bridge.policy();

        // 1. Validate flag and subcommand policy before touching VFS or vault.
        validate_arg_policy(&ctx.args, policy)?;

        // 2. Validate `ctx.cwd` and all VFS path arguments against `allowed_vfs_mounts`.
        let vfs_ctx = ProcessContextInfo {
            pid: ctx.pid,
            uid: ctx.uid,
            gid: ctx.gid,
            umask: ctx.umask,
            cwd: ctx.cwd.clone(),
            open_fds: Vec::new(),
        };
        let classified_args = validate_and_classify_args(
            &ctx.args,
            &ctx.cwd,
            &ctx.vfs,
            &vfs_ctx,
            &policy.allowed_vfs_mounts,
        )?;

        // 3. Stage permitted VFS mounts into a per-invocation `TempDir` when enabled.
        let (staged_workspace, staged_cwd, translated_args) = if policy.stage_temp_dir {
            let max_stage = ctx.limits.max_memory_bytes.unwrap_or(usize::MAX);
            let (workspace, staged_cwd) = StagedWorkspace::create(
                &ctx.vfs,
                &vfs_ctx,
                &policy.allowed_vfs_mounts,
                &ctx.cwd,
                max_stage,
            )?;
            let mut args = Vec::with_capacity(classified_args.len());
            for item in classified_args {
                match item {
                    ClassifiedArg::Literal(s) => args.push(s),
                    ClassifiedArg::VfsPath(p) => {
                        let host_p = workspace.translate_path(&p)?;
                        args.push(host_p.to_string_lossy().into_owned());
                    }
                    ClassifiedArg::FlagWithVfsPath { flag, path } => {
                        let host_p = workspace.translate_path(&path)?;
                        args.push(format!("{flag}={}", host_p.to_string_lossy()));
                    }
                }
            }
            (Some(workspace), staged_cwd, args)
        } else {
            let staged_cwd = PathBuf::from(ctx.cwd.as_str());
            let mut args = Vec::with_capacity(classified_args.len());
            for item in classified_args {
                match item {
                    ClassifiedArg::Literal(s) => args.push(s),
                    ClassifiedArg::VfsPath(p) => args.push(p.as_str().to_owned()),
                    ClassifiedArg::FlagWithVfsPath { flag, path } => {
                        args.push(format!("{flag}={}", path.as_str()));
                    }
                }
            }
            (None, staged_cwd, args)
        };

        // 4. Build scrubbed env from `scrubbed_env_allowlist` and reconstruct authorized secrets.
        let redactor = ctx.vault.redactor()?;
        let scrubbed_env = build_scrubbed_env(&ctx.env, &policy.scrubbed_env_allowlist);
        let (mut resolved_args, mut resolved_env) = reconstruct_secrets_in_args_and_env(
            translated_args,
            scrubbed_env,
            &ctx.vault,
            self.bridge.name(),
        )
        .map_err(|err| redact_runtime_error(err, &redactor))?;

        // 5. Read stdin from fd 0 (respecting cancellation).
        let max_stdin_bytes = ctx
            .limits
            .max_memory_bytes
            .map(|n| n.max(1024 * 1024))
            .unwrap_or(64 * 1024 * 1024);
        let stdin = match read_stdin(&ctx.fd_table, &ctx.cancel, max_stdin_bytes).await {
            Ok(bytes) => bytes,
            Err(err) => {
                zeroize_invocation_secrets(&mut resolved_args, &mut resolved_env);
                return Err(redact_runtime_error(err, &redactor));
            }
        };

        // 6. Execute bridge under timeout raced with cooperative cancellation.
        let effective_timeout = match ctx.limits.wall_timeout {
            Some(wt) => policy.timeout.min(wt),
            None => policy.timeout,
        };
        let invoke_outcome = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => Err(RuntimeError::Cancelled),
            res = tokio::time::timeout(
                effective_timeout,
                self.bridge.invoke(&resolved_args, &staged_cwd, &resolved_env, &stdin),
            ) => match res {
                Ok(inner) => inner,
                Err(_) => Err(RuntimeError::Timeout),
            },
        };

        // Wipe reconstructed secrets from temporary argument/env buffers immediately.
        zeroize_invocation_secrets(&mut resolved_args, &mut resolved_env);

        let output = match invoke_outcome {
            Ok(out) => out,
            Err(err) => return Err(redact_runtime_error(err, &redactor)),
        };

        // 7. Sync staging directory additions/modifications/deletions back to `ctx.vfs`.
        if let Some(workspace) = staged_workspace {
            workspace
                .sync_back(&ctx.vfs, &vfs_ctx, &ctx.events)
                .map_err(|err| redact_runtime_error(err, &redactor))?;
        }

        // 8. Scrub & truncate stdout/stderr and write to fds 1 and 2.
        let max_output = match ctx.limits.max_output_bytes {
            Some(cap) => policy.max_output_bytes.min(cap),
            None => policy.max_output_bytes,
        };
        let scrubbed_stdout = redact_and_truncate_output(&output.stdout, &redactor, max_output);
        let scrubbed_stderr = redact_and_truncate_output(&output.stderr, &redactor, max_output);

        write_output_fd(&ctx.fd_table, 1, &scrubbed_stdout, &ctx.cancel)
            .await
            .map_err(|err| redact_runtime_error(err, &redactor))?;
        write_output_fd(&ctx.fd_table, 2, &scrubbed_stderr, &ctx.cancel)
            .await
            .map_err(|err| redact_runtime_error(err, &redactor))?;

        // 9. Emit audit event.
        if let Some(sink) = &ctx.events {
            sink.emit(RuntimeEvent::BridgeInvoked {
                bridge: self.bridge.name().to_owned(),
                exit_code: output.status.code(),
            });
        }

        Ok(output.status)
    }
}

fn zeroize_invocation_secrets(args: &mut [String], env: &mut BTreeMap<String, String>) {
    for arg in args.iter_mut() {
        arg.zeroize();
    }
    for val in env.values_mut() {
        val.zeroize();
    }
}

async fn read_stdin(
    fd_table: &FdTable,
    cancel: &CancellationToken,
    max_bytes: usize,
) -> Result<Vec<u8>, RuntimeError> {
    let Some(fd) = fd_table.get(0).cloned() else {
        return Ok(Vec::new());
    };

    match fd {
        VirtualFd::Stdin
        | VirtualFd::DevNull
        | VirtualFd::DevZero
        | VirtualFd::Stdout
        | VirtualFd::Stderr
        | VirtualFd::PipeWriter(_) => Ok(Vec::new()),
        VirtualFd::PipeReader(reader) => {
            let mut buf = Vec::new();
            loop {
                let chunk = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(RuntimeError::Cancelled),
                    chunk = reader.read() => chunk,
                };
                let Some(bytes) = chunk else {
                    break;
                };
                let remaining = max_bytes.saturating_sub(buf.len());
                if remaining == 0 {
                    break;
                }
                let take = bytes.len().min(remaining);
                buf.extend_from_slice(&bytes[..take]);
                if take < bytes.len() {
                    break;
                }
            }
            Ok(buf)
        }
        VirtualFd::VfsFile(file) => {
            let mut guard = file
                .lock()
                .map_err(|_| RuntimeError::Io(std::io::Error::other("stdin VFS lock poisoned")))?;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 8192];
            loop {
                if cancel.is_cancelled() {
                    return Err(RuntimeError::Cancelled);
                }
                let n = guard.read(&mut tmp)?;
                if n == 0 {
                    break;
                }
                let remaining = max_bytes.saturating_sub(buf.len());
                if remaining == 0 {
                    break;
                }
                let take = n.min(remaining);
                buf.extend_from_slice(&tmp[..take]);
                if take < n {
                    break;
                }
            }
            Ok(buf)
        }
    }
}

async fn write_output_fd(
    fd_table: &FdTable,
    fd_num: u32,
    data: &[u8],
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    if data.is_empty() {
        return Ok(());
    }
    let Some(fd) = fd_table.get(fd_num).cloned() else {
        return Ok(());
    };

    match fd {
        VirtualFd::Stdout
        | VirtualFd::Stderr
        | VirtualFd::DevNull
        | VirtualFd::DevZero
        | VirtualFd::Stdin => Ok(()),
        VirtualFd::PipeWriter(writer) => {
            for chunk in data.chunks(64 * 1024) {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(RuntimeError::Cancelled),
                    res = writer.write(chunk) => res?,
                }
            }
            Ok(())
        }
        VirtualFd::VfsFile(file) => {
            let mut guard = file
                .lock()
                .map_err(|_| RuntimeError::Io(std::io::Error::other("output VFS lock poisoned")))?;
            let mut offset = 0usize;
            while offset < data.len() {
                let n = guard.write(&data[offset..])?;
                if n == 0 {
                    return Err(RuntimeError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "VFS file write returned 0",
                    )));
                }
                offset += n;
            }
            guard.flush()?;
            Ok(())
        }
        VirtualFd::PipeReader(_) => Err(RuntimeError::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            format!("fd {fd_num} is not writable"),
        ))),
    }
}
