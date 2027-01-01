//! Unified `/bin` and `/usr/bin` command registry across built-ins, Wasm packs,
//! shebang scripts, and host bridges (`P2.5`).

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use potemkin_vfs::{FileType, Metadata, OpenFlags, ProcessContextInfo, VfsPath, VirtualRoot};

use crate::bridge::BridgeCommandProvider;
use crate::shell::state::resolve_vfs_path;
use crate::shell::test_eval::check_dac;
use crate::{CommandProvider, HostCommandBridge, WasmCommandProvider, WasmRunner};

const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
const MAX_SHEBANG_DEPTH: usize = 8;

/// Error returned when resolving a command name or VFS path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandResolveError {
    NotFound(String),
    PermissionDenied(String),
    IsADirectory(String),
    ExecFormatError(String),
}

impl CommandResolveError {
    /// Exit status code per POSIX/Bash conventions (`127` not found, `126` not executable).
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::NotFound(_) => 127,
            Self::PermissionDenied(_) | Self::IsADirectory(_) | Self::ExecFormatError(_) => 126,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::NotFound(cmd) => format!("{cmd}: command not found"),
            Self::PermissionDenied(cmd) => format!("{cmd}: Permission denied"),
            Self::IsADirectory(cmd) => format!("{cmd}: Is a directory"),
            Self::ExecFormatError(cmd) => format!("{cmd}: Exec format error"),
        }
    }
}

/// Outcome of resolving an external/VFS command invocation.
pub enum ResolvedCommand {
    /// Dispatch to a registered [`CommandProvider`] (Wasm pack, host bridge, or Rust tool).
    Provider {
        provider: Arc<dyn CommandProvider>,
        argv0: String,
        args: Vec<String>,
        vfs_path: Option<VfsPath>,
    },
    /// Execute a VFS shell script (`#!/bin/sh`, `#!/bin/bash`, or executable text script).
    Script {
        vfs_path: VfsPath,
        contents: String,
        argv0: String,
        args: Vec<String>,
    },
}

/// Parsed `#!` shebang header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shebang {
    pub interpreter: String,
    pub arg: Option<String>,
}

/// Parse a `#!` shebang line from the beginning of a file buffer.
pub fn parse_shebang(bytes: &[u8]) -> Option<Shebang> {
    if !bytes.starts_with(b"#!") {
        return None;
    }
    let line_end = bytes
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(bytes.len());
    let raw_line = std::str::from_utf8(&bytes[2..line_end]).ok()?;
    let trimmed = raw_line.trim_end_matches('\r').trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut split_idx = None;
    for (idx, ch) in trimmed.char_indices() {
        if ch == ' ' || ch == '\t' {
            split_idx = Some(idx);
            break;
        }
    }
    match split_idx {
        Some(idx) => {
            let interp = trimmed[..idx].to_owned();
            let rest = trimmed[idx..].trim();
            let arg = (!rest.is_empty()).then(|| rest.to_owned());
            Some(Shebang {
                interpreter: interp,
                arg,
            })
        }
        None => Some(Shebang {
            interpreter: trimmed.to_owned(),
            arg: None,
        }),
    }
}

/// Registry resolving virtual executable names (`argv0`) across all command tiers (Phase 2 `P2.5`).
#[derive(Default)]
pub struct CommandRegistry {
    providers: RwLock<BTreeMap<String, Arc<dyn CommandProvider>>>,
    bridges: RwLock<BTreeMap<String, Arc<dyn HostCommandBridge>>>,
}

impl CommandRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_provider(&self, provider: Arc<dyn CommandProvider>) {
        if let Ok(mut guard) = self.providers.write() {
            guard.insert(provider.name().to_owned(), provider);
        }
    }

    /// Convenience helper to register a Wasm module/component under `name`.
    pub fn register_wasm(
        &self,
        name: impl Into<String>,
        wasm_bytes: impl Into<Arc<[u8]>>,
        runner: WasmRunner,
    ) {
        let provider: Arc<dyn CommandProvider> =
            Arc::new(WasmCommandProvider::new(name, wasm_bytes, runner));
        self.register_provider(provider);
    }

    pub fn register_bridge(&self, name: impl Into<String>, bridge: Arc<dyn HostCommandBridge>) {
        if let Ok(mut guard) = self.bridges.write() {
            guard.insert(name.into(), bridge);
        }
    }

    pub fn get_provider(&self, name: &str) -> Option<Arc<dyn CommandProvider>> {
        self.providers
            .read()
            .ok()
            .and_then(|g| g.get(name).cloned())
    }

    pub fn get_bridge(&self, name: &str) -> Option<Arc<dyn HostCommandBridge>> {
        self.bridges.read().ok().and_then(|g| g.get(name).cloned())
    }

    /// Resolve a [`CommandProvider`] by name, wrapping registered [`HostCommandBridge`]s via
    /// [`BridgeCommandProvider`].
    pub fn resolve_provider(&self, name: &str) -> Option<Arc<dyn CommandProvider>> {
        if let Some(p) = self.get_provider(name) {
            return Some(p);
        }
        self.get_bridge(name)
            .map(|b| Arc::new(BridgeCommandProvider::new(b)) as Arc<dyn CommandProvider>)
    }

    /// List all registered provider names.
    pub fn list_providers(&self) -> Vec<String> {
        self.providers
            .read()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// List all registered host bridge names.
    pub fn list_bridges(&self) -> Vec<String> {
        self.bridges
            .read()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Locate an executable path for `which` / `type` / `command -v`.
    pub fn which_path(
        &self,
        vfs: &VirtualRoot,
        proc_info: &ProcessContextInfo,
        cwd: &VfsPath,
        path_env: &str,
        cmd: &str,
    ) -> Option<String> {
        if cmd.contains('/') {
            let path = resolve_vfs_path(cwd, cmd).ok()?;
            let meta = vfs.stat_with_ctx(proc_info, &path, true).ok()?;
            if meta.file_type == FileType::File && check_exec_perm(proc_info, &meta) {
                return Some(path.as_str().to_owned());
            }
            return None;
        }
        let search = if path_env.is_empty() {
            DEFAULT_PATH
        } else {
            path_env
        };
        for dir in search.split(':').filter(|s| !s.is_empty()) {
            let Ok(dir_path) = resolve_vfs_path(cwd, dir) else {
                continue;
            };
            let Ok(candidate) = dir_path.join(cmd) else {
                continue;
            };
            if let Ok(meta) = vfs.stat_with_ctx(proc_info, &candidate, true)
                && meta.file_type == FileType::File
                && check_exec_perm(proc_info, &meta)
            {
                return Some(candidate.as_str().to_owned());
            }
        }
        if self.resolve_provider(cmd).is_some() {
            return Some(format!("/usr/bin/{cmd}"));
        }
        None
    }

    /// Resolve a command name or VFS path across `PATH`, executable permissions, shebang `#!`,
    /// registered [`CommandProvider`]s, and [`HostCommandBridge`]s.
    pub fn resolve_command(
        &self,
        vfs: &VirtualRoot,
        proc_info: &ProcessContextInfo,
        cwd: &VfsPath,
        path_env: &str,
        cmd: &str,
        args: &[String],
    ) -> Result<ResolvedCommand, CommandResolveError> {
        self.resolve_command_depth(vfs, proc_info, cwd, path_env, cmd, args, 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_command_depth(
        &self,
        vfs: &VirtualRoot,
        proc_info: &ProcessContextInfo,
        cwd: &VfsPath,
        path_env: &str,
        cmd: &str,
        args: &[String],
        depth: usize,
    ) -> Result<ResolvedCommand, CommandResolveError> {
        if depth > MAX_SHEBANG_DEPTH {
            return Err(CommandResolveError::ExecFormatError(cmd.to_owned()));
        }

        if cmd.contains('/') {
            let path = resolve_vfs_path(cwd, cmd)
                .map_err(|_| CommandResolveError::NotFound(cmd.to_owned()))?;
            let meta = match vfs.stat_with_ctx(proc_info, &path, true) {
                Ok(m) => m,
                Err(_) => {
                    if let Some(p) = self.resolve_provider(cmd) {
                        return Ok(ResolvedCommand::Provider {
                            provider: p,
                            argv0: cmd.to_owned(),
                            args: args.to_vec(),
                            vfs_path: None,
                        });
                    }
                    return Err(CommandResolveError::NotFound(cmd.to_owned()));
                }
            };
            if meta.file_type == FileType::Dir {
                return Err(CommandResolveError::IsADirectory(cmd.to_owned()));
            }
            if !check_exec_perm(proc_info, &meta) {
                return Err(CommandResolveError::PermissionDenied(cmd.to_owned()));
            }
            return self
                .dispatch_vfs_executable(vfs, proc_info, cwd, path_env, &path, cmd, args, depth);
        }

        let search = if path_env.is_empty() {
            DEFAULT_PATH
        } else {
            path_env
        };
        let mut saw_perm_denied: Option<String> = None;

        for dir in search.split(':').filter(|s| !s.is_empty()) {
            let Ok(dir_path) = resolve_vfs_path(cwd, dir) else {
                continue;
            };
            let Ok(candidate) = dir_path.join(cmd) else {
                continue;
            };
            let Ok(meta) = vfs.stat_with_ctx(proc_info, &candidate, true) else {
                continue;
            };
            if meta.file_type == FileType::Dir {
                continue;
            }
            if !check_exec_perm(proc_info, &meta) {
                if saw_perm_denied.is_none() {
                    saw_perm_denied = Some(candidate.as_str().to_owned());
                }
                continue;
            }
            return self.dispatch_vfs_executable(
                vfs, proc_info, cwd, path_env, &candidate, cmd, args, depth,
            );
        }

        if let Some(provider) = self.resolve_provider(cmd) {
            return Ok(ResolvedCommand::Provider {
                provider,
                argv0: cmd.to_owned(),
                args: args.to_vec(),
                vfs_path: None,
            });
        }

        if let Some(denied) = saw_perm_denied {
            return Err(CommandResolveError::PermissionDenied(denied));
        }

        Err(CommandResolveError::NotFound(cmd.to_owned()))
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_vfs_executable(
        &self,
        vfs: &VirtualRoot,
        proc_info: &ProcessContextInfo,
        cwd: &VfsPath,
        path_env: &str,
        vfs_path: &VfsPath,
        argv0: &str,
        args: &[String],
        depth: usize,
    ) -> Result<ResolvedCommand, CommandResolveError> {
        let bytes = read_vfs_file_bytes(vfs, proc_info, vfs_path)
            .map_err(|_| CommandResolveError::PermissionDenied(vfs_path.as_str().to_owned()))?;

        if let Some(shebang) = parse_shebang(&bytes) {
            let interp_base = shebang
                .interpreter
                .rsplit('/')
                .next()
                .unwrap_or(&shebang.interpreter);

            if interp_base == "env" {
                let Some(env_arg) = shebang.arg else {
                    return Err(CommandResolveError::ExecFormatError(
                        vfs_path.as_str().to_owned(),
                    ));
                };
                let mut tokens: Vec<String> = if let Some(rest) = env_arg.strip_prefix("-S") {
                    rest.split_whitespace().map(str::to_owned).collect()
                } else {
                    vec![env_arg]
                };
                if tokens.is_empty() {
                    return Err(CommandResolveError::ExecFormatError(
                        vfs_path.as_str().to_owned(),
                    ));
                }
                let target = tokens.remove(0);
                let mut new_args = tokens;
                new_args.push(vfs_path.as_str().to_owned());
                new_args.extend(args.iter().cloned());

                let target_base = target.rsplit('/').next().unwrap_or(&target);
                if (target_base == "sh" || target_base == "bash")
                    && self.resolve_provider(target_base).is_none()
                    && let Ok(text) = String::from_utf8(bytes)
                {
                    return Ok(ResolvedCommand::Script {
                        vfs_path: vfs_path.clone(),
                        contents: text,
                        argv0: vfs_path.as_str().to_owned(),
                        args: args.to_vec(),
                    });
                }

                return self.resolve_command_depth(
                    vfs,
                    proc_info,
                    cwd,
                    path_env,
                    &target,
                    &new_args,
                    depth + 1,
                );
            }

            if (interp_base == "sh" || interp_base == "bash")
                && self.resolve_provider(interp_base).is_none()
                && shebang.arg.is_none()
                && let Ok(text) = String::from_utf8(bytes.clone())
            {
                return Ok(ResolvedCommand::Script {
                    vfs_path: vfs_path.clone(),
                    contents: text,
                    argv0: vfs_path.as_str().to_owned(),
                    args: args.to_vec(),
                });
            }

            let mut new_args = Vec::new();
            if let Some(opt_arg) = shebang.arg {
                new_args.push(opt_arg);
            }
            new_args.push(vfs_path.as_str().to_owned());
            new_args.extend(args.iter().cloned());

            if let Some(provider) = self
                .resolve_provider(&shebang.interpreter)
                .or_else(|| self.resolve_provider(interp_base))
            {
                return Ok(ResolvedCommand::Provider {
                    provider,
                    argv0: shebang.interpreter,
                    args: new_args,
                    vfs_path: Some(vfs_path.clone()),
                });
            }

            return self.resolve_command_depth(
                vfs,
                proc_info,
                cwd,
                path_env,
                &shebang.interpreter,
                &new_args,
                depth + 1,
            );
        }

        // Not a `#!` file: match registered provider by full VFS path or basename.
        if let Some(provider) = self
            .resolve_provider(vfs_path.as_str())
            .or_else(|| vfs_path.file_name().and_then(|n| self.resolve_provider(n)))
        {
            return Ok(ResolvedCommand::Provider {
                provider,
                argv0: argv0.to_owned(),
                args: args.to_vec(),
                vfs_path: Some(vfs_path.clone()),
            });
        }

        // Reject ELF / Wasm binaries without a registered provider.
        if bytes.starts_with(b"\0asm") || bytes.starts_with(b"\x7fELF") {
            return Err(CommandResolveError::ExecFormatError(
                vfs_path.as_str().to_owned(),
            ));
        }

        // POSIX fallback: executable text script without `#!`.
        if let Ok(text) = String::from_utf8(bytes) {
            return Ok(ResolvedCommand::Script {
                vfs_path: vfs_path.clone(),
                contents: text,
                argv0: argv0.to_owned(),
                args: args.to_vec(),
            });
        }

        Err(CommandResolveError::ExecFormatError(
            vfs_path.as_str().to_owned(),
        ))
    }
}

impl std::fmt::Debug for CommandRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandRegistry").finish_non_exhaustive()
    }
}

fn check_exec_perm(proc_info: &ProcessContextInfo, meta: &Metadata) -> bool {
    if meta.file_type == FileType::Dir {
        return false;
    }
    check_dac(proc_info, meta, 0o1)
}

fn read_vfs_file_bytes(
    vfs: &VirtualRoot,
    proc_info: &ProcessContextInfo,
    path: &VfsPath,
) -> Result<Vec<u8>, potemkin_vfs::VfsError> {
    let mut file = vfs.open_with_ctx(
        proc_info,
        path,
        OpenFlags {
            read: true,
            ..Default::default()
        },
    )?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() >= 1024 * 1024 {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use potemkin_vfs::{MemoryMount, VfsMount};

    struct EchoArgsProvider(&'static str);

    #[async_trait]
    impl CommandProvider for EchoArgsProvider {
        fn name(&self) -> &str {
            self.0
        }

        async fn execute(
            &self,
            ctx: crate::ProcessContext,
        ) -> Result<crate::ExitStatus, crate::RuntimeError> {
            let line = format!("{}:{}\n", ctx.argv0, ctx.args.join("|"));
            if let Some(fd) = ctx.fd_table.get(1) {
                crate::proc::write_fd_all(fd, line.as_bytes()).await?;
            }
            Ok(crate::ExitStatus::success())
        }
    }

    fn setup_vfs() -> Arc<VirtualRoot> {
        let root = Arc::new(VirtualRoot::new());
        let mem = Arc::new(MemoryMount::new());
        mem.mkdir(&VfsPath::new("/usr").expect("p"), 0o755)
            .expect("mkdir");
        mem.mkdir(&VfsPath::new("/usr/bin").expect("p"), 0o755)
            .expect("mkdir");
        mem.mkdir(&VfsPath::new("/usr/local").expect("p"), 0o755)
            .expect("mkdir");
        mem.mkdir(&VfsPath::new("/usr/local/bin").expect("p"), 0o755)
            .expect("mkdir");
        root.mount(VfsPath::root(), mem).expect("mount");
        root
    }

    #[test]
    fn parses_shebang_variants() {
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env python3\nprint(1)\n"),
            Some(Shebang {
                interpreter: "/usr/bin/env".to_owned(),
                arg: Some("python3".to_owned()),
            })
        );
        assert_eq!(
            parse_shebang(b"#! /bin/bash -e\r\necho hi\n"),
            Some(Shebang {
                interpreter: "/bin/bash".to_owned(),
                arg: Some("-e".to_owned()),
            })
        );
        assert_eq!(parse_shebang(b"echo hi\n"), None);
    }

    #[test]
    fn resolves_shebang_env_and_checks_executable_bit() {
        let vfs = setup_vfs();
        let root_info = ProcessContextInfo {
            pid: 1,
            uid: 0,
            gid: 0,
            umask: 0o022,
            cwd: VfsPath::root(),
            open_fds: Vec::new(),
        };
        let proc_info = ProcessContextInfo {
            pid: 2,
            uid: 1000,
            gid: 1000,
            umask: 0o022,
            cwd: VfsPath::root(),
            open_fds: Vec::new(),
        };

        // Write a non-executable script as root in /usr/local/bin
        let script_path = VfsPath::new("/usr/local/bin/mytool").expect("p");
        {
            let mut f = vfs
                .open_with_ctx(
                    &root_info,
                    &script_path,
                    OpenFlags {
                        write: true,
                        create: true,
                        mode: 0o644,
                        ..Default::default()
                    },
                )
                .expect("open");
            f.write(b"#!/usr/bin/env python3\nprint('ok')\n")
                .expect("write");
        }

        let reg = CommandRegistry::new();
        reg.register_provider(Arc::new(EchoArgsProvider("python3")));

        let res_no_exec = reg.resolve_command(
            &vfs,
            &proc_info,
            &VfsPath::root(),
            "/usr/local/bin:/usr/bin:/bin",
            "mytool",
            &["--flag".to_owned()],
        );
        assert!(matches!(
            res_no_exec,
            Err(CommandResolveError::PermissionDenied(_))
        ));

        // Mark executable
        let (m, rel) = vfs.resolve_mount(&script_path).expect("mount");
        m.set_mode(&rel, 0o755).expect("chmod");

        let res_exec = reg
            .resolve_command(
                &vfs,
                &proc_info,
                &VfsPath::root(),
                "/usr/local/bin:/usr/bin:/bin",
                "mytool",
                &["--flag".to_owned()],
            )
            .expect("resolved");

        match res_exec {
            ResolvedCommand::Provider {
                provider,
                argv0,
                args,
                ..
            } => {
                assert_eq!(provider.name(), "python3");
                assert_eq!(argv0, "python3");
                assert_eq!(
                    args,
                    vec!["/usr/local/bin/mytool".to_owned(), "--flag".to_owned()]
                );
            }
            ResolvedCommand::Script { .. } => panic!("expected python3 provider"),
        }
    }
}
