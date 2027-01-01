//! Potemkin Bash guest (`bash.wasm`) built on `brush-core 0.6.0` and `brush-builtins 0.3.0`.
//!
//! Runs completely inside Wasmtime (or a browser WASI host). External commands are routed through
//! Potemkin's `potemkin_proc` host bridge so every tool stays inside the sandbox.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use brush_builtins::{BuiltinSet, default_builtins};
use brush_core::builtins::{
    Builtin, ContentOptions, ContentType, Invocation, ParseArgs, Registration, UsageError,
};
use brush_core::extensions::{
    DefaultErrorFormatter, ProcessLauncher, ShellExtensionsImpl,
};
use brush_core::openfiles::OpenFiles;
use brush_core::processes::{ChildProcess, LaunchRequest};
use brush_core::{
    ExecutionContext, ExecutionResult, ProfileLoadBehavior, RcLoadBehavior, Shell, SourceInfo,
};
use serde::{Deserialize, Serialize};

const WASI_ENOENT: i32 = 44;
const WASI_ENOBUFS: i32 = 42;

#[link(wasm_import_module = "potemkin_proc")]
unsafe extern "C" {
    fn host_spawn(req_ptr: i32, req_len: i32, out_len_ptr: i32) -> i32;
    fn host_read_result(handle: i32, out_ptr: i32, out_cap: i32) -> i32;
}

#[derive(Serialize)]
struct SpawnRequest {
    program: String,
    args: Vec<String>,
    cwd: Option<String>,
    env: Option<BTreeMap<String, String>>,
    stdin_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gid: Option<u32>,
}

#[derive(Deserialize)]
struct SpawnResponse {
    code: i32,
    stdout_b64: String,
    stderr_b64: String,
}

fn call_host_spawn(req: &SpawnRequest) -> Result<SpawnResponse, i32> {
    let payload = serde_json::to_vec(req).map_err(|_| 28)?;
    let mut out_len: u32 = 0;

    // SAFETY: `payload` is valid readable memory for `payload.len()` bytes, and `out_len` is a
    // valid writable 4-byte aligned `u32` on the stack for the duration of the host call.
    let handle = unsafe {
        host_spawn(
            payload.as_ptr() as i32,
            payload.len() as i32,
            std::ptr::addr_of_mut!(out_len) as i32,
        )
    };
    if handle < 0 {
        return Err(-handle);
    }

    let mut buf = vec![0u8; out_len as usize];
    // SAFETY: `buf` is exclusively owned writable memory of `buf.len()` bytes matching `out_len`.
    let n = unsafe { host_read_result(handle, buf.as_mut_ptr() as i32, buf.len() as i32) };
    if n < 0 {
        return Err(if -n == WASI_ENOBUFS { WASI_ENOBUFS } else { -n });
    }
    buf.truncate(n as usize);
    serde_json::from_slice(&buf).map_err(|_| 29)
}

#[derive(Clone, Default)]
struct PotemkinProcessLauncher;

type PotemkinExtensions = ShellExtensionsImpl<DefaultErrorFormatter, PotemkinProcessLauncher>;

impl ProcessLauncher for PotemkinProcessLauncher {
    fn spawn(&self, request: LaunchRequest) -> Result<ChildProcess, io::Error> {
        let join = tokio::spawn(async move {
            let open_files = request.open_files;
            let mut stdin_bytes = Vec::new();
            if let Some(mut stdin_file) = open_files.try_fd(OpenFiles::STDIN_FD).cloned() {
                let mut chunk = [0u8; 8192];
                loop {
                    match stdin_file.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => stdin_bytes.extend_from_slice(&chunk[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            // Yield so upstream in-memory pipe writers run cooperatively.
                            tokio::task::yield_now().await;
                        }
                        Err(_) => break,
                    }
                }
            }

            let program_str = {
                let p = request.program.to_string_lossy();
                if p.is_empty() {
                    request.argv0.clone()
                } else {
                    p.into_owned()
                }
            };

            let env_map: BTreeMap<String, String> = request.env.into_iter().collect();
            let spawn_req = SpawnRequest {
                program: program_str.clone(),
                args: request.args,
                cwd: Some(request.working_dir.to_string_lossy().into_owned()),
                env: Some(env_map),
                stdin_b64: BASE64.encode(&stdin_bytes),
                uid: None,
                gid: None,
            };

            let resp = match call_host_spawn(&spawn_req) {
                Ok(r) => r,
                Err(WASI_ENOENT) => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("{}: command not found", request.argv0),
                    ));
                }
                Err(errno) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("{}: spawn failed (errno {errno})", request.argv0),
                    ));
                }
            };

            let stdout = BASE64.decode(resp.stdout_b64.as_bytes()).unwrap_or_default();
            let stderr = BASE64.decode(resp.stderr_b64.as_bytes()).unwrap_or_default();

            if !stdout.is_empty()
                && let Some(mut out) = open_files.try_fd(OpenFiles::STDOUT_FD).cloned()
            {
                let _ = out.write_all(&stdout);
                let _ = out.flush();
            }
            if !stderr.is_empty()
                && let Some(mut err) = open_files.try_fd(OpenFiles::STDERR_FD).cloned()
            {
                let _ = err.write_all(&stderr);
                let _ = err.flush();
            }

            // Explicitly drop all FDs so downstream pipe readers receive EOF immediately.
            drop(open_files);

            Ok(ExecutionResult::new((resp.code & 0xff) as u8))
        });

        Ok(ChildProcess::from_future(async move {
            join.await
                .unwrap_or_else(|e| Err(io::Error::other(e.to_string())))
        }))
    }
}

struct SimpleBuiltin {
    name: String,
    args: Vec<String>,
}

impl ParseArgs for SimpleBuiltin {
    fn content(
        name: &str,
        content_type: ContentType,
        _options: &ContentOptions,
    ) -> Result<String, brush_core::Error> {
        Ok(match content_type {
            ContentType::ShortUsage => format!("{name}\n"),
            _ => format!("{name} - Potemkin faux-Linux builtin.\n"),
        })
    }

    fn parse(invocation: Invocation<'_>) -> Result<Self, UsageError> {
        Ok(Self {
            name: invocation.name().to_owned(),
            args: invocation.into_args().into_iter().map(String::from).collect(),
        })
    }
}

impl Builtin<PotemkinExtensions> for SimpleBuiltin {
    type Error = brush_core::Error;

    async fn execute(
        self,
        context: ExecutionContext<'_, PotemkinExtensions>,
    ) -> Result<ExecutionResult, Self::Error> {
        let mut stdout = context.stdout();
        let mut stderr = context.stderr();
        let user = context
            .shell
            .env()
            .get_str("USER", context.shell)
            .map(|s| s.into_owned())
            .unwrap_or_else(|| "user".to_owned());

        match self.name.as_str() {
            "id" => {
                let is_root = user == "root";
                let (uid, name) = if is_root { (0, "root") } else { (1000, user.as_str()) };
                let line = if self.args.iter().any(|a| a == "-u") {
                    format!("{uid}\n")
                } else if self.args.iter().any(|a| a == "-g") {
                    format!("{uid}\n")
                } else if self.args.iter().any(|a| a == "-un") {
                    format!("{name}\n")
                } else {
                    format!("uid={uid}({name}) gid={uid}({name}) groups={uid}({name})\n")
                };
                let _ = stdout.write_all(line.as_bytes());
                Ok(ExecutionResult::success())
            }
            "whoami" => {
                let _ = stdout.write_all(format!("{user}\n").as_bytes());
                Ok(ExecutionResult::success())
            }
            "groups" => {
                let _ = stdout.write_all(format!("{user}\n").as_bytes());
                Ok(ExecutionResult::success())
            }
            "hostname" => {
                let _ = stdout.write_all(b"potemkin\n");
                Ok(ExecutionResult::success())
            }
            "mount" => match std::fs::read_to_string("/proc/mounts") {
                Ok(content) => {
                    let _ = stdout.write_all(content.as_bytes());
                    Ok(ExecutionResult::success())
                }
                Err(e) => {
                    let _ = stderr.write_all(format!("mount: {e}\n").as_bytes());
                    Ok(ExecutionResult::general_error())
                }
            },
            "free" => match std::fs::read_to_string("/proc/meminfo") {
                Ok(content) => {
                    let _ = stdout.write_all(content.as_bytes());
                    Ok(ExecutionResult::success())
                }
                Err(e) => {
                    let _ = stderr.write_all(format!("free: {e}\n").as_bytes());
                    Ok(ExecutionResult::general_error())
                }
            },
            "uptime" => match std::fs::read_to_string("/proc/uptime") {
                Ok(content) => {
                    let _ = stdout.write_all(content.as_bytes());
                    Ok(ExecutionResult::success())
                }
                Err(e) => {
                    let _ = stderr.write_all(format!("uptime: {e}\n").as_bytes());
                    Ok(ExecutionResult::general_error())
                }
            },
            "ps" => {
                let mut out = String::from("  PID TTY          TIME CMD\n");
                if let Ok(entries) = std::fs::read_dir("/proc") {
                    for entry in entries.flatten() {
                        let fname = entry.file_name().to_string_lossy().into_owned();
                        if fname.bytes().all(|b| b.is_ascii_digit()) {
                            let cmdline = std::fs::read(entry.path().join("cmdline"))
                                .ok()
                                .map(|b| {
                                    String::from_utf8_lossy(&b)
                                        .replace('\0', " ")
                                        .trim()
                                        .to_owned()
                                })
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| "bash".to_owned());
                            out.push_str(&format!("{fname:>5} ?        00:00:00 {cmdline}\n"));
                        }
                    }
                }
                let _ = stdout.write_all(out.as_bytes());
                Ok(ExecutionResult::success())
            }
            "which" => {
                if self.args.is_empty() {
                    return Ok(ExecutionResult::general_error());
                }
                let path_env = context
                    .shell
                    .env()
                    .get_str("PATH", context.shell)
                    .map(|s| s.into_owned())
                    .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_owned());
                let mut code = 0u8;
                for name in &self.args {
                    let mut found = false;
                    for dir in path_env.split(':').filter(|s| !s.is_empty()) {
                        let cand = Path::new(dir).join(name);
                        if cand.exists() {
                            let _ = stdout.write_all(format!("{}\n", cand.display()).as_bytes());
                            found = true;
                            break;
                        }
                    }
                    if !found && context.shell.builtins().get(name).is_some() {
                        let _ = stdout.write_all(format!("{name}\n").as_bytes());
                        found = true;
                    }
                    if !found {
                        code = 1;
                    }
                }
                Ok(ExecutionResult::new(code))
            }
            "sudo" => {
                let mut idx = 0usize;
                while idx < self.args.len() {
                    let a = &self.args[idx];
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if a.starts_with('-') && a.len() > 1 {
                        if matches!(a.as_str(), "-u" | "-g" | "-C" | "-p" | "-r" | "-t" | "-U") {
                            idx += 2;
                        } else {
                            idx += 1;
                        }
                    } else {
                        break;
                    }
                }
                let Some(cmd) = self.args.get(idx) else {
                    let _ = stderr.write_all(b"usage: sudo command [args...]\n");
                    return Ok(ExecutionResult::general_error());
                };
                let rest = self.args[idx + 1..].to_vec();
                match cmd.as_str() {
                    "id" => {
                        let line = if rest.iter().any(|a| a == "-u" || a == "-g") {
                            "0\n"
                        } else if rest.iter().any(|a| a == "-un") {
                            "root\n"
                        } else {
                            "uid=0(root) gid=0(root) groups=0(root)\n"
                        };
                        let _ = stdout.write_all(line.as_bytes());
                        return Ok(ExecutionResult::success());
                    }
                    "whoami" => {
                        let _ = stdout.write_all(b"root\n");
                        return Ok(ExecutionResult::success());
                    }
                    _ => {}
                }

                let mut stdin_bytes = Vec::new();
                let mut stdin = context.stdin();
                let mut buf = [0u8; 8192];
                loop {
                    match stdin.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => stdin_bytes.extend_from_slice(&buf[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }

                let mut env_map = BTreeMap::new();
                for (k, v) in context.shell.env().iter_exported() {
                    if let brush_core::ShellValue::String(s) = v.resolve_value(context.shell) {
                        env_map.insert(k.clone(), s);
                    }
                }
                env_map.insert("USER".to_owned(), "root".to_owned());
                env_map.insert("LOGNAME".to_owned(), "root".to_owned());

                let req = SpawnRequest {
                    program: cmd.clone(),
                    args: rest,
                    cwd: Some(context.shell.working_dir().to_string_lossy().into_owned()),
                    env: Some(env_map),
                    stdin_b64: BASE64.encode(&stdin_bytes),
                    uid: Some(0),
                    gid: Some(0),
                };
                match call_host_spawn(&req) {
                    Ok(resp) => {
                        let out = BASE64.decode(resp.stdout_b64.as_bytes()).unwrap_or_default();
                        let err = BASE64.decode(resp.stderr_b64.as_bytes()).unwrap_or_default();
                        if !out.is_empty() {
                            let _ = stdout.write_all(&out);
                        }
                        if !err.is_empty() {
                            let _ = stderr.write_all(&err);
                        }
                        Ok(ExecutionResult::new((resp.code & 0xff) as u8))
                    }
                    Err(WASI_ENOENT) => {
                        let _ = stderr.write_all(format!("sudo: {cmd}: command not found\n").as_bytes());
                        Ok(ExecutionResult::new(127))
                    }
                    Err(errno) => {
                        let _ = stderr.write_all(
                            format!("sudo: {cmd}: failed (errno {errno})\n").as_bytes(),
                        );
                        Ok(ExecutionResult::new(126))
                    }
                }
            }
            _ => Ok(ExecutionResult::general_error()),
        }
    }
}

struct CliOptions {
    command_string: Option<String>,
    script_file: Option<String>,
    shell_name: Option<String>,
    shell_args: Vec<String>,
    errexit: bool,
    nounset: bool,
    xtrace: bool,
    posix: bool,
    enabled_options: Vec<String>,
}

fn parse_cli(raw_args: &[String]) -> CliOptions {
    let mut opts = CliOptions {
        command_string: None,
        script_file: None,
        shell_name: raw_args.first().cloned(),
        shell_args: Vec::new(),
        errexit: false,
        nounset: false,
        xtrace: false,
        posix: raw_args
            .first()
            .is_some_and(|a| a == "sh" || a.ends_with("/sh")),
        enabled_options: Vec::new(),
    };

    let mut i = 1usize;
    let mut want_command_string = false;
    while i < raw_args.len() {
        let a = &raw_args[i];
        if a == "--" {
            i += 1;
            break;
        }
        if a == "--norc" || a == "--noprofile" {
            i += 1;
            continue;
        }
        if a == "--posix" {
            opts.posix = true;
            i += 1;
            continue;
        }
        if a == "-o" {
            if let Some(opt) = raw_args.get(i + 1) {
                opts.enabled_options.push(opt.clone());
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            let mut flags_only = true;
            for ch in a.chars().skip(1) {
                match ch {
                    'c' => want_command_string = true,
                    'e' => opts.errexit = true,
                    'u' => opts.nounset = true,
                    'x' => opts.xtrace = true,
                    's' => {}
                    _ => {
                        flags_only = false;
                    }
                }
            }
            if flags_only {
                i += 1;
                continue;
            }
        }
        break;
    }

    if want_command_string {
        if let Some(cmd) = raw_args.get(i) {
            opts.command_string = Some(cmd.clone());
            i += 1;
            if let Some(name) = raw_args.get(i) {
                opts.shell_name = Some(name.clone());
                i += 1;
            }
            if i < raw_args.len() {
                opts.shell_args = raw_args[i..].to_vec();
            }
        }
    } else if let Some(file) = raw_args.get(i) {
        opts.script_file = Some(file.clone());
        opts.shell_name = Some(file.clone());
        i += 1;
        if i < raw_args.len() {
            opts.shell_args = raw_args[i..].to_vec();
        }
    }

    opts
}

async fn run_main() -> u8 {
    let raw_args: Vec<String> = std::env::args().collect();
    let cli = parse_cli(&raw_args);

    let builtin_set = if cli.posix {
        BuiltinSet::ShMode
    } else {
        BuiltinSet::BashMode
    };

    let initial_wd = ["PWD", "HOME"]
        .into_iter()
        .filter_map(|k| std::env::var(k).ok())
        .chain(["/workspace".to_owned(), "/tmp".to_owned()])
        .map(PathBuf::from)
        .find(|p| p.is_dir())
        .unwrap_or_else(|| PathBuf::from("/"));

    let mut builder = Shell::builder_with_extensions::<PotemkinExtensions>()
        .builtins(default_builtins(builtin_set))
        .profile(ProfileLoadBehavior::Skip)
        .rc(RcLoadBehavior::Skip)
        .no_editing(true)
        .do_not_inherit_env(false)
        .kill_external_commands_on_drop(true)
        .posix(cli.posix)
        .sh_mode(cli.posix)
        .exit_on_nonzero_command_exit(cli.errexit)
        .treat_unset_variables_as_error(cli.nounset)
        .print_commands_and_arguments(cli.xtrace)
        .enable_options(cli.enabled_options)
        .maybe_shell_name(cli.shell_name)
        .shell_args(cli.shell_args)
        .working_dir(initial_wd);

    for name in [
        "sudo", "id", "whoami", "groups", "hostname", "mount", "free", "uptime", "ps", "which",
    ] {
        builder = builder.builtin(name, Registration::of::<SimpleBuiltin>());
    }

    let mut shell = match builder.build().await {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(io::stderr(), "bash: failed to initialize shell: {e}");
            return 1;
        }
    };

    let (script, source_name) = if let Some(cmd) = cli.command_string {
        (cmd, "-c".to_owned())
    } else if let Some(path) = cli.script_file {
        match std::fs::read_to_string(&path) {
            Ok(content) => (content, path),
            Err(e) => {
                let _ = writeln!(io::stderr(), "bash: {path}: {e}");
                return 127;
            }
        }
    } else {
        let mut buf = String::new();
        if let Err(e) = io::stdin().read_to_string(&mut buf) {
            let _ = writeln!(io::stderr(), "bash: stdin read error: {e}");
            return 1;
        }
        (buf, "stdin".to_owned())
    };

    let res = if source_name == "-c" {
        shell.run_dash_c_command(script).await
    } else {
        let params = shell.default_exec_params();
        shell
            .run_string(script, &SourceInfo::from(source_name.as_str()), &params)
            .await
    };

    match res {
        Ok(r) => u8::from(r.exit_code),
        Err(e) => {
            let _ = writeln!(io::stderr(), "{e}");
            1
        }
    }
}

fn main() {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(io::stderr(), "bash: runtime init failed: {e}");
            std::process::exit(1);
        }
    };
    let code = rt.block_on(run_main());
    std::process::exit(i32::from(code));
}
