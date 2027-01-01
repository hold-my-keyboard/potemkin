//! Reusable cross-platform [`HostCommandBridge`] wrapping native host CLI binaries (`P6.3`).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Instant;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::{ExecOutput, ExitStatus, HostBridgePolicy, HostCommandBridge, RuntimeError};

const DEFAULT_WINDOWS_PATHEXT: &[&str] = &[".COM", ".EXE", ".BAT", ".CMD"];

/// Validation rule for a CLI flag's value in [`ArgSchema`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlagValueRule {
    /// Boolean flag that takes no value (rejects `--flag=value`).
    None,
    /// Requires a single value (via `--flag=val` or `--flag val`).
    Any,
    /// Requires a single non-empty value.
    NonEmpty,
    /// Requires a value matching one of the allowed strings.
    OneOf(Vec<String>),
    /// Requires a signed 64-bit integer within optional inclusive `[min, max]` bounds.
    Integer { min: Option<i64>, max: Option<i64> },
    /// Requires a non-empty file/directory path value without NUL bytes.
    Path,
}

/// Rule matching one or more CLI flag aliases (e.g. `["-F", "--render-format"]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlagRule {
    pub names: Vec<String>,
    pub value: FlagValueRule,
}

impl FlagRule {
    pub fn new(names: impl IntoIterator<Item = impl Into<String>>, value: FlagValueRule) -> Self {
        Self {
            names: names.into_iter().map(Into::into).collect(),
            value,
        }
    }
}

/// Validation rule for positional (non-flag) CLI arguments in [`ArgSchema`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PositionalRule {
    /// Any positional argument is accepted.
    Any,
    /// Must be non-empty.
    NonEmpty,
    /// Must exactly match one of the allowed values.
    OneOf(Vec<String>),
    /// Must be a path ending with one of the allowed extensions (case-insensitive, without leading `.`).
    PathWithExtensions(Vec<String>),
}

/// Extra CLI argument schema enforcing flag arity, value types, and positional constraints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArgSchema {
    pub flag_rules: Vec<FlagRule>,
    pub reject_unknown_flags: bool,
    pub positional_rules: Vec<PositionalRule>,
    pub min_positional_args: usize,
    pub max_positional_args: Option<usize>,
    pub stop_flags_at_double_dash: bool,
}

impl ArgSchema {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_flag_rule(mut self, rule: FlagRule) -> Self {
        self.flag_rules.push(rule);
        self
    }

    pub fn reject_unknown_flags(mut self, reject: bool) -> Self {
        self.reject_unknown_flags = reject;
        self
    }

    pub fn with_positional_rule(mut self, rule: PositionalRule) -> Self {
        self.positional_rules.push(rule);
        self
    }

    pub fn with_positional_bounds(mut self, min: usize, max: Option<usize>) -> Self {
        self.min_positional_args = min;
        self.max_positional_args = max;
        self
    }

    pub fn stop_flags_at_double_dash(mut self, stop: bool) -> Self {
        self.stop_flags_at_double_dash = stop;
        self
    }

    /// Validate `args` against the configured flag and positional rules.
    pub fn validate(&self, args: &[String]) -> Result<(), RuntimeError> {
        let mut after_double_dash = false;
        let mut positional_count = 0usize;
        let mut idx = 0usize;

        while idx < args.len() {
            let arg = &args[idx];
            if arg.contains('\0') {
                return Err(RuntimeError::BridgeDenied(
                    "argument contains NUL byte".to_owned(),
                ));
            }

            if !after_double_dash && arg == "--" && self.stop_flags_at_double_dash {
                after_double_dash = true;
                idx += 1;
                continue;
            }

            if !after_double_dash && arg.starts_with('-') && arg.len() > 1 {
                let (flag_name, inline_val) = match arg.split_once('=') {
                    Some((head, val)) => (head, Some(val)),
                    None => (arg.as_str(), None),
                };

                let rule = self
                    .flag_rules
                    .iter()
                    .find(|r| r.names.iter().any(|n| n == flag_name));

                let Some(rule) = rule else {
                    if self.reject_unknown_flags {
                        return Err(RuntimeError::BridgeDenied(format!(
                            "flag '{flag_name}' is not permitted by argument schema"
                        )));
                    }
                    idx += 1;
                    continue;
                };

                match &rule.value {
                    FlagValueRule::None => {
                        if inline_val.is_some() {
                            return Err(RuntimeError::BridgeDenied(format!(
                                "flag '{flag_name}' does not accept a value"
                            )));
                        }
                        idx += 1;
                    }
                    other => {
                        let (val, consumed_next) = match inline_val {
                            Some(v) => (v, false),
                            None => {
                                let Some(next) = args.get(idx + 1) else {
                                    return Err(RuntimeError::BridgeDenied(format!(
                                        "flag '{flag_name}' requires a value"
                                    )));
                                };
                                if next.contains('\0') {
                                    return Err(RuntimeError::BridgeDenied(
                                        "argument contains NUL byte".to_owned(),
                                    ));
                                }
                                let is_negative_int =
                                    matches!(other, FlagValueRule::Integer { .. })
                                        && next.parse::<i64>().is_ok();
                                if next.starts_with('-') && next.len() > 1 && !is_negative_int {
                                    return Err(RuntimeError::BridgeDenied(format!(
                                        "flag '{flag_name}' requires a value before '{next}'"
                                    )));
                                }
                                (next.as_str(), true)
                            }
                        };

                        validate_flag_value(flag_name, val, other)?;
                        idx += if consumed_next { 2 } else { 1 };
                    }
                }
                continue;
            }

            if let Some(max) = self.max_positional_args
                && positional_count >= max
            {
                return Err(RuntimeError::BridgeDenied(format!(
                    "unexpected positional argument '{arg}' (max {max})"
                )));
            }

            if let Some(pos_rule) = self.positional_rules.get(positional_count) {
                validate_positional_value(positional_count, arg, pos_rule)?;
            }

            positional_count += 1;
            idx += 1;
        }

        if positional_count < self.min_positional_args {
            return Err(RuntimeError::BridgeDenied(format!(
                "expected at least {} positional argument(s), got {positional_count}",
                self.min_positional_args
            )));
        }

        Ok(())
    }
}

fn validate_flag_value(flag: &str, val: &str, rule: &FlagValueRule) -> Result<(), RuntimeError> {
    match rule {
        FlagValueRule::None | FlagValueRule::Any => Ok(()),
        FlagValueRule::NonEmpty => {
            if val.trim().is_empty() {
                return Err(RuntimeError::BridgeDenied(format!(
                    "flag '{flag}' value must not be empty"
                )));
            }
            Ok(())
        }
        FlagValueRule::OneOf(allowed) => {
            if allowed.iter().any(|candidate| candidate == val) {
                Ok(())
            } else {
                Err(RuntimeError::BridgeDenied(format!(
                    "flag '{flag}' value '{val}' is not in allowed set [{}]",
                    allowed.join(", ")
                )))
            }
        }
        FlagValueRule::Integer { min, max } => {
            let parsed = val.parse::<i64>().map_err(|_| {
                RuntimeError::BridgeDenied(format!(
                    "flag '{flag}' expects an integer value, got '{val}'"
                ))
            })?;
            if let Some(lo) = min
                && parsed < *lo
            {
                return Err(RuntimeError::BridgeDenied(format!(
                    "flag '{flag}' value {parsed} is below minimum {lo}"
                )));
            }
            if let Some(hi) = max
                && parsed > *hi
            {
                return Err(RuntimeError::BridgeDenied(format!(
                    "flag '{flag}' value {parsed} exceeds maximum {hi}"
                )));
            }
            Ok(())
        }
        FlagValueRule::Path => {
            if val.is_empty() || val.contains('\0') {
                return Err(RuntimeError::BridgeDenied(format!(
                    "flag '{flag}' path value is invalid"
                )));
            }
            Ok(())
        }
    }
}

fn validate_positional_value(
    index: usize,
    val: &str,
    rule: &PositionalRule,
) -> Result<(), RuntimeError> {
    match rule {
        PositionalRule::Any => Ok(()),
        PositionalRule::NonEmpty => {
            if val.trim().is_empty() {
                return Err(RuntimeError::BridgeDenied(format!(
                    "positional argument #{index} must not be empty"
                )));
            }
            Ok(())
        }
        PositionalRule::OneOf(allowed) => {
            if allowed.iter().any(|candidate| candidate == val) {
                Ok(())
            } else {
                Err(RuntimeError::BridgeDenied(format!(
                    "positional argument '{val}' is not allowed"
                )))
            }
        }
        PositionalRule::PathWithExtensions(exts) => {
            if val.is_empty() || val.contains('\0') {
                return Err(RuntimeError::BridgeDenied(format!(
                    "positional argument #{index} path is invalid"
                )));
            }
            let ext = Path::new(val)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("");
            if exts.iter().any(|allowed| ext.eq_ignore_ascii_case(allowed)) {
                Ok(())
            } else {
                Err(RuntimeError::BridgeDenied(format!(
                    "positional path '{val}' must have extension [{}]",
                    exts.join(", ")
                )))
            }
        }
    }
}

/// Validate that `path` resolves to a canonical regular executable file.
pub fn validate_executable_file(path: &Path) -> Result<PathBuf, RuntimeError> {
    let canonical = std::fs::canonicalize(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            RuntimeError::CommandNotFound(format!("host executable '{}' not found", path.display()))
        } else {
            RuntimeError::Io(err)
        }
    })?;

    let meta = std::fs::metadata(&canonical)?;
    if !meta.is_file() {
        return Err(RuntimeError::CommandNotFound(format!(
            "host executable '{}' is not a regular file",
            canonical.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(RuntimeError::BridgeDenied(format!(
                "host executable '{}' is not executable",
                canonical.display()
            )));
        }
    }

    Ok(canonical)
}

/// Cross-platform executable discovery searching `extra_search_dirs` and `PATH`
/// (with `PATHEXT` `.exe`/`.cmd`/`.bat`/`.com` expansion on Windows), validating a canonical file.
pub fn discover_executable(
    name: &str,
    extra_search_dirs: &[PathBuf],
) -> Result<PathBuf, RuntimeError> {
    let path_env = std::env::var_os("PATH");
    let pathext_env = std::env::var_os("PATHEXT");
    discover_executable_with_env(
        name,
        extra_search_dirs,
        path_env.as_deref(),
        pathext_env.as_deref(),
        cfg!(windows),
    )
}

pub(crate) fn discover_executable_with_env(
    name: &str,
    extra_search_dirs: &[PathBuf],
    path_env: Option<&OsStr>,
    pathext_env: Option<&OsStr>,
    use_pathext: bool,
) -> Result<PathBuf, RuntimeError> {
    if name.is_empty() || name.contains('\0') {
        return Err(RuntimeError::BridgeDenied(
            "executable name must not be empty or contain NUL".to_owned(),
        ));
    }

    let candidate_names = build_candidate_names(name, pathext_env, use_pathext);
    let raw_path = Path::new(name);
    let is_explicit_path = raw_path.is_absolute() || name.contains('/') || name.contains('\\');

    if is_explicit_path {
        if let Ok(found) = validate_executable_file(raw_path) {
            return Ok(found);
        }
        if use_pathext && raw_path.extension().is_none() {
            for ext in parse_pathext(pathext_env) {
                let mut os = raw_path.as_os_str().to_os_string();
                os.push(&ext);
                if let Ok(found) = validate_executable_file(Path::new(&os)) {
                    return Ok(found);
                }
            }
        }
        return Err(RuntimeError::CommandNotFound(format!(
            "host executable '{name}' not found or not executable"
        )));
    }

    // 1. Explicit candidate directories (or direct candidate binary paths) take precedence.
    for entry in extra_search_dirs {
        if entry.as_os_str().is_empty() {
            continue;
        }
        if entry.is_file() {
            let matches_candidate =
                entry
                    .file_name()
                    .and_then(|f| f.to_str())
                    .is_some_and(|fname| {
                        candidate_names.iter().any(|cand| {
                            if use_pathext {
                                fname.eq_ignore_ascii_case(cand)
                            } else {
                                fname == cand
                            }
                        })
                    });
            if matches_candidate && let Ok(found) = validate_executable_file(entry) {
                return Ok(found);
            }
            continue;
        }

        for cand in &candidate_names {
            let probe = entry.join(cand);
            if let Ok(found) = validate_executable_file(&probe) {
                return Ok(found);
            }
        }
    }

    // 2. Standard PATH search via `std::env::split_paths`.
    if let Some(path_var) = path_env {
        for dir in std::env::split_paths(path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            for cand in &candidate_names {
                let probe = dir.join(cand);
                if let Ok(found) = validate_executable_file(&probe) {
                    return Ok(found);
                }
            }
        }
    }

    Err(RuntimeError::CommandNotFound(format!(
        "host executable '{name}' not found in search paths"
    )))
}

fn parse_pathext(pathext_env: Option<&OsStr>) -> Vec<String> {
    let mut exts = Vec::new();
    if let Some(raw) = pathext_env.and_then(|s| s.to_str()) {
        for part in raw.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = if trimmed.starts_with('.') {
                trimmed.to_owned()
            } else {
                format!(".{trimmed}")
            };
            if !exts
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&normalized))
            {
                exts.push(normalized);
            }
        }
    }
    if exts.is_empty() {
        exts = DEFAULT_WINDOWS_PATHEXT
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
    }
    exts
}

fn build_candidate_names(
    name: &str,
    pathext_env: Option<&OsStr>,
    use_pathext: bool,
) -> Vec<String> {
    let mut names = vec![name.to_owned()];
    if use_pathext && Path::new(name).extension().is_none() {
        for ext in parse_pathext(pathext_env) {
            let cand = format!("{name}{ext}");
            if !names
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&cand))
            {
                names.push(cand);
            }
            let lower = format!("{name}{}", ext.to_ascii_lowercase());
            if !names.iter().any(|existing| existing == &lower) {
                names.push(lower);
            }
        }
    }
    names
}

/// Reusable [`HostCommandBridge`] invoking an explicit native host CLI binary with cleared
/// host environment, staged working directory, `kill_on_drop(true)`, and capped output buffers.
#[derive(Clone, Debug)]
pub struct ExternalBinaryBridge {
    name: String,
    executable: PathBuf,
    policy: HostBridgePolicy,
    schema: Option<ArgSchema>,
}

impl ExternalBinaryBridge {
    /// Construct a bridge bound to an explicit host executable path.
    pub fn new(
        name: impl Into<String>,
        executable: impl AsRef<Path>,
        policy: HostBridgePolicy,
    ) -> Result<Self, RuntimeError> {
        let validated = validate_executable_file(executable.as_ref())?;
        Ok(Self {
            name: name.into(),
            executable: validated,
            policy,
            schema: None,
        })
    }

    /// Discover `binary_name` across `extra_search_dirs` and `PATH`, then construct the bridge.
    pub fn discover(
        name: impl Into<String>,
        binary_name: &str,
        extra_search_dirs: &[PathBuf],
        policy: HostBridgePolicy,
    ) -> Result<Self, RuntimeError> {
        let executable = discover_executable(binary_name, extra_search_dirs)?;
        Ok(Self {
            name: name.into(),
            executable,
            policy,
            schema: None,
        })
    }

    /// Attach an [`ArgSchema`] enforcing strict flag values and positional constraints.
    pub fn with_schema(mut self, schema: ArgSchema) -> Self {
        self.schema = Some(schema);
        self
    }

    /// Canonical host path to the wrapped executable.
    pub fn executable(&self) -> &Path {
        &self.executable
    }

    /// Configured argument schema, if any.
    pub fn schema(&self) -> Option<&ArgSchema> {
        self.schema.as_ref()
    }

    /// Validate `args` against the configured [`ArgSchema`] (if set).
    pub fn validate_args(&self, args: &[String]) -> Result<(), RuntimeError> {
        if let Some(schema) = &self.schema {
            schema.validate(args)?;
        }
        Ok(())
    }
}

#[async_trait]
impl HostCommandBridge for ExternalBinaryBridge {
    fn name(&self) -> &str {
        &self.name
    }

    fn policy(&self) -> &HostBridgePolicy {
        &self.policy
    }

    async fn invoke(
        &self,
        args: &[String],
        staged_cwd: &Path,
        env: &BTreeMap<String, String>,
        stdin: &[u8],
    ) -> Result<ExecOutput, RuntimeError> {
        self.validate_args(args)?;

        if !staged_cwd.is_dir() {
            return Err(RuntimeError::BridgeDenied(format!(
                "staged working directory '{}' does not exist",
                staged_cwd.display()
            )));
        }

        let started = Instant::now();
        let mut cmd = Command::new(&self.executable);
        cmd.env_clear()
            .envs(env)
            .current_dir(staged_cwd)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn()?;
        let child_stdin = child.stdin.take();
        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();

        let max_bytes = self.policy.max_output_bytes;

        let write_stdin_fut = async move {
            if let Some(mut writer) = child_stdin {
                if !stdin.is_empty() {
                    // Ignore BrokenPipe if child exited early without reading all stdin.
                    match writer.write_all(stdin).await {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                        Err(e) => return Err(e),
                    }
                }
                let _ = writer.shutdown().await;
            }
            Ok::<(), std::io::Error>(())
        };

        let read_stdout_fut = async move {
            match child_stdout {
                Some(reader) => read_capped(reader, max_bytes).await,
                None => Ok((Vec::new(), false)),
            }
        };

        let read_stderr_fut = async move {
            match child_stderr {
                Some(reader) => read_capped(reader, max_bytes).await,
                None => Ok((Vec::new(), false)),
            }
        };

        let (stdin_res, stdout_res, stderr_res, wait_res) = tokio::join!(
            write_stdin_fut,
            read_stdout_fut,
            read_stderr_fut,
            child.wait()
        );

        stdin_res?;
        let (stdout, stdout_trunc) = stdout_res?;
        let (stderr, stderr_trunc) = stderr_res?;
        let status = wait_res?;

        let exit_code = exit_status_code(&status);
        Ok(ExecOutput {
            status: ExitStatus(exit_code),
            stdout,
            stderr,
            truncated: stdout_trunc || stderr_trunc,
            duration: started.elapsed(),
        })
    }
}

async fn read_capped<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), std::io::Error> {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining > 0 {
            let take = n.min(remaining);
            out.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }

    Ok((out, truncated))
}

fn exit_status_code(status: &std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}
