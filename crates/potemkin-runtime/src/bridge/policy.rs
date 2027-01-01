//! Argument policy validation, VFS path checks, scrubbed env construction, secret
//! reconstruction, and output/error redaction for [`super::BridgeCommandProvider`].

use std::collections::BTreeMap;

use potemkin_net::NetError;
use potemkin_vault::{SandboxVault, SecretRedactor};
use potemkin_vfs::{FileType, ProcessContextInfo, VfsError, VfsPath, VirtualRoot};
use zeroize::Zeroizing;

use super::HostBridgePolicy;
use crate::RuntimeError;

const SECRET_HANDLE_PREFIX: &str = "{{POTEMKIN_SECRET:";
const SECRET_HANDLE_SUFFIX: &str = "}}";

/// Classified argument action after VFS path validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ClassifiedArg {
    /// Leave argument verbatim (not a VFS path).
    Literal(String),
    /// Standalone VFS path argument.
    VfsPath(VfsPath),
    /// `--flag=<vfs_path>` argument where only the value side is a VFS path.
    FlagWithVfsPath { flag: String, path: VfsPath },
}

pub(super) fn is_flag_arg(arg: &str) -> bool {
    arg.starts_with('-') && arg.len() > 1
}

fn flag_matches_denied(arg: &str, flag_head: &str, denied: &str) -> bool {
    if denied == arg || denied == flag_head {
        return true;
    }
    // Reject attached short-flag forms like `-P/tmp/evil.py` when `-P` is denied.
    denied.len() == 2
        && denied.starts_with('-')
        && !denied.starts_with("--")
        && arg.starts_with(denied)
}

/// Validate `args` against `policy.denied_flags`, `policy.allowed_flags`, and
/// `policy.allowed_subcommands`.
pub(super) fn validate_arg_policy(
    args: &[String],
    policy: &HostBridgePolicy,
) -> Result<(), RuntimeError> {
    let mut first_non_flag: Option<&str> = None;

    for arg in args {
        if is_flag_arg(arg) {
            let flag_head = arg.split_once('=').map_or(arg.as_str(), |(head, _)| head);

            if policy
                .denied_flags
                .iter()
                .any(|denied| flag_matches_denied(arg, flag_head, denied))
            {
                return Err(RuntimeError::BridgeDenied(format!(
                    "flag '{arg}' is denied by bridge policy"
                )));
            }

            if !policy.allowed_flags.is_empty()
                && !policy
                    .allowed_flags
                    .iter()
                    .any(|allowed| allowed == arg || allowed == flag_head)
            {
                return Err(RuntimeError::BridgeDenied(format!(
                    "flag '{arg}' is not in bridge allowed_flags"
                )));
            }
        } else if first_non_flag.is_none() {
            first_non_flag = Some(arg.as_str());
        }
    }

    if !policy.allowed_subcommands.is_empty() {
        let Some(subcmd) = first_non_flag else {
            return Err(RuntimeError::BridgeDenied(
                "missing required subcommand".to_owned(),
            ));
        };
        if !policy
            .allowed_subcommands
            .iter()
            .any(|allowed| allowed == subcmd)
        {
            return Err(RuntimeError::BridgeDenied(format!(
                "subcommand '{subcmd}' is not in bridge allowed_subcommands"
            )));
        }
    }

    Ok(())
}

/// Reject host-OS path injection patterns (`\0`, `\`, UNC `\\?\` / `//?`, drive prefixes `C:`).
fn reject_unsafe_host_path_syntax(raw: &str) -> Result<(), RuntimeError> {
    if raw.contains('\0') {
        return Err(RuntimeError::BridgeDenied(
            "argument contains NUL byte".to_owned(),
        ));
    }
    if raw.contains('\\') {
        return Err(RuntimeError::BridgeDenied(format!(
            "argument contains forbidden backslash: {raw}"
        )));
    }
    if raw == "//?" || raw.starts_with("//?/") || raw.starts_with("\\\\?\\") {
        return Err(RuntimeError::BridgeDenied(format!(
            "argument contains forbidden UNC/extended prefix: {raw}"
        )));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(RuntimeError::BridgeDenied(format!(
            "argument contains forbidden drive-letter prefix: {raw}"
        )));
    }
    Ok(())
}

fn is_under_allowed_mounts(path: &VfsPath, allowed_mounts: &[VfsPath]) -> bool {
    allowed_mounts
        .iter()
        .any(|mount| path.strip_prefix(mount).is_some())
}

/// Validate that `path` and its resolved VFS symlink target (or nearest existing ancestor)
/// stay strictly within `allowed_mounts`, returning the canonical in-mount [`VfsPath`].
pub(super) fn validate_vfs_path_against_mounts(
    vfs: &VirtualRoot,
    vfs_ctx: &ProcessContextInfo,
    path: &VfsPath,
    allowed_mounts: &[VfsPath],
) -> Result<VfsPath, RuntimeError> {
    if allowed_mounts.is_empty() {
        return Err(RuntimeError::BridgeDenied(format!(
            "VFS path '{path}' denied: no allowed_vfs_mounts configured"
        )));
    }

    if !is_under_allowed_mounts(path, allowed_mounts) {
        return Err(RuntimeError::BridgeDenied(format!(
            "VFS path '{path}' is outside allowed_vfs_mounts"
        )));
    }

    match vfs.resolve_path_with_ctx(vfs_ctx, path, true) {
        Ok(canonical) => {
            if !is_under_allowed_mounts(&canonical, allowed_mounts) {
                return Err(RuntimeError::BridgeDenied(format!(
                    "VFS path '{path}' resolves via symlink to '{canonical}' outside allowed_vfs_mounts"
                )));
            }
            Ok(canonical)
        }
        Err(VfsError::NotFound(_)) => {
            // Check if `path` itself is a dangling symlink pointing outside allowed mounts.
            if let Ok(meta) = vfs.stat_with_ctx(vfs_ctx, path, false)
                && meta.file_type == FileType::Symlink
            {
                let target = vfs.readlink_with_ctx(vfs_ctx, path).map_err(|e| {
                    RuntimeError::BridgeDenied(format!("failed to inspect symlink '{path}': {e}"))
                })?;
                let resolved_target = if target.starts_with('/') {
                    VfsPath::new(&target)
                } else {
                    path.parent().unwrap_or_else(VfsPath::root).join(&target)
                }
                .map_err(|e| {
                    RuntimeError::BridgeDenied(format!("invalid symlink target for '{path}': {e}"))
                })?;
                if !is_under_allowed_mounts(&resolved_target, allowed_mounts) {
                    return Err(RuntimeError::BridgeDenied(format!(
                        "dangling symlink '{path}' targets '{resolved_target}' outside allowed_vfs_mounts"
                    )));
                }
            }

            // Walk ancestors to verify no existing parent symlink escapes allowed mounts.
            let mut cursor = path.parent();
            while let Some(ancestor) = cursor {
                match vfs.resolve_path_with_ctx(vfs_ctx, &ancestor, true) {
                    Ok(canonical_ancestor) => {
                        if !is_under_allowed_mounts(&canonical_ancestor, allowed_mounts) {
                            return Err(RuntimeError::BridgeDenied(format!(
                                "ancestor '{ancestor}' of '{path}' resolves to '{canonical_ancestor}' outside allowed_vfs_mounts"
                            )));
                        }
                        if let Some(rel_tail) = path.strip_prefix(&ancestor)
                            && rel_tail != VfsPath::root()
                        {
                            let joined = canonical_ancestor
                                .join(rel_tail.as_str().trim_start_matches('/'))
                                .map_err(|e| {
                                    RuntimeError::BridgeDenied(format!(
                                        "invalid resolved path for '{path}': {e}"
                                    ))
                                })?;
                            return Ok(joined);
                        }
                        return Ok(path.clone());
                    }
                    Err(VfsError::NotFound(_)) => {
                        cursor = ancestor.parent();
                    }
                    Err(VfsError::SymlinkLoop(_)) => {
                        return Err(RuntimeError::BridgeDenied(format!(
                            "symlink loop resolving ancestor of '{path}'"
                        )));
                    }
                    Err(e) => {
                        return Err(RuntimeError::BridgeDenied(format!(
                            "failed to validate ancestor of '{path}': {e}"
                        )));
                    }
                }
            }
            Ok(path.clone())
        }
        Err(VfsError::SymlinkLoop(_)) => Err(RuntimeError::BridgeDenied(format!(
            "symlink loop resolving '{path}'"
        ))),
        Err(e) => Err(RuntimeError::BridgeDenied(format!(
            "failed to validate VFS path '{path}': {e}"
        ))),
    }
}

fn has_explicit_relative_dot_syntax(s: &str) -> bool {
    s == "."
        || s == ".."
        || s.starts_with("./")
        || s.starts_with("../")
        || s.contains("/../")
        || s.ends_with("/..")
        || s.contains("/./")
        || s.ends_with("/.")
}

fn classify_path_candidate(
    raw: &str,
    cwd: &VfsPath,
    vfs: &VirtualRoot,
    vfs_ctx: &ProcessContextInfo,
    allowed_mounts: &[VfsPath],
) -> Result<Option<VfsPath>, RuntimeError> {
    reject_unsafe_host_path_syntax(raw)?;

    if raw.starts_with('/') {
        let vfs_path = VfsPath::new(raw)
            .map_err(|e| RuntimeError::BridgeDenied(format!("invalid VFS path '{raw}': {e}")))?;
        let resolved = validate_vfs_path_against_mounts(vfs, vfs_ctx, &vfs_path, allowed_mounts)?;
        return Ok(Some(resolved));
    }

    // Do not treat URIs (e.g. `https://example.com/a/b`) as relative VFS paths.
    if raw.contains("://") {
        return Ok(None);
    }

    let joined = cwd
        .join(raw)
        .map_err(|e| RuntimeError::BridgeDenied(format!("invalid relative path '{raw}': {e}")))?;

    if has_explicit_relative_dot_syntax(raw) {
        let resolved = validate_vfs_path_against_mounts(vfs, vfs_ctx, &joined, allowed_mounts)?;
        return Ok(Some(resolved));
    }

    // Existing file/dir/symlink under `cwd`?
    if vfs.stat_with_ctx(vfs_ctx, &joined, false).is_ok() {
        let resolved = validate_vfs_path_against_mounts(vfs, vfs_ctx, &joined, allowed_mounts)?;
        return Ok(Some(resolved));
    }

    // Relative path with `/` whose non-root parent exists under `cwd` (e.g. `sub/new_out.txt`).
    if raw.contains('/')
        && let Some(parent) = joined.parent()
        && parent != VfsPath::root()
        && vfs.stat_with_ctx(vfs_ctx, &parent, false).is_ok()
    {
        let resolved = validate_vfs_path_against_mounts(vfs, vfs_ctx, &joined, allowed_mounts)?;
        return Ok(Some(resolved));
    }

    Ok(None)
}

/// Validate `cwd` and classify all arguments into literal vs VFS path arguments.
pub(super) fn validate_and_classify_args(
    args: &[String],
    cwd: &VfsPath,
    vfs: &VirtualRoot,
    vfs_ctx: &ProcessContextInfo,
    allowed_mounts: &[VfsPath],
) -> Result<Vec<ClassifiedArg>, RuntimeError> {
    validate_vfs_path_against_mounts(vfs, vfs_ctx, cwd, allowed_mounts)?;
    if let Ok(meta) = vfs.stat_with_ctx(vfs_ctx, cwd, true)
        && meta.file_type != FileType::Dir
    {
        return Err(RuntimeError::BridgeDenied(format!(
            "bridge cwd '{cwd}' is not a directory"
        )));
    }

    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        if is_flag_arg(arg) {
            if let Some((flag, val)) = arg.split_once('=') {
                if let Some(vfs_path) =
                    classify_path_candidate(val, cwd, vfs, vfs_ctx, allowed_mounts)?
                {
                    out.push(ClassifiedArg::FlagWithVfsPath {
                        flag: flag.to_owned(),
                        path: vfs_path,
                    });
                    continue;
                }
            } else {
                reject_unsafe_host_path_syntax(arg)?;
            }
            out.push(ClassifiedArg::Literal(arg.clone()));
            continue;
        }

        if let Some(vfs_path) = classify_path_candidate(arg, cwd, vfs, vfs_ctx, allowed_mounts)? {
            out.push(ClassifiedArg::VfsPath(vfs_path));
        } else {
            out.push(ClassifiedArg::Literal(arg.clone()));
        }
    }

    Ok(out)
}

/// Build scrubbed host bridge environment strictly from `policy.scrubbed_env_allowlist` and `ctx_env`.
/// Never reads host `std::env`.
pub(super) fn build_scrubbed_env(
    ctx_env: &BTreeMap<String, String>,
    allowlist: &[String],
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in allowlist {
        if let Some(val) = ctx_env.get(key) {
            env.insert(key.clone(), val.clone());
        }
    }
    env
}

/// Reconstruct all `{{POTEMKIN_SECRET:<NAME>}}` handles inside `input` for `bridge_name`.
pub(super) fn reconstruct_handles_in_str(
    input: &str,
    vault: &SandboxVault,
    bridge_name: &str,
) -> Result<Zeroizing<String>, RuntimeError> {
    if !input.contains(SECRET_HANDLE_PREFIX) {
        return Ok(Zeroizing::new(input.to_owned()));
    }

    let mut out = Zeroizing::new(String::with_capacity(input.len()));
    let mut cursor = 0usize;

    while let Some(rel_start) = input[cursor..].find(SECRET_HANDLE_PREFIX) {
        let start = cursor + rel_start;
        out.push_str(&input[cursor..start]);

        let after_prefix = start + SECRET_HANDLE_PREFIX.len();
        if let Some(rel_end) = input[after_prefix..].find(SECRET_HANDLE_SUFFIX) {
            let end = after_prefix + rel_end + SECRET_HANDLE_SUFFIX.len();
            let handle = &input[start..end];
            let secret = vault.reconstruct_for_bridge(handle, bridge_name)?;
            out.push_str(&secret);
            cursor = end;
        } else {
            out.push_str(&input[start..]);
            cursor = input.len();
            break;
        }
    }

    if cursor < input.len() {
        out.push_str(&input[cursor..]);
    }

    Ok(out)
}

/// Reconstruct secret handles in all args and allowlisted env values.
/// Buffers stay wrapped in `Zeroizing<String>` so any mid-loop error wipes already-reconstructed secrets.
pub(super) fn reconstruct_secrets_in_args_and_env(
    args: Vec<String>,
    env: BTreeMap<String, String>,
    vault: &SandboxVault,
    bridge_name: &str,
) -> Result<(Vec<String>, BTreeMap<String, String>), RuntimeError> {
    let mut staged_args: Vec<Zeroizing<String>> = Vec::with_capacity(args.len());
    for arg in args {
        staged_args.push(reconstruct_handles_in_str(&arg, vault, bridge_name)?);
    }

    let mut staged_env: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    for (k, v) in env {
        staged_env.insert(k, reconstruct_handles_in_str(&v, vault, bridge_name)?);
    }

    let resolved_args = staged_args
        .iter_mut()
        .map(|z| std::mem::take(&mut **z))
        .collect();
    let resolved_env = staged_env
        .iter_mut()
        .map(|(k, z)| (k.clone(), std::mem::take(&mut **z)))
        .collect();

    Ok((resolved_args, resolved_env))
}

/// Scrub raw/encoded `ProtectedSecret` bytes from `bytes` via `SecretRedactor` and truncate to `max_bytes`.
pub(super) fn redact_and_truncate_output(
    bytes: &[u8],
    redactor: &SecretRedactor,
    max_bytes: usize,
) -> Vec<u8> {
    let mut redacted = if let Ok(text) = std::str::from_utf8(bytes) {
        redactor.redact_str(text).into_bytes()
    } else {
        let mut stream = redactor.stream();
        let mut out = stream.push_bytes(bytes);
        out.push_str(&stream.finish());
        out.into_bytes()
    };

    if redacted.len() > max_bytes {
        if let Ok(text) = std::str::from_utf8(&redacted) {
            let mut end = max_bytes;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            redacted.truncate(end);
        } else {
            redacted.truncate(max_bytes);
        }
    }

    redacted
}

/// Scrub any secret occurrences from a [`RuntimeError`] message before surfacing it.
pub(super) fn redact_runtime_error(err: RuntimeError, redactor: &SecretRedactor) -> RuntimeError {
    match err {
        RuntimeError::BridgeDenied(msg) => RuntimeError::BridgeDenied(redactor.redact_str(&msg)),
        RuntimeError::Wasm(msg) => RuntimeError::Wasm(redactor.redact_str(&msg)),
        RuntimeError::CommandNotFound(msg) => {
            RuntimeError::CommandNotFound(redactor.redact_str(&msg))
        }
        RuntimeError::Io(e) => {
            let kind = e.kind();
            let msg = redactor.redact_str(&e.to_string());
            RuntimeError::Io(std::io::Error::new(kind, msg))
        }
        RuntimeError::Vfs(vfs_err) => RuntimeError::Vfs(redact_vfs_error(vfs_err, redactor)),
        RuntimeError::Net(net_err) => RuntimeError::Net(redact_net_error(net_err, redactor)),
        other => other,
    }
}

fn redact_vfs_error(err: VfsError, redactor: &SecretRedactor) -> VfsError {
    match err {
        VfsError::PermissionDenied(m) => VfsError::PermissionDenied(redactor.redact_str(&m)),
        VfsError::NotFound(m) => VfsError::NotFound(redactor.redact_str(&m)),
        VfsError::Io(m) => VfsError::Io(redactor.redact_str(&m)),
        VfsError::BadFd(m) => VfsError::BadFd(redactor.redact_str(&m)),
        VfsError::AccessDenied(m) => VfsError::AccessDenied(redactor.redact_str(&m)),
        VfsError::AlreadyExists(m) => VfsError::AlreadyExists(redactor.redact_str(&m)),
        VfsError::CrossDevice(m) => VfsError::CrossDevice(redactor.redact_str(&m)),
        VfsError::NotADirectory(m) => VfsError::NotADirectory(redactor.redact_str(&m)),
        VfsError::IsADirectory(m) => VfsError::IsADirectory(redactor.redact_str(&m)),
        VfsError::InvalidInput(m) => VfsError::InvalidInput(redactor.redact_str(&m)),
        VfsError::NoSpace(m) => VfsError::NoSpace(redactor.redact_str(&m)),
        VfsError::ReadOnly(m) => VfsError::ReadOnly(redactor.redact_str(&m)),
        VfsError::SymlinkLoop(m) => VfsError::SymlinkLoop(redactor.redact_str(&m)),
        VfsError::NameTooLong(m) => VfsError::NameTooLong(redactor.redact_str(&m)),
        VfsError::DirectoryNotEmpty(m) => VfsError::DirectoryNotEmpty(redactor.redact_str(&m)),
        VfsError::Unsupported(m) => VfsError::Unsupported(redactor.redact_str(&m)),
    }
}

fn redact_net_error(err: NetError, redactor: &SecretRedactor) -> NetError {
    match err {
        NetError::Denied { reason, errno } => NetError::Denied {
            reason: redactor.redact_str(&reason),
            errno,
        },
        NetError::InvalidUrl(m) => NetError::InvalidUrl(redactor.redact_str(&m)),
        NetError::DnsResolution(m) => NetError::DnsResolution(redactor.redact_str(&m)),
        NetError::QuotaExceeded(m) => NetError::QuotaExceeded(redactor.redact_str(&m)),
        NetError::Tls(m) => NetError::Tls(redactor.redact_str(&m)),
        NetError::Http(m) => NetError::Http(redactor.redact_str(&m)),
        NetError::Io(e) => NetError::Io(std::io::Error::new(
            e.kind(),
            redactor.redact_str(&e.to_string()),
        )),
        NetError::SecretResolution(m) => NetError::SecretResolution(redactor.redact_str(&m)),
        NetError::Unsupported(m) => NetError::Unsupported(redactor.redact_str(&m)),
        other => other,
    }
}
