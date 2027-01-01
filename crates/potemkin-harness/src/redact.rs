use std::sync::{Arc, Mutex, RwLock};

use potemkin_net::NetError;
use potemkin_packs::PackError;
use potemkin_runtime::{OutputChannel, RuntimeError};
use potemkin_vault::{RedactorStream, SandboxVault, SecretRedactor, VaultError};
use potemkin_vfs::VfsError;
use tokio::sync::broadcast;

use crate::{ExecEvent, HarnessError};

pub(crate) fn refresh_redactor(
    vault: &SandboxVault,
    fallback: &RwLock<SecretRedactor>,
) -> Result<SecretRedactor, HarnessError> {
    let fresh = vault.redactor()?;
    if let Ok(mut guard) = fallback.write() {
        *guard = fresh.clone();
    }
    Ok(fresh)
}

pub(crate) fn current_redactor(
    vault: &SandboxVault,
    fallback: &RwLock<SecretRedactor>,
) -> SecretRedactor {
    if let Ok(fresh) = vault.redactor() {
        if let Ok(mut guard) = fallback.write() {
            *guard = fresh.clone();
        }
        return fresh;
    }
    fallback
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| SecretRedactor::new())
}

pub(crate) fn redact_bytes(bytes: &[u8], redactor: &SecretRedactor) -> Vec<u8> {
    if bytes.is_empty() {
        return Vec::new();
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return redactor.redact_str(text).into_bytes();
    }
    let mut stream = redactor.stream();
    let mut out = stream.push_bytes(bytes);
    out.push_str(&stream.finish());
    out.into_bytes()
}

pub(crate) fn redact_json_value(
    value: serde_json::Value,
    redactor: &SecretRedactor,
) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => serde_json::Value::String(redactor.redact_str(&s)),
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .into_iter()
                .map(|v| redact_json_value(v, redactor))
                .collect(),
        ),
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(redactor.redact_str(&k), redact_json_value(v, redactor));
            }
            serde_json::Value::Object(out)
        }
        other => other,
    }
}

pub(crate) fn redact_harness_error(err: HarnessError, redactor: &SecretRedactor) -> HarnessError {
    match err {
        HarnessError::Vfs(e) => HarnessError::Vfs(redact_vfs_error(e, redactor)),
        HarnessError::Vault(e) => HarnessError::Vault(redact_vault_error(e, redactor)),
        HarnessError::Runtime(e) => HarnessError::Runtime(redact_runtime_error(e, redactor)),
        HarnessError::Pack(e) => HarnessError::Pack(redact_pack_error(e, redactor)),
        HarnessError::Serialization(e) => HarnessError::Serialization(e),
        HarnessError::UnknownTool(s) => HarnessError::UnknownTool(redactor.redact_str(&s)),
        HarnessError::InvalidArgs(s) => HarnessError::InvalidArgs(redactor.redact_str(&s)),
        HarnessError::Unsupported(s) => HarnessError::Unsupported(redactor.redact_str(&s)),
    }
}

pub(crate) fn redact_vfs_error(err: VfsError, redactor: &SecretRedactor) -> VfsError {
    match err {
        VfsError::PermissionDenied(s) => VfsError::PermissionDenied(redactor.redact_str(&s)),
        VfsError::NotFound(s) => VfsError::NotFound(redactor.redact_str(&s)),
        VfsError::Io(s) => VfsError::Io(redactor.redact_str(&s)),
        VfsError::BadFd(s) => VfsError::BadFd(redactor.redact_str(&s)),
        VfsError::AccessDenied(s) => VfsError::AccessDenied(redactor.redact_str(&s)),
        VfsError::AlreadyExists(s) => VfsError::AlreadyExists(redactor.redact_str(&s)),
        VfsError::CrossDevice(s) => VfsError::CrossDevice(redactor.redact_str(&s)),
        VfsError::NotADirectory(s) => VfsError::NotADirectory(redactor.redact_str(&s)),
        VfsError::IsADirectory(s) => VfsError::IsADirectory(redactor.redact_str(&s)),
        VfsError::InvalidInput(s) => VfsError::InvalidInput(redactor.redact_str(&s)),
        VfsError::NoSpace(s) => VfsError::NoSpace(redactor.redact_str(&s)),
        VfsError::ReadOnly(s) => VfsError::ReadOnly(redactor.redact_str(&s)),
        VfsError::SymlinkLoop(s) => VfsError::SymlinkLoop(redactor.redact_str(&s)),
        VfsError::NameTooLong(s) => VfsError::NameTooLong(redactor.redact_str(&s)),
        VfsError::DirectoryNotEmpty(s) => VfsError::DirectoryNotEmpty(redactor.redact_str(&s)),
        VfsError::Unsupported(s) => VfsError::Unsupported(redactor.redact_str(&s)),
    }
}

pub(crate) fn redact_vault_error(err: VaultError, redactor: &SecretRedactor) -> VaultError {
    match err {
        VaultError::Locked => VaultError::Locked,
        VaultError::InvalidCredentials => VaultError::InvalidCredentials,
        VaultError::InvalidSecret(s) => VaultError::InvalidSecret(redactor.redact_str(&s)),
        VaultError::TamperedOrCorrupt => VaultError::TamperedOrCorrupt,
        VaultError::UnauthorizedTarget { handle, target } => VaultError::UnauthorizedTarget {
            handle: redactor.redact_str(&handle),
            target: redactor.redact_str(&target),
        },
        VaultError::Io(e) => VaultError::Io(std::io::Error::new(
            e.kind(),
            redactor.redact_str(&e.to_string()),
        )),
        VaultError::Serialization(e) => VaultError::Serialization(e),
        VaultError::Crypto(s) => VaultError::Crypto(redactor.redact_str(&s)),
    }
}

pub(crate) fn redact_net_error(err: NetError, redactor: &SecretRedactor) -> NetError {
    match err {
        NetError::Denied { reason, errno } => NetError::Denied {
            reason: redactor.redact_str(&reason),
            errno,
        },
        NetError::InvalidUrl(s) => NetError::InvalidUrl(redactor.redact_str(&s)),
        NetError::DnsResolution(s) => NetError::DnsResolution(redactor.redact_str(&s)),
        NetError::SsrfBlocked(ip) => NetError::SsrfBlocked(ip),
        NetError::Timeout => NetError::Timeout,
        NetError::QuotaExceeded(s) => NetError::QuotaExceeded(redactor.redact_str(&s)),
        NetError::RateLimited => NetError::RateLimited,
        NetError::Tls(s) => NetError::Tls(redactor.redact_str(&s)),
        NetError::Http(s) => NetError::Http(redactor.redact_str(&s)),
        NetError::Io(e) => NetError::Io(std::io::Error::new(
            e.kind(),
            redactor.redact_str(&e.to_string()),
        )),
        NetError::TooManyRedirects => NetError::TooManyRedirects,
        NetError::SecretResolution(s) => NetError::SecretResolution(redactor.redact_str(&s)),
        NetError::Unsupported(s) => NetError::Unsupported(redactor.redact_str(&s)),
    }
}

pub(crate) fn redact_runtime_error(err: RuntimeError, redactor: &SecretRedactor) -> RuntimeError {
    match err {
        RuntimeError::Vfs(e) => RuntimeError::Vfs(redact_vfs_error(e, redactor)),
        RuntimeError::Net(e) => RuntimeError::Net(redact_net_error(e, redactor)),
        RuntimeError::Vault(e) => RuntimeError::Vault(redact_vault_error(e, redactor)),
        RuntimeError::Wasm(s) => RuntimeError::Wasm(redactor.redact_str(&s)),
        RuntimeError::Timeout => RuntimeError::Timeout,
        RuntimeError::MemoryLimit => RuntimeError::MemoryLimit,
        RuntimeError::Cancelled => RuntimeError::Cancelled,
        RuntimeError::ProcessLimit => RuntimeError::ProcessLimit,
        RuntimeError::BridgeDenied(s) => RuntimeError::BridgeDenied(redactor.redact_str(&s)),
        RuntimeError::CommandNotFound(s) => RuntimeError::CommandNotFound(redactor.redact_str(&s)),
        RuntimeError::Io(e) => RuntimeError::Io(std::io::Error::new(
            e.kind(),
            redactor.redact_str(&e.to_string()),
        )),
    }
}

pub(crate) fn redact_pack_error(err: PackError, redactor: &SecretRedactor) -> PackError {
    match err {
        PackError::Io(e) => PackError::Io(std::io::Error::new(
            e.kind(),
            redactor.redact_str(&e.to_string()),
        )),
        PackError::ManifestParse(e) => PackError::ManifestParse(e),
        PackError::ChecksumMismatch {
            artifact,
            expected,
            actual,
        } => PackError::ChecksumMismatch {
            artifact: redactor.redact_str(&artifact),
            expected: redactor.redact_str(&expected),
            actual: redactor.redact_str(&actual),
        },
        PackError::InvalidPath(s) => PackError::InvalidPath(redactor.redact_str(&s)),
        PackError::InvalidArchive(s) => PackError::InvalidArchive(redactor.redact_str(&s)),
        PackError::Vfs(e) => PackError::Vfs(redact_vfs_error(e, redactor)),
        PackError::Runtime(e) => PackError::Runtime(redact_runtime_error(e, redactor)),
        PackError::Unsupported(s) => PackError::Unsupported(redactor.redact_str(&s)),
    }
}

/// Stateful per-invocation stdout/stderr streaming redactor ensuring split-chunk secrets are
/// scrubbed and buffered tails are flushed before the root `ProcessExited` event is emitted.
pub(crate) struct StreamRedactorState {
    pid: u32,
    stdout: Option<RedactorStream>,
    stderr: Option<RedactorStream>,
    events_tx: broadcast::Sender<ExecEvent>,
    root_exited: bool,
}

impl StreamRedactorState {
    pub(crate) fn new(
        pid: u32,
        redactor: &SecretRedactor,
        events_tx: broadcast::Sender<ExecEvent>,
    ) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            pid,
            stdout: Some(redactor.stream()),
            stderr: Some(redactor.stream()),
            events_tx,
            root_exited: false,
        }))
    }

    pub(crate) fn push(&mut self, channel: OutputChannel, chunk: &[u8]) {
        let emitted = match channel {
            OutputChannel::Stdout => self.stdout.as_mut().map(|s| s.push_bytes(chunk)),
            OutputChannel::Stderr => self.stderr.as_mut().map(|s| s.push_bytes(chunk)),
        };
        if let Some(data) = emitted
            && !data.is_empty()
        {
            let ev = match channel {
                OutputChannel::Stdout => ExecEvent::StdoutDelta {
                    pid: self.pid,
                    data,
                },
                OutputChannel::Stderr => ExecEvent::StderrDelta {
                    pid: self.pid,
                    data,
                },
            };
            let _ = self.events_tx.send(ev);
        }
    }

    pub(crate) fn flush_tails(&mut self) {
        if let Some(stream) = self.stdout.take() {
            let tail = stream.finish();
            if !tail.is_empty() {
                let _ = self.events_tx.send(ExecEvent::StdoutDelta {
                    pid: self.pid,
                    data: tail,
                });
            }
        }
        if let Some(stream) = self.stderr.take() {
            let tail = stream.finish();
            if !tail.is_empty() {
                let _ = self.events_tx.send(ExecEvent::StderrDelta {
                    pid: self.pid,
                    data: tail,
                });
            }
        }
    }

    pub(crate) fn root_pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn mark_root_exited(&mut self) -> bool {
        let was_exited = self.root_exited;
        self.root_exited = true;
        !was_exited
    }
}
