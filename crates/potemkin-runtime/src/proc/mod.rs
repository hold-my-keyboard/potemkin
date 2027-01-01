//! Virtual processes, file descriptors, pipes, environment policy, and cancellation primitives.

pub(crate) mod io;
pub(crate) mod table;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use potemkin_vault::{EnvPolicy, SandboxVault};
use potemkin_vfs::{VfsFile, VirtualFdInfo};
use tokio::sync::{Notify, mpsc};

use crate::RuntimeError;

pub(crate) use io::{
    materialize_bytes_fd, open_redirect_target, read_fd_chunk, read_fd_to_end, read_fd_until,
    write_fd_all,
};
pub(crate) use table::{BgJobState, VirtualProcessGuard, VirtualProcessTable};

/// Cooperative cancellation token shared across a virtual process tree.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        self.notify.notified().await;
    }
}

/// Write half of a bounded in-process virtual pipe.
#[derive(Clone, Debug)]
pub struct PipeWriter {
    tx: mpsc::Sender<Bytes>,
}

impl PipeWriter {
    pub async fn write(&self, data: &[u8]) -> Result<(), RuntimeError> {
        self.tx
            .send(Bytes::copy_from_slice(data))
            .await
            .map_err(|_| {
                RuntimeError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "pipe closed",
                ))
            })
    }
}

/// Read half of a bounded in-process virtual pipe.
#[derive(Clone, Debug)]
pub struct PipeReader {
    rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Bytes>>>,
    unread: Arc<tokio::sync::Mutex<Vec<u8>>>,
}

impl PipeReader {
    pub async fn read(&self) -> Option<Bytes> {
        {
            let mut buf = self.unread.lock().await;
            if !buf.is_empty() {
                return Some(Bytes::from(std::mem::take(&mut *buf)));
            }
        }
        self.rx.lock().await.recv().await
    }

    /// Non-blocking read of any buffered or already-queued chunk.
    pub(crate) fn try_read(&self) -> Option<Bytes> {
        if let Ok(mut buf) = self.unread.try_lock()
            && !buf.is_empty()
        {
            return Some(Bytes::from(std::mem::take(&mut *buf)));
        }
        if let Ok(mut rx) = self.rx.try_lock() {
            return rx.try_recv().ok();
        }
        None
    }

    /// Read at most `max_len` bytes, buffering any remainder for subsequent reads.
    pub async fn read_max(&self, max_len: usize) -> Option<Bytes> {
        if max_len == 0 {
            return Some(Bytes::new());
        }
        let chunk = self.read().await?;
        if chunk.len() <= max_len {
            return Some(chunk);
        }
        let mut buf = self.unread.lock().await;
        let mut rest = chunk[max_len..].to_vec();
        rest.extend_from_slice(&buf);
        *buf = rest;
        Some(chunk.slice(..max_len))
    }

    /// Read up to `delim` (consuming `delim`), preserving trailing bytes in `unread`.
    pub async fn read_until(&self, delim: u8, max_bytes: Option<usize>) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let chunk = self.read().await;
            let Some(bytes) = chunk else {
                return if out.is_empty() { None } else { Some(out) };
            };
            if let Some(pos) = bytes.iter().position(|&b| b == delim) {
                let take = if let Some(max) = max_bytes {
                    pos.min(max.saturating_sub(out.len()))
                } else {
                    pos
                };
                out.extend_from_slice(&bytes[..take]);
                let rest_start = if take < pos { take } else { pos + 1 };
                if rest_start < bytes.len() {
                    let mut buf = self.unread.lock().await;
                    let mut tail = bytes[rest_start..].to_vec();
                    tail.extend_from_slice(&buf);
                    *buf = tail;
                }
                return Some(out);
            }
            if let Some(max) = max_bytes {
                let remaining = max.saturating_sub(out.len());
                if bytes.len() >= remaining {
                    out.extend_from_slice(&bytes[..remaining]);
                    if remaining < bytes.len() {
                        let mut buf = self.unread.lock().await;
                        let mut tail = bytes[remaining..].to_vec();
                        tail.extend_from_slice(&buf);
                        *buf = tail;
                    }
                    return Some(out);
                }
            }
            out.extend_from_slice(&bytes);
        }
    }
}

/// Create a bounded in-process virtual pipe with backpressure.
pub fn bounded_pipe(capacity: usize) -> (PipeWriter, PipeReader) {
    let cap = capacity.max(1);
    let (tx, rx) = mpsc::channel(cap);
    (
        PipeWriter { tx },
        PipeReader {
            rx: Arc::new(tokio::sync::Mutex::new(rx)),
            unread: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        },
    )
}

/// Virtual file descriptor backed by VFS files, pipes, or synthetic streams.
#[derive(Clone)]
pub enum VirtualFd {
    Stdin,
    Stdout,
    Stderr,
    VfsFile(Arc<Mutex<Box<dyn VfsFile>>>),
    PipeReader(PipeReader),
    PipeWriter(PipeWriter),
    DevNull,
    DevZero,
}

impl std::fmt::Debug for VirtualFd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stdin => f.write_str("VirtualFd::Stdin"),
            Self::Stdout => f.write_str("VirtualFd::Stdout"),
            Self::Stderr => f.write_str("VirtualFd::Stderr"),
            Self::VfsFile(_) => f.write_str("VirtualFd::VfsFile(..)"),
            Self::PipeReader(_) => f.write_str("VirtualFd::PipeReader(..)"),
            Self::PipeWriter(_) => f.write_str("VirtualFd::PipeWriter(..)"),
            Self::DevNull => f.write_str("VirtualFd::DevNull"),
            Self::DevZero => f.write_str("VirtualFd::DevZero"),
        }
    }
}

/// Per-process POSIX file descriptor table with `dup`, `dup2`, `close`, and `FD_CLOEXEC`.
#[derive(Clone, Debug)]
pub struct FdTable {
    fds: BTreeMap<u32, VirtualFd>,
    cloexec: BTreeSet<u32>,
}

impl Default for FdTable {
    fn default() -> Self {
        let mut fds = BTreeMap::new();
        fds.insert(0, VirtualFd::Stdin);
        fds.insert(1, VirtualFd::Stdout);
        fds.insert(2, VirtualFd::Stderr);
        Self {
            fds,
            cloexec: BTreeSet::new(),
        }
    }
}

impl FdTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn alloc(&mut self, fd_val: VirtualFd) -> u32 {
        let mut next = 0u32;
        while self.fds.contains_key(&next) {
            next = next.saturating_add(1);
        }
        self.fds.insert(next, fd_val);
        next
    }

    pub fn get(&self, fd: u32) -> Option<&VirtualFd> {
        self.fds.get(&fd)
    }

    /// Insert or replace a specific file descriptor slot.
    pub fn set(&mut self, fd: u32, fd_val: VirtualFd) {
        self.fds.insert(fd, fd_val);
        self.cloexec.remove(&fd);
    }

    /// Iterate over all currently open file descriptors in ascending fd order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &VirtualFd)> {
        self.fds.iter().map(|(&k, v)| (k, v))
    }

    /// Snapshot open descriptors as [`VirtualFdInfo`] entries for `/proc/<pid>/fd`.
    pub fn to_virtual_fd_infos(&self) -> Vec<VirtualFdInfo> {
        self.fds
            .iter()
            .map(|(&fd, vfd)| {
                let target = match vfd {
                    VirtualFd::Stdin => "/dev/stdin".to_owned(),
                    VirtualFd::Stdout => "/dev/stdout".to_owned(),
                    VirtualFd::Stderr => "/dev/stderr".to_owned(),
                    VirtualFd::DevNull => "/dev/null".to_owned(),
                    VirtualFd::DevZero => "/dev/zero".to_owned(),
                    VirtualFd::PipeReader(_) | VirtualFd::PipeWriter(_) => {
                        format!("pipe:[{fd}]")
                    }
                    VirtualFd::VfsFile(_) => format!("vfs:[{fd}]"),
                };
                VirtualFdInfo {
                    fd,
                    target,
                    flags: 0,
                }
            })
            .collect()
    }

    pub fn dup(&mut self, old_fd: u32) -> Result<u32, RuntimeError> {
        let entry =
            self.fds.get(&old_fd).cloned().ok_or_else(|| {
                RuntimeError::Io(std::io::Error::other(format!("EBADF: {old_fd}")))
            })?;
        Ok(self.alloc(entry))
    }

    pub fn dup2(&mut self, old_fd: u32, new_fd: u32) -> Result<u32, RuntimeError> {
        let entry =
            self.fds.get(&old_fd).cloned().ok_or_else(|| {
                RuntimeError::Io(std::io::Error::other(format!("EBADF: {old_fd}")))
            })?;
        self.fds.insert(new_fd, entry);
        self.cloexec.remove(&new_fd);
        Ok(new_fd)
    }

    pub fn close(&mut self, fd: u32) -> Result<(), RuntimeError> {
        self.cloexec.remove(&fd);
        self.fds
            .remove(&fd)
            .map(|_| ())
            .ok_or_else(|| RuntimeError::Io(std::io::Error::other(format!("EBADF: {fd}"))))
    }

    pub fn set_cloexec(&mut self, fd: u32, enabled: bool) {
        if enabled {
            self.cloexec.insert(fd);
        } else {
            self.cloexec.remove(&fd);
        }
    }

    pub fn is_cloexec(&self, fd: u32) -> bool {
        self.cloexec.contains(&fd)
    }

    pub fn close_on_exec(&mut self) {
        for fd in std::mem::take(&mut self.cloexec) {
            self.fds.remove(&fd);
        }
    }
}

/// Resolve guest sandbox environment strictly from [`EnvPolicy`], [`SandboxVault`], and explicit
/// overrides—never inheriting raw host `std::env`.
pub fn resolve_guest_env(
    user: &str,
    policy: Option<&EnvPolicy>,
    vault: &SandboxVault,
    overrides: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, RuntimeError> {
    let base_policy = match policy {
        Some(p) => p.clone(),
        None => EnvPolicy::new(user),
    };
    let mut env = base_policy.resolve(Some(vault))?;
    for (k, v) in overrides {
        env.insert(k.clone(), v.clone());
    }
    Ok(env)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::ExecLimits;
    use potemkin_vault::{GlobalProfile, SecretVisibility};

    #[tokio::test]
    async fn pipe_reader_read_until_preserves_remaining_bytes() {
        let (tx, rx) = bounded_pipe(4);
        tx.write(b"alpha\nbeta\ngamma").await.expect("write");
        drop(tx);

        assert_eq!(rx.read_until(b'\n', None).await, Some(b"alpha".to_vec()));
        assert_eq!(rx.read_until(b'\n', None).await, Some(b"beta".to_vec()));
        assert_eq!(rx.read_until(b'\n', None).await, Some(b"gamma".to_vec()));
        assert_eq!(rx.read_until(b'\n', None).await, None);
    }

    #[test]
    fn resolve_guest_env_blocks_host_env_and_protected_secrets() {
        let vault = SandboxVault::new();
        vault
            .set("PUBLIC_VAR", "ok_value", SecretVisibility::GuestVisible)
            .expect("set public");
        vault
            .set(
                "SECRET_TOKEN",
                "super_secret_1234",
                SecretVisibility::ProtectedSecret {
                    description: None,
                    allowed_hosts: vec!["api.example.com".to_owned()],
                    allowed_bridges: Vec::new(),
                },
            )
            .expect("set secret");

        let mut profile = GlobalProfile::new();
        profile.set_var("EDITOR", "nano");
        let policy = EnvPolicy::new("alice").with_global_profile(profile);

        let mut overrides = BTreeMap::new();
        overrides.insert("CUSTOM".to_owned(), "123".to_owned());

        let env = resolve_guest_env("alice", Some(&policy), &vault, &overrides).expect("resolve");
        assert_eq!(env.get("HOME").map(String::as_str), Some("/home/alice"));
        assert_eq!(env.get("EDITOR").map(String::as_str), Some("nano"));
        assert_eq!(env.get("PUBLIC_VAR").map(String::as_str), Some("ok_value"));
        assert_eq!(env.get("CUSTOM").map(String::as_str), Some("123"));
        // ProtectedSecret must appear only as handle or not leaked raw
        assert!(
            !env.values().any(|v| v.contains("super_secret_1234")),
            "raw secret leaked into guest env"
        );
        // Host-only vars like CARGO or RUSTUP must never leak automatically
        assert!(!env.contains_key("CARGO_HOME"));
    }

    #[test]
    fn process_table_enforces_max_processes_and_subshell_depth() {
        let limits = ExecLimits {
            max_processes: Some(2),
            max_subshell_depth: Some(1),
            ..ExecLimits::default()
        };
        let table = VirtualProcessTable::default();
        let fds = FdTable::new();
        let cwd = potemkin_vfs::VfsPath::root();

        let p1 = table
            .spawn_process(
                0,
                1000,
                1000,
                0o022,
                cwd.clone(),
                "sh",
                &[],
                &fds,
                0,
                &limits,
            )
            .expect("p1");
        let _p2 = table
            .spawn_process(
                p1,
                1000,
                1000,
                0o022,
                cwd.clone(),
                "echo",
                &[],
                &fds,
                1,
                &limits,
            )
            .expect("p2");

        let err_proc = table.spawn_process(
            p1,
            1000,
            1000,
            0o022,
            cwd.clone(),
            "ls",
            &[],
            &fds,
            0,
            &limits,
        );
        assert!(matches!(err_proc, Err(RuntimeError::ProcessLimit)));

        table.finish_process(p1, 0);
        let err_depth = table.spawn_process(0, 1000, 1000, 0o022, cwd, "sh", &[], &fds, 2, &limits);
        assert!(matches!(err_depth, Err(RuntimeError::ProcessLimit)));
    }
}
