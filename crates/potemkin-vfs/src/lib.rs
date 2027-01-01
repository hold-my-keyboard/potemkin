//! Virtual POSIX filesystem, mount router, and synthetic Linux trees.

#[cfg(feature = "host-fs")]
mod host;
mod memory;
mod path;
mod root;
mod virtual_fs;

use std::collections::BTreeMap;
use std::fmt;
use std::io::SeekFrom;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(feature = "host-fs")]
pub use host::{HostMount, HostMountMode};
pub use memory::MemoryMount;
pub use path::VfsPath;
pub use root::{VfsChangeCallback, VirtualRoot};
pub use virtual_fs::{DevFsMount, ProcFsMount, SysFsMount};

/// Maximum number of symlink resolutions allowed during path lookup (`ELOOP`).
pub const MAX_SYMLINK_DEPTH: usize = 40;

/// POSIX error numbers returned by [`VfsError::errno`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PosixErrno {
    Eperm,
    Enoent,
    Eio,
    Ebadf,
    Eacces,
    Eexist,
    Exdev,
    Enotdir,
    Eisdir,
    Einval,
    Enospc,
    Erofs,
    Eloop,
    Enametoolong,
    Enotempty,
}

impl fmt::Display for PosixErrno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self {
            Self::Eperm => "EPERM",
            Self::Enoent => "ENOENT",
            Self::Eio => "EIO",
            Self::Ebadf => "EBADF",
            Self::Eacces => "EACCES",
            Self::Eexist => "EEXIST",
            Self::Exdev => "EXDEV",
            Self::Enotdir => "ENOTDIR",
            Self::Eisdir => "EISDIR",
            Self::Einval => "EINVAL",
            Self::Enospc => "ENOSPC",
            Self::Erofs => "EROFS",
            Self::Eloop => "ELOOP",
            Self::Enametoolong => "ENAMETOOLONG",
            Self::Enotempty => "ENOTEMPTY",
        };
        f.write_str(code)
    }
}

/// Errors produced by virtual filesystem operations.
#[derive(Debug, Error)]
pub enum VfsError {
    #[error("operation not permitted: {0}")]
    PermissionDenied(String),
    #[error("no such file or directory: {0}")]
    NotFound(String),
    #[error("I/O error: {0}")]
    Io(String),
    #[error("bad file descriptor: {0}")]
    BadFd(String),
    #[error("access denied: {0}")]
    AccessDenied(String),
    #[error("file already exists: {0}")]
    AlreadyExists(String),
    #[error("cross-device link: {0}")]
    CrossDevice(String),
    #[error("not a directory: {0}")]
    NotADirectory(String),
    #[error("is a directory: {0}")]
    IsADirectory(String),
    #[error("invalid argument: {0}")]
    InvalidInput(String),
    #[error("no space left on device: {0}")]
    NoSpace(String),
    #[error("read-only file system: {0}")]
    ReadOnly(String),
    #[error("too many levels of symbolic links: {0}")]
    SymlinkLoop(String),
    #[error("file name too long: {0}")]
    NameTooLong(String),
    #[error("directory not empty: {0}")]
    DirectoryNotEmpty(String),
    #[error("unsupported VFS operation: {0}")]
    Unsupported(String),
}

impl VfsError {
    /// Map this error deterministically to a [`PosixErrno`].
    pub fn errno(&self) -> PosixErrno {
        match self {
            Self::PermissionDenied(_) => PosixErrno::Eperm,
            Self::NotFound(_) => PosixErrno::Enoent,
            Self::Io(_) | Self::Unsupported(_) => PosixErrno::Eio,
            Self::BadFd(_) => PosixErrno::Ebadf,
            Self::AccessDenied(_) => PosixErrno::Eacces,
            Self::AlreadyExists(_) => PosixErrno::Eexist,
            Self::CrossDevice(_) => PosixErrno::Exdev,
            Self::NotADirectory(_) => PosixErrno::Enotdir,
            Self::IsADirectory(_) => PosixErrno::Eisdir,
            Self::InvalidInput(_) => PosixErrno::Einval,
            Self::NoSpace(_) => PosixErrno::Enospc,
            Self::ReadOnly(_) => PosixErrno::Erofs,
            Self::SymlinkLoop(_) => PosixErrno::Eloop,
            Self::NameTooLong(_) => PosixErrno::Enametoolong,
            Self::DirectoryNotEmpty(_) => PosixErrno::Enotempty,
        }
    }
}

impl From<std::io::Error> for VfsError {
    fn from(err: std::io::Error) -> Self {
        use std::io::ErrorKind;
        match err.kind() {
            ErrorKind::NotFound => Self::NotFound(err.to_string()),
            ErrorKind::PermissionDenied => Self::AccessDenied(err.to_string()),
            ErrorKind::AlreadyExists => Self::AlreadyExists(err.to_string()),
            ErrorKind::InvalidInput => Self::InvalidInput(err.to_string()),
            ErrorKind::NotADirectory => Self::NotADirectory(err.to_string()),
            ErrorKind::IsADirectory => Self::IsADirectory(err.to_string()),
            ErrorKind::DirectoryNotEmpty => Self::DirectoryNotEmpty(err.to_string()),
            ErrorKind::ReadOnlyFilesystem => Self::ReadOnly(err.to_string()),
            ErrorKind::StorageFull => Self::NoSpace(err.to_string()),
            _ => Self::Io(err.to_string()),
        }
    }
}

/// File node types visible in the virtual POSIX filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileType {
    File,
    Dir,
    Symlink,
    CharDevice,
    Fifo,
    BlockDevice,
}

/// Open flags controlling VFS file open/creation semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct OpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub create_new: bool,
    pub truncate: bool,
    pub append: bool,
    pub mode: u32,
}

/// Virtual POSIX inode metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    pub file_type: FileType,
    pub len: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub readonly: bool,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub ino: u64,
    pub nlink: u32,
}

/// Single directory entry returned by [`VfsMount::read_dir`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    pub name: String,
    pub file_type: FileType,
    pub ino: u64,
}

/// Filesystem capacity & usage statistics for `statvfs` / `df`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatVfs {
    pub bsize: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub fs_type: String,
}

/// Snapshot of a virtual process exposed to `/proc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub state: char,
    pub cmdline: String,
    pub cwd: VfsPath,
}

/// Snapshot of an open virtual file descriptor exposed to `/proc/<pid>/fd`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualFdInfo {
    pub fd: u32,
    pub target: String,
    pub flags: u32,
}

/// Calling virtual process context passed into [`VirtualRoot`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessContextInfo {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub umask: u32,
    pub cwd: VfsPath,
    pub open_fds: Vec<VirtualFdInfo>,
}

/// Portable serialized snapshot of an in-memory filesystem state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsSnapshot {
    pub format_version: u32,
    pub entries: BTreeMap<String, Vec<u8>>,
}

/// Telemetry provider feeding synthetic `/proc`, `/sys`, and `/dev` mounts.
pub trait SystemTelemetryProvider: Send + Sync {
    /// Returns `(total_bytes, used_bytes)` virtual memory telemetry.
    fn memory_limits(&self) -> (u64, u64);
    /// Returns configured virtual CPU count.
    fn cpu_count(&self) -> u32;
    /// Returns virtual sandbox uptime in seconds.
    fn uptime_secs(&self) -> f64;
    /// Returns active virtual processes.
    fn processes(&self) -> Vec<VirtualProcessInfo>;
    /// Returns open file descriptors for `pid`.
    fn open_fds(&self, pid: u32) -> Vec<VirtualFdInfo>;
}

/// Default static telemetry provider used when no live runtime is attached.
#[derive(Clone, Debug, Default)]
pub struct DefaultTelemetryProvider;

impl SystemTelemetryProvider for DefaultTelemetryProvider {
    fn memory_limits(&self) -> (u64, u64) {
        (512 * 1024 * 1024, 32 * 1024 * 1024)
    }

    fn cpu_count(&self) -> u32 {
        4
    }

    fn uptime_secs(&self) -> f64 {
        1.0
    }

    fn processes(&self) -> Vec<VirtualProcessInfo> {
        Vec::new()
    }

    fn open_fds(&self, _pid: u32) -> Vec<VirtualFdInfo> {
        Vec::new()
    }
}

/// Open file handle abstraction over any [`VfsMount`].
pub trait VfsFile: Send + Sync {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError>;
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, VfsError>;
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, VfsError>;
    fn write(&mut self, buf: &[u8]) -> Result<usize, VfsError>;
    fn seek(&mut self, offset: SeekFrom) -> Result<u64, VfsError>;
    fn set_len(&self, size: u64) -> Result<(), VfsError>;
    fn metadata(&self) -> Result<Metadata, VfsError>;
    fn flush(&self) -> Result<(), VfsError>;
}

/// Pluggable virtual filesystem mount backend.
pub trait VfsMount: Send + Sync {
    fn open(&self, rel: &VfsPath, flags: OpenFlags) -> Result<Box<dyn VfsFile>, VfsError>;
    fn stat(&self, rel: &VfsPath, follow_symlinks: bool) -> Result<Metadata, VfsError>;
    fn read_dir(&self, rel: &VfsPath) -> Result<Vec<DirEntry>, VfsError>;
    fn mkdir(&self, rel: &VfsPath, mode: u32) -> Result<(), VfsError>;
    fn unlink(&self, rel: &VfsPath) -> Result<(), VfsError>;
    fn rmdir(&self, rel: &VfsPath) -> Result<(), VfsError>;
    fn rename(&self, from: &VfsPath, to: &VfsPath) -> Result<(), VfsError>;
    fn link(&self, existing: &VfsPath, new_link: &VfsPath) -> Result<(), VfsError>;
    fn symlink(&self, target: &str, link: &VfsPath) -> Result<(), VfsError>;
    fn readlink(&self, rel: &VfsPath) -> Result<String, VfsError>;
    fn set_mode(&self, rel: &VfsPath, mode: u32) -> Result<(), VfsError>;
    fn set_owner(&self, rel: &VfsPath, uid: u32, gid: u32) -> Result<(), VfsError>;
    fn set_times(
        &self,
        rel: &VfsPath,
        atime_ns: Option<i64>,
        mtime_ns: Option<i64>,
    ) -> Result<(), VfsError>;

    fn statvfs(&self) -> Result<StatVfs, VfsError> {
        Ok(StatVfs {
            bsize: 4096,
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 0,
            ffree: 0,
            fs_type: String::from("potemkin"),
        })
    }

    fn is_readonly(&self) -> bool {
        false
    }
}
