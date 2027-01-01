//! Custom WASI Preview 2 `wasi:filesystem/{types,preopens}` host backed by `potemkin_vfs::VirtualRoot`.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use potemkin_vfs::{FileType, Metadata, OpenFlags, PosixErrno, VfsError, VfsPath};
use wasmtime::component::{HasData, Resource, ResourceTable};
use wasmtime_wasi::TrappableError;
use wasmtime_wasi::p2::{
    DynInputStream, DynOutputStream, InputStream, OutputStream, Pollable, StreamError, StreamResult,
};

use super::bindings::wasi::clocks::wall_clock;
use super::bindings::wasi::filesystem::{preopens, types};
use super::vfs_adapter::{OpenedEntry, VfsAdapter, VfsOpenDir, VfsOpenFile};

pub type PotemkinFsError = TrappableError<types::ErrorCode>;
pub(crate) type PotemkinFsResult<T> = Result<T, PotemkinFsError>;

/// `HasData` marker for Potemkin's custom `wasi:filesystem` implementation.
pub(crate) struct PotemkinFs;

impl HasData for PotemkinFs {
    type Data<'a> = PotemkinFsView<'a>;
}

/// View into `VirtualRoot` and `ResourceTable` for `wasi:filesystem` host functions.
pub(crate) struct PotemkinFsView<'a> {
    pub(crate) adapter: &'a VfsAdapter,
    pub(crate) table: &'a mut ResourceTable,
    pub(crate) preopens: &'a [(VfsPath, String)],
    pub(crate) max_io_size: usize,
}

/// Concrete resource behind `wasi:filesystem/types.descriptor`.
#[derive(Clone, Debug)]
pub enum VfsDescriptor {
    File(VfsOpenFile),
    Dir(VfsOpenDir),
}

impl VfsDescriptor {
    fn as_file(&self) -> Result<&VfsOpenFile, types::ErrorCode> {
        match self {
            Self::File(f) => Ok(f),
            Self::Dir(_) => Err(types::ErrorCode::IsDirectory),
        }
    }

    fn as_dir(&self) -> Result<&VfsOpenDir, types::ErrorCode> {
        match self {
            Self::Dir(d) => Ok(d),
            Self::File(_) => Err(types::ErrorCode::NotDirectory),
        }
    }

    fn path(&self) -> &VfsPath {
        match self {
            Self::File(f) => &f.path,
            Self::Dir(d) => &d.path,
        }
    }
}

/// Concrete resource behind `wasi:filesystem/types.directory-entry-stream`.
pub struct VfsDirEntryStream {
    entries: VecDeque<types::DirectoryEntry>,
}

fn map_vfs_err(err: VfsError) -> PotemkinFsError {
    map_errno(err.errno()).into()
}

fn map_errno(errno: PosixErrno) -> types::ErrorCode {
    match errno {
        PosixErrno::Eperm => types::ErrorCode::NotPermitted,
        PosixErrno::Enoent => types::ErrorCode::NoEntry,
        PosixErrno::Eio => types::ErrorCode::Io,
        PosixErrno::Ebadf => types::ErrorCode::BadDescriptor,
        PosixErrno::Eacces => types::ErrorCode::Access,
        PosixErrno::Eexist => types::ErrorCode::Exist,
        PosixErrno::Exdev => types::ErrorCode::CrossDevice,
        PosixErrno::Enotdir => types::ErrorCode::NotDirectory,
        PosixErrno::Eisdir => types::ErrorCode::IsDirectory,
        PosixErrno::Einval => types::ErrorCode::Invalid,
        PosixErrno::Enospc => types::ErrorCode::InsufficientSpace,
        PosixErrno::Erofs => types::ErrorCode::ReadOnly,
        PosixErrno::Eloop => types::ErrorCode::Loop,
        PosixErrno::Enametoolong => types::ErrorCode::NameTooLong,
        PosixErrno::Enotempty => types::ErrorCode::NotEmpty,
    }
}

fn map_file_type(ft: FileType) -> types::DescriptorType {
    match ft {
        FileType::File => types::DescriptorType::RegularFile,
        FileType::Dir => types::DescriptorType::Directory,
        FileType::Symlink => types::DescriptorType::SymbolicLink,
        FileType::CharDevice => types::DescriptorType::CharacterDevice,
        FileType::Fifo => types::DescriptorType::Fifo,
        FileType::BlockDevice => types::DescriptorType::BlockDevice,
    }
}

fn ns_to_datetime(ns: i64) -> Option<wall_clock::Datetime> {
    if ns < 0 {
        return None;
    }
    let u = ns as u64;
    Some(wall_clock::Datetime {
        seconds: u / 1_000_000_000,
        nanoseconds: (u % 1_000_000_000) as u32,
    })
}

fn new_timestamp_to_ns(ts: types::NewTimestamp) -> Result<Option<i64>, types::ErrorCode> {
    match ts {
        types::NewTimestamp::NoChange => Ok(None),
        types::NewTimestamp::Now => {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let ns = i64::try_from(dur.as_nanos()).map_err(|_| types::ErrorCode::Overflow)?;
            Ok(Some(ns))
        }
        types::NewTimestamp::Timestamp(dt) => {
            let secs_ns = i64::try_from(dt.seconds)
                .ok()
                .and_then(|s| s.checked_mul(1_000_000_000))
                .ok_or(types::ErrorCode::Overflow)?;
            let total = secs_ns
                .checked_add(i64::from(dt.nanoseconds))
                .ok_or(types::ErrorCode::Overflow)?;
            Ok(Some(total))
        }
    }
}

fn meta_to_stat(meta: &Metadata) -> types::DescriptorStat {
    types::DescriptorStat {
        type_: map_file_type(meta.file_type),
        link_count: u64::from(meta.nlink),
        size: meta.len,
        data_access_timestamp: ns_to_datetime(meta.atime_ns),
        data_modification_timestamp: ns_to_datetime(meta.mtime_ns),
        status_change_timestamp: ns_to_datetime(meta.ctime_ns),
    }
}

fn metadata_hash_from_meta(meta: &Metadata) -> types::MetadataHashValue {
    types::MetadataHashValue {
        lower: meta.ino,
        upper: meta.len ^ (u64::from(meta.nlink) << 32),
    }
}

#[derive(Debug)]
struct VfsStreamIoError(VfsError);

impl std::fmt::Display for VfsStreamIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for VfsStreamIoError {}

impl preopens::Host for PotemkinFsView<'_> {
    fn get_directories(&mut self) -> wasmtime::Result<Vec<(Resource<types::Descriptor>, String)>> {
        let mut out = Vec::with_capacity(self.preopens.len());
        for (vfs_path, guest_path) in self.preopens {
            let can_mutate = self
                .adapter
                .vfs
                .resolve_mount(vfs_path)
                .map(|(m, _)| !m.is_readonly())
                .unwrap_or(false);
            let desc = VfsDescriptor::Dir(VfsOpenDir {
                path: vfs_path.clone(),
                preopen_path: Some(guest_path.clone()),
                can_mutate,
            });
            let handle = self.table.push(desc)?;
            out.push((handle, guest_path.clone()));
        }
        Ok(out)
    }
}

impl types::Host for PotemkinFsView<'_> {
    fn convert_error_code(&mut self, err: PotemkinFsError) -> wasmtime::Result<types::ErrorCode> {
        err.downcast()
    }

    fn filesystem_error_code(
        &mut self,
        err: Resource<wasmtime::Error>,
    ) -> wasmtime::Result<Option<types::ErrorCode>> {
        let err = self.table.get(&err)?;
        if let Some(vfs_err) = err.downcast_ref::<VfsStreamIoError>() {
            return Ok(Some(map_errno(vfs_err.0.errno())));
        }
        if let Some(io_err) = err.downcast_ref::<io::Error>() {
            let code = match io_err.kind() {
                io::ErrorKind::NotFound => types::ErrorCode::NoEntry,
                io::ErrorKind::PermissionDenied => types::ErrorCode::Access,
                io::ErrorKind::AlreadyExists => types::ErrorCode::Exist,
                io::ErrorKind::InvalidInput => types::ErrorCode::Invalid,
                io::ErrorKind::ReadOnlyFilesystem => types::ErrorCode::ReadOnly,
                _ => types::ErrorCode::Io,
            };
            return Ok(Some(code));
        }
        Ok(None)
    }
}

impl types::HostDescriptor for PotemkinFsView<'_> {
    fn read_via_stream(
        &mut self,
        fd: Resource<types::Descriptor>,
        offset: types::Filesize,
    ) -> PotemkinFsResult<Resource<DynInputStream>> {
        let file = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_file()?
            .clone();
        if !file.readable {
            return Err(types::ErrorCode::NotPermitted.into());
        }
        let stream: DynInputStream = Box::new(VfsFileInputStream {
            file,
            offset,
            max_io_size: self.max_io_size,
            closed: false,
        });
        let res = self.table.push(stream).map_err(PotemkinFsError::trap)?;
        Ok(res)
    }

    fn write_via_stream(
        &mut self,
        fd: Resource<types::Descriptor>,
        offset: types::Filesize,
    ) -> PotemkinFsResult<Resource<DynOutputStream>> {
        let file = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_file()?
            .clone();
        if !file.writable {
            return Err(types::ErrorCode::NotPermitted.into());
        }
        if file.mount.is_readonly() && !file.allow_ro_write {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let stream: DynOutputStream = Box::new(VfsFileOutputStream {
            adapter: self.adapter.clone(),
            file,
            offset: Some(offset),
            closed: false,
        });
        let res = self.table.push(stream).map_err(PotemkinFsError::trap)?;
        Ok(res)
    }

    fn append_via_stream(
        &mut self,
        fd: Resource<types::Descriptor>,
    ) -> PotemkinFsResult<Resource<DynOutputStream>> {
        let file = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_file()?
            .clone();
        if !file.writable {
            return Err(types::ErrorCode::NotPermitted.into());
        }
        if file.mount.is_readonly() && !file.allow_ro_write {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let stream: DynOutputStream = Box::new(VfsFileOutputStream {
            adapter: self.adapter.clone(),
            file,
            offset: None,
            closed: false,
        });
        let res = self.table.push(stream).map_err(PotemkinFsError::trap)?;
        Ok(res)
    }

    async fn advise(
        &mut self,
        fd: Resource<types::Descriptor>,
        _offset: types::Filesize,
        _len: types::Filesize,
        _advice: types::Advice,
    ) -> PotemkinFsResult<()> {
        let _ = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_file()?;
        Ok(())
    }

    async fn sync_data(&mut self, fd: Resource<types::Descriptor>) -> PotemkinFsResult<()> {
        let desc = self.table.get(&fd).map_err(PotemkinFsError::trap)?;
        if let VfsDescriptor::File(f) = desc {
            let guard = f
                .file
                .lock()
                .map_err(|_| PotemkinFsError::from(types::ErrorCode::Io))?;
            guard.flush().map_err(map_vfs_err)?;
        }
        Ok(())
    }

    async fn get_flags(
        &mut self,
        fd: Resource<types::Descriptor>,
    ) -> PotemkinFsResult<types::DescriptorFlags> {
        let desc = self.table.get(&fd).map_err(PotemkinFsError::trap)?;
        let mut flags = types::DescriptorFlags::empty();
        match desc {
            VfsDescriptor::File(f) => {
                if f.readable {
                    flags |= types::DescriptorFlags::READ;
                }
                if f.writable {
                    flags |= types::DescriptorFlags::WRITE;
                }
            }
            VfsDescriptor::Dir(d) => {
                flags |= types::DescriptorFlags::READ;
                if d.can_mutate {
                    flags |= types::DescriptorFlags::MUTATE_DIRECTORY;
                }
            }
        }
        Ok(flags)
    }

    async fn get_type(
        &mut self,
        fd: Resource<types::Descriptor>,
    ) -> PotemkinFsResult<types::DescriptorType> {
        let desc = self.table.get(&fd).map_err(PotemkinFsError::trap)?;
        match desc {
            VfsDescriptor::Dir(_) => Ok(types::DescriptorType::Directory),
            VfsDescriptor::File(f) => {
                let meta = {
                    let guard = f
                        .file
                        .lock()
                        .map_err(|_| PotemkinFsError::from(types::ErrorCode::Io))?;
                    guard.metadata().map_err(map_vfs_err)?
                };
                Ok(map_file_type(meta.file_type))
            }
        }
    }

    async fn set_size(
        &mut self,
        fd: Resource<types::Descriptor>,
        size: types::Filesize,
    ) -> PotemkinFsResult<()> {
        let f = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_file()?
            .clone();
        if !f.writable {
            return Err(types::ErrorCode::NotPermitted.into());
        }
        if f.mount.is_readonly() && !f.allow_ro_write {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        {
            let guard = f
                .file
                .lock()
                .map_err(|_| PotemkinFsError::from(types::ErrorCode::Io))?;
            guard.set_len(size).map_err(map_vfs_err)?;
        }
        self.adapter.notify_change(&f.path, "modified");
        Ok(())
    }

    async fn set_times(
        &mut self,
        fd: Resource<types::Descriptor>,
        data_access_timestamp: types::NewTimestamp,
        data_modification_timestamp: types::NewTimestamp,
    ) -> PotemkinFsResult<()> {
        let atim = new_timestamp_to_ns(data_access_timestamp)?;
        let mtim = new_timestamp_to_ns(data_modification_timestamp)?;
        let desc = self.table.get(&fd).map_err(PotemkinFsError::trap)?.clone();
        match desc {
            VfsDescriptor::File(f) => self
                .adapter
                .set_times_for_open_file(&f, atim, mtim)
                .map_err(map_vfs_err)?,
            VfsDescriptor::Dir(d) => self
                .adapter
                .set_times_resolved(&d.path, atim, mtim)
                .map_err(map_vfs_err)?,
        }
        Ok(())
    }

    async fn read(
        &mut self,
        fd: Resource<types::Descriptor>,
        length: types::Filesize,
        offset: types::Filesize,
    ) -> PotemkinFsResult<(Vec<u8>, bool)> {
        let f = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_file()?
            .clone();
        if !f.readable {
            return Err(types::ErrorCode::NotPermitted.into());
        }
        let max = self.max_io_size;
        let len = usize::try_from(length).unwrap_or(usize::MAX).min(max);
        if len == 0 {
            return Ok((Vec::new(), false));
        }
        let mut buf = vec![0u8; len];
        let n = {
            let guard = f
                .file
                .lock()
                .map_err(|_| PotemkinFsError::from(types::ErrorCode::Io))?;
            guard.read_at(offset, &mut buf).map_err(map_vfs_err)?
        };
        buf.truncate(n);
        Ok((buf, n == 0))
    }

    async fn write(
        &mut self,
        fd: Resource<types::Descriptor>,
        buffer: Vec<u8>,
        offset: types::Filesize,
    ) -> PotemkinFsResult<types::Filesize> {
        let f = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_file()?
            .clone();
        if !f.writable {
            return Err(types::ErrorCode::NotPermitted.into());
        }
        if f.mount.is_readonly() && !f.allow_ro_write {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let n = {
            let guard = f
                .file
                .lock()
                .map_err(|_| PotemkinFsError::from(types::ErrorCode::Io))?;
            guard.write_at(offset, &buffer).map_err(map_vfs_err)?
        };
        self.adapter.notify_change(&f.path, "modified");
        Ok(n as u64)
    }

    async fn read_directory(
        &mut self,
        fd: Resource<types::Descriptor>,
    ) -> PotemkinFsResult<Resource<types::DirectoryEntryStream>> {
        let dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        let raw_entries = self.adapter.read_dir(&dir.path).map_err(map_vfs_err)?;
        let mut entries = VecDeque::with_capacity(raw_entries.len());
        for entry in raw_entries {
            entries.push_back(types::DirectoryEntry {
                type_: map_file_type(entry.file_type),
                name: entry.name,
            });
        }
        let stream = self
            .table
            .push(VfsDirEntryStream { entries })
            .map_err(PotemkinFsError::trap)?;
        Ok(stream)
    }

    async fn sync(&mut self, fd: Resource<types::Descriptor>) -> PotemkinFsResult<()> {
        self.sync_data(fd).await
    }

    async fn create_directory_at(
        &mut self,
        fd: Resource<types::Descriptor>,
        path: String,
    ) -> PotemkinFsResult<()> {
        let dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        if !dir.can_mutate {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        self.adapter
            .mkdir_at(&dir.path, &path)
            .map_err(map_vfs_err)?;
        Ok(())
    }

    async fn stat(
        &mut self,
        fd: Resource<types::Descriptor>,
    ) -> PotemkinFsResult<types::DescriptorStat> {
        let desc = self.table.get(&fd).map_err(PotemkinFsError::trap)?;
        match desc {
            VfsDescriptor::File(f) => {
                let meta = {
                    let guard = f
                        .file
                        .lock()
                        .map_err(|_| PotemkinFsError::from(types::ErrorCode::Io))?;
                    guard.metadata().map_err(map_vfs_err)?
                };
                Ok(meta_to_stat(&meta))
            }
            VfsDescriptor::Dir(d) => {
                let meta = self.adapter.stat_resolved(&d.path).map_err(map_vfs_err)?;
                Ok(meta_to_stat(&meta))
            }
        }
    }

    async fn stat_at(
        &mut self,
        fd: Resource<types::Descriptor>,
        path_flags: types::PathFlags,
        path: String,
    ) -> PotemkinFsResult<types::DescriptorStat> {
        let dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        let follow = path_flags.contains(types::PathFlags::SYMLINK_FOLLOW);
        let meta = self
            .adapter
            .stat_at(&dir.path, &path, follow)
            .map_err(map_vfs_err)?;
        Ok(meta_to_stat(&meta))
    }

    async fn set_times_at(
        &mut self,
        fd: Resource<types::Descriptor>,
        path_flags: types::PathFlags,
        path: String,
        data_access_timestamp: types::NewTimestamp,
        data_modification_timestamp: types::NewTimestamp,
    ) -> PotemkinFsResult<()> {
        let dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        if !dir.can_mutate {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let follow = path_flags.contains(types::PathFlags::SYMLINK_FOLLOW);
        let atim = new_timestamp_to_ns(data_access_timestamp)?;
        let mtim = new_timestamp_to_ns(data_modification_timestamp)?;
        self.adapter
            .set_times_at(&dir.path, &path, follow, atim, mtim)
            .map_err(map_vfs_err)?;
        Ok(())
    }

    async fn link_at(
        &mut self,
        fd: Resource<types::Descriptor>,
        old_path_flags: types::PathFlags,
        old_path: String,
        new_descriptor: Resource<types::Descriptor>,
        new_path: String,
    ) -> PotemkinFsResult<()> {
        let old_dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        let new_dir = self
            .table
            .get(&new_descriptor)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        let follow = old_path_flags.contains(types::PathFlags::SYMLINK_FOLLOW);
        self.adapter
            .link_at(&old_dir.path, &old_path, follow, &new_dir.path, &new_path)
            .map_err(map_vfs_err)?;
        Ok(())
    }

    async fn open_at(
        &mut self,
        fd: Resource<types::Descriptor>,
        path_flags: types::PathFlags,
        path: String,
        open_flags: types::OpenFlags,
        flags: types::DescriptorFlags,
    ) -> PotemkinFsResult<Resource<types::Descriptor>> {
        let dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        let follow = path_flags.contains(types::PathFlags::SYMLINK_FOLLOW);
        let want_dir = open_flags.contains(types::OpenFlags::DIRECTORY);
        let vfs_flags = OpenFlags {
            read: flags.contains(types::DescriptorFlags::READ),
            write: flags.contains(types::DescriptorFlags::WRITE),
            create: open_flags.contains(types::OpenFlags::CREATE),
            create_new: open_flags.contains(types::OpenFlags::EXCLUSIVE),
            truncate: open_flags.contains(types::OpenFlags::TRUNCATE),
            append: false,
            mode: 0o666,
        };
        let opened = self
            .adapter
            .open_at(&dir.path, &path, follow, want_dir, vfs_flags)
            .map_err(map_vfs_err)?;
        let desc = match opened {
            OpenedEntry::File(f) => VfsDescriptor::File(f),
            OpenedEntry::Dir(d) => VfsDescriptor::Dir(d),
        };
        let handle = self.table.push(desc).map_err(PotemkinFsError::trap)?;
        Ok(handle)
    }

    async fn readlink_at(
        &mut self,
        fd: Resource<types::Descriptor>,
        path: String,
    ) -> PotemkinFsResult<String> {
        let dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        let target = self
            .adapter
            .readlink_at(&dir.path, &path)
            .map_err(map_vfs_err)?;
        Ok(target)
    }

    async fn remove_directory_at(
        &mut self,
        fd: Resource<types::Descriptor>,
        path: String,
    ) -> PotemkinFsResult<()> {
        let dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        self.adapter
            .rmdir_at(&dir.path, &path)
            .map_err(map_vfs_err)?;
        Ok(())
    }

    async fn rename_at(
        &mut self,
        fd: Resource<types::Descriptor>,
        old_path: String,
        new_descriptor: Resource<types::Descriptor>,
        new_path: String,
    ) -> PotemkinFsResult<()> {
        let old_dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        let new_dir = self
            .table
            .get(&new_descriptor)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        self.adapter
            .rename_at(&old_dir.path, &old_path, &new_dir.path, &new_path)
            .map_err(map_vfs_err)?;
        Ok(())
    }

    async fn symlink_at(
        &mut self,
        fd: Resource<types::Descriptor>,
        old_path: String,
        new_path: String,
    ) -> PotemkinFsResult<()> {
        let dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        self.adapter
            .symlink_at(&dir.path, &old_path, &new_path)
            .map_err(map_vfs_err)?;
        Ok(())
    }

    async fn unlink_file_at(
        &mut self,
        fd: Resource<types::Descriptor>,
        path: String,
    ) -> PotemkinFsResult<()> {
        let dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        self.adapter
            .unlink_at(&dir.path, &path)
            .map_err(map_vfs_err)?;
        Ok(())
    }

    async fn is_same_object(
        &mut self,
        fd: Resource<types::Descriptor>,
        other: Resource<types::Descriptor>,
    ) -> wasmtime::Result<bool> {
        let desc_a = self.table.get(&fd)?;
        let desc_b = self.table.get(&other)?;
        let meta_a = match desc_a {
            VfsDescriptor::File(f) => f.file.lock().ok().and_then(|g| g.metadata().ok()),
            VfsDescriptor::Dir(d) => self.adapter.stat_resolved(&d.path).ok(),
        };
        let meta_b = match desc_b {
            VfsDescriptor::File(f) => f.file.lock().ok().and_then(|g| g.metadata().ok()),
            VfsDescriptor::Dir(d) => self.adapter.stat_resolved(&d.path).ok(),
        };
        let same_mount = match (desc_a, desc_b) {
            (VfsDescriptor::File(a), VfsDescriptor::File(b)) => Arc::ptr_eq(&a.mount, &b.mount),
            (VfsDescriptor::Dir(a), VfsDescriptor::Dir(b)) => {
                match (
                    self.adapter.vfs.resolve_mount(&a.path),
                    self.adapter.vfs.resolve_mount(&b.path),
                ) {
                    (Ok((ma, _)), Ok((mb, _))) => Arc::ptr_eq(&ma, &mb),
                    _ => false,
                }
            }
            _ => false,
        };
        match (same_mount, meta_a, meta_b) {
            (true, Some(ma), Some(mb)) => Ok(ma.ino == mb.ino),
            _ => Ok(desc_a.path() == desc_b.path()),
        }
    }

    async fn metadata_hash(
        &mut self,
        fd: Resource<types::Descriptor>,
    ) -> PotemkinFsResult<types::MetadataHashValue> {
        let desc = self.table.get(&fd).map_err(PotemkinFsError::trap)?;
        let meta = match desc {
            VfsDescriptor::File(f) => {
                let guard = f
                    .file
                    .lock()
                    .map_err(|_| PotemkinFsError::from(types::ErrorCode::Io))?;
                guard.metadata().map_err(map_vfs_err)?
            }
            VfsDescriptor::Dir(d) => self.adapter.stat_resolved(&d.path).map_err(map_vfs_err)?,
        };
        Ok(metadata_hash_from_meta(&meta))
    }

    async fn metadata_hash_at(
        &mut self,
        fd: Resource<types::Descriptor>,
        path_flags: types::PathFlags,
        path: String,
    ) -> PotemkinFsResult<types::MetadataHashValue> {
        let dir = self
            .table
            .get(&fd)
            .map_err(PotemkinFsError::trap)?
            .as_dir()?
            .clone();
        let follow = path_flags.contains(types::PathFlags::SYMLINK_FOLLOW);
        let meta = self
            .adapter
            .stat_at(&dir.path, &path, follow)
            .map_err(map_vfs_err)?;
        Ok(metadata_hash_from_meta(&meta))
    }

    fn drop(&mut self, rep: Resource<types::Descriptor>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

impl types::HostDirectoryEntryStream for PotemkinFsView<'_> {
    async fn read_directory_entry(
        &mut self,
        stream: Resource<types::DirectoryEntryStream>,
    ) -> PotemkinFsResult<Option<types::DirectoryEntry>> {
        let dir_stream = self.table.get_mut(&stream).map_err(PotemkinFsError::trap)?;
        Ok(dir_stream.entries.pop_front())
    }

    fn drop(&mut self, rep: Resource<types::DirectoryEntryStream>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

struct VfsFileInputStream {
    file: VfsOpenFile,
    offset: u64,
    max_io_size: usize,
    closed: bool,
}

#[async_trait::async_trait]
impl InputStream for VfsFileInputStream {
    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if size == 0 {
            return Ok(Bytes::new());
        }
        let len = size.min(self.max_io_size);
        let mut buf = vec![0u8; len];
        let n = {
            let guard = self.file.file.lock().map_err(|_| {
                StreamError::LastOperationFailed(io::Error::other("lock poisoned").into())
            })?;
            guard.read_at(self.offset, &mut buf).map_err(|e| {
                StreamError::LastOperationFailed(wasmtime::Error::new(VfsStreamIoError(e)))
            })?
        };
        if n == 0 {
            self.closed = true;
            return Err(StreamError::Closed);
        }
        self.offset = self.offset.saturating_add(n as u64);
        buf.truncate(n);
        Ok(Bytes::from(buf))
    }

    async fn blocking_read(&mut self, size: usize) -> StreamResult<Bytes> {
        self.read(size)
    }
}

#[async_trait::async_trait]
impl Pollable for VfsFileInputStream {
    async fn ready(&mut self) {}
}

struct VfsFileOutputStream {
    adapter: VfsAdapter,
    file: VfsOpenFile,
    offset: Option<u64>,
    closed: bool,
}

#[async_trait::async_trait]
impl OutputStream for VfsFileOutputStream {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if self.file.mount.is_readonly() && !self.file.allow_ro_write {
            return Err(StreamError::LastOperationFailed(wasmtime::Error::new(
                VfsStreamIoError(VfsError::ReadOnly("mount is read-only".to_owned())),
            )));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let written = {
            let guard = self.file.file.lock().map_err(|_| {
                StreamError::LastOperationFailed(io::Error::other("lock poisoned").into())
            })?;
            let write_pos = match self.offset {
                Some(pos) => pos,
                None => {
                    guard
                        .metadata()
                        .map_err(|e| {
                            StreamError::LastOperationFailed(wasmtime::Error::new(
                                VfsStreamIoError(e),
                            ))
                        })?
                        .len
                }
            };
            let n = guard.write_at(write_pos, &bytes).map_err(|e| {
                StreamError::LastOperationFailed(wasmtime::Error::new(VfsStreamIoError(e)))
            })?;
            if let Some(pos) = &mut self.offset {
                *pos = pos.saturating_add(n as u64);
            }
            n
        };
        if written > 0 {
            self.adapter.notify_change(&self.file.path, "modified");
        }
        Ok(())
    }

    fn flush(&mut self) -> StreamResult<()> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        let guard = self.file.file.lock().map_err(|_| {
            StreamError::LastOperationFailed(io::Error::other("lock poisoned").into())
        })?;
        guard.flush().map_err(|e| {
            StreamError::LastOperationFailed(wasmtime::Error::new(VfsStreamIoError(e)))
        })?;
        Ok(())
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        if self.closed {
            Err(StreamError::Closed)
        } else {
            Ok(64 * 1024)
        }
    }
}

#[async_trait::async_trait]
impl Pollable for VfsFileOutputStream {
    async fn ready(&mut self) {}
}
