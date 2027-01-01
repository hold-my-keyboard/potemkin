//! Custom WASI Preview 1 (`wasi_snapshot_preview1`) host bindings over `VirtualRoot`.

use std::collections::BTreeMap;
use std::io::SeekFrom;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use potemkin_vfs::{FileType, Metadata, OpenFlags, PosixErrno, VfsError, VfsPath, VirtualFdInfo};
use wasmtime::{Caller, Linker, Memory};
use wasmtime_wasi::{I32Exit, Rng as _};

use super::engine::{CancelReason, PotemkinResourceLimiter};
use super::stdio::{GuestInputSource, GuestOutputSink};
use super::telemetry::RuntimeTelemetryProvider;
use super::vfs_adapter::{OpenedEntry, VfsAdapter, VfsOpenDir, VfsOpenFile};
use crate::python_bridge::{PythonBridgeHost, PythonBridgeState};

const WASI_ESUCCESS: i32 = 0;
const WASI_EACCES: i32 = 2;
const WASI_EBADF: i32 = 8;
const WASI_EEXIST: i32 = 20;
const WASI_EFAULT: i32 = 21;
const WASI_EHOSTUNREACH: i32 = 23;
const WASI_EINVAL: i32 = 28;
const WASI_EIO: i32 = 29;
const WASI_EISDIR: i32 = 31;
const WASI_ELOOP: i32 = 32;
const WASI_ENAMETOOLONG: i32 = 37;
const WASI_ENOENT: i32 = 44;
const WASI_ENOSPC: i32 = 51;
const WASI_ENOTDIR: i32 = 54;
const WASI_ENOTEMPTY: i32 = 55;
const WASI_ENOTSOCK: i32 = 57;
const WASI_ENOTSUP: i32 = 58;
const WASI_EOVERFLOW: i32 = 61;
const WASI_EPERM: i32 = 63;
const WASI_EPIPE: i32 = 64;
const WASI_EROFS: i32 = 69;
const WASI_ESPIPE: i32 = 70;
const WASI_EXDEV: i32 = 75;

const FT_UNKNOWN: u8 = 0;
const FT_BLOCK_DEVICE: u8 = 1;
const FT_CHARACTER_DEVICE: u8 = 2;
const FT_DIRECTORY: u8 = 3;
const FT_REGULAR_FILE: u8 = 4;
const FT_SYMBOLIC_LINK: u8 = 7;

const RIGHTS_ALL_FILE: u64 = 0x1fff_ffff;
const MAX_WASI_IO_CHUNK: usize = 1024 * 1024;
const MAX_WASI_PATH_BYTES: usize = 64 * 1024;
const MAX_POLL_SUBS: usize = 4096;
const RIGHTS_ALL_DIR: u64 = 0x1fff_ffff;

/// File descriptor entry inside [`PotemkinP1State`].
pub(crate) enum P1Fd {
    Stdin,
    Stdout,
    Stderr,
    Dir {
        dir: VfsOpenDir,
    },
    File {
        file: VfsOpenFile,
        position: Arc<AtomicU64>,
        fdflags: u16,
    },
}

/// Store data for executing a `wasm32-wasip1` core module with Potemkin virtualization.
pub(crate) struct PotemkinP1State {
    pub(crate) adapter: VfsAdapter,
    pub(crate) stdin: GuestInputSource,
    pub(crate) stdout: GuestOutputSink,
    pub(crate) stderr: GuestOutputSink,
    pub(crate) args: Vec<String>,
    pub(crate) environ: Vec<String>,
    pub(crate) fds: BTreeMap<u32, P1Fd>,
    pub(crate) store_limits: PotemkinResourceLimiter,
    pub(crate) cancel_reason: Option<CancelReason>,
    pub(crate) pid: u32,
    pub(crate) telemetry: Option<Arc<RuntimeTelemetryProvider>>,
    pub(crate) python_bridge: PythonBridgeState,
    start_instant: Instant,
    rng: Box<dyn wasmtime_wasi::Rng + Send>,
}

impl PotemkinP1State {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        adapter: VfsAdapter,
        stdin: GuestInputSource,
        stdout: GuestOutputSink,
        stderr: GuestOutputSink,
        args: Vec<String>,
        env: &BTreeMap<String, String>,
        store_limits: PotemkinResourceLimiter,
        pid: u32,
        telemetry: Option<Arc<RuntimeTelemetryProvider>>,
        python_bridge: PythonBridgeState,
    ) -> Self {
        let environ: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let mut fds = BTreeMap::new();
        fds.insert(0, P1Fd::Stdin);
        fds.insert(1, P1Fd::Stdout);
        fds.insert(2, P1Fd::Stderr);
        let root_can_mutate = adapter
            .vfs
            .resolve_mount(&VfsPath::root())
            .map(|(m, _)| !m.is_readonly())
            .unwrap_or(false);
        fds.insert(
            3,
            P1Fd::Dir {
                dir: VfsOpenDir {
                    path: VfsPath::root(),
                    preopen_path: Some("/".to_owned()),
                    can_mutate: root_can_mutate,
                },
            },
        );
        if adapter.ctx.cwd.as_str() != "/"
            && let Ok((m, rel)) = adapter.vfs.resolve_mount(&adapter.ctx.cwd)
            && m.stat(&rel, true)
                .is_ok_and(|meta| meta.file_type == FileType::Dir)
        {
            fds.insert(
                4,
                P1Fd::Dir {
                    dir: VfsOpenDir {
                        path: adapter.ctx.cwd.clone(),
                        preopen_path: Some(adapter.ctx.cwd.to_string()),
                        can_mutate: !m.is_readonly(),
                    },
                },
            );
        }

        let state = Self {
            adapter,
            stdin,
            stdout,
            stderr,
            args,
            environ,
            fds,
            store_limits,
            cancel_reason: None,
            pid,
            telemetry,
            python_bridge,
            start_instant: Instant::now(),
            rng: wasmtime_wasi::thread_rng(),
        };
        state.sync_fd_telemetry();
        state
    }
}

impl PythonBridgeHost for PotemkinP1State {
    fn python_bridge(&self) -> &PythonBridgeState {
        &self.python_bridge
    }

    fn python_bridge_mut(&mut self) -> &mut PythonBridgeState {
        &mut self.python_bridge
    }
}

impl PotemkinP1State {
    fn alloc_fd(&mut self, entry: P1Fd) -> Result<u32, i32> {
        let mut fd = 3u32;
        while self.fds.contains_key(&fd) {
            fd = fd.checked_add(1).ok_or(WASI_ELOOP)?;
        }
        self.fds.insert(fd, entry);
        self.sync_fd_telemetry();
        Ok(fd)
    }

    fn sync_fd_telemetry(&self) {
        if let Some(telemetry) = &self.telemetry {
            let snapshot: Vec<VirtualFdInfo> = self
                .fds
                .iter()
                .map(|(fd, entry)| {
                    let (target, flags) = match entry {
                        P1Fd::Stdin => ("/dev/stdin".to_owned(), 0),
                        P1Fd::Stdout => ("/dev/stdout".to_owned(), 1),
                        P1Fd::Stderr => ("/dev/stderr".to_owned(), 1),
                        P1Fd::Dir { dir } => (dir.path.as_str().to_owned(), 0),
                        P1Fd::File { file, fdflags, .. } => {
                            (file.path.as_str().to_owned(), u32::from(*fdflags))
                        }
                    };
                    VirtualFdInfo {
                        fd: *fd,
                        target,
                        flags,
                    }
                })
                .collect();
            telemetry.set_open_fds(self.pid, snapshot);
        }
    }
}

fn map_vfs_errno(err: &VfsError) -> i32 {
    match err.errno() {
        PosixErrno::Eperm => WASI_EPERM,
        PosixErrno::Enoent => WASI_ENOENT,
        PosixErrno::Eio => WASI_EIO,
        PosixErrno::Ebadf => WASI_EBADF,
        PosixErrno::Eacces => WASI_EACCES,
        PosixErrno::Eexist => WASI_EEXIST,
        PosixErrno::Exdev => WASI_EXDEV,
        PosixErrno::Enotdir => WASI_ENOTDIR,
        PosixErrno::Eisdir => WASI_EISDIR,
        PosixErrno::Einval => WASI_EINVAL,
        PosixErrno::Enospc => WASI_ENOSPC,
        PosixErrno::Erofs => WASI_EROFS,
        PosixErrno::Eloop => WASI_ELOOP,
        PosixErrno::Enametoolong => WASI_ENAMETOOLONG,
        PosixErrno::Enotempty => WASI_ENOTEMPTY,
    }
}

fn map_filetype(ft: FileType) -> u8 {
    match ft {
        FileType::File => FT_REGULAR_FILE,
        FileType::Dir => FT_DIRECTORY,
        FileType::Symlink => FT_SYMBOLIC_LINK,
        FileType::CharDevice => FT_CHARACTER_DEVICE,
        FileType::Fifo => FT_UNKNOWN,
        FileType::BlockDevice => FT_BLOCK_DEVICE,
    }
}

fn get_memory(caller: &mut Caller<'_, PotemkinP1State>) -> Result<Memory, wasmtime::Error> {
    caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| wasmtime::Error::msg("guest module does not export linear memory"))
}

fn read_u32(mem: &Memory, caller: &Caller<'_, PotemkinP1State>, addr: i32) -> Result<u32, i32> {
    let offset = u32::try_from(addr).map_err(|_| WASI_EFAULT)? as usize;
    let mut buf = [0u8; 4];
    mem.read(caller, offset, &mut buf)
        .map_err(|_| WASI_EFAULT)?;
    Ok(u32::from_le_bytes(buf))
}

fn write_u32(
    mem: &Memory,
    caller: &mut Caller<'_, PotemkinP1State>,
    addr: i32,
    val: u32,
) -> Result<(), i32> {
    let offset = u32::try_from(addr).map_err(|_| WASI_EFAULT)? as usize;
    mem.write(caller, offset, &val.to_le_bytes())
        .map_err(|_| WASI_EFAULT)
}

fn write_u64(
    mem: &Memory,
    caller: &mut Caller<'_, PotemkinP1State>,
    addr: i32,
    val: u64,
) -> Result<(), i32> {
    let offset = u32::try_from(addr).map_err(|_| WASI_EFAULT)? as usize;
    mem.write(caller, offset, &val.to_le_bytes())
        .map_err(|_| WASI_EFAULT)
}

fn read_guest_str(
    mem: &Memory,
    caller: &Caller<'_, PotemkinP1State>,
    ptr: i32,
    len: i32,
) -> Result<String, i32> {
    let offset = u32::try_from(ptr).map_err(|_| WASI_EFAULT)? as usize;
    let size = u32::try_from(len).map_err(|_| WASI_EINVAL)? as usize;
    if size > MAX_WASI_PATH_BYTES {
        return Err(WASI_ENAMETOOLONG);
    }
    if offset.saturating_add(size) > mem.data_size(caller) {
        return Err(WASI_EFAULT);
    }
    let mut buf = vec![0u8; size];
    mem.read(caller, offset, &mut buf)
        .map_err(|_| WASI_EFAULT)?;
    String::from_utf8(buf).map_err(|_| WASI_EINVAL)
}

fn read_iovecs(
    mem: &Memory,
    caller: &Caller<'_, PotemkinP1State>,
    iovs_ptr: i32,
    iovs_len: i32,
) -> Result<Vec<(u32, u32)>, i32> {
    let base = u32::try_from(iovs_ptr).map_err(|_| WASI_EFAULT)? as usize;
    let count = u32::try_from(iovs_len).map_err(|_| WASI_EINVAL)? as usize;
    if count > 1024 {
        return Err(WASI_EINVAL);
    }
    let mem_len = mem.data_size(caller) as u64;
    if (base as u64).saturating_add((count as u64) * 8) > mem_len {
        return Err(WASI_EFAULT);
    }
    let mut raw = vec![0u8; count * 8];
    mem.read(caller, base, &mut raw).map_err(|_| WASI_EFAULT)?;
    let mut out = Vec::with_capacity(count);
    let mut total_bytes = 0u64;
    for chunk in raw.as_chunks::<8>().0 {
        let ptr = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let len = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        if (ptr as u64).saturating_add(len as u64) > mem_len {
            return Err(WASI_EFAULT);
        }
        total_bytes = total_bytes.saturating_add(len as u64);
        if total_bytes > i32::MAX as u64 {
            return Err(WASI_EINVAL);
        }
        out.push((ptr, len));
    }
    Ok(out)
}

fn encode_filestat(meta: &Metadata) -> [u8; 64] {
    let mut buf = [0u8; 64];
    buf[0..8].copy_from_slice(&1u64.to_le_bytes()); // dev
    buf[8..16].copy_from_slice(&meta.ino.to_le_bytes());
    buf[16] = map_filetype(meta.file_type);
    buf[24..32].copy_from_slice(&u64::from(meta.nlink).to_le_bytes());
    buf[32..40].copy_from_slice(&meta.len.to_le_bytes());
    let atim = u64::try_from(meta.atime_ns.max(0)).unwrap_or(0);
    let mtim = u64::try_from(meta.mtime_ns.max(0)).unwrap_or(0);
    let ctim = u64::try_from(meta.ctime_ns.max(0)).unwrap_or(0);
    buf[40..48].copy_from_slice(&atim.to_le_bytes());
    buf[48..56].copy_from_slice(&mtim.to_le_bytes());
    buf[56..64].copy_from_slice(&ctim.to_le_bytes());
    buf
}

fn resolve_new_times(atim: i64, mtim: i64, fst_flags: i32) -> (Option<i64>, Option<i64>) {
    let now_ns = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX);
    let a = if (fst_flags & 0x2) != 0 {
        Some(now_ns)
    } else if (fst_flags & 0x1) != 0 {
        Some(atim)
    } else {
        None
    };
    let m = if (fst_flags & 0x8) != 0 {
        Some(now_ns)
    } else if (fst_flags & 0x4) != 0 {
        Some(mtim)
    } else {
        None
    };
    (a, m)
}

/// Register all custom `wasi_snapshot_preview1` host functions on `linker`.
pub(crate) fn add_wasi_p1_to_linker(
    linker: &mut Linker<PotemkinP1State>,
) -> Result<(), wasmtime::Error> {
    const M: &str = "wasi_snapshot_preview1";

    // args_sizes_get
    linker.func_wrap(
        M,
        "args_sizes_get",
        |mut caller: Caller<'_, PotemkinP1State>,
         argc_ptr: i32,
         argv_buf_size_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let argc = caller.data().args.len() as u32;
            let buf_size: u32 = caller.data().args.iter().map(|a| a.len() as u32 + 1).sum();
            if write_u32(&mem, &mut caller, argc_ptr, argc).is_err()
                || write_u32(&mem, &mut caller, argv_buf_size_ptr, buf_size).is_err()
            {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // args_get
    linker.func_wrap(
        M,
        "args_get",
        |mut caller: Caller<'_, PotemkinP1State>,
         argv_ptr: i32,
         argv_buf_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let args = caller.data().args.clone();
            let mut ptr_off = match u32::try_from(argv_ptr) {
                Ok(v) => v as usize,
                Err(_) => return Ok(WASI_EFAULT),
            };
            let mut buf_off = match u32::try_from(argv_buf_ptr) {
                Ok(v) => v,
                Err(_) => return Ok(WASI_EFAULT),
            };
            for arg in args {
                if mem
                    .write(&mut caller, ptr_off, &buf_off.to_le_bytes())
                    .is_err()
                {
                    return Ok(WASI_EFAULT);
                }
                ptr_off += 4;
                let mut bytes = arg.into_bytes();
                bytes.push(0);
                if mem.write(&mut caller, buf_off as usize, &bytes).is_err() {
                    return Ok(WASI_EFAULT);
                }
                buf_off = buf_off.saturating_add(bytes.len() as u32);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // environ_sizes_get
    linker.func_wrap(
        M,
        "environ_sizes_get",
        |mut caller: Caller<'_, PotemkinP1State>,
         count_ptr: i32,
         buf_size_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let count = caller.data().environ.len() as u32;
            let buf_size: u32 = caller
                .data()
                .environ
                .iter()
                .map(|e| e.len() as u32 + 1)
                .sum();
            if write_u32(&mem, &mut caller, count_ptr, count).is_err()
                || write_u32(&mem, &mut caller, buf_size_ptr, buf_size).is_err()
            {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // environ_get
    linker.func_wrap(
        M,
        "environ_get",
        |mut caller: Caller<'_, PotemkinP1State>,
         env_ptr: i32,
         env_buf_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let environ = caller.data().environ.clone();
            let mut ptr_off = match u32::try_from(env_ptr) {
                Ok(v) => v as usize,
                Err(_) => return Ok(WASI_EFAULT),
            };
            let mut buf_off = match u32::try_from(env_buf_ptr) {
                Ok(v) => v,
                Err(_) => return Ok(WASI_EFAULT),
            };
            for entry in environ {
                if mem
                    .write(&mut caller, ptr_off, &buf_off.to_le_bytes())
                    .is_err()
                {
                    return Ok(WASI_EFAULT);
                }
                ptr_off += 4;
                let mut bytes = entry.into_bytes();
                bytes.push(0);
                if mem.write(&mut caller, buf_off as usize, &bytes).is_err() {
                    return Ok(WASI_EFAULT);
                }
                buf_off = buf_off.saturating_add(bytes.len() as u32);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // clock_res_get
    linker.func_wrap(
        M,
        "clock_res_get",
        |mut caller: Caller<'_, PotemkinP1State>, id: i32, res_ptr: i32| -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let res: u64 = match id {
                0..=3 => 1_000, // 1 microsecond nominal resolution
                _ => return Ok(WASI_EINVAL),
            };
            if write_u64(&mem, &mut caller, res_ptr, res).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // clock_time_get
    linker.func_wrap(
        M,
        "clock_time_get",
        |mut caller: Caller<'_, PotemkinP1State>,
         id: i32,
         _precision: i64,
         time_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let ns: u64 = match id {
                0 => u64::try_from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos(),
                )
                .unwrap_or(u64::MAX),
                1..=3 => u64::try_from(caller.data().start_instant.elapsed().as_nanos())
                    .unwrap_or(u64::MAX),
                _ => return Ok(WASI_EINVAL),
            };
            if write_u64(&mem, &mut caller, time_ptr, ns).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // fd_advise
    linker.func_wrap(
        M,
        "fd_advise",
        |caller: Caller<'_, PotemkinP1State>, fd: i32, _off: i64, _len: i64, _adv: i32| -> i32 {
            let Ok(fd_u) = u32::try_from(fd) else {
                return WASI_EBADF;
            };
            match caller.data().fds.get(&fd_u) {
                Some(P1Fd::File { .. }) => WASI_ESUCCESS,
                Some(_) => WASI_EBADF,
                None => WASI_EBADF,
            }
        },
    )?;

    // fd_allocate
    linker.func_wrap(
        M,
        "fd_allocate",
        |caller: Caller<'_, PotemkinP1State>, fd: i32, offset: i64, len: i64| -> i32 {
            let (Ok(fd_u), Ok(off_u), Ok(len_u)) =
                (u32::try_from(fd), u64::try_from(offset), u64::try_from(len))
            else {
                return WASI_EINVAL;
            };
            let Some(P1Fd::File { file, .. }) = caller.data().fds.get(&fd_u) else {
                return WASI_EBADF;
            };
            if !file.writable {
                return WASI_EPERM;
            }
            if file.mount.is_readonly() && !file.allow_ro_write {
                return WASI_EROFS;
            }
            let Some(target_len) = off_u.checked_add(len_u) else {
                return WASI_EOVERFLOW;
            };
            let Ok(guard) = file.file.lock() else {
                return WASI_EIO;
            };
            let cur = match guard.metadata() {
                Ok(m) => m.len,
                Err(e) => return map_vfs_errno(&e),
            };
            if target_len > cur {
                if let Err(e) = guard.set_len(target_len) {
                    return map_vfs_errno(&e);
                }
                caller.data().adapter.notify_change(&file.path, "modified");
            }
            WASI_ESUCCESS
        },
    )?;

    // fd_close
    linker.func_wrap(
        M,
        "fd_close",
        |mut caller: Caller<'_, PotemkinP1State>, fd: i32| -> i32 {
            let Ok(fd_u) = u32::try_from(fd) else {
                return WASI_EBADF;
            };
            if caller.data_mut().fds.remove(&fd_u).is_some() {
                caller.data().sync_fd_telemetry();
                WASI_ESUCCESS
            } else {
                WASI_EBADF
            }
        },
    )?;

    // fd_datasync & fd_sync
    for name in ["fd_datasync", "fd_sync"] {
        linker.func_wrap(
            M,
            name,
            |caller: Caller<'_, PotemkinP1State>, fd: i32| -> i32 {
                let Ok(fd_u) = u32::try_from(fd) else {
                    return WASI_EBADF;
                };
                match caller.data().fds.get(&fd_u) {
                    Some(P1Fd::File { file, .. }) => {
                        let Ok(guard) = file.file.lock() else {
                            return WASI_EIO;
                        };
                        match guard.flush() {
                            Ok(()) => WASI_ESUCCESS,
                            Err(e) => map_vfs_errno(&e),
                        }
                    }
                    Some(P1Fd::Dir { .. }) => WASI_ESUCCESS,
                    Some(_) => WASI_EINVAL,
                    None => WASI_EBADF,
                }
            },
        )?;
    }

    // fd_fdstat_get
    linker.func_wrap(
        M,
        "fd_fdstat_get",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         stat_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let (filetype, fdflags, rights_base, rights_inh) = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Stdin | P1Fd::Stdout | P1Fd::Stderr) => {
                    (FT_CHARACTER_DEVICE, 0u16, RIGHTS_ALL_FILE, 0u64)
                }
                Some(P1Fd::Dir { .. }) => (FT_DIRECTORY, 0u16, RIGHTS_ALL_DIR, RIGHTS_ALL_DIR),
                Some(P1Fd::File { file, fdflags, .. }) => {
                    let meta = {
                        let Ok(guard) = file.file.lock() else {
                            return Ok(WASI_EIO);
                        };
                        match guard.metadata() {
                            Ok(m) => m,
                            Err(e) => return Ok(map_vfs_errno(&e)),
                        }
                    };
                    (
                        map_filetype(meta.file_type),
                        *fdflags,
                        RIGHTS_ALL_FILE,
                        0u64,
                    )
                }
                None => return Ok(WASI_EBADF),
            };
            let mut buf = [0u8; 24];
            buf[0] = filetype;
            buf[2..4].copy_from_slice(&fdflags.to_le_bytes());
            buf[8..16].copy_from_slice(&rights_base.to_le_bytes());
            buf[16..24].copy_from_slice(&rights_inh.to_le_bytes());
            let offset = match u32::try_from(stat_ptr) {
                Ok(v) => v as usize,
                Err(_) => return Ok(WASI_EFAULT),
            };
            if mem.write(&mut caller, offset, &buf).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // fd_fdstat_set_flags
    linker.func_wrap(
        M,
        "fd_fdstat_set_flags",
        |mut caller: Caller<'_, PotemkinP1State>, fd: i32, flags: i32| -> i32 {
            let Ok(fd_u) = u32::try_from(fd) else {
                return WASI_EBADF;
            };
            let flags_u16 = (flags as u32) as u16;
            match caller.data_mut().fds.get_mut(&fd_u) {
                Some(P1Fd::File { fdflags, .. }) => {
                    *fdflags = flags_u16;
                    WASI_ESUCCESS
                }
                Some(_) => WASI_EINVAL,
                None => WASI_EBADF,
            }
        },
    )?;

    // fd_fdstat_set_rights
    linker.func_wrap(
        M,
        "fd_fdstat_set_rights",
        |caller: Caller<'_, PotemkinP1State>, fd: i32, _base: i64, _inh: i64| -> i32 {
            let Ok(fd_u) = u32::try_from(fd) else {
                return WASI_EBADF;
            };
            if caller.data().fds.contains_key(&fd_u) {
                WASI_ESUCCESS
            } else {
                WASI_EBADF
            }
        },
    )?;

    // fd_filestat_get
    linker.func_wrap(
        M,
        "fd_filestat_get",
        |mut caller: Caller<'_, PotemkinP1State>, fd: i32, buf_ptr: i32| -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let buf = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Stdin | P1Fd::Stdout | P1Fd::Stderr) => {
                    let mut b = [0u8; 64];
                    b[16] = FT_CHARACTER_DEVICE;
                    b[24..32].copy_from_slice(&1u64.to_le_bytes());
                    b
                }
                Some(P1Fd::Dir { dir }) => match caller.data().adapter.stat_resolved(&dir.path) {
                    Ok(meta) => encode_filestat(&meta),
                    Err(e) => return Ok(map_vfs_errno(&e)),
                },
                Some(P1Fd::File { file, .. }) => {
                    let Ok(guard) = file.file.lock() else {
                        return Ok(WASI_EIO);
                    };
                    match guard.metadata() {
                        Ok(meta) => encode_filestat(&meta),
                        Err(e) => return Ok(map_vfs_errno(&e)),
                    }
                }
                None => return Ok(WASI_EBADF),
            };
            let offset = match u32::try_from(buf_ptr) {
                Ok(v) => v as usize,
                Err(_) => return Ok(WASI_EFAULT),
            };
            if mem.write(&mut caller, offset, &buf).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // fd_filestat_set_size
    linker.func_wrap(
        M,
        "fd_filestat_set_size",
        |caller: Caller<'_, PotemkinP1State>, fd: i32, size: i64| -> i32 {
            let (Ok(fd_u), Ok(sz)) = (u32::try_from(fd), u64::try_from(size)) else {
                return WASI_EINVAL;
            };
            let Some(P1Fd::File { file, .. }) = caller.data().fds.get(&fd_u) else {
                return WASI_EBADF;
            };
            if !file.writable {
                return WASI_EPERM;
            }
            if file.mount.is_readonly() && !file.allow_ro_write {
                return WASI_EROFS;
            }
            let Ok(guard) = file.file.lock() else {
                return WASI_EIO;
            };
            match guard.set_len(sz) {
                Ok(()) => {
                    caller.data().adapter.notify_change(&file.path, "modified");
                    WASI_ESUCCESS
                }
                Err(e) => map_vfs_errno(&e),
            }
        },
    )?;

    // fd_filestat_set_times
    linker.func_wrap(
        M,
        "fd_filestat_set_times",
        |caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         atim: i64,
         mtim: i64,
         fst_flags: i32|
         -> i32 {
            let Ok(fd_u) = u32::try_from(fd) else {
                return WASI_EBADF;
            };
            let (a, m) = resolve_new_times(atim, mtim, fst_flags);
            let res = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::File { file, .. }) => {
                    caller.data().adapter.set_times_for_open_file(file, a, m)
                }
                Some(P1Fd::Dir { dir }) => {
                    caller.data().adapter.set_times_resolved(&dir.path, a, m)
                }
                _ => return WASI_EBADF,
            };
            match res {
                Ok(()) => WASI_ESUCCESS,
                Err(e) => map_vfs_errno(&e),
            }
        },
    )?;

    // fd_prestat_get
    linker.func_wrap(
        M,
        "fd_prestat_get",
        |mut caller: Caller<'_, PotemkinP1State>, fd: i32, buf_ptr: i32| -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let name_len = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Dir {
                    dir:
                        VfsOpenDir {
                            preopen_path: Some(p),
                            ..
                        },
                }) => p.len() as u32,
                _ => return Ok(WASI_EBADF),
            };
            let mut buf = [0u8; 8];
            buf[0] = 0; // preopentype::dir
            buf[4..8].copy_from_slice(&name_len.to_le_bytes());
            let offset = match u32::try_from(buf_ptr) {
                Ok(v) => v as usize,
                Err(_) => return Ok(WASI_EFAULT),
            };
            if mem.write(&mut caller, offset, &buf).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // fd_prestat_dir_name
    linker.func_wrap(
        M,
        "fd_prestat_dir_name",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         path_ptr: i32,
         path_len: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let preopen = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Dir {
                    dir:
                        VfsOpenDir {
                            preopen_path: Some(p),
                            ..
                        },
                }) => p.clone(),
                _ => return Ok(WASI_EBADF),
            };
            let Ok(max_len) = u32::try_from(path_len) else {
                return Ok(WASI_EINVAL);
            };
            if (max_len as usize) < preopen.len() {
                return Ok(WASI_ENAMETOOLONG);
            }
            let offset = match u32::try_from(path_ptr) {
                Ok(v) => v as usize,
                Err(_) => return Ok(WASI_EFAULT),
            };
            if mem
                .write(&mut caller, offset, &preopen.as_bytes()[..preopen.len()])
                .is_err()
            {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // fd_read
    linker.func_wrap_async(
        M,
        "fd_read",
        |mut caller: Caller<'_, PotemkinP1State>,
         (fd, iovs_ptr, iovs_len, nread_ptr): (i32, i32, i32, i32)| {
            Box::new(async move {
                let mem = get_memory(&mut caller)?;
                let Ok(fd_u) = u32::try_from(fd) else {
                    return Ok(WASI_EBADF);
                };
                let iovs = match read_iovecs(&mem, &caller, iovs_ptr, iovs_len) {
                    Ok(v) => v,
                    Err(e) => return Ok(e),
                };
                let mut total_read = 0u32;
                match caller.data().fds.get(&fd_u) {
                    Some(P1Fd::Stdin) => {
                        let stdin = caller.data().stdin.clone();
                        for (ptr, len) in iovs {
                            if len == 0 {
                                continue;
                            }
                            let mut rem = len as usize;
                            let mut cur_ptr = ptr as usize;
                            let mut eof_or_short = false;
                            while rem > 0 {
                                let take = rem.min(MAX_WASI_IO_CHUNK);
                                let Ok(bytes) = stdin.read_bytes(take).await else {
                                    return Ok(WASI_EIO);
                                };
                                if bytes.is_empty() {
                                    eof_or_short = true;
                                    break;
                                }
                                if mem.write(&mut caller, cur_ptr, &bytes).is_err() {
                                    return Ok(WASI_EFAULT);
                                }
                                let n = bytes.len();
                                cur_ptr = cur_ptr.saturating_add(n);
                                rem -= n;
                                total_read = total_read.saturating_add(n as u32);
                                if n < take {
                                    eof_or_short = true;
                                    break;
                                }
                            }
                            if eof_or_short {
                                break;
                            }
                        }
                    }
                    Some(P1Fd::File { file, position, .. }) => {
                        if !file.readable {
                            return Ok(WASI_EPERM);
                        }
                        let file = file.clone();
                        let position = Arc::clone(position);
                        let mut pos = position.load(Ordering::Relaxed);
                        for (ptr, len) in iovs {
                            if len == 0 {
                                continue;
                            }
                            let mut rem = len as usize;
                            let mut cur_ptr = ptr as usize;
                            let mut eof_or_short = false;
                            while rem > 0 {
                                let take = rem.min(MAX_WASI_IO_CHUNK);
                                let mut buf = vec![0u8; take];
                                let n = {
                                    let Ok(guard) = file.file.lock() else {
                                        return Ok(WASI_EIO);
                                    };
                                    match guard.read_at(pos, &mut buf) {
                                        Ok(n) => n,
                                        Err(e) => return Ok(map_vfs_errno(&e)),
                                    }
                                };
                                if n == 0 {
                                    eof_or_short = true;
                                    break;
                                }
                                if mem.write(&mut caller, cur_ptr, &buf[..n]).is_err() {
                                    return Ok(WASI_EFAULT);
                                }
                                pos = pos.saturating_add(n as u64);
                                cur_ptr = cur_ptr.saturating_add(n);
                                rem -= n;
                                total_read = total_read.saturating_add(n as u32);
                                if n < take {
                                    eof_or_short = true;
                                    break;
                                }
                            }
                            if eof_or_short {
                                break;
                            }
                        }
                        position.store(pos, Ordering::Relaxed);
                    }
                    Some(P1Fd::Dir { .. }) => return Ok(WASI_EISDIR),
                    _ => return Ok(WASI_EBADF),
                }
                if write_u32(&mem, &mut caller, nread_ptr, total_read).is_err() {
                    return Ok(WASI_EFAULT);
                }
                Ok(WASI_ESUCCESS)
            })
        },
    )?;

    // fd_pread
    linker.func_wrap(
        M,
        "fd_pread",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         iovs_ptr: i32,
         iovs_len: i32,
         offset: i64,
         nread_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let (Ok(fd_u), Ok(mut pos)) = (u32::try_from(fd), u64::try_from(offset)) else {
                return Ok(WASI_EINVAL);
            };
            let iovs = match read_iovecs(&mem, &caller, iovs_ptr, iovs_len) {
                Ok(v) => v,
                Err(e) => return Ok(e),
            };
            let file = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::File { file, .. }) => file.clone(),
                Some(P1Fd::Dir { .. }) => return Ok(WASI_EISDIR),
                Some(_) => return Ok(WASI_ESPIPE),
                None => return Ok(WASI_EBADF),
            };
            if !file.readable {
                return Ok(WASI_EPERM);
            }
            let mut total_read = 0u32;
            for (ptr, len) in iovs {
                if len == 0 {
                    continue;
                }
                let mut rem = len as usize;
                let mut cur_ptr = ptr as usize;
                let mut eof_or_short = false;
                while rem > 0 {
                    let take = rem.min(MAX_WASI_IO_CHUNK);
                    let mut buf = vec![0u8; take];
                    let n = {
                        let Ok(guard) = file.file.lock() else {
                            return Ok(WASI_EIO);
                        };
                        match guard.read_at(pos, &mut buf) {
                            Ok(n) => n,
                            Err(e) => return Ok(map_vfs_errno(&e)),
                        }
                    };
                    if n == 0 {
                        eof_or_short = true;
                        break;
                    }
                    if mem.write(&mut caller, cur_ptr, &buf[..n]).is_err() {
                        return Ok(WASI_EFAULT);
                    }
                    pos = pos.saturating_add(n as u64);
                    cur_ptr = cur_ptr.saturating_add(n);
                    rem -= n;
                    total_read = total_read.saturating_add(n as u32);
                    if n < take {
                        eof_or_short = true;
                        break;
                    }
                }
                if eof_or_short {
                    break;
                }
            }
            if write_u32(&mem, &mut caller, nread_ptr, total_read).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // fd_write
    linker.func_wrap_async(
        M,
        "fd_write",
        |mut caller: Caller<'_, PotemkinP1State>,
         (fd, iovs_ptr, iovs_len, nwritten_ptr): (i32, i32, i32, i32)| {
            Box::new(async move {
                let mem = get_memory(&mut caller)?;
                let Ok(fd_u) = u32::try_from(fd) else {
                    return Ok(WASI_EBADF);
                };
                let iovs = match read_iovecs(&mem, &caller, iovs_ptr, iovs_len) {
                    Ok(v) => v,
                    Err(e) => return Ok(e),
                };
                let mut total_written = 0u32;
                match caller.data().fds.get(&fd_u) {
                    Some(P1Fd::Stdout) => {
                        let stdout = caller.data().stdout.clone();
                        for (ptr, len) in iovs {
                            if len == 0 {
                                continue;
                            }
                            let mut rem = len as usize;
                            let mut cur_ptr = ptr as usize;
                            while rem > 0 {
                                let take = rem.min(MAX_WASI_IO_CHUNK);
                                let mut buf = vec![0u8; take];
                                if mem.read(&caller, cur_ptr, &mut buf).is_err() {
                                    return Ok(WASI_EFAULT);
                                }
                                if let Err(e) = stdout.write_bytes(&buf).await {
                                    return Ok(if e.kind() == std::io::ErrorKind::BrokenPipe {
                                        WASI_EPIPE
                                    } else {
                                        WASI_EIO
                                    });
                                }
                                cur_ptr = cur_ptr.saturating_add(take);
                                rem -= take;
                                total_written = total_written.saturating_add(take as u32);
                            }
                        }
                    }
                    Some(P1Fd::Stderr) => {
                        let stderr = caller.data().stderr.clone();
                        for (ptr, len) in iovs {
                            if len == 0 {
                                continue;
                            }
                            let mut rem = len as usize;
                            let mut cur_ptr = ptr as usize;
                            while rem > 0 {
                                let take = rem.min(MAX_WASI_IO_CHUNK);
                                let mut buf = vec![0u8; take];
                                if mem.read(&caller, cur_ptr, &mut buf).is_err() {
                                    return Ok(WASI_EFAULT);
                                }
                                if let Err(e) = stderr.write_bytes(&buf).await {
                                    return Ok(if e.kind() == std::io::ErrorKind::BrokenPipe {
                                        WASI_EPIPE
                                    } else {
                                        WASI_EIO
                                    });
                                }
                                cur_ptr = cur_ptr.saturating_add(take);
                                rem -= take;
                                total_written = total_written.saturating_add(take as u32);
                            }
                        }
                    }
                    Some(P1Fd::File {
                        file,
                        position,
                        fdflags,
                    }) => {
                        if !file.writable {
                            return Ok(WASI_EPERM);
                        }
                        if file.mount.is_readonly() && !file.allow_ro_write {
                            return Ok(WASI_EROFS);
                        }
                        let file = file.clone();
                        let position = Arc::clone(position);
                        let append = file.append || (*fdflags & 0x1) != 0;
                        let mut pos = position.load(Ordering::Relaxed);
                        for (ptr, len) in iovs {
                            if len == 0 {
                                continue;
                            }
                            let mut rem = len as usize;
                            let mut cur_ptr = ptr as usize;
                            while rem > 0 {
                                let take = rem.min(MAX_WASI_IO_CHUNK);
                                let mut buf = vec![0u8; take];
                                if mem.read(&caller, cur_ptr, &mut buf).is_err() {
                                    return Ok(WASI_EFAULT);
                                }
                                let n = {
                                    let Ok(guard) = file.file.lock() else {
                                        return Ok(WASI_EIO);
                                    };
                                    if append {
                                        pos = match guard.metadata() {
                                            Ok(m) => m.len,
                                            Err(e) => return Ok(map_vfs_errno(&e)),
                                        };
                                    }
                                    match guard.write_at(pos, &buf) {
                                        Ok(n) => n,
                                        Err(e) => return Ok(map_vfs_errno(&e)),
                                    }
                                };
                                pos = pos.saturating_add(n as u64);
                                cur_ptr = cur_ptr.saturating_add(n);
                                rem -= n;
                                total_written = total_written.saturating_add(n as u32);
                                if n < take {
                                    break;
                                }
                            }
                        }
                        position.store(pos, Ordering::Relaxed);
                        if total_written > 0 {
                            caller.data().adapter.notify_change(&file.path, "modified");
                        }
                    }
                    Some(P1Fd::Dir { .. }) => return Ok(WASI_EISDIR),
                    _ => return Ok(WASI_EBADF),
                }
                if write_u32(&mem, &mut caller, nwritten_ptr, total_written).is_err() {
                    return Ok(WASI_EFAULT);
                }
                Ok(WASI_ESUCCESS)
            })
        },
    )?;

    // fd_pwrite
    linker.func_wrap(
        M,
        "fd_pwrite",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         iovs_ptr: i32,
         iovs_len: i32,
         offset: i64,
         nwritten_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let (Ok(fd_u), Ok(mut pos)) = (u32::try_from(fd), u64::try_from(offset)) else {
                return Ok(WASI_EINVAL);
            };
            let iovs = match read_iovecs(&mem, &caller, iovs_ptr, iovs_len) {
                Ok(v) => v,
                Err(e) => return Ok(e),
            };
            let file = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::File { file, .. }) => file.clone(),
                Some(P1Fd::Dir { .. }) => return Ok(WASI_EISDIR),
                Some(_) => return Ok(WASI_ESPIPE),
                None => return Ok(WASI_EBADF),
            };
            if !file.writable {
                return Ok(WASI_EPERM);
            }
            if file.mount.is_readonly() && !file.allow_ro_write {
                return Ok(WASI_EROFS);
            }
            let mut total_written = 0u32;
            for (ptr, len) in iovs {
                if len == 0 {
                    continue;
                }
                let mut rem = len as usize;
                let mut cur_ptr = ptr as usize;
                while rem > 0 {
                    let take = rem.min(MAX_WASI_IO_CHUNK);
                    let mut buf = vec![0u8; take];
                    if mem.read(&caller, cur_ptr, &mut buf).is_err() {
                        return Ok(WASI_EFAULT);
                    }
                    let n = {
                        let Ok(guard) = file.file.lock() else {
                            return Ok(WASI_EIO);
                        };
                        match guard.write_at(pos, &buf) {
                            Ok(n) => n,
                            Err(e) => return Ok(map_vfs_errno(&e)),
                        }
                    };
                    pos = pos.saturating_add(n as u64);
                    cur_ptr = cur_ptr.saturating_add(n);
                    rem -= n;
                    total_written = total_written.saturating_add(n as u32);
                    if n < take {
                        break;
                    }
                }
            }
            if total_written > 0 {
                caller.data().adapter.notify_change(&file.path, "modified");
            }
            if write_u32(&mem, &mut caller, nwritten_ptr, total_written).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // fd_readdir
    linker.func_wrap(
        M,
        "fd_readdir",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         buf_ptr: i32,
         buf_len: i32,
         cookie: i64,
         bufused_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let (Ok(fd_u), Ok(buf_cap), Ok(skip)) = (
                u32::try_from(fd),
                u32::try_from(buf_len),
                u64::try_from(cookie),
            ) else {
                return Ok(WASI_EINVAL);
            };
            let dir_path = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Dir { dir }) => dir.path.clone(),
                Some(P1Fd::File { .. }) => return Ok(WASI_ENOTDIR),
                _ => return Ok(WASI_EBADF),
            };
            let dir_meta = match caller.data().adapter.stat_resolved(&dir_path) {
                Ok(m) => m,
                Err(e) => return Ok(map_vfs_errno(&e)),
            };
            let entries = match caller.data().adapter.read_dir(&dir_path) {
                Ok(e) => e,
                Err(e) => return Ok(map_vfs_errno(&e)),
            };

            let mut all_entries: Vec<(u64, u64, u8, Vec<u8>)> =
                Vec::with_capacity(entries.len() + 2);
            all_entries.push((1, dir_meta.ino, FT_DIRECTORY, b".".to_vec()));
            all_entries.push((2, dir_meta.ino, FT_DIRECTORY, b"..".to_vec()));
            for (idx, entry) in entries.into_iter().enumerate() {
                all_entries.push((
                    (idx as u64) + 3,
                    entry.ino,
                    map_filetype(entry.file_type),
                    entry.name.into_bytes(),
                ));
            }

            let mut write_off = match u32::try_from(buf_ptr) {
                Ok(v) => v as usize,
                Err(_) => return Ok(WASI_EFAULT),
            };
            let mut rem = buf_cap as usize;
            let mut used = 0usize;

            for (d_next, d_ino, d_type, name) in all_entries.into_iter().skip(skip as usize) {
                let mut dirent = [0u8; 24];
                dirent[0..8].copy_from_slice(&d_next.to_le_bytes());
                dirent[8..16].copy_from_slice(&d_ino.to_le_bytes());
                dirent[16..20].copy_from_slice(&(name.len() as u32).to_le_bytes());
                dirent[20] = d_type;

                let hdr_take = rem.min(24);
                if mem
                    .write(&mut caller, write_off, &dirent[..hdr_take])
                    .is_err()
                {
                    return Ok(WASI_EFAULT);
                }
                write_off += hdr_take;
                rem -= hdr_take;
                used += hdr_take;
                if rem == 0 {
                    break;
                }

                let name_take = rem.min(name.len());
                if mem
                    .write(&mut caller, write_off, &name[..name_take])
                    .is_err()
                {
                    return Ok(WASI_EFAULT);
                }
                write_off += name_take;
                rem -= name_take;
                used += name_take;
                if rem == 0 {
                    break;
                }
            }

            if write_u32(&mem, &mut caller, bufused_ptr, used as u32).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // fd_renumber
    linker.func_wrap(
        M,
        "fd_renumber",
        |mut caller: Caller<'_, PotemkinP1State>, from: i32, to: i32| -> i32 {
            let (Ok(from_u), Ok(to_u)) = (u32::try_from(from), u32::try_from(to)) else {
                return WASI_EBADF;
            };
            if !caller.data().fds.contains_key(&from_u) {
                return WASI_EBADF;
            }
            if from_u == to_u {
                return WASI_ESUCCESS;
            }
            if let Some(entry) = caller.data_mut().fds.remove(&from_u) {
                caller.data_mut().fds.insert(to_u, entry);
                caller.data().sync_fd_telemetry();
            }
            WASI_ESUCCESS
        },
    )?;

    // fd_seek
    linker.func_wrap(
        M,
        "fd_seek",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         offset: i64,
         whence: i32,
         newoffset_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let new_pos = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Stdin | P1Fd::Stdout | P1Fd::Stderr) => return Ok(WASI_ESPIPE),
                Some(P1Fd::File { file, position, .. }) => {
                    if file.allow_ro_write {
                        return Ok(WASI_ESPIPE);
                    }
                    let cur = position.load(Ordering::Relaxed);
                    let pos = match whence {
                        0 => u64::try_from(offset).map_err(|_| WASI_EINVAL),
                        1 => cur.checked_add_signed(offset).ok_or(WASI_EINVAL),
                        2 => {
                            let len = {
                                let Ok(guard) = file.file.lock() else {
                                    return Ok(WASI_EIO);
                                };
                                match guard.metadata() {
                                    Ok(m) => m.len,
                                    Err(e) => return Ok(map_vfs_errno(&e)),
                                }
                            };
                            len.checked_add_signed(offset).ok_or(WASI_EINVAL)
                        }
                        _ => Err(WASI_EINVAL),
                    };
                    match pos {
                        Ok(p) => {
                            if let Ok(mut guard) = file.file.lock() {
                                let _ = guard.seek(SeekFrom::Start(p));
                            }
                            position.store(p, Ordering::Relaxed);
                            p
                        }
                        Err(e) => return Ok(e),
                    }
                }
                _ => return Ok(WASI_EBADF),
            };
            if write_u64(&mem, &mut caller, newoffset_ptr, new_pos).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // fd_tell
    linker.func_wrap(
        M,
        "fd_tell",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         offset_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let pos = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Stdin | P1Fd::Stdout | P1Fd::Stderr) => return Ok(WASI_ESPIPE),
                Some(P1Fd::File { file, position, .. }) => {
                    if file.allow_ro_write {
                        return Ok(WASI_ESPIPE);
                    }
                    position.load(Ordering::Relaxed)
                }
                _ => return Ok(WASI_EBADF),
            };
            if write_u64(&mem, &mut caller, offset_ptr, pos).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // path_create_directory
    linker.func_wrap(
        M,
        "path_create_directory",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         path_ptr: i32,
         path_len: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let rel = match read_guest_str(&mem, &caller, path_ptr, path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let Some(P1Fd::Dir { dir }) = caller.data().fds.get(&fd_u) else {
                return Ok(WASI_EBADF);
            };
            let dir_path = dir.path.clone();
            match caller.data().adapter.mkdir_at(&dir_path, &rel) {
                Ok(()) => Ok(WASI_ESUCCESS),
                Err(e) => Ok(map_vfs_errno(&e)),
            }
        },
    )?;

    // path_filestat_get
    linker.func_wrap(
        M,
        "path_filestat_get",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         flags: i32,
         path_ptr: i32,
         path_len: i32,
         buf_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let rel = match read_guest_str(&mem, &caller, path_ptr, path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let Some(P1Fd::Dir { dir }) = caller.data().fds.get(&fd_u) else {
                return Ok(WASI_EBADF);
            };
            let dir_path = dir.path.clone();
            let follow = (flags & 0x1) != 0;
            let meta = match caller.data().adapter.stat_at(&dir_path, &rel, follow) {
                Ok(m) => m,
                Err(e) => return Ok(map_vfs_errno(&e)),
            };
            let buf = encode_filestat(&meta);
            let offset = match u32::try_from(buf_ptr) {
                Ok(v) => v as usize,
                Err(_) => return Ok(WASI_EFAULT),
            };
            if mem.write(&mut caller, offset, &buf).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // path_filestat_set_times
    linker.func_wrap(
        M,
        "path_filestat_set_times",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         flags: i32,
         path_ptr: i32,
         path_len: i32,
         atim: i64,
         mtim: i64,
         fst_flags: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let rel = match read_guest_str(&mem, &caller, path_ptr, path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let Some(P1Fd::Dir { dir }) = caller.data().fds.get(&fd_u) else {
                return Ok(WASI_EBADF);
            };
            let dir_path = dir.path.clone();
            let follow = (flags & 0x1) != 0;
            let (a, m) = resolve_new_times(atim, mtim, fst_flags);
            match caller
                .data()
                .adapter
                .set_times_at(&dir_path, &rel, follow, a, m)
            {
                Ok(()) => Ok(WASI_ESUCCESS),
                Err(e) => Ok(map_vfs_errno(&e)),
            }
        },
    )?;

    // path_link
    linker.func_wrap(
        M,
        "path_link",
        |mut caller: Caller<'_, PotemkinP1State>,
         old_fd: i32,
         old_flags: i32,
         old_path_ptr: i32,
         old_path_len: i32,
         new_fd: i32,
         new_path_ptr: i32,
         new_path_len: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let (Ok(old_fd_u), Ok(new_fd_u)) = (u32::try_from(old_fd), u32::try_from(new_fd))
            else {
                return Ok(WASI_EBADF);
            };
            let old_rel = match read_guest_str(&mem, &caller, old_path_ptr, old_path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let new_rel = match read_guest_str(&mem, &caller, new_path_ptr, new_path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let old_dir = match caller.data().fds.get(&old_fd_u) {
                Some(P1Fd::Dir { dir }) => dir.path.clone(),
                _ => return Ok(WASI_EBADF),
            };
            let new_dir = match caller.data().fds.get(&new_fd_u) {
                Some(P1Fd::Dir { dir }) => dir.path.clone(),
                _ => return Ok(WASI_EBADF),
            };
            let follow = (old_flags & 0x1) != 0;
            match caller
                .data()
                .adapter
                .link_at(&old_dir, &old_rel, follow, &new_dir, &new_rel)
            {
                Ok(()) => Ok(WASI_ESUCCESS),
                Err(e) => Ok(map_vfs_errno(&e)),
            }
        },
    )?;

    // path_open
    linker.func_wrap(
        M,
        "path_open",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         dirflags: i32,
         path_ptr: i32,
         path_len: i32,
         oflags: i32,
         fs_rights_base: i64,
         _fs_rights_inheriting: i64,
         fdflags: i32,
         opened_fd_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let rel = match read_guest_str(&mem, &caller, path_ptr, path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let dir_path = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Dir { dir }) => dir.path.clone(),
                _ => return Ok(WASI_EBADF),
            };
            let follow = (dirflags & 0x1) != 0;
            let want_dir = (oflags & 0x2) != 0;
            let rights = fs_rights_base as u64;
            let append = (fdflags & 0x1) != 0;
            let open_flags = OpenFlags {
                read: (rights & (1 << 1)) != 0,
                write: (rights & (1 << 6)) != 0,
                create: (oflags & 0x1) != 0,
                create_new: (oflags & 0x4) != 0,
                truncate: (oflags & 0x8) != 0,
                append,
                mode: 0o666,
            };
            let opened = match caller
                .data()
                .adapter
                .open_at(&dir_path, &rel, follow, want_dir, open_flags)
            {
                Ok(entry) => entry,
                Err(e) => return Ok(map_vfs_errno(&e)),
            };
            let p1_entry = match opened {
                OpenedEntry::Dir(dir) => P1Fd::Dir { dir },
                OpenedEntry::File(file) => P1Fd::File {
                    file,
                    position: Arc::new(AtomicU64::new(0)),
                    fdflags: (fdflags as u32) as u16,
                },
            };
            let new_fd = match caller.data_mut().alloc_fd(p1_entry) {
                Ok(id) => id,
                Err(e) => return Ok(e),
            };
            if write_u32(&mem, &mut caller, opened_fd_ptr, new_fd).is_err() {
                caller.data_mut().fds.remove(&new_fd);
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // path_readlink
    linker.func_wrap(
        M,
        "path_readlink",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         path_ptr: i32,
         path_len: i32,
         buf_ptr: i32,
         buf_len: i32,
         bufused_ptr: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let (Ok(fd_u), Ok(buf_cap)) = (u32::try_from(fd), u32::try_from(buf_len)) else {
                return Ok(WASI_EINVAL);
            };
            let rel = match read_guest_str(&mem, &caller, path_ptr, path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let dir_path = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Dir { dir }) => dir.path.clone(),
                _ => return Ok(WASI_EBADF),
            };
            let target = match caller.data().adapter.readlink_at(&dir_path, &rel) {
                Ok(t) => t,
                Err(e) => return Ok(map_vfs_errno(&e)),
            };
            let bytes = target.as_bytes();
            let take = bytes.len().min(buf_cap as usize);
            let offset = match u32::try_from(buf_ptr) {
                Ok(v) => v as usize,
                Err(_) => return Ok(WASI_EFAULT),
            };
            if mem.write(&mut caller, offset, &bytes[..take]).is_err() {
                return Ok(WASI_EFAULT);
            }
            if write_u32(&mem, &mut caller, bufused_ptr, take as u32).is_err() {
                return Ok(WASI_EFAULT);
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // path_remove_directory
    linker.func_wrap(
        M,
        "path_remove_directory",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         path_ptr: i32,
         path_len: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let rel = match read_guest_str(&mem, &caller, path_ptr, path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let dir_path = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Dir { dir }) => dir.path.clone(),
                _ => return Ok(WASI_EBADF),
            };
            match caller.data().adapter.rmdir_at(&dir_path, &rel) {
                Ok(()) => Ok(WASI_ESUCCESS),
                Err(e) => Ok(map_vfs_errno(&e)),
            }
        },
    )?;

    // path_rename
    linker.func_wrap(
        M,
        "path_rename",
        |mut caller: Caller<'_, PotemkinP1State>,
         old_fd: i32,
         old_path_ptr: i32,
         old_path_len: i32,
         new_fd: i32,
         new_path_ptr: i32,
         new_path_len: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let (Ok(old_fd_u), Ok(new_fd_u)) = (u32::try_from(old_fd), u32::try_from(new_fd))
            else {
                return Ok(WASI_EBADF);
            };
            let old_rel = match read_guest_str(&mem, &caller, old_path_ptr, old_path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let new_rel = match read_guest_str(&mem, &caller, new_path_ptr, new_path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let old_dir = match caller.data().fds.get(&old_fd_u) {
                Some(P1Fd::Dir { dir }) => dir.path.clone(),
                _ => return Ok(WASI_EBADF),
            };
            let new_dir = match caller.data().fds.get(&new_fd_u) {
                Some(P1Fd::Dir { dir }) => dir.path.clone(),
                _ => return Ok(WASI_EBADF),
            };
            match caller
                .data()
                .adapter
                .rename_at(&old_dir, &old_rel, &new_dir, &new_rel)
            {
                Ok(()) => Ok(WASI_ESUCCESS),
                Err(e) => Ok(map_vfs_errno(&e)),
            }
        },
    )?;

    // path_symlink
    linker.func_wrap(
        M,
        "path_symlink",
        |mut caller: Caller<'_, PotemkinP1State>,
         old_path_ptr: i32,
         old_path_len: i32,
         fd: i32,
         new_path_ptr: i32,
         new_path_len: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let target = match read_guest_str(&mem, &caller, old_path_ptr, old_path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let link_rel = match read_guest_str(&mem, &caller, new_path_ptr, new_path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let dir_path = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Dir { dir }) => dir.path.clone(),
                _ => return Ok(WASI_EBADF),
            };
            match caller
                .data()
                .adapter
                .symlink_at(&dir_path, &target, &link_rel)
            {
                Ok(()) => Ok(WASI_ESUCCESS),
                Err(e) => Ok(map_vfs_errno(&e)),
            }
        },
    )?;

    // path_unlink_file
    linker.func_wrap(
        M,
        "path_unlink_file",
        |mut caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         path_ptr: i32,
         path_len: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let Ok(fd_u) = u32::try_from(fd) else {
                return Ok(WASI_EBADF);
            };
            let rel = match read_guest_str(&mem, &caller, path_ptr, path_len) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            let dir_path = match caller.data().fds.get(&fd_u) {
                Some(P1Fd::Dir { dir }) => dir.path.clone(),
                _ => return Ok(WASI_EBADF),
            };
            match caller.data().adapter.unlink_at(&dir_path, &rel) {
                Ok(()) => Ok(WASI_ESUCCESS),
                Err(e) => Ok(map_vfs_errno(&e)),
            }
        },
    )?;

    // poll_oneoff
    linker.func_wrap_async(
        M,
        "poll_oneoff",
        |mut caller: Caller<'_, PotemkinP1State>,
         (in_ptr, out_ptr, nsubs, nevents_ptr): (i32, i32, i32, i32)| {
            Box::new(async move {
                let mem = get_memory(&mut caller)?;
                let (Ok(in_off), Ok(out_off), Ok(count)) = (
                    u32::try_from(in_ptr),
                    u32::try_from(out_ptr),
                    u32::try_from(nsubs),
                ) else {
                    return Ok(WASI_EINVAL);
                };
                if count == 0 || (count as usize) > MAX_POLL_SUBS {
                    return Ok(WASI_EINVAL);
                }
                let mem_len = mem.data_size(&caller) as u64;
                if (in_off as u64).saturating_add((count as u64) * 48) > mem_len
                    || (out_off as u64).saturating_add((count as u64) * 32) > mem_len
                {
                    return Ok(WASI_EFAULT);
                }
                let mut subs = vec![0u8; (count as usize) * 48];
                if mem.read(&caller, in_off as usize, &mut subs).is_err() {
                    return Ok(WASI_EFAULT);
                }

                let mut min_sleep_ns: Option<u64> = None;
                let mut ready_events: Vec<[u8; 32]> = Vec::new();
                for sub in subs.as_chunks::<48>().0 {
                    let userdata = &sub[0..8];
                    let ty = sub[8];
                    let mut ev = [0u8; 32];
                    ev[0..8].copy_from_slice(userdata);
                    ev[10] = ty;
                    match ty {
                        0 => {
                            let clock_id = u32::from_le_bytes([sub[16], sub[17], sub[18], sub[19]]);
                            let timeout = u64::from_le_bytes([
                                sub[24], sub[25], sub[26], sub[27], sub[28], sub[29], sub[30],
                                sub[31],
                            ]);
                            let flags = u16::from_le_bytes([sub[40], sub[41]]);
                            let rel_ns = if (flags & 0x1) != 0 {
                                let now = match clock_id {
                                    0 => u64::try_from(
                                        SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .unwrap_or_default()
                                            .as_nanos(),
                                    )
                                    .unwrap_or(u64::MAX),
                                    _ => u64::try_from(
                                        caller.data().start_instant.elapsed().as_nanos(),
                                    )
                                    .unwrap_or(u64::MAX),
                                };
                                timeout.saturating_sub(now)
                            } else {
                                timeout
                            };
                            min_sleep_ns = Some(min_sleep_ns.map_or(rel_ns, |m| m.min(rel_ns)));
                            ready_events.push(ev);
                        }
                        1 | 2 => {
                            let fd_u = u32::from_le_bytes([sub[16], sub[17], sub[18], sub[19]]);
                            if !caller.data().fds.contains_key(&fd_u) {
                                ev[8..10].copy_from_slice(&(WASI_EBADF as u16).to_le_bytes());
                            } else {
                                ev[16..24].copy_from_slice(&4096u64.to_le_bytes());
                            }
                            ready_events.push(ev);
                        }
                        _ => {
                            ev[8..10].copy_from_slice(&(WASI_EINVAL as u16).to_le_bytes());
                            ready_events.push(ev);
                        }
                    }
                }

                // If only clock subscriptions exist, sleep for shortest requested interval.
                let has_fd_sub = subs.as_chunks::<48>().0.iter().any(|s| s[8] != 0);
                if !has_fd_sub
                    && let Some(ns) = min_sleep_ns
                    && ns > 0
                {
                    tokio::time::sleep(std::time::Duration::from_nanos(ns)).await;
                }

                let mut flat = Vec::with_capacity(ready_events.len() * 32);
                for ev in &ready_events {
                    flat.extend_from_slice(ev);
                }
                if mem.write(&mut caller, out_off as usize, &flat).is_err() {
                    return Ok(WASI_EFAULT);
                }
                if write_u32(&mem, &mut caller, nevents_ptr, ready_events.len() as u32).is_err() {
                    return Ok(WASI_EFAULT);
                }
                Ok(WASI_ESUCCESS)
            })
        },
    )?;

    // proc_exit
    linker.func_wrap(
        M,
        "proc_exit",
        |_caller: Caller<'_, PotemkinP1State>, rval: i32| -> wasmtime::Result<()> {
            Err(wasmtime::Error::new(I32Exit(rval)))
        },
    )?;

    // proc_raise
    linker.func_wrap(
        M,
        "proc_raise",
        |_caller: Caller<'_, PotemkinP1State>, _sig: i32| -> i32 { WASI_ENOTSUP },
    )?;

    // sched_yield
    linker.func_wrap_async(
        M,
        "sched_yield",
        |_caller: Caller<'_, PotemkinP1State>, ()| {
            Box::new(async move {
                tokio::task::yield_now().await;
                Ok(WASI_ESUCCESS)
            })
        },
    )?;

    // random_get
    linker.func_wrap(
        M,
        "random_get",
        |mut caller: Caller<'_, PotemkinP1State>,
         buf_ptr: i32,
         buf_len: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            let (Ok(off), Ok(len)) = (u32::try_from(buf_ptr), u32::try_from(buf_len)) else {
                return Ok(WASI_EINVAL);
            };
            let mem_len = mem.data_size(&caller) as u64;
            if (off as u64).saturating_add(len as u64) > mem_len {
                return Ok(WASI_EFAULT);
            }
            let mut rem = len as usize;
            let mut cur_off = off as usize;
            let mut buf = vec![0u8; rem.min(MAX_WASI_IO_CHUNK)];
            while rem > 0 {
                let take = rem.min(buf.len());
                caller.data_mut().rng.fill_bytes(&mut buf[..take]);
                if mem.write(&mut caller, cur_off, &buf[..take]).is_err() {
                    return Ok(WASI_EFAULT);
                }
                cur_off = cur_off.saturating_add(take);
                rem -= take;
            }
            Ok(WASI_ESUCCESS)
        },
    )?;

    // sock_accept / sock_recv / sock_send / sock_shutdown
    // WASI Preview 1 has no connect/socket-create syscalls; any socket fd not opened via preopen
    // returns ENOTSOCK / EHOSTUNREACH cleanly without host socket bypass.
    linker.func_wrap(
        M,
        "sock_accept",
        |caller: Caller<'_, PotemkinP1State>, fd: i32, _flags: i32, _out_ptr: i32| -> i32 {
            let Ok(fd_u) = u32::try_from(fd) else {
                return WASI_EBADF;
            };
            if caller.data().fds.contains_key(&fd_u) {
                WASI_ENOTSOCK
            } else {
                WASI_EBADF
            }
        },
    )?;

    linker.func_wrap(
        M,
        "sock_recv",
        |caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         _ri_data: i32,
         _ri_len: i32,
         _ri_flags: i32,
         _ro_len: i32,
         _ro_flags: i32|
         -> i32 {
            let Ok(fd_u) = u32::try_from(fd) else {
                return WASI_EBADF;
            };
            if caller.data().fds.contains_key(&fd_u) {
                WASI_ENOTSOCK
            } else {
                WASI_EBADF
            }
        },
    )?;

    linker.func_wrap(
        M,
        "sock_send",
        |caller: Caller<'_, PotemkinP1State>,
         fd: i32,
         _si_data: i32,
         _si_len: i32,
         _si_flags: i32,
         _so_len: i32|
         -> i32 {
            let Ok(fd_u) = u32::try_from(fd) else {
                return WASI_EBADF;
            };
            if caller.data().fds.contains_key(&fd_u) {
                WASI_EHOSTUNREACH
            } else {
                WASI_EBADF
            }
        },
    )?;

    linker.func_wrap(
        M,
        "sock_shutdown",
        |caller: Caller<'_, PotemkinP1State>, fd: i32, _how: i32| -> i32 {
            let Ok(fd_u) = u32::try_from(fd) else {
                return WASI_EBADF;
            };
            if caller.data().fds.contains_key(&fd_u) {
                WASI_ENOTSOCK
            } else {
                WASI_EBADF
            }
        },
    )?;

    // Note: `read_u32` is retained for future socket/ioctl extensions; silence dead_code if unused.
    let _ = read_u32;

    Ok(())
}
