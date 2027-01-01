//! Python <-> Potemkin process and network bridges (Phase 4 `P4.3`–`P4.4`).

mod net_host;
mod proc_host;

use std::collections::{BTreeMap, HashMap};
use std::io::SeekFrom;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use potemkin_net::{HttpClient, NetworkPolicy};
use potemkin_vault::SandboxVault;
use potemkin_vfs::{
    DirEntry, MemoryMount, Metadata, OpenFlags, PosixErrno, ProcessContextInfo, StatVfs, VfsError,
    VfsFile, VfsMount, VfsPath, VirtualRoot,
};
use wasmtime::{Caller, Linker, Memory};

use self::net_host::BridgeSocket;
use crate::registry::CommandRegistry;
use crate::wasm::RuntimeTelemetryProvider;
use crate::{
    CancellationToken, ExecLimits, ProcessContext, RuntimeEvent, RuntimeEventSink,
    VaultSecretResolver,
};

pub(crate) const WASI_EACCES: i32 = 2;
pub(crate) const WASI_EADDRINUSE: i32 = 4;
pub(crate) const WASI_EADDRNOTAVAIL: i32 = 5;
pub(crate) const WASI_EAGAIN: i32 = 6;
pub(crate) const WASI_EBADF: i32 = 8;
pub(crate) const WASI_ECANCELED: i32 = 11;
pub(crate) const WASI_ECONNABORTED: i32 = 13;
pub(crate) const WASI_ECONNREFUSED: i32 = 14;
pub(crate) const WASI_ECONNRESET: i32 = 15;
pub(crate) const WASI_EEXIST: i32 = 20;
pub(crate) const WASI_EFAULT: i32 = 21;
pub(crate) const WASI_EHOSTUNREACH: i32 = 23;
pub(crate) const WASI_EINVAL: i32 = 28;
pub(crate) const WASI_EIO: i32 = 29;
pub(crate) const WASI_EISDIR: i32 = 31;
pub(crate) const WASI_ELOOP: i32 = 32;
pub(crate) const WASI_ENAMETOOLONG: i32 = 37;
pub(crate) const WASI_ENOBUFS: i32 = 42;
pub(crate) const WASI_ENOENT: i32 = 44;
pub(crate) const WASI_ENOEXEC: i32 = 45;
pub(crate) const WASI_ENOMEM: i32 = 48;
pub(crate) const WASI_ENOSPC: i32 = 51;
pub(crate) const WASI_ENOTDIR: i32 = 54;
pub(crate) const WASI_ENOTEMPTY: i32 = 55;
pub(crate) const WASI_EPERM: i32 = 63;
pub(crate) const WASI_EROFS: i32 = 69;
pub(crate) const WASI_ETIMEDOUT: i32 = 73;
pub(crate) const WASI_EXDEV: i32 = 75;

const SITECUSTOMIZE_PY: &str = include_str!("sitecustomize.py");

tokio::task_local! {
    pub(crate) static IN_WASM_WORKER: bool;
}

tokio::task_local! {
    pub(crate) static ACTIVE_PROCESS_BUDGET: Arc<ProcessBudget>;
}

tokio::task_local! {
    pub(crate) static CURRENT_SPAWN_DEPTH: usize;
}

tokio::task_local! {
    static ACTIVE_COMMAND_REGISTRY: Arc<CommandRegistry>;
}

/// Run `fut` with `registry` bound as the fallback [`CommandRegistry`] for `potemkin_proc`
/// subprocess resolution inside Wasm guests whose [`crate::WasmRunner`] has no explicit registry.
pub async fn with_active_registry<F: std::future::Future>(
    registry: Arc<CommandRegistry>,
    fut: F,
) -> F::Output {
    ACTIVE_COMMAND_REGISTRY.scope(registry, fut).await
}

pub(crate) fn current_active_registry() -> Option<Arc<CommandRegistry>> {
    ACTIVE_COMMAND_REGISTRY.try_with(Arc::clone).ok()
}

/// Shared process/depth budget enforced across nested Wasm `host_spawn` calls.
pub(crate) struct ProcessBudget {
    active: AtomicUsize,
    max_processes: Option<usize>,
    max_depth: Option<usize>,
}

impl ProcessBudget {
    pub(crate) fn new(max_processes: Option<usize>, max_depth: Option<usize>) -> Self {
        Self {
            active: AtomicUsize::new(1),
            max_processes: max_processes.map(|m| m.max(1)),
            max_depth,
        }
    }

    pub(crate) fn try_acquire_child(
        self: &Arc<Self>,
        child_depth: usize,
    ) -> Result<ProcessSlotGuard, ()> {
        if let Some(max_d) = self.max_depth
            && child_depth > max_d
        {
            return Err(());
        }
        match self.max_processes {
            Some(max) => self
                .active
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                    if cur < max { Some(cur + 1) } else { None }
                })
                .map(|_| ProcessSlotGuard {
                    budget: Arc::clone(self),
                })
                .map_err(|_| ()),
            None => {
                self.active.fetch_add(1, Ordering::SeqCst);
                Ok(ProcessSlotGuard {
                    budget: Arc::clone(self),
                })
            }
        }
    }
}

pub(crate) struct ProcessSlotGuard {
    budget: Arc<ProcessBudget>,
}

impl Drop for ProcessSlotGuard {
    fn drop(&mut self) {
        self.budget.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Event sink wrapper propagated across `ShellEngine` `tokio::spawn` boundaries so nested Wasm
/// invocations inside `host_spawn` bypass `worker_permits` without deadlocking (`worker_threads = 1`).
pub(crate) struct NestedEventSink {
    inner: Option<Arc<dyn RuntimeEventSink>>,
    budget: Arc<ProcessBudget>,
    depth: usize,
}

impl NestedEventSink {
    pub(crate) fn new(
        inner: Option<Arc<dyn RuntimeEventSink>>,
        budget: Arc<ProcessBudget>,
        depth: usize,
    ) -> Self {
        Self {
            inner,
            budget,
            depth,
        }
    }
}

impl RuntimeEventSink for NestedEventSink {
    fn emit(&self, event: RuntimeEvent) {
        if let Some(sink) = &self.inner {
            sink.emit(event);
        }
    }
}

type NestedSinkMap = Mutex<HashMap<usize, (Arc<ProcessBudget>, usize)>>;

static ACTIVE_NESTED_SINKS: OnceLock<NestedSinkMap> = OnceLock::new();

fn nested_sinks_map() -> &'static NestedSinkMap {
    ACTIVE_NESTED_SINKS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) struct NestedSinkGuard {
    addr: usize,
}

impl Drop for NestedSinkGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = nested_sinks_map().lock() {
            guard.remove(&self.addr);
        }
    }
}

pub(crate) fn register_nested_event_sink(
    sink: &Arc<NestedEventSink>,
    trait_arc: &Arc<dyn RuntimeEventSink>,
) -> NestedSinkGuard {
    let addr = Arc::as_ptr(trait_arc).cast::<()>().addr();
    if let Ok(mut guard) = nested_sinks_map().lock() {
        guard.insert(addr, (Arc::clone(&sink.budget), sink.depth));
    }
    NestedSinkGuard { addr }
}

pub(crate) fn lookup_nested_sink(
    sink: &Arc<dyn RuntimeEventSink>,
) -> Option<(Arc<ProcessBudget>, usize)> {
    let addr = Arc::as_ptr(sink).cast::<()>().addr();
    nested_sinks_map()
        .lock()
        .ok()
        .and_then(|g| g.get(&addr).map(|(b, d)| (Arc::clone(b), *d)))
}

/// Default sandbox environment variables for CPython `3.14` (`P4.2`–`P4.4`).
pub fn python_default_env(user: &str) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("PYTHONHOME".to_owned(), "/usr".to_owned());
    env.insert(
        "PYTHONPATH".to_owned(),
        format!("/usr/local/lib/python3.14:/usr/lib/python3.14:/home/{user}/.local/lib/python3.14/site-packages"),
    );
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    env.insert("PYTHONUTF8".to_owned(), "1".to_owned());
    env
}

/// Mount Potemkin's read-only `sitecustomize.py` at `/usr/local/lib/python3.14/sitecustomize.py`.
///
/// Mounted at `/usr/local/lib/python3.14` so it sits ahead of `/usr/lib/python3.14` on
/// `PYTHONPATH` without colliding with `PackOverlay` at `/usr/lib/python3.14`.
pub fn mount_sitecustomize(vfs: &VirtualRoot) -> Result<(), VfsError> {
    let mem = MemoryMount::new();
    let file_rel = VfsPath::new("/sitecustomize.py")?;
    {
        let mut f = mem.open(
            &file_rel,
            OpenFlags {
                write: true,
                create: true,
                truncate: true,
                mode: 0o444,
                ..Default::default()
            },
        )?;
        f.write(SITECUSTOMIZE_PY.as_bytes())?;
        f.flush()?;
    }
    mem.set_mode(&file_rel, 0o444)?;
    mem.set_mode(&VfsPath::root(), 0o555)?;

    let root_ctx = ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    };
    for dir in [
        "/usr",
        "/usr/local",
        "/usr/local/lib",
        "/usr/local/lib/python3.14",
    ] {
        let p = VfsPath::new(dir)?;
        if matches!(
            vfs.stat_with_ctx(&root_ctx, &p, false),
            Err(VfsError::NotFound(_))
        ) {
            match vfs.mkdir_with_ctx(&root_ctx, &p, 0o755) {
                Ok(()) | Err(VfsError::AlreadyExists(_) | VfsError::ReadOnly(_)) => {}
                Err(e) => return Err(e),
            }
        }
    }

    let mount_point = VfsPath::new("/usr/local/lib/python3.14")?;
    vfs.mount(mount_point, Arc::new(ReadOnlyPythonMount::new(mem)))
}

struct ReadOnlyPythonMount {
    inner: MemoryMount,
}

impl ReadOnlyPythonMount {
    fn new(inner: MemoryMount) -> Self {
        Self { inner }
    }
}

struct ReadOnlyPythonFile {
    inner: Box<dyn VfsFile>,
}

impl VfsFile for ReadOnlyPythonFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.inner.read(buf)
    }

    fn write(&mut self, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn seek(&mut self, offset: SeekFrom) -> Result<u64, VfsError> {
        self.inner.seek(offset)
    }

    fn set_len(&self, _size: u64) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn metadata(&self) -> Result<Metadata, VfsError> {
        let mut meta = self.inner.metadata()?;
        meta.readonly = true;
        Ok(meta)
    }

    fn flush(&self) -> Result<(), VfsError> {
        Ok(())
    }
}

impl VfsMount for ReadOnlyPythonMount {
    fn open(&self, rel: &VfsPath, flags: OpenFlags) -> Result<Box<dyn VfsFile>, VfsError> {
        if flags.write || flags.create || flags.create_new || flags.truncate || flags.append {
            return Err(VfsError::ReadOnly(
                "sitecustomize mount is read-only".to_owned(),
            ));
        }
        let inner = self.inner.open(rel, flags)?;
        Ok(Box::new(ReadOnlyPythonFile { inner }))
    }

    fn stat(&self, rel: &VfsPath, follow_symlinks: bool) -> Result<Metadata, VfsError> {
        let mut meta = self.inner.stat(rel, follow_symlinks)?;
        meta.readonly = true;
        Ok(meta)
    }

    fn read_dir(&self, rel: &VfsPath) -> Result<Vec<DirEntry>, VfsError> {
        self.inner.read_dir(rel)
    }

    fn mkdir(&self, _rel: &VfsPath, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn unlink(&self, rel: &VfsPath) -> Result<(), VfsError> {
        self.inner.stat(rel, false)?;
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn rmdir(&self, rel: &VfsPath) -> Result<(), VfsError> {
        self.inner.stat(rel, false)?;
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn rename(&self, _from: &VfsPath, _to: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn link(&self, _existing: &VfsPath, _new_link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn symlink(&self, _target: &str, _link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn readlink(&self, rel: &VfsPath) -> Result<String, VfsError> {
        self.inner.readlink(rel)
    }

    fn set_mode(&self, _rel: &VfsPath, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn set_owner(&self, _rel: &VfsPath, _uid: u32, _gid: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn set_times(
        &self,
        _rel: &VfsPath,
        _atime_ns: Option<i64>,
        _mtime_ns: Option<i64>,
    ) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly(
            "sitecustomize mount is read-only".to_owned(),
        ))
    }

    fn statvfs(&self) -> Result<StatVfs, VfsError> {
        let mut st = self.inner.statvfs()?;
        st.fs_type = "potemkin-python-site".to_owned();
        Ok(st)
    }

    fn is_readonly(&self) -> bool {
        true
    }
}

pub(crate) struct SpawnContext {
    pub(crate) pid: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) umask: u32,
    pub(crate) cwd: VfsPath,
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) vfs: Arc<VirtualRoot>,
    pub(crate) net: Arc<dyn NetworkPolicy>,
    pub(crate) vault: Arc<SandboxVault>,
    pub(crate) events: Option<Arc<dyn RuntimeEventSink>>,
    pub(crate) limits: ExecLimits,
    pub(crate) cancel: CancellationToken,
    pub(crate) registry: Option<Arc<CommandRegistry>>,
    pub(crate) telemetry: Option<Arc<RuntimeTelemetryProvider>>,
    pub(crate) process_budget: Arc<ProcessBudget>,
    pub(crate) spawn_depth: usize,
    pub(crate) proc_result_count: usize,
    pub(crate) started_at: Instant,
}

/// Per-Wasm-store state backing `"potemkin_proc"` and `"potemkin_net"` host imports.
pub(crate) struct PythonBridgeState {
    pub(crate) pid: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) umask: u32,
    pub(crate) cwd: VfsPath,
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) vfs: Arc<VirtualRoot>,
    pub(crate) net: Arc<dyn NetworkPolicy>,
    pub(crate) vault: Arc<SandboxVault>,
    pub(crate) events: Option<Arc<dyn RuntimeEventSink>>,
    pub(crate) limits: ExecLimits,
    pub(crate) cancel: CancellationToken,
    pub(crate) registry: Option<Arc<CommandRegistry>>,
    pub(crate) telemetry: Option<Arc<RuntimeTelemetryProvider>>,
    pub(crate) http_client: Arc<HttpClient>,
    pub(crate) process_budget: Arc<ProcessBudget>,
    pub(crate) spawn_depth: usize,
    pub(crate) started_at: Instant,
    proc_results: BTreeMap<i32, Vec<u8>>,
    next_proc_handle: i32,
    net_results: BTreeMap<i32, Vec<u8>>,
    next_net_handle: i32,
    sockets: BTreeMap<i32, Arc<BridgeSocket>>,
    next_sock_id: i32,
}

impl PythonBridgeState {
    pub(crate) fn from_context(
        ctx: &ProcessContext,
        registry: Option<Arc<CommandRegistry>>,
        telemetry: Option<Arc<RuntimeTelemetryProvider>>,
        process_budget: Arc<ProcessBudget>,
        spawn_depth: usize,
    ) -> Self {
        let resolver = Arc::new(VaultSecretResolver::new(Arc::clone(&ctx.vault)));
        let http_client =
            Arc::new(HttpClient::new(Arc::clone(&ctx.net)).with_secret_resolver(resolver));
        Self {
            pid: ctx.pid,
            uid: ctx.uid,
            gid: ctx.gid,
            umask: ctx.umask,
            cwd: ctx.cwd.clone(),
            env: ctx.env.clone(),
            vfs: Arc::clone(&ctx.vfs),
            net: Arc::clone(&ctx.net),
            vault: Arc::clone(&ctx.vault),
            events: ctx.events.clone(),
            limits: ctx.limits.clone(),
            cancel: ctx.cancel.clone(),
            registry,
            telemetry,
            http_client,
            process_budget,
            spawn_depth,
            started_at: Instant::now(),
            proc_results: BTreeMap::new(),
            next_proc_handle: 0,
            net_results: BTreeMap::new(),
            next_net_handle: 0,
            sockets: BTreeMap::new(),
            next_sock_id: 0,
        }
    }

    pub(crate) fn clone_handle_context(&self) -> SpawnContext {
        SpawnContext {
            pid: self.pid,
            uid: self.uid,
            gid: self.gid,
            umask: self.umask,
            cwd: self.cwd.clone(),
            env: self.env.clone(),
            vfs: Arc::clone(&self.vfs),
            net: Arc::clone(&self.net),
            vault: Arc::clone(&self.vault),
            events: self.events.clone(),
            limits: self.limits.clone(),
            cancel: self.cancel.clone(),
            registry: self.registry.clone(),
            telemetry: self.telemetry.clone(),
            process_budget: Arc::clone(&self.process_budget),
            spawn_depth: self.spawn_depth,
            proc_result_count: self.proc_results.len(),
            started_at: self.started_at,
        }
    }

    pub(crate) fn insert_proc_result(&mut self, data: Vec<u8>) -> Result<i32, i32> {
        let mut handle = self.next_proc_handle;
        let mut attempts = 0usize;
        while self.proc_results.contains_key(&handle) || handle < 0 {
            handle = handle.checked_add(1).unwrap_or(0);
            attempts += 1;
            if attempts > 4096 {
                return Err(WASI_ENOBUFS);
            }
        }
        self.next_proc_handle = handle.checked_add(1).unwrap_or(0);
        self.proc_results.insert(handle, data);
        Ok(handle)
    }

    pub(crate) fn peek_proc_result(&self, handle: i32) -> Option<Vec<u8>> {
        self.proc_results.get(&handle).cloned()
    }

    pub(crate) fn take_proc_result(&mut self, handle: i32) -> Option<Vec<u8>> {
        self.proc_results.remove(&handle)
    }

    pub(crate) fn net_result_count(&self) -> usize {
        self.net_results.len()
    }

    pub(crate) fn insert_net_result(&mut self, data: Vec<u8>) -> Result<i32, i32> {
        let mut handle = self.next_net_handle;
        let mut attempts = 0usize;
        while self.net_results.contains_key(&handle) || handle < 0 {
            handle = handle.checked_add(1).unwrap_or(0);
            attempts += 1;
            if attempts > 4096 {
                return Err(WASI_ENOBUFS);
            }
        }
        self.next_net_handle = handle.checked_add(1).unwrap_or(0);
        self.net_results.insert(handle, data);
        Ok(handle)
    }

    pub(crate) fn peek_net_result(&self, handle: i32) -> Option<Vec<u8>> {
        self.net_results.get(&handle).cloned()
    }

    pub(crate) fn take_net_result(&mut self, handle: i32) -> Option<Vec<u8>> {
        self.net_results.remove(&handle)
    }

    pub(crate) fn socket_count(&self) -> usize {
        self.sockets.len()
    }

    pub(crate) fn insert_socket(&mut self, sock: BridgeSocket) -> Result<i32, i32> {
        let mut id = self.next_sock_id;
        let mut attempts = 0usize;
        while self.sockets.contains_key(&id) || id < 0 {
            id = id.checked_add(1).unwrap_or(0);
            attempts += 1;
            if attempts > 4096 {
                return Err(WASI_ENOBUFS);
            }
        }
        self.next_sock_id = id.checked_add(1).unwrap_or(0);
        self.sockets.insert(id, Arc::new(sock));
        Ok(id)
    }

    pub(crate) fn get_socket(&self, sock_id: i32) -> Option<Arc<BridgeSocket>> {
        self.sockets.get(&sock_id).cloned()
    }

    pub(crate) fn remove_socket(&mut self, sock_id: i32) -> bool {
        self.sockets.remove(&sock_id).is_some()
    }
}

/// Trait implemented by Wasm store states hosting `potemkin_proc` and `potemkin_net` bridges.
pub(crate) trait PythonBridgeHost: Send + 'static {
    fn python_bridge(&self) -> &PythonBridgeState;
    fn python_bridge_mut(&mut self) -> &mut PythonBridgeState;
}

/// Register `"potemkin_proc"` and `"potemkin_net"` host imports on a WASI p1 [`Linker`].
pub(crate) fn add_python_bridge_to_linker<T: PythonBridgeHost>(
    linker: &mut Linker<T>,
) -> Result<(), wasmtime::Error> {
    proc_host::add_proc_to_linker(linker)?;
    net_host::add_net_to_linker(linker)?;
    Ok(())
}

pub(crate) fn get_memory<T: PythonBridgeHost>(
    caller: &mut Caller<'_, T>,
) -> Result<Memory, wasmtime::Error> {
    caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| wasmtime::Error::msg("guest module does not export linear memory"))
}

pub(crate) fn read_guest_bytes<T: PythonBridgeHost>(
    mem: &Memory,
    caller: &Caller<'_, T>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Result<Vec<u8>, i32> {
    let off = u32::try_from(ptr).map_err(|_| WASI_EFAULT)? as usize;
    let size = u32::try_from(len).map_err(|_| WASI_EINVAL)? as usize;
    if size > max_len {
        return Err(WASI_ENAMETOOLONG);
    }
    let mut buf = vec![0u8; size];
    mem.read(caller, off, &mut buf).map_err(|_| WASI_EFAULT)?;
    Ok(buf)
}

pub(crate) fn write_u32<T: PythonBridgeHost>(
    mem: &Memory,
    caller: &mut Caller<'_, T>,
    addr: i32,
    val: u32,
) -> Result<(), i32> {
    let off = u32::try_from(addr).map_err(|_| WASI_EFAULT)? as usize;
    mem.write(caller, off, &val.to_le_bytes())
        .map_err(|_| WASI_EFAULT)
}

pub(crate) fn write_i32<T: PythonBridgeHost>(
    mem: &Memory,
    caller: &mut Caller<'_, T>,
    addr: i32,
    val: i32,
) -> Result<(), i32> {
    let off = u32::try_from(addr).map_err(|_| WASI_EFAULT)? as usize;
    mem.write(caller, off, &val.to_le_bytes())
        .map_err(|_| WASI_EFAULT)
}

pub(crate) fn map_vfs_errno(err: &VfsError) -> i32 {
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
