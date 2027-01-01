use std::io::SeekFrom;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::memory::{ReadOnlyBytesFile, now_ns};
use crate::{
    DefaultTelemetryProvider, DirEntry, FileType, Metadata, OpenFlags, ProcessContextInfo, StatVfs,
    SystemTelemetryProvider, VfsError, VfsFile, VfsMount, VfsPath, VirtualFdInfo,
    VirtualProcessInfo,
};

#[derive(Clone, Debug)]
pub(crate) struct MountInfo {
    pub(crate) path: VfsPath,
    pub(crate) statvfs: StatVfs,
    pub(crate) readonly: bool,
}

pub(crate) type MountListProvider = Arc<dyn Fn() -> Vec<MountInfo> + Send + Sync>;

fn synthetic_meta(file_type: FileType, mode: u32, len: u64, ino: u64, readonly: bool) -> Metadata {
    let now = now_ns();
    Metadata {
        file_type,
        len,
        mode,
        uid: 0,
        gid: 0,
        readonly,
        atime_ns: now,
        mtime_ns: now,
        ctime_ns: now,
        ino,
        nlink: if file_type == FileType::Dir { 2 } else { 1 },
    }
}

fn path_ino(prefix: u64, path: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ prefix;
    for &b in path.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h.max(10)
}

fn virtual_block_devices(provider: &RwLock<Option<MountListProvider>>) -> Vec<(String, MountInfo)> {
    let mounts = provider
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|f| f()))
        .unwrap_or_default();

    let mut result = Vec::new();
    let mut idx = 0usize;
    let mut saw_root = false;

    for m in mounts {
        let p = m.path.as_str();
        if p == "/proc" || p == "/sys" || p == "/dev" {
            continue;
        }
        if p == "/" {
            saw_root = true;
            result.push(("vda".to_owned(), m));
            continue;
        }
        idx += 1;
        let suffix = char::from(b'a' + u8::try_from(idx.min(25)).unwrap_or(25));
        result.push((format!("vd{suffix}"), m));
    }

    if !saw_root {
        result.insert(
            0,
            (
                "vda".to_owned(),
                MountInfo {
                    path: VfsPath::root(),
                    statvfs: StatVfs {
                        bsize: 4096,
                        blocks: 65536,
                        bfree: 65000,
                        bavail: 65000,
                        files: 65536,
                        ffree: 65000,
                        fs_type: "potemkin-rootfs".to_owned(),
                    },
                    readonly: false,
                },
            ),
        );
    }
    result
}

/// Synthetic `/dev` mount (Phase 1 `P1.5`).
pub struct DevFsMount {
    telemetry: Arc<dyn SystemTelemetryProvider>,
    mount_provider: RwLock<Option<MountListProvider>>,
    rng_counter: Arc<AtomicU64>,
}

impl DevFsMount {
    pub fn new(telemetry: Arc<dyn SystemTelemetryProvider>) -> Self {
        Self {
            telemetry,
            mount_provider: RwLock::new(None),
            rng_counter: Arc::new(AtomicU64::new(1)),
        }
    }

    pub(crate) fn set_mount_provider(&self, provider: MountListProvider) {
        if let Ok(mut guard) = self.mount_provider.write() {
            *guard = Some(provider);
        }
    }

    fn resolve_dev_kind(&self, rel: &VfsPath) -> Result<DevNodeKind, VfsError> {
        let p = rel.as_str();
        match p {
            "/" => Ok(DevNodeKind::RootDir),
            "/fd" => Ok(DevNodeKind::FdDir),
            "/null" => Ok(DevNodeKind::Null),
            "/zero" => Ok(DevNodeKind::Zero),
            "/urandom" | "/random" => Ok(DevNodeKind::Urandom),
            "/tty" => Ok(DevNodeKind::Tty),
            "/dsp" => Ok(DevNodeKind::Null),
            "/stdin" => Ok(DevNodeKind::Symlink("/proc/self/fd/0".to_owned())),
            "/stdout" => Ok(DevNodeKind::Symlink("/proc/self/fd/1".to_owned())),
            "/stderr" => Ok(DevNodeKind::Symlink("/proc/self/fd/2".to_owned())),
            "/fd/0" => Ok(DevNodeKind::Symlink("/proc/self/fd/0".to_owned())),
            "/fd/1" => Ok(DevNodeKind::Symlink("/proc/self/fd/1".to_owned())),
            "/fd/2" => Ok(DevNodeKind::Symlink("/proc/self/fd/2".to_owned())),
            _ => {
                let name = p.trim_start_matches('/');
                let devs = virtual_block_devices(&self.mount_provider);
                if devs.iter().any(|(d, _)| d == name) {
                    Ok(DevNodeKind::BlockStub)
                } else {
                    Err(VfsError::NotFound(rel.to_string()))
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
enum DevNodeKind {
    RootDir,
    FdDir,
    Null,
    Zero,
    Urandom,
    Tty,
    Symlink(String),
    BlockStub,
}

impl Default for DevFsMount {
    fn default() -> Self {
        Self::new(Arc::new(DefaultTelemetryProvider))
    }
}

impl std::fmt::Debug for DevFsMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevFsMount").finish_non_exhaustive()
    }
}

impl VfsMount for DevFsMount {
    fn open(&self, rel: &VfsPath, flags: OpenFlags) -> Result<Box<dyn VfsFile>, VfsError> {
        let _ = self.telemetry.cpu_count();
        let kind = match self.resolve_dev_kind(rel) {
            Ok(k) => {
                if flags.create_new {
                    return Err(VfsError::AlreadyExists(rel.to_string()));
                }
                k
            }
            Err(VfsError::NotFound(_)) if flags.create || flags.create_new => {
                return Err(VfsError::ReadOnly("DevFsMount is read-only".to_owned()));
            }
            Err(e) => return Err(e),
        };

        let ino = path_ino(0xde00, rel.as_str());
        match kind {
            DevNodeKind::RootDir | DevNodeKind::FdDir => {
                if flags.write || flags.truncate || flags.append || flags.create {
                    return Err(VfsError::IsADirectory(rel.to_string()));
                }
                let meta = synthetic_meta(FileType::Dir, 0o555, 0, ino, true);
                Ok(Box::new(DevDirHandle { meta }))
            }
            DevNodeKind::Null | DevNodeKind::Zero | DevNodeKind::Urandom | DevNodeKind::Tty => {
                let dev_type = match kind {
                    DevNodeKind::Null => CharDevBehavior::Null,
                    DevNodeKind::Zero => CharDevBehavior::Zero,
                    DevNodeKind::Urandom => CharDevBehavior::Urandom,
                    DevNodeKind::Tty => CharDevBehavior::Tty,
                    _ => CharDevBehavior::Null,
                };
                let meta = synthetic_meta(FileType::CharDevice, 0o666, 0, ino, false);
                Ok(Box::new(DevCharFile {
                    behavior: dev_type,
                    meta,
                    can_read: flags.read,
                    can_write: flags.write || flags.append,
                    rng_counter: Arc::clone(&self.rng_counter),
                }))
            }
            DevNodeKind::BlockStub => {
                if flags.write || flags.truncate || flags.append {
                    return Err(VfsError::ReadOnly(
                        "virtual block device is read-only".to_owned(),
                    ));
                }
                let meta = synthetic_meta(FileType::BlockDevice, 0o660, 0, ino, true);
                Ok(Box::new(ReadOnlyBytesFile::new(Vec::new(), meta)))
            }
            DevNodeKind::Symlink(_) => Err(VfsError::InvalidInput(format!(
                "cannot open symlink directly inside DevFsMount: {rel}"
            ))),
        }
    }

    fn stat(&self, rel: &VfsPath, _follow_symlinks: bool) -> Result<Metadata, VfsError> {
        let kind = self.resolve_dev_kind(rel)?;
        let ino = path_ino(0xde00, rel.as_str());
        Ok(match kind {
            DevNodeKind::RootDir | DevNodeKind::FdDir => {
                synthetic_meta(FileType::Dir, 0o555, 0, ino, true)
            }
            DevNodeKind::Null | DevNodeKind::Zero | DevNodeKind::Urandom | DevNodeKind::Tty => {
                synthetic_meta(FileType::CharDevice, 0o666, 0, ino, false)
            }
            DevNodeKind::BlockStub => synthetic_meta(FileType::BlockDevice, 0o660, 0, ino, true),
            DevNodeKind::Symlink(target) => {
                synthetic_meta(FileType::Symlink, 0o777, target.len() as u64, ino, true)
            }
        })
    }

    fn read_dir(&self, rel: &VfsPath) -> Result<Vec<DirEntry>, VfsError> {
        match rel.as_str() {
            "/" => {
                let mut entries = vec![
                    DirEntry {
                        name: "fd".to_owned(),
                        file_type: FileType::Dir,
                        ino: path_ino(0xde00, "/fd"),
                    },
                    DirEntry {
                        name: "dsp".to_owned(),
                        file_type: FileType::CharDevice,
                        ino: path_ino(0xde00, "/dsp"),
                    },
                    DirEntry {
                        name: "null".to_owned(),
                        file_type: FileType::CharDevice,
                        ino: path_ino(0xde00, "/null"),
                    },
                    DirEntry {
                        name: "random".to_owned(),
                        file_type: FileType::CharDevice,
                        ino: path_ino(0xde00, "/random"),
                    },
                    DirEntry {
                        name: "stderr".to_owned(),
                        file_type: FileType::Symlink,
                        ino: path_ino(0xde00, "/stderr"),
                    },
                    DirEntry {
                        name: "stdin".to_owned(),
                        file_type: FileType::Symlink,
                        ino: path_ino(0xde00, "/stdin"),
                    },
                    DirEntry {
                        name: "stdout".to_owned(),
                        file_type: FileType::Symlink,
                        ino: path_ino(0xde00, "/stdout"),
                    },
                    DirEntry {
                        name: "tty".to_owned(),
                        file_type: FileType::CharDevice,
                        ino: path_ino(0xde00, "/tty"),
                    },
                    DirEntry {
                        name: "urandom".to_owned(),
                        file_type: FileType::CharDevice,
                        ino: path_ino(0xde00, "/urandom"),
                    },
                    DirEntry {
                        name: "zero".to_owned(),
                        file_type: FileType::CharDevice,
                        ino: path_ino(0xde00, "/zero"),
                    },
                ];
                for (name, _) in virtual_block_devices(&self.mount_provider) {
                    let path_key = format!("/{name}");
                    entries.push(DirEntry {
                        name,
                        file_type: FileType::BlockDevice,
                        ino: path_ino(0xde00, &path_key),
                    });
                }
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(entries)
            }
            "/fd" => Ok(vec![
                DirEntry {
                    name: "0".to_owned(),
                    file_type: FileType::Symlink,
                    ino: path_ino(0xde00, "/fd/0"),
                },
                DirEntry {
                    name: "1".to_owned(),
                    file_type: FileType::Symlink,
                    ino: path_ino(0xde00, "/fd/1"),
                },
                DirEntry {
                    name: "2".to_owned(),
                    file_type: FileType::Symlink,
                    ino: path_ino(0xde00, "/fd/2"),
                },
            ]),
            _ => match self.resolve_dev_kind(rel) {
                Ok(_) => Err(VfsError::NotADirectory(rel.to_string())),
                Err(e) => Err(e),
            },
        }
    }

    fn mkdir(&self, _rel: &VfsPath, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("DevFsMount is read-only".to_owned()))
    }

    fn unlink(&self, _rel: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("DevFsMount is read-only".to_owned()))
    }

    fn rmdir(&self, _rel: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("DevFsMount is read-only".to_owned()))
    }

    fn rename(&self, _from: &VfsPath, _to: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("DevFsMount is read-only".to_owned()))
    }

    fn link(&self, _existing: &VfsPath, _new_link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("DevFsMount is read-only".to_owned()))
    }

    fn symlink(&self, _target: &str, _link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("DevFsMount is read-only".to_owned()))
    }

    fn readlink(&self, rel: &VfsPath) -> Result<String, VfsError> {
        match self.resolve_dev_kind(rel)? {
            DevNodeKind::Symlink(target) => Ok(target),
            _ => Err(VfsError::InvalidInput(format!("not a symlink: {rel}"))),
        }
    }

    fn set_mode(&self, _rel: &VfsPath, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("DevFsMount is read-only".to_owned()))
    }

    fn set_owner(&self, _rel: &VfsPath, _uid: u32, _gid: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("DevFsMount is read-only".to_owned()))
    }

    fn set_times(
        &self,
        _rel: &VfsPath,
        _atime_ns: Option<i64>,
        _mtime_ns: Option<i64>,
    ) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("DevFsMount is read-only".to_owned()))
    }

    fn statvfs(&self) -> Result<StatVfs, VfsError> {
        Ok(StatVfs {
            bsize: 4096,
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 64,
            ffree: 0,
            fs_type: String::from("devtmpfs"),
        })
    }

    fn is_readonly(&self) -> bool {
        true
    }
}

#[derive(Clone, Copy)]
enum CharDevBehavior {
    Null,
    Zero,
    Urandom,
    Tty,
}

struct DevCharFile {
    behavior: CharDevBehavior,
    meta: Metadata,
    can_read: bool,
    can_write: bool,
    rng_counter: Arc<AtomicU64>,
}

impl VfsFile for DevCharFile {
    fn read_at(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        if !self.can_read {
            return Err(VfsError::BadFd("device not opened for reading".to_owned()));
        }
        match self.behavior {
            CharDevBehavior::Null | CharDevBehavior::Tty => Ok(0),
            CharDevBehavior::Zero => {
                buf.fill(0);
                Ok(buf.len())
            }
            CharDevBehavior::Urandom => {
                let mut state =
                    (now_ns() as u64) ^ self.rng_counter.fetch_add(1, Ordering::Relaxed);
                if state == 0 {
                    state = 0x9e37_79b9_7f4a_7c15;
                }
                for chunk in buf.chunks_mut(8) {
                    state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    let mut z = state;
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    z ^= z >> 31;
                    let bytes = z.to_le_bytes();
                    let n = chunk.len();
                    chunk.copy_from_slice(&bytes[..n]);
                }
                Ok(buf.len())
            }
        }
    }

    fn write_at(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        if !self.can_write {
            return Err(VfsError::BadFd("device not opened for writing".to_owned()));
        }
        Ok(buf.len())
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.read_at(0, buf)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, VfsError> {
        self.write_at(0, buf)
    }

    fn seek(&mut self, _offset: SeekFrom) -> Result<u64, VfsError> {
        Ok(0)
    }

    fn set_len(&self, _size: u64) -> Result<(), VfsError> {
        Ok(())
    }

    fn metadata(&self) -> Result<Metadata, VfsError> {
        Ok(self.meta.clone())
    }

    fn flush(&self) -> Result<(), VfsError> {
        Ok(())
    }
}

struct DevDirHandle {
    meta: Metadata,
}

impl VfsFile for DevDirHandle {
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Err(VfsError::IsADirectory("cannot read directory".to_owned()))
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::BadFd(
            "directory not opened for writing".to_owned(),
        ))
    }

    fn read(&mut self, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Err(VfsError::IsADirectory("cannot read directory".to_owned()))
    }

    fn write(&mut self, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::BadFd(
            "directory not opened for writing".to_owned(),
        ))
    }

    fn seek(&mut self, _offset: SeekFrom) -> Result<u64, VfsError> {
        Err(VfsError::IsADirectory("cannot seek directory".to_owned()))
    }

    fn set_len(&self, _size: u64) -> Result<(), VfsError> {
        Err(VfsError::IsADirectory(
            "cannot truncate directory".to_owned(),
        ))
    }

    fn metadata(&self) -> Result<Metadata, VfsError> {
        Ok(self.meta.clone())
    }

    fn flush(&self) -> Result<(), VfsError> {
        Ok(())
    }
}

/// Synthetic `/proc` mount (Phase 1 `P1.5`).
pub struct ProcFsMount {
    telemetry: Arc<dyn SystemTelemetryProvider>,
    mount_provider: RwLock<Option<MountListProvider>>,
}

impl ProcFsMount {
    pub fn new(telemetry: Arc<dyn SystemTelemetryProvider>) -> Self {
        Self {
            telemetry,
            mount_provider: RwLock::new(None),
        }
    }

    pub(crate) fn set_mount_provider(&self, provider: MountListProvider) {
        if let Ok(mut guard) = self.mount_provider.write() {
            *guard = Some(provider);
        }
    }

    fn find_process(
        &self,
        pid: u32,
        ctx: Option<&ProcessContextInfo>,
    ) -> Option<(VirtualProcessInfo, Vec<VirtualFdInfo>)> {
        if let Some(p) = self
            .telemetry
            .processes()
            .into_iter()
            .find(|p| p.pid == pid)
        {
            let mut fds = self.telemetry.open_fds(pid);
            if fds.is_empty()
                && let Some(c) = ctx
                && c.pid == pid
            {
                fds = c.open_fds.clone();
            }
            return Some((p, fds));
        }
        if let Some(c) = ctx
            && c.pid == pid
        {
            let proc_info = VirtualProcessInfo {
                pid: c.pid,
                ppid: 1,
                uid: c.uid,
                gid: c.gid,
                state: 'R',
                cmdline: "/bin/sh".to_owned(),
                cwd: c.cwd.clone(),
            };
            return Some((proc_info, c.open_fds.clone()));
        }
        None
    }

    fn render_mounts(&self) -> Vec<u8> {
        let mounts = self
            .mount_provider
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|f| f()))
            .unwrap_or_else(|| {
                vec![MountInfo {
                    path: VfsPath::root(),
                    statvfs: StatVfs {
                        bsize: 4096,
                        blocks: 65536,
                        bfree: 65000,
                        bavail: 65000,
                        files: 65536,
                        ffree: 65000,
                        fs_type: "potemkin-rootfs".to_owned(),
                    },
                    readonly: false,
                }]
            });
        let mut out = String::new();
        for m in mounts {
            let source = match m.statvfs.fs_type.as_str() {
                "proc" => "proc",
                "sysfs" => "sysfs",
                "devtmpfs" => "devtmpfs",
                "tmpfs" => "tmpfs",
                _ if m.path.as_str() == "/" => "potemkin-rootfs",
                _ => "hostfs",
            };
            let opts = if m.readonly {
                "ro,relatime"
            } else {
                "rw,relatime"
            };
            out.push_str(&format!(
                "{source} {} {} {opts} 0 0\n",
                m.path, m.statvfs.fs_type
            ));
        }
        out.into_bytes()
    }

    fn render_meminfo(&self) -> Vec<u8> {
        let (total_bytes, used_bytes) = self.telemetry.memory_limits();
        let total_kb = total_bytes / 1024;
        let free_kb = total_bytes.saturating_sub(used_bytes) / 1024;
        format!(
            "MemTotal:       {total_kb:>8} kB\n\
             MemFree:        {free_kb:>8} kB\n\
             MemAvailable:   {free_kb:>8} kB\n\
             Buffers:               0 kB\n\
             Cached:                0 kB\n\
             SwapTotal:             0 kB\n\
             SwapFree:              0 kB\n"
        )
        .into_bytes()
    }

    fn render_cpuinfo(&self) -> Vec<u8> {
        let count = self.telemetry.cpu_count().max(1);
        let mut out = String::new();
        for i in 0..count {
            out.push_str(&format!(
                "processor\t: {i}\n\
                 vendor_id\t: PotemkinVirtual\n\
                 model name\t: Potemkin Virtual CPU\n\
                 cpu MHz\t\t: 2400.000\n\
                 cpu cores\t: {count}\n\n"
            ));
        }
        out.into_bytes()
    }

    fn render_uptime(&self) -> Vec<u8> {
        let up = self.telemetry.uptime_secs().max(0.0);
        format!("{up:.2} {up:.2}\n").into_bytes()
    }

    fn render_version(&self) -> Vec<u8> {
        b"Linux version 6.8.0-potemkin (potemkin@sandbox) (rustc) #1 SMP PREEMPT_DYNAMIC\n".to_vec()
    }

    fn render_loadavg(&self) -> Vec<u8> {
        let n = self.telemetry.processes().len().max(1);
        format!("0.00 0.00 0.00 1/{n} {n}\n").into_bytes()
    }

    fn resolve_proc_node(
        &self,
        rel: &VfsPath,
        ctx: Option<&ProcessContextInfo>,
    ) -> Result<ProcNode, VfsError> {
        let segs: Vec<&str> = rel.segments().collect();
        if segs.is_empty() {
            return Ok(ProcNode::RootDir);
        }
        match segs.as_slice() {
            ["mounts"] => Ok(ProcNode::Bytes(self.render_mounts())),
            ["meminfo"] => Ok(ProcNode::Bytes(self.render_meminfo())),
            ["cpuinfo"] => Ok(ProcNode::Bytes(self.render_cpuinfo())),
            ["uptime"] => Ok(ProcNode::Bytes(self.render_uptime())),
            ["version"] => Ok(ProcNode::Bytes(self.render_version())),
            ["loadavg"] => Ok(ProcNode::Bytes(self.render_loadavg())),
            ["self"] => {
                let target_pid = ctx
                    .map(|c| c.pid)
                    .or_else(|| self.telemetry.processes().first().map(|p| p.pid))
                    .unwrap_or(1);
                Ok(ProcNode::Symlink(target_pid.to_string()))
            }
            [pid_str, rest @ ..] => {
                let pid: u32 = pid_str
                    .parse()
                    .map_err(|_| VfsError::NotFound(rel.to_string()))?;
                let (proc_info, fds) = self
                    .find_process(pid, ctx)
                    .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
                match rest {
                    [] => Ok(ProcNode::PidDir(pid)),
                    ["cmdline"] => {
                        let mut bytes = Vec::new();
                        for part in proc_info.cmdline.split_whitespace() {
                            bytes.extend_from_slice(part.as_bytes());
                            bytes.push(0);
                        }
                        Ok(ProcNode::Bytes(bytes))
                    }
                    ["cwd"] => Ok(ProcNode::Symlink(proc_info.cwd.as_str().to_owned())),
                    ["exe"] => {
                        let exe = proc_info
                            .cmdline
                            .split_whitespace()
                            .next()
                            .unwrap_or("/bin/sh")
                            .to_owned();
                        Ok(ProcNode::Symlink(exe))
                    }
                    ["environ"] => Ok(ProcNode::Bytes(Vec::new())),
                    ["status"] => {
                        let name = proc_info
                            .cmdline
                            .split_whitespace()
                            .next()
                            .and_then(|s| s.rsplit('/').next())
                            .unwrap_or("sh");
                        let text = format!(
                            "Name:\t{name}\n\
                             State:\t{}\n\
                             Pid:\t{}\n\
                             PPid:\t{}\n\
                             Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n\
                             Gid:\t{gid}\t{gid}\t{gid}\t{gid}\n",
                            proc_info.state,
                            proc_info.pid,
                            proc_info.ppid,
                            uid = proc_info.uid,
                            gid = proc_info.gid,
                        );
                        Ok(ProcNode::Bytes(text.into_bytes()))
                    }
                    ["stat"] => {
                        let name = proc_info
                            .cmdline
                            .split_whitespace()
                            .next()
                            .and_then(|s| s.rsplit('/').next())
                            .unwrap_or("sh");
                        let text = format!(
                            "{} ({name}) {} {} {} {} 0 -1 0 0 0 0 0 0 0 20 0 1 0 0 0 0\n",
                            proc_info.pid,
                            proc_info.state,
                            proc_info.ppid,
                            proc_info.pid,
                            proc_info.ppid
                        );
                        Ok(ProcNode::Bytes(text.into_bytes()))
                    }
                    ["fd"] => Ok(ProcNode::FdDir(fds)),
                    ["fd", fd_str] => {
                        let fd_num: u32 = fd_str
                            .parse()
                            .map_err(|_| VfsError::NotFound(rel.to_string()))?;
                        let fd = fds
                            .into_iter()
                            .find(|f| f.fd == fd_num)
                            .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
                        Ok(ProcNode::Symlink(fd.target))
                    }
                    _ => Err(VfsError::NotFound(rel.to_string())),
                }
            }
            _ => Err(VfsError::NotFound(rel.to_string())),
        }
    }

    pub(crate) fn open_with_ctx(
        &self,
        ctx: Option<&ProcessContextInfo>,
        rel: &VfsPath,
        flags: OpenFlags,
    ) -> Result<Box<dyn VfsFile>, VfsError> {
        if flags.write || flags.create || flags.create_new || flags.truncate || flags.append {
            return Err(VfsError::ReadOnly("ProcFsMount is read-only".to_owned()));
        }
        let node = self.resolve_proc_node(rel, ctx)?;
        let ino = path_ino(0x90c0, rel.as_str());
        match node {
            ProcNode::RootDir | ProcNode::PidDir(_) | ProcNode::FdDir(_) => {
                let meta = synthetic_meta(FileType::Dir, 0o555, 0, ino, true);
                Ok(Box::new(DevDirHandle { meta }))
            }
            ProcNode::Bytes(bytes) => {
                let meta = synthetic_meta(FileType::File, 0o444, bytes.len() as u64, ino, true);
                Ok(Box::new(ReadOnlyBytesFile::new(bytes, meta)))
            }
            ProcNode::Symlink(_) => Err(VfsError::InvalidInput(format!(
                "cannot open symlink directly inside ProcFsMount: {rel}"
            ))),
        }
    }

    pub(crate) fn stat_with_ctx(
        &self,
        ctx: Option<&ProcessContextInfo>,
        rel: &VfsPath,
    ) -> Result<Metadata, VfsError> {
        let node = self.resolve_proc_node(rel, ctx)?;
        let ino = path_ino(0x90c0, rel.as_str());
        Ok(match node {
            ProcNode::RootDir | ProcNode::PidDir(_) | ProcNode::FdDir(_) => {
                synthetic_meta(FileType::Dir, 0o555, 0, ino, true)
            }
            ProcNode::Bytes(b) => synthetic_meta(FileType::File, 0o444, b.len() as u64, ino, true),
            ProcNode::Symlink(t) => {
                synthetic_meta(FileType::Symlink, 0o777, t.len() as u64, ino, true)
            }
        })
    }

    pub(crate) fn read_dir_with_ctx(
        &self,
        ctx: Option<&ProcessContextInfo>,
        rel: &VfsPath,
    ) -> Result<Vec<DirEntry>, VfsError> {
        let node = self.resolve_proc_node(rel, ctx)?;
        match node {
            ProcNode::RootDir => {
                let mut entries = vec![
                    DirEntry {
                        name: "cpuinfo".to_owned(),
                        file_type: FileType::File,
                        ino: path_ino(0x90c0, "/cpuinfo"),
                    },
                    DirEntry {
                        name: "loadavg".to_owned(),
                        file_type: FileType::File,
                        ino: path_ino(0x90c0, "/loadavg"),
                    },
                    DirEntry {
                        name: "meminfo".to_owned(),
                        file_type: FileType::File,
                        ino: path_ino(0x90c0, "/meminfo"),
                    },
                    DirEntry {
                        name: "mounts".to_owned(),
                        file_type: FileType::File,
                        ino: path_ino(0x90c0, "/mounts"),
                    },
                    DirEntry {
                        name: "self".to_owned(),
                        file_type: FileType::Symlink,
                        ino: path_ino(0x90c0, "/self"),
                    },
                    DirEntry {
                        name: "uptime".to_owned(),
                        file_type: FileType::File,
                        ino: path_ino(0x90c0, "/uptime"),
                    },
                    DirEntry {
                        name: "version".to_owned(),
                        file_type: FileType::File,
                        ino: path_ino(0x90c0, "/version"),
                    },
                ];
                let mut pids: Vec<u32> = self
                    .telemetry
                    .processes()
                    .into_iter()
                    .map(|p| p.pid)
                    .collect();
                if let Some(c) = ctx
                    && !pids.contains(&c.pid)
                {
                    pids.push(c.pid);
                }
                pids.sort_unstable();
                pids.dedup();
                for pid in pids {
                    entries.push(DirEntry {
                        name: pid.to_string(),
                        file_type: FileType::Dir,
                        ino: path_ino(0x90c0, &format!("/{pid}")),
                    });
                }
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(entries)
            }
            ProcNode::PidDir(pid) => Ok(vec![
                DirEntry {
                    name: "cmdline".to_owned(),
                    file_type: FileType::File,
                    ino: path_ino(0x90c0, &format!("/{pid}/cmdline")),
                },
                DirEntry {
                    name: "cwd".to_owned(),
                    file_type: FileType::Symlink,
                    ino: path_ino(0x90c0, &format!("/{pid}/cwd")),
                },
                DirEntry {
                    name: "environ".to_owned(),
                    file_type: FileType::File,
                    ino: path_ino(0x90c0, &format!("/{pid}/environ")),
                },
                DirEntry {
                    name: "exe".to_owned(),
                    file_type: FileType::Symlink,
                    ino: path_ino(0x90c0, &format!("/{pid}/exe")),
                },
                DirEntry {
                    name: "fd".to_owned(),
                    file_type: FileType::Dir,
                    ino: path_ino(0x90c0, &format!("/{pid}/fd")),
                },
                DirEntry {
                    name: "stat".to_owned(),
                    file_type: FileType::File,
                    ino: path_ino(0x90c0, &format!("/{pid}/stat")),
                },
                DirEntry {
                    name: "status".to_owned(),
                    file_type: FileType::File,
                    ino: path_ino(0x90c0, &format!("/{pid}/status")),
                },
            ]),
            ProcNode::FdDir(fds) => {
                let mut entries: Vec<DirEntry> = fds
                    .into_iter()
                    .map(|f| DirEntry {
                        name: f.fd.to_string(),
                        file_type: FileType::Symlink,
                        ino: path_ino(0x90c0, &format!("{}/{}", rel, f.fd)),
                    })
                    .collect();
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(entries)
            }
            ProcNode::Bytes(_) | ProcNode::Symlink(_) => {
                Err(VfsError::NotADirectory(rel.to_string()))
            }
        }
    }

    pub(crate) fn readlink_with_ctx(
        &self,
        ctx: Option<&ProcessContextInfo>,
        rel: &VfsPath,
    ) -> Result<String, VfsError> {
        match self.resolve_proc_node(rel, ctx)? {
            ProcNode::Symlink(t) => Ok(t),
            _ => Err(VfsError::InvalidInput(format!("not a symlink: {rel}"))),
        }
    }
}

enum ProcNode {
    RootDir,
    PidDir(u32),
    FdDir(Vec<VirtualFdInfo>),
    Bytes(Vec<u8>),
    Symlink(String),
}

impl Default for ProcFsMount {
    fn default() -> Self {
        Self::new(Arc::new(DefaultTelemetryProvider))
    }
}

impl std::fmt::Debug for ProcFsMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcFsMount").finish_non_exhaustive()
    }
}

impl VfsMount for ProcFsMount {
    fn open(&self, rel: &VfsPath, flags: OpenFlags) -> Result<Box<dyn VfsFile>, VfsError> {
        self.open_with_ctx(None, rel, flags)
    }

    fn stat(&self, rel: &VfsPath, _follow_symlinks: bool) -> Result<Metadata, VfsError> {
        self.stat_with_ctx(None, rel)
    }

    fn read_dir(&self, rel: &VfsPath) -> Result<Vec<DirEntry>, VfsError> {
        self.read_dir_with_ctx(None, rel)
    }

    fn mkdir(&self, _rel: &VfsPath, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("ProcFsMount is read-only".to_owned()))
    }

    fn unlink(&self, _rel: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("ProcFsMount is read-only".to_owned()))
    }

    fn rmdir(&self, _rel: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("ProcFsMount is read-only".to_owned()))
    }

    fn rename(&self, _from: &VfsPath, _to: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("ProcFsMount is read-only".to_owned()))
    }

    fn link(&self, _existing: &VfsPath, _new_link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("ProcFsMount is read-only".to_owned()))
    }

    fn symlink(&self, _target: &str, _link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("ProcFsMount is read-only".to_owned()))
    }

    fn readlink(&self, rel: &VfsPath) -> Result<String, VfsError> {
        self.readlink_with_ctx(None, rel)
    }

    fn set_mode(&self, _rel: &VfsPath, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("ProcFsMount is read-only".to_owned()))
    }

    fn set_owner(&self, _rel: &VfsPath, _uid: u32, _gid: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("ProcFsMount is read-only".to_owned()))
    }

    fn set_times(
        &self,
        _rel: &VfsPath,
        _atime_ns: Option<i64>,
        _mtime_ns: Option<i64>,
    ) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("ProcFsMount is read-only".to_owned()))
    }

    fn statvfs(&self) -> Result<StatVfs, VfsError> {
        Ok(StatVfs {
            bsize: 4096,
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 0,
            ffree: 0,
            fs_type: String::from("proc"),
        })
    }

    fn is_readonly(&self) -> bool {
        true
    }
}

/// Synthetic `/sys` mount (Phase 1 `P1.5`).
pub struct SysFsMount {
    telemetry: Arc<dyn SystemTelemetryProvider>,
    mount_provider: RwLock<Option<MountListProvider>>,
}

impl SysFsMount {
    pub fn new(telemetry: Arc<dyn SystemTelemetryProvider>) -> Self {
        Self {
            telemetry,
            mount_provider: RwLock::new(None),
        }
    }

    pub(crate) fn set_mount_provider(&self, provider: MountListProvider) {
        if let Ok(mut guard) = self.mount_provider.write() {
            *guard = Some(provider);
        }
    }

    fn resolve_sys_node(&self, rel: &VfsPath) -> Result<SysNode, VfsError> {
        let segs: Vec<&str> = rel.segments().collect();
        let cpu_count = self.telemetry.cpu_count().max(1);
        let range_str = if cpu_count == 1 {
            "0\n".to_owned()
        } else {
            format!("0-{}\n", cpu_count - 1)
        };

        match segs.as_slice() {
            [] => Ok(SysNode::Dir(vec!["block", "class", "devices"])),
            ["block"] => Ok(SysNode::BlockRoot),
            ["block", dev_name, rest @ ..] => {
                let devs = virtual_block_devices(&self.mount_provider);
                let (_, info) = devs
                    .into_iter()
                    .find(|(name, _)| name == dev_name)
                    .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
                match rest {
                    [] => Ok(SysNode::Dir(vec!["queue", "ro", "size", "stat"])),
                    ["size"] => {
                        let sectors = info
                            .statvfs
                            .blocks
                            .saturating_mul(info.statvfs.bsize.max(512) / 512);
                        Ok(SysNode::Bytes(format!("{sectors}\n").into_bytes()))
                    }
                    ["ro"] => {
                        let val = if info.readonly { "1\n" } else { "0\n" };
                        Ok(SysNode::Bytes(val.as_bytes().to_vec()))
                    }
                    ["stat"] => Ok(SysNode::Bytes(
                        b"       0        0        0        0        0        0        0        0        0        0        0\n"
                            .to_vec(),
                    )),
                    ["queue"] => Ok(SysNode::Dir(vec!["logical_block_size"])),
                    ["queue", "logical_block_size"] => {
                        Ok(SysNode::Bytes(format!("{}\n", info.statvfs.bsize).into_bytes()))
                    }
                    _ => Err(VfsError::NotFound(rel.to_string())),
                }
            }
            ["class"] => Ok(SysNode::Dir(vec!["block", "mem", "net", "tty"])),
            ["class", "block" | "mem" | "net" | "tty"] => Ok(SysNode::Dir(Vec::new())),
            ["devices"] => Ok(SysNode::Dir(vec!["system"])),
            ["devices", "system"] => Ok(SysNode::Dir(vec!["cpu"])),
            ["devices", "system", "cpu"] => Ok(SysNode::CpuDir(cpu_count)),
            [
                "devices",
                "system",
                "cpu",
                "online" | "present" | "possible",
            ] => Ok(SysNode::Bytes(range_str.into_bytes())),
            ["devices", "system", "cpu", cpu_name, rest @ ..] => {
                let idx_str = cpu_name
                    .strip_prefix("cpu")
                    .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
                let idx: u32 = idx_str
                    .parse()
                    .map_err(|_| VfsError::NotFound(rel.to_string()))?;
                if idx >= cpu_count {
                    return Err(VfsError::NotFound(rel.to_string()));
                }
                match rest {
                    [] => Ok(SysNode::Dir(vec!["online"])),
                    ["online"] => Ok(SysNode::Bytes(b"1\n".to_vec())),
                    _ => Err(VfsError::NotFound(rel.to_string())),
                }
            }
            _ => Err(VfsError::NotFound(rel.to_string())),
        }
    }
}

enum SysNode {
    Dir(Vec<&'static str>),
    BlockRoot,
    CpuDir(u32),
    Bytes(Vec<u8>),
}

impl Default for SysFsMount {
    fn default() -> Self {
        Self::new(Arc::new(DefaultTelemetryProvider))
    }
}

impl std::fmt::Debug for SysFsMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SysFsMount").finish_non_exhaustive()
    }
}

impl VfsMount for SysFsMount {
    fn open(&self, rel: &VfsPath, flags: OpenFlags) -> Result<Box<dyn VfsFile>, VfsError> {
        if flags.write || flags.create || flags.create_new || flags.truncate || flags.append {
            return Err(VfsError::ReadOnly("SysFsMount is read-only".to_owned()));
        }
        let node = self.resolve_sys_node(rel)?;
        let ino = path_ino(0x5450, rel.as_str());
        match node {
            SysNode::Dir(_) | SysNode::BlockRoot | SysNode::CpuDir(_) => {
                let meta = synthetic_meta(FileType::Dir, 0o555, 0, ino, true);
                Ok(Box::new(DevDirHandle { meta }))
            }
            SysNode::Bytes(bytes) => {
                let meta = synthetic_meta(FileType::File, 0o444, bytes.len() as u64, ino, true);
                Ok(Box::new(ReadOnlyBytesFile::new(bytes, meta)))
            }
        }
    }

    fn stat(&self, rel: &VfsPath, _follow_symlinks: bool) -> Result<Metadata, VfsError> {
        let node = self.resolve_sys_node(rel)?;
        let ino = path_ino(0x5450, rel.as_str());
        Ok(match node {
            SysNode::Dir(_) | SysNode::BlockRoot | SysNode::CpuDir(_) => {
                synthetic_meta(FileType::Dir, 0o555, 0, ino, true)
            }
            SysNode::Bytes(bytes) => {
                synthetic_meta(FileType::File, 0o444, bytes.len() as u64, ino, true)
            }
        })
    }

    fn read_dir(&self, rel: &VfsPath) -> Result<Vec<DirEntry>, VfsError> {
        let node = self.resolve_sys_node(rel)?;
        match node {
            SysNode::Dir(names) => {
                let mut entries: Vec<DirEntry> = names
                    .into_iter()
                    .map(|name| {
                        let child_path = rel
                            .push_segment(name)
                            .map(|p| p.as_str().to_owned())
                            .unwrap_or_else(|_| name.to_owned());
                        let is_file = matches!(
                            name,
                            "size" | "ro" | "stat" | "logical_block_size" | "online"
                        );
                        DirEntry {
                            name: name.to_owned(),
                            file_type: if is_file {
                                FileType::File
                            } else {
                                FileType::Dir
                            },
                            ino: path_ino(0x5450, &child_path),
                        }
                    })
                    .collect();
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(entries)
            }
            SysNode::BlockRoot => {
                let mut entries: Vec<DirEntry> = virtual_block_devices(&self.mount_provider)
                    .into_iter()
                    .map(|(name, _)| {
                        let key = format!("/block/{name}");
                        DirEntry {
                            name,
                            file_type: FileType::Dir,
                            ino: path_ino(0x5450, &key),
                        }
                    })
                    .collect();
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(entries)
            }
            SysNode::CpuDir(count) => {
                let mut entries = vec![
                    DirEntry {
                        name: "online".to_owned(),
                        file_type: FileType::File,
                        ino: path_ino(0x5450, "/devices/system/cpu/online"),
                    },
                    DirEntry {
                        name: "possible".to_owned(),
                        file_type: FileType::File,
                        ino: path_ino(0x5450, "/devices/system/cpu/possible"),
                    },
                    DirEntry {
                        name: "present".to_owned(),
                        file_type: FileType::File,
                        ino: path_ino(0x5450, "/devices/system/cpu/present"),
                    },
                ];
                for i in 0..count {
                    let name = format!("cpu{i}");
                    let key = format!("/devices/system/cpu/{name}");
                    entries.push(DirEntry {
                        name,
                        file_type: FileType::Dir,
                        ino: path_ino(0x5450, &key),
                    });
                }
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(entries)
            }
            SysNode::Bytes(_) => Err(VfsError::NotADirectory(rel.to_string())),
        }
    }

    fn mkdir(&self, _rel: &VfsPath, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("SysFsMount is read-only".to_owned()))
    }

    fn unlink(&self, _rel: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("SysFsMount is read-only".to_owned()))
    }

    fn rmdir(&self, _rel: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("SysFsMount is read-only".to_owned()))
    }

    fn rename(&self, _from: &VfsPath, _to: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("SysFsMount is read-only".to_owned()))
    }

    fn link(&self, _existing: &VfsPath, _new_link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("SysFsMount is read-only".to_owned()))
    }

    fn symlink(&self, _target: &str, _link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("SysFsMount is read-only".to_owned()))
    }

    fn readlink(&self, _rel: &VfsPath) -> Result<String, VfsError> {
        Err(VfsError::InvalidInput("not a symlink".to_owned()))
    }

    fn set_mode(&self, _rel: &VfsPath, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("SysFsMount is read-only".to_owned()))
    }

    fn set_owner(&self, _rel: &VfsPath, _uid: u32, _gid: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("SysFsMount is read-only".to_owned()))
    }

    fn set_times(
        &self,
        _rel: &VfsPath,
        _atime_ns: Option<i64>,
        _mtime_ns: Option<i64>,
    ) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("SysFsMount is read-only".to_owned()))
    }

    fn statvfs(&self) -> Result<StatVfs, VfsError> {
        Ok(StatVfs {
            bsize: 4096,
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 0,
            ffree: 0,
            fs_type: String::from("sysfs"),
        })
    }

    fn is_readonly(&self) -> bool {
        true
    }
}
