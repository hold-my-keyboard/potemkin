use std::collections::BTreeMap;
use std::io::SeekFrom;
use std::sync::{Arc, RwLock};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    DirEntry, FileType, MAX_SYMLINK_DEPTH, Metadata, OpenFlags, StatVfs, VfsError, VfsFile,
    VfsMount, VfsPath, VfsSnapshot,
};

type ResolvedMemoryPath = (u64, Option<(u64, String)>, VfsPath);

const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_MAX_INODES: u64 = 65_536;
const SNAPSHOT_MAGIC: [u8; 4] = *b"PVFS";
const SNAPSHOT_VERSION: u32 = 1;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn now_ns() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_nanos()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn now_ns() -> i64 {
    use std::sync::atomic::{AtomicI64, Ordering};
    static COUNTER: AtomicI64 = AtomicI64::new(1_735_689_600_000_000_000);
    COUNTER.fetch_add(1_000_000, Ordering::Relaxed)
}

#[derive(Clone, Debug)]
pub(crate) enum InodeData {
    File(Vec<u8>),
    Dir(BTreeMap<String, u64>),
    Symlink(String),
    CharDevice,
    Fifo,
    BlockDevice,
}

impl InodeData {
    pub(crate) fn file_type(&self) -> FileType {
        match self {
            Self::File(_) => FileType::File,
            Self::Dir(_) => FileType::Dir,
            Self::Symlink(_) => FileType::Symlink,
            Self::CharDevice => FileType::CharDevice,
            Self::Fifo => FileType::Fifo,
            Self::BlockDevice => FileType::BlockDevice,
        }
    }

    pub(crate) fn payload_len(&self) -> u64 {
        match self {
            Self::File(data) => data.len() as u64,
            Self::Symlink(target) => target.len() as u64,
            Self::Dir(_) | Self::CharDevice | Self::Fifo | Self::BlockDevice => 0,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct MemoryInode {
    pub(crate) ino: u64,
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) atime_ns: i64,
    pub(crate) mtime_ns: i64,
    pub(crate) ctime_ns: i64,
    pub(crate) nlink: u32,
    pub(crate) open_handles: u32,
    pub(crate) data: InodeData,
}

impl MemoryInode {
    fn to_metadata(&self, readonly: bool) -> Metadata {
        Metadata {
            file_type: self.data.file_type(),
            len: self.data.payload_len(),
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            readonly,
            atime_ns: self.atime_ns,
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
            ino: self.ino,
            nlink: self.nlink,
        }
    }
}

#[derive(Debug)]
pub(crate) struct MemoryState {
    pub(crate) inodes: BTreeMap<u64, MemoryInode>,
    pub(crate) next_ino: u64,
    pub(crate) used_bytes: u64,
    pub(crate) max_bytes: u64,
    pub(crate) max_inodes: u64,
    pub(crate) fs_type: String,
    pub(crate) readonly: bool,
}

impl MemoryState {
    fn new(max_bytes: u64, max_inodes: u64, fs_type: String) -> Self {
        let now = now_ns();
        let mut inodes = BTreeMap::new();
        inodes.insert(
            1,
            MemoryInode {
                ino: 1,
                mode: 0o755,
                uid: 0,
                gid: 0,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                nlink: 2,
                open_handles: 0,
                data: InodeData::Dir(BTreeMap::new()),
            },
        );
        Self {
            inodes,
            next_ino: 2,
            used_bytes: 0,
            max_bytes,
            max_inodes,
            fs_type,
            readonly: false,
        }
    }

    fn alloc_ino(&mut self) -> Result<u64, VfsError> {
        if (self.inodes.len() as u64) >= self.max_inodes {
            return Err(VfsError::NoSpace("inode quota exceeded".to_owned()));
        }
        let ino = self.next_ino;
        self.next_ino = self
            .next_ino
            .checked_add(1)
            .ok_or_else(|| VfsError::NoSpace("inode space exhausted".to_owned()))?;
        Ok(ino)
    }

    fn check_byte_delta(&self, additional: u64) -> Result<(), VfsError> {
        let next = self
            .used_bytes
            .checked_add(additional)
            .ok_or_else(|| VfsError::NoSpace("byte quota overflow".to_owned()))?;
        if next > self.max_bytes {
            return Err(VfsError::NoSpace(
                "filesystem byte quota exceeded".to_owned(),
            ));
        }
        Ok(())
    }

    fn maybe_gc_inode(&mut self, ino: u64) {
        let should_remove = self
            .inodes
            .get(&ino)
            .is_some_and(|node| node.nlink == 0 && node.open_handles == 0);
        if should_remove && let Some(removed) = self.inodes.remove(&ino) {
            self.used_bytes = self.used_bytes.saturating_sub(removed.data.payload_len());
        }
    }

    fn resolve_path(
        &self,
        rel: &VfsPath,
        follow_final: bool,
    ) -> Result<ResolvedMemoryPath, VfsError> {
        let mut current = rel.clone();
        let mut depth = 0usize;

        'restart: loop {
            let segments: Vec<&str> = current.segments().collect();
            if segments.is_empty() {
                return Ok((1, None, current));
            }
            let mut cur_ino = 1u64;
            let mut cur_path = VfsPath::root();

            for (idx, seg) in segments.iter().enumerate() {
                let is_last = idx + 1 == segments.len();
                let dir_node = self
                    .inodes
                    .get(&cur_ino)
                    .ok_or_else(|| VfsError::NotFound(current.to_string()))?;
                let InodeData::Dir(children) = &dir_node.data else {
                    return Err(VfsError::NotADirectory(cur_path.to_string()));
                };
                let child_ino = *children
                    .get(*seg)
                    .ok_or_else(|| VfsError::NotFound(current.to_string()))?;
                let child_node = self
                    .inodes
                    .get(&child_ino)
                    .ok_or_else(|| VfsError::NotFound(current.to_string()))?;

                if let InodeData::Symlink(target) = &child_node.data
                    && (!is_last || follow_final)
                {
                    depth += 1;
                    if depth > MAX_SYMLINK_DEPTH {
                        return Err(VfsError::SymlinkLoop(rel.to_string()));
                    }
                    let mut next = if target.starts_with('/') {
                        VfsPath::new(target)?
                    } else {
                        cur_path.join(target)?
                    };
                    for rem in &segments[idx + 1..] {
                        next = next.push_segment(rem)?;
                    }
                    current = next;
                    continue 'restart;
                }

                if is_last {
                    let resolved = cur_path.push_segment(seg)?;
                    return Ok((child_ino, Some((cur_ino, (*seg).to_owned())), resolved));
                }
                cur_path = cur_path.push_segment(seg)?;
                cur_ino = child_ino;
            }
        }
    }

    fn resolve_create_target(&self, rel: &VfsPath) -> Result<(u64, String, VfsPath), VfsError> {
        let mut current = rel.clone();
        let mut depth = 0usize;

        'restart: loop {
            let segments: Vec<&str> = current.segments().collect();
            if segments.is_empty() {
                return Err(VfsError::IsADirectory("/".to_owned()));
            }
            let mut cur_ino = 1u64;
            let mut cur_path = VfsPath::root();

            for (idx, seg) in segments.iter().enumerate() {
                let is_last = idx + 1 == segments.len();
                let dir_node = self
                    .inodes
                    .get(&cur_ino)
                    .ok_or_else(|| VfsError::NotFound(current.to_string()))?;
                let InodeData::Dir(children) = &dir_node.data else {
                    return Err(VfsError::NotADirectory(cur_path.to_string()));
                };

                let Some(&child_ino) = children.get(*seg) else {
                    if is_last {
                        let target_path = cur_path.push_segment(seg)?;
                        return Ok((cur_ino, (*seg).to_owned(), target_path));
                    }
                    return Err(VfsError::NotFound(current.to_string()));
                };

                let child_node = self
                    .inodes
                    .get(&child_ino)
                    .ok_or_else(|| VfsError::NotFound(current.to_string()))?;

                if let InodeData::Symlink(target) = &child_node.data {
                    depth += 1;
                    if depth > MAX_SYMLINK_DEPTH {
                        return Err(VfsError::SymlinkLoop(rel.to_string()));
                    }
                    let mut next = if target.starts_with('/') {
                        VfsPath::new(target)?
                    } else {
                        cur_path.join(target)?
                    };
                    for rem in &segments[idx + 1..] {
                        next = next.push_segment(rem)?;
                    }
                    current = next;
                    continue 'restart;
                }

                if is_last {
                    return Err(VfsError::AlreadyExists(
                        cur_path.push_segment(seg)?.to_string(),
                    ));
                }
                cur_path = cur_path.push_segment(seg)?;
                cur_ino = child_ino;
            }
        }
    }

    fn resolve_parent(&self, rel: &VfsPath) -> Result<(u64, String, VfsPath), VfsError> {
        let Some(parent) = rel.parent() else {
            return Err(VfsError::InvalidInput("root has no parent".to_owned()));
        };
        let Some(name) = rel.file_name() else {
            return Err(VfsError::InvalidInput("missing file name".to_owned()));
        };
        let (parent_ino, _, resolved_parent) = self.resolve_path(&parent, true)?;
        let parent_node = self
            .inodes
            .get(&parent_ino)
            .ok_or_else(|| VfsError::NotFound(parent.to_string()))?;
        if !matches!(parent_node.data, InodeData::Dir(_)) {
            return Err(VfsError::NotADirectory(resolved_parent.to_string()));
        }
        let resolved_full = resolved_parent.push_segment(name)?;
        Ok((parent_ino, name.to_owned(), resolved_full))
    }

    fn is_ancestor(&self, ancestor_ino: u64, descendant_ino: u64) -> bool {
        if ancestor_ino == descendant_ino {
            return true;
        }
        let Some(node) = self.inodes.get(&ancestor_ino) else {
            return false;
        };
        let InodeData::Dir(children) = &node.data else {
            return false;
        };
        for &child in children.values() {
            if self.is_ancestor(child, descendant_ino) {
                return true;
            }
        }
        false
    }
}

/// In-memory POSIX mount implementation (Phase 1 `P1.2`).
#[derive(Debug)]
pub struct MemoryMount {
    pub(crate) state: Arc<RwLock<MemoryState>>,
}

impl Default for MemoryMount {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryMount {
    /// Create an unbounded in-memory mount with no artificial byte or inode quota.
    pub fn unbounded() -> Self {
        Self::unbounded_with_type("potemkin-memfs")
    }

    /// Create an unbounded in-memory mount with a custom synthetic filesystem type label.
    pub fn unbounded_with_type(fs_type: impl Into<String>) -> Self {
        Self::with_quotas_and_type(u64::MAX, u64::MAX, fs_type)
    }

    pub fn new() -> Self {
        Self::with_quotas(DEFAULT_MAX_BYTES, DEFAULT_MAX_INODES)
    }

    /// Create an in-memory mount with explicit byte and inode capacity limits.
    pub fn with_quotas(max_bytes: u64, max_inodes: u64) -> Self {
        Self::with_quotas_and_type(max_bytes, max_inodes, "potemkin-memfs")
    }

    /// Create an in-memory mount with explicit quotas and `statvfs` filesystem type label.
    pub fn with_quotas_and_type(
        max_bytes: u64,
        max_inodes: u64,
        fs_type: impl Into<String>,
    ) -> Self {
        Self {
            state: Arc::new(RwLock::new(MemoryState::new(
                max_bytes,
                max_inodes,
                fs_type.into(),
            ))),
        }
    }

    pub(crate) fn export_snapshot_from_state(&self) -> Result<VfsSnapshot, VfsError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        let mut entries = BTreeMap::new();
        export_tree(&guard, 1, &VfsPath::root(), &mut entries);
        Ok(VfsSnapshot {
            format_version: SNAPSHOT_VERSION,
            entries,
        })
    }

    pub fn export_snapshot(&self) -> Result<VfsSnapshot, VfsError> {
        self.export_snapshot_from_state()
    }

    pub fn import_snapshot(&self, snap: &VfsSnapshot) -> Result<(), VfsError> {
        if snap.format_version != SNAPSHOT_VERSION {
            return Err(VfsError::InvalidInput(format!(
                "unsupported snapshot format version: {}",
                snap.format_version
            )));
        }
        let mut parsed: Vec<(VfsPath, DecodedEntry)> = Vec::with_capacity(snap.entries.len());
        for (path_str, raw) in &snap.entries {
            let path = VfsPath::new(path_str)?;
            let entry = decode_snapshot_entry(raw)?;
            parsed.push((path, entry));
        }
        parsed.sort_by(|(a, _), (b, _)| {
            a.segments()
                .count()
                .cmp(&b.segments().count())
                .then_with(|| a.cmp(b))
        });

        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        let mut next_state =
            MemoryState::new(guard.max_bytes, guard.max_inodes, guard.fs_type.clone());
        next_state.readonly = guard.readonly;
        let mut ino_map: BTreeMap<u64, u64> = BTreeMap::new();

        for (path, entry) in parsed {
            if path.as_str() == "/" {
                if entry.file_type != FileType::Dir {
                    return Err(VfsError::InvalidInput(
                        "root entry must be a directory".to_owned(),
                    ));
                }
                if let Some(root) = next_state.inodes.get_mut(&1) {
                    root.mode = entry.mode;
                    root.uid = entry.uid;
                    root.gid = entry.gid;
                    root.atime_ns = entry.atime_ns;
                    root.mtime_ns = entry.mtime_ns;
                    root.ctime_ns = entry.ctime_ns;
                }
                ino_map.insert(entry.ino, 1);
                continue;
            }

            let Some(parent_path) = path.parent() else {
                continue;
            };
            let Some(name) = path.file_name() else {
                continue;
            };
            let (parent_ino, _, _) = next_state.resolve_path(&parent_path, false)?;

            let target_ino = if entry.file_type != FileType::Dir
                && let Some(&existing_ino) = ino_map.get(&entry.ino)
            {
                let node = next_state
                    .inodes
                    .get_mut(&existing_ino)
                    .ok_or_else(|| VfsError::Io("missing hardlink target inode".to_owned()))?;
                node.nlink = node.nlink.saturating_add(1);
                existing_ino
            } else {
                let data = match entry.file_type {
                    FileType::File => {
                        next_state.check_byte_delta(entry.payload.len() as u64)?;
                        next_state.used_bytes += entry.payload.len() as u64;
                        InodeData::File(entry.payload)
                    }
                    FileType::Dir => InodeData::Dir(BTreeMap::new()),
                    FileType::Symlink => {
                        let target = String::from_utf8(entry.payload).map_err(|_| {
                            VfsError::InvalidInput(
                                "invalid UTF-8 symlink target in snapshot".to_owned(),
                            )
                        })?;
                        next_state.check_byte_delta(target.len() as u64)?;
                        next_state.used_bytes += target.len() as u64;
                        InodeData::Symlink(target)
                    }
                    FileType::CharDevice => InodeData::CharDevice,
                    FileType::Fifo => InodeData::Fifo,
                    FileType::BlockDevice => InodeData::BlockDevice,
                };
                let new_ino = next_state.alloc_ino()?;
                let nlink = if entry.file_type == FileType::Dir {
                    2
                } else {
                    1
                };
                next_state.inodes.insert(
                    new_ino,
                    MemoryInode {
                        ino: new_ino,
                        mode: entry.mode,
                        uid: entry.uid,
                        gid: entry.gid,
                        atime_ns: entry.atime_ns,
                        mtime_ns: entry.mtime_ns,
                        ctime_ns: entry.ctime_ns,
                        nlink,
                        open_handles: 0,
                        data,
                    },
                );
                ino_map.insert(entry.ino, new_ino);
                new_ino
            };

            let parent_node = next_state
                .inodes
                .get_mut(&parent_ino)
                .ok_or_else(|| VfsError::NotFound(parent_path.to_string()))?;
            let InodeData::Dir(children) = &mut parent_node.data else {
                return Err(VfsError::NotADirectory(parent_path.to_string()));
            };
            children.insert(name.to_owned(), target_ino);
        }

        *guard = next_state;
        Ok(())
    }
}

impl VfsMount for MemoryMount {
    fn open(&self, rel: &VfsPath, flags: OpenFlags) -> Result<Box<dyn VfsFile>, VfsError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly
            && (flags.write || flags.create || flags.create_new || flags.truncate || flags.append)
        {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }

        if flags.create_new {
            // Check raw non-followed path first so dangling symlinks still trigger EEXIST
            if guard.resolve_path(rel, false).is_ok() {
                return Err(VfsError::AlreadyExists(rel.to_string()));
            }
        }

        let ino = match guard.resolve_path(rel, true) {
            Ok((ino, _, _)) => {
                if flags.create_new {
                    return Err(VfsError::AlreadyExists(rel.to_string()));
                }
                let is_dir = matches!(
                    guard.inodes.get(&ino).map(|n| &n.data),
                    Some(InodeData::Dir(_))
                );
                if is_dir {
                    if flags.write || flags.truncate || flags.append || flags.create {
                        return Err(VfsError::IsADirectory(rel.to_string()));
                    }
                    let node = guard
                        .inodes
                        .get_mut(&ino)
                        .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
                    node.open_handles = node.open_handles.saturating_add(1);
                    return Ok(Box::new(MemoryFile {
                        state: Arc::clone(&self.state),
                        ino,
                        pos: 0,
                        can_read: flags.read,
                        can_write: false,
                        append: false,
                    }));
                }

                if flags.truncate && (flags.write || flags.append) {
                    let node = guard
                        .inodes
                        .get_mut(&ino)
                        .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
                    let old_len = match &node.data {
                        InodeData::File(bytes) => bytes.len() as u64,
                        _ => 0,
                    };
                    if let InodeData::File(bytes) = &mut node.data {
                        bytes.clear();
                    }
                    let now = now_ns();
                    node.mtime_ns = now;
                    node.ctime_ns = now;
                    guard.used_bytes = guard.used_bytes.saturating_sub(old_len);
                }

                let node = guard
                    .inodes
                    .get_mut(&ino)
                    .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
                node.open_handles = node.open_handles.saturating_add(1);
                ino
            }
            Err(VfsError::NotFound(_)) if flags.create || flags.create_new => {
                let (parent_ino, name, _) = guard.resolve_create_target(rel)?;
                let effective_mode = if flags.mode == 0 {
                    0o644
                } else {
                    flags.mode & 0o7777
                };
                let now = now_ns();
                let new_ino = guard.alloc_ino()?;
                guard.inodes.insert(
                    new_ino,
                    MemoryInode {
                        ino: new_ino,
                        mode: effective_mode,
                        uid: 0,
                        gid: 0,
                        atime_ns: now,
                        mtime_ns: now,
                        ctime_ns: now,
                        nlink: 1,
                        open_handles: 1,
                        data: InodeData::File(Vec::new()),
                    },
                );
                let parent_node = guard
                    .inodes
                    .get_mut(&parent_ino)
                    .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
                parent_node.mtime_ns = now;
                parent_node.ctime_ns = now;
                if let InodeData::Dir(children) = &mut parent_node.data {
                    children.insert(name, new_ino);
                }
                new_ino
            }
            Err(err) => return Err(err),
        };

        Ok(Box::new(MemoryFile {
            state: Arc::clone(&self.state),
            ino,
            pos: 0,
            can_read: flags.read,
            can_write: flags.write || flags.append,
            append: flags.append,
        }))
    }

    fn stat(&self, rel: &VfsPath, follow_symlinks: bool) -> Result<Metadata, VfsError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        let (ino, _, _) = guard.resolve_path(rel, follow_symlinks)?;
        let node = guard
            .inodes
            .get(&ino)
            .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
        Ok(node.to_metadata(guard.readonly))
    }

    fn read_dir(&self, rel: &VfsPath) -> Result<Vec<DirEntry>, VfsError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        let (ino, _, _) = guard.resolve_path(rel, true)?;
        let node = guard
            .inodes
            .get(&ino)
            .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
        let InodeData::Dir(children) = &node.data else {
            return Err(VfsError::NotADirectory(rel.to_string()));
        };
        let mut entries = Vec::with_capacity(children.len());
        for (name, &child_ino) in children {
            if let Some(child) = guard.inodes.get(&child_ino) {
                entries.push(DirEntry {
                    name: name.clone(),
                    file_type: child.data.file_type(),
                    ino: child.ino,
                });
            }
        }
        Ok(entries)
    }

    fn mkdir(&self, rel: &VfsPath, mode: u32) -> Result<(), VfsError> {
        if rel.as_str() == "/" {
            return Err(VfsError::AlreadyExists("/".to_owned()));
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }
        let (parent_ino, name, _) = guard.resolve_parent(rel)?;
        let exists = match guard.inodes.get(&parent_ino).map(|n| &n.data) {
            Some(InodeData::Dir(children)) => children.contains_key(&name),
            _ => return Err(VfsError::NotADirectory(rel.to_string())),
        };
        if exists {
            return Err(VfsError::AlreadyExists(rel.to_string()));
        }
        let now = now_ns();
        let new_ino = guard.alloc_ino()?;
        let effective_mode = if mode == 0 { 0o755 } else { mode & 0o7777 };
        guard.inodes.insert(
            new_ino,
            MemoryInode {
                ino: new_ino,
                mode: effective_mode,
                uid: 0,
                gid: 0,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                nlink: 2,
                open_handles: 0,
                data: InodeData::Dir(BTreeMap::new()),
            },
        );
        let parent_node = guard
            .inodes
            .get_mut(&parent_ino)
            .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
        parent_node.mtime_ns = now;
        parent_node.ctime_ns = now;
        if let InodeData::Dir(children) = &mut parent_node.data {
            children.insert(name, new_ino);
        }
        Ok(())
    }

    fn unlink(&self, rel: &VfsPath) -> Result<(), VfsError> {
        if rel.as_str() == "/" {
            return Err(VfsError::IsADirectory("/".to_owned()));
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }
        let (ino, parent_opt, _) = guard.resolve_path(rel, false)?;
        let Some((parent_ino, name)) = parent_opt else {
            return Err(VfsError::IsADirectory(rel.to_string()));
        };
        let is_dir = matches!(
            guard.inodes.get(&ino).map(|n| &n.data),
            Some(InodeData::Dir(_))
        );
        if is_dir {
            return Err(VfsError::IsADirectory(rel.to_string()));
        }
        let now = now_ns();
        if let Some(parent_node) = guard.inodes.get_mut(&parent_ino) {
            parent_node.mtime_ns = now;
            parent_node.ctime_ns = now;
            if let InodeData::Dir(children) = &mut parent_node.data {
                children.remove(&name);
            }
        }
        if let Some(node) = guard.inodes.get_mut(&ino) {
            node.nlink = node.nlink.saturating_sub(1);
            node.ctime_ns = now;
        }
        guard.maybe_gc_inode(ino);
        Ok(())
    }

    fn rmdir(&self, rel: &VfsPath) -> Result<(), VfsError> {
        if rel.as_str() == "/" {
            return Err(VfsError::PermissionDenied(
                "cannot remove root directory".to_owned(),
            ));
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }
        let (ino, parent_opt, _) = guard.resolve_path(rel, false)?;
        let Some((parent_ino, name)) = parent_opt else {
            return Err(VfsError::PermissionDenied(
                "cannot remove root directory".to_owned(),
            ));
        };
        let node = guard
            .inodes
            .get(&ino)
            .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
        let InodeData::Dir(children) = &node.data else {
            return Err(VfsError::NotADirectory(rel.to_string()));
        };
        if !children.is_empty() {
            return Err(VfsError::DirectoryNotEmpty(rel.to_string()));
        }
        let now = now_ns();
        if let Some(parent_node) = guard.inodes.get_mut(&parent_ino) {
            parent_node.mtime_ns = now;
            parent_node.ctime_ns = now;
            if let InodeData::Dir(p_children) = &mut parent_node.data {
                p_children.remove(&name);
            }
        }
        if let Some(dir_node) = guard.inodes.get_mut(&ino) {
            dir_node.nlink = 0;
        }
        guard.maybe_gc_inode(ino);
        Ok(())
    }

    fn rename(&self, from: &VfsPath, to: &VfsPath) -> Result<(), VfsError> {
        if from.as_str() == "/" || to.as_str() == "/" {
            return Err(VfsError::InvalidInput(
                "cannot rename root directory".to_owned(),
            ));
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }
        let (from_ino, from_parent_opt, _) = guard.resolve_path(from, false)?;
        let Some((from_parent_ino, from_name)) = from_parent_opt else {
            return Err(VfsError::InvalidInput(
                "cannot rename root directory".to_owned(),
            ));
        };
        let (to_parent_ino, to_name, _) = guard.resolve_parent(to)?;
        if from_parent_ino == to_parent_ino && from_name == to_name {
            return Ok(());
        }

        let from_is_dir = matches!(
            guard.inodes.get(&from_ino).map(|n| &n.data),
            Some(InodeData::Dir(_))
        );
        if from_is_dir && guard.is_ancestor(from_ino, to_parent_ino) {
            return Err(VfsError::InvalidInput(
                "cannot rename directory into a subdirectory of itself".to_owned(),
            ));
        }

        let existing_to_ino = match guard.inodes.get(&to_parent_ino).map(|n| &n.data) {
            Some(InodeData::Dir(children)) => children.get(&to_name).copied(),
            _ => return Err(VfsError::NotADirectory(to.to_string())),
        };

        if let Some(dest_ino) = existing_to_ino {
            if dest_ino == from_ino {
                // Hardlink alias rename is a no-op in POSIX
                return Ok(());
            }
            let dest_node = guard
                .inodes
                .get(&dest_ino)
                .ok_or_else(|| VfsError::NotFound(to.to_string()))?;
            match (&dest_node.data, from_is_dir) {
                (InodeData::Dir(dest_children), true) => {
                    if !dest_children.is_empty() {
                        return Err(VfsError::DirectoryNotEmpty(to.to_string()));
                    }
                }
                (InodeData::Dir(_), false) => {
                    return Err(VfsError::IsADirectory(to.to_string()));
                }
                (_, true) => {
                    return Err(VfsError::NotADirectory(to.to_string()));
                }
                (_, false) => {}
            }
        }

        let now = now_ns();
        if let Some(from_parent) = guard.inodes.get_mut(&from_parent_ino) {
            from_parent.mtime_ns = now;
            from_parent.ctime_ns = now;
            if let InodeData::Dir(children) = &mut from_parent.data {
                children.remove(&from_name);
            }
        }
        if let Some(to_parent) = guard.inodes.get_mut(&to_parent_ino) {
            to_parent.mtime_ns = now;
            to_parent.ctime_ns = now;
            if let InodeData::Dir(children) = &mut to_parent.data {
                children.insert(to_name, from_ino);
            }
        }
        if let Some(moved) = guard.inodes.get_mut(&from_ino) {
            moved.ctime_ns = now;
        }
        if let Some(dest_ino) = existing_to_ino {
            if let Some(dest_node) = guard.inodes.get_mut(&dest_ino) {
                if matches!(dest_node.data, InodeData::Dir(_)) {
                    dest_node.nlink = 0;
                } else {
                    dest_node.nlink = dest_node.nlink.saturating_sub(1);
                }
                dest_node.ctime_ns = now;
            }
            guard.maybe_gc_inode(dest_ino);
        }
        Ok(())
    }

    fn link(&self, existing: &VfsPath, new_link: &VfsPath) -> Result<(), VfsError> {
        if new_link.as_str() == "/" {
            return Err(VfsError::AlreadyExists("/".to_owned()));
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }
        let (target_ino, _, _) = guard.resolve_path(existing, false)?;
        let is_dir = matches!(
            guard.inodes.get(&target_ino).map(|n| &n.data),
            Some(InodeData::Dir(_))
        );
        if is_dir {
            return Err(VfsError::PermissionDenied(
                "cannot create hard link to directory".to_owned(),
            ));
        }
        let (parent_ino, name, _) = guard.resolve_parent(new_link)?;
        let already_exists = match guard.inodes.get(&parent_ino).map(|n| &n.data) {
            Some(InodeData::Dir(children)) => children.contains_key(&name),
            _ => return Err(VfsError::NotADirectory(new_link.to_string())),
        };
        if already_exists {
            return Err(VfsError::AlreadyExists(new_link.to_string()));
        }

        let now = now_ns();
        if let Some(target_node) = guard.inodes.get_mut(&target_ino) {
            target_node.nlink = target_node.nlink.saturating_add(1);
            target_node.ctime_ns = now;
        }
        if let Some(parent_node) = guard.inodes.get_mut(&parent_ino) {
            parent_node.mtime_ns = now;
            parent_node.ctime_ns = now;
            if let InodeData::Dir(children) = &mut parent_node.data {
                children.insert(name, target_ino);
            }
        }
        Ok(())
    }

    fn symlink(&self, target: &str, link: &VfsPath) -> Result<(), VfsError> {
        if link.as_str() == "/" {
            return Err(VfsError::AlreadyExists("/".to_owned()));
        }
        if target.is_empty() || target.contains('\0') {
            return Err(VfsError::InvalidInput("invalid symlink target".to_owned()));
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }
        let (parent_ino, name, _) = guard.resolve_parent(link)?;
        let already_exists = match guard.inodes.get(&parent_ino).map(|n| &n.data) {
            Some(InodeData::Dir(children)) => children.contains_key(&name),
            _ => return Err(VfsError::NotADirectory(link.to_string())),
        };
        if already_exists {
            return Err(VfsError::AlreadyExists(link.to_string()));
        }

        guard.check_byte_delta(target.len() as u64)?;
        let new_ino = guard.alloc_ino()?;
        let now = now_ns();
        guard.used_bytes += target.len() as u64;
        guard.inodes.insert(
            new_ino,
            MemoryInode {
                ino: new_ino,
                mode: 0o777,
                uid: 0,
                gid: 0,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                nlink: 1,
                open_handles: 0,
                data: InodeData::Symlink(target.to_owned()),
            },
        );
        if let Some(parent_node) = guard.inodes.get_mut(&parent_ino) {
            parent_node.mtime_ns = now;
            parent_node.ctime_ns = now;
            if let InodeData::Dir(children) = &mut parent_node.data {
                children.insert(name, new_ino);
            }
        }
        Ok(())
    }

    fn readlink(&self, rel: &VfsPath) -> Result<String, VfsError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        let (ino, _, _) = guard.resolve_path(rel, false)?;
        let node = guard
            .inodes
            .get(&ino)
            .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
        match &node.data {
            InodeData::Symlink(target) => Ok(target.clone()),
            _ => Err(VfsError::InvalidInput(format!("not a symlink: {rel}"))),
        }
    }

    fn set_mode(&self, rel: &VfsPath, mode: u32) -> Result<(), VfsError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }
        let (ino, _, _) = guard.resolve_path(rel, true)?;
        let node = guard
            .inodes
            .get_mut(&ino)
            .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
        node.mode = mode & 0o7777;
        node.ctime_ns = now_ns();
        Ok(())
    }

    fn set_owner(&self, rel: &VfsPath, uid: u32, gid: u32) -> Result<(), VfsError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }
        let (ino, _, _) = guard.resolve_path(rel, true)?;
        let node = guard
            .inodes
            .get_mut(&ino)
            .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
        node.uid = uid;
        node.gid = gid;
        node.ctime_ns = now_ns();
        Ok(())
    }

    fn set_times(
        &self,
        rel: &VfsPath,
        atime_ns: Option<i64>,
        mtime_ns: Option<i64>,
    ) -> Result<(), VfsError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }
        let (ino, _, _) = guard.resolve_path(rel, true)?;
        let node = guard
            .inodes
            .get_mut(&ino)
            .ok_or_else(|| VfsError::NotFound(rel.to_string()))?;
        if let Some(a) = atime_ns {
            node.atime_ns = a;
        }
        if let Some(m) = mtime_ns {
            node.mtime_ns = m;
        }
        node.ctime_ns = now_ns();
        Ok(())
    }

    fn statvfs(&self) -> Result<StatVfs, VfsError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        let bsize = 4096u64;
        let blocks = guard.max_bytes.div_ceil(bsize);
        let used_blocks = guard.used_bytes.div_ceil(bsize);
        let bfree = blocks.saturating_sub(used_blocks);
        let files = guard.max_inodes;
        let ffree = files.saturating_sub(guard.inodes.len() as u64);
        Ok(StatVfs {
            bsize,
            blocks,
            bfree,
            bavail: bfree,
            files,
            ffree,
            fs_type: guard.fs_type.clone(),
        })
    }

    fn is_readonly(&self) -> bool {
        self.state.read().map(|g| g.readonly).unwrap_or(false)
    }
}

struct MemoryFile {
    state: Arc<RwLock<MemoryState>>,
    ino: u64,
    pos: u64,
    can_read: bool,
    can_write: bool,
    append: bool,
}

impl Drop for MemoryFile {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.write() {
            if let Some(node) = guard.inodes.get_mut(&self.ino) {
                node.open_handles = node.open_handles.saturating_sub(1);
            }
            guard.maybe_gc_inode(self.ino);
        }
    }
}

impl VfsFile for MemoryFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        if !self.can_read {
            return Err(VfsError::BadFd("file not opened for reading".to_owned()));
        }
        let guard = self
            .state
            .read()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        let node = guard
            .inodes
            .get(&self.ino)
            .ok_or_else(|| VfsError::BadFd("stale inode".to_owned()))?;
        let InodeData::File(data) = &node.data else {
            return Err(VfsError::IsADirectory("cannot read directory".to_owned()));
        };
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        if off >= data.len() || buf.is_empty() {
            return Ok(0);
        }
        let avail = data.len() - off;
        let to_copy = avail.min(buf.len());
        buf[..to_copy].copy_from_slice(&data[off..off + to_copy]);
        Ok(to_copy)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        if !self.can_write {
            return Err(VfsError::BadFd("file not opened for writing".to_owned()));
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }
        let current_len = {
            let node = guard
                .inodes
                .get(&self.ino)
                .ok_or_else(|| VfsError::BadFd("stale inode".to_owned()))?;
            match &node.data {
                InodeData::File(data) => data.len(),
                InodeData::Dir(_) => {
                    return Err(VfsError::IsADirectory("cannot write directory".to_owned()));
                }
                _ => return Err(VfsError::InvalidInput("cannot write to node".to_owned())),
            }
        };
        let off = usize::try_from(offset)
            .map_err(|_| VfsError::NoSpace("write offset exceeds addressable memory".to_owned()))?;
        let end = off
            .checked_add(buf.len())
            .ok_or_else(|| VfsError::NoSpace("write length overflow".to_owned()))?;
        if end > current_len {
            let delta = (end - current_len) as u64;
            guard.check_byte_delta(delta)?;
            guard.used_bytes += delta;
        }
        let now = now_ns();
        let node = guard
            .inodes
            .get_mut(&self.ino)
            .ok_or_else(|| VfsError::BadFd("stale inode".to_owned()))?;
        if let InodeData::File(data) = &mut node.data {
            if end > data.len() {
                data.resize(end, 0);
            }
            data[off..end].copy_from_slice(buf);
        }
        node.mtime_ns = now;
        node.ctime_ns = now;
        Ok(buf.len())
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, VfsError> {
        let n = self.read_at(self.pos, buf)?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, VfsError> {
        if !self.can_write {
            return Err(VfsError::BadFd("file not opened for writing".to_owned()));
        }
        let write_offset = if self.append {
            let guard = self
                .state
                .read()
                .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
            let node = guard
                .inodes
                .get(&self.ino)
                .ok_or_else(|| VfsError::BadFd("stale inode".to_owned()))?;
            node.data.payload_len()
        } else {
            self.pos
        };
        let n = self.write_at(write_offset, buf)?;
        self.pos = write_offset.saturating_add(n as u64);
        Ok(n)
    }

    fn seek(&mut self, offset: SeekFrom) -> Result<u64, VfsError> {
        let len = self.metadata()?.len;
        let new_pos: i128 = match offset {
            SeekFrom::Start(pos) => i128::from(pos),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
            SeekFrom::End(delta) => i128::from(len) + i128::from(delta),
        };
        if new_pos < 0 {
            return Err(VfsError::InvalidInput(
                "cannot seek before start of file".to_owned(),
            ));
        }
        let clamped = u64::try_from(new_pos)
            .map_err(|_| VfsError::InvalidInput("seek offset overflow".to_owned()))?;
        self.pos = clamped;
        Ok(clamped)
    }

    fn set_len(&self, size: u64) -> Result<(), VfsError> {
        if !self.can_write {
            return Err(VfsError::BadFd("file not opened for writing".to_owned()));
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        if guard.readonly {
            return Err(VfsError::ReadOnly("MemoryMount is read-only".to_owned()));
        }
        let current_len = {
            let node = guard
                .inodes
                .get(&self.ino)
                .ok_or_else(|| VfsError::BadFd("stale inode".to_owned()))?;
            match &node.data {
                InodeData::File(data) => data.len() as u64,
                InodeData::Dir(_) => {
                    return Err(VfsError::IsADirectory(
                        "cannot truncate directory".to_owned(),
                    ));
                }
                _ => return Err(VfsError::InvalidInput("cannot truncate node".to_owned())),
            }
        };
        let target_usize = usize::try_from(size).map_err(|_| {
            VfsError::NoSpace("requested length exceeds addressable memory".to_owned())
        })?;
        if size > current_len {
            let delta = size - current_len;
            guard.check_byte_delta(delta)?;
            guard.used_bytes += delta;
        } else {
            guard.used_bytes = guard.used_bytes.saturating_sub(current_len - size);
        }
        let now = now_ns();
        let node = guard
            .inodes
            .get_mut(&self.ino)
            .ok_or_else(|| VfsError::BadFd("stale inode".to_owned()))?;
        if let InodeData::File(data) = &mut node.data {
            data.resize(target_usize, 0);
        }
        node.mtime_ns = now;
        node.ctime_ns = now;
        Ok(())
    }

    fn metadata(&self) -> Result<Metadata, VfsError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VfsError::Io("memory mount lock poisoned".to_owned()))?;
        let node = guard
            .inodes
            .get(&self.ino)
            .ok_or_else(|| VfsError::BadFd("stale inode".to_owned()))?;
        Ok(node.to_metadata(guard.readonly))
    }

    fn flush(&self) -> Result<(), VfsError> {
        Ok(())
    }
}

/// Read-only in-memory byte buffer file handle shared by synthetic mounts (`/proc`, `/sys`, `/dev`).
pub(crate) struct ReadOnlyBytesFile {
    data: Vec<u8>,
    meta: Metadata,
    pos: u64,
}

impl ReadOnlyBytesFile {
    pub(crate) fn new(data: Vec<u8>, mut meta: Metadata) -> Self {
        meta.len = data.len() as u64;
        Self { data, meta, pos: 0 }
    }
}

impl VfsFile for ReadOnlyBytesFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        if off >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let to_copy = (self.data.len() - off).min(buf.len());
        buf[..to_copy].copy_from_slice(&self.data[off..off + to_copy]);
        Ok(to_copy)
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly("file is read-only".to_owned()))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, VfsError> {
        let n = self.read_at(self.pos, buf)?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }

    fn write(&mut self, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly("file is read-only".to_owned()))
    }

    fn seek(&mut self, offset: SeekFrom) -> Result<u64, VfsError> {
        let len = self.data.len() as u64;
        let next: i128 = match offset {
            SeekFrom::Start(p) => i128::from(p),
            SeekFrom::Current(d) => i128::from(self.pos) + i128::from(d),
            SeekFrom::End(d) => i128::from(len) + i128::from(d),
        };
        if next < 0 {
            return Err(VfsError::InvalidInput(
                "cannot seek before start of file".to_owned(),
            ));
        }
        let pos = u64::try_from(next)
            .map_err(|_| VfsError::InvalidInput("seek offset overflow".to_owned()))?;
        self.pos = pos;
        Ok(pos)
    }

    fn set_len(&self, _size: u64) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("file is read-only".to_owned()))
    }

    fn metadata(&self) -> Result<Metadata, VfsError> {
        Ok(self.meta.clone())
    }

    fn flush(&self) -> Result<(), VfsError> {
        Ok(())
    }
}

fn export_tree(
    state: &MemoryState,
    ino: u64,
    path: &VfsPath,
    entries: &mut BTreeMap<String, Vec<u8>>,
) {
    let Some(node) = state.inodes.get(&ino) else {
        return;
    };
    entries.insert(path.as_str().to_owned(), encode_snapshot_entry(node));
    if let InodeData::Dir(children) = &node.data {
        for (name, &child_ino) in children {
            if let Ok(child_path) = path.push_segment(name) {
                export_tree(state, child_ino, &child_path, entries);
            }
        }
    }
}

struct DecodedEntry {
    file_type: FileType,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    atime_ns: i64,
    mtime_ns: i64,
    ctime_ns: i64,
    payload: Vec<u8>,
}

fn encode_snapshot_entry(node: &MemoryInode) -> Vec<u8> {
    let type_tag: u8 = match node.data.file_type() {
        FileType::File => 0,
        FileType::Dir => 1,
        FileType::Symlink => 2,
        FileType::CharDevice => 3,
        FileType::Fifo => 4,
        FileType::BlockDevice => 5,
    };
    let payload: &[u8] = match &node.data {
        InodeData::File(b) => b.as_slice(),
        InodeData::Symlink(s) => s.as_bytes(),
        _ => &[],
    };
    let mut out = Vec::with_capacity(57 + payload.len());
    out.extend_from_slice(&SNAPSHOT_MAGIC);
    out.push(type_tag);
    out.extend_from_slice(&node.ino.to_le_bytes());
    out.extend_from_slice(&node.mode.to_le_bytes());
    out.extend_from_slice(&node.uid.to_le_bytes());
    out.extend_from_slice(&node.gid.to_le_bytes());
    out.extend_from_slice(&node.atime_ns.to_le_bytes());
    out.extend_from_slice(&node.mtime_ns.to_le_bytes());
    out.extend_from_slice(&node.ctime_ns.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_snapshot_entry(raw: &[u8]) -> Result<DecodedEntry, VfsError> {
    if raw.len() < 57 || raw[..4] != SNAPSHOT_MAGIC {
        return Err(VfsError::InvalidInput(
            "corrupt VfsSnapshot entry header".to_owned(),
        ));
    }
    let file_type = match raw[4] {
        0 => FileType::File,
        1 => FileType::Dir,
        2 => FileType::Symlink,
        3 => FileType::CharDevice,
        4 => FileType::Fifo,
        5 => FileType::BlockDevice,
        other => {
            return Err(VfsError::InvalidInput(format!(
                "invalid VfsSnapshot file type tag: {other}"
            )));
        }
    };
    let ino = read_u64(raw, 5)?;
    let mode = read_u32(raw, 13)?;
    let uid = read_u32(raw, 17)?;
    let gid = read_u32(raw, 21)?;
    let atime_ns = read_i64(raw, 25)?;
    let mtime_ns = read_i64(raw, 33)?;
    let ctime_ns = read_i64(raw, 41)?;
    let payload_len = read_u64(raw, 49)?;
    let payload_len_usize = usize::try_from(payload_len)
        .map_err(|_| VfsError::InvalidInput("snapshot payload length overflow".to_owned()))?;
    if raw.len() != 57 + payload_len_usize {
        return Err(VfsError::InvalidInput(
            "snapshot payload length mismatch".to_owned(),
        ));
    }
    Ok(DecodedEntry {
        file_type,
        ino,
        mode,
        uid,
        gid,
        atime_ns,
        mtime_ns,
        ctime_ns,
        payload: raw[57..].to_vec(),
    })
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, VfsError> {
    let slice: [u8; 4] = buf
        .get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| VfsError::InvalidInput("truncated snapshot u32".to_owned()))?;
    Ok(u32::from_le_bytes(slice))
}

fn read_u64(buf: &[u8], off: usize) -> Result<u64, VfsError> {
    let slice: [u8; 8] = buf
        .get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| VfsError::InvalidInput("truncated snapshot u64".to_owned()))?;
    Ok(u64::from_le_bytes(slice))
}

fn read_i64(buf: &[u8], off: usize) -> Result<i64, VfsError> {
    let slice: [u8; 8] = buf
        .get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| VfsError::InvalidInput("truncated snapshot i64".to_owned()))?;
    Ok(i64::from_le_bytes(slice))
}
