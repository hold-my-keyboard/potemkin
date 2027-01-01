use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::UNIX_EPOCH;

use crate::memory::now_ns;
use crate::{
    DirEntry, FileType, MAX_SYMLINK_DEPTH, Metadata, OpenFlags, StatVfs, VfsError, VfsFile,
    VfsMount, VfsPath,
};

/// Access mode for a host directory mounted into the sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostMountMode {
    ReadOnly,
    ReadWrite,
}

#[derive(Clone, Debug, Default)]
struct SidecarMeta {
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    atime_ns: Option<i64>,
    mtime_ns: Option<i64>,
    ctime_ns: Option<i64>,
}

#[derive(Clone, Debug)]
struct VirtualSymlink {
    target: String,
    ino: u64,
    meta: SidecarMeta,
}

#[derive(Debug)]
struct HostSidecar {
    default_uid: u32,
    default_gid: u32,
    meta_overrides: BTreeMap<VfsPath, SidecarMeta>,
    virtual_symlinks: BTreeMap<VfsPath, VirtualSymlink>,
    next_virtual_ino: u64,
}

impl HostSidecar {
    fn new(default_uid: u32, default_gid: u32) -> Self {
        Self {
            default_uid,
            default_gid,
            meta_overrides: BTreeMap::new(),
            virtual_symlinks: BTreeMap::new(),
            next_virtual_ino: 1u64 << 62,
        }
    }

    fn alloc_virtual_ino(&mut self) -> u64 {
        let ino = self.next_virtual_ino;
        self.next_virtual_ino = self.next_virtual_ino.saturating_add(1);
        ino
    }
}

/// Capability-confined host directory mount backed by `cap_std::fs_utf8::Dir` (Phase 1 `P1.3`).
#[derive(Debug)]
pub struct HostMount {
    root: cap_std::fs_utf8::Dir,
    mode: HostMountMode,
    sidecar: Arc<RwLock<HostSidecar>>,
}

impl HostMount {
    /// Wrap an already-opened capability directory handle.
    pub fn new(root: cap_std::fs_utf8::Dir, mode: HostMountMode) -> Self {
        let (default_uid, default_gid) = match mode {
            HostMountMode::ReadOnly => (0, 0),
            HostMountMode::ReadWrite => (1000, 1000),
        };
        Self {
            root,
            mode,
            sidecar: Arc::new(RwLock::new(HostSidecar::new(default_uid, default_gid))),
        }
    }

    /// Open a host directory path as a confined [`HostMount`].
    pub fn open_path(path: &Path, mode: HostMountMode) -> Result<Self, VfsError> {
        let raw_dir = cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority())?;
        let dir = cap_std::fs_utf8::Dir::from_cap_std(raw_dir);
        Ok(Self::new(dir, mode))
    }

    /// Override the default virtual UID and GID reported for host entries without sidecar overrides.
    pub fn with_default_owner(self, uid: u32, gid: u32) -> Self {
        if let Ok(mut guard) = self.sidecar.write() {
            guard.default_uid = uid;
            guard.default_gid = gid;
        }
        self
    }

    /// Return the configured mount access mode.
    pub fn mode(&self) -> HostMountMode {
        self.mode
    }

    fn require_writable(&self) -> Result<(), VfsError> {
        if self.is_readonly() {
            return Err(VfsError::ReadOnly(
                "HostMount is mounted read-only".to_owned(),
            ));
        }
        Ok(())
    }

    fn rel_to_cap(rel: &VfsPath) -> &str {
        if rel.as_str() == "/" {
            "."
        } else {
            rel.as_str().trim_start_matches('/')
        }
    }

    fn resolve_within_mount(base_parent: &VfsPath, target: &str) -> Result<VfsPath, VfsError> {
        if target.is_empty()
            || target.contains('\0')
            || target.contains('\\')
            || target.starts_with('/')
            || target.starts_with("//")
        {
            return Err(VfsError::AccessDenied(format!(
                "symlink target escapes HostMount boundary: {target}"
            )));
        }
        let bytes = target.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(VfsError::AccessDenied(format!(
                "symlink target escapes HostMount boundary: {target}"
            )));
        }
        let mut stack: Vec<String> = base_parent.segments().map(str::to_owned).collect();
        for seg in target.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if stack.pop().is_none() {
                        return Err(VfsError::AccessDenied(format!(
                            "symlink target escapes HostMount boundary: {target}"
                        )));
                    }
                }
                other => {
                    if other.len() > 255 {
                        return Err(VfsError::NameTooLong(other.to_owned()));
                    }
                    stack.push(other.to_owned());
                }
            }
        }
        if stack.is_empty() {
            Ok(VfsPath::root())
        } else {
            VfsPath::new(&format!("/{}", stack.join("/")))
        }
    }

    /// Resolve `rel` component-by-component within `HostMount`, honoring both host symlinks
    /// (confining them strictly inside `self.root`) and Windows virtual fallback symlinks.
    fn resolve_path(&self, rel: &VfsPath, follow_final: bool) -> Result<VfsPath, VfsError> {
        let sidecar = self
            .sidecar
            .read()
            .map_err(|_| VfsError::Io("host sidecar lock poisoned".to_owned()))?;
        let mut current = rel.clone();
        let mut depth = 0usize;

        'restart: loop {
            let segments: Vec<&str> = current.segments().collect();
            if segments.is_empty() {
                return Ok(VfsPath::root());
            }
            let mut cur_path = VfsPath::root();
            for (idx, seg) in segments.iter().enumerate() {
                let is_last = idx + 1 == segments.len();
                let next_path = cur_path.push_segment(seg)?;

                if let Some(vsym) = sidecar.virtual_symlinks.get(&next_path) {
                    if !is_last || follow_final {
                        depth += 1;
                        if depth > MAX_SYMLINK_DEPTH {
                            return Err(VfsError::SymlinkLoop(rel.to_string()));
                        }
                        let mut target_path = Self::resolve_within_mount(&cur_path, &vsym.target)?;
                        for rem in &segments[idx + 1..] {
                            target_path = target_path.push_segment(rem)?;
                        }
                        current = target_path;
                        continue 'restart;
                    }
                    return Ok(next_path);
                }

                let cap_rel = Self::rel_to_cap(&next_path);
                let meta = self.root.symlink_metadata(cap_rel).map_err(map_cap_err)?;
                if meta.file_type().is_symlink() && (!is_last || follow_final) {
                    depth += 1;
                    if depth > MAX_SYMLINK_DEPTH {
                        return Err(VfsError::SymlinkLoop(rel.to_string()));
                    }
                    let link_target = self.root.read_link_contents(cap_rel).map_err(map_cap_err)?;
                    let mut target_path =
                        Self::resolve_within_mount(&cur_path, link_target.as_str())?;
                    for rem in &segments[idx + 1..] {
                        target_path = target_path.push_segment(rem)?;
                    }
                    current = target_path;
                    continue 'restart;
                }

                cur_path = next_path;
            }
            return Ok(cur_path);
        }
    }

    fn resolve_parent(&self, rel: &VfsPath) -> Result<(VfsPath, String, VfsPath), VfsError> {
        let Some(parent) = rel.parent() else {
            return Err(VfsError::InvalidInput("root has no parent".to_owned()));
        };
        let Some(name) = rel.file_name() else {
            return Err(VfsError::InvalidInput("missing file name".to_owned()));
        };
        let resolved_parent = self.resolve_path(&parent, true)?;
        let parent_meta = self.stat_resolved(&resolved_parent)?;
        if parent_meta.file_type != FileType::Dir {
            return Err(VfsError::NotADirectory(resolved_parent.to_string()));
        }
        let resolved_full = resolved_parent.push_segment(name)?;
        Ok((resolved_parent, name.to_owned(), resolved_full))
    }

    fn resolve_create_target(&self, rel: &VfsPath) -> Result<VfsPath, VfsError> {
        let sidecar = self
            .sidecar
            .read()
            .map_err(|_| VfsError::Io("host sidecar lock poisoned".to_owned()))?;
        let mut current = rel.clone();
        let mut depth = 0usize;

        'restart: loop {
            let segments: Vec<&str> = current.segments().collect();
            if segments.is_empty() {
                return Err(VfsError::IsADirectory("/".to_owned()));
            }
            let mut cur_path = VfsPath::root();
            for (idx, seg) in segments.iter().enumerate() {
                let is_last = idx + 1 == segments.len();
                let next_path = cur_path.push_segment(seg)?;

                if let Some(vsym) = sidecar.virtual_symlinks.get(&next_path) {
                    depth += 1;
                    if depth > MAX_SYMLINK_DEPTH {
                        return Err(VfsError::SymlinkLoop(rel.to_string()));
                    }
                    let mut target_path = Self::resolve_within_mount(&cur_path, &vsym.target)?;
                    for rem in &segments[idx + 1..] {
                        target_path = target_path.push_segment(rem)?;
                    }
                    current = target_path;
                    continue 'restart;
                }

                let cap_rel = Self::rel_to_cap(&next_path);
                match self.root.symlink_metadata(cap_rel) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            depth += 1;
                            if depth > MAX_SYMLINK_DEPTH {
                                return Err(VfsError::SymlinkLoop(rel.to_string()));
                            }
                            let link_target =
                                self.root.read_link_contents(cap_rel).map_err(map_cap_err)?;
                            let mut target_path =
                                Self::resolve_within_mount(&cur_path, link_target.as_str())?;
                            for rem in &segments[idx + 1..] {
                                target_path = target_path.push_segment(rem)?;
                            }
                            current = target_path;
                            continue 'restart;
                        }
                        if is_last {
                            return Err(VfsError::AlreadyExists(next_path.to_string()));
                        }
                        if !meta.is_dir() {
                            return Err(VfsError::NotADirectory(next_path.to_string()));
                        }
                        cur_path = next_path;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound && is_last => {
                        return Ok(next_path);
                    }
                    Err(e) => return Err(map_cap_err(e)),
                }
            }
        }
    }

    fn stat_resolved(&self, resolved: &VfsPath) -> Result<Metadata, VfsError> {
        let sidecar = self
            .sidecar
            .read()
            .map_err(|_| VfsError::Io("host sidecar lock poisoned".to_owned()))?;
        if let Some(vsym) = sidecar.virtual_symlinks.get(resolved) {
            let now = now_ns();
            return Ok(Metadata {
                file_type: FileType::Symlink,
                len: vsym.target.len() as u64,
                mode: vsym.meta.mode.unwrap_or(0o777),
                uid: vsym.meta.uid.unwrap_or(sidecar.default_uid),
                gid: vsym.meta.gid.unwrap_or(sidecar.default_gid),
                readonly: self.is_readonly(),
                atime_ns: vsym.meta.atime_ns.unwrap_or(now),
                mtime_ns: vsym.meta.mtime_ns.unwrap_or(now),
                ctime_ns: vsym.meta.ctime_ns.unwrap_or(now),
                ino: vsym.ino,
                nlink: 1,
            });
        }
        let cap_rel = Self::rel_to_cap(resolved);
        let raw_meta = if resolved.as_str() == "/" {
            self.root.dir_metadata().map_err(map_cap_err)?
        } else {
            self.root.symlink_metadata(cap_rel).map_err(map_cap_err)?
        };
        Ok(build_metadata(
            resolved,
            &raw_meta,
            &sidecar,
            self.is_readonly(),
        ))
    }

    fn entry_exists(&self, resolved: &VfsPath) -> Result<bool, VfsError> {
        let sidecar = self
            .sidecar
            .read()
            .map_err(|_| VfsError::Io("host sidecar lock poisoned".to_owned()))?;
        if sidecar.virtual_symlinks.contains_key(resolved) {
            return Ok(true);
        }
        if resolved.as_str() == "/" {
            return Ok(true);
        }
        match self.root.symlink_metadata(Self::rel_to_cap(resolved)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(map_cap_err(e)),
        }
    }
}

impl VfsMount for HostMount {
    fn open(&self, rel: &VfsPath, flags: OpenFlags) -> Result<Box<dyn VfsFile>, VfsError> {
        if flags.write || flags.create || flags.create_new || flags.truncate || flags.append {
            self.require_writable()?;
        }

        if flags.create_new {
            let (_, _, resolved_target) = self.resolve_parent(rel)?;
            if self.entry_exists(&resolved_target)? {
                return Err(VfsError::AlreadyExists(rel.to_string()));
            }
        }

        let resolved = match self.resolve_path(rel, true) {
            Ok(p) => {
                if flags.create_new {
                    return Err(VfsError::AlreadyExists(rel.to_string()));
                }
                p
            }
            Err(VfsError::NotFound(_)) if flags.create || flags.create_new => {
                let target = self.resolve_create_target(rel)?;
                if self.entry_exists(&target)? {
                    return Err(VfsError::AlreadyExists(rel.to_string()));
                }
                target
            }
            Err(err) => return Err(err),
        };

        let mut existed = self.entry_exists(&resolved)?;
        if existed {
            let meta = self.stat_resolved(&resolved)?;
            if meta.file_type == FileType::Dir {
                if flags.write || flags.truncate || flags.append || flags.create || flags.create_new
                {
                    return Err(VfsError::IsADirectory(rel.to_string()));
                }
                return Ok(Box::new(HostDirHandle {
                    meta,
                    can_read: flags.read,
                }));
            }
        } else if !flags.create && !flags.create_new {
            return Err(VfsError::NotFound(rel.to_string()));
        }

        let mut opts = cap_std::fs::OpenOptions::new();
        opts.read(flags.read);
        opts.write(flags.write || flags.append);
        opts.create(flags.create);
        opts.create_new(flags.create_new);
        opts.truncate(flags.truncate && (flags.write || flags.append));

        let file = self
            .root
            .open_with(Self::rel_to_cap(&resolved), &opts)
            .map_err(map_cap_err)?;

        if !existed {
            existed = true;
            if let Ok(mut sidecar) = self.sidecar.write() {
                let now = now_ns();
                let effective_mode = if flags.mode == 0 {
                    0o644
                } else {
                    flags.mode & 0o7777
                };
                let (uid, gid) = (sidecar.default_uid, sidecar.default_gid);
                sidecar.meta_overrides.insert(
                    resolved.clone(),
                    SidecarMeta {
                        mode: Some(effective_mode),
                        uid: Some(uid),
                        gid: Some(gid),
                        atime_ns: Some(now),
                        mtime_ns: Some(now),
                        ctime_ns: Some(now),
                    },
                );
            }
        } else if flags.truncate
            && (flags.write || flags.append)
            && let Ok(mut sidecar) = self.sidecar.write()
        {
            let now = now_ns();
            let entry = sidecar.meta_overrides.entry(resolved.clone()).or_default();
            entry.mtime_ns = Some(now);
            entry.ctime_ns = Some(now);
        }
        let _ = existed;

        Ok(Box::new(HostFile {
            inner: Mutex::new(HostFileInner { file, pos: 0 }),
            path: resolved,
            sidecar: Arc::clone(&self.sidecar),
            can_read: flags.read,
            can_write: flags.write || flags.append,
            append: flags.append,
            readonly_mount: self.is_readonly(),
        }))
    }

    fn stat(&self, rel: &VfsPath, follow_symlinks: bool) -> Result<Metadata, VfsError> {
        let resolved = self.resolve_path(rel, follow_symlinks)?;
        self.stat_resolved(&resolved)
    }

    fn read_dir(&self, rel: &VfsPath) -> Result<Vec<DirEntry>, VfsError> {
        let resolved = self.resolve_path(rel, true)?;
        let meta = self.stat_resolved(&resolved)?;
        if meta.file_type != FileType::Dir {
            return Err(VfsError::NotADirectory(rel.to_string()));
        }

        let mut entries_map: BTreeMap<String, DirEntry> = BTreeMap::new();
        let dir_iter = self
            .root
            .read_dir(Self::rel_to_cap(&resolved))
            .map_err(map_cap_err)?;
        for entry_res in dir_iter {
            let entry = entry_res.map_err(map_cap_err)?;
            let name = entry.file_name().map_err(map_cap_err)?;
            let ft = entry.file_type().map_err(map_cap_err)?;
            let file_type = map_cap_file_type(ft);
            let child_path = resolved.push_segment(&name)?;
            let ino = entry
                .metadata()
                .map(|m| extract_ino(&child_path, &m))
                .unwrap_or_else(|_| deterministic_ino(&child_path));
            entries_map.insert(
                name.clone(),
                DirEntry {
                    name,
                    file_type,
                    ino,
                },
            );
        }

        if let Ok(sidecar) = self.sidecar.read() {
            for (vpath, vsym) in &sidecar.virtual_symlinks {
                if vpath.parent().as_ref() == Some(&resolved)
                    && let Some(name) = vpath.file_name()
                {
                    entries_map.insert(
                        name.to_owned(),
                        DirEntry {
                            name: name.to_owned(),
                            file_type: FileType::Symlink,
                            ino: vsym.ino,
                        },
                    );
                }
            }
        }

        Ok(entries_map.into_values().collect())
    }

    fn mkdir(&self, rel: &VfsPath, mode: u32) -> Result<(), VfsError> {
        self.require_writable()?;
        if rel.as_str() == "/" {
            return Err(VfsError::AlreadyExists("/".to_owned()));
        }
        let (_, _, resolved) = self.resolve_parent(rel)?;
        if self.entry_exists(&resolved)? {
            return Err(VfsError::AlreadyExists(rel.to_string()));
        }
        self.root
            .create_dir(Self::rel_to_cap(&resolved))
            .map_err(map_cap_err)?;
        if let Ok(mut sidecar) = self.sidecar.write() {
            let now = now_ns();
            let effective_mode = if mode == 0 { 0o755 } else { mode & 0o7777 };
            let (uid, gid) = (sidecar.default_uid, sidecar.default_gid);
            sidecar.meta_overrides.insert(
                resolved,
                SidecarMeta {
                    mode: Some(effective_mode),
                    uid: Some(uid),
                    gid: Some(gid),
                    atime_ns: Some(now),
                    mtime_ns: Some(now),
                    ctime_ns: Some(now),
                },
            );
        }
        Ok(())
    }

    fn unlink(&self, rel: &VfsPath) -> Result<(), VfsError> {
        self.require_writable()?;
        if rel.as_str() == "/" {
            return Err(VfsError::IsADirectory("/".to_owned()));
        }
        let resolved = self.resolve_path(rel, false)?;
        let is_virtual_sym = self
            .sidecar
            .read()
            .map(|s| s.virtual_symlinks.contains_key(&resolved))
            .unwrap_or(false);
        if is_virtual_sym {
            if let Ok(mut sidecar) = self.sidecar.write() {
                sidecar.virtual_symlinks.remove(&resolved);
                sidecar.meta_overrides.remove(&resolved);
            }
            return Ok(());
        }

        let meta = self.stat_resolved(&resolved)?;
        if meta.file_type == FileType::Dir {
            return Err(VfsError::IsADirectory(rel.to_string()));
        }
        self.root
            .remove_file(Self::rel_to_cap(&resolved))
            .map_err(map_cap_err)?;
        if let Ok(mut sidecar) = self.sidecar.write() {
            sidecar.meta_overrides.remove(&resolved);
        }
        Ok(())
    }

    fn rmdir(&self, rel: &VfsPath) -> Result<(), VfsError> {
        self.require_writable()?;
        if rel.as_str() == "/" {
            return Err(VfsError::PermissionDenied(
                "cannot remove root directory".to_owned(),
            ));
        }
        let resolved = self.resolve_path(rel, false)?;
        let meta = self.stat_resolved(&resolved)?;
        if meta.file_type != FileType::Dir {
            return Err(VfsError::NotADirectory(rel.to_string()));
        }
        let has_virtual_children = self
            .sidecar
            .read()
            .map(|s| {
                s.virtual_symlinks
                    .keys()
                    .any(|p| p.parent().as_ref() == Some(&resolved))
            })
            .unwrap_or(false);
        if has_virtual_children {
            return Err(VfsError::DirectoryNotEmpty(rel.to_string()));
        }
        self.root
            .remove_dir(Self::rel_to_cap(&resolved))
            .map_err(map_cap_err)?;
        if let Ok(mut sidecar) = self.sidecar.write() {
            sidecar.meta_overrides.remove(&resolved);
        }
        Ok(())
    }

    fn rename(&self, from: &VfsPath, to: &VfsPath) -> Result<(), VfsError> {
        self.require_writable()?;
        if from.as_str() == "/" || to.as_str() == "/" {
            return Err(VfsError::InvalidInput(
                "cannot rename root directory".to_owned(),
            ));
        }
        let resolved_from = self.resolve_path(from, false)?;
        let (_, _, resolved_to) = self.resolve_parent(to)?;
        if resolved_from == resolved_to {
            return Ok(());
        }

        let from_meta = self.stat_resolved(&resolved_from)?;
        if from_meta.file_type == FileType::Dir
            && resolved_to.is_same_or_descendant_of(&resolved_from)
        {
            return Err(VfsError::InvalidInput(
                "cannot rename directory into a subdirectory of itself".to_owned(),
            ));
        }

        if self.entry_exists(&resolved_to)? {
            let to_meta = self.stat_resolved(&resolved_to)?;
            match (from_meta.file_type, to_meta.file_type) {
                (FileType::Dir, FileType::Dir) => {
                    if !self.read_dir(&resolved_to)?.is_empty() {
                        return Err(VfsError::DirectoryNotEmpty(to.to_string()));
                    }
                    // On Windows/Unix, remove empty target dir or virtual symlink before rename if needed
                    if self
                        .sidecar
                        .read()
                        .map(|s| s.virtual_symlinks.contains_key(&resolved_to))
                        .unwrap_or(false)
                    {
                        return Err(VfsError::NotADirectory(to.to_string()));
                    }
                }
                (FileType::Dir, _) => return Err(VfsError::NotADirectory(to.to_string())),
                (_, FileType::Dir) => return Err(VfsError::IsADirectory(to.to_string())),
                _ => {}
            }
        }

        let from_is_virtual = self
            .sidecar
            .read()
            .map(|s| s.virtual_symlinks.contains_key(&resolved_from))
            .unwrap_or(false);

        if from_is_virtual {
            if self.entry_exists(&resolved_to)? {
                let to_is_virtual = self
                    .sidecar
                    .read()
                    .map(|s| s.virtual_symlinks.contains_key(&resolved_to))
                    .unwrap_or(false);
                if !to_is_virtual {
                    self.root
                        .remove_file(Self::rel_to_cap(&resolved_to))
                        .map_err(map_cap_err)?;
                }
            }
            if let Ok(mut sidecar) = self.sidecar.write()
                && let Some(vsym) = sidecar.virtual_symlinks.remove(&resolved_from)
            {
                sidecar.virtual_symlinks.insert(resolved_to.clone(), vsym);
            }
        } else {
            self.root
                .rename(
                    Self::rel_to_cap(&resolved_from),
                    &self.root,
                    Self::rel_to_cap(&resolved_to),
                )
                .map_err(map_cap_err)?;
            if let Ok(mut sidecar) = self.sidecar.write() {
                sidecar.virtual_symlinks.remove(&resolved_to);
            }
        }

        if let Ok(mut sidecar) = self.sidecar.write() {
            migrate_prefix_map(&mut sidecar.meta_overrides, &resolved_from, &resolved_to);
            migrate_prefix_map(&mut sidecar.virtual_symlinks, &resolved_from, &resolved_to);
        }
        Ok(())
    }

    fn link(&self, existing: &VfsPath, new_link: &VfsPath) -> Result<(), VfsError> {
        self.require_writable()?;
        if new_link.as_str() == "/" {
            return Err(VfsError::AlreadyExists("/".to_owned()));
        }
        let resolved_existing = self.resolve_path(existing, false)?;
        let meta = self.stat_resolved(&resolved_existing)?;
        if meta.file_type == FileType::Dir {
            return Err(VfsError::PermissionDenied(
                "cannot create hard link to directory".to_owned(),
            ));
        }
        let (_, _, resolved_new) = self.resolve_parent(new_link)?;
        if self.entry_exists(&resolved_new)? {
            return Err(VfsError::AlreadyExists(new_link.to_string()));
        }

        let virtual_sym_clone = self
            .sidecar
            .read()
            .ok()
            .and_then(|s| s.virtual_symlinks.get(&resolved_existing).cloned());
        if let Some(vsym) = virtual_sym_clone {
            if let Ok(mut sidecar) = self.sidecar.write() {
                sidecar.virtual_symlinks.insert(resolved_new, vsym);
            }
            return Ok(());
        }

        self.root
            .hard_link(
                Self::rel_to_cap(&resolved_existing),
                &self.root,
                Self::rel_to_cap(&resolved_new),
            )
            .map_err(map_cap_err)
    }

    fn symlink(&self, target: &str, link: &VfsPath) -> Result<(), VfsError> {
        self.require_writable()?;
        if link.as_str() == "/" {
            return Err(VfsError::AlreadyExists("/".to_owned()));
        }
        if target.is_empty() || target.contains('\0') {
            return Err(VfsError::InvalidInput("invalid symlink target".to_owned()));
        }
        let (parent_path, _, resolved_link) = self.resolve_parent(link)?;
        if self.entry_exists(&resolved_link)? {
            return Err(VfsError::AlreadyExists(link.to_string()));
        }

        let native_res = create_native_symlink(&self.root, &parent_path, target, &resolved_link);
        match native_res {
            Ok(()) => {
                if let Ok(mut sidecar) = self.sidecar.write() {
                    let now = now_ns();
                    let (uid, gid) = (sidecar.default_uid, sidecar.default_gid);
                    sidecar.meta_overrides.insert(
                        resolved_link,
                        SidecarMeta {
                            mode: Some(0o777),
                            uid: Some(uid),
                            gid: Some(gid),
                            atime_ns: Some(now),
                            mtime_ns: Some(now),
                            ctime_ns: Some(now),
                        },
                    );
                }
                Ok(())
            }
            Err(err) if is_windows_symlink_fallback(&err) => {
                let mut sidecar = self
                    .sidecar
                    .write()
                    .map_err(|_| VfsError::Io("host sidecar lock poisoned".to_owned()))?;
                let ino = sidecar.alloc_virtual_ino();
                let now = now_ns();
                let meta = SidecarMeta {
                    mode: Some(0o777),
                    uid: Some(sidecar.default_uid),
                    gid: Some(sidecar.default_gid),
                    atime_ns: Some(now),
                    mtime_ns: Some(now),
                    ctime_ns: Some(now),
                };
                sidecar.virtual_symlinks.insert(
                    resolved_link,
                    VirtualSymlink {
                        target: target.to_owned(),
                        ino,
                        meta,
                    },
                );
                Ok(())
            }
            Err(err) => Err(map_cap_err(err)),
        }
    }

    fn readlink(&self, rel: &VfsPath) -> Result<String, VfsError> {
        let resolved = self.resolve_path(rel, false)?;
        if let Ok(sidecar) = self.sidecar.read()
            && let Some(vsym) = sidecar.virtual_symlinks.get(&resolved)
        {
            return Ok(vsym.target.clone());
        }
        let meta = self.stat_resolved(&resolved)?;
        if meta.file_type != FileType::Symlink {
            return Err(VfsError::InvalidInput(format!("not a symlink: {rel}")));
        }
        let target = self
            .root
            .read_link_contents(Self::rel_to_cap(&resolved))
            .map_err(map_cap_err)?;
        Ok(target.into_string())
    }

    fn set_mode(&self, rel: &VfsPath, mode: u32) -> Result<(), VfsError> {
        self.require_writable()?;
        let resolved = self.resolve_path(rel, true)?;
        let _ = self.stat_resolved(&resolved)?;
        let mut sidecar = self
            .sidecar
            .write()
            .map_err(|_| VfsError::Io("host sidecar lock poisoned".to_owned()))?;
        let now = now_ns();
        let entry = sidecar.meta_overrides.entry(resolved).or_default();
        entry.mode = Some(mode & 0o7777);
        entry.ctime_ns = Some(now);
        Ok(())
    }

    fn set_owner(&self, rel: &VfsPath, uid: u32, gid: u32) -> Result<(), VfsError> {
        self.require_writable()?;
        let resolved = self.resolve_path(rel, true)?;
        let _ = self.stat_resolved(&resolved)?;
        let mut sidecar = self
            .sidecar
            .write()
            .map_err(|_| VfsError::Io("host sidecar lock poisoned".to_owned()))?;
        let now = now_ns();
        let entry = sidecar.meta_overrides.entry(resolved).or_default();
        entry.uid = Some(uid);
        entry.gid = Some(gid);
        entry.ctime_ns = Some(now);
        Ok(())
    }

    fn set_times(
        &self,
        rel: &VfsPath,
        atime_ns: Option<i64>,
        mtime_ns: Option<i64>,
    ) -> Result<(), VfsError> {
        self.require_writable()?;
        let resolved = self.resolve_path(rel, true)?;
        let _ = self.stat_resolved(&resolved)?;
        let mut sidecar = self
            .sidecar
            .write()
            .map_err(|_| VfsError::Io("host sidecar lock poisoned".to_owned()))?;
        let now = now_ns();
        let entry = sidecar.meta_overrides.entry(resolved).or_default();
        if let Some(a) = atime_ns {
            entry.atime_ns = Some(a);
        }
        if let Some(m) = mtime_ns {
            entry.mtime_ns = Some(m);
        }
        entry.ctime_ns = Some(now);
        Ok(())
    }

    fn statvfs(&self) -> Result<StatVfs, VfsError> {
        let blocks = 1_048_576u64;
        let free = if self.is_readonly() { 0 } else { 524_288 };
        Ok(StatVfs {
            bsize: 4096,
            blocks,
            bfree: free,
            bavail: free,
            files: 1_000_000,
            ffree: if self.is_readonly() { 0 } else { 900_000 },
            fs_type: String::from("hostfs"),
        })
    }

    fn is_readonly(&self) -> bool {
        self.mode == HostMountMode::ReadOnly
    }
}

struct HostFileInner {
    file: cap_std::fs_utf8::File,
    pos: u64,
}

struct HostFile {
    inner: Mutex<HostFileInner>,
    path: VfsPath,
    sidecar: Arc<RwLock<HostSidecar>>,
    can_read: bool,
    can_write: bool,
    append: bool,
    readonly_mount: bool,
}

impl VfsFile for HostFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        if !self.can_read {
            return Err(VfsError::BadFd("file not opened for reading".to_owned()));
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| VfsError::Io("host file lock poisoned".to_owned()))?;
        guard.file.seek(SeekFrom::Start(offset))?;
        Ok(guard.file.read(buf)?)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        if self.readonly_mount {
            return Err(VfsError::ReadOnly(
                "HostMount is mounted read-only".to_owned(),
            ));
        }
        if !self.can_write {
            return Err(VfsError::BadFd("file not opened for writing".to_owned()));
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| VfsError::Io("host file lock poisoned".to_owned()))?;
        guard.file.seek(SeekFrom::Start(offset))?;
        let n = guard.file.write(buf)?;
        if let Ok(mut sidecar) = self.sidecar.write() {
            let now = now_ns();
            let entry = sidecar.meta_overrides.entry(self.path.clone()).or_default();
            entry.mtime_ns = Some(now);
            entry.ctime_ns = Some(now);
        }
        Ok(n)
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, VfsError> {
        if !self.can_read {
            return Err(VfsError::BadFd("file not opened for reading".to_owned()));
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| VfsError::Io("host file lock poisoned".to_owned()))?;
        let pos = guard.pos;
        guard.file.seek(SeekFrom::Start(pos))?;
        let n = guard.file.read(buf)?;
        guard.pos = pos.saturating_add(n as u64);
        Ok(n)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, VfsError> {
        if self.readonly_mount {
            return Err(VfsError::ReadOnly(
                "HostMount is mounted read-only".to_owned(),
            ));
        }
        if !self.can_write {
            return Err(VfsError::BadFd("file not opened for writing".to_owned()));
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| VfsError::Io("host file lock poisoned".to_owned()))?;
        let write_pos = if self.append {
            guard.file.seek(SeekFrom::End(0))?
        } else {
            let pos = guard.pos;
            guard.file.seek(SeekFrom::Start(pos))?
        };
        let n = guard.file.write(buf)?;
        guard.pos = write_pos.saturating_add(n as u64);
        if let Ok(mut sidecar) = self.sidecar.write() {
            let now = now_ns();
            let entry = sidecar.meta_overrides.entry(self.path.clone()).or_default();
            entry.mtime_ns = Some(now);
            entry.ctime_ns = Some(now);
        }
        Ok(n)
    }

    fn seek(&mut self, offset: SeekFrom) -> Result<u64, VfsError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| VfsError::Io("host file lock poisoned".to_owned()))?;
        let len = guard.file.metadata()?.len();
        let next: i128 = match offset {
            SeekFrom::Start(p) => i128::from(p),
            SeekFrom::Current(d) => i128::from(guard.pos) + i128::from(d),
            SeekFrom::End(d) => i128::from(len) + i128::from(d),
        };
        if next < 0 {
            return Err(VfsError::InvalidInput(
                "cannot seek before start of file".to_owned(),
            ));
        }
        let pos = u64::try_from(next)
            .map_err(|_| VfsError::InvalidInput("seek offset overflow".to_owned()))?;
        guard.pos = pos;
        Ok(pos)
    }

    fn set_len(&self, size: u64) -> Result<(), VfsError> {
        if self.readonly_mount {
            return Err(VfsError::ReadOnly(
                "HostMount is mounted read-only".to_owned(),
            ));
        }
        if !self.can_write {
            return Err(VfsError::BadFd("file not opened for writing".to_owned()));
        }
        let guard = self
            .inner
            .lock()
            .map_err(|_| VfsError::Io("host file lock poisoned".to_owned()))?;
        guard.file.set_len(size)?;
        if let Ok(mut sidecar) = self.sidecar.write() {
            let now = now_ns();
            let entry = sidecar.meta_overrides.entry(self.path.clone()).or_default();
            entry.mtime_ns = Some(now);
            entry.ctime_ns = Some(now);
        }
        Ok(())
    }

    fn metadata(&self) -> Result<Metadata, VfsError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| VfsError::Io("host file lock poisoned".to_owned()))?;
        let raw_meta = guard.file.metadata()?;
        let sidecar = self
            .sidecar
            .read()
            .map_err(|_| VfsError::Io("host sidecar lock poisoned".to_owned()))?;
        Ok(build_metadata(
            &self.path,
            &raw_meta,
            &sidecar,
            self.readonly_mount,
        ))
    }

    fn flush(&self) -> Result<(), VfsError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| VfsError::Io("host file lock poisoned".to_owned()))?;
        Ok(guard.file.flush()?)
    }
}

struct HostDirHandle {
    meta: Metadata,
    can_read: bool,
}

impl VfsFile for HostDirHandle {
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        if !self.can_read {
            return Err(VfsError::BadFd(
                "directory not opened for reading".to_owned(),
            ));
        }
        Err(VfsError::IsADirectory("cannot read directory".to_owned()))
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::BadFd(
            "directory not opened for writing".to_owned(),
        ))
    }

    fn read(&mut self, _buf: &mut [u8]) -> Result<usize, VfsError> {
        if !self.can_read {
            return Err(VfsError::BadFd(
                "directory not opened for reading".to_owned(),
            ));
        }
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

fn map_cap_file_type(ft: cap_std::fs::FileType) -> FileType {
    if ft.is_dir() {
        FileType::Dir
    } else if ft.is_symlink() {
        FileType::Symlink
    } else {
        FileType::File
    }
}

fn build_metadata(
    path: &VfsPath,
    raw: &cap_std::fs::Metadata,
    sidecar: &HostSidecar,
    readonly: bool,
) -> Metadata {
    let file_type = map_cap_file_type(raw.file_type());
    let default_mode = match file_type {
        FileType::Dir => 0o755,
        FileType::Symlink => 0o777,
        _ => 0o644,
    };
    let ov = sidecar.meta_overrides.get(path);
    let mtime_ns = ov
        .and_then(|o| o.mtime_ns)
        .unwrap_or_else(|| system_time_to_ns(raw.modified().ok()));
    let atime_ns = ov
        .and_then(|o| o.atime_ns)
        .unwrap_or_else(|| system_time_to_ns(raw.accessed().ok()));
    let ctime_ns = ov.and_then(|o| o.ctime_ns).unwrap_or(mtime_ns);
    let ino = extract_ino(path, raw);
    let nlink = extract_nlink(raw);

    Metadata {
        file_type,
        len: if file_type == FileType::Dir {
            0
        } else {
            raw.len()
        },
        mode: ov.and_then(|o| o.mode).unwrap_or(default_mode),
        uid: ov.and_then(|o| o.uid).unwrap_or(sidecar.default_uid),
        gid: ov.and_then(|o| o.gid).unwrap_or(sidecar.default_gid),
        readonly,
        atime_ns,
        mtime_ns,
        ctime_ns,
        ino,
        nlink,
    }
}

fn system_time_to_ns(time: Option<cap_std::time::SystemTime>) -> i64 {
    let Some(t) = time else {
        return 0;
    };
    match t.into_std().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

fn extract_ino(path: &VfsPath, raw: &cap_std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use cap_std::fs_utf8::MetadataExt;
        let _ = path;
        raw.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = raw;
        deterministic_ino(path)
    }
}

fn extract_nlink(raw: &cap_std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use cap_std::fs_utf8::MetadataExt;
        u32::try_from(raw.nlink()).unwrap_or(u32::MAX)
    }
    #[cfg(not(unix))]
    {
        if raw.is_dir() { 2 } else { 1 }
    }
}

fn deterministic_ino(path: &VfsPath) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in path.as_str().as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash.max(2)
}

fn map_cap_err(err: std::io::Error) -> VfsError {
    let msg = err.to_string();
    if msg.contains("outside of the filesystem")
        || msg.contains("cap_std") && err.kind() == std::io::ErrorKind::PermissionDenied
    {
        return VfsError::AccessDenied(msg);
    }
    VfsError::from(err)
}

fn create_native_symlink(
    root: &cap_std::fs_utf8::Dir,
    _parent: &VfsPath,
    target: &str,
    link: &VfsPath,
) -> std::io::Result<()> {
    let link_rel = HostMount::rel_to_cap(link);
    #[cfg(not(windows))]
    {
        root.symlink_contents(target, link_rel)
    }
    #[cfg(windows)]
    {
        let is_dir = HostMount::resolve_within_mount(_parent, target)
            .ok()
            .and_then(|resolved| root.metadata(HostMount::rel_to_cap(&resolved)).ok())
            .is_some_and(|m| m.is_dir());
        if is_dir {
            root.symlink_dir(target, link_rel)
        } else {
            root.symlink_file(target, link_rel)
        }
    }
}

fn is_windows_symlink_fallback(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        err.kind() == std::io::ErrorKind::PermissionDenied
            || err.kind() == std::io::ErrorKind::Unsupported
            || err.raw_os_error() == Some(1314)
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

fn migrate_prefix_map<T>(map: &mut BTreeMap<VfsPath, T>, from: &VfsPath, to: &VfsPath) {
    let keys: Vec<VfsPath> = map
        .keys()
        .filter(|k| k.is_same_or_descendant_of(from))
        .cloned()
        .collect();
    for old_key in keys {
        if let Some(val) = map.remove(&old_key)
            && let Some(suffix) = old_key.strip_prefix(from)
        {
            let new_key = if suffix.as_str() == "/" {
                to.clone()
            } else if let Ok(joined) = to.join(suffix.as_str().trim_start_matches('/')) {
                joined
            } else {
                continue;
            };
            map.insert(new_key, val);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::PosixErrno;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct LocalTempDir(PathBuf);

    impl LocalTempDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "potemkin-host-unit-{}-{}-{}",
                label,
                std::process::id(),
                id
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for LocalTempDir {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    self.0.join("ro_parent"),
                    std::fs::Permissions::from_mode(0o755),
                );
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn insert_virtual_symlink(mount: &HostMount, link: &str, target: &str) {
        let mut sidecar = mount.sidecar.write().unwrap();
        let ino = sidecar.alloc_virtual_ino();
        sidecar.virtual_symlinks.insert(
            VfsPath::new(link).unwrap(),
            VirtualSymlink {
                target: target.to_owned(),
                ino,
                meta: SidecarMeta {
                    mode: Some(0o777),
                    ..Default::default()
                },
            },
        );
    }

    #[test]
    fn rename_failure_onto_virtual_symlink_preserves_symlink() {
        let dir = LocalTempDir::new("rename-vsym");
        std::fs::write(dir.0.join("real.txt"), b"hello").unwrap();

        let mount = HostMount::open_path(&dir.0, HostMountMode::ReadWrite).unwrap();
        let vsym_path = VfsPath::new("/vsym").unwrap();
        insert_virtual_symlink(&mount, "/vsym", "real.txt");

        // 1. Missing source (ENOENT) onto existing virtual symlink must preserve symlink
        let err = mount
            .rename(&VfsPath::new("/missing.txt").unwrap(), &vsym_path)
            .unwrap_err();
        assert_eq!(err.errno(), PosixErrno::Enoent);
        assert_eq!(mount.readlink(&vsym_path).unwrap(), "real.txt");
        assert_eq!(
            mount.stat(&vsym_path, false).unwrap().file_type,
            FileType::Symlink
        );

        // 2. When underlying self.root.rename fails (e.g. unwritable host parent dir),
        // the virtual symlink at destination must STILL remain intact.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir(dir.0.join("ro_parent")).unwrap();
            std::fs::write(dir.0.join("ro_parent/locked.txt"), b"locked").unwrap();
            std::fs::set_permissions(
                dir.0.join("ro_parent"),
                std::fs::Permissions::from_mode(0o555),
            )
            .unwrap();

            let rename_res =
                mount.rename(&VfsPath::new("/ro_parent/locked.txt").unwrap(), &vsym_path);
            assert!(rename_res.is_err());
            assert_eq!(mount.readlink(&vsym_path).unwrap(), "real.txt");
            assert_eq!(
                mount.stat(&vsym_path, false).unwrap().file_type,
                FileType::Symlink
            );
        }

        // 3. Successful rename of a real file onto the virtual symlink replaces it cleanly
        mount
            .rename(&VfsPath::new("/real.txt").unwrap(), &vsym_path)
            .unwrap();
        assert_eq!(
            mount.stat(&vsym_path, false).unwrap().file_type,
            FileType::File
        );
        assert!(mount.readlink(&vsym_path).is_err());
    }
}
