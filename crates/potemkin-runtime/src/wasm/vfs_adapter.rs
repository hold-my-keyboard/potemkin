//! Shared WASI Preview 1 & Preview 2 VFS virtualization adapter over `potemkin_vfs::VirtualRoot`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use potemkin_vfs::{
    DirEntry, FileType, MAX_SYMLINK_DEPTH, Metadata, OpenFlags, ProcessContextInfo, VfsError,
    VfsFile, VfsMount, VfsPath, VirtualRoot,
};

use crate::{RuntimeEvent, RuntimeEventSink};

/// Open file handle tracked inside WASI p1/p2 descriptor tables.
#[derive(Clone)]
pub struct VfsOpenFile {
    pub(crate) path: VfsPath,
    pub(crate) mount: Arc<dyn VfsMount>,
    pub(crate) file: Arc<Mutex<Box<dyn VfsFile>>>,
    pub(crate) readable: bool,
    pub(crate) writable: bool,
    pub(crate) append: bool,
    pub(crate) allow_ro_write: bool,
}

impl std::fmt::Debug for VfsOpenFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VfsOpenFile")
            .field("path", &self.path)
            .field("readable", &self.readable)
            .field("writable", &self.writable)
            .field("append", &self.append)
            .finish_non_exhaustive()
    }
}

/// Open directory handle tracked inside WASI p1/p2 descriptor tables.
#[derive(Clone, Debug)]
pub struct VfsOpenDir {
    pub(crate) path: VfsPath,
    pub(crate) preopen_path: Option<String>,
    pub(crate) can_mutate: bool,
}

/// Shared adapter routing WASI filesystem operations through [`VirtualRoot`] with [`ProcessContextInfo`].
#[derive(Clone)]
pub(crate) struct VfsAdapter {
    pub(crate) vfs: Arc<VirtualRoot>,
    pub(crate) ctx: ProcessContextInfo,
    pub(crate) events: Option<Arc<dyn RuntimeEventSink>>,
}

impl VfsAdapter {
    pub(crate) fn new(
        vfs: Arc<VirtualRoot>,
        ctx: ProcessContextInfo,
        events: Option<Arc<dyn RuntimeEventSink>>,
    ) -> Self {
        Self { vfs, ctx, events }
    }

    pub(crate) fn notify_change(&self, path: &VfsPath, kind: &str) {
        self.vfs.notify_change(path, kind);
        if let Some(sink) = &self.events {
            sink.emit(RuntimeEvent::VfsChanged {
                path: path.clone(),
                kind: kind.to_owned(),
            });
        }
    }

    fn validate_rel_str(rel: &str) -> Result<(), VfsError> {
        if rel.is_empty() {
            return Err(VfsError::InvalidInput("empty path".to_owned()));
        }
        if rel.len() > 4096 {
            return Err(VfsError::NameTooLong("path exceeds 4096 bytes".to_owned()));
        }
        if rel.contains('\0') {
            return Err(VfsError::InvalidInput("path contains NUL byte".to_owned()));
        }
        if rel.contains('\\') {
            return Err(VfsError::InvalidInput("path contains backslash".to_owned()));
        }
        if rel.starts_with("//?/") || rel.starts_with("\\\\?\\") {
            return Err(VfsError::InvalidInput(
                "UNC or extended-length prefix is forbidden".to_owned(),
            ));
        }
        let bytes = rel.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(VfsError::InvalidInput(
                "Windows drive-letter prefix is forbidden".to_owned(),
            ));
        }
        if rel.starts_with('/') {
            return Err(VfsError::PermissionDenied(
                "absolute paths are not permitted relative to directory descriptor".to_owned(),
            ));
        }
        Ok(())
    }

    /// Resolve `rel_path` relative to `base`, enforcing preopen confinement and resolving
    /// symlinks across mount boundaries up to [`MAX_SYMLINK_DEPTH`].
    pub(crate) fn resolve_path(
        &self,
        base: &VfsPath,
        rel_path: &str,
        follow_last_symlink: bool,
    ) -> Result<VfsPath, VfsError> {
        Self::validate_rel_str(rel_path)?;
        let trailing_slash = rel_path.ends_with('/');

        let mut stack: Vec<String> = base
            .as_str()
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let base_depth = if base.as_str() == "/" { 0 } else { stack.len() };

        let mut pending: VecDeque<String> = rel_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        let mut symlinks_followed = 0usize;

        while let Some(seg) = pending.pop_front() {
            match seg.as_str() {
                "." | "" => continue,
                ".." => {
                    if base.as_str() != "/" && stack.len() <= base_depth {
                        return Err(VfsError::PermissionDenied(
                            "path escapes preopened directory".to_owned(),
                        ));
                    }
                    stack.pop();
                    continue;
                }
                _ => {}
            }

            if seg.len() > 255 {
                return Err(VfsError::NameTooLong(seg));
            }

            stack.push(seg);
            let candidate = build_vfs_path(&stack)?;
            let is_last = pending.is_empty();

            let (mount, rel) = self.vfs.resolve_mount(&candidate)?;
            match mount.stat(&rel, false) {
                Ok(meta) => {
                    if meta.file_type == FileType::Symlink
                        && (!is_last || follow_last_symlink || trailing_slash)
                    {
                        symlinks_followed += 1;
                        if symlinks_followed > MAX_SYMLINK_DEPTH {
                            return Err(VfsError::SymlinkLoop(candidate.to_string()));
                        }
                        let target = mount.readlink(&rel)?;
                        if target.is_empty() || target.contains('\0') {
                            return Err(VfsError::InvalidInput(
                                "invalid symlink target".to_owned(),
                            ));
                        }
                        if target.starts_with('/') {
                            if base.as_str() != "/" {
                                return Err(VfsError::PermissionDenied(
                                    "symlink to absolute path escapes preopen".to_owned(),
                                ));
                            }
                            stack.clear();
                        } else {
                            stack.pop();
                        }
                        let target_segs: Vec<String> = target
                            .split('/')
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .collect();
                        for s in target_segs.into_iter().rev() {
                            pending.push_front(s);
                        }
                    } else if !is_last || trailing_slash {
                        if meta.file_type != FileType::Dir {
                            return Err(VfsError::NotADirectory(candidate.to_string()));
                        }
                        self.check_mode(&meta, 0o1)?;
                    }
                }
                Err(VfsError::NotFound(_)) if !is_last || trailing_slash => {
                    let smeta = self.vfs.stat_with_ctx(&self.ctx, &candidate, false)?;
                    if smeta.file_type != FileType::Dir {
                        return Err(VfsError::NotADirectory(candidate.to_string()));
                    }
                    self.check_mode(&smeta, 0o1)?;
                }
                Err(VfsError::NotFound(_)) if is_last => {
                    // Leaf may not exist yet (O_CREAT, mkdir, symlink, rename destination).
                }
                Err(e) => return Err(e),
            }
        }

        build_vfs_path(&stack)
    }

    /// Resolve a parent directory and final leaf component for creation/removal/link/rename.
    fn resolve_parent_and_leaf(
        &self,
        base: &VfsPath,
        rel_path: &str,
    ) -> Result<(VfsPath, String), VfsError> {
        Self::validate_rel_str(rel_path)?;
        let trimmed = rel_path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(VfsError::InvalidInput(
                "path refers to directory root".to_owned(),
            ));
        }
        let (parent_part, leaf) = match trimmed.rsplit_once('/') {
            Some((p, l)) => (p, l),
            None => (".", trimmed),
        };
        if leaf.is_empty() || leaf == "." || leaf == ".." {
            return Err(VfsError::InvalidInput(format!(
                "invalid leaf component: {leaf}"
            )));
        }
        if leaf.len() > 255 {
            return Err(VfsError::NameTooLong(leaf.to_owned()));
        }
        let parent_str = if parent_part.is_empty() {
            "."
        } else {
            parent_part
        };
        let parent = self.resolve_path(base, parent_str, true)?;
        let (pmount, prel) = self.vfs.resolve_mount(&parent)?;
        let pmeta = pmount.stat(&prel, true)?;
        if pmeta.file_type != FileType::Dir {
            return Err(VfsError::NotADirectory(parent.to_string()));
        }
        Ok((parent, leaf.to_owned()))
    }

    fn check_mode(&self, meta: &Metadata, needed_rwx: u32) -> Result<(), VfsError> {
        if self.ctx.uid == 0 {
            return Ok(());
        }
        let perms = if self.ctx.uid == meta.uid {
            (meta.mode >> 6) & 0o7
        } else if self.ctx.gid == meta.gid {
            (meta.mode >> 3) & 0o7
        } else {
            meta.mode & 0o7
        };
        if (perms & needed_rwx) == needed_rwx {
            Ok(())
        } else {
            Err(VfsError::AccessDenied(format!(
                "uid {} lacks mode {needed_rwx:#o} (has {perms:#o})",
                self.ctx.uid
            )))
        }
    }

    fn check_writable_mount(mount: &Arc<dyn VfsMount>) -> Result<(), VfsError> {
        if mount.is_readonly() {
            return Err(VfsError::ReadOnly("mount is read-only (EROFS)".to_owned()));
        }
        Ok(())
    }

    /// Stat a path relative to `base`.
    pub(crate) fn stat_at(
        &self,
        base: &VfsPath,
        rel_path: &str,
        follow_symlinks: bool,
    ) -> Result<Metadata, VfsError> {
        let resolved = self.resolve_path(base, rel_path, follow_symlinks)?;
        let (mount, rel) = self.vfs.resolve_mount(&resolved)?;
        match mount.stat(&rel, false) {
            Ok(meta) => Ok(meta),
            Err(VfsError::NotFound(_)) => self.vfs.stat_with_ctx(&self.ctx, &resolved, false),
            Err(e) => Err(e),
        }
    }

    /// Stat an already-resolved path.
    pub(crate) fn stat_resolved(&self, path: &VfsPath) -> Result<Metadata, VfsError> {
        let (mount, rel) = self.vfs.resolve_mount(path)?;
        match mount.stat(&rel, false) {
            Ok(meta) => Ok(meta),
            Err(VfsError::NotFound(_)) => self.vfs.stat_with_ctx(&self.ctx, path, false),
            Err(e) => Err(e),
        }
    }

    /// Read directory entries at `path` (merging descendant child mountpoints).
    pub(crate) fn read_dir(&self, path: &VfsPath) -> Result<Vec<DirEntry>, VfsError> {
        if self.vfs.resolve_mount(&VfsPath::root()).is_ok() {
            return self.vfs.read_dir_with_ctx(&self.ctx, path);
        }
        let (mount, rel) = self.vfs.resolve_mount(path)?;
        let meta = mount.stat(&rel, true)?;
        if meta.file_type != FileType::Dir {
            return Err(VfsError::NotADirectory(path.to_string()));
        }
        self.check_mode(&meta, 0o4)?;
        mount.read_dir(&rel)
    }

    /// Open a file or directory relative to `base`.
    pub(crate) fn open_at(
        &self,
        base: &VfsPath,
        rel_path: &str,
        follow_symlinks: bool,
        want_dir: bool,
        mut flags: OpenFlags,
    ) -> Result<OpenedEntry, VfsError> {
        let resolved = self.resolve_path(base, rel_path, follow_symlinks)?;
        let (mount, rel) = self.vfs.resolve_mount(&resolved)?;

        let mutating =
            flags.write || flags.create || flags.create_new || flags.truncate || flags.append;

        if flags.mode == 0 {
            flags.mode = 0o666 & !self.ctx.umask;
        } else {
            flags.mode &= !self.ctx.umask;
        }

        match mount.stat(&rel, false) {
            Ok(meta) => {
                if mutating && !matches!(meta.file_type, FileType::CharDevice | FileType::Fifo) {
                    Self::check_writable_mount(&mount)?;
                }
                if meta.file_type == FileType::Symlink && !follow_symlinks {
                    return Err(VfsError::SymlinkLoop(resolved.to_string()));
                }
                if flags.create_new {
                    return Err(VfsError::AlreadyExists(resolved.to_string()));
                }
                if meta.file_type == FileType::Dir {
                    if flags.write || flags.truncate || flags.append {
                        return Err(VfsError::IsADirectory(resolved.to_string()));
                    }
                    if flags.read {
                        self.check_mode(&meta, 0o4)?;
                    }
                    return Ok(OpenedEntry::Dir(VfsOpenDir {
                        path: resolved,
                        preopen_path: None,
                        can_mutate: !mount.is_readonly(),
                    }));
                }
                if want_dir {
                    return Err(VfsError::NotADirectory(resolved.to_string()));
                }
                let mut needed = 0u32;
                if flags.read {
                    needed |= 0o4;
                }
                if flags.write || flags.append || flags.truncate {
                    needed |= 0o2;
                }
                if needed != 0 {
                    self.check_mode(&meta, needed)?;
                }
                let file = mount.open(&rel, flags)?;
                if flags.truncate {
                    self.notify_change(&resolved, "modified");
                }
                Ok(OpenedEntry::File(VfsOpenFile {
                    path: resolved,
                    mount,
                    file: Arc::new(Mutex::new(file)),
                    readable: flags.read,
                    writable: flags.write || flags.append,
                    append: flags.append,
                    allow_ro_write: matches!(meta.file_type, FileType::CharDevice | FileType::Fifo),
                }))
            }
            Err(VfsError::NotFound(_)) => {
                if !(flags.create || flags.create_new)
                    && let Ok(smeta) = self.vfs.stat_with_ctx(&self.ctx, &resolved, false)
                    && smeta.file_type == FileType::Dir
                {
                    if flags.write || flags.truncate || flags.append {
                        return Err(VfsError::IsADirectory(resolved.to_string()));
                    }
                    if flags.read {
                        self.check_mode(&smeta, 0o4)?;
                    }
                    return Ok(OpenedEntry::Dir(VfsOpenDir {
                        path: resolved,
                        preopen_path: None,
                        can_mutate: false,
                    }));
                }
                if want_dir || !(flags.create || flags.create_new) {
                    return Err(VfsError::NotFound(resolved.to_string()));
                }
                Self::check_writable_mount(&mount)?;
                if let Some(parent) = resolved.parent() {
                    let (pmount, prel) = self.vfs.resolve_mount(&parent)?;
                    let pmeta = pmount.stat(&prel, true)?;
                    if pmeta.file_type != FileType::Dir {
                        return Err(VfsError::NotADirectory(parent.to_string()));
                    }
                    self.check_mode(&pmeta, 0o3)?;
                }
                let file = mount.open(&rel, flags)?;
                let _ = mount.set_owner(&rel, self.ctx.uid, self.ctx.gid);
                self.notify_change(&resolved, "created");
                Ok(OpenedEntry::File(VfsOpenFile {
                    path: resolved,
                    mount,
                    file: Arc::new(Mutex::new(file)),
                    readable: flags.read,
                    writable: flags.write || flags.append,
                    append: flags.append,
                    allow_ro_write: false,
                }))
            }
            Err(e) => Err(e),
        }
    }

    pub(crate) fn mkdir_at(&self, base: &VfsPath, rel_path: &str) -> Result<(), VfsError> {
        let (parent, leaf) = self.resolve_parent_and_leaf(base, rel_path)?;
        let target = parent.join(&leaf)?;
        let (mount, rel) = self.vfs.resolve_mount(&target)?;
        Self::check_writable_mount(&mount)?;
        let (pmount, prel) = self.vfs.resolve_mount(&parent)?;
        let pmeta = pmount.stat(&prel, true)?;
        self.check_mode(&pmeta, 0o3)?;
        let mode = 0o777 & !self.ctx.umask;
        mount.mkdir(&rel, mode)?;
        let _ = mount.set_owner(&rel, self.ctx.uid, self.ctx.gid);
        self.notify_change(&target, "created");
        Ok(())
    }

    pub(crate) fn unlink_at(&self, base: &VfsPath, rel_path: &str) -> Result<(), VfsError> {
        let (parent, leaf) = self.resolve_parent_and_leaf(base, rel_path)?;
        let target = parent.join(&leaf)?;
        let (mount, rel) = self.vfs.resolve_mount(&target)?;
        let _meta = mount.stat(&rel, false)?;
        Self::check_writable_mount(&mount)?;
        let (pmount, prel) = self.vfs.resolve_mount(&parent)?;
        let pmeta = pmount.stat(&prel, true)?;
        self.check_mode(&pmeta, 0o3)?;
        mount.unlink(&rel)?;
        self.notify_change(&target, "deleted");
        Ok(())
    }

    pub(crate) fn rmdir_at(&self, base: &VfsPath, rel_path: &str) -> Result<(), VfsError> {
        let (parent, leaf) = self.resolve_parent_and_leaf(base, rel_path)?;
        let target = parent.join(&leaf)?;
        let (mount, rel) = self.vfs.resolve_mount(&target)?;
        let _meta = mount.stat(&rel, false)?;
        Self::check_writable_mount(&mount)?;
        let (pmount, prel) = self.vfs.resolve_mount(&parent)?;
        let pmeta = pmount.stat(&prel, true)?;
        self.check_mode(&pmeta, 0o3)?;
        mount.rmdir(&rel)?;
        self.notify_change(&target, "deleted");
        Ok(())
    }

    pub(crate) fn rename_at(
        &self,
        old_base: &VfsPath,
        old_path: &str,
        new_base: &VfsPath,
        new_path: &str,
    ) -> Result<(), VfsError> {
        let (old_parent, old_leaf) = self.resolve_parent_and_leaf(old_base, old_path)?;
        let old_target = old_parent.join(&old_leaf)?;
        let (new_parent, new_leaf) = self.resolve_parent_and_leaf(new_base, new_path)?;
        let new_target = new_parent.join(&new_leaf)?;

        let (old_mount, old_rel) = self.vfs.resolve_mount(&old_target)?;
        let (new_mount, new_rel) = self.vfs.resolve_mount(&new_target)?;
        if !Arc::ptr_eq(&old_mount, &new_mount) {
            return Err(VfsError::CrossDevice(format!(
                "cannot rename across mount boundary: {old_target} -> {new_target}"
            )));
        }
        let _meta = old_mount.stat(&old_rel, false)?;
        Self::check_writable_mount(&old_mount)?;
        let (op_mount, op_rel) = self.vfs.resolve_mount(&old_parent)?;
        let op_meta = op_mount.stat(&op_rel, true)?;
        self.check_mode(&op_meta, 0o3)?;
        let (np_mount, np_rel) = self.vfs.resolve_mount(&new_parent)?;
        let np_meta = np_mount.stat(&np_rel, true)?;
        self.check_mode(&np_meta, 0o3)?;

        old_mount.rename(&old_rel, &new_rel)?;
        self.notify_change(&old_target, "deleted");
        self.notify_change(&new_target, "created");
        Ok(())
    }

    pub(crate) fn link_at(
        &self,
        old_base: &VfsPath,
        old_path: &str,
        follow_symlinks: bool,
        new_base: &VfsPath,
        new_path: &str,
    ) -> Result<(), VfsError> {
        let old_target = self.resolve_path(old_base, old_path, follow_symlinks)?;
        let (new_parent, new_leaf) = self.resolve_parent_and_leaf(new_base, new_path)?;
        let new_target = new_parent.join(&new_leaf)?;

        let (old_mount, old_rel) = self.vfs.resolve_mount(&old_target)?;
        let (new_mount, new_rel) = self.vfs.resolve_mount(&new_target)?;
        if !Arc::ptr_eq(&old_mount, &new_mount) {
            return Err(VfsError::CrossDevice(format!(
                "cannot hardlink across mount boundary: {old_target} -> {new_target}"
            )));
        }
        Self::check_writable_mount(&new_mount)?;
        let (np_mount, np_rel) = self.vfs.resolve_mount(&new_parent)?;
        let np_meta = np_mount.stat(&np_rel, true)?;
        self.check_mode(&np_meta, 0o3)?;

        new_mount.link(&old_rel, &new_rel)?;
        self.notify_change(&new_target, "created");
        Ok(())
    }

    pub(crate) fn symlink_at(
        &self,
        base: &VfsPath,
        target: &str,
        link_path: &str,
    ) -> Result<(), VfsError> {
        if target.is_empty() || target.contains('\0') {
            return Err(VfsError::InvalidInput("invalid symlink target".to_owned()));
        }
        let (parent, leaf) = self.resolve_parent_and_leaf(base, link_path)?;
        let link_full = parent.join(&leaf)?;
        let (mount, rel) = self.vfs.resolve_mount(&link_full)?;
        Self::check_writable_mount(&mount)?;
        let (pmount, prel) = self.vfs.resolve_mount(&parent)?;
        let pmeta = pmount.stat(&prel, true)?;
        self.check_mode(&pmeta, 0o3)?;
        mount.symlink(target, &rel)?;
        let _ = mount.set_owner(&rel, self.ctx.uid, self.ctx.gid);
        self.notify_change(&link_full, "created");
        Ok(())
    }

    pub(crate) fn readlink_at(&self, base: &VfsPath, rel_path: &str) -> Result<String, VfsError> {
        let resolved = self.resolve_path(base, rel_path, false)?;
        let (mount, rel) = self.vfs.resolve_mount(&resolved)?;
        mount.readlink(&rel)
    }

    pub(crate) fn set_times_at(
        &self,
        base: &VfsPath,
        rel_path: &str,
        follow_symlinks: bool,
        atime_ns: Option<i64>,
        mtime_ns: Option<i64>,
    ) -> Result<(), VfsError> {
        let resolved = self.resolve_path(base, rel_path, follow_symlinks)?;
        let (mount, rel) = self.vfs.resolve_mount(&resolved)?;
        let meta = mount.stat(&rel, false)?;
        Self::check_writable_mount(&mount)?;
        self.check_mode(&meta, 0o2)?;
        mount.set_times(&rel, atime_ns, mtime_ns)?;
        self.notify_change(&resolved, "modified");
        Ok(())
    }

    pub(crate) fn set_times_resolved(
        &self,
        path: &VfsPath,
        atime_ns: Option<i64>,
        mtime_ns: Option<i64>,
    ) -> Result<(), VfsError> {
        let (mount, rel) = self.vfs.resolve_mount(path)?;
        let meta = mount.stat(&rel, false)?;
        Self::check_writable_mount(&mount)?;
        self.check_mode(&meta, 0o2)?;
        mount.set_times(&rel, atime_ns, mtime_ns)?;
        self.notify_change(path, "modified");
        Ok(())
    }

    /// Update timestamps on an open file descriptor only if its live path still resolves to the
    /// same mount and inode (preventing unlinked/replaced descriptors from mutating a different file).
    pub(crate) fn set_times_for_open_file(
        &self,
        file: &VfsOpenFile,
        atime_ns: Option<i64>,
        mtime_ns: Option<i64>,
    ) -> Result<(), VfsError> {
        let handle_ino = {
            let guard = file
                .file
                .lock()
                .map_err(|_| VfsError::Io("open file lock poisoned".to_owned()))?;
            guard.metadata()?.ino
        };
        let (mount, rel) = self.vfs.resolve_mount(&file.path)?;
        let meta = mount.stat(&rel, false)?;
        if !Arc::ptr_eq(&mount, &file.mount) || meta.ino != handle_ino {
            return Err(VfsError::NotFound(format!(
                "open file descriptor no longer resolves to inode {handle_ino}: {}",
                file.path
            )));
        }
        Self::check_writable_mount(&mount)?;
        self.check_mode(&meta, 0o2)?;
        mount.set_times(&rel, atime_ns, mtime_ns)?;
        self.notify_change(&file.path, "modified");
        Ok(())
    }
}

pub(crate) enum OpenedEntry {
    File(VfsOpenFile),
    Dir(VfsOpenDir),
}

fn build_vfs_path(segments: &[String]) -> Result<VfsPath, VfsError> {
    if segments.is_empty() {
        return Ok(VfsPath::root());
    }
    let raw = format!("/{}", segments.join("/"));
    VfsPath::new(&raw)
}
