use std::collections::BTreeMap;
use std::io::SeekFrom;
use std::sync::{Arc, RwLock};

use crate::memory::MemoryMount;
use crate::virtual_fs::{DevFsMount, MountInfo, MountListProvider, ProcFsMount, SysFsMount};
use crate::{
    DirEntry, FileType, MAX_SYMLINK_DEPTH, Metadata, OpenFlags, ProcessContextInfo, StatVfs,
    SystemTelemetryProvider, VfsError, VfsFile, VfsMount, VfsPath,
};

/// Optional callback invoked when a mounted VFS path changes.
pub type VfsChangeCallback = Arc<dyn Fn(&VfsPath, &str) + Send + Sync>;

type ProcMountTable = Arc<RwLock<Vec<(VfsPath, Arc<ProcFsMount>)>>>;

/// Longest-prefix virtual filesystem mount router (Phase 1 `P1.5`).
#[derive(Default)]
pub struct VirtualRoot {
    mounts: Arc<RwLock<BTreeMap<VfsPath, Arc<dyn VfsMount>>>>,
    proc_mounts: ProcMountTable,
    change_callback: Arc<RwLock<Option<VfsChangeCallback>>>,
}

impl VirtualRoot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bootstrap a standard faux-Linux FHS root filesystem for `user` with
    /// synthetic `/etc/*`, `/home/<user>`, `/tmp`, `/dev`, `/proc`, and `/sys`.
    pub fn faux_linux(
        user: &str,
        telemetry: Arc<dyn SystemTelemetryProvider>,
    ) -> Result<Self, VfsError> {
        validate_username(user)?;

        let root_fs = Arc::new(MemoryMount::with_quotas_and_type(
            256 * 1024 * 1024,
            65_536,
            "potemkin-rootfs",
        ));

        let fhs_dirs = [
            "/bin",
            "/usr",
            "/usr/bin",
            "/usr/local",
            "/usr/local/bin",
            "/usr/lib",
            "/etc",
            "/var",
            "/var/log",
            "/opt",
            "/mnt",
            "/home",
            "/dev",
            "/proc",
            "/sys",
        ];
        for d in fhs_dirs {
            root_fs.mkdir(&VfsPath::new(d)?, 0o755)?;
        }
        root_fs.mkdir(&VfsPath::new("/root")?, 0o700)?;
        root_fs.mkdir(&VfsPath::new("/tmp")?, 0o1777)?;
        root_fs.mkdir(&VfsPath::new("/var/tmp")?, 0o1777)?;

        let home = VfsPath::new(&format!("/home/{user}"))?;
        root_fs.mkdir(&home, 0o755)?;
        root_fs.set_owner(&home, 1000, 1000)?;
        for sub in [".local", ".local/bin", ".config", ".cache"] {
            let p = home.join(sub)?;
            root_fs.mkdir(&p, 0o755)?;
            root_fs.set_owner(&p, 1000, 1000)?;
        }

        write_seed_file(
            &root_fs,
            &home.join(".bashrc")?,
            b"# ~/.bashrc\nexport PATH=\"/usr/local/bin:/usr/bin:/bin\"\nexport PS1='\\u@\\h:\\w\\$ '\n",
            0o644,
            1000,
            1000,
        )?;
        write_seed_file(
            &root_fs,
            &home.join(".profile")?,
            b"# ~/.profile\nif [ -f \"$HOME/.bashrc\" ]; then . \"$HOME/.bashrc\"; fi\n",
            0o644,
            1000,
            1000,
        )?;

        write_seed_file(
            &root_fs,
            &VfsPath::new("/etc/os-release")?,
            b"NAME=\"Potemkin Linux\"\nVERSION=\"0.1\"\nID=potemkin\nID_LIKE=debian\nPRETTY_NAME=\"Potemkin Faux Linux 0.1\"\nVERSION_ID=\"0.1\"\n",
            0o644,
            0,
            0,
        )?;
        write_seed_file(
            &root_fs,
            &VfsPath::new("/etc/hostname")?,
            b"potemkin\n",
            0o644,
            0,
            0,
        )?;
        let passwd = format!(
            "root:x:0:0:root:/root:/bin/bash\n{user}:x:1000:1000:{user}:/home/{user}:/bin/bash\n"
        );
        write_seed_file(
            &root_fs,
            &VfsPath::new("/etc/passwd")?,
            passwd.as_bytes(),
            0o644,
            0,
            0,
        )?;
        let group = format!("root:x:0:\n{user}:x:1000:\nsudo:x:27:{user}\n");
        write_seed_file(
            &root_fs,
            &VfsPath::new("/etc/group")?,
            group.as_bytes(),
            0o644,
            0,
            0,
        )?;
        let sudoers = format!(
            "root ALL=(ALL:ALL) NOPASSWD: ALL\n{user} ALL=(ALL:ALL) NOPASSWD: ALL\n%sudo ALL=(ALL:ALL) NOPASSWD: ALL\n"
        );
        write_seed_file(
            &root_fs,
            &VfsPath::new("/etc/sudoers")?,
            sudoers.as_bytes(),
            0o440,
            0,
            0,
        )?;
        write_seed_file(
            &root_fs,
            &VfsPath::new("/etc/hosts")?,
            b"127.0.0.1\tlocalhost potemkin\n::1\t\tlocalhost potemkin\n",
            0o644,
            0,
            0,
        )?;
        write_seed_file(
            &root_fs,
            &VfsPath::new("/etc/resolv.conf")?,
            b"nameserver 127.0.0.53\noptions edns0\n",
            0o644,
            0,
            0,
        )?;
        root_fs.symlink("/proc/mounts", &VfsPath::new("/etc/mtab")?)?;

        let root = Self::new();
        root.mount(VfsPath::root(), root_fs)?;

        let tmp_fs = Arc::new(MemoryMount::with_quotas_and_type(
            64 * 1024 * 1024,
            16_384,
            "tmpfs",
        ));
        tmp_fs.set_mode(&VfsPath::root(), 0o1777)?;
        root.mount(VfsPath::new("/tmp")?, tmp_fs)?;

        let provider = root.mount_list_provider();

        let dev_fs = Arc::new(DevFsMount::new(Arc::clone(&telemetry)));
        dev_fs.set_mount_provider(Arc::clone(&provider));
        root.mount(VfsPath::new("/dev")?, dev_fs)?;

        let proc_fs = Arc::new(ProcFsMount::new(Arc::clone(&telemetry)));
        proc_fs.set_mount_provider(Arc::clone(&provider));
        root.mount_proc(VfsPath::new("/proc")?, proc_fs)?;

        let sys_fs = Arc::new(SysFsMount::new(telemetry));
        sys_fs.set_mount_provider(provider);
        root.mount(VfsPath::new("/sys")?, sys_fs)?;

        Ok(root)
    }

    fn mount_list_provider(&self) -> MountListProvider {
        let mounts = Arc::clone(&self.mounts);
        Arc::new(move || {
            let Ok(guard) = mounts.read() else {
                return Vec::new();
            };
            guard
                .iter()
                .map(|(path, m)| MountInfo {
                    path: path.clone(),
                    statvfs: m.statvfs().unwrap_or(StatVfs {
                        bsize: 4096,
                        blocks: 0,
                        bfree: 0,
                        bavail: 0,
                        files: 0,
                        ffree: 0,
                        fs_type: "potemkin".to_owned(),
                    }),
                    readonly: m.is_readonly(),
                })
                .collect()
        })
    }

    /// Register or replace a mount at `path`.
    pub fn mount(&self, path: VfsPath, mount: Arc<dyn VfsMount>) -> Result<(), VfsError> {
        let mut guard = self
            .mounts
            .write()
            .map_err(|_| VfsError::Io("mount table lock poisoned".to_owned()))?;
        guard.insert(path, mount);
        Ok(())
    }

    /// Register or replace a [`ProcFsMount`] at `path` so `/proc/self/*` honors caller [`ProcessContextInfo`].
    pub fn mount_proc(&self, path: VfsPath, proc_fs: Arc<ProcFsMount>) -> Result<(), VfsError> {
        {
            let mut proc_guard = self
                .proc_mounts
                .write()
                .map_err(|_| VfsError::Io("proc mount table lock poisoned".to_owned()))?;
            proc_guard.retain(|(p, _)| p != &path);
            proc_guard.push((path.clone(), Arc::clone(&proc_fs)));
        }
        self.mount(path, proc_fs)
    }

    /// Attach a change callback invoked on VFS mutations.
    pub fn set_change_callback(&self, cb: VfsChangeCallback) -> Result<(), VfsError> {
        let mut guard = self
            .change_callback
            .write()
            .map_err(|_| VfsError::Io("callback lock poisoned".to_owned()))?;
        *guard = Some(cb);
        Ok(())
    }

    /// Resolve the longest matching mount point and relative path inside that mount.
    pub fn resolve_mount(&self, path: &VfsPath) -> Result<(Arc<dyn VfsMount>, VfsPath), VfsError> {
        let (mount, rel, _) = self.resolve_mount_with_point(path)?;
        Ok((mount, rel))
    }

    fn resolve_mount_with_point(
        &self,
        path: &VfsPath,
    ) -> Result<(Arc<dyn VfsMount>, VfsPath, VfsPath), VfsError> {
        let guard = self
            .mounts
            .read()
            .map_err(|_| VfsError::Io("mount table lock poisoned".to_owned()))?;
        let mut best: Option<(&VfsPath, &Arc<dyn VfsMount>, VfsPath)> = None;
        for (mount_point, mount) in guard.iter() {
            if let Some(rel) = path.strip_prefix(mount_point) {
                let replace = match best {
                    None => true,
                    Some((best_mp, _, _)) => mount_point.as_str().len() > best_mp.as_str().len(),
                };
                if replace {
                    best = Some((mount_point, mount, rel));
                }
            }
        }
        best.map(|(mp, m, rel)| (Arc::clone(m), rel, mp.clone()))
            .ok_or_else(|| VfsError::NotFound(format!("no mount for {path}")))
    }

    /// Return snapshot summaries of all registered mount points (`(path, statvfs, readonly)`).
    pub fn mounts(&self) -> Result<Vec<(VfsPath, StatVfs, bool)>, VfsError> {
        let guard = self
            .mounts
            .read()
            .map_err(|_| VfsError::Io("mount table lock poisoned".to_owned()))?;
        let mut out = Vec::with_capacity(guard.len());
        for (path, m) in guard.iter() {
            out.push((path.clone(), m.statvfs()?, m.is_readonly()));
        }
        Ok(out)
    }

    /// Return filesystem statistics for the mount hosting `path`.
    pub fn statvfs(&self, path: &VfsPath) -> Result<StatVfs, VfsError> {
        let (mount, _) = self.resolve_mount(path)?;
        mount.statvfs()
    }

    /// Notify registered change listeners if present.
    pub fn notify_change(&self, path: &VfsPath, kind: &str) {
        if let Ok(guard) = self.change_callback.read()
            && let Some(cb) = guard.as_ref()
        {
            cb(path, kind);
        }
    }

    fn find_proc_mount(&self, mount_point: &VfsPath) -> Option<Arc<ProcFsMount>> {
        self.proc_mounts.read().ok().and_then(|g| {
            g.iter()
                .find(|(p, _)| p == mount_point)
                .map(|(_, m)| Arc::clone(m))
        })
    }

    fn has_descendant_mount(&self, path: &VfsPath) -> bool {
        let Ok(guard) = self.mounts.read() else {
            return false;
        };
        guard
            .keys()
            .any(|mp| mp != path && mp.is_same_or_descendant_of(path))
    }

    fn is_mountpoint(&self, path: &VfsPath) -> bool {
        let Ok(guard) = self.mounts.read() else {
            return false;
        };
        guard.contains_key(path)
    }

    fn stat_lstat_raw(
        &self,
        ctx: &ProcessContextInfo,
        mount_point: &VfsPath,
        mount: &Arc<dyn VfsMount>,
        rel: &VfsPath,
        abs_path: &VfsPath,
    ) -> Result<(Metadata, bool), VfsError> {
        if let Some(proc_fs) = self.find_proc_mount(mount_point) {
            return proc_fs.stat_with_ctx(Some(ctx), rel).map(|m| (m, false));
        }
        match mount.stat(rel, false) {
            Ok(meta) => Ok((meta, false)),
            Err(VfsError::NotFound(_)) if self.has_descendant_mount(abs_path) => {
                Ok((synthetic_mount_parent_meta(), true))
            }
            Err(e) => Err(e),
        }
    }

    fn readlink_raw(
        &self,
        ctx: &ProcessContextInfo,
        mount_point: &VfsPath,
        mount: &Arc<dyn VfsMount>,
        rel: &VfsPath,
    ) -> Result<String, VfsError> {
        if let Some(proc_fs) = self.find_proc_mount(mount_point) {
            return proc_fs.readlink_with_ctx(Some(ctx), rel);
        }
        mount.readlink(rel)
    }

    fn resolve_target_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
        follow_final: bool,
    ) -> Result<ResolvedTarget, VfsError> {
        let mut current = path.clone();
        let mut depth = 0usize;

        'restart: loop {
            let (root_mount, root_rel, root_mp) = self.resolve_mount_with_point(&VfsPath::root())?;
            let (root_meta, root_synth) =
                self.stat_lstat_raw(ctx, &root_mp, &root_mount, &root_rel, &VfsPath::root())?;

            let segments: Vec<&str> = current.segments().collect();
            if segments.is_empty() {
                return Ok(ResolvedTarget {
                    abs_path: VfsPath::root(),
                    mount_point: root_mp,
                    mount: root_mount,
                    rel: root_rel,
                    meta: root_meta,
                    synthetic_dir: root_synth,
                });
            }

            let mut cur_path = VfsPath::root();
            let mut cur_meta = root_meta;

            for (idx, seg) in segments.iter().enumerate() {
                let is_last = idx + 1 == segments.len();
                if cur_meta.file_type != FileType::Dir {
                    return Err(VfsError::NotADirectory(cur_path.to_string()));
                }
                check_dac_perm(ctx, &cur_meta, 0o1)?;

                let next_path = cur_path.push_segment(seg)?;
                let (mount, rel, mount_point) = self.resolve_mount_with_point(&next_path)?;
                let (meta, synthetic_dir) =
                    self.stat_lstat_raw(ctx, &mount_point, &mount, &rel, &next_path)?;

                if meta.file_type == FileType::Symlink && (!is_last || follow_final) {
                    depth += 1;
                    if depth > MAX_SYMLINK_DEPTH {
                        return Err(VfsError::SymlinkLoop(path.to_string()));
                    }
                    let target = self.readlink_raw(ctx, &mount_point, &mount, &rel)?;
                    let mut next = if target.starts_with('/') {
                        VfsPath::new(&target)?
                    } else {
                        cur_path.join(&target)?
                    };
                    for rem in &segments[idx + 1..] {
                        next = next.push_segment(rem)?;
                    }
                    current = next;
                    continue 'restart;
                }

                if is_last {
                    return Ok(ResolvedTarget {
                        abs_path: next_path,
                        mount_point,
                        mount,
                        rel,
                        meta,
                        synthetic_dir,
                    });
                }

                cur_path = next_path;
                cur_meta = meta;
            }
        }
    }

    fn resolve_parent_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
    ) -> Result<(ResolvedTarget, String, VfsPath), VfsError> {
        let Some(parent) = path.parent() else {
            return Err(VfsError::InvalidInput("root has no parent".to_owned()));
        };
        let Some(name) = path.file_name() else {
            return Err(VfsError::InvalidInput("missing file name".to_owned()));
        };
        let resolved_parent = self.resolve_target_with_ctx(ctx, &parent, true)?;
        if resolved_parent.meta.file_type != FileType::Dir {
            return Err(VfsError::NotADirectory(
                resolved_parent.abs_path.to_string(),
            ));
        }
        check_dac_perm(ctx, &resolved_parent.meta, 0o1)?;
        let abs_target = resolved_parent.abs_path.push_segment(name)?;
        Ok((resolved_parent, name.to_owned(), abs_target))
    }

    fn resolve_create_target_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
    ) -> Result<(ResolvedTarget, String, VfsPath), VfsError> {
        let mut current = path.clone();
        let mut depth = 0usize;

        'restart: loop {
            let (root_mount, root_rel, root_mp) = self.resolve_mount_with_point(&VfsPath::root())?;
            let (root_meta, root_synth) =
                self.stat_lstat_raw(ctx, &root_mp, &root_mount, &root_rel, &VfsPath::root())?;

            let segments: Vec<&str> = current.segments().collect();
            if segments.is_empty() {
                return Err(VfsError::IsADirectory("/".to_owned()));
            }

            let mut cur_path = VfsPath::root();
            let mut cur_mount_point = root_mp;
            let mut cur_mount = root_mount;
            let mut cur_rel = root_rel;
            let mut cur_meta = root_meta;
            let mut cur_synth = root_synth;

            for (idx, seg) in segments.iter().enumerate() {
                let is_last = idx + 1 == segments.len();
                if cur_meta.file_type != FileType::Dir {
                    return Err(VfsError::NotADirectory(cur_path.to_string()));
                }
                check_dac_perm(ctx, &cur_meta, 0o1)?;

                let next_path = cur_path.push_segment(seg)?;
                let (mount, rel, mount_point) = self.resolve_mount_with_point(&next_path)?;
                match self.stat_lstat_raw(ctx, &mount_point, &mount, &rel, &next_path) {
                    Ok((meta, synthetic_dir)) => {
                        if meta.file_type == FileType::Symlink {
                            depth += 1;
                            if depth > MAX_SYMLINK_DEPTH {
                                return Err(VfsError::SymlinkLoop(path.to_string()));
                            }
                            let target = self.readlink_raw(ctx, &mount_point, &mount, &rel)?;
                            let mut next = if target.starts_with('/') {
                                VfsPath::new(&target)?
                            } else {
                                cur_path.join(&target)?
                            };
                            for rem in &segments[idx + 1..] {
                                next = next.push_segment(rem)?;
                            }
                            current = next;
                            continue 'restart;
                        }
                        if is_last {
                            return Err(VfsError::AlreadyExists(next_path.to_string()));
                        }
                        cur_path = next_path;
                        cur_mount_point = mount_point;
                        cur_mount = mount;
                        cur_rel = rel;
                        cur_meta = meta;
                        cur_synth = synthetic_dir;
                    }
                    Err(VfsError::NotFound(_)) if is_last => {
                        let parent_resolved = ResolvedTarget {
                            abs_path: cur_path,
                            mount_point: cur_mount_point,
                            mount: cur_mount,
                            rel: cur_rel,
                            meta: cur_meta,
                            synthetic_dir: cur_synth,
                        };
                        return Ok((parent_resolved, (*seg).to_owned(), next_path));
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }

    /// Resolve a path across mount boundaries and symlinks to its canonical [`VfsPath`].
    pub fn resolve_path_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
        follow_final_symlink: bool,
    ) -> Result<VfsPath, VfsError> {
        Ok(self
            .resolve_target_with_ctx(ctx, path, follow_final_symlink)?
            .abs_path)
    }

    /// Open a path on behalf of a virtual process context.
    pub fn open_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
        flags: OpenFlags,
    ) -> Result<Box<dyn VfsFile>, VfsError> {
        let muting =
            flags.write || flags.create || flags.create_new || flags.truncate || flags.append;

        if flags.create_new && self.resolve_target_with_ctx(ctx, path, false).is_ok() {
            return Err(VfsError::AlreadyExists(path.to_string()));
        }

        match self.resolve_target_with_ctx(ctx, path, true) {
            Ok(resolved) => {
                if flags.create_new {
                    return Err(VfsError::AlreadyExists(path.to_string()));
                }
                if muting {
                    // Enforce EROFS unconditionally before DAC bits, except existing CharDevice
                    // (e.g. /dev/null on DevFsMount, which validates its own writability).
                    if resolved.mount.is_readonly()
                        && resolved.meta.file_type != FileType::CharDevice
                    {
                        return Err(VfsError::ReadOnly(format!(
                            "mount {} is read-only",
                            resolved.mount_point
                        )));
                    }
                }
                if resolved.meta.file_type == FileType::Dir {
                    if muting {
                        return Err(VfsError::IsADirectory(path.to_string()));
                    }
                    if flags.read {
                        check_dac_perm(ctx, &resolved.meta, 0o4)?;
                    }
                    return self.open_resolved(&resolved, ctx, flags);
                }

                if flags.read {
                    check_dac_perm(ctx, &resolved.meta, 0o4)?;
                }
                if flags.write || flags.truncate || flags.append {
                    check_dac_perm(ctx, &resolved.meta, 0o2)?;
                }

                let file = self.open_resolved(&resolved, ctx, flags)?;
                if flags.truncate && (flags.write || flags.append) {
                    self.notify_change(&resolved.abs_path, "truncate");
                }
                Ok(self.wrap_notifying(file, resolved.abs_path, flags.write || flags.append))
            }
            Err(VfsError::NotFound(_)) if flags.create || flags.create_new => {
                let (parent_resolved, _, abs_target) =
                    self.resolve_create_target_with_ctx(ctx, path)?;
                let (mount, rel, mount_point) = self.resolve_mount_with_point(&abs_target)?;
                if mount.is_readonly() {
                    return Err(VfsError::ReadOnly(format!(
                        "mount {mount_point} is read-only"
                    )));
                }
                check_dac_perm(ctx, &parent_resolved.meta, 0o2 | 0o1)?;

                let mut effective_flags = flags;
                let base_mode = if flags.mode == 0 {
                    0o644
                } else {
                    flags.mode & 0o7777
                };
                effective_flags.mode = base_mode & !ctx.umask & 0o7777;

                let file = mount.open(&rel, effective_flags)?;
                let _ = mount.set_owner(&rel, ctx.uid, ctx.gid);
                self.notify_change(&abs_target, "create");
                Ok(self.wrap_notifying(file, abs_target, true))
            }
            Err(e) => Err(e),
        }
    }

    fn open_resolved(
        &self,
        resolved: &ResolvedTarget,
        ctx: &ProcessContextInfo,
        flags: OpenFlags,
    ) -> Result<Box<dyn VfsFile>, VfsError> {
        if let Some(proc_fs) = self.find_proc_mount(&resolved.mount_point) {
            return proc_fs.open_with_ctx(Some(ctx), &resolved.rel, flags);
        }
        resolved.mount.open(&resolved.rel, flags)
    }

    fn wrap_notifying(
        &self,
        inner: Box<dyn VfsFile>,
        path: VfsPath,
        can_mutate: bool,
    ) -> Box<dyn VfsFile> {
        if !can_mutate {
            return inner;
        }
        let has_cb = self
            .change_callback
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);
        if has_cb {
            Box::new(NotifyingFile {
                inner,
                path,
                callback: Arc::clone(&self.change_callback),
            })
        } else {
            inner
        }
    }

    /// Query file or symlink metadata on behalf of `ctx`.
    pub fn stat_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
        follow_symlinks: bool,
    ) -> Result<Metadata, VfsError> {
        Ok(self
            .resolve_target_with_ctx(ctx, path, follow_symlinks)?
            .meta)
    }

    /// Read directory entries on behalf of `ctx`, merging child mountpoints.
    pub fn read_dir_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
    ) -> Result<Vec<DirEntry>, VfsError> {
        let resolved = self.resolve_target_with_ctx(ctx, path, true)?;
        if resolved.meta.file_type != FileType::Dir {
            return Err(VfsError::NotADirectory(path.to_string()));
        }
        check_dac_perm(ctx, &resolved.meta, 0o4 | 0o1)?;

        let mut map: BTreeMap<String, DirEntry> = BTreeMap::new();
        if !resolved.synthetic_dir {
            let entries = if let Some(proc_fs) = self.find_proc_mount(&resolved.mount_point) {
                proc_fs.read_dir_with_ctx(Some(ctx), &resolved.rel)?
            } else {
                resolved.mount.read_dir(&resolved.rel)?
            };
            for entry in entries {
                map.insert(entry.name.clone(), entry);
            }
        }

        if let Ok(guard) = self.mounts.read() {
            for mp in guard.keys() {
                if mp == &VfsPath::root() {
                    continue;
                }
                if let Some(rel_to_dir) = mp.strip_prefix(&resolved.abs_path)
                    && let Some(first_seg) = rel_to_dir.segments().next()
                {
                    map.entry(first_seg.to_owned()).or_insert_with(|| DirEntry {
                        name: first_seg.to_owned(),
                        file_type: FileType::Dir,
                        ino: synthetic_ino(&resolved.abs_path, first_seg),
                    });
                }
            }
        }

        Ok(map.into_values().collect())
    }

    /// Create a directory on behalf of `ctx`.
    pub fn mkdir_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
        mode: u32,
    ) -> Result<(), VfsError> {
        if path.as_str() == "/" {
            return Err(VfsError::AlreadyExists("/".to_owned()));
        }
        let (parent, _, abs_target) = self.resolve_parent_with_ctx(ctx, path)?;
        let (mount, rel, mount_point) = self.resolve_mount_with_point(&abs_target)?;
        if mount.is_readonly() {
            return Err(VfsError::ReadOnly(format!(
                "mount {mount_point} is read-only"
            )));
        }
        check_dac_perm(ctx, &parent.meta, 0o2 | 0o1)?;
        let base_mode = if mode == 0 { 0o755 } else { mode & 0o7777 };
        let effective_mode = base_mode & !ctx.umask & 0o7777;
        mount.mkdir(&rel, effective_mode)?;
        let _ = mount.set_owner(&rel, ctx.uid, ctx.gid);
        self.notify_change(&abs_target, "mkdir");
        Ok(())
    }

    /// Unlink a file or symlink on behalf of `ctx`.
    pub fn unlink_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
    ) -> Result<(), VfsError> {
        if path.as_str() == "/" {
            return Err(VfsError::IsADirectory("/".to_owned()));
        }
        let (parent, name, abs_target) = self.resolve_parent_with_ctx(ctx, path)?;
        if self.is_mountpoint(&abs_target) {
            return Err(VfsError::PermissionDenied(format!(
                "cannot unlink active mountpoint {abs_target}"
            )));
        }
        let (mount, rel, mount_point) = self.resolve_mount_with_point(&abs_target)?;
        if mount.is_readonly() {
            return Err(VfsError::ReadOnly(format!(
                "mount {mount_point} is read-only"
            )));
        }
        check_dac_perm(ctx, &parent.meta, 0o2 | 0o1)?;
        let target_meta = mount.stat(&rel, false)?;
        check_sticky_bit(ctx, &parent.meta, &target_meta)?;
        let _ = name;
        mount.unlink(&rel)?;
        self.notify_change(&abs_target, "unlink");
        Ok(())
    }

    /// Remove an empty directory on behalf of `ctx`.
    pub fn rmdir_with_ctx(&self, ctx: &ProcessContextInfo, path: &VfsPath) -> Result<(), VfsError> {
        if path.as_str() == "/" {
            return Err(VfsError::PermissionDenied(
                "cannot remove root directory".to_owned(),
            ));
        }
        let (parent, _, abs_target) = self.resolve_parent_with_ctx(ctx, path)?;
        if self.is_mountpoint(&abs_target) || self.has_descendant_mount(&abs_target) {
            return Err(VfsError::PermissionDenied(format!(
                "cannot remove active mountpoint {abs_target}"
            )));
        }
        let (mount, rel, mount_point) = self.resolve_mount_with_point(&abs_target)?;
        if mount.is_readonly() {
            return Err(VfsError::ReadOnly(format!(
                "mount {mount_point} is read-only"
            )));
        }
        check_dac_perm(ctx, &parent.meta, 0o2 | 0o1)?;
        let target_meta = mount.stat(&rel, false)?;
        check_sticky_bit(ctx, &parent.meta, &target_meta)?;
        mount.rmdir(&rel)?;
        self.notify_change(&abs_target, "rmdir");
        Ok(())
    }

    /// Rename a path within the same mount, returning `EXDEV` across mount boundaries.
    pub fn rename_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        from: &VfsPath,
        to: &VfsPath,
    ) -> Result<(), VfsError> {
        if from.as_str() == "/" || to.as_str() == "/" {
            return Err(VfsError::InvalidInput(
                "cannot rename root directory".to_owned(),
            ));
        }
        let (from_parent, _, abs_from) = self.resolve_parent_with_ctx(ctx, from)?;
        let (to_parent, _, abs_to) = self.resolve_parent_with_ctx(ctx, to)?;

        let (mount_from, rel_from, mp_from) = self.resolve_mount_with_point(&abs_from)?;
        let (mount_to, rel_to, mp_to) = self.resolve_mount_with_point(&abs_to)?;

        if mp_from != mp_to || !Arc::ptr_eq(&mount_from, &mount_to) {
            return Err(VfsError::CrossDevice(format!(
                "cross-device rename from {abs_from} ({mp_from}) to {abs_to} ({mp_to})"
            )));
        }
        if self.is_mountpoint(&abs_from) || self.is_mountpoint(&abs_to) {
            return Err(VfsError::PermissionDenied(
                "cannot rename active mountpoint".to_owned(),
            ));
        }
        if mount_from.is_readonly() {
            return Err(VfsError::ReadOnly(format!("mount {mp_from} is read-only")));
        }

        check_dac_perm(ctx, &from_parent.meta, 0o2 | 0o1)?;
        check_dac_perm(ctx, &to_parent.meta, 0o2 | 0o1)?;

        let from_meta = mount_from.stat(&rel_from, false)?;
        check_sticky_bit(ctx, &from_parent.meta, &from_meta)?;
        if let Ok(to_meta) = mount_to.stat(&rel_to, false) {
            check_sticky_bit(ctx, &to_parent.meta, &to_meta)?;
        }

        mount_from.rename(&rel_from, &rel_to)?;
        self.notify_change(&abs_to, "rename");
        Ok(())
    }

    /// Create a hard link within the same mount, returning `EXDEV` across mount boundaries.
    pub fn link_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        existing: &VfsPath,
        new_link: &VfsPath,
    ) -> Result<(), VfsError> {
        if new_link.as_str() == "/" {
            return Err(VfsError::AlreadyExists("/".to_owned()));
        }
        let existing_res = self.resolve_target_with_ctx(ctx, existing, false)?;
        let (to_parent, _, abs_new) = self.resolve_parent_with_ctx(ctx, new_link)?;
        let (mount_new, rel_new, mp_new) = self.resolve_mount_with_point(&abs_new)?;

        if existing_res.mount_point != mp_new || !Arc::ptr_eq(&existing_res.mount, &mount_new) {
            return Err(VfsError::CrossDevice(format!(
                "cross-device link from {} ({}) to {abs_new} ({mp_new})",
                existing_res.abs_path, existing_res.mount_point
            )));
        }
        if mount_new.is_readonly() {
            return Err(VfsError::ReadOnly(format!("mount {mp_new} is read-only")));
        }
        check_dac_perm(ctx, &to_parent.meta, 0o2 | 0o1)?;

        mount_new.link(&existing_res.rel, &rel_new)?;
        self.notify_change(&abs_new, "link");
        Ok(())
    }

    /// Create a symbolic link on behalf of `ctx`.
    pub fn symlink_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        target: &str,
        link: &VfsPath,
    ) -> Result<(), VfsError> {
        if link.as_str() == "/" {
            return Err(VfsError::AlreadyExists("/".to_owned()));
        }
        let (parent, _, abs_link) = self.resolve_parent_with_ctx(ctx, link)?;
        let (mount, rel, mount_point) = self.resolve_mount_with_point(&abs_link)?;
        if mount.is_readonly() {
            return Err(VfsError::ReadOnly(format!(
                "mount {mount_point} is read-only"
            )));
        }
        check_dac_perm(ctx, &parent.meta, 0o2 | 0o1)?;
        mount.symlink(target, &rel)?;
        let _ = mount.set_owner(&rel, ctx.uid, ctx.gid);
        self.notify_change(&abs_link, "symlink");
        Ok(())
    }

    /// Read a symbolic link target on behalf of `ctx`.
    pub fn readlink_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
    ) -> Result<String, VfsError> {
        let resolved = self.resolve_target_with_ctx(ctx, path, false)?;
        if resolved.meta.file_type != FileType::Symlink {
            return Err(VfsError::InvalidInput(format!("not a symlink: {path}")));
        }
        self.readlink_raw(ctx, &resolved.mount_point, &resolved.mount, &resolved.rel)
    }

    /// Change mode bits on behalf of `ctx`.
    pub fn set_mode_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
        mode: u32,
    ) -> Result<(), VfsError> {
        let resolved = self.resolve_target_with_ctx(ctx, path, true)?;
        if resolved.mount.is_readonly() {
            return Err(VfsError::ReadOnly(format!(
                "mount {} is read-only",
                resolved.mount_point
            )));
        }
        if ctx.uid != 0 && ctx.uid != resolved.meta.uid {
            return Err(VfsError::PermissionDenied(format!(
                "uid {} cannot chmod {}",
                ctx.uid, resolved.abs_path
            )));
        }
        resolved.mount.set_mode(&resolved.rel, mode)?;
        self.notify_change(&resolved.abs_path, "chmod");
        Ok(())
    }

    /// Change ownership on behalf of `ctx`.
    pub fn set_owner_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
        uid: u32,
        gid: u32,
    ) -> Result<(), VfsError> {
        let resolved = self.resolve_target_with_ctx(ctx, path, true)?;
        if resolved.mount.is_readonly() {
            return Err(VfsError::ReadOnly(format!(
                "mount {} is read-only",
                resolved.mount_point
            )));
        }
        if ctx.uid != 0 {
            return Err(VfsError::PermissionDenied(format!(
                "uid {} cannot chown {}",
                ctx.uid, resolved.abs_path
            )));
        }
        resolved.mount.set_owner(&resolved.rel, uid, gid)?;
        self.notify_change(&resolved.abs_path, "chown");
        Ok(())
    }

    /// Update timestamps on behalf of `ctx`.
    pub fn set_times_with_ctx(
        &self,
        ctx: &ProcessContextInfo,
        path: &VfsPath,
        atime_ns: Option<i64>,
        mtime_ns: Option<i64>,
    ) -> Result<(), VfsError> {
        let resolved = self.resolve_target_with_ctx(ctx, path, true)?;
        if resolved.mount.is_readonly() {
            return Err(VfsError::ReadOnly(format!(
                "mount {} is read-only",
                resolved.mount_point
            )));
        }
        if ctx.uid != 0 && ctx.uid != resolved.meta.uid {
            return Err(VfsError::PermissionDenied(format!(
                "uid {} cannot set times on {}",
                ctx.uid, resolved.abs_path
            )));
        }
        resolved
            .mount
            .set_times(&resolved.rel, atime_ns, mtime_ns)?;
        self.notify_change(&resolved.abs_path, "utimes");
        Ok(())
    }
}

impl std::fmt::Debug for VirtualRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualRoot").finish_non_exhaustive()
    }
}

struct ResolvedTarget {
    abs_path: VfsPath,
    mount_point: VfsPath,
    mount: Arc<dyn VfsMount>,
    rel: VfsPath,
    meta: Metadata,
    synthetic_dir: bool,
}

struct NotifyingFile {
    inner: Box<dyn VfsFile>,
    path: VfsPath,
    callback: Arc<RwLock<Option<VfsChangeCallback>>>,
}

impl NotifyingFile {
    fn notify(&self, kind: &str) {
        if let Ok(guard) = self.callback.read()
            && let Some(cb) = guard.as_ref()
        {
            cb(&self.path, kind);
        }
    }
}

impl VfsFile for NotifyingFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        let n = self.inner.write_at(offset, buf)?;
        self.notify("write");
        Ok(n)
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.inner.read(buf)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, VfsError> {
        let n = self.inner.write(buf)?;
        self.notify("write");
        Ok(n)
    }

    fn seek(&mut self, offset: SeekFrom) -> Result<u64, VfsError> {
        self.inner.seek(offset)
    }

    fn set_len(&self, size: u64) -> Result<(), VfsError> {
        self.inner.set_len(size)?;
        self.notify("truncate");
        Ok(())
    }

    fn metadata(&self) -> Result<Metadata, VfsError> {
        self.inner.metadata()
    }

    fn flush(&self) -> Result<(), VfsError> {
        self.inner.flush()
    }
}

fn check_dac_perm(
    ctx: &ProcessContextInfo,
    meta: &Metadata,
    required_rwx: u32,
) -> Result<(), VfsError> {
    if ctx.uid == 0 {
        return Ok(());
    }
    let shift = if ctx.uid == meta.uid {
        6
    } else if ctx.gid == meta.gid {
        3
    } else {
        0
    };
    let granted = (meta.mode >> shift) & 0o7;
    if (granted & required_rwx) == required_rwx {
        Ok(())
    } else {
        Err(VfsError::AccessDenied(format!(
            "uid {} denied mode {:o} (need {:o})",
            ctx.uid, meta.mode, required_rwx
        )))
    }
}

fn check_sticky_bit(
    ctx: &ProcessContextInfo,
    parent_meta: &Metadata,
    target_meta: &Metadata,
) -> Result<(), VfsError> {
    if ctx.uid == 0 || (parent_meta.mode & 0o1000) == 0 {
        return Ok(());
    }
    if ctx.uid == parent_meta.uid || ctx.uid == target_meta.uid {
        return Ok(());
    }
    Err(VfsError::PermissionDenied(
        "sticky bit prevents removal by non-owner".to_owned(),
    ))
}

fn synthetic_mount_parent_meta() -> Metadata {
    Metadata {
        file_type: FileType::Dir,
        len: 0,
        mode: 0o755,
        uid: 0,
        gid: 0,
        readonly: false,
        atime_ns: 0,
        mtime_ns: 0,
        ctime_ns: 0,
        ino: 2,
        nlink: 2,
    }
}

fn synthetic_ino(parent: &VfsPath, name: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in parent.as_str().as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    for &b in name.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h.max(100)
}

fn validate_username(user: &str) -> Result<(), VfsError> {
    if user.is_empty()
        || user == "."
        || user == ".."
        || user.contains('/')
        || user.contains('\\')
        || user.contains('\0')
        || user.contains(':')
    {
        return Err(VfsError::InvalidInput(format!("invalid username: {user}")));
    }
    Ok(())
}

fn write_seed_file(
    mount: &MemoryMount,
    path: &VfsPath,
    bytes: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<(), VfsError> {
    let mut f = mount.open(
        path,
        OpenFlags {
            write: true,
            create_new: true,
            mode,
            ..Default::default()
        },
    )?;
    if !bytes.is_empty() {
        f.write(bytes)?;
    }
    f.flush()?;
    mount.set_owner(path, uid, gid)?;
    Ok(())
}
