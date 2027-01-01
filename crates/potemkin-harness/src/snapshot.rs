use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use potemkin_vfs::{
    FileType, MemoryMount, OpenFlags, VfsError, VfsMount, VfsPath, VfsSnapshot, VirtualRoot,
};
use serde::{Deserialize, Serialize};

use crate::HarnessError;

const HARNESS_SNAPSHOT_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
enum RootEntryKind {
    Dir,
    File(Vec<u8>),
    Symlink(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RootSnapshotEntry {
    path: String,
    mode: u32,
    uid: u32,
    gid: u32,
    atime_ns: i64,
    mtime_ns: i64,
    kind: RootEntryKind,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HarnessSnapshot {
    format_version: u32,
    user: String,
    home: Option<VfsSnapshot>,
    tmp: Option<VfsSnapshot>,
    root_entries: Vec<RootSnapshotEntry>,
}

pub(crate) fn export_harness_snapshot(
    user: &str,
    vfs: &VirtualRoot,
    home_fs: Option<&Arc<MemoryMount>>,
    tmp_fs: Option<&Arc<MemoryMount>>,
) -> Result<Vec<u8>, HarnessError> {
    let home = match home_fs {
        Some(m) => Some(m.export_snapshot()?),
        None => None,
    };
    let tmp = match tmp_fs {
        Some(m) => Some(m.export_snapshot()?),
        None => None,
    };

    let excluded_mounts = collect_non_root_mounts(vfs)?;
    let (root_mount, _) = vfs.resolve_mount(&VfsPath::root())?;
    let mut root_entries = Vec::new();
    if !root_mount.is_readonly() {
        walk_root_mount(
            root_mount.as_ref(),
            &VfsPath::root(),
            &excluded_mounts,
            &mut root_entries,
        )?;
    }

    let snapshot = HarnessSnapshot {
        format_version: HARNESS_SNAPSHOT_VERSION,
        user: user.to_owned(),
        home,
        tmp,
        root_entries,
    };

    Ok(serde_json::to_vec(&snapshot)?)
}

pub(crate) fn import_harness_snapshot(
    data: &[u8],
    vfs: &VirtualRoot,
    home_fs: Option<&Arc<MemoryMount>>,
    tmp_fs: Option<&Arc<MemoryMount>>,
) -> Result<(), HarnessError> {
    let snapshot: HarnessSnapshot = serde_json::from_slice(data)?;
    if snapshot.format_version != HARNESS_SNAPSHOT_VERSION {
        return Err(HarnessError::Unsupported(format!(
            "unsupported snapshot format version: {}",
            snapshot.format_version
        )));
    }

    if let (Some(home_mount), Some(home_snap)) = (home_fs, &snapshot.home) {
        home_mount.import_snapshot(home_snap)?;
    }
    if let (Some(tmp_mount), Some(tmp_snap)) = (tmp_fs, &snapshot.tmp) {
        tmp_mount.import_snapshot(tmp_snap)?;
    }

    let excluded_mounts = collect_non_root_mounts(vfs)?;
    let (root_mount, _) = vfs.resolve_mount(&VfsPath::root())?;
    if !root_mount.is_readonly() {
        restore_root_mount(
            root_mount.as_ref(),
            &excluded_mounts,
            &snapshot.root_entries,
        )?;
    }

    Ok(())
}

fn collect_non_root_mounts(vfs: &VirtualRoot) -> Result<BTreeSet<VfsPath>, VfsError> {
    let mut out = BTreeSet::new();
    for (mp, _, _) in vfs.mounts()? {
        if mp.as_str() != "/" {
            out.insert(mp);
        }
    }
    Ok(out)
}

fn is_under_excluded(path: &VfsPath, excluded: &BTreeSet<VfsPath>) -> bool {
    excluded.iter().any(|mp| path.strip_prefix(mp).is_some())
}

fn path_depth(path: &VfsPath) -> usize {
    path.as_str().split('/').filter(|s| !s.is_empty()).count()
}

fn join_entry_name(dir: &VfsPath, name: &str) -> Result<VfsPath, VfsError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(VfsError::InvalidInput(format!(
            "invalid entry name: {name}"
        )));
    }
    dir.join(name)
}

fn walk_root_mount(
    mount: &dyn VfsMount,
    dir: &VfsPath,
    excluded: &BTreeSet<VfsPath>,
    out: &mut Vec<RootSnapshotEntry>,
) -> Result<(), VfsError> {
    let mut entries = mount.read_dir(dir)?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    for entry in entries {
        let child = join_entry_name(dir, &entry.name)?;
        if is_under_excluded(&child, excluded) {
            continue;
        }
        let meta = mount.stat(&child, false)?;
        let kind = match meta.file_type {
            FileType::Dir => RootEntryKind::Dir,
            FileType::File => {
                let bytes = read_mount_file(mount, &child)?;
                RootEntryKind::File(bytes)
            }
            FileType::Symlink => {
                let target = mount.readlink(&child)?;
                RootEntryKind::Symlink(target)
            }
            FileType::CharDevice | FileType::Fifo | FileType::BlockDevice => continue,
        };
        let is_dir = matches!(kind, RootEntryKind::Dir);
        out.push(RootSnapshotEntry {
            path: child.as_str().to_owned(),
            mode: meta.mode,
            uid: meta.uid,
            gid: meta.gid,
            atime_ns: meta.atime_ns,
            mtime_ns: meta.mtime_ns,
            kind,
        });
        if is_dir {
            walk_root_mount(mount, &child, excluded, out)?;
        }
    }
    Ok(())
}

fn read_mount_file(mount: &dyn VfsMount, path: &VfsPath) -> Result<Vec<u8>, VfsError> {
    let mut file = mount.open(
        path,
        OpenFlags {
            read: true,
            ..Default::default()
        },
    )?;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn restore_root_mount(
    mount: &dyn VfsMount,
    excluded: &BTreeSet<VfsPath>,
    desired: &[RootSnapshotEntry],
) -> Result<(), VfsError> {
    let mut current = Vec::new();
    walk_root_mount(mount, &VfsPath::root(), excluded, &mut current)?;

    let desired_map: BTreeMap<VfsPath, &RootSnapshotEntry> = desired
        .iter()
        .filter_map(|e| VfsPath::new(&e.path).ok().map(|p| (p, e)))
        .collect();

    // Remove entries not in desired (or whose type changed), deepest paths first.
    let mut to_remove: Vec<(VfsPath, bool)> = Vec::new();
    for entry in &current {
        let Ok(path) = VfsPath::new(&entry.path) else {
            continue;
        };
        let is_dir = matches!(entry.kind, RootEntryKind::Dir);
        let remove = match desired_map.get(&path) {
            None => true,
            Some(target) => {
                matches!(
                    (&entry.kind, &target.kind),
                    (
                        RootEntryKind::Dir,
                        RootEntryKind::File(_) | RootEntryKind::Symlink(_)
                    ) | (
                        RootEntryKind::File(_),
                        RootEntryKind::Dir | RootEntryKind::Symlink(_)
                    ) | (
                        RootEntryKind::Symlink(_),
                        RootEntryKind::Dir | RootEntryKind::File(_)
                    )
                )
            }
        };
        if remove {
            to_remove.push((path, is_dir));
        }
    }
    to_remove.sort_by(|(a, _), (b, _)| path_depth(b).cmp(&path_depth(a)).then_with(|| b.cmp(a)));
    for (path, is_dir) in to_remove {
        if is_dir {
            // Preserve directories that hold an excluded mountpoint as a descendant.
            if excluded.iter().any(|mp| mp.strip_prefix(&path).is_some()) {
                continue;
            }
            let _ = mount.rmdir(&path);
        } else {
            let _ = mount.unlink(&path);
        }
    }

    // Create directories shallowest first.
    let mut dirs: Vec<(VfsPath, &RootSnapshotEntry)> = Vec::new();
    let mut non_dirs: Vec<(VfsPath, &RootSnapshotEntry)> = Vec::new();
    for (path, entry) in &desired_map {
        if is_under_excluded(path, excluded) {
            continue;
        }
        if matches!(entry.kind, RootEntryKind::Dir) {
            dirs.push((path.clone(), *entry));
        } else {
            non_dirs.push((path.clone(), *entry));
        }
    }
    dirs.sort_by(|(a, _), (b, _)| path_depth(a).cmp(&path_depth(b)).then_with(|| a.cmp(b)));

    for (path, entry) in dirs {
        match mount.mkdir(&path, entry.mode) {
            Ok(()) | Err(VfsError::AlreadyExists(_)) => {}
            Err(e) => return Err(e),
        }
        let _ = mount.set_mode(&path, entry.mode);
        let _ = mount.set_owner(&path, entry.uid, entry.gid);
        let _ = mount.set_times(&path, Some(entry.atime_ns), Some(entry.mtime_ns));
    }

    for (path, entry) in non_dirs {
        match &entry.kind {
            RootEntryKind::File(bytes) => {
                let mut f = mount.open(
                    &path,
                    OpenFlags {
                        write: true,
                        create: true,
                        truncate: true,
                        mode: entry.mode,
                        ..Default::default()
                    },
                )?;
                if !bytes.is_empty() {
                    f.write(bytes)?;
                }
                f.flush()?;
                let _ = mount.set_mode(&path, entry.mode);
                let _ = mount.set_owner(&path, entry.uid, entry.gid);
                let _ = mount.set_times(&path, Some(entry.atime_ns), Some(entry.mtime_ns));
            }
            RootEntryKind::Symlink(target) => {
                if mount.stat(&path, false).is_ok() {
                    let _ = mount.unlink(&path);
                }
                mount.symlink(target, &path)?;
                let _ = mount.set_owner(&path, entry.uid, entry.gid);
            }
            RootEntryKind::Dir => {}
        }
    }

    Ok(())
}
