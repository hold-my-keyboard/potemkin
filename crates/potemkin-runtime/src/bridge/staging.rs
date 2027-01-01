//! Per-invocation `TempDir` staging, host path confinement, and VFS sync-back.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use potemkin_vfs::{FileType, OpenFlags, ProcessContextInfo, VfsError, VfsPath, VirtualRoot};
use tempfile::TempDir;

use crate::{RuntimeError, RuntimeEvent, RuntimeEventSink};

const DEFAULT_MAX_STAGED_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
enum StagedNode {
    Dir,
    File(Vec<u8>),
}

/// Per-invocation host staging directory mirroring permitted VFS mounts.
pub(super) struct StagedWorkspace {
    _temp_dir: TempDir,
    canonical_root: PathBuf,
    staged_mounts: Vec<VfsPath>,
    before_state: BTreeMap<VfsPath, StagedNode>,
    staged_symlinks: BTreeMap<VfsPath, (VfsPath, StagedNode)>,
    synthetic_cwd_dirs: BTreeSet<VfsPath>,
    max_staged_bytes: usize,
}

impl StagedWorkspace {
    /// Materialize permitted `allowed_mounts` from `vfs` into a fresh `TempDir`.
    pub(super) fn create(
        vfs: &VirtualRoot,
        vfs_ctx: &ProcessContextInfo,
        allowed_mounts: &[VfsPath],
        cwd: &VfsPath,
        max_staged_bytes: usize,
    ) -> Result<(Self, PathBuf), RuntimeError> {
        let temp_dir = TempDir::new()?;
        let canonical_root = std::fs::canonicalize(temp_dir.path())?;
        let staged_mounts = deduplicate_mounts(allowed_mounts);
        let max_bytes = max_staged_bytes.clamp(1024, DEFAULT_MAX_STAGED_BYTES);
        let mut before_state = BTreeMap::new();
        let mut staged_symlinks = BTreeMap::new();
        let mut total_bytes = 0usize;

        for mount_prefix in &staged_mounts {
            let mut visited_dirs = BTreeSet::new();
            stage_vfs_subtree(
                vfs,
                vfs_ctx,
                mount_prefix,
                &canonical_root,
                &staged_mounts,
                max_bytes,
                &mut total_bytes,
                &mut visited_dirs,
                &mut before_state,
                &mut staged_symlinks,
            )?;
        }

        let staged_cwd = translate_vfs_path_to_host(&canonical_root, cwd)?;
        let mut synthetic_cwd_dirs = BTreeSet::new();
        if !staged_cwd.exists() {
            // Track any directory created purely so `staged_cwd` exists on disk, so we don't
            // create spurious empty directories in VFS if the bridge writes nothing there.
            let mut cursor = Some(cwd.clone());
            while let Some(dir_path) = cursor {
                if dir_path == VfsPath::root() || before_state.contains_key(&dir_path) {
                    break;
                }
                synthetic_cwd_dirs.insert(dir_path.clone());
                cursor = dir_path.parent();
            }
            std::fs::create_dir_all(&staged_cwd)?;
        }

        Ok((
            Self {
                _temp_dir: temp_dir,
                canonical_root,
                staged_mounts,
                before_state,
                staged_symlinks,
                synthetic_cwd_dirs,
                max_staged_bytes: max_bytes,
            },
            staged_cwd,
        ))
    }

    /// Translate a validated [`VfsPath`] into a host path confined inside the staging directory.
    pub(super) fn translate_path(&self, vfs_path: &VfsPath) -> Result<PathBuf, RuntimeError> {
        translate_vfs_path_to_host(&self.canonical_root, vfs_path)
    }

    /// Diff the staging directory against `before_state` and sync additions, modifications,
    /// and deletions back into `vfs`, emitting [`RuntimeEvent::VfsChanged`].
    pub(super) fn sync_back(
        &self,
        vfs: &VirtualRoot,
        vfs_ctx: &ProcessContextInfo,
        events: &Option<Arc<dyn RuntimeEventSink>>,
    ) -> Result<(), RuntimeError> {
        let mut after_state = BTreeMap::new();
        let mut after_bytes = 0usize;
        for mount_prefix in &self.staged_mounts {
            let host_prefix = translate_vfs_path_to_host(&self.canonical_root, mount_prefix)?;
            match std::fs::symlink_metadata(&host_prefix) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(RuntimeError::BridgeDenied(format!(
                            "host symlink created at staged mount '{mount_prefix}'"
                        )));
                    }
                    collect_host_subtree(
                        &self.canonical_root,
                        &host_prefix,
                        mount_prefix,
                        self.max_staged_bytes,
                        &mut after_bytes,
                        &mut after_state,
                    )?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(RuntimeError::Io(err)),
            }
        }

        // Reconcile staged in-mount symlinks: preserve VFS symlinks when unmodified, and
        // redirect any host-side edits through to their canonical in-mount VFS targets.
        for (link_path, (canonical_target, orig_node)) in &self.staged_symlinks {
            match after_state.remove(link_path) {
                Some(new_node) if new_node != *orig_node => {
                    if matches!(
                        (&orig_node, &new_node),
                        (StagedNode::File(_), StagedNode::File(_))
                    ) {
                        after_state.insert(canonical_target.clone(), new_node);
                    }
                }
                _ => {}
            }
        }

        // Ignore synthetic `cwd` directories if they remained completely empty.
        for synth_dir in &self.synthetic_cwd_dirs {
            let has_descendant = after_state
                .keys()
                .any(|p| p != synth_dir && p.strip_prefix(synth_dir).is_some());
            if !has_descendant {
                after_state.remove(synth_dir);
            }
        }

        // 1. Deletions (deepest paths first so children precede parent directories).
        let mut deletions: Vec<(&VfsPath, &StagedNode)> = self
            .before_state
            .iter()
            .filter(|(path, _)| !after_state.contains_key(*path))
            .collect();
        deletions.sort_by(|(a, _), (b, _)| {
            path_depth(b)
                .cmp(&path_depth(a))
                .then_with(|| b.as_str().cmp(a.as_str()))
        });
        for (path, old_node) in deletions {
            if *path == VfsPath::root() {
                continue;
            }
            match old_node {
                StagedNode::File(_) => {
                    vfs.unlink_with_ctx(vfs_ctx, path)?;
                    emit_vfs_changed(events, path, "unlink");
                }
                StagedNode::Dir => {
                    vfs.rmdir_with_ctx(vfs_ctx, path)?;
                    emit_vfs_changed(events, path, "rmdir");
                }
            }
        }

        // 2. Type changes (File <-> Dir).
        for (path, old_node) in &self.before_state {
            let Some(new_node) = after_state.get(path) else {
                continue;
            };
            match (old_node, new_node) {
                (StagedNode::File(_), StagedNode::Dir) => {
                    vfs.unlink_with_ctx(vfs_ctx, path)?;
                    emit_vfs_changed(events, path, "unlink");
                    vfs.mkdir_with_ctx(vfs_ctx, path, 0o755)?;
                    emit_vfs_changed(events, path, "mkdir");
                }
                (StagedNode::Dir, StagedNode::File(bytes)) => {
                    if *path == VfsPath::root() {
                        return Err(RuntimeError::BridgeDenied(
                            "cannot replace root directory with file".to_owned(),
                        ));
                    }
                    vfs.rmdir_with_ctx(vfs_ctx, path)?;
                    emit_vfs_changed(events, path, "rmdir");
                    write_new_vfs_file(vfs, vfs_ctx, path, bytes)?;
                    emit_vfs_changed(events, path, "create");
                }
                _ => {}
            }
        }

        // 3. Additions (shallowest paths first so parent directories precede children).
        let mut additions: Vec<(&VfsPath, &StagedNode)> = after_state
            .iter()
            .filter(|(path, _)| !self.before_state.contains_key(*path))
            .collect();
        additions.sort_by(|(a, _), (b, _)| {
            path_depth(a)
                .cmp(&path_depth(b))
                .then_with(|| a.as_str().cmp(b.as_str()))
        });
        for (path, new_node) in additions {
            if *path == VfsPath::root() {
                continue;
            }
            match new_node {
                StagedNode::Dir => {
                    vfs.mkdir_with_ctx(vfs_ctx, path, 0o755)?;
                    emit_vfs_changed(events, path, "mkdir");
                }
                StagedNode::File(bytes) => {
                    write_new_vfs_file(vfs, vfs_ctx, path, bytes)?;
                    emit_vfs_changed(events, path, "create");
                }
            }
        }

        // 4. Modified files.
        for (path, old_node) in &self.before_state {
            if let (StagedNode::File(old_bytes), Some(StagedNode::File(new_bytes))) =
                (old_node, after_state.get(path))
                && old_bytes != new_bytes
            {
                overwrite_vfs_file(vfs, vfs_ctx, path, new_bytes)?;
                emit_vfs_changed(events, path, "write");
            }
        }

        Ok(())
    }
}

fn deduplicate_mounts(mounts: &[VfsPath]) -> Vec<VfsPath> {
    let mut sorted = mounts.to_vec();
    sorted.sort_by(|a, b| {
        a.as_str()
            .len()
            .cmp(&b.as_str().len())
            .then_with(|| a.as_str().cmp(b.as_str()))
    });
    sorted.dedup();

    let mut out: Vec<VfsPath> = Vec::with_capacity(sorted.len());
    for candidate in sorted {
        if !out
            .iter()
            .any(|existing| candidate.strip_prefix(existing).is_some())
        {
            out.push(candidate);
        }
    }
    out
}

fn is_pseudo_fs_root(path: &VfsPath) -> bool {
    matches!(path.as_str(), "/proc" | "/sys" | "/dev")
}

fn is_in_staged_mounts(path: &VfsPath, staged_mounts: &[VfsPath]) -> bool {
    staged_mounts.iter().any(|m| path.strip_prefix(m).is_some())
}

#[allow(clippy::too_many_arguments)]
fn stage_vfs_subtree(
    vfs: &VirtualRoot,
    vfs_ctx: &ProcessContextInfo,
    path: &VfsPath,
    canonical_root: &Path,
    staged_mounts: &[VfsPath],
    max_bytes: usize,
    total_bytes: &mut usize,
    visited_dirs: &mut BTreeSet<VfsPath>,
    before_state: &mut BTreeMap<VfsPath, StagedNode>,
    staged_symlinks: &mut BTreeMap<VfsPath, (VfsPath, StagedNode)>,
) -> Result<(), RuntimeError> {
    if is_pseudo_fs_root(path) {
        return Ok(());
    }

    let meta = match vfs.stat_with_ctx(vfs_ctx, path, false) {
        Ok(m) => m,
        Err(VfsError::NotFound(_)) => return Ok(()),
        Err(e) => return Err(RuntimeError::Vfs(e)),
    };

    match meta.file_type {
        FileType::Dir => {
            if !visited_dirs.insert(path.clone()) {
                return Ok(());
            }
            let host_dir = translate_vfs_path_to_host(canonical_root, path)?;
            std::fs::create_dir_all(&host_dir)?;
            if *path != VfsPath::root() {
                before_state.insert(path.clone(), StagedNode::Dir);
            }
            let entries = vfs.read_dir_with_ctx(vfs_ctx, path)?;
            for entry in entries {
                let child = path.join(&entry.name)?;
                stage_vfs_subtree(
                    vfs,
                    vfs_ctx,
                    &child,
                    canonical_root,
                    staged_mounts,
                    max_bytes,
                    total_bytes,
                    visited_dirs,
                    before_state,
                    staged_symlinks,
                )?;
            }
        }
        FileType::File => {
            let host_file = translate_vfs_path_to_host(canonical_root, path)?;
            if let Some(parent) = host_file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let bytes = read_vfs_file_bounded(vfs, vfs_ctx, path, max_bytes, total_bytes)?;
            std::fs::write(&host_file, &bytes)?;
            before_state.insert(path.clone(), StagedNode::File(bytes));
        }
        FileType::Symlink => {
            // Stage valid in-mount symlinks as read-through copies in TempDir while never
            // materializing symlinks pointing outside `staged_mounts` or dangling targets.
            if let Ok(canonical) = vfs.resolve_path_with_ctx(vfs_ctx, path, true)
                && is_in_staged_mounts(&canonical, staged_mounts)
                && let Ok(target_meta) = vfs.stat_with_ctx(vfs_ctx, &canonical, true)
            {
                match target_meta.file_type {
                    FileType::File => {
                        let host_file = translate_vfs_path_to_host(canonical_root, path)?;
                        if let Some(parent) = host_file.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        let bytes = read_vfs_file_bounded(
                            vfs,
                            vfs_ctx,
                            &canonical,
                            max_bytes,
                            total_bytes,
                        )?;
                        std::fs::write(&host_file, &bytes)?;
                        staged_symlinks.insert(path.clone(), (canonical, StagedNode::File(bytes)));
                    }
                    FileType::Dir if visited_dirs.insert(canonical.clone()) => {
                        let host_dir = translate_vfs_path_to_host(canonical_root, path)?;
                        std::fs::create_dir_all(&host_dir)?;
                        staged_symlinks.insert(path.clone(), (canonical.clone(), StagedNode::Dir));
                        let entries = vfs.read_dir_with_ctx(vfs_ctx, &canonical)?;
                        for entry in entries {
                            let child_link = path.join(&entry.name)?;
                            let child_canon = canonical.join(&entry.name)?;
                            stage_symlink_dir_entry(
                                vfs,
                                vfs_ctx,
                                &child_link,
                                &child_canon,
                                canonical_root,
                                staged_mounts,
                                max_bytes,
                                total_bytes,
                                visited_dirs,
                                staged_symlinks,
                            )?;
                        }
                    }
                    _ => {}
                }
            }
        }
        FileType::CharDevice | FileType::BlockDevice | FileType::Fifo => {}
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stage_symlink_dir_entry(
    vfs: &VirtualRoot,
    vfs_ctx: &ProcessContextInfo,
    link_path: &VfsPath,
    canon_path: &VfsPath,
    canonical_root: &Path,
    staged_mounts: &[VfsPath],
    max_bytes: usize,
    total_bytes: &mut usize,
    visited_dirs: &mut BTreeSet<VfsPath>,
    staged_symlinks: &mut BTreeMap<VfsPath, (VfsPath, StagedNode)>,
) -> Result<(), RuntimeError> {
    let Ok(resolved) = vfs.resolve_path_with_ctx(vfs_ctx, canon_path, true) else {
        return Ok(());
    };
    if !is_in_staged_mounts(&resolved, staged_mounts) {
        return Ok(());
    }
    let Ok(meta) = vfs.stat_with_ctx(vfs_ctx, &resolved, true) else {
        return Ok(());
    };
    match meta.file_type {
        FileType::File => {
            let host_file = translate_vfs_path_to_host(canonical_root, link_path)?;
            if let Some(parent) = host_file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let bytes = read_vfs_file_bounded(vfs, vfs_ctx, &resolved, max_bytes, total_bytes)?;
            std::fs::write(&host_file, &bytes)?;
            staged_symlinks.insert(link_path.clone(), (resolved, StagedNode::File(bytes)));
        }
        FileType::Dir => {
            if !visited_dirs.insert(resolved.clone()) {
                return Ok(());
            }
            let host_dir = translate_vfs_path_to_host(canonical_root, link_path)?;
            std::fs::create_dir_all(&host_dir)?;
            staged_symlinks.insert(link_path.clone(), (resolved.clone(), StagedNode::Dir));
            let entries = vfs.read_dir_with_ctx(vfs_ctx, &resolved)?;
            for entry in entries {
                let child_link = link_path.join(&entry.name)?;
                let child_canon = resolved.join(&entry.name)?;
                stage_symlink_dir_entry(
                    vfs,
                    vfs_ctx,
                    &child_link,
                    &child_canon,
                    canonical_root,
                    staged_mounts,
                    max_bytes,
                    total_bytes,
                    visited_dirs,
                    staged_symlinks,
                )?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn collect_host_subtree(
    canonical_root: &Path,
    host_path: &Path,
    vfs_path: &VfsPath,
    max_bytes: usize,
    total_bytes: &mut usize,
    after_state: &mut BTreeMap<VfsPath, StagedNode>,
) -> Result<(), RuntimeError> {
    if is_pseudo_fs_root(vfs_path) {
        return Ok(());
    }

    let meta = std::fs::symlink_metadata(host_path)?;
    if meta.file_type().is_symlink() {
        return Err(RuntimeError::BridgeDenied(format!(
            "host symlink detected in staging directory at '{vfs_path}'"
        )));
    }

    let canonical_entry = std::fs::canonicalize(host_path)?;
    if !canonical_entry.starts_with(canonical_root) {
        return Err(RuntimeError::BridgeDenied(format!(
            "staged host path '{vfs_path}' escapes staging root"
        )));
    }

    if meta.is_dir() {
        if *vfs_path != VfsPath::root() {
            after_state.insert(vfs_path.clone(), StagedNode::Dir);
        }
        for entry_res in std::fs::read_dir(host_path)? {
            let entry = entry_res?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                return Err(RuntimeError::BridgeDenied(
                    "non-UTF-8 file name created in staging directory".to_owned(),
                ));
            };
            let child_vfs = vfs_path.join(name_str).map_err(|e| {
                RuntimeError::BridgeDenied(format!("invalid staged file name '{name_str}': {e}"))
            })?;
            let child_host = entry.path();
            collect_host_subtree(
                canonical_root,
                &child_host,
                &child_vfs,
                max_bytes,
                total_bytes,
                after_state,
            )?;
        }
    } else if meta.is_file() {
        if meta.len() as usize > max_bytes.saturating_sub(*total_bytes) {
            return Err(RuntimeError::BridgeDenied(format!(
                "staged host workspace exceeds {max_bytes}-byte limit at '{vfs_path}'"
            )));
        }
        let mut f = std::fs::File::open(host_path)?;
        let mut bytes = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if *total_bytes + n > max_bytes {
                return Err(RuntimeError::BridgeDenied(format!(
                    "staged host workspace exceeds {max_bytes}-byte limit at '{vfs_path}'"
                )));
            }
            *total_bytes += n;
            bytes.extend_from_slice(&buf[..n]);
        }
        after_state.insert(vfs_path.clone(), StagedNode::File(bytes));
    } else {
        return Err(RuntimeError::BridgeDenied(format!(
            "unsupported special file created in staging directory at '{vfs_path}'"
        )));
    }

    Ok(())
}

/// Translate `vfs_path` into a path inside `canonical_root` and verify no host symlink escape.
pub(super) fn translate_vfs_path_to_host(
    canonical_root: &Path,
    vfs_path: &VfsPath,
) -> Result<PathBuf, RuntimeError> {
    let mut candidate = canonical_root.to_path_buf();
    for seg in vfs_path.as_str().split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." || seg.contains('\\') || seg.contains('\0') {
            return Err(RuntimeError::BridgeDenied(format!(
                "unsafe VFS segment '{seg}' in '{vfs_path}'"
            )));
        }
        candidate.push(seg);
    }

    if !candidate.starts_with(canonical_root) {
        return Err(RuntimeError::BridgeDenied(format!(
            "translated host path escapes staging directory for '{vfs_path}'"
        )));
    }

    match std::fs::symlink_metadata(&candidate) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(RuntimeError::BridgeDenied(format!(
                    "host symlink forbidden at staged path '{vfs_path}'"
                )));
            }
            let canonical_target = std::fs::canonicalize(&candidate)?;
            if !canonical_target.starts_with(canonical_root) {
                return Err(RuntimeError::BridgeDenied(format!(
                    "staged path '{vfs_path}' resolves outside staging directory"
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut ancestor = candidate.parent();
            while let Some(dir) = ancestor {
                match std::fs::symlink_metadata(dir) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(RuntimeError::BridgeDenied(format!(
                                "host symlink ancestor forbidden for '{vfs_path}'"
                            )));
                        }
                        let canonical_anc = std::fs::canonicalize(dir)?;
                        if !canonical_anc.starts_with(canonical_root) {
                            return Err(RuntimeError::BridgeDenied(format!(
                                "ancestor of '{vfs_path}' escapes staging directory"
                            )));
                        }
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        ancestor = dir.parent();
                    }
                    Err(e) => return Err(RuntimeError::Io(e)),
                }
            }
        }
        Err(err) => return Err(RuntimeError::Io(err)),
    }

    Ok(candidate)
}

fn read_vfs_file_bounded(
    vfs: &VirtualRoot,
    vfs_ctx: &ProcessContextInfo,
    path: &VfsPath,
    max_bytes: usize,
    total_bytes: &mut usize,
) -> Result<Vec<u8>, RuntimeError> {
    let mut file = vfs.open_with_ctx(
        vfs_ctx,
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
        if *total_bytes + n > max_bytes {
            return Err(RuntimeError::BridgeDenied(format!(
                "staged VFS workspace exceeds {max_bytes}-byte limit at '{path}'"
            )));
        }
        *total_bytes += n;
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn write_new_vfs_file(
    vfs: &VirtualRoot,
    vfs_ctx: &ProcessContextInfo,
    path: &VfsPath,
    bytes: &[u8],
) -> Result<(), RuntimeError> {
    let mut file = vfs.open_with_ctx(
        vfs_ctx,
        path,
        OpenFlags {
            write: true,
            create_new: true,
            mode: 0o644,
            ..Default::default()
        },
    )?;
    write_all_vfs(&mut *file, bytes)?;
    file.flush()?;
    Ok(())
}

fn overwrite_vfs_file(
    vfs: &VirtualRoot,
    vfs_ctx: &ProcessContextInfo,
    path: &VfsPath,
    bytes: &[u8],
) -> Result<(), RuntimeError> {
    let mut file = vfs.open_with_ctx(
        vfs_ctx,
        path,
        OpenFlags {
            write: true,
            truncate: true,
            ..Default::default()
        },
    )?;
    write_all_vfs(&mut *file, bytes)?;
    file.flush()?;
    Ok(())
}

fn write_all_vfs(file: &mut dyn potemkin_vfs::VfsFile, data: &[u8]) -> Result<(), VfsError> {
    let mut offset = 0usize;
    while offset < data.len() {
        let n = file.write(&data[offset..])?;
        if n == 0 {
            return Err(VfsError::Io("VFS file write returned 0".to_owned()));
        }
        offset += n;
    }
    Ok(())
}

fn path_depth(path: &VfsPath) -> usize {
    if path.as_str() == "/" {
        0
    } else {
        path.as_str().matches('/').count()
    }
}

fn emit_vfs_changed(events: &Option<Arc<dyn RuntimeEventSink>>, path: &VfsPath, kind: &str) {
    if let Some(sink) = events {
        sink.emit(RuntimeEvent::VfsChanged {
            path: path.clone(),
            kind: kind.to_owned(),
        });
    }
}
