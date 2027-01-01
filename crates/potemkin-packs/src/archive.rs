//! Pure-Rust overlay archive reader (`ustar` `.tar` and `VfsSnapshot` `.json`) and
//! read-only [`VfsMount`] wrapper for pack overlays.

use std::collections::BTreeMap;
use std::io::SeekFrom;
use std::sync::Arc;

use potemkin_vfs::{
    DirEntry, FileType, MemoryMount, Metadata, OpenFlags, StatVfs, VfsError, VfsFile, VfsMount,
    VfsPath, VfsSnapshot,
};

use crate::PackError;

const TAR_BLOCK_SIZE: usize = 512;

/// Read-only [`VfsMount`] wrapper around a populated [`MemoryMount`].
///
/// Guarantees `is_readonly() == true`, `Metadata::readonly == true`, and `VfsError::ReadOnly`
/// (`EROFS`) on every mutating operation, even when accessed by virtual `uid == 0`.
#[derive(Debug)]
pub(crate) struct ReadOnlyOverlayMount {
    inner: Arc<MemoryMount>,
}

impl ReadOnlyOverlayMount {
    pub(crate) fn new(inner: MemoryMount) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }
}

struct ReadOnlyVfsFile {
    inner: Box<dyn VfsFile>,
}

impl VfsFile for ReadOnlyVfsFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.inner.read(buf)
    }

    fn write(&mut self, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
    }

    fn seek(&mut self, offset: SeekFrom) -> Result<u64, VfsError> {
        self.inner.seek(offset)
    }

    fn set_len(&self, _size: u64) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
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

impl VfsMount for ReadOnlyOverlayMount {
    fn open(&self, rel: &VfsPath, flags: OpenFlags) -> Result<Box<dyn VfsFile>, VfsError> {
        if flags.write || flags.create || flags.create_new || flags.truncate || flags.append {
            return Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()));
        }
        let inner = self.inner.open(rel, flags)?;
        Ok(Box::new(ReadOnlyVfsFile { inner }))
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
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
    }

    fn unlink(&self, _rel: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
    }

    fn rmdir(&self, _rel: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
    }

    fn rename(&self, _from: &VfsPath, _to: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
    }

    fn link(&self, _existing: &VfsPath, _new_link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
    }

    fn symlink(&self, _target: &str, _link: &VfsPath) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
    }

    fn readlink(&self, rel: &VfsPath) -> Result<String, VfsError> {
        self.inner.readlink(rel)
    }

    fn set_mode(&self, _rel: &VfsPath, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
    }

    fn set_owner(&self, _rel: &VfsPath, _uid: u32, _gid: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
    }

    fn set_times(
        &self,
        _rel: &VfsPath,
        _atime_ns: Option<i64>,
        _mtime_ns: Option<i64>,
    ) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly("pack overlay is read-only".to_owned()))
    }

    fn statvfs(&self) -> Result<StatVfs, VfsError> {
        let mut st = self.inner.statvfs()?;
        st.bfree = 0;
        st.bavail = 0;
        st.ffree = 0;
        st.fs_type = "potemkin-pack-ro".to_owned();
        Ok(st)
    }

    fn is_readonly(&self) -> bool {
        true
    }
}

/// Load a pack overlay archive (`.tar` POSIX ustar or `.json` [`VfsSnapshot`]) into a read-only mount.
pub(crate) fn load_overlay_mount(
    archive_rel_path: &str,
    bytes: &[u8],
) -> Result<ReadOnlyOverlayMount, PackError> {
    if archive_rel_path.ends_with(".tar.gz") || archive_rel_path.ends_with(".tgz") {
        return Err(PackError::Unsupported(format!(
            "compressed overlay {archive_rel_path} is unsupported; package uncompressed .tar or .json"
        )));
    }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return Err(PackError::Unsupported(format!(
            "gzip-compressed overlay {archive_rel_path} is unsupported; package uncompressed .tar"
        )));
    }

    let mem = if archive_rel_path.ends_with(".json") {
        let snapshot: VfsSnapshot = serde_json::from_slice(bytes)?;
        let mem = MemoryMount::new();
        mem.import_snapshot(&snapshot)?;
        mem
    } else {
        parse_ustar_into_memory_mount(bytes)?
    };

    Ok(ReadOnlyOverlayMount::new(mem))
}

fn parse_ustar_into_memory_mount(bytes: &[u8]) -> Result<MemoryMount, PackError> {
    if !bytes.len().is_multiple_of(TAR_BLOCK_SIZE) {
        return Err(PackError::InvalidArchive(
            "tar archive length is not a multiple of 512 bytes".to_owned(),
        ));
    }

    let mem = MemoryMount::new();
    let mut offset = 0usize;
    let mut next_pax_path: Option<String> = None;
    let mut next_pax_linkpath: Option<String> = None;
    let mut next_gnu_longname: Option<String> = None;
    let mut next_gnu_longlink: Option<String> = None;

    while offset + TAR_BLOCK_SIZE <= bytes.len() {
        let header = &bytes[offset..offset + TAR_BLOCK_SIZE];
        offset += TAR_BLOCK_SIZE;

        if header.iter().all(|&b| b == 0) {
            break;
        }

        verify_tar_checksum(header)?;

        let size_u64 = parse_tar_size(&header[124..136])?;
        let size = usize::try_from(size_u64)
            .map_err(|_| PackError::InvalidArchive("tar entry size overflow".to_owned()))?;
        let padded_blocks = size.div_ceil(TAR_BLOCK_SIZE);
        let padded_len = padded_blocks
            .checked_mul(TAR_BLOCK_SIZE)
            .ok_or_else(|| PackError::InvalidArchive("tar entry padding overflow".to_owned()))?;
        let payload_end = offset
            .checked_add(size)
            .ok_or_else(|| PackError::InvalidArchive("tar payload offset overflow".to_owned()))?;
        let next_offset = offset
            .checked_add(padded_len)
            .ok_or_else(|| PackError::InvalidArchive("tar block offset overflow".to_owned()))?;

        if next_offset > bytes.len() {
            return Err(PackError::InvalidArchive(
                "truncated tar entry payload".to_owned(),
            ));
        }

        let payload = &bytes[offset..payload_end];
        offset = next_offset;

        let typeflag = header[156];
        match typeflag {
            b'x' => {
                let attrs = parse_pax_records(payload)?;
                if let Some(p) = attrs.get("path") {
                    next_pax_path = Some(p.clone());
                }
                if let Some(lp) = attrs.get("linkpath") {
                    next_pax_linkpath = Some(lp.clone());
                }
                continue;
            }
            b'g' => {
                // Global PAX header: ignore for per-entry unpacking.
                continue;
            }
            b'L' => {
                next_gnu_longname = Some(decode_c_string(payload)?);
                continue;
            }
            b'K' => {
                next_gnu_longlink = Some(decode_c_string(payload)?);
                continue;
            }
            _ => {}
        }

        let raw_name = if let Some(p) = next_pax_path.take() {
            let _ = next_gnu_longname.take();
            p
        } else if let Some(p) = next_gnu_longname.take() {
            p
        } else {
            assemble_ustar_name(header)?
        };

        let raw_linkname = if let Some(lp) = next_pax_linkpath.take() {
            let _ = next_gnu_longlink.take();
            lp
        } else if let Some(lp) = next_gnu_longlink.take() {
            lp
        } else {
            decode_c_string(&header[157..257])?
        };

        let mode = u32::try_from(parse_tar_octal(&header[100..108])?).unwrap_or(0o644) & 0o7777;
        let uid = u32::try_from(parse_tar_octal(&header[108..116])?).unwrap_or(0);
        let gid = u32::try_from(parse_tar_octal(&header[116..124])?).unwrap_or(0);
        let mtime_secs = i64::try_from(parse_tar_octal(&header[136..148])?).unwrap_or(0);
        let mtime_ns = mtime_secs.saturating_mul(1_000_000_000);

        let Some(vfs_path) = sanitize_tar_entry_path(&raw_name)? else {
            continue;
        };

        match typeflag {
            b'5' => {
                ensure_dir_tree(&mem, &vfs_path, if mode == 0 { 0o755 } else { mode })?;
                let _ = mem.set_owner(&vfs_path, uid, gid);
                let _ = mem.set_times(&vfs_path, None, Some(mtime_ns));
            }
            b'0' | b'\0' => {
                if let Some(parent) = vfs_path.parent() {
                    ensure_dir_tree(&mem, &parent, 0o755)?;
                }
                let eff_mode = if mode == 0 { 0o644 } else { mode };
                let mut file = mem.open(
                    &vfs_path,
                    OpenFlags {
                        write: true,
                        create: true,
                        truncate: true,
                        mode: eff_mode,
                        ..Default::default()
                    },
                )?;
                let mut written = 0usize;
                while written < payload.len() {
                    let n = file.write(&payload[written..])?;
                    if n == 0 {
                        return Err(PackError::InvalidArchive(
                            "zero-byte write while unpacking overlay file".to_owned(),
                        ));
                    }
                    written += n;
                }
                drop(file);
                let _ = mem.set_mode(&vfs_path, eff_mode);
                let _ = mem.set_owner(&vfs_path, uid, gid);
                let _ = mem.set_times(&vfs_path, None, Some(mtime_ns));
            }
            b'2' => {
                if raw_linkname.is_empty()
                    || raw_linkname.contains('\0')
                    || raw_linkname.contains('\\')
                {
                    return Err(PackError::InvalidPath(format!(
                        "invalid symlink target in overlay tar: {raw_linkname:?}"
                    )));
                }
                if let Some(parent) = vfs_path.parent() {
                    ensure_dir_tree(&mem, &parent, 0o755)?;
                }
                mem.symlink(&raw_linkname, &vfs_path)?;
            }
            b'1' => {
                let Some(target_path) = sanitize_tar_entry_path(&raw_linkname)? else {
                    return Err(PackError::InvalidPath(format!(
                        "invalid hardlink target in overlay tar: {raw_linkname:?}"
                    )));
                };
                if let Some(parent) = vfs_path.parent() {
                    ensure_dir_tree(&mem, &parent, 0o755)?;
                }
                mem.link(&target_path, &vfs_path)?;
            }
            other => {
                return Err(PackError::Unsupported(format!(
                    "unsupported tar entry typeflag {other:#x} for {raw_name}"
                )));
            }
        }
    }

    Ok(mem)
}

fn verify_tar_checksum(header: &[u8]) -> Result<(), PackError> {
    let expected = parse_tar_octal(&header[148..156])?;
    let mut unsigned_sum: u64 = 0;
    for (idx, &b) in header.iter().enumerate() {
        if (148..156).contains(&idx) {
            unsigned_sum += u64::from(b' ');
        } else {
            unsigned_sum += u64::from(b);
        }
    }
    if unsigned_sum == expected {
        return Ok(());
    }
    Err(PackError::InvalidArchive(format!(
        "invalid tar header checksum: expected {expected:#o}, computed {unsigned_sum:#o}"
    )))
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, PackError> {
    let nul_pos = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let trimmed = std::str::from_utf8(&field[..nul_pos])
        .map_err(|_| PackError::InvalidArchive("non-UTF8 octal field in tar header".to_owned()))?
        .trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8).map_err(|_| {
        PackError::InvalidArchive(format!("invalid octal field in tar header: {trimmed:?}"))
    })
}

fn parse_tar_size(field: &[u8]) -> Result<u64, PackError> {
    if field.first().is_some_and(|&b| (b & 0x80) != 0) {
        if (field[0] & 0x40) != 0 {
            return Err(PackError::InvalidArchive(
                "negative base-256 tar size".to_owned(),
            ));
        }
        let mut val: u64 = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = val
                .checked_mul(256)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or_else(|| {
                    PackError::InvalidArchive("base-256 tar size overflow".to_owned())
                })?;
        }
        return Ok(val);
    }
    parse_tar_octal(field)
}

fn decode_c_string(field: &[u8]) -> Result<String, PackError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .map_err(|_| PackError::InvalidArchive("non-UTF8 string in tar header".to_owned()))?;
    Ok(s.to_owned())
}

fn assemble_ustar_name(header: &[u8]) -> Result<String, PackError> {
    let name = decode_c_string(&header[0..100])?;
    let magic = &header[257..263];
    if magic.starts_with(b"ustar") {
        let prefix = decode_c_string(&header[345..500])?;
        if !prefix.is_empty() {
            return Ok(format!("{prefix}/{name}"));
        }
    }
    Ok(name)
}

fn parse_pax_records(payload: &[u8]) -> Result<BTreeMap<String, String>, PackError> {
    let text = std::str::from_utf8(payload)
        .map_err(|_| PackError::InvalidArchive("non-UTF8 PAX extended header".to_owned()))?;
    let mut map = BTreeMap::new();
    let mut rest = text;
    while !rest.is_empty() {
        let Some(space_idx) = rest.find(' ') else {
            return Err(PackError::InvalidArchive(
                "malformed PAX extended record: missing length delimiter".to_owned(),
            ));
        };
        let len_str = &rest[..space_idx];
        let rec_len: usize = len_str.parse().map_err(|_| {
            PackError::InvalidArchive(format!("invalid PAX record length {len_str:?}"))
        })?;
        if rec_len <= space_idx + 1 || rec_len > rest.len() || !rest.is_char_boundary(rec_len) {
            return Err(PackError::InvalidArchive(
                "malformed or truncated PAX extended record".to_owned(),
            ));
        }
        let record = &rest[space_idx + 1..rec_len];
        let record = record.strip_suffix('\n').unwrap_or(record);
        if let Some((k, v)) = record.split_once('=') {
            map.insert(k.to_owned(), v.to_owned());
        }
        rest = &rest[rec_len..];
    }
    Ok(map)
}

fn sanitize_tar_entry_path(raw: &str) -> Result<Option<VfsPath>, PackError> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(PackError::InvalidPath(format!(
            "invalid characters in tar entry path: {raw:?}"
        )));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(PackError::InvalidPath(format!(
            "Windows drive prefix not allowed in tar entry path: {raw:?}"
        )));
    }

    let mut segments = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(PackError::InvalidPath(format!(
                "path traversal '..' in tar entry path: {raw:?}"
            )));
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Ok(None);
    }
    let joined = format!("/{}", segments.join("/"));
    Ok(Some(VfsPath::new(&joined)?))
}

fn ensure_dir_tree(mem: &MemoryMount, path: &VfsPath, leaf_mode: u32) -> Result<(), PackError> {
    if path.as_str() == "/" {
        return Ok(());
    }
    let mut cur = VfsPath::root();
    let segs: Vec<&str> = path.as_str().split('/').filter(|s| !s.is_empty()).collect();
    for (idx, seg) in segs.iter().enumerate() {
        cur = cur.join(seg)?;
        let mode = if idx + 1 == segs.len() {
            leaf_mode
        } else {
            0o755
        };
        match mem.stat(&cur, false) {
            Ok(meta) => {
                if meta.file_type != FileType::Dir {
                    return Err(PackError::Vfs(VfsError::NotADirectory(cur.to_string())));
                }
            }
            Err(VfsError::NotFound(_)) => match mem.mkdir(&cur, mode) {
                Ok(()) | Err(VfsError::AlreadyExists(_)) => {}
                Err(e) => return Err(PackError::Vfs(e)),
            },
            Err(e) => return Err(PackError::Vfs(e)),
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parse_pax_records_rejects_malformed_and_mid_utf8_lengths() {
        // rec_len <= space_idx + 1 (must not panic slicing &rest[2..1])
        let err1 = parse_pax_records(b"1 a=b\n").unwrap_err();
        assert!(matches!(err1, PackError::InvalidArchive(_)));

        // rec_len == space_idx + 1
        let err2 = parse_pax_records(b"2 a=b\n").unwrap_err();
        assert!(matches!(err2, PackError::InvalidArchive(_)));

        // rec_len lands inside multi-byte UTF-8 character 'é' (2 bytes)
        let err3 = parse_pax_records("6 a=é\n".as_bytes()).unwrap_err();
        assert!(matches!(err3, PackError::InvalidArchive(_)));

        // Missing space delimiter
        let err4 = parse_pax_records(b"garbage").unwrap_err();
        assert!(matches!(err4, PackError::InvalidArchive(_)));

        // Valid PAX record succeeds
        let ok = parse_pax_records(b"12 path=a/b\n").unwrap();
        assert_eq!(ok.get("path").map(String::as_str), Some("a/b"));
    }

    #[test]
    fn parse_tar_size_rejects_negative_and_overflow_base256() {
        // Negative two's-complement base-256 size (high bit 0x80 + sign bit 0x40)
        let neg = [0xffu8; 12];
        let err_neg = parse_tar_size(&neg).unwrap_err();
        assert!(matches!(err_neg, PackError::InvalidArchive(_)));

        // Overflow >= 2^64 (high bit 0x80, non-zero byte in upper 32 bits beyond u64::MAX)
        let mut overflow = [0u8; 12];
        overflow[0] = 0x80;
        overflow[3] = 0x01; // 2^64
        let err_ovf = parse_tar_size(&overflow).unwrap_err();
        assert!(matches!(err_ovf, PackError::InvalidArchive(_)));

        // Valid max u64 in 12-byte base-256: 0x80 0x00 0x00 0x00 + 8 bytes of 0xff
        let mut max_u64 = [0xffu8; 12];
        max_u64[0] = 0x80;
        max_u64[1] = 0x00;
        max_u64[2] = 0x00;
        max_u64[3] = 0x00;
        assert_eq!(parse_tar_size(&max_u64).unwrap(), u64::MAX);
    }
}
