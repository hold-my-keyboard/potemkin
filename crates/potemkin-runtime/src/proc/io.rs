use std::sync::{Arc, Mutex};

use potemkin_vfs::{OpenFlags, ProcessContextInfo, VfsPath, VirtualRoot};

use crate::RuntimeError;
use crate::proc::{FdTable, VirtualFd, bounded_pipe};

/// Read up to `max_len` bytes from a [`VirtualFd`].
pub async fn read_fd_chunk(fd: &VirtualFd, max_len: usize) -> Result<Vec<u8>, RuntimeError> {
    if max_len == 0 {
        return Ok(Vec::new());
    }
    match fd {
        VirtualFd::Stdin | VirtualFd::DevNull => Ok(Vec::new()),
        VirtualFd::DevZero => Ok(vec![0u8; max_len.min(64 * 1024)]),
        VirtualFd::PipeReader(reader) => Ok(reader
            .read_max(max_len)
            .await
            .map(|b| b.to_vec())
            .unwrap_or_default()),
        VirtualFd::VfsFile(file) => {
            let mut guard = file
                .lock()
                .map_err(|_| RuntimeError::Io(std::io::Error::other("VFS file lock poisoned")))?;
            let mut buf = vec![0u8; max_len.min(64 * 1024)];
            let n = guard.read(&mut buf)?;
            buf.truncate(n);
            Ok(buf)
        }
        VirtualFd::Stdout | VirtualFd::Stderr | VirtualFd::PipeWriter(_) => {
            Err(RuntimeError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "file descriptor is not readable",
            )))
        }
    }
}

/// Read all remaining bytes from a [`VirtualFd`].
pub async fn read_fd_to_end(
    fd: &VirtualFd,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>, RuntimeError> {
    let cap = max_bytes.unwrap_or(usize::MAX);
    let mut out = Vec::new();
    match fd {
        VirtualFd::Stdin | VirtualFd::DevNull => Ok(out),
        VirtualFd::DevZero => {
            let take = cap.min(4096);
            out.resize(take, 0);
            Ok(out)
        }
        VirtualFd::PipeReader(reader) => {
            while let Some(chunk) = reader.read().await {
                let remaining = cap.saturating_sub(out.len());
                if remaining == 0 {
                    break;
                }
                let take = chunk.len().min(remaining);
                out.extend_from_slice(&chunk[..take]);
            }
            Ok(out)
        }
        VirtualFd::VfsFile(file) => {
            let mut guard = file
                .lock()
                .map_err(|_| RuntimeError::Io(std::io::Error::other("VFS file lock poisoned")))?;
            let mut buf = [0u8; 8192];
            loop {
                let remaining = cap.saturating_sub(out.len());
                if remaining == 0 {
                    break;
                }
                let to_read = buf.len().min(remaining);
                let n = guard.read(&mut buf[..to_read])?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            Ok(out)
        }
        VirtualFd::Stdout | VirtualFd::Stderr | VirtualFd::PipeWriter(_) => {
            Err(RuntimeError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "file descriptor is not readable",
            )))
        }
    }
}

/// Read a single delimiter-terminated record (without the delimiter) from a [`VirtualFd`].
/// Returns `Ok(None)` at EOF with zero bytes read.
pub async fn read_fd_until(
    fd: &VirtualFd,
    delim: u8,
    max_bytes: Option<usize>,
) -> Result<Option<Vec<u8>>, RuntimeError> {
    match fd {
        VirtualFd::Stdin | VirtualFd::DevNull => Ok(None),
        VirtualFd::DevZero => {
            if delim == 0 {
                Ok(Some(Vec::new()))
            } else {
                let n = max_bytes.unwrap_or(1024).min(1024);
                Ok(Some(vec![0u8; n]))
            }
        }
        VirtualFd::PipeReader(reader) => Ok(reader.read_until(delim, max_bytes).await),
        VirtualFd::VfsFile(file) => {
            let mut buf = Vec::new();
            let mut one = [0u8; 1];
            let mut guard = file
                .lock()
                .map_err(|_| RuntimeError::Io(std::io::Error::other("VFS file lock poisoned")))?;
            loop {
                if let Some(max) = max_bytes
                    && buf.len() >= max
                {
                    return Ok(Some(buf));
                }
                let n = guard.read(&mut one)?;
                if n == 0 {
                    return if buf.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(buf))
                    };
                }
                if one[0] == delim {
                    return Ok(Some(buf));
                }
                buf.push(one[0]);
            }
        }
        VirtualFd::Stdout | VirtualFd::Stderr | VirtualFd::PipeWriter(_) => {
            Err(RuntimeError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "file descriptor is not readable",
            )))
        }
    }
}

/// Write all bytes to a [`VirtualFd`].
pub async fn write_fd_all(fd: &VirtualFd, data: &[u8]) -> Result<(), RuntimeError> {
    if data.is_empty() {
        return Ok(());
    }
    match fd {
        VirtualFd::DevNull | VirtualFd::DevZero => Ok(()),
        VirtualFd::PipeWriter(writer) => writer.write(data).await,
        VirtualFd::VfsFile(file) => {
            let mut guard = file
                .lock()
                .map_err(|_| RuntimeError::Io(std::io::Error::other("VFS file lock poisoned")))?;
            let mut offset = 0;
            while offset < data.len() {
                let n = guard.write(&data[offset..])?;
                if n == 0 {
                    return Err(RuntimeError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "VFS file write returned 0",
                    )));
                }
                offset += n;
            }
            guard.flush()?;
            Ok(())
        }
        VirtualFd::Stdout | VirtualFd::Stderr | VirtualFd::Stdin | VirtualFd::PipeReader(_) => {
            Err(RuntimeError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "file descriptor is not writable",
            )))
        }
    }
}

/// Open a VFS path (or special `/dev/fd/<n>`, `/dev/stdin`, `/dev/stdout`, `/dev/stderr`,
/// `/dev/null`, `/dev/zero`) into a [`VirtualFd`].
pub fn open_redirect_target(
    vfs: &VirtualRoot,
    proc_info: &ProcessContextInfo,
    fd_table: &FdTable,
    target_path: &VfsPath,
    flags: OpenFlags,
) -> Result<VirtualFd, RuntimeError> {
    match target_path.as_str() {
        "/dev/null" => return Ok(VirtualFd::DevNull),
        "/dev/zero" => return Ok(VirtualFd::DevZero),
        "/dev/stdin" => {
            return fd_table.get(0).cloned().ok_or_else(|| {
                RuntimeError::Io(std::io::Error::other("EBADF: stdin (0) is closed"))
            });
        }
        "/dev/stdout" => {
            return fd_table.get(1).cloned().ok_or_else(|| {
                RuntimeError::Io(std::io::Error::other("EBADF: stdout (1) is closed"))
            });
        }
        "/dev/stderr" => {
            return fd_table.get(2).cloned().ok_or_else(|| {
                RuntimeError::Io(std::io::Error::other("EBADF: stderr (2) is closed"))
            });
        }
        p if p.starts_with("/dev/fd/") => {
            if let Ok(fd_num) = p["/dev/fd/".len()..].parse::<u32>() {
                return fd_table.get(fd_num).cloned().ok_or_else(|| {
                    RuntimeError::Io(std::io::Error::other(format!("EBADF: {fd_num}")))
                });
            }
        }
        _ => {}
    }

    let file = vfs.open_with_ctx(proc_info, target_path, flags)?;
    Ok(VirtualFd::VfsFile(Arc::new(Mutex::new(file))))
}

/// Materialize heredoc / herestring bytes into a readable [`VirtualFd::PipeReader`] fed by a
/// background Tokio task so arbitrarily large payloads never deadlock.
pub fn materialize_bytes_fd(data: Vec<u8>) -> VirtualFd {
    let (writer, reader) = bounded_pipe(16);
    if !data.is_empty() {
        tokio::spawn(async move {
            for chunk in data.chunks(16 * 1024) {
                if writer.write(chunk).await.is_err() {
                    break;
                }
            }
        });
    }
    VirtualFd::PipeReader(reader)
}
