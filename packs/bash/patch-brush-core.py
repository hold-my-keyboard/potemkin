#!/usr/bin/env python3
"""Apply reproducible WASI/Potemkin patches to unpacked brush-core 0.6.0."""

import pathlib
import sys


def replace_exact(path: pathlib.Path, old: str, new: str, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    if new in text:
        print(f"[patch-brush] {label}: already applied")
        return
    if old not in text:
        raise RuntimeError(f"[patch-brush] {label}: expected snippet not found in {path}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    print(f"[patch-brush] {label}: applied")


def main() -> None:
    if len(sys.argv) != 2:
        print("usage: patch-brush-core.py <path-to-brush-core-0.6.0>", file=sys.stderr)
        sys.exit(2)
    root = pathlib.Path(sys.argv[1])

    # 1. sys.rs: cross-platform current_pid() helper (uses potemkin_proc::host_getpid on wasm).
    replace_exact(
        root / "src/sys.rs",
        "pub use platform::PlatformError;",
        """pub use platform::PlatformError;

#[cfg(target_family = "wasm")]
pub(crate) fn current_pid() -> u32 {
    platform::process::current_pid()
}

#[cfg(not(target_family = "wasm"))]
pub(crate) fn current_pid() -> u32 {
    std::process::id()
}
""",
        "sys::current_pid",
    )

    # 2. sys/wasm/process.rs: implement current_pid() via potemkin_proc::host_getpid.
    replace_exact(
        root / "src/sys/wasm/process.rs",
        "pub(crate) type ProcessId = i32;",
        """pub(crate) type ProcessId = i32;

#[link(wasm_import_module = "potemkin_proc")]
unsafe extern "C" {
    fn host_getpid() -> i32;
}

pub(crate) fn current_pid() -> u32 {
    // SAFETY: host_getpid takes no pointers and returns the virtual process ID as i32.
    let pid = unsafe { host_getpid() };
    if pid > 0 { pid as u32 } else { 1 }
}
""",
        "wasm::process::current_pid",
    )

    # 3. expansion.rs: fix $$ crash on wasm32-wasip1 (std::process::id panics on WASI).
    replace_exact(
        root / "src/expansion.rs",
        "Expansion::from(std::process::id().to_string())",
        "Expansion::from(crate::sys::current_pid().to_string())",
        "expansion $$ -> current_pid",
    )

    # 4. wellknownvars.rs: enable $BASHPID on wasm32-wasip1 via current_pid().
    replace_exact(
        root / "src/wellknownvars.rs",
        """    // BASHPID
    #[cfg(not(target_family = "wasm"))] // ast-grep-ignore: platform-cfg-outside-sys
    {
        let mut bashpid_var =
            ShellVariable::new(ShellValue::String(std::process::id().to_string()));
        bashpid_var.treat_as_integer();
        shell.env_mut().set_global("BASHPID", bashpid_var)?;
    }""",
        """    // BASHPID
    {
        let mut bashpid_var =
            ShellVariable::new(ShellValue::String(crate::sys::current_pid().to_string()));
        bashpid_var.treat_as_integer();
        shell.env_mut().set_global("BASHPID", bashpid_var)?;
    }""",
        "wellknownvars BASHPID",
    )

    # 5. sys/stubs/fs.rs: open real VFS /dev/null on wasm instead of returning Unsupported.
    replace_exact(
        root / "src/sys/stubs/fs.rs",
        """pub fn open_null_file() -> Result<std::fs::File, error::Error> {
    Err(error::ErrorKind::NotSupportedOnThisPlatform("opening null file").into())
}""",
        """pub fn open_null_file() -> Result<std::fs::File, error::Error> {
    #[cfg(target_family = "wasm")]
    {
        return std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .map_err(Into::into);
    }
    #[cfg(not(target_family = "wasm"))]
    Err(error::ErrorKind::NotSupportedOnThisPlatform("opening null file").into())
}""",
        "stubs::fs::open_null_file",
    )

    # 6. sys/wasm/fs.rs: real POSIX stat & DAC checks via potemkin_proc::host_stat.
    wasm_fs = root / "src/sys/wasm/fs.rs"
    wasm_fs.write_text(
        """//! Filesystem utilities for WASM backed by Potemkin `potemkin_proc::host_stat`.

pub use crate::sys::stubs::fs::*;

#[link(wasm_import_module = "potemkin_proc")]
unsafe extern "C" {
    fn host_stat(path_ptr: i32, path_len: i32, follow: i32, out_ptr: i32) -> i32;
}

struct HostStat {
    mode: u32,
    uid: u32,
    gid: u32,
    ftype: u32,
    ino: u64,
    dev: u64,
    caller_uid: u32,
    caller_gid: u32,
}

fn query_stat(path: &std::path::Path, follow: bool) -> Option<HostStat> {
    let s = path.to_str()?;
    let bytes = s.as_bytes();
    let mut out = [0u8; 40];
    // SAFETY: `bytes` is valid readable memory for `bytes.len()` bytes and `out` is a valid
    // writable 40-byte buffer on the stack for the duration of the host call.
    let rc = unsafe {
        host_stat(
            bytes.as_ptr() as i32,
            bytes.len() as i32,
            if follow { 1 } else { 0 },
            out.as_mut_ptr() as i32,
        )
    };
    if rc != 0 {
        return None;
    }
    let read_u32 = |i: usize| u32::from_le_bytes([out[i], out[i + 1], out[i + 2], out[i + 3]]);
    let read_u64 = |i: usize| {
        u64::from_le_bytes([
            out[i],
            out[i + 1],
            out[i + 2],
            out[i + 3],
            out[i + 4],
            out[i + 5],
            out[i + 6],
            out[i + 7],
        ])
    };
    Some(HostStat {
        mode: read_u32(0),
        uid: read_u32(4),
        gid: read_u32(8),
        ftype: read_u32(12),
        ino: read_u64(16),
        dev: read_u64(24),
        caller_uid: read_u32(32),
        caller_gid: read_u32(36),
    })
}

fn check_perm(st: &HostStat, bit: u32) -> bool {
    if st.caller_uid == 0 {
        if bit == 1 {
            return (st.mode & 0o111) != 0;
        }
        return true;
    }
    let shift = if st.caller_uid == st.uid {
        6
    } else if st.caller_gid == st.gid {
        3
    } else {
        0
    };
    ((st.mode >> shift) & bit) != 0
}

impl crate::sys::fs::PathExt for std::path::Path {
    fn readable(&self) -> bool {
        query_stat(self, true).is_some_and(|st| check_perm(&st, 4))
    }

    fn writable(&self) -> bool {
        query_stat(self, true).is_some_and(|st| check_perm(&st, 2))
    }

    fn executable(&self) -> bool {
        query_stat(self, true).is_some_and(|st| check_perm(&st, 1))
    }

    fn exists_and_is_block_device(&self) -> bool {
        query_stat(self, true).is_some_and(|st| st.ftype == 5)
    }

    fn exists_and_is_char_device(&self) -> bool {
        query_stat(self, true).is_some_and(|st| st.ftype == 4)
    }

    fn exists_and_is_fifo(&self) -> bool {
        query_stat(self, true).is_some_and(|st| st.ftype == 6)
    }

    fn exists_and_is_socket(&self) -> bool {
        false
    }

    fn exists_and_is_setgid(&self) -> bool {
        query_stat(self, true).is_some_and(|st| (st.mode & 0o2000) != 0)
    }

    fn exists_and_is_setuid(&self) -> bool {
        query_stat(self, true).is_some_and(|st| (st.mode & 0o4000) != 0)
    }

    fn exists_and_is_sticky_bit(&self) -> bool {
        query_stat(self, true).is_some_and(|st| (st.mode & 0o1000) != 0)
    }

    fn get_device_and_inode(&self) -> Result<(u64, u64), crate::error::Error> {
        if let Some(st) = query_stat(self, true) {
            Ok((st.dev, st.ino))
        } else {
            Ok((0, 0))
        }
    }
}

/// Splits a PATH-like value into individual paths.
///
/// On WASM, `std::env::split_paths` is not available, so this
/// implementation splits by the `:` separator.
pub fn split_paths<T: AsRef<std::ffi::OsStr> + ?Sized>(
    s: &T,
) -> impl Iterator<Item = std::path::PathBuf> {
    s.as_ref()
        .to_str()
        .unwrap_or_default()
        .split(':')
        .map(std::path::PathBuf::from)
        .collect::<Vec<_>>()
        .into_iter()
}
""",
        encoding="utf-8",
    )
    print("[patch-brush] wasm::fs PathExt: applied")


if __name__ == "__main__":
    main()
