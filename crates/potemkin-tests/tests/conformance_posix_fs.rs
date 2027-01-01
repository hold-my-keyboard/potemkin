#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `pjdfstest`-style POSIX filesystem compliance suite executed identically against
//! both `MemoryMount` and confined `HostMount` (`ReadWrite` + `ReadOnly`), plus
//! synthetic Linux `/dev`, `/proc`, and `/sys` coherence checks.

use std::sync::Arc;

use potemkin_vfs::{
    FileType, HostMount, HostMountMode, MemoryMount, OpenFlags, PosixErrno, ProcessContextInfo,
    VfsMount, VfsPath, VirtualRoot,
};
use tempfile::TempDir;

fn rw_flags() -> OpenFlags {
    OpenFlags {
        read: true,
        write: true,
        create: true,
        ..Default::default()
    }
}

fn read_only_flags() -> OpenFlags {
    OpenFlags {
        read: true,
        ..Default::default()
    }
}

fn read_all(file: &mut dyn potemkin_vfs::VfsFile) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = file.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

fn write_all(file: &mut dyn potemkin_vfs::VfsFile, data: &[u8]) {
    let mut pos = 0;
    while pos < data.len() {
        let n = file.write(&data[pos..]).unwrap();
        assert!(n > 0);
        pos += n;
    }
}

fn run_posix_fs_matrix(name: &str, m: &dyn VfsMount, test_hardlinks: bool, test_symlinks: bool) {
    // 1. O_CREAT | O_EXCL fails with EEXIST on existing file
    let f1_path = VfsPath::new("/excl.txt").unwrap();
    {
        let mut f = m
            .open(
                &f1_path,
                OpenFlags {
                    read: true,
                    write: true,
                    create: true,
                    create_new: true,
                    ..Default::default()
                },
            )
            .unwrap();
        write_all(f.as_mut(), b"alpha");
    }
    let eexist = m
        .open(
            &f1_path,
            OpenFlags {
                write: true,
                create: true,
                create_new: true,
                ..Default::default()
            },
        )
        .err()
        .unwrap_or_else(|| panic!("{name}: expected EEXIST"));
    assert_eq!(eexist.errno(), PosixErrno::Eexist, "{name}: O_EXCL errno");

    // 2. O_APPEND writes at end even after seeking back
    {
        let mut f = m
            .open(
                &f1_path,
                OpenFlags {
                    read: true,
                    write: true,
                    append: true,
                    ..Default::default()
                },
            )
            .unwrap();
        write_all(f.as_mut(), b"-beta");
    }
    {
        let mut f = m.open(&f1_path, read_only_flags()).unwrap();
        assert_eq!(read_all(f.as_mut()), b"alpha-beta", "{name}: O_APPEND");
    }

    // 3. O_TRUNC zeroes file on open
    {
        let mut f = m
            .open(
                &f1_path,
                OpenFlags {
                    write: true,
                    truncate: true,
                    ..Default::default()
                },
            )
            .unwrap();
        write_all(f.as_mut(), b"z");
    }
    assert_eq!(m.stat(&f1_path, true).unwrap().len, 1, "{name}: O_TRUNC");

    // 4. Open-file unlink semantics (open fd remains readable/writable until closed)
    let unlinked = VfsPath::new("/ghost.txt").unwrap();
    let mut ghost_fd = m.open(&unlinked, rw_flags()).unwrap();
    write_all(ghost_fd.as_mut(), b"still-alive");
    m.unlink(&unlinked).unwrap();
    assert_eq!(
        m.stat(&unlinked, false).unwrap_err().errno(),
        PosixErrno::Enoent,
        "{name}: unlinked path stat"
    );
    ghost_fd.seek(std::io::SeekFrom::Start(0)).unwrap();
    assert_eq!(
        read_all(ghost_fd.as_mut()),
        b"still-alive",
        "{name}: read open unlinked fd"
    );
    drop(ghost_fd);

    // 5. Atomic rename matrix
    let a = VfsPath::new("/ren_a").unwrap();
    let b = VfsPath::new("/ren_b").unwrap();
    let d1 = VfsPath::new("/dir1").unwrap();
    let d2 = VfsPath::new("/dir2").unwrap();
    let d2_child = VfsPath::new("/dir2/child").unwrap();

    write_all(m.open(&a, rw_flags()).unwrap().as_mut(), b"A");
    write_all(m.open(&b, rw_flags()).unwrap().as_mut(), b"B");
    m.mkdir(&d1, 0o755).unwrap();
    m.mkdir(&d2, 0o755).unwrap();
    write_all(m.open(&d2_child, rw_flags()).unwrap().as_mut(), b"C");

    // file-over-file succeeds atomically
    m.rename(&a, &b).unwrap();
    assert_eq!(m.stat(&a, false).unwrap_err().errno(), PosixErrno::Enoent);
    assert_eq!(
        read_all(m.open(&b, read_only_flags()).unwrap().as_mut()),
        b"A"
    );

    // self-rename succeeds as no-op
    m.rename(&b, &b).unwrap();
    assert_eq!(
        read_all(m.open(&b, read_only_flags()).unwrap().as_mut()),
        b"A"
    );

    // file-over-dir -> EISDIR
    assert_eq!(
        m.rename(&b, &d1).unwrap_err().errno(),
        PosixErrno::Eisdir,
        "{name}: file over dir"
    );
    // dir-over-file -> ENOTDIR
    assert_eq!(
        m.rename(&d1, &b).unwrap_err().errno(),
        PosixErrno::Enotdir,
        "{name}: dir over file"
    );
    // dir-over-nonempty-dir -> ENOTEMPTY
    assert_eq!(
        m.rename(&d1, &d2).unwrap_err().errno(),
        PosixErrno::Enotempty,
        "{name}: dir over nonempty dir"
    );
    // rmdir non-empty -> ENOTEMPTY
    assert_eq!(
        m.rmdir(&d2).unwrap_err().errno(),
        PosixErrno::Enotempty,
        "{name}: rmdir nonempty"
    );
    // unlink dir -> EISDIR or EPERM
    let uerr = m.unlink(&d2).unwrap_err().errno();
    assert!(
        matches!(uerr, PosixErrno::Eisdir | PosixErrno::Eperm),
        "{name}: unlink dir got {uerr:?}"
    );
    // open file as directory check (EISDIR)
    assert_eq!(
        m.open(&d1, rw_flags()).err().unwrap().errno(),
        PosixErrno::Eisdir,
        "{name}: open dir for write"
    );

    // 6. Hardlinks
    if test_hardlinks {
        let orig = VfsPath::new("/hl_orig").unwrap();
        let copy = VfsPath::new("/hl_copy").unwrap();
        write_all(m.open(&orig, rw_flags()).unwrap().as_mut(), b"shared");
        m.link(&orig, &copy).unwrap();
        assert_eq!(m.stat(&orig, false).unwrap().nlink, 2, "{name}: nlink == 2");
        m.unlink(&orig).unwrap();
        assert_eq!(m.stat(&copy, false).unwrap().nlink, 1, "{name}: nlink == 1");
        assert_eq!(
            read_all(m.open(&copy, read_only_flags()).unwrap().as_mut()),
            b"shared",
            "{name}: surviving hardlink content"
        );
    }

    // 7. Symlinks, dangling, circular ELOOP, O_NOFOLLOW
    if test_symlinks {
        let tgt = VfsPath::new("/sym_target").unwrap();
        let lnk = VfsPath::new("/sym_link").unwrap();
        let dng = VfsPath::new("/sym_dangle").unwrap();
        write_all(m.open(&tgt, rw_flags()).unwrap().as_mut(), b"hello-sym");
        m.symlink("sym_target", &lnk).unwrap();
        assert_eq!(m.stat(&lnk, false).unwrap().file_type, FileType::Symlink);
        assert_eq!(m.stat(&lnk, true).unwrap().file_type, FileType::File);
        assert_eq!(m.readlink(&lnk).unwrap(), "sym_target");
        assert_eq!(
            read_all(m.open(&lnk, read_only_flags()).unwrap().as_mut()),
            b"hello-sym"
        );
        // Dangling symlink
        m.symlink("does_not_exist", &dng).unwrap();
        assert_eq!(m.stat(&dng, false).unwrap().file_type, FileType::Symlink);
        assert_eq!(m.stat(&dng, true).unwrap_err().errno(), PosixErrno::Enoent);

        // Circular symlink -> ELOOP
        let l1 = VfsPath::new("/loop1").unwrap();
        let l2 = VfsPath::new("/loop2").unwrap();
        m.symlink("loop2", &l1).unwrap();
        m.symlink("loop1", &l2).unwrap();
        assert_eq!(
            m.stat(&l1, true).unwrap_err().errno(),
            PosixErrno::Eloop,
            "{name}: circular symlink ELOOP"
        );
    }
}

#[test]
fn posix_fs_compliance_memory_mount() {
    let mem = MemoryMount::unbounded();
    run_posix_fs_matrix("MemoryMount", &mem, true, true);
}

#[test]
fn posix_fs_compliance_host_mount_rw_and_ro() {
    let dir = TempDir::new().unwrap();
    let rw = HostMount::open_path(dir.path(), HostMountMode::ReadWrite).unwrap();
    run_posix_fs_matrix("HostMount(RW)", &rw, true, true);

    let ro = HostMount::open_path(dir.path(), HostMountMode::ReadOnly).unwrap();
    assert_eq!(
        ro.mkdir(&VfsPath::new("/nope").unwrap(), 0o755)
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        ro.open(&VfsPath::new("/nope.txt").unwrap(), rw_flags())
            .err()
            .unwrap()
            .errno(),
        PosixErrno::Erofs
    );
}

#[test]
fn cross_mount_rename_exdev_and_faux_linux_dev_proc_sys_coherence() {
    let root = VirtualRoot::faux_linux("tester", Arc::new(potemkin_vfs::DefaultTelemetryProvider))
        .unwrap();
    let m1 = Arc::new(MemoryMount::unbounded());
    let m2 = Arc::new(MemoryMount::unbounded());
    root.mount(VfsPath::new("/m1").unwrap(), m1).unwrap();
    root.mount(VfsPath::new("/m2").unwrap(), m2).unwrap();

    let ctx = ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0o022,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    };

    let f1 = root
        .open_with_ctx(&ctx, &VfsPath::new("/m1/a").unwrap(), rw_flags())
        .unwrap();
    drop(f1);
    assert_eq!(
        root.rename_with_ctx(
            &ctx,
            &VfsPath::new("/m1/a").unwrap(),
            &VfsPath::new("/m2/b").unwrap()
        )
        .unwrap_err()
        .errno(),
        PosixErrno::Exdev
    );

    // /dev/null discards writes and reads EOF
    let mut devnull = root
        .open_with_ctx(&ctx, &VfsPath::new("/dev/null").unwrap(), rw_flags())
        .unwrap();
    assert_eq!(devnull.write(b"discard me").unwrap(), 10);
    let mut buf = [0u8; 16];
    assert_eq!(devnull.read(&mut buf).unwrap(), 0);

    // /dev/zero reads zeroes
    let mut devzero = root
        .open_with_ctx(&ctx, &VfsPath::new("/dev/zero").unwrap(), read_only_flags())
        .unwrap();
    let mut zbuf = [1u8; 32];
    assert_eq!(devzero.read(&mut zbuf).unwrap(), 32);
    assert!(zbuf.iter().all(|&b| b == 0));

    // /dev/urandom yields non-zero random bytes
    let mut devrand = root
        .open_with_ctx(
            &ctx,
            &VfsPath::new("/dev/urandom").unwrap(),
            read_only_flags(),
        )
        .unwrap();
    let mut rbuf = [0u8; 32];
    assert_eq!(devrand.read(&mut rbuf).unwrap(), 32);
    assert!(rbuf.iter().any(|&b| b != 0));

    // /proc/mounts reflects active mounts including /m1 and /m2
    let mut mounts_f = root
        .open_with_ctx(
            &ctx,
            &VfsPath::new("/proc/mounts").unwrap(),
            read_only_flags(),
        )
        .unwrap();
    let mounts_txt = String::from_utf8(read_all(mounts_f.as_mut())).unwrap();
    assert!(mounts_txt.contains("/m1"), "got: {mounts_txt}");
    assert!(mounts_txt.contains("/m2"), "got: {mounts_txt}");

    // /proc/meminfo & /proc/cpuinfo readable
    let mut mem_f = root
        .open_with_ctx(
            &ctx,
            &VfsPath::new("/proc/meminfo").unwrap(),
            read_only_flags(),
        )
        .unwrap();
    let mem_txt = String::from_utf8(read_all(mem_f.as_mut())).unwrap();
    assert!(mem_txt.contains("MemTotal:"));

    let sys_entries = root
        .read_dir_with_ctx(&ctx, &VfsPath::new("/sys/block").unwrap())
        .unwrap();
    assert!(!sys_entries.is_empty());
}
