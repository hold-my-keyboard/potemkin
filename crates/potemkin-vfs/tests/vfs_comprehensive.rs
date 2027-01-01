#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::SeekFrom;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use potemkin_vfs::{
    DefaultTelemetryProvider, DevFsMount, FileType, HostMount, HostMountMode, MAX_SYMLINK_DEPTH,
    MemoryMount, OpenFlags, PosixErrno, ProcFsMount, ProcessContextInfo, SysFsMount,
    SystemTelemetryProvider, VfsError, VfsMount, VfsPath, VirtualFdInfo, VirtualProcessInfo,
    VirtualRoot,
};

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "potemkin-vfs-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn root_ctx() -> ProcessContextInfo {
    ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0o022,
        cwd: VfsPath::root(),
        open_fds: vec![
            VirtualFdInfo {
                fd: 0,
                target: "/dev/null".to_owned(),
                flags: 0,
            },
            VirtualFdInfo {
                fd: 1,
                target: "/dev/tty".to_owned(),
                flags: 1,
            },
        ],
    }
}

fn user_ctx(uid: u32, gid: u32) -> ProcessContextInfo {
    ProcessContextInfo {
        pid: 42,
        uid,
        gid,
        umask: 0o022,
        cwd: VfsPath::new("/home/faber").unwrap(),
        open_fds: vec![VirtualFdInfo {
            fd: 0,
            target: "/tmp/input.txt".to_owned(),
            flags: 0,
        }],
    }
}

fn read_to_bytes(mount: &dyn VfsMount, path: &str) -> Result<Vec<u8>, VfsError> {
    let mut f = mount.open(
        &VfsPath::new(path)?,
        OpenFlags {
            read: true,
            ..Default::default()
        },
    )?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn write_bytes(mount: &dyn VfsMount, path: &str, data: &[u8]) -> Result<(), VfsError> {
    let mut f = mount.open(
        &VfsPath::new(path)?,
        OpenFlags {
            write: true,
            create: true,
            truncate: true,
            mode: 0o644,
            ..Default::default()
        },
    )?;
    f.write(data)?;
    f.flush()?;
    Ok(())
}

// ============================================================================
// P1.1: VfsPath unit + randomized property tests
// ============================================================================

#[test]
fn vfs_path_edge_cases_and_rejections() {
    assert_eq!(VfsPath::root().as_str(), "/");
    assert_eq!(VfsPath::new("///a//./b/../c///").unwrap().as_str(), "/a/c");
    assert_eq!(VfsPath::new("/../../../").unwrap().as_str(), "/");
    assert_eq!(
        VfsPath::new("/tmp/foo:bar").unwrap().as_str(),
        "/tmp/foo:bar"
    );
    assert_eq!(VfsPath::new("/a:b").unwrap().as_str(), "/a:b");

    // Case sensitivity
    assert_ne!(
        VfsPath::new("/Foo/Bar").unwrap(),
        VfsPath::new("/foo/bar").unwrap()
    );

    // Windows / invalid rejections
    for bad in [
        "",
        "rel/path",
        "C:/Windows/System32",
        "c:foo",
        "D:\\data",
        "\\\\?\\C:\\foo",
        "\\\\.\\pipe\\test",
        "//?/C:/foo",
        "/tmp/bad\\slash",
        "/tmp/nul\0byte",
    ] {
        assert!(VfsPath::new(bad).is_err(), "expected error for {bad:?}");
    }

    // ENAMETOOLONG checks
    let long_seg = format!("/{}", "a".repeat(256));
    assert_eq!(
        VfsPath::new(&long_seg).unwrap_err().errno(),
        PosixErrno::Enametoolong
    );
    let long_path = format!("/{}", "a/".repeat(2050));
    assert_eq!(
        VfsPath::new(&long_path).unwrap_err().errno(),
        PosixErrno::Enametoolong
    );

    // Valid 255-byte segment
    let ok_seg = format!("/{}", "x".repeat(255));
    assert!(VfsPath::new(&ok_seg).is_ok());

    // join, parent, file_name, strip_prefix
    let base = VfsPath::new("/home/faber").unwrap();
    assert_eq!(
        base.join("project/../notes.txt").unwrap().as_str(),
        "/home/faber/notes.txt"
    );
    assert_eq!(base.join("/etc/hosts").unwrap().as_str(), "/etc/hosts");
    assert!(base.join("C:evil").is_err());
    assert!(base.join("bad\\sep").is_err());
    assert_eq!(base.parent().unwrap().as_str(), "/home");
    assert_eq!(VfsPath::root().parent(), None);
    assert_eq!(base.file_name(), Some("faber"));
    assert_eq!(VfsPath::root().file_name(), None);
    assert_eq!(
        VfsPath::new("/home/faber/src")
            .unwrap()
            .strip_prefix(&base)
            .unwrap()
            .as_str(),
        "/src"
    );
    assert_eq!(base.strip_prefix(&base).unwrap().as_str(), "/");
    assert_eq!(
        VfsPath::new("/home/faber2").unwrap().strip_prefix(&base),
        None
    );
}

#[test]
fn vfs_path_property_invariants() {
    let mut rng = Rng(0x1234_5678_9abc_def0);
    let tokens = [
        "a", "b", "foo:bar", "Case", "CASE", ".", "..", "", "sub_1", "x.y",
    ];
    for _ in 0..2000 {
        let count = 1 + rng.gen_range(10);
        let mut raw = String::from("/");
        for i in 0..count {
            if i > 0 {
                raw.push('/');
            }
            raw.push_str(tokens[rng.gen_range(tokens.len())]);
        }
        let p = VfsPath::new(&raw).unwrap();
        let s = p.as_str();
        assert!(s.starts_with('/'));
        assert!(!s.contains('\0'));
        assert!(!s.contains('\\'));
        assert!(!s.contains("//"));
        if s != "/" {
            assert!(!s.ends_with('/'));
            assert!(p.parent().is_some());
            assert!(p.file_name().is_some());
        }
        // Idempotent re-parse
        assert_eq!(VfsPath::new(s).unwrap(), p);
        // Joining with parent + file_name reconstructs p
        if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
            assert_eq!(parent.join(name).unwrap(), p);
        }
    }
}

// ============================================================================
// P1.2: MemoryMount tests
// ============================================================================

#[test]
fn memory_mount_posix_ops_hardlinks_symlinks_quotas_and_snapshot() {
    let mem = MemoryMount::with_quotas(4096, 32);

    mem.mkdir(&VfsPath::new("/dir").unwrap(), 0o750).unwrap();
    write_bytes(&mem, "/dir/a.txt", b"hello").unwrap();
    mem.set_mode(&VfsPath::new("/dir/a.txt").unwrap(), 0o640)
        .unwrap();
    mem.set_owner(&VfsPath::new("/dir/a.txt").unwrap(), 1000, 1000)
        .unwrap();
    mem.set_times(&VfsPath::new("/dir/a.txt").unwrap(), Some(111), Some(222))
        .unwrap();

    let meta = mem
        .stat(&VfsPath::new("/dir/a.txt").unwrap(), true)
        .unwrap();
    assert_eq!(meta.mode, 0o640);
    assert_eq!(meta.uid, 1000);
    assert_eq!(meta.gid, 1000);
    assert_eq!(meta.atime_ns, 111);
    assert_eq!(meta.mtime_ns, 222);
    assert_eq!(meta.nlink, 1);

    // Hardlinks share inode and nlink
    mem.link(
        &VfsPath::new("/dir/a.txt").unwrap(),
        &VfsPath::new("/dir/b.txt").unwrap(),
    )
    .unwrap();
    let meta_a = mem
        .stat(&VfsPath::new("/dir/a.txt").unwrap(), true)
        .unwrap();
    let meta_b = mem
        .stat(&VfsPath::new("/dir/b.txt").unwrap(), true)
        .unwrap();
    assert_eq!(meta_a.ino, meta_b.ino);
    assert_eq!(meta_a.nlink, 2);

    // Cannot hardlink directory
    assert_eq!(
        mem.link(
            &VfsPath::new("/dir").unwrap(),
            &VfsPath::new("/dir_hard").unwrap()
        )
        .unwrap_err()
        .errno(),
        PosixErrno::Eperm
    );

    // Open unlinked file stays accessible until handle is dropped
    let mut open_b = mem
        .open(
            &VfsPath::new("/dir/b.txt").unwrap(),
            OpenFlags {
                read: true,
                write: true,
                ..Default::default()
            },
        )
        .unwrap();
    mem.unlink(&VfsPath::new("/dir/a.txt").unwrap()).unwrap();
    mem.unlink(&VfsPath::new("/dir/b.txt").unwrap()).unwrap();
    let mut buf = [0u8; 5];
    assert_eq!(open_b.read(&mut buf).unwrap(), 5);
    assert_eq!(&buf, b"hello");
    open_b.seek(SeekFrom::End(2)).unwrap();
    open_b.write(b"!").unwrap();
    open_b.seek(SeekFrom::Start(0)).unwrap();
    let mut buf2 = [0u8; 8];
    assert_eq!(open_b.read(&mut buf2).unwrap(), 8);
    assert_eq!(&buf2, b"hello\0\0!");
    drop(open_b);

    // Symlinks + loop detection
    write_bytes(&mem, "/dir/target.txt", b"ok").unwrap();
    mem.symlink("target.txt", &VfsPath::new("/dir/sym").unwrap())
        .unwrap();
    assert_eq!(read_to_bytes(&mem, "/dir/sym").unwrap(), b"ok");
    assert_eq!(
        mem.stat(&VfsPath::new("/dir/sym").unwrap(), false)
            .unwrap()
            .file_type,
        FileType::Symlink
    );
    assert_eq!(
        mem.readlink(&VfsPath::new("/dir/sym").unwrap()).unwrap(),
        "target.txt"
    );

    mem.symlink("loop_b", &VfsPath::new("/dir/loop_a").unwrap())
        .unwrap();
    mem.symlink("loop_a", &VfsPath::new("/dir/loop_b").unwrap())
        .unwrap();
    assert_eq!(
        mem.stat(&VfsPath::new("/dir/loop_a").unwrap(), true)
            .unwrap_err()
            .errno(),
        PosixErrno::Eloop
    );

    // Atomic rename semantics
    mem.mkdir(&VfsPath::new("/dir/sub").unwrap(), 0o755)
        .unwrap();
    assert_eq!(
        mem.rename(
            &VfsPath::new("/dir").unwrap(),
            &VfsPath::new("/dir/sub/bad").unwrap()
        )
        .unwrap_err()
        .errno(),
        PosixErrno::Einval
    );
    assert_eq!(
        mem.rename(
            &VfsPath::new("/dir/target.txt").unwrap(),
            &VfsPath::new("/dir/sub").unwrap()
        )
        .unwrap_err()
        .errno(),
        PosixErrno::Eisdir
    );

    // Quota enforcement (Enospc)
    let huge = vec![b'x'; 5000];
    assert_eq!(
        write_bytes(&mem, "/dir/huge.bin", &huge)
            .unwrap_err()
            .errno(),
        PosixErrno::Enospc
    );

    // Snapshot roundtrip preserves hardlinks and metadata
    mem.link(
        &VfsPath::new("/dir/target.txt").unwrap(),
        &VfsPath::new("/dir/target_link.txt").unwrap(),
    )
    .unwrap();
    let snap = mem.export_snapshot().unwrap();
    let mem2 = MemoryMount::new();
    mem2.import_snapshot(&snap).unwrap();
    assert_eq!(read_to_bytes(&mem2, "/dir/target_link.txt").unwrap(), b"ok");
    let m1 = mem2
        .stat(&VfsPath::new("/dir/target.txt").unwrap(), false)
        .unwrap();
    let m2 = mem2
        .stat(&VfsPath::new("/dir/target_link.txt").unwrap(), false)
        .unwrap();
    assert_eq!(m1.ino, m2.ino);
    assert_eq!(m1.nlink, 2);
}

// ============================================================================
// P1.3: HostMount tests
// ============================================================================

#[test]
fn host_mount_confinement_symlink_escape_and_readonly_enforced() {
    let dir = TestTempDir::new("host");
    std::fs::write(dir.path.join("hello.txt"), b"from-host").unwrap();
    std::fs::create_dir(dir.path.join("sub")).unwrap();
    std::fs::write(dir.path.join("sub/nested.txt"), b"nested").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/passwd", dir.path.join("escape_abs")).unwrap();
        std::os::unix::fs::symlink("../../../etc/passwd", dir.path.join("escape_rel")).unwrap();
        std::os::unix::fs::symlink("../hello.txt", dir.path.join("sub/ok_rel")).unwrap();
    }

    let ro = HostMount::open_path(&dir.path, HostMountMode::ReadOnly).unwrap();
    assert!(ro.is_readonly());
    assert_eq!(read_to_bytes(&ro, "/hello.txt").unwrap(), b"from-host");

    // ReadOnly returns Erofs on every mutating operation
    assert_eq!(
        write_bytes(&ro, "/hello.txt", b"x").unwrap_err().errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        ro.mkdir(&VfsPath::new("/newdir").unwrap(), 0o755)
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        ro.unlink(&VfsPath::new("/hello.txt").unwrap())
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        ro.rmdir(&VfsPath::new("/sub").unwrap())
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        ro.rename(
            &VfsPath::new("/hello.txt").unwrap(),
            &VfsPath::new("/moved.txt").unwrap()
        )
        .unwrap_err()
        .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        ro.link(
            &VfsPath::new("/hello.txt").unwrap(),
            &VfsPath::new("/hard.txt").unwrap()
        )
        .unwrap_err()
        .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        ro.symlink("hello.txt", &VfsPath::new("/sym").unwrap())
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        ro.set_mode(&VfsPath::new("/hello.txt").unwrap(), 0o777)
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        ro.set_owner(&VfsPath::new("/hello.txt").unwrap(), 0, 0)
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        ro.set_times(&VfsPath::new("/hello.txt").unwrap(), Some(1), Some(2))
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );

    #[cfg(unix)]
    {
        // Escape symlinks blocked when followed directly, safe on lstat/readlink
        assert_eq!(
            ro.stat(&VfsPath::new("/escape_abs").unwrap(), true)
                .unwrap_err()
                .errno(),
            PosixErrno::Eacces
        );
        assert_eq!(
            ro.stat(&VfsPath::new("/escape_rel").unwrap(), true)
                .unwrap_err()
                .errno(),
            PosixErrno::Eacces
        );
        assert_eq!(
            ro.stat(&VfsPath::new("/escape_abs").unwrap(), false)
                .unwrap()
                .file_type,
            FileType::Symlink
        );
        assert_eq!(
            ro.readlink(&VfsPath::new("/escape_abs").unwrap()).unwrap(),
            "/etc/passwd"
        );
        // Valid in-mount relative symlink works
        assert_eq!(read_to_bytes(&ro, "/sub/ok_rel").unwrap(), b"from-host");
    }

    // ReadWrite sidecar metadata does not pollute host directory
    let rw = HostMount::open_path(&dir.path, HostMountMode::ReadWrite).unwrap();
    write_bytes(&rw, "/created.txt", b"abc").unwrap();
    rw.set_mode(&VfsPath::new("/created.txt").unwrap(), 0o600)
        .unwrap();
    rw.set_owner(&VfsPath::new("/created.txt").unwrap(), 500, 500)
        .unwrap();
    let m = rw
        .stat(&VfsPath::new("/created.txt").unwrap(), true)
        .unwrap();
    assert_eq!(m.mode, 0o600);
    assert_eq!(m.uid, 500);
    assert_eq!(m.gid, 500);
    assert_eq!(std::fs::read(dir.path.join("created.txt")).unwrap(), b"abc");
    assert!(
        std::fs::read_dir(&dir.path)
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| !e.file_name().to_string_lossy().contains("potemkin"))
    );
}

// ============================================================================
// P1.5 & P1.6: VirtualRoot, Faux Linux, Cross-mount, Permissions, Telemetry
// ============================================================================

struct CustomTelemetry;

impl SystemTelemetryProvider for CustomTelemetry {
    fn memory_limits(&self) -> (u64, u64) {
        (256 * 1024 * 1024, 64 * 1024 * 1024)
    }

    fn cpu_count(&self) -> u32 {
        8
    }

    fn uptime_secs(&self) -> f64 {
        123.45
    }

    fn processes(&self) -> Vec<VirtualProcessInfo> {
        vec![VirtualProcessInfo {
            pid: 99,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            state: 'R',
            cmdline: "/usr/bin/python3 script.py".to_owned(),
            cwd: VfsPath::new("/home/faber").unwrap(),
        }]
    }

    fn open_fds(&self, pid: u32) -> Vec<VirtualFdInfo> {
        if pid == 99 {
            vec![VirtualFdInfo {
                fd: 0,
                target: "/etc/hostname".to_owned(),
                flags: 0,
            }]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn virtual_root_faux_linux_mounts_cross_symlinks_permissions_and_telemetry() {
    let root = VirtualRoot::faux_linux("faber", Arc::new(CustomTelemetry)).unwrap();
    let rctx = root_ctx();
    let uctx = user_ctx(1000, 1000);

    // Mount nested RO & RW host directories
    let ro_dir = TestTempDir::new("ro-mount");
    std::fs::write(ro_dir.path.join("sample.wav"), b"RIFFDATA").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/hostname", ro_dir.path.join("to_hosts")).unwrap();

    let rw_dir = TestTempDir::new("rw-mount");
    std::fs::write(rw_dir.path.join("proj.txt"), b"project").unwrap();

    root.mount(
        VfsPath::new("/data").unwrap(),
        Arc::new(HostMount::open_path(&ro_dir.path, HostMountMode::ReadOnly).unwrap()),
    )
    .unwrap();
    root.mount(
        VfsPath::new("/home/faber/project").unwrap(),
        Arc::new(HostMount::open_path(&rw_dir.path, HostMountMode::ReadWrite).unwrap()),
    )
    .unwrap();

    // Verify FHS, dotfiles, and /etc/*
    assert!(
        root.stat_with_ctx(&uctx, &VfsPath::new("/home/faber/.bashrc").unwrap(), true)
            .is_ok()
    );
    assert!(
        root.stat_with_ctx(&uctx, &VfsPath::new("/home/faber/.config").unwrap(), true)
            .is_ok()
    );
    assert_eq!(read_via_root(&root, &uctx, "/etc/hostname"), b"potemkin\n");
    let sudoers = String::from_utf8(read_via_root(&root, &rctx, "/etc/sudoers")).unwrap();
    assert!(sudoers.contains("NOPASSWD: ALL"));
    // Non-root cannot read /etc/sudoers (0o440)
    assert_eq!(
        root.open_with_ctx(
            &uctx,
            &VfsPath::new("/etc/sudoers").unwrap(),
            OpenFlags {
                read: true,
                ..Default::default()
            }
        )
        .err()
        .unwrap()
        .errno(),
        PosixErrno::Eacces
    );

    // /etc/mtab -> /proc/mounts matches mount table and statvfs
    let mounts_txt = String::from_utf8(read_via_root(&root, &uctx, "/etc/mtab")).unwrap();
    assert!(mounts_txt.contains(" / potemkin-rootfs "));
    assert!(mounts_txt.contains(" /data hostfs ro"));
    assert!(mounts_txt.contains(" /home/faber/project hostfs rw"));
    assert_eq!(
        root.statvfs(&VfsPath::new("/data").unwrap())
            .unwrap()
            .fs_type,
        "hostfs"
    );

    // /proc & /sys reflect CustomTelemetry
    let meminfo = String::from_utf8(read_via_root(&root, &uctx, "/proc/meminfo")).unwrap();
    assert!(meminfo.contains("262144 kB"));
    let cpuinfo = String::from_utf8(read_via_root(&root, &uctx, "/proc/cpuinfo")).unwrap();
    assert!(cpuinfo.contains("processor\t: 7"));
    assert_eq!(
        read_via_root(&root, &uctx, "/sys/devices/system/cpu/online"),
        b"0-7\n"
    );
    assert!(read_via_root(&root, &uctx, "/proc/99/environ").is_empty());

    // /dev/null writable even though DevFsMount::is_readonly() == true
    let mut dev_null = root
        .open_with_ctx(
            &uctx,
            &VfsPath::new("/dev/null").unwrap(),
            OpenFlags {
                read: true,
                write: true,
                truncate: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(dev_null.write(b"discarded").unwrap(), 9);
    let mut tmp = [0u8; 4];
    assert_eq!(dev_null.read(&mut tmp).unwrap(), 0);

    // /dev/stdin -> /proc/self/fd/0 -> /tmp/input.txt
    {
        let mut f = root
            .open_with_ctx(
                &uctx,
                &VfsPath::new("/tmp/input.txt").unwrap(),
                OpenFlags {
                    write: true,
                    create: true,
                    mode: 0o644,
                    ..Default::default()
                },
            )
            .unwrap();
        f.write(b"via-stdin").unwrap();
    }
    assert_eq!(read_via_root(&root, &uctx, "/dev/stdin"), b"via-stdin");

    // Cross-mount symlink inside /data pointing to /etc/hostname resolves inside VFS!
    #[cfg(unix)]
    assert_eq!(read_via_root(&root, &uctx, "/data/to_hosts"), b"potemkin\n");

    // Cross-mount symlink from /tmp/data_link -> /data/sample.wav
    root.symlink_with_ctx(
        &uctx,
        "/data/sample.wav",
        &VfsPath::new("/tmp/data_link").unwrap(),
    )
    .unwrap();
    assert_eq!(read_via_root(&root, &uctx, "/tmp/data_link"), b"RIFFDATA");

    // Symlink depth > MAX_SYMLINK_DEPTH -> ELOOP
    root.symlink_with_ctx(&uctx, "/tmp/cyc2", &VfsPath::new("/tmp/cyc1").unwrap())
        .unwrap();
    root.symlink_with_ctx(&uctx, "/tmp/cyc1", &VfsPath::new("/tmp/cyc2").unwrap())
        .unwrap();
    let err = root
        .stat_with_ctx(&uctx, &VfsPath::new("/tmp/cyc1").unwrap(), true)
        .unwrap_err();
    assert_eq!(err.errno(), PosixErrno::Eloop);
    let _ = MAX_SYMLINK_DEPTH;

    // Cross-mount rename and hardlink return EXDEV
    assert_eq!(
        root.rename_with_ctx(
            &rctx,
            &VfsPath::new("/tmp/input.txt").unwrap(),
            &VfsPath::new("/home/faber/project/moved.txt").unwrap(),
        )
        .unwrap_err()
        .errno(),
        PosixErrno::Exdev
    );
    assert_eq!(
        root.link_with_ctx(
            &rctx,
            &VfsPath::new("/tmp/input.txt").unwrap(),
            &VfsPath::new("/home/faber/project/hard.txt").unwrap(),
        )
        .unwrap_err()
        .errno(),
        PosixErrno::Exdev
    );

    // ReadOnly host mount ALWAYS returns EROFS even under virtual uid == 0!
    assert_eq!(
        root.open_with_ctx(
            &rctx,
            &VfsPath::new("/data/new.txt").unwrap(),
            OpenFlags {
                write: true,
                create: true,
                ..Default::default()
            }
        )
        .err()
        .unwrap()
        .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        root.unlink_with_ctx(&rctx, &VfsPath::new("/data/sample.wav").unwrap())
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );
    assert_eq!(
        root.set_mode_with_ctx(&rctx, &VfsPath::new("/data/sample.wav").unwrap(), 0o777)
            .unwrap_err()
            .errno(),
        PosixErrno::Erofs
    );

    // Meanwhile uid == 0 bypasses mode bits on writable mount
    root.open_with_ctx(
        &uctx,
        &VfsPath::new("/home/faber/project/secret.txt").unwrap(),
        OpenFlags {
            write: true,
            create: true,
            mode: 0o600,
            ..Default::default()
        },
    )
    .unwrap();
    let other_user = user_ctx(2000, 2000);
    assert_eq!(
        root.open_with_ctx(
            &other_user,
            &VfsPath::new("/home/faber/project/secret.txt").unwrap(),
            OpenFlags {
                read: true,
                ..Default::default()
            }
        )
        .err()
        .unwrap()
        .errno(),
        PosixErrno::Eacces
    );
    assert!(
        root.open_with_ctx(
            &rctx,
            &VfsPath::new("/home/faber/project/secret.txt").unwrap(),
            OpenFlags {
                read: true,
                ..Default::default()
            }
        )
        .is_ok()
    );

    // Change callback fires on mutations
    let events: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    root.set_change_callback(Arc::new(move |p, kind| {
        events_cb
            .lock()
            .unwrap()
            .push((p.as_str().to_owned(), kind.to_owned()));
    }))
    .unwrap();

    root.mkdir_with_ctx(&uctx, &VfsPath::new("/tmp/cb_dir").unwrap(), 0o755)
        .unwrap();
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|(p, k)| p == "/tmp/cb_dir" && k == "mkdir")
    );

    // Nested mountpoint shows up in parent read_dir even without stub dir on root
    root.mount(
        VfsPath::new("/custom/nested/deep").unwrap(),
        Arc::new(MemoryMount::new()),
    )
    .unwrap();
    let custom_children = root
        .read_dir_with_ctx(&uctx, &VfsPath::new("/custom").unwrap())
        .unwrap();
    assert_eq!(custom_children.len(), 1);
    assert_eq!(custom_children[0].name, "nested");

    // Smoke test standalone DevFsMount, ProcFsMount, SysFsMount
    let dev = DevFsMount::new(Arc::new(DefaultTelemetryProvider));
    let mut urand = dev
        .open(
            &VfsPath::new("/urandom").unwrap(),
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut rbuf = [0u8; 32];
    assert_eq!(urand.read(&mut rbuf).unwrap(), 32);
    assert!(rbuf.iter().any(|&b| b != 0));

    let proc_m = ProcFsMount::new(Arc::new(DefaultTelemetryProvider));
    assert!(
        proc_m
            .stat(&VfsPath::new("/version").unwrap(), true)
            .is_ok()
    );

    let sys_m = SysFsMount::new(Arc::new(DefaultTelemetryProvider));
    assert_eq!(sys_m.read_dir(&VfsPath::root()).unwrap().len(), 3);
}

#[test]
fn virtual_root_sticky_bit_umask_and_corrupt_snapshot_safety() {
    let root = VirtualRoot::faux_linux("faber", Arc::new(DefaultTelemetryProvider)).unwrap();
    let u1 = user_ctx(1000, 1000);
    let u2 = user_ctx(2000, 2000);
    let r = root_ctx();

    root.open_with_ctx(
        &u1,
        &VfsPath::new("/tmp/owned_by_u1").unwrap(),
        OpenFlags {
            write: true,
            create_new: true,
            mode: 0o666,
            ..Default::default()
        },
    )
    .unwrap();
    // umask 0o022 -> 0o644
    assert_eq!(
        root.stat_with_ctx(&u1, &VfsPath::new("/tmp/owned_by_u1").unwrap(), true)
            .unwrap()
            .mode,
        0o644
    );

    // Sticky bit on /tmp prevents u2 from unlinking u1's file
    assert_eq!(
        root.unlink_with_ctx(&u2, &VfsPath::new("/tmp/owned_by_u1").unwrap())
            .unwrap_err()
            .errno(),
        PosixErrno::Eperm
    );
    // uid=0 can remove it
    root.unlink_with_ctx(&r, &VfsPath::new("/tmp/owned_by_u1").unwrap())
        .unwrap();

    // Corrupt snapshot must not wipe existing MemoryMount state
    let mem = MemoryMount::new();
    write_bytes(&mem, "/keep.txt", b"safe").unwrap();
    let mut bad_snap = mem.export_snapshot().unwrap();
    bad_snap.format_version = 999;
    assert!(mem.import_snapshot(&bad_snap).is_err());
    assert_eq!(read_to_bytes(&mem, "/keep.txt").unwrap(), b"safe");
}

fn read_via_root(root: &VirtualRoot, ctx: &ProcessContextInfo, path: &str) -> Vec<u8> {
    let mut f = root
        .open_with_ctx(
            ctx,
            &VfsPath::new(path).unwrap(),
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}
