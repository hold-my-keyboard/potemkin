use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("noop");
    match cmd {
        "vfs_rw" => run_vfs_rw(),
        "vfs_ro" => run_vfs_ro(),
        "vfs_escape" => run_vfs_escape(),
        "env_echo" => run_env_echo(),
        "net_tcp_connect" => {
            let target = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:80");
            run_net_tcp(target);
        }
        "spin_loop" => run_spin_loop(),
        "oom_alloc" => run_oom_alloc(),
        "flood_stdout" => run_flood_stdout(),
        "cwd_and_dev_null" => run_cwd_and_dev_null(),
        "uid_nested_ops" => run_uid_nested_ops(),
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}

fn run_vfs_rw() {
    let base = "/workspace";
    let hello = format!("{base}/hello.txt");
    fs::write(&hello, b"hello-potemkin").expect("write hello.txt");
    let content = fs::read_to_string(&hello).expect("read hello.txt");
    assert_eq!(content, "hello-potemkin");

    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&hello)
            .expect("open append");
        f.write_all(b"!").expect("append !");
    }
    let meta = fs::metadata(&hello).expect("stat hello.txt");
    assert_eq!(meta.len(), 15);
    assert_eq!(fs::read_to_string(&hello).expect("re-read"), "hello-potemkin!");

    let sub = format!("{base}/subdir");
    fs::create_dir(&sub).expect("mkdir subdir");
    let nested = format!("{sub}/nested.txt");
    fs::write(&nested, b"nested-data").expect("write nested");
    let moved = format!("{sub}/moved.txt");
    fs::rename(&nested, &moved).expect("rename nested -> moved");
    assert_eq!(fs::read_to_string(&moved).expect("read moved"), "nested-data");

    // Hardlink + symlink_metadata + read_link (pre-created symlink if present)
    let hard_path = format!("{base}/hard.txt");
    fs::hard_link(&hello, &hard_path).expect("hard_link");
    assert_eq!(fs::read_to_string(&hard_path).expect("read hardlink"), "hello-potemkin!");
    fs::remove_file(&hard_path).expect("unlink hardlink");

    let link_path = format!("{base}/pre_link.txt");
    if let Ok(link_meta) = fs::symlink_metadata(&link_path) {
        assert!(link_meta.file_type().is_symlink());
        let link_target = fs::read_link(&link_path).expect("readlink");
        assert_eq!(link_target.to_string_lossy(), "hello.txt");
        assert_eq!(
            fs::read_to_string(&link_path).expect("read via symlink"),
            "hello-potemkin!"
        );
    }

    let mut names: Vec<String> = fs::read_dir(base)
        .expect("read_dir /workspace")
        .map(|e| e.expect("dir entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert!(names.contains(&"hello.txt".to_owned()));
    assert!(names.contains(&"subdir".to_owned()));

    fs::remove_file(&moved).expect("unlink moved");
    fs::remove_dir(&sub).expect("rmdir subdir");
    println!("vfs_rw:ok");
}

fn run_vfs_ro() {
    let ro_file = "/ro/secret.txt";
    let text = fs::read_to_string(ro_file).expect("read /ro/secret.txt");
    assert_eq!(text, "readonly-data");

    let write_err = fs::write("/ro/new.txt", b"hack").expect_err("write to ro must fail");
    assert_eq!(write_err.kind(), io::ErrorKind::ReadOnlyFilesystem);

    let unlink_err = fs::remove_file(ro_file).expect_err("unlink in ro must fail");
    assert_eq!(unlink_err.kind(), io::ErrorKind::ReadOnlyFilesystem);

    println!("vfs_ro:erofs");
}

fn run_vfs_escape() {
    let res = fs::read_to_string("/workspace/../../../../etc/shadow_nonexistent");
    assert!(res.is_err());
    println!("vfs_escape:contained");
}

fn run_env_echo() {
    let mut stdin_buf = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_buf);
    let mut envs: Vec<(String, String)> = std::env::vars().collect();
    envs.sort();
    for (k, v) in envs {
        println!("ENV:{k}={v}");
    }
    println!("STDIN:{stdin_buf}");
}

fn run_net_tcp(target: &str) {
    match TcpStream::connect(target) {
        Ok(mut stream) => {
            if let Err(e) = stream.write_all(b"ping") {
                println!("tcp:err:{:?}", e.kind());
                return;
            }
            let _ = stream.flush();
            let mut buf = [0u8; 64];
            match stream.read(&mut buf) {
                Ok(n) => {
                    let reply = String::from_utf8_lossy(&buf[..n]);
                    println!("tcp:ok:{reply}");
                }
                Err(e) => println!("tcp:err:{:?}", e.kind()),
            }
        }
        Err(e) => {
            println!("tcp:err:{:?}", e.kind());
        }
    }
}

fn run_spin_loop() -> ! {
    let mut x = 1u64;
    loop {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        std::hint::black_box(x);
    }
}

fn run_oom_alloc() {
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    loop {
        let mut buf = vec![0xAAu8; 4 * 1024 * 1024];
        std::hint::black_box(&mut buf);
        chunks.push(buf);
    }
}

fn run_flood_stdout() {
    let block = vec![b'X'; 4096];
    let mut out = io::stdout();
    for _ in 0..64 {
        let _ = out.write_all(&block);
    }
    let _ = out.flush();
}

fn run_cwd_and_dev_null() {
    let mounts = fs::read_to_string("/proc/mounts").expect("read /proc/mounts");
    assert!(mounts.contains("/workspace"), "mounts missing /workspace: {mounts}");

    std::env::set_current_dir("/workspace").expect("chdir /workspace");
    let mounts_after = fs::read_to_string("/proc/mounts").expect("read /proc/mounts after chdir");
    assert!(mounts_after.contains("/workspace"));
    let rel = fs::read_to_string("relative.txt").expect("read relative.txt");
    assert_eq!(rel, "relative-ok");

    fs::write("rel_written.txt", b"written-rel").expect("write rel_written.txt");
    assert_eq!(
        fs::read_to_string("/workspace/rel_written.txt").expect("read /workspace/rel_written.txt"),
        "written-rel"
    );

    fs::write("/dev/null", b"discarded-dev-null").expect("write /dev/null");
    let dev_null = fs::read("/dev/null").expect("read /dev/null");
    assert!(dev_null.is_empty());

    println!("cwd_and_dev_null:ok");
}

fn run_uid_nested_ops() {
    fs::create_dir_all("/workspace/work/src").expect("mkdir -p /workspace/work/src");
    fs::write("/workspace/work/src/main.rs", b"fn main() {}\n").expect("write nested file");
    assert_eq!(
        fs::read_to_string("/workspace/work/src/main.rs").expect("read nested file"),
        "fn main() {}\n"
    );
    #[cfg(target_os = "wasi")]
    {
        unsafe extern "C" {
            fn symlink(
                target: *const core::ffi::c_char,
                linkpath: *const core::ffi::c_char,
            ) -> core::ffi::c_int;
        }
        let target = b"main.rs\0";
        let linkpath = b"/workspace/work/src/link.rs\0";
        let rc = unsafe {
            symlink(
                target.as_ptr().cast::<core::ffi::c_char>(),
                linkpath.as_ptr().cast::<core::ffi::c_char>(),
            )
        };
        assert_eq!(rc, 0, "symlink failed with rc={rc}");
        let link_meta =
            fs::symlink_metadata("/workspace/work/src/link.rs").expect("stat symlink");
        assert!(link_meta.file_type().is_symlink());
    }
    println!("uid_nested_ops:ok");
}
