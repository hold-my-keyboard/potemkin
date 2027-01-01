#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Command;

use potemkin::{
    ExecEvent, ExecLimits, NetworkPolicy, NetworkPresets, Pack, Potemkin, SecretVisibility,
};
use potemkin_net::{ConnectRequest, NetDecision, Protocol};

fn pack_dist_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packs")
        .join("cache")
        .join("dist")
}

fn packs_available(dist_dir: &Path) -> bool {
    dist_dir.join("coreutils").join("manifest.json").exists()
        && dist_dir.join("text").join("manifest.json").exists()
        && dist_dir.join("archive").join("manifest.json").exists()
        && dist_dir.join("python").join("manifest.json").exists()
}

fn sha256_hex(bytes: &[u8]) -> String {
    // Compute SHA-256 via python3 or rust? No extra dep needed: use sha2? Wait: sha2 is not in
    // potemkin's Cargo.toml, so let's only test compiled pack_from_dir if we compute sha256 or
    // use a tiny pure-Rust SHA-256 helper right here!
    // Actually, let's include a compact 50-line FIPS 180-4 SHA-256 in this test so zero extra deps!
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut padded = bytes.to_vec();
    let bit_len = (bytes.len() as u64) * 8;
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h = [
            h[0].wrapping_add(a),
            h[1].wrapping_add(b),
            h[2].wrapping_add(c),
            h[3].wrapping_add(d),
            h[4].wrapping_add(e),
            h[5].wrapping_add(f),
            h[6].wrapping_add(g),
            h[7].wrapping_add(hh),
        ];
    }
    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(hex, "{word:08x}");
    }
    hex
}

#[tokio::test]
async fn network_presets_and_session_forwarding_work() {
    let offline = NetworkPresets::offline();
    assert!(matches!(
        offline.evaluate_dns("api.example.com").await,
        NetDecision::Deny { .. }
    ));

    let allow = NetworkPresets::allow_domains(["api.example.com", "*.cdn.example.com"]);
    assert!(matches!(
        allow.evaluate_dns("api.example.com").await,
        NetDecision::Allow { .. }
    ));
    assert!(matches!(
        allow.evaluate_dns("assets.cdn.example.com").await,
        NetDecision::Allow { .. }
    ));
    assert!(matches!(
        allow.evaluate_dns("evil.example.com").await,
        NetDecision::Deny { .. }
    ));
    assert!(matches!(
        allow
            .evaluate_connect(&ConnectRequest {
                host: Some("api.example.com".to_owned()),
                ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                port: 443,
                protocol: Protocol::Https,
            })
            .await,
        NetDecision::Deny { .. }
    ));

    let ws = tempfile::tempdir().unwrap();
    let session = Potemkin::builder()
        .user("fluers")
        .limits(ExecLimits::audio_safe())
        .network(allow)
        .mount_rw("/workspace", ws.path())
        .build()
        .await
        .unwrap();

    assert_eq!(session.limits(), &ExecLimits::audio_safe());
    assert_eq!(session.tool_definitions().len(), 5);
    assert!(session.vfs().mounts().unwrap().len() >= 5);

    let out = session
        .exec_bash(
            "echo hello > /workspace/hi.txt && read -r line < /workspace/hi.txt && test \"$line\" = hello",
        )
        .await
        .unwrap();
    assert!(out.status.is_success());
    assert_eq!(
        std::fs::read_to_string(ws.path().join("hi.txt")).unwrap(),
        "hello\n"
    );
    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn disk_backed_sandbox_persists_across_sessions_and_uses_unbounded_defaults() {
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path().join("sandbox-root");

    assert_eq!(ExecLimits::default(), ExecLimits::unbounded());
    assert_eq!(ExecLimits::default().max_memory_bytes, None);
    assert_eq!(ExecLimits::default().wall_timeout, None);
    assert_eq!(ExecLimits::default().max_output_bytes, None);
    assert_eq!(ExecLimits::default().max_processes, None);
    assert_eq!(ExecLimits::default().max_subshell_depth, None);

    let s1 = Potemkin::builder()
        .user("boxuser")
        .sandbox_dir(&root)
        .unbounded()
        .build()
        .await
        .unwrap();
    assert_eq!(s1.limits().max_memory_bytes, None);

    let out = s1
        .exec_bash(
            "echo home-data > /home/boxuser/note.txt && \
             echo tmp-data > /tmp/scratch.bin && \
             echo var-data > /var/state.txt && \
             echo ws-data > /workspace/project.txt",
        )
        .await
        .unwrap();
    assert!(
        out.status.is_success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.truncated);
    s1.shutdown().await.unwrap();

    assert_eq!(
        std::fs::read_to_string(root.join("home").join("note.txt")).unwrap(),
        "home-data\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("tmp").join("scratch.bin")).unwrap(),
        "tmp-data\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("var").join("state.txt")).unwrap(),
        "var-data\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("workspace").join("project.txt")).unwrap(),
        "ws-data\n"
    );

    // Custom user edit in .bashrc must survive reopening the same sandbox_dir.
    std::fs::write(root.join("home").join(".bashrc"), "# custom persistent\n").unwrap();

    let s2 = Potemkin::builder()
        .user("boxuser")
        .sandbox_dir(&root)
        .max_output_bytes(Some(16))
        .build()
        .await
        .unwrap();
    let check = s2.exec_bash("echo 1234567890abcdefghij").await.unwrap();
    assert!(check.truncated);
    assert_eq!(check.stdout.len(), 16);

    let s3 = Potemkin::builder()
        .user("boxuser")
        .sandbox_dir(&root)
        .build()
        .await
        .unwrap();
    let persisted = s3
        .exec_bash(
            "read -r h < /home/boxuser/note.txt && \
             read -r t < /tmp/scratch.bin && \
             read -r w < /workspace/project.txt && \
             read -r b < /home/boxuser/.bashrc && \
             printf '%s:%s:%s:%s' \"$h\" \"$t\" \"$w\" \"$b\"",
        )
        .await
        .unwrap();
    assert!(persisted.status.is_success());
    let text = String::from_utf8_lossy(&persisted.stdout);
    assert!(text.contains("home-data"), "got: {text}");
    assert!(text.contains("tmp-data"), "got: {text}");
    assert!(text.contains("ws-data"), "got: {text}");
    assert!(text.contains("# custom persistent"), "got: {text}");
    s3.shutdown().await.unwrap();
}

#[tokio::test]
async fn unbounded_default_does_not_truncate_large_output() {
    let session = Potemkin::builder().build().await.unwrap();
    let out = session
        .exec_bash("s=AAAAAAAAAA; s=$s$s$s$s$s$s$s$s$s$s; s=$s$s$s$s$s$s$s$s$s$s; s=$s$s$s$s$s$s$s$s$s$s; printf '%s' \"$s\"")
        .await
        .unwrap();
    assert!(out.status.is_success());
    assert!(!out.truncated);
    assert_eq!(out.stdout.len(), 10_000);
}

#[tokio::test]
async fn with_pack_from_dir_loads_custom_wasm_pack() {
    let pack_dir = tempfile::tempdir().unwrap();
    let src = pack_dir.path().join("hello_pack.rs");
    let wasm_path = pack_dir.path().join("hello_pack.wasm");
    std::fs::write(
        &src,
        r#"
        fn main() {
            let args: Vec<String> = std::env::args().collect();
            println!("PACK_OK:{}", args.join("|"));
        }
        "#,
    )
    .unwrap();
    let status = Command::new("rustc")
        .args(["--edition", "2021", "--target", "wasm32-wasip1", "-O"])
        .arg(&src)
        .arg("-o")
        .arg(&wasm_path)
        .status()
        .unwrap();
    assert!(status.success());

    let wasm_bytes = std::fs::read(&wasm_path).unwrap();
    let digest = sha256_hex(&wasm_bytes);
    let manifest = serde_json::json!({
        "id": "custom-hello",
        "version": "0.1.0",
        "license": "MIT",
        "binaries": [{
            "id": "hello_pack",
            "rel_path": "hello_pack.wasm",
            "sha256": digest,
            "target": "wasip1",
            "symlinks": ["hello-tool"]
        }],
        "overlays": []
    });
    std::fs::write(
        pack_dir.path().join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let session = Potemkin::builder()
        .user("fluers")
        .limits(ExecLimits::audio_safe())
        .with_pack_from_dir(pack_dir.path())
        .build()
        .await
        .unwrap();

    let out = session.exec_bash("hello-tool alpha beta").await.unwrap();
    assert!(out.status.is_success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "PACK_OK:hello-tool|alpha|beta"
    );
}

#[tokio::test]
async fn preset_packs_bash_python_tools_and_redaction_end_to_end() {
    let dist_dir = pack_dist_dir();
    if !packs_available(&dist_dir) {
        eprintln!(
            "SKIPPED preset pack integration: packs not built at {}",
            dist_dir.display()
        );
        return;
    }

    let ws = tempfile::tempdir().unwrap();
    std::fs::write(
        ws.path().join("items.json"),
        "{\"name\":\"alpha\"}\n{\"name\":\"beta\"}\n",
    )
    .unwrap();

    let cache_dir = tempfile::tempdir().unwrap();
    let secret = "facade-py-secret-445566";

    let session = Potemkin::builder()
        .user("faber")
        .limits(ExecLimits::audio_safe())
        .network(NetworkPresets::offline())
        .mount_rw("/workspace", ws.path())
        .with_cache_dir(cache_dir.path())
        .with_pack_preset(Pack::coreutils())
        .with_pack_preset(Pack::text())
        .with_pack_preset(Pack::archive())
        .with_pack_preset(Pack::python3())
        .secret(
            "MASTER_KEY",
            secret,
            SecretVisibility::ProtectedSecret {
                description: Some("mastering service key".to_owned()),
                allowed_hosts: vec!["api.faber.example".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .build()
        .await
        .unwrap();

    let mut events = session.subscribe_events();

    // 1. Pure-Wasm userland pipeline via bash tool.
    let bash_res = session
        .call_tool(
            "bash",
            serde_json::json!({
                "script": "cat /workspace/items.json | jq -r '.name' | sort | tr '\\n' ','"
            }),
        )
        .await
        .unwrap();
    assert_eq!(bash_res["exit_code"], 0);
    assert_eq!(bash_res["stdout"], "alpha,beta,");

    // 2. Python execution via exec_python + python tool with secret redaction.
    let py_out = session
        .exec_python(&format!(
            "import json, sys\nprint('PY_OK:' + '{secret}')\nprint('ERR:' + '{secret}', file=sys.stderr)\n"
        ))
        .await
        .unwrap();
    assert!(py_out.status.is_success());
    let py_stdout = String::from_utf8_lossy(&py_out.stdout);
    let py_stderr = String::from_utf8_lossy(&py_out.stderr);
    assert!(!py_stdout.contains(secret));
    assert!(!py_stderr.contains(secret));
    assert!(py_stdout.contains("PY_OK:[REDACTED:MASTER_KEY]"));
    assert!(py_stderr.contains("ERR:[REDACTED:MASTER_KEY]"));

    let py_tool_res = session
        .call_tool(
            "python",
            serde_json::json!({
                "code": "with open('/workspace/from_py.txt', 'w') as f:\n    f.write('hello-py\\n')\nprint('WRITTEN')"
            }),
        )
        .await
        .unwrap();
    assert_eq!(py_tool_res["exit_code"], 0);
    assert_eq!(py_tool_res["stdout"], "WRITTEN\n");

    // 3. Verify events arrived cleanly and none leaked the raw secret.
    let mut saw_py_stdout = false;
    while let Ok(ev) = events.try_recv() {
        let serialized = serde_json::to_string(&ev).unwrap();
        assert!(!serialized.contains(secret));
        if let ExecEvent::StdoutDelta { data, .. } = ev
            && data.contains("PY_OK:[REDACTED:MASTER_KEY]")
        {
            saw_py_stdout = true;
        }
    }
    assert!(saw_py_stdout);
}
