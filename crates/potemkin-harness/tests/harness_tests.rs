#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use potemkin_harness::{
    ExecEvent, HarnessError, HarnessSession, MountKind, MountSpec, SessionConfig,
};
use potemkin_net::DefaultDenyPolicy;
use potemkin_runtime::{ExecLimits, RuntimeError};
use potemkin_vault::{SandboxVault, SecretVisibility, VaultError, VaultLockMode};
use potemkin_vfs::{VfsError, VfsPath};

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "potemkin_harness_test_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[tokio::test]
async fn tool_definitions_expose_all_five_standard_tools() {
    let session = HarnessSession::new(SessionConfig::default()).unwrap();
    let defs = session.tool_definitions();
    let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        names,
        ["bash", "python", "read_file", "write_file", "list_files"]
    );
    for def in &defs {
        assert!(!def.description.is_empty());
        assert_eq!(def.parameters_schema["type"], "object");
        assert!(def.parameters_schema["properties"].is_object());
    }
}

#[tokio::test]
async fn locked_vault_rejected_until_unlocked() {
    let dir = TestDir::new("vault_lock");
    let vault_path = dir.path().join("vault.bin");

    let vault = SandboxVault::new();
    vault
        .set(
            "TEST_TOKEN",
            "top-secret-vault-value-42",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec![],
                allowed_bridges: vec![],
            },
        )
        .unwrap();
    vault
        .save_encrypted(&vault_path, VaultLockMode::EncryptedPassphrase, b"hunter2")
        .unwrap();

    let locked = Arc::new(SandboxVault::open_locked(&vault_path).unwrap());
    let cfg_locked = SessionConfig {
        vault: Arc::clone(&locked),
        ..Default::default()
    };
    let err = HarnessSession::new(cfg_locked).unwrap_err();
    assert!(matches!(err, HarnessError::Vault(VaultError::Locked)));

    locked.unlock_passphrase(b"hunter2").unwrap();
    let cfg_unlocked = SessionConfig {
        vault: locked,
        ..Default::default()
    };
    let session = HarnessSession::new(cfg_unlocked).unwrap();
    let meta = session.secret_metadata().unwrap();
    assert_eq!(meta.len(), 1);
    assert_eq!(meta[0].name, "TEST_TOKEN");
}

#[tokio::test]
async fn tools_write_read_list_bash_over_ro_and_rw_mounts() {
    let ws = TestDir::new("rw_ws");
    let ro = TestDir::new("ro_dir");
    std::fs::write(ws.path().join("existing.txt"), "alpha\nbeta\n").unwrap();
    std::fs::write(ro.path().join("readme.txt"), "readonly-content\n").unwrap();

    let cfg = SessionConfig {
        user: "alice".to_owned(),
        limits: ExecLimits::audio_safe(),
        mounts: vec![
            MountSpec {
                vfs_path: VfsPath::new("/workspace").unwrap(),
                host_path: ws.path().to_path_buf(),
                kind: MountKind::ReadWrite,
            },
            MountSpec {
                vfs_path: VfsPath::new("/ro").unwrap(),
                host_path: ro.path().to_path_buf(),
                kind: MountKind::ReadOnly,
            },
        ],
        network: Arc::new(DefaultDenyPolicy::new()),
        ..Default::default()
    };
    let session = HarnessSession::new(cfg).unwrap();

    // Writing to ReadOnly mount fails with EROFS.
    let ro_err = session
        .call_tool(
            "write_file",
            serde_json::json!({ "path": "/ro/fail.txt", "content": "nope" }),
        )
        .await
        .unwrap_err();
    assert!(matches!(ro_err, HarnessError::Vfs(VfsError::ReadOnly(_))));

    // Unknown tool vfs_diff is rejected cleanly.
    let unknown_err = session
        .call_tool("vfs_diff", serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(unknown_err, HarnessError::UnknownTool(_)));

    // write_file creates nested directories inside ReadWrite mount.
    let write_res = session
        .call_tool(
            "write_file",
            serde_json::json!({
                "path": "sub/notes.txt",
                "content": "0123456789abcdef"
            }),
        )
        .await
        .unwrap();
    assert_eq!(write_res["path"], "/workspace/sub/notes.txt");
    assert_eq!(write_res["bytes_written"], 16);
    assert_eq!(
        std::fs::read_to_string(ws.path().join("sub/notes.txt")).unwrap(),
        "0123456789abcdef"
    );

    // read_file supports offset + limit + truncated flag.
    let read_res = session
        .call_tool(
            "read_file",
            serde_json::json!({ "path": "sub/notes.txt", "offset": 4, "limit": 6 }),
        )
        .await
        .unwrap();
    assert_eq!(read_res["content"], "456789");
    assert_eq!(read_res["bytes_read"], 6);
    assert_eq!(read_res["truncated"], true);

    // bash tool updates existing ReadWrite file on host.
    let bash_res = session
        .call_tool(
            "bash",
            serde_json::json!({ "script": "echo gamma >> /workspace/existing.txt" }),
        )
        .await
        .unwrap();
    assert_eq!(bash_res["exit_code"], 0);
    assert_eq!(
        std::fs::read_to_string(ws.path().join("existing.txt")).unwrap(),
        "alpha\nbeta\ngamma\n"
    );

    // list_files recursive shows both existing and added entries.
    let list_res = session
        .call_tool("list_files", serde_json::json!({ "recursive": true }))
        .await
        .unwrap();
    let entries = list_res["entries"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e["path"] == "/workspace/sub/notes.txt")
    );
    assert!(
        entries
            .iter()
            .any(|e| e["path"] == "/workspace/existing.txt")
    );
}

#[tokio::test]
async fn secret_redaction_across_outputs_events_and_errors() {
    let ws = TestDir::new("redact_ws");
    let secret = "potemkin-super-secret-991122";
    let secret_hex = to_hex(secret.as_bytes());

    let vault = Arc::new(SandboxVault::new());
    vault
        .set(
            "API_KEY",
            secret,
            SecretVisibility::ProtectedSecret {
                description: Some("test API key".to_owned()),
                allowed_hosts: vec!["api.example.com".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .unwrap();

    let cfg = SessionConfig {
        user: "alice".to_owned(),
        mounts: vec![MountSpec {
            vfs_path: VfsPath::new("/workspace").unwrap(),
            host_path: ws.path().to_path_buf(),
            kind: MountKind::ReadWrite,
        }],
        vault: Arc::clone(&vault),
        ..Default::default()
    };
    let session = HarnessSession::new(cfg).unwrap();
    let mut events = session.subscribe_events();

    // 1. Streaming bash stdout split across chunks + stderr + hex variant.
    let part1 = &secret[..10];
    let part2 = &secret[10..];
    let script = format!(
        "printf '%s' '{part1}'; printf '%s\\n' '{part2}'; echo 'hex={secret_hex}'; echo 'err={secret}' >&2"
    );
    let out = session.exec_bash(&script).await.unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains(secret));
    assert!(!stdout.contains(&secret_hex));
    assert!(!stderr.contains(secret));
    assert!(stdout.contains("[REDACTED:API_KEY]"));
    assert!(stderr.contains("[REDACTED:API_KEY]"));

    // 2. Dynamically added ProtectedSecret mid-session is picked up unconditionally.
    let dynamic_secret = "dynamic-late-secret-773311";
    vault
        .set(
            "LATE_KEY",
            dynamic_secret,
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec![],
                allowed_bridges: vec![],
            },
        )
        .unwrap();

    // 3. Write secret into VFS file and verify read_file and list_files scrub both secrets.
    session
        .call_tool(
            "write_file",
            serde_json::json!({
                "path": format!("/workspace/file_{secret}.txt"),
                "content": format!("token={secret}\nlate={dynamic_secret}\n")
            }),
        )
        .await
        .unwrap();

    let read_val = session
        .call_tool(
            "read_file",
            serde_json::json!({ "path": format!("/workspace/file_{secret}.txt") }),
        )
        .await
        .unwrap();
    let read_json = serde_json::to_string(&read_val).unwrap();
    assert!(!read_json.contains(secret));
    assert!(!read_json.contains(dynamic_secret));
    assert!(read_json.contains("[REDACTED:API_KEY]"));
    assert!(read_json.contains("[REDACTED:LATE_KEY]"));

    let list_val = session
        .call_tool("list_files", serde_json::json!({}))
        .await
        .unwrap();
    let list_json = serde_json::to_string(&list_val).unwrap();
    assert!(!list_json.contains(secret));
    assert!(list_json.contains("[REDACTED:API_KEY]"));

    // 4. Error strings returned from HarnessSession must also be scrubbed.
    let err = session
        .call_tool(
            "read_file",
            serde_json::json!({ "path": format!("/missing_{secret}.txt") }),
        )
        .await
        .unwrap_err();
    let err_str = err.to_string();
    assert!(!err_str.contains(secret));
    assert!(
        err_str.contains("[REDACTED:API_KEY]"),
        "expected redacted secret in VFS error string, got: {err_str}"
    );

    let tool_err = session
        .call_tool(&format!("unknown_{dynamic_secret}"), serde_json::json!({}))
        .await
        .unwrap_err();
    let tool_err_str = tool_err.to_string();
    assert!(!tool_err_str.contains(dynamic_secret));
    assert!(tool_err_str.contains("[REDACTED:LATE_KEY]"));

    // 5. Every ExecEvent emitted on subscribe_events() must be scrubbed.
    let mut saw_stdout = false;
    let mut saw_stderr = false;
    let mut saw_exited = false;
    while let Ok(ev) = events.try_recv() {
        let serialized = serde_json::to_string(&ev).unwrap();
        assert!(
            !serialized.contains(secret),
            "raw secret leaked in ExecEvent: {serialized}"
        );
        assert!(
            !serialized.contains(dynamic_secret),
            "dynamic secret leaked in ExecEvent: {serialized}"
        );
        assert!(
            !serialized.contains(&secret_hex),
            "hex secret leaked in ExecEvent: {serialized}"
        );
        match ev {
            ExecEvent::StdoutDelta { .. } => saw_stdout = true,
            ExecEvent::StderrDelta { .. } => saw_stderr = true,
            ExecEvent::ProcessExited { .. } => saw_exited = true,
            _ => {}
        }
    }
    assert!(saw_stdout && saw_stderr && saw_exited);
}

#[tokio::test]
async fn snapshot_and_restore_roundtrip_same_and_fresh_sessions() {
    let make_cfg = || SessionConfig {
        user: "alice".to_owned(),
        ..Default::default()
    };

    let s1 = HarnessSession::new(make_cfg()).unwrap();
    let setup_out = s1
        .exec_bash(
            r#"
        set -e
        echo "home-data" > /home/alice/note.txt
        echo "tmp-data" > /tmp/scratch.txt
        sudo -s 'echo "var-data" > /var/log/app.log'
        "#,
        )
        .await
        .unwrap();
    assert!(
        setup_out.status.is_success(),
        "setup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&setup_out.stdout),
        String::from_utf8_lossy(&setup_out.stderr)
    );

    let snap = s1.snapshot().unwrap();
    assert!(
        s1.config()
            .vault
            .get_blob("harness.snapshot")
            .unwrap()
            .is_some()
    );

    // Mutate everything after snapshot.
    let mutate_out = s1
        .exec_bash(
            r#"
        set -e
        echo "corrupted" > /home/alice/note.txt
        echo "extra" > /home/alice/extra.txt
        echo "extra-tmp" > /tmp/extra.txt
        sudo -s 'echo "extra-var" > /var/log/extra.log'
        "#,
        )
        .await
        .unwrap();
    assert!(
        mutate_out.status.is_success(),
        "mutate failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mutate_out.stdout),
        String::from_utf8_lossy(&mutate_out.stderr)
    );

    // Restore on same session.
    s1.restore(&snap).unwrap();
    let check_script = r#"
        set -e
        read -r v_home < /home/alice/note.txt
        test "$v_home" = "home-data"
        test ! -e /home/alice/extra.txt
        read -r v_tmp < /tmp/scratch.txt
        test "$v_tmp" = "tmp-data"
        test ! -e /tmp/extra.txt
        read -r v_var < /var/log/app.log
        test "$v_var" = "var-data"
        test ! -e /var/log/extra.log
    "#;
    let out1 = s1.exec_bash(check_script).await.unwrap();
    assert!(
        out1.status.is_success(),
        "out1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );

    // Restore into a completely fresh session.
    let s2 = HarnessSession::new(make_cfg()).unwrap();
    s2.restore(&snap).unwrap();
    let out2 = s2.exec_bash(check_script).await.unwrap();
    assert!(
        out2.status.is_success(),
        "out2 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
}

#[tokio::test]
async fn cancel_active_aborts_running_bash_and_recovers() {
    let session = Arc::new(HarnessSession::new(SessionConfig::default()).unwrap());
    let s_clone = Arc::clone(&session);
    let handle = tokio::spawn(async move { s_clone.exec_bash("while true; do :; done").await });

    tokio::time::sleep(Duration::from_millis(60)).await;
    session.cancel_active();

    let err = handle.await.unwrap().unwrap_err();
    assert!(
        matches!(err, HarnessError::Runtime(RuntimeError::Cancelled)),
        "expected Cancelled, got {err:?}"
    );

    // Subsequent commands still work cleanly.
    let ok = session.exec_bash("echo alive").await.unwrap();
    assert!(ok.status.is_success());
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "alive");
}
