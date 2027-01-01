#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use potemkin::{ExecEvent, ExecLimits, Pack, Potemkin, SecretVisibility};
use potemkin_runtime::bridges::{FaberMockCall, FaberRpcBridge, MockFaberRpcClient};
use tempfile::TempDir;

fn dist_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/cache/dist")
}

fn packs_available() -> bool {
    let dist = dist_dir();
    ["coreutils", "python", "audio"]
        .iter()
        .all(|pack| dist.join(pack).join("manifest.json").is_file())
}

fn drain_events(rx: &mut tokio::sync::broadcast::Receiver<ExecEvent>) -> Vec<ExecEvent> {
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    events
}

#[tokio::test]
async fn phase6_faber_embedding_rw_ro_bridge_secret_and_snapshot_gate() {
    if !packs_available() {
        eprintln!(
            "SKIPPED phase6_faber_embedding_gate: packs/cache/dist/{{coreutils,python,audio}}/manifest.json not present"
        );
        return;
    }

    let workspace = TempDir::new().expect("create temp workspace");
    let ro_dir = TempDir::new().expect("create temp readonly dir");
    let cache_dir = TempDir::new().expect("create temp cwasm cache");
    let secret_value = "sk-faber-987654";

    std::fs::write(ro_dir.path().join("preset.txt"), "master-preset=warm\n")
        .expect("seed readonly preset.txt");

    std::fs::write(
        workspace.path().join("song.faber"),
        serde_json::json!({
            "title": "Gate Session Track",
            "bpm": 124.0,
            "sample_rate_hz": 44100,
            "duration_secs": 0.5,
            "tracks": [
                {
                    "id": "drums",
                    "name": "Drums Bus",
                    "kind": "audio",
                    "muted": false,
                    "solo": false,
                    "gain_db": -1.0
                }
            ]
        })
        .to_string(),
    )
    .expect("seed song.faber");

    let rpc_client = Arc::new(MockFaberRpcClient::new());

    let session = Potemkin::builder()
        .user("faber")
        .mount_rw("/workspace", workspace.path())
        .mount_ro("/ro", ro_dir.path())
        .limits(ExecLimits::audio_safe())
        .with_pack_preset(Pack::coreutils())
        .with_pack_preset(Pack::python3())
        .with_pack_preset(Pack::audio_tools())
        .with_cache_dir(cache_dir.path())
        .with_host_bridge(
            "faber",
            FaberRpcBridge::new(
                Arc::clone(&rpc_client) as Arc<dyn potemkin_runtime::bridges::FaberRpcClient>
            ),
        )
        .secret(
            "FABER_KEY",
            secret_value,
            SecretVisibility::ProtectedSecret {
                description: Some(String::from("Faber Studio RPC credential")),
                allowed_hosts: Vec::new(),
                allowed_bridges: vec![String::from("faber")],
            },
        )
        .build()
        .await
        .expect("build PotemkinSession");

    assert_eq!(session.limits().worker_threads, 1);
    assert!(session.tool_definitions().iter().any(|t| t.name == "bash"));
    assert!(
        session
            .tool_definitions()
            .iter()
            .any(|t| t.name == "python")
    );

    let mut events_rx = session.subscribe_events();

    // 1. In-process Faber RPC bridge render + Wasm audio-probe verification.
    let audio_out = session
        .exec_bash(
            r#"
set -e
faber status --json
faber render /workspace/song.faber --track drums --out /workspace/stem.wav --format wav --json
audio-probe --json /workspace/stem.wav
"#,
        )
        .await
        .expect("run faber render + audio-probe");
    assert_eq!(
        audio_out.status.code(),
        0,
        "faber render / audio-probe failed: stderr={}",
        String::from_utf8_lossy(&audio_out.stderr)
    );
    let audio_stdout = String::from_utf8_lossy(&audio_out.stdout);
    assert!(
        audio_stdout.contains("48000"),
        "expected sample rate 48000 in faber/audio-probe output, got: {audio_stdout}"
    );
    assert!(
        audio_stdout.contains("wav"),
        "expected wav metadata in output, got: {audio_stdout}"
    );

    let rpc_calls = rpc_client.calls();
    assert!(
        rpc_calls.iter().any(|c| matches!(c, FaberMockCall::Status)),
        "expected MockFaberRpcClient::Status call, got: {rpc_calls:?}"
    );
    assert!(
        rpc_calls
            .iter()
            .any(|c| matches!(c, FaberMockCall::RenderStem(_))),
        "expected MockFaberRpcClient::RenderStem call, got: {rpc_calls:?}"
    );

    // 2. Python inspecting /workspace/stem.wav and invoking `audio-probe` via `subprocess`
    // under `ExecLimits::audio_safe()` (`worker_threads = 1`).
    let py_out = session
        .exec_python(
            r#"
import json
import subprocess
import wave

with wave.open("/workspace/stem.wav", "rb") as w:
    params = {
        "channels": w.getnchannels(),
        "framerate": w.getframerate(),
        "frames": w.getnframes(),
    }

probe = subprocess.run(
    ["audio-probe", "--json", "/workspace/stem.wav"],
    text=True,
    capture_output=True,
    check=True,
)
probe_json = json.loads(probe.stdout)
summary = {"wave": params, "probe": probe_json}
with open("/workspace/analysis.json", "w", encoding="utf-8") as f:
    json.dump(summary, f)
print(json.dumps(summary))
"#,
        )
        .await
        .expect("exec_python inspect stem.wav + subprocess audio-probe");
    assert_eq!(
        py_out.status.code(),
        0,
        "python inspection failed: stderr={}",
        String::from_utf8_lossy(&py_out.stderr)
    );
    let py_stdout = String::from_utf8_lossy(&py_out.stdout);
    let parsed_summary: serde_json::Value =
        serde_json::from_str(py_stdout.trim()).expect("python printed valid JSON");
    assert_eq!(parsed_summary["wave"]["framerate"], 48000);
    assert!(
        parsed_summary["wave"]["frames"].as_u64().unwrap_or(0) > 0,
        "rendered wav should contain audio frames"
    );

    // 3. ReadWrite host persistence & ReadOnly mount enforcement.
    assert!(
        workspace.path().join("stem.wav").is_file(),
        "stem.wav must exist on host workspace after mount_rw render"
    );
    assert!(
        workspace.path().join("analysis.json").is_file(),
        "analysis.json must exist on host workspace after mount_rw python write"
    );

    let ro_read = session
        .call_tool("read_file", serde_json::json!({ "path": "/ro/preset.txt" }))
        .await
        .expect("read_file /ro/preset.txt");
    assert_eq!(ro_read["content"], "master-preset=warm\n");

    let ro_write = session
        .call_tool(
            "write_file",
            serde_json::json!({
                "path": "/ro/blocked.txt",
                "content": "must-fail\n"
            }),
        )
        .await;
    assert!(
        ro_write.is_err(),
        "write_file on ReadOnly mount /ro must be rejected"
    );
    assert!(
        !ro_dir.path().join("blocked.txt").exists(),
        "host ReadOnly dir must remain untouched"
    );

    // 4. ProtectedSecret redaction across exec_bash, call_tool, and ExecEvents.
    let meta = session.secret_metadata().expect("secret_metadata");
    assert_eq!(meta.len(), 1);
    assert_eq!(meta[0].name, "FABER_KEY");
    let meta_json = serde_json::to_string(&meta).expect("serialize metadata");
    assert!(!meta_json.contains(secret_value));

    let bash_leak = session
        .exec_bash("echo bash_secret=sk-faber-987654")
        .await
        .expect("exec_bash secret redaction check");
    let bash_leak_stdout = String::from_utf8_lossy(&bash_leak.stdout);
    assert!(!bash_leak_stdout.contains(secret_value));
    assert!(bash_leak_stdout.contains("[REDACTED:FABER_KEY]"));

    let tool_bash_res = session
        .call_tool(
            "bash",
            serde_json::json!({ "script": "echo tool_secret=sk-faber-987654" }),
        )
        .await
        .expect("call_tool bash");
    let tool_bash_str = tool_bash_res.to_string();
    assert!(!tool_bash_str.contains(secret_value));
    assert!(tool_bash_str.contains("[REDACTED:FABER_KEY]"));

    let write_res = session
        .call_tool(
            "write_file",
            serde_json::json!({
                "path": "/workspace/leak_check.txt",
                "content": "file_secret=sk-faber-987654\n"
            }),
        )
        .await
        .expect("call_tool write_file");
    assert!(!write_res.to_string().contains(secret_value));

    let read_res = session
        .call_tool(
            "read_file",
            serde_json::json!({ "path": "/workspace/leak_check.txt" }),
        )
        .await
        .expect("call_tool read_file");
    let read_str = read_res.to_string();
    assert!(!read_str.contains(secret_value));
    assert!(read_str.contains("[REDACTED:FABER_KEY]"));

    let events = drain_events(&mut events_rx);
    assert!(!events.is_empty(), "expected ExecEvents to be broadcast");
    let mut saw_redacted_delta = false;
    for ev in &events {
        let serialized = serde_json::to_string(ev).expect("serialize ExecEvent");
        assert!(
            !serialized.contains(secret_value),
            "raw secret leaked in ExecEvent: {serialized}"
        );
        if serialized.contains("[REDACTED:FABER_KEY]") {
            saw_redacted_delta = true;
        }
    }
    assert!(
        saw_redacted_delta,
        "expected at least one ExecEvent containing [REDACTED:FABER_KEY]"
    );

    // 5. snapshot() -> mutate -> restore() roundtrip on in-memory /home/faber mount.
    session
        .call_tool(
            "write_file",
            serde_json::json!({
                "path": "/home/faber/snap_state.txt",
                "content": "v1\n"
            }),
        )
        .await
        .expect("write snap_state v1");

    let snap = session.snapshot().expect("snapshot");
    assert!(!snap.is_empty());

    session
        .call_tool(
            "write_file",
            serde_json::json!({
                "path": "/home/faber/snap_state.txt",
                "content": "v2-mutated\n"
            }),
        )
        .await
        .expect("overwrite snap_state v2");
    session
        .call_tool(
            "write_file",
            serde_json::json!({
                "path": "/home/faber/ephemeral.txt",
                "content": "should-disappear\n"
            }),
        )
        .await
        .expect("write ephemeral.txt");

    session.restore(&snap).expect("restore snapshot");

    let restored_read = session
        .call_tool(
            "read_file",
            serde_json::json!({ "path": "/home/faber/snap_state.txt" }),
        )
        .await
        .expect("read restored snap_state.txt");
    assert_eq!(restored_read["content"], "v1\n");

    let ephemeral_read = session
        .call_tool(
            "read_file",
            serde_json::json!({ "path": "/home/faber/ephemeral.txt" }),
        )
        .await;
    assert!(
        ephemeral_read.is_err(),
        "ephemeral.txt created after snapshot should vanish on restore, got: {ephemeral_read:?}"
    );

    session.shutdown().await.expect("shutdown session");
}
