#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(dead_code)]

#[path = "../src/app.rs"]
mod app;
#[path = "../src/cli.rs"]
mod cli;
#[path = "../src/llm/mod.rs"]
mod llm;
#[path = "../src/ui/mod.rs"]
mod ui;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};
use potemkin::{
    ExecLimits, ExecOutput, ExitStatus, HostBridgePolicy, HostCommandBridge, NetworkPresets, Pack,
    Potemkin, PotemkinSession, RuntimeError, SandboxVault, SecretVisibility, VaultLockMode,
    VfsPath,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use tempfile::TempDir;

use crate::app::{
    App, AppLaunchConfig, AppMode, AuditEntry, AuditOutcomeTag, FocusedPane, ShellLineKind,
};
use crate::cli::{Cli, VaultOpenStatus, inspect_vault};
use crate::llm::{LlmClient, LlmStreamChunk, MockLlmClient, ToolCallRequest};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn type_str(app: &mut App, text: &str) {
    for ch in text.chars() {
        app.handle_key_event(key(KeyCode::Char(ch)));
    }
}

fn render_app_to_buffer(app: &App, width: u16, height: u16) -> Buffer {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|frame| ui::render(frame, app)).unwrap();
    terminal.backend().buffer().clone()
}

fn buffer_to_string(buf: &Buffer) -> String {
    let area = buf.area;
    let mut out = String::new();
    for y in 0..area.height {
        let mut row = String::new();
        for x in 0..area.width {
            row.push_str(buf[(x, y)].symbol());
        }
        out.push_str(row.trim_end());
        out.push('\n');
    }
    out
}

fn quadrant_has_non_border_text(
    buf: &Buffer,
    x_start: u16,
    x_end: u16,
    y_start: u16,
    y_end: u16,
) -> bool {
    for y in y_start..y_end {
        for x in x_start..x_end {
            let sym = buf[(x, y)].symbol();
            if !sym.trim().is_empty()
                && !matches!(
                    sym,
                    "─" | "│"
                        | "┌"
                        | "┐"
                        | "└"
                        | "┘"
                        | "═"
                        | "║"
                        | "╔"
                        | "╗"
                        | "╚"
                        | "╝"
                )
            {
                return true;
            }
        }
    }
    false
}

async fn pump_until<F>(app: &mut App, timeout: Duration, mut pred: F)
where
    F: FnMut(&App) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        app.tick().await;
        if pred(app) {
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "timed out waiting for app condition; status={}",
                app.status_message
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn shared_cwasm_cache() -> &'static Path {
    static CACHE: OnceLock<PathBuf> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let dir = option_env!("CARGO_TARGET_TMPDIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join("potemkin_tui_visual_cwasm_cache");
            let _ = std::fs::create_dir_all(&dir);

            let warm_dir = dir.clone();
            let _ = std::thread::spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    rt.block_on(async move {
                        let mut b = Potemkin::builder().with_cache_dir(&warm_dir);
                        if Path::new(env!("CARGO_MANIFEST_DIR"))
                            .join("../../packs/cache/dist/coreutils/manifest.json")
                            .is_file()
                        {
                            b = b.with_pack_preset(Pack::coreutils());
                        }
                        if Path::new(env!("CARGO_MANIFEST_DIR"))
                            .join("../../packs/cache/dist/python/manifest.json")
                            .is_file()
                        {
                            b = b.with_pack_preset(Pack::python3());
                        }
                        if let Ok(s) = b.build().await {
                            let _ = s.shutdown().await;
                        }
                    });
                }
            })
            .join();

            dir
        })
        .as_path()
}

async fn build_ws_session(ws: &Path, ro_mount: bool, with_python: bool) -> Arc<PotemkinSession> {
    let limits = ExecLimits {
        wall_timeout: Some(Duration::from_secs(60)),
        ..ExecLimits::audio_safe()
    };
    let mut builder = Potemkin::builder()
        .user("tester")
        .limits(limits)
        .network(NetworkPresets::offline())
        .with_cache_dir(shared_cwasm_cache());
    builder = if ro_mount {
        builder.mount_ro("/workspace", ws)
    } else {
        builder.mount_rw("/workspace", ws)
    };
    if Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packs/cache/dist/coreutils/manifest.json")
        .is_file()
    {
        builder = builder.with_pack_preset(Pack::coreutils());
    }
    if with_python
        && Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packs/cache/dist/python/manifest.json")
            .is_file()
    {
        builder = builder.with_pack_preset(Pack::python3());
    }
    Arc::new(builder.build().await.unwrap())
}

fn default_launch(ro_mount: bool, bridges: Vec<String>) -> AppLaunchConfig {
    AppLaunchConfig {
        user_label: String::from("tester"),
        workspace_label: String::from("proj"),
        vault_label: String::from("vault:mem"),
        llm_model_label: String::from("mock-model"),
        ro_mount,
        registered_bridges: bridges,
    }
}

struct TestBridge {
    policy: HostBridgePolicy,
}

impl TestBridge {
    fn new() -> Self {
        Self {
            policy: HostBridgePolicy {
                allowed_subcommands: vec![String::from("render-meta")],
                allowed_flags: vec![String::from("--out")],
                denied_flags: Vec::new(),
                allowed_vfs_mounts: vec![VfsPath::new("/workspace").unwrap()],
                stage_temp_dir: true,
                scrubbed_env_allowlist: Vec::new(),
                timeout: Duration::from_secs(5),
                max_output_bytes: 16 * 1024,
            },
        }
    }
}

impl HostCommandBridge for TestBridge {
    fn name(&self) -> &str {
        "faber"
    }

    fn policy(&self) -> &HostBridgePolicy {
        &self.policy
    }

    fn invoke<'life0, 'life1, 'life2, 'life3, 'life4, 'async_trait>(
        &'life0 self,
        args: &'life1 [String],
        _staged_cwd: &'life2 Path,
        _env: &'life3 BTreeMap<String, String>,
        _stdin: &'life4 [u8],
    ) -> Pin<Box<dyn Future<Output = Result<ExecOutput, RuntimeError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        'life4: 'async_trait,
        Self: 'async_trait,
    {
        let args = args.to_vec();
        Box::pin(async move {
            if let Some(out_path) = args
                .iter()
                .position(|a| a == "--out")
                .and_then(|i| args.get(i + 1))
            {
                std::fs::write(out_path, "bridge=ok\n")?;
            }
            Ok(ExecOutput {
                status: ExitStatus::success(),
                stdout: b"bridge invoked ok\n".to_vec(),
                stderr: Vec::new(),
                truncated: false,
                duration: Duration::from_millis(1),
            })
        })
    }
}

#[tokio::test]
async fn visual_renders_all_sizes_without_clipping_or_empty_panes() {
    let ws = TempDir::new().unwrap();
    std::fs::write(ws.path().join("track.txt"), "bpm=120\n").unwrap();
    std::fs::create_dir_all(ws.path().join("src")).unwrap();
    std::fs::write(ws.path().join("src/main.rs"), "fn main() {}\n").unwrap();

    let session = build_ws_session(ws.path(), false, false).await;
    let llm: Arc<dyn LlmClient> = Arc::new(MockLlmClient::default_demo());
    let mut app = App::new_workspace(Arc::clone(&session), llm, default_launch(false, Vec::new()));
    app.refresh_vfs_now().await;

    for (w, h) in [(80, 24), (160, 48), (60, 20), (40, 12)] {
        let buf = render_app_to_buffer(&app, w, h);
        let text = buffer_to_string(&buf);
        println!("=== FRAME {w}x{h} ===\n{text}");

        assert!(text.contains("POTEMKIN"), "missing header at {w}x{h}");
        assert!(
            text.contains("[1]")
                && text.contains("[2]")
                && text.contains("[3]")
                && text.contains("[4]"),
            "missing pane labels at {w}x{h}:\n{text}"
        );

        let mid_x = w / 2;
        let mid_y = 1 + (h - 2) / 2;
        assert!(
            quadrant_has_non_border_text(&buf, 1, mid_x - 1, 2, mid_y - 1),
            "Chat pane empty at {w}x{h}"
        );
        assert!(
            quadrant_has_non_border_text(&buf, mid_x + 1, w - 1, 2, mid_y - 1),
            "Shell pane empty at {w}x{h}"
        );
        assert!(
            quadrant_has_non_border_text(&buf, 1, mid_x - 1, mid_y + 1, h - 2),
            "VFS pane empty at {w}x{h}"
        );
        assert!(
            quadrant_has_non_border_text(&buf, mid_x + 1, w - 1, mid_y + 1, h - 2),
            "Audit pane empty at {w}x{h}"
        );
    }

    let tiny = render_app_to_buffer(&app, 12, 8);
    assert_eq!(tiny.area.width, 12);
    let micro = render_app_to_buffer(&app, 4, 3);
    assert_eq!(micro.area.width, 4);

    app.shutdown().await;
}

#[tokio::test]
async fn interactive_tab_focus_switching_and_scrollback() {
    let ws = TempDir::new().unwrap();
    let session = build_ws_session(ws.path(), false, false).await;
    let llm: Arc<dyn LlmClient> = Arc::new(MockLlmClient::default_demo());
    let mut app = App::new_workspace(session, llm, default_launch(false, Vec::new()));
    app.refresh_vfs_now().await;

    assert_eq!(app.focus, FocusedPane::Chat);
    app.handle_key_event(key(KeyCode::Tab));
    assert_eq!(app.focus, FocusedPane::Shell);
    let buf = render_app_to_buffer(&app, 80, 24);
    assert!(buffer_to_string(&buf).contains("*[2] Sandbox Shell"));

    app.handle_key_event(key(KeyCode::Tab));
    assert_eq!(app.focus, FocusedPane::Vfs);
    app.handle_key_event(key(KeyCode::Tab));
    assert_eq!(app.focus, FocusedPane::Audit);
    app.handle_key_event(key(KeyCode::BackTab));
    assert_eq!(app.focus, FocusedPane::Vfs);
    app.handle_key_event(key(KeyCode::Char('2')));
    assert_eq!(app.focus, FocusedPane::Shell);

    for i in 1..=30 {
        app.shell.lines.push(crate::app::ShellLine {
            kind: ShellLineKind::Stdout,
            text: format!("line_{i:02}"),
        });
    }
    let at_bottom = buffer_to_string(&render_app_to_buffer(&app, 80, 24));
    assert!(at_bottom.contains("line_30"));
    assert!(!at_bottom.contains("line_01"));

    // Press PageUp more times than max_scroll to verify scroll_from_bottom clamps cleanly.
    for _ in 0..20 {
        app.handle_key_event(key(KeyCode::PageUp));
    }
    let scrolled_up = buffer_to_string(&render_app_to_buffer(&app, 80, 24));
    assert!(scrolled_up.contains("line_01"));
    assert!(!scrolled_up.contains("line_30"));

    // A single PageDown from the clamped top must immediately move off line_01.
    app.handle_key_event(key(KeyCode::PageDown));
    let moved_down = buffer_to_string(&render_app_to_buffer(&app, 80, 24));
    assert!(
        !moved_down.contains("line_01"),
        "clamped scroll should move down immediately:\n{moved_down}"
    );

    app.handle_mouse_event(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: 50,
        row: 5,
        modifiers: KeyModifiers::NONE,
    });
    for _ in 0..6 {
        app.handle_key_event(key(KeyCode::PageDown));
    }
    let back_bottom = buffer_to_string(&render_app_to_buffer(&app, 80, 24));
    assert!(back_bottom.contains("line_30"));

    app.shutdown().await;
}

#[tokio::test]
async fn interactive_shell_command_and_ctrl_c_cancel() {
    let ws = TempDir::new().unwrap();
    let session = build_ws_session(ws.path(), false, false).await;
    let llm: Arc<dyn LlmClient> = Arc::new(MockLlmClient::default_demo());
    let mut app = App::new_workspace(session, llm, default_launch(false, Vec::new()));
    app.refresh_vfs_now().await;

    app.handle_key_event(key(KeyCode::Tab));
    assert_eq!(app.focus, FocusedPane::Shell);

    type_str(&mut app, "echo hello_potemkin_shell");
    app.handle_key_event(key(KeyCode::Enter));
    pump_until(&mut app, Duration::from_secs(5), |a| !a.shell.is_running).await;

    let frame = buffer_to_string(&render_app_to_buffer(&app, 100, 28));
    assert!(
        frame.contains("hello_potemkin_shell"),
        "missing shell output:\n{frame}"
    );
    assert!(frame.contains("[exit 0]"), "missing exit status:\n{frame}");

    // Launch a long-running loop and cancel with Ctrl-C, then immediately run a new command
    // to confirm stale run_id completions do not corrupt the new command.
    type_str(&mut app, "while true; do :; done");
    app.handle_key_event(key(KeyCode::Enter));
    tokio::time::sleep(Duration::from_millis(30)).await;
    app.tick().await;
    assert!(app.shell.is_running);

    app.handle_key_event(ctrl('c'));
    assert!(!app.shell.is_running);
    let cancelled_frame = buffer_to_string(&render_app_to_buffer(&app, 100, 28));
    assert!(
        cancelled_frame.contains("[cancelled ^C]"),
        "missing cancel marker:\n{cancelled_frame}"
    );

    type_str(&mut app, "echo after_cancel_ok");
    app.handle_key_event(key(KeyCode::Enter));
    pump_until(&mut app, Duration::from_secs(5), |a| !a.shell.is_running).await;
    let after_frame = buffer_to_string(&render_app_to_buffer(&app, 100, 28));
    assert!(
        after_frame.contains("after_cancel_ok") && after_frame.contains("[exit 0]"),
        "new command after Ctrl-C failed:\n{after_frame}"
    );

    app.shutdown().await;
}

#[tokio::test]
async fn interactive_agent_multi_turn_mock_llm_bash_python_read_file() {
    let ws = TempDir::new().unwrap();
    std::fs::write(ws.path().join("seed.txt"), "seed\n").unwrap();
    let has_python = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packs/cache/dist/python/manifest.json")
        .is_file();
    let session = build_ws_session(ws.path(), false, true).await;

    let mock = Arc::new(MockLlmClient::new(vec![
        vec![
            LlmStreamChunk::TextDelta(String::from("Step 1: running bash & python... ")),
            LlmStreamChunk::ToolCall(ToolCallRequest {
                id: String::from("call_1"),
                name: String::from("bash"),
                arguments: serde_json::json!({
                    "script": "echo created_by_agent > /workspace/agent_out.txt"
                }),
            }),
            LlmStreamChunk::ToolCall(ToolCallRequest {
                id: String::from("call_2"),
                name: String::from("python"),
                arguments: serde_json::json!({
                    "code": "print(6 * 7)"
                }),
            }),
            LlmStreamChunk::Done,
        ],
        vec![
            LlmStreamChunk::ToolCall(ToolCallRequest {
                id: String::from("call_3"),
                name: String::from("read_file"),
                arguments: serde_json::json!({ "path": "/workspace/agent_out.txt" }),
            }),
            LlmStreamChunk::Done,
        ],
        vec![
            LlmStreamChunk::TextDelta(String::from("All tools completed cleanly!")),
            LlmStreamChunk::Done,
        ],
    ]));

    let llm: Arc<dyn LlmClient> = mock.clone();
    let mut app = App::new_workspace(session, llm, default_launch(false, Vec::new()));
    app.refresh_vfs_now().await;

    type_str(&mut app, "Create agent_out.txt and inspect it");
    app.handle_key_event(key(KeyCode::Enter));

    pump_until(&mut app, Duration::from_secs(45), |a| !a.chat.is_busy).await;
    app.refresh_vfs_now().await;

    let requests = mock.recorded_requests();
    assert_eq!(
        requests.len(),
        3,
        "expected 3 LLM turns, got {}",
        requests.len()
    );

    let frame = buffer_to_string(&render_app_to_buffer(&app, 140, 40));
    println!("=== MULTI-TURN AGENT FRAME 140x40 ===\n{frame}");
    assert!(
        frame.contains("tool:bash [OK]"),
        "missing bash card:\n{frame}"
    );
    if has_python {
        assert!(
            frame.contains("tool:python [OK]"),
            "missing python OK card:\n{frame}"
        );
    } else {
        assert!(
            frame.contains("tool:python"),
            "missing python card:\n{frame}"
        );
    }
    assert!(
        frame.contains("tool:read_file [OK]"),
        "missing read_file card:\n{frame}"
    );
    assert!(
        frame.contains("All tools completed cleanly!"),
        "missing final answer:\n{frame}"
    );
    assert!(
        frame.contains("agent_out.txt"),
        "missing agent_out.txt in VFS Explorer:\n{frame}"
    );

    app.shutdown().await;
}

#[tokio::test]
async fn interactive_inline_bridge_approval_accept_reject_and_ctrl_c() {
    let ws = TempDir::new().unwrap();
    let session = Arc::new(
        Potemkin::builder()
            .user("tester")
            .limits(ExecLimits::audio_safe())
            .network(NetworkPresets::offline())
            .mount_rw("/workspace", ws.path())
            .with_host_bridge("faber", TestBridge::new())
            .build()
            .await
            .unwrap(),
    );

    // 1. Test quoted/path-prefixed bridge invocation + 'y' approval followed by queued bash tool.
    let mock_accept = Arc::new(MockLlmClient::new(vec![
        vec![
            LlmStreamChunk::ToolCall(ToolCallRequest {
                id: String::from("b_1"),
                name: String::from("bash"),
                arguments: serde_json::json!({
                    "script": "\"faber\" render-meta --out /workspace/bridge.meta"
                }),
            }),
            LlmStreamChunk::ToolCall(ToolCallRequest {
                id: String::from("b_1_next"),
                name: String::from("bash"),
                arguments: serde_json::json!({
                    "script": "echo queued_after_approve"
                }),
            }),
            LlmStreamChunk::Done,
        ],
        vec![
            LlmStreamChunk::TextDelta(String::from("Bridge approved and queued tool ran.")),
            LlmStreamChunk::Done,
        ],
    ]));

    let mut app = App::new_workspace(
        Arc::clone(&session),
        mock_accept.clone(),
        default_launch(false, vec![String::from("faber")]),
    );
    app.refresh_vfs_now().await;

    type_str(&mut app, "Run faber bridge");
    app.handle_key_event(key(KeyCode::Enter));

    pump_until(&mut app, Duration::from_secs(5), |a| {
        a.pending_approval().is_some()
    })
    .await;
    let pending_frame = buffer_to_string(&render_app_to_buffer(&app, 120, 32));
    assert!(
        pending_frame.contains("[APPROVE?]"),
        "missing approval banner:\n{pending_frame}"
    );
    assert!(
        pending_frame.contains("[PENDING]"),
        "missing pending card:\n{pending_frame}"
    );

    app.handle_key_event(key(KeyCode::Char('y')));
    pump_until(&mut app, Duration::from_secs(5), |a| !a.chat.is_busy).await;

    let approved_frame = buffer_to_string(&render_app_to_buffer(&app, 120, 32));
    assert!(
        approved_frame.contains("tool:bash [OK]"),
        "bridge should succeed:\n{approved_frame}"
    );
    assert!(
        approved_frame.contains("queued_after_approve"),
        "queued tool after approval did not run:\n{approved_frame}"
    );
    assert!(
        approved_frame.contains("[BRIDGE] bridge 'faber' exited with 0"),
        "missing bridge audit record:\n{approved_frame}"
    );

    // 2. Test rejection with 'n'.
    let mock_reject = Arc::new(MockLlmClient::new(vec![
        vec![
            LlmStreamChunk::ToolCall(ToolCallRequest {
                id: String::from("b_2"),
                name: String::from("bash"),
                arguments: serde_json::json!({
                    "script": "faber render-meta --out /workspace/never.meta"
                }),
            }),
            LlmStreamChunk::Done,
        ],
        vec![
            LlmStreamChunk::TextDelta(String::from("Understood, skipped bridge.")),
            LlmStreamChunk::Done,
        ],
    ]));

    let mut app2 = App::new_workspace(
        Arc::clone(&session),
        mock_reject.clone(),
        default_launch(false, vec![String::from("faber")]),
    );
    type_str(&mut app2, "Try bridge again");
    app2.handle_key_event(key(KeyCode::Enter));
    pump_until(&mut app2, Duration::from_secs(5), |a| {
        a.pending_approval().is_some()
    })
    .await;

    app2.handle_key_event(key(KeyCode::Char('n')));
    pump_until(&mut app2, Duration::from_secs(5), |a| !a.chat.is_busy).await;

    let rejected_frame = buffer_to_string(&render_app_to_buffer(&app2, 120, 32));
    assert!(
        rejected_frame.contains("[REJECTED]"),
        "expected REJECTED card:\n{rejected_frame}"
    );
    assert!(
        rejected_frame.contains("Understood, skipped bridge."),
        "expected follow-up assistant turn:\n{rejected_frame}"
    );
    app2.shutdown().await;

    // 3. Test Ctrl-C while approval is pending clears pending_approvals cleanly.
    let mock_cancel = Arc::new(MockLlmClient::new(vec![vec![
        LlmStreamChunk::ToolCall(ToolCallRequest {
            id: String::from("b_3"),
            name: String::from("bash"),
            arguments: serde_json::json!({
                "script": "faber render-meta --out /workspace/cancel.meta"
            }),
        }),
        LlmStreamChunk::Done,
    ]]));
    let mut app3 = App::new_workspace(
        session,
        mock_cancel,
        default_launch(false, vec![String::from("faber")]),
    );
    type_str(&mut app3, "Cancel pending approval");
    app3.handle_key_event(key(KeyCode::Enter));
    pump_until(&mut app3, Duration::from_secs(5), |a| {
        a.pending_approval().is_some()
    })
    .await;

    app3.handle_key_event(ctrl('c'));
    assert!(
        app3.pending_approval().is_none(),
        "pending approval must clear on Ctrl-C"
    );
    assert!(!app3.chat.is_busy);
    let cancelled_frame = buffer_to_string(&render_app_to_buffer(&app3, 120, 32));
    assert!(cancelled_frame.contains("Cancelled (^C)"));

    app3.shutdown().await;
}

#[tokio::test]
async fn interactive_vfs_explorer_mounts_tree_and_preview() {
    let ws = TempDir::new().unwrap();
    std::fs::write(ws.path().join("track.txt"), "bpm=128\nkey=Am\n").unwrap();
    std::fs::create_dir_all(ws.path().join("src")).unwrap();
    std::fs::write(ws.path().join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    let session = build_ws_session(ws.path(), true, false).await;
    let llm: Arc<dyn LlmClient> = Arc::new(MockLlmClient::default_demo());
    let mut app = App::new_workspace(Arc::clone(&session), llm, default_launch(true, Vec::new()));
    app.refresh_vfs_now().await;

    // Switch to VFS Explorer pane.
    app.handle_key_event(key(KeyCode::Tab));
    app.handle_key_event(key(KeyCode::Tab));
    assert_eq!(app.focus, FocusedPane::Vfs);

    // Move selection onto track.txt and wait for preview lines to load.
    let track_idx = app
        .vfs
        .tree
        .iter()
        .position(|i| i.path == "/workspace/track.txt")
        .expect("track.txt missing from VFS tree");
    for _ in 0..track_idx {
        app.handle_key_event(key(KeyCode::Down));
    }
    pump_until(&mut app, Duration::from_secs(5), |a| {
        a.vfs
            .selected_preview_lines
            .iter()
            .any(|l| l.contains("bpm=128"))
    })
    .await;

    let frame = buffer_to_string(&render_app_to_buffer(&app, 120, 32));
    println!("=== VFS EXPLORER FRAME 120x32 ===\n{frame}");
    assert!(
        frame.contains("[3] VFS Explorer"),
        "missing VFS Explorer title:\n{frame}"
    );
    assert!(
        frame.contains("/workspace (RO)") || frame.contains("[ro]"),
        "missing RO mount indicator:\n{frame}"
    );
    assert!(
        frame.contains("bpm=128"),
        "missing selected file preview:\n{frame}"
    );

    // Select /proc/mounts and verify /proc/mounts entry and mount table preview render.
    let mounts_idx = app
        .vfs
        .tree
        .iter()
        .position(|i| i.path == "/proc/mounts")
        .expect("/proc/mounts missing from VFS tree");
    while app.vfs.selected_index < mounts_idx {
        app.handle_key_event(key(KeyCode::Down));
    }
    pump_until(&mut app, Duration::from_secs(5), |a| {
        a.vfs
            .selected_preview_lines
            .iter()
            .any(|l| l.contains("/workspace"))
    })
    .await;
    let mounts_frame = buffer_to_string(&render_app_to_buffer(&app, 120, 32));
    assert!(
        mounts_frame.contains("/proc/mounts"),
        "missing /proc/mounts entry:\n{mounts_frame}"
    );
    assert!(
        mounts_frame.contains("proc /proc proc ro"),
        "missing /proc/mounts preview:\n{mounts_frame}"
    );
    let wide_mounts_frame = buffer_to_string(&render_app_to_buffer(&app, 160, 48));
    assert!(
        wide_mounts_frame.contains("hostfs /workspace"),
        "missing /workspace mount in /proc/mounts preview:\n{wide_mounts_frame}"
    );

    app.shutdown().await;
}

#[tokio::test]
async fn interactive_audit_pane_blocked_network_and_wrapped_scroll() {
    let ws = TempDir::new().unwrap();
    let has_python = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packs/cache/dist/python/manifest.json")
        .is_file();

    let session = build_ws_session(ws.path(), false, has_python).await;
    let llm: Arc<dyn LlmClient> = Arc::new(MockLlmClient::default_demo());
    let mut app = App::new_workspace(Arc::clone(&session), llm, default_launch(false, Vec::new()));

    if has_python {
        let _ = session
            .exec_python(
                "import urllib.request\ntry:\n  urllib.request.urlopen('https://blocked.example.com/test')\nexcept Exception as e:\n  print(e)\n",
            )
            .await;
    }

    app.tick().await;
    app.refresh_vfs_now().await;

    let frame = buffer_to_string(&render_app_to_buffer(&app, 120, 32));
    println!("=== AUDIT PANE FRAME 120x32 ===\n{frame}");
    assert!(frame.contains("Mem "), "expected memory gauge:\n{frame}");
    assert!(frame.contains("Procs "), "expected process gauge:\n{frame}");
    if has_python {
        assert!(
            frame.contains("[DENY]"),
            "expected blocked net audit event:\n{frame}"
        );
        assert!(
            frame.contains("blocked.example.com"),
            "expected target host in audit:\n{frame}"
        );
    }

    // Add 15 long wrapped audit entries and verify wrapped scroll calculation + clamping.
    for i in 1..=15 {
        app.audit.entries.push(AuditEntry {
            outcome: AuditOutcomeTag::Denied,
            summary: format!(
                "audit_{i:02} https://very-long-hostname-to-wrap-across-multiple-lines-{i}.example.com/api/v1/resource"
            ),
        });
    }
    app.focus = FocusedPane::Audit;
    let bottom_frame = buffer_to_string(&render_app_to_buffer(&app, 100, 28));
    assert!(
        bottom_frame.contains("audit_15"),
        "wrapped audit feed should keep newest entry visible at bottom:\n{bottom_frame}"
    );

    for _ in 0..30 {
        app.handle_key_event(key(KeyCode::PageUp));
    }
    let top_frame = buffer_to_string(&render_app_to_buffer(&app, 100, 28));
    assert!(
        top_frame.contains("audit_01"),
        "PageUp should scroll wrapped audit feed to top:\n{top_frame}"
    );
    app.handle_key_event(key(KeyCode::PageDown));
    let after_down = buffer_to_string(&render_app_to_buffer(&app, 100, 28));
    assert!(
        !after_down.contains("audit_01"),
        "clamped PageDown should immediately move off audit_01:\n{after_down}"
    );

    app.shutdown().await;
}

#[tokio::test]
async fn interactive_vault_passphrase_modal_masking_error_and_unlock() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("sandbox.vault");
    let vault = SandboxVault::new();
    vault
        .set(
            "DEMO_SECRET",
            "super-secret-value-1234",
            SecretVisibility::GuestVisible,
        )
        .unwrap();
    vault
        .save_encrypted(
            &vault_path,
            VaultLockMode::EncryptedPassphrase,
            b"correct-pass-42",
        )
        .unwrap();

    assert!(matches!(
        inspect_vault(&vault_path).unwrap(),
        VaultOpenStatus::NeedsPassphrase(_)
    ));

    let cli = Cli {
        workspace: None,
        ro_mount: false,
        allow_hosts: Vec::new(),
        packs: Vec::new(),
        bridges: Vec::new(),
        vault: Some(vault_path.clone()),
        user: String::from("tester"),
        provider: Some(String::from("mock")),
        model: None,
        base_url: None,
        api_key_env: None,
        audio_safe: true,
        system_audio: false,
        sandbox_dir: None,
        max_memory_mb: None,
        timeout_secs: None,
        max_output_mb: None,
        max_processes: None,
        max_subshell_depth: None,
        worker_threads: None,
        command: None,
    };

    let llm: Arc<dyn LlmClient> = Arc::new(MockLlmClient::default_demo());
    let mut app = App::new_locked(
        vault_path,
        cli,
        llm,
        AppLaunchConfig {
            user_label: String::from("tester"),
            workspace_label: String::from("none"),
            vault_label: String::from("vault:sandbox.vault"),
            llm_model_label: String::from("mock"),
            ro_mount: false,
            registered_bridges: Vec::new(),
        },
    );

    type_str(&mut app, "wrongpass");
    let masked_frame = buffer_to_string(&render_app_to_buffer(&app, 80, 24));
    println!("=== VAULT MODAL MASKED 80x24 ===\n{masked_frame}");
    assert!(masked_frame.contains("Vault Unlock Required"));
    assert!(masked_frame.contains("*********_"));
    assert!(!masked_frame.contains("wrongpass"));

    app.handle_key_event(key(KeyCode::Enter));
    pump_until(
        &mut app,
        Duration::from_secs(5),
        |a| matches!(&a.mode, AppMode::VaultUnlock(m) if !m.unlocking && m.error.is_some()),
    )
    .await;

    let err_frame = buffer_to_string(&render_app_to_buffer(&app, 80, 24));
    assert!(
        err_frame.contains("invalid")
            || err_frame.contains("corrupt")
            || err_frame.contains("failed"),
        "expected wrong passphrase error:\n{err_frame}"
    );

    type_str(&mut app, "correct-pass-42");
    let masked_valid = buffer_to_string(&render_app_to_buffer(&app, 80, 24));
    assert!(masked_valid.contains("***************_"));
    assert!(!masked_valid.contains("correct-pass-42"));

    app.handle_key_event(key(KeyCode::Enter));
    pump_until(&mut app, Duration::from_secs(5), |a| {
        matches!(a.mode, AppMode::Workspace)
    })
    .await;

    app.refresh_vfs_now().await;
    let unlocked_frame = buffer_to_string(&render_app_to_buffer(&app, 80, 24));
    assert!(!unlocked_frame.contains("Vault Unlock Required"));
    assert!(unlocked_frame.contains("[1] Agent & Chat"));

    app.shutdown().await;
}

#[test]
fn real_binary_headless_exec_and_locked_vault_env() {
    let ws = TempDir::new().unwrap();
    std::fs::write(ws.path().join("hello.txt"), "hi\n").unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_potemkin-tui"));
    cmd.arg("--workspace").arg(ws.path());
    let has_coreutils = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packs/cache/dist/coreutils/manifest.json")
        .is_file();
    if has_coreutils {
        cmd.arg("--pack").arg("coreutils");
    }
    cmd.arg("exec")
        .arg("uname -s && ls /workspace && echo direct_rw > /workspace/rw_out.txt && echo exec_ok");

    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "headless exec failed ({}): stdout={stdout} stderr={stderr}",
        out.status
    );
    assert!(
        stdout.contains("Linux"),
        "unexpected uname output: {stdout}"
    );
    assert!(
        stdout.contains("hello.txt"),
        "missing workspace listing: {stdout}"
    );
    assert!(stdout.contains("exec_ok"), "missing echo output: {stdout}");
    assert_eq!(
        std::fs::read_to_string(ws.path().join("rw_out.txt")).unwrap(),
        "direct_rw\n"
    );

    // Verify --ro-mount blocks writes to /workspace.
    let ro_out = Command::new(env!("CARGO_BIN_EXE_potemkin-tui"))
        .arg("--workspace")
        .arg(ws.path())
        .arg("--ro-mount")
        .arg("exec")
        .arg("echo fail > /workspace/ro_fail.txt")
        .output()
        .unwrap();
    assert!(!ro_out.status.success());
    assert!(!ws.path().join("ro_fail.txt").exists());

    // Also test headless exec with an encrypted vault unlocked via POTEMKIN_VAULT_PASSPHRASE.
    let vault_dir = TempDir::new().unwrap();
    let vault_path = vault_dir.path().join("exec.vault");
    let vault = SandboxVault::new();
    vault
        .set(
            "EXEC_VAR",
            "from_locked_vault",
            SecretVisibility::GuestVisible,
        )
        .unwrap();
    vault
        .save_encrypted(
            &vault_path,
            VaultLockMode::EncryptedPassphrase,
            b"env-pass-99",
        )
        .unwrap();

    let out2 = Command::new(env!("CARGO_BIN_EXE_potemkin-tui"))
        .arg("--vault")
        .arg(&vault_path)
        .env("POTEMKIN_VAULT_PASSPHRASE", "env-pass-99")
        .arg("exec")
        .arg("echo $EXEC_VAR")
        .output()
        .unwrap();
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        out2.status.success(),
        "vault exec failed ({}): stdout={stdout2} stderr={stderr2}",
        out2.status
    );
    assert_eq!(stdout2.trim(), "from_locked_vault");
}
