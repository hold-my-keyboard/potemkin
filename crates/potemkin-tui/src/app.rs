use std::cell::Cell;
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind};
use potemkin::{ExecEvent, PotemkinSession, VfsPath};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use zeroize::{Zeroize, Zeroizing};

use crate::cli::{Cli, build_session_from_cli, unlock_vault_with_passphrase};
use crate::llm::{ChatMessage, LlmClient, LlmStreamChunk, ToolCallRequest};
use crate::ui::truncate_chars;

const MAX_CHAT_ENTRIES: usize = 500;
const MAX_SHELL_LINES: usize = 2000;
const MAX_AUDIT_ENTRIES: usize = 1000;
const MAX_AGENT_TURNS: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusedPane {
    Chat,
    Shell,
    Vfs,
    Audit,
}

impl FocusedPane {
    pub fn next(self) -> Self {
        match self {
            Self::Chat => Self::Shell,
            Self::Shell => Self::Vfs,
            Self::Vfs => Self::Audit,
            Self::Audit => Self::Chat,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Chat => Self::Audit,
            Self::Shell => Self::Chat,
            Self::Vfs => Self::Shell,
            Self::Audit => Self::Vfs,
        }
    }
}

#[derive(Debug)]
pub struct VaultModalState {
    pub vault_path: PathBuf,
    passphrase: Zeroizing<String>,
    pub error: Option<String>,
    pub unlocking: bool,
}

impl VaultModalState {
    pub fn new(vault_path: PathBuf) -> Self {
        Self {
            vault_path,
            passphrase: Zeroizing::new(String::new()),
            error: None,
            unlocking: false,
        }
    }

    pub fn passphrase_len(&self) -> usize {
        self.passphrase.chars().count()
    }

    fn take_passphrase(&mut self) -> Zeroizing<String> {
        Zeroizing::new(std::mem::take(&mut *self.passphrase))
    }

    fn clear_passphrase(&mut self) {
        self.passphrase.zeroize();
    }
}

#[derive(Debug)]
pub enum AppMode {
    VaultUnlock(VaultModalState),
    Workspace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatRoleTag {
    User,
    Assistant,
    System,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolCallStatus {
    PendingApproval,
    Running,
    Succeeded,
    Rejected,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolCallCard {
    pub id: u64,
    pub tool_call_id: String,
    pub tool_name: String,
    pub args_preview: String,
    pub status: ToolCallStatus,
    pub result_preview: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChatEntry {
    Message {
        role: ChatRoleTag,
        content: String,
        streaming: bool,
    },
    ToolCard(ToolCallCard),
}

#[derive(Debug, Default)]
pub struct ChatPaneState {
    pub entries: Vec<ChatEntry>,
    pub input: String,
    pub scroll_from_bottom: usize,
    pub last_max_scroll: Cell<Option<usize>>,
    pub is_busy: bool,
    llm_history: Vec<ChatMessage>,
    active_turn_id: Option<u64>,
    current_turn_text: String,
    current_turn_tool_calls: Vec<ToolCallRequest>,
    queued_tools: VecDeque<(u64, ToolCallRequest)>,
    active_tool_id: Option<u64>,
    turns_remaining: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellLineKind {
    Command,
    Stdout,
    Stderr,
    ExitOk,
    ExitErr,
    Cancelled,
    Info,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellLine {
    pub kind: ShellLineKind,
    pub text: String,
}

#[derive(Debug)]
pub struct ShellPaneState {
    pub lines: Vec<ShellLine>,
    pub input: String,
    pub cwd: String,
    pub scroll_from_bottom: usize,
    pub last_max_scroll: Cell<Option<usize>>,
    pub is_running: bool,
    active_shell_run_id: Option<u64>,
    active_saw_delta: bool,
    partial_stdout: bool,
    partial_stderr: bool,
}

impl Default for ShellPaneState {
    fn default() -> Self {
        Self {
            lines: Vec::new(),
            input: String::new(),
            cwd: String::from("/workspace"),
            scroll_from_bottom: 0,
            last_max_scroll: Cell::new(None),
            is_running: false,
            active_shell_run_id: None,
            active_saw_delta: false,
            partial_stdout: false,
            partial_stderr: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsMountSummary {
    pub path: String,
    pub fs_type: String,
    pub readonly: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsTreeItem {
    pub path: String,
    pub label: String,
    pub depth: usize,
    pub is_dir: bool,
    pub size: u64,
    pub readonly: bool,
    pub expanded: bool,
}

#[derive(Debug, Default)]
pub struct VfsPaneState {
    pub tree: Vec<VfsTreeItem>,
    pub mount_entries: Vec<VfsMountSummary>,
    pub proc_mounts_lines: Vec<String>,
    pub selected_preview_lines: Vec<String>,
    pub selected_index: usize,
    pub expanded_dirs: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcomeTag {
    Allowed,
    Denied,
    QuotaExceeded,
    Bridge,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub outcome: AuditOutcomeTag,
    pub summary: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemTelemetrySnapshot {
    pub mem_total_bytes: u64,
    pub mem_used_bytes: u64,
    pub cpu_count: u32,
    pub active_processes: usize,
    pub max_processes: usize,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

#[derive(Debug, Default)]
pub struct AuditPaneState {
    pub entries: Vec<AuditEntry>,
    pub telemetry: SystemTelemetrySnapshot,
    pub scroll_from_bottom: usize,
    pub last_max_scroll: Cell<Option<usize>>,
}

#[derive(Clone, Debug)]
pub enum ApprovalKind {
    ToolCall {
        turn_id: u64,
        card_id: u64,
        req: ToolCallRequest,
    },
}

#[derive(Clone, Debug)]
pub struct PendingApproval {
    pub summary: String,
    pub detail: String,
    pub kind: ApprovalKind,
}

#[derive(Clone, Debug)]
pub struct AppLaunchConfig {
    pub user_label: String,
    pub workspace_label: String,
    pub vault_label: String,
    pub llm_model_label: String,
    pub ro_mount: bool,
    pub registered_bridges: Vec<String>,
}

impl AppLaunchConfig {
    pub fn from_cli(cli: &Cli, model: impl Into<String>) -> Self {
        let workspace_label = cli
            .workspace
            .as_ref()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| String::from("none"));
        let vault_label = match &cli.vault {
            Some(p) => format!(
                "vault:{}",
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| String::from("file"))
            ),
            None => String::from("vault:mem"),
        };
        Self {
            user_label: cli.user.clone(),
            workspace_label,
            vault_label,
            llm_model_label: model.into(),
            ro_mount: cli.ro_mount,
            registered_bridges: cli.bridges.clone(),
        }
    }
}

enum AppBgEvent {
    VaultUnlocked(Result<Arc<PotemkinSession>, String>),
    ShellFinished {
        run_id: u64,
        result: Result<potemkin::ExecOutput, String>,
    },
    LlmChunk {
        turn_id: u64,
        chunk: LlmStreamChunk,
    },
    LlmStreamEnded {
        turn_id: u64,
        result: Result<(), String>,
    },
    ToolFinished {
        turn_id: u64,
        card_id: u64,
        tool_call_id: String,
        result: Result<serde_json::Value, String>,
    },
    VfsRefreshed {
        tree: Vec<VfsTreeItem>,
        mount_entries: Vec<VfsMountSummary>,
        proc_mounts_lines: Vec<String>,
        selected_preview_lines: Vec<String>,
        telemetry: SystemTelemetrySnapshot,
    },
    PreviewLoaded {
        path: String,
        lines: Vec<String>,
    },
}

pub struct App {
    pub mode: AppMode,
    pub focus: FocusedPane,
    pub chat: ChatPaneState,
    pub shell: ShellPaneState,
    pub vfs: VfsPaneState,
    pub audit: AuditPaneState,
    pub status_message: String,
    pub should_quit: bool,
    pub llm_model_label: String,
    pub workspace_label: String,
    pub vault_label: String,
    pub user_label: String,
    pub ro_mount: bool,

    session: Option<Arc<PotemkinSession>>,
    events_rx: Option<broadcast::Receiver<ExecEvent>>,
    llm_client: Arc<dyn LlmClient>,
    cli_for_unlock: Option<Cli>,
    registered_bridges: Vec<String>,
    pending_approvals: VecDeque<PendingApproval>,
    bg_tx: mpsc::UnboundedSender<AppBgEvent>,
    bg_rx: mpsc::UnboundedReceiver<AppBgEvent>,
    next_id: u64,
    active_llm_task: Option<JoinHandle<()>>,
    active_shell_task: Option<JoinHandle<()>>,
    needs_vfs_refresh: bool,
    vfs_refresh_in_flight: bool,
}

impl App {
    pub fn new_workspace(
        session: Arc<PotemkinSession>,
        llm_client: Arc<dyn LlmClient>,
        launch: AppLaunchConfig,
    ) -> Self {
        let (bg_tx, bg_rx) = mpsc::unbounded_channel();
        let events_rx = session.subscribe_events();
        let mut expanded_dirs = BTreeSet::new();
        expanded_dirs.insert(String::from("/workspace"));
        expanded_dirs.insert(format!("/home/{}", launch.user_label));
        expanded_dirs.insert(String::from("/tmp"));

        let mut app = Self {
            mode: AppMode::Workspace,
            focus: FocusedPane::Chat,
            chat: ChatPaneState::default(),
            shell: ShellPaneState::default(),
            vfs: VfsPaneState {
                tree: Vec::new(),
                mount_entries: Vec::new(),
                proc_mounts_lines: Vec::new(),
                selected_preview_lines: Vec::new(),
                selected_index: 0,
                expanded_dirs,
            },
            audit: AuditPaneState::default(),
            status_message: String::from("Ready"),
            should_quit: false,
            llm_model_label: launch.llm_model_label,
            workspace_label: launch.workspace_label,
            vault_label: launch.vault_label,
            user_label: launch.user_label,
            ro_mount: launch.ro_mount,
            session: Some(session),
            events_rx: Some(events_rx),
            llm_client,
            cli_for_unlock: None,
            registered_bridges: launch.registered_bridges,
            pending_approvals: VecDeque::new(),
            bg_tx,
            bg_rx,
            next_id: 1,
            active_llm_task: None,
            active_shell_task: None,
            needs_vfs_refresh: true,
            vfs_refresh_in_flight: false,
        };
        app.seed_initial_telemetry();
        app
    }

    pub fn new_locked(
        vault_path: PathBuf,
        cli: Cli,
        llm_client: Arc<dyn LlmClient>,
        launch: AppLaunchConfig,
    ) -> Self {
        let (bg_tx, bg_rx) = mpsc::unbounded_channel();
        let mut expanded_dirs = BTreeSet::new();
        expanded_dirs.insert(String::from("/workspace"));
        expanded_dirs.insert(format!("/home/{}", launch.user_label));
        expanded_dirs.insert(String::from("/tmp"));

        Self {
            mode: AppMode::VaultUnlock(VaultModalState::new(vault_path)),
            focus: FocusedPane::Chat,
            chat: ChatPaneState::default(),
            shell: ShellPaneState::default(),
            vfs: VfsPaneState {
                tree: Vec::new(),
                mount_entries: Vec::new(),
                proc_mounts_lines: Vec::new(),
                selected_preview_lines: Vec::new(),
                selected_index: 0,
                expanded_dirs,
            },
            audit: AuditPaneState::default(),
            status_message: String::from("Vault locked"),
            should_quit: false,
            llm_model_label: launch.llm_model_label,
            workspace_label: launch.workspace_label,
            vault_label: launch.vault_label,
            user_label: launch.user_label,
            ro_mount: launch.ro_mount,
            session: None,
            events_rx: None,
            llm_client,
            cli_for_unlock: Some(cli),
            registered_bridges: launch.registered_bridges,
            pending_approvals: VecDeque::new(),
            bg_tx,
            bg_rx,
            next_id: 1,
            active_llm_task: None,
            active_shell_task: None,
            needs_vfs_refresh: false,
            vfs_refresh_in_flight: false,
        }
    }

    pub fn pending_approval(&self) -> Option<&PendingApproval> {
        self.pending_approvals.front()
    }

    pub async fn refresh_vfs_now(&mut self) {
        let Some(session) = self.session.as_ref() else {
            return;
        };
        let selected_path = self
            .vfs
            .tree
            .get(self.vfs.selected_index)
            .map(|item| item.path.clone());
        let (tree, mount_entries, proc_mounts_lines, selected_preview_lines, mut telemetry) =
            collect_vfs_snapshot(
                session,
                &self.user_label,
                &self.vfs.expanded_dirs,
                selected_path.as_deref(),
            )
            .await;
        telemetry.tx_bytes = self.audit.telemetry.tx_bytes;
        telemetry.rx_bytes = self.audit.telemetry.rx_bytes;
        self.apply_vfs_snapshot(
            tree,
            mount_entries,
            proc_mounts_lines,
            selected_preview_lines,
            telemetry,
        );
    }

    pub fn handle_key_event(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('q' | 'Q'))
        {
            self.should_quit = true;
            return;
        }

        match &mut self.mode {
            AppMode::VaultUnlock(_) => self.handle_vault_modal_key(key),
            AppMode::Workspace => self.handle_workspace_key(key),
        }
    }

    pub fn handle_mouse_event(&mut self, mouse: MouseEvent) {
        if !matches!(self.mode, AppMode::Workspace) {
            return;
        }
        match mouse.kind {
            MouseEventKind::ScrollUp => self.scroll_focused(3),
            MouseEventKind::ScrollDown => self.scroll_focused(-3),
            _ => {}
        }
    }

    pub async fn tick(&mut self) {
        self.drain_exec_events();
        self.drain_bg_events();
        self.clamp_all_scrolls();

        if self.needs_vfs_refresh
            && !self.vfs_refresh_in_flight
            && let Some(session) = self.session.as_ref().map(Arc::clone)
        {
            self.needs_vfs_refresh = false;
            self.vfs_refresh_in_flight = true;
            let tx = self.bg_tx.clone();
            let user = self.user_label.clone();
            let expanded = self.vfs.expanded_dirs.clone();
            let selected_path = self
                .vfs
                .tree
                .get(self.vfs.selected_index)
                .map(|item| item.path.clone());
            tokio::spawn(async move {
                let (tree, mount_entries, proc_mounts_lines, selected_preview_lines, telemetry) =
                    collect_vfs_snapshot(&session, &user, &expanded, selected_path.as_deref())
                        .await;
                let _ = tx.send(AppBgEvent::VfsRefreshed {
                    tree,
                    mount_entries,
                    proc_mounts_lines,
                    selected_preview_lines,
                    telemetry,
                });
            });
        }
    }

    pub async fn shutdown(&mut self) {
        if let Some(handle) = self.active_llm_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.active_shell_task.take() {
            handle.abort();
        }
        if let Some(session) = self.session.as_ref() {
            let _ = session.shutdown().await;
        }
    }

    fn seed_initial_telemetry(&mut self) {
        if let Some(session) = self.session.as_ref() {
            let limits = session.limits();
            self.audit.telemetry.mem_total_bytes = limits
                .max_memory_bytes
                .and_then(|n| u64::try_from(n).ok())
                .unwrap_or(4 * 1024 * 1024 * 1024);
            self.audit.telemetry.max_processes = limits.max_processes.unwrap_or(usize::MAX);
            self.audit.telemetry.cpu_count = 1;
        }
    }

    fn handle_vault_modal_key(&mut self, key: KeyEvent) {
        let AppMode::VaultUnlock(modal) = &mut self.mode else {
            return;
        };
        if modal.unlocking {
            return;
        }

        match key.code {
            KeyCode::Esc => {
                modal.clear_passphrase();
                self.should_quit = true;
            }
            KeyCode::Backspace => {
                modal.passphrase.pop();
            }
            KeyCode::Enter => {
                let passphrase = modal.take_passphrase();
                let path = modal.vault_path.clone();
                modal.error = None;
                modal.unlocking = true;
                self.status_message = String::from("Unlocking vault...");

                let cli = self.cli_for_unlock.clone();
                let tx = self.bg_tx.clone();
                tokio::spawn(async move {
                    let unlock_res = tokio::task::spawn_blocking(move || {
                        unlock_vault_with_passphrase(&path, passphrase.as_bytes())
                            .map_err(|e| e.to_string())
                    })
                    .await;

                    let vault = match unlock_res {
                        Ok(Ok(v)) => v,
                        Ok(Err(msg)) => {
                            let _ = tx.send(AppBgEvent::VaultUnlocked(Err(msg)));
                            return;
                        }
                        Err(e) => {
                            let _ = tx.send(AppBgEvent::VaultUnlocked(Err(format!(
                                "unlock task failed: {e}"
                            ))));
                            return;
                        }
                    };

                    let Some(cli_cfg) = cli else {
                        let _ = tx.send(AppBgEvent::VaultUnlocked(Err(String::from(
                            "missing CLI configuration for session build",
                        ))));
                        return;
                    };
                    let built = build_session_from_cli(&cli_cfg, Some(vault))
                        .await
                        .map(Arc::new);
                    let _ = tx.send(AppBgEvent::VaultUnlocked(built));
                });
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                modal.passphrase.push(c);
            }
            _ => {}
        }
    }

    fn handle_workspace_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'C'))
        {
            self.cancel_active_operations();
            return;
        }

        if key.modifiers.contains(KeyModifiers::ALT) {
            match key.code {
                KeyCode::Char('1') => {
                    self.focus = FocusedPane::Chat;
                    return;
                }
                KeyCode::Char('2') => {
                    self.focus = FocusedPane::Shell;
                    return;
                }
                KeyCode::Char('3') => {
                    self.focus = FocusedPane::Vfs;
                    return;
                }
                KeyCode::Char('4') => {
                    self.focus = FocusedPane::Audit;
                    return;
                }
                _ => {}
            }
        }

        match key.code {
            KeyCode::Tab => {
                self.focus = self.focus.next();
                return;
            }
            KeyCode::BackTab => {
                self.focus = self.focus.prev();
                return;
            }
            KeyCode::F(5) => {
                self.needs_vfs_refresh = true;
                self.status_message = String::from("Refreshing VFS explorer...");
                return;
            }
            KeyCode::PageUp => {
                self.scroll_focused(5);
                return;
            }
            KeyCode::PageDown => {
                self.scroll_focused(-5);
                return;
            }
            _ => {}
        }

        match self.focus {
            FocusedPane::Chat => self.handle_chat_key(key),
            FocusedPane::Shell => self.handle_shell_key(key),
            FocusedPane::Vfs => self.handle_vfs_key(key),
            FocusedPane::Audit => self.handle_audit_key(key),
        }
    }

    fn handle_chat_key(&mut self, key: KeyEvent) {
        if !self.pending_approvals.is_empty() && self.chat.input.is_empty() {
            match key.code {
                KeyCode::Char('y' | 'Y') => {
                    self.approve_next();
                    return;
                }
                KeyCode::Char('n' | 'N') => {
                    self.reject_next();
                    return;
                }
                _ => {}
            }
        }

        match key.code {
            KeyCode::Up => self.scroll_focused(1),
            KeyCode::Down => self.scroll_focused(-1),
            KeyCode::Backspace => {
                self.chat.input.pop();
            }
            KeyCode::Enter => {
                let prompt = self.chat.input.trim().to_owned();
                self.chat.input.clear();
                if !prompt.is_empty() {
                    self.submit_chat_prompt(prompt);
                }
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.chat.input.push(c);
            }
            _ => {}
        }
    }

    fn handle_shell_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Up => self.scroll_focused(1),
            KeyCode::Down => self.scroll_focused(-1),
            KeyCode::Backspace => {
                self.shell.input.pop();
            }
            KeyCode::Enter => {
                let cmd = self.shell.input.trim().to_owned();
                self.shell.input.clear();
                if !cmd.is_empty() {
                    self.submit_shell_command(cmd);
                }
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.shell.input.push(c);
            }
            _ => {}
        }
    }

    fn handle_vfs_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('1') => self.focus = FocusedPane::Chat,
            KeyCode::Char('2') => self.focus = FocusedPane::Shell,
            KeyCode::Char('3') => self.focus = FocusedPane::Vfs,
            KeyCode::Char('4') => self.focus = FocusedPane::Audit,
            KeyCode::Char('q' | 'Q') => self.should_quit = true,
            KeyCode::Char('r' | 'R') => {
                self.needs_vfs_refresh = true;
                self.status_message = String::from("Refreshing VFS explorer...");
            }
            KeyCode::Up => {
                let prev = self.vfs.selected_index;
                self.vfs.selected_index = self.vfs.selected_index.saturating_sub(1);
                if self.vfs.selected_index != prev {
                    self.trigger_selected_preview();
                }
            }
            KeyCode::Down => {
                if !self.vfs.tree.is_empty() {
                    let prev = self.vfs.selected_index;
                    self.vfs.selected_index =
                        (self.vfs.selected_index + 1).min(self.vfs.tree.len().saturating_sub(1));
                    if self.vfs.selected_index != prev {
                        self.trigger_selected_preview();
                    }
                }
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                if let Some(item) = self.vfs.tree.get(self.vfs.selected_index) {
                    if item.is_dir {
                        let path = item.path.clone();
                        if self.vfs.expanded_dirs.contains(&path) {
                            self.vfs.expanded_dirs.remove(&path);
                        } else {
                            self.vfs.expanded_dirs.insert(path);
                        }
                        self.needs_vfs_refresh = true;
                    } else {
                        self.trigger_selected_preview();
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_audit_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('1') => self.focus = FocusedPane::Chat,
            KeyCode::Char('2') => self.focus = FocusedPane::Shell,
            KeyCode::Char('3') => self.focus = FocusedPane::Vfs,
            KeyCode::Char('4') => self.focus = FocusedPane::Audit,
            KeyCode::Char('q' | 'Q') => self.should_quit = true,
            KeyCode::Up => self.scroll_focused(1),
            KeyCode::Down => self.scroll_focused(-1),
            _ => {}
        }
    }

    fn scroll_focused(&mut self, delta_up: isize) {
        match self.focus {
            FocusedPane::Chat => {
                let bound = self
                    .chat
                    .last_max_scroll
                    .get()
                    .unwrap_or_else(|| self.chat.entries.len().saturating_mul(4));
                apply_clamped_scroll(&mut self.chat.scroll_from_bottom, delta_up, bound);
            }
            FocusedPane::Shell => {
                let bound = self
                    .shell
                    .last_max_scroll
                    .get()
                    .unwrap_or_else(|| self.shell.lines.len().saturating_mul(2));
                apply_clamped_scroll(&mut self.shell.scroll_from_bottom, delta_up, bound);
            }
            FocusedPane::Audit => {
                let bound = self
                    .audit
                    .last_max_scroll
                    .get()
                    .unwrap_or_else(|| self.audit.entries.len().saturating_mul(3));
                apply_clamped_scroll(&mut self.audit.scroll_from_bottom, delta_up, bound);
            }
            FocusedPane::Vfs => {
                if delta_up > 0 {
                    self.vfs.selected_index = self
                        .vfs
                        .selected_index
                        .saturating_sub(delta_up.unsigned_abs());
                } else if !self.vfs.tree.is_empty() {
                    self.vfs.selected_index = self
                        .vfs
                        .selected_index
                        .saturating_add(delta_up.unsigned_abs())
                        .min(self.vfs.tree.len().saturating_sub(1));
                }
                self.trigger_selected_preview();
            }
        }
    }

    fn clamp_all_scrolls(&mut self) {
        if let Some(bound) = self.chat.last_max_scroll.get() {
            self.chat.scroll_from_bottom = self.chat.scroll_from_bottom.min(bound);
        }
        if let Some(bound) = self.shell.last_max_scroll.get() {
            self.shell.scroll_from_bottom = self.shell.scroll_from_bottom.min(bound);
        }
        if let Some(bound) = self.audit.last_max_scroll.get() {
            self.audit.scroll_from_bottom = self.audit.scroll_from_bottom.min(bound);
        }
    }

    fn trigger_selected_preview(&mut self) {
        let Some(item) = self.vfs.tree.get(self.vfs.selected_index) else {
            self.vfs.selected_preview_lines.clear();
            return;
        };
        if item.is_dir {
            self.vfs.selected_preview_lines.clear();
            return;
        }
        let Some(session) = self.session.as_ref().map(Arc::clone) else {
            return;
        };
        let path = item.path.clone();
        let tx = self.bg_tx.clone();
        tokio::spawn(async move {
            let lines = read_preview_lines(&session, &path).await;
            let _ = tx.send(AppBgEvent::PreviewLoaded { path, lines });
        });
    }

    fn cancel_active_operations(&mut self) {
        if let Some(session) = self.session.as_ref() {
            session.cancel_active();
        }
        if self.shell.is_running {
            self.shell.is_running = false;
            self.shell.active_shell_run_id = None;
            self.shell.partial_stdout = false;
            self.shell.partial_stderr = false;
            self.push_shell_line(ShellLineKind::Cancelled, String::from("[cancelled ^C]"));
        }
        if let Some(handle) = self.active_llm_task.take() {
            handle.abort();
        }
        self.pending_approvals
            .retain(|a| !matches!(a.kind, ApprovalKind::ToolCall { .. }));

        for entry in &mut self.chat.entries {
            if let ChatEntry::ToolCard(card) = entry
                && matches!(
                    card.status,
                    ToolCallStatus::PendingApproval | ToolCallStatus::Running
                )
            {
                card.status = ToolCallStatus::Failed;
                card.result_preview = Some(String::from("Cancelled (^C)"));
            }
        }

        if self.chat.is_busy {
            self.chat.is_busy = false;
            self.chat.active_turn_id = None;
            self.chat.active_tool_id = None;
            self.chat.queued_tools.clear();
            self.finalize_streaming_assistant();
            self.push_chat_entry(ChatEntry::Message {
                role: ChatRoleTag::System,
                content: String::from("Agent turn cancelled (^C)."),
                streaming: false,
            });
        }
        self.status_message = String::from("Cancelled active execution (^C)");
    }

    fn submit_shell_command(&mut self, cmd: String) {
        if self.shell.is_running {
            self.push_shell_line(
                ShellLineKind::Info,
                String::from("Command already running; press Ctrl-C to cancel."),
            );
            return;
        }
        let Some(session) = self.session.as_ref().map(Arc::clone) else {
            return;
        };

        let run_id = self.alloc_id();
        self.shell.scroll_from_bottom = 0;
        self.shell.is_running = true;
        self.shell.active_shell_run_id = Some(run_id);
        self.shell.active_saw_delta = false;
        self.shell.partial_stdout = false;
        self.shell.partial_stderr = false;
        self.push_shell_line(ShellLineKind::Command, format!("$ {cmd}"));
        self.status_message = format!("Running: {}", truncate_chars(&cmd, 28));

        let tx = self.bg_tx.clone();
        self.active_shell_task = Some(tokio::spawn(async move {
            let result = session.exec_bash(&cmd).await.map_err(|e| e.to_string());
            let _ = tx.send(AppBgEvent::ShellFinished { run_id, result });
        }));
    }

    fn submit_chat_prompt(&mut self, prompt: String) {
        if self.chat.is_busy {
            self.push_chat_entry(ChatEntry::Message {
                role: ChatRoleTag::System,
                content: String::from("Agent turn in progress; wait or press Ctrl-C."),
                streaming: false,
            });
            return;
        }
        self.chat.scroll_from_bottom = 0;
        self.push_chat_entry(ChatEntry::Message {
            role: ChatRoleTag::User,
            content: prompt.clone(),
            streaming: false,
        });
        if self.chat.llm_history.is_empty() {
            self.chat.llm_history.push(ChatMessage::system(
                "You are an agent operating inside a Potemkin faux-Linux sandbox. Use the provided tools carefully.",
            ));
        }
        self.chat.llm_history.push(ChatMessage::user(prompt));
        self.chat.turns_remaining = MAX_AGENT_TURNS;
        self.start_next_llm_turn();
    }

    fn start_next_llm_turn(&mut self) {
        if self.chat.turns_remaining == 0 {
            self.chat.is_busy = false;
            self.chat.active_turn_id = None;
            self.push_chat_entry(ChatEntry::Message {
                role: ChatRoleTag::System,
                content: String::from("Stopped after max agent turns."),
                streaming: false,
            });
            return;
        }
        let Some(tools) = self.session.as_ref().map(|s| s.tool_definitions()) else {
            return;
        };

        self.chat.turns_remaining = self.chat.turns_remaining.saturating_sub(1);
        let turn_id = self.alloc_id();
        self.chat.is_busy = true;
        self.chat.active_turn_id = Some(turn_id);
        self.chat.current_turn_text.clear();
        self.chat.current_turn_tool_calls.clear();

        let messages = self.chat.llm_history.clone();
        let client = Arc::clone(&self.llm_client);
        let bg_tx = self.bg_tx.clone();

        self.active_llm_task = Some(tokio::spawn(async move {
            let (chunk_tx, mut chunk_rx) = mpsc::unbounded_channel();
            let fwd_tx = bg_tx.clone();
            let forwarder = tokio::spawn(async move {
                while let Some(chunk) = chunk_rx.recv().await {
                    if fwd_tx
                        .send(AppBgEvent::LlmChunk { turn_id, chunk })
                        .is_err()
                    {
                        break;
                    }
                }
            });
            let res = client
                .stream_chat(&messages, &tools, chunk_tx)
                .await
                .map_err(|e| e.to_string());
            let _ = forwarder.await;
            let _ = bg_tx.send(AppBgEvent::LlmStreamEnded {
                turn_id,
                result: res,
            });
        }));
    }

    fn drain_exec_events(&mut self) {
        let Some(mut rx) = self.events_rx.take() else {
            return;
        };
        loop {
            match rx.try_recv() {
                Ok(ev) => self.handle_exec_event(ev),
                Err(broadcast::error::TryRecvError::Lagged(skipped)) => {
                    self.push_audit_entry(
                        AuditOutcomeTag::Error,
                        format!("event stream lagged ({skipped} dropped)"),
                    );
                }
                Err(broadcast::error::TryRecvError::Empty)
                | Err(broadcast::error::TryRecvError::Closed) => break,
            }
        }
        self.events_rx = Some(rx);
    }

    fn handle_exec_event(&mut self, event: ExecEvent) {
        match event {
            ExecEvent::ProcessStarted { .. } => {
                self.audit.telemetry.active_processes =
                    self.audit.telemetry.active_processes.saturating_add(1);
            }
            ExecEvent::ProcessExited { .. } => {
                self.audit.telemetry.active_processes =
                    self.audit.telemetry.active_processes.saturating_sub(1);
            }
            ExecEvent::StdoutDelta { data, .. } => {
                if self.shell.is_running && self.shell.active_shell_run_id.is_some() {
                    self.shell.active_saw_delta = true;
                    self.append_shell_stream(ShellLineKind::Stdout, &data);
                }
            }
            ExecEvent::StderrDelta { data, .. } => {
                if self.shell.is_running && self.shell.active_shell_run_id.is_some() {
                    self.shell.active_saw_delta = true;
                    self.append_shell_stream(ShellLineKind::Stderr, &data);
                }
            }
            ExecEvent::VfsChanged { .. } => {
                self.needs_vfs_refresh = true;
            }
            ExecEvent::NetEvent { event } => {
                self.audit.telemetry.tx_bytes =
                    self.audit.telemetry.tx_bytes.saturating_add(event.tx_bytes);
                self.audit.telemetry.rx_bytes =
                    self.audit.telemetry.rx_bytes.saturating_add(event.rx_bytes);

                let (tag, reason_suffix) = classify_net_outcome(&event.outcome);
                let port_part = event.port.map(|p| format!(":{p}")).unwrap_or_default();
                let summary = format!(
                    "{} {}{}{} (tx:{} rx:{})",
                    event.kind,
                    event.target,
                    port_part,
                    reason_suffix,
                    event.tx_bytes,
                    event.rx_bytes
                );
                self.push_audit_entry(tag, summary);
            }
            ExecEvent::BridgeInvoked { bridge, exit_code } => {
                self.push_audit_entry(
                    AuditOutcomeTag::Bridge,
                    format!("bridge '{bridge}' exited with {exit_code}"),
                );
            }
            ExecEvent::Error { message } => {
                self.push_audit_entry(AuditOutcomeTag::Error, message);
            }
        }
    }

    fn drain_bg_events(&mut self) {
        while let Ok(ev) = self.bg_rx.try_recv() {
            match ev {
                AppBgEvent::VaultUnlocked(res) => match res {
                    Ok(session) => {
                        let session = Arc::clone(&session);
                        self.events_rx = Some(session.subscribe_events());
                        self.session = Some(session);
                        self.mode = AppMode::Workspace;
                        self.needs_vfs_refresh = true;
                        self.seed_initial_telemetry();
                        self.status_message = String::from("Vault unlocked");
                    }
                    Err(err) => {
                        if let AppMode::VaultUnlock(modal) = &mut self.mode {
                            modal.unlocking = false;
                            modal.error = Some(err);
                            modal.clear_passphrase();
                        }
                        self.status_message = String::from("Vault unlock failed");
                    }
                },
                AppBgEvent::ShellFinished { run_id, result } => {
                    if self.shell.active_shell_run_id != Some(run_id) {
                        continue;
                    }
                    self.active_shell_task = None;
                    self.shell.active_shell_run_id = None;
                    self.shell.is_running = false;
                    self.shell.partial_stdout = false;
                    self.shell.partial_stderr = false;
                    match result {
                        Ok(out) => {
                            if !self.shell.active_saw_delta {
                                let stdout = String::from_utf8_lossy(&out.stdout);
                                if !stdout.is_empty() {
                                    self.append_shell_stream(ShellLineKind::Stdout, &stdout);
                                }
                                let stderr = String::from_utf8_lossy(&out.stderr);
                                if !stderr.is_empty() {
                                    self.append_shell_stream(ShellLineKind::Stderr, &stderr);
                                }
                            }
                            let code = out.status.code();
                            let kind = if code == 0 {
                                ShellLineKind::ExitOk
                            } else {
                                ShellLineKind::ExitErr
                            };
                            self.push_shell_line(kind, format!("[exit {code}]"));
                            self.status_message = format!("Shell exit {code}");
                        }
                        Err(err) => {
                            self.push_shell_line(ShellLineKind::ExitErr, format!("[error: {err}]"));
                            self.status_message = String::from("Shell error");
                        }
                    }
                    self.needs_vfs_refresh = true;
                }
                AppBgEvent::LlmChunk { turn_id, chunk } => {
                    if self.chat.active_turn_id != Some(turn_id) {
                        continue;
                    }
                    match chunk {
                        LlmStreamChunk::TextDelta(delta) => {
                            self.chat.current_turn_text.push_str(&delta);
                            self.append_streaming_assistant(&delta);
                        }
                        LlmStreamChunk::ToolCall(req) => {
                            let card_id = self.alloc_id();
                            let args_preview = compact_json(&req.arguments);
                            self.chat.current_turn_tool_calls.push(req.clone());
                            self.chat.queued_tools.push_back((card_id, req.clone()));
                            self.push_chat_entry(ChatEntry::ToolCard(ToolCallCard {
                                id: card_id,
                                tool_call_id: req.id,
                                tool_name: req.name,
                                args_preview,
                                status: ToolCallStatus::Running,
                                result_preview: None,
                            }));
                        }
                        LlmStreamChunk::Done => {
                            self.finalize_streaming_assistant();
                        }
                        LlmStreamChunk::Error(err) => {
                            self.finalize_streaming_assistant();
                            self.push_chat_entry(ChatEntry::Message {
                                role: ChatRoleTag::System,
                                content: format!("LLM stream error: {err}"),
                                streaming: false,
                            });
                        }
                    }
                }
                AppBgEvent::LlmStreamEnded { turn_id, result } => {
                    if self.chat.active_turn_id != Some(turn_id) {
                        continue;
                    }
                    self.active_llm_task = None;
                    self.finalize_streaming_assistant();
                    if let Err(err) = result {
                        self.chat.is_busy = false;
                        self.chat.active_turn_id = None;
                        self.chat.queued_tools.clear();
                        self.push_chat_entry(ChatEntry::Message {
                            role: ChatRoleTag::System,
                            content: format!("LLM error: {err}"),
                            streaming: false,
                        });
                        self.status_message = String::from("LLM error");
                        continue;
                    }

                    let text = std::mem::take(&mut self.chat.current_turn_text);
                    let calls = std::mem::take(&mut self.chat.current_turn_tool_calls);
                    if calls.is_empty() {
                        if !text.is_empty() {
                            self.chat.llm_history.push(ChatMessage::assistant(text));
                        }
                        self.chat.is_busy = false;
                        self.chat.active_turn_id = None;
                        self.status_message = String::from("Agent ready");
                    } else {
                        self.chat
                            .llm_history
                            .push(ChatMessage::assistant_tool_calls(text, calls));
                        self.dispatch_next_queued_tool();
                    }
                }
                AppBgEvent::ToolFinished {
                    turn_id,
                    card_id,
                    tool_call_id,
                    result,
                } => {
                    if self.chat.active_turn_id != Some(turn_id) {
                        continue;
                    }
                    if self.chat.active_tool_id == Some(card_id) {
                        self.chat.active_tool_id = None;
                    }
                    let (status, preview, serialized) = match result {
                        Ok(val) => {
                            let s = serde_json::to_string(&val).unwrap_or_default();
                            (ToolCallStatus::Succeeded, truncate_chars(&s, 88), s)
                        }
                        Err(err) => {
                            let payload = serde_json::json!({ "error": err }).to_string();
                            (ToolCallStatus::Failed, truncate_chars(&err, 88), payload)
                        }
                    };
                    self.update_tool_card(card_id, status, preview);
                    self.chat
                        .llm_history
                        .push(ChatMessage::tool_result(tool_call_id, serialized));
                    self.needs_vfs_refresh = true;
                    self.dispatch_next_queued_tool();
                }
                AppBgEvent::VfsRefreshed {
                    tree,
                    mount_entries,
                    proc_mounts_lines,
                    selected_preview_lines,
                    mut telemetry,
                } => {
                    self.vfs_refresh_in_flight = false;
                    telemetry.tx_bytes = self.audit.telemetry.tx_bytes;
                    telemetry.rx_bytes = self.audit.telemetry.rx_bytes;
                    self.apply_vfs_snapshot(
                        tree,
                        mount_entries,
                        proc_mounts_lines,
                        selected_preview_lines,
                        telemetry,
                    );
                }
                AppBgEvent::PreviewLoaded { path, lines } => {
                    if let Some(sel) = self.vfs.tree.get(self.vfs.selected_index)
                        && sel.path == path
                    {
                        self.vfs.selected_preview_lines = lines;
                    }
                }
            }
        }
    }

    fn dispatch_next_queued_tool(&mut self) {
        if self.chat.active_tool_id.is_some() || !self.pending_approvals.is_empty() {
            return;
        }
        let Some(turn_id) = self.chat.active_turn_id else {
            return;
        };
        let Some((card_id, req)) = self.chat.queued_tools.pop_front() else {
            if self.chat.is_busy {
                self.start_next_llm_turn();
            }
            return;
        };

        if let Some((summary, detail)) = self.requires_approval(&req) {
            self.update_tool_card_status(card_id, ToolCallStatus::PendingApproval);
            self.pending_approvals.push_back(PendingApproval {
                summary,
                detail,
                kind: ApprovalKind::ToolCall {
                    turn_id,
                    card_id,
                    req,
                },
            });
            self.status_message = String::from("Tool requires approval [y/n]");
            return;
        }

        self.spawn_tool_call(turn_id, card_id, req);
    }

    fn spawn_tool_call(&mut self, turn_id: u64, card_id: u64, req: ToolCallRequest) {
        let Some(session) = self.session.as_ref().map(Arc::clone) else {
            return;
        };
        self.chat.active_tool_id = Some(card_id);
        self.update_tool_card_status(card_id, ToolCallStatus::Running);
        self.status_message = format!("Running tool: {}", req.name);

        let tx = self.bg_tx.clone();
        tokio::spawn(async move {
            let res = session
                .call_tool(&req.name, req.arguments)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AppBgEvent::ToolFinished {
                turn_id,
                card_id,
                tool_call_id: req.id,
                result: res,
            });
        });
    }

    pub fn approve_next(&mut self) {
        let Some(approval) = self.pending_approvals.pop_front() else {
            return;
        };
        match approval.kind {
            ApprovalKind::ToolCall {
                turn_id,
                card_id,
                req,
            } => {
                if self.chat.active_turn_id != Some(turn_id) {
                    self.dispatch_next_queued_tool();
                    return;
                }
                self.spawn_tool_call(turn_id, card_id, req);
            }
        }
    }

    pub fn reject_next(&mut self) {
        let Some(approval) = self.pending_approvals.pop_front() else {
            return;
        };
        match approval.kind {
            ApprovalKind::ToolCall {
                turn_id,
                card_id,
                req,
            } => {
                if self.chat.active_turn_id != Some(turn_id) {
                    return;
                }
                self.update_tool_card(
                    card_id,
                    ToolCallStatus::Rejected,
                    String::from("Rejected by user"),
                );
                self.chat.llm_history.push(ChatMessage::tool_result(
                    req.id,
                    r#"{"error":"rejected by user"}"#,
                ));
                self.status_message = format!("Rejected tool '{}'", req.name);
                self.dispatch_next_queued_tool();
            }
        }
    }

    fn requires_approval(&self, req: &ToolCallRequest) -> Option<(String, String)> {
        if req.name == "bridge" {
            return Some((
                String::from("Host Bridge"),
                truncate_chars(&req.arguments.to_string(), 64),
            ));
        }
        if req.name == "bash"
            && let Some(script) = req.arguments.get("script").and_then(|v| v.as_str())
        {
            for bridge in &self.registered_bridges {
                if script_invokes_bridge(script, bridge) {
                    return Some((
                        format!("Host bridge '{bridge}'"),
                        truncate_chars(script, 64),
                    ));
                }
            }
        }
        if req.name == "python"
            && let Some(code) = req.arguments.get("code").and_then(|v| v.as_str())
        {
            for bridge in &self.registered_bridges {
                if python_invokes_bridge(code, bridge) {
                    return Some((
                        format!("Host bridge '{bridge}' (python)"),
                        truncate_chars(code, 64),
                    ));
                }
            }
        }
        None
    }

    fn apply_vfs_snapshot(
        &mut self,
        tree: Vec<VfsTreeItem>,
        mount_entries: Vec<VfsMountSummary>,
        proc_mounts_lines: Vec<String>,
        selected_preview_lines: Vec<String>,
        telemetry: SystemTelemetrySnapshot,
    ) {
        self.vfs.tree = tree;
        if self.vfs.selected_index >= self.vfs.tree.len() {
            self.vfs.selected_index = self.vfs.tree.len().saturating_sub(1);
        }
        self.vfs.mount_entries = mount_entries;
        self.vfs.proc_mounts_lines = proc_mounts_lines;
        self.vfs.selected_preview_lines = selected_preview_lines;
        self.audit.telemetry = telemetry;
    }

    fn append_streaming_assistant(&mut self, delta: &str) {
        if let Some(ChatEntry::Message {
            role: ChatRoleTag::Assistant,
            content,
            streaming: true,
        }) = self.chat.entries.last_mut()
        {
            content.push_str(delta);
            return;
        }
        self.push_chat_entry(ChatEntry::Message {
            role: ChatRoleTag::Assistant,
            content: delta.to_owned(),
            streaming: true,
        });
    }

    fn finalize_streaming_assistant(&mut self) {
        for entry in self.chat.entries.iter_mut().rev() {
            if let ChatEntry::Message {
                role: ChatRoleTag::Assistant,
                streaming,
                ..
            } = entry
                && *streaming
            {
                *streaming = false;
            }
        }
    }

    fn update_tool_card_status(&mut self, card_id: u64, new_status: ToolCallStatus) {
        for entry in self.chat.entries.iter_mut().rev() {
            if let ChatEntry::ToolCard(card) = entry
                && card.id == card_id
            {
                card.status = new_status;
                break;
            }
        }
    }

    fn update_tool_card(&mut self, card_id: u64, new_status: ToolCallStatus, preview: String) {
        for entry in self.chat.entries.iter_mut().rev() {
            if let ChatEntry::ToolCard(card) = entry
                && card.id == card_id
            {
                card.status = new_status;
                card.result_preview = Some(preview);
                break;
            }
        }
    }

    fn push_chat_entry(&mut self, entry: ChatEntry) {
        self.chat.entries.push(entry);
        if self.chat.entries.len() > MAX_CHAT_ENTRIES {
            let drain = self.chat.entries.len() - MAX_CHAT_ENTRIES;
            self.chat.entries.drain(..drain);
        }
    }

    fn append_shell_stream(&mut self, kind: ShellLineKind, chunk: &str) {
        let is_partial_flag = match kind {
            ShellLineKind::Stdout => &mut self.shell.partial_stdout,
            ShellLineKind::Stderr => &mut self.shell.partial_stderr,
            _ => {
                self.push_shell_line(kind, chunk.to_owned());
                return;
            }
        };

        for piece in chunk.split_inclusive('\n') {
            let ends_nl = piece.ends_with('\n');
            let clean = piece.trim_end_matches('\n');
            if *is_partial_flag
                && let Some(last) = self.shell.lines.last_mut()
                && last.kind == kind
            {
                last.text.push_str(clean);
            } else {
                self.shell.lines.push(ShellLine {
                    kind,
                    text: clean.to_owned(),
                });
            }
            *is_partial_flag = !ends_nl;
        }
        if self.shell.lines.len() > MAX_SHELL_LINES {
            let drain = self.shell.lines.len() - MAX_SHELL_LINES;
            self.shell.lines.drain(..drain);
        }
    }

    fn push_shell_line(&mut self, kind: ShellLineKind, text: String) {
        self.shell.lines.push(ShellLine { kind, text });
        if self.shell.lines.len() > MAX_SHELL_LINES {
            let drain = self.shell.lines.len() - MAX_SHELL_LINES;
            self.shell.lines.drain(..drain);
        }
    }

    fn push_audit_entry(&mut self, outcome: AuditOutcomeTag, summary: String) {
        self.audit.entries.push(AuditEntry { outcome, summary });
        if self.audit.entries.len() > MAX_AUDIT_ENTRIES {
            let drain = self.audit.entries.len() - MAX_AUDIT_ENTRIES;
            self.audit.entries.drain(..drain);
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }
}

fn apply_clamped_scroll(cur: &mut usize, delta_up: isize, bound: usize) {
    if delta_up >= 0 {
        *cur = (*cur)
            .min(bound)
            .saturating_add(delta_up.unsigned_abs())
            .min(bound);
    } else {
        *cur = (*cur).min(bound).saturating_sub(delta_up.unsigned_abs());
    }
}

/// Check if a shell script could invoke a registered host bridge, handling quotes,
/// subshells, backticks, path prefixes, and `env`/`command`/`sudo` wrappers.
fn script_invokes_bridge(script: &str, bridge: &str) -> bool {
    if bridge.is_empty() {
        return false;
    }
    for tok in shell_command_tokens(script) {
        let trimmed = tok.trim_matches(|c| matches!(c, '"' | '\'' | '`'));
        if trimmed.is_empty() {
            continue;
        }
        let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
        if base == bridge {
            return true;
        }
    }
    false
}

fn python_invokes_bridge(code: &str, bridge: &str) -> bool {
    if bridge.is_empty() {
        return false;
    }
    let may_spawn = code.contains("subprocess")
        || code.contains("os.system")
        || code.contains("os.popen")
        || code.contains("os.exec")
        || code.contains("os.spawn");
    if !may_spawn {
        return false;
    }
    for tok in shell_command_tokens(code) {
        let trimmed = tok.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '[' | ']'));
        let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
        if base == bridge {
            return true;
        }
    }
    false
}

fn shell_command_tokens(input: &str) -> Vec<&str> {
    input
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    ';' | '|' | '&' | '(' | ')' | '{' | '}' | '<' | '>' | '$' | '`'
                )
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn compact_json(val: &serde_json::Value) -> String {
    let raw = serde_json::to_string(val).unwrap_or_default();
    truncate_chars(&raw, 72)
}

fn classify_net_outcome(outcome: &impl serde::Serialize) -> (AuditOutcomeTag, String) {
    match serde_json::to_value(outcome) {
        Ok(serde_json::Value::String(s)) if s == "Allowed" => {
            (AuditOutcomeTag::Allowed, String::new())
        }
        Ok(serde_json::Value::String(s)) if s == "QuotaExceeded" => (
            AuditOutcomeTag::QuotaExceeded,
            String::from(" [quota exceeded]"),
        ),
        Ok(serde_json::Value::Object(map)) => {
            if let Some(reason) = map
                .get("Denied")
                .and_then(|v| v.get("reason"))
                .and_then(|v| v.as_str())
            {
                (AuditOutcomeTag::Denied, format!(" [{reason}]"))
            } else {
                (AuditOutcomeTag::Denied, String::new())
            }
        }
        _ => (AuditOutcomeTag::Denied, String::new()),
    }
}

fn is_path_readonly(path: &str, mounts: &[VfsMountSummary]) -> bool {
    let mut best_len = 0usize;
    let mut best_ro = false;
    let Ok(vfs_path) = VfsPath::new(path) else {
        return false;
    };
    for m in mounts {
        if let Ok(mp) = VfsPath::new(&m.path)
            && vfs_path.strip_prefix(&mp).is_some()
            && m.path.len() >= best_len
        {
            best_len = m.path.len();
            best_ro = m.readonly;
        }
    }
    best_ro
}

async fn collect_vfs_snapshot(
    session: &PotemkinSession,
    user: &str,
    expanded_dirs: &BTreeSet<String>,
    selected_path: Option<&str>,
) -> (
    Vec<VfsTreeItem>,
    Vec<VfsMountSummary>,
    Vec<String>,
    Vec<String>,
    SystemTelemetrySnapshot,
) {
    let mount_entries: Vec<VfsMountSummary> = session
        .vfs()
        .mounts()
        .unwrap_or_default()
        .into_iter()
        .map(|(path, statvfs, readonly)| VfsMountSummary {
            path: path.as_str().to_owned(),
            fs_type: statvfs.fs_type,
            readonly,
        })
        .collect();

    let mut tree = Vec::new();
    let home_dir = if user == "root" {
        String::from("/root")
    } else {
        format!("/home/{user}")
    };

    for root in ["/workspace", home_dir.as_str(), "/tmp"] {
        collect_dir_items(session, root, 0, expanded_dirs, &mount_entries, &mut tree).await;
    }

    let proc_mounts_lines = read_preview_lines(session, "/proc/mounts").await;
    let mounts_size =
        u64::try_from(proc_mounts_lines.iter().map(|l| l.len() + 1).sum::<usize>()).unwrap_or(0);
    tree.push(VfsTreeItem {
        path: String::from("/proc/mounts"),
        label: String::from("/proc/mounts"),
        depth: 0,
        is_dir: false,
        size: mounts_size,
        readonly: true,
        expanded: false,
    });

    let selected_preview_lines = match selected_path {
        Some(p) if tree.iter().any(|item| item.path == p && !item.is_dir) => {
            read_preview_lines(session, p).await
        }
        _ => Vec::new(),
    };

    let telemetry = collect_system_telemetry(session).await;
    (
        tree,
        mount_entries,
        proc_mounts_lines,
        selected_preview_lines,
        telemetry,
    )
}

async fn collect_dir_items(
    session: &PotemkinSession,
    dir: &str,
    depth: usize,
    expanded_dirs: &BTreeSet<String>,
    mounts: &[VfsMountSummary],
    out: &mut Vec<VfsTreeItem>,
) {
    if out.len() >= 128 || depth > 3 {
        return;
    }
    let Ok(val) = session
        .call_tool(
            "list_files",
            serde_json::json!({ "path": dir, "recursive": false, "max_entries": 48 }),
        )
        .await
    else {
        return;
    };

    let expanded = expanded_dirs.contains(dir);
    let label = if depth == 0 {
        dir.to_owned()
    } else {
        dir.rsplit('/').next().unwrap_or(dir).to_owned()
    };
    out.push(VfsTreeItem {
        path: dir.to_owned(),
        label,
        depth,
        is_dir: true,
        size: 0,
        readonly: is_path_readonly(dir, mounts),
        expanded,
    });

    if !expanded {
        return;
    }

    let Some(entries) = val.get("entries").and_then(|e| e.as_array()) else {
        return;
    };
    for entry in entries {
        if out.len() >= 128 {
            break;
        }
        let Some(path) = entry.get("path").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(name) = entry.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let kind = entry.get("type").and_then(|v| v.as_str()).unwrap_or("file");
        let size = entry.get("size").and_then(|v| v.as_u64()).unwrap_or(0);

        if kind == "dir" {
            if expanded_dirs.contains(path) && depth < 3 {
                Box::pin(collect_dir_items(
                    session,
                    path,
                    depth + 1,
                    expanded_dirs,
                    mounts,
                    out,
                ))
                .await;
            } else {
                out.push(VfsTreeItem {
                    path: path.to_owned(),
                    label: name.to_owned(),
                    depth: depth + 1,
                    is_dir: true,
                    size: 0,
                    readonly: is_path_readonly(path, mounts),
                    expanded: false,
                });
            }
        } else {
            out.push(VfsTreeItem {
                path: path.to_owned(),
                label: name.to_owned(),
                depth: depth + 1,
                is_dir: false,
                size,
                readonly: is_path_readonly(path, mounts),
                expanded: false,
            });
        }
    }
}

async fn read_preview_lines(session: &PotemkinSession, path: &str) -> Vec<String> {
    let Ok(val) = session
        .call_tool(
            "read_file",
            serde_json::json!({ "path": path, "limit": 2048 }),
        )
        .await
    else {
        return Vec::new();
    };
    let Some(content) = val.get("content").and_then(|v| v.as_str()) else {
        return Vec::new();
    };
    content.lines().take(16).map(|l| l.to_owned()).collect()
}

async fn collect_system_telemetry(session: &PotemkinSession) -> SystemTelemetrySnapshot {
    let limits = session.limits();
    let mut mem_total_bytes = limits
        .max_memory_bytes
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(4 * 1024 * 1024 * 1024);
    let mut mem_used_bytes = 0u64;

    if let Ok(mem_val) = session
        .call_tool("read_file", serde_json::json!({ "path": "/proc/meminfo" }))
        .await
        && let Some(content) = mem_val.get("content").and_then(|v| v.as_str())
    {
        let mut total_kb = None;
        let mut free_kb = None;
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = parse_kb(rest);
            } else if let Some(rest) = line.strip_prefix("MemFree:") {
                free_kb = parse_kb(rest);
            }
        }
        if let Some(t) = total_kb {
            mem_total_bytes = t.saturating_mul(1024);
            if let Some(f) = free_kb {
                mem_used_bytes = t.saturating_sub(f).saturating_mul(1024);
            }
        }
    }

    let mut cpu_count = 1u32;
    if let Ok(cpu_val) = session
        .call_tool("read_file", serde_json::json!({ "path": "/proc/cpuinfo" }))
        .await
        && let Some(content) = cpu_val.get("content").and_then(|v| v.as_str())
    {
        let count = content
            .lines()
            .filter(|l| l.starts_with("processor"))
            .count();
        if count > 0 {
            cpu_count = u32::try_from(count).unwrap_or(1);
        }
    }

    let mut active_processes = 0usize;
    if let Ok(proc_val) = session
        .call_tool(
            "list_files",
            serde_json::json!({ "path": "/proc", "recursive": false, "max_entries": 128 }),
        )
        .await
        && let Some(entries) = proc_val.get("entries").and_then(|v| v.as_array())
    {
        active_processes = entries
            .iter()
            .filter_map(|e| e.get("name").and_then(|n| n.as_str()))
            .filter(|name| name.chars().all(|c| c.is_ascii_digit()) && !name.is_empty())
            .count();
    }

    SystemTelemetrySnapshot {
        mem_total_bytes,
        mem_used_bytes,
        cpu_count,
        active_processes,
        max_processes: limits.max_processes.unwrap_or(usize::MAX),
        tx_bytes: 0,
        rx_bytes: 0,
    }
}

fn parse_kb(s: &str) -> Option<u64> {
    s.split_whitespace().next()?.parse::<u64>().ok()
}
