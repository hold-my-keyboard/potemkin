pub(crate) mod audit_pane;
pub(crate) mod chat_pane;
pub(crate) mod shell_pane;
pub(crate) mod vault_modal;
pub(crate) mod vfs_pane;

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};

use crate::app::{App, AppMode, FocusedPane};

pub(crate) fn render(frame: &mut Frame<'_>, app: &App) {
    let area = frame.area();
    if area.width < 8 || area.height < 6 {
        let msg = truncate_chars("potemkin-tui", usize::from(area.width));
        frame.render_widget(Paragraph::new(msg), area);
        return;
    }

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .split(area);

    render_header(frame, outer[0], app);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(outer[1]);

    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[0]);

    let bot_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[1]);

    chat_pane::render_chat_pane(frame, top_cols[0], app, app.focus == FocusedPane::Chat);
    shell_pane::render_shell_pane(frame, top_cols[1], app, app.focus == FocusedPane::Shell);
    vfs_pane::render_vfs_pane(frame, bot_cols[0], app, app.focus == FocusedPane::Vfs);
    audit_pane::render_audit_pane(frame, bot_cols[1], app, app.focus == FocusedPane::Audit);

    render_footer(frame, outer[2], app);

    if let AppMode::VaultUnlock(modal) = &app.mode {
        vault_modal::render_vault_modal(frame, area, modal);
    }
}

fn render_header(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let ws_mode = if app.ro_mount { "RO" } else { "RW" };
    let text = if area.width >= 64 {
        format!(
            " POTEMKIN | ws:{} ({}) | model:{} | {} ",
            app.workspace_label, ws_mode, app.llm_model_label, app.vault_label
        )
    } else {
        format!(" POTEMKIN | ws:{} | {} ", ws_mode, app.vault_label)
    };
    let clamped = truncate_chars(&text, usize::from(area.width));
    let bar = Paragraph::new(Line::from(Span::styled(
        clamped,
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )));
    frame.render_widget(bar, area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let help = if area.width >= 96 {
        format!(
            " Tab/1-4:Focus  PgUp/Dn:Scroll  ^C:Cancel  F5/r:Refresh VFS  ^Q:Quit | {}",
            app.status_message
        )
    } else if area.width >= 54 {
        format!(" Tab/1-4 ^C F5/r:Refresh ^Q | {}", app.status_message)
    } else {
        format!(" Tab ^C F5 ^Q | {}", app.status_message)
    };
    let clamped = truncate_chars(&help, usize::from(area.width));
    let bar = Paragraph::new(Line::from(Span::styled(
        clamped,
        Style::default().fg(Color::White).bg(Color::DarkGray),
    )));
    frame.render_widget(bar, area);
}

pub(crate) fn pane_block(title: &str, focused: bool, badge: Option<&str>) -> Block<'static> {
    let full_title = match (focused, badge) {
        (true, Some(b)) => format!(" *{title} [{b}] "),
        (true, None) => format!(" *{title} "),
        (false, Some(b)) => format!(" {title} [{b}] "),
        (false, None) => format!(" {title} "),
    };
    let (border_type, border_style, title_style) = if focused {
        (
            BorderType::Double,
            Style::default().fg(Color::Cyan),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        (
            BorderType::Plain,
            Style::default().fg(Color::DarkGray),
            Style::default().fg(Color::Gray),
        )
    };

    Block::default()
        .title(Span::styled(full_title, title_style))
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(border_style)
}

pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    if max_chars <= 2 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub(crate) fn compute_scroll_offset(
    total_lines: usize,
    visible_height: usize,
    scroll_from_bottom: usize,
) -> u16 {
    if total_lines <= visible_height {
        return 0;
    }
    let max_scroll = total_lines.saturating_sub(visible_height);
    let offset = max_scroll.saturating_sub(scroll_from_bottom.min(max_scroll));
    u16::try_from(offset).unwrap_or(u16::MAX)
}

pub(crate) fn estimate_wrapped_lines(lines: &[Line<'_>], width: u16) -> usize {
    let w = usize::from(width.max(1));
    lines
        .iter()
        .map(|l| {
            let len = l.width().max(1);
            len.div_ceil(w)
        })
        .sum()
}
