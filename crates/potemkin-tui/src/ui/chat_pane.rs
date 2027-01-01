use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use crate::app::{App, ChatEntry, ChatRoleTag, ToolCallStatus};
use crate::ui::{compute_scroll_offset, estimate_wrapped_lines, pane_block, truncate_chars};

pub(crate) fn render_chat_pane(frame: &mut Frame<'_>, area: Rect, app: &App, focused: bool) {
    let badge = if app.chat.is_busy {
        Some("THINKING")
    } else if app.pending_approval().is_some() {
        Some("APPROVE?")
    } else {
        None
    };

    let block = pane_block("[1] Agent & Chat", focused, badge);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let has_approval = app.pending_approval().is_some();
    let approval_height = if has_approval && inner.height >= 4 {
        2
    } else if has_approval && inner.height >= 3 {
        1
    } else {
        0
    };
    let input_height = 1u16;
    let body_height = inner
        .height
        .saturating_sub(input_height)
        .saturating_sub(approval_height);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(body_height),
            Constraint::Length(approval_height),
            Constraint::Length(input_height),
        ])
        .split(inner);

    if body_height > 0 {
        let mut lines = build_chat_lines(app, usize::from(inner.width));
        if lines.is_empty() {
            lines.push(Line::from(Span::styled(
                format!(
                    "Agent ready ({}). Enter prompt below.",
                    truncate_chars(&app.llm_model_label, 24)
                ),
                Style::default().fg(Color::DarkGray),
            )));
        }

        let total_wrapped = estimate_wrapped_lines(&lines, inner.width);
        let visible_h = usize::from(body_height);
        app.chat
            .last_max_scroll
            .set(Some(total_wrapped.saturating_sub(visible_h)));
        let scroll = compute_scroll_offset(total_wrapped, visible_h, app.chat.scroll_from_bottom);
        let history = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0));
        frame.render_widget(history, chunks[0]);
    } else {
        app.chat.last_max_scroll.set(Some(0));
    }

    if approval_height > 0
        && let Some(approval) = app.pending_approval()
    {
        let mut approval_lines = Vec::new();
        let prompt = truncate_chars(
            &format!("[APPROVE?] {}  [y]es / [n]o", approval.summary),
            usize::from(inner.width),
        );
        approval_lines.push(Line::from(Span::styled(
            prompt,
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )));
        if approval_height > 1 {
            let detail = truncate_chars(&approval.detail, usize::from(inner.width));
            approval_lines.push(Line::from(Span::styled(
                detail,
                Style::default().fg(Color::Yellow),
            )));
        }
        frame.render_widget(Paragraph::new(approval_lines), chunks[1]);
    }

    let cursor = if focused { "_" } else { "" };
    let input_text = truncate_chars(
        &format!("> {}{}", app.chat.input, cursor),
        usize::from(inner.width),
    );
    let input_style = if focused {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Gray)
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(input_text, input_style))),
        chunks[2],
    );
}

fn build_chat_lines(app: &App, max_width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for entry in &app.chat.entries {
        match entry {
            ChatEntry::Message {
                role,
                content,
                streaming,
            } => {
                let (prefix, style) = match role {
                    ChatRoleTag::User => (
                        "[you] ",
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    ChatRoleTag::Assistant => ("[ai] ", Style::default().fg(Color::White)),
                    ChatRoleTag::System => ("[sys] ", Style::default().fg(Color::Yellow)),
                };
                let mut text = content.clone();
                if *streaming {
                    text.push_str("...");
                }
                let mut first = true;
                for raw_line in text.lines() {
                    if first {
                        lines.push(Line::from(vec![
                            Span::styled(prefix, style),
                            Span::styled(raw_line.to_owned(), Style::default().fg(Color::White)),
                        ]));
                        first = false;
                    } else {
                        lines.push(Line::from(Span::styled(
                            format!("      {raw_line}"),
                            Style::default().fg(Color::White),
                        )));
                    }
                }
                if first {
                    lines.push(Line::from(Span::styled(prefix, style)));
                }
            }
            ChatEntry::ToolCard(card) => {
                let (status_label, status_color) = match card.status {
                    ToolCallStatus::PendingApproval => ("PENDING", Color::Yellow),
                    ToolCallStatus::Running => ("RUNNING", Color::Cyan),
                    ToolCallStatus::Succeeded => ("OK", Color::Green),
                    ToolCallStatus::Rejected => ("REJECTED", Color::Magenta),
                    ToolCallStatus::Failed => ("ERR", Color::Red),
                };
                let header = truncate_chars(
                    &format!("+-- tool:{} [{}]", card.tool_name, status_label),
                    max_width,
                );
                lines.push(Line::from(Span::styled(
                    header,
                    Style::default()
                        .fg(status_color)
                        .add_modifier(Modifier::BOLD),
                )));
                let args_line =
                    truncate_chars(&format!("| args: {}", card.args_preview), max_width);
                lines.push(Line::from(Span::styled(
                    args_line,
                    Style::default().fg(Color::DarkGray),
                )));
                if let Some(res) = &card.result_preview {
                    let res_line = truncate_chars(&format!("+-- {res}"), max_width);
                    let res_color = if matches!(
                        card.status,
                        ToolCallStatus::Failed | ToolCallStatus::Rejected
                    ) {
                        Color::Red
                    } else {
                        Color::Gray
                    };
                    lines.push(Line::from(Span::styled(
                        res_line,
                        Style::default().fg(res_color),
                    )));
                }
            }
        }
    }
    lines
}
