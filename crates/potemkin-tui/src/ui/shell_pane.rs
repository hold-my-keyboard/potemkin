use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use crate::app::{App, ShellLineKind};
use crate::ui::{compute_scroll_offset, estimate_wrapped_lines, pane_block, truncate_chars};

pub(crate) fn render_shell_pane(frame: &mut Frame<'_>, area: Rect, app: &App, focused: bool) {
    let badge = if app.shell.is_running {
        Some("RUNNING ^C")
    } else {
        None
    };

    let block = pane_block("[2] Sandbox Shell", focused, badge);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let input_height = 1u16;
    let body_height = inner.height.saturating_sub(input_height);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(body_height),
            Constraint::Length(input_height),
        ])
        .split(inner);

    if body_height > 0 {
        let mut lines: Vec<Line<'static>> = app
            .shell
            .lines
            .iter()
            .map(|entry| {
                let style = match entry.kind {
                    ShellLineKind::Command => Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                    ShellLineKind::Stdout => Style::default().fg(Color::White),
                    ShellLineKind::Stderr => Style::default().fg(Color::LightRed),
                    ShellLineKind::ExitOk => Style::default().fg(Color::Green),
                    ShellLineKind::ExitErr | ShellLineKind::Cancelled => {
                        Style::default().fg(Color::Yellow)
                    }
                    ShellLineKind::Info => Style::default().fg(Color::DarkGray),
                };
                Line::from(Span::styled(entry.text.clone(), style))
            })
            .collect();

        if lines.is_empty() {
            lines.push(Line::from(Span::styled(
                "Shell ready. Type command & Enter (^C cancels).",
                Style::default().fg(Color::DarkGray),
            )));
        }

        let total_wrapped = estimate_wrapped_lines(&lines, inner.width);
        let visible_h = usize::from(body_height);
        app.shell
            .last_max_scroll
            .set(Some(total_wrapped.saturating_sub(visible_h)));
        let scroll = compute_scroll_offset(total_wrapped, visible_h, app.shell.scroll_from_bottom);
        let output = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0));
        frame.render_widget(output, chunks[0]);
    } else {
        app.shell.last_max_scroll.set(Some(0));
    }

    let cursor = if focused { "_" } else { "" };
    let prompt_prefix = if inner.width >= 32 {
        format!("{}:{} $ ", app.user_label, app.shell.cwd)
    } else {
        "$ ".to_owned()
    };
    let prompt = truncate_chars(
        &format!("{prompt_prefix}{}{cursor}", app.shell.input),
        usize::from(inner.width),
    );
    let prompt_style = if focused {
        Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Gray)
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(prompt, prompt_style))),
        chunks[1],
    );
}
