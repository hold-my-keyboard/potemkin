use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph};

use crate::app::VaultModalState;
use crate::ui::truncate_chars;

pub(crate) fn render_vault_modal(frame: &mut Frame<'_>, area: Rect, modal: &VaultModalState) {
    if area.width < 12 || area.height < 5 {
        return;
    }

    let modal_w = area.width.saturating_sub(4).min(64).max(area.width.min(28));
    let modal_h = area
        .height
        .saturating_sub(2)
        .min(10)
        .max(area.height.min(7));
    let popup = centered_rect(modal_w, modal_h, area);

    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(" Vault Unlock Required ")
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(Color::Yellow));

    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let masked: String = "*".repeat(modal.passphrase_len());
    let path_display = truncate_chars(
        &modal.vault_path.display().to_string(),
        usize::from(inner.width.saturating_sub(7)),
    );
    let masked_display = truncate_chars(
        &format!("{masked}_"),
        usize::from(inner.width.saturating_sub(4)),
    );

    let mut lines = Vec::new();
    lines.push(Line::from(vec![
        Span::styled("Vault: ", Style::default().fg(Color::DarkGray)),
        Span::styled(path_display, Style::default().fg(Color::White)),
    ]));
    lines.push(Line::from(Span::styled(
        "Enter passphrase to unlock AEAD vault:",
        Style::default().fg(Color::Cyan),
    )));
    lines.push(Line::from(vec![
        Span::styled("> ", Style::default().fg(Color::Yellow)),
        Span::styled(
            masked_display,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    if let Some(err) = &modal.error {
        let err_text = truncate_chars(err, usize::from(inner.width));
        lines.push(Line::from(Span::styled(
            err_text,
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )));
    } else if inner.height > 4 {
        lines.push(Line::from(""));
    }

    if inner.height >= 5 {
        let hint = truncate_chars(
            "Enter: Unlock  Backspace: Delete  Esc/Ctrl-Q: Quit",
            usize::from(inner.width),
        );
        lines.push(Line::from(Span::styled(
            hint,
            Style::default().fg(Color::DarkGray),
        )));
    }

    let paragraph = Paragraph::new(lines);
    frame.render_widget(paragraph, inner);
}

fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let vert_pad = area.height.saturating_sub(height) / 2;
    let horiz_pad = area.width.saturating_sub(width) / 2;

    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(vert_pad),
            Constraint::Length(height),
            Constraint::Min(0),
        ])
        .split(area);

    let horizontal = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(horiz_pad),
            Constraint::Length(width),
            Constraint::Min(0),
        ])
        .split(vertical[1]);

    horizontal[1]
}
