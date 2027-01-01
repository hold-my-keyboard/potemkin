use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Gauge, Paragraph, Wrap};

use crate::app::{App, AuditOutcomeTag};
use crate::ui::{compute_scroll_offset, estimate_wrapped_lines, pane_block, truncate_chars};

pub(crate) fn render_audit_pane(frame: &mut Frame<'_>, area: Rect, app: &App, focused: bool) {
    let denied_count = app
        .audit
        .entries
        .iter()
        .filter(|e| {
            matches!(
                e.outcome,
                AuditOutcomeTag::Denied | AuditOutcomeTag::QuotaExceeded
            )
        })
        .count();
    let badge_owned = if denied_count > 0 {
        Some(format!("DENY:{denied_count}"))
    } else {
        None
    };

    let block = pane_block("[4] Security & Net Audit", focused, badge_owned.as_deref());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let tel = &app.audit.telemetry;
    let mem_total = tel.mem_total_bytes.max(1);
    let mem_ratio = (tel.mem_used_bytes as f64 / mem_total as f64).clamp(0.0, 1.0);
    let proc_max = tel.max_processes.max(1);
    let proc_ratio = (tel.active_processes as f64 / proc_max as f64).clamp(0.0, 1.0);

    if inner.height <= 4 {
        app.audit.last_max_scroll.set(Some(0));
        let mut lines = Vec::new();
        let mem_used_mb = tel.mem_used_bytes / (1024 * 1024);
        let mem_tot_mb = mem_total / (1024 * 1024);
        let summary = truncate_chars(
            &format!(
                "Mem:{mem_used_mb}/{mem_tot_mb}M P:{}/{} TX:{} RX:{}",
                tel.active_processes, tel.max_processes, tel.tx_bytes, tel.rx_bytes
            ),
            usize::from(inner.width),
        );
        lines.push(Line::from(Span::styled(
            summary,
            Style::default().fg(Color::Cyan),
        )));

        if let Some(last) = app.audit.entries.last() {
            let (tag, color) = outcome_tag_style(last.outcome);
            let line = truncate_chars(
                &format!("[{tag}] {}", last.summary),
                usize::from(inner.width),
            );
            lines.push(Line::from(Span::styled(line, Style::default().fg(color))));
        } else {
            lines.push(Line::from(Span::styled(
                truncate_chars("Net/Bridge audit: 0 events", usize::from(inner.width)),
                Style::default().fg(Color::DarkGray),
            )));
        }
        frame.render_widget(Paragraph::new(lines), inner);
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
        ])
        .split(inner);

    let mem_used_mb = tel.mem_used_bytes / (1024 * 1024);
    let mem_tot_mb = mem_total / (1024 * 1024);
    let mem_gauge = Gauge::default()
        .gauge_style(Style::default().fg(Color::Cyan).bg(Color::DarkGray))
        .ratio(mem_ratio)
        .label(truncate_chars(
            &format!("Mem {mem_used_mb}/{mem_tot_mb} MiB"),
            usize::from(inner.width),
        ));
    frame.render_widget(mem_gauge, chunks[0]);

    let proc_gauge = Gauge::default()
        .gauge_style(Style::default().fg(Color::Green).bg(Color::DarkGray))
        .ratio(proc_ratio)
        .label(truncate_chars(
            &format!(
                "Procs {}/{} | CPU:{}",
                tel.active_processes, tel.max_processes, tel.cpu_count
            ),
            usize::from(inner.width),
        ));
    frame.render_widget(proc_gauge, chunks[1]);

    let net_counters = truncate_chars(
        &format!(
            "TX: {} B | RX: {} B | Events: {}",
            tel.tx_bytes,
            tel.rx_bytes,
            app.audit.entries.len()
        ),
        usize::from(inner.width),
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            net_counters,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ))),
        chunks[2],
    );

    let feed_height = usize::from(chunks[3].height);
    let mut lines: Vec<Line<'static>> = app
        .audit
        .entries
        .iter()
        .map(|entry| {
            let (tag, color) = outcome_tag_style(entry.outcome);
            Line::from(vec![
                Span::styled(
                    format!("[{tag}] "),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(entry.summary.clone(), Style::default().fg(Color::White)),
            ])
        })
        .collect();

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "Audit ready: 0 net/bridge events.",
            Style::default().fg(Color::DarkGray),
        )));
    }

    let total_wrapped = estimate_wrapped_lines(&lines, chunks[3].width);
    app.audit
        .last_max_scroll
        .set(Some(total_wrapped.saturating_sub(feed_height)));
    let scroll = compute_scroll_offset(total_wrapped, feed_height, app.audit.scroll_from_bottom);
    let feed = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    frame.render_widget(feed, chunks[3]);
}

fn outcome_tag_style(outcome: AuditOutcomeTag) -> (&'static str, Color) {
    match outcome {
        AuditOutcomeTag::Allowed => ("ALLOW", Color::Green),
        AuditOutcomeTag::Denied => ("DENY", Color::Red),
        AuditOutcomeTag::QuotaExceeded => ("QUOTA", Color::Yellow),
        AuditOutcomeTag::Bridge => ("BRIDGE", Color::Cyan),
        AuditOutcomeTag::Error => ("ERR", Color::Red),
    }
}
