use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::ui::{pane_block, truncate_chars};

pub(crate) fn render_vfs_pane(frame: &mut Frame<'_>, area: Rect, app: &App, focused: bool) {
    let mount_count = app.vfs.mount_entries.len();
    let badge_owned = if mount_count > 0 {
        Some(format!("{mount_count} mounts"))
    } else {
        None
    };

    let block = pane_block("[3] VFS Explorer", focused, badge_owned.as_deref());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    if inner.height <= 3 {
        let mut lines = Vec::new();
        let tree_summary = if app.vfs.tree.is_empty() {
            String::from("VFS: /workspace /home /tmp")
        } else if let Some(sel) = app.vfs.tree.get(app.vfs.selected_index) {
            format!("VFS: {} ({} items)", sel.path, app.vfs.tree.len())
        } else {
            format!("VFS: {} items", app.vfs.tree.len())
        };
        lines.push(Line::from(Span::styled(
            truncate_chars(&tree_summary, usize::from(inner.width)),
            Style::default().fg(Color::White),
        )));
        let mount_line = if let Some(first) = app.vfs.mount_entries.first() {
            let mode = if first.readonly { "ro" } else { "rw" };
            format!("Mounts({mount_count}): {} [{mode}]", first.path)
        } else {
            String::from("Mounts: /proc/mounts ready")
        };
        lines.push(Line::from(Span::styled(
            truncate_chars(&mount_line, usize::from(inner.width)),
            Style::default().fg(Color::Cyan),
        )));
        frame.render_widget(Paragraph::new(lines), inner);
        return;
    }

    let tree_height = (inner.height / 2).max(2);
    let detail_height = inner.height.saturating_sub(tree_height);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(tree_height),
            Constraint::Length(detail_height),
        ])
        .split(inner);

    render_tree(frame, chunks[0], app, focused);
    render_inspector(frame, chunks[1], app);
}

fn render_tree(frame: &mut Frame<'_>, area: Rect, app: &App, focused: bool) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let visible = usize::from(area.height);
    let total = app.vfs.tree.len();
    let start = if total > visible {
        app.vfs
            .selected_index
            .saturating_sub(visible / 2)
            .min(total.saturating_sub(visible))
    } else {
        0
    };

    let mut lines = Vec::new();
    for (idx, item) in app.vfs.tree.iter().enumerate().skip(start).take(visible) {
        let indent = "  ".repeat(item.depth.min(4));
        let marker = if item.is_dir {
            if item.expanded { "v " } else { "> " }
        } else {
            "  "
        };
        let type_tag = if item.is_dir { "[D]" } else { "[F]" };
        let perm = if item.readonly { "ro" } else { "rw" };
        let size_suffix = if item.is_dir {
            format!(" [{perm}]")
        } else {
            format!(" ({} B, {perm})", item.size)
        };
        let raw = format!("{indent}{marker}{type_tag} {}{size_suffix}", item.label);
        let text = truncate_chars(&raw, usize::from(area.width));
        let is_selected = focused && idx == app.vfs.selected_index;
        let style = if is_selected {
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else if item.is_dir {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };
        lines.push(Line::from(Span::styled(text, style)));
    }

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "No VFS entries loaded.",
            Style::default().fg(Color::DarkGray),
        )));
    }

    frame.render_widget(Paragraph::new(lines), area);
}

fn render_inspector(frame: &mut Frame<'_>, area: Rect, app: &App) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let mut lines = Vec::new();
    let header = if let Some(item) = app.vfs.tree.get(app.vfs.selected_index) {
        let perm = if item.readonly { "ro" } else { "rw" };
        let kind = if item.is_dir { "dir" } else { "file" };
        format!(
            "-- {} ({kind}, {}B, {perm}) [F5/r:Refresh] --",
            item.path, item.size
        )
    } else {
        String::from("-- /proc/mounts & VFS Status [F5/r:Refresh] --")
    };
    lines.push(Line::from(Span::styled(
        truncate_chars(&header, usize::from(area.width)),
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    )));

    let max_rows = usize::from(area.height.saturating_sub(1));
    if !app.vfs.selected_preview_lines.is_empty() {
        for preview_line in app.vfs.selected_preview_lines.iter().take(max_rows) {
            lines.push(Line::from(Span::styled(
                truncate_chars(preview_line, usize::from(area.width)),
                Style::default().fg(Color::Gray),
            )));
        }
    } else if !app.vfs.proc_mounts_lines.is_empty() {
        for mount_line in app.vfs.proc_mounts_lines.iter().take(max_rows) {
            let color = if mount_line.contains(" ro,") || mount_line.contains(" ro ") {
                Color::Yellow
            } else {
                Color::Green
            };
            lines.push(Line::from(Span::styled(
                truncate_chars(mount_line, usize::from(area.width)),
                Style::default().fg(color),
            )));
        }
    } else {
        for m in app.vfs.mount_entries.iter().take(max_rows) {
            let mode = if m.readonly { "ro" } else { "rw" };
            lines.push(Line::from(Span::styled(
                truncate_chars(
                    &format!("{} ({}, {mode})", m.path, m.fs_type),
                    usize::from(area.width),
                ),
                Style::default().fg(if m.readonly {
                    Color::Yellow
                } else {
                    Color::Green
                }),
            )));
        }
    }

    frame.render_widget(Paragraph::new(lines), area);
}
