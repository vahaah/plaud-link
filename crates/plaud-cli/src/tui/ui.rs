//! Ratatui rendering for the Plaud TUI. No BLE or credential I/O.

use super::format::format_bytes;
use super::state::{AppState, ConnStatus, View};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Gauge, Paragraph, Row, Table, TableState, Wrap,
};
use ratatui::Frame;

const ACCENT: Color = Color::Cyan;
const WARN: Color = Color::Yellow;
const DANGER: Color = Color::Red;
const OK: Color = Color::Green;
const MUTED: Color = Color::DarkGray;

pub fn draw(frame: &mut Frame, state: &AppState) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }
    let chunks = Layout::new(
        Direction::Vertical,
        [
            Constraint::Length(header_height(area.height)),
            Constraint::Min(3),
            Constraint::Length(activity_height(area.height)),
            Constraint::Length(footer_height(area.height)),
        ],
    )
    .split(area);

    draw_header(frame, chunks[0], state);
    match state.view {
        View::DevicePicker | View::Connecting => draw_picker(frame, chunks[1], state),
        View::Dashboard => draw_recordings(frame, chunks[1], state),
    }
    draw_activity(frame, chunks[2], state);
    draw_footer(frame, chunks[3], state);

    if let Some(modal) = &state.modal {
        draw_delete_modal(frame, area, modal.session_id, modal.size);
    }
}

fn header_height(total: u16) -> u16 {
    if total < 12 {
        2
    } else {
        3
    }
}

fn activity_height(total: u16) -> u16 {
    if total < 16 {
        3
    } else {
        6
    }
}

fn footer_height(total: u16) -> u16 {
    if total < 10 {
        1
    } else {
        2
    }
}

fn draw_header(frame: &mut Frame, area: Rect, state: &AppState) {
    let rec_style = if state.recording_active {
        Style::new()
            .fg(Color::Black)
            .bg(DANGER)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::new().fg(OK)
    };
    let conn_style = match state.conn {
        ConnStatus::Connected => Style::new().fg(OK),
        ConnStatus::Error => Style::new().fg(DANGER),
        ConnStatus::Connecting | ConnStatus::Scanning => Style::new().fg(WARN),
        ConnStatus::Disconnected => Style::new().fg(MUTED),
    };
    let title = Line::from(vec![
        Span::styled(
            "plaud-link",
            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::raw(format!("{} · {}", state.model, state.protocol)),
        Span::raw("  "),
        Span::styled(state.recording_label(), rec_style),
        Span::raw("  "),
        Span::styled(state.conn_label(), conn_style),
    ]);
    let out = Line::from(vec![
        Span::styled("out ", Style::new().fg(MUTED)),
        Span::raw(state.out_dir_display()),
        Span::raw("  "),
        Span::styled(
            truncate(&state.banner, area.width.saturating_sub(2) as usize),
            Style::new().fg(WARN),
        ),
    ]);
    let block = Block::default().borders(Borders::BOTTOM);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let lines = if inner.height >= 2 {
        vec![title, out]
    } else {
        vec![title]
    };
    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_picker(frame: &mut Frame, area: Rect, state: &AppState) {
    let header = Row::new(["Name", "Model", "Protocol", "Serial", "RSSI", "ID"])
        .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let rows = state.devices.iter().map(|d| {
        Row::new([
            Cell::from(d.name.clone()),
            Cell::from(d.model.clone()),
            Cell::from(d.protocol.clone()),
            Cell::from(d.serial.clone()),
            Cell::from(d.rssi.clone()),
            Cell::from(d.id.clone()),
        ])
    });
    let widths = picker_widths(area.width);
    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::bordered()
                .title(" Devices ")
                .border_style(Style::new().fg(ACCENT)),
        )
        .row_highlight_style(
            Style::new()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");
    let mut table_state = TableState::default();
    if !state.devices.is_empty() {
        table_state.select(Some(state.device_index.min(state.devices.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut table_state);
}

fn picker_widths(width: u16) -> [Constraint; 6] {
    if width < 80 {
        [
            Constraint::Percentage(18),
            Constraint::Percentage(14),
            Constraint::Percentage(16),
            Constraint::Percentage(14),
            Constraint::Percentage(10),
            Constraint::Percentage(28),
        ]
    } else {
        [
            Constraint::Length(16),
            Constraint::Length(12),
            Constraint::Length(14),
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Min(12),
        ]
    }
}

fn draw_recordings(frame: &mut Frame, area: Rect, state: &AppState) {
    let header = Row::new(["Session ID", "Recorded At", "Size", "Local"])
        .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let rows = state.recordings.iter().map(|r| {
        let local_style = if r.saved {
            Style::new().fg(OK)
        } else {
            Style::new().fg(WARN)
        };
        Row::new([
            Cell::from(r.session_id.to_string()),
            Cell::from(r.recorded_at()),
            Cell::from(r.size_label()),
            Cell::from(r.local_status()).style(local_style),
        ])
    });
    let widths = if area.width < 80 {
        [
            Constraint::Percentage(24),
            Constraint::Percentage(40),
            Constraint::Percentage(16),
            Constraint::Percentage(20),
        ]
    } else {
        [
            Constraint::Length(14),
            Constraint::Length(24),
            Constraint::Length(12),
            Constraint::Min(10),
        ]
    };
    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::bordered()
                .title(" Recordings ")
                .border_style(Style::new().fg(ACCENT)),
        )
        .row_highlight_style(
            Style::new()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");
    let mut table_state = TableState::default();
    if !state.recordings.is_empty() {
        table_state.select(Some(state.recording_index.min(state.recordings.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut table_state);
}

fn draw_activity(frame: &mut Frame, area: Rect, state: &AppState) {
    let block = Block::bordered()
        .title(" Activity ")
        .border_style(Style::new().fg(MUTED));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    if let Some(xfer) = &state.transfer {
        let label = format!(
            "{}  {}  {}  {}%",
            xfer.filename,
            xfer.bytes_label(),
            xfer.throughput_label(),
            xfer.percent()
        );
        let chunks = Layout::new(
            Direction::Vertical,
            [Constraint::Length(1), Constraint::Min(1)],
        )
        .split(inner);
        frame.render_widget(
            Paragraph::new(truncate(&label, chunks[0].width as usize)),
            chunks[0],
        );
        if chunks.len() > 1 && chunks[1].height > 0 {
            let gauge = Gauge::default()
                .gauge_style(Style::new().fg(ACCENT).bg(Color::Black))
                .ratio(xfer.gauge_ratio())
                .label(format!("{}%", xfer.percent()));
            frame.render_widget(gauge, chunks[1]);
        }
        return;
    }
    let lines: Vec<Line> = state
        .logs
        .iter()
        .rev()
        .take(inner.height as usize)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|l| Line::from(truncate(l, inner.width as usize)))
        .collect();
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn draw_footer(frame: &mut Frame, area: Rect, state: &AppState) {
    let hints = match state.view {
        View::DevicePicker | View::Connecting => "↑/↓ navigate · Enter connect · s rescan · q quit",
        View::Dashboard => {
            "↑/↓ navigate · Enter/p pull · a pull new · r refresh · d delete · b devices · q quit"
        }
    };
    let text = if area.width < 80 {
        match state.view {
            View::Dashboard => "↑↓ · p pull · a new · r · d · b · q",
            _ => "↑↓ · Enter · s scan · q",
        }
    } else {
        hints
    };
    frame.render_widget(Paragraph::new(text).style(Style::new().fg(MUTED)), area);
}

fn draw_delete_modal(frame: &mut Frame, area: Rect, session_id: u32, size: u32) {
    let popup = centered(area, 60, 30);
    frame.render_widget(Clear, popup);
    let body = format!(
        "Delete session {session_id} ({}) from the device?\nThis cannot be undone.\n\ny confirm    n/Esc cancel",
        format_bytes(size as u64)
    );
    let widget = Paragraph::new(body).wrap(Wrap { trim: true }).block(
        Block::bordered()
            .title(" Confirm delete ")
            .border_style(Style::new().fg(DANGER).add_modifier(Modifier::BOLD)),
    );
    frame.render_widget(widget, popup);
}

fn centered(area: Rect, pct_x: u16, pct_y: u16) -> Rect {
    let width = area
        .width
        .saturating_mul(pct_x)
        .saturating_div(100)
        .max(20)
        .min(area.width);
    let height = area
        .height
        .saturating_mul(pct_y)
        .saturating_div(100)
        .max(7)
        .min(area.height);
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(height) / 2;
    Rect {
        x,
        y,
        width,
        height,
    }
}

fn truncate(text: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max {
        text.to_string()
    } else if max <= 1 {
        "…".into()
    } else {
        let mut out: String = text.chars().take(max - 1).collect();
        out.push('…');
        out
    }
}

pub fn buffer_text(buf: &ratatui::buffer::Buffer) -> String {
    let area = buf.area;
    let mut out = String::new();
    for y in 0..area.height {
        for x in 0..area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}
