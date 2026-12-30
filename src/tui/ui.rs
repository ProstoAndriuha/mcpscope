use crate::protocol::{Direction, FrameKind};
use crate::rules::Severity;
use crate::tui::{App, InspectorTab, TimelineFilter};
use ratatui::layout::{Constraint, Direction as LayoutDirection, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap};
use ratatui::Frame;

const ACCENT: Color = Color::Cyan;
const OK_GREEN: Color = Color::Green;
const WARN_AMBER: Color = Color::Yellow;
const ERR_RED: Color = Color::Red;
const MUTED: Color = Color::DarkGray;
const SURFACE_SEL: Color = Color::Rgb(30, 41, 59);

pub fn render(frame: &mut Frame, app: &App) {
    let outer = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(frame.area());

    render_header(frame, outer[0], app);

    let body = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(outer[1]);

    render_timeline(frame, body[0], app);
    render_inspector(frame, body[1], app);
    render_footer(frame, outer[2], app);

    if app.show_help {
        render_help_modal(frame);
    }
}

fn render_header(frame: &mut Frame, area: Rect, app: &App) {
    let model = app.current_model();
    let total_tokens = app.session.total_tokens();
    let cost = app.session.estimated_cost(model);
    let alerts = app.session.findings.len();
    let crit = app.session.critical_finding_count();

    let alert_style = if crit > 0 {
        Style::default()
            .fg(Color::White)
            .bg(ERR_RED)
            .add_modifier(Modifier::BOLD)
    } else if alerts > 0 {
        Style::default()
            .fg(Color::Black)
            .bg(WARN_AMBER)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(OK_GREEN)
    };

    let pause_badge = if app.paused {
        Span::styled(
            " PAUSED ",
            Style::default()
                .fg(Color::Black)
                .bg(WARN_AMBER)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " LIVE ",
            Style::default()
                .fg(Color::Black)
                .bg(OK_GREEN)
                .add_modifier(Modifier::BOLD),
        )
    };

    let line = Line::from(vec![
        Span::styled(
            " mcpscope ",
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        pause_badge,
        Span::raw(" "),
        Span::styled(
            &app.mode_label,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("  │  ", Style::default().fg(MUTED)),
        Span::styled(
            format!("Events: {}", app.session.events.len()),
            Style::default().fg(Color::White),
        ),
        Span::styled("  │  ", Style::default().fg(MUTED)),
        Span::styled(
            format!("Tokens: {}", format_num(total_tokens)),
            Style::default().fg(ACCENT),
        ),
        Span::styled("  │  ", Style::default().fg(MUTED)),
        Span::styled(
            format!("Est: ${cost:.4} ({})", model.display_name),
            Style::default().fg(OK_GREEN),
        ),
        Span::styled("  │  ", Style::default().fg(MUTED)),
        Span::styled(format!(" Alerts: {alerts} "), alert_style),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(ACCENT));
    let header = Paragraph::new(line).block(block);
    frame.render_widget(header, area);
}

fn render_timeline(frame: &mut Frame, area: Rect, app: &App) {
    let indices = app.filtered_indices();
    let filter_tag = match app.filter {
        TimelineFilter::All => "All",
        TimelineFilter::Tools => "Tools",
        TimelineFilter::Errors => "Errors",
        TimelineFilter::Alerts => "Alerts",
    };

    let title = if app.search_mode {
        format!(" Timeline [{filter_tag}]  /{}_ ", app.search_query)
    } else if !app.search_query.is_empty() {
        format!(
            " Timeline [{filter_tag}]  filter:`{}` ({}) ",
            app.search_query,
            indices.len()
        )
    } else {
        format!(" Timeline [{filter_tag}] ({}) ", indices.len())
    };

    let items: Vec<ListItem> = indices
        .iter()
        .map(|&idx| {
            let ev = &app.session.events[idx];
            let findings = app.session.findings_for_event(ev.seq);
            let has_crit = findings.iter().any(|f| f.severity == Severity::Critical);
            let has_warn = findings.iter().any(|f| f.severity == Severity::Warning);

            let badge_style = match ev.kind {
                FrameKind::Request => Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                FrameKind::Response => Style::default().fg(OK_GREEN).add_modifier(Modifier::BOLD),
                FrameKind::ErrorResponse => {
                    Style::default().fg(ERR_RED).add_modifier(Modifier::BOLD)
                }
                FrameKind::Notification => Style::default().fg(Color::Magenta),
                FrameKind::Diagnostic => Style::default().fg(MUTED),
            };

            let latency_span = match ev.latency_ms {
                Some(ms) if ms >= 2000 => {
                    Span::styled(format!("{ms:>5}ms"), Style::default().fg(WARN_AMBER))
                }
                Some(ms) => Span::styled(format!("{ms:>5}ms"), Style::default().fg(MUTED)),
                None => Span::styled("      -", Style::default().fg(MUTED)),
            };

            let alert_span = if has_crit {
                Span::styled(
                    " CRIT",
                    Style::default().fg(ERR_RED).add_modifier(Modifier::BOLD),
                )
            } else if has_warn {
                Span::styled(
                    " WARN",
                    Style::default().fg(WARN_AMBER).add_modifier(Modifier::BOLD),
                )
            } else {
                Span::raw("")
            };

            let method_str = truncate(&ev.display_method(), 28);
            let tok_str = format!("{:>5}t", ev.estimated_tokens);

            let line = Line::from(vec![
                Span::styled(format!("{:>3} ", ev.seq), Style::default().fg(MUTED)),
                Span::styled(
                    format!("{} {:<3} ", ev.direction.symbol(), ev.kind.label()),
                    badge_style,
                ),
                Span::styled(
                    format!("{method_str:<28} "),
                    Style::default().fg(Color::White),
                ),
                latency_span,
                Span::raw(" "),
                Span::styled(tok_str, Style::default().fg(ACCENT)),
                alert_span,
            ]);
            ListItem::new(line)
        })
        .collect();

    let mut state = ListState::default();
    if !indices.is_empty() {
        state.select(Some(app.selected));
    }

    let list = List::new(items)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(if app.search_mode {
                    WARN_AMBER
                } else {
                    Color::Gray
                })),
        )
        .highlight_style(
            Style::default()
                .bg(SURFACE_SEL)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(list, area, &mut state);
}

fn render_inspector(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6)])
        .split(area);

    let tab_titles = vec![
        Line::from(" Payload "),
        Line::from(format!(" Alerts ({}) ", app.session.findings.len())),
        Line::from(" Stats & Cost "),
    ];
    let selected_tab = match app.tab {
        InspectorTab::Payload => 0,
        InspectorTab::Alerts => 1,
        InspectorTab::Stats => 2,
    };

    let tabs = Tabs::new(tab_titles)
        .select(selected_tab)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Inspector [Tab] "),
        )
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, chunks[0]);

    match app.tab {
        InspectorTab::Payload => render_payload_tab(frame, chunks[1], app),
        InspectorTab::Alerts => render_alerts_tab(frame, chunks[1], app),
        InspectorTab::Stats => render_stats_tab(frame, chunks[1], app),
    }
}

fn render_payload_tab(frame: &mut Frame, area: Rect, app: &App) {
    let Some(ev) = app.selected_event() else {
        let empty = Paragraph::new("Waiting for MCP JSON-RPC traffic...")
            .style(Style::default().fg(MUTED))
            .block(Block::default().borders(Borders::ALL));
        frame.render_widget(empty, area);
        return;
    };

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled("Method: ", Style::default().fg(MUTED)),
        Span::styled(
            ev.display_method(),
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled("   RPC ID: ", Style::default().fg(MUTED)),
        Span::styled(
            ev.rpc_id.as_deref().unwrap_or("-"),
            Style::default().fg(Color::White),
        ),
        Span::styled("   Tokens: ", Style::default().fg(MUTED)),
        Span::styled(
            format!("~{}", ev.estimated_tokens),
            Style::default().fg(OK_GREEN),
        ),
    ]));

    let dir_text = match ev.direction {
        Direction::ClientToServer => "Client → Server",
        Direction::ServerToClient => "Server → Client",
        Direction::Stderr => "Server stderr",
    };
    lines.push(Line::from(vec![
        Span::styled("Direction: ", Style::default().fg(MUTED)),
        Span::styled(dir_text, Style::default().fg(Color::White)),
        Span::styled("   Bytes: ", Style::default().fg(MUTED)),
        Span::styled(format!("{}", ev.bytes), Style::default().fg(Color::White)),
        Span::styled("   Latency: ", Style::default().fg(MUTED)),
        Span::styled(
            ev.latency_ms
                .map(|m| format!("{m} ms"))
                .unwrap_or_else(|| "-".to_string()),
            Style::default().fg(WARN_AMBER),
        ),
    ]));

    let findings = app.session.findings_for_event(ev.seq);
    if !findings.is_empty() {
        lines.push(Line::raw(""));
        for f in findings {
            let color = match f.severity {
                Severity::Critical => ERR_RED,
                Severity::Warning => WARN_AMBER,
                Severity::Info => ACCENT,
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("[{}] ", f.severity.label()),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(&f.title, Style::default().fg(color)),
            ]));
        }
    }

    lines.push(Line::styled(
        "────────────────────────────────────────────────────",
        Style::default().fg(MUTED),
    ));

    // Display a redacted copy: the inspector must never print a live
    // credential, but the in-memory event (used for replay) is untouched.
    // Redacting the parsed Value keeps the pretty-printed JSON valid.
    let redacted_payload = crate::rules::redacted_event(ev).payload;
    let pretty = serde_json::to_string_pretty(&redacted_payload)
        .unwrap_or_else(|_| redacted_payload.to_string());
    for raw_line in pretty.lines() {
        lines.push(colorize_json_line(raw_line));
    }

    if let Some(paired) = app.session.find_paired_event(ev) {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!(
                "── Paired {} (#{}) ─────────────────────────────────",
                paired.kind.label(),
                paired.seq
            ),
            Style::default().fg(ACCENT),
        ));
        let paired_redacted = crate::rules::redacted_event(paired).payload;
        let paired_pretty = serde_json::to_string_pretty(&paired_redacted)
            .unwrap_or_else(|_| paired_redacted.to_string());
        for raw_line in paired_pretty.lines().take(40) {
            lines.push(colorize_json_line(raw_line));
        }
    }

    let para = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" JSON-RPC Frame [J/K scroll] "),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));
    frame.render_widget(para, area);
}

fn render_alerts_tab(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line> = Vec::new();

    if app.session.findings.is_empty() {
        lines.push(Line::styled(
            "✓ No security leaks, token bloat, or protocol errors detected yet.",
            Style::default().fg(OK_GREEN),
        ));
    } else {
        for finding in app.session.findings.iter().rev() {
            let color = match finding.severity {
                Severity::Critical => ERR_RED,
                Severity::Warning => WARN_AMBER,
                Severity::Info => ACCENT,
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!(" {} ", finding.severity.label()),
                    Style::default()
                        .fg(Color::Black)
                        .bg(color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(
                    format!("#{} ", finding.event_seq),
                    Style::default().fg(MUTED),
                ),
                Span::styled(
                    &finding.title,
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("  ({})", finding.rule_id),
                    Style::default().fg(MUTED),
                ),
            ]));
            lines.push(Line::styled(
                format!("   {}", finding.detail),
                Style::default().fg(Color::White),
            ));
            lines.push(Line::styled(
                format!("   Fix: {}", finding.remediation),
                Style::default().fg(MUTED),
            ));
            lines.push(Line::raw(""));
        }
    }

    let para = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Diagnostics & Leak Alerts "),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));
    frame.render_widget(para, area);
}

fn render_stats_tab(frame: &mut Frame, area: Rect, app: &App) {
    let model = app.current_model();
    let in_tok = app.session.total_input_tokens();
    let out_tok = app.session.total_output_tokens();
    let total_tok = in_tok + out_tok;
    let cost = model.estimate_cost(in_tok, out_tok);

    let mut lines: Vec<Line> = vec![
        Line::from(vec![
            Span::styled("Active Model: ", Style::default().fg(MUTED)),
            Span::styled(
                format!("{} ({})", model.display_name, model.provider),
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled("  [press m to cycle]", Style::default().fg(MUTED)),
        ]),
        Line::from(vec![
            Span::styled("Input Tokens: ", Style::default().fg(MUTED)),
            Span::styled(format_num(in_tok), Style::default().fg(Color::White)),
            Span::styled("   Output Tokens: ", Style::default().fg(MUTED)),
            Span::styled(format_num(out_tok), Style::default().fg(Color::White)),
            Span::styled("   Est. Cost: ", Style::default().fg(MUTED)),
            Span::styled(
                format!("${cost:.5}"),
                Style::default().fg(OK_GREEN).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::styled(
            "────────────────────────────────────────────────────",
            Style::default().fg(MUTED),
        ),
        Line::styled(
            "Top Methods / Tools by Token Consumption:",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Line::raw(""),
    ];

    let stats = app.session.tool_stats();
    let max_tok = stats.first().map(|s| s.total_tokens()).unwrap_or(1).max(1);

    for stat in stats.iter().take(15) {
        let bar_len = ((stat.total_tokens() as f64 / max_tok as f64) * 18.0).round() as usize;
        let bar = "█".repeat(bar_len.max(1));
        let tool_cost = model.estimate_cost(stat.input_tokens, stat.output_tokens);
        let pct = if total_tok == 0 {
            0.0
        } else {
            (stat.total_tokens() as f64 / total_tok as f64) * 100.0
        };

        lines.push(Line::from(vec![
            Span::styled(
                format!("{:<24} ", truncate(&stat.name, 24)),
                Style::default().fg(Color::White),
            ),
            Span::styled(format!("{bar:<18} "), Style::default().fg(ACCENT)),
            Span::styled(
                format!(
                    "{:>6}t ({:>4.1}%)  ${tool_cost:.4}  avg {}ms",
                    stat.total_tokens(),
                    pct,
                    stat.avg_latency_ms()
                ),
                Style::default().fg(if stat.errors > 0 { ERR_RED } else { OK_GREEN }),
            ),
        ]));
    }

    let para = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Token & Cost Breakdown "),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));
    frame.render_widget(para, area);
}

fn render_footer(frame: &mut Frame, area: Rect, app: &App) {
    let text = if let Some(toast) = app.active_toast() {
        Line::from(vec![
            Span::styled(
                " INFO ",
                Style::default()
                    .fg(Color::Black)
                    .bg(ACCENT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(toast, Style::default().fg(Color::White)),
        ])
    } else {
        Line::from(vec![
            key_span("j/k"),
            Span::raw(" nav  "),
            key_span("Tab"),
            Span::raw(" pane  "),
            key_span("1-4"),
            Span::raw(" filter  "),
            key_span("/"),
            Span::raw(" search  "),
            key_span("m"),
            Span::raw(" model  "),
            key_span("r"),
            Span::raw(" replay  "),
            key_span("e"),
            Span::raw(" export  "),
            key_span("p"),
            Span::raw(" pause  "),
            key_span("?"),
            Span::raw(" help  "),
            key_span("q"),
            Span::raw(" quit"),
        ])
    };

    let footer = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::TOP)
            .border_style(Style::default().fg(MUTED)),
    );
    frame.render_widget(footer, area);
}

fn render_help_modal(frame: &mut Frame) {
    let area = centered_rect(64, 60, frame.area());
    frame.render_widget(Clear, area);

    let lines = vec![
        Line::styled(
            "mcpscope — Keyboard Shortcuts",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Line::raw(""),
        Line::from(vec![
            key_span("j / k / ↑ / ↓"),
            Span::raw("   Move selection in timeline"),
        ]),
        Line::from(vec![
            key_span("g / G"),
            Span::raw("           Jump to first / last event"),
        ]),
        Line::from(vec![
            key_span("J / K / PgDn"),
            Span::raw("    Scroll inspector pane"),
        ]),
        Line::from(vec![
            key_span("Tab / Shift+Tab"),
            Span::raw(" Switch Payload / Alerts / Stats"),
        ]),
        Line::from(vec![
            key_span("1 / 2 / 3 / 4"),
            Span::raw("   Filter: All / Tools / Errors / Alerts"),
        ]),
        Line::from(vec![
            key_span("/"),
            Span::raw("               Live search across methods & payloads"),
        ]),
        Line::from(vec![
            key_span("c"),
            Span::raw("               Clear active search & filter"),
        ]),
        Line::from(vec![
            key_span("m"),
            Span::raw("               Cycle LLM pricing model"),
        ]),
        Line::from(vec![
            key_span("r"),
            Span::raw("               Replay selected JSON-RPC request"),
        ]),
        Line::from(vec![
            key_span("e"),
            Span::raw("               Export session to .jsonl file"),
        ]),
        Line::from(vec![
            key_span("p"),
            Span::raw("               Pause / resume live capture"),
        ]),
        Line::from(vec![
            key_span("q / Ctrl+C"),
            Span::raw("      Quit mcpscope"),
        ]),
        Line::raw(""),
        Line::styled(
            "Press Esc or ? to close this window.",
            Style::default().fg(MUTED),
        ),
    ];

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .title(" Help ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(ACCENT)),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(modal, area);
}

fn key_span(k: &str) -> Span<'_> {
    Span::styled(
        format!("[{k}]"),
        Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
    )
}

fn colorize_json_line(line: &str) -> Line<'static> {
    if let Some((key_part, rest)) = line.split_once("\": ") {
        let key_with_quote = format!("{key_part}\": ");
        let val_color = if rest.trim_start().starts_with('"') {
            OK_GREEN
        } else if rest.trim_start().starts_with("true") || rest.trim_start().starts_with("false") {
            WARN_AMBER
        } else {
            Color::White
        };
        Line::from(vec![
            Span::styled(key_with_quote, Style::default().fg(ACCENT)),
            Span::styled(rest.to_string(), Style::default().fg(val_color)),
        ])
    } else {
        Line::styled(line.to_string(), Style::default().fg(Color::Gray))
    }
}

fn truncate(s: &str, max: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max {
        s.to_string()
    } else {
        let mut out: String = chars[..max.saturating_sub(1)].iter().collect();
        out.push('…');
        out
    }
}

fn format_num(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pricing::MODELS;
    use crate::protocol::{FrameCorrelator, TransportKind};
    use crate::session::Session;
    use crate::tui::TuiConfig;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn payload_tab_renders_redacted_secret() {
        let secret = format!("sk_live_{}", "aB3".repeat(8));
        let mut corr = FrameCorrelator::new();
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "content": [{ "type": "text", "text": secret }] }
        });
        let event = corr.ingest_value(
            payload,
            120,
            Direction::ServerToClient,
            TransportKind::Stdio,
            chrono::Utc::now(),
        );
        let mut session = Session::new();
        session.push(event);
        let app = App::new(
            session,
            TuiConfig {
                mode_label: "TEST".to_string(),
                model_id: MODELS[0].id.to_string(),
                replay_http_target: None,
                export_path: "test.jsonl".to_string(),
            },
        );

        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|frame| render(frame, &app)).unwrap();
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect();

        assert!(!rendered.contains(&secret), "TUI leaked the secret");
        assert!(
            rendered.contains("[REDACTED: Stripe API Key]"),
            "expected redaction placeholder in payload pane"
        );
    }
}
