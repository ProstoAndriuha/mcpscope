mod ui;

use crate::pricing::{ModelPricing, MODELS};
use crate::protocol::{FrameKind, McpEvent};
use crate::session::{replay_over_http, Session};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectorTab {
    Payload,
    Alerts,
    Stats,
}

impl InspectorTab {
    pub fn next(self) -> Self {
        match self {
            InspectorTab::Payload => InspectorTab::Alerts,
            InspectorTab::Alerts => InspectorTab::Stats,
            InspectorTab::Stats => InspectorTab::Payload,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            InspectorTab::Payload => InspectorTab::Stats,
            InspectorTab::Alerts => InspectorTab::Payload,
            InspectorTab::Stats => InspectorTab::Alerts,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineFilter {
    All,
    Tools,
    Errors,
    Alerts,
}

pub struct TuiConfig {
    pub mode_label: String,
    pub model_id: String,
    pub replay_http_target: Option<String>,
    pub export_path: String,
}

pub struct App {
    pub session: Session,
    pub mode_label: String,
    pub model_idx: usize,
    pub selected: usize,
    pub detail_scroll: u16,
    pub tab: InspectorTab,
    pub filter: TimelineFilter,
    pub search_query: String,
    pub search_mode: bool,
    pub paused: bool,
    pub show_help: bool,
    pub status_toast: Option<(String, Instant)>,
    pub replay_http_target: Option<String>,
    pub export_path: String,
}

impl App {
    pub fn new(session: Session, config: TuiConfig) -> Self {
        let model_idx = MODELS
            .iter()
            .position(|m| m.id.eq_ignore_ascii_case(&config.model_id))
            .unwrap_or(0);
        Self {
            session,
            mode_label: config.mode_label,
            model_idx,
            selected: 0,
            detail_scroll: 0,
            tab: InspectorTab::Payload,
            filter: TimelineFilter::All,
            search_query: String::new(),
            search_mode: false,
            paused: false,
            show_help: false,
            status_toast: None,
            replay_http_target: config.replay_http_target,
            export_path: config.export_path,
        }
    }

    pub fn current_model(&self) -> &'static ModelPricing {
        &MODELS[self.model_idx % MODELS.len()]
    }

    pub fn cycle_model(&mut self) {
        self.model_idx = (self.model_idx + 1) % MODELS.len();
        self.set_toast(format!(
            "Pricing model switched to {} (${:.2}/${:.2} per 1M)",
            self.current_model().display_name,
            self.current_model().input_per_million,
            self.current_model().output_per_million
        ));
    }

    pub fn set_toast(&mut self, msg: String) {
        self.status_toast = Some((msg, Instant::now()));
    }

    pub fn active_toast(&self) -> Option<&str> {
        self.status_toast.as_ref().and_then(|(msg, ts)| {
            if ts.elapsed() < Duration::from_secs(5) {
                Some(msg.as_str())
            } else {
                None
            }
        })
    }

    pub fn filtered_indices(&self) -> Vec<usize> {
        let q = self.search_query.to_ascii_lowercase();
        self.session
            .events
            .iter()
            .enumerate()
            .filter(|(_, ev)| {
                let kind_ok = match self.filter {
                    TimelineFilter::All => true,
                    TimelineFilter::Tools => ev.method.starts_with("tools/"),
                    TimelineFilter::Errors => ev.is_error,
                    TimelineFilter::Alerts => !self.session.findings_for_event(ev.seq).is_empty(),
                };
                if !kind_ok {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                ev.display_method().to_ascii_lowercase().contains(&q)
                    || ev
                        .rpc_id
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&q)
                    || ev.payload.to_string().to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn selected_event(&self) -> Option<&McpEvent> {
        let indices = self.filtered_indices();
        indices
            .get(self.selected)
            .and_then(|&idx| self.session.events.get(idx))
    }

    pub fn clamp_selection(&mut self) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
    }
}

/// Runs the interactive ratatui terminal UI until the user exits (`q` or `Ctrl+C`).
pub async fn run_tui(
    initial_session: Session,
    mut event_rx: Option<UnboundedReceiver<McpEvent>>,
    config: TuiConfig,
) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(initial_session, config);
    let (replay_tx, mut replay_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    let result = loop {
        // Drain incoming live events
        if !app.paused {
            if let Some(rx) = event_rx.as_mut() {
                while let Ok(ev) = rx.try_recv() {
                    let was_at_end = {
                        let len = app.filtered_indices().len();
                        len == 0 || app.selected + 1 >= len
                    };
                    app.session.push(ev);
                    if was_at_end {
                        let new_len = app.filtered_indices().len();
                        if new_len > 0 {
                            app.selected = new_len - 1;
                        }
                    }
                }
            }
        }

        // Drain async replay completion toasts
        while let Ok(msg) = replay_rx.try_recv() {
            app.set_toast(msg);
        }

        app.clamp_selection();
        terminal.draw(|frame| ui::render(frame, &app))?;

        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                    break Ok(());
                }

                if app.search_mode {
                    match key.code {
                        KeyCode::Esc | KeyCode::Enter => app.search_mode = false,
                        KeyCode::Backspace => {
                            app.search_query.pop();
                            app.selected = 0;
                        }
                        KeyCode::Char(c) => {
                            app.search_query.push(c);
                            app.selected = 0;
                        }
                        _ => {}
                    }
                    continue;
                }

                if app.show_help {
                    match key.code {
                        KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => {
                            app.show_help = false;
                        }
                        _ => {}
                    }
                    continue;
                }

                match key.code {
                    KeyCode::Char('q') => break Ok(()),
                    KeyCode::Char('?') => app.show_help = true,
                    KeyCode::Char('/') => app.search_mode = true,
                    KeyCode::Char('c') => {
                        app.search_query.clear();
                        app.filter = TimelineFilter::All;
                        app.set_toast("Cleared filters".to_string());
                    }
                    KeyCode::Char('1') => {
                        app.filter = TimelineFilter::All;
                        app.selected = 0;
                    }
                    KeyCode::Char('2') => {
                        app.filter = TimelineFilter::Tools;
                        app.selected = 0;
                    }
                    KeyCode::Char('3') => {
                        app.filter = TimelineFilter::Errors;
                        app.selected = 0;
                    }
                    KeyCode::Char('4') => {
                        app.filter = TimelineFilter::Alerts;
                        app.selected = 0;
                    }
                    KeyCode::Tab => {
                        app.tab = app.tab.next();
                        app.detail_scroll = 0;
                    }
                    KeyCode::BackTab => {
                        app.tab = app.tab.prev();
                        app.detail_scroll = 0;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        let len = app.filtered_indices().len();
                        if len > 0 && app.selected + 1 < len {
                            app.selected += 1;
                            app.detail_scroll = 0;
                        }
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        if app.selected > 0 {
                            app.selected -= 1;
                            app.detail_scroll = 0;
                        }
                    }
                    KeyCode::Char('g') => {
                        app.selected = 0;
                        app.detail_scroll = 0;
                    }
                    KeyCode::Char('G') => {
                        let len = app.filtered_indices().len();
                        if len > 0 {
                            app.selected = len - 1;
                            app.detail_scroll = 0;
                        }
                    }
                    KeyCode::Char('J') | KeyCode::PageDown => {
                        app.detail_scroll = app.detail_scroll.saturating_add(6);
                    }
                    KeyCode::Char('K') | KeyCode::PageUp => {
                        app.detail_scroll = app.detail_scroll.saturating_sub(6);
                    }
                    KeyCode::Char('m') => app.cycle_model(),
                    KeyCode::Char('p') => {
                        app.paused = !app.paused;
                        app.set_toast(if app.paused {
                            "Stream paused".to_string()
                        } else {
                            "Stream resumed".to_string()
                        });
                    }
                    KeyCode::Char('e') => match app.session.save_jsonl(&app.export_path) {
                        Ok(()) => app.set_toast(format!("Exported trace to {}", app.export_path)),
                        Err(err) => app.set_toast(format!("Export failed: {err}")),
                    },
                    KeyCode::Char('r') => {
                        if let Some(ev) = app.selected_event().cloned() {
                            if ev.kind != FrameKind::Request {
                                app.set_toast("Select a → REQ frame to replay it".to_string());
                            } else if let Some(target) = app.replay_http_target.clone() {
                                app.set_toast(format!(
                                    "Replaying #{} ({}) -> {}...",
                                    ev.seq,
                                    ev.display_method(),
                                    target
                                ));
                                let tx = replay_tx.clone();
                                tokio::spawn(async move {
                                    match replay_over_http(
                                        &target,
                                        ev.seq,
                                        &ev.display_method(),
                                        &ev.payload,
                                    )
                                    .await
                                    {
                                        Ok(outcome) => {
                                            let _ = tx.send(format!(
                                                "Replay #{} {} in {}ms (ok={})",
                                                outcome.request_seq,
                                                outcome.method,
                                                outcome.latency_ms,
                                                outcome.status_ok
                                            ));
                                        }
                                        Err(err) => {
                                            let _ = tx.send(format!("Replay failed: {err}"));
                                        }
                                    }
                                });
                            } else {
                                app.set_toast(format!(
                                    "Export [e] then run: mcpscope replay {} --seq {} --target <url>",
                                    app.export_path, ev.seq
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    };

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    result
}
