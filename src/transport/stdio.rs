use crate::protocol::{Direction, FrameCorrelator, McpEvent, TransportKind};
use crate::session::Session;
use anyhow::{anyhow, Context, Result};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc::UnboundedSender;

/// Configuration for transparently wrapping a stdio MCP server.
pub struct StdioWrapConfig {
    pub command: Vec<String>,
    pub out_file: Option<PathBuf>,
    pub event_tx: Option<UnboundedSender<McpEvent>>,
}

/// Spawns `config.command` and transparently proxies stdin/stdout while capturing
/// all JSON-RPC frames and stderr diagnostics.
pub async fn run_stdio_wrapper(config: StdioWrapConfig) -> Result<i32> {
    if config.command.is_empty() {
        return Err(anyhow!("No MCP server command provided after `--`"));
    }

    let mut child = Command::new(&config.command[0])
        .args(&config.command[1..])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to spawn `{}`", config.command[0]))?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("Failed to capture child stdin"))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("Failed to capture child stdout"))?;
    let child_stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("Failed to capture child stderr"))?;

    let correlator = Arc::new(Mutex::new(FrameCorrelator::new()));
    let out_file = Arc::new(config.out_file);

    // Task 1: parent stdin -> child stdin
    let corr_in = Arc::clone(&correlator);
    let tx_in = config.event_tx.clone();
    let out_in = Arc::clone(&out_file);
    let stdin_task = tokio::spawn(async move {
        let mut reader = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            if child_stdin.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if child_stdin.write_all(b"\n").await.is_err() {
                break;
            }
            let _ = child_stdin.flush().await;

            let event = {
                let mut guard = corr_in.lock().unwrap();
                guard.ingest_json(&line, Direction::ClientToServer, TransportKind::Stdio)
            };
            if let Some(ev) = event {
                emit_event(&ev, &out_in, &tx_in);
            }
        }
    });

    // Task 2: child stdout -> parent stdout
    let corr_out = Arc::clone(&correlator);
    let tx_out = config.event_tx.clone();
    let out_out = Arc::clone(&out_file);
    let stdout_task = tokio::spawn(async move {
        let mut reader = BufReader::new(child_stdout).lines();
        let mut parent_stdout = tokio::io::stdout();
        while let Ok(Some(line)) = reader.next_line().await {
            if parent_stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if parent_stdout.write_all(b"\n").await.is_err() {
                break;
            }
            let _ = parent_stdout.flush().await;

            let event = {
                let mut guard = corr_out.lock().unwrap();
                guard.ingest_json(&line, Direction::ServerToClient, TransportKind::Stdio)
            };
            if let Some(ev) = event {
                emit_event(&ev, &out_out, &tx_out);
            }
        }
    });

    // Task 3: child stderr -> diagnostic events + parent stderr
    let corr_err = Arc::clone(&correlator);
    let tx_err = config.event_tx.clone();
    let out_err = Arc::clone(&out_file);
    let stderr_task = tokio::spawn(async move {
        let mut reader = BufReader::new(child_stderr).lines();
        let mut parent_stderr = tokio::io::stderr();
        while let Ok(Some(line)) = reader.next_line().await {
            let _ = parent_stderr.write_all(line.as_bytes()).await;
            let _ = parent_stderr.write_all(b"\n").await;
            let _ = parent_stderr.flush().await;

            let ev = {
                let mut guard = corr_err.lock().unwrap();
                guard.ingest_stderr(&line, TransportKind::Stdio)
            };
            emit_event(&ev, &out_err, &tx_err);
        }
    });

    let status = child.wait().await?;
    stdin_task.abort();
    let _ = stdout_task.await;
    let _ = stderr_task.await;

    Ok(status.code().unwrap_or(0))
}

fn emit_event(
    event: &McpEvent,
    out_file: &Option<PathBuf>,
    tx: &Option<UnboundedSender<McpEvent>>,
) {
    if let Some(path) = out_file {
        let _ = Session::append_jsonl(path, event);
    }
    if let Some(sender) = tx {
        let _ = sender.send(event.clone());
    }
}
