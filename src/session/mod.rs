use crate::config::{self, Config};
use crate::pricing::ModelPricing;
use crate::protocol::{Direction, FrameKind, McpEvent};
use crate::rules::{redacted_event, Finding, RuleEngine, Severity};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::process::Command;

/// Aggregated statistics for a single MCP method / tool.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolStat {
    pub name: String,
    pub calls: usize,
    pub errors: usize,
    pub input_tokens: usize,
    pub output_tokens: usize,
    pub total_latency_ms: u64,
    pub latency_samples: usize,
}

impl ToolStat {
    pub fn avg_latency_ms(&self) -> u64 {
        if self.latency_samples == 0 {
            0
        } else {
            self.total_latency_ms / self.latency_samples as u64
        }
    }

    pub fn total_tokens(&self) -> usize {
        self.input_tokens + self.output_tokens
    }
}

/// Complete in-memory debugging session with events and diagnostic findings.
pub struct Session {
    pub events: Vec<McpEvent>,
    pub findings: Vec<Finding>,
    engine: RuleEngine,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        let config = config::load_config(None).unwrap_or_default();
        Self::new_with_config(&config)
    }

    /// Create a session that honors a loaded `mcpscope.toml` config.
    pub fn new_with_config(config: &Config) -> Self {
        Self {
            events: Vec::new(),
            findings: Vec::new(),
            engine: RuleEngine::from_config(config),
        }
    }

    /// Append an event and immediately evaluate all diagnostic rules against it.
    pub fn push(&mut self, event: McpEvent) -> Vec<Finding> {
        let new_findings = self.engine.evaluate(&event);
        self.findings.extend(new_findings.clone());
        self.events.push(event);
        new_findings
    }

    pub fn findings_for_event(&self, seq: u64) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.event_seq == seq)
            .collect()
    }

    pub fn total_input_tokens(&self) -> usize {
        self.events
            .iter()
            .filter(|e| e.direction == Direction::ClientToServer)
            .map(|e| e.estimated_tokens)
            .sum()
    }

    pub fn total_output_tokens(&self) -> usize {
        self.events
            .iter()
            .filter(|e| e.direction == Direction::ServerToClient)
            .map(|e| e.estimated_tokens)
            .sum()
    }

    pub fn total_tokens(&self) -> usize {
        self.total_input_tokens() + self.total_output_tokens()
    }

    pub fn estimated_cost(&self, model: &ModelPricing) -> f64 {
        model.estimate_cost(self.total_input_tokens(), self.total_output_tokens())
    }

    pub fn error_count(&self) -> usize {
        self.events.iter().filter(|e| e.is_error).count()
    }

    pub fn critical_finding_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count()
    }

    pub fn has_secret_leak(&self) -> bool {
        self.findings.iter().any(|f| f.rule_id == "secret-leak")
    }

    /// Compute per-method/tool token and latency breakdown sorted by total tokens descending.
    pub fn tool_stats(&self) -> Vec<ToolStat> {
        let mut map: HashMap<String, ToolStat> = HashMap::new();
        for ev in &self.events {
            if ev.kind == FrameKind::Diagnostic {
                continue;
            }
            let key = ev.display_method();
            let entry = map.entry(key.clone()).or_insert_with(|| ToolStat {
                name: key,
                ..Default::default()
            });
            match ev.direction {
                Direction::ClientToServer => {
                    entry.calls += 1;
                    entry.input_tokens += ev.estimated_tokens;
                }
                Direction::ServerToClient => {
                    entry.output_tokens += ev.estimated_tokens;
                    if ev.is_error {
                        entry.errors += 1;
                    }
                    if let Some(ms) = ev.latency_ms {
                        entry.total_latency_ms += ms;
                        entry.latency_samples += 1;
                    }
                }
                Direction::Stderr => {}
            }
        }
        let mut stats: Vec<ToolStat> = map.into_values().collect();
        stats.sort_by_key(|a| std::cmp::Reverse(a.total_tokens()));
        stats
    }

    /// Find the paired request or response for a given event by JSON-RPC `id`.
    pub fn find_paired_event(&self, event: &McpEvent) -> Option<&McpEvent> {
        let rpc_id = event.rpc_id.as_deref()?;
        self.events.iter().find(|other| {
            other.seq != event.seq
                && other.rpc_id.as_deref() == Some(rpc_id)
                && other.direction != event.direction
        })
    }

    /// Export all events as newline-delimited JSON (`.jsonl`).
    ///
    /// Secrets are redacted before writing (see
    /// [`crate::rules::redacted_event`]) so a shared trace cannot leak
    /// credentials, while each line stays valid JSON with the original
    /// structure. The placeholder still triggers `secret-leak` on load,
    /// so `analyze --fail-on-leak` keeps working on exported traces.
    pub fn save_jsonl(&self, path: impl AsRef<Path>) -> Result<()> {
        let mut file = File::create(path.as_ref())
            .with_context(|| format!("Failed to create {}", path.as_ref().display()))?;
        for ev in &self.events {
            let line = serde_json::to_string(&redacted_event(ev))?;
            writeln!(file, "{line}")?;
        }
        Ok(())
    }

    /// Load a previously recorded `.jsonl` session and re-run all diagnostic rules.
    pub fn load_jsonl(path: impl AsRef<Path>) -> Result<Self> {
        let config = config::load_config(None).unwrap_or_default();
        Self::load_jsonl_with_config(path, &config)
    }

    /// Load a previously recorded `.jsonl` session and re-run all diagnostic rules,
    /// honoring the given config.
    pub fn load_jsonl_with_config(path: impl AsRef<Path>, config: &Config) -> Result<Self> {
        let file = File::open(path.as_ref())
            .with_context(|| format!("Failed to open {}", path.as_ref().display()))?;
        let reader = BufReader::new(file);
        let mut session = Self::new_with_config(config);
        for (idx, line) in reader.lines().enumerate() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let event: McpEvent = serde_json::from_str(trimmed)
                .with_context(|| format!("Invalid JSONL event at line {}", idx + 1))?;
            session.push(event);
        }
        Ok(session)
    }

    /// Append a single event to a `.jsonl` trace file on disk.
    ///
    /// Like [`Self::save_jsonl`], the event is written with secrets
    /// redacted, so proxy/wrap trace files are safe to share or archive.
    pub fn append_jsonl(path: impl AsRef<Path>, event: &McpEvent) -> Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path.as_ref())
            .with_context(|| format!("Failed to open {} for append", path.as_ref().display()))?;
        let line = serde_json::to_string(&redacted_event(event))?;
        writeln!(file, "{line}")?;
        Ok(())
    }
}

/// Result of replaying a captured JSON-RPC request against a target server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayOutcome {
    pub request_seq: u64,
    pub method: String,
    pub target: String,
    pub latency_ms: u64,
    pub status_ok: bool,
    pub response: Value,
}

/// Replay a JSON-RPC request payload over HTTP (Streamable HTTP / JSON-RPC endpoint).
pub async fn replay_over_http(
    target_url: &str,
    request_seq: u64,
    method: &str,
    payload: &Value,
) -> Result<ReplayOutcome> {
    let client = reqwest::Client::new();
    let started = Instant::now();
    let resp = client
        .post(target_url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(payload)
        .send()
        .await
        .with_context(|| format!("HTTP replay request to {target_url} failed"))?;

    let status_ok = resp.status().is_success();
    let body_text = resp.text().await.unwrap_or_default();
    let latency_ms = started.elapsed().as_millis() as u64;

    let response = parse_http_or_sse_response(&body_text);
    Ok(ReplayOutcome {
        request_seq,
        method: method.to_string(),
        target: target_url.to_string(),
        latency_ms,
        status_ok,
        response,
    })
}

/// Replay a JSON-RPC request payload against a stdio MCP server command.
pub async fn replay_over_stdio(
    command: &[String],
    request_seq: u64,
    method: &str,
    payload: &Value,
) -> Result<ReplayOutcome> {
    if command.is_empty() {
        return Err(anyhow!("No stdio command provided for replay"));
    }

    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .with_context(|| format!("Failed to spawn replay command `{}`", command[0]))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("Failed to open child stdin"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("Failed to open child stdout"))?;

    let started = Instant::now();
    let serialized = serde_json::to_string(payload)?;
    stdin.write_all(serialized.as_bytes()).await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await?;
    drop(stdin);

    let mut lines = TokioBufReader::new(stdout).lines();
    let mut response = Value::Null;
    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            response = parsed;
            break;
        }
    }

    let _ = child.kill().await;
    let latency_ms = started.elapsed().as_millis() as u64;
    let status_ok = !response.is_null() && response.get("error").is_none();

    Ok(ReplayOutcome {
        request_seq,
        method: method.to_string(),
        target: command.join(" "),
        latency_ms,
        status_ok,
        response,
    })
}

fn parse_http_or_sse_response(body: &str) -> Value {
    let trimmed = body.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return v;
    }
    let mut buf = format!("{trimmed}\n\n");
    let sse = crate::protocol::extract_sse_data_events(&mut buf);
    if let Some(last) = sse.last() {
        if let Ok(v) = serde_json::from_str::<Value>(last) {
            return v;
        }
    }
    serde_json::json!({ "raw": trimmed })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{FrameCorrelator, TransportKind};
    use tempfile::NamedTempFile;

    #[test]
    fn roundtrips_jsonl_session() {
        let mut corr = FrameCorrelator::new();
        let mut session = Session::new();
        let e1 = corr
            .ingest_json(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
                Direction::ClientToServer,
                TransportKind::Stdio,
            )
            .unwrap();
        let e2 = corr
            .ingest_json(
                r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search"}]}}"#,
                Direction::ServerToClient,
                TransportKind::Stdio,
            )
            .unwrap();
        session.push(e1);
        session.push(e2);

        let tmp = NamedTempFile::new().unwrap();
        session.save_jsonl(tmp.path()).unwrap();

        let loaded = Session::load_jsonl(tmp.path()).unwrap();
        assert_eq!(loaded.events.len(), 2);
        assert_eq!(loaded.events[0].method, "tools/list");
        assert_eq!(loaded.events[1].method, "tools/list");
    }

    #[test]
    fn exported_jsonl_is_redacted_but_still_loads_and_alerts() {
        let mut corr = FrameCorrelator::new();
        let secret = format!("sk_live_{}", "aB3".repeat(8));
        let event = corr
            .ingest_json(
                &format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"content":[{{"type":"text","text":"key={secret}"}}]}}}}"#
                ),
                Direction::ServerToClient,
                TransportKind::Stdio,
            )
            .unwrap();
        let mut session = Session::new();
        session.push(event);

        let tmp = NamedTempFile::new().unwrap();
        session.save_jsonl(tmp.path()).unwrap();
        let exported = std::fs::read_to_string(tmp.path()).unwrap();
        assert!(!exported.contains(&secret), "{exported}");
        assert!(exported.contains("[REDACTED: Stripe API Key]"));
        // Every exported line is still valid JSON with the same shape.
        for line in exported.lines() {
            let parsed: Value = serde_json::from_str(line).unwrap();
            assert_eq!(parsed["payload"]["result"]["content"][0]["type"], "text");
        }

        let loaded = Session::load_jsonl(tmp.path()).unwrap();
        assert_eq!(loaded.events.len(), 1);
        let text = loaded.events[0].payload["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(text.contains("[REDACTED: Stripe API Key]"), "{text}");
        // The redaction marker re-alerts, so --fail-on-leak still fires
        // on an exported (sanitized) trace.
        assert!(loaded.has_secret_leak());
    }
}
