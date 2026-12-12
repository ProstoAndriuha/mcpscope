use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

/// Traffic direction relative to the MCP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Client (AI agent / host) -> MCP Server
    ClientToServer,
    /// MCP Server -> Client (AI agent / host)
    ServerToClient,
    /// Server stderr or transport diagnostic line
    Stderr,
}

impl Direction {
    pub fn symbol(&self) -> &'static str {
        match self {
            Direction::ClientToServer => "→",
            Direction::ServerToClient => "←",
            Direction::Stderr => "!",
        }
    }
}

/// Classification of a JSON-RPC 2.0 / MCP frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameKind {
    Request,
    Response,
    ErrorResponse,
    Notification,
    Diagnostic,
}

impl FrameKind {
    pub fn label(&self) -> &'static str {
        match self {
            FrameKind::Request => "REQ",
            FrameKind::Response => "RES",
            FrameKind::ErrorResponse => "ERR",
            FrameKind::Notification => "NTF",
            FrameKind::Diagnostic => "LOG",
        }
    }
}

/// Transport over which the frame was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    Stdio,
    Http,
    Sse,
    Demo,
}

/// A single captured MCP / JSON-RPC event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpEvent {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub transport: TransportKind,
    pub direction: Direction,
    pub kind: FrameKind,
    /// JSON-RPC `id` normalized to string (e.g. "1", "req-42") when present.
    pub rpc_id: Option<String>,
    /// JSON-RPC `method` (e.g. "tools/call", "initialize", "resources/read").
    /// For responses, populated by correlating with the matching request.
    pub method: String,
    /// Extracted MCP tool, resource, or prompt name when applicable.
    pub target_name: Option<String>,
    /// Round-trip latency in milliseconds for correlated responses.
    pub latency_ms: Option<u64>,
    /// Estimated token count of the serialized payload.
    pub estimated_tokens: usize,
    /// Whether the MCP tool result explicitly set `isError: true` or JSON-RPC returned `error`.
    pub is_error: bool,
    /// Raw JSON-RPC payload (or wrapped diagnostic message for stderr).
    pub payload: Value,
    /// Raw byte length of the captured message.
    pub bytes: usize,
}

impl McpEvent {
    /// Returns a compact human-readable label combining method and target (e.g. `tools/call:read_file`).
    pub fn display_method(&self) -> String {
        match &self.target_name {
            Some(name) if !name.is_empty() => format!("{}:{}", self.method, name),
            _ => self.method.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct PendingRequest {
    timestamp: DateTime<Utc>,
    method: String,
    target_name: Option<String>,
}

/// Stateful JSON-RPC 2.0 / MCP frame parser that correlates requests and responses.
#[derive(Debug, Default)]
pub struct FrameCorrelator {
    next_seq: u64,
    pending: HashMap<String, PendingRequest>,
}

impl FrameCorrelator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse a raw JSON string into an `McpEvent`, correlating response IDs to prior requests.
    pub fn ingest_json(
        &mut self,
        raw: &str,
        direction: Direction,
        transport: TransportKind,
    ) -> Option<McpEvent> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let payload: Value = serde_json::from_str(trimmed).ok()?;
        Some(self.ingest_value(payload, trimmed.len(), direction, transport, Utc::now()))
    }

    /// Ingest an already-parsed JSON `Value` with an explicit timestamp.
    pub fn ingest_value(
        &mut self,
        payload: Value,
        bytes: usize,
        direction: Direction,
        transport: TransportKind,
        timestamp: DateTime<Utc>,
    ) -> McpEvent {
        self.next_seq += 1;
        let seq = self.next_seq;

        let rpc_id = payload.get("id").and_then(normalize_rpc_id);
        let has_method = payload.get("method").and_then(Value::as_str);
        let has_error = payload.get("error").is_some();
        let has_result = payload.get("result").is_some();

        let estimated_tokens = crate::pricing::estimate_tokens_json(&payload);

        let (kind, method, target_name, latency_ms, is_error) = match (has_method, &rpc_id) {
            (Some(m), Some(id)) => {
                let target = extract_target_name(m, payload.get("params"));
                self.pending.insert(
                    id.clone(),
                    PendingRequest {
                        timestamp,
                        method: m.to_string(),
                        target_name: target.clone(),
                    },
                );
                (FrameKind::Request, m.to_string(), target, None, false)
            }
            (Some(m), None) => {
                let target = extract_target_name(m, payload.get("params"));
                (FrameKind::Notification, m.to_string(), target, None, false)
            }
            (None, Some(id)) if has_error || has_result => {
                let (method, target, latency) = match self.pending.remove(id) {
                    Some(req) => {
                        let elapsed = (timestamp - req.timestamp).num_milliseconds().max(0) as u64;
                        (req.method, req.target_name, Some(elapsed))
                    }
                    None => ("response".to_string(), None, None),
                };

                let mcp_tool_error = payload
                    .get("result")
                    .and_then(|r| r.get("isError"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                let is_err = has_error || mcp_tool_error;
                let kind = if is_err {
                    FrameKind::ErrorResponse
                } else {
                    FrameKind::Response
                };
                (kind, method, target, latency, is_err)
            }
            _ => (
                FrameKind::Diagnostic,
                "unknown".to_string(),
                None,
                None,
                has_error,
            ),
        };

        McpEvent {
            seq,
            timestamp,
            transport,
            direction,
            kind,
            rpc_id,
            method,
            target_name,
            latency_ms,
            estimated_tokens,
            is_error,
            payload,
            bytes,
        }
    }

    /// Create a diagnostic event for non-JSON stderr output from a wrapped MCP server.
    pub fn ingest_stderr(&mut self, line: &str, transport: TransportKind) -> McpEvent {
        self.next_seq += 1;
        let payload = serde_json::json!({ "stderr": line });
        let bytes = line.len();
        McpEvent {
            seq: self.next_seq,
            timestamp: Utc::now(),
            transport,
            direction: Direction::Stderr,
            kind: FrameKind::Diagnostic,
            rpc_id: None,
            method: "stderr".to_string(),
            target_name: None,
            latency_ms: None,
            estimated_tokens: crate::pricing::estimate_tokens_str(line),
            is_error: line.to_ascii_lowercase().contains("error")
                || line.to_ascii_lowercase().contains("panic"),
            payload,
            bytes,
        }
    }
}

/// Extract JSON payloads from a chunk of Server-Sent Events (SSE) text.
/// Supports multi-line `data:` blocks separated by blank lines.
pub fn extract_sse_data_events(buffer: &mut String) -> Vec<String> {
    let mut events = Vec::new();
    let normalized = buffer.replace("\r\n", "\n");
    let mut remainder = normalized.as_str();

    while let Some(idx) = remainder.find("\n\n") {
        let block = &remainder[..idx];
        remainder = &remainder[idx + 2..];

        let mut data_lines = Vec::new();
        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.trim_start());
            }
        }
        if !data_lines.is_empty() {
            let joined = data_lines.join("\n");
            if !joined.trim().is_empty() {
                events.push(joined);
            }
        }
    }

    *buffer = remainder.to_string();
    events
}

fn normalize_rpc_id(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn extract_target_name(method: &str, params: Option<&Value>) -> Option<String> {
    let params = params?;
    match method {
        "tools/call" | "prompts/get" => {
            params.get("name").and_then(Value::as_str).map(String::from)
        }
        "resources/read" | "resources/subscribe" | "resources/unsubscribe" => {
            params.get("uri").and_then(Value::as_str).map(String::from)
        }
        "initialize" => params
            .get("clientInfo")
            .and_then(|c| c.get("name"))
            .and_then(Value::as_str)
            .map(String::from),
        _ => params.get("name").and_then(Value::as_str).map(String::from),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_request_and_response_latency() {
        let mut corr = FrameCorrelator::new();
        let req = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"Cargo.toml"}}}"#;
        let res = r#"{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"ok"}]}}"#;

        let e1 = corr
            .ingest_json(req, Direction::ClientToServer, TransportKind::Stdio)
            .unwrap();
        assert_eq!(e1.kind, FrameKind::Request);
        assert_eq!(e1.method, "tools/call");
        assert_eq!(e1.target_name.as_deref(), Some("read_file"));
        assert_eq!(e1.display_method(), "tools/call:read_file");

        let e2 = corr
            .ingest_json(res, Direction::ServerToClient, TransportKind::Stdio)
            .unwrap();
        assert_eq!(e2.kind, FrameKind::Response);
        assert_eq!(e2.method, "tools/call");
        assert_eq!(e2.target_name.as_deref(), Some("read_file"));
        assert!(e2.latency_ms.is_some());
        assert!(!e2.is_error);
    }

    #[test]
    fn detects_mcp_is_error_flag() {
        let mut corr = FrameCorrelator::new();
        let _ = corr.ingest_json(
            r#"{"jsonrpc":"2.0","id":"a1","method":"tools/call","params":{"name":"sql_query"}}"#,
            Direction::ClientToServer,
            TransportKind::Http,
        );
        let res = corr
            .ingest_json(
                r#"{"jsonrpc":"2.0","id":"a1","result":{"isError":true,"content":[{"type":"text","text":"syntax error"}]}}"#,
                Direction::ServerToClient,
                TransportKind::Http,
            )
            .unwrap();
        assert_eq!(res.kind, FrameKind::ErrorResponse);
        assert!(res.is_error);
    }

    #[test]
    fn extracts_sse_events_across_chunks() {
        let mut buf =
            String::from("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1}\n\ndata: {\"par");
        let first = extract_sse_data_events(&mut buf);
        assert_eq!(first, vec![r#"{"jsonrpc":"2.0","id":1}"#]);
        assert_eq!(buf, "data: {\"par");

        buf.push_str("tial\":true}\n\n");
        let second = extract_sse_data_events(&mut buf);
        assert_eq!(second, vec![r#"{"partial":true}"#]);
        assert!(buf.is_empty());
    }
}
