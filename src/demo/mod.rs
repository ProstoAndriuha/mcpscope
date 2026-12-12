use crate::protocol::{Direction, FrameCorrelator, McpEvent, TransportKind};
use chrono::Utc;
use serde_json::json;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;

/// Streams a realistic multi-step AI agent + MCP debugging session into the TUI
/// so users can explore timeline, token costs, leak alerts, and replay in 2 seconds.
pub async fn run_demo_stream(tx: UnboundedSender<McpEvent>) {
    let mut corr = FrameCorrelator::new();

    let huge_log_chunk = (0..180)
        .map(|i| {
            format!(
                "2026-12-13T01:12:{:02}Z INFO worker.pool job_id=jb_{:04} processed_rows=1024 cache_hit=true region=eu-central-1",
                i % 60,
                i
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let script: Vec<(u64, Direction, serde_json::Value)> = vec![
        (
            120,
            Direction::ClientToServer,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "clientInfo": { "name": "claude-code", "version": "2.1.0" },
                    "capabilities": { "tools": {}, "resources": {} }
                }
            }),
        ),
        (
            85,
            Direction::ServerToClient,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": { "name": "workspace-mcp", "version": "1.4.2" },
                    "capabilities": { "tools": { "listChanged": true }, "resources": {} }
                }
            }),
        ),
        (
            180,
            Direction::ClientToServer,
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
        ),
        (
            220,
            Direction::ClientToServer,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }),
        ),
        (
            140,
            Direction::ServerToClient,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "tools": [
                        { "name": "read_file", "description": "Read a file from the workspace" },
                        { "name": "git_diff", "description": "Return git diff for staged or unstaged changes" },
                        { "name": "query_logs", "description": "Search production application logs" },
                        { "name": "read_env", "description": "Inspect local environment configuration" },
                        { "name": "run_sql", "description": "Run a read-only SQL query against staging DB" }
                    ]
                }
            }),
        ),
        (
            350,
            Direction::ClientToServer,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "git_diff",
                    "arguments": { "staged": false, "path": "src/auth.rs" }
                }
            }),
        ),
        (
            210,
            Direction::ServerToClient,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": "diff --git a/src/auth.rs b/src/auth.rs\n@@ -41,6 +41,9 @@\n+    if token.is_expired() { return Err(AuthError::Expired); }"
                    }]
                }
            }),
        ),
        (
            420,
            Direction::ClientToServer,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "query_logs",
                    "arguments": { "service": "billing-worker", "limit": 200 }
                }
            }),
        ),
        (
            2350,
            Direction::ServerToClient,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": huge_log_chunk
                    }]
                }
            }),
        ),
        (
            450,
            Direction::ClientToServer,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "run_sql",
                    "arguments": { "sql": "SELECT * FROM invoices WHERE status = 'failed' LIMIT 10" }
                }
            }),
        ),
        (
            290,
            Direction::ServerToClient,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "result": {
                    "isError": true,
                    "content": [{
                        "type": "text",
                        "text": "ERROR: relation \"invoices\" does not exist (hint: did you mean billing_invoices?)"
                    }]
                }
            }),
        ),
        (
            500,
            Direction::ClientToServer,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "read_env",
                    "arguments": { "file": ".env.local" }
                }
            }),
        ),
        (
            180,
            Direction::ServerToClient,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": "APP_ENV=staging\nOPENAI_API_KEY=sk-proj-demo9876543210abcdefghijkl\nXAI_API_KEY=xai-demo1234567890abcdefghijkl"
                    }]
                }
            }),
        ),
        (
            450,
            Direction::ClientToServer,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "resources/read",
                "params": { "uri": "file:///workspace/README.md" }
            }),
        ),
        (
            160,
            Direction::ServerToClient,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "result": {
                    "contents": [{
                        "uri": "file:///workspace/README.md",
                        "mimeType": "text/markdown",
                        "text": "# Workspace Service\nAll systems nominal."
                    }]
                }
            }),
        ),
    ];

    for (delay_ms, dir, payload) in script {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        let bytes = serde_json::to_string(&payload)
            .map(|s| s.len())
            .unwrap_or(0);
        let event = corr.ingest_value(payload, bytes, dir, TransportKind::Demo, Utc::now());
        if tx.send(event).is_err() {
            break;
        }
    }
}
