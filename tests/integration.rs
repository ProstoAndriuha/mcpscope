use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use mcpscope::protocol::{Direction, FrameKind};
use mcpscope::session::{replay_over_http, Session};
use mcpscope::transport::http::{run_http_proxy, HttpProxyConfig};
use std::convert::Infallible;
use std::net::SocketAddr;
use tempfile::NamedTempFile;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

async fn start_mock_mcp_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    if req.uri().path() == "/sse" {
                        let sse_body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"streamed-ok\"}]}}\n\n";
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(Full::new(Bytes::from(sse_body)))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    } else {
                        let body = r#"{"jsonrpc":"2.0","id":42,"result":{"content":[{"type":"text","text":"pong"}]}}"#;
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    addr
}

#[tokio::test]
async fn http_proxy_captures_json_and_sse_and_supports_replay() {
    let upstream_addr = start_mock_mcp_server().await;
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    drop(proxy_listener);

    let trace_file = NamedTempFile::new().unwrap();
    let trace_path = trace_file.path().to_path_buf();
    let (tx, mut rx) = mpsc::unbounded_channel();

    let proxy_cfg = HttpProxyConfig {
        listen: proxy_addr,
        target: format!("http://{upstream_addr}"),
        out_file: Some(trace_path.clone()),
        event_tx: Some(tx),
    };
    tokio::spawn(async move {
        let _ = run_http_proxy(proxy_cfg).await;
    });

    // Give the proxy task a brief moment to bind
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let client = reqwest::Client::new();
    let req_payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": { "name": "ping", "arguments": {} }
    });

    // 1. Standard JSON-RPC over HTTP
    let resp = client
        .post(format!("http://{proxy_addr}/mcp"))
        .json(&req_payload)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let text = resp.text().await.unwrap();
    assert!(text.contains("pong"));

    // 2. SSE response
    let sse_resp = client
        .post(format!("http://{proxy_addr}/sse"))
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": { "name": "stream_ping", "arguments": {} }
        }))
        .send()
        .await
        .unwrap();
    assert!(sse_resp.status().is_success());
    let sse_text = sse_resp.text().await.unwrap();
    assert!(sse_text.contains("streamed-ok"));

    // Collect events from channel
    let mut events = Vec::new();
    for _ in 0..4 {
        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        events.push(ev);
    }

    assert_eq!(events.len(), 4);
    assert_eq!(events[0].direction, Direction::ClientToServer);
    assert_eq!(events[0].display_method(), "tools/call:ping");
    assert_eq!(events[1].kind, FrameKind::Response);
    assert_eq!(events[1].display_method(), "tools/call:ping");
    assert!(events[1].latency_ms.is_some());
    assert_eq!(events[3].display_method(), "tools/call:stream_ping");

    // Verify JSONL trace persisted properly
    let loaded = Session::load_jsonl(&trace_path).unwrap();
    assert_eq!(loaded.events.len(), 4);

    // 3. Replay request #1 directly against upstream
    let outcome = replay_over_http(
        &format!("http://{upstream_addr}/mcp"),
        1,
        "tools/call:ping",
        &req_payload,
    )
    .await
    .unwrap();
    assert!(outcome.status_ok);
    assert_eq!(
        outcome.response["result"]["content"][0]["text"],
        serde_json::json!("pong")
    );
}

#[test]
fn secret_leak_rule_detects_formats_in_requests_and_responses() {
    use mcpscope::protocol::{FrameCorrelator, TransportKind};
    use mcpscope::rules::RuleEngine;

    // Synthetic values shaped like the real credential formats.
    let secrets: Vec<String> = vec![
        format!("ghp_{}", "A1b2".repeat(9)),
        format!("github_pat_{}", "Ab1_".repeat(21)),
        format!("sk_live_{}", "aB3".repeat(8)),
        format!("sk-ant-api03-{}", "x1Y2".repeat(8)),
        format!("AKIA{}", "IOSFODNN7EXAMPLE"),
        format!("xai-{}", "g7H8".repeat(10)),
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0".to_string(),
    ];

    for secret in &secrets {
        // Leaked inside request arguments (environment style payload).
        let mut corr = FrameCorrelator::new();
        let request = corr.ingest_value(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "run_env", "arguments": { "env": { "TOKEN": secret } } }
            }),
            200,
            Direction::ClientToServer,
            TransportKind::Stdio,
            chrono::Utc::now(),
        );
        let findings = RuleEngine::default().evaluate(&request);
        assert!(
            findings.iter().any(|f| f.rule_id == "secret-leak"),
            "request carrying {secret} was not flagged: {findings:?}"
        );
        for finding in findings.iter().filter(|f| f.rule_id == "secret-leak") {
            assert!(
                !finding.detail.contains(secret.as_str()),
                "finding detail leaked the secret: {}",
                finding.detail
            );
        }

        // Leaked inside a tool response.
        let mut corr = FrameCorrelator::new();
        let response = corr.ingest_value(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": { "content": [{ "type": "text", "text": format!("got {secret}") }] }
            }),
            200,
            Direction::ServerToClient,
            TransportKind::Stdio,
            chrono::Utc::now(),
        );
        let findings = RuleEngine::default().evaluate(&response);
        assert!(
            findings.iter().any(|f| f.rule_id == "secret-leak"),
            "response carrying {secret} was not flagged: {findings:?}"
        );
    }
}

#[test]
fn secret_leak_rule_ignores_benign_payloads() {
    use mcpscope::protocol::{FrameCorrelator, TransportKind};
    use mcpscope::rules::RuleEngine;

    let benign = [
        "tools/list returned 42 tools",
        "please run task_live_example_value_1234567890",
        "set sk_live_short in the example config",
        "Bearer bonds are financial instruments",
        "AKIA123SHORT should not match",
        "pk_live_aB3aB3aB3aB3aB3aB3aB3aB3 is a publishable key",
    ];
    for text in benign {
        let mut corr = FrameCorrelator::new();
        let event = corr.ingest_value(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "content": [{ "type": "text", "text": text }] }
            }),
            120,
            Direction::ServerToClient,
            TransportKind::Stdio,
            chrono::Utc::now(),
        );
        let findings = RuleEngine::default().evaluate(&event);
        assert!(
            !findings.iter().any(|f| f.rule_id == "secret-leak"),
            "false positive for {text:?}: {findings:?}"
        );
    }
}

#[test]
fn jsonl_export_redacts_secrets_without_corrupting_json() {
    use mcpscope::protocol::{FrameCorrelator, TransportKind};

    let gh_token = format!("github_pat_{}", "Ab1_".repeat(21));
    let stripe_key = format!("sk_live_{}", "aB3".repeat(8));

    let mut corr = FrameCorrelator::new();
    let mut session = Session::new();
    session.push(
        corr.ingest_value(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "run_env", "arguments": { "env": { "GITHUB_TOKEN": gh_token.clone() } } }
            }),
            200,
            Direction::ClientToServer,
            TransportKind::Stdio,
            chrono::Utc::now(),
        ),
    );
    session.push(corr.ingest_value(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "content": [{ "type": "text", "text": format!("stripe={stripe_key}") }] }
        }),
        200,
        Direction::ServerToClient,
        TransportKind::Stdio,
        chrono::Utc::now(),
    ));

    let trace_file = NamedTempFile::new().unwrap();
    session.save_jsonl(trace_file.path()).unwrap();
    let exported = std::fs::read_to_string(trace_file.path()).unwrap();

    assert!(!exported.contains(&gh_token), "export leaked GitHub token");
    assert!(!exported.contains(&stripe_key), "export leaked Stripe key");
    assert!(exported.contains("[REDACTED: GitHub Fine-Grained Personal Access Token]"));
    assert!(exported.contains("[REDACTED: Stripe API Key]"));

    // JSON structure survives: each line parses and nested paths resolve.
    // (Lines are serialized `McpEvent`s, so the frame lives under `payload`.)
    let mut lines = exported.lines();
    let first: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(first["method"], "tools/call");
    assert_eq!(
        first["payload"]["params"]["arguments"]["env"]["GITHUB_TOKEN"],
        "[REDACTED: GitHub Fine-Grained Personal Access Token]"
    );
    let second: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(second["payload"]["result"]["content"][0]["type"], "text");
    assert!(second["payload"]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .starts_with("stripe=[REDACTED: Stripe API Key]"));

    // A redacted trace still loads and still reports the leak.
    let loaded = Session::load_jsonl(trace_file.path()).unwrap();
    assert_eq!(loaded.events.len(), 2);
    assert!(loaded.has_secret_leak());

    // append_jsonl (used by the proxy/wrap transports) redacts too.
    let append_file = NamedTempFile::new().unwrap();
    Session::append_jsonl(append_file.path(), &session.events[1]).unwrap();
    let appended = std::fs::read_to_string(append_file.path()).unwrap();
    assert!(!appended.contains(&stripe_key), "appended trace leaked key");
    let parsed: serde_json::Value = serde_json::from_str(appended.trim()).unwrap();
    assert_eq!(parsed["payload"]["result"]["content"][0]["type"], "text");
}
