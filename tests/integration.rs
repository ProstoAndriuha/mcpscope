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
