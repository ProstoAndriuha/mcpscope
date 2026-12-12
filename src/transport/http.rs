use crate::protocol::{
    extract_sse_data_events, Direction, FrameCorrelator, McpEvent, TransportKind,
};
use crate::session::Session;
use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

/// Configuration for the local HTTP / SSE / Streamable-HTTP MCP proxy.
#[derive(Clone)]
pub struct HttpProxyConfig {
    pub listen: SocketAddr,
    pub target: String,
    pub out_file: Option<PathBuf>,
    pub event_tx: Option<UnboundedSender<McpEvent>>,
}

struct ProxyState {
    client: reqwest::Client,
    target_base: String,
    correlator: Mutex<FrameCorrelator>,
    out_file: Option<PathBuf>,
    event_tx: Option<UnboundedSender<McpEvent>>,
}

/// Starts a local reverse proxy that forwards HTTP and SSE MCP traffic to `config.target`
/// while capturing JSON-RPC requests, responses, and streamed SSE events in real time.
pub async fn run_http_proxy(config: HttpProxyConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("Failed to bind proxy listener on {}", config.listen))?;

    let state = Arc::new(ProxyState {
        client: reqwest::Client::new(),
        target_base: config.target.trim_end_matches('/').to_string(),
        correlator: Mutex::new(FrameCorrelator::new()),
        out_file: config.out_file,
        event_tx: config.event_tx,
    });

    loop {
        let (stream, _) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let state = Arc::clone(&state);

        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let state = Arc::clone(&state);
                async move { handle_request(req, state).await }
            });
            let _ = http1::Builder::new().serve_connection(io, service).await;
        });
    }
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
) -> std::result::Result<Response<BoxBody>, Infallible> {
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let upstream_url = format!("{}{}", state.target_base, path_and_query);

    let req_headers = req.headers().clone();
    let body_bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(err) => {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                format!("Failed to read request body: {err}"),
            ));
        }
    };

    // Inspect incoming JSON-RPC request body if present.
    if !body_bytes.is_empty() {
        if let Ok(text) = std::str::from_utf8(&body_bytes) {
            ingest_and_emit(&state, text, Direction::ClientToServer, TransportKind::Http);
        }
    }

    let reqwest_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "Unsupported HTTP method".to_string(),
            ));
        }
    };

    let mut upstream_req = state.client.request(reqwest_method, &upstream_url);
    for (name, value) in &req_headers {
        if name.as_str().eq_ignore_ascii_case("host")
            || name.as_str().eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        upstream_req = upstream_req.header(name.as_str(), value.as_bytes());
    }
    if !body_bytes.is_empty() {
        upstream_req = upstream_req.body(body_bytes);
    }

    let upstream_resp = match upstream_req.send().await {
        Ok(resp) => resp,
        Err(err) => {
            return Ok(error_response(
                StatusCode::BAD_GATEWAY,
                format!("Upstream MCP server error ({upstream_url}): {err}"),
            ));
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let content_type = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let is_sse = content_type
        .to_ascii_lowercase()
        .contains("text/event-stream");

    let mut builder = Response::builder().status(status);
    for (name, value) in upstream_resp.headers() {
        if name.as_str().eq_ignore_ascii_case("transfer-encoding")
            || name.as_str().eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_bytes());
    }

    if is_sse {
        let (tx, rx) = mpsc::channel::<std::result::Result<Frame<Bytes>, Infallible>>(64);
        let state_stream = Arc::clone(&state);
        tokio::spawn(async move {
            let mut stream = upstream_resp.bytes_stream();
            let mut sse_buffer = String::new();

            while let Some(chunk_res) = stream.next().await {
                match chunk_res {
                    Ok(chunk) => {
                        if let Ok(text) = std::str::from_utf8(&chunk) {
                            sse_buffer.push_str(text);
                            for json_str in extract_sse_data_events(&mut sse_buffer) {
                                ingest_and_emit(
                                    &state_stream,
                                    &json_str,
                                    Direction::ServerToClient,
                                    TransportKind::Sse,
                                );
                            }
                        }
                        if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        let stream_body = StreamBody::new(ReceiverStream::new(rx)).boxed();
        Ok(builder.body(stream_body).unwrap())
    } else {
        let resp_bytes = upstream_resp.bytes().await.unwrap_or_default();
        if !resp_bytes.is_empty() {
            if let Ok(text) = std::str::from_utf8(&resp_bytes) {
                ingest_and_emit(&state, text, Direction::ServerToClient, TransportKind::Http);
            }
        }
        let full_body = Full::new(resp_bytes).boxed();
        Ok(builder.body(full_body).unwrap())
    }
}

fn ingest_and_emit(state: &ProxyState, raw: &str, direction: Direction, transport: TransportKind) {
    let event = {
        let mut guard = state.correlator.lock().unwrap();
        guard.ingest_json(raw, direction, transport)
    };
    if let Some(ev) = event {
        if let Some(path) = &state.out_file {
            let _ = Session::append_jsonl(path, &ev);
        }
        if let Some(tx) = &state.event_tx {
            let _ = tx.send(ev);
        }
    }
}

fn error_response(status: StatusCode, msg: String) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(msg)).boxed())
        .unwrap()
}
