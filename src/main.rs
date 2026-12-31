use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand, ValueEnum};
use mcpscope::demo::run_demo_stream;
use mcpscope::pricing::{find_model, MODELS};
use mcpscope::protocol::FrameKind;
use mcpscope::session::{replay_over_http, replay_over_stdio, Session};
use mcpscope::transport::http::{run_http_proxy, HttpProxyConfig};
use mcpscope::transport::stdio::{run_stdio_wrapper, StdioWrapConfig};
use mcpscope::tui::{run_tui, TuiConfig};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::sync::mpsc;

#[derive(Parser)]
#[command(
    name = "mcpscope",
    version,
    about = "Local-first TUI & CLI debugger for MCP servers and AI agents",
    long_about = "Intercept JSON-RPC / SSE / Streamable HTTP traffic in real time, inspect tool calls on a timeline, estimate token costs, detect credential leaks & token bloat, and replay requests."
)]
struct Cli {
    /// Path to a custom mcpscope.toml config file
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch the interactive TUI with a realistic live MCP agent demo session
    Demo {
        /// Initial model pricing profile (e.g. claude-sonnet-4, gpt-5, grok-4)
        #[arg(long, default_value = "claude-sonnet-4")]
        model: String,
    },

    /// Start a local HTTP/SSE/Streamable-HTTP reverse proxy to intercept live MCP traffic
    Proxy {
        /// Local address to bind the proxy listener
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,

        /// Upstream MCP HTTP/SSE server base URL
        #[arg(long)]
        target: String,

        /// Optional path to record captured JSON-RPC events as JSONL
        #[arg(long)]
        out: Option<PathBuf>,

        /// Run without the interactive TUI (useful for background/CI logging)
        #[arg(long)]
        headless: bool,

        /// Initial model pricing profile
        #[arg(long, default_value = "claude-sonnet-4")]
        model: String,
    },

    /// Transparently wrap a stdio MCP server and record JSON-RPC traffic to JSONL
    Wrap {
        /// Path to write captured JSON-RPC events as JSONL
        #[arg(long, default_value = "mcpscope-trace.jsonl")]
        out: PathBuf,

        /// Command and arguments for the MCP server (after `--`)
        #[arg(required = true, last = true)]
        cmd: Vec<String>,
    },

    /// Open a recorded .jsonl session trace in the interactive TUI
    Inspect {
        /// Path to the .jsonl trace file
        file: PathBuf,

        /// Optional HTTP MCP endpoint to enable live [r] replay from the TUI
        #[arg(long)]
        target: Option<String>,

        /// Initial model pricing profile
        #[arg(long, default_value = "claude-sonnet-4")]
        model: String,
    },

    /// Analyze a recorded .jsonl trace non-interactively (great for CI security & cost gates)
    Analyze {
        /// Path to the .jsonl trace file
        file: PathBuf,

        /// Model pricing profile for cost estimation
        #[arg(long, default_value = "claude-sonnet-4")]
        model: String,

        /// Output format
        #[arg(long, value_enum, default_value = "text")]
        format: OutputFormat,

        /// Exit with code 2 if any secret leak is detected
        #[arg(long)]
        fail_on_leak: bool,
    },

    /// Replay a captured JSON-RPC request from a .jsonl trace against an HTTP or stdio server
    Replay {
        /// Path to the .jsonl trace file
        file: PathBuf,

        /// Sequence number (`#seq`) of the request event to replay
        #[arg(long)]
        seq: u64,

        /// HTTP MCP endpoint URL to replay against
        #[arg(long)]
        target: Option<String>,

        /// Stdio MCP server command to replay against (after `--`)
        #[arg(last = true)]
        cmd: Vec<String>,
    },

    /// List built-in LLM pricing profiles
    Models,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = mcpscope::config::load_config(cli.config.as_deref())?;

    match cli.command {
        Commands::Demo { model } => {
            let (tx, rx) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                run_demo_stream(tx).await;
            });
            run_tui(
                Session::new_with_config(&config),
                Some(rx),
                TuiConfig {
                    mode_label: "DEMO (live simulation)".to_string(),
                    model_id: model,
                    replay_http_target: None,
                    export_path: "mcpscope-demo.jsonl".to_string(),
                },
            )
            .await?;
        }

        Commands::Proxy {
            listen,
            target,
            out,
            headless,
            model,
        } => {
            if headless {
                eprintln!("mcpscope proxy listening on http://{listen} -> {target}");
                if let Some(ref p) = out {
                    eprintln!("Recording trace to {}", p.display());
                }
                run_http_proxy(HttpProxyConfig {
                    listen,
                    target,
                    out_file: out,
                    event_tx: None,
                })
                .await?;
            } else {
                let (tx, rx) = mpsc::unbounded_channel();
                let proxy_cfg = HttpProxyConfig {
                    listen,
                    target: target.clone(),
                    out_file: out.clone(),
                    event_tx: Some(tx),
                };
                tokio::spawn(async move {
                    if let Err(err) = run_http_proxy(proxy_cfg).await {
                        eprintln!("Proxy error: {err}");
                    }
                });

                let export_path = out
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "mcpscope-proxy.jsonl".to_string());

                run_tui(
                    Session::new_with_config(&config),
                    Some(rx),
                    TuiConfig {
                        mode_label: format!("PROXY {listen} → {target}"),
                        model_id: model,
                        replay_http_target: Some(target),
                        export_path,
                    },
                )
                .await?;
            }
        }

        Commands::Wrap { out, cmd } => {
            let code = run_stdio_wrapper(StdioWrapConfig {
                command: cmd,
                out_file: Some(out),
                event_tx: None,
            })
            .await?;
            if code != 0 {
                std::process::exit(code);
            }
        }

        Commands::Inspect {
            file,
            target,
            model,
        } => {
            let session = Session::load_jsonl_with_config(&file, &config)?;
            run_tui(
                session,
                None,
                TuiConfig {
                    mode_label: format!("FILE {}", file.display()),
                    model_id: model,
                    replay_http_target: target,
                    export_path: file.display().to_string(),
                },
            )
            .await?;
        }

        Commands::Analyze {
            file,
            model,
            format,
            fail_on_leak,
        } => {
            let session = Session::load_jsonl_with_config(&file, &config)?;
            let pricing = find_model(&model);
            let cost = session.estimated_cost(pricing);
            let stats = session.tool_stats();

            match format {
                OutputFormat::Json => {
                    let report = serde_json::json!({
                        "file": file.display().to_string(),
                        "model": pricing.id,
                        "events": session.events.len(),
                        "errors": session.error_count(),
                        "input_tokens": session.total_input_tokens(),
                        "output_tokens": session.total_output_tokens(),
                        "total_tokens": session.total_tokens(),
                        "estimated_cost_usd": cost,
                        "findings": session.findings,
                        "tools": stats,
                    });
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                OutputFormat::Text => {
                    println!("mcpscope analysis: {}", file.display());
                    println!(
                        "Events: {} | Errors: {} | Tokens: {} (in: {}, out: {}) | Est. Cost ({}): ${cost:.5}",
                        session.events.len(),
                        session.error_count(),
                        session.total_tokens(),
                        session.total_input_tokens(),
                        session.total_output_tokens(),
                        pricing.display_name
                    );
                    println!();
                    if session.findings.is_empty() {
                        println!("✓ No findings.");
                    } else {
                        println!("Findings ({}):", session.findings.len());
                        for f in &session.findings {
                            println!(
                                "  [{}] #{} {} ({}) — {}",
                                f.severity.label(),
                                f.event_seq,
                                f.title,
                                f.rule_id,
                                f.detail
                            );
                        }
                    }
                }
            }

            if fail_on_leak && session.has_secret_leak() {
                std::process::exit(2);
            }
        }

        Commands::Replay {
            file,
            seq,
            target,
            cmd,
        } => {
            let session = Session::load_jsonl_with_config(&file, &config)?;
            let event = session
                .events
                .iter()
                .find(|e| e.seq == seq)
                .ok_or_else(|| anyhow!("No event with seq #{seq} found in {}", file.display()))?;

            if event.kind != FrameKind::Request {
                return Err(anyhow!(
                    "Event #{seq} is a {:?} frame; only Request frames can be replayed",
                    event.kind
                ));
            }

            let outcome = if let Some(url) = target {
                replay_over_http(&url, event.seq, &event.display_method(), &event.payload).await?
            } else if !cmd.is_empty() {
                replay_over_stdio(&cmd, event.seq, &event.display_method(), &event.payload).await?
            } else {
                return Err(anyhow!(
                    "Specify either --target <http-url> or `-- <stdio-command>` to replay"
                ));
            };

            println!("{}", serde_json::to_string_pretty(&outcome)?);
            if !outcome.status_ok {
                std::process::exit(1);
            }
        }

        Commands::Models => {
            println!(
                "{:<23} {:<23} {:<12} {:>10} {:>10} {:>12}",
                "ID", "NAME", "PROVIDER", "IN $/1M", "OUT $/1M", "CACHE $/1M"
            );
            for m in MODELS {
                println!(
                    "{:<23} {:<23} {:<12} {:>10.2} {:>10.2} {:>12}",
                    m.id,
                    m.display_name,
                    m.provider,
                    m.input_per_million,
                    m.output_per_million,
                    m.cache_read_per_million()
                        .map_or_else(|| "-".to_string(), |rate| format!("{rate:.3}"))
                );
            }
        }
    }

    Ok(())
}
