# mcpscope

[![CI](https://github.com/ProstoAndriuha/mcpscope/actions/workflows/ci.yml/badge.svg)](https://github.com/ProstoAndriuha/mcpscope/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](https://www.rust-lang.org)

**Local-first TUI & CLI debugger for MCP servers and AI agents.**

Debugging JSON-RPC 2.0, SSE streams, tool calls, token bloat, and accidental secret leaks in raw terminal logs is painful. `mcpscope` gives you a fast, zero-cloud `ratatui` terminal UI — inspired by `k9s`, `lazygit`, and `posting` — built specifically for Model Context Protocol (MCP) servers and AI coding agents (Claude Code, Codex, Grok for Builders, Cursor, and custom agents).

![MCPScope live TUI demo](docs/demo.gif)

## Why mcpscope?

- **Real-time interception**: Proxy HTTP / SSE / Streamable-HTTP MCP traffic (`mcpscope proxy`) or transparently wrap stdio MCP servers (`mcpscope wrap`).
- **Interactive timeline & JSON inspector**: Correlates JSON-RPC `id`s automatically to show exact round-trip latency, paired request/response frames, and syntax-highlighted payloads.
- **Token & cost visibility**: Tracks per-tool token burn and live USD cost across `Claude Sonnet 4`, `Claude Opus 4`, `GPT-5`, `GPT-4.1 mini`, `Grok 4`, `Gemini 2.5 Pro`, and `Gemini 2.5 Flash` (cycle with `m`).
- **Built-in leak & bloat diagnostics**: Flags leaked API keys (`sk-`, `sk-ant-`, `sk_live_`, `xai-`, `ghp_`, `github_pat_`, `AIza`, AWS keys, Bearer tokens, private keys) and redacts them in the TUI inspector and exported `.jsonl` traces, oversized tool outputs (>4k tokens), slow calls (>2s), and MCP `isError` failures.
- **Request replay**: Re-fire any captured JSON-RPC request directly from the TUI (`r`) or CLI (`mcpscope replay`) without re-running the whole agent loop.
- **CI-ready analysis**: Run `mcpscope analyze trace.jsonl --fail-on-leak --format json` in automated pipelines.

---

## 30-Second Quickstart

### Install

```bash
# Build from source (Rust 1.82+)
cargo install --git https://github.com/ProstoAndriuha/mcpscope
```

Or clone and run directly:

```bash
git clone https://github.com/ProstoAndriuha/mcpscope.git
cd mcpscope
cargo run -- demo
```

### 1. Try the interactive demo (no MCP server needed)

```bash
mcpscope demo
```

### 2. Intercept an HTTP / SSE MCP server live

```bash
mcpscope proxy --listen 127.0.0.1:8787 --target http://127.0.0.1:3000 --out session.jsonl
```

Point your MCP client at `http://127.0.0.1:8787` and watch every JSON-RPC and SSE event stream in real time.

### 3. Wrap a stdio MCP server (Claude Desktop / Cursor / Codex)

```bash
mcpscope wrap --out session.jsonl -- npx -y @modelcontextprotocol/server-filesystem .
```

Then inspect the recorded trace in the TUI:

```bash
mcpscope inspect session.jsonl
```

### 4. Replay a single captured tool call

```bash
# Replay against an HTTP MCP server
mcpscope replay session.jsonl --seq 8 --target http://127.0.0.1:3000/mcp

# Replay against a stdio MCP server
mcpscope replay session.jsonl --seq 8 -- npx -y @modelcontextprotocol/server-filesystem .
```

### 5. Audit a trace in CI

```bash
mcpscope analyze session.jsonl --model grok-4 --fail-on-leak
```

---

## Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `j` / `k` / `↑` / `↓` | Move selection in timeline |
| `g` / `G` | Jump to first / last event |
| `J` / `K` / `PgDn` / `PgUp` | Scroll right inspector pane |
| `Tab` / `Shift+Tab` | Switch `Payload` / `Alerts` / `Stats & Cost` |
| `1` / `2` / `3` / `4` | Filter: `All` / `Tools` / `Errors` / `Alerts` |
| `/` | Live search across methods, IDs, and JSON payloads |
| `c` | Clear search and filters |
| `m` | Cycle LLM pricing model |
| `r` | Replay selected `→ REQ` frame |
| `e` | Export session to `.jsonl` |
| `p` | Pause / resume live stream |
| `?` | Toggle help overlay |
| `q` / `Ctrl+C` | Quit |

---

## Modular Architecture

`mcpscope` separates its core engine from pluggable components so contributors can add new rules, models, or transports in minutes:

```text
src/
├── protocol/   # JSON-RPC 2.0 & MCP frame parser, request/response correlator, SSE extractor
├── pricing/    # Token estimator & pluggable LLM pricing catalog
├── rules/      # DiagnosticRule trait + SecretLeakRule, TokenBloatRule, SlowCallRule, ProtocolErrorRule
├── session/    # Session state, JSONL recorder/loader, per-tool stats, HTTP & stdio replay engine
├── transport/  # Transparent stdio wrapper & async hyper/reqwest HTTP+SSE reverse proxy
├── demo/       # Built-in realistic agent session simulator
└── tui/        # Responsive ratatui terminal UI
```

## Configuration (`mcpscope.toml`)

`mcpscope` loads an optional `mcpscope.toml` from the working directory, or from a path given via `--config <path>`. The file is plain TOML and is used to define custom leak rules, ignored tools, and token/cost budget warnings. Top-level keys must appear before any `[[leak_rules]]` tables.

```toml
# Optional: warn when any event's estimated token count exceeds 5000
max_token_budget = 5000

# Optional: warn when any event's estimated cost exceeds $0.01
max_cost_budget_usd = 0.01

# Tool names that must be ignored by all diagnostic rules
ignored_tools = ["health_check"]

# Custom regex leak rules: each entry is matched against serialized event payloads
[[leak_rules]]
name = "InternalSecret"
pattern = "INTERNAL-[A-Za-z0-9]+"

[[leak_rules]]
name = "InternalApiKey"
pattern = "internal-api-[A-Za-z0-9_-]+"
```

Schema:

| Key | Type | Description |
| --- | --- | --- |
| `leak_rules` | array of tables (`[[leak_rules]]`) | Each table has `name` (finding title, e.g. `InternalSecret`) and `pattern` (Rust regular expression matched against the serialized event payload). Invalid patterns are rejected at load time. |
| `ignored_tools` | array of strings | Tool names (e.g. the `params.name` of `tools/call`) for which all diagnostic rules are skipped. |
| `max_token_budget` | integer | Emit a `token-budget` warning when an event's estimated token count exceeds this value. |
| `max_cost_budget_usd` | float | Emit a `cost-budget` warning when an event's estimated cost (using the default model pricing) exceeds this USD value. |

Custom leak rules produce `custom-leak` findings with `Critical` severity. Budget rules produce `token-budget` and `cost-budget` findings with `Warning` severity. A missing default file is not an error; only an explicitly passed `--config <path>` that cannot be read or parsed is.

## Contributing

Contributions are very welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, test commands, and how to add a new diagnostic rule, pricing model, or transport adapter.

## License

MIT — see [LICENSE](LICENSE).
