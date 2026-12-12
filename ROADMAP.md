# Roadmap

`mcpscope` is built to stay fast, local-first, and easy to extend. Here is what we are working toward next:

## v0.2 — Live Stdio TUI & Diffing
- [ ] Live TUI attachment for `mcpscope wrap` via `/dev/tty` or local Unix socket
- [ ] Side-by-side response diffing when replaying a request (`mcpscope replay --diff`)
- [ ] Exact `tiktoken` / BPE tokenizer adapter behind an optional Cargo feature

## v0.3 — Agent Ecosystem & CI Integrations
- [ ] One-line config generator for Claude Code, Cursor, Codex, and Windsurf (`mcpscope init`)
- [ ] Custom user-defined leak/budget rules via `mcpscope.toml`
- [ ] OpenTelemetry (OTLP) span exporter for MCP traces
- [ ] HAR / Markdown incident report exporter

Want to help shape the roadmap? Open an issue or check [`good first issue`](https://github.com/ProstoAndriuha/mcpscope/labels/good%20first%20issue).
