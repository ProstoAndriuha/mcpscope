# Changelog

All notable changes to `mcpscope` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-13

### Added
- Interactive `ratatui` TUI with live call timeline, JSON-RPC payload inspector, paired request/response view, per-tool token & USD cost breakdown, search/filter, and help modal.
- Real-time local HTTP / SSE / Streamable-HTTP reverse proxy (`mcpscope proxy`).
- Transparent `stdio` MCP server wrapper with JSONL session recording (`mcpscope wrap`).
- Built-in live simulation mode (`mcpscope demo`) for instant zero-setup exploration.
- Modular diagnostic rule engine (`DiagnosticRule` trait) with `SecretLeakRule`, `TokenBloatRule`, `SlowCallRule`, and `ProtocolErrorRule`.
- Pluggable LLM pricing profiles (`Claude Sonnet 4`, `Claude Opus 4`, `GPT-5`, `GPT-4.1 mini`, `Grok 4`, `Gemini 2.5 Pro`, `Gemini 2.5 Flash`).
- Request replay engine over both HTTP and stdio (`mcpscope replay` + interactive `[r]` replay in TUI).
- Non-interactive CI audit command (`mcpscope analyze --format json --fail-on-leak`).
