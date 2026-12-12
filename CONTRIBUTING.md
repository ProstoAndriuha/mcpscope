# Contributing to mcpscope

Thank you for your interest in contributing to `mcpscope`! We aim to keep the codebase clean, modular, and welcoming for first-time and experienced Rust contributors alike.

## Local Development Setup

### Prerequisites
- Rust `1.82+` (`rustup` recommended)
- Git

### Clone, Build & Test

```bash
git clone https://github.com/ProstoAndriuha/mcpscope.git
cd mcpscope

# Run unit + integration tests
cargo test

# Run linter and formatter checks
cargo fmt --check
cargo clippy --all-targets -- -D warnings

# Try the interactive demo TUI
cargo run -- demo
```

## Easy Extension Points

`mcpscope` is structured so you can contribute high-impact features without having to touch the entire codebase:

### 1. Add a New Diagnostic Rule (`src/rules/mod.rs`)
Implement the `DiagnosticRule` trait:
```rust
pub struct MyCustomRule;

impl DiagnosticRule for MyCustomRule {
    fn id(&self) -> &'static str {
        "my-custom-rule"
    }

    fn evaluate(&self, event: &McpEvent) -> Vec<Finding> {
        // Inspect event.method, event.payload, event.latency_ms, event.estimated_tokens...
        vec![]
    }
}
```
Register it in `RuleEngine::default()` and add a unit test in `src/rules/mod.rs`.

### 2. Add or Update an LLM Pricing Model (`src/pricing/mod.rs`)
Add a `ModelPricing` entry to the `MODELS` slice with its ID, display name, provider, and per-1M token pricing.

### 3. Add a New Transport or Exporter (`src/transport/`, `src/session/`)
Transports emit `McpEvent`s via an `tokio::sync::mpsc::UnboundedSender<McpEvent>`, so any new transport (e.g. WebSockets, Unix sockets, OpenTelemetry) plugs directly into the existing TUI and rule engine.

## Pull Request Guidelines

1. Keep PRs focused on a single logical change and link the relevant issue (`Closes #123`).
2. Add or update unit/integration tests for your change.
3. Ensure `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` all pass locally.
4. Be respectful and follow our [Code of Conduct](CODE_OF_CONDUCT.md).
