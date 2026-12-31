use crate::config::Config;
use crate::pricing::find_model;
use crate::protocol::{Direction, FrameKind, McpEvent};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;

/// Severity level for a diagnostic finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Warning => "WARN",
            Severity::Critical => "CRIT",
        }
    }
}

/// A diagnostic finding emitted by a rule for a specific `McpEvent`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub event_seq: u64,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

/// Extensible trait for MCP traffic audit & leak-detection rules.
///
/// Contributors can implement this trait and register the rule in `RuleEngine::default()`.
pub trait DiagnosticRule: Send + Sync {
    fn id(&self) -> &'static str;
    fn evaluate(&self, event: &McpEvent) -> Vec<Finding>;
}

/// Runs all registered diagnostic rules against incoming MCP events.
pub struct RuleEngine {
    rules: Vec<Box<dyn DiagnosticRule>>,
    ignored_tools: HashSet<String>,
    max_token_budget: Option<usize>,
    max_cost_budget_usd: Option<f64>,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self {
            rules: vec![
                Box::new(SecretLeakRule),
                Box::new(TokenBloatRule {
                    warn_tokens: 4_000,
                    critical_tokens: 16_000,
                }),
                Box::new(SlowCallRule {
                    warn_ms: 2_000,
                    critical_ms: 8_000,
                }),
                Box::new(ProtocolErrorRule),
            ],
            ignored_tools: HashSet::new(),
            max_token_budget: None,
            max_cost_budget_usd: None,
        }
    }
}

impl RuleEngine {
    /// Build a rule engine from a loaded `mcpscope.toml` config:
    /// base rules plus custom leak rules, with ignored tools and budget thresholds applied.
    pub fn from_config(config: &Config) -> Self {
        let mut engine = Self::default();
        for rule in &config.leak_rules {
            let regex = Regex::new(&rule.pattern)
                .expect("leak rule patterns are validated when the config is parsed");
            engine.rules.push(Box::new(CustomLeakRule {
                name: rule.name.clone(),
                regex,
            }));
        }
        engine.ignored_tools = config.ignored_tools.iter().cloned().collect();
        engine.max_token_budget = config.max_token_budget;
        engine.max_cost_budget_usd = config.max_cost_budget_usd;
        engine
    }

    fn is_ignored(&self, event: &McpEvent) -> bool {
        event.method == "tools/call"
            && event
                .target_name
                .as_deref()
                .is_some_and(|name| self.ignored_tools.contains(name))
    }

    fn token_budget_finding(&self, event: &McpEvent) -> Option<Finding> {
        let max = self.max_token_budget?;
        if event.estimated_tokens > max {
            Some(Finding {
                rule_id: "token-budget".to_string(),
                event_seq: event.seq,
                severity: Severity::Warning,
                title: format!("Token budget exceeded ({})", max),
                detail: format!(
                    "`{}` event uses ~{} tokens, above the max of {max}.",
                    event.display_method(),
                    event.estimated_tokens
                ),
                remediation: "Raise the configured max_token_budget or slim down the tool output."
                    .to_string(),
            })
        } else {
            None
        }
    }

    fn cost_budget_finding(&self, event: &McpEvent) -> Option<Finding> {
        let max = self.max_cost_budget_usd?;
        let (input_tokens, output_tokens) = match event.direction {
            Direction::ClientToServer => (event.estimated_tokens, 0),
            Direction::ServerToClient => (0, event.estimated_tokens),
            _ => (0, 0),
        };
        let model = find_model("claude-sonnet-4");
        let cost = model.estimate_cost(input_tokens, output_tokens);
        if cost > max {
            Some(Finding {
                rule_id: "cost-budget".to_string(),
                event_seq: event.seq,
                severity: Severity::Warning,
                title: format!("Cost budget exceeded (${:.6})", max),
                detail: format!(
                    "`{}` event estimates to ${cost:.6}, above the max of ${max:.6}.",
                    event.display_method()
                ),
                remediation: "Switch to a cheaper model profile or reduce token usage.".to_string(),
            })
        } else {
            None
        }
    }

    pub fn evaluate(&self, event: &McpEvent) -> Vec<Finding> {
        if self.is_ignored(event) {
            return Vec::new();
        }
        let mut findings: Vec<Finding> = self
            .rules
            .iter()
            .flat_map(|rule| rule.evaluate(event))
            .collect();
        if let Some(f) = self.token_budget_finding(event) {
            findings.push(f);
        }
        if let Some(f) = self.cost_budget_finding(event) {
            findings.push(f);
        }
        findings
    }
}

/// Detects accidental credential or API key leakage in MCP tool calls and responses.
pub struct SecretLeakRule;

struct SecretPattern {
    name: &'static str,
    regex: Regex,
}

/// Name of the placeholder pattern that matches our own redaction marker.
///
/// Exported (JSONL) traces have their secrets replaced with
/// `[REDACTED: <kind>]`. Matching the marker on reload lets `analyze
/// --fail-on-leak` and the TUI alerts tab still report that a secret had
/// been present in the original traffic, without the secret itself.
const REDACTED_MARKER_NAME: &str = "Previously Redacted Secret";

fn secret_patterns() -> &'static [SecretPattern] {
    static PATTERNS: OnceLock<Vec<SecretPattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        // Order matters: more specific patterns come first so that, when
        // ranges overlap (e.g. `sk-ant-...` also matches the generic OpenAI
        // `sk-...` shape), the specific name wins. `evaluate` drops any
        // match that overlaps an already-accepted one.
        vec![
            SecretPattern {
                name: "GitHub Fine-Grained Personal Access Token",
                regex: Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b").unwrap(),
            },
            SecretPattern {
                name: "Stripe API Key",
                // `sk_*` (secret) and `rk_*` (restricted) keys only.
                // `pk_*` publishable keys are designed to be public, so
                // flagging them would be a false positive.
                regex: Regex::new(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b").unwrap(),
            },
            SecretPattern {
                name: "Stripe Webhook Secret",
                regex: Regex::new(r"\bwhsec_[A-Za-z0-9]{16,}\b").unwrap(),
            },
            SecretPattern {
                name: "Anthropic API Key",
                regex: Regex::new(r"\bsk-ant-(?:api\d+-)?[A-Za-z0-9_-]{20,}\b").unwrap(),
            },
            SecretPattern {
                name: "OpenAI API Key",
                regex: Regex::new(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b").unwrap(),
            },
            SecretPattern {
                name: "xAI (Grok) API Key",
                regex: Regex::new(r"\bxai-[A-Za-z0-9_-]{20,}\b").unwrap(),
            },
            SecretPattern {
                name: "GitHub Personal Access Token",
                regex: Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b").unwrap(),
            },
            SecretPattern {
                name: "Google API Key",
                regex: Regex::new(r"\bAIza[0-9A-Za-z_-]{30,}\b").unwrap(),
            },
            SecretPattern {
                name: "AWS Access Key ID",
                regex: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
            },
            SecretPattern {
                name: "Private Key Block",
                regex: Regex::new(
                    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----(?:[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)?",
                )
                .unwrap(),
            },
            SecretPattern {
                name: "Bearer Authorization Token",
                regex: Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._-]{24,}").unwrap(),
            },
            SecretPattern {
                name: REDACTED_MARKER_NAME,
                regex: Regex::new(r"\[REDACTED: [^\]]+\]").unwrap(),
            },
        ]
    })
}

/// Replacement text for a matched secret. The placeholder deliberately
/// contains none of the secret material, so it never re-matches a
/// credential pattern and redaction is idempotent.
fn redaction_placeholder(name: &str, matched: &str) -> String {
    if name == "Bearer Authorization Token" {
        // Keep the scheme word so surrounding log/JSON text stays readable.
        format!("Bearer [REDACTED: {name}]")
    } else {
        let _ = matched;
        format!("[REDACTED: {name}]")
    }
}

/// Replace every secret-shaped substring in `text` with a redaction
/// placeholder. Used for free-form text (stderr lines, error messages).
pub fn redact_secrets_in_str(text: &str) -> String {
    let mut out = text.to_string();
    for pattern in secret_patterns() {
        if pattern.name == REDACTED_MARKER_NAME {
            continue; // already a placeholder; keep it as the marker
        }
        let name = pattern.name;
        out = pattern
            .regex
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                redaction_placeholder(name, caps.get(0).map_or("", |m| m.as_str()))
            })
            .into_owned();
    }
    out
}

/// Return a copy of a JSON value with every secret-shaped substring in
/// string values (and object keys) replaced by a redaction placeholder.
///
/// Redacting the parsed `Value` tree - rather than regexing serialized
/// JSON text - guarantees the result still serializes to valid JSON with
/// the same structure: only characters inside strings change.
pub fn redact_secrets(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(s) => Value::String(redact_secrets_in_str(s)),
        Value::Array(items) => Value::Array(items.iter().map(redact_secrets).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (redact_secrets_in_str(k), redact_secrets(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Return a copy of `event` safe to display or export: payload, method,
/// target name and RPC id have any secret-shaped substrings redacted.
/// The in-memory original is untouched (replay keeps working locally).
pub fn redacted_event(event: &McpEvent) -> McpEvent {
    let mut redacted = event.clone();
    redacted.payload = redact_secrets(&event.payload);
    redacted.method = redact_secrets_in_str(&event.method);
    redacted.target_name = event.target_name.as_deref().map(redact_secrets_in_str);
    redacted.rpc_id = event.rpc_id.as_deref().map(redact_secrets_in_str);
    redacted
}

/// Short, non-sensitive prefix of a matched secret for triage messages,
/// e.g. `ghp_`, `github_pat_`, `sk-ant-`, `AKIA`. Never includes any
/// entropy-bearing characters beyond the well-known type prefix.
fn secret_prefix(raw: &str) -> String {
    if raw.to_ascii_lowercase().starts_with("bearer") {
        return "Bearer".to_string();
    }
    if raw.starts_with("[REDACTED:") {
        return "[REDACTED]".to_string();
    }
    // Only well-known, non-entropy type prefixes are ever shown. Anything
    // past the prefix is credential material and stays out of messages.
    const KNOWN_PREFIXES: &[&str] = &[
        "github_pat_",
        "-----BEGIN",
        "sk-ant-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "rk_test_",
        "sk-proj-",
        "whsec_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "xai-",
        "sk-",
        "AKIA",
        "ASIA",
        "AIza",
    ];
    for prefix in KNOWN_PREFIXES {
        if raw.starts_with(prefix) {
            return (*prefix).to_string();
        }
    }
    raw.chars().take(4).collect()
}

fn redact_match(raw: &str, name: &str) -> String {
    if name == REDACTED_MARKER_NAME {
        // Already a placeholder - safe to quote verbatim.
        return raw.to_string();
    }
    // Intentionally reveals no secret characters beyond the type prefix
    // (the previous head/tail excerpt leaked the last 4 characters).
    format!("{}... [REDACTED: {}]", secret_prefix(raw), name)
}

impl DiagnosticRule for SecretLeakRule {
    fn id(&self) -> &'static str {
        "secret-leak"
    }

    fn evaluate(&self, event: &McpEvent) -> Vec<Finding> {
        let serialized = serde_json::to_string(&event.payload).unwrap_or_default();
        let mut findings = Vec::new();
        // Byte ranges already reported, so overlapping shapes (e.g. the
        // generic OpenAI pattern also matching an Anthropic key) produce
        // a single finding named after the most specific pattern.
        let mut accepted: Vec<(usize, usize)> = Vec::new();

        for pattern in secret_patterns() {
            for m in pattern.regex.find_iter(&serialized) {
                if accepted
                    .iter()
                    .any(|&(start, end)| m.start() < end && start < m.end())
                {
                    continue;
                }
                accepted.push((m.start(), m.end()));
                let title = if pattern.name == REDACTED_MARKER_NAME {
                    "Previously redacted secret in exported trace".to_string()
                } else {
                    format!("Potential {} leak", pattern.name)
                };
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    event_seq: event.seq,
                    severity: Severity::Critical,
                    title,
                    detail: format!(
                        "Matched `{}` inside `{}` ({} {}).",
                        redact_match(m.as_str(), pattern.name),
                        event.display_method(),
                        event.direction.symbol(),
                        event.kind.label()
                    ),
                    remediation: "Scrub secrets before returning tool output to the LLM context, and rotate the exposed credential if it was sent to a remote model.".to_string(),
                });
                break; // one finding per pattern type, as before
            }
        }
        findings
    }
}

/// A user-defined leak rule loaded from `mcpscope.toml`.
pub struct CustomLeakRule {
    pub name: String,
    pub regex: Regex,
}

impl DiagnosticRule for CustomLeakRule {
    fn id(&self) -> &'static str {
        "custom-leak"
    }

    fn evaluate(&self, event: &McpEvent) -> Vec<Finding> {
        let serialized = serde_json::to_string(&event.payload).unwrap_or_default();
        if self.regex.is_match(&serialized) {
            vec![Finding {
                rule_id: self.id().to_string(),
                event_seq: event.seq,
                severity: Severity::Critical,
                title: format!("Potential {} leak", self.name),
                detail: format!(
                    "Matched `[REDACTED: {}]` inside `{}` ({} {}).",
                    self.name,
                    event.display_method(),
                    event.direction.symbol(),
                    event.kind.label()
                ),
                remediation: "Scrub the custom pattern value before returning tool output to the LLM context.".to_string(),
            }]
        } else {
            Vec::new()
        }
    }
}

/// Flags oversized JSON-RPC frames that silently burn LLM context window and budget.
pub struct TokenBloatRule {
    pub warn_tokens: usize,
    pub critical_tokens: usize,
}

impl DiagnosticRule for TokenBloatRule {
    fn id(&self) -> &'static str {
        "token-bloat"
    }

    fn evaluate(&self, event: &McpEvent) -> Vec<Finding> {
        if event.estimated_tokens < self.warn_tokens {
            return Vec::new();
        }
        let severity = if event.estimated_tokens >= self.critical_tokens {
            Severity::Critical
        } else {
            Severity::Warning
        };
        let remediation = if event.method == "tools/list" {
            "Trim verbose JSON schema descriptions or dynamically expose only relevant tools."
        } else {
            "Paginate, truncate, or summarize large tool outputs before returning them to the agent."
        };
        vec![Finding {
            rule_id: self.id().to_string(),
            event_seq: event.seq,
            severity,
            title: format!("Token bloat (~{} tokens)", event.estimated_tokens),
            detail: format!(
                "`{}` payload is {} bytes (~{} tokens), which consumes significant context.",
                event.display_method(),
                event.bytes,
                event.estimated_tokens
            ),
            remediation: remediation.to_string(),
        }]
    }
}

/// Flags slow MCP round-trips that stall agent execution loops.
pub struct SlowCallRule {
    pub warn_ms: u64,
    pub critical_ms: u64,
}

impl DiagnosticRule for SlowCallRule {
    fn id(&self) -> &'static str {
        "slow-call"
    }

    fn evaluate(&self, event: &McpEvent) -> Vec<Finding> {
        let Some(ms) = event.latency_ms else {
            return Vec::new();
        };
        if ms < self.warn_ms {
            return Vec::new();
        }
        let severity = if ms >= self.critical_ms {
            Severity::Critical
        } else {
            Severity::Warning
        };
        vec![Finding {
            rule_id: self.id().to_string(),
            event_seq: event.seq,
            severity,
            title: format!("Slow MCP call ({ms} ms)"),
            detail: format!("`{}` took {ms} ms to respond.", event.display_method()),
            remediation:
                "Add caching, tighten upstream timeouts, or stream partial progress notifications."
                    .to_string(),
        }]
    }
}

/// Flags JSON-RPC protocol errors and MCP `isError: true` tool results.
pub struct ProtocolErrorRule;

impl DiagnosticRule for ProtocolErrorRule {
    fn id(&self) -> &'static str {
        "protocol-error"
    }

    fn evaluate(&self, event: &McpEvent) -> Vec<Finding> {
        if !event.is_error || event.kind == FrameKind::Diagnostic {
            return Vec::new();
        }
        let err_msg = event
            .payload
            .pointer("/error/message")
            .and_then(|v| v.as_str())
            .or_else(|| {
                event
                    .payload
                    .pointer("/result/content/0/text")
                    .and_then(|v| v.as_str())
            })
            .unwrap_or("Tool or JSON-RPC call returned an error");

        vec![Finding {
            rule_id: self.id().to_string(),
            event_seq: event.seq,
            severity: Severity::Warning,
            title: format!("MCP error in `{}`", event.display_method()),
            // Redact before truncating so a secret straddling the cutoff
            // cannot leak a partial fragment into the alert view.
            detail: redact_secrets_in_str(err_msg).chars().take(180).collect(),
            remediation: "Inspect request arguments and server logs; consider returning structured, actionable error messages so the agent can self-correct.".to_string(),
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Direction, FrameCorrelator, TransportKind};

    #[test]
    fn catches_leaked_api_key_and_redacts_detail() {
        let mut corr = FrameCorrelator::new();
        let event = corr
            .ingest_json(
                r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop"}]}}"#,
                Direction::ServerToClient,
                TransportKind::Stdio,
            )
            .unwrap();

        let engine = RuleEngine::default();
        let findings = engine.evaluate(&event);
        assert!(findings.iter().any(|f| f.rule_id == "secret-leak"));
        assert!(!findings[0].detail.contains("1234567890abcdefghijkl"));
    }

    #[test]
    fn catches_token_bloat() {
        let mut corr = FrameCorrelator::new();
        let huge = "x".repeat(20_000);
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": { "content": [{ "type": "text", "text": huge }] }
        });
        let event = corr.ingest_value(
            payload,
            20_100,
            Direction::ServerToClient,
            TransportKind::Http,
            chrono::Utc::now(),
        );
        let engine = RuleEngine::default();
        let findings = engine.evaluate(&event);
        assert!(findings.iter().any(|f| f.rule_id == "token-bloat"));
    }

    fn event_with_text(text: &str) -> McpEvent {
        let mut corr = FrameCorrelator::new();
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "content": [{ "type": "text", "text": text }] }
        });
        corr.ingest_value(
            payload,
            100,
            Direction::ServerToClient,
            TransportKind::Stdio,
            chrono::Utc::now(),
        )
    }

    fn secret_findings(text: &str) -> Vec<Finding> {
        RuleEngine::default()
            .evaluate(&event_with_text(text))
            .into_iter()
            .filter(|f| f.rule_id == "secret-leak")
            .collect()
    }

    #[test]
    fn detects_each_common_secret_format() {
        // All values are synthetic, shaped like the real formats.
        let cases: Vec<(String, &str)> = vec![
            (format!("ghp_{}", "A1b2".repeat(9)), "GitHub Personal Access"),
            (
                format!("github_pat_{}", "Ab1_".repeat(21)),
                "GitHub Fine-Grained",
            ),
            (format!("gho_{}", "C3d4".repeat(9)), "GitHub Personal Access"),
            (format!("sk_live_{}", "aB3".repeat(8)), "Stripe API Key"),
            (format!("sk_test_{}", "aB3".repeat(8)), "Stripe API Key"),
            (format!("rk_live_{}", "aB3".repeat(8)), "Stripe API Key"),
            (format!("whsec_{}", "aB3".repeat(8)), "Stripe Webhook Secret"),
            (
                format!("sk-ant-api03-{}", "x1Y2".repeat(8)),
                "Anthropic API Key",
            ),
            (format!("sk-ant-{}", "x1Y2".repeat(8)), "Anthropic API Key"),
            (format!("sk-proj-{}", "p9Q8".repeat(8)), "OpenAI API Key"),
            (format!("sk-{}", "m5N6".repeat(8)), "OpenAI API Key"),
            (format!("xai-{}", "g7H8".repeat(10)), "xAI (Grok) API Key"),
            // AWS documentation example access key id (16 chars after AKIA).
            (format!("AKIA{}", "IOSFODNN7EXAMPLE"), "AWS Access Key ID"),
            (format!("ASIA{}", "Z9Y8".repeat(4)), "AWS Access Key ID"),
            (
                format!("AIza{}", "sY5t-9_".repeat(5)),
                "Google API Key",
            ),
            (
                "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"
                    .to_string(),
                "Bearer Authorization Token",
            ),
            (
                "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
                    .to_string(),
                "Private Key Block",
            ),
        ];

        for (secret, expected_title) in cases {
            let findings = secret_findings(&format!("leaked credential: {secret}"));
            assert_eq!(
                findings.len(),
                1,
                "expected exactly one finding for {expected_title}, got {findings:?}"
            );
            let finding = &findings[0];
            assert!(
                finding.title.contains(expected_title),
                "title {:?} should mention {expected_title}",
                finding.title
            );
            assert_eq!(finding.severity, Severity::Critical);
            // The alert itself must not disclose the secret (or its tail).
            assert!(
                !finding.detail.contains(secret.as_str()),
                "detail leaked the secret: {}",
                finding.detail
            );
            // For the PEM case the last 4 chars are just the `-----`
            // fence, which legitimately appears in the prefix; check a
            // body fragment instead.
            let probe = if secret.starts_with("-----") {
                "MIIEvQIB"
            } else {
                &secret[secret.len() - 4..]
            };
            assert!(
                !finding.detail.contains(probe),
                "detail leaked part of the secret: {}",
                finding.detail
            );
        }
    }

    #[test]
    fn detects_secret_in_request_arguments() {
        let mut corr = FrameCorrelator::new();
        let secret = format!("github_pat_{}", "Ab1_".repeat(21));
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "run_env",
                "arguments": { "env": { "GITHUB_TOKEN": secret } }
            }
        });
        let event = corr.ingest_value(
            payload,
            200,
            Direction::ClientToServer,
            TransportKind::Stdio,
            chrono::Utc::now(),
        );
        let findings: Vec<_> = RuleEngine::default()
            .evaluate(&event)
            .into_iter()
            .filter(|f| f.rule_id == "secret-leak")
            .collect();
        assert_eq!(findings.len(), 1);
        assert!(findings[0].title.contains("GitHub Fine-Grained"));
    }

    #[test]
    fn overlapping_shapes_produce_a_single_finding() {
        // `sk-ant-api03-...` also matches the generic OpenAI `sk-...`
        // shape; the specific Anthropic name must win exactly once.
        let secret = format!("sk-ant-api03-{}", "x1Y2".repeat(8));
        let findings = secret_findings(&secret);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].title.contains("Anthropic"));
    }

    #[test]
    fn benign_text_is_not_flagged() {
        let cases = [
            // Word-boundary guards: prefixes embedded in longer words.
            "please run task_live_example_value_1234567890 for me",
            "the skill-anthem catalogue is indexed",
            // Too short to be the real credential shapes.
            "set sk_live_short and ghp_tiny in the example",
            "github_pat_short is only a placeholder name",
            "AKIA123SHORT",
            "AKIAabcdefghijklmnop", // lowercase is not an AWS key id
            "xai-12345 is truncated",
            "AIzaShortExample",
            // Bearer requires a long token, not the English word.
            "Bearer bonds are financial instruments yielding interest",
            "send a Bearer token with the request",
            // Stripe publishable keys are public by design.
            "pk_live_aB3aB3aB3aB3aB3aB3aB3aB3 is meant to be shared",
            // Documentation placeholders.
            "replace <your-stripe-key-here> before deploying",
            "sk-ant-short",
            // Ordinary MCP traffic.
            "tools/list returned 42 tools",
        ];
        for text in cases {
            let findings = secret_findings(text);
            assert!(
                findings.is_empty(),
                "false positive for {text:?}: {findings:?}"
            );
        }
    }

    #[test]
    fn redaction_preserves_json_structure() {
        let ghp = format!("ghp_{}", "A1b2".repeat(9));
        let stripe = format!("sk_live_{}", "aB3".repeat(8));
        let value = serde_json::json!({
            "env": format!("GITHUB_TOKEN={ghp}"),
            "nested": [stripe.clone(), 42, true, null, { "key": "plain" }],
            "count": 3,
        });

        let redacted = redact_secrets(&value);
        let serialized = serde_json::to_string(&redacted).unwrap();
        assert!(!serialized.contains(&ghp), "{serialized}");
        assert!(!serialized.contains(&stripe), "{serialized}");
        assert!(serialized.contains("[REDACTED: GitHub Personal Access Token]"));
        assert!(serialized.contains("[REDACTED: Stripe API Key]"));
        // Surrounding non-secret text and non-string values survive.
        assert!(serialized.contains("GITHUB_TOKEN="));
        assert_eq!(redacted["nested"][1], 42);
        assert_eq!(redacted["nested"][2], true);
        assert!(redacted["nested"][3].is_null());
        assert_eq!(redacted["count"], 3);
        // Still valid JSON with the same shape.
        let reparsed: serde_json::Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(reparsed, redacted);
        // Idempotent: redacting a redacted value changes nothing.
        assert_eq!(redact_secrets(&redacted), redacted);
    }

    #[test]
    fn redaction_handles_bearer_and_private_key_block() {
        let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payloadpart1234567890";
        let text = format!("Authorization: Bearer {token}");
        let redacted = redact_secrets_in_str(&text);
        assert!(!redacted.contains(token), "{redacted}");
        assert!(redacted.contains("Bearer [REDACTED: Bearer Authorization Token]"));

        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCSECRET99";
        let pem = format!("-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----");
        let redacted = redact_secrets_in_str(&pem);
        assert!(!redacted.contains(body), "{redacted}");
        assert!(redacted.contains("[REDACTED: Private Key Block]"));
    }

    #[test]
    fn redacted_marker_still_alerts_on_reload() {
        let findings = secret_findings("value was [REDACTED: Stripe API Key]");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].title.contains("Previously redacted"));
    }

    #[test]
    fn protocol_error_detail_is_redacted() {
        let mut corr = FrameCorrelator::new();
        let secret = format!("ghp_{}", "A1b2".repeat(9));
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "error": { "code": -32603, "message": format!("upstream rejected {secret}") }
        });
        let event = corr.ingest_value(
            payload,
            120,
            Direction::ServerToClient,
            TransportKind::Stdio,
            chrono::Utc::now(),
        );
        let findings = RuleEngine::default().evaluate(&event);
        let proto = findings
            .iter()
            .find(|f| f.rule_id == "protocol-error")
            .expect("protocol-error finding");
        assert!(!proto.detail.contains(&secret), "{}", proto.detail);
        assert!(proto
            .detail
            .contains("[REDACTED: GitHub Personal Access Token]"));
    }
}
