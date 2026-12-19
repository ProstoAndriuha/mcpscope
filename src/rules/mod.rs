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
        self.ignored_tools.iter().any(|tool| {
            event.target_name.as_deref() == Some(tool.as_str()) || event.method == *tool
        })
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

fn secret_patterns() -> &'static [SecretPattern] {
    static PATTERNS: OnceLock<Vec<SecretPattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            SecretPattern {
                name: "OpenAI / Anthropic API Key",
                regex: Regex::new(r"\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{20,}\b").unwrap(),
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
                regex: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap(),
            },
            SecretPattern {
                name: "Private Key Block",
                regex: Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----").unwrap(),
            },
            SecretPattern {
                name: "Bearer Authorization Token",
                regex: Regex::new(r"(?i)Bearer\s+[A-Za-z0-9._-]{24,}").unwrap(),
            },
        ]
    })
}

fn redact_match(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 10 {
        return "***".to_string();
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}...{tail}")
}

impl DiagnosticRule for SecretLeakRule {
    fn id(&self) -> &'static str {
        "secret-leak"
    }

    fn evaluate(&self, event: &McpEvent) -> Vec<Finding> {
        let serialized = serde_json::to_string(&event.payload).unwrap_or_default();
        let mut findings = Vec::new();

        for pattern in secret_patterns() {
            if let Some(m) = pattern.regex.find(&serialized) {
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    event_seq: event.seq,
                    severity: Severity::Critical,
                    title: format!("Potential {} leak", pattern.name),
                    detail: format!(
                        "Matched `{}` inside `{}` ({} {}).",
                        redact_match(m.as_str()),
                        event.display_method(),
                        event.direction.symbol(),
                        event.kind.label()
                    ),
                    remediation: "Scrub secrets before returning tool output to the LLM context, and rotate the exposed credential if it was sent to a remote model.".to_string(),
                });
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
        match self.regex.find(&serialized) {
            Some(m) => vec![Finding {
                rule_id: self.id().to_string(),
                event_seq: event.seq,
                severity: Severity::Critical,
                title: format!("Potential {} leak", self.name),
                detail: format!(
                    "Matched `{}` inside `{}` ({} {}).",
                    redact_match(m.as_str()),
                    event.display_method(),
                    event.direction.symbol(),
                    event.kind.label()
                ),
                remediation: "Scrub the custom pattern value before returning tool output to the LLM context.".to_string(),
            }],
            None => Vec::new(),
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
            detail: err_msg.chars().take(180).collect(),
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
}
