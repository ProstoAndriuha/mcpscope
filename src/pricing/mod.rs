use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Pricing profile for an LLM model (USD per 1M tokens).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelPricing {
    pub id: &'static str,
    pub display_name: &'static str,
    pub provider: &'static str,
    /// USD per 1,000,000 input tokens
    pub input_per_million: f64,
    /// USD per 1,000,000 output tokens
    pub output_per_million: f64,
}

impl ModelPricing {
    /// Estimate USD cost given input and output token counts.
    pub fn estimate_cost(&self, input_tokens: usize, output_tokens: usize) -> f64 {
        let in_cost = (input_tokens as f64 / 1_000_000.0) * self.input_per_million;
        let out_cost = (output_tokens as f64 / 1_000_000.0) * self.output_per_million;
        in_cost + out_cost
    }
}

/// Built-in model catalog. Contributors can easily add new models here.
pub const MODELS: &[ModelPricing] = &[
    ModelPricing {
        id: "claude-sonnet-4",
        display_name: "Claude Sonnet 4",
        provider: "Anthropic",
        input_per_million: 3.00,
        output_per_million: 15.00,
    },
    ModelPricing {
        id: "claude-opus-4",
        display_name: "Claude Opus 4",
        provider: "Anthropic",
        input_per_million: 15.00,
        output_per_million: 75.00,
    },
    ModelPricing {
        id: "gpt-5",
        display_name: "GPT-5",
        provider: "OpenAI",
        input_per_million: 2.50,
        output_per_million: 10.00,
    },
    ModelPricing {
        id: "gpt-4.1-mini",
        display_name: "GPT-4.1 mini",
        provider: "OpenAI",
        input_per_million: 0.40,
        output_per_million: 1.60,
    },
    ModelPricing {
        id: "grok-4",
        display_name: "Grok 4",
        provider: "xAI",
        input_per_million: 3.00,
        output_per_million: 15.00,
    },
    ModelPricing {
        id: "gemini-2.5-pro",
        display_name: "Gemini 2.5 Pro",
        provider: "Google",
        input_per_million: 1.25,
        output_per_million: 10.00,
    },
    ModelPricing {
        id: "gemini-2.5-flash",
        display_name: "Gemini 2.5 Flash",
        provider: "Google",
        input_per_million: 0.15,
        output_per_million: 0.60,
    },
];

/// Look up a model pricing profile by id (case-insensitive), falling back to the first model.
pub fn find_model(id: &str) -> &'static ModelPricing {
    MODELS
        .iter()
        .find(|m| m.id.eq_ignore_ascii_case(id))
        .unwrap_or(&MODELS[0])
}

/// Fast, zero-dependency token count estimator for raw strings.
/// Uses a ~3.7 chars/token heuristic calibrated for JSON + English + code payloads.
pub fn estimate_tokens_str(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let chars = text.chars().count();
    ((chars as f64) / 3.7).ceil() as usize
}

/// Estimate tokens for a JSON-RPC payload. If the payload contains an explicit
/// `usage.total_tokens` field (e.g. from MCP `sampling/createMessage`), prefer that.
pub fn estimate_tokens_json(val: &Value) -> usize {
    if let Some(total) = val
        .pointer("/result/usage/total_tokens")
        .or_else(|| val.pointer("/usage/total_tokens"))
        .and_then(Value::as_u64)
    {
        return total as usize;
    }
    let serialized = serde_json::to_string(val).unwrap_or_default();
    estimate_tokens_str(&serialized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_tokens_and_cost() {
        let model = find_model("claude-sonnet-4");
        assert_eq!(model.id, "claude-sonnet-4");
        let cost = model.estimate_cost(100_000, 10_000);
        // 0.1 * 3.0 + 0.01 * 15.0 = 0.30 + 0.15 = 0.45
        assert!((cost - 0.45).abs() < 1e-9);
    }

    #[test]
    fn prefers_explicit_usage_when_present() {
        let val = serde_json::json!({
            "result": {
                "usage": { "total_tokens": 1337 },
                "content": "hi"
            }
        });
        assert_eq!(estimate_tokens_json(&val), 1337);
    }
}
