use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::path::Path;

/// A custom leak rule: a named regular expression matched against serialized event payloads.
#[derive(Debug, Clone, Deserialize)]
pub struct LeakRule {
    pub name: String,
    pub pattern: String,
}

/// User configuration loaded from `mcpscope.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Custom regex leak rules (`[[leak_rules]]` entries).
    pub leak_rules: Vec<LeakRule>,
    /// Tool names that should be ignored by all diagnostic rules.
    pub ignored_tools: Vec<String>,
    /// Warn when an event's estimated token count exceeds this value.
    pub max_token_budget: Option<usize>,
    /// Warn when an event's estimated cost exceeds this USD value.
    pub max_cost_budget_usd: Option<f64>,
}

impl Config {
    /// Parse configuration from TOML text.
    pub fn parse(text: &str) -> Result<Self> {
        let config: Config = toml::from_str(text).context("Invalid mcpscope.toml schema")?;
        for rule in &config.leak_rules {
            Regex::new(&rule.pattern).with_context(|| {
                format!(
                    "Invalid regex in leak rule `{}`: {}",
                    rule.name, rule.pattern
                )
            })?;
        }
        Ok(config)
    }

    /// Default config file name searched in the working directory.
    pub const DEFAULT_FILE: &'static str = "mcpscope.toml";
}

/// Load a config from an explicit path, or from `mcpscope.toml` in the working
/// directory when no path is given. A missing default file yields an empty config.
pub fn load_config(path: Option<&Path>) -> Result<Config> {
    match path {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("Failed to read config file {}", path.display()))?;
            Config::parse(&text)
        }
        None => match std::fs::read_to_string(Config::DEFAULT_FILE) {
            Ok(text) => Config::parse(&text),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(err) => Err(err)
                .with_context(|| format!("Failed to read config file {}", Config::DEFAULT_FILE)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let cfg = Config::parse(
            r#"
ignored_tools = ["health_check"]
max_token_budget = 1000
max_cost_budget_usd = 0.5

[[leak_rules]]
name = "InternalSecret"
pattern = "INTERNAL-[A-Za-z0-9]+"

[[leak_rules]]
name = "InternalKey"
pattern = "internal-token-[a-z]+"
"#,
        )
        .unwrap();
        assert_eq!(cfg.leak_rules.len(), 2);
        assert_eq!(cfg.leak_rules[0].name, "InternalSecret");
        assert_eq!(cfg.leak_rules[0].pattern, "INTERNAL-[A-Za-z0-9]+");
        assert_eq!(cfg.ignored_tools, vec!["health_check"]);
        assert_eq!(cfg.max_token_budget, Some(1000));
        assert_eq!(cfg.max_cost_budget_usd, Some(0.5));
    }

    #[test]
    fn parses_empty_config() {
        let cfg = Config::parse("").unwrap();
        assert!(cfg.leak_rules.is_empty());
        assert!(cfg.ignored_tools.is_empty());
        assert_eq!(cfg.max_token_budget, None);
        assert_eq!(cfg.max_cost_budget_usd, None);
    }

    #[test]
    fn rejects_invalid_regex() {
        let bad = r#"[[leak_rules]]
name = "x"
pattern = "[""#;
        let err = Config::parse(bad).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("Invalid regex"), "unexpected error: {msg}");
    }
}
