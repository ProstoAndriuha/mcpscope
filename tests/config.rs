use mcpscope::config::{load_config, Config, LeakRule};
use mcpscope::protocol::{Direction, FrameCorrelator, McpEvent, TransportKind};
use mcpscope::rules::Severity;
use mcpscope::session::Session;
use std::env;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

fn ingest(raw: &str) -> McpEvent {
    let mut corr = FrameCorrelator::new();
    corr.ingest_json(raw, Direction::ClientToServer, TransportKind::Stdio)
        .unwrap()
}

fn write_temp_config(text: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("mcpscope.toml");
    fs::write(&path, text).unwrap();
    (dir, path)
}

#[test]
fn loads_config_from_explicit_path() {
    let (dir, path) = write_temp_config(
        r#"
ignored_tools = ["health_check"]
max_token_budget = 1000
max_cost_budget_usd = 0.5

[[leak_rules]]
name = "InternalSecret"
pattern = "INTERNAL-[A-Za-z0-9]+"
"#,
    );
    let cfg = load_config(Some(&path)).unwrap();
    assert_eq!(cfg.leak_rules.len(), 1);
    assert_eq!(cfg.leak_rules[0].name, "InternalSecret");
    assert_eq!(cfg.leak_rules[0].pattern, "INTERNAL-[A-Za-z0-9]+");
    assert_eq!(cfg.ignored_tools, vec!["health_check"]);
    assert_eq!(cfg.max_token_budget, Some(1000));
    assert_eq!(cfg.max_cost_budget_usd, Some(0.5));
    drop(dir);
}

#[test]
fn loads_default_config_from_working_directory() {
    let dir = TempDir::new().unwrap();
    let old = env::current_dir().unwrap();
    env::set_current_dir(dir.path()).unwrap();
    let cfg = load_config(None).unwrap();
    env::set_current_dir(&old).unwrap();

    assert!(cfg.leak_rules.is_empty());
    assert!(cfg.ignored_tools.is_empty());
    assert_eq!(cfg.max_token_budget, None);

    fs::write(dir.path().join("mcpscope.toml"), "max_token_budget = 42\n").unwrap();
    env::set_current_dir(dir.path()).unwrap();
    let cfg = load_config(None).unwrap();
    env::set_current_dir(&old).unwrap();
    assert_eq!(cfg.max_token_budget, Some(42));
}

#[test]
fn custom_leak_rule_and_ignored_tools_are_applied() {
    let cfg = Config {
        leak_rules: vec![LeakRule {
            name: "InternalSecret".to_string(),
            pattern: "INTERNAL-[A-Za-z0-9]+".to_string(),
        }],
        ignored_tools: vec!["health_check".to_string()],
        max_token_budget: None,
        max_cost_budget_usd: None,
    };

    let fake_token = format!("sk-proj-{}", "1234567890abcdefghijkl");
    let secret_raw = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"health_check","arguments":{{"token":"{fake_token}"}}}}}}"#
    );
    let secret_other_raw = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"other_tool","arguments":{{"token":"{fake_token}"}}}}}}"#
    );
    let internal_raw = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"internal_probe","arguments":{"note":"INTERNAL-abc123"}}}"#;

    let mut corr = FrameCorrelator::new();
    let ignored = corr
        .ingest_json(&secret_raw, Direction::ClientToServer, TransportKind::Stdio)
        .unwrap();
    let other = corr
        .ingest_json(
            &secret_other_raw,
            Direction::ClientToServer,
            TransportKind::Stdio,
        )
        .unwrap();
    let internal = corr
        .ingest_json(
            internal_raw,
            Direction::ClientToServer,
            TransportKind::Stdio,
        )
        .unwrap();

    let mut session = Session::new_with_config(&cfg);
    for event in [&ignored, &other, &internal] {
        session.push(event.clone());
    }

    // Ignored tool: no secret-leak finding.
    assert!(session
        .findings_for_event(ignored.seq)
        .iter()
        .all(|f| f.rule_id != "secret-leak"));
    // Non-ignored tool: secret leak still detected.
    assert!(session
        .findings_for_event(other.seq)
        .iter()
        .any(|f| f.rule_id == "secret-leak"));
    // Custom leak rule fires with Critical severity.
    assert!(session
        .findings_for_event(internal.seq)
        .iter()
        .any(|f| f.rule_id == "custom-leak" && f.severity == Severity::Critical));
}

fn big_event() -> McpEvent {
    let big = "x".repeat(2_000);
    let raw = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{}},"result":{{"content":[{{"type":"text","text":"{big}"}}]}}}}"#
    );
    ingest(&raw)
}

#[test]
fn token_budget_warning_is_emitted() {
    let cfg = Config {
        max_token_budget: Some(10),
        ..Default::default()
    };
    let event = big_event();
    assert!(event.estimated_tokens > 10);
    let mut session = Session::new_with_config(&cfg);
    let seq = event.seq;
    session.push(event.clone());
    let findings = session.findings_for_event(seq);
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "token-budget" && f.severity == Severity::Warning));
}

#[test]
fn cost_budget_warning_is_emitted() {
    let cfg = Config {
        max_cost_budget_usd: Some(0.000001),
        ..Default::default()
    };
    let event = big_event();
    assert!(event.estimated_tokens > 0);
    let mut session = Session::new_with_config(&cfg);
    let seq = event.seq;
    session.push(event.clone());
    let findings = session.findings_for_event(seq);
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "cost-budget" && f.severity == Severity::Warning));
}
