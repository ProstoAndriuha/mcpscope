use mcpscope::config::{load_config, Config, LeakRule};
use mcpscope::protocol::{Direction, FrameCorrelator, McpEvent, TransportKind};
use mcpscope::rules::Severity;
use mcpscope::session::Session;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

static CWD_LOCK: Mutex<()> = Mutex::new(());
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
    let _guard = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new().unwrap();
    let old = env::current_dir().unwrap();
    env::set_current_dir(dir.path()).unwrap();
    let cfg = load_config(None);
    env::set_current_dir(&old).unwrap();
    let cfg = cfg.unwrap();

    assert!(cfg.leak_rules.is_empty());
    assert!(cfg.ignored_tools.is_empty());
    assert_eq!(cfg.max_token_budget, None);

    fs::write(dir.path().join("mcpscope.toml"), "max_token_budget = 42\n").unwrap();
    env::set_current_dir(dir.path()).unwrap();
    let cfg = load_config(None);
    env::set_current_dir(&old).unwrap();
    assert_eq!(cfg.unwrap().max_token_budget, Some(42));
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

#[test]
fn has_secret_leak_includes_custom_leak_findings() {
    let cfg = Config {
        leak_rules: vec![LeakRule {
            name: "ShortPin".to_string(),
            pattern: r"\bPIN-[0-9]{4}\b".to_string(),
        }],
        ..Default::default()
    };
    let raw = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault","arguments":{"pin":"PIN-9876"}}}"#;
    let mut session = Session::new_with_config(&cfg);
    session.push(ingest(raw));
    assert!(session.has_secret_leak());
}

#[test]
fn custom_leak_rule_never_exposes_matched_characters() {
    let cfg = Config {
        leak_rules: vec![
            LeakRule {
                name: "ShortPin".to_string(),
                pattern: r"\b9876\b".to_string(),
            },
            LeakRule {
                name: "Previously Redacted Secret".to_string(),
                pattern: r"TOPSECRET-XYZ".to_string(),
            },
        ],
        ..Default::default()
    };
    let raw = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault","arguments":{"pin":"9876","raw":"TOPSECRET-XYZ"}}}"#;
    let mut session = Session::new_with_config(&cfg);
    session.push(ingest(raw));

    assert_eq!(session.findings.len(), 2);
    for finding in &session.findings {
        assert_eq!(finding.rule_id, "custom-leak");
        assert!(!finding.detail.contains("9876"), "{}", finding.detail);
        assert!(!finding.detail.contains("TOPSECRET"), "{}", finding.detail);
        assert!(finding.detail.contains("[REDACTED:"), "{}", finding.detail);
    }
}

#[test]
fn load_config_and_load_jsonl_propagate_default_config_errors() {
    let _guard = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new().unwrap();
    let old = env::current_dir().unwrap();

    // A directory named mcpscope.toml triggers a non-NotFound read error.
    fs::create_dir(dir.path().join("mcpscope.toml")).unwrap();
    env::set_current_dir(dir.path()).unwrap();
    let dir_err = load_config(None);
    env::set_current_dir(&old).unwrap();
    assert!(
        dir_err.is_err(),
        "expected error reading directory as config"
    );

    // Invalid TOML / regex in default mcpscope.toml must fail Session::load_jsonl too.
    fs::remove_dir(dir.path().join("mcpscope.toml")).unwrap();
    fs::write(
        dir.path().join("mcpscope.toml"),
        "[[leak_rules]]\nname = \"bad\"\npattern = \"[\"\n",
    )
    .unwrap();
    let trace = dir.path().join("trace.jsonl");
    fs::write(&trace, "").unwrap();

    env::set_current_dir(dir.path()).unwrap();
    let load_err = Session::load_jsonl(&trace);
    env::set_current_dir(&old).unwrap();
    assert!(
        load_err.is_err(),
        "expected Session::load_jsonl to surface invalid mcpscope.toml"
    );
}

#[test]
fn ignored_tools_only_scopes_to_tools_call_tool_names() {
    let cfg = Config {
        leak_rules: vec![LeakRule {
            name: "InternalSecret".to_string(),
            pattern: "INTERNAL-[A-Za-z0-9]+".to_string(),
        }],
        ignored_tools: vec!["health_check".to_string(), "tools/call".to_string()],
        ..Default::default()
    };

    let mut corr = FrameCorrelator::new();
    let prompt_same_name = corr
        .ingest_json(
            r#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"health_check","arguments":{"note":"INTERNAL-111"}}}"#,
            Direction::ClientToServer,
            TransportKind::Stdio,
        )
        .unwrap();
    let resource_same_name = corr
        .ingest_json(
            r#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"health_check","note":"INTERNAL-222"}}"#,
            Direction::ClientToServer,
            TransportKind::Stdio,
        )
        .unwrap();
    let other_tool = corr
        .ingest_json(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"other_tool","arguments":{"note":"INTERNAL-333"}}}"#,
            Direction::ClientToServer,
            TransportKind::Stdio,
        )
        .unwrap();
    let ignored_tool = corr
        .ingest_json(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"health_check","arguments":{"note":"INTERNAL-444"}}}"#,
            Direction::ClientToServer,
            TransportKind::Stdio,
        )
        .unwrap();

    let mut session = Session::new_with_config(&cfg);
    for ev in [
        &prompt_same_name,
        &resource_same_name,
        &other_tool,
        &ignored_tool,
    ] {
        session.push(ev.clone());
    }

    assert!(session
        .findings_for_event(prompt_same_name.seq)
        .iter()
        .any(|f| f.rule_id == "custom-leak"));
    assert!(session
        .findings_for_event(resource_same_name.seq)
        .iter()
        .any(|f| f.rule_id == "custom-leak"));
    assert!(session
        .findings_for_event(other_tool.seq)
        .iter()
        .any(|f| f.rule_id == "custom-leak"));
    assert!(session.findings_for_event(ignored_tool.seq).is_empty());
}
