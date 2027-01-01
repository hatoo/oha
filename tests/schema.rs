use std::process::Command;

#[test]
fn schema_accepts_report_without_responses() {
    let output = Command::new(env!("CARGO_BIN_EXE_oha"))
        .args([
            "--no-tui",
            "--worker-threads",
            "1",
            "-n",
            "1",
            "--output-format",
            "json",
            "http://127.0.0.1:0",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let mut report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["summary"]["successRate"], 0.0);
    assert!(report["summary"]["average"].is_null());
    assert_eq!(report["statusCodeDistribution"], serde_json::json!({}));
    let schema: serde_json::Value = serde_json::from_str(include_str!("../schema.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<_> = validator
        .iter_errors(&report)
        .map(|e| e.to_string())
        .collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    report["summary"]["average"] = serde_json::json!("unknown");
    assert!(!validator.is_valid(&report));
}
