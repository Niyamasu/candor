//! Diagnostic log: one JSON object per line in a daily file inside a sandbox folder, with the
//! decision fields, and never the content of a logged file.

#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    reason = "test helpers: an unreadable log folder fails the test"
)]

use std::path::{Path, PathBuf};

use candor_core::logging::{
    DECISION_EVENT, DEFAULT_RETENTION_FILES, DecisionEvent, LOG_FILE_PREFIX, LoggingError,
    file_subscriber, init_file_logging, log_decision,
};
use candor_testkit::Sandbox;

/// Every line of every log file in `dir`.
fn log_lines(dir: &Path) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();

    for entry in std::fs::read_dir(dir).unwrap() {
        let path: PathBuf = entry.unwrap().path();
        let is_log = path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(LOG_FILE_PREFIX));

        if is_log {
            let text: String = std::fs::read_to_string(&path).unwrap();
            lines.extend(text.lines().map(str::to_owned));
        } // End of if is_log.
    } // End of for entry.

    lines
} // End of fn log_lines.

#[test]
fn logging_writes_one_json_object_per_line_without_file_contents() {
    let sandbox: Sandbox = Sandbox::new("logging_json").unwrap();
    let log_dir: PathBuf = sandbox.path().join("logs");
    let item: PathBuf = sandbox.path().join("item.tmp");
    std::fs::write(&item, b"SECRET-FILE-CONTENT").unwrap();

    let (subscriber, guard) = file_subscriber(&log_dir, DEFAULT_RETENTION_FILES).unwrap();
    tracing::subscriber::with_default(subscriber, || {
        log_decision(&DecisionEvent {
            session: "session-1",
            rule_id: "win.user-temp",
            risk: "safe",
            path: &item,
            file_key: Some("0001:00ff"),
            decision: "quarantined",
            reason: "rule-matched",
            bytes: Some(19),
            os_code: None,
            error_chain: None,
        });
        tracing::warn!(event = "scan-limited", volume = "D:");
        tracing::debug!(event = "below-the-level");
    });
    drop(guard);

    let lines: Vec<String> = log_lines(&log_dir);
    let records: Vec<serde_json::Value> = lines
        .iter()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();

    assert_eq!(records.len(), 2, "{lines:?}");
    assert!(records.iter().all(serde_json::Value::is_object));

    let decision: &serde_json::Value = &records[0];

    assert_eq!(decision["event"], DECISION_EVENT);
    assert_eq!(decision["level"], "INFO");
    assert!(decision["timestamp"].is_string());
    assert_eq!(decision["session"], "session-1");
    assert_eq!(decision["rule_id"], "win.user-temp");
    assert_eq!(decision["risk"], "safe");
    assert_eq!(decision["path"], item.display().to_string());
    assert_eq!(decision["file_key"], "0001:00ff");
    assert_eq!(decision["decision"], "quarantined");
    assert_eq!(decision["reason"], "rule-matched");
    assert_eq!(decision["bytes"], 19);
    assert_eq!(records[1]["level"], "WARN");
    assert!(
        lines
            .iter()
            .all(|line| !line.contains("SECRET-FILE-CONTENT"))
    );
} // End of fn logging_writes_one_json_object_per_line_without_file_contents.

#[test]
fn logging_global_init_succeeds_once_then_refuses() {
    let sandbox: Sandbox = Sandbox::new("logging_global").unwrap();
    let log_dir: PathBuf = sandbox.path().join("logs");
    let first: Result<_, LoggingError> = init_file_logging(&log_dir, DEFAULT_RETENTION_FILES);
    let second: Result<_, LoggingError> = init_file_logging(&log_dir, DEFAULT_RETENTION_FILES);

    assert!(first.is_ok());
    assert!(matches!(second, Err(LoggingError::AlreadyInitialized)));
    tracing::info!(event = "global");
    drop(first);

    assert!(
        log_lines(&log_dir)
            .iter()
            .any(|line| line.contains("\"global\""))
    );
} // End of fn logging_global_init_succeeds_once_then_refuses.
