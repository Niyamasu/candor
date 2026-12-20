//! Runs the real `candor` executable: a scan of a temporary tree under `CANDOR_TEST_ROOT`
//! (created and removed by the testkit `Sandbox`), and one resources sample. Both are
//! read-only; the scan never leaves the sandbox.

#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers fail the test on any unexpected error"
)]

use std::process::{Command, Output};

use candor_testkit::{Sandbox, SandboxError};

const MIB: u64 = 1024 * 1024;

fn candor(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_candor"))
        .args(args)
        .output()
        .unwrap()
} // End of fn candor.

/// The sandbox, or `None` (with the reason logged) when no test root is configured.
fn sandbox(name: &str) -> Option<Sandbox> {
    match Sandbox::new(name) {
        Ok(sandbox) => Some(sandbox),
        Err(SandboxError::RootNotSet) => {
            eprintln!("skipped: CANDOR_TEST_ROOT is not set");
            None
        }
        Err(error) => panic!("sandbox refused: {error}"),
    }
} // End of fn sandbox.

#[test]
fn scan_of_a_sandbox_tree_reports_sizes_duplicates_and_empty_folders() {
    let Some(sandbox) = sandbox("real-binary") else {
        return;
    };
    let tree = sandbox.tree();
    tree.file_filled("media/big.bin", 3 * MIB, 1).unwrap();
    tree.file_filled("copies/one.bin", 2 * MIB, 7).unwrap();
    tree.file_filled("copies/two.bin", 2 * MIB, 7).unwrap();
    tree.file("notes.txt", 10).unwrap();
    tree.dir("empty/nested").unwrap();
    let target = sandbox.path().to_str().unwrap().to_owned();

    let output = candor(&["scan", &target, "--json", "--duplicates", "--empty-folders"]);

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["status"], "completed");
    assert_eq!(report["totals"]["files"], 4);
    assert_eq!(report["totals"]["logical_bytes"], 7 * MIB + 10);
    assert_eq!(
        report["largest_files"][0]["path"],
        format!("{target}\\media\\big.bin")
    );
    assert_eq!(report["duplicates"]["groups_found"], 1);
    assert_eq!(report["duplicates"]["redundant_bytes"], 2 * MIB);
    assert_eq!(report["empty_folders"]["count"], 2);
    assert_eq!(report["unreadable"]["total"], 0);
} // End of fn scan_of_a_sandbox_tree_reports_sizes_duplicates_and_empty_folders.

#[test]
fn text_scan_starts_with_the_target() {
    let Some(sandbox) = sandbox("real-binary-text") else {
        return;
    };
    sandbox.tree().file("a.txt", 5).unwrap();
    let target = sandbox.path().to_str().unwrap().to_owned();

    let output = candor(&["scan", &target]);

    let text = String::from_utf8(output.stdout).unwrap();
    let first_lines: Vec<&str> = text.lines().take(4).collect();
    eprintln!("first lines of `candor scan`:\n{}", first_lines.join("\n"));
    assert!(output.status.success());
    assert_eq!(
        text.lines().next().unwrap(),
        format!("Candor scan of {target}")
    );
} // End of fn text_scan_starts_with_the_target.

#[test]
fn one_resources_sample_reports_memory() {
    let output = candor(&["resources", "--samples", "1", "--json"]);

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["kind"], "resources");
    // The real-run gate (Phase 1 done-when): on this machine the lines must reconcile and add
    // up exactly to the physical total; a refused reconciliation fails the test.
    let memory = &report["memory"];
    assert!(
        memory["error"].is_null(),
        "reconciliation refused: {}",
        memory["error"]
    );
    assert_eq!(memory["lines_sum_to_total"], true);
    assert!(!memory["lines"].as_array().unwrap().is_empty());
} // End of fn one_resources_sample_reports_memory.
