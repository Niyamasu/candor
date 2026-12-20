//! Runs the real `candor recover` commands on synthetic image files written under
//! `CANDOR_TEST_ROOT` (created and removed by the testkit `Sandbox`). Every run is read-only
//! on the image; the only writes are the sandbox itself. A plan whose destination is on the
//! image's own volume is refused before anything is saved (part H.2.5).

#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers fail the test on any unexpected error"
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use candor_testkit::images::Scenario;
use candor_testkit::images::fat32::{HighWordDeletion, fat32_image};
use candor_testkit::{Sandbox, SandboxError};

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

/// Writes the synthetic FAT32 S2 image into the sandbox and returns its path.
fn write_image(sandbox: &Sandbox) -> PathBuf {
    let image = fat32_image(Scenario::S2, HighWordDeletion::Clear).unwrap();
    let path: PathBuf = sandbox.path().join("s2.img");

    std::fs::write(&path, &image.bytes).unwrap();
    path
} // End of fn write_image.

fn text(path: &Path) -> String {
    path.to_str().unwrap().to_owned()
} // End of fn text.

#[test]
fn scan_of_an_image_shows_the_limits_first_and_finds_the_deleted_file() {
    let Some(sandbox) = sandbox("recover-scan") else {
        return;
    };
    let image: String = text(&write_image(&sandbox));
    let data: String = text(&sandbox.path().join("data"));

    let output = candor(&["recover", "scan", "--image", &image, "--data-dir", &data]);
    let stdout: String = String::from_utf8_lossy(&output.stdout).into_owned();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let limits_at: usize = stdout.find("Before you scan").unwrap();
    let found_at: usize = stdout.find("Deleted files found:").unwrap();
    assert!(
        limits_at < found_at,
        "the limits panel must come first:\n{stdout}"
    );
    // The deleted entry, plus the same bytes found again by the free-space deep scan.
    assert!(stdout.contains("S2 photo"), "{stdout}");
    eprintln!("{stdout}");
    assert!(stdout.contains("Nothing was written"), "{stdout}");
    assert!(!sandbox.path().join("data").join("plans").exists());
} // End of fn scan_of_an_image_shows_the_limits_first_and_finds_the_deleted_file.

#[test]
fn scan_json_lists_limits_candidates_and_no_plan() {
    let Some(sandbox) = sandbox("recover-json") else {
        return;
    };
    let image: String = text(&write_image(&sandbox));
    let data: String = text(&sandbox.path().join("data"));

    let output = candor(&[
        "recover",
        "scan",
        "--image",
        &image,
        "--json",
        "--data-dir",
        &data,
    ]);

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["file_system"], "fat32");
    assert!(!report["limits"].as_array().unwrap().is_empty());
    let candidates = report["candidates"].as_array().unwrap();
    let has_named_entry = candidates
        .iter()
        .any(|candidate| candidate["source"]["kind"] != "carved" && !candidate["name"].is_null());

    assert!(!candidates.is_empty());
    assert!(has_named_entry, "{report:#}");
    assert!(report["plan_id"].is_null());
} // End of fn scan_json_lists_limits_candidates_and_no_plan.

#[test]
fn a_destination_on_the_image_volume_is_refused_and_no_plan_is_saved() {
    let Some(sandbox) = sandbox("recover-same-volume") else {
        return;
    };
    let image: String = text(&write_image(&sandbox));
    let data: String = text(&sandbox.path().join("data"));
    let out: String = text(&sandbox.path().join("out"));

    let output = candor(&[
        "recover",
        "scan",
        "--image",
        &image,
        "--to",
        &out,
        "--data-dir",
        &data,
    ]);

    assert!(!output.status.success());
    assert!(!sandbox.path().join("out").exists());
    assert!(!sandbox.path().join("data").join("plans").exists());
} // End of fn a_destination_on_the_image_volume_is_refused_and_no_plan_is_saved.

#[test]
fn limits_of_an_image_need_no_scan_and_a_missing_image_is_refused() {
    let Some(sandbox) = sandbox("recover-limits") else {
        return;
    };
    let image: String = text(&write_image(&sandbox));
    let missing: PathBuf = sandbox.path().join("missing.img");

    let limits = candor(&["recover", "limits", "--image", &image]);
    let refused = candor(&["recover", "limits", "--image", &text(&missing)]);

    assert!(limits.status.success());
    assert!(String::from_utf8_lossy(&limits.stdout).contains("Before you scan"));
    assert!(!refused.status.success());
} // End of fn limits_of_an_image_need_no_scan_and_a_missing_image_is_refused.

#[test]
fn a_volume_is_never_read_without_the_explicit_admin_choice() {
    let output = candor(&["recover", "scan", "--volume", "D:"]);

    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(2));
} // End of fn a_volume_is_never_read_without_the_explicit_admin_choice.
