//! Snapshots of the plan report (JSON and Markdown) and checks against its JSON Schema file.

#![forbid(unsafe_code)]
#![cfg(windows)]

mod cleaning_support;

use std::path::{Path, PathBuf};

use candor_core::cleaning::CleanupPlan;
use candor_core::report::REPORT_SCHEMA_VERSION;
use candor_core::report::plan_report::{PLAN_REPORT_KIND, to_json, to_markdown};
use candor_os::{FileTime, KnownFolder, OsErrorKind, ProcessUse};
use candor_testkit::fakes::FakeSyncRoots;
use cleaning_support::{IdFormatter, Machine, RuleText, file, placeholder, rule_set};

/// A plan with every kind of line: Safe, Review with a cloud warning, an OS mechanism, a
/// report-only line, skips and a limitation.
fn sample_plan() -> CleanupPlan {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();
    let downloads: PathBuf = machine.known(KnownFolder::Downloads);
    let installer: PathBuf = machine.known(KnownFolder::Windows).join("Installer");

    machine
        .add(temp.join("old.tmp"), file(4096, 30))
        .add(temp.join("held.tmp"), file(100, 30))
        .add(temp.join("cloud.tmp"), placeholder(10))
        .add(temp.join("locked").join("x.tmp"), file(1, 30))
        .add(downloads.join("setup.tmp"), file(2048, 90))
        .add(installer.join("a.msp"), file(9000, 400));
    machine
        .volume
        .fail_folder(temp.join("locked"), OsErrorKind::AccessDenied);
    machine.in_use.hold(
        temp.join("held.tmp"),
        ProcessUse {
            pid: 1,
            start_time: FileTime(1),
            name: "app".to_owned(),
        },
    );
    machine.sync = FakeSyncRoots::default().with_root(downloads, "OneDrive");

    let rules = rule_set(&[
        RuleText {
            older_than_days: Some(7),
            ..RuleText::default()
        },
        RuleText {
            id: "test.downloads",
            risk: "safe",
            roots: vec!["{known:Downloads}"],
            action: "kind = 'recycle'",
            ..RuleText::default()
        },
        RuleText {
            id: "test.dism",
            risk: "advanced",
            roots: Vec::new(),
            kind: "none",
            include: Vec::new(),
            action: "kind = 'os-command'\nprogram = 'dism'\n\
                     args = ['/Online', '/Cleanup-Image', '/StartComponentCleanup']\n\
                     dry_run_args = ['/Online', '/Cleanup-Image', '/AnalyzeComponentStore']\n\
                     needs_admin = true",
            ..RuleText::default()
        },
        RuleText {
            id: "test.installer",
            risk: "review",
            roots: vec![r"{known:Windows}\Installer"],
            include: vec!["*.msp"],
            action: "kind = 'report-only'",
            ..RuleText::default()
        },
    ]);

    machine.plan(&rules)
}

#[test]
fn cleaning_plan_json_report() {
    let json: String = to_json(&sample_plan()).expect("json");

    insta::assert_snapshot!(json);
}

#[test]
fn cleaning_plan_markdown_report() {
    let markdown: String = to_markdown(&sample_plan(), &IdFormatter).expect("markdown");

    insta::assert_snapshot!(markdown);
}

#[test]
fn cleaning_plan_json_validates_against_its_schema() {
    let json: String = to_json(&sample_plan()).expect("json");
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    let schema_path: &Path = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/schemas/plan-report.schema.json"
    ));
    let schema_text: String = std::fs::read_to_string(schema_path).expect("schema file");
    let schema: serde_json::Value = serde_json::from_str(&schema_text).expect("schema json");
    let validator = jsonschema::validator_for(&schema).expect("schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(&value)
        .map(|error| format!("{error} at {}", error.instance_path()))
        .collect();

    assert!(errors.is_empty(), "schema errors: {errors:#?}");
    assert_eq!(value["schema_version"], REPORT_SCHEMA_VERSION);
    assert_eq!(value["report_kind"], PLAN_REPORT_KIND);

    let mut broken = value.clone();

    broken["items"][0]["risk"] = serde_json::Value::from("unknown");
    assert!(
        !validator.is_valid(&broken),
        "the schema rejects a bad risk"
    );
}
