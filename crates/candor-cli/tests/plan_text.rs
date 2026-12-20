//! Insta snapshots of the Phase 2 text: the cleanup plan (dry run), the run preview and the
//! run summary, rendered through the real Fluent files.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::PathBuf;

use candor_cli::i18n::Localizer;
use candor_cli::plan_text::{PreviewLine, render_plan, render_preview, render_run};
use candor_core::cleaning::{
    CleanupPlan, ItemId, ItemKind, PLAN_SCHEMA_VERSION, PlanAction, PlanId, PlanItem, PlanSkip,
    PlanTotals, RuleRef, SkipReason, plan_hash,
};
use candor_core::execute::{ActionOutcome, ActionResult, ExecutionSummary, VolumeMeasurement};
use candor_os::cleaning::{FreeSpace, OsCommand, SyncProvider, SystemProgram};
use candor_os::{FileTime, Limitation, LimitationSeverity, Message};
use candor_rules::{RiskLevel, RuleSetHash};

fn rule(id: &str) -> RuleRef {
    RuleRef {
        rule_id: id.to_owned(),
        rule_version: "1.0.0".to_owned(),
        ruleset_id: "candor.windows.core".to_owned(),
        ruleset_version: "1.0.0".to_owned(),
        ruleset_hash: RuleSetHash([7; 32]),
    }
} // End of fn rule.

fn item(id: u32, path: &str, risk: RiskLevel, action: PlanAction, bytes: u64) -> PlanItem {
    let preselected = risk == RiskLevel::Safe;

    PlanItem {
        id: ItemId(id),
        path: PathBuf::from(path),
        file_key: None,
        kind: ItemKind::File,
        logical_size: bytes,
        allocated_size: bytes,
        last_write: Some(FileTime(133_000_000_000_000_000)),
        link_count: 1,
        reason: Message::new("plan-reason-file").with_arg("rule", "win.user-temp"),
        risk,
        action,
        rule: rule("win.user-temp"),
        cloud_warning: None,
        preselected,
    }
} // End of fn item.

fn sample_plan() -> CleanupPlan {
    let mut cloud = item(
        2,
        r"C:\Users\me\OneDrive\notes.tmp",
        RiskLevel::Review,
        PlanAction::Quarantine,
        2048,
    );
    let dism = OsCommand {
        program: SystemProgram::Dism,
        args: vec![OsString::from("/Online"), OsString::from("/Cleanup-Image")],
    };
    let mut mechanism = item(3, "", RiskLevel::Advanced, PlanAction::ReportOnly, 0);

    cloud.cloud_warning = Some(SyncProvider {
        name: "OneDrive".to_owned(),
    });
    cloud.preselected = false;
    mechanism.kind = ItemKind::Mechanism;
    mechanism.action = PlanAction::OsMechanism {
        command: dism.clone(),
        dry_run: Some(dism),
        needs_admin: true,
    };
    mechanism.preselected = false;

    CleanupPlan {
        schema_version: PLAN_SCHEMA_VERSION,
        id: PlanId("plan-0000000000000001".to_owned()),
        created_at: FileTime(133_100_000_000_000_000),
        items: vec![
            item(
                1,
                r"C:\Users\me\AppData\Local\Temp\old.tmp",
                RiskLevel::Safe,
                PlanAction::Quarantine,
                4096,
            ),
            cloud,
            mechanism,
        ],
        skipped: vec![PlanSkip {
            path: PathBuf::from(r"C:\Users\me\AppData\Local\Temp\held.tmp"),
            rule_id: "win.user-temp".to_owned(),
            reason: SkipReason::InUse,
        }],
        totals: PlanTotals {
            items: [1, 1, 1],
            allocated_bytes: [4096, 2048, 0],
            quarantine_bytes_freed_only_after_purge: 6144,
        },
        limitations: vec![Limitation::new(
            Message::new("plan-limitation-processes-unknown"),
            Message::new("plan-limitation-overlap-why"),
            LimitationSeverity::Partial,
        )],
    }
} // End of fn sample_plan.

#[test]
fn plan_text() {
    let localizer = Localizer::en_us().unwrap();
    let plan = sample_plan();
    let hash = plan_hash(&plan).unwrap();
    let text = render_plan(&plan, &hash, &localizer).unwrap();

    assert!(text.contains("[x] 1."));
    assert!(
        text.contains("[ ] 2."),
        "Review items are never pre-selected"
    );
    assert!(text.contains("OneDrive"), "the cloud warning is shown");
    assert!(text.contains("0 bytes are freed until you purge"));
    assert!(text.contains("candor quarantine purge"));
    insta::assert_snapshot!(text);
} // End of fn plan_text.

#[test]
fn preview_text() {
    let localizer = Localizer::en_us().unwrap();
    let plan = sample_plan();
    let hash = plan_hash(&plan).unwrap();
    let lines = vec![
        PreviewLine {
            item: &plan.items[0],
            skip: None,
        },
        PreviewLine {
            item: &plan.items[1],
            skip: Some(Message::new("plan-excluded-path")),
        },
    ];
    let text = render_preview(&lines, &hash, 6144, &localizer);

    assert!(text.contains("nothing was changed"));
    insta::assert_snapshot!(text);
} // End of fn preview_text.

#[test]
fn run_text() {
    let localizer = Localizer::en_us().unwrap();
    let plan = sample_plan();
    let hash = plan_hash(&plan).unwrap();
    let reading = |free_bytes: u64| FreeSpace {
        volume_root: PathBuf::from(r"C:\"),
        free_bytes,
        caller_free_bytes: free_bytes,
        total_bytes: 512 * 1024 * 1024 * 1024,
        taken_at: FileTime(133_100_000_000_000_000),
    };
    let summary = ExecutionSummary {
        plan_id: plan.id.clone(),
        plan_hash: hash,
        results: vec![
            ActionResult {
                item: ItemId(1),
                outcome: ActionOutcome::Done,
                audit_seq: Some(1),
            },
            ActionResult {
                item: ItemId(2),
                outcome: ActionOutcome::Skipped {
                    reason: SkipReason::Excluded,
                },
                audit_seq: None,
            },
        ],
        measurements: vec![VolumeMeasurement {
            before: reading(10_000_000),
            after: Some(reading(10_000_000)),
        }],
        limitations: Vec::new(),
        held_until_purge_bytes: 4096,
        elevations: Vec::new(),
        audit_head: None,
    };
    let text = render_run(&summary, 7, &localizer).unwrap();

    insta::assert_snapshot!(text);
} // End of fn run_text.
