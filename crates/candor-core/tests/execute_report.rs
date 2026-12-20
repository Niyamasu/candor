//! Execution report snapshots (JSON and Markdown) and the JSON schema check. The run is built
//! in memory; no file is touched.

#![forbid(unsafe_code)]

#[cfg(test)]
mod execute_report {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use candor_core::audit::{AuditHash, AuditReceipt};
    use candor_core::cleaning::{
        CleanupPlan, ConfirmChannel, ConfirmedPlan, ItemId, ItemKind, PLAN_SCHEMA_VERSION,
        PlanAction, PlanHash, PlanId, PlanItem, PlanTotals, RuleRef, SkipReason, plan_hash,
    };
    use candor_core::execute::{
        ActionOutcome, ActionResult, ElevationRecord, ExecutionSummary, VolumeMeasurement,
    };
    use candor_core::report::execution_report::{EXECUTION_REPORT_KIND, to_json, to_markdown};
    use candor_core::report::{MessageFormatter, ReportError};
    use candor_os::{
        FileId, FileKey, FileTime, FreeSpace, Limitation, LimitationSeverity, Message, MessageArg,
        OsCommand, SystemProgram, VolumeSerial,
    };
    use candor_rules::{RiskLevel, RuleSetHash};

    /// Renders a message as its id and arguments, so snapshots pin which text is asked for.
    struct IdFormatter;

    impl MessageFormatter for IdFormatter {
        fn format(&self, message: &Message) -> Result<String, ReportError> {
            let args: Vec<String> = message
                .args()
                .iter()
                .map(|(name, value)| format!("{name}={}", arg_text(value)))
                .collect();

            if args.is_empty() {
                Ok(format!("[{}]", message.id()))
            } else {
                Ok(format!("[{} {}]", message.id(), args.join(" ")))
            }
        }
    }

    fn arg_text(value: &MessageArg) -> String {
        match value {
            MessageArg::Text(text) => text.clone(),
            MessageArg::Integer(number) => number.to_string(),
            MessageArg::Unsigned(number) => number.to_string(),
            MessageArg::Decimal(number) => number.to_string(),
            _ => "?".to_owned(),
        }
    }

    fn rule(rule_id: &str) -> RuleRef {
        RuleRef {
            rule_id: rule_id.to_owned(),
            rule_version: "1".to_owned(),
            ruleset_id: "test-set".to_owned(),
            ruleset_version: "1".to_owned(),
            ruleset_hash: RuleSetHash([3; 32]),
        }
    }

    fn item(id: u32, path: &str, action: PlanAction, size: u64) -> PlanItem {
        PlanItem {
            id: ItemId(id),
            path: PathBuf::from(path),
            file_key: Some(FileKey {
                volume: VolumeSerial(0xD15C),
                file: FileId(u128::from(id) + 10),
            }),
            kind: ItemKind::File,
            logical_size: size,
            allocated_size: size,
            last_write: Some(FileTime(2)),
            link_count: 1,
            reason: Message::new("test-reason"),
            risk: RiskLevel::Safe,
            action,
            rule: rule("test.temp"),
            cloud_warning: None,
            preselected: false,
        }
    }

    fn confirmed_plan() -> (ConfirmedPlan, PlanHash) {
        let dism = OsCommand {
            program: SystemProgram::Dism,
            args: vec![
                OsString::from("/Online"),
                OsString::from("/Cleanup-Image"),
                OsString::from("/StartComponentCleanup"),
            ],
        };
        let mechanism = PlanAction::OsMechanism {
            command: dism,
            dry_run: None,
            needs_admin: true,
        };
        let plan = CleanupPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            id: PlanId("test-run-7".to_owned()),
            created_at: FileTime(1),
            items: vec![
                item(
                    0,
                    r"D:\CandorTestRoot\report\old.tmp",
                    PlanAction::Recycle,
                    4_096,
                ),
                item(
                    1,
                    r"D:\CandorTestRoot\report\cache.bin",
                    PlanAction::Quarantine,
                    8_192,
                ),
                item(
                    2,
                    r"D:\CandorTestRoot\report\held|open.log",
                    PlanAction::Recycle,
                    512,
                ),
                item(
                    3,
                    r"D:\CandorTestRoot\report\gone.tmp",
                    PlanAction::PermanentDelete,
                    64,
                ),
                item(4, r"D:\CandorTestRoot", mechanism, 0),
            ],
            skipped: Vec::new(),
            totals: PlanTotals::default(),
            limitations: Vec::new(),
        };
        let hash: PlanHash = plan_hash(&plan).unwrap();
        let ids: Vec<ItemId> = (0..5).map(ItemId).collect();
        let confirmed =
            ConfirmedPlan::confirm(plan, &hash, &ids, ConfirmChannel::Cli, FileTime(3)).unwrap();

        (confirmed, hash)
    }

    fn reading(root: &str, free: u64) -> FreeSpace {
        FreeSpace {
            volume_root: PathBuf::from(root),
            free_bytes: free,
            caller_free_bytes: free,
            total_bytes: 1 << 40,
            taken_at: FileTime(4),
        }
    }

    fn result(id: u32, outcome: ActionOutcome, seq: u64) -> ActionResult {
        ActionResult {
            item: ItemId(id),
            outcome,
            audit_seq: Some(seq),
        }
    }

    fn summary(plan: &ConfirmedPlan) -> ExecutionSummary {
        let held = Limitation::new(
            Message::new("execute-limitation-held-until-purge").with_arg("bytes", 8_192_u64),
            Message::new("execute-limitation-held-until-purge-why"),
            LimitationSeverity::Info,
        )
        .with_how_to_enable(Message::new("execute-limitation-held-until-purge-how"));
        let elevation = ElevationRecord {
            items: vec![ItemId(4)],
            program: SystemProgram::Dism,
            reason: Message::new("execute-elevation-reason")
                .with_arg("program", "dism")
                .with_arg("items", 1_u64),
        };

        ExecutionSummary {
            plan_id: plan.plan().id.clone(),
            plan_hash: plan.hash(),
            results: vec![
                result(0, ActionOutcome::Done, 11),
                result(1, ActionOutcome::Done, 12),
                result(
                    2,
                    ActionOutcome::Skipped {
                        reason: SkipReason::InUse,
                    },
                    13,
                ),
                result(
                    3,
                    ActionOutcome::Skipped {
                        reason: SkipReason::ChangedSincePlan,
                    },
                    14,
                ),
                result(
                    4,
                    ActionOutcome::Failed {
                        error: Message::new("execute-error-exit-code").with_arg("code", 5_i64),
                    },
                    15,
                ),
            ],
            measurements: vec![
                VolumeMeasurement {
                    before: reading(r"D:\", 10_000),
                    after: Some(reading(r"D:\", 14_096)),
                },
                VolumeMeasurement {
                    before: reading(r"\\candor-test-host\share\", 500),
                    after: None,
                },
            ],
            limitations: vec![held],
            held_until_purge_bytes: 8_192,
            elevations: vec![elevation],
            audit_head: Some(AuditReceipt {
                seq: 15,
                hash: AuditHash([0xAB; 32]),
            }),
        }
    }

    fn schema() -> serde_json::Value {
        let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("docs")
            .join("schemas")
            .join("execution-report.schema.json");
        let text: String = std::fs::read_to_string(path).unwrap();

        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn execute_report_json_matches_its_snapshot_and_the_dry_run_hash() {
        let (plan, dry_run_hash) = confirmed_plan();
        let run = summary(&plan);
        let json: String = to_json(&plan, &run).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(run.plan_hash, dry_run_hash);
        assert_eq!(value["plan_hash"], dry_run_hash.to_string());
        assert_eq!(value["report_kind"], EXECUTION_REPORT_KIND);
        assert_eq!(value["totals"]["freed_bytes"], 4_096);
        insta::assert_snapshot!("execute_report_json", json);
    }

    #[test]
    fn execute_report_json_validates_against_the_schema() {
        let (plan, _) = confirmed_plan();
        let json: String = to_json(&plan, &summary(&plan)).unwrap();
        let instance: serde_json::Value = serde_json::from_str(&json).unwrap();
        let validator = jsonschema::validator_for(&schema()).unwrap();
        let errors: Vec<String> = validator
            .iter_errors(&instance)
            .map(|error| error.to_string())
            .collect();

        assert!(errors.is_empty(), "{errors:#?}");
    }

    #[test]
    fn execute_report_schema_rejects_a_skip_without_its_reason() {
        let (plan, _) = confirmed_plan();
        let json: String = to_json(&plan, &summary(&plan)).unwrap();
        let mut instance: serde_json::Value = serde_json::from_str(&json).unwrap();
        let validator = jsonschema::validator_for(&schema()).unwrap();

        instance["results"][2]
            .as_object_mut()
            .unwrap()
            .remove("reason");

        assert!(!validator.is_valid(&instance));
    }

    #[test]
    fn execute_report_markdown_matches_its_snapshot() {
        let (plan, _) = confirmed_plan();
        let markdown: String = to_markdown(&plan, &summary(&plan), &IdFormatter).unwrap();

        assert!(markdown.contains("execute-report-held-until-purge bytes=8192"));
        assert!(markdown.contains(r"held\|open.log"));
        insta::assert_snapshot!("execute_report_markdown", markdown);
    }
}
