//! Dry-run analysis of OS mechanisms over testkit fakes: no tool runs for real and nothing is
//! elevated.

#![forbid(unsafe_code)]

#[cfg(test)]
mod execute_advanced {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use candor_core::cleaning::{ItemId, ItemKind, PlanAction, PlanHash, PlanItem, RuleRef};
    use candor_core::elevation::{
        ElevatedOperation, ElevatedOutcome, ElevatedResponse, PROTOCOL_VERSION, decode_request,
        encode_response,
    };
    use candor_core::execute::{
        AnalysisDeps, ElevationNotice, ElevationRecord, ReclaimEstimate, analyze_mechanism,
    };
    use candor_os::{CancelToken, CommandOutput, Message, OsCommand, SystemProgram};
    use candor_rules::{RiskLevel, RuleSetHash};
    use candor_testkit::fakes::cleaning::{FakeElevation, FakeRunner};

    const DISM_OUTPUT: &[u8] = b"Actual Size of Component Store : 7.71 GB\r\n\
        Backups and Disabled Features : 2 GB\r\n\
        Cache and Temporary Data : 0 bytes\r\n\
        Component Store Cleanup Recommended : Yes\r\n";

    #[derive(Default)]
    struct Shown(Vec<ElevationRecord>);

    impl ElevationNotice for Shown {
        fn before_elevation(&mut self, record: &ElevationRecord) {
            self.0.push(record.clone());
        }
    }

    fn command(program: SystemProgram, args: &[&str]) -> OsCommand {
        OsCommand {
            program,
            args: args.iter().map(OsString::from).collect(),
        }
    }

    fn mechanism(dry_run: Option<OsCommand>, needs_admin: bool) -> PlanItem {
        PlanItem {
            id: ItemId(2),
            path: PathBuf::from(r"D:\CandorTestRoot"),
            file_key: None,
            kind: ItemKind::Mechanism,
            logical_size: 0,
            allocated_size: 0,
            last_write: None,
            link_count: 1,
            reason: Message::new("test-reason"),
            risk: RiskLevel::Advanced,
            action: PlanAction::OsMechanism {
                command: command(SystemProgram::Dism, &["/Online", "/Cleanup-Image"]),
                dry_run,
                needs_admin,
            },
            rule: RuleRef {
                rule_id: "test.winsxs".to_owned(),
                rule_version: "1".to_owned(),
                ruleset_id: "test-set".to_owned(),
                ruleset_version: "1".to_owned(),
                ruleset_hash: RuleSetHash([1; 32]),
            },
            cloud_warning: None,
            preselected: false,
        }
    }

    fn analyze_dism() -> OsCommand {
        command(
            SystemProgram::Dism,
            &["/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
        )
    }

    #[test]
    fn execute_analysis_runs_a_non_admin_dry_run_through_the_runner() {
        let runner = FakeRunner::default();
        let elevation = FakeElevation::default();
        let mut shown = Shown::default();
        let cancel = CancelToken::new();
        let dry_run = analyze_dism();

        runner.script(
            &dry_run,
            CommandOutput {
                exit_code: 0,
                stdout: DISM_OUTPUT.to_vec(),
                stderr: Vec::new(),
            },
        );
        let mut deps = AnalysisDeps {
            runner: &runner,
            elevation: &elevation,
            notice: &mut shown,
            cancel: &cancel,
        };
        let analysis = analyze_mechanism(
            &mut deps,
            PlanHash([5; 32]),
            &mechanism(Some(dry_run.clone()), false),
        )
        .unwrap()
        .unwrap();

        assert_eq!(runner.ran(), vec![dry_run]);
        assert!(elevation.requests().is_empty());
        assert!(shown.0.is_empty());
        assert_eq!(analysis.cleanup_recommended, Some(true));
        assert_eq!(
            analysis.reclaimable,
            ReclaimEstimate::Estimated { bytes: 2 << 30 }
        );
        assert_eq!(analysis.output, DISM_OUTPUT);
    }

    #[test]
    fn execute_analysis_sends_an_admin_dry_run_to_the_helper_after_the_reason() {
        let runner = FakeRunner::default();
        let elevation = FakeElevation::default();
        let mut shown = Shown::default();
        let cancel = CancelToken::new();
        let dry_run = analyze_dism();
        let response = ElevatedResponse {
            schema_version: PROTOCOL_VERSION,
            outcome: ElevatedOutcome::Done {
                exit_code: Some(0),
                stdout: b"no such lines".to_vec(),
            },
        };

        elevation.push_response(encode_response(&response).unwrap());
        let mut deps = AnalysisDeps {
            runner: &runner,
            elevation: &elevation,
            notice: &mut shown,
            cancel: &cancel,
        };
        let analysis = analyze_mechanism(
            &mut deps,
            PlanHash([5; 32]),
            &mechanism(Some(dry_run.clone()), true),
        )
        .unwrap()
        .unwrap();
        let request = decode_request(&elevation.requests()[0]).unwrap();

        assert!(runner.ran().is_empty());
        assert_eq!(shown.0.len(), 1);
        assert_eq!(analysis.elevation.as_ref(), shown.0.first());
        assert_eq!(
            request.operation,
            ElevatedOperation::RunOsMechanism {
                plan_hash: PlanHash([5; 32]),
                item: ItemId(2),
                command: dry_run,
            }
        );
        assert_eq!(analysis.reclaimable, ReclaimEstimate::Unknown);
    }

    #[test]
    fn execute_analysis_skips_items_without_a_dry_run() {
        let runner = FakeRunner::default();
        let elevation = FakeElevation::default();
        let mut shown = Shown::default();
        let cancel = CancelToken::new();
        let mut deps = AnalysisDeps {
            runner: &runner,
            elevation: &elevation,
            notice: &mut shown,
            cancel: &cancel,
        };

        let analysis =
            analyze_mechanism(&mut deps, PlanHash([5; 32]), &mechanism(None, true)).unwrap();

        assert!(analysis.is_none());
        assert!(runner.ran().is_empty());
        assert!(elevation.requests().is_empty());
    }
}
