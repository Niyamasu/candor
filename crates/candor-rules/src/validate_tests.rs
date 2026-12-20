//! Unit and property tests of the lint: each [`ProblemKind`] has a must-reject and a
//! must-accept case.

use proptest::prelude::*;

use super::*;
use crate::model::{
    Detect, Measure, MeasureExpected, MeasureVerify, Preconditions, RuleProgram, RuleSetId,
};

/// A valid Safe quarantine rule under `{env:TEMP}`.
fn file_rule(id: &str) -> Rule {
    Rule {
        id: id.to_owned(),
        version: "1.0.0".to_owned(),
        title: "rules-test-title".to_owned(),
        description: "rules-test-description".to_owned(),
        benefit: "rules-test-benefit".to_owned(),
        risk: RiskLevel::Safe,
        os: vec!["windows".to_owned()],
        min_build: None,
        detect: Detect {
            roots: vec!["{env:TEMP}".to_owned()],
            kind: DetectKind::Files,
            include: vec!["**/*".to_owned()],
            exclude: Vec::new(),
            markers: Vec::new(),
            follow_reparse_points: false,
        },
        preconditions: Preconditions::default(),
        action: RuleAction::Quarantine,
        measure: Measure {
            expected: MeasureExpected::AllocatedSize,
            verify: MeasureVerify::FreeSpaceDelta,
        },
        references: vec![Reference {
            url: "https://learn.microsoft.com/".to_owned(),
            note: "test".to_owned(),
        }],
    }
} // End of fn file_rule.

/// A valid Advanced `os-command` rule with no roots.
fn command_rule(id: &str) -> Rule {
    let mut rule: Rule = file_rule(id);
    rule.risk = RiskLevel::Advanced;
    rule.detect.roots.clear();
    rule.detect.include.clear();
    rule.detect.kind = DetectKind::None;
    rule.action = RuleAction::OsCommand {
        program: RuleProgram::Dism,
        args: vec!["/Online".to_owned()],
        dry_run_args: Vec::new(),
        needs_admin: true,
    };
    rule
} // End of fn command_rule.

/// A rule set holding `rules`.
fn set_of(rules: Vec<Rule>) -> RuleSetSource {
    RuleSetSource {
        schema: SUPPORTED_SCHEMA,
        ruleset: RuleSetId {
            id: "candor.test".to_owned(),
            version: "1.0.0".to_owned(),
        },
        rules,
    }
} // End of fn set_of.

/// The problem kinds the lint reports for `rules` with the built-in allow-list.
fn kinds(rules: Vec<Rule>) -> Vec<ProblemKind> {
    kinds_with(rules, ALLOWED_CACHE_FOLDERS)
} // End of fn kinds.

/// The problem kinds the lint reports for `rules` with `allowed`.
fn kinds_with(rules: Vec<Rule>, allowed: &[AllowedCacheFolder]) -> Vec<ProblemKind> {
    match lint_with(&set_of(rules), allowed) {
        Ok(()) => Vec::new(),
        Err(RuleSetError::Invalid { problems }) => {
            problems.into_iter().map(|problem| problem.kind).collect()
        }
        Err(other) => panic!("unexpected error {other:?}"),
    } // End of match lint result.
} // End of fn kinds_with.

/// `rule` with one change applied.
fn with(mut rule: Rule, change: impl FnOnce(&mut Rule)) -> Rule {
    change(&mut rule);
    rule
} // End of fn with.

#[test]
fn accepts_valid_file_and_command_rules() {
    assert!(kinds(vec![file_rule("a.one"), command_rule("a.two")]).is_empty());
} // End of fn accepts_valid_file_and_command_rules.

#[test]
fn schema_version_check() {
    assert!(check_schema_version(SUPPORTED_SCHEMA).is_ok());
    assert!(check_schema_version(SUPPORTED_SCHEMA + 1).is_err());
} // End of fn schema_version_check.

#[test]
fn missing_reference_rejected_and_https_reference_accepted() {
    let none: Rule = with(file_rule("a.b"), |rule| rule.references.clear());
    let http: Rule = with(file_rule("a.b"), |rule| {
        rule.references[0].url = "http://example.com".to_owned();
    });
    let empty_host: Rule = with(file_rule("a.b"), |rule| {
        rule.references[0].url = "https://".to_owned();
    });

    assert_eq!(kinds(vec![none]), vec![ProblemKind::MissingReference]);
    assert_eq!(kinds(vec![http]), vec![ProblemKind::MissingReference]);
    assert_eq!(kinds(vec![empty_host]), vec![ProblemKind::MissingReference]);
    assert!(kinds(vec![file_rule("a.b")]).is_empty());
} // End of fn missing_reference_rejected_and_https_reference_accepted.

#[test]
fn advanced_without_os_command_rejected() {
    let rule: Rule = with(file_rule("a.b"), |rule| rule.risk = RiskLevel::Advanced);

    assert_eq!(
        kinds(vec![rule]),
        vec![ProblemKind::AdvancedWithoutOsCommand]
    );
    assert!(kinds(vec![command_rule("a.b")]).is_empty());
} // End of fn advanced_without_os_command_rejected.

#[test]
fn os_command_not_advanced_rejected() {
    let rule: Rule = with(command_rule("a.b"), |rule| rule.risk = RiskLevel::Review);

    assert_eq!(kinds(vec![rule]), vec![ProblemKind::OsCommandNotAdvanced]);
    assert!(kinds(vec![command_rule("a.b")]).is_empty());
} // End of fn os_command_not_advanced_rejected.

#[test]
fn bad_roots_rejected_and_known_roots_accepted() {
    let bad_roots: [&str; 6] = [
        "C:\\Temp",
        "{known:Nowhere}",
        "{env:TEMP}\\..\\x",
        "{env:TE MP}",
        "{known:Profile}D:\\x",
        "{known:Profile}\\\\host\\share",
    ];

    for root in bad_roots {
        let rule: Rule = with(file_rule("a.b"), |rule| {
            rule.detect.roots = vec![root.to_owned()]
        });

        assert_eq!(kinds(vec![rule]), vec![ProblemKind::BadRoot], "root {root}");
    } // End of for root.

    let good: Rule = with(file_rule("a.b"), |rule| {
        rule.detect.roots = vec!["{known:LocalAppData}\\CrashDumps".to_owned()];
    });

    assert!(kinds(vec![good]).is_empty());
} // End of fn bad_roots_rejected_and_known_roots_accepted.

#[test]
fn protected_roots_rejected_unless_report_only_or_allowed() {
    let windows: Rule = with(file_rule("a.b"), |rule| {
        rule.detect.roots = vec!["{known:Windows}\\Temp".to_owned()];
    });
    let program_data: Rule = with(file_rule("a.b"), |rule| {
        rule.detect.roots = vec!["{known:ProgramData}\\Vendor\\Cache".to_owned()];
    });
    let env_system: Rule = with(file_rule("a.b"), |rule| {
        rule.detect.roots = vec!["{env:systemroot}\\Temp".to_owned()];
    });
    let report_only: Rule = with(windows.clone(), |rule| rule.action = RuleAction::ReportOnly);
    let allowed: [AllowedCacheFolder; 1] = [AllowedCacheFolder {
        folder: KnownRoot::ProgramData,
        suffix: "vendor\\cache",
    }];

    assert_eq!(kinds(vec![windows]), vec![ProblemKind::ProtectedRoot]);
    assert_eq!(
        kinds(vec![program_data.clone()]),
        vec![ProblemKind::ProtectedRoot]
    );
    assert_eq!(kinds(vec![env_system]), vec![ProblemKind::ProtectedRoot]);
    assert!(kinds(vec![report_only]).is_empty());
    assert!(kinds_with(vec![program_data], &allowed).is_empty());
} // End of fn protected_roots_rejected_unless_report_only_or_allowed.

#[test]
fn build_folder_roots_never_in_installed_program_areas() {
    let build: Rule = with(file_rule("a.b"), |rule| {
        rule.detect.kind = DetectKind::ProjectArtifact;
        rule.detect.markers = vec!["Cargo.toml".to_owned()];
    });
    let roaming: Rule = with(build.clone(), |rule| {
        rule.detect.roots = vec!["{known:RoamingAppData}".to_owned()];
    });
    let programs: Rule = with(build.clone(), |rule| {
        rule.detect.roots = vec!["{known:LocalAppData}\\programs\\tool".to_owned()];
    });
    let local: Rule = with(build.clone(), |rule| {
        rule.detect.roots = vec!["{known:LocalAppData}".to_owned()];
    });
    let profile: Rule = with(build, |rule| {
        rule.detect.roots = vec!["{known:Profile}".to_owned()];
    });

    assert_eq!(kinds(vec![roaming]), vec![ProblemKind::ProtectedRoot]);
    assert_eq!(kinds(vec![programs]), vec![ProblemKind::ProtectedRoot]);
    assert_eq!(kinds(vec![local]), vec![ProblemKind::ProtectedRoot]);
    assert!(kinds(vec![profile]).is_empty());
} // End of fn build_folder_roots_never_in_installed_program_areas.

#[test]
fn bad_globs_rejected_in_every_list() {
    let include: Rule = with(file_rule("a.b"), |rule| {
        rule.detect.include = vec!["a[".to_owned()]
    });
    let exclude: Rule = with(file_rule("a.b"), |rule| {
        rule.detect.exclude = vec!["{x".to_owned()]
    });
    let marker: Rule = with(file_rule("a.b"), |rule| {
        rule.detect.markers = vec!["[".to_owned()]
    });
    let good: Rule = with(file_rule("a.b"), |rule| {
        rule.detect.exclude = vec!["*/cache2/**".to_owned(), "*.{tmp,log}".to_owned()];
    });

    assert_eq!(kinds(vec![include]), vec![ProblemKind::BadGlob]);
    assert_eq!(kinds(vec![exclude]), vec![ProblemKind::BadGlob]);
    assert_eq!(kinds(vec![marker]), vec![ProblemKind::BadGlob]);
    assert!(kinds(vec![good]).is_empty());
} // End of fn bad_globs_rejected_in_every_list.

#[test]
fn following_reparse_points_rejected() {
    let rule: Rule = with(file_rule("a.b"), |rule| {
        rule.detect.follow_reparse_points = true
    });

    assert_eq!(kinds(vec![rule]), vec![ProblemKind::FollowsReparsePoints]);
    assert!(kinds(vec![file_rule("a.b")]).is_empty());
} // End of fn following_reparse_points_rejected.

#[test]
fn hydrating_cloud_files_rejected() {
    let rule: Rule = with(file_rule("a.b"), |rule| {
        rule.preconditions.skip_cloud_placeholders = false;
    });

    assert_eq!(kinds(vec![rule]), vec![ProblemKind::HydratesCloudFiles]);
    assert!(kinds(vec![file_rule("a.b")]).is_empty());
} // End of fn hydrating_cloud_files_rejected.

#[test]
fn bad_versions_rejected_for_rules_and_rule_sets() {
    for version in [
        "1.0",
        "1.0.0.0",
        "01.0.0",
        "1.x.0",
        "",
        "1.0.0-beta",
        "1234567890.0.0",
    ] {
        let rule: Rule = with(file_rule("a.b"), |rule| rule.version = version.to_owned());

        assert_eq!(
            kinds(vec![rule]),
            vec![ProblemKind::BadVersion],
            "{version}"
        );
    } // End of for version.

    let mut source: RuleSetSource = set_of(vec![file_rule("a.b")]);
    source.ruleset.version = "1".to_owned();
    let error: Option<RuleSetError> = lint(&source).err();

    assert!(matches!(error, Some(RuleSetError::Invalid { .. })));

    let zero: Rule = with(file_rule("a.b"), |rule| rule.version = "0.10.0".to_owned());

    assert!(kinds(vec![zero]).is_empty());
} // End of fn bad_versions_rejected_for_rules_and_rule_sets.

#[test]
fn duplicate_ids_rejected_once_per_extra_copy() {
    let rules: Vec<Rule> = vec![file_rule("a.b"), file_rule("a.b"), file_rule("a.b")];

    assert_eq!(
        kinds(rules),
        vec![ProblemKind::DuplicateId, ProblemKind::DuplicateId]
    );
    assert!(kinds(vec![file_rule("a.b"), file_rule("a.c")]).is_empty());
} // End of fn duplicate_ids_rejected_once_per_extra_copy.

#[test]
fn display_text_instead_of_message_id_rejected() {
    let bad_ids: [&str; 5] = [
        "Clean temp files",
        "rule.win_user_temp.title",
        "rules-",
        "rules-Upper",
        "rules--x",
    ];

    for id in bad_ids {
        let rule: Rule = with(file_rule("a.b"), |rule| rule.title = id.to_owned());

        assert_eq!(kinds(vec![rule]), vec![ProblemKind::BadMessageId], "{id}");
    } // End of for id.

    let good: Rule = with(file_rule("a.b"), |rule| {
        rule.title = "rules-win-user-temp-title".to_owned();
    });

    assert!(kinds(vec![good]).is_empty());
} // End of fn display_text_instead_of_message_id_rejected.

#[test]
fn roots_must_fit_detect_kind() {
    let files_without_roots: Rule = with(file_rule("a.b"), |rule| rule.detect.roots.clear());
    let none_with_roots: Rule = with(command_rule("a.b"), |rule| {
        rule.detect.roots = vec!["{env:TEMP}".to_owned()];
    });

    assert_eq!(
        kinds(vec![files_without_roots]),
        vec![ProblemKind::RootsDoNotFitKind]
    );
    assert_eq!(
        kinds(vec![none_with_roots]),
        vec![ProblemKind::RootsDoNotFitKind]
    );
    assert!(kinds(vec![command_rule("a.b")]).is_empty());
} // End of fn roots_must_fit_detect_kind.

#[test]
fn every_problem_is_returned_at_once() {
    let rule: Rule = with(file_rule("a.b"), |rule| {
        rule.references.clear();
        rule.detect.follow_reparse_points = true;
        rule.preconditions.skip_cloud_placeholders = false;
        rule.version = "x".to_owned();
    });

    assert_eq!(kinds(vec![rule]).len(), 4);
} // End of fn every_problem_is_returned_at_once.

proptest! {
    #[test]
    fn lint_never_panics_on_arbitrary_text(
        root in ".{0,40}",
        glob in ".{0,20}",
        version in ".{0,12}",
        title in ".{0,20}",
    ) {
        let rule: Rule = with(file_rule("a.b"), |rule| {
            rule.detect.roots = vec![root];
            rule.detect.include = vec![glob];
            rule.version = version;
            rule.title = title;
        });

        let _outcome = lint(&set_of(vec![rule]));
    } // End of fn lint_never_panics_on_arbitrary_text.

    #[test]
    fn parent_climbing_roots_never_parse(prefix in "[a-z]{0,8}", suffix in "[a-z]{0,8}") {
        let text: String = format!("{{known:Profile}}\\{prefix}\\..\\{suffix}");

        prop_assert!(parse_root(&text).is_none());
    } // End of fn parent_climbing_roots_never_parse.

    #[test]
    fn numeric_triples_are_semver(major in 0u32..100_000, minor in 0u32..1000, patch in 0u32..1000) {
        let version: String = format!("{major}.{minor}.{patch}");

        prop_assert!(is_semver(&version));
    } // End of fn numeric_triples_are_semver.

    #[test]
    fn windows_roots_rejected_for_every_acting_action(
        suffix in "[A-Za-z]{1,10}",
        recycle in any::<bool>(),
    ) {
        let action: RuleAction = if recycle { RuleAction::Recycle } else { RuleAction::Quarantine };
        let rule: Rule = with(file_rule("a.b"), |rule| {
            rule.detect.roots = vec![format!("{{known:Windows}}\\{suffix}")];
            rule.action = action;
        });

        prop_assert_eq!(kinds(vec![rule]), vec![ProblemKind::ProtectedRoot]);
    } // End of fn windows_roots_rejected_for_every_acting_action.
} // End of proptest.
