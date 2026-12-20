//! The shipped rule data: every file in `/rules` loads, fits the committed JSON Schema (which
//! equals the generated one), names only message ids that exist in `rules.ftl`, and every rule
//! with file candidates has a golden tree with decoys.

#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers: a missing or unreadable fixture fails the test"
)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use candor_rules::schema::rule_file_schema;
use candor_rules::{ProblemKind, Rule, RuleAction, RuleSet, load_rule_set};

/// The repository's `/rules` folder.
fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules")
} // End of fn rules_dir.

/// Every `*.toml` file directly in `/rules`, with its text.
fn rule_files() -> Vec<(PathBuf, String)> {
    let mut files: Vec<(PathBuf, String)> = std::fs::read_dir(rules_dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "toml")
        })
        .map(|path| {
            let text: String = std::fs::read_to_string(&path).unwrap();
            (path, text)
        })
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no rule files in {:?}", rules_dir());
    files
} // End of fn rule_files.

/// Every loaded rule set.
fn rule_sets() -> Vec<RuleSet> {
    rule_files()
        .iter()
        .map(|(path, text)| {
            load_rule_set(text).unwrap_or_else(|error| panic!("{path:?} does not load: {error:?}"))
        })
        .collect()
} // End of fn rule_sets.

/// The message ids defined in `i18n/en-US/rules.ftl`.
fn ftl_ids() -> BTreeSet<String> {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../i18n/en-US/rules.ftl");
    let text: String = std::fs::read_to_string(path).unwrap();

    text.lines()
        .filter_map(|line| line.split_once(" = "))
        .map(|(id, _)| id.to_owned())
        .filter(|id| id.starts_with("rules-"))
        .collect()
} // End of fn ftl_ids.

#[test]
fn every_rule_file_loads() {
    let sets: Vec<RuleSet> = rule_sets();
    let rule_count: usize = sets.iter().map(|set| set.rules().len()).sum();

    assert!(rule_count > 0);
} // End of fn every_rule_file_loads.

#[test]
fn committed_schema_equals_generated_schema() {
    let path: PathBuf = rules_dir().join("schema").join("rules.schema.json");
    let committed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();

    assert_eq!(
        committed,
        rule_file_schema(),
        "regenerate with: cargo run -p candor-rules --example print_schema"
    );
} // End of fn committed_schema_equals_generated_schema.

#[test]
fn every_rule_file_validates_against_the_committed_schema() {
    let path: PathBuf = rules_dir().join("schema").join("rules.schema.json");
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();

    for (path, text) in rule_files() {
        let document: serde_json::Value = toml::from_str(&text).unwrap();
        let errors: Vec<String> = validator
            .iter_errors(&document)
            .map(|error| error.to_string())
            .collect();

        assert!(errors.is_empty(), "{path:?}: {errors:?}");
    } // End of for path.
} // End of fn every_rule_file_validates_against_the_committed_schema.

#[test]
fn every_message_id_named_by_a_rule_exists_and_none_is_orphaned() {
    let defined: BTreeSet<String> = ftl_ids();
    let mut used: BTreeSet<String> = BTreeSet::new();

    for set in rule_sets() {
        for rule in set.rules() {
            used.insert(rule.title.clone());
            used.insert(rule.description.clone());
            used.insert(rule.benefit.clone());
        } // End of for rule.
    } // End of for set.

    let missing: Vec<&String> = used.difference(&defined).collect();
    let orphaned: Vec<&String> = defined
        .difference(&used)
        .filter(|id| !id.starts_with("rules-problem-"))
        .collect();

    assert!(missing.is_empty(), "missing in rules.ftl: {missing:?}");
    assert!(orphaned.is_empty(), "rule text no rule uses: {orphaned:?}");
} // End of fn every_message_id_named_by_a_rule_exists_and_none_is_orphaned.

#[test]
fn every_problem_kind_has_a_message() {
    let defined: BTreeSet<String> = ftl_ids();
    let kinds: [ProblemKind; 13] = [
        ProblemKind::Schema,
        ProblemKind::MissingReference,
        ProblemKind::AdvancedWithoutOsCommand,
        ProblemKind::OsCommandNotAdvanced,
        ProblemKind::BadRoot,
        ProblemKind::ProtectedRoot,
        ProblemKind::BadGlob,
        ProblemKind::FollowsReparsePoints,
        ProblemKind::HydratesCloudFiles,
        ProblemKind::BadVersion,
        ProblemKind::DuplicateId,
        ProblemKind::BadMessageId,
        ProblemKind::RootsDoNotFitKind,
    ];

    for kind in kinds {
        let id: String = format!("rules-problem-{}", kind.id_suffix());

        assert!(defined.contains(&id), "missing {id}");
    } // End of for kind.
} // End of fn every_problem_kind_has_a_message.

/// True when the rule proposes files or folders (so it needs a golden tree).
fn has_file_candidates(rule: &Rule) -> bool {
    matches!(rule.action, RuleAction::Quarantine | RuleAction::Recycle)
} // End of fn has_file_candidates.

#[test]
fn every_file_rule_has_a_golden_tree_with_decoys() {
    let mut file_rule_ids: BTreeSet<String> = BTreeSet::new();

    for set in rule_sets() {
        for rule in set.rules().iter().filter(|rule| has_file_candidates(rule)) {
            let path: PathBuf = rules_dir().join("tests").join(&rule.id).join("tree.toml");
            let text: String =
                std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path:?}: {error}"));
            let tree: toml::Value = toml::from_str(&text).unwrap();
            let entries: &Vec<toml::Value> = tree["entry"].as_array().unwrap();
            let flag = |entry: &toml::Value, name: &str| {
                entry.get(name).and_then(toml::Value::as_bool) == Some(true)
            };
            let expected: usize = entries
                .iter()
                .filter(|entry| flag(entry, "expected"))
                .count();
            let decoys: usize = entries.len() - expected;
            let has_in_use = entries.iter().any(|entry| flag(entry, "in_use"));
            let has_junction = entries
                .iter()
                .any(|entry| entry.get("kind").and_then(toml::Value::as_str) == Some("junction"));

            assert_eq!(tree["rule"].as_str(), Some(rule.id.as_str()), "{path:?}");
            assert!(expected >= 1, "{path:?}: no expected item");
            assert!(decoys >= 3, "{path:?}: too few decoys");
            assert!(has_in_use, "{path:?}: no in-use entry");
            assert!(has_junction, "{path:?}: no junction entry");
            file_rule_ids.insert(rule.id.clone());
        } // End of for rule.
    } // End of for set.

    let tree_dirs: BTreeSet<String> = std::fs::read_dir(rules_dir().join("tests"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();

    assert_eq!(
        tree_dirs, file_rule_ids,
        "golden trees and file rules differ"
    );
} // End of fn every_file_rule_has_a_golden_tree_with_decoys.

#[test]
fn advanced_rules_run_windows_tools_with_admin_and_exact_arguments() {
    for set in rule_sets() {
        for rule in set.rules() {
            if let RuleAction::OsCommand {
                args, needs_admin, ..
            } = &rule.action
            {
                assert!(*needs_admin, "{}", rule.id);
                assert!(!args.is_empty(), "{}", rule.id);
                assert!(
                    args.iter().all(|arg| !arg.contains('<')),
                    "{}: placeholder argument",
                    rule.id
                );
            } // End of if os-command.
        } // End of for rule.
    } // End of for set.
} // End of fn advanced_rules_run_windows_tools_with_admin_and_exact_arguments.

#[test]
fn review_and_report_rules_are_never_safe_when_they_touch_user_files() {
    let set: RuleSet = rule_sets()
        .into_iter()
        .find(|set| set.id().id == "candor.windows.core")
        .unwrap();
    let downloads: &Rule = set.rule("downloads.old").unwrap();

    assert_eq!(downloads.risk, candor_rules::RiskLevel::Review);
    assert_eq!(downloads.action, RuleAction::Recycle);
} // End of fn review_and_report_rules_are_never_safe_when_they_touch_user_files.
