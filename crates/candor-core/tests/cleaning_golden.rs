//! Golden temp trees: each rule finds exactly its expected entries and nothing else, on real
//! files inside a `Sandbox` under `CANDOR_TEST_ROOT`, walked by the real Windows walker.
//!
//! The runner reads every `rules/tests/<rule-id>/tree.toml`; a missing rules folder or a tree
//! whose rule is not in `/rules` yet is skipped with a printed reason. One built-in tree runs
//! always, so the walker, junctions, ages and the in-use skip are covered either way.

#![forbid(unsafe_code)]
#![cfg(windows)]
#![expect(
    clippy::expect_used,
    reason = "test helpers: a fixture that cannot be built must stop the test"
)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use candor_core::cleaning::path_compare::ComparablePath;
use candor_core::cleaning::{
    CleanupPlan, ExclusionList, ItemKind, PlanId, PlanInputs, ProtectedPaths, SkipReason,
    build_plan,
};
use candor_os::{CancelToken, FileTime, ProcessUse, SystemTotals};
use candor_os_windows::walker::{LinkCountMode, WindowsVolumeSource};
use candor_rules::{Rule, RuleSet, RuleSetHash, RuleSetSource, load_rule_set};
use candor_testkit::FakeResources;
use candor_testkit::Sandbox;
use candor_testkit::fakes::{FakeInUse, FakeSyncRoots};
use candor_testkit::golden::{BuiltTree, GoldenTree};

/// The built-in tree: a temp rule with old, new, nested, held-open and linked entries.
const BUILT_IN_TREE: &str = r#"
schema = 1
rule = "golden.temp"

[[entry]]
path = '{known:Temp}\old.tmp'
kind = "file"
size = 4096
age_days = 10
expected = true

[[entry]]
path = '{known:Temp}\sub\nested.tmp'
kind = "file"
size = 100
age_days = 30
expected = true

[[entry]]
path = '{known:Temp}\new.tmp'
kind = "file"
size = 10
age_days = 1

[[entry]]
path = '{known:Temp}\held.tmp'
kind = "file"
size = 10
age_days = 10
in_use = true

[[entry]]
path = '{known:Temp}\keep.log'
kind = "file"
size = 10
age_days = 10

[[entry]]
path = '{known:Profile}\Docs\secret.tmp'
kind = "file"
size = 10
age_days = 100

[[entry]]
path = '{known:Temp}\link'
kind = "junction"
target = '{known:Profile}\Docs'
"#;

/// The rule the built-in tree tests (TOML literal strings keep test ids out of the id scan).
const BUILT_IN_RULE: &str = r"
schema = 1
ruleset = { id = 'candor.golden', version = '1.0.0' }

[[rule]]
id = 'golden.temp'
version = '1.0.0'
title = 'rules-g-title'
description = 'rules-g-description'
benefit = 'rules-g-benefit'
risk = 'safe'
os = ['windows']
[rule.detect]
roots = ['{env:TEMP}']
kind = 'files'
include = ['**/*.tmp']
[rule.preconditions]
older_than_days = 7
[rule.action]
kind = 'quarantine'
[rule.measure]
expected = 'allocated-size'
verify = 'free-space-delta'
[[rule.references]]
url = 'https://example.invalid/doc'
note = 'test'
";

/// The workspace root.
fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

/// A rule set holding only `rule`, with the set's identity.
fn single_rule_set(set: &RuleSet, rule: &Rule) -> RuleSet {
    let source = RuleSetSource {
        schema: candor_rules::SUPPORTED_SCHEMA,
        ruleset: set.id().clone(),
        rules: vec![rule.clone()],
    };

    RuleSet::new(source, set.hash())
}

/// Builds `tree` in a fresh sandbox and plans `rules` over it with the real walker.
fn run_tree(tree: &GoldenTree, rules: &RuleSet) -> (BuiltTree, CleanupPlan, Sandbox) {
    let sandbox = Sandbox::new(&format!("golden-{}", tree.rule.replace('.', "-")))
        .expect("sandbox under CANDOR_TEST_ROOT");
    let now: SystemTime = SystemTime::now();
    let built: BuiltTree = tree.build(&sandbox, now).expect("golden tree builds");
    let in_use = FakeInUse::default();

    for path in &built.in_use {
        in_use.hold(
            path.clone(),
            ProcessUse {
                pid: 4242,
                start_time: FileTime(1),
                name: "golden-holder".to_owned(),
            },
        );
    }

    let volume = WindowsVolumeSource::new().with_link_counts(LinkCountMode::OpenEachFile);
    let protected = ProtectedPaths::from_known_folders(&built.folders).expect("policy");
    let processes = FakeResources::new(SystemTotals::default());
    let quarantine_root: PathBuf = sandbox.path().join("CandorQuarantine");
    let cancel = CancelToken::new();
    let inputs = PlanInputs {
        volume: &volume,
        folders: &built.folders,
        sync_roots: &FakeSyncRoots::default(),
        in_use: &in_use,
        processes: &processes,
        rules,
        exclusions: &ExclusionList::default(),
        protected: &protected,
        quarantine_root: Some(&quarantine_root),
        os_build: None,
        now: FileTime::from_system_time(now).expect("now converts"),
        id: PlanId(format!("golden-{}", tree.rule)),
        cancel: &cancel,
    };
    let plan: CleanupPlan = build_plan(&inputs).expect("plan builds");

    (built, plan, sandbox)
}

/// Asserts the plan holds exactly the expected entries and skips every held-open match.
fn assert_golden(tree: &GoldenTree, built: &BuiltTree, plan: &CleanupPlan) {
    let file_items: BTreeSet<ComparablePath> = plan
        .items
        .iter()
        .filter(|item| item.kind != ItemKind::Mechanism)
        .map(|item| ComparablePath::new(&item.path))
        .collect();
    let expected: BTreeSet<ComparablePath> = built
        .expected
        .iter()
        .map(|path| ComparablePath::new(path))
        .collect();

    assert_eq!(
        file_items, expected,
        "rule {}: planned items differ from the golden tree",
        tree.rule
    );

    for held in &built.in_use {
        let is_planned = file_items.contains(&ComparablePath::new(held));

        assert!(
            !is_planned,
            "rule {}: held-open {held:?} planned",
            tree.rule
        );
    }
}

#[test]
fn cleaning_golden_built_in_tree() {
    let tree: GoldenTree = toml::from_str(BUILT_IN_TREE).expect("built-in tree parses");
    let rules: RuleSet = {
        let source: RuleSetSource = toml::from_str(BUILT_IN_RULE).expect("rule parses");

        RuleSet::new(source, RuleSetHash::of_bytes(BUILT_IN_RULE.as_bytes()))
    };
    let (built, plan, _sandbox) = run_tree(&tree, &rules);
    let held: &PathBuf = built.in_use.first().expect("one held entry");
    let held_skips: Vec<SkipReason> = plan
        .skipped
        .iter()
        .filter(|skip| skip.path == *held)
        .map(|skip| skip.reason)
        .collect();

    assert_golden(&tree, &built, &plan);
    assert_eq!(held_skips, vec![SkipReason::InUse]);
}

#[test]
fn cleaning_golden_every_rule_tree() {
    let rules_dir: PathBuf = workspace().join("rules");
    let tests_dir: PathBuf = rules_dir.join("tests");

    if !tests_dir.is_dir() {
        println!("skipped: {} does not exist yet", tests_dir.display());
        return;
    }

    let sets: Vec<RuleSet> = std::fs::read_dir(&rules_dir)
        .expect("rules folder lists")
        .map(|entry| entry.expect("rules entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("rule file reads");

            load_rule_set(&text).unwrap_or_else(|error| panic!("{path:?}: {error:?}"))
        })
        .collect();
    let mut tree_files: Vec<PathBuf> = std::fs::read_dir(&tests_dir)
        .expect("tests folder lists")
        .map(|entry| entry.expect("tests entry").path().join("tree.toml"))
        .filter(|path| path.is_file())
        .collect();
    let mut ran: u32 = 0;

    tree_files.sort();

    for tree_file in tree_files {
        let tree: GoldenTree = GoldenTree::load(&tree_file).expect("golden tree loads");
        let found = sets
            .iter()
            .find_map(|set| set.rule(&tree.rule).map(|rule| (set, rule)));
        let Some((set, rule)) = found else {
            println!(
                "skipped: rule {} of {tree_file:?} is not in /rules",
                tree.rule
            );
            continue;
        };
        let rules: RuleSet = single_rule_set(set, rule);
        let (built, plan, _sandbox) = run_tree(&tree, &rules);

        assert_golden(&tree, &built, &plan);
        ran += 1;
    }

    println!("golden trees run: {ran}");
}
