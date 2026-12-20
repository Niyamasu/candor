//! Property tests of rule matching and the plan hash on generated fake trees.
//!
//! - no item lies outside the rule's root, on an excluded path, through a link or placeholder;
//! - adding an exclusion never adds an item;
//! - changing any item field changes the plan hash; a changed plan or unknown id is refused.

#![forbid(unsafe_code)]
#![cfg(windows)]
#![expect(
    clippy::expect_used,
    reason = "test helpers: a fixture that cannot be built must stop the test"
)]

mod cleaning_support;

use std::collections::BTreeSet;
use std::path::PathBuf;

use candor_core::cleaning::path_compare::ComparablePath;
use candor_core::cleaning::{
    CleanupPlan, ConfirmChannel, ConfirmedPlan, ExclusionList, ItemId, PlanAction, PlanError,
    PlanHash, plan_hash,
};
use candor_os::{FileTime, KnownFolder, Message, SyncProvider};
use candor_rules::RiskLevel;
use cleaning_support::{Machine, RuleText, file, junction, placeholder, rule_set};
use proptest::prelude::*;

/// What a generated leaf is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leaf {
    File,
    Junction,
    Placeholder,
}

/// One generated leaf: folder indexes, a leaf index, its kind and age, and whether it lies in
/// the rule's root (Temp) or elsewhere (Downloads).
type LeafSpec = (Vec<u8>, u8, Leaf, u64, bool);

fn leaf_kind() -> impl Strategy<Value = Leaf> {
    prop_oneof![6 => Just(Leaf::File), 1 => Just(Leaf::Junction), 1 => Just(Leaf::Placeholder)]
}

fn leaves() -> impl Strategy<Value = Vec<LeafSpec>> {
    prop::collection::vec(
        (
            prop::collection::vec(0_u8..3, 0..3),
            0_u8..4,
            leaf_kind(),
            0_u64..60,
            prop::bool::weighted(0.8),
        ),
        1..25,
    )
}

/// Builds the machine; returns it with every link or placeholder path created.
fn machine_of(specs: &[LeafSpec]) -> (Machine, Vec<PathBuf>) {
    let mut machine = Machine::new();
    let mut blocked: Vec<PathBuf> = Vec::new();

    for (dirs, leaf, kind, age, in_root) in specs {
        let mut path: PathBuf = if *in_root {
            machine.temp()
        } else {
            machine.known(KnownFolder::Downloads)
        };

        for dir in dirs {
            path.push(format!("d{dir}"));
        }

        match kind {
            Leaf::File => {
                path.push(format!("f{leaf}.tmp"));
                machine.add(&path, file(u64::from(*leaf) + 1, *age));
            }
            Leaf::Junction => {
                path.push(format!("j{leaf}"));
                machine.add(&path, junction());
                machine.add(path.join("inside.tmp"), file(5, 90));
                blocked.push(path);
            }
            Leaf::Placeholder => {
                path.push(format!("c{leaf}.tmp"));
                machine.add(&path, placeholder(7));
                blocked.push(path);
            }
        }
    }

    (machine, blocked)
}

/// The items of `plan` as comparable paths.
fn item_set(plan: &CleanupPlan) -> BTreeSet<ComparablePath> {
    plan.items
        .iter()
        .map(|item| ComparablePath::new(&item.path))
        .collect()
}

/// An exclusion of the temp subfolder `d<index>` (subtree).
fn exclusion_of(machine: &Machine, index: u8) -> (ExclusionList, PathBuf) {
    let excluded: PathBuf = machine.temp().join(format!("d{index}"));
    let text: String = format!(
        "schema_version = 1\n[[path]]\npath = '{}'\nscope = 'subtree'\n",
        excluded.display()
    );

    (
        ExclusionList::from_toml(&text).expect("exclusion parses"),
        excluded,
    )
}

/// One way to change a plan's first item.
fn mutate(plan: &mut CleanupPlan, which: u8) {
    let Some(item) = plan.items.first_mut() else {
        return;
    };

    match which {
        0 => item.path.push("x"),
        1 => item.logical_size += 1,
        2 => item.allocated_size += 1,
        3 => item.last_write = Some(FileTime(7)),
        4 => item.link_count += 1,
        5 => item.reason = Message::new("plan-reason-folder"),
        6 => item.risk = RiskLevel::Review,
        7 => item.action = PlanAction::PermanentDelete,
        8 => item.rule.rule_version = "9.9.9".to_owned(),
        9 => {
            item.cloud_warning = Some(SyncProvider {
                name: "Box".to_owned(),
            });
        }
        10 => item.preselected = !item.preselected,
        11 => item.file_key = Some(cleaning_support::key(77)),
        _ => item.kind = candor_core::cleaning::ItemKind::Directory,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn cleaning_matches_stay_inside_roots_and_off_links(specs in leaves(), excluded in 0_u8..3) {
        let (mut machine, blocked) = machine_of(&specs);
        let (exclusions, excluded_path) = exclusion_of(&machine, excluded);
        let root = ComparablePath::new(&machine.temp());
        let excluded_root = ComparablePath::new(&excluded_path);
        let blocked_set: Vec<ComparablePath> =
            blocked.iter().map(|path| ComparablePath::new(path)).collect();
        let rules = rule_set(&[RuleText::default()]);

        machine.exclusions = exclusions;

        let plan = machine.plan(&rules);

        for item in &plan.items {
            let path = ComparablePath::new(&item.path);

            prop_assert!(path.is_within(&root), "outside root: {:?}", item.path);
            prop_assert!(!path.is_within(&excluded_root), "excluded: {:?}", item.path);
            prop_assert!(
                !blocked_set.iter().any(|link| path.is_within(link)),
                "through a link or placeholder: {:?}",
                item.path
            );
        }
    }

    #[test]
    fn cleaning_adding_an_exclusion_never_adds_a_match(specs in leaves(), excluded in 0_u8..3) {
        let (mut machine, _) = machine_of(&specs);
        let rules = rule_set(&[RuleText::default()]);
        let before: BTreeSet<ComparablePath> = item_set(&machine.plan(&rules));
        let (exclusions, _) = exclusion_of(&machine, excluded);

        machine.exclusions = exclusions;

        let after: BTreeSet<ComparablePath> = item_set(&machine.plan(&rules));

        prop_assert!(after.is_subset(&before));
    }

    #[test]
    fn cleaning_any_item_change_changes_the_hash(specs in leaves(), which in 0_u8..13) {
        let (machine, _) = machine_of(&specs);
        let plan = machine.plan(&rule_set(&[RuleText::default()]));

        prop_assume!(!plan.items.is_empty());

        let original: PlanHash = plan_hash(&plan).expect("hash");
        let mut changed = plan.clone();

        mutate(&mut changed, which);

        let changed_hash: PlanHash = plan_hash(&changed).expect("hash");

        prop_assert_ne!(original, changed_hash);

        let refused = ConfirmedPlan::confirm(
            changed,
            &original,
            &[ItemId(0)],
            ConfirmChannel::Cli,
            FileTime(1),
        );

        prop_assert!(
            matches!(refused, Err(PlanError::HashMismatch { .. })),
            "a changed plan is refused"
        );

        let unknown = u32::try_from(plan.items.len()).expect("small plan");
        let refused_id = ConfirmedPlan::confirm(
            plan.clone(),
            &original,
            &[ItemId(unknown)],
            ConfirmChannel::Cli,
            FileTime(1),
        );

        prop_assert!(matches!(refused_id, Err(PlanError::UnknownItem(_))));
        prop_assert!(
            ConfirmedPlan::confirm(plan, &original, &[ItemId(0)], ConfirmChannel::Cli, FileTime(1))
                .is_ok()
        );
    }
}
