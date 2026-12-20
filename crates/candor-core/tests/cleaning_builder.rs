//! Plan building against fakes: matching, safety checks, risk, preselection and totals.

#![forbid(unsafe_code)]
#![cfg(windows)]

mod cleaning_support;

use std::ffi::OsString;
use std::path::PathBuf;

use candor_core::cleaning::{
    ExclusionList, ItemKind, PlanAction, PlanError, PlanHash, SkipReason, plan_hash,
};
use candor_os::{
    FileTime, KnownFolder, OsErrorKind, ProcessUse, SyncProvider, SystemProgram, ToMessage,
};
use candor_rules::RiskLevel;
use candor_testkit::fakes::FakeSyncRoots;
use cleaning_support::{
    Machine, RuleText, days_ago, file, folder, item_paths, junction, key, placeholder, rule_set,
};

/// The skip reasons recorded for `path`.
fn skips_of(plan: &candor_core::cleaning::CleanupPlan, path: &PathBuf) -> Vec<SkipReason> {
    plan.skipped
        .iter()
        .filter(|skip| skip.path == *path)
        .map(|skip| skip.reason)
        .collect()
}

#[test]
fn cleaning_files_rule_matches_only_included_files_inside_its_root() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();
    let docs: PathBuf = machine.known(KnownFolder::Profile).join("Docs");

    machine
        .add(temp.join("a.tmp"), file(10, 30))
        .add(temp.join("sub").join("b.TMP"), file(20, 30))
        .add(temp.join("keep.log"), file(30, 30))
        .add(docs.join("c.tmp"), file(40, 30));

    let plan = machine.plan(&rule_set(&[RuleText::default()]));

    assert_eq!(
        item_paths(&plan),
        vec![temp.join("a.tmp"), temp.join("sub").join("b.TMP")]
    );
    assert_eq!(plan.items[0].reason.id(), "plan-reason-file");
    assert_eq!(plan.items[1].id.0, 1);
}

#[test]
fn cleaning_exclude_globs_remove_candidates() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();

    machine
        .add(temp.join("a.tmp"), file(10, 30))
        .add(temp.join("keep").join("b.tmp"), file(20, 30));

    let rule = RuleText {
        exclude: vec!["keep/**"],
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[rule]));

    assert_eq!(item_paths(&plan), vec![temp.join("a.tmp")]);
}

#[test]
fn cleaning_age_filter_uses_last_write_against_now() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();
    let mut unknown_time = file(5, 0);

    unknown_time.times.last_write = None;
    machine
        .add(temp.join("old.tmp"), file(10, 8))
        .add(temp.join("edge.tmp"), file(10, 7))
        .add(temp.join("new.tmp"), file(10, 6))
        .add(temp.join("unknown.tmp"), unknown_time);

    let rule = RuleText {
        older_than_days: Some(7),
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[rule]));

    assert_eq!(
        item_paths(&plan),
        vec![temp.join("edge.tmp"), temp.join("old.tmp")]
    );
    assert_eq!(plan.items[1].reason.id(), "plan-reason-old-file");
}

#[test]
fn cleaning_build_folders_need_a_marker_in_the_parent() {
    let mut machine = Machine::new();
    let profile: PathBuf = machine.known(KnownFolder::Profile);
    let with_marker: PathBuf = profile.join("code").join("app");
    let without_marker: PathBuf = profile.join("code").join("loose");

    machine
        .add(with_marker.join("Cargo.toml"), file(1, 30))
        .add(with_marker.join("target").join("x.bin"), file(100, 30))
        .add(without_marker.join("target").join("y.bin"), file(100, 30));

    let rule = RuleText {
        id: "test.build",
        risk: "review",
        roots: vec!["{known:Profile}"],
        kind: "project-artifact",
        include: vec!["**/target"],
        markers: vec!["Cargo.toml"],
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[rule]));

    assert_eq!(item_paths(&plan), vec![with_marker.join("target")]);

    let item = &plan.items[0];

    assert_eq!(item.kind, ItemKind::Directory);
    assert_eq!(item.allocated_size, 100);
    assert_eq!(item.reason.id(), "plan-reason-build-folder");
    assert!(!item.preselected, "review items are never pre-selected");
}

#[test]
fn cleaning_build_folders_under_app_data_are_refused() {
    let mut machine = Machine::new();
    let roaming: PathBuf = machine.known(KnownFolder::RoamingAppData).join("tool");

    machine
        .add(roaming.join("package.json"), file(1, 30))
        .add(roaming.join("node_modules").join("x.js"), file(5, 30));

    let rule = RuleText {
        id: "test.build",
        risk: "review",
        roots: vec!["{known:Profile}"],
        kind: "project-artifact",
        include: vec!["**/node_modules"],
        markers: vec!["package.json"],
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[rule]));
    let path: PathBuf = roaming.join("node_modules");

    assert!(plan.items.is_empty());
    assert_eq!(skips_of(&plan, &path), vec![SkipReason::Protected]);
}

#[test]
fn cleaning_only_safe_local_items_are_preselected() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();
    let downloads: PathBuf = machine.known(KnownFolder::Downloads);

    machine
        .add(temp.join("a.tmp"), file(10, 30))
        .add(downloads.join("b.tmp"), file(10, 30));

    let review = RuleText {
        id: "test.downloads",
        risk: "review",
        roots: vec!["{known:Downloads}"],
        action: "kind = 'recycle'",
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[RuleText::default(), review]));

    assert!(plan.items[0].preselected);
    assert_eq!(plan.items[1].risk, RiskLevel::Review);
    assert_eq!(plan.items[1].action, PlanAction::Recycle);
    assert!(!plan.items[1].preselected);
}

#[test]
fn cleaning_cloud_synced_items_get_the_warning_and_lose_safe() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();

    machine.add(temp.join("a.tmp"), file(10, 30));
    machine.sync = FakeSyncRoots::default().with_root(temp.clone(), "OneDrive");

    let plan = machine.plan(&rule_set(&[RuleText::default()]));
    let item = &plan.items[0];

    assert_eq!(
        item.cloud_warning,
        Some(SyncProvider {
            name: "OneDrive".to_owned()
        })
    );
    assert_eq!(item.risk, RiskLevel::Review);
    assert!(!item.preselected);
    assert_eq!(plan.totals.items, [0, 1, 0]);
}

#[test]
fn cleaning_unsynced_items_carry_no_warning() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();
    let elsewhere: PathBuf = machine.known(KnownFolder::Downloads);

    machine.add(temp.join("a.tmp"), file(10, 30));
    machine.sync = FakeSyncRoots::default().with_root(elsewhere, "OneDrive");

    let plan = machine.plan(&rule_set(&[RuleText::default()]));

    assert_eq!(plan.items[0].cloud_warning, None);
    assert_eq!(plan.items[0].risk, RiskLevel::Safe);
}

#[test]
fn cleaning_files_in_use_are_skipped_and_free_ones_kept() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();

    machine
        .add(temp.join("held.tmp"), file(10, 30))
        .add(temp.join("free.tmp"), file(10, 30));
    machine.in_use.hold(
        temp.join("held.tmp"),
        ProcessUse {
            pid: 7,
            start_time: FileTime(1),
            name: "editor".to_owned(),
        },
    );

    let plan = machine.plan(&rule_set(&[RuleText::default()]));

    assert_eq!(item_paths(&plan), vec![temp.join("free.tmp")]);
    assert_eq!(
        skips_of(&plan, &temp.join("held.tmp")),
        vec![SkipReason::InUse]
    );
}

#[test]
fn cleaning_a_folder_with_a_held_file_is_skipped() {
    let mut machine = Machine::new();
    let cache: PathBuf = machine.known(KnownFolder::LocalAppData).join("Cache");

    machine.add(cache.join("x").join("held.bin"), file(10, 30));
    machine.in_use.hold(
        cache.join("x").join("held.bin"),
        ProcessUse {
            pid: 7,
            start_time: FileTime(1),
            name: "app".to_owned(),
        },
    );

    let rule = RuleText {
        id: "test.dirs",
        roots: vec!["{known:LocalAppData}"],
        kind: "dirs",
        include: vec!["Cache/*"],
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[rule]));

    assert!(plan.items.is_empty());
    assert_eq!(skips_of(&plan, &cache.join("x")), vec![SkipReason::InUse]);
}

#[test]
fn cleaning_links_and_placeholders_are_reported_never_followed() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();

    machine
        .add(temp.join("link"), junction())
        .add(temp.join("link").join("inside.tmp"), file(10, 30))
        .add(temp.join("cloud.tmp"), placeholder(50));

    let plan = machine.plan(&rule_set(&[RuleText::default()]));

    assert!(
        plan.items.is_empty(),
        "nothing through a link or placeholder"
    );
    assert_eq!(
        skips_of(&plan, &temp.join("cloud.tmp")),
        vec![SkipReason::CloudPlaceholder]
    );
    assert!(skips_of(&plan, &temp.join("link").join("inside.tmp")).is_empty());
}

#[test]
fn cleaning_a_folder_holding_a_link_is_blocked() {
    let mut machine = Machine::new();
    let local: PathBuf = machine.known(KnownFolder::LocalAppData);

    machine
        .add(local.join("Cache").join("a").join("f.bin"), file(10, 30))
        .add(local.join("Cache").join("a").join("j"), junction());

    let rule = RuleText {
        id: "test.dirs",
        roots: vec!["{known:LocalAppData}"],
        kind: "dirs",
        include: vec!["Cache/*"],
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[rule]));

    assert_eq!(
        skips_of(&plan, &local.join("Cache").join("a")),
        vec![SkipReason::ReparsePoint]
    );
}

#[test]
fn cleaning_hard_links_need_every_link_in_the_plan() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();
    let mut pair = file(10, 30);
    let mut lonely = file(10, 30);

    pair.file_key = Some(key(1));
    pair.link_count = Some(2);
    lonely.file_key = Some(key(2));
    lonely.link_count = Some(2);
    machine
        .add(temp.join("p1.tmp"), pair.clone())
        .add(temp.join("p2.tmp"), pair)
        .add(temp.join("lonely.tmp"), lonely);

    let plan = machine.plan(&rule_set(&[RuleText::default()]));

    assert_eq!(
        item_paths(&plan),
        vec![temp.join("p1.tmp"), temp.join("p2.tmp")]
    );
    assert_eq!(
        skips_of(&plan, &temp.join("lonely.tmp")),
        vec![SkipReason::ExtraHardLinks]
    );
}

#[test]
fn cleaning_required_closed_process_blocks_the_rule() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();

    machine.add(temp.join("a.tmp"), file(10, 30));
    machine.run_process("Chrome.exe");

    let rule = RuleText {
        processes: vec!["chrome.exe"],
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(std::slice::from_ref(&rule)));

    assert_eq!(
        skips_of(&plan, &temp.join("a.tmp")),
        vec![SkipReason::ProcessRunning]
    );

    let mut quiet = Machine::new();

    quiet.add(temp.join("a.tmp"), file(10, 30));
    assert_eq!(quiet.plan(&rule_set(&[rule])).items.len(), 1);
}

#[test]
fn cleaning_os_command_rule_becomes_one_exact_mechanism_line() {
    let machine = Machine::new();
    let rule = RuleText {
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
    };
    let plan = machine.plan(&rule_set(&[rule]));
    let item = &plan.items[0];
    let PlanAction::OsMechanism {
        command,
        dry_run,
        needs_admin,
    } = &item.action
    else {
        panic!("expected an OS mechanism, got {:?}", item.action);
    };
    let args: Vec<OsString> = ["/Online", "/Cleanup-Image", "/StartComponentCleanup"]
        .map(OsString::from)
        .to_vec();

    assert_eq!(command.program, SystemProgram::Dism);
    assert_eq!(command.args, args);
    assert_eq!(
        dry_run.as_ref().map(|dry| dry.args.len()),
        Some(3),
        "the dry run is the analysis command"
    );
    assert!(*needs_admin);
    assert_eq!(item.kind, ItemKind::Mechanism);
    assert_eq!(
        item.path,
        machine
            .known(KnownFolder::Windows)
            .join("System32")
            .join("Dism.exe")
    );
    assert!(!item.preselected, "advanced items are never pre-selected");
    assert_eq!(plan.totals.items, [0, 0, 1]);
}

#[test]
fn cleaning_report_only_lines_are_shown_but_not_totalled() {
    let mut machine = Machine::new();
    let installer: PathBuf = machine.known(KnownFolder::Windows).join("Installer");

    machine.add(installer.join("x.msp"), file(1000, 300));

    let rule = RuleText {
        id: "test.installer",
        risk: "review",
        roots: vec![r"{known:Windows}\Installer"],
        include: vec!["*.msp"],
        action: "kind = 'report-only'",
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[rule]));

    assert_eq!(plan.items[0].action, PlanAction::ReportOnly);
    assert!(!plan.items[0].preselected);
    assert_eq!(plan.totals.items, [0, 0, 0]);
    assert_eq!(plan.totals.allocated_bytes, [0, 0, 0]);
}

#[test]
fn cleaning_file_rules_never_act_in_protected_areas() {
    let mut machine = Machine::new();
    let windows_temp: PathBuf = machine.known(KnownFolder::Windows).join("Temp");

    machine.add(windows_temp.join("a.tmp"), file(10, 30));

    let rule = RuleText {
        roots: vec![r"{known:Windows}\Temp"],
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[rule]));

    assert!(plan.items.is_empty());
    assert_eq!(
        skips_of(&plan, &windows_temp.join("a.tmp")),
        vec![SkipReason::Protected]
    );
}

#[test]
fn cleaning_exclusions_match_verbatim_and_admin_share_forms() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();

    machine
        .add(temp.join("a").join("x.tmp"), file(10, 30))
        .add(temp.join("b").join("y.tmp"), file(10, 30))
        .add(temp.join("c.tmp"), file(10, 30))
        .add(temp.join("d.tmp"), file(10, 30));

    let verbatim: String = format!(r"\\?\{}", temp.join("A").display());
    let admin_share: String =
        temp.join("B")
            .display()
            .to_string()
            .replacen("D:", r"\\localhost\d$", 1);
    let exact: String = format!(r"{}\", temp.join("C.TMP").display());
    let text: String = format!(
        "schema_version = 1\n[[path]]\npath = '{verbatim}'\nscope = 'subtree'\n\
         [[path]]\npath = '{admin_share}'\nscope = 'subtree'\n\
         [[path]]\npath = '{exact}'\nscope = 'exact'\n"
    );

    machine.exclusions = ExclusionList::from_toml(&text).expect("exclusions parse");

    let plan = machine.plan(&rule_set(&[RuleText::default()]));

    assert_eq!(item_paths(&plan), vec![temp.join("d.tmp")]);
    assert_eq!(
        skips_of(&plan, &temp.join("c.tmp")),
        vec![SkipReason::Excluded]
    );
}

#[test]
fn cleaning_exclusions_by_rule_id_and_file_key() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();
    let mut keyed = file(10, 30);

    keyed.file_key = Some(key(9));
    machine
        .add(temp.join("keyed.tmp"), keyed)
        .add(temp.join("other.tmp"), file(10, 30));
    machine.exclusions = ExclusionList::from_toml(&format!(
        "schema_version = 1\n[[file]]\nkey = '{}'\n",
        key(9)
    ))
    .expect("exclusions parse");

    let rules = rule_set(&[RuleText::default()]);

    assert_eq!(
        item_paths(&machine.plan(&rules)),
        vec![temp.join("other.tmp")]
    );

    machine.exclusions =
        ExclusionList::from_toml("schema_version = 1\n[[rule]]\nid = 'test.temp'\n")
            .expect("exclusions parse");

    let plan = machine.plan(&rules);

    assert!(plan.items.is_empty());
    assert_eq!(plan.skipped.len(), 2);
}

#[test]
fn cleaning_totals_count_same_volume_quarantine_bytes() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();
    let mut sparse = file(1000, 30);

    sparse.allocated_size = None;
    machine
        .add(temp.join("a.tmp"), file(100, 30))
        .add(temp.join("b.tmp"), sparse);

    let rules = rule_set(&[RuleText::default()]);
    let plan = machine.plan(&rules);

    assert_eq!(
        plan.items[1].allocated_size, 1000,
        "unknown allocated = logical"
    );
    assert_eq!(plan.totals.allocated_bytes, [1100, 0, 0]);
    assert_eq!(plan.totals.quarantine_bytes_freed_only_after_purge, 1100);

    // A store fixed on another volume: those items would not stay on their own drive.
    machine.quarantine_root = Some(PathBuf::from(r"E:\CandorQuarantine"));
    assert_eq!(
        machine
            .plan(&rules)
            .totals
            .quarantine_bytes_freed_only_after_purge,
        0
    );

    // No fixed store: each item goes to the store on its own volume, so every byte is held.
    machine.quarantine_root = None;
    assert_eq!(
        machine
            .plan(&rules)
            .totals
            .quarantine_bytes_freed_only_after_purge,
        1100
    );
}

#[test]
fn cleaning_unknown_env_root_is_a_limitation_not_a_guess() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();

    machine.add(temp.join("a.tmp"), file(10, 30));

    let rule = RuleText {
        roots: vec!["{env:CANDOR_NOT_SET}"],
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[rule]));

    assert!(plan.items.is_empty());
    assert_eq!(
        plan.limitations[0].what().id(),
        "plan-limitation-root-unresolved"
    );
    assert_eq!(
        plan.limitations[0].why().id(),
        "plan-limitation-env-not-set"
    );
}

#[test]
fn cleaning_root_reached_through_a_link_is_not_walked() {
    let mut machine = Machine::new();
    let local: PathBuf = machine.known(KnownFolder::LocalAppData);

    machine
        .add(local.join("CrashDumps"), junction())
        .add(local.join("CrashDumps").join("a.dmp"), file(10, 30));

    let rule = RuleText {
        roots: vec![r"{known:LocalAppData}\CrashDumps"],
        include: vec!["*.dmp"],
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[rule]));

    assert!(plan.items.is_empty());
    assert_eq!(
        plan.limitations[0].what().id(),
        "plan-limitation-root-through-link"
    );
}

#[test]
fn cleaning_unreadable_folder_is_a_limitation_and_the_rest_is_planned() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();

    machine
        .add(temp.join("a.tmp"), file(10, 30))
        .add(temp.join("locked").join("b.tmp"), file(10, 30));
    machine
        .volume
        .fail_folder(temp.join("locked"), OsErrorKind::AccessDenied);

    let plan = machine.plan(&rule_set(&[RuleText::default()]));

    assert_eq!(item_paths(&plan), vec![temp.join("a.tmp")]);
    assert_eq!(
        plan.limitations[0].what().id(),
        "plan-limitation-folder-unreadable"
    );
}

#[test]
fn cleaning_overlapping_rules_plan_each_path_once() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();

    machine.add(temp.join("a.tmp"), file(10, 30));

    let second = RuleText {
        id: "test.temp-again",
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[RuleText::default(), second]));

    assert_eq!(plan.items.len(), 1);
    assert_eq!(plan.items[0].rule.rule_id, "test.temp");
    assert_eq!(plan.limitations[0].what().id(), "plan-limitation-overlap");
}

#[test]
fn cleaning_cancel_stops_the_build() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();

    machine.add(temp.join("a.tmp"), file(10, 30));
    machine.cancel.cancel();

    assert!(matches!(
        machine.try_plan(&rule_set(&[RuleText::default()])),
        Err(PlanError::Cancelled)
    ));
}

#[test]
fn cleaning_plans_are_deterministic() {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();

    for name in ["c.tmp", "a.tmp", "b.tmp"] {
        machine.add(temp.join(name), file(10, 30));
    }

    let rules = rule_set(&[RuleText::default()]);
    let first: PlanHash = plan_hash(&machine.plan(&rules)).expect("hash");
    let second: PlanHash = plan_hash(&machine.plan(&rules)).expect("hash");

    assert_eq!(first, second);
}

#[test]
fn cleaning_dirs_age_uses_the_newest_entry_inside() {
    let mut machine = Machine::new();
    let local: PathBuf = machine.known(KnownFolder::LocalAppData);

    machine
        .add(local.join("Cache").join("old"), folder(40))
        .add(local.join("Cache").join("old").join("f.bin"), file(10, 40))
        .add(local.join("Cache").join("fresh"), folder(40))
        .add(local.join("Cache").join("fresh").join("f.bin"), file(10, 1));

    let rule = RuleText {
        id: "test.dirs",
        roots: vec!["{known:LocalAppData}"],
        kind: "dirs",
        include: vec!["Cache/*"],
        older_than_days: Some(30),
        ..RuleText::default()
    };
    let plan = machine.plan(&rule_set(&[rule]));

    assert_eq!(item_paths(&plan), vec![local.join("Cache").join("old")]);
    assert_eq!(plan.items[0].last_write, Some(days_ago(40)));
    assert_eq!(plan.items[0].reason.id(), "plan-reason-old-folder");
}

#[test]
fn cleaning_skip_reasons_have_messages() {
    assert_eq!(SkipReason::InUse.to_message().id(), "plan-skip-in-use");
    assert_eq!(
        SkipReason::CloudPlaceholder.to_message().id(),
        "plan-skip-cloud-placeholder"
    );
}
