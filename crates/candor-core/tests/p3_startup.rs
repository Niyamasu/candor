//! Startup (part D) with the `candor-testkit` fakes: the inventory's risk, control and
//! limitations; the disable -> history -> undo flow (D15); and a must-not test for each rule
//! (no write planned for machine scope, an unknown approval format, RunOnce, drivers,
//! extensions or a drifted value; nothing pre-selected).

#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a fixture that cannot be built must stop the test"
)]

mod p3_startup_support;

use std::path::PathBuf;

use candor_core::CoreError;
use candor_core::care::{
    CareAction, CarePlan, CarePlanKind, ChangeRecord, ChangeStatus, ElevationNeed,
    RestorePointOffer,
};
use candor_core::startup::{
    ApprovalState, ItemControl, ItemState, Publisher, StartupInventory, StartupItem, StartupItemId,
    StartupItemKind, Toggle, inventory, plan_toggle, plan_undo,
};
use candor_fs_parsers::startup_approved::encode_disabled;
use candor_os::{
    Browser, BrowserFileKind, BrowserProfileFile, CancelToken, Limitation, OsErrorKind,
    RegistryView, ServiceStartConfig, ServiceStartType, StartupScope, StartupSource, TaskPath,
    TaskState,
};
use candor_rules::RiskLevel;
use candor_testkit::fakes::{
    FakeServiceStore, FakeSignatureVerifier, FakeStartupStore, FakeTaskStore,
};
use p3_startup_support::{
    Machine, NOW, disabled_bytes, enabled_bytes, run_entry, run_once_entry, service, task, text,
    user_slot,
};

/// The signed program of the user Run entry.
const SIGNED_PROGRAM: &str = r"C:\Program Files\Sync\sync.exe";
/// A task under `\Microsoft\`.
const MICROSOFT_TASK: &str = r"\Microsoft\Windows\Defrag\ScheduledDefrag";
/// A third-party task.
const OTHER_TASK: &str = r"\Vendor\Updater";

/// The bytes of a fixture file.
fn fixture(name: &str) -> Vec<u8> {
    let path: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("p3_startup")
        .join(name);

    std::fs::read(path).expect("fixture")
} // End of fn fixture.

/// A Chrome profile file from the fixtures.
fn chrome_file(kind: BrowserFileKind, name: &str) -> BrowserProfileFile {
    BrowserProfileFile {
        browser: Browser::Chrome,
        profile_dir: PathBuf::from(r"D:\CandorTestRoot\profiles\Default"),
        kind,
        bytes: fixture(name),
    }
} // End of fn chrome_file.

/// A machine with one of every kind of item.
fn full_machine() -> Machine {
    let startup = FakeStartupStore::new()
        .with_entry(run_entry(
            StartupScope::User,
            "Sync",
            r#""%ProgramFiles%\Sync\sync.exe" --background"#,
            Some(enabled_bytes()),
        ))
        .with_entry(run_entry(
            StartupScope::Machine,
            "Vendor Tray",
            r"C:\Vendor\tray.exe",
            Some(enabled_bytes()),
        ))
        .with_entry(run_entry(
            StartupScope::User,
            "Odd",
            r"C:\Odd\odd.exe",
            Some(vec![9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        ))
        .with_entry(run_entry(
            StartupScope::User,
            "Share",
            r"\\server\share\tool.exe",
            None,
        ))
        .with_entry(run_once_entry("Setup", r"C:\Setup\finish.exe"))
        .with_source_issue(
            StartupSource::Run {
                scope: StartupScope::Machine,
                view: RegistryView::Wow6432,
            },
            OsErrorKind::AccessDenied,
        )
        .with_browser_file(chrome_file(
            BrowserFileKind::Preferences,
            "chrome_preferences.json",
        ))
        .with_browser_file(chrome_file(
            BrowserFileKind::SecurePreferences,
            "chrome_secure_preferences.json",
        ));
    let services = FakeServiceStore::new()
        .as_admin()
        .with_service(service(
            "VendorSvc",
            ServiceStartType::Auto,
            r#""C:\Vendor\svc.exe" -run"#,
        ))
        .with_service(service(
            "fltdrv",
            ServiceStartType::Boot,
            r"\SystemRoot\System32\drivers\fltdrv.sys",
        ));
    let mut hidden: candor_os::ScheduledTaskInfo =
        task(OTHER_TASK, TaskState::Enabled, r"C:\Vendor\update.exe");

    hidden.hidden = true;

    let tasks = FakeTaskStore::new()
        .with_task(task(
            MICROSOFT_TASK,
            TaskState::Enabled,
            r"%windir%\system32\defrag.exe",
        ))
        .with_task(hidden)
        .with_unreadable_folder(r"\Microsoft\Windows\Hidden");

    Machine {
        startup,
        services,
        tasks,
        signatures: FakeSignatureVerifier::new().with_trusted(SIGNED_PROGRAM, "Sync Ltd"),
        environment: vec![
            (text("ProgramFiles"), text(r"C:\Program Files")),
            (text("windir"), text(r"C:\Windows")),
        ],
    }
} // End of fn full_machine.

/// The inventory of `machine`.
fn read_inventory(machine: &Machine) -> StartupInventory {
    inventory(&machine.deps(), &CancelToken::new()).expect("inventory")
} // End of fn read_inventory.

/// The item with `id`.
fn item<'a>(inventory: &'a StartupInventory, id: &str) -> &'a StartupItem {
    inventory
        .item(&StartupItemId(id.to_owned()))
        .unwrap_or_else(|| panic!("no item {id}"))
} // End of fn item.

/// The message ids of `limitations`' "what".
fn limitation_ids(limitations: &[Limitation]) -> Vec<String> {
    limitations
        .iter()
        .map(|limitation| limitation.what().id().to_owned())
        .collect()
} // End of fn limitation_ids.

/// The `why` id of a report-only control.
fn report_only_why(item: &StartupItem) -> Option<&str> {
    match &item.control {
        ItemControl::ReportOnly { why, .. } => Some(why.id()),
        _ => None,
    } // End of match control.
} // End of fn report_only_why.

#[test]
fn inventory_assigns_risk_control_and_publisher() {
    let machine: Machine = full_machine();
    let inventory: StartupInventory = read_inventory(&machine);

    let sync: &StartupItem = item(&inventory, "run:user:native:Sync");
    assert_eq!(sync.kind, StartupItemKind::Run);
    assert_eq!(sync.risk, RiskLevel::Review);
    assert!(matches!(sync.control, ItemControl::StartupApproved { .. }));
    assert_eq!(
        sync.state,
        ItemState::Approval {
            approval: ApprovalState::Enabled
        }
    );
    assert_eq!(
        sync.publisher,
        Publisher::Signed {
            signer: Some("Sync Ltd".to_owned()),
            catalog_signed: false
        }
    );
    assert_eq!(
        sync.target.as_ref().map(|target| target.display.as_str()),
        Some(SIGNED_PROGRAM)
    );
    assert_eq!(
        sync.command,
        Some(text(r#""%ProgramFiles%\Sync\sync.exe" --background"#))
    );

    let tray: &StartupItem = item(&inventory, "run:machine:native:Vendor Tray");
    assert_eq!(tray.risk, RiskLevel::Advanced);
    assert_eq!(
        report_only_why(tray),
        Some("startup-report-only-machine-scope")
    );
    assert!(matches!(
        &tray.control,
        ItemControl::ReportOnly { how: Some(how), .. }
            if how.id() == "startup-how-settings-startup-apps"
    ));
    assert_eq!(tray.publisher, Publisher::NotSigned);

    let odd: &StartupItem = item(&inventory, "run:user:native:Odd");
    assert_eq!(
        report_only_why(odd),
        Some("startup-report-only-unknown-state")
    );

    let share: &StartupItem = item(&inventory, "run:user:native:Share");
    assert!(matches!(
        &share.publisher,
        Publisher::NotChecked { reason } if reason.id() == "startup-publisher-reason-network"
    ));
    assert_eq!(
        share.state,
        ItemState::Approval {
            approval: ApprovalState::NotSet
        }
    );

    let setup: &StartupItem = item(&inventory, "run-once:user:native:Setup");
    assert_eq!(report_only_why(setup), Some("startup-report-only-run-once"));

    let vendor_service: &StartupItem = item(&inventory, "service:VendorSvc");
    assert_eq!(vendor_service.risk, RiskLevel::Advanced);
    assert!(matches!(
        vendor_service.control,
        ItemControl::Service { .. }
    ));
    assert_eq!(vendor_service.display_name, "VendorSvc display");

    let driver: &StartupItem = item(&inventory, "service:fltdrv");
    assert_eq!(report_only_why(driver), Some("startup-report-only-driver"));
    assert_eq!(
        driver.target.as_ref().map(|target| target.display.as_str()),
        Some(r"\SystemRoot\System32\drivers\fltdrv.sys")
    );

    let microsoft: &StartupItem = item(&inventory, &format!("task:{MICROSOFT_TASK}"));
    assert_eq!(microsoft.risk, RiskLevel::Advanced);
    assert_eq!(
        microsoft
            .target
            .as_ref()
            .map(|target| target.display.as_str()),
        Some(r"C:\Windows\system32\defrag.exe")
    );

    let other: &StartupItem = item(&inventory, &format!("task:{OTHER_TASK}"));
    assert_eq!(other.risk, RiskLevel::Review);
    assert!(
        other
            .notes
            .iter()
            .any(|note| note.id() == "startup-note-hidden-task")
    );

    assert!(
        inventory
            .items
            .iter()
            .all(|item| item.risk != RiskLevel::Safe)
    );
} // End of fn inventory_assigns_risk_control_and_publisher.

#[test]
fn browser_extensions_are_reported_once_and_never_changeable() {
    let machine: Machine = full_machine();
    let inventory: StartupInventory = read_inventory(&machine);
    let extensions: Vec<&StartupItem> = inventory
        .items
        .iter()
        .filter(|item| item.kind == StartupItemKind::BrowserExtension)
        .collect();

    assert_eq!(
        extensions.len(),
        2,
        "{:?}",
        limitation_ids(&inventory.limitations)
    );
    assert!(extensions.iter().all(|item| item.is_report_only()));
    assert!(extensions.iter().all(|item| item.risk == RiskLevel::Review));

    let reader: &StartupItem = item(
        &inventory,
        "extension:chrome:Default:aaaabbbbccccddddeeeeffffgggghhhh",
    );
    assert_eq!(reader.display_name, "Fixture Reader");
    assert!(matches!(
        &reader.control,
        ItemControl::ReportOnly { how: Some(how), .. } if how.id() == "startup-how-extension-chrome"
    ));
} // End of fn browser_extensions_are_reported_once_and_never_changeable.

#[test]
fn inventory_reports_what_it_could_not_read() {
    let machine: Machine = full_machine();
    let inventory: StartupInventory = read_inventory(&machine);
    let ids: Vec<String> = limitation_ids(&inventory.limitations);

    for expected in [
        "startup-limit-source-unreadable",
        "startup-list-may-be-incomplete",
        "startup-limit-task-folders",
        "startup-limit-boot-events",
    ] {
        assert!(ids.iter().any(|id| id == expected), "{expected} in {ids:?}");
    } // End of for expected.
} // End of fn inventory_reports_what_it_could_not_read.

#[test]
fn a_cancelled_inventory_stops() {
    let machine: Machine = full_machine();
    let cancel = CancelToken::new();

    cancel.cancel();

    let result = inventory(&machine.deps(), &cancel);

    assert!(matches!(result, Err(CoreError::Cancelled)));
} // End of fn a_cancelled_inventory_stops.

/// The ids every changeable item of `full_machine` has.
fn changeable_ids() -> Vec<StartupItemId> {
    [
        "run:user:native:Sync".to_owned(),
        "service:VendorSvc".to_owned(),
        format!("task:{MICROSOFT_TASK}"),
        format!("task:{OTHER_TASK}"),
    ]
    .into_iter()
    .map(StartupItemId)
    .collect()
} // End of fn changeable_ids.

#[test]
fn disable_plan_holds_exact_previous_and_new_values() {
    let machine: Machine = full_machine();
    let inventory: StartupInventory = read_inventory(&machine);
    let plan: CarePlan =
        plan_toggle(&inventory, &changeable_ids(), Toggle::Disable, NOW).expect("plan");

    assert_eq!(plan.kind, CarePlanKind::Startup);
    assert_eq!(plan.items.len(), 4);
    assert!(plan.items.iter().all(|item| !item.preselected));
    assert!(plan.validate().is_ok());
    assert_eq!(plan.restore_point, RestorePointOffer::Offered);

    let approved = plan.items.first().map(|item| &item.action);
    assert_eq!(
        approved,
        Some(&CareAction::StartupApproved {
            slot: user_slot("Sync"),
            previous: Some(enabled_bytes()),
            new: Some(encode_disabled(NOW.0).to_vec()),
        })
    );

    let elevations: Vec<ElevationNeed> = plan.items.iter().map(|item| item.elevation).collect();
    assert_eq!(
        elevations,
        vec![
            ElevationNeed::None,
            ElevationNeed::Always,
            ElevationNeed::OnAccessDenied,
            ElevationNeed::None
        ]
    );
    assert!(
        machine.startup.writes().is_empty(),
        "a dry run writes nothing"
    );
    assert!(machine.services.changes().is_empty());
    assert!(machine.tasks.changes().is_empty());
} // End of fn disable_plan_holds_exact_previous_and_new_values.

#[test]
fn disable_history_undo_flow_restores_every_original_value() {
    let machine: Machine = full_machine();
    let before: StartupInventory = read_inventory(&machine);
    let plan: CarePlan =
        plan_toggle(&before, &changeable_ids(), Toggle::Disable, NOW).expect("plan");
    let records: Vec<ChangeRecord> = machine.apply(&plan, 1);

    assert!(
        records
            .iter()
            .all(|record| record.status == ChangeStatus::Applied)
    );
    assert_eq!(
        machine.startup.current(&user_slot("Sync")),
        Some(encode_disabled(NOW.0).to_vec())
    );

    let undo: CarePlan = plan_undo(&records, &machine.deps(), NOW).expect("undo plan");

    assert_eq!(undo.kind, CarePlanKind::Undo);
    assert_eq!(undo.items.len(), 4);
    assert!(undo.items.iter().all(|item| !item.preselected));

    let undo_records: Vec<ChangeRecord> = machine.apply(&undo, 100);

    assert!(
        undo_records
            .iter()
            .all(|record| record.status == ChangeStatus::Applied)
    );
    assert_eq!(
        machine.startup.current(&user_slot("Sync")),
        Some(enabled_bytes())
    );

    let after: StartupInventory = read_inventory(&machine);

    for id in changeable_ids() {
        let original = before.item(&id).map(|item| &item.state);
        let restored = after.item(&id).map(|item| &item.state);

        assert_eq!(original, restored, "{id:?}");
    } // End of for id.
} // End of fn disable_history_undo_flow_restores_every_original_value.

#[test]
fn enable_writes_the_enabled_bytes_and_manual_start() {
    let startup = FakeStartupStore::new().with_entry(run_entry(
        StartupScope::User,
        "Sync",
        SIGNED_PROGRAM,
        Some(disabled_bytes(42)),
    ));
    let services = FakeServiceStore::new().as_admin().with_service(service(
        "Off",
        ServiceStartType::Disabled,
        r"C:\off.exe",
    ));
    let machine = Machine {
        startup,
        services,
        ..Machine::default()
    };
    let inventory: StartupInventory = read_inventory(&machine);
    let ids: Vec<StartupItemId> = vec![
        StartupItemId("run:user:native:Sync".to_owned()),
        StartupItemId("service:Off".to_owned()),
    ];
    let plan: CarePlan = plan_toggle(&inventory, &ids, Toggle::Enable, NOW).expect("plan");
    let actions: Vec<&CareAction> = plan.items.iter().map(|item| &item.action).collect();

    assert_eq!(
        actions,
        vec![
            &CareAction::StartupApproved {
                slot: user_slot("Sync"),
                previous: Some(disabled_bytes(42)),
                new: Some(enabled_bytes()),
            },
            &CareAction::ServiceStart {
                service: text("Off"),
                previous: ServiceStartConfig {
                    start_type: ServiceStartType::Disabled,
                    delayed_auto_start: false
                },
                new: ServiceStartConfig {
                    start_type: ServiceStartType::Demand,
                    delayed_auto_start: false
                },
            },
        ]
    );
} // End of fn enable_writes_the_enabled_bytes_and_manual_start.

#[test]
fn must_not_plan_machine_scope_unknown_run_once_driver_or_extension() {
    let machine: Machine = full_machine();
    let inventory: StartupInventory = read_inventory(&machine);
    let refused: Vec<StartupItemId> = inventory
        .items
        .iter()
        .filter(|item| item.is_report_only())
        .map(|item| item.id.clone())
        .collect();
    let plan: CarePlan = plan_toggle(&inventory, &refused, Toggle::Disable, NOW).expect("plan");

    assert!(refused.len() >= 6, "{refused:?}");
    assert!(plan.items.is_empty(), "{:?}", plan.items);
    assert_eq!(plan.limitations.len(), refused.len());
    assert!(
        limitation_ids(&plan.limitations)
            .iter()
            .all(|id| id == "startup-plan-report-only")
    );
    assert_eq!(plan.restore_point, RestorePointOffer::NotNeeded);
} // End of fn must_not_plan_machine_scope_unknown_run_once_driver_or_extension.

#[test]
fn must_not_plan_a_machine_slot_even_on_a_user_entry() {
    let mut entry = run_entry(
        StartupScope::User,
        "Mixed",
        r"C:\m.exe",
        Some(enabled_bytes()),
    );

    if let Some(slot) = entry.approved_slot.as_mut() {
        slot.scope = StartupScope::Machine;
    } // End of if let slot.

    let machine = Machine {
        startup: FakeStartupStore::new().with_entry(entry),
        ..Machine::default()
    };
    let inventory: StartupInventory = read_inventory(&machine);
    let ids: Vec<StartupItemId> = vec![StartupItemId("run:user:native:Mixed".to_owned())];
    let plan: CarePlan = plan_toggle(&inventory, &ids, Toggle::Disable, NOW).expect("plan");

    assert!(plan.items.is_empty());
} // End of fn must_not_plan_a_machine_slot_even_on_a_user_entry.

#[test]
fn must_not_plan_unknown_ids_repeats_or_items_already_in_state() {
    let machine: Machine = full_machine();
    let inventory: StartupInventory = read_inventory(&machine);
    let sync = StartupItemId("run:user:native:Sync".to_owned());
    let ids: Vec<StartupItemId> = vec![
        StartupItemId("run:user:native:Gone".to_owned()),
        sync.clone(),
        sync,
    ];
    let enable: CarePlan = plan_toggle(&inventory, &ids, Toggle::Enable, NOW).expect("plan");
    let disable: CarePlan = plan_toggle(&inventory, &ids, Toggle::Disable, NOW).expect("plan");

    assert!(enable.items.is_empty());
    assert_eq!(
        limitation_ids(&enable.limitations),
        vec!["startup-plan-unknown-item", "startup-plan-already"]
    );
    assert_eq!(disable.items.len(), 1, "a repeated id is planned once");
} // End of fn must_not_plan_unknown_ids_repeats_or_items_already_in_state.

#[test]
fn must_not_undo_a_drifted_value() {
    let machine: Machine = full_machine();
    let inventory: StartupInventory = read_inventory(&machine);
    let plan: CarePlan =
        plan_toggle(&inventory, &changeable_ids(), Toggle::Disable, NOW).expect("plan");
    let records: Vec<ChangeRecord> = machine.apply(&plan, 1);
    let someone_else: Vec<u8> = disabled_bytes(7);

    machine
        .startup
        .set_externally(&user_slot("Sync"), Some(someone_else.clone()));
    machine.services.set_externally(
        &text("VendorSvc"),
        ServiceStartConfig {
            start_type: ServiceStartType::Demand,
            delayed_auto_start: false,
        },
    );
    machine
        .tasks
        .set_externally(&TaskPath(text(OTHER_TASK)), TaskState::Enabled);

    let undo: CarePlan = plan_undo(&records, &machine.deps(), NOW).expect("undo plan");
    let titles: Vec<&str> = undo.items.iter().map(|item| item.title.as_str()).collect();

    assert_eq!(
        titles,
        vec![MICROSOFT_TASK],
        "only the untouched change is undone"
    );
    assert_eq!(
        limitation_ids(&undo.limitations)
            .iter()
            .filter(|id| *id == "startup-undo-drifted")
            .count(),
        3
    );
    assert_eq!(
        machine.startup.current(&user_slot("Sync")),
        Some(someone_else)
    );
} // End of fn must_not_undo_a_drifted_value.

#[test]
fn undo_takes_only_the_newest_applied_change_of_a_setting() {
    let machine: Machine = full_machine();
    let inventory: StartupInventory = read_inventory(&machine);
    let sync: Vec<StartupItemId> = vec![StartupItemId("run:user:native:Sync".to_owned())];
    let disable: CarePlan = plan_toggle(&inventory, &sync, Toggle::Disable, NOW).expect("plan");
    let mut records: Vec<ChangeRecord> = machine.apply(&disable, 1);
    let disabled: StartupInventory = read_inventory(&machine);
    let enable: CarePlan = plan_toggle(&disabled, &sync, Toggle::Enable, NOW).expect("plan");

    records.extend(machine.apply(&enable, 2));

    let mut failed: ChangeRecord = records.first().cloned().expect("record");

    failed.id = 3;
    failed.status = ChangeStatus::Failed { os_code: Some(5) };
    records.push(failed);

    let undo: CarePlan = plan_undo(&records, &machine.deps(), NOW).expect("undo plan");

    assert_eq!(undo.items.len(), 1);
    assert_eq!(
        undo.items.first().map(|item| &item.action),
        Some(&CareAction::StartupApproved {
            slot: user_slot("Sync"),
            previous: Some(enabled_bytes()),
            new: Some(encode_disabled(NOW.0).to_vec()),
        })
    );
    assert_eq!(
        limitation_ids(&undo.limitations),
        vec!["startup-undo-not-applied", "startup-undo-superseded"]
    );
} // End of fn undo_takes_only_the_newest_applied_change_of_a_setting.
