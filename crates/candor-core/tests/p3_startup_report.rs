//! The startup report's JSON (D17): an inventory from the fakes, boot history and a boot-time
//! comparison, pinned with an insta snapshot.

#![forbid(unsafe_code)]

mod p3_startup_support;

use candor_core::startup::{
    BootHistory, StartupInventory, StartupReport, boot_history, compare_boot_times, inventory,
};
use candor_os::{BootEvent, CancelToken, FileTime, ServiceStartType, StartupScope, TaskState};
use candor_testkit::fakes::{
    FakeServiceStore, FakeSignatureVerifier, FakeStartupStore, FakeTaskStore,
};
use p3_startup_support::{Machine, disabled_bytes, enabled_bytes, run_entry, service, task, text};

/// One boot event at `time` taking `boot_time_ms`.
fn boot(time: u64, boot_time_ms: u64) -> BootEvent {
    BootEvent {
        event_id: 100,
        time: FileTime(time),
        boot_time_ms: Some(boot_time_ms),
        main_path_ms: Some(boot_time_ms / 2),
        post_boot_ms: Some(boot_time_ms / 2),
        item_name: None,
        item_friendly_name: None,
        degradation_ms: None,
    }
} // End of fn boot.

/// A slow-service event.
fn slow_service(time: u64) -> BootEvent {
    BootEvent {
        event_id: 103,
        time: FileTime(time),
        boot_time_ms: None,
        main_path_ms: None,
        post_boot_ms: None,
        item_name: Some("VendorSvc".to_owned()),
        item_friendly_name: Some("Vendor service".to_owned()),
        degradation_ms: Some(2_500),
    }
} // End of fn slow_service.

/// A small machine with one item of each changeable kind and one report-only entry.
fn machine() -> Machine {
    Machine {
        startup: FakeStartupStore::new()
            .with_entry(run_entry(
                StartupScope::User,
                "Sync",
                r#""C:\Program Files\Sync\sync.exe" --background"#,
                Some(enabled_bytes()),
            ))
            .with_entry(run_entry(
                StartupScope::User,
                "Paused",
                r"C:\Paused\paused.exe",
                Some(disabled_bytes(133_000_000_000_000_000)),
            ))
            .with_entry(run_entry(
                StartupScope::Machine,
                "Vendor Tray",
                r"C:\Vendor\tray.exe",
                None,
            )),
        services: FakeServiceStore::new().with_service(service(
            "VendorSvc",
            ServiceStartType::Auto,
            r"C:\Vendor\svc.exe",
        )),
        tasks: FakeTaskStore::new().with_task(task(
            r"\Vendor\Updater",
            TaskState::Enabled,
            r"C:\Vendor\update.exe",
        )),
        signatures: FakeSignatureVerifier::new()
            .with_trusted(r"C:\Program Files\Sync\sync.exe", "Sync Ltd"),
        environment: vec![(text("ProgramFiles"), text(r"C:\Program Files"))],
    }
} // End of fn machine.

#[test]
fn startup_report_json() {
    let machine: Machine = machine();
    let inventory: StartupInventory =
        inventory(&machine.deps(), &CancelToken::new()).expect("inventory");
    let events: Vec<BootEvent> = vec![
        boot(10, 41_000),
        boot(20, 40_000),
        boot(30, 42_000),
        slow_service(30),
        boot(40, 30_000),
        boot(50, 29_000),
        boot(60, 31_000),
    ];
    let history: BootHistory = boot_history(&events);
    let (before, after) = history.split_at(FileTime(35));
    let report: StartupReport = StartupReport::new(&inventory)
        .with_boot_history(history)
        .with_boot_comparison(compare_boot_times(&before, &after));
    let json: String = serde_json::to_string_pretty(&report).expect("json");

    insta::assert_snapshot!(json);
} // End of fn startup_report_json.
