//! Part E with fakes: the merged inventory (hidden entries counted, MSI cross-check, install
//! dates, reported and measured sizes, UserAssist last use), the uninstall care plan, the
//! leftover heuristic and its Phase 2 cleanup plan, plus the report's insta JSON snapshot.
//!
//! Every tree is an in-memory `FakeVolume` under a fake `Z:\FakeRoot` namespace: nothing on a
//! real disk is read or written.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::path::PathBuf;

use candor_core::care::{CareAction, ElevationNeed};
use candor_core::cleaning::{ItemKind, PlanAction, PlanId};
use candor_core::software::{
    InstallDateMeaning, InstallDateValue, InstalledProgram, LastUse, LeftoverDeps, LeftoverRoot,
    LeftoverRootKind, LeftoverScan, MeasuredSize, ProgramId, SoftwareDeps, SoftwareError,
    SoftwareInventory, SoftwareReport, UninstallBlock, UninstallRoute, find_leftovers, inventory,
    leftover_cleanup_plan, plan_uninstall,
};
use candor_os::{
    AppxPackage, CancelToken, EntryMetadata, FileId, FileKey, FileTime, MsiContext, MsiProduct,
    ProcessAccess, ProcessInfo, ProcessKey, RegistryHive, RegistryView, SystemTotals,
    UninstallCommand, UninstallEntry, UserAssistValue, VolumeSerial, WideText,
};
use candor_rules::RiskLevel;
use candor_testkit::fakes::volume::dir_entry;
use candor_testkit::fakes::{FakeInUse, FakeInstalledSoftware, FakeKnownFolders};
use candor_testkit::{FakeResources, FakeVolume, ProcessSpec};
use proptest::prelude::*;

const NOW: FileTime = FileTime(133_800_000_000_000_000);
const ROOT: &str = r"Z:\FakeRoot";
const RUNTIME_CODE: &str = "{11111111-2222-3333-4444-555555555555}";
const MSI_ONLY_CODE: &str = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}";

fn wide(text: &str) -> WideText {
    WideText::from_str_units(text)
} // End of fn wide.

fn path(relative: &str) -> PathBuf {
    PathBuf::from(format!(r"{ROOT}\{relative}"))
} // End of fn path.

fn entry(hive: RegistryHive, view: RegistryView, key: &str, name: Option<&str>) -> UninstallEntry {
    UninstallEntry {
        hive: Some(hive),
        view: Some(view),
        key_name: wide(key),
        display_name: name.map(wide),
        ..UninstallEntry::default()
    }
} // End of fn entry.

fn user_assist(name: &str, run_count: u32, last_run: u64) -> UserAssistValue {
    let rot13: String = name
        .chars()
        .map(|character| match character {
            'a'..='m' | 'A'..='M' => char::from(character as u8 + 13),
            'n'..='z' | 'N'..='Z' => char::from(character as u8 - 13),
            other => other,
        })
        .collect();
    let mut data: Vec<u8> = vec![0; 72];

    data[4..8].copy_from_slice(&run_count.to_le_bytes());
    data[60..68].copy_from_slice(&last_run.to_le_bytes());

    UserAssistValue {
        key_guid: wide("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}"),
        encoded_name: wide(&rot13),
        data,
    }
} // End of fn user_assist.

fn software() -> FakeInstalledSoftware {
    let editor = UninstallEntry {
        publisher: Some(wide("Fake Corp")),
        display_version: Some(wide("1.2")),
        install_location: Some(path(r"Program Files\Fake Editor")),
        install_date: Some(wide("20240115")),
        estimated_size: Some(2048),
        uninstall_string: Some(wide(&format!(
            r#""{ROOT}\Program Files\Fake Editor\unins000.exe" /SILENT"#
        ))),
        ..entry(
            RegistryHive::LocalMachine,
            RegistryView::Native,
            "FakeEditor",
            Some("Fake Editor"),
        )
    };
    let runtime = UninstallEntry {
        install_date: Some(wide("20230301")),
        windows_installer: true,
        uninstall_string: Some(wide(&format!("MsiExec.exe /I{RUNTIME_CODE}"))),
        ..entry(
            RegistryHive::LocalMachine,
            RegistryView::Wow6432,
            RUNTIME_CODE,
            Some("Fake Runtime"),
        )
    };
    let component = UninstallEntry {
        system_component: true,
        ..entry(
            RegistryHive::LocalMachine,
            RegistryView::Native,
            "Driver",
            Some("Fake Driver"),
        )
    };
    let update = UninstallEntry {
        parent_key_name: Some(wide("FakeEditor")),
        ..entry(
            RegistryHive::CurrentUser,
            RegistryView::Native,
            "KB1",
            Some("Update for Fake Editor"),
        )
    };
    let unnamed = entry(
        RegistryHive::CurrentUser,
        RegistryView::Native,
        "Orphan",
        None,
    );
    let script = UninstallEntry {
        uninstall_string: Some(wide(r"rundll32.exe Z:\x.dll,Uninstall")),
        ..entry(
            RegistryHive::CurrentUser,
            RegistryView::Native,
            "Scripted",
            Some("Script Tool"),
        )
    };
    let user_tool = UninstallEntry {
        uninstall_string: Some(wide(r"%LOCALAPPDATA%\Programs\Tool\uninstall.exe /S")),
        install_date: Some(wide("2024-01-01")),
        ..entry(
            RegistryHive::CurrentUser,
            RegistryView::Native,
            "UserTool",
            Some("User Tool"),
        )
    };

    FakeInstalledSoftware::new()
        .with_entry(editor)
        .with_entry(runtime)
        .with_entry(component)
        .with_entry(update)
        .with_entry(unnamed)
        .with_entry(script)
        .with_entry(user_tool)
        .with_msi(MsiProduct {
            product_code: RUNTIME_CODE.to_owned(),
            context: MsiContext::Machine,
            name: Some(wide("Fake Runtime")),
            version: Some(wide("3.0")),
            install_location: None,
            advertised: false,
        })
        .with_msi(MsiProduct {
            product_code: MSI_ONLY_CODE.to_owned(),
            context: MsiContext::UserUnmanaged,
            name: Some(wide("Fake Msi Only")),
            version: None,
            install_location: None,
            advertised: false,
        })
        .with_appx(AppxPackage {
            full_name: wide("Fake.Photos_1.0.0.0_x64__8wekyb3d8bbwe"),
            family_name: wide("Fake.Photos_8wekyb3d8bbwe"),
            display_name: Some(wide("Fake Photos")),
            publisher: Some(wide("CN=Fake")),
            install_location: None,
            is_framework: false,
        })
        .with_appx(AppxPackage {
            full_name: wide("Fake.Framework_1.0_x64__8wekyb3d8bbwe"),
            family_name: wide("Fake.Framework_8wekyb3d8bbwe"),
            display_name: None,
            publisher: None,
            install_location: None,
            is_framework: true,
        })
        .with_user_assist(user_assist(
            r"{6D809377-6AF0-444B-8957-A3773F02200E}\Fake Editor\editor.exe",
            5,
            NOW.0 - 10,
        ))
        .with_user_assist(user_assist(
            &format!(r"{ROOT}\Program Files\Fake Editor\tools\helper.exe"),
            2,
            NOW.0 - 1_000,
        ))
        .with_user_assist(user_assist("Fake.Photos_8wekyb3d8bbwe!App", 1, NOW.0 - 50))
        .with_user_assist(UserAssistValue {
            key_guid: wide("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}"),
            encoded_name: wide("pbeehcg"),
            data: vec![1, 2, 3],
        })
} // End of fn software.

fn folders() -> FakeKnownFolders {
    FakeKnownFolders::under(&PathBuf::from(ROOT))
        .with_env("ProgramFiles", path("Program Files").into_os_string())
} // End of fn folders.

fn volume() -> FakeVolume {
    let mut volume = FakeVolume::new(ROOT);

    volume
        .add_file(path(r"Program Files\Fake Editor\editor.exe"), 3_000)
        .add_file(path(r"Program Files\Fake Editor\data\big.bin"), 5_000);
    volume
} // End of fn volume.

fn take_inventory() -> SoftwareInventory {
    let software = software();
    let folders = folders();
    let volume = volume();
    let cancel = CancelToken::new();
    let deps = SoftwareDeps {
        software: &software,
        volume: &volume,
        env: &folders,
        cancel: &cancel,
    };

    inventory(&deps, NOW).unwrap()
} // End of fn take_inventory.

fn program<'a>(inventory: &'a SoftwareInventory, name: &str) -> &'a InstalledProgram {
    inventory
        .programs
        .iter()
        .find(|program| program.name == wide(name))
        .unwrap_or_else(|| panic!("{name} is listed"))
} // End of fn program.

#[test]
fn inventory_merges_sources_and_counts_hidden_entries() {
    let inventory = take_inventory();
    let names: Vec<String> = inventory
        .programs
        .iter()
        .map(|program| program.name.to_string_lossy())
        .collect();

    assert_eq!(
        names,
        vec![
            "Fake Editor",
            "Fake Msi Only",
            "Fake Photos",
            "Fake Runtime",
            "Script Tool",
            "User Tool"
        ]
    );
    assert_eq!(inventory.hidden.system_components, 1);
    assert_eq!(inventory.hidden.child_entries, 1);
    assert_eq!(inventory.hidden.unnamed, 1);
    assert_eq!(inventory.hidden.frameworks, 1);
    assert_eq!(inventory.hidden.msi_cross_checked, 1);
    assert_eq!(
        inventory.limitations.len(),
        1,
        "{:?}",
        inventory.limitations
    );
} // End of fn inventory_merges_sources_and_counts_hidden_entries.

#[test]
fn sizes_dates_last_use_and_routes_are_labelled() {
    let inventory = take_inventory();
    let editor = program(&inventory, "Fake Editor");
    let runtime = program(&inventory, "Fake Runtime");
    let user_tool = program(&inventory, "User Tool");

    assert_eq!(editor.reported_size.bytes(), Some(2048 * 1024));
    assert_eq!(
        editor.measured_size,
        MeasuredSize::Measured {
            logical_bytes: 8_000,
            allocated_bytes: 8_000,
            complete: true
        }
    );
    assert!(matches!(
        editor.install_date,
        InstallDateValue::Date {
            year: 2024,
            month: 1,
            day: 15,
            meaning: InstallDateMeaning::Installed
        }
    ));
    assert_eq!(
        editor.last_use,
        LastUse::Approximate {
            last_run: FileTime(NOW.0 - 10),
            run_count: 7
        }
    );
    assert!(matches!(
        &editor.uninstall,
        UninstallRoute::Command {
            command: UninstallCommand::Program { arguments, .. }
        } if *arguments == wide("/SILENT")
    ));
    assert!(matches!(
        runtime.install_date,
        InstallDateValue::Date {
            meaning: InstallDateMeaning::LastServicing,
            ..
        }
    ));
    assert_eq!(
        runtime.uninstall,
        UninstallRoute::Command {
            command: UninstallCommand::Msi {
                product_code: RUNTIME_CODE.to_owned()
            }
        }
    );
    assert!(matches!(
        user_tool.install_date,
        InstallDateValue::Unparsed { .. }
    ));
    assert!(matches!(
        &user_tool.uninstall,
        UninstallRoute::Command { command: UninstallCommand::Program { program, .. } }
            if program.ends_with(r"Programs\Tool\uninstall.exe") && program.starts_with(ROOT)
    ));
    assert_eq!(runtime.last_use, LastUse::Unknown);
    assert_eq!(
        program(&inventory, "Script Tool").uninstall,
        UninstallRoute::Unavailable {
            reason: UninstallBlock::ScriptHost
        }
    );
    assert_eq!(
        program(&inventory, "Fake Photos").uninstall,
        UninstallRoute::OpenSettingsApps
    );
    assert!(matches!(
        program(&inventory, "Fake Photos").last_use,
        LastUse::Approximate { run_count: 1, .. }
    ));
} // End of fn sizes_dates_last_use_and_routes_are_labelled.

#[test]
fn software_report_json_snapshot() {
    let report = SoftwareReport::from_inventory(&take_inventory());

    insta::assert_json_snapshot!("software_report_json", report);
} // End of fn software_report_json_snapshot.

#[test]
fn a_failed_source_is_a_limitation_and_cancel_stops() {
    let software = software();
    let folders = folders();
    let volume = volume();
    let cancel = CancelToken::new();

    cancel.cancel();

    let deps = SoftwareDeps {
        software: &software,
        volume: &volume,
        env: &folders,
        cancel: &cancel,
    };

    assert!(matches!(
        inventory(&deps, NOW),
        Err(SoftwareError::Cancelled)
    ));
} // End of fn a_failed_source_is_a_limitation_and_cancel_stops.

// ---- Uninstall plans ----

#[test]
fn uninstall_items_are_review_never_preselected_with_both_sizes() {
    let inventory = take_inventory();
    let editor = program(&inventory, "Fake Editor").id.clone();
    let runtime = program(&inventory, "Fake Runtime").id.clone();
    let photos = program(&inventory, "Fake Photos").id.clone();
    let plan = plan_uninstall(&inventory, &[editor.clone(), runtime, photos, editor], NOW).unwrap();

    assert_eq!(plan.items.len(), 2);
    assert_eq!(plan.limitations.len(), 1);
    assert_eq!(
        plan.limitations[0].why().id(),
        "software-uninstall-use-settings"
    );

    for item in &plan.items {
        assert_eq!(item.risk, RiskLevel::Review);
        assert!(!item.preselected);
        assert_eq!(item.elevation, ElevationNeed::None);
        assert!(matches!(item.action, CareAction::Uninstall { .. }));
        // Last use never appears as the reason: the reason is the same with or without it.
        assert_eq!(item.reason.id(), "software-uninstall-reason");
    } // End of for item.

    assert_eq!(plan.items[0].reported_bytes, Some(2048 * 1024));
    assert_eq!(plan.items[0].measured_bytes, Some(8_000));
    assert_eq!(plan.items[1].measured_bytes, None);
} // End of fn uninstall_items_are_review_never_preselected_with_both_sizes.

#[test]
fn an_unknown_program_is_refused() {
    let inventory = take_inventory();
    let missing = ProgramId("uninstall/hklm/native/Nope".to_owned());

    assert!(matches!(
        plan_uninstall(&inventory, &[missing], NOW),
        Err(SoftwareError::UnknownProgram(_))
    ));
} // End of fn an_unknown_program_is_refused.

// ---- Leftovers ----

fn keyed_dir(name: &str, id: u128) -> EntryMetadata {
    EntryMetadata {
        file_key: Some(FileKey {
            volume: VolumeSerial(7),
            file: FileId(id),
        }),
        ..dir_entry(name)
    }
} // End of fn keyed_dir.

fn running(image: PathBuf) -> ProcessSpec {
    ProcessSpec {
        info: ProcessInfo {
            key: ProcessKey {
                pid: 42,
                start_time: FileTime(1),
            },
            parent_pid: None,
            image_name: "running.exe".to_owned(),
            image_path: Some(image),
            package_id: None,
            session_id: Some(1),
            access: ProcessAccess::Limited,
        },
        memory: None,
        cpu: None,
        io: None,
        issue: None,
    }
} // End of fn running.

fn leftover_roots() -> Vec<LeftoverRoot> {
    vec![
        LeftoverRoot {
            path: path("Program Files"),
            kind: LeftoverRootKind::ProgramFiles,
        },
        LeftoverRoot {
            path: path(r"Users\me\AppData\Roaming"),
            kind: LeftoverRootKind::RoamingAppData,
        },
    ]
} // End of fn leftover_roots.

fn leftover_volume() -> FakeVolume {
    let mut volume = volume();
    let program_files: PathBuf = path("Program Files");
    let roaming: PathBuf = path(r"Users\me\AppData\Roaming");

    volume
        .add_entry(
            program_files.join("Fake Corp Tools"),
            keyed_dir("Fake Corp Tools", 1),
        )
        .add_entry(program_files.join("Old Game"), keyed_dir("Old Game", 2))
        .add_file(program_files.join(r"Old Game\game.dat"), 4_000)
        .add_entry(
            program_files.join("Microsoft Office"),
            keyed_dir("Microsoft Office", 3),
        )
        .add_entry(program_files.join("Go"), keyed_dir("Go", 4))
        .add_file(program_files.join("readme.txt"), 10)
        .add_entry(roaming.join("Orphan App"), keyed_dir("Orphan App", 5))
        .add_file(roaming.join(r"Orphan App\settings.json"), 700)
        .add_entry(roaming.join("Busy App"), keyed_dir("Busy App", 6))
        .add_entry(roaming.join("Keyless App"), dir_entry("Keyless App"));
    volume
} // End of fn leftover_volume.

fn find(inventory: &SoftwareInventory, volume: &FakeVolume) -> LeftoverScan {
    let in_use = FakeInUse::default();
    let mut processes = FakeResources::new(SystemTotals::default());
    let cancel = CancelToken::new();

    processes.push_frame(vec![running(path(
        r"Users\me\AppData\Roaming\Busy App\busy.exe",
    ))]);

    let deps = LeftoverDeps {
        volume,
        in_use: &in_use,
        processes: &processes,
        cancel: &cancel,
    };

    find_leftovers(&deps, inventory, &leftover_roots()).unwrap()
} // End of fn find.

#[test]
fn leftovers_are_unclaimed_idle_folders_and_always_review() {
    let inventory = take_inventory();
    let scan: LeftoverScan = find(&inventory, &leftover_volume());
    let found: Vec<PathBuf> = scan
        .candidates
        .iter()
        .map(|candidate| candidate.path.0.clone())
        .collect();

    // Fake Editor (location), Fake Corp Tools (publisher), Microsoft Office (shared) and Go
    // (too short to judge) are claimed; Busy App holds a running image.
    assert_eq!(
        found,
        vec![
            path(r"Program Files\Old Game"),
            path(r"Users\me\AppData\Roaming\Keyless App"),
            path(r"Users\me\AppData\Roaming\Orphan App"),
        ]
    );
    assert_eq!(scan.claimed, 4);
    assert_eq!(scan.in_use, 1);

    for candidate in &scan.candidates {
        assert_eq!(candidate.risk, RiskLevel::Review);
        assert!(!candidate.preselected);
    } // End of for candidate.

    assert_eq!(scan.candidates[0].logical_bytes, 4_000);
} // End of fn leftovers_are_unclaimed_idle_folders_and_always_review.

#[test]
fn leftover_plan_quarantines_user_folders_and_reports_machine_folders() {
    let inventory = take_inventory();
    let scan: LeftoverScan = find(&inventory, &leftover_volume());
    let plan = leftover_cleanup_plan(&scan, PlanId("leftovers-1".to_owned()), NOW, None);

    assert_eq!(plan.items.len(), 2);
    assert_eq!(plan.items[0].action, PlanAction::ReportOnly);
    assert_eq!(
        plan.items[0].reason.id(),
        "software-leftover-reason-needs-helper"
    );
    assert_eq!(plan.items[1].action, PlanAction::Quarantine);
    assert_eq!(plan.items[1].kind, ItemKind::Directory);
    assert_eq!(plan.items[1].logical_size, 700);
    assert_eq!(
        plan.skipped.len(),
        1,
        "the folder without a file key is skipped"
    );
    assert_eq!(plan.totals.items, [0, 1, 0]);
    assert_eq!(plan.totals.quarantine_bytes_freed_only_after_purge, 700);
    assert!(
        plan.limitations
            .iter()
            .any(|note| note.what().id() == "software-leftovers-helper-what")
    );

    for item in &plan.items {
        assert_eq!(item.risk, RiskLevel::Review);
        assert!(!item.preselected);
        assert_eq!(
            item.id.0 as usize,
            plan.items
                .iter()
                .position(|other| other.id == item.id)
                .unwrap()
        );
    } // End of for item.
} // End of fn leftover_plan_quarantines_user_folders_and_reports_machine_folders.

#[test]
fn without_a_process_list_nothing_is_a_leftover() {
    let inventory = take_inventory();
    let volume = leftover_volume();
    let in_use = FakeInUse::default();
    let mut processes = FakeResources::new(SystemTotals::default());
    let cancel = CancelToken::new();

    processes.fail(
        candor_testkit::ResourceCall::Processes,
        candor_os::OsErrorKind::AccessDenied,
    );

    let deps = LeftoverDeps {
        volume: &volume,
        in_use: &in_use,
        processes: &processes,
        cancel: &cancel,
    };
    let scan = find_leftovers(&deps, &inventory, &leftover_roots()).unwrap();

    assert!(scan.candidates.is_empty());
    assert_eq!(scan.limitations.len(), 1);
} // End of fn without_a_process_list_nothing_is_a_leftover.

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// D10: whatever the folder and program names, the heuristic never yields Safe and never
    /// pre-selects, and neither does the cleanup plan built from it.
    #[test]
    fn leftover_heuristic_never_yields_safe_or_preselects(
        folders in proptest::collection::btree_set("[A-Za-z0-9][A-Za-z0-9 ._-]{0,11}", 0..8),
        names in proptest::collection::vec("[A-Za-z0-9 ]{1,12}", 0..5),
    ) {
        let mut volume = FakeVolume::new(ROOT);
        let root: PathBuf = path(r"Users\me\AppData\Local");

        volume.add_dir(&root);

        for (index, folder) in folders.iter().enumerate() {
            let id: u128 = u128::try_from(index).unwrap() + 100;

            volume.add_entry(root.join(folder), keyed_dir(folder, id));
        } // End of for folder.

        let template: InstalledProgram = program(&take_inventory(), "Fake Photos").clone();
        let programs: Vec<InstalledProgram> = names
            .iter()
            .enumerate()
            .map(|(index, name)| InstalledProgram {
                id: ProgramId(format!("appx/{index}")),
                name: wide(name),
                ..template.clone()
            })
            .collect();
        let inventory = SoftwareInventory {
            taken_at: NOW,
            programs,
            hidden: candor_core::software::HiddenCounts::default(),
            limitations: Vec::new(),
        };
        let in_use = FakeInUse::default();
        let processes = FakeResources::new(SystemTotals::default());
        let cancel = CancelToken::new();
        let deps = LeftoverDeps {
            volume: &volume,
            in_use: &in_use,
            processes: &processes,
            cancel: &cancel,
        };
        let roots = vec![LeftoverRoot { path: root, kind: LeftoverRootKind::LocalAppData }];
        let scan = find_leftovers(&deps, &inventory, &roots).unwrap();
        let plan = leftover_cleanup_plan(&scan, PlanId("p".to_owned()), NOW, None);

        for candidate in &scan.candidates {
            prop_assert_eq!(candidate.risk, RiskLevel::Review);
            prop_assert!(!candidate.preselected);
        } // End of for candidate.

        for item in &plan.items {
            prop_assert_ne!(item.risk, RiskLevel::Safe);
            prop_assert!(!item.preselected);
        } // End of for item.
    } // End of fn leftover_heuristic_never_yields_safe_or_preselects.

    /// D10, the other side: folders no program claims (their letters never occur in a
    /// program name) are all found, as Review and not pre-selected, and no candidate's name
    /// matches a program's name.
    #[test]
    fn unclaimed_folders_are_found_and_never_match_a_program(
        folders in proptest::collection::btree_set("[q-z]{3,10}", 1..6),
        names in proptest::collection::vec("[a-m]{3,12}", 0..5),
    ) {
        let mut volume = FakeVolume::new(ROOT);
        let root: PathBuf = path(r"Users\me\AppData\Local");

        volume.add_dir(&root);

        for (index, folder) in folders.iter().enumerate() {
            let id: u128 = u128::try_from(index).unwrap() + 100;

            volume.add_entry(root.join(folder), keyed_dir(folder, id));
        } // End of for folder.

        let template: InstalledProgram = program(&take_inventory(), "Fake Photos").clone();
        let programs: Vec<InstalledProgram> = names
            .iter()
            .enumerate()
            .map(|(index, name)| InstalledProgram {
                id: ProgramId(format!("appx/{index}")),
                name: wide(name),
                publisher: None,
                install_location: None,
                ..template.clone()
            })
            .collect();
        let inventory = SoftwareInventory {
            taken_at: NOW,
            programs,
            hidden: candor_core::software::HiddenCounts::default(),
            limitations: Vec::new(),
        };
        let in_use = FakeInUse::default();
        let processes = FakeResources::new(SystemTotals::default());
        let cancel = CancelToken::new();
        let deps = LeftoverDeps {
            volume: &volume,
            in_use: &in_use,
            processes: &processes,
            cancel: &cancel,
        };
        let roots = vec![LeftoverRoot { path: root, kind: LeftoverRootKind::LocalAppData }];
        let scan = find_leftovers(&deps, &inventory, &roots).unwrap();

        prop_assert_eq!(scan.candidates.len(), folders.len());

        for candidate in &scan.candidates {
            let folder: String = candidate
                .path
                .0
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_lowercase();
            let matches_a_name = names
                .iter()
                .any(|name| name.contains(folder.as_str()) || folder.contains(name.as_str()));

            prop_assert!(!matches_a_name, "{} matches a program name", folder);
            prop_assert_eq!(candidate.risk, RiskLevel::Review);
            prop_assert!(!candidate.preselected);
        } // End of for candidate.
    } // End of fn unclaimed_folders_are_found_and_never_match_a_program.
} // End of proptest.

#[test]
fn an_unreadable_msi_list_is_a_limitation_not_a_failure() {
    let software = software().failing_msi(candor_os::OsErrorKind::AccessDenied);
    let folders = folders();
    let volume = volume();
    let cancel = CancelToken::new();
    let deps = SoftwareDeps {
        software: &software,
        volume: &volume,
        env: &folders,
        cancel: &cancel,
    };
    let inventory = inventory(&deps, NOW).unwrap();
    let has_msi_limitation = inventory
        .limitations
        .iter()
        .any(|note| note.what().id() == "software-source-msi");

    assert!(has_msi_limitation);
    assert_eq!(inventory.hidden.msi_cross_checked, 0);
    // WindowsInstaller = 1 still marks the runtime as MSI (uninstall by product code).
    assert!(matches!(
        program(&inventory, "Fake Runtime").uninstall,
        UninstallRoute::Command {
            command: UninstallCommand::Msi { .. }
        }
    ));
    assert!(
        inventory
            .program(&ProgramId(format!("msi/{MSI_ONLY_CODE}")))
            .is_none()
    );
} // End of fn an_unreadable_msi_list_is_a_limitation_not_a_failure.
