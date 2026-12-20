//! The Phase 3 commands end to end on fakes (no registry, service, task, drive or battery of
//! this machine is read or written); Candor's data folder lives in a sandbox.
//!
//! Flow: `startup` lists a user Run entry -> `startup plan --disable` (dry run, saved) ->
//! `run` with a wrong code changes nothing -> `run --dry-run` changes nothing -> `run`
//! disables it and records the exact previous bytes -> `startup undo` plans the reverse ->
//! `run` restores the exact bytes. Also: a plan that offers a restore point needs an explicit
//! answer, a plan of another area is refused, and the startup, software and disk texts are
//! snapshot-tested.
#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "fixture helpers outside #[test] functions stop the test on a setup failure"
)]

use std::path::PathBuf;

use candor_cli::CliError;
use candor_cli::care::{CareContext, Finish};
use candor_cli::care_args::CareCommon;
use candor_cli::data_dir::DataDir;
use candor_cli::i18n::Localizer;
use candor_cli::system::{SystemDeps, run_system};
use candor_cli::system_args::{
    CareRunArgs, ListArgs, PlanOnlyArgs, RestorePointAnswer, StartupPlanArgs, StartupUndoArgs,
    SystemArea, SystemCommand, ToggleChoice,
};
use candor_core::care::{
    CARE_PLAN_SCHEMA_VERSION, CareAction, CareItem, CarePlan, CarePlanKind, ChangeStatus,
    ElevationNeed, RestorePointOffer, care_plan_hash,
};
use candor_core::cleaning::{ItemId, PlanId};
use candor_core::history::HistoryStore;
use candor_os::cleaning::{OsCommand, SystemProgram};
use candor_os::{
    AcLine, ApprovedKind, ApprovedSlot, BusKind, CancelToken, DriveMedia, DriveSummary, FileTime,
    Message, PhysicalDrive, PowerState, QueryAnswer, RegistryHive, RegistryView, StartupEntry,
    StartupScope, StartupSource, UninstallEntry, WideText,
};
use candor_rules::RiskLevel;
use candor_testkit::Sandbox;
use candor_testkit::fakes::cleaning::{
    FakeElevation, FakeFreeSpace, FakeInUse, FakeKnownFolders, FakeRunner,
};
use candor_testkit::fakes::resources::FakeResources;
use candor_testkit::fakes::{
    FakeDriveHealth, FakeInstalledSoftware, FakePowerSource, FakeServiceStore,
    FakeSignatureVerifier, FakeStartupStore, FakeTaskStore, FakeVolume,
};

/// The time every command runs at.
const NOW: FileTime = FileTime(133_800_000_000_000_000);
/// The 12 enabled bytes Task Manager writes.
const ENABLED: [u8; 12] = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Everything one test holds.
struct Rig {
    sandbox: Sandbox,
    data: DataDir,
    localizer: Localizer,
    startup: FakeStartupStore,
    services: FakeServiceStore,
    tasks: FakeTaskStore,
    signatures: FakeSignatureVerifier,
    software: FakeInstalledSoftware,
    drives: FakeDriveHealth,
    power: FakePowerSource,
    runner: FakeRunner,
    elevation: FakeElevation,
    free_space: FakeFreeSpace,
    volume: FakeVolume,
    folders: FakeKnownFolders,
    in_use: FakeInUse,
    processes: FakeResources,
} // End of struct Rig.

impl Rig {
    fn new(name: &str) -> Self {
        let sandbox = Sandbox::new(name).unwrap();
        let data = DataDir::resolve(Some(&sandbox.path().join("data")), None).unwrap();
        let folders = FakeKnownFolders::under(sandbox.path());
        let volume = FakeVolume::new(sandbox.path());

        Self {
            data,
            localizer: Localizer::en_us().unwrap(),
            startup: FakeStartupStore::new().with_entry(user_run_entry("Helper")),
            services: FakeServiceStore::new(),
            tasks: FakeTaskStore::new(),
            signatures: FakeSignatureVerifier::new(),
            software: FakeInstalledSoftware::new(),
            drives: FakeDriveHealth::new(),
            power: FakePowerSource::new(PowerState {
                ac_line: AcLine::Online,
                batteries: Vec::new(),
            }),
            runner: FakeRunner::default(),
            elevation: FakeElevation::default(),
            free_space: FakeFreeSpace::default(),
            volume,
            folders,
            in_use: FakeInUse::default(),
            processes: FakeResources::default(),
            sandbox,
        }
    } // End of fn new.

    fn common(&self) -> CareCommon {
        CareCommon {
            data_dir: Some(self.data.root().to_path_buf()),
        }
    } // End of fn common.

    /// Runs `command`; returns how it finished and what it printed.
    fn run(&self, command: &SystemCommand) -> (Finish, String) {
        self.try_run(command).unwrap()
    } // End of fn run.

    /// Runs `command`, keeping its error.
    fn try_run(&self, command: &SystemCommand) -> Result<(Finish, String), CliError> {
        let measure_roots: Vec<PathBuf> = Vec::new();
        let deps = SystemDeps {
            startup: &self.startup,
            services: &self.services,
            tasks: &self.tasks,
            signatures: &self.signatures,
            software: &self.software,
            drives: &self.drives,
            power: &self.power,
            runner: &self.runner,
            elevation: Some(&self.elevation),
            free_space: &self.free_space,
            volume: &self.volume,
            folders: &self.folders,
            in_use: &self.in_use,
            processes: &self.processes,
            environment: &[],
            leftover_roots: &[],
            measure_roots: &measure_roots,
            quarantine_volume: Some(self.sandbox.path()),
        };
        let now = || NOW;
        let cancel = CancelToken::new();
        let mut out: Vec<u8> = Vec::new();
        let mut notices: Vec<u8> = Vec::new();
        let mut context = CareContext {
            localizer: &self.localizer,
            data: &self.data,
            cancel: &cancel,
            now: &now,
            out: &mut out,
            notices: &mut notices,
        };
        let finish: Finish = run_system(command, deps, &mut context)?;

        Ok((finish, String::from_utf8(out).unwrap()))
    } // End of fn try_run.

    /// The newest saved care plan whose id starts with `prefix`.
    fn saved_plan(&self, prefix: &str) -> CarePlan {
        let mut names: Vec<PathBuf> = std::fs::read_dir(self.data.plans())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(prefix))
            })
            .collect();

        names.sort();

        let json: String = std::fs::read_to_string(names.last().unwrap()).unwrap();

        serde_json::from_str(&json).unwrap()
    } // End of fn saved_plan.

    /// Saves `plan` as the CLI does.
    fn save(&self, plan: &CarePlan) {
        let path: PathBuf = self.data.plan_file(&plan.id.0).unwrap();

        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_string(plan).unwrap()).unwrap();
    } // End of fn save.

    fn run_args(&self, plan: &CarePlan, area: SystemArea) -> CareRunArgs {
        CareRunArgs {
            common: self.common(),
            area,
            plan_id: plan.id.0.clone(),
            confirm: care_plan_hash(plan).unwrap().to_string(),
            items: Some(plan.items.iter().map(|item| item.id.0).collect()),
            dry_run: false,
            allow_admin: false,
            restore_point: RestorePointAnswer::NotGiven,
            json: false,
        }
    } // End of fn run_args.

    fn list(&self) -> ListArgs {
        ListArgs {
            common: self.common(),
            json: false,
            boot_history: false,
            allow_admin: false,
        }
    } // End of fn list.
} // End of impl Rig.

/// A current-user Run entry, enabled.
fn user_run_entry(name: &str) -> StartupEntry {
    let slot = ApprovedSlot {
        scope: StartupScope::User,
        kind: ApprovedKind::Run,
        value_name: WideText::from_str_units(name),
    };

    StartupEntry {
        source: StartupSource::Run {
            scope: StartupScope::User,
            view: RegistryView::Native,
        },
        name: WideText::from_str_units(name),
        command: Some(WideText::from_str_units(r#""D:\Tools\helper.exe" --tray"#)),
        file_path: None,
        shortcut: None,
        approved_slot: Some(slot),
        approved: Some(ENABLED.to_vec()),
    }
} // End of fn user_run_entry.

fn slot(name: &str) -> ApprovedSlot {
    ApprovedSlot {
        scope: StartupScope::User,
        kind: ApprovedKind::Run,
        value_name: WideText::from_str_units(name),
    }
} // End of fn slot.

/// The id `candor startup --json` gives the only item.
fn only_item_id(rig: &Rig) -> String {
    let mut args: ListArgs = rig.list();

    args.json = true;

    let (_, json) = rig.run(&SystemCommand::StartupList(args));
    let report: serde_json::Value = serde_json::from_str(&json).unwrap();

    report["items"][0]["id"].as_str().unwrap().to_owned()
} // End of fn only_item_id.

#[test]
fn disable_run_and_undo_restore_the_exact_previous_bytes() {
    let rig = Rig::new("p3-cli-startup-flow");
    let id: String = only_item_id(&rig);
    let plan_args = StartupPlanArgs {
        common: rig.common(),
        toggle: ToggleChoice::Disable,
        ids: vec![id],
        json: false,
    };
    let (_, plan_text) = rig.run(&SystemCommand::StartupPlan(plan_args));
    let plan: CarePlan = rig.saved_plan("startup-");

    assert!(plan_text.contains("Plan code"), "{plan_text}");
    assert!(
        rig.startup.writes().is_empty(),
        "planning wrote: {plan_text}"
    );

    // A wrong code changes nothing.
    let mut wrong: CareRunArgs = rig.run_args(&plan, SystemArea::Startup);

    wrong.confirm = "0".repeat(64);
    assert!(rig.try_run(&SystemCommand::Run(wrong)).is_err());

    // The dry run changes nothing.
    let mut preview: CareRunArgs = rig.run_args(&plan, SystemArea::Startup);

    preview.dry_run = true;
    rig.run(&SystemCommand::Run(preview));
    assert!(rig.startup.writes().is_empty());

    // The run disables the entry and records the previous bytes.
    let (finish, summary) = rig.run(&SystemCommand::Run(
        rig.run_args(&plan, SystemArea::Startup),
    ));
    let disabled: Vec<u8> = rig.startup.current(&slot("Helper")).unwrap();

    assert_eq!(finish, Finish::Done, "{summary}");
    assert_eq!(disabled.first(), Some(&3));

    let history = HistoryStore::open(&rig.data.history()).unwrap();
    let changes = history.list_changes().unwrap();

    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].status, ChangeStatus::Applied);
    drop(history);

    // Undo restores the exact previous bytes.
    let undo_args = StartupUndoArgs {
        common: rig.common(),
        changes: None,
        json: false,
    };

    rig.run(&SystemCommand::StartupUndo(undo_args));

    let undo_plan: CarePlan = rig.saved_plan("startup-undo-");
    let (undo_finish, _) = rig.run(&SystemCommand::Run(
        rig.run_args(&undo_plan, SystemArea::Startup),
    ));

    assert_eq!(undo_finish, Finish::Done);
    assert_eq!(rig.startup.current(&slot("Helper")), Some(ENABLED.to_vec()));
} // End of fn disable_run_and_undo_restore_the_exact_previous_bytes.

#[test]
fn undo_of_an_unknown_change_is_refused() {
    let rig = Rig::new("p3-cli-undo-unknown");
    let args = StartupUndoArgs {
        common: rig.common(),
        changes: Some(vec![7]),
        json: false,
    };
    // Create the history so the change list is read.
    std::fs::create_dir_all(rig.data.root()).unwrap();
    let _created = HistoryStore::open(&rig.data.history()).unwrap();
    let result = rig.try_run(&SystemCommand::StartupUndo(args));

    assert!(matches!(result, Err(CliError::HistoryNotFound { id: 7 })));
} // End of fn undo_of_an_unknown_change_is_refused.

/// A saved maintenance plan with one Advanced item and the restore point offered.
fn advanced_plan() -> CarePlan {
    CarePlan {
        schema_version: CARE_PLAN_SCHEMA_VERSION,
        id: PlanId("disks-maintenance-1".to_owned()),
        kind: CarePlanKind::Maintenance,
        created_at: NOW,
        items: vec![CareItem {
            id: ItemId(1),
            title: "D:".to_owned(),
            reason: Message::new("disks-maintenance-chkdsk-scan"),
            risk: RiskLevel::Advanced,
            preselected: false,
            action: CareAction::OsMechanism {
                command: OsCommand {
                    program: SystemProgram::Chkdsk,
                    args: vec!["D:".into(), "/scan".into()],
                },
            },
            elevation: ElevationNeed::Always,
            reported_bytes: None,
            measured_bytes: None,
        }],
        restore_point: RestorePointOffer::Offered,
        limitations: Vec::new(),
    }
} // End of fn advanced_plan.

#[test]
fn an_offered_restore_point_needs_an_explicit_answer() {
    let rig = Rig::new("p3-cli-restore-answer");
    let plan: CarePlan = advanced_plan();

    rig.save(&plan);

    let unanswered = rig.try_run(&SystemCommand::Run(rig.run_args(&plan, SystemArea::Disks)));

    assert!(matches!(
        unanswered,
        Err(CliError::RestorePointAnswerNeeded)
    ));
    assert!(rig.runner.ran().is_empty());

    let mut answered: CareRunArgs = rig.run_args(&plan, SystemArea::Disks);

    answered.restore_point = RestorePointAnswer::Skip;
    answered.dry_run = true;
    rig.run(&SystemCommand::Run(answered));
    assert!(rig.runner.ran().is_empty(), "a dry run started a tool");
} // End of fn an_offered_restore_point_needs_an_explicit_answer.

#[test]
fn without_allow_admin_an_advanced_item_needs_admin_and_nothing_runs() {
    let rig = Rig::new("p3-cli-no-admin");
    let plan: CarePlan = advanced_plan();

    rig.save(&plan);

    let mut args: CareRunArgs = rig.run_args(&plan, SystemArea::Disks);

    args.restore_point = RestorePointAnswer::Skip;

    let (finish, text) = rig.run(&SystemCommand::Run(args));

    assert_eq!(finish, Finish::Problems, "{text}");
    assert!(rig.runner.ran().is_empty());
    assert!(
        rig.elevation.requests().is_empty(),
        "the helper was started"
    );
} // End of fn without_allow_admin_an_advanced_item_needs_admin_and_nothing_runs.

#[test]
fn a_plan_of_another_area_is_refused() {
    let rig = Rig::new("p3-cli-kind-mismatch");
    let plan: CarePlan = advanced_plan();

    rig.save(&plan);

    let result = rig.try_run(&SystemCommand::Run(
        rig.run_args(&plan, SystemArea::Startup),
    ));

    assert!(matches!(result, Err(CliError::PlanKindMismatch { .. })));
} // End of fn a_plan_of_another_area_is_refused.

#[test]
fn startup_text_snapshot() {
    let rig = Rig::new("p3-cli-startup-text");
    let (_, text) = rig.run(&SystemCommand::StartupList(rig.list()));

    insta::assert_snapshot!("startup_text", text);
} // End of fn startup_text_snapshot.

#[test]
fn software_text_snapshot() {
    let rig = Rig::new("p3-cli-software-text");
    let (_, text) = rig.run(&SystemCommand::SoftwareList(rig.list()));

    insta::assert_snapshot!("software_text", text);
} // End of fn software_text_snapshot.

#[test]
fn disks_text_reports_no_battery_and_bitlocker_only() {
    let rig = Rig::new("p3-cli-disks-text");
    let (_, text) = rig.run(&SystemCommand::DisksReport(rig.list()));

    assert!(text.contains("battery"), "{text}");
    assert!(text.contains("BitLocker"), "{text}");
    insta::assert_snapshot!("disks_text", text);
} // End of fn disks_text_reports_no_battery_and_bitlocker_only.

#[test]
fn disks_text_names_the_bus_and_unknown_sizes() {
    let mut rig = Rig::new("p3-cli-disks-populated");

    rig.drives = FakeDriveHealth::new()
        .with_drive(DriveSummary {
            drive: PhysicalDrive(0),
            model: Some("Fake NVMe".to_owned()),
            bus: BusKind::Nvme,
            media: QueryAnswer::Answered(DriveMedia::Ssd),
            trim_supported: QueryAnswer::Answered(true),
            size_bytes: Some(1_000_000_000),
            volume_letters: vec!["W:".to_owned()],
        })
        .with_drive(DriveSummary {
            drive: PhysicalDrive(1),
            model: None,
            bus: BusKind::Other(17),
            media: QueryAnswer::NotSupported { os_code: None },
            trim_supported: QueryAnswer::NotSupported { os_code: None },
            size_bytes: None,
            volume_letters: Vec::new(),
        });

    let (_, text) = rig.run(&SystemCommand::DisksReport(rig.list()));

    assert!(text.contains("NVMe"), "{text}");
    assert!(text.contains("other bus"), "{text}");
    assert!(text.contains("size unknown"), "{text}");
    assert!(!text.contains("size ,"), "{text}");
    insta::assert_snapshot!("disks_text_populated", text);
} // End of fn disks_text_names_the_bus_and_unknown_sizes.

#[test]
fn software_text_says_unknown_for_missing_sizes_and_dates() {
    let mut rig = Rig::new("p3-cli-software-populated");

    rig.software = FakeInstalledSoftware::new().with_entry(UninstallEntry {
        hive: Some(RegistryHive::CurrentUser),
        view: Some(RegistryView::Native),
        key_name: WideText::from("FakeTool"),
        display_name: Some(WideText::from("Fake Tool")),
        ..UninstallEntry::default()
    });

    let (_, text) = rig.run(&SystemCommand::SoftwareList(rig.list()));

    assert!(text.contains("Reported: unknown."), "{text}");
    assert!(text.contains("Install date: not recorded."), "{text}");
    assert!(!text.contains(": ."), "{text}");
    insta::assert_snapshot!("software_text_populated", text);
} // End of fn software_text_says_unknown_for_missing_sizes_and_dates.

#[test]
fn a_plan_text_numbers_its_items_and_names_the_command() {
    let rig = Rig::new("p3-cli-plan-numbers");
    let plan: CarePlan = advanced_plan();
    let hash = care_plan_hash(&plan).unwrap();
    let text: String =
        candor_cli::system_text::render_care_plan(&plan, &hash, &rig.localizer).unwrap();

    for item in &plan.items {
        let numbered: String = format!("{}. [", item.id.0);

        assert!(text.contains(&numbered), "{text}");
    } // End of for item.

    assert!(text.contains("candor disks run --plan"), "{text}");
} // End of fn a_plan_text_numbers_its_items_and_names_the_command.

#[test]
fn a_maintenance_plan_without_volumes_has_no_items_and_no_offer() {
    let rig = Rig::new("p3-cli-disks-plan");
    let args = PlanOnlyArgs {
        common: rig.common(),
        json: false,
    };

    rig.run(&SystemCommand::DisksPlan(args));

    let plan: CarePlan = rig.saved_plan("disks-maintenance-");

    assert!(plan.items.is_empty());
    assert_eq!(plan.restore_point, RestorePointOffer::NotNeeded);
} // End of fn a_maintenance_plan_without_volumes_has_no_items_and_no_offer.
