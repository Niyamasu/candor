//! Part F with fakes and fixtures: NVMe health fields, battery wear, BitLocker and fsutil text
//! (captured and synthetic), the disk report (insta JSON snapshot), maintenance plans and the
//! free-space samples in the history. Every OS answer comes from a fake; the history database
//! lives in a `candor_testkit::Sandbox` under `CANDOR_TEST_ROOT`.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use candor_core::care::{CareAction, ElevationNeed, RestorePointOffer};
use candor_core::disks::{
    BatteryHealth, BatteryWear, BitLockerStatus, BitLockerUnknownReason, CriticalWarning, DiskDeps,
    DiskError, DiskReport, FreeSpaceSample, FreeSpaceTrend, HealthAnswer, ProtectionState,
    TrimState, WearUnknownReason, battery_health, bitlocker_status_command, explain_nvme_log,
    parse_bitlocker_status, parse_trim_setting, plan_maintenance, record_free_space, report,
    trim_query_command,
};
use candor_core::history::HistoryStore;
use candor_os::{
    AcLine, BatteryReading, BusKind, CancelToken, CommandOutput, DriveMedia, DriveSummary,
    FileTime, FreeSpace, MediaKind, PhysicalDrive, PowerState, QueryAnswer, SystemProgram,
    TemperatureReading, VolumeInfo,
};
use candor_rules::RiskLevel;
use candor_testkit::fakes::{FakeDriveHealth, FakeFreeSpace, FakePowerSource, FakeRunner};
use candor_testkit::{FakeVolume, Sandbox};

const DAY: u64 = 864_000_000_000;
const NOW: FileTime = FileTime(133_800_000_000_000_000);

fn fixture(name: &str) -> Vec<u8> {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("p3_disks")
        .join(name);

    std::fs::read(&path).unwrap()
} // End of fn fixture.

fn battery(index: u32, name: &str) -> BatteryReading {
    BatteryReading {
        index,
        information: fixture(name),
    }
} // End of fn battery.

// ---- NVMe (D4) ----

#[test]
fn nvme_health_fields_come_from_the_fixture_buffer() {
    let healthy = explain_nvme_log(&fixture("nvme_healthy.bin")).unwrap();

    assert_eq!(healthy.critical_warning_raw, 0);
    assert!(healthy.critical_warnings.is_empty());
    assert_eq!(healthy.composite_temperature_celsius, Some(36));
    assert_eq!(healthy.available_spare_percent, 100);
    assert_eq!(healthy.available_spare_threshold_percent, 10);
    assert_eq!(healthy.percentage_used, 3);
    assert_eq!(healthy.bytes_read, 12_345_678 * 512_000);
    assert_eq!(healthy.bytes_written, 9_876_543 * 512_000);
    assert_eq!(healthy.power_cycles, 1_234);
    assert_eq!(healthy.power_on_hours, 5_678);
    assert_eq!(healthy.unsafe_shutdowns, 42);
    assert_eq!(healthy.media_errors, 0);
    assert_eq!(healthy.error_log_entries, 17);
    assert!(!healthy.has_check_signal());
} // End of fn nvme_health_fields_come_from_the_fixture_buffer.

#[test]
fn nvme_media_errors_and_warnings_are_check_signals() {
    let worn = explain_nvme_log(&fixture("nvme_media_errors.bin")).unwrap();

    assert_eq!(
        worn.critical_warnings,
        vec![CriticalWarning::ReliabilityDegraded]
    );
    assert_eq!(worn.composite_temperature_celsius, None);
    assert_eq!(worn.percentage_used, 104);
    assert_eq!(worn.media_errors, 7);
    assert_eq!(worn.warning_temperature_minutes, 12);
    assert!(worn.has_check_signal());
} // End of fn nvme_media_errors_and_warnings_are_check_signals.

#[test]
fn a_short_nvme_buffer_is_refused() {
    let short: Vec<u8> = fixture("nvme_healthy.bin")[..100].to_vec();

    assert!(explain_nvme_log(&short).is_err());
} // End of fn a_short_nvme_buffer_is_refused.

// ---- Battery (D12) ----

#[test]
fn battery_wear_is_one_minus_full_over_designed() {
    let state = PowerState {
        ac_line: AcLine::Offline,
        batteries: vec![battery(0, "battery_worn.bin")],
    };
    let BatteryHealth::Batteries { batteries, .. } = battery_health(&state) else {
        panic!("a battery was given");
    };

    assert_eq!(batteries[0].wear, BatteryWear::Known { percent: 20.0 });
    assert_eq!(batteries[0].designed_capacity, Some(57_000));
    assert_eq!(batteries[0].full_charged_capacity, Some(45_600));
    assert_eq!(batteries[0].cycle_count, Some(312));
    assert_eq!(batteries[0].chemistry.as_deref(), Some("LION"));
} // End of fn battery_wear_is_one_minus_full_over_designed.

#[test]
fn battery_wear_is_unknown_on_zero_unknown_relative_or_short_data() {
    let state = PowerState {
        ac_line: AcLine::Online,
        batteries: vec![
            battery(0, "battery_zero_designed.bin"),
            battery(1, "battery_unknown_capacity.bin"),
            battery(2, "battery_relative.bin"),
            BatteryReading {
                index: 3,
                information: vec![0; 10],
            },
        ],
    };
    let BatteryHealth::Batteries { batteries, .. } = battery_health(&state) else {
        panic!("batteries were given");
    };
    let reasons: Vec<BatteryWear> = batteries.iter().map(|report| report.wear).collect();

    assert_eq!(
        reasons,
        vec![
            BatteryWear::Unknown {
                reason: WearUnknownReason::ZeroDesignedCapacity
            },
            BatteryWear::Unknown {
                reason: WearUnknownReason::UnknownCapacity
            },
            BatteryWear::Unknown {
                reason: WearUnknownReason::RelativeUnits
            },
            BatteryWear::Unknown {
                reason: WearUnknownReason::Unreadable
            },
        ]
    );
    assert_eq!(batteries[1].designed_capacity, None);
    assert!(batteries[2].relative_units);
} // End of fn battery_wear_is_unknown_on_zero_unknown_relative_or_short_data.

#[test]
fn no_battery_is_a_valid_answer() {
    let state = PowerState {
        ac_line: AcLine::Online,
        batteries: Vec::new(),
    };

    assert_eq!(
        battery_health(&state),
        BatteryHealth::NoBattery {
            ac_line: AcLine::Online
        }
    );
} // End of fn no_battery_is_a_valid_answer.

// ---- BitLocker and fsutil (D13) ----

#[test]
fn english_manage_bde_output_is_parsed_per_volume() {
    let status = parse_bitlocker_status(&fixture("manage_bde_english_admin.txt"), 0);
    let BitLockerStatus::Volumes { volumes } = status else {
        panic!("english output is recognized");
    };

    assert_eq!(volumes.len(), 2);
    assert_eq!(volumes[0].volume, "C:");
    assert_eq!(volumes[0].protection, ProtectionState::On);
    assert_eq!(volumes[0].conversion.as_deref(), Some("Fully Encrypted"));
    assert_eq!(volumes[0].percentage_encrypted.as_deref(), Some("100.0%"));
    assert_eq!(volumes[0].encryption_method.as_deref(), Some("XTS-AES 128"));
    assert_eq!(volumes[1].volume, "D:");
    assert_eq!(volumes[1].protection, ProtectionState::Off);
    assert_eq!(volumes[1].lock.as_deref(), Some("Unlocked"));
} // End of fn english_manage_bde_output_is_parsed_per_volume.

#[test]
fn captured_standard_user_manage_bde_is_unknown_tool_failed() {
    let status = parse_bitlocker_status(&fixture("manage_bde_standard_user.txt"), -2_147_217_405);

    assert_eq!(
        status,
        BitLockerStatus::Unknown {
            reason: BitLockerUnknownReason::ToolFailed,
            exit_code: Some(-2_147_217_405)
        }
    );
} // End of fn captured_standard_user_manage_bde_is_unknown_tool_failed.

#[test]
fn localized_manage_bde_output_is_unknown_not_guessed() {
    let status = parse_bitlocker_status(&fixture("manage_bde_localized_admin.txt"), 0);

    assert_eq!(
        status,
        BitLockerStatus::Unknown {
            reason: BitLockerUnknownReason::Unrecognized,
            exit_code: Some(0)
        }
    );
} // End of fn localized_manage_bde_output_is_unknown_not_guessed.

#[test]
fn captured_localized_fsutil_output_is_read_from_neutral_tokens() {
    let setting = parse_trim_setting(&fixture("fsutil_this_machine.txt"));

    assert_eq!(setting.ntfs, TrimState::Disabled);
    assert_eq!(setting.refs, TrimState::Enabled);
} // End of fn captured_localized_fsutil_output_is_read_from_neutral_tokens.

#[test]
fn old_or_unexpected_fsutil_output() {
    let old = parse_trim_setting(&fixture("fsutil_english_old.txt"));
    let unexpected = parse_trim_setting(&fixture("fsutil_unexpected.txt"));

    assert_eq!(old.ntfs, TrimState::Enabled);
    assert_eq!(old.refs, TrimState::Unknown);
    assert_eq!(unexpected.ntfs, TrimState::Unknown);
    assert_eq!(unexpected.refs, TrimState::Unknown);
} // End of fn old_or_unexpected_fsutil_output.

// ---- The report with fakes ----

fn summary(
    drive: u32,
    bus: BusKind,
    media: QueryAnswer<DriveMedia>,
    trim: bool,
    letter: &str,
) -> DriveSummary {
    DriveSummary {
        drive: PhysicalDrive(drive),
        model: Some(format!("Fake drive {drive}")),
        bus,
        media,
        trim_supported: QueryAnswer::Answered(trim),
        size_bytes: Some(1_000_000_000),
        volume_letters: vec![letter.to_owned()],
    }
} // End of fn summary.

fn volume_info(id: &str, root: &str, file_system: &str, media: MediaKind) -> VolumeInfo {
    VolumeInfo {
        id: id.to_owned(),
        mount_points: vec![PathBuf::from(root)],
        label: None,
        file_system: file_system.to_owned(),
        serial: None,
        total_bytes: 1_000_000,
        free_bytes: 400_000,
        available_bytes: 400_000,
        cluster_size: Some(4096),
        media,
        is_system: false,
    }
} // End of fn volume_info.

struct Rig {
    drives: FakeDriveHealth,
    power: FakePowerSource,
    runner: FakeRunner,
    free_space: FakeFreeSpace,
    volumes: FakeVolume,
} // End of struct Rig.

/// Three drives on letters in a fake namespace (all in memory; nothing on disk is read):
/// an NVMe SSD with media errors (W:), a SATA HDD (X:) and a USB stick that answers nothing (Y:).
fn rig() -> Rig {
    let drives = FakeDriveHealth::new()
        .with_drive(summary(
            0,
            BusKind::Nvme,
            QueryAnswer::Answered(DriveMedia::Ssd),
            true,
            "W:",
        ))
        .with_drive(summary(
            1,
            BusKind::Sata,
            QueryAnswer::Answered(DriveMedia::Hdd),
            false,
            "X:",
        ))
        .with_drive(summary(
            2,
            BusKind::Usb,
            QueryAnswer::NotSupported { os_code: Some(1) },
            false,
            "Y:",
        ))
        .with_nvme_log(PhysicalDrive(0), fixture("nvme_media_errors.bin"))
        .with_temperatures(
            PhysicalDrive(0),
            vec![TemperatureReading {
                index: 0,
                celsius: 41,
                over_threshold_celsius: Some(84),
                under_threshold_celsius: None,
            }],
        );
    let power = FakePowerSource::new(PowerState {
        ac_line: AcLine::Offline,
        batteries: vec![battery(0, "battery_worn.bin")],
    });
    let runner = FakeRunner::default();

    runner.script(
        &trim_query_command(),
        CommandOutput {
            exit_code: 0,
            stdout: fixture("fsutil_this_machine.txt"),
            stderr: Vec::new(),
        },
    );
    runner.script(
        &bitlocker_status_command(),
        CommandOutput {
            exit_code: 0,
            stdout: fixture("manage_bde_english_admin.txt"),
            stderr: Vec::new(),
        },
    );

    let mut volumes = FakeVolume::new(r"W:\");

    volumes
        .add_volume(volume_info("vol-w", r"W:\", "NTFS", MediaKind::Fixed))
        .add_volume(volume_info("vol-x", r"X:\", "NTFS", MediaKind::Fixed))
        .add_volume(volume_info("vol-y", r"Y:\", "FAT32", MediaKind::Removable));

    Rig {
        drives,
        power,
        runner,
        free_space: FakeFreeSpace::default(),
        volumes,
    }
} // End of fn rig.

fn take_report(
    rig: &Rig,
    history: Option<&HistoryStore>,
    cancel: &CancelToken,
) -> Result<DiskReport, DiskError> {
    let deps = DiskDeps {
        drives: &rig.drives,
        power: &rig.power,
        runner: &rig.runner,
        free_space: &rig.free_space,
        volumes: &rig.volumes,
        history,
        cancel,
    };

    report(&deps, NOW)
} // End of fn take_report.

fn sandbox_store(name: &str) -> (Sandbox, HistoryStore) {
    let sandbox = Sandbox::new(name).unwrap();
    let store = HistoryStore::open(&sandbox.path().join("history.sqlite")).unwrap();

    (sandbox, store)
} // End of fn sandbox_store.

fn sample(volume: &str, day: u64, free: u64) -> FreeSpaceSample {
    FreeSpaceSample {
        volume_id: volume.to_owned(),
        sampled_at: FileTime(NOW.0 - (10 - day) * DAY),
        free_bytes: free,
        total_bytes: 1_000_000,
    }
} // End of fn sample.

#[test]
fn disk_report_json_snapshot() {
    let rig = rig();
    let (_sandbox, mut store) = sandbox_store("p3-disks-report");

    for day in 0..10 {
        store
            .insert_free_space_sample(&sample("vol-w", day, 600_000 - day * 20_000))
            .unwrap();
    } // End of for day.

    let disk_report: DiskReport = take_report(&rig, Some(&store), &CancelToken::new()).unwrap();

    assert!(matches!(
        disk_report.drives[1].smart,
        HealthAnswer::NeedsAdmin
    ));
    assert!(matches!(
        disk_report.drives[2].nvme,
        HealthAnswer::NotApplicable
    ));
    assert!(matches!(
        disk_report.volumes[0].trend,
        FreeSpaceTrend::DaysUntilFull { .. }
    ));
    assert!(disk_report.os_trim.note.is_some());
    insta::assert_json_snapshot!("disk_report_json", disk_report);
} // End of fn disk_report_json_snapshot.

#[test]
fn every_query_is_read_only_and_no_command_needs_admin() {
    let rig = rig();
    let _report: DiskReport = take_report(&rig, None, &CancelToken::new()).unwrap();
    let ran: Vec<SystemProgram> = rig
        .runner
        .ran()
        .iter()
        .map(|command| command.program)
        .collect();

    assert_eq!(ran, vec![SystemProgram::Fsutil, SystemProgram::ManageBde]);
} // End of fn every_query_is_read_only_and_no_command_needs_admin.

#[test]
fn a_cancelled_report_stops() {
    let rig = rig();
    let cancel = CancelToken::new();

    cancel.cancel();
    assert!(matches!(
        take_report(&rig, None, &cancel),
        Err(DiskError::Cancelled)
    ));
} // End of fn a_cancelled_report_stops.

// ---- Maintenance plans ----

fn args_of(action: &CareAction) -> Vec<OsString> {
    match action {
        CareAction::OsMechanism { command } => command.args.clone(),
        other => panic!("not an OS mechanism: {other:?}"),
    }
} // End of fn args_of.

#[test]
fn maintenance_follows_the_drive_type_and_signals() {
    let rig = rig();
    let mut disk_report: DiskReport = take_report(&rig, None, &CancelToken::new()).unwrap();

    // The captured fsutil text has NTFS TRIM off; this test is about a PC where it is on.
    disk_report.os_trim.setting.ntfs = TrimState::Enabled;

    let plan = plan_maintenance(&disk_report, NOW, RestorePointOffer::Offered).unwrap();
    let titles: Vec<&str> = plan.items.iter().map(|item| item.title.as_str()).collect();

    // W: is an SSD with TRIM and media errors (re-trim and an online scan); X: is an HDD
    // (defragment by default); Y: is removable FAT32 (nothing).
    assert_eq!(
        titles,
        vec![
            "Optimize-Volume -DriveLetter W -ReTrim",
            "chkdsk W: /scan",
            "Optimize-Volume -DriveLetter X -Defrag",
        ]
    );
    assert_eq!(plan.restore_point, RestorePointOffer::Offered);
    assert!(plan.validate().is_ok());

    for item in &plan.items {
        let args: Vec<OsString> = args_of(&item.action);
        let has_repair_switch = args
            .iter()
            .any(|arg| arg.eq_ignore_ascii_case("/f") || arg.eq_ignore_ascii_case("/r"));

        assert_eq!(item.risk, RiskLevel::Advanced);
        assert!(!item.preselected);
        assert_eq!(item.elevation, ElevationNeed::Always);
        assert!(!has_repair_switch);
    } // End of for item.

    assert_eq!(
        args_of(&plan.items[1].action),
        vec![OsString::from("W:"), OsString::from("/scan")]
    );
    assert!(
        plan.limitations
            .iter()
            .any(|note| note.what().id() == "disks-chkdsk-offline-what")
    );
} // End of fn maintenance_follows_the_drive_type_and_signals.

#[test]
fn no_retrim_is_planned_while_windows_ntfs_trim_is_off() {
    let rig = rig();
    let disk_report: DiskReport = take_report(&rig, None, &CancelToken::new()).unwrap();
    let plan = plan_maintenance(&disk_report, NOW, RestorePointOffer::Offered).unwrap();
    let titles: Vec<&str> = plan.items.iter().map(|item| item.title.as_str()).collect();

    // The captured fsutil text: NTFS DisableDeleteNotify = 1. W: (SSD, NTFS) gets no re-trim,
    // only its online scan; X: (HDD) is still defragmented.
    assert_eq!(disk_report.os_trim.setting.ntfs, TrimState::Disabled);
    assert_eq!(
        titles,
        vec!["chkdsk W: /scan", "Optimize-Volume -DriveLetter X -Defrag"]
    );
    assert!(
        plan.limitations
            .iter()
            .any(|note| note.what().id() == "disks-maintenance-retrim-skipped")
    );
} // End of fn no_retrim_is_planned_while_windows_ntfs_trim_is_off.

#[test]
fn an_ssd_without_trim_gets_nothing_and_no_restore_point() {
    let drives = FakeDriveHealth::new().with_drive(summary(
        0,
        BusKind::Nvme,
        QueryAnswer::Answered(DriveMedia::Ssd),
        false,
        "W:",
    ));
    let mut rig = rig();

    rig.drives = drives;

    let disk_report: DiskReport = take_report(&rig, None, &CancelToken::new()).unwrap();
    let plan = plan_maintenance(&disk_report, NOW, RestorePointOffer::Offered).unwrap();

    assert!(plan.items.is_empty());
    assert_eq!(plan.restore_point, RestorePointOffer::NotNeeded);
} // End of fn an_ssd_without_trim_gets_nothing_and_no_restore_point.

// ---- Free-space samples in the history ----

#[test]
fn free_space_samples_round_trip_by_volume_and_time() {
    let (_sandbox, mut store) = sandbox_store("p3-disks-samples");
    let probe = FakeFreeSpace::default();

    probe.push(FreeSpace {
        volume_root: PathBuf::from(r"W:\"),
        free_bytes: 123,
        caller_free_bytes: 120,
        total_bytes: 1_000,
        taken_at: NOW,
    });

    let volumes: Vec<VolumeInfo> = vec![
        volume_info("vol-w", r"W:\", "NTFS", MediaKind::Fixed),
        volume_info("vol-net", r"\\host\share\", "NTFS", MediaKind::Network),
        volume_info("vol-x", r"X:\", "NTFS", MediaKind::Fixed),
    ];
    let recording = record_free_space(&mut store, &probe, &volumes).unwrap();

    // W: is stored, the network share is skipped, X: could not be read (a limitation).
    assert_eq!(recording.samples.len(), 1);
    assert_eq!(recording.limitations.len(), 1);

    store
        .insert_free_space_sample(&sample("vol-w", 1, 900))
        .unwrap();
    store
        .insert_free_space_sample(&sample("vol-x", 1, 800))
        .unwrap();

    let all = store.free_space_samples("vol-w", FileTime(0), NOW).unwrap();
    let recent = store
        .free_space_samples("vol-w", FileTime(NOW.0 - DAY), NOW)
        .unwrap();

    assert_eq!(all.len(), 2);
    assert_eq!(all[0].free_bytes, 900);
    assert_eq!(all[1].free_bytes, 123);
    assert_eq!(recent.len(), 1);
    assert!(
        store
            .free_space_samples("vol-missing", FileTime(0), NOW)
            .unwrap()
            .is_empty()
    );
} // End of fn free_space_samples_round_trip_by_volume_and_time.

#[test]
fn a_sample_above_i64_is_refused_not_wrapped() {
    let (_sandbox, mut store) = sandbox_store("p3-disks-encode");
    let huge = FreeSpaceSample {
        volume_id: "vol-w".to_owned(),
        sampled_at: NOW,
        free_bytes: u64::MAX,
        total_bytes: 1,
    };

    assert!(store.insert_free_space_sample(&huge).is_err());
} // End of fn a_sample_above_i64_is_refused_not_wrapped.

#[test]
fn a_failed_health_query_is_not_available_with_its_code() {
    let mut rig = rig();

    rig.drives = FakeDriveHealth::new()
        .with_drive(summary(
            0,
            BusKind::Nvme,
            QueryAnswer::Answered(DriveMedia::Ssd),
            true,
            "W:",
        ))
        .failing_queries(PhysicalDrive(0), candor_os::OsErrorKind::Other);

    let disk_report: DiskReport = take_report(&rig, None, &CancelToken::new()).unwrap();

    assert_eq!(
        disk_report.drives[0].nvme,
        HealthAnswer::NotAvailable { os_code: Some(31) }
    );
    assert!(
        disk_report
            .limitations
            .iter()
            .any(|note| note.what().id() == "disks-health-query-failed")
    );
} // End of fn a_failed_health_query_is_not_available_with_its_code.
