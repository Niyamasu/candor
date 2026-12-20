//! Disk health and maintenance (PLAN.md part F): drive type, TRIM support and the OS TRIM
//! setting, NVMe health log and temperature, ATA S.M.A.R.T. (admin), battery health, BitLocker
//! status (report only), free-space samples and their trend, and maintenance recommendations
//! through Optimize-Volume and `chkdsk /scan` only.
//!
//! - [`report`] reads everything read-only into a [`DiskReport`]; an answer the drive or OS
//!   does not give is a stated value ("not available through this connection", "no battery",
//!   Unknown), never a guess.
//! - [`record_free_space`] stores one free-space sample per fixed volume in the history;
//!   [`free_space_trend`] fits them ([`DEFAULT_TREND_PARAMETERS`]).
//! - [`plan_maintenance`] turns the report into a care plan of Advanced OS-mechanism items.

mod battery;
mod drive;
mod maintenance;
mod nvme;
mod os_text;
mod trend;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use candor_os::{
    CancelToken, CommandOutput, DriveHealthSource, DriveSummary, FileTime, FreeSpace,
    FreeSpaceProbe, Limitation, LimitationSeverity, MediaKind, Message, OsCommand, OsCommandRunner,
    OsError, PowerSource, PowerState, SystemProgram, ToMessage, VolumeInfo, VolumeSource,
};
use serde::Serialize;

use crate::care::CareError;
use crate::history::{HistoryError, HistoryStore};
use crate::software::WidePath;

pub use battery::{BatteryHealth, BatteryReport, BatteryWear, WearUnknownReason, battery_health};
pub use drive::{DriveReport, HealthAnswer, SmartAttributeReport};
pub use maintenance::{
    OptimizeKind, chkdsk_scan_command, optimize_volume_command, plan_maintenance,
};
pub use nvme::{CriticalWarning, NvmeHealthReport, explain_nvme_log};
pub use os_text::{
    BitLockerStatus, BitLockerUnknownReason, BitLockerVolume, ProtectionState, TrimSetting,
    TrimState, parse_bitlocker_status, parse_trim_setting,
};
pub use trend::{
    DEFAULT_TREND_PARAMETERS, FreeSpaceSample, FreeSpaceTrend, TrendParameters, free_space_trend,
};

/// Days of history the trend reads.
pub const TREND_WINDOW_DAYS: u64 = 90;

/// FILETIME ticks per day.
const TICKS_PER_DAY: u64 = 864_000_000_000;

/// What the disk report reads.
pub struct DiskDeps<'a> {
    /// Physical drives and their health logs.
    pub drives: &'a dyn DriveHealthSource,
    /// AC state and batteries.
    pub power: &'a dyn PowerSource,
    /// `fsutil` and `manage-bde`, run without elevation.
    pub runner: &'a dyn OsCommandRunner,
    /// Current free space per volume.
    pub free_space: &'a dyn FreeSpaceProbe,
    /// The mounted volumes.
    pub volumes: &'a dyn VolumeSource,
    /// Stored free-space samples, for the trend.
    pub history: Option<&'a HistoryStore>,
    /// Stops the report.
    pub cancel: &'a CancelToken,
} // End of struct DiskDeps.

/// A failure of the disk functions.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DiskError {
    /// The caller cancelled.
    #[error("the disk report was cancelled")]
    Cancelled,
    /// The maintenance plan failed its own validation.
    #[error(transparent)]
    Care(#[from] CareError),
    /// The history database failed.
    #[error(transparent)]
    History(#[from] HistoryError),
} // End of enum DiskError.

impl ToMessage for DiskError {
    fn to_message(&self) -> Message {
        match self {
            Self::Cancelled => Message::new("disks-error-cancelled"),
            Self::Care(error) => error.to_message(),
            Self::History(error) => error.to_message(),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for DiskError.

/// One mounted volume.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VolumeReport {
    /// The volume's stable id.
    pub volume_id: String,
    /// Its mount points.
    pub mount_points: Vec<WidePath>,
    /// Its drive letter, upper case.
    pub letter: Option<char>,
    /// The file system name.
    pub file_system: String,
    /// The media kind.
    pub media: MediaKind,
    /// Free bytes now.
    pub free_bytes: u64,
    /// Total bytes.
    pub total_bytes: u64,
    /// The free-space trend from stored samples.
    pub trend: FreeSpaceTrend,
} // End of struct VolumeReport.

/// The OS TRIM setting and what it means.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OsTrimReport {
    /// The parsed setting.
    pub setting: TrimSetting,
    /// The explanation when NTFS TRIM is disabled (reported, never changed automatically).
    pub note: Option<Message>,
} // End of struct OsTrimReport.

/// The version of the [`DiskReport`] JSON shape (`schema_version`).
pub const DISK_REPORT_SCHEMA_VERSION: u32 = 1;

/// Everything part F shows (core JSON).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiskReport {
    /// Always [`DISK_REPORT_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// When it was taken.
    pub taken_at: FileTime,
    /// The physical drives.
    pub drives: Vec<DriveReport>,
    /// The mounted volumes.
    pub volumes: Vec<VolumeReport>,
    /// Whether Windows sends TRIM.
    pub os_trim: OsTrimReport,
    /// Battery health, or "no battery"; `None` when power could not be read.
    pub battery: Option<BatteryHealth>,
    /// BitLocker state (report only).
    pub bitlocker: BitLockerStatus,
    /// What could not be read.
    pub limitations: Vec<Limitation>,
} // End of struct DiskReport.

/// The `fsutil` query of the TRIM setting.
#[must_use]
pub fn trim_query_command() -> OsCommand {
    OsCommand {
        program: SystemProgram::Fsutil,
        args: ["behavior", "query", "DisableDeleteNotify"]
            .into_iter()
            .map(OsString::from)
            .collect(),
    }
} // End of fn trim_query_command.

/// The `manage-bde -status` command.
#[must_use]
pub fn bitlocker_status_command() -> OsCommand {
    OsCommand {
        program: SystemProgram::ManageBde,
        args: vec![OsString::from("-status")],
    }
} // End of fn bitlocker_status_command.

/// Reads the disk report (read-only; no elevation is ever requested).
///
/// # Errors
///
/// [`DiskError::Cancelled`] when `deps.cancel` fired, [`DiskError::History`] when stored
/// samples cannot be read.
pub fn report(deps: &DiskDeps<'_>, now: FileTime) -> Result<DiskReport, DiskError> {
    let mut limitations: Vec<Limitation> = Vec::new();
    let summaries: Vec<DriveSummary> = noted(
        deps.drives.drives(deps.cancel),
        "disks-source-drives",
        &mut limitations,
    )?
    .unwrap_or_default();
    let mut drives: Vec<DriveReport> = Vec::with_capacity(summaries.len());

    for summary in &summaries {
        check_cancel(deps.cancel)?;
        drives.push(drive::drive_report(deps.drives, summary, &mut limitations)?);
    } // End of for summary.

    let infos: Vec<VolumeInfo> = noted(
        deps.volumes.volumes(),
        "disks-source-volumes",
        &mut limitations,
    )?
    .unwrap_or_default();
    let volumes: Vec<VolumeReport> = volume_reports(deps, &infos, now)?;
    let os_trim: OsTrimReport = os_trim_report(deps, &mut limitations)?;
    let power: Option<PowerState> = noted(
        deps.power.power_state(deps.cancel),
        "disks-source-battery",
        &mut limitations,
    )?;
    let bitlocker: BitLockerStatus = bitlocker_report(deps, &mut limitations)?;

    Ok(DiskReport {
        schema_version: DISK_REPORT_SCHEMA_VERSION,
        taken_at: now,
        drives,
        volumes,
        os_trim,
        battery: power.as_ref().map(battery_health),
        bitlocker,
        limitations,
    })
} // End of fn report.

/// One report per volume, with its trend.
fn volume_reports(
    deps: &DiskDeps<'_>,
    infos: &[VolumeInfo],
    now: FileTime,
) -> Result<Vec<VolumeReport>, DiskError> {
    let from = FileTime(
        now.0
            .saturating_sub(TREND_WINDOW_DAYS.saturating_mul(TICKS_PER_DAY)),
    );
    let mut reports: Vec<VolumeReport> = Vec::with_capacity(infos.len());

    for info in infos {
        let samples: Vec<FreeSpaceSample> = match deps.history {
            Some(store) => store.free_space_samples(&info.id, from, now)?,
            None => Vec::new(),
        }; // End of match history.
        let current: Option<FreeSpace> =
            first_root(info).and_then(|root| deps.free_space.free_space(root).ok());

        reports.push(VolumeReport {
            volume_id: info.id.clone(),
            mount_points: info.mount_points.iter().cloned().map(WidePath).collect(),
            letter: drive_letter(info),
            file_system: info.file_system.clone(),
            media: info.media,
            free_bytes: current
                .as_ref()
                .map_or(info.free_bytes, |reading| reading.free_bytes),
            total_bytes: current
                .as_ref()
                .map_or(info.total_bytes, |reading| reading.total_bytes),
            trend: free_space_trend(&samples, &DEFAULT_TREND_PARAMETERS),
        });
    } // End of for info.

    Ok(reports)
} // End of fn volume_reports.

/// The first mount point of a volume.
fn first_root(info: &VolumeInfo) -> Option<&Path> {
    info.mount_points.first().map(PathBuf::as_path)
} // End of fn first_root.

/// The upper-case letter of the first `X:\` mount point.
fn drive_letter(info: &VolumeInfo) -> Option<char> {
    info.mount_points.iter().find_map(|root| {
        let text: &str = root.to_str()?;
        let mut characters = text.chars();
        let letter: char = characters.next()?;
        let has_colon = characters.next() == Some(':');
        let rest: String = characters.collect();
        let is_root = rest.is_empty() || rest == "\\" || rest == "/";

        (letter.is_ascii_alphabetic() && has_colon && is_root).then(|| letter.to_ascii_uppercase())
    })
} // End of fn drive_letter.

/// The OS TRIM setting from `fsutil`, explained when disabled.
fn os_trim_report(
    deps: &DiskDeps<'_>,
    limitations: &mut Vec<Limitation>,
) -> Result<OsTrimReport, DiskError> {
    let output: Option<CommandOutput> = run_noted(deps, &trim_query_command(), limitations)?;
    let setting: TrimSetting = output.as_ref().map_or(
        TrimSetting {
            ntfs: TrimState::Unknown,
            refs: TrimState::Unknown,
        },
        |output| parse_trim_setting(&output.stdout),
    );
    let is_disabled = setting.ntfs == TrimState::Disabled;
    let is_unknown = output.is_some() && setting.ntfs == TrimState::Unknown;

    if is_unknown {
        limitations.push(Limitation::new(
            Message::new("disks-trim-unknown-what"),
            Message::new("disks-trim-unknown-why"),
            LimitationSeverity::Partial,
        ));
    } // End of if is_unknown.

    Ok(OsTrimReport {
        setting,
        note: is_disabled.then(|| Message::new("disks-trim-disabled-note")),
    })
} // End of fn os_trim_report.

/// The BitLocker status from `manage-bde -status` (report only).
fn bitlocker_report(
    deps: &DiskDeps<'_>,
    limitations: &mut Vec<Limitation>,
) -> Result<BitLockerStatus, DiskError> {
    let output: Option<CommandOutput> = run_noted(deps, &bitlocker_status_command(), limitations)?;
    let status: BitLockerStatus = match &output {
        Some(output) => parse_bitlocker_status(&output.stdout, output.exit_code),
        None => BitLockerStatus::Unknown {
            reason: BitLockerUnknownReason::NotRun,
            exit_code: None,
        },
    }; // End of match output.

    if let BitLockerStatus::Unknown { reason, .. } = &status {
        let reason_key: &'static str = match reason {
            BitLockerUnknownReason::ToolFailed => "tool-failed",
            BitLockerUnknownReason::Unrecognized => "unrecognized",
            BitLockerUnknownReason::NotRun => "not-run",
        }; // End of match reason.

        limitations.push(Limitation::new(
            Message::new("disks-bitlocker-unknown-what"),
            Message::new("disks-bitlocker-unknown-why").with_arg("reason", reason_key.to_owned()),
            LimitationSeverity::Partial,
        ));
    } // End of if let unknown.

    Ok(status)
} // End of fn bitlocker_report.

/// Runs `command`; a failure to start adds a limitation and gives `None`.
fn run_noted(
    deps: &DiskDeps<'_>,
    command: &OsCommand,
    limitations: &mut Vec<Limitation>,
) -> Result<Option<CommandOutput>, DiskError> {
    noted(
        deps.runner.run(command, deps.cancel),
        "disks-source-command",
        limitations,
    )
} // End of fn run_noted.

/// The value of `result`, or `None` with a limitation naming `source`; cancellation stops.
fn noted<T>(
    result: Result<T, OsError>,
    source: &'static str,
    limitations: &mut Vec<Limitation>,
) -> Result<Option<T>, DiskError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.is_cancelled() => Err(DiskError::Cancelled),
        Err(error) => {
            limitations.push(Limitation::new(
                Message::new(source),
                error.to_message(),
                LimitationSeverity::Partial,
            ));
            Ok(None)
        }
    } // End of match result.
} // End of fn noted.

/// Fails with [`DiskError::Cancelled`] once `cancel` fired.
fn check_cancel(cancel: &CancelToken) -> Result<(), DiskError> {
    cancel.check().map_err(|_| DiskError::Cancelled)
} // End of fn check_cancel.

/// What [`record_free_space`] stored.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct FreeSpaceRecording {
    /// The samples stored.
    pub samples: Vec<FreeSpaceSample>,
    /// Volumes that could not be read.
    pub limitations: Vec<Limitation>,
} // End of struct FreeSpaceRecording.

/// Reads and stores one free-space sample per fixed volume with a mount point.
///
/// # Errors
///
/// [`DiskError::History`] when a sample cannot be stored.
pub fn record_free_space(
    store: &mut HistoryStore,
    probe: &dyn FreeSpaceProbe,
    volumes: &[VolumeInfo],
) -> Result<FreeSpaceRecording, DiskError> {
    let mut recording = FreeSpaceRecording::default();

    for info in volumes.iter().filter(|info| info.media == MediaKind::Fixed) {
        let Some(root) = first_root(info) else {
            continue;
        }; // End of let-else root.

        match probe.free_space(root) {
            Ok(reading) => {
                let sample = FreeSpaceSample {
                    volume_id: info.id.clone(),
                    sampled_at: reading.taken_at,
                    free_bytes: reading.free_bytes,
                    total_bytes: reading.total_bytes,
                };

                store.insert_free_space_sample(&sample)?;
                recording.samples.push(sample);
            }
            Err(error) => recording.limitations.push(Limitation::new(
                Message::new("disks-source-free-space"),
                error.to_message(),
                LimitationSeverity::Partial,
            )),
        } // End of match free_space.
    } // End of for info.

    Ok(recording)
} // End of fn record_free_space.
