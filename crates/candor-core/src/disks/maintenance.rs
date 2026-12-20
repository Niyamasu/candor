//! Maintenance by drive type (PLAN.md F.2): only the OS's own tools, every item Advanced,
//! never pre-selected, run through the elevated helper.
//!
//! - `Optimize-Volume -DriveLetter X` doing its default for the media, with that switch named
//!   so the hashed command binds it: on an HDD `-Defrag` (it analyzes first), on an SSD with
//!   TRIM `-ReTrim`. Nothing for an SSD without TRIM, removable or unknown media, or a file
//!   system other than NTFS and ReFS. No re-trim is planned while Windows' own TRIM setting
//!   for the file system is off (`DisableDeleteNotify = 1`); a limitation says so. Candor
//!   never starts a defragmentation of an SSD.
//! - `chkdsk X: /scan` (online NTFS scan) only when the drive's health data shows a signal.
//!   `/f` and `/r` are never run: the plan shows the command and why it needs a restart.
//!
//! The exact commands (the elevated catalogue must allow the same):
//! `System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -Command
//! "Optimize-Volume -DriveLetter X -ReTrim"` (or `-Defrag`) and `System32\chkdsk.exe X: /scan`.

use std::ffi::OsString;

use candor_os::{
    DriveMedia, FileTime, Limitation, LimitationSeverity, MediaKind, Message, OsCommand,
    QueryAnswer, SystemProgram,
};

use super::os_text::{TrimSetting, TrimState};
use crate::elevation::catalogue::{OptimizeMode, optimize_volume};
use candor_rules::RiskLevel;

use super::drive::DriveReport;
use super::{DiskError, DiskReport, VolumeReport};
use crate::care::{
    CARE_PLAN_SCHEMA_VERSION, CareAction, CareItem, CarePlan, CarePlanKind, ElevationNeed,
    RestorePointOffer,
};
use crate::cleaning::{ItemId, PlanId};

/// The `Optimize-Volume` command for drive `letter` that re-trims (`retrim`) or
/// defragments, with the switch named explicitly (the cmdlet's default for that media, bound
/// into the hashed command); `None` for anything but an ASCII letter.
#[must_use]
pub fn optimize_volume_command(letter: char, kind: OptimizeKind) -> Option<OsCommand> {
    let is_letter = letter.is_ascii_alphabetic();
    let upper: char = letter.to_ascii_uppercase();
    let mode: OptimizeMode = match kind {
        OptimizeKind::Defragment => OptimizeMode::Defrag,
        OptimizeKind::Retrim => OptimizeMode::Retrim,
    }; // End of match kind.

    optimize_volume(upper, mode).filter(|_| is_letter)
} // End of fn optimize_volume_command.

/// The `chkdsk X: /scan` command for drive `letter`; `None` for anything but an ASCII
/// letter.
#[must_use]
pub fn chkdsk_scan_command(letter: char) -> Option<OsCommand> {
    let is_letter = letter.is_ascii_alphabetic();
    let volume: String = format!("{}:", letter.to_ascii_uppercase());

    is_letter.then(|| OsCommand {
        program: SystemProgram::Chkdsk,
        args: vec![OsString::from(volume), OsString::from("/scan")],
    })
} // End of fn chkdsk_scan_command.

/// What `Optimize-Volume` does by default on a drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptimizeKind {
    /// Analyze and defragment (HDD).
    Defragment,
    /// Re-trim (SSD with TRIM).
    Retrim,
} // End of enum OptimizeKind.

/// Builds the maintenance plan of `report`.
///
/// `restore_point` is the offer `crate::care::decide_offer` made; it is kept only when the
/// plan holds an item (every item is Advanced).
///
/// # Errors
///
/// [`DiskError::Care`] when the plan fails its own validation (a bug).
pub fn plan_maintenance(
    report: &DiskReport,
    now: FileTime,
    restore_point: RestorePointOffer,
) -> Result<CarePlan, DiskError> {
    let mut items: Vec<CareItem> = Vec::new();
    let mut limitations: Vec<Limitation> = Vec::new();

    for volume in &report.volumes {
        let Some(letter) = volume.letter else {
            continue;
        }; // End of let-else letter.
        let Some(drive) = drive_of(report, letter) else {
            continue;
        }; // End of let-else drive.

        match optimize_kind(volume, drive) {
            Some(OptimizeKind::Retrim) if is_os_trim_off(volume, report) => {
                limitations.push(trim_off_note(letter));
            }
            Some(kind) => push_item(&mut items, optimize_item(letter, kind)),
            None => {}
        } // End of match optimize_kind.

        let needs_scan = drive.has_check_signal() && is_ntfs(volume);

        if needs_scan {
            push_item(&mut items, chkdsk_item(letter));
            limitations.push(offline_repair_note(letter));
        } // End of if needs_scan.
    } // End of for volume.

    let has_items = !items.is_empty();
    let offer: RestorePointOffer = if has_items {
        restore_point
    } else {
        RestorePointOffer::NotNeeded
    }; // End of if has_items.
    let plan = CarePlan {
        schema_version: CARE_PLAN_SCHEMA_VERSION,
        id: PlanId(format!("disks-maintenance-{}", now.0)),
        kind: CarePlanKind::Maintenance,
        created_at: now,
        items,
        restore_point: offer,
        limitations,
    };

    plan.validate()?;
    Ok(plan)
} // End of fn plan_maintenance.

/// Adds `item` (when built) with the next id.
fn push_item(items: &mut Vec<CareItem>, item: Option<CareItem>) {
    if let Some(mut item) = item {
        item.id = ItemId(u32::try_from(items.len()).unwrap_or(u32::MAX));
        items.push(item);
    } // End of if let item.
} // End of fn push_item.

/// The drive holding `letter`.
fn drive_of(report: &DiskReport, letter: char) -> Option<&DriveReport> {
    let volume: String = format!("{letter}:");

    report.drives.iter().find(|drive| {
        drive
            .volume_letters
            .iter()
            .any(|known| known.eq_ignore_ascii_case(&volume))
    })
} // End of fn drive_of.

/// What `Optimize-Volume` would do on a fixed NTFS or ReFS volume, if anything.
fn optimize_kind(volume: &VolumeReport, drive: &DriveReport) -> Option<OptimizeKind> {
    let is_fixed = volume.media == MediaKind::Fixed;
    let is_supported_fs = is_ntfs(volume) || volume.file_system.eq_ignore_ascii_case("ReFS");
    let is_candidate = is_fixed && is_supported_fs;
    let has_trim = drive.trim_supported == QueryAnswer::Answered(true);

    match (&drive.media, is_candidate) {
        (QueryAnswer::Answered(DriveMedia::Hdd), true) => Some(OptimizeKind::Defragment),
        (QueryAnswer::Answered(DriveMedia::Ssd), true) if has_trim => Some(OptimizeKind::Retrim),
        _ => None,
    } // End of match media.
} // End of fn optimize_kind.

/// True when Windows is set not to send TRIM for the volume's file system
/// (`DisableDeleteNotify = 1`): a re-trim would then be planned against the user's setting.
fn is_os_trim_off(volume: &VolumeReport, report: &DiskReport) -> bool {
    let setting: TrimSetting = report.os_trim.setting;
    let state: TrimState = if is_ntfs(volume) {
        setting.ntfs
    } else {
        setting.refs
    }; // End of if is_ntfs.

    state == TrimState::Disabled
} // End of fn is_os_trim_off.

/// Why no re-trim is planned for `letter`: Windows' own TRIM setting is off.
fn trim_off_note(letter: char) -> Limitation {
    let volume: String = format!("{letter}:");

    Limitation::new(
        Message::new("disks-maintenance-retrim-skipped").with_arg("volume", volume),
        Message::new("disks-maintenance-retrim-skipped-why"),
        LimitationSeverity::Partial,
    )
} // End of fn trim_off_note.

/// True for an NTFS volume.
fn is_ntfs(volume: &VolumeReport) -> bool {
    volume.file_system.eq_ignore_ascii_case("NTFS")
} // End of fn is_ntfs.

/// The Optimize-Volume item.
fn optimize_item(letter: char, kind: OptimizeKind) -> Option<CareItem> {
    let command: OsCommand = optimize_volume_command(letter, kind)?;
    let reason_id: &'static str = match kind {
        OptimizeKind::Defragment => "disks-maintenance-optimize-hdd",
        OptimizeKind::Retrim => "disks-maintenance-retrim-ssd",
    }; // End of match kind.
    let volume: String = format!("{letter}:");

    let switch: &str = match kind {
        OptimizeKind::Defragment => "-Defrag",
        OptimizeKind::Retrim => "-ReTrim",
    }; // End of match kind.

    Some(advanced_item(
        format!("Optimize-Volume -DriveLetter {letter} {switch}"),
        Message::new(reason_id).with_arg("volume", volume),
        command,
    ))
} // End of fn optimize_item.

/// The `chkdsk /scan` item.
fn chkdsk_item(letter: char) -> Option<CareItem> {
    let command: OsCommand = chkdsk_scan_command(letter)?;
    let volume: String = format!("{letter}:");

    Some(advanced_item(
        format!("chkdsk {volume} /scan"),
        Message::new("disks-maintenance-chkdsk-scan").with_arg("volume", volume),
        command,
    ))
} // End of fn chkdsk_item.

/// An Advanced OS-mechanism item, not pre-selected, run through the elevated helper.
fn advanced_item(title: String, reason: Message, command: OsCommand) -> CareItem {
    CareItem {
        id: ItemId(0),
        title,
        reason,
        risk: RiskLevel::Advanced,
        preselected: false,
        action: CareAction::OsMechanism { command },
        elevation: ElevationNeed::Always,
        reported_bytes: None,
        measured_bytes: None,
    }
} // End of fn advanced_item.

/// The note showing `chkdsk X: /f`, which Candor never runs, and why it needs a restart.
fn offline_repair_note(letter: char) -> Limitation {
    let command: String = format!("chkdsk {letter}: /f");

    Limitation::new(
        Message::new("disks-chkdsk-offline-what").with_arg("command", command),
        Message::new("disks-chkdsk-offline-why"),
        LimitationSeverity::Info,
    )
} // End of fn offline_repair_note.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_exact_and_letters_only() {
        let optimize: Option<OsCommand> = optimize_volume_command('c', OptimizeKind::Retrim);
        let defrag: Option<OsCommand> = optimize_volume_command('e', OptimizeKind::Defragment);
        let scan: Option<OsCommand> = chkdsk_scan_command('d');

        assert_eq!(
            optimize.map(|command| command.args),
            Some(vec![
                OsString::from("-NoProfile"),
                OsString::from("-NonInteractive"),
                OsString::from("-Command"),
                OsString::from("Optimize-Volume -DriveLetter C -ReTrim"),
            ])
        );
        assert_eq!(
            defrag.and_then(|command| command.args.last().cloned()),
            Some(OsString::from("Optimize-Volume -DriveLetter E -Defrag"))
        );
        assert_eq!(
            scan.map(|command| command.args),
            Some(vec![OsString::from("D:"), OsString::from("/scan")])
        );
        assert_eq!(optimize_volume_command('1', OptimizeKind::Retrim), None);
        assert_eq!(chkdsk_scan_command(';'), None);
    } // End of fn commands_are_exact_and_letters_only.
} // End of mod tests.
