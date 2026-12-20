//! `candor disks`: drive type, TRIM, NVMe health and temperature, battery health (or "no
//! battery"), BitLocker status (report only) and the free-space trend; `disks plan`: the
//! maintenance recommendations (Optimize-Volume and `chkdsk /scan` only, Advanced, with the
//! restore-point offer).

use candor_core::care::{CarePlan, RestorePointOffer};
use candor_core::disks::{
    DiskDeps, DiskReport, FreeSpaceRecording, plan_maintenance, record_free_space,
};
use candor_core::history::HistoryStore;
use candor_os::{FileTime, VolumeInfo};

use super::{SystemDeps, offer_save_and_print};
use crate::care::{CareContext, Finish, emit, open_history};
use crate::error::CliError;
use crate::system_args::{ListArgs, PlanOnlyArgs};
use crate::system_text::render_disks;

/// Stores today's free-space samples, then reads the report (with the trend over the stored
/// samples). Only Candor's own history is written; the system is only read.
fn read_report(deps: &SystemDeps<'_>, context: &CareContext<'_>) -> Result<DiskReport, CliError> {
    let mut store: HistoryStore = open_history(context.data)?;
    // A volume listing failure is reported by the report itself as a limitation.
    let volumes: Vec<VolumeInfo> = deps.volume.volumes().unwrap_or_default();
    let recording: FreeSpaceRecording = record_free_space(&mut store, deps.free_space, &volumes)?;
    let disk_deps = DiskDeps {
        drives: deps.drives,
        power: deps.power,
        runner: deps.runner,
        free_space: deps.free_space,
        volumes: deps.volume,
        history: Some(&store),
        cancel: context.cancel,
    };
    let now: FileTime = (context.now)();
    let mut report: DiskReport = candor_core::disks::report(&disk_deps, now)?;

    report.limitations.extend(recording.limitations);
    Ok(report)
} // End of fn read_report.

/// `candor disks`: the disk, battery and BitLocker report.
///
/// # Errors
///
/// Cancellation, history and output errors; unanswered queries are part of the report.
pub fn report(
    args: &ListArgs,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let found: DiskReport = read_report(&deps, context)?;
    let text: String = if args.json {
        serde_json::to_string_pretty(&found)?
    } else {
        render_disks(&found, context.localizer)?
    }; // End of if json.

    emit(context.out, &text)?;
    Ok(Finish::Done)
} // End of fn report.

/// `candor disks plan`: the maintenance plan, saved and printed with its code and, when it
/// holds Advanced items and none was attempted in 24 hours, the restore-point offer.
///
/// # Errors
///
/// History, plan and file errors.
pub fn plan(
    args: &PlanOnlyArgs,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let found: DiskReport = read_report(&deps, context)?;
    let now: FileTime = (context.now)();
    // The offer is decided from history by `offer_save_and_print`.
    let care_plan: CarePlan = plan_maintenance(&found, now, RestorePointOffer::NotNeeded)?;

    offer_save_and_print(care_plan, args.json, context)
} // End of fn plan.
