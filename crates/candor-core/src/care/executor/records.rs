//! What the care executor stores: change records (before and after each change), restore-point
//! attempts, audit records of OS mechanisms, free-space readings and the run's history record.

use std::path::PathBuf;

use candor_os::{
    FileTime, FreeSpace, Limitation, LimitationSeverity, Message, OsCommand, ToMessage,
};

use super::{CareDeps, CareOutcome, CareSummary, RestorePointReport};
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::care::confirm::ConfirmedCarePlan;
use crate::care::error::CareError;
use crate::care::plan::{CareAction, CareItem, CarePlanKind};
use crate::care::record::{ChangeRecord, ChangeStatus};
use crate::care::restore_point::{RestorePointOutcome, restore_point_command};
use crate::cleaning::{ItemId, PlanHash};
use crate::execute::VolumeMeasurement;
use crate::history::{HistoryKind, HistoryRecord, check_measurements};

/// The Candor version written into change records.
const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The free-space readings taken before the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Measured {
    /// No selected item needs a measurement.
    NotNeeded,
    /// One reading per measured volume.
    Readings(Vec<FreeSpace>),
    /// A reading failed or no volume was given; uninstalls do not run.
    Unavailable,
} // End of enum Measured.

/// Reads free space on every measured volume when an uninstall is selected.
pub(super) fn measure_before(deps: &CareDeps<'_>, selected: &[&CareItem]) -> Measured {
    let has_uninstall = selected
        .iter()
        .any(|item| matches!(item.action, CareAction::Uninstall { .. }));

    'done: {
        if !has_uninstall {
            break 'done Measured::NotNeeded;
        } // End of if not has_uninstall.

        match read_all(deps) {
            Some(readings) => Measured::Readings(readings),
            None => Measured::Unavailable,
        } // End of match read_all.
    } // End of block 'done.
} // End of fn measure_before.

/// One reading per measured volume, or `None` when there is no volume or a reading fails.
fn read_all(deps: &CareDeps<'_>) -> Option<Vec<FreeSpace>> {
    let has_roots = !deps.measure_roots.is_empty();
    let readings: Option<Vec<FreeSpace>> = deps
        .measure_roots
        .iter()
        .map(|root| deps.free_space.free_space(root).ok())
        .collect();

    readings.filter(|_| has_roots)
} // End of fn read_all.

/// The after readings of every volume measured before; a failed after reading leaves `after`
/// empty and adds a limitation.
pub(super) fn measure_after(
    deps: &CareDeps<'_>,
    before: Measured,
) -> (Vec<VolumeMeasurement>, Vec<Limitation>) {
    let readings: Vec<FreeSpace> = match before {
        Measured::Readings(readings) => readings,
        Measured::NotNeeded => Vec::new(),
        Measured::Unavailable => {
            let limitation: Limitation = measurement_limitation("care-limitation-no-before");

            return (Vec::new(), vec![limitation]);
        }
    }; // End of match before.
    let measurements: Vec<VolumeMeasurement> = readings
        .into_iter()
        .map(|reading| {
            let after: Option<FreeSpace> = deps.free_space.free_space(&reading.volume_root).ok();

            VolumeMeasurement {
                before: reading,
                after,
            }
        })
        .collect();
    let has_missing_after = measurements
        .iter()
        .any(|measurement| measurement.after.is_none());
    let limitations: Vec<Limitation> = if has_missing_after {
        vec![measurement_limitation("care-limitation-no-after")]
    } else {
        Vec::new()
    }; // End of if has_missing_after.

    (measurements, limitations)
} // End of fn measure_after.

/// A partial-result limitation about free-space readings.
fn measurement_limitation(why: &'static str) -> Limitation {
    Limitation::new(
        Message::new("care-limitation-free-space"),
        Message::new(why),
        LimitationSeverity::Partial,
    )
} // End of fn measurement_limitation.

/// Stores the `Pending` record of `item` before anything changes and returns its id; an undo
/// item is linked to the change it reverses.
///
/// # Errors
///
/// [`CareError::History`] when the record cannot be stored.
pub(super) fn insert_pending(
    deps: &mut CareDeps<'_>,
    plan: &ConfirmedCarePlan,
    item: &CareItem,
) -> Result<i64, CareError> {
    let now: FileTime = deps.now();
    let is_undo = plan.plan().kind == CarePlanKind::Undo;
    let undo_of: Option<i64> = if is_undo {
        undo_source(deps, &item.action)?
    } else {
        None
    }; // End of if is_undo.
    let record = ChangeRecord {
        id: 0,
        plan_hash: plan.hash(),
        item: item.id,
        title: item.title.clone(),
        action: item.action.clone(),
        status: ChangeStatus::Pending,
        recorded_at: now,
        updated_at: now,
        tool_version: TOOL_VERSION.to_owned(),
        undo_of,
    };
    let id: i64 = deps.history.insert_change(&record)?;

    Ok(id)
} // End of fn insert_pending.

/// The newest applied change that `action` reverses, if any.
fn undo_source(deps: &CareDeps<'_>, action: &CareAction) -> Result<Option<i64>, CareError> {
    let changes: Vec<ChangeRecord> = deps.history.list_changes()?;
    let source: Option<i64> = changes
        .iter()
        .rev()
        .find(|change| reverses(change, action))
        .map(|change| change.id);

    Ok(source)
} // End of fn undo_source.

/// True when `change` was applied and `action` is its exact reverse.
fn reverses(change: &ChangeRecord, action: &CareAction) -> bool {
    let is_applied = change.status == ChangeStatus::Applied;
    let reverse: Option<CareAction> = change.action.reverse();

    is_applied && reverse.as_ref() == Some(action)
} // End of fn reverses.

/// Sets the final status of record `id`, and marks the reversed change `Undone` when an undo
/// was applied, both in one transaction.
///
/// # Errors
///
/// [`CareError::History`] when a status cannot be stored.
pub(super) fn finish(
    deps: &mut CareDeps<'_>,
    id: i64,
    status: ChangeStatus,
) -> Result<(), CareError> {
    let now: FileTime = deps.now();
    let is_applied = status == ChangeStatus::Applied;
    let undone: Option<i64> = deps
        .history
        .get_change(id)?
        .and_then(|record| record.undo_of)
        .filter(|_| is_applied);

    deps.history.finish_change(id, status, undone, now)?;
    Ok(())
} // End of fn finish.

/// The limitation of a run that stopped because a record could not be stored.
pub(super) fn stopped_limitation(error: &CareError) -> Limitation {
    Limitation::new(
        Message::new("care-limitation-stopped"),
        error.to_message(),
        LimitationSeverity::Partial,
    )
} // End of fn stopped_limitation.

/// Appends the audit record of one OS mechanism run (or attempt).
///
/// # Errors
///
/// [`CareError::Audit`] when the audit log refuses the record.
pub(super) fn audit_mechanism(
    deps: &mut CareDeps<'_>,
    plan_hash: PlanHash,
    item: ItemId,
    command: &OsCommand,
    outcome: AuditOutcome,
    code: Option<i32>,
) -> Result<(), CareError> {
    let now: FileTime = deps.now();
    let event = AuditEvent {
        action: AuditAction::OsMechanism,
        outcome,
        plan_hash: Some(plan_hash),
        item: Some(item),
        rule: None,
        path: PathBuf::new(),
        file_key: None,
        bytes: 0,
        command: Some(command.clone()),
        code,
    };

    deps.audit.append(event, now)?;
    Ok(())
} // End of fn audit_mechanism.

/// Stores a restore-point attempt (created or refused; a tool that could not start is only
/// audited) and audits it.
///
/// # Errors
///
/// [`CareError::History`] or [`CareError::Audit`] when a record cannot be stored.
pub(super) fn record_restore_point(
    deps: &mut CareDeps<'_>,
    attempted_at: FileTime,
    plan_hash: PlanHash,
    item: ItemId,
    report: RestorePointReport,
) -> Result<(), CareError> {
    let (outcome, audit_outcome, code): (Option<RestorePointOutcome>, AuditOutcome, Option<i32>) =
        match report {
            RestorePointReport::Created => (
                Some(RestorePointOutcome::Created),
                AuditOutcome::Done,
                Some(0),
            ),
            RestorePointReport::Refused { exit_code } => (
                Some(RestorePointOutcome::Refused { exit_code }),
                AuditOutcome::Failed,
                Some(exit_code),
            ),
            RestorePointReport::Failed { os_code } => (None, AuditOutcome::Failed, os_code),
            RestorePointReport::NotRequested => (None, AuditOutcome::Skipped, None),
        }; // End of match report.

    if let Some(stored) = outcome {
        deps.history
            .insert_restore_point_attempt(attempted_at, &stored, Some(plan_hash))?;
        insert_restore_point_record(deps, attempted_at, plan_hash, &stored)?;
    } // End of if let stored.

    let command: OsCommand = restore_point_command();

    audit_mechanism(deps, plan_hash, item, &command, audit_outcome, code)
} // End of fn record_restore_point.

/// Stores the [`HistoryKind::RestorePoint`] record of an attempt.
fn insert_restore_point_record(
    deps: &mut CareDeps<'_>,
    attempted_at: FileTime,
    plan_hash: PlanHash,
    outcome: &RestorePointOutcome,
) -> Result<(), CareError> {
    let is_created = *outcome == RestorePointOutcome::Created;
    let items_done: u64 = u64::from(is_created);
    let record = HistoryRecord {
        id: 0,
        kind: HistoryKind::RestorePoint,
        started_at: attempted_at,
        finished_at: deps.now(),
        plan_hash: Some(plan_hash),
        rules: Vec::new(),
        items_done,
        measurements: Vec::new(),
        report_paths: Vec::new(),
        audit_head: deps.audit.head().map(|receipt| receipt.hash),
        limitations: Vec::new(),
    };

    deps.history.insert(&record)?;
    Ok(())
} // End of fn insert_restore_point_record.

/// Stores the run's history record like [`insert_run_record`]; when the history refuses it,
/// the summary gets a limitation instead and `None` is returned (the changes are already made
/// and their change records stored, so the summary must still reach the user).
pub(super) fn insert_run_record_or_note(
    deps: &mut CareDeps<'_>,
    plan: &ConfirmedCarePlan,
    summary: &mut CareSummary,
) -> Option<i64> {
    match insert_run_record(deps, plan, summary) {
        Ok(id) => id,
        Err(error) => {
            let limitation: Limitation = Limitation::new(
                Message::new("care-limitation-run-record"),
                error.to_message(),
                LimitationSeverity::Partial,
            );

            summary.limitations.push(limitation);
            None
        }
    } // End of match insert_run_record.
} // End of fn insert_run_record_or_note.

/// Stores the run's history record when any change record was made; an uninstall run whose
/// free space was not read before and after gets a limitation instead (rule 10 refuses it).
///
/// # Errors
///
/// [`CareError::History`] when the record cannot be stored.
pub(super) fn insert_run_record(
    deps: &mut CareDeps<'_>,
    plan: &ConfirmedCarePlan,
    summary: &mut CareSummary,
) -> Result<Option<i64>, CareError> {
    let has_records = summary.items.iter().any(|result| result.record.is_some());

    'done: {
        if !has_records {
            break 'done Ok(None);
        } // End of if not has_records.

        let record: HistoryRecord = run_record(deps, plan, summary);

        if check_measurements(&record).is_err() {
            summary
                .limitations
                .push(measurement_limitation("care-limitation-no-record"));
            break 'done Ok(None);
        } // End of if check_measurements failed.

        let id: i64 = deps.history.insert(&record)?;

        Ok(Some(id))
    } // End of block 'done.
} // End of fn insert_run_record.

/// The run's history record.
fn run_record(
    deps: &CareDeps<'_>,
    plan: &ConfirmedCarePlan,
    summary: &CareSummary,
) -> HistoryRecord {
    let items_done: u64 = summary
        .items
        .iter()
        .filter(|result| is_done(result.outcome))
        .fold(0, |count, _| count.saturating_add(1));

    HistoryRecord {
        id: 0,
        kind: history_kind(plan.plan().kind),
        started_at: summary.started_at,
        finished_at: summary.finished_at,
        plan_hash: Some(summary.plan_hash),
        rules: Vec::new(),
        items_done,
        measurements: summary.measurements.clone(),
        report_paths: Vec::new(),
        audit_head: deps.audit.head().map(|receipt| receipt.hash),
        limitations: summary.limitations.clone(),
    }
} // End of fn run_record.

/// True for an outcome that changed something.
fn is_done(outcome: CareOutcome) -> bool {
    matches!(
        outcome,
        CareOutcome::Applied | CareOutcome::Completed { .. }
    )
} // End of fn is_done.

/// The history kind of a plan kind.
fn history_kind(kind: CarePlanKind) -> HistoryKind {
    match kind {
        CarePlanKind::Startup => HistoryKind::CareChange,
        CarePlanKind::Software => HistoryKind::Uninstall,
        CarePlanKind::Maintenance => HistoryKind::Maintenance,
        CarePlanKind::Undo => HistoryKind::CareUndo,
    } // End of match kind.
} // End of fn history_kind.
