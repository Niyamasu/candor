//! The care executor: runs a [`ConfirmedCarePlan`] item by item, in plan order.
//!
//! For each selected item it checks the guards first (machine-scope `StartupApproved` values
//! and unknown approval values are never written, OS commands must be in the elevated
//! catalogue, admin operations need the helper **and** the user's [`AdminConsent::Allowed`]),
//! then stores a `Pending` [`super::ChangeRecord`], re-reads the current value (drift check
//! with [`super::CareAction::expects`]; a mismatch is recorded as `Drifted` and nothing is
//! written), applies the change through the OS trait or the elevated helper, reads it back
//! ([`super::CareAction::wrote`]) and updates the record. Cancellation is checked between
//! items; items not reached are reported as cancelled.
//!
//! Routes: `StartupApproved` through [`StartupStore::write_approved`]; service start types only
//! through the elevated `SetServiceStart` operation (never directly); task states directly, and
//! through the elevated `SetTaskState` operation only when the direct call is denied, the item
//! allows it and the user allowed admin; uninstallers through
//! [`InstalledSoftware::run_uninstaller`] with free space measured before and after; OS
//! mechanisms through the elevated `RunOsMechanism` operation.
//!
//! Restore point: when the user chose [`RestorePointChoice::Create`], it is requested right
//! before the first selected Advanced item, never after one, and the attempt is stored. When
//! Windows refuses it (or the tool cannot run), every Advanced item is skipped and reported;
//! Review and Safe items still run. With [`RestorePointChoice::Skip`] Advanced items run without
//! one, as the user chose.
//!
//! Audit: every OS mechanism run (the restore point included) is appended to the audit log.

mod apply;
mod helper;
mod messages;
mod reconcile;
mod records;
mod restore;

use std::path::PathBuf;

use candor_os::{
    CancelToken, Elevation, FileTime, FreeSpaceProbe, InstalledSoftware, Limitation,
    OsCommandRunner, ServiceStore, StartupStore, TaskStore,
};
use candor_rules::RiskLevel;
use serde::{Deserialize, Serialize};

use super::confirm::ConfirmedCarePlan;
#[cfg(doc)]
use super::confirm::RestorePointChoice;
use super::error::CareError;
use super::plan::CareItem;
use crate::audit::AuditSink;
use crate::cleaning::{ItemId, PlanHash};
use crate::elevation::RefusalReason;
use crate::execute::VolumeMeasurement;
use crate::history::HistoryStore;

pub use messages::dry_run;
pub use reconcile::{ValueReaders, reconcile_pending};

/// Whether the user allowed the elevated helper for this run (an explicit opt-in; the default
/// commands never ask for admin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdminConsent {
    /// No elevated operation runs; items that need one are reported as needing admin.
    NotAllowed,
    /// The helper may be started (one UAC prompt per operation that needs it).
    Allowed,
} // End of enum AdminConsent.

/// Everything the care executor needs.
pub struct CareDeps<'a> {
    /// Startup entries and their approval values.
    pub startup: &'a dyn StartupStore,
    /// Service start configurations (read only; writes go through the helper).
    pub services: &'a dyn ServiceStore,
    /// Scheduled-task states.
    pub tasks: &'a dyn TaskStore,
    /// Installed programs and their uninstallers.
    pub software: &'a dyn InstalledSoftware,
    /// Runs OS tools unelevated (the restore point when no helper is allowed).
    pub runner: &'a dyn OsCommandRunner,
    /// The elevated helper, when one can be started.
    pub elevation: Option<&'a dyn Elevation>,
    /// The user's explicit admin opt-in.
    pub admin: AdminConsent,
    /// The history database (change records, restore-point attempts, run records).
    pub history: &'a mut HistoryStore,
    /// The audit log.
    pub audit: &'a mut dyn AuditSink,
    /// Free-space readings, before and after uninstalls.
    pub free_space: &'a dyn FreeSpaceProbe,
    /// The volume roots measured before and after uninstalls (rule 10: measure before and
    /// after); with none, uninstalls do not run.
    pub measure_roots: &'a [PathBuf],
    /// The current time.
    pub clock: &'a dyn Fn() -> FileTime,
} // End of struct CareDeps.

impl<'a> CareDeps<'a> {
    /// The elevated helper, only when one exists and the user allowed admin.
    fn helper(&self) -> Option<&'a dyn Elevation> {
        let is_allowed = self.admin == AdminConsent::Allowed;

        self.elevation.filter(|_| is_allowed)
    } // End of fn helper.

    /// The current time.
    fn now(&self) -> FileTime {
        (self.clock)()
    } // End of fn now.
} // End of impl CareDeps.

/// Why the executor refused an item before touching anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "refusal", rename_all = "kebab-case")]
pub enum CareRefusal {
    /// A machine-scope `StartupApproved` value: Candor never writes it (PLAN.md D.4).
    MachineScope,
    /// A `StartupApproved` value Candor cannot decode: never changed.
    UnknownApprovedValue,
    /// The OS command is not in the elevated catalogue.
    NotInCatalogue,
    /// The elevated helper refused.
    Helper {
        /// The helper's reason.
        reason: RefusalReason,
    },
} // End of enum CareRefusal.

/// What happened to one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum CareOutcome {
    /// Written and read back equal to the new value.
    Applied,
    /// The uninstaller or OS tool ran and reported success.
    Completed {
        /// The exit code (0, or an MSI "success, restart needed" code).
        exit_code: i64,
    },
    /// The value was not the expected previous value; nothing was written.
    Drifted,
    /// The OS refused the write (nothing was changed) or the tool could not start.
    Failed {
        /// The OS error or exit code, when there was one.
        os_code: Option<i32>,
    },
    /// The write was accepted but the value could not be confirmed afterwards: the read-back
    /// failed or shows another value. The item may be changed; the user should check it.
    NotVerified {
        /// The OS error code of the failed read-back, when there was one.
        os_code: Option<i32>,
    },
    /// The program's own uninstaller ended with a failure exit code; the program may be
    /// partly removed.
    UninstallerFailed {
        /// The uninstaller's exit code.
        exit_code: i64,
    },
    /// The Windows maintenance tool ended with a failure exit code; it may have done part
    /// of its work.
    ToolFailed {
        /// The tool's exit code.
        exit_code: i64,
    },
    /// Not run: the run stopped earlier because Candor could not store a record.
    Stopped,
    /// The item needs the elevated helper and the user's admin opt-in; nothing was done.
    NeedsAdmin,
    /// Refused by a guard before anything was done.
    Refused {
        /// Why.
        reason: CareRefusal,
    },
    /// An Advanced item skipped because the requested restore point was not created.
    SkippedNoRestorePoint,
    /// An uninstall skipped because free space could not be measured before it.
    NotMeasured,
    /// Not reached: the run was cancelled.
    Cancelled,
} // End of enum CareOutcome.

/// The result of one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CareItemResult {
    /// The plan item.
    pub item: ItemId,
    /// The item title.
    pub title: String,
    /// The item's risk.
    pub risk: RiskLevel,
    /// What happened.
    pub outcome: CareOutcome,
    /// The change record, when one was stored.
    pub record: Option<i64>,
} // End of struct CareItemResult.

/// What happened to the restore point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "restore-point", rename_all = "kebab-case")]
pub enum RestorePointReport {
    /// None was requested (the user chose to skip it, or no Advanced item was selected).
    NotRequested,
    /// Windows created it before the first Advanced item.
    Created,
    /// Windows refused it; Advanced items were skipped.
    Refused {
        /// The tool's exit code.
        exit_code: i32,
    },
    /// The tool could not run; Advanced items were skipped.
    Failed {
        /// The OS error code, when there was one.
        os_code: Option<i32>,
    },
} // End of enum RestorePointReport.

/// The version of the [`CareSummary`] JSON shape (`schema_version`); raised when a field
/// changes meaning or is removed.
pub const CARE_SUMMARY_SCHEMA_VERSION: u32 = 1;

/// The result of a care run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CareSummary {
    /// The JSON shape version, [`CARE_SUMMARY_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The confirmed plan's hash.
    pub plan_hash: PlanHash,
    /// When the run started.
    pub started_at: FileTime,
    /// When it ended.
    pub finished_at: FileTime,
    /// One result per selected item, in plan order.
    pub items: Vec<CareItemResult>,
    /// The restore point.
    pub restore_point: RestorePointReport,
    /// Free space before and after, per measured volume (uninstalls).
    pub measurements: Vec<VolumeMeasurement>,
    /// The run's history record, when one was stored.
    pub history_id: Option<i64>,
    /// True when the run was cancelled before every item was reached.
    pub cancelled: bool,
    /// What could not be done or measured.
    pub limitations: Vec<Limitation>,
} // End of struct CareSummary.

/// Runs `plan`.
///
/// First, change records left `Pending` by an earlier run that stopped are reconciled with
/// the values read now ([`reconcile_pending`]). When a record cannot be stored mid-run, the
/// run stops (nothing unrecorded is changed): the items not reached are reported as
/// [`CareOutcome::Stopped`] and the summary carries a limitation naming the error.
///
/// # Errors
///
/// [`CareError::History`] or [`CareError::Os`] when the `Pending` records of an earlier run
/// cannot be reconciled (nothing has run yet). Errors during the run are reported in the
/// summary, and per-item OS failures are outcomes, not errors.
pub fn execute(
    plan: &ConfirmedCarePlan,
    deps: &mut CareDeps<'_>,
    cancel: &CancelToken,
) -> Result<CareSummary, CareError> {
    let started_at: FileTime = deps.now();

    reconcile::reconcile_with(deps, started_at)?;

    let selected: Vec<&CareItem> = plan.selected_items().collect();
    let before: records::Measured = records::measure_before(deps, &selected);
    let mut gate = restore::RestoreGate::new(plan.restore_point());
    let (results, stop): (Vec<CareItemResult>, Option<CareError>) =
        run_items(&selected, plan, &mut gate, &before, deps, cancel);
    let (measurements, mut limitations): (Vec<VolumeMeasurement>, Vec<Limitation>) =
        records::measure_after(deps, before);

    limitations.extend(stop.as_ref().map(records::stopped_limitation));

    let finished_at: FileTime = deps.now();
    let cancelled: bool = results
        .iter()
        .any(|result| result.outcome == CareOutcome::Cancelled);
    let mut summary = CareSummary {
        schema_version: CARE_SUMMARY_SCHEMA_VERSION,
        plan_hash: plan.hash(),
        started_at,
        finished_at,
        items: results,
        restore_point: gate.report(),
        measurements,
        history_id: None,
        cancelled,
        limitations,
    };

    summary.history_id = records::insert_run_record_or_note(deps, plan, &mut summary);
    Ok(summary)
} // End of fn execute.

/// Runs every selected item in plan order; after a record error the rest are reported as
/// [`CareOutcome::Stopped`] and the error is returned beside the results.
fn run_items(
    selected: &[&CareItem],
    plan: &ConfirmedCarePlan,
    gate: &mut restore::RestoreGate,
    before: &records::Measured,
    deps: &mut CareDeps<'_>,
    cancel: &CancelToken,
) -> (Vec<CareItemResult>, Option<CareError>) {
    let mut results: Vec<CareItemResult> = Vec::with_capacity(selected.len());
    let mut stop: Option<CareError> = None;

    for item in selected {
        let has_stopped = stop.is_some();

        if has_stopped {
            results.push(not_run(item, CareOutcome::Stopped));
            continue;
        } // End of if has_stopped.

        match run_item(item, plan, gate, before, deps, cancel) {
            Ok(result) => results.push(result),
            Err(error) => {
                results.push(not_run(item, CareOutcome::Stopped));
                stop = Some(error);
            }
        } // End of match run_item.
    } // End of for item.

    (results, stop)
} // End of fn run_items.

/// The result of an item that has no change record.
fn not_run(item: &CareItem, outcome: CareOutcome) -> CareItemResult {
    CareItemResult {
        item: item.id,
        title: item.title.clone(),
        risk: item.risk,
        outcome,
        record: None,
    }
} // End of fn not_run.

/// Runs one item: cancellation, then the restore-point gate for Advanced items, then the
/// action.
fn run_item(
    item: &CareItem,
    plan: &ConfirmedCarePlan,
    gate: &mut restore::RestoreGate,
    before: &records::Measured,
    deps: &mut CareDeps<'_>,
    cancel: &CancelToken,
) -> Result<CareItemResult, CareError> {
    let is_cancelled = cancel.is_cancelled();
    let is_advanced = item.risk == RiskLevel::Advanced;

    let applied: apply::ItemOutcome = 'done: {
        if is_cancelled {
            break 'done apply::ItemOutcome::unrecorded(CareOutcome::Cancelled);
        } // End of if is_cancelled.

        if is_advanced {
            let may_run: bool = gate.before_advanced(item.id, plan.hash(), deps, cancel)?;

            if !may_run {
                break 'done apply::ItemOutcome::unrecorded(CareOutcome::SkippedNoRestorePoint);
            } // End of if not may_run.
        } // End of if is_advanced.

        apply::apply_item(item, plan, before, deps, cancel)?
    }; // End of block 'done.

    Ok(CareItemResult {
        item: item.id,
        title: item.title.clone(),
        risk: item.risk,
        outcome: applied.outcome,
        record: applied.record,
    })
} // End of fn run_item.
