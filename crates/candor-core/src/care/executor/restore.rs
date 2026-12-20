//! The restore-point gate: requested once, right before the first Advanced item, never after
//! one; when it is not created every Advanced item is skipped.

use candor_os::{CancelToken, FileTime};

use super::helper::ElevatedRunner;
use super::records;
use super::{CareDeps, RestorePointReport};
use crate::care::confirm::RestorePointChoice;
use crate::care::error::CareError;
use crate::care::restore_point::{RestorePointOutcome, create_restore_point};
use crate::cleaning::{ItemId, PlanHash};

/// Where the restore point stands during a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RestoreGate {
    /// The user chose to go on without one.
    NotRequested,
    /// Requested; not attempted yet (no Advanced item reached).
    Pending,
    /// Attempted; the report says how it went.
    Attempted(RestorePointReport),
} // End of enum RestoreGate.

impl RestoreGate {
    /// The gate for the user's choice.
    pub(super) fn new(choice: RestorePointChoice) -> Self {
        match choice {
            RestorePointChoice::Create => Self::Pending,
            RestorePointChoice::Skip => Self::NotRequested,
        } // End of match choice.
    } // End of fn new.

    /// Called right before an Advanced item: attempts the restore point the first time, and
    /// returns true when Advanced items may run.
    ///
    /// # Errors
    ///
    /// [`CareError::History`] or [`CareError::Audit`] when the attempt cannot be recorded.
    pub(super) fn before_advanced(
        &mut self,
        item: ItemId,
        plan_hash: PlanHash,
        deps: &mut CareDeps<'_>,
        cancel: &CancelToken,
    ) -> Result<bool, CareError> {
        let is_pending = *self == Self::Pending;

        if is_pending {
            let report: RestorePointReport = attempt(item, plan_hash, deps, cancel)?;

            *self = Self::Attempted(report);
        } // End of if is_pending.

        let may_run: bool = match self {
            Self::NotRequested | Self::Attempted(RestorePointReport::Created) => true,
            Self::Pending | Self::Attempted(_) => false,
        }; // End of match self.

        Ok(may_run)
    } // End of fn before_advanced.

    /// The report for the summary (`NotRequested` when no Advanced item was reached).
    pub(super) fn report(self) -> RestorePointReport {
        match self {
            Self::NotRequested | Self::Pending => RestorePointReport::NotRequested,
            Self::Attempted(report) => report,
        } // End of match self.
    } // End of fn report.
} // End of impl RestoreGate.

/// Requests the restore point through the helper when the user allowed admin, else directly
/// (where Windows refuses it for a standard user), then records and audits the attempt.
fn attempt(
    item: ItemId,
    plan_hash: PlanHash,
    deps: &mut CareDeps<'_>,
    cancel: &CancelToken,
) -> Result<RestorePointReport, CareError> {
    let attempted_at: FileTime = deps.now();
    let result: Result<RestorePointOutcome, CareError> = match deps.helper() {
        Some(elevation) => {
            let runner = ElevatedRunner {
                elevation,
                plan_hash,
                item,
            };

            create_restore_point(&runner, cancel)
        }
        None => create_restore_point(deps.runner, cancel),
    }; // End of match helper.
    let report: RestorePointReport = report_of(result)?;

    records::record_restore_point(deps, attempted_at, plan_hash, item, report)?;
    Ok(report)
} // End of fn attempt.

/// The report of an attempt; a tool that could not start is `Failed`, other errors propagate.
fn report_of(
    result: Result<RestorePointOutcome, CareError>,
) -> Result<RestorePointReport, CareError> {
    match result {
        Ok(RestorePointOutcome::Created) => Ok(RestorePointReport::Created),
        Ok(RestorePointOutcome::Refused { exit_code }) => {
            Ok(RestorePointReport::Refused { exit_code })
        }
        Err(CareError::Os(error)) => Ok(RestorePointReport::Failed {
            os_code: error.code(),
        }),
        Err(other) => Err(other),
    } // End of match result.
} // End of fn report_of.
