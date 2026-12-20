//! Reconciling change records an earlier run left `Pending` (a crash, or a history error
//! between the write and the final status): the value is read now and the record settled, so
//! a change that was really written can still be undone.
//!
//! - current value equals the change's `new` value: `Applied`;
//! - current value equals its `previous` value: `Failed` (the write never took effect);
//! - anything else: `Drifted` (never overwritten by undo).
//!
//! A value that cannot be read now, and an irreversible action (uninstall, OS mechanism), stay
//! `Pending` and are tried again by the next reconciliation.

use candor_os::{FileTime, OsError, ServiceStore, StartupStore, TaskStore};

use super::CareDeps;
use crate::care::error::CareError;
use crate::care::plan::{CareAction, CurrentValue};
use crate::care::record::{ChangeRecord, ChangeStatus};
use crate::history::HistoryStore;

/// The readers of the values a reversible change writes.
#[derive(Clone, Copy)]
pub struct ValueReaders<'a> {
    /// `StartupApproved` values.
    pub startup: &'a dyn StartupStore,
    /// Service start configurations.
    pub services: &'a dyn ServiceStore,
    /// Scheduled-task states.
    pub tasks: &'a dyn TaskStore,
} // End of struct ValueReaders.

impl std::fmt::Debug for ValueReaders<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ValueReaders")
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for ValueReaders.

impl ValueReaders<'_> {
    /// The value `action` changes, read now; `None` for actions without a value (uninstalls
    /// and OS mechanisms).
    #[must_use]
    pub fn read(&self, action: &CareAction) -> Option<Result<CurrentValue, OsError>> {
        match action {
            CareAction::StartupApproved { slot, .. } => {
                Some(self.startup.read_approved(slot).map(CurrentValue::Approved))
            }
            CareAction::ServiceStart { service, .. } => Some(
                self.services
                    .start_config(service)
                    .map(CurrentValue::Service),
            ),
            CareAction::TaskState { task, .. } => {
                Some(self.tasks.state(task).map(CurrentValue::Task))
            }
            CareAction::Uninstall { .. } | CareAction::OsMechanism { .. } => None,
        } // End of match action.
    } // End of fn read.
} // End of impl ValueReaders.

/// Settles every `Pending` change record whose value can be read now and returns the ids it
/// settled. An applied undo record also marks the change it reversed `Undone`, in the same
/// transaction.
///
/// # Errors
///
/// [`CareError::History`] when the records cannot be listed or a status cannot be stored.
pub fn reconcile_pending(
    history: &mut HistoryStore,
    readers: &ValueReaders<'_>,
    now: FileTime,
) -> Result<Vec<i64>, CareError> {
    let pending: Vec<ChangeRecord> = history
        .list_changes()?
        .into_iter()
        .filter(|record| record.status == ChangeStatus::Pending)
        .collect();
    let mut settled: Vec<i64> = Vec::with_capacity(pending.len());

    for record in &pending {
        let Some(status) = settled_status(record, readers) else {
            continue;
        }; // End of let-else status.
        let is_applied = status == ChangeStatus::Applied;
        let undone: Option<i64> = record.undo_of.filter(|_| is_applied);

        history.finish_change(record.id, status, undone, now)?;
        settled.push(record.id);
    } // End of for record.

    Ok(settled)
} // End of fn reconcile_pending.

/// Reconciles with the executor's own readers and history before a run.
pub(super) fn reconcile_with(deps: &mut CareDeps<'_>, now: FileTime) -> Result<(), CareError> {
    let readers = ValueReaders {
        startup: deps.startup,
        services: deps.services,
        tasks: deps.tasks,
    };

    reconcile_pending(deps.history, &readers, now)?;
    Ok(())
} // End of fn reconcile_with.

/// The status a pending record settles to, or `None` while its value cannot be read.
fn settled_status(record: &ChangeRecord, readers: &ValueReaders<'_>) -> Option<ChangeStatus> {
    // A read error leaves the record Pending on purpose: the next reconciliation tries again.
    let current: CurrentValue = readers.read(&record.action)?.ok()?;
    let was_written = record.action.wrote(&current);
    let was_not_written = record.action.expects(&current);

    let status: ChangeStatus = if was_written {
        ChangeStatus::Applied
    } else if was_not_written {
        ChangeStatus::Failed { os_code: None }
    } else {
        ChangeStatus::Drifted
    }; // End of if was_written.

    Some(status)
} // End of fn settled_status.
