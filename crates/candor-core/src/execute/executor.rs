//! Runs a [`ConfirmedPlan`]: free space before, every selected item in id order (re-checked
//! right before its side effect, routed by its action, audited), free space after.

use std::collections::BTreeSet;

use candor_os::{
    CancelToken, Cancelled, Elevation, FileIdentity, FileIdentityInfo, FileOperations, FileTime,
    FreeSpace, FreeSpaceProbe, InUseProbe, Limitation, LimitationSeverity, Message,
    OsCommandRunner, RecycleBin, SystemProgram, ToMessage, VolumeSource,
};

use super::catalogue_seam::DiskCleanupLookup;
use super::error::ExecuteError;
use super::guards::{FileVerdict, GuardDeps, recheck_file, recheck_mechanism};
use super::mechanism::{
    disk_cleanup_request, elevation_reason, is_disk_cleanup, mechanism_of, mechanism_request,
    run_elevated, run_unelevated,
};
use super::removal::{DeleteDeps, delete_permanently, recycle};
use super::results::{ActionResult, ElevationRecord, ExecutionSummary};
use super::routes::{QuarantineRoute, VerifiedItem};
use super::step::StepOutcome;
use super::volumes::{measure_after, measure_before, touched_volumes};
use crate::audit::{AuditAction, AuditError, AuditEvent, AuditOutcome, AuditSink};
use crate::cleaning::{ConfirmedPlan, ExclusionList, ItemId, PlanAction, PlanItem, ProtectedPaths};

/// Shows the reason for an elevated operation before the helper starts (rule 8); the UAC
/// prompt follows.
pub trait ElevationNotice {
    /// Called once per elevated operation, right before the helper is started.
    fn before_elevation(&mut self, record: &ElevationRecord);
} // End of trait ElevationNotice.

/// Everything the executor reads, calls and writes.
///
/// The exclusion list must be reloaded by the caller just before the run, so an exclusion
/// added after planning still skips its item.
pub struct ExecutorDeps<'a> {
    /// Identity by handle (never following a reparse point).
    pub identity: &'a dyn FileIdentity,
    /// Files in use (Restart Manager).
    pub in_use: &'a dyn InUseProbe,
    /// Free space before and after.
    pub free_space: &'a dyn FreeSpaceProbe,
    /// The Recycle Bin route.
    pub recycle_bin: &'a dyn RecycleBin,
    /// Permanent deletion (only for the separate permanent choice).
    pub file_ops: &'a dyn FileOperations,
    /// Read-only folder listing for the bottom-up walk of a folder chosen for deletion.
    pub volume: &'a dyn VolumeSource,
    /// OS tools that need no admin.
    pub runner: &'a dyn OsCommandRunner,
    /// The one-shot elevated helper.
    pub elevation: &'a dyn Elevation,
    /// The exclusion list, reloaded just before the run.
    pub exclusions: &'a ExclusionList,
    /// The protected-path policy.
    pub protected: &'a ProtectedPaths,
    /// The quarantine store.
    pub quarantine: &'a mut dyn QuarantineRoute,
    /// The audit log; an append failure stops the run before the next side effect.
    pub audit: &'a mut dyn AuditSink,
    /// Shows each elevation reason first.
    pub notice: &'a mut dyn ElevationNotice,
    /// The current time for audit records.
    pub clock: &'a dyn Fn() -> FileTime,
    /// Cancellation; checked before every item.
    pub cancel: &'a CancelToken,
} // End of struct ExecutorDeps.

/// Runs confirmed plans and nothing else.
pub struct Executor<'a> {
    deps: ExecutorDeps<'a>,
    disk_cleanup: DiskCleanupLookup,
} // End of struct Executor.

/// The quarantine session's state during a run.
#[derive(Debug, Default)]
enum QuarantineState {
    /// No item was quarantined yet.
    #[default]
    NotStarted,
    /// `begin` succeeded.
    Started,
    /// `begin` failed; every quarantine item fails with this message.
    Unavailable(Message),
} // End of enum QuarantineState.

/// What a run collects as it goes.
#[derive(Debug, Default)]
struct RunState {
    results: Vec<ActionResult>,
    handled: BTreeSet<ItemId>,
    limitations: Vec<Limitation>,
    elevations: Vec<ElevationRecord>,
    quarantine: QuarantineState,
    held_until_purge_bytes: u64,
} // End of struct RunState.

/// Why the item loop stops early.
enum Halt {
    /// The caller cancelled; finished items keep their results.
    Cancelled,
    /// The audit log refused a record; nothing more may run.
    Audit(AuditError),
} // End of enum Halt.

impl From<Cancelled> for Halt {
    fn from(_: Cancelled) -> Self {
        Self::Cancelled
    } // End of fn from.
} // End of impl From<Cancelled> for Halt.

/// The file route of an item that passed its re-checks.
#[derive(Debug, Clone, Copy)]
enum FileRoute {
    Recycle,
    Quarantine,
    PermanentDelete,
} // End of enum FileRoute.

impl<'a> Executor<'a> {
    /// An executor over `deps`.
    #[must_use]
    pub fn new(deps: ExecutorDeps<'a>) -> Self {
        Self {
            deps,
            disk_cleanup: DiskCleanupLookup::catalogue(),
        }
    } // End of fn new.

    /// An executor with a fixed Disk Cleanup lookup (unit tests of the grouping).
    #[cfg(test)]
    pub(crate) fn with_disk_cleanup(mut self, lookup: DiskCleanupLookup) -> Self {
        self.disk_cleanup = lookup;
        self
    } // End of fn with_disk_cleanup.

    /// Runs `plan`'s selected items.
    ///
    /// # Errors
    ///
    /// [`ExecuteError::Cancelled`] when cancelled before the first side effect, and
    /// [`ExecuteError::Os`] when a before reading of free space fails (nothing ran). A
    /// cancellation after the first item, or an audit log that refused a record, ends the run
    /// early with a Partial Limitation instead: no further side effect runs, but the quarantine
    /// session is still committed and free space still measured, so the run can be recorded.
    pub fn run(&mut self, plan: &ConfirmedPlan) -> Result<ExecutionSummary, ExecuteError> {
        self.ensure_not_cancelled()?;

        let selected: Vec<&PlanItem> = plan.selected_items().collect();
        let roots = touched_volumes(selected.iter().map(|item| item.path.as_path()));
        let before: Vec<FreeSpace> = measure_before(self.deps.free_space, &roots)?;
        let mut run = RunState::default();

        self.process_items(plan, &selected, &mut run);
        self.commit_quarantine(&mut run);

        let (measurements, after_limitations) = measure_after(self.deps.free_space, &roots, before);

        run.limitations.extend(after_limitations);
        Ok(self.summary(plan, run, measurements))
    } // End of fn run.

    /// [`ExecuteError::Cancelled`] when the caller already cancelled.
    fn ensure_not_cancelled(&self) -> Result<(), ExecuteError> {
        let is_cancelled = self.deps.cancel.is_cancelled();

        if is_cancelled {
            Err(ExecuteError::Cancelled)
        } else {
            Ok(())
        } // End of if is_cancelled.
    } // End of fn ensure_not_cancelled.

    /// Handles every selected item in id order; stops on cancellation or an audit failure,
    /// each leaving a Limitation.
    fn process_items(&mut self, plan: &ConfirmedPlan, selected: &[&PlanItem], run: &mut RunState) {
        for item in selected {
            let is_handled = run.handled.contains(&item.id);

            if is_handled {
                continue;
            } // End of if is_handled.

            let processed: Result<(), Halt> = self.process_one(plan, selected, item, run);

            match processed {
                Ok(()) => {}
                Err(Halt::Cancelled) => {
                    run.limitations
                        .push(cancelled_limitation(selected.len(), run));
                    break;
                }
                Err(Halt::Audit(error)) => {
                    run.limitations
                        .push(audit_halted_limitation(selected.len(), run, &error));
                    break;
                }
            } // End of match processed.
        } // End of for item.
    } // End of fn process_items.

    /// Re-checks, acts on and audits one item (or its whole Disk Cleanup group).
    fn process_one(
        &mut self,
        plan: &ConfirmedPlan,
        selected: &[&PlanItem],
        item: &PlanItem,
        run: &mut RunState,
    ) -> Result<(), Halt> {
        let is_cancelled = self.deps.cancel.is_cancelled();

        if is_cancelled {
            return Err(Halt::Cancelled);
        } // End of if is_cancelled.

        match &item.action {
            PlanAction::Recycle => self.process_file(plan, item, FileRoute::Recycle, run),
            PlanAction::Quarantine => self.process_file(plan, item, FileRoute::Quarantine, run),
            PlanAction::PermanentDelete => {
                self.process_file(plan, item, FileRoute::PermanentDelete, run)
            }
            PlanAction::OsMechanism { .. } if is_disk_cleanup(item) => {
                self.process_disk_cleanup(plan, selected, run)
            }
            PlanAction::OsMechanism { .. } => self.process_mechanism(plan, item, run),
            PlanAction::ReportOnly => {
                // Unreachable through ConfirmedPlan::confirm; recorded, never acted on.
                let step =
                    StepOutcome::failed_with(Message::new("execute-error-report-only"), None);

                self.record(plan, item, None, step, run)
            }
        } // End of match action.
    } // End of fn process_one.

    /// A file or folder item: re-check right before the side effect, then route.
    fn process_file(
        &mut self,
        plan: &ConfirmedPlan,
        item: &PlanItem,
        route: FileRoute,
        run: &mut RunState,
    ) -> Result<(), Halt> {
        let verdict: FileVerdict = recheck_file(&self.guards(), item)?;
        let (step, identity) = match verdict {
            FileVerdict::Verified(identity) => {
                let step: StepOutcome = self.route_file(plan, item, &identity, route, run)?;

                (step, Some(identity))
            }
            FileVerdict::Skip { reason, identity } => (StepOutcome::skipped(reason), identity),
        }; // End of match verdict.

        self.record(plan, item, identity.as_ref(), step, run)
    } // End of fn process_file.

    /// The side effect of a verified file or folder item.
    fn route_file(
        &mut self,
        plan: &ConfirmedPlan,
        item: &PlanItem,
        identity: &FileIdentityInfo,
        route: FileRoute,
        run: &mut RunState,
    ) -> Result<StepOutcome, Cancelled> {
        match route {
            FileRoute::Recycle => Ok(recycle(self.deps.recycle_bin, identity)),
            FileRoute::Quarantine => Ok(self.quarantine_one(plan, item, identity, run)),
            FileRoute::PermanentDelete => {
                let guards: GuardDeps<'_> = self.guards();
                let delete = DeleteDeps {
                    guards: &guards,
                    volume: self.deps.volume,
                    file_ops: self.deps.file_ops,
                };

                delete_permanently(&delete, item, identity)
            }
        } // End of match route.
    } // End of fn route_file.

    /// Moves one verified item into the quarantine session, starting it on first use.
    fn quarantine_one(
        &mut self,
        plan: &ConfirmedPlan,
        item: &PlanItem,
        identity: &FileIdentityInfo,
        run: &mut RunState,
    ) -> StepOutcome {
        'done: {
            if let Some(message) = self.start_quarantine(plan, run) {
                break 'done StepOutcome::failed_with(message, None);
            } // End of if let start_quarantine.

            let verified = VerifiedItem { item, identity };

            match self.deps.quarantine.quarantine(&verified) {
                Ok(receipt) => {
                    if receipt.frees_nothing_until_purge {
                        run.held_until_purge_bytes = run
                            .held_until_purge_bytes
                            .saturating_add(item.allocated_size);
                    } // End of if frees_nothing_until_purge.

                    StepOutcome::done(None)
                }
                Err(error) => StepOutcome::failed_with(error.to_message(), None),
            } // End of match quarantine.
        } // End of block 'done.
    } // End of fn quarantine_one.

    /// Starts the quarantine session once; the message when it is unavailable.
    fn start_quarantine(&mut self, plan: &ConfirmedPlan, run: &mut RunState) -> Option<Message> {
        match &run.quarantine {
            QuarantineState::Started => None,
            QuarantineState::Unavailable(message) => Some(message.clone()),
            QuarantineState::NotStarted => match self.deps.quarantine.begin(plan) {
                Ok(_) => {
                    run.quarantine = QuarantineState::Started;
                    None
                }
                Err(error) => {
                    let message: Message = error.to_message();

                    run.quarantine = QuarantineState::Unavailable(message.clone());
                    Some(message)
                }
            },
        } // End of match quarantine.
    } // End of fn start_quarantine.

    /// One OS mechanism item: unelevated through the runner, or one elevated request.
    fn process_mechanism(
        &mut self,
        plan: &ConfirmedPlan,
        item: &PlanItem,
        run: &mut RunState,
    ) -> Result<(), Halt> {
        let step: StepOutcome = match recheck_mechanism(self.deps.exclusions, item) {
            Some(reason) => StepOutcome::skipped(reason),
            None => self.run_mechanism(plan, item, run)?,
        }; // End of match recheck_mechanism.

        self.record(plan, item, None, step, run)
    } // End of fn process_mechanism.

    /// Runs the mechanism of a re-checked item.
    fn run_mechanism(
        &mut self,
        plan: &ConfirmedPlan,
        item: &PlanItem,
        run: &mut RunState,
    ) -> Result<StepOutcome, Cancelled> {
        let Some((command, needs_admin)) = mechanism_of(item) else {
            return Ok(StepOutcome::failed_with(
                Message::new("execute-error-report-only"),
                None,
            ));
        }; // End of let-else mechanism_of.

        if needs_admin {
            let request = mechanism_request(plan.hash(), item.id, command);

            self.announce(command.program, vec![item.id], run);
            run_elevated(self.deps.elevation, &request, self.deps.cancel)
        } else {
            run_unelevated(self.deps.runner, command, self.deps.cancel)
        } // End of if needs_admin.
    } // End of fn run_mechanism.

    /// Every not-yet-handled admin Disk Cleanup item as one elevated operation.
    fn process_disk_cleanup(
        &mut self,
        plan: &ConfirmedPlan,
        selected: &[&PlanItem],
        run: &mut RunState,
    ) -> Result<(), Halt> {
        let mut ready: Vec<&PlanItem> = Vec::new();

        for item in selected.iter().copied() {
            let is_pending = is_disk_cleanup(item) && !run.handled.contains(&item.id);

            if !is_pending {
                continue;
            } // End of if not is_pending.

            match recheck_mechanism(self.deps.exclusions, item) {
                Some(reason) => self.record(plan, item, None, StepOutcome::skipped(reason), run)?,
                None => ready.push(item),
            } // End of match recheck_mechanism.
        } // End of for item.

        let has_ready = !ready.is_empty();

        if !has_ready {
            return Ok(());
        } // End of if not has_ready.

        let step: StepOutcome = self.run_disk_cleanup(plan, &ready, run)?;

        for item in ready {
            self.record(plan, item, None, step.clone(), run)?;
        } // End of for item.

        Ok(())
    } // End of fn process_disk_cleanup.

    /// Sends the grouped Disk Cleanup request (after showing why).
    fn run_disk_cleanup(
        &mut self,
        plan: &ConfirmedPlan,
        ready: &[&PlanItem],
        run: &mut RunState,
    ) -> Result<StepOutcome, Cancelled> {
        match disk_cleanup_request(&self.disk_cleanup, plan.hash(), ready) {
            Ok(request) => {
                let items: Vec<ItemId> = ready.iter().map(|item| item.id).collect();

                self.announce(SystemProgram::Cleanmgr, items, run);
                run_elevated(self.deps.elevation, &request, self.deps.cancel)
            }
            Err(message) => Ok(StepOutcome::failed_with(message, None)),
        } // End of match disk_cleanup_request.
    } // End of fn run_disk_cleanup.

    /// Shows and records the reason for one elevated operation.
    fn announce(&mut self, program: SystemProgram, items: Vec<ItemId>, run: &mut RunState) {
        let reason: Message = elevation_reason(program, items.len());
        let record = ElevationRecord {
            items,
            program,
            reason,
        };

        self.deps.notice.before_elevation(&record);
        run.elevations.push(record);
    } // End of fn announce.

    /// Audits one item's outcome and keeps its result; an audit failure keeps the result (the
    /// side effect already happened, with no audit sequence) and halts the run.
    fn record(
        &mut self,
        plan: &ConfirmedPlan,
        item: &PlanItem,
        identity: Option<&FileIdentityInfo>,
        step: StepOutcome,
        run: &mut RunState,
    ) -> Result<(), Halt> {
        let appended: Result<Option<u64>, AuditError> =
            match audit_event(plan, item, identity, &step) {
                Some(event) => {
                    let time: FileTime = (self.deps.clock)();

                    self.deps
                        .audit
                        .append(event, time)
                        .map(|receipt| Some(receipt.seq))
                }
                None => Ok(None),
            }; // End of match audit_event.
        let audit_seq: Option<u64> = appended.as_ref().ok().copied().flatten();

        run.handled.insert(item.id);
        run.results.push(ActionResult {
            item: item.id,
            outcome: step.outcome,
            audit_seq,
        });
        appended.map(|_| ()).map_err(Halt::Audit)
    } // End of fn record.

    /// Commits a started quarantine session; a failure becomes a Limitation (the journal
    /// offers resume or roll back at the next start).
    fn commit_quarantine(&mut self, run: &mut RunState) {
        let is_started = matches!(run.quarantine, QuarantineState::Started);

        if !is_started {
            return;
        } // End of if not is_started.

        if let Err(error) = self.deps.quarantine.commit() {
            let what = Message::new("execute-limitation-quarantine-commit");

            run.limitations.push(Limitation::new(
                what,
                error.to_message(),
                LimitationSeverity::Partial,
            ));
        } // End of if let Err commit.
    } // End of fn commit_quarantine.

    /// The summary of a finished run.
    fn summary(
        &self,
        plan: &ConfirmedPlan,
        mut run: RunState,
        measurements: Vec<super::VolumeMeasurement>,
    ) -> ExecutionSummary {
        let has_held_bytes = run.held_until_purge_bytes > 0;

        if has_held_bytes {
            run.limitations
                .push(held_limitation(run.held_until_purge_bytes));
        } // End of if has_held_bytes.

        run.results.sort_by_key(|result| result.item);

        ExecutionSummary {
            plan_id: plan.plan().id.clone(),
            plan_hash: plan.hash(),
            results: run.results,
            measurements,
            limitations: run.limitations,
            held_until_purge_bytes: run.held_until_purge_bytes,
            elevations: run.elevations,
            audit_head: self.deps.audit.head(),
        }
    } // End of fn summary.

    /// The guards over the current dependencies.
    fn guards(&self) -> GuardDeps<'_> {
        GuardDeps {
            identity: self.deps.identity,
            in_use: self.deps.in_use,
            volume: self.deps.volume,
            exclusions: self.deps.exclusions,
            protected: self.deps.protected,
            cancel: self.deps.cancel,
        }
    } // End of fn guards.
} // End of impl Executor.

/// The audit record of one item, or `None` for a report-only line (no action exists).
fn audit_event(
    plan: &ConfirmedPlan,
    item: &PlanItem,
    identity: Option<&FileIdentityInfo>,
    step: &StepOutcome,
) -> Option<AuditEvent> {
    let action: AuditAction = audit_action(&item.action)?;
    let path = identity.map_or_else(|| item.path.clone(), |info| info.final_path.clone());
    let file_key = identity.map(|info| info.key).or(item.file_key);
    let command = mechanism_of(item).map(|(command, _)| command.clone());

    Some(AuditEvent {
        action,
        outcome: audit_outcome(step),
        plan_hash: Some(plan.hash()),
        item: Some(item.id),
        rule: Some(item.rule.clone()),
        path,
        file_key,
        bytes: item.allocated_size,
        command,
        code: step.code,
    })
} // End of fn audit_event.

/// The audited action of a plan action.
fn audit_action(action: &PlanAction) -> Option<AuditAction> {
    match action {
        PlanAction::Recycle => Some(AuditAction::Recycle),
        PlanAction::Quarantine => Some(AuditAction::Quarantine),
        PlanAction::PermanentDelete => Some(AuditAction::PermanentDelete),
        PlanAction::OsMechanism { .. } => Some(AuditAction::OsMechanism),
        PlanAction::ReportOnly => None,
    } // End of match action.
} // End of fn audit_action.

/// The audited outcome of a step.
fn audit_outcome(step: &StepOutcome) -> AuditOutcome {
    match step.outcome {
        super::ActionOutcome::Done => AuditOutcome::Done,
        super::ActionOutcome::Skipped { .. } => AuditOutcome::Skipped,
        super::ActionOutcome::Failed { .. } => AuditOutcome::Failed,
    } // End of match outcome.
} // End of fn audit_outcome.

/// The Limitation of a run cancelled before its last item.
fn cancelled_limitation(selected: usize, run: &RunState) -> Limitation {
    let remaining: usize = selected.saturating_sub(run.handled.len());
    let count: u64 = u64::try_from(remaining).unwrap_or(u64::MAX);
    let what = Message::new("execute-limitation-cancelled").with_arg("remaining", count);
    let why = Message::new("execute-limitation-cancelled-why");

    Limitation::new(what, why, LimitationSeverity::Partial)
} // End of fn cancelled_limitation.

/// The Limitation of a run halted because the audit log refused a record.
fn audit_halted_limitation(selected: usize, run: &RunState, error: &AuditError) -> Limitation {
    let remaining: usize = selected.saturating_sub(run.handled.len());
    let count: u64 = u64::try_from(remaining).unwrap_or(u64::MAX);
    let what = Message::new("execute-limitation-audit-halted").with_arg("remaining", count);
    let why: Message = error.to_message();

    Limitation::new(what, why, LimitationSeverity::Partial)
} // End of fn audit_halted_limitation.

/// The Limitation stating that same-volume quarantine frees nothing until purge (rule 6).
fn held_limitation(bytes: u64) -> Limitation {
    let what = Message::new("execute-limitation-held-until-purge").with_arg("bytes", bytes);
    let why = Message::new("execute-limitation-held-until-purge-why");
    let how = Message::new("execute-limitation-held-until-purge-how");

    Limitation::new(what, why, LimitationSeverity::Info).with_how_to_enable(how)
} // End of fn held_limitation.

#[cfg(test)]
mod tests;
