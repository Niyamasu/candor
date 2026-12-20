//! Applies one care item: guards first (nothing recorded when they refuse), then the `Pending`
//! record, the drift check, the change through its one route, the read-back and the final
//! status.

use candor_fs_parsers::startup_approved::{ApprovedState, decode};
use candor_os::{
    ApprovedSlot, CancelToken, OsCommand, OsError, OsErrorKind, ServiceStartConfig, StartupScope,
    TaskPath, TaskState, UninstallCommand, UninstallerExit,
};

use super::helper::{HelperAnswer, ask, request};
use super::records::{self, Measured};
use super::{CareDeps, CareOutcome, CareRefusal, ValueReaders};
use crate::audit::AuditOutcome;
use crate::care::confirm::ConfirmedCarePlan;
use crate::care::error::CareError;
use crate::care::plan::{CareAction, CareItem, CurrentValue, ElevationNeed};
use crate::care::record::ChangeStatus;
use crate::elevation::catalogue::is_allowed;
use crate::elevation::{ElevatedOperation, RefusalReason};

/// The MSI exit codes that mean success: 1641 (restart started) and 3010 (restart needed).
const MSI_SUCCESS_RESTART_CODES: [u32; 2] = [1641, 3010];

/// The outcome of one item and its change record, when one was stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ItemOutcome {
    /// What happened.
    pub(super) outcome: CareOutcome,
    /// The change record.
    pub(super) record: Option<i64>,
} // End of struct ItemOutcome.

impl ItemOutcome {
    /// An outcome decided before any record was stored.
    pub(super) fn unrecorded(outcome: CareOutcome) -> Self {
        Self {
            outcome,
            record: None,
        }
    } // End of fn unrecorded.
} // End of impl ItemOutcome.

/// What one write came back with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteResult {
    /// Written.
    Written,
    /// The helper found another value than expected; nothing written.
    Drifted,
    /// The OS refused.
    Failed(Option<i32>),
    /// Denied, and the helper is not available or not allowed.
    NeedsAdmin(Option<i32>),
    /// The helper refused before acting.
    Refused(RefusalReason),
} // End of enum WriteResult.

/// Context of one item's apply.
struct Apply<'p, 'd, 'a> {
    /// The item.
    item: &'p CareItem,
    /// The confirmed plan.
    plan: &'p ConfirmedCarePlan,
    /// The executor's dependencies.
    deps: &'d mut CareDeps<'a>,
    /// Stops a running tool.
    cancel: &'p CancelToken,
} // End of struct Apply.

/// Applies `item` through its one route.
///
/// # Errors
///
/// [`CareError::History`] or [`CareError::Audit`] when a record cannot be stored.
pub(super) fn apply_item(
    item: &CareItem,
    plan: &ConfirmedCarePlan,
    before: &Measured,
    deps: &mut CareDeps<'_>,
    cancel: &CancelToken,
) -> Result<ItemOutcome, CareError> {
    let refusal: Option<CareOutcome> = guard(item, before, deps);

    if let Some(outcome) = refusal {
        return Ok(ItemOutcome::unrecorded(outcome));
    } // End of if let outcome.

    let mut apply = Apply {
        item,
        plan,
        deps,
        cancel,
    };

    match &item.action {
        CareAction::StartupApproved { .. }
        | CareAction::ServiceStart { .. }
        | CareAction::TaskState { .. } => apply.reversible(),
        CareAction::Uninstall { command } => apply.uninstall(command),
        CareAction::OsMechanism { command } => apply.mechanism(command),
    } // End of match action.
} // End of fn apply_item.

/// The guard verdict of `item`, or `None` when it may run.
fn guard(item: &CareItem, before: &Measured, deps: &CareDeps<'_>) -> Option<CareOutcome> {
    let has_helper = deps.helper().is_some();
    let needs_helper = item.elevation == ElevationNeed::Always;

    match &item.action {
        CareAction::StartupApproved {
            slot,
            previous,
            new,
        } => approved_refusal(slot, previous.as_deref(), new.as_deref()).map(refused),
        CareAction::ServiceStart { .. } => (!has_helper).then_some(CareOutcome::NeedsAdmin),
        CareAction::TaskState { .. } => {
            (needs_helper && !has_helper).then_some(CareOutcome::NeedsAdmin)
        }
        CareAction::Uninstall { .. } => {
            let is_measured = matches!(before, Measured::Readings(_));

            (!is_measured).then_some(CareOutcome::NotMeasured)
        }
        CareAction::OsMechanism { command } => mechanism_refusal(command, has_helper),
    } // End of match action.
} // End of fn guard.

/// The refusal outcome of `reason`.
fn refused(reason: CareRefusal) -> CareOutcome {
    CareOutcome::Refused { reason }
} // End of fn refused.

/// Refuses machine-scope slots and values Candor cannot decode (absent values are fine).
fn approved_refusal(
    slot: &ApprovedSlot,
    previous: Option<&[u8]>,
    new: Option<&[u8]>,
) -> Option<CareRefusal> {
    let is_machine = slot.scope == StartupScope::Machine;
    let is_unknown = is_unknown_value(previous) || is_unknown_value(new);

    if is_machine {
        Some(CareRefusal::MachineScope)
    } else if is_unknown {
        Some(CareRefusal::UnknownApprovedValue)
    } else {
        None
    } // End of if is_machine.
} // End of fn approved_refusal.

/// True for a present value that does not decode as enabled or disabled.
fn is_unknown_value(value: Option<&[u8]>) -> bool {
    value.is_some_and(|bytes| decode(bytes) == ApprovedState::Unknown)
} // End of fn is_unknown_value.

/// Refuses commands outside the catalogue, then runs without the helper.
fn mechanism_refusal(command: &OsCommand, has_helper: bool) -> Option<CareOutcome> {
    let is_in_catalogue = is_allowed(command);

    if !is_in_catalogue {
        Some(refused(CareRefusal::NotInCatalogue))
    } else if !has_helper {
        Some(CareOutcome::NeedsAdmin)
    } else {
        None
    } // End of if not is_in_catalogue.
} // End of fn mechanism_refusal.

impl Apply<'_, '_, '_> {
    /// Startup approval, service start type or task state: record, drift check, write, read
    /// back, final status.
    fn reversible(&mut self) -> Result<ItemOutcome, CareError> {
        let record: i64 = records::insert_pending(self.deps, self.plan, self.item)?;
        let (status, outcome): (ChangeStatus, CareOutcome) = self.checked_write();

        records::finish(self.deps, record, status)?;
        Ok(ItemOutcome {
            outcome,
            record: Some(record),
        })
    } // End of fn reversible.

    /// Reads the current value, writes only when it is the expected previous value, then
    /// verifies the value written.
    fn checked_write(&self) -> (ChangeStatus, CareOutcome) {
        let action: &CareAction = &self.item.action;

        'done: {
            let current: CurrentValue = match self.read_current() {
                Some(Ok(current)) => current,
                Some(Err(error)) => break 'done failed(error.code()),
                None => break 'done failed(None),
            }; // End of match read_current.
            let is_expected = action.expects(&current);

            if !is_expected {
                break 'done (ChangeStatus::Drifted, CareOutcome::Drifted);
            } // End of if not is_expected.

            match self.write() {
                WriteResult::Written => {}
                WriteResult::Drifted => break 'done (ChangeStatus::Drifted, CareOutcome::Drifted),
                WriteResult::Failed(code) => break 'done failed(code),
                WriteResult::NeedsAdmin(code) => {
                    break 'done (
                        ChangeStatus::Failed { os_code: code },
                        CareOutcome::NeedsAdmin,
                    );
                }
                WriteResult::Refused(reason) => {
                    break 'done (
                        ChangeStatus::Failed { os_code: None },
                        refused(CareRefusal::Helper { reason }),
                    );
                }
            } // End of match write.

            self.verify()
        } // End of block 'done.
    } // End of fn checked_write.

    /// `Applied` when the value reads back as written, else not verified (the write was
    /// accepted, so the item may be changed).
    fn verify(&self) -> (ChangeStatus, CareOutcome) {
        match self.read_current() {
            Some(Ok(value)) if self.item.action.wrote(&value) => {
                (ChangeStatus::Applied, CareOutcome::Applied)
            }
            Some(Ok(_)) | None => not_verified(None),
            Some(Err(error)) => not_verified(error.code()),
        } // End of match read_current.
    } // End of fn verify.

    /// The value the action changes, read now; `None` for actions without a value.
    fn read_current(&self) -> Option<Result<CurrentValue, OsError>> {
        let readers = ValueReaders {
            startup: self.deps.startup,
            services: self.deps.services,
            tasks: self.deps.tasks,
        };

        readers.read(&self.item.action)
    } // End of fn read_current.

    /// Writes the new value through the action's one route.
    fn write(&self) -> WriteResult {
        match &self.item.action {
            CareAction::StartupApproved { slot, new, .. } => {
                written(self.deps.startup.write_approved(slot, new.as_deref()))
            }
            CareAction::ServiceStart {
                service,
                previous,
                new,
            } => self.write_service(service, *previous, *new),
            CareAction::TaskState {
                task,
                previous,
                new,
            } => self.write_task(task, *previous, *new),
            CareAction::Uninstall { .. } | CareAction::OsMechanism { .. } => {
                WriteResult::Failed(None)
            }
        } // End of match action.
    } // End of fn write.

    /// Service start types change only through the helper, which re-checks `previous`.
    fn write_service(
        &self,
        service: &candor_os::WideText,
        previous: ServiceStartConfig,
        new: ServiceStartConfig,
    ) -> WriteResult {
        let operation = ElevatedOperation::SetServiceStart {
            plan_hash: self.plan.hash(),
            item: self.item.id,
            service: service.clone(),
            expected: previous,
            new,
        };

        self.write_elevated(operation)
    } // End of fn write_service.

    /// Task states change directly; the helper only after access is denied, when the item
    /// allows it and the user allowed admin (or always, for items that need it).
    fn write_task(&self, task: &TaskPath, previous: TaskState, new: TaskState) -> WriteResult {
        let operation = ElevatedOperation::SetTaskState {
            plan_hash: self.plan.hash(),
            item: self.item.id,
            task: task.clone(),
            expected: previous,
            new,
        };

        'done: {
            let is_helper_only = self.item.elevation == ElevationNeed::Always;

            if is_helper_only {
                break 'done self.write_elevated(operation);
            } // End of if is_helper_only.

            let direct: Result<(), OsError> = self.deps.tasks.set_state(task, new);
            let denied_code: Option<Option<i32>> = denied(&direct);
            let may_elevate = self.item.elevation == ElevationNeed::OnAccessDenied;

            match (denied_code, may_elevate, self.deps.helper()) {
                (None, _, _) => written(direct),
                (Some(_), true, Some(_)) => self.write_elevated(operation),
                (Some(code), _, _) => WriteResult::NeedsAdmin(code),
            } // End of match denial.
        } // End of block 'done.
    } // End of fn write_task.

    /// Sends one write to the helper (the guard checked it is available).
    fn write_elevated(&self, operation: ElevatedOperation) -> WriteResult {
        let Some(elevation) = self.deps.helper() else {
            return WriteResult::NeedsAdmin(None);
        }; // End of let-else elevation.
        let sent = request(operation);

        match ask(elevation, &sent, self.cancel) {
            HelperAnswer::Done { .. } => WriteResult::Written,
            HelperAnswer::Refused(RefusalReason::Drifted) => WriteResult::Drifted,
            HelperAnswer::Refused(reason) => WriteResult::Refused(reason),
            HelperAnswer::Failed(code) => WriteResult::Failed(code),
        } // End of match ask.
    } // End of fn write_elevated.

    /// Starts the program's own uninstaller (free space was read before; the run reads it
    /// after) and records the result.
    fn uninstall(&mut self, command: &UninstallCommand) -> Result<ItemOutcome, CareError> {
        let record: i64 = records::insert_pending(self.deps, self.plan, self.item)?;
        let result: Result<UninstallerExit, OsError> =
            self.deps.software.run_uninstaller(command, self.cancel);
        let (status, outcome): (ChangeStatus, CareOutcome) = match result {
            Ok(exit) => uninstall_result(exit.exit_code),
            Err(error) => failed(error.code()),
        }; // End of match result.

        records::finish(self.deps, record, status)?;
        Ok(ItemOutcome {
            outcome,
            record: Some(record),
        })
    } // End of fn uninstall.

    /// Runs one catalogue command through the helper, records and audits it.
    fn mechanism(&mut self, command: &OsCommand) -> Result<ItemOutcome, CareError> {
        let record: i64 = records::insert_pending(self.deps, self.plan, self.item)?;
        let operation = ElevatedOperation::RunOsMechanism {
            plan_hash: self.plan.hash(),
            item: self.item.id,
            command: command.clone(),
        };
        let answer: HelperAnswer = match self.deps.helper() {
            Some(elevation) => ask(elevation, &request(operation), self.cancel),
            None => HelperAnswer::Failed(None),
        }; // End of match helper.
        let (status, outcome, code): (ChangeStatus, CareOutcome, Option<i32>) =
            mechanism_result(&answer);
        let audit_outcome: AuditOutcome = audit_outcome_of(status);

        records::audit_mechanism(
            self.deps,
            self.plan.hash(),
            self.item.id,
            command,
            audit_outcome,
            code,
        )?;
        records::finish(self.deps, record, status)?;
        Ok(ItemOutcome {
            outcome,
            record: Some(record),
        })
    } // End of fn mechanism.
} // End of impl Apply.

/// A failure status and outcome carrying `code`.
fn failed(code: Option<i32>) -> (ChangeStatus, CareOutcome) {
    (
        ChangeStatus::Failed { os_code: code },
        CareOutcome::Failed { os_code: code },
    )
} // End of fn failed.

/// A write the OS accepted whose new value could not be confirmed: the record stays
/// `Pending` so a later reconciliation settles it from the value then read.
fn not_verified(code: Option<i32>) -> (ChangeStatus, CareOutcome) {
    (
        ChangeStatus::Pending,
        CareOutcome::NotVerified { os_code: code },
    )
} // End of fn not_verified.

/// `Written`, or `Failed` with the OS code.
fn written(result: Result<(), OsError>) -> WriteResult {
    match result {
        Ok(()) => WriteResult::Written,
        Err(error) => WriteResult::Failed(error.code()),
    } // End of match result.
} // End of fn written.

/// The OS code of an access-denied (or needs-elevation) failure, `None` for anything else.
fn denied(result: &Result<(), OsError>) -> Option<Option<i32>> {
    match result {
        Err(error) if is_denial(error.kind()) => Some(error.code()),
        Ok(()) | Err(_) => None,
    } // End of match result.
} // End of fn denied.

/// True for the kinds a standard user gets for a system task.
fn is_denial(kind: OsErrorKind) -> bool {
    matches!(
        kind,
        OsErrorKind::AccessDenied | OsErrorKind::NeedsElevation
    )
} // End of fn is_denial.

/// Status and outcome of an uninstaller's exit code (0, 1641 and 3010 are success).
fn uninstall_result(exit_code: u32) -> (ChangeStatus, CareOutcome) {
    let is_success = exit_code == 0 || MSI_SUCCESS_RESTART_CODES.contains(&exit_code);
    // The exit code is a DWORD; its bits are kept as the stored i32 OS code.
    let os_code: i32 = i32::from_ne_bytes(exit_code.to_ne_bytes());

    if is_success {
        (
            ChangeStatus::Applied,
            CareOutcome::Completed {
                exit_code: i64::from(exit_code),
            },
        )
    } else {
        (
            ChangeStatus::Failed {
                os_code: Some(os_code),
            },
            CareOutcome::UninstallerFailed {
                exit_code: i64::from(exit_code),
            },
        )
    } // End of if is_success.
} // End of fn uninstall_result.

/// Status, outcome and audit code of a mechanism run (exit code 0 is success).
fn mechanism_result(answer: &HelperAnswer) -> (ChangeStatus, CareOutcome, Option<i32>) {
    match answer {
        HelperAnswer::Done { exit_code } => {
            let code: i32 = exit_code.unwrap_or_default();
            let is_success = code == 0;
            let (status, outcome): (ChangeStatus, CareOutcome) = if is_success {
                (
                    ChangeStatus::Applied,
                    CareOutcome::Completed {
                        exit_code: i64::from(code),
                    },
                )
            } else {
                (
                    ChangeStatus::Failed {
                        os_code: Some(code),
                    },
                    CareOutcome::ToolFailed {
                        exit_code: i64::from(code),
                    },
                )
            }; // End of if is_success.

            (status, outcome, Some(code))
        }
        HelperAnswer::Refused(reason) => (
            ChangeStatus::Failed { os_code: None },
            refused(CareRefusal::Helper { reason: *reason }),
            None,
        ),
        HelperAnswer::Failed(code) => {
            let (status, outcome): (ChangeStatus, CareOutcome) = failed(*code);

            (status, outcome, *code)
        }
    } // End of match answer.
} // End of fn mechanism_result.

/// The audit outcome of a final status.
fn audit_outcome_of(status: ChangeStatus) -> AuditOutcome {
    match status {
        ChangeStatus::Applied => AuditOutcome::Done,
        ChangeStatus::Drifted => AuditOutcome::Skipped,
        ChangeStatus::Pending | ChangeStatus::Failed { .. } | ChangeStatus::Undone => {
            AuditOutcome::Failed
        }
    } // End of match status.
} // End of fn audit_outcome_of.
