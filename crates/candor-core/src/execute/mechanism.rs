//! The OS-mechanism route: an OS tool run by absolute path with fixed arguments, through the
//! command runner when no admin is needed, or as one typed request to `candor-elevated`.

use candor_os::{
    CancelToken, Cancelled, Elevation, Message, OsCommand, OsCommandRunner, OsError, SystemProgram,
    ToMessage,
};

use super::catalogue_seam::DiskCleanupLookup;
use super::step::StepOutcome;
use crate::cleaning::{ItemId, PlanAction, PlanHash, PlanItem};
use crate::elevation::{
    ElevatedOperation, ElevatedOutcome, ElevatedRequest, ElevatedResponse, PROTOCOL_VERSION,
    ProtocolError, decode_response, encode_request,
};

/// The OS command of a mechanism item and whether it needs admin, or `None` for a file item.
pub(crate) fn mechanism_of(item: &PlanItem) -> Option<(&OsCommand, bool)> {
    match &item.action {
        PlanAction::OsMechanism {
            command,
            needs_admin,
            ..
        } => Some((command, *needs_admin)),
        PlanAction::Recycle
        | PlanAction::Quarantine
        | PlanAction::PermanentDelete
        | PlanAction::ReportOnly => None,
    } // End of match action.
} // End of fn mechanism_of.

/// True for an admin Disk Cleanup item; all of them run as one elevated operation.
pub(crate) fn is_disk_cleanup(item: &PlanItem) -> bool {
    mechanism_of(item).is_some_and(|(command, needs_admin)| {
        needs_admin && command.program == SystemProgram::Cleanmgr
    })
} // End of fn is_disk_cleanup.

/// Runs `command` unelevated through the runner.
///
/// # Errors
///
/// [`Cancelled`] when the runner was cancelled.
pub(crate) fn run_unelevated(
    runner: &dyn OsCommandRunner,
    command: &OsCommand,
    cancel: &CancelToken,
) -> Result<StepOutcome, Cancelled> {
    match runner.run(command, cancel) {
        Ok(output) => Ok(exit_outcome(output.exit_code)),
        Err(error) => failure_unless_cancelled(&error),
    } // End of match run.
} // End of fn run_unelevated.

/// Sends one request to the elevated helper and turns its response into an outcome.
///
/// # Errors
///
/// [`Cancelled`] when the exchange was cancelled.
pub(crate) fn run_elevated(
    elevation: &dyn Elevation,
    request: &ElevatedRequest,
    cancel: &CancelToken,
) -> Result<StepOutcome, Cancelled> {
    match exchange(elevation, request, cancel) {
        Ok(response) => Ok(response_outcome(&response)),
        Err(ExchangeError::Os(error)) => failure_unless_cancelled(&error),
        Err(ExchangeError::Protocol(error)) => {
            Ok(StepOutcome::failed_with(error.to_message(), None))
        }
    } // End of match exchange.
} // End of fn run_elevated.

/// Why an elevated exchange produced no response.
pub(crate) enum ExchangeError {
    /// The helper could not run or the pipe failed (or the user declined the prompt).
    Os(OsError),
    /// The request or response broke the protocol.
    Protocol(ProtocolError),
} // End of enum ExchangeError.

/// Encodes `request`, runs the helper once and decodes its response.
///
/// # Errors
///
/// [`ExchangeError`].
pub(crate) fn exchange(
    elevation: &dyn Elevation,
    request: &ElevatedRequest,
    cancel: &CancelToken,
) -> Result<ElevatedResponse, ExchangeError> {
    let bytes: Vec<u8> = encode_request(request).map_err(ExchangeError::Protocol)?;
    let answer: Vec<u8> = elevation
        .run_elevated(&bytes, cancel)
        .map_err(ExchangeError::Os)?;

    decode_response(&answer).map_err(ExchangeError::Protocol)
} // End of fn exchange.

/// The request for one admin mechanism item.
pub(crate) fn mechanism_request(
    plan_hash: PlanHash,
    item: ItemId,
    command: &OsCommand,
) -> ElevatedRequest {
    let operation = ElevatedOperation::RunOsMechanism {
        plan_hash,
        item,
        command: command.clone(),
    };

    ElevatedRequest {
        schema_version: PROTOCOL_VERSION,
        operation,
    }
} // End of fn mechanism_request.

/// The one Disk Cleanup request for every grouped item, or the message naming the first rule
/// with no known handler.
pub(crate) fn disk_cleanup_request(
    lookup: &DiskCleanupLookup,
    plan_hash: PlanHash,
    items: &[&PlanItem],
) -> Result<ElevatedRequest, Message> {
    let mut handlers: Vec<String> = Vec::with_capacity(items.len());

    for item in items {
        let Some(handler) = lookup.handler(&item.rule.rule_id) else {
            return Err(no_handler_message(&item.rule.rule_id));
        }; // End of let-else handler.
        let is_new = !handlers.iter().any(|known| known == handler);

        if is_new {
            handlers.push(handler.to_owned());
        } // End of if is_new.
    } // End of for item.

    let first: ItemId = items.first().map_or(ItemId(0), |item| item.id);
    let operation = ElevatedOperation::RunDiskCleanup {
        plan_hash,
        item: first,
        handlers,
        profile: lookup.profile(),
    };

    Ok(ElevatedRequest {
        schema_version: PROTOCOL_VERSION,
        operation,
    })
} // End of fn disk_cleanup_request.

/// The message for a rule with no Disk Cleanup handler in the catalogue.
fn no_handler_message(rule_id: &str) -> Message {
    Message::new("execute-error-no-disk-cleanup-handler").with_arg("rule", rule_id.to_owned())
} // End of fn no_handler_message.

/// The reason shown before the UAC prompt for `program` covering `items` items.
pub(crate) fn elevation_reason(program: SystemProgram, items: usize) -> Message {
    let count: u64 = u64::try_from(items).unwrap_or(u64::MAX);

    Message::new("execute-elevation-reason")
        .with_arg("program", program_selector(program))
        .with_arg("items", count)
} // End of fn elevation_reason.

/// The Fluent selector naming `program`.
pub(crate) fn program_selector(program: SystemProgram) -> &'static str {
    match program {
        SystemProgram::Dism => "dism",
        SystemProgram::Cleanmgr => "cleanmgr",
        SystemProgram::Vssadmin => "vssadmin",
        SystemProgram::Powercfg => "powercfg",
        SystemProgram::WindowsPowerShell => "powershell",
        _ => "other",
    } // End of match program.
} // End of fn program_selector.

/// Exit code 0 is done; any other code fails the item with the code.
fn exit_outcome(code: i32) -> StepOutcome {
    let is_success = code == 0;

    if is_success {
        StepOutcome::done(Some(code))
    } else {
        let message = Message::new("execute-error-exit-code").with_arg("code", i64::from(code));

        StepOutcome::failed_with(message, Some(code))
    } // End of if is_success.
} // End of fn exit_outcome.

/// The outcome of the helper's response.
fn response_outcome(response: &ElevatedResponse) -> StepOutcome {
    match &response.outcome {
        ElevatedOutcome::Done { exit_code, .. } => match exit_code {
            Some(code) => exit_outcome(*code),
            None => StepOutcome::done(None),
        },
        ElevatedOutcome::Refused { reason } => {
            let message: Message = ProtocolError::Refused(*reason).to_message();

            StepOutcome::failed_with(message, None)
        }
        ElevatedOutcome::Failed { os_code } => {
            let message = Message::new("execute-error-elevated-failed");

            StepOutcome::failed_with(message, *os_code)
        }
    } // End of match outcome.
} // End of fn response_outcome.

/// A cancelled run stops; any other failure fails the item.
fn failure_unless_cancelled(error: &OsError) -> Result<StepOutcome, Cancelled> {
    if error.is_cancelled() {
        Err(Cancelled)
    } else {
        Ok(StepOutcome::failed(error))
    } // End of if is_cancelled.
} // End of fn failure_unless_cancelled.
