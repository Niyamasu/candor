//! The care executor's exchanges with the elevated helper: one typed request, one response,
//! and an [`OsCommandRunner`] adapter that runs a catalogue command through the helper.

use candor_os::{
    CancelToken, CommandOutput, Elevation, OsCommand, OsCommandRunner, OsError, OsErrorKind,
    OsOperation, OsTarget,
};

use crate::cleaning::{ItemId, PlanHash};
use crate::elevation::{
    ElevatedOperation, ElevatedOutcome, ElevatedRequest, PROTOCOL_VERSION, RefusalReason,
    decode_response, encode_request,
};

/// What an elevated write or run came back with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HelperAnswer {
    /// Done; the tool's exit code when one ran.
    Done {
        /// The exit code.
        exit_code: Option<i32>,
    },
    /// The helper refused before acting.
    Refused(RefusalReason),
    /// The helper could not start, the exchange broke, or the operation failed.
    Failed(Option<i32>),
} // End of enum HelperAnswer.

/// The request carrying `operation`.
pub(super) fn request(operation: ElevatedOperation) -> ElevatedRequest {
    ElevatedRequest {
        schema_version: PROTOCOL_VERSION,
        operation,
    }
} // End of fn request.

/// Sends `request` once and returns the helper's answer; a declined prompt, a broken pipe or a
/// protocol error is [`HelperAnswer::Failed`].
pub(super) fn ask(
    elevation: &dyn Elevation,
    request: &ElevatedRequest,
    cancel: &CancelToken,
) -> HelperAnswer {
    match exchange(elevation, request, cancel) {
        Ok(outcome) => answer_of(outcome),
        Err(os_code) => HelperAnswer::Failed(os_code),
    } // End of match exchange.
} // End of fn ask.

/// Encodes, runs the helper once and decodes; the error is the OS code, when there is one.
fn exchange(
    elevation: &dyn Elevation,
    request: &ElevatedRequest,
    cancel: &CancelToken,
) -> Result<ElevatedOutcome, Option<i32>> {
    let bytes: Vec<u8> = encode_request(request).map_err(|_| None)?;
    let answer: Vec<u8> = elevation
        .run_elevated(&bytes, cancel)
        .map_err(|error| error.code())?;
    let response = decode_response(&answer).map_err(|_| None)?;

    Ok(response.outcome)
} // End of fn exchange.

/// The answer of a decoded outcome.
fn answer_of(outcome: ElevatedOutcome) -> HelperAnswer {
    match outcome {
        ElevatedOutcome::Done { exit_code, .. } => HelperAnswer::Done { exit_code },
        ElevatedOutcome::Refused { reason } => HelperAnswer::Refused(reason),
        ElevatedOutcome::Failed { os_code } => HelperAnswer::Failed(os_code),
    } // End of match outcome.
} // End of fn answer_of.

/// Runs catalogue commands through the elevated helper as `RunOsMechanism` requests of one
/// plan item (used for the restore point).
pub(super) struct ElevatedRunner<'a> {
    /// The helper.
    pub(super) elevation: &'a dyn Elevation,
    /// The confirmed plan's hash.
    pub(super) plan_hash: PlanHash,
    /// The plan item the command runs for.
    pub(super) item: ItemId,
} // End of struct ElevatedRunner.

impl OsCommandRunner for ElevatedRunner<'_> {
    fn run(&self, command: &OsCommand, cancel: &CancelToken) -> Result<CommandOutput, OsError> {
        let operation = ElevatedOperation::RunOsMechanism {
            plan_hash: self.plan_hash,
            item: self.item,
            command: command.clone(),
        };
        let sent: ElevatedRequest = request(operation);
        let outcome: ElevatedOutcome =
            exchange(self.elevation, &sent, cancel).map_err(elevation_error)?;

        match outcome {
            ElevatedOutcome::Done { exit_code, stdout } => Ok(CommandOutput {
                exit_code: exit_code.unwrap_or_default(),
                stdout,
                stderr: Vec::new(),
            }),
            ElevatedOutcome::Refused { .. } => Err(elevation_failure(OsErrorKind::Unsupported)),
            ElevatedOutcome::Failed { os_code } => Err(elevation_error(os_code)),
        } // End of match outcome.
    } // End of fn run.
} // End of impl OsCommandRunner for ElevatedRunner.

/// An `Elevate` error carrying `os_code`, when there is one.
fn elevation_error(os_code: Option<i32>) -> OsError {
    let error: OsError = elevation_failure(OsErrorKind::Other);

    match os_code {
        Some(code) => error.with_code(code),
        None => error,
    } // End of match os_code.
} // End of fn elevation_error.

/// An `Elevate` error of `kind`.
fn elevation_failure(kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::Elevate, OsTarget::System, kind)
} // End of fn elevation_failure.
