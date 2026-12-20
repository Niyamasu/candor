//! Routes the Phase 4 recovery operations, which hold the pipe open (block reads, MFT
//! metadata) or need recovery-only parts (shadow copies), away from the one-shot handler.

use candor_core::elevation::handler::refusal;
use candor_core::elevation::{
    ElevatedOperation, ElevatedRequest, ElevatedResponse, RefusalReason, decode_request,
    encode_response,
};
use candor_os::ToMessage;
use candor_os_windows::pipe::PipeClient;

use crate::HelperExit;

/// The decoded request when `bytes` is a recovery operation.
#[must_use]
pub fn recovery_request(bytes: &[u8]) -> Option<ElevatedRequest> {
    let request: ElevatedRequest = decode_request(bytes).ok()?;
    let is_recovery = is_recovery_operation(&request.operation);

    is_recovery.then_some(request)
} // End of fn recovery_request.

/// True for the operations this module serves.
#[must_use]
pub fn is_recovery_operation(operation: &ElevatedOperation) -> bool {
    matches!(
        operation,
        ElevatedOperation::ServeBlockReads { .. }
            | ElevatedOperation::ListShadowCopies
            | ElevatedOperation::CopyFromShadowCopy { .. }
            | ElevatedOperation::ScanMft { .. }
    )
} // End of fn is_recovery_operation.

/// Serves one recovery request on `client`.
#[must_use]
pub fn serve(client: &PipeClient, request: &ElevatedRequest) -> HelperExit {
    match &request.operation {
        ElevatedOperation::ServeBlockReads { source } => crate::blocks::serve(client, source),
        ElevatedOperation::ListShadowCopies => crate::shadow::serve_list(client),
        ElevatedOperation::CopyFromShadowCopy {
            shadow_device,
            relative_path,
            destination,
        } => crate::shadow::serve_copy(client, shadow_device, relative_path, destination),
        ElevatedOperation::ScanMft { volume } => crate::mft_serve::serve(client, volume),
        _ => refuse(client, RefusalReason::UnknownOperation),
    } // End of match request.operation.
} // End of fn serve.

/// Sends a refusal and returns the exit.
#[must_use]
pub fn refuse(client: &PipeClient, reason: RefusalReason) -> HelperExit {
    send_response(client, &refusal(reason))
} // End of fn refuse.

/// Encodes and sends `answer` (the first frame of every recovery session).
#[must_use]
pub fn send_response(client: &PipeClient, answer: &ElevatedResponse) -> HelperExit {
    let sent = encode_response(answer)
        .map_err(|error| error.to_message())
        .and_then(|bytes| client.send(&bytes).map_err(|error| error.to_message()));

    match sent {
        Ok(()) => HelperExit::Answered,
        Err(_message) => HelperExit::Failed,
    } // End of match sent.
} // End of fn send_response.
