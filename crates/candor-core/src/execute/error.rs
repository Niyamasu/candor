//! Errors that stop a whole run (one item's failure is an [`super::ActionOutcome::Failed`]).

use candor_os::{Message, OsError, ToMessage};

use crate::audit::AuditError;
use crate::cleaning::PlanError;
use crate::elevation::ProtocolError;
use crate::quarantine::QuarantineError;

/// A failure that stops the executor.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExecuteError {
    /// The plan or the guards could not be prepared.
    #[error(transparent)]
    Plan(#[from] PlanError),
    /// An OS query the whole run depends on failed.
    #[error(transparent)]
    Os(#[from] OsError),
    /// The quarantine session could not start or commit.
    #[error(transparent)]
    Quarantine(#[from] QuarantineError),
    /// The audit log refused a record; the run stops rather than act unrecorded.
    #[error(transparent)]
    Audit(#[from] AuditError),
    /// The elevated exchange failed.
    #[error(transparent)]
    Elevation(#[from] ProtocolError),
    /// The caller cancelled; finished items keep their results.
    #[error("cleanup cancelled")]
    Cancelled,
} // End of enum ExecuteError.

impl ToMessage for ExecuteError {
    fn to_message(&self) -> Message {
        match self {
            Self::Plan(error) => error.to_message(),
            Self::Os(error) => error.to_message(),
            Self::Quarantine(error) => error.to_message(),
            Self::Audit(error) => error.to_message(),
            Self::Elevation(error) => error.to_message(),
            Self::Cancelled => Message::new("execute-error-cancelled"),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for ExecuteError.
