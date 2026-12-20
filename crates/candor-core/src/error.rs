//! The crate-level error.
//!
//! Each storage or resources module may define its own error enum next to its code; this
//! enum covers the failures every part of the core shares. Errors carry context (operation,
//! path or file key, OS code and source) through [`candor_os::OsError`].

use candor_os::{Cancelled, Message, OsError, ToMessage};
use candor_rules::RuleSetError;

use crate::audit::AuditError;
use crate::care::CareError;
use crate::cleaning::PlanError;
use crate::elevation::ProtocolError;
use crate::execute::ExecuteError;
use crate::history::HistoryError;
use crate::privacy::PrivacyError;
use crate::quarantine::QuarantineError;
use crate::recovery::RecoveryError;
use crate::report::ReportError;
use crate::schedule::ScheduleError;
use crate::storage::tree::TreeError;

/// A failure in core logic.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CoreError {
    /// An OS operation failed.
    #[error(transparent)]
    Os(#[from] OsError),
    /// The caller cancelled the operation.
    #[error("operation cancelled")]
    Cancelled,
    /// The scan tree refused an entry.
    #[error(transparent)]
    Tree(#[from] TreeError),
    /// A configuration value is out of range or inconsistent.
    #[error("invalid configuration value {field}: {reason}")]
    InvalidConfig {
        /// The configuration key.
        field: &'static str,
        /// Why the value was refused.
        reason: String,
    },
    /// A worker thread panicked; this is a bug, reported as such instead of crashing.
    #[error("worker thread {worker} stopped unexpectedly")]
    WorkerFailed {
        /// The worker's name.
        worker: String,
    },
    /// A rule file was refused.
    #[error(transparent)]
    Rules(#[from] RuleSetError),
    /// Plan building or confirmation failed.
    #[error(transparent)]
    Plan(#[from] PlanError),
    /// The executor stopped.
    #[error(transparent)]
    Execute(#[from] ExecuteError),
    /// The quarantine store failed.
    #[error(transparent)]
    Quarantine(#[from] QuarantineError),
    /// The audit log failed.
    #[error(transparent)]
    Audit(#[from] AuditError),
    /// The history database failed.
    #[error(transparent)]
    History(#[from] HistoryError),
    /// A report could not be rendered.
    #[error(transparent)]
    Report(#[from] ReportError),
    /// The elevated exchange failed.
    #[error(transparent)]
    Elevation(#[from] ProtocolError),
    /// A care plan (startup, software or maintenance change) failed.
    #[error(transparent)]
    Care(#[from] CareError),
    /// A file recovery (part H.2) failed.
    #[error(transparent)]
    Recovery(#[from] RecoveryError),
    /// A scheduling failure (Phase 5).
    #[error(transparent)]
    Schedule(#[from] ScheduleError),
    /// A privacy-cleaning failure (part G).
    #[error(transparent)]
    Privacy(#[from] PrivacyError),
} // End of enum CoreError.

impl ToMessage for CoreError {
    fn to_message(&self) -> Message {
        match self {
            Self::Os(error) => error.to_message(),
            Self::Cancelled => Message::new("error-cancelled"),
            Self::Tree(_) => Message::new("error-tree"),
            Self::InvalidConfig { field, .. } => {
                Message::new("error-invalid-config").with_arg("field", *field)
            }
            Self::WorkerFailed { worker } => {
                Message::new("error-worker-failed").with_arg("worker", worker.clone())
            }
            Self::Rules(_) => Message::new("error-rules"),
            Self::Plan(error) => error.to_message(),
            Self::Execute(error) => error.to_message(),
            Self::Quarantine(error) => error.to_message(),
            Self::Audit(error) => error.to_message(),
            Self::History(error) => error.to_message(),
            Self::Report(error) => error.to_message(),
            Self::Elevation(error) => error.to_message(),
            Self::Care(error) => error.to_message(),
            Self::Recovery(error) => error.to_message(),
            Self::Schedule(error) => error.to_message(),
            Self::Privacy(error) => error.to_message(),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for CoreError.

impl From<Cancelled> for CoreError {
    fn from(_cancelled: Cancelled) -> Self {
        Self::Cancelled
    } // End of fn from.
} // End of impl From<Cancelled> for CoreError.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::{OsErrorKind, OsOperation, OsTarget};

    #[test]
    fn os_error_converts_and_keeps_its_message() {
        let os = OsError::new(
            OsOperation::ListProcesses,
            OsTarget::System,
            OsErrorKind::Other,
        );
        let expected: String = os.to_string();
        let error: CoreError = os.into();

        assert_eq!(error.to_string(), expected);
    } // End of fn os_error_converts_and_keeps_its_message.

    #[test]
    fn cancelled_converts() {
        let error: CoreError = Cancelled.into();

        assert!(matches!(error, CoreError::Cancelled));
    } // End of fn cancelled_converts.
} // End of mod tests.
