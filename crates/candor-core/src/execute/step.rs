//! The outcome of one routed action, before it is audited.

use candor_os::{Message, OsError, ToMessage};

use super::results::ActionOutcome;
use crate::cleaning::SkipReason;

/// One action's outcome plus the exit or OS code for the audit record.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct StepOutcome {
    /// Done, skipped or failed.
    pub outcome: ActionOutcome,
    /// The tool's exit code or the OS error code.
    pub code: Option<i32>,
} // End of struct StepOutcome.

impl StepOutcome {
    /// Completed, with the tool's exit code when one ran.
    pub(crate) fn done(code: Option<i32>) -> Self {
        Self {
            outcome: ActionOutcome::Done,
            code,
        }
    } // End of fn done.

    /// Left alone by a guard.
    pub(crate) fn skipped(reason: SkipReason) -> Self {
        Self {
            outcome: ActionOutcome::Skipped { reason },
            code: None,
        }
    } // End of fn skipped.

    /// Failed with an OS error.
    pub(crate) fn failed(error: &OsError) -> Self {
        Self {
            outcome: ActionOutcome::Failed {
                error: error.to_message(),
            },
            code: error.code(),
        }
    } // End of fn failed.

    /// Failed with a message and an optional code.
    pub(crate) fn failed_with(error: Message, code: Option<i32>) -> Self {
        Self {
            outcome: ActionOutcome::Failed { error },
            code,
        }
    } // End of fn failed_with.
} // End of impl StepOutcome.
