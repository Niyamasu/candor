//! [`CareError`]: failures of care planning, confirmation and execution (parts D, E and F).

use candor_os::{Message, OsError, ToMessage};

use crate::audit::AuditError;
use crate::cleaning::{ItemId, PlanHash};
use crate::history::HistoryError;

/// A care-plan failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CareError {
    /// The presented hash is not the plan's hash: the plan changed after the dry run.
    #[error("plan hash mismatch: presented {presented}, actual {actual}")]
    HashMismatch {
        /// The hash the user confirmed.
        presented: PlanHash,
        /// The plan's hash now.
        actual: PlanHash,
    },
    /// A selected id is not in the plan.
    #[error("item {0:?} is not in the plan")]
    UnknownItem(ItemId),
    /// Two items share an id.
    #[error("item {0:?} appears twice")]
    DuplicateItem(ItemId),
    /// A Review or Advanced item was pre-selected.
    #[error("item {0:?} is pre-selected but not safe")]
    PreselectedNotSafe(ItemId),
    /// A restore point was accepted for a plan that did not offer one.
    #[error("no restore point was offered for this plan")]
    RestorePointNotOffered,
    /// The value changed since the plan was built or since Candor wrote it; nothing written.
    #[error("item {0:?} changed since it was read; not overwritten")]
    Drifted(ItemId),
    /// The plan could not be encoded for hashing.
    #[error("plan encoding failed: {0}")]
    Encode(String),
    /// An OS call failed.
    #[error(transparent)]
    Os(#[from] OsError),
    /// The history database refused a change record; the executor stops rather than change
    /// anything unrecorded.
    #[error(transparent)]
    History(#[from] HistoryError),
    /// The audit log refused a record; the executor stops rather than act unaudited.
    #[error(transparent)]
    Audit(#[from] AuditError),
} // End of enum CareError.

impl CareError {
    /// Wraps an encoding error.
    pub(crate) fn encode(error: serde_json::Error) -> Self {
        Self::Encode(error.to_string())
    } // End of fn encode.
} // End of impl CareError.

impl ToMessage for CareError {
    fn to_message(&self) -> Message {
        match self {
            Self::HashMismatch { .. } => Message::new("care-error-hash-mismatch"),
            Self::UnknownItem(item) => {
                Message::new("care-error-unknown-item").with_arg("item", item.0)
            }
            Self::DuplicateItem(item) => {
                Message::new("care-error-duplicate-item").with_arg("item", item.0)
            }
            Self::PreselectedNotSafe(item) => {
                Message::new("care-error-preselected").with_arg("item", item.0)
            }
            Self::RestorePointNotOffered => Message::new("care-error-restore-point-not-offered"),
            Self::Drifted(item) => Message::new("care-error-drifted").with_arg("item", item.0),
            Self::Encode(_) => Message::new("care-error-encode"),
            Self::Os(error) => error.to_message(),
            Self::History(error) => error.to_message(),
            Self::Audit(error) => error.to_message(),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for CareError.
