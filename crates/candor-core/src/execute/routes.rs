//! The seam between the executor and the quarantine store.

use std::path::PathBuf;

use candor_os::FileIdentityInfo;

use crate::cleaning::{ConfirmedPlan, PlanItem};
use crate::quarantine::{QuarantineEntry, QuarantineError, SessionId};

/// A plan item that passed every re-check right before its side effect.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedItem<'a> {
    /// The confirmed plan line.
    pub item: &'a PlanItem,
    /// The identity read by handle just now; its key equals the plan's.
    pub identity: &'a FileIdentityInfo,
} // End of struct VerifiedItem.

/// What quarantining one item produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineReceipt {
    /// The manifest line written.
    pub entry: QuarantineEntry,
    /// True when the store is on the item's volume, so nothing is freed until purge.
    pub frees_nothing_until_purge: bool,
} // End of struct QuarantineReceipt.

/// Moves verified items into a quarantine session (implemented by the quarantine store).
pub trait QuarantineRoute {
    /// Starts a session for `plan` (writes the `intent` record).
    ///
    /// # Errors
    ///
    /// [`QuarantineError`] when the store or journal cannot be created.
    fn begin(&mut self, plan: &ConfirmedPlan) -> Result<SessionId, QuarantineError>;

    /// Quarantines one item (`moving`, rename written through, `moved`).
    ///
    /// # Errors
    ///
    /// [`QuarantineError`]; the item stays where it was or its journal state says where.
    fn quarantine(&mut self, item: &VerifiedItem<'_>)
    -> Result<QuarantineReceipt, QuarantineError>;

    /// Ends the session (writes `committed`).
    ///
    /// # Errors
    ///
    /// [`QuarantineError::Journal`].
    fn commit(&mut self) -> Result<(), QuarantineError>;

    /// The store folder of the current session, for reports.
    fn store_path(&self) -> Option<PathBuf>;
} // End of trait QuarantineRoute.
