//! The executor: runs a [`crate::cleaning::ConfirmedPlan`] and nothing else.
//!
//! Right before each side effect it re-checks the item: the exclusion list, the protected-path
//! policy on the final path resolved by handle, the file key and size against the plan, files
//! in use (skipped, never closed) and cloud placeholders (never hydrated). It routes each item
//! to the Recycle Bin, the quarantine ([`routes::QuarantineRoute`]), permanent deletion (only
//! when the user chose it separately) or an OS mechanism (through `candor-elevated` when it
//! needs admin), records one audit event per action, and measures free space before and after
//! on every touched volume (spec rule 10).

pub mod advanced;
pub mod error;
pub mod executor;
pub mod measure;
pub mod results;
pub mod routes;

mod catalogue_seam;
mod guards;
mod mechanism;
mod removal;
mod step;
mod volumes;

pub use advanced::{
    AnalysisDeps, DismAnalysis, MechanismAnalysis, ReclaimEstimate, analyze_mechanism,
    parse_dism_analysis,
};
pub use error::ExecuteError;
pub use executor::{ElevationNotice, Executor, ExecutorDeps};
pub use measure::VolumeMeasurement;
pub use results::{ActionOutcome, ActionResult, ElevationRecord, ExecutionSummary};
pub use routes::{QuarantineReceipt, QuarantineRoute, VerifiedItem};
