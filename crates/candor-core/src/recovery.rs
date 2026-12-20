//! Part H.2: recovery of files deleted by other means.
//!
//! Undo (part H.1, `quarantine` and `execute`) and recovery share no state: recovery never
//! reads the quarantine and undo never reads raw disks. Sources, in order: the Recycle Bin
//! ([`recycle`]), shadow copies (through the elevated helper), deleted file-system entries and
//! deep scan ([`scan`]). Every scan reads through a read-only [`candor_os::BlockSource`];
//! every found item is a [`model::RecoveryCandidate`] with a [`model::Condition`] and a
//! [`model::Verification`]. The limits panel ([`limits`]) is shown before every scan;
//! restoring follows a confirmed list ([`plan`], [`restore`]) and writes a report
//! ([`report`]) and an audit entry. [`harness`] measures recovery on test images.

pub mod condition;
pub mod error;
pub mod harness;
pub mod limits;
pub mod model;
pub mod pipe_source;
pub mod plan;
pub mod read;
pub mod recycle;
pub mod report;
pub mod restore;
pub mod scan;
pub mod verify;

pub use condition::{
    AllocationView, ClaimedClusters, DataForm, ExtentState, VolumeLayout, classify, extent_state,
    free_extents,
};
pub use error::{RecoveryError, RecoveryStep, RecoveryStructure};
pub use model::{
    CandidateData, CandidateId, CandidateNote, Condition, DataPiece, FsKind, PartialReason,
    PathState, RecoveredTimes, RecoveryCandidate, RecoverySource, UnrecoverableReason,
    Verification,
};
pub use scan::{
    CarveRegion, CarveScope, FsScan, RecoveryScan, RecoveryScanOptions, detect_file_system,
    scan_source,
};
