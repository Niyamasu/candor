//! Quarantine, restore (undo, H.1) and purge.
//!
//! One store per volume, `<root>\.candor-quarantine\<session>\`, hidden, readable only by the
//! user and SYSTEM. Moving in is a same-volume rename, so **items quarantined on the same disk
//! free no space until the quarantine is purged** (spec rule 6). Each session has one
//! write-ahead journal that is also its manifest (`manifest.jsonl`): `intent`, then per item
//! `moving` and `moved`, then `committed`; every record is flushed and synced before the next
//! step, so an interrupted session can be resumed or rolled back ([`recovery`]).
//!
//! - [`store::QuarantineStore`] implements the executor's
//!   [`crate::execute::routes::QuarantineRoute`].
//! - [`restore::restore`] and [`restore::restore_as_copy`] put items back and verify them.
//! - [`purge::plan_purge`], [`purge::ConfirmedPurge`] and [`purge::purge`] delete permanently,
//!   only after their own confirmation; [`purge::retention_offers`] lists old sessions.
//! - [`recovery::unfinished_sessions`], [`recovery::resume`] and [`recovery::roll_back`]
//!   finish or undo a session a crash interrupted.

pub mod content;
pub mod entry;
pub mod error;
pub mod io;
pub mod journal;
pub mod layout;
pub mod purge;
pub mod recovery;
pub mod restore;
pub mod state;
pub mod store;

pub use content::{DigestKind, FileDigest, ItemDigest};
pub use entry::{QuarantineEntry, SessionId};
pub use error::QuarantineError;
pub use io::{Clock, FixedClock, QuarantineIo, SystemClock};
pub use journal::{
    Checkpoint, FsJournal, IntentItem, IntentRecord, JournalObserver, JournalRecord, JournalStore,
    MemoryJournal, NoObserver, RestoreMode,
};
pub use layout::{STORE_DIR_NAME, Session, list_sessions, store_root};
pub use purge::{
    ConfirmedPurge, PurgeHash, PurgeLine, PurgePlan, PurgeSummary, RETENTION_DAYS, RetentionOffer,
    plan_purge, purge, retention_offers,
};
pub use recovery::{
    RecoveryNote, RecoveryReport, ResumeCheck, resume, roll_back, unfinished_sessions,
};
pub use restore::{RestoreOutcome, RestoreReport, RestoredItem, restore, restore_as_copy};
pub use state::{ItemState, Prepared, SessionPhase, SessionState};
pub use store::QuarantineStore;

/// The message id of the rule-6 sentence every front end shows next to quarantine sizes.
pub const FREES_NOTHING_UNTIL_PURGE_ID: &str = "quarantine-frees-nothing-until-purge";
