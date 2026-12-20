//! All Candor logic, with no user interface and no OS calls.
//!
//! The core is synchronous and generic over the `candor-os` traits: the CLI and the GUI pass
//! the Windows implementations, tests pass the in-memory fakes from `candor-testkit`.
//!
//! - [`storage`]: the scan model ([`storage::tree::ScanTree`]), size accounting and the
//!   storage analyses (largest, old, duplicates, empty folders, broken shortcuts).
//! - [`resources`]: memory reconciliation, grouping processes into applications, the sampler
//!   and the "keeps growing" trend test.
//! - [`cleaning`]: rule matching, the cleanup plan, its hash, the dry run and confirmation.
//! - [`execute`]: the executor of a confirmed plan, its re-checks and free-space measurement.
//! - [`quarantine`]: the quarantine store, its journal and manifest, restore and purge.
//! - [`elevation`]: the request/response protocol of the one-shot elevated helper.
//! - [`audit`], [`history`] and [`report`]: the hash-chained audit log, the SQLite history and
//!   the JSON and Markdown reports (parts I and J).
//! - [`care`]: the care plan, its confirmation, change records and the restore-point offer
//!   shared by [`startup`] (part D), [`software`] (part E) and [`disks`] (part F).
//! - [`schedule`] (scheduled scans and plan-only scheduled cleaning), [`privacy`] (part G),
//!   [`data_location`] (portable or installed data folder) and [`storage::paging`] (the paged
//!   tree for the GUI): Phase 5.
//! - [`config`]: `config.toml` (schema version, unknown keys refused, `[schedule]` table).
//! - [`limitation`]: the [`Limitation`] value every "cannot" is reported as.
//! - [`error`]: the crate-level [`CoreError`].

#![forbid(unsafe_code)]

pub mod audit;
pub mod care;
pub mod cleaning;
pub mod config;
pub mod data_location;
pub mod disks;
pub mod elevation;
pub mod error;
pub mod execute;
pub mod history;
pub mod limitation;
pub mod logging;
pub mod privacy;
pub mod quarantine;
pub mod recovery;
pub mod report;
pub mod resources;
pub mod schedule;
pub mod software;
pub mod startup;
pub mod storage;

pub use error::CoreError;
pub use limitation::{Limitation, LimitationSeverity, Message, MessageArg};
