//! History (part I): every scan, cleanup, restore and purge, in SQLite with migrations.
//!
//! The audit log stays separate; each record keeps the audit head hash so a rebuilt chain is
//! detectable.
//!
//! - [`HistoryStore`]: opens (or creates) the database, runs the ordered migrations (one
//!   transaction each, after a backup copy of an older file), refuses a newer schema, and
//!   inserts, lists and reads [`HistoryRecord`]s.
//! - A [`HistoryKind::Cleanup`] or [`HistoryKind::Uninstall`] record is refused unless every
//!   volume has a before **and** an after free-space reading (rule 10).
//! - Phase 3 tables (schema version 3): `care_changes` (one row per care action, stored before
//!   the change with the exact previous value; [`changes`]), `free_space_samples` (volume,
//!   time, free, total; [`samples`]) and `restore_points` (each attempt and its outcome;
//!   [`restore_points`]).

pub mod changes;
mod codec;
mod migrations;
pub mod restore_points;
pub mod samples;
mod store;
pub mod type_samples;

use std::path::PathBuf;

use candor_os::{FileTime, Limitation, Message, ToMessage};
use serde::{Deserialize, Serialize};

use crate::audit::AuditHash;
use crate::cleaning::{PlanHash, RuleRef};
use crate::execute::VolumeMeasurement;

pub use migrations::HISTORY_SCHEMA_VERSION;
pub use store::{HistoryFilter, HistoryStore};
pub use type_samples::ScanTypeSample;

/// What a history record describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum HistoryKind {
    /// A storage scan.
    Scan,
    /// A scheduled scan (report only).
    ScheduledScan,
    /// An executed cleanup plan.
    Cleanup,
    /// A restore from quarantine.
    Restore,
    /// A quarantine purge.
    Purge,
    /// Resume or roll back of a quarantine session a crash interrupted.
    Recovery,
    /// An executed care plan of startup, service or task changes (part D).
    CareChange,
    /// An undo of recorded care changes (part D).
    CareUndo,
    /// An uninstall (part E); needs free space before and after.
    Uninstall,
    /// An Optimize-Volume or `chkdsk /scan` run (part F).
    Maintenance,
    /// A restore-point attempt before Advanced actions.
    RestorePoint,
    /// A file recovery (part H.2): files written from a recovery scan to another volume.
    FileRecovery,
} // End of enum HistoryKind.

/// One history row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryRecord {
    /// The row id (0 before insertion).
    pub id: i64,
    /// What happened.
    pub kind: HistoryKind,
    /// When it started.
    pub started_at: FileTime,
    /// When it ended.
    pub finished_at: FileTime,
    /// The confirmed plan's hash, for cleanups.
    pub plan_hash: Option<PlanHash>,
    /// The rules behind every removal (id and version).
    pub rules: Vec<RuleRef>,
    /// Items acted on.
    pub items_done: u64,
    /// Free space before and after per volume; every cleanup has both numbers (rule 10).
    pub measurements: Vec<VolumeMeasurement>,
    /// Report files written for this run.
    pub report_paths: Vec<PathBuf>,
    /// The audit head after the run.
    pub audit_head: Option<AuditHash>,
    /// What could not be done or measured.
    pub limitations: Vec<Limitation>,
} // End of struct HistoryRecord.

/// A failure of the history database.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HistoryError {
    /// SQLite refused an operation (the text names the operation and SQLite's reason).
    #[error("history database: {0}")]
    Sqlite(String),
    /// The database was written by a newer version.
    #[error("history schema {found} is newer than this version ({supported})")]
    NewerSchema {
        /// The version found.
        found: u32,
        /// The newest version this build knows.
        supported: u32,
    },
    /// A stored value could not be decoded.
    #[error("history record {id} is unreadable")]
    Corrupt {
        /// The row id.
        id: i64,
    },
    /// A cleanup record has no free-space measurement at all.
    #[error("a cleanup record needs free-space readings")]
    NoMeasurement,
    /// A cleanup record lacks the after reading of one volume.
    #[error("the cleanup record has no after reading for volume {volume:?}")]
    MissingAfterReading {
        /// The volume root of the incomplete measurement.
        volume: PathBuf,
    },
    /// The backup copy taken before a migration failed; nothing was migrated.
    #[error("history backup to {path:?} failed: {detail}")]
    Backup {
        /// The backup file that could not be written.
        path: PathBuf,
        /// The I/O error's description.
        detail: String,
    },
    /// A value of the record could not be stored (out of range or not encodable).
    #[error("history field {field} cannot be stored")]
    Encode {
        /// The field name.
        field: &'static str,
    },
} // End of enum HistoryError.

impl ToMessage for HistoryError {
    fn to_message(&self) -> Message {
        match self {
            Self::Sqlite(_) => Message::new("records-history-error-sqlite"),
            Self::NewerSchema { found, supported } => {
                Message::new("records-history-error-newer-schema")
                    .with_arg("found", *found)
                    .with_arg("supported", *supported)
            }
            Self::Corrupt { id } => {
                Message::new("records-history-error-corrupt").with_arg("id", *id)
            }
            Self::NoMeasurement => Message::new("records-history-error-no-measurement"),
            Self::MissingAfterReading { volume } => {
                let volume_text: String = volume.display().to_string();

                Message::new("records-history-error-missing-after").with_arg("volume", volume_text)
            }
            Self::Backup { path, .. } => {
                let path_text: String = path.display().to_string();

                Message::new("records-history-error-backup").with_arg("path", path_text)
            }
            Self::Encode { field } => {
                Message::new("records-history-error-encode").with_arg("field", *field)
            }
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for HistoryError.

/// Refuses a cleanup record without a before and after reading for every volume.
///
/// # Errors
///
/// [`HistoryError::NoMeasurement`] for a cleanup with no reading, and
/// [`HistoryError::MissingAfterReading`] naming the first volume without an after reading.
pub fn check_measurements(record: &HistoryRecord) -> Result<(), HistoryError> {
    'done: {
        let is_cleanup = matches!(record.kind, HistoryKind::Cleanup | HistoryKind::Uninstall);

        if !is_cleanup {
            break 'done Ok(());
        } // End of if not is_cleanup.

        let has_measurements = !record.measurements.is_empty();

        if !has_measurements {
            break 'done Err(HistoryError::NoMeasurement);
        } // End of if not has_measurements.

        let incomplete: Option<&VolumeMeasurement> = record
            .measurements
            .iter()
            .find(|measurement| measurement.after.is_none());

        match incomplete {
            None => Ok(()),
            Some(measurement) => Err(HistoryError::MissingAfterReading {
                volume: measurement.before.volume_root.clone(),
            }),
        } // End of match incomplete.
    } // End of block 'done.
} // End of fn check_measurements.
