//! Conversion between [`HistoryRecord`] and its stored row.
//!
//! Scalar fields get their own columns (kind, times, counts, hashes as 32-byte blobs) so they
//! can be queried; lists (rule references, measurements, report paths, Limitations) are JSON
//! text. Report paths use the lossless wide-path form, so no path is altered by storage.

use std::path::PathBuf;

use candor_os::{FileTime, Limitation};
use serde::{Deserialize, Serialize};

use super::{HistoryError, HistoryKind, HistoryRecord};
use crate::audit::AuditHash;
use crate::cleaning::{PlanHash, RuleRef};
use crate::execute::VolumeMeasurement;

/// The columns read back, in [`StoredRow`] order.
pub(super) const COLUMNS: &str = "id, kind, started_at, finished_at, plan_hash, items_done, \
     rules_json, measurements_json, report_paths_json, audit_head, limitations_json";

/// A path in its lossless JSON form (string, or UTF-16 units when not valid Unicode).
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct StoredPath(#[serde(with = "crate::cleaning::wide_path")] PathBuf);

/// One row as SQLite holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StoredRow {
    /// The row id (ignored on insert).
    pub id: i64,
    /// The kind's kebab-case name.
    pub kind: String,
    /// Start time as FILETIME ticks.
    pub started_at: i64,
    /// End time as FILETIME ticks.
    pub finished_at: i64,
    /// The plan hash bytes.
    pub plan_hash: Option<Vec<u8>>,
    /// Items acted on.
    pub items_done: i64,
    /// JSON of the rule references.
    pub rules_json: String,
    /// JSON of the measurements.
    pub measurements_json: String,
    /// JSON of the report paths.
    pub report_paths_json: String,
    /// The audit head bytes.
    pub audit_head: Option<Vec<u8>>,
    /// JSON of the Limitations.
    pub limitations_json: String,
} // End of struct StoredRow.

/// Encodes `record` for storage.
///
/// # Errors
///
/// [`HistoryError::Encode`] naming the field that is out of range or not encodable.
pub(super) fn encode(record: &HistoryRecord) -> Result<StoredRow, HistoryError> {
    let stored_paths: Vec<StoredPath> = record
        .report_paths
        .iter()
        .map(|path| StoredPath(path.clone()))
        .collect();

    Ok(StoredRow {
        id: record.id,
        kind: kind_name(record.kind).to_owned(),
        started_at: ticks_to_column(record.started_at, "started_at")?,
        finished_at: ticks_to_column(record.finished_at, "finished_at")?,
        plan_hash: record.plan_hash.map(|hash| hash.0.to_vec()),
        items_done: i64::try_from(record.items_done).map_err(|_| HistoryError::Encode {
            field: "items_done",
        })?,
        rules_json: to_json(&record.rules, "rules")?,
        measurements_json: to_json(&record.measurements, "measurements")?,
        report_paths_json: to_json(&stored_paths, "report_paths")?,
        audit_head: record.audit_head.map(|hash| hash.0.to_vec()),
        limitations_json: to_json(&record.limitations, "limitations")?,
    })
} // End of fn encode.

/// Decodes a stored row.
///
/// # Errors
///
/// [`HistoryError::Corrupt`] with the row id when any column does not decode.
pub(super) fn decode(row: StoredRow) -> Result<HistoryRecord, HistoryError> {
    let id: i64 = row.id;

    decode_fields(row).ok_or(HistoryError::Corrupt { id })
} // End of fn decode.

/// Decodes every field; `None` on the first that does not decode.
fn decode_fields(row: StoredRow) -> Option<HistoryRecord> {
    let stored_paths: Vec<StoredPath> = serde_json::from_str(&row.report_paths_json).ok()?;
    let rules: Vec<RuleRef> = serde_json::from_str(&row.rules_json).ok()?;
    let measurements: Vec<VolumeMeasurement> = serde_json::from_str(&row.measurements_json).ok()?;
    let limitations: Vec<Limitation> = serde_json::from_str(&row.limitations_json).ok()?;
    let plan_hash: Option<PlanHash> = optional_hash(row.plan_hash)?.map(PlanHash);
    let audit_head: Option<AuditHash> = optional_hash(row.audit_head)?.map(AuditHash);

    Some(HistoryRecord {
        id: row.id,
        kind: kind_from_name(&row.kind)?,
        started_at: FileTime(u64::try_from(row.started_at).ok()?),
        finished_at: FileTime(u64::try_from(row.finished_at).ok()?),
        plan_hash,
        rules,
        items_done: u64::try_from(row.items_done).ok()?,
        measurements,
        report_paths: stored_paths.into_iter().map(|path| path.0).collect(),
        audit_head,
        limitations,
    })
} // End of fn decode_fields.

/// The stored name of a kind.
pub(super) fn kind_name(kind: HistoryKind) -> &'static str {
    match kind {
        HistoryKind::Scan => "scan",
        HistoryKind::ScheduledScan => "scheduled-scan",
        HistoryKind::Cleanup => "cleanup",
        HistoryKind::Restore => "restore",
        HistoryKind::Purge => "purge",
        HistoryKind::Recovery => "recovery",
        HistoryKind::CareChange => "care-change",
        HistoryKind::CareUndo => "care-undo",
        HistoryKind::Uninstall => "uninstall",
        HistoryKind::Maintenance => "maintenance",
        HistoryKind::RestorePoint => "restore-point",
        HistoryKind::FileRecovery => "file-recovery",
    } // End of match kind.
} // End of fn kind_name.

/// The kind with stored name `name`.
fn kind_from_name(name: &str) -> Option<HistoryKind> {
    match name {
        "scan" => Some(HistoryKind::Scan),
        "scheduled-scan" => Some(HistoryKind::ScheduledScan),
        "cleanup" => Some(HistoryKind::Cleanup),
        "restore" => Some(HistoryKind::Restore),
        "purge" => Some(HistoryKind::Purge),
        "recovery" => Some(HistoryKind::Recovery),
        "care-change" => Some(HistoryKind::CareChange),
        "care-undo" => Some(HistoryKind::CareUndo),
        "uninstall" => Some(HistoryKind::Uninstall),
        "maintenance" => Some(HistoryKind::Maintenance),
        "restore-point" => Some(HistoryKind::RestorePoint),
        "file-recovery" => Some(HistoryKind::FileRecovery),
        _ => None,
    } // End of match name.
} // End of fn kind_from_name.

/// FILETIME ticks as an SQLite integer.
///
/// # Errors
///
/// [`HistoryError::Encode`] for ticks above `i64::MAX` (after the year 30828).
pub(super) fn ticks_to_column(time: FileTime, field: &'static str) -> Result<i64, HistoryError> {
    i64::try_from(time.0).map_err(|_| HistoryError::Encode { field })
} // End of fn ticks_to_column.

/// Serializes `value` as JSON text.
fn to_json<T: Serialize>(value: &T, field: &'static str) -> Result<String, HistoryError> {
    serde_json::to_string(value).map_err(|_| HistoryError::Encode { field })
} // End of fn to_json.

/// `Some(None)` for a NULL column, `Some(Some(bytes))` for a 32-byte blob, `None` otherwise.
fn optional_hash(bytes: Option<Vec<u8>>) -> Option<Option<[u8; 32]>> {
    match bytes {
        None => Some(None),
        Some(blob) => <[u8; 32]>::try_from(blob).ok().map(Some),
    } // End of match bytes.
} // End of fn optional_hash.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_round_trips_through_its_name() {
        let kinds: [HistoryKind; 12] = [
            HistoryKind::Scan,
            HistoryKind::ScheduledScan,
            HistoryKind::Cleanup,
            HistoryKind::Restore,
            HistoryKind::Purge,
            HistoryKind::Recovery,
            HistoryKind::CareChange,
            HistoryKind::CareUndo,
            HistoryKind::Uninstall,
            HistoryKind::Maintenance,
            HistoryKind::RestorePoint,
            HistoryKind::FileRecovery,
        ];

        for kind in kinds {
            assert_eq!(kind_from_name(kind_name(kind)), Some(kind));
        } // End of for kind.
    } // End of fn every_kind_round_trips_through_its_name.

    #[test]
    fn short_hash_blob_is_corrupt_and_null_is_none() {
        assert_eq!(optional_hash(None), Some(None));
        assert_eq!(optional_hash(Some(vec![1, 2, 3])), None);
        assert_eq!(optional_hash(Some(vec![7; 32])), Some(Some([7; 32])));
    } // End of fn short_hash_blob_is_corrupt_and_null_is_none.

    #[test]
    fn time_beyond_i64_is_refused() {
        let result: Result<i64, HistoryError> = ticks_to_column(FileTime(u64::MAX), "started_at");

        assert!(matches!(
            result,
            Err(HistoryError::Encode {
                field: "started_at"
            })
        ));
    } // End of fn time_beyond_i64_is_refused.
} // End of mod tests.
