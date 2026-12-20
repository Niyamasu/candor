//! The `scan_type_totals` table (schema versions 4 and 5): the per-extension totals of each
//! scan, read back for the file-type trends of the reports (PLAN.md Phase 5, "file-type trends
//! from history"). Version 5 adds the scope (the scanned target), so trends of different
//! targets never mix.

use candor_os::FileTime;
use rusqlite::{Transaction, params};

use crate::storage::aggregate::{SizeBasis, TypeTotal};

use super::store::{HistoryStore, insert_record, sqlite_error};
use super::{HistoryError, HistoryRecord};

/// One extension's totals in one scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTypeSample {
    /// The history row of the scan.
    pub history_id: i64,
    /// When the scan finished.
    pub scanned_at: FileTime,
    /// The lowercase extension without its dot; empty for files without one.
    pub type_key: String,
    /// Bytes charged on the basis the scan reported.
    pub bytes: u64,
    /// Files of this type.
    pub files: u64,
} // End of struct ScanTypeSample.

impl ScanTypeSample {
    /// The samples of one scan from its per-type totals (see
    /// [`crate::storage::aggregate::type_totals`]), charged on `basis`, in the order given.
    #[must_use]
    pub fn from_totals(
        history_id: i64,
        scanned_at: FileTime,
        totals: &[TypeTotal],
        basis: SizeBasis,
    ) -> Vec<Self> {
        totals
            .iter()
            .map(|total| Self {
                history_id,
                scanned_at,
                type_key: total.extension.clone(),
                bytes: charged(total, basis),
                files: total.files,
            })
            .collect()
    } // End of fn from_totals.
} // End of impl ScanTypeSample.

/// The bytes of `total` on `basis`.
fn charged(total: &TypeTotal, basis: SizeBasis) -> u64 {
    match basis {
        SizeBasis::Logical => total.logical,
        SizeBasis::Allocated => total.allocated,
    } // End of match basis.
} // End of fn charged.

impl HistoryStore {
    /// Stores the per-type totals of one scan in one transaction, with the empty scope (see
    /// [`HistoryStore::insert_scan_with_samples`] for a scoped scan).
    ///
    /// # Errors
    ///
    /// [`HistoryError::Encode`] for a value above `i64::MAX`, [`HistoryError::Sqlite`] when
    /// an insert fails.
    pub fn insert_type_samples(&mut self, samples: &[ScanTypeSample]) -> Result<(), HistoryError> {
        let transaction = self
            .connection_mut()
            .transaction()
            .map_err(sqlite_error("begin type samples"))?;

        insert_samples(&transaction, "", samples)?;
        transaction
            .commit()
            .map_err(sqlite_error("commit type samples"))
    } // End of fn insert_type_samples.

    /// Inserts the record of a finished scan and its per-type samples (each with the new
    /// record's id, `scope` and the record's finish time) in ONE transaction, so a crash leaves
    /// either both or neither. Returns the new record id.
    ///
    /// # Errors
    ///
    /// The errors of [`HistoryStore::insert`] and [`HistoryStore::insert_type_samples`].
    pub fn insert_scan_with_samples(
        &mut self,
        record: &HistoryRecord,
        scope: &str,
        totals: &[TypeTotal],
        basis: SizeBasis,
    ) -> Result<i64, HistoryError> {
        let transaction = self
            .connection_mut()
            .transaction()
            .map_err(sqlite_error("begin scan with samples"))?;
        let history_id: i64 = insert_record(&transaction, record)?;
        let samples: Vec<ScanTypeSample> =
            ScanTypeSample::from_totals(history_id, record.finished_at, totals, basis);

        insert_samples(&transaction, scope, &samples)?;
        transaction
            .commit()
            .map_err(sqlite_error("commit scan with samples"))?;
        Ok(history_id)
    } // End of fn insert_scan_with_samples.

    /// The type samples stored with `scope` whose scans finished from `from` to `to` (both
    /// included), oldest first.
    ///
    /// # Errors
    ///
    /// As [`HistoryStore::type_samples`].
    pub fn type_samples_in_scope(
        &self,
        scope: &str,
        from: FileTime,
        to: FileTime,
    ) -> Result<Vec<ScanTypeSample>, HistoryError> {
        self.select_samples(Some(scope), from, to)
    } // End of fn type_samples_in_scope.

    /// The type samples of scans that finished from `from` to `to` (both included), oldest
    /// first.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Sqlite`] when the query fails, [`HistoryError::Corrupt`] for a stored
    /// negative value.
    pub fn type_samples(
        &self,
        from: FileTime,
        to: FileTime,
    ) -> Result<Vec<ScanTypeSample>, HistoryError> {
        self.select_samples(None, from, to)
    } // End of fn type_samples.

    /// The samples from `from` to `to`, of every scope when `scope` is `None`.
    fn select_samples(
        &self,
        scope: Option<&str>,
        from: FileTime,
        to: FileTime,
    ) -> Result<Vec<ScanTypeSample>, HistoryError> {
        let from_stored: i64 = clamp_to_stored(from.0);
        let to_stored: i64 = clamp_to_stored(to.0);
        let mut statement = self
            .connection()
            .prepare(
                "SELECT id, history_id, scanned_at, type_key, bytes, files FROM scan_type_totals
                 WHERE scanned_at BETWEEN ?1 AND ?2 AND (?3 IS NULL OR scope = ?3)
                 ORDER BY scanned_at, type_key, id",
            )
            .map_err(sqlite_error("prepare type samples"))?;
        let rows = statement
            .query_map(params![from_stored, to_stored, scope], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .map_err(sqlite_error("query type samples"))?;
        let mut samples: Vec<ScanTypeSample> = Vec::new();

        for row in rows {
            let (id, history_id, scanned_at, type_key, bytes, files) =
                row.map_err(sqlite_error("read type sample"))?;

            samples.push(ScanTypeSample {
                history_id,
                scanned_at: FileTime(from_stored_value(scanned_at, id)?),
                type_key,
                bytes: from_stored_value(bytes, id)?,
                files: from_stored_value(files, id)?,
            });
        } // End of for row.

        Ok(samples)
    } // End of fn select_samples.
} // End of impl HistoryStore.

/// Inserts `samples` with `scope` inside `transaction`.
fn insert_samples(
    transaction: &Transaction<'_>,
    scope: &str,
    samples: &[ScanTypeSample],
) -> Result<(), HistoryError> {
    for sample in samples {
        let scanned_at: i64 = to_stored(sample.scanned_at.0, "scanned_at")?;
        let bytes: i64 = to_stored(sample.bytes, "bytes")?;
        let files: i64 = to_stored(sample.files, "files")?;

        transaction
            .execute(
                "INSERT INTO scan_type_totals (history_id, scanned_at, type_key, bytes, files, scope)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![sample.history_id, scanned_at, sample.type_key, bytes, files, scope],
            )
            .map_err(sqlite_error("insert type sample"))?;
    } // End of for sample.

    Ok(())
} // End of fn insert_samples.

/// `value` as a SQLite integer.
fn to_stored(value: u64, field: &'static str) -> Result<i64, HistoryError> {
    i64::try_from(value).map_err(|_| HistoryError::Encode { field })
} // End of fn to_stored.

/// `value` as a SQLite integer, clamped to `i64::MAX` (a query bound).
fn clamp_to_stored(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
} // End of fn clamp_to_stored.

/// A stored integer as `u64`; a negative value means the row is corrupt.
fn from_stored_value(value: i64, id: i64) -> Result<u64, HistoryError> {
    u64::try_from(value).map_err(|_| HistoryError::Corrupt { id })
} // End of fn from_stored_value.
