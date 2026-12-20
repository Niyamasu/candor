//! The `free_space_samples` table: (volume id, time, free, total) stored by each scan and
//! scheduled report, read back for the free-space trend (PLAN.md F.1).

use candor_os::FileTime;
use rusqlite::params;

use super::HistoryError;
use super::store::{HistoryStore, sqlite_error};
use crate::disks::FreeSpaceSample;

impl HistoryStore {
    /// Stores one free-space sample and returns its row id.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Encode`] for a value above `i64::MAX`, [`HistoryError::Sqlite`] when
    /// the insert fails.
    pub fn insert_free_space_sample(
        &mut self,
        sample: &FreeSpaceSample,
    ) -> Result<i64, HistoryError> {
        let sampled_at: i64 = to_stored(sample.sampled_at.0, "sampled_at")?;
        let free_bytes: i64 = to_stored(sample.free_bytes, "free_bytes")?;
        let total_bytes: i64 = to_stored(sample.total_bytes, "total_bytes")?;

        self.connection()
            .execute(
                "INSERT INTO free_space_samples (volume_id, sampled_at, free_bytes, total_bytes)
                 VALUES (?1, ?2, ?3, ?4)",
                params![sample.volume_id, sampled_at, free_bytes, total_bytes],
            )
            .map_err(sqlite_error("insert free-space sample"))?;

        Ok(self.connection().last_insert_rowid())
    } // End of fn insert_free_space_sample.

    /// The samples of `volume_id` taken from `from` to `to` (both included), oldest first.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Sqlite`] when the query fails, [`HistoryError::Corrupt`] for a stored
    /// negative value.
    pub fn free_space_samples(
        &self,
        volume_id: &str,
        from: FileTime,
        to: FileTime,
    ) -> Result<Vec<FreeSpaceSample>, HistoryError> {
        let from_stored: i64 = clamp_to_stored(from.0);
        let to_stored: i64 = clamp_to_stored(to.0);
        let mut statement = self
            .connection()
            .prepare(
                "SELECT id, sampled_at, free_bytes, total_bytes FROM free_space_samples
                 WHERE volume_id = ?1 AND sampled_at BETWEEN ?2 AND ?3
                 ORDER BY sampled_at, id",
            )
            .map_err(sqlite_error("prepare free-space samples"))?;
        let rows = statement
            .query_map(params![volume_id, from_stored, to_stored], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(sqlite_error("query free-space samples"))?;
        let mut samples: Vec<FreeSpaceSample> = Vec::new();

        for row in rows {
            let (id, sampled_at, free_bytes, total_bytes) =
                row.map_err(sqlite_error("read free-space sample"))?;

            samples.push(FreeSpaceSample {
                volume_id: volume_id.to_owned(),
                sampled_at: FileTime(from_stored_value(sampled_at, id)?),
                free_bytes: from_stored_value(free_bytes, id)?,
                total_bytes: from_stored_value(total_bytes, id)?,
            });
        } // End of for row.

        Ok(samples)
    } // End of fn free_space_samples.
} // End of impl HistoryStore.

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
