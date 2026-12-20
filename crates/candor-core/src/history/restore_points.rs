//! The `restore_points` table: each restore-point attempt and its outcome, read back for the
//! "at most one per 24 hours" offer.

use candor_os::FileTime;
use rusqlite::params;

use super::codec::ticks_to_column;
use super::store::sqlite_error;
use super::{HistoryError, HistoryStore};
use crate::care::RestorePointOutcome;
use crate::cleaning::PlanHash;

impl HistoryStore {
    /// Stores one restore-point attempt (created or refused by Windows) and returns its row id.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Encode`] for a value that cannot be stored and [`HistoryError::Sqlite`]
    /// when the insert fails.
    pub fn insert_restore_point_attempt(
        &mut self,
        attempted_at: FileTime,
        outcome: &RestorePointOutcome,
        plan_hash: Option<PlanHash>,
    ) -> Result<i64, HistoryError> {
        let attempted_ticks: i64 = ticks_to_column(attempted_at, "attempted_at")?;
        let outcome_json: String = serde_json::to_string(outcome)
            .map_err(|_| HistoryError::Encode { field: "outcome" })?;
        let hash_bytes: Option<Vec<u8>> = plan_hash.map(|hash| hash.0.to_vec());
        let connection = self.connection_mut();

        connection
            .execute(
                "INSERT INTO restore_points (attempted_at, outcome_json, plan_hash) \
                 VALUES (?1, ?2, ?3)",
                params![attempted_ticks, outcome_json, hash_bytes],
            )
            .map_err(sqlite_error("insert restore point attempt"))?;

        let id: i64 = connection.last_insert_rowid();

        Ok(id)
    } // End of fn insert_restore_point_attempt.

    /// When the latest restore-point attempt happened, or `None` when there was none.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Sqlite`] when the query fails and [`HistoryError::Corrupt`] for a
    /// negative stored time.
    pub fn last_restore_point_attempt(&self) -> Result<Option<FileTime>, HistoryError> {
        let latest: Option<i64> = self
            .connection()
            .query_row("SELECT MAX(attempted_at) FROM restore_points", [], |row| {
                row.get(0)
            })
            .map_err(sqlite_error("last restore point attempt"))?;

        latest
            .map(|ticks| {
                u64::try_from(ticks)
                    .map(FileTime)
                    .map_err(|_| HistoryError::Corrupt { id: 0 })
            })
            .transpose()
    } // End of fn last_restore_point_attempt.
} // End of impl HistoryStore.
