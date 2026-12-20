//! The `care_changes` table: one [`ChangeRecord`] per care action, inserted as `Pending` before
//! the change and updated after it (PLAN.md D.4 "History before change").
//!
//! The action and the status are stored as JSON through serde, so the exact previous and new
//! values (raw `StartupApproved` bytes, UTF-16 names, start type and delayed flag) read back
//! unchanged.

use candor_os::FileTime;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};

use super::codec::ticks_to_column;
use super::store::sqlite_error;
use super::{HistoryError, HistoryStore};
use crate::care::{CareAction, ChangeRecord, ChangeStatus};
use crate::cleaning::{ItemId, PlanHash};

/// Sets the status JSON and update time of change `id` through `connection` (a plain
/// connection or an open transaction).
fn set_status(
    connection: &Connection,
    id: i64,
    status_json: &str,
    updated_ticks: i64,
) -> Result<(), HistoryError> {
    let changed_rows: usize = connection
        .execute(
            "UPDATE care_changes SET status_json = ?1, updated_at = ?2 WHERE id = ?3",
            params![status_json, updated_ticks, id],
        )
        .map_err(sqlite_error("update change"))?;
    let is_missing = changed_rows == 0;

    if is_missing {
        return Err(HistoryError::Corrupt { id });
    } // End of if is_missing.

    Ok(())
} // End of fn set_status.

/// The columns read back, in [`read_row`] order.
const CHANGE_COLUMNS: &str = "id, plan_hash, item_id, title, action_json, status_json, \
                              recorded_at, updated_at, tool_version, undo_of";

/// One `care_changes` row as SQLite holds it.
struct StoredChange {
    /// The row id.
    id: i64,
    /// The plan hash blob.
    plan_hash: Vec<u8>,
    /// The item id.
    item_id: i64,
    /// The item title.
    title: String,
    /// The action as JSON.
    action_json: String,
    /// The status as JSON.
    status_json: String,
    /// First stored, in FILETIME ticks.
    recorded_at: i64,
    /// Last status change, in FILETIME ticks.
    updated_at: i64,
    /// The writing Candor version.
    tool_version: String,
    /// The undone record.
    undo_of: Option<i64>,
} // End of struct StoredChange.

impl HistoryStore {
    /// Stores `record` (its `id` is ignored) and returns the new row id. The care executor
    /// calls this with [`ChangeStatus::Pending`] before it changes anything.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Encode`] for a value that cannot be stored and [`HistoryError::Sqlite`]
    /// when the insert fails.
    pub fn insert_change(&mut self, record: &ChangeRecord) -> Result<i64, HistoryError> {
        let action_json: String = to_json(&record.action, "action")?;
        let status_json: String = to_json(&record.status, "status")?;
        let recorded_at: i64 = ticks_to_column(record.recorded_at, "recorded_at")?;
        let updated_at: i64 = ticks_to_column(record.updated_at, "updated_at")?;
        let item_id: i64 = i64::from(record.item.0);
        let plan_hash: &[u8] = &record.plan_hash.0;
        let connection = self.connection_mut();

        connection
            .execute(
                "INSERT INTO care_changes (plan_hash, item_id, title, action_json, status_json, \
                 recorded_at, updated_at, tool_version, undo_of) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    plan_hash,
                    item_id,
                    record.title,
                    action_json,
                    status_json,
                    recorded_at,
                    updated_at,
                    record.tool_version,
                    record.undo_of,
                ],
            )
            .map_err(sqlite_error("insert change"))?;

        let id: i64 = connection.last_insert_rowid();

        Ok(id)
    } // End of fn insert_change.

    /// Sets the status of change `id` and its update time.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Encode`] for a value that cannot be stored, [`HistoryError::Corrupt`]
    /// when no change has that id, and [`HistoryError::Sqlite`] when the update fails.
    pub fn update_change_status(
        &mut self,
        id: i64,
        status: ChangeStatus,
        updated_at: FileTime,
    ) -> Result<(), HistoryError> {
        let status_json: String = to_json(&status, "status")?;
        let updated_ticks: i64 = ticks_to_column(updated_at, "updated_at")?;

        set_status(self.connection_mut(), id, &status_json, updated_ticks)
    } // End of fn update_change_status.

    /// Sets the final status of change `id` and, when `undone` names the change an applied
    /// undo reversed, marks that one [`ChangeStatus::Undone`]: both updates in one
    /// transaction, so neither is stored without the other.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Encode`] for a value that cannot be stored, [`HistoryError::Corrupt`]
    /// when a change id is unknown (nothing is stored then), and [`HistoryError::Sqlite`] when
    /// the transaction fails.
    pub fn finish_change(
        &mut self,
        id: i64,
        status: ChangeStatus,
        undone: Option<i64>,
        updated_at: FileTime,
    ) -> Result<(), HistoryError> {
        let status_json: String = to_json(&status, "status")?;
        let undone_json: String = to_json(&ChangeStatus::Undone, "status")?;
        let updated_ticks: i64 = ticks_to_column(updated_at, "updated_at")?;
        let transaction: Transaction<'_> = self
            .connection_mut()
            .transaction()
            .map_err(sqlite_error("begin finish change"))?;

        set_status(&transaction, id, &status_json, updated_ticks)?;

        if let Some(source) = undone {
            set_status(&transaction, source, &undone_json, updated_ticks)?;
        } // End of if let source.

        transaction
            .commit()
            .map_err(sqlite_error("commit finish change"))
    } // End of fn finish_change.

    /// Every stored change, oldest first.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Sqlite`] when the query fails and [`HistoryError::Corrupt`] for a row
    /// that does not decode.
    pub fn list_changes(&self) -> Result<Vec<ChangeRecord>, HistoryError> {
        let sql: String = format!("SELECT {CHANGE_COLUMNS} FROM care_changes ORDER BY id");
        let mut statement = self
            .connection()
            .prepare(&sql)
            .map_err(sqlite_error("prepare list changes"))?;
        let rows: Vec<StoredChange> = statement
            .query_map([], read_row)
            .map_err(sqlite_error("list changes"))?
            .collect::<Result<Vec<StoredChange>, rusqlite::Error>>()
            .map_err(sqlite_error("read change"))?;

        rows.into_iter().map(decode).collect()
    } // End of fn list_changes.

    /// The change with row id `id`, if any.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Sqlite`] when the query fails and [`HistoryError::Corrupt`] when the row
    /// does not decode.
    pub fn get_change(&self, id: i64) -> Result<Option<ChangeRecord>, HistoryError> {
        let sql: String = format!("SELECT {CHANGE_COLUMNS} FROM care_changes WHERE id = ?1");
        let row: Option<StoredChange> = self
            .connection()
            .query_row(&sql, params![id], read_row)
            .optional()
            .map_err(sqlite_error("get change"))?;

        row.map(decode).transpose()
    } // End of fn get_change.
} // End of impl HistoryStore.

/// Serializes one column value.
fn to_json<T: serde::Serialize>(value: &T, field: &'static str) -> Result<String, HistoryError> {
    serde_json::to_string(value).map_err(|_| HistoryError::Encode { field })
} // End of fn to_json.

/// Reads one row in [`CHANGE_COLUMNS`] order.
fn read_row(row: &Row<'_>) -> rusqlite::Result<StoredChange> {
    Ok(StoredChange {
        id: row.get(0)?,
        plan_hash: row.get(1)?,
        item_id: row.get(2)?,
        title: row.get(3)?,
        action_json: row.get(4)?,
        status_json: row.get(5)?,
        recorded_at: row.get(6)?,
        updated_at: row.get(7)?,
        tool_version: row.get(8)?,
        undo_of: row.get(9)?,
    })
} // End of fn read_row.

/// Decodes a stored row; any unreadable field makes the row corrupt.
fn decode(row: StoredChange) -> Result<ChangeRecord, HistoryError> {
    let id: i64 = row.id;

    decode_fields(row).ok_or(HistoryError::Corrupt { id })
} // End of fn decode.

/// Decodes every field, `None` on the first unreadable one.
fn decode_fields(row: StoredChange) -> Option<ChangeRecord> {
    let hash: [u8; 32] = row.plan_hash.as_slice().try_into().ok()?;
    let item: u32 = u32::try_from(row.item_id).ok()?;
    let action: CareAction = serde_json::from_str(&row.action_json).ok()?;
    let status: ChangeStatus = serde_json::from_str(&row.status_json).ok()?;
    let recorded_at: u64 = u64::try_from(row.recorded_at).ok()?;
    let updated_at: u64 = u64::try_from(row.updated_at).ok()?;

    Some(ChangeRecord {
        id: row.id,
        plan_hash: PlanHash(hash),
        item: ItemId(item),
        title: row.title,
        action,
        status,
        recorded_at: FileTime(recorded_at),
        updated_at: FileTime(updated_at),
        tool_version: row.tool_version,
        undo_of: row.undo_of,
    })
} // End of fn decode_fields.
