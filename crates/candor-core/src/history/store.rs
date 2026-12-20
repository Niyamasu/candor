//! [`HistoryStore`]: the SQLite history file.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use candor_os::FileTime;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};

use super::codec::{self, COLUMNS, StoredRow};
use super::migrations;
use super::{HistoryError, HistoryKind, HistoryRecord, check_measurements};

/// The most backup names tried next to the database before giving up.
const MAX_BACKUP_NAMES: u32 = 100;

/// Which records [`HistoryStore::list`] returns; `None` fields do not filter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HistoryFilter {
    /// Only records of this kind.
    pub kind: Option<HistoryKind>,
    /// Only records that started at or after this time.
    pub from: Option<FileTime>,
    /// Only records that started before this time.
    pub until: Option<FileTime>,
} // End of struct HistoryFilter.

/// The history database (SQLite, bundled).
#[derive(Debug)]
pub struct HistoryStore {
    /// The open connection, migrated to [`migrations::HISTORY_SCHEMA_VERSION`].
    connection: Connection,
    /// The backup taken before the last migration of an existing file, if any.
    backup: Option<PathBuf>,
} // End of struct HistoryStore.

impl HistoryStore {
    /// Opens the database at `path`, creating the file when missing, and migrates it.
    ///
    /// An existing file at an older schema is first copied to `<name>.v<old>.bak` (or
    /// `<name>.v<old>.<n>.bak` when that name is taken); the copy is never overwritten. Each
    /// migration then runs in its own transaction. A newer schema is refused untouched.
    ///
    /// # Errors
    ///
    /// [`HistoryError::NewerSchema`], [`HistoryError::Backup`] (nothing migrated), and
    /// [`HistoryError::Sqlite`] for a file that is not a usable SQLite database.
    pub fn open(path: &Path) -> Result<Self, HistoryError> {
        let had_content = has_content(path);
        let connection: Connection = open_connection(path)?;
        let found: u32 = migrations::current_version(&connection)?;

        migrations::check_not_newer(found)?;

        let needs_migration = found < migrations::HISTORY_SCHEMA_VERSION;
        let needs_backup = needs_migration && had_content;
        let (mut connection, backup) = if needs_backup {
            drop(connection);
            let backup_path: PathBuf = backup_copy(path, found)?;

            (open_connection(path)?, Some(backup_path))
        } else {
            (connection, None)
        }; // End of if needs_backup.

        migrations::migrate(&mut connection, found)?;

        Ok(Self { connection, backup })
    } // End of fn open.

    /// The open connection, for the Phase 3 table modules (`changes`, `samples`,
    /// `restore_points`) of this crate.
    pub(crate) fn connection(&self) -> &Connection {
        &self.connection
    } // End of fn connection.

    /// The open connection, mutable (transactions), for the Phase 3 table modules.
    pub(crate) fn connection_mut(&mut self) -> &mut Connection {
        &mut self.connection
    } // End of fn connection_mut.

    /// The backup copy taken by [`HistoryStore::open`] before migrating, if one was needed.
    #[must_use]
    pub fn backup_path(&self) -> Option<&Path> {
        self.backup.as_deref()
    } // End of fn backup_path.

    /// The schema version of the open database.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Sqlite`] when the version cannot be read.
    pub fn schema_version(&self) -> Result<u32, HistoryError> {
        migrations::current_version(&self.connection)
    } // End of fn schema_version.

    /// Inserts `record` (its `id` is ignored) and returns the new row id.
    ///
    /// # Errors
    ///
    /// [`HistoryError::NoMeasurement`] or [`HistoryError::MissingAfterReading`] for a cleanup
    /// without complete free-space readings, [`HistoryError::Encode`] for a value that cannot
    /// be stored, and [`HistoryError::Sqlite`] when the insert fails.
    pub fn insert(&mut self, record: &HistoryRecord) -> Result<i64, HistoryError> {
        let transaction = self
            .connection
            .transaction()
            .map_err(sqlite_error("begin insert"))?;
        let id: i64 = insert_record(&transaction, record)?;

        transaction
            .commit()
            .map_err(sqlite_error("commit insert"))?;

        Ok(id)
    } // End of fn insert.

    /// The records matching `filter`, oldest start first.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Sqlite`] when the query fails and [`HistoryError::Corrupt`] for a row
    /// that does not decode.
    pub fn list(&self, filter: &HistoryFilter) -> Result<Vec<HistoryRecord>, HistoryError> {
        let kind: Option<&str> = filter.kind.map(codec::kind_name);
        let from: Option<i64> = filter
            .from
            .map(|time| codec::ticks_to_column(time, "from"))
            .transpose()?;
        let until: Option<i64> = filter
            .until
            .map(|time| codec::ticks_to_column(time, "until"))
            .transpose()?;
        let sql: String = format!(
            "SELECT {COLUMNS} FROM history WHERE (?1 IS NULL OR kind = ?1) \
             AND (?2 IS NULL OR started_at >= ?2) AND (?3 IS NULL OR started_at < ?3) \
             ORDER BY started_at, id"
        );
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(sqlite_error("prepare list"))?;
        let rows: Vec<StoredRow> = statement
            .query_map(params![kind, from, until], read_row)
            .map_err(sqlite_error("list records"))?
            .collect::<Result<Vec<StoredRow>, rusqlite::Error>>()
            .map_err(sqlite_error("read record"))?;

        rows.into_iter().map(codec::decode).collect()
    } // End of fn list.

    /// The record with row id `id`, if any.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Sqlite`] when the query fails and [`HistoryError::Corrupt`] when the
    /// row does not decode.
    pub fn get(&self, id: i64) -> Result<Option<HistoryRecord>, HistoryError> {
        let sql: String = format!("SELECT {COLUMNS} FROM history WHERE id = ?1");
        let row: Option<StoredRow> = self
            .connection
            .query_row(&sql, params![id], read_row)
            .optional()
            .map_err(sqlite_error("get record"))?;

        row.map(codec::decode).transpose()
    } // End of fn get.
} // End of impl HistoryStore.

/// Checks and inserts `record` inside `transaction`; returns its new id.
pub(super) fn insert_record(
    transaction: &Transaction<'_>,
    record: &HistoryRecord,
) -> Result<i64, HistoryError> {
    check_measurements(record)?;

    let row: StoredRow = codec::encode(record)?;

    transaction
        .execute(
            "INSERT INTO history (kind, started_at, finished_at, plan_hash, items_done, \
             rules_json, measurements_json, report_paths_json, audit_head, limitations_json) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                row.kind,
                row.started_at,
                row.finished_at,
                row.plan_hash,
                row.items_done,
                row.rules_json,
                row.measurements_json,
                row.report_paths_json,
                row.audit_head,
                row.limitations_json,
            ],
        )
        .map_err(sqlite_error("insert record"))?;

    let id: i64 = transaction.last_insert_rowid();

    Ok(id)
} // End of fn insert_record.

/// Maps a rusqlite error to [`HistoryError::Sqlite`] naming `operation`.
pub(super) fn sqlite_error(operation: &'static str) -> impl Fn(rusqlite::Error) -> HistoryError {
    move |error: rusqlite::Error| HistoryError::Sqlite(format!("{operation}: {error}"))
} // End of fn sqlite_error.

/// Opens (or creates) the SQLite file.
fn open_connection(path: &Path) -> Result<Connection, HistoryError> {
    Connection::open(path).map_err(sqlite_error("open database"))
} // End of fn open_connection.

/// True when `path` is an existing, non-empty file.
fn has_content(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.len() > 0)
} // End of fn has_content.

/// Copies the database to the first free backup name and returns it.
fn backup_copy(path: &Path, version: u32) -> Result<PathBuf, HistoryError> {
    let target: PathBuf = free_backup_path(path, version)?;

    std::fs::copy(path, &target).map_err(|error| HistoryError::Backup {
        path: target.clone(),
        detail: error.to_string(),
    })?;

    Ok(target)
} // End of fn backup_copy.

/// `<name>.v<version>.bak`, or `<name>.v<version>.<n>.bak` for the first `n` not taken.
fn free_backup_path(path: &Path, version: u32) -> Result<PathBuf, HistoryError> {
    'done: {
        for attempt in 0..MAX_BACKUP_NAMES {
            let candidate: PathBuf = backup_name(path, version, attempt);
            let is_free = !candidate.exists();

            if is_free {
                break 'done Ok(candidate);
            } // End of if is_free.
        } // End of for attempt.

        Err(HistoryError::Backup {
            path: backup_name(path, version, 0),
            detail: "every backup name is taken".to_owned(),
        })
    } // End of block 'done.
} // End of fn free_backup_path.

/// The backup name for `attempt` (0 has no counter); built on the OS string, so lossless.
fn backup_name(path: &Path, version: u32, attempt: u32) -> PathBuf {
    let mut name: OsString = path.as_os_str().to_owned();
    let is_first_attempt = attempt == 0;
    let suffix: String = if is_first_attempt {
        format!(".v{version}.bak")
    } else {
        format!(".v{version}.{attempt}.bak")
    }; // End of if is_first_attempt.

    name.push(suffix);
    PathBuf::from(name)
} // End of fn backup_name.

/// Reads one row in [`COLUMNS`] order.
fn read_row(row: &Row<'_>) -> rusqlite::Result<StoredRow> {
    Ok(StoredRow {
        id: row.get(0)?,
        kind: row.get(1)?,
        started_at: row.get(2)?,
        finished_at: row.get(3)?,
        plan_hash: row.get(4)?,
        items_done: row.get(5)?,
        rules_json: row.get(6)?,
        measurements_json: row.get(7)?,
        report_paths_json: row.get(8)?,
        audit_head: row.get(9)?,
        limitations_json: row.get(10)?,
    })
} // End of fn read_row.
