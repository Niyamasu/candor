//! The ordered schema migrations of the history database.
//!
//! Each migration is a fixed SQL script run in its own transaction together with the row that
//! records it in `schema_migrations`, so a crash leaves the database at the previous version.

use rusqlite::{Connection, OptionalExtension, params};

use super::HistoryError;
use super::store::sqlite_error;

/// The newest history schema this build writes and reads.
pub const HISTORY_SCHEMA_VERSION: u32 = 5;

/// One migration: the version it brings the database to and its SQL.
struct Migration {
    /// The schema version after the script ran.
    version: u32,
    /// The SQL script (several statements).
    sql: &'static str,
} // End of struct Migration.

/// Every migration, in version order; the last version equals [`HISTORY_SCHEMA_VERSION`].
const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        sql: "
            CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY NOT NULL,
                applied_at INTEGER NOT NULL
            );
            CREATE TABLE history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                started_at INTEGER NOT NULL,
                finished_at INTEGER NOT NULL,
                plan_hash BLOB,
                items_done INTEGER NOT NULL,
                rules_json TEXT NOT NULL,
                measurements_json TEXT NOT NULL,
                report_paths_json TEXT NOT NULL,
                audit_head BLOB
            );
        ",
    },
    Migration {
        version: 2,
        sql: "
            ALTER TABLE history ADD COLUMN limitations_json TEXT NOT NULL DEFAULT '[]';
            CREATE INDEX history_started ON history (started_at);
            CREATE INDEX history_kind_started ON history (kind, started_at);
        ",
    },
    Migration {
        version: 3,
        sql: "
            CREATE TABLE care_changes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                plan_hash BLOB NOT NULL,
                item_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                action_json TEXT NOT NULL,
                status_json TEXT NOT NULL,
                recorded_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                tool_version TEXT NOT NULL,
                undo_of INTEGER REFERENCES care_changes (id)
            );
            CREATE INDEX care_changes_recorded ON care_changes (recorded_at);
            CREATE TABLE free_space_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                volume_id TEXT NOT NULL,
                sampled_at INTEGER NOT NULL,
                free_bytes INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL
            );
            CREATE INDEX free_space_volume_time ON free_space_samples (volume_id, sampled_at);
            CREATE TABLE restore_points (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                attempted_at INTEGER NOT NULL,
                outcome_json TEXT NOT NULL,
                plan_hash BLOB
            );
        ",
    },
    Migration {
        version: 4,
        sql: "
            CREATE TABLE scan_type_totals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                history_id INTEGER NOT NULL REFERENCES history (id),
                scanned_at INTEGER NOT NULL,
                type_key TEXT NOT NULL,
                bytes INTEGER NOT NULL,
                files INTEGER NOT NULL
            );
            CREATE INDEX scan_type_totals_time ON scan_type_totals (scanned_at, type_key);
        ",
    },
    Migration {
        version: 5,
        // The scope (the scanned target) keeps the trends of different targets apart; rows
        // stored before it have the empty scope.
        sql: "
            ALTER TABLE scan_type_totals ADD COLUMN scope TEXT NOT NULL DEFAULT '';
            CREATE INDEX scan_type_totals_scope ON scan_type_totals (scope, scanned_at, type_key);
        ",
    },
];

/// The schema version of `connection`: 0 for a database without `schema_migrations`.
///
/// # Errors
///
/// [`HistoryError::Sqlite`] when the file is not a readable SQLite database.
pub(super) fn current_version(connection: &Connection) -> Result<u32, HistoryError> {
    let has_table: Option<i64> = connection
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_error("read schema table"))?;

    match has_table {
        None => Ok(0),
        Some(_) => read_max_version(connection),
    } // End of match has_table.
} // End of fn current_version.

/// The highest version recorded in `schema_migrations` (0 when empty).
fn read_max_version(connection: &Connection) -> Result<u32, HistoryError> {
    let version: i64 = connection
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .map_err(sqlite_error("read schema version"))?;

    u32::try_from(version).map_err(|_| HistoryError::Corrupt { id: 0 })
} // End of fn read_max_version.

/// Refuses a database newer than this build.
///
/// # Errors
///
/// [`HistoryError::NewerSchema`].
pub(super) fn check_not_newer(found: u32) -> Result<(), HistoryError> {
    let is_newer = found > HISTORY_SCHEMA_VERSION;

    if is_newer {
        Err(HistoryError::NewerSchema {
            found,
            supported: HISTORY_SCHEMA_VERSION,
        })
    } else {
        Ok(())
    } // End of if is_newer.
} // End of fn check_not_newer.

/// Runs every migration above `from`, each in its own transaction.
///
/// # Errors
///
/// [`HistoryError::Sqlite`] when a script or its bookkeeping fails (that migration is rolled
/// back; earlier ones stay).
pub(super) fn migrate(connection: &mut Connection, from: u32) -> Result<(), HistoryError> {
    for migration in MIGRATIONS
        .iter()
        .filter(|migration| migration.version > from)
    {
        apply(connection, migration)?;
    } // End of for migration.

    Ok(())
} // End of fn migrate.

/// Runs one migration and records it, in one transaction.
fn apply(connection: &mut Connection, migration: &Migration) -> Result<(), HistoryError> {
    let applied_at: i64 = unix_seconds_now();
    let transaction = connection
        .transaction()
        .map_err(sqlite_error("begin migration"))?;

    transaction
        .execute_batch(migration.sql)
        .map_err(sqlite_error("run migration"))?;
    transaction
        .execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![migration.version, applied_at],
        )
        .map_err(sqlite_error("record migration"))?;
    transaction
        .commit()
        .map_err(sqlite_error("commit migration"))
} // End of fn apply.

/// Seconds since 1970-01-01 UTC, or 0 when the clock is before it (bookkeeping only).
fn unix_seconds_now() -> i64 {
    let elapsed: Option<std::time::Duration> = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok();

    elapsed.map_or(0, |duration| {
        i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
    })
} // End of fn unix_seconds_now.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_are_ordered_and_end_at_the_latest_version() {
        let versions: Vec<u32> = MIGRATIONS
            .iter()
            .map(|migration| migration.version)
            .collect();
        let expected: Vec<u32> = (1..=HISTORY_SCHEMA_VERSION).collect();

        assert_eq!(versions, expected);
    } // End of fn migrations_are_ordered_and_end_at_the_latest_version.

    #[test]
    fn newer_schema_is_refused_and_current_is_accepted() {
        assert!(check_not_newer(HISTORY_SCHEMA_VERSION).is_ok());
        assert!(matches!(
            check_not_newer(HISTORY_SCHEMA_VERSION + 1),
            Err(HistoryError::NewerSchema { .. })
        ));
    } // End of fn newer_schema_is_refused_and_current_is_accepted.

    #[test]
    fn in_memory_database_migrates_from_zero_to_latest() {
        let mut connection: Connection = Connection::open_in_memory().unwrap();

        assert_eq!(current_version(&connection).unwrap(), 0);
        migrate(&mut connection, 0).unwrap();
        assert_eq!(
            current_version(&connection).unwrap(),
            HISTORY_SCHEMA_VERSION
        );
    } // End of fn in_memory_database_migrates_from_zero_to_latest.
} // End of mod tests.
