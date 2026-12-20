//! History store: migration round trip (create, migrate an older fixture, refuse a newer
//! schema, read back equal), Limitations round trip, and the cleanup measurement rule.
//! Every database lives in a `candor_testkit::Sandbox` under `CANDOR_TEST_ROOT`.

#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    reason = "test helpers: a failed fixture step fails the test"
)]

use std::path::{Path, PathBuf};

use candor_core::audit::AuditHash;
use candor_core::cleaning::{PlanHash, RuleRef};
use candor_core::execute::VolumeMeasurement;
use candor_core::history::{
    HISTORY_SCHEMA_VERSION, HistoryError, HistoryFilter, HistoryKind, HistoryRecord, HistoryStore,
};
use candor_os::{FileTime, FreeSpace, Limitation, LimitationSeverity, Message};
use candor_rules::RuleSetHash;
use candor_testkit::Sandbox;
use rusqlite::{Connection, params};

/// The version-1 schema exactly as the first release wrote it (the older-version fixture).
const V1_SCHEMA: &str = "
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
    INSERT INTO schema_migrations (version, applied_at) VALUES (1, 1700000000);
";

/// A free-space reading of the sandbox volume.
fn reading(free_bytes: u64, taken_at: u64) -> FreeSpace {
    FreeSpace {
        volume_root: PathBuf::from("D:\\"),
        free_bytes,
        caller_free_bytes: free_bytes,
        total_bytes: 1_000_000_000,
        taken_at: FileTime(taken_at),
    }
} // End of fn reading.

/// One rule reference.
fn rule_ref() -> RuleRef {
    RuleRef {
        rule_id: "win.user-temp".to_owned(),
        rule_version: "1.0.0".to_owned(),
        ruleset_id: "candor.windows.core".to_owned(),
        ruleset_version: "1.0.0".to_owned(),
        ruleset_hash: RuleSetHash::of_bytes(b"rules"),
    }
} // End of fn rule_ref.

/// A report path that is not valid Unicode on Windows (an unpaired surrogate).
#[cfg(windows)]
fn odd_report_path() -> PathBuf {
    use std::os::windows::ffi::OsStringExt;

    let units: Vec<u16> = "D:\\reports\\r"
        .encode_utf16()
        .chain([0xD800_u16])
        .collect();
    PathBuf::from(std::ffi::OsString::from_wide(&units))
} // End of fn odd_report_path.

/// A report path (non-Windows build: plain).
#[cfg(not(windows))]
fn odd_report_path() -> PathBuf {
    PathBuf::from("/reports/r")
} // End of fn odd_report_path.

/// A complete cleanup record starting at `started_at`.
fn cleanup_record(started_at: u64) -> HistoryRecord {
    HistoryRecord {
        id: 0,
        kind: HistoryKind::Cleanup,
        started_at: FileTime(started_at),
        finished_at: FileTime(started_at + 10),
        plan_hash: Some(PlanHash([3; 32])),
        rules: vec![rule_ref()],
        items_done: 4,
        measurements: vec![VolumeMeasurement {
            before: reading(1_000, started_at),
            after: Some(reading(5_000, started_at + 10)),
        }],
        report_paths: vec![PathBuf::from("D:\\reports\\run.json"), odd_report_path()],
        audit_head: Some(AuditHash([9; 32])),
        limitations: Vec::new(),
    }
} // End of fn cleanup_record.

/// A scan record with no measurements.
fn scan_record(started_at: u64) -> HistoryRecord {
    HistoryRecord {
        kind: HistoryKind::Scan,
        plan_hash: None,
        measurements: Vec::new(),
        audit_head: None,
        rules: Vec::new(),
        ..cleanup_record(started_at)
    }
} // End of fn scan_record.

/// A Limitation with every part set.
fn limitation() -> Limitation {
    Limitation::new(
        Message::new("limitation-mft-what").with_arg("volume", "D:"),
        Message::new("limitation-mft-why"),
        LimitationSeverity::Partial,
    )
    .with_how_to_enable(Message::new("limitation-mft-how"))
} // End of fn limitation.

/// The database path inside `sandbox`.
fn db_path(sandbox: &Sandbox) -> PathBuf {
    sandbox.path().join("history.sqlite")
} // End of fn db_path.

/// `record` with the id the store gave it.
fn stored(record: HistoryRecord, id: i64) -> HistoryRecord {
    HistoryRecord { id, ..record }
} // End of fn stored.

#[test]
fn history_round_trip_create_insert_reopen_read_back_equal() {
    let sandbox: Sandbox = Sandbox::new("history_round_trip").unwrap();
    let path: PathBuf = db_path(&sandbox);
    let record: HistoryRecord = cleanup_record(1_000);
    let id: i64 = {
        let mut store: HistoryStore = HistoryStore::open(&path).unwrap();

        assert!(store.backup_path().is_none(), "a new file needs no backup");
        store.insert(&record).unwrap()
    };
    let reopened: HistoryStore = HistoryStore::open(&path).unwrap();

    assert_eq!(reopened.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);
    assert!(
        reopened.backup_path().is_none(),
        "a current file needs no backup"
    );
    assert_eq!(reopened.get(id).unwrap(), Some(stored(record.clone(), id)));
    assert_eq!(
        reopened.list(&HistoryFilter::default()).unwrap(),
        vec![stored(record, id)]
    );
    assert_eq!(reopened.get(id + 100).unwrap(), None);
} // End of fn history_round_trip_create_insert_reopen_read_back_equal.

#[test]
fn history_limitations_round_trip() {
    let sandbox: Sandbox = Sandbox::new("history_limitations").unwrap();
    let path: PathBuf = db_path(&sandbox);
    let record: HistoryRecord = HistoryRecord {
        limitations: vec![limitation(), limitation()],
        ..scan_record(5)
    };
    let id: i64 = HistoryStore::open(&path).unwrap().insert(&record).unwrap();
    let read_back: Option<HistoryRecord> = HistoryStore::open(&path).unwrap().get(id).unwrap();

    assert_eq!(read_back, Some(stored(record, id)));
} // End of fn history_limitations_round_trip.

/// Writes a version-1 database with one cleanup row and returns its bytes.
fn write_v1_fixture(path: &Path) -> Vec<u8> {
    let connection: Connection = Connection::open(path).unwrap();
    let record: HistoryRecord = cleanup_record(2_000);

    connection.execute_batch(V1_SCHEMA).unwrap();
    connection
        .execute(
            "INSERT INTO history (kind, started_at, finished_at, plan_hash, items_done, \
             rules_json, measurements_json, report_paths_json, audit_head) \
             VALUES ('cleanup', 2000, 2010, ?1, 4, ?2, ?3, '[\"D:\\\\reports\\\\v1.json\"]', NULL)",
            params![
                vec![3_u8; 32],
                serde_json::to_string(&record.rules).unwrap(),
                serde_json::to_string(&record.measurements).unwrap(),
            ],
        )
        .unwrap();
    drop(connection);
    std::fs::read(path).unwrap()
} // End of fn write_v1_fixture.

#[test]
fn history_older_fixture_migrates_after_a_backup() {
    let sandbox: Sandbox = Sandbox::new("history_migrate_v1").unwrap();
    let path: PathBuf = db_path(&sandbox);
    let v1_bytes: Vec<u8> = write_v1_fixture(&path);
    let taken_name: PathBuf = PathBuf::from(format!("{}.v1.bak", path.display()));
    std::fs::write(&taken_name, b"an older backup that must survive").unwrap();

    let store: HistoryStore = HistoryStore::open(&path).unwrap();
    let backup: PathBuf = store.backup_path().unwrap().to_path_buf();

    assert_eq!(store.schema_version().unwrap(), HISTORY_SCHEMA_VERSION);
    assert_eq!(
        backup,
        PathBuf::from(format!("{}.v1.1.bak", path.display()))
    );
    assert_eq!(
        std::fs::read(&backup).unwrap(),
        v1_bytes,
        "backup is the v1 file"
    );
    assert_eq!(
        std::fs::read(&taken_name).unwrap(),
        b"an older backup that must survive"
    );

    let rows: Vec<HistoryRecord> = store.list(&HistoryFilter::default()).unwrap();
    let expected: HistoryRecord = HistoryRecord {
        id: 1,
        plan_hash: Some(PlanHash([3; 32])),
        audit_head: None,
        report_paths: vec![PathBuf::from("D:\\reports\\v1.json")],
        ..cleanup_record(2_000)
    };

    assert_eq!(rows, vec![expected]);
} // End of fn history_older_fixture_migrates_after_a_backup.

#[test]
fn history_newer_schema_is_refused_and_left_untouched() {
    let sandbox: Sandbox = Sandbox::new("history_newer").unwrap();
    let path: PathBuf = db_path(&sandbox);
    let connection: Connection = Connection::open(&path).unwrap();
    connection.execute_batch(V1_SCHEMA).unwrap();
    connection
        .execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, 0)",
            params![HISTORY_SCHEMA_VERSION + 1],
        )
        .unwrap();
    drop(connection);
    let before: Vec<u8> = std::fs::read(&path).unwrap();

    let error: HistoryError = HistoryStore::open(&path).unwrap_err();

    assert!(matches!(
        error,
        HistoryError::NewerSchema { found, supported }
            if found == HISTORY_SCHEMA_VERSION + 1 && supported == HISTORY_SCHEMA_VERSION
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        std::fs::read_dir(sandbox.path()).unwrap().count(),
        1,
        "no backup"
    );
} // End of fn history_newer_schema_is_refused_and_left_untouched.

#[test]
fn history_cleanup_without_after_reading_is_refused() {
    let sandbox: Sandbox = Sandbox::new("history_measurements").unwrap();
    let mut store: HistoryStore = HistoryStore::open(&db_path(&sandbox)).unwrap();
    let mut no_after: HistoryRecord = cleanup_record(1);
    no_after.measurements[0].after = None;
    let none_at_all: HistoryRecord = HistoryRecord {
        measurements: Vec::new(),
        ..cleanup_record(1)
    };

    assert!(matches!(
        store.insert(&no_after),
        Err(HistoryError::MissingAfterReading { volume }) if volume == Path::new("D:\\")
    ));
    assert!(matches!(
        store.insert(&none_at_all),
        Err(HistoryError::NoMeasurement)
    ));
    assert!(store.list(&HistoryFilter::default()).unwrap().is_empty());
    assert!(
        store.insert(&scan_record(1)).is_ok(),
        "scans need no readings"
    );
    assert!(store.insert(&cleanup_record(2)).is_ok());
} // End of fn history_cleanup_without_after_reading_is_refused.

#[test]
fn history_list_filters_by_kind_and_date_range() {
    let sandbox: Sandbox = Sandbox::new("history_filter").unwrap();
    let mut store: HistoryStore = HistoryStore::open(&db_path(&sandbox)).unwrap();
    let ids: Vec<i64> = [cleanup_record(100), scan_record(200), cleanup_record(300)]
        .iter()
        .map(|record| store.insert(record).unwrap())
        .collect();
    let cleanups: HistoryFilter = HistoryFilter {
        kind: Some(HistoryKind::Cleanup),
        ..HistoryFilter::default()
    };
    let window: HistoryFilter = HistoryFilter {
        from: Some(FileTime(150)),
        until: Some(FileTime(300)),
        ..HistoryFilter::default()
    };
    let listed_ids = |filter: &HistoryFilter| -> Vec<i64> {
        store
            .list(filter)
            .unwrap()
            .iter()
            .map(|record| record.id)
            .collect()
    };

    assert_eq!(listed_ids(&cleanups), vec![ids[0], ids[2]]);
    assert_eq!(listed_ids(&window), vec![ids[1]]);
} // End of fn history_list_filters_by_kind_and_date_range.

#[test]
fn history_corrupt_row_is_reported_with_its_id() {
    let sandbox: Sandbox = Sandbox::new("history_corrupt").unwrap();
    let path: PathBuf = db_path(&sandbox);
    let id: i64 = HistoryStore::open(&path)
        .unwrap()
        .insert(&scan_record(1))
        .unwrap();
    let connection: Connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE history SET rules_json = 'not json' WHERE id = ?1",
            params![id],
        )
        .unwrap();
    drop(connection);

    let error: HistoryError = HistoryStore::open(&path).unwrap().get(id).unwrap_err();

    assert!(matches!(error, HistoryError::Corrupt { id: bad } if bad == id));
} // End of fn history_corrupt_row_is_reported_with_its_id.

#[test]
fn history_errors_map_to_records_message_ids() {
    use candor_os::ToMessage;

    let errors: [HistoryError; 4] = [
        HistoryError::NoMeasurement,
        HistoryError::MissingAfterReading {
            volume: PathBuf::from("D:\\"),
        },
        HistoryError::Backup {
            path: PathBuf::from("x"),
            detail: String::new(),
        },
        HistoryError::Encode {
            field: "items_done",
        },
    ];

    for error in errors {
        let message: Message = error.to_message();

        assert!(
            message.id().starts_with("records-history-error-"),
            "{error:?}"
        );
    } // End of for error.
} // End of fn history_errors_map_to_records_message_ids.
