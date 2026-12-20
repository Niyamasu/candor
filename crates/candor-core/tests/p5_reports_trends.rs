//! Phase 5 file-type trends: points ordered oldest first and aligned on every scan, types
//! ranked by the newest scan with top-N, missing types as zero points, and the history store
//! round trip of the per-type samples (in a `candor_testkit::Sandbox`).

#![forbid(unsafe_code)]

use candor_core::history::{HistoryKind, HistoryRecord, HistoryStore, ScanTypeSample};
use candor_core::report::trends::{TrendPoint, TypeTrend, type_trends};
use candor_core::storage::aggregate::{SizeBasis, TypeTotal};
use candor_os::FileTime;
use candor_testkit::{Sandbox, SandboxError};

/// One sample.
fn sample(history_id: i64, scanned_at: u64, type_key: &str, bytes: u64) -> ScanTypeSample {
    ScanTypeSample {
        history_id,
        scanned_at: FileTime(scanned_at),
        type_key: type_key.to_owned(),
        bytes,
        files: bytes / 10,
    }
}

/// The bytes of each point of `trend`.
fn bytes_of(trend: &TypeTrend) -> Vec<u64> {
    trend.points.iter().map(|point| point.bytes).collect()
}

/// The type keys of `trends`, in order.
fn keys_of(trends: &[TypeTrend]) -> Vec<&str> {
    trends.iter().map(|trend| trend.type_key.as_str()).collect()
}

/// Three scans, given newest first so ordering is the function's work: `mp4` grows, `log`
/// shrinks, `iso` disappears from the newest scan, `zip` first appears in it.
fn samples() -> Vec<ScanTypeSample> {
    vec![
        sample(3, 300, "mp4", 900),
        sample(3, 300, "log", 100),
        sample(3, 300, "zip", 400),
        sample(2, 200, "mp4", 500),
        sample(2, 200, "log", 300),
        sample(2, 200, "iso", 5000),
        sample(1, 100, "log", 600),
        sample(1, 100, "mp4", 100),
        sample(1, 100, "iso", 5000),
    ]
}

#[test]
fn points_are_oldest_first_and_aligned_on_every_scan() {
    let trends: Vec<TypeTrend> = type_trends(&samples(), 10);

    for trend in &trends {
        let times: Vec<u64> = trend
            .points
            .iter()
            .map(|point| point.scanned_at.0)
            .collect();
        let ids: Vec<i64> = trend.points.iter().map(|point| point.history_id).collect();

        assert_eq!(times, vec![100, 200, 300], "{}", trend.type_key);
        assert_eq!(ids, vec![1, 2, 3], "{}", trend.type_key);
    } // End of for trend.

    let mp4: &TypeTrend = trends.iter().find(|trend| trend.type_key == "mp4").unwrap();

    assert_eq!(bytes_of(mp4), vec![100, 500, 900]);
}

#[test]
fn types_rank_by_the_newest_scan_with_ties_by_key() {
    let trends: Vec<TypeTrend> = type_trends(&samples(), 10);

    // Newest scan: mp4 900, zip 400, log 100, iso 0 (missing).
    assert_eq!(keys_of(&trends), vec!["mp4", "zip", "log", "iso"]);

    let tied: Vec<ScanTypeSample> = vec![sample(1, 10, "b", 5), sample(1, 10, "a", 5)];

    assert_eq!(keys_of(&type_trends(&tied, 10)), vec!["a", "b"]);
}

#[test]
fn top_n_keeps_only_the_largest_types() {
    assert_eq!(keys_of(&type_trends(&samples(), 2)), vec!["mp4", "zip"]);
    assert!(type_trends(&samples(), 0).is_empty());
    assert_eq!(type_trends(&samples(), 99).len(), 4);
    assert!(type_trends(&[], 5).is_empty());
}

#[test]
fn missing_types_get_zero_points_marked_absent() {
    let trends: Vec<TypeTrend> = type_trends(&samples(), 10);
    let iso: &TypeTrend = trends.iter().find(|trend| trend.type_key == "iso").unwrap();
    let zip: &TypeTrend = trends.iter().find(|trend| trend.type_key == "zip").unwrap();
    let present = |trend: &TypeTrend| -> Vec<bool> {
        trend.points.iter().map(|point| point.present).collect()
    };

    assert_eq!(bytes_of(iso), vec![5000, 5000, 0]);
    assert_eq!(present(iso), vec![true, true, false]);
    assert_eq!(bytes_of(zip), vec![0, 0, 400]);
    assert_eq!(present(zip), vec![false, false, true]);
    assert_eq!(
        zip.points.first().copied(),
        Some(TrendPoint {
            history_id: 1,
            scanned_at: FileTime(100),
            bytes: 0,
            files: 0,
            present: false,
        })
    );
}

#[test]
fn repeated_samples_of_one_scan_are_added() {
    let doubled: Vec<ScanTypeSample> = vec![sample(1, 10, "a", 5), sample(1, 10, "a", 7)];
    let trends: Vec<TypeTrend> = type_trends(&doubled, 1);

    assert_eq!(bytes_of(&trends[0]), vec![12]);
}

#[test]
fn samples_from_totals_use_the_chosen_basis() {
    let totals: Vec<TypeTotal> = vec![TypeTotal {
        extension: "mp4".to_owned(),
        files: 2,
        logical: 1000,
        allocated: 4096,
    }];
    let logical: Vec<ScanTypeSample> =
        ScanTypeSample::from_totals(7, FileTime(70), &totals, SizeBasis::Logical);
    let allocated: Vec<ScanTypeSample> =
        ScanTypeSample::from_totals(7, FileTime(70), &totals, SizeBasis::Allocated);

    assert_eq!(logical, vec![sample(7, 70, "mp4", 1000).with_files(2)]);
    assert_eq!(allocated[0].bytes, 4096);
}

/// `files` replaced (the default helper derives files from bytes).
trait WithFiles {
    /// The sample with `files`.
    fn with_files(self, files: u64) -> Self;
}

impl WithFiles for ScanTypeSample {
    fn with_files(mut self, files: u64) -> Self {
        self.files = files;
        self
    }
}

/// A scan record finished at `finished_at`.
fn scan_record(finished_at: u64) -> HistoryRecord {
    HistoryRecord {
        id: 0,
        kind: HistoryKind::Scan,
        started_at: FileTime(finished_at.saturating_sub(5)),
        finished_at: FileTime(finished_at),
        plan_hash: None,
        rules: Vec::new(),
        items_done: 0,
        measurements: Vec::new(),
        report_paths: Vec::new(),
        audit_head: None,
        limitations: Vec::new(),
    }
}

#[test]
fn stored_samples_read_back_into_trends() {
    let sandbox: Sandbox = match Sandbox::new("p5_trends_store") {
        Ok(created) => created,
        Err(SandboxError::RootNotSet) => {
            eprintln!("skipped: CANDOR_TEST_ROOT is not set");
            return;
        }
        Err(other) => panic!("cannot create sandbox: {other}"),
    };
    let mut store: HistoryStore =
        HistoryStore::open(&sandbox.path().join("history.sqlite")).unwrap();
    let first: i64 = store.insert(&scan_record(1_000)).unwrap();
    let second: i64 = store.insert(&scan_record(2_000)).unwrap();

    store
        .insert_type_samples(&[
            sample(first, 1_000, "log", 600),
            sample(first, 1_000, "", 50),
        ])
        .unwrap();
    store
        .insert_type_samples(&[sample(second, 2_000, "log", 200)])
        .unwrap();

    let all: Vec<ScanTypeSample> = store.type_samples(FileTime(0), FileTime(u64::MAX)).unwrap();
    let newest_only: Vec<ScanTypeSample> = store
        .type_samples(FileTime(1_500), FileTime(2_500))
        .unwrap();
    let trends: Vec<TypeTrend> = type_trends(&all, 5);

    assert_eq!(all.len(), 3);
    assert_eq!(newest_only, vec![sample(second, 2_000, "log", 200)]);
    assert_eq!(keys_of(&trends), vec!["log", ""]);
    assert_eq!(bytes_of(&trends[0]), vec![600, 200]);
    assert_eq!(bytes_of(&trends[1]), vec![50, 0]);
}

#[test]
fn a_scan_and_all_its_type_totals_are_stored_together_and_scopes_never_mix() {
    let sandbox: Sandbox = match Sandbox::new("p5_trends_scoped") {
        Ok(created) => created,
        Err(SandboxError::RootNotSet) => {
            eprintln!("skipped: CANDOR_TEST_ROOT is not set");
            return;
        }
        Err(other) => panic!("cannot create sandbox: {other}"),
    };
    let mut store: HistoryStore =
        HistoryStore::open(&sandbox.path().join("history.sqlite")).unwrap();
    // More types than any report's top rows: every one must be stored.
    let totals: Vec<TypeTotal> = (0..40_u64)
        .map(|index| TypeTotal {
            extension: format!("t{index}"),
            files: 1,
            logical: index,
            allocated: index * 2,
        })
        .collect();
    let d_id: i64 = store
        .insert_scan_with_samples(&scan_record(1_000), r"D:\", &totals, SizeBasis::Allocated)
        .unwrap();
    let e_id: i64 = store
        .insert_scan_with_samples(
            &scan_record(2_000),
            r"E:\",
            &totals[..1],
            SizeBasis::Logical,
        )
        .unwrap();
    let d_samples: Vec<ScanTypeSample> = store
        .type_samples_in_scope(r"D:\", FileTime(0), FileTime(u64::MAX))
        .unwrap();
    let e_samples: Vec<ScanTypeSample> = store
        .type_samples_in_scope(r"E:\", FileTime(0), FileTime(u64::MAX))
        .unwrap();
    let all: Vec<ScanTypeSample> = store.type_samples(FileTime(0), FileTime(u64::MAX)).unwrap();

    assert_eq!(d_samples.len(), 40);
    assert!(d_samples.iter().all(|sample| sample.history_id == d_id));
    assert!(
        d_samples
            .iter()
            .any(|sample| sample.type_key == "t39" && sample.bytes == 78)
    );
    assert_eq!(e_samples.len(), 1);
    assert_eq!(e_samples[0].history_id, e_id);
    assert_eq!(e_samples[0].scanned_at, FileTime(2_000));
    assert_eq!(all.len(), 41);
}

#[test]
fn a_refused_record_stores_no_type_totals() {
    let sandbox: Sandbox = match Sandbox::new("p5_trends_atomic") {
        Ok(created) => created,
        Err(SandboxError::RootNotSet) => {
            eprintln!("skipped: CANDOR_TEST_ROOT is not set");
            return;
        }
        Err(other) => panic!("cannot create sandbox: {other}"),
    };
    let mut store: HistoryStore =
        HistoryStore::open(&sandbox.path().join("history.sqlite")).unwrap();
    let too_large = TypeTotal {
        extension: "big".to_owned(),
        files: 1,
        logical: u64::MAX,
        allocated: u64::MAX,
    };
    let result = store.insert_scan_with_samples(
        &scan_record(1_000),
        r"D:\",
        &[too_large],
        SizeBasis::Logical,
    );
    let all: Vec<ScanTypeSample> = store.type_samples(FileTime(0), FileTime(u64::MAX)).unwrap();
    let records = store
        .list(&candor_core::history::HistoryFilter::default())
        .unwrap();

    assert!(result.is_err());
    assert!(all.is_empty());
    assert!(records.is_empty(), "the record rolls back with its samples");
}
