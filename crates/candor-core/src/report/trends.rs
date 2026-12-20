//! File-type trends over stored scan history (PLAN.md "Features you did not list": "File-type
//! trends over time ... built from stored scan history").
//!
//! Every trend has one point per scan in the samples, oldest first, so the series of all
//! types line up on the same scans; a scan that saw no file of a type gives that type a point
//! with zero bytes and `present: false` (the type was missing, not unmeasured). Types are
//! ranked by their bytes in the newest scan, so a type that disappeared ranks as zero.

use std::collections::{BTreeMap, BTreeSet};

use candor_os::FileTime;

use crate::history::ScanTypeSample;

/// One scan's value in a trend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrendPoint {
    /// The history row of the scan.
    pub history_id: i64,
    /// When the scan finished.
    pub scanned_at: FileTime,
    /// Bytes of this type in that scan (0 when it saw none).
    pub bytes: u64,
    /// Files of this type in that scan (0 when it saw none).
    pub files: u64,
    /// False when the scan stored no sample of this type.
    pub present: bool,
} // End of struct TrendPoint.

/// The history of one file type, oldest point first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeTrend {
    /// The lowercase extension without its dot; empty for files without one.
    pub type_key: String,
    /// One point per scan in the samples, oldest first.
    pub points: Vec<TrendPoint>,
} // End of struct TypeTrend.

/// One scan of the samples, ordered by finish time, then history id.
type ScanKey = (FileTime, i64);

/// The bytes and files of one type in one scan.
type Totals = (u64, u64);

/// The trends of the `top` types with the most bytes in the newest scan, largest first (ties
/// by type key); `top = 0` gives none. `samples` may come in any order; two samples of the
/// same type and scan are added together.
#[must_use]
pub fn type_trends(samples: &[ScanTypeSample], top: usize) -> Vec<TypeTrend> {
    let scans: Vec<ScanKey> = distinct_scans(samples);
    let by_type: BTreeMap<&str, BTreeMap<ScanKey, Totals>> = totals_by_type(samples);
    let mut trends: Vec<TypeTrend> = by_type
        .into_iter()
        .map(|(type_key, totals)| aligned_trend(type_key, &totals, &scans))
        .collect();

    trends.sort_by(|left, right| {
        newest_bytes(right)
            .cmp(&newest_bytes(left))
            .then_with(|| left.type_key.cmp(&right.type_key))
    });
    trends.truncate(top);
    trends
} // End of fn type_trends.

/// Every scan of the samples, oldest first.
fn distinct_scans(samples: &[ScanTypeSample]) -> Vec<ScanKey> {
    let scans: BTreeSet<ScanKey> = samples
        .iter()
        .map(|sample| (sample.scanned_at, sample.history_id))
        .collect();

    scans.into_iter().collect()
} // End of fn distinct_scans.

/// The totals of each type per scan (repeated samples added, saturating).
fn totals_by_type(samples: &[ScanTypeSample]) -> BTreeMap<&str, BTreeMap<ScanKey, Totals>> {
    let mut by_type: BTreeMap<&str, BTreeMap<ScanKey, Totals>> = BTreeMap::new();

    for sample in samples {
        let scan: ScanKey = (sample.scanned_at, sample.history_id);
        let totals: &mut Totals = by_type
            .entry(sample.type_key.as_str())
            .or_default()
            .entry(scan)
            .or_default();

        totals.0 = totals.0.saturating_add(sample.bytes);
        totals.1 = totals.1.saturating_add(sample.files);
    } // End of for sample.

    by_type
} // End of fn totals_by_type.

/// One type's trend with a point for every scan in `scans`.
fn aligned_trend(
    type_key: &str,
    totals: &BTreeMap<ScanKey, Totals>,
    scans: &[ScanKey],
) -> TypeTrend {
    let points: Vec<TrendPoint> = scans
        .iter()
        .map(|scan| trend_point(*scan, totals.get(scan).copied()))
        .collect();

    TypeTrend {
        type_key: type_key.to_owned(),
        points,
    }
} // End of fn aligned_trend.

/// The point of one scan; `None` totals mean the type was missing from it.
fn trend_point(scan: ScanKey, totals: Option<Totals>) -> TrendPoint {
    let (scanned_at, history_id) = scan;
    let present = totals.is_some();
    let (bytes, files) = totals.unwrap_or_default();

    TrendPoint {
        history_id,
        scanned_at,
        bytes,
        files,
        present,
    }
} // End of fn trend_point.

/// The bytes of a trend's newest point (0 when it has none).
fn newest_bytes(trend: &TypeTrend) -> u64 {
    trend.points.last().map_or(0, |point| point.bytes)
} // End of fn newest_bytes.
