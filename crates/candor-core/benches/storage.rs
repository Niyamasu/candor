//! Criterion benches of the scan and the aggregation over a synthetic tree.
//!
//! The tree comes from [`synthetic::SyntheticVolume`] (no disk, nothing stored), 1,000,000
//! entries by default; set `CANDOR_BENCH_ENTRIES` for another size. Sample counts and times are
//! kept small so the whole run stays near a minute: run with
//! `cargo bench -p candor-core --bench storage`.

#![forbid(unsafe_code)]

#[path = "support/synthetic.rs"]
mod synthetic;

use std::hint::black_box;
use std::path::PathBuf;
use std::time::Duration;

use candor_core::CoreError;
use candor_core::storage::RunControl;
use candor_core::storage::aggregate::{SizeBasis, compute_subtree_totals, type_totals};
use candor_core::storage::analyses::largest::largest_files;
use candor_core::storage::scan::{ScanOptions, ScanOutcome, scan};
use candor_core::storage::tree::ScanTree;
use candor_os::{CancelToken, NullProgress};
use criterion::{BenchmarkGroup, Criterion, Throughput, measurement::WallTime};
use synthetic::{Shape, SyntheticVolume};

/// Entries in the benched tree when `CANDOR_BENCH_ENTRIES` is not set.
const DEFAULT_ENTRIES: u64 = 1_000_000;
/// Samples per bench (criterion's minimum is 10).
const SAMPLES: usize = 10;
/// Measurement time per bench.
const MEASUREMENT: Duration = Duration::from_secs(10);
/// Warm-up time per bench.
const WARM_UP: Duration = Duration::from_secs(1);
/// How many largest files the ranking bench asks for.
const TOP_FILES: usize = 100;
/// The root of the synthetic tree.
const ROOT: &str = r"S:\synthetic";

fn main() {
    let entries: u64 = bench_entries();
    let volume = SyntheticVolume::new(ROOT, Shape::for_entries(entries));
    let mut criterion: Criterion = Criterion::default().configure_from_args();

    bench_scan(&mut criterion, &volume);

    match scan_volume(&volume) {
        Ok(outcome) => bench_aggregation(&mut criterion, outcome.tree, &volume),
        Err(error) => eprintln!("storage bench: the setup scan failed: {error}"),
    } // End of match scan_volume.

    criterion.final_summary();
} // End of fn main.

/// The tree size from `CANDOR_BENCH_ENTRIES`, else [`DEFAULT_ENTRIES`].
fn bench_entries() -> u64 {
    std::env::var("CANDOR_BENCH_ENTRIES")
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(DEFAULT_ENTRIES)
} // End of fn bench_entries.

/// Scans the whole synthetic volume with the default options.
fn scan_volume(volume: &SyntheticVolume) -> Result<ScanOutcome, CoreError> {
    let cancel = CancelToken::new();
    let control = RunControl::new(&cancel, &NullProgress);
    let roots: Vec<PathBuf> = vec![volume.root().to_path_buf()];

    scan(volume, &roots, &ScanOptions::default(), control)
} // End of fn scan_volume.

/// A bench group with the small sample settings and the tree's entry count as throughput.
fn configured_group<'a>(
    criterion: &'a mut Criterion,
    name: &str,
    volume: &SyntheticVolume,
) -> BenchmarkGroup<'a, WallTime> {
    let entries: u64 = volume.shape().entries();
    let mut group: BenchmarkGroup<'a, WallTime> = criterion.benchmark_group(name);

    group
        .sample_size(SAMPLES)
        .measurement_time(MEASUREMENT)
        .warm_up_time(WARM_UP)
        .throughput(Throughput::Elements(entries));
    group
} // End of fn configured_group.

/// Benches a full scan of the synthetic tree (tree drop excluded).
fn bench_scan(criterion: &mut Criterion, volume: &SyntheticVolume) {
    let mut group: BenchmarkGroup<'_, WallTime> = configured_group(criterion, "scan", volume);

    group.bench_function("synthetic_tree", |bencher| {
        bencher.iter_with_large_drop(|| scan_volume(black_box(volume)));
    }); // End of closure synthetic_tree.
    group.finish();
} // End of fn bench_scan.

/// Benches subtree totals, type totals and the largest-files ranking on one scanned tree.
fn bench_aggregation(criterion: &mut Criterion, mut tree: ScanTree, volume: &SyntheticVolume) {
    let mut group: BenchmarkGroup<'_, WallTime> = configured_group(criterion, "aggregate", volume);

    group.bench_function("subtree_totals", |bencher| {
        bencher.iter(|| compute_subtree_totals(black_box(&mut tree)));
    }); // End of closure subtree_totals.
    group.bench_function("type_totals", |bencher| {
        bencher.iter(|| type_totals(black_box(&tree), SizeBasis::Allocated));
    }); // End of closure type_totals.
    group.bench_function("largest_files", |bencher| {
        bencher.iter(|| largest_files(black_box(&tree), TOP_FILES, SizeBasis::Allocated));
    }); // End of closure largest_files.
    group.finish();
} // End of fn bench_aggregation.
