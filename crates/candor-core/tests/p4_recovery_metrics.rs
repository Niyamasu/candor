//! The recovery harness over every synthetic image (part H.2 "Tests", Phase 4 deliverable
//! `target/recovery-metrics.json`): each FAT32, exFAT and NTFS scenario image is scanned with
//! the default options (deleted entries, then a free-space deep scan) and measured against its
//! ground truth by `candor_core::recovery::harness::measure`.
//!
//! - Synthetic S1 and S2 must come back byte-exact (SHA-256), S5 must be Unrecoverable, and
//!   every deleted file must get the condition its truth expects; live control files are never
//!   reported.
//! - With `CANDOR_METRICS_DIR` set (by `cargo xtask recovery-metrics`), the measured numbers are
//!   written there as `recovery-metrics.json`; without it nothing is written.
//! - With `CANDOR_RECOVERY_IMAGES` set (the elevated CI job, after `cargo xtask images`), every
//!   `<name>.img` with a `<name>.truth.json` next to it is measured too. Windows-made images are
//!   measured, not asserted: their numbers are compared with the committed baseline by review.
//!
//! Every synthetic image is a `MemorySource`: nothing touches a disk.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::path::{Path, PathBuf};

use candor_core::recovery::harness::{
    FileMetrics, RecoveryMetrics, TruthManifest, TruthScenario, is_expected, measure, parse_truth,
    write_metrics,
};
use candor_core::recovery::{RecoveryScan, RecoveryScanOptions, scan_source};
use candor_os::{CancelToken, MemorySource};
use candor_testkit::images::exfat::exfat_image;
use candor_testkit::images::fat32::{HighWordDeletion, fat32_high_cluster_image, fat32_image};
use candor_testkit::images::{Scenario, SyntheticImage};

/// The folder the metrics file is written to, when set.
const METRICS_DIR_VARIABLE: &str = "CANDOR_METRICS_DIR";
/// The folder of Windows-made images, when set.
const IMAGES_DIR_VARIABLE: &str = "CANDOR_RECOVERY_IMAGES";
/// The scenarios the FAT32 and exFAT builders make.
const FS_SCENARIOS: [Scenario; 6] = [
    Scenario::S1,
    Scenario::S2,
    Scenario::S3,
    Scenario::S4,
    Scenario::S5,
    Scenario::S6,
];

/// Every synthetic image the testkit builds.
fn synthetic_images() -> Vec<SyntheticImage> {
    let mut images: Vec<SyntheticImage> = Vec::new();

    for scenario in FS_SCENARIOS {
        images.push(fat32_image(scenario, HighWordDeletion::Clear).unwrap());
    } // End of for scenario.

    images.push(fat32_high_cluster_image().unwrap());

    for scenario in FS_SCENARIOS {
        images.push(exfat_image(scenario).unwrap());
    } // End of for scenario.

    images.push(candor_testkit::images::ntfs::scenario_image().unwrap());
    images
} // End of fn synthetic_images.

/// Scans `bytes` with the default options and measures the result against `truth`.
fn measure_image(bytes: Vec<u8>, truth: &TruthManifest) -> RecoveryMetrics {
    let cancel = CancelToken::new();
    let options = RecoveryScanOptions::default();
    let mut source = MemorySource::new(bytes);
    let scan: RecoveryScan = scan_source(&mut source, &options, &cancel).unwrap();

    measure(truth, &scan.candidates, &mut source, &cancel).unwrap()
} // End of fn measure_image.

/// The testkit manifest in the core harness's shape (the same JSON).
fn manifest_of(image: &SyntheticImage) -> TruthManifest {
    let json: String = serde_json::to_string(&image.truth).unwrap();

    parse_truth(&json).unwrap()
} // End of fn manifest_of.

/// Every deleted file of `metrics` (the harness lists deleted files only; live ones are
/// counted in `live_file_hits`).
fn deleted_files(metrics: &RecoveryMetrics) -> impl Iterator<Item = &FileMetrics> {
    metrics.files.iter()
} // End of fn deleted_files.

/// Measures no candidates at all against `truth`.
fn measure_nothing(bytes: Vec<u8>, truth: &TruthManifest) -> RecoveryMetrics {
    let cancel = CancelToken::new();
    let mut source = MemorySource::new(bytes);

    measure(truth, &[], &mut source, &cancel).unwrap()
} // End of fn measure_nothing.

/// The Windows-made images (`<name>.img` + `<name>.truth.json`) in `folder`, sorted by name.
fn windows_images(folder: &Path) -> Vec<(PathBuf, PathBuf)> {
    let mut pairs: Vec<(PathBuf, PathBuf)> = std::fs::read_dir(folder)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "img"))
        .map(|image| {
            let truth: PathBuf = image.with_extension("truth.json");
            (image, truth)
        })
        .filter(|(_, truth)| truth.is_file())
        .collect();

    pairs.sort();
    pairs
} // End of fn windows_images.

#[test]
fn synthetic_images_meet_the_phase_4_bar_and_the_metrics_are_written() {
    let mut all: Vec<RecoveryMetrics> = Vec::new();

    for image in synthetic_images() {
        let truth: TruthManifest = manifest_of(&image);
        let metrics: RecoveryMetrics = measure_image(image.bytes, &truth);

        assert_eq!(
            metrics.live_file_hits, 0,
            "{}: a live file was reported",
            metrics.image
        );

        for file in deleted_files(&metrics) {
            let is_simple = matches!(file.scenario, TruthScenario::S1 | TruthScenario::S2);
            let is_trimmed = file.scenario == TruthScenario::S5;

            assert!(
                is_expected(file.expected, file.reported),
                "{} {}: expected {:?}, reported {:?}",
                metrics.image,
                file.path,
                file.expected,
                file.reported
            );

            if is_simple {
                assert!(
                    file.byte_exact,
                    "{} {} is not byte-exact",
                    metrics.image, file.path
                );
            } // End of if is_simple.

            if is_trimmed {
                assert!(
                    !file.byte_exact,
                    "{} {} trimmed yet exact",
                    metrics.image, file.path
                );
            } // End of if is_trimmed.
        } // End of for file.

        all.push(metrics);
    } // End of for image.

    if let Some(folder) = std::env::var_os(IMAGES_DIR_VARIABLE) {
        for (image, truth_path) in windows_images(Path::new(&folder)) {
            let truth: TruthManifest =
                parse_truth(&std::fs::read_to_string(&truth_path).unwrap()).unwrap();

            all.push(measure_image(std::fs::read(&image).unwrap(), &truth));
        } // End of for image.
    } // End of if let folder.

    if let Some(folder) = std::env::var_os(METRICS_DIR_VARIABLE) {
        std::fs::create_dir_all(&folder).unwrap();
        write_metrics(Path::new(&folder), &all).unwrap();
    } // End of if let folder.
}

#[test]
fn harness_counts_a_missing_file_as_not_found_and_nothing_as_exact() {
    let image: SyntheticImage = fat32_image(Scenario::S2, HighWordDeletion::Keep).unwrap();
    let truth: TruthManifest = manifest_of(&image);
    let metrics: RecoveryMetrics = measure_nothing(image.bytes, &truth);

    assert_eq!(metrics.deleted, 1);
    assert_eq!(metrics.found, 0);
    assert_eq!(metrics.byte_exact, 0);
    assert!(
        metrics
            .files
            .iter()
            .all(|file| !is_expected(file.expected, file.reported))
    );
}
