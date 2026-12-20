//! FAT32 and exFAT deleted-entry recovery (part H.2.3) over synthetic in-memory images
//! (`candor_testkit::images::{fat32, exfat}`, labelled synthetic): S1 and S2 come back
//! byte-exact by SHA-256, S5 is Unrecoverable (LikelyTrimmed), S4 is PartiallyOverwritten,
//! S6 leaves no file-system candidate, S3 is read assumed contiguous, a cleared FAT32 high word
//! is chosen by content signature, and live files are never candidates. Every image is a
//! `MemorySource`: nothing touches a disk.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::sync::OnceLock;

use candor_core::recovery::read::read_prefix;
use candor_core::recovery::scan::{exfat, fat32};
use candor_core::recovery::{
    CandidateData, CandidateNote, CarveScope, Condition, FsKind, PartialReason, PathState,
    RecoveryCandidate, RecoveryError, RecoveryScan, RecoveryScanOptions, RecoverySource,
    UnrecoverableReason, Verification, scan_source,
};
use candor_fs_parsers::carve;
use candor_fs_parsers::fat::dir_entry::dos_timestamp_to_filetime;
use candor_os::{CancelToken, FileTime, MemorySource};
use candor_testkit::images::exfat::{
    EXFAT_TEST_INCREMENT, EXFAT_TEST_TIMESTAMP, EXFAT_TEST_UTC_OFFSET, exfat_image,
};
use candor_testkit::images::fat32::{HighWordDeletion, fat32_high_cluster_image, fat32_image};
use candor_testkit::images::{Scenario, SyntheticImage, TruthFile, sha256_hex};
use proptest::prelude::*;

/// FILETIME ticks per hour.
const HOUR_TICKS: u64 = 3600 * 10_000_000;

/// The two synthetic file systems.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fs {
    Fat32,
    Exfat,
}

const BOTH: [Fs; 2] = [Fs::Fat32, Fs::Exfat];

fn image(fs: Fs, scenario: Scenario) -> SyntheticImage {
    match fs {
        Fs::Fat32 => fat32_image(scenario, HighWordDeletion::Keep).unwrap(),
        Fs::Exfat => exfat_image(scenario).unwrap(),
    }
}

fn kind(fs: Fs) -> FsKind {
    match fs {
        Fs::Fat32 => FsKind::Fat32,
        Fs::Exfat => FsKind::Exfat,
    }
}

fn options(carve: CarveScope) -> RecoveryScanOptions {
    RecoveryScanOptions {
        carve,
        max_candidates: 10_000,
    }
}

/// Scans `image` without deep scan.
fn scan(image: &SyntheticImage) -> (MemorySource, RecoveryScan) {
    let mut source = MemorySource::new(image.bytes.clone());
    let result = scan_source(&mut source, &options(CarveScope::Off), &CancelToken::new()).unwrap();
    (source, result)
}

/// The scenario's deleted target file of the truth.
fn target(image: &SyntheticImage) -> &TruthFile {
    image
        .truth
        .files
        .iter()
        .find(|file| file.deleted && file.path.starts_with("Docs/S"))
        .expect("the image has a deleted target")
}

fn windows_path(path: &str) -> String {
    path.replace('/', "\\")
}

/// The file-system candidate whose path is the truth path.
fn find<'a>(scan: &'a RecoveryScan, truth: &TruthFile) -> Option<&'a RecoveryCandidate> {
    let wanted = windows_path(&truth.path);
    scan.candidates.iter().find(|candidate| {
        let is_entry = matches!(candidate.source, RecoverySource::FileSystemEntry { .. });
        let path = candidate.path.as_ref().map(|path| path.to_string_lossy());
        is_entry && path.as_deref() == Some(wanted.as_str())
    })
}

/// The candidate's content as the restore would read it.
fn recovered(source: &mut MemorySource, candidate: &RecoveryCandidate) -> Vec<u8> {
    let CandidateData::Pieces { pieces } = &candidate.data else {
        panic!("expected pieces, got {:?}", candidate.data);
    };
    read_prefix(
        source,
        pieces,
        candidate.size,
        u64::MAX,
        &CancelToken::new(),
    )
    .unwrap()
}

#[test]
fn s1_and_s2_come_back_byte_exact_on_both_file_systems() {
    for fs in BOTH {
        for scenario in [Scenario::S1, Scenario::S2] {
            let image = image(fs, scenario);
            let truth = target(&image);
            let (mut source, scan) = scan(&image);
            let found = find(&scan, truth).unwrap_or_else(|| panic!("{fs:?} {scenario:?}"));

            assert_eq!(scan.file_system, Some(kind(fs)));
            assert_eq!(
                found.source,
                RecoverySource::FileSystemEntry {
                    file_system: kind(fs)
                }
            );
            assert_eq!(found.path_state, PathState::Full);
            assert_eq!(found.size, truth.size);
            assert_eq!(found.condition, Condition::Intact, "{fs:?} {scenario:?}");
            assert_eq!(
                sha256_hex(&recovered(&mut source, found)),
                truth.sha256,
                "{fs:?} {scenario:?}"
            );
            assert!(!found.notes.contains(&CandidateNote::FirstClusterGuessed));
            assert!(!found.notes.contains(&CandidateNote::SetChecksumMismatch));
        }
    }
}

#[test]
fn verification_follows_the_content_signature_when_a_validator_matches() {
    for fs in BOTH {
        let image = image(fs, Scenario::S2);
        let (mut source, scan) = scan(&image);
        let found = find(&scan, target(&image)).unwrap();
        let bytes = recovered(&mut source, found);

        if carve::detect(&bytes).is_some() {
            assert_eq!(found.verification, Verification::StructureValid, "{fs:?}");
        } else {
            assert_eq!(found.verification, Verification::NotCheckable, "{fs:?}");
        }
    }
}

#[test]
fn a_cleared_high_word_on_a_small_volume_keeps_the_entry_byte_exact() {
    let image = fat32_image(Scenario::S2, HighWordDeletion::Clear).unwrap();
    let truth = target(&image);
    let (mut source, scan) = scan(&image);
    let found = find(&scan, truth).unwrap();

    assert_eq!(sha256_hex(&recovered(&mut source, found)), truth.sha256);
    assert_eq!(found.condition, Condition::Intact);
}

#[test]
fn live_files_are_never_candidates() {
    for fs in BOTH {
        for scenario in [Scenario::S1, Scenario::S3, Scenario::S4] {
            let image = image(fs, scenario);
            let (_, scan) = scan(&image);

            for live in image.truth.files.iter().filter(|file| !file.deleted) {
                assert!(
                    find(&scan, live).is_none(),
                    "{fs:?} {scenario:?} {}",
                    live.path
                );
            }
        }
    }
}

#[test]
fn s5_is_unrecoverable_likely_trimmed_on_both_file_systems() {
    for fs in BOTH {
        let image = image(fs, Scenario::S5);
        let (_, scan) = scan(&image);
        let found = find(&scan, target(&image)).unwrap();

        assert_eq!(
            found.condition,
            Condition::Unrecoverable {
                reason: UnrecoverableReason::LikelyTrimmed
            },
            "{fs:?}"
        );
        assert_eq!(found.verification, Verification::NotCheckable);
    }
}

#[test]
fn s4_is_partially_overwritten_and_never_intact() {
    for fs in BOTH {
        let image = image(fs, Scenario::S4);
        let (_, scan) = scan(&image);
        let found = find(&scan, target(&image)).unwrap();

        assert_eq!(
            found.condition,
            Condition::PartiallyOverwritten {
                reason: PartialReason::SomeExtentsReused
            },
            "{fs:?}"
        );
    }
}

#[test]
fn s6_leaves_no_file_system_candidate_and_only_carving_finds_the_file() {
    for fs in BOTH {
        let image = image(fs, Scenario::S6);
        let truth = target(&image);
        let (_, scan) = scan(&image);

        assert!(find(&scan, truth).is_none(), "{fs:?}");
        assert!(
            scan.candidates.iter().all(|candidate| !matches!(
                candidate.source,
                RecoverySource::FileSystemEntry { .. }
            )),
            "{fs:?}"
        );

        let mut source = MemorySource::new(image.bytes.clone());
        let carved = scan_source(
            &mut source,
            &options(CarveScope::FreeSpace),
            &CancelToken::new(),
        )
        .unwrap();
        let has_carved_match = carved.candidates.iter().any(|candidate| {
            let is_carved = matches!(candidate.source, RecoverySource::Carved { .. });
            is_carved && sha256_hex(&recovered(&mut source, candidate)) == truth.sha256
        });

        assert!(
            has_carved_match,
            "{fs:?}: deep scan finds the S6 file byte-exact"
        );
    }
}

#[test]
fn s3_is_read_assumed_contiguous_and_not_byte_exact() {
    for fs in BOTH {
        let image = image(fs, Scenario::S3);
        let truth = target(&image);
        let (mut source, scan) = scan(&image);
        let found = find(&scan, truth).unwrap();
        let bytes = recovered(&mut source, found);

        assert!(
            found.notes.contains(&CandidateNote::AssumedContiguous),
            "{fs:?}"
        );
        assert_ne!(sha256_hex(&bytes), truth.sha256, "{fs:?}");
        assert_ne!(
            found.condition,
            Condition::Intact,
            "{fs:?}: the splitter is live"
        );
        // StructureInvalid needs the carve builder's validators: asserted only when the
        // content's signature is recognised.
        if carve::detect(&bytes).is_some() {
            assert!(
                matches!(found.verification, Verification::StructureInvalid { .. }),
                "{fs:?}: {:?}",
                found.verification
            );
        }
    }
}

#[test]
fn a_cleared_high_word_is_chosen_by_content_signature() {
    let image = fat32_high_cluster_image().unwrap();
    let (mut source, scan) = scan(&image);
    let target = image
        .truth
        .files
        .iter()
        .find(|file| file.path.ends_with(".jpg"))
        .unwrap();
    let filler = image
        .truth
        .files
        .iter()
        .find(|file| file.path == "filler.bin")
        .unwrap();
    let found = find(&scan, target).unwrap();
    let found_filler = find(&scan, filler).unwrap();

    assert!(found.notes.contains(&CandidateNote::FirstClusterGuessed));
    assert_eq!(sha256_hex(&recovered(&mut source, found)), target.sha256);
    assert_eq!(found.condition, Condition::Intact);
    // The filler matches no signature: its stored cluster stays and nothing is guessed.
    assert!(
        !found_filler
            .notes
            .contains(&CandidateNote::FirstClusterGuessed)
    );
    assert_eq!(
        sha256_hex(&recovered(&mut source, found_filler)),
        filler.sha256
    );
    assert!(
        scan.limitations
            .iter()
            .any(|limitation| limitation.what().id() == "recovery-fat-limit-guessed-what")
    );
}

#[test]
fn exfat_times_are_decoded_to_utc_filetime() {
    let image = image(Fs::Exfat, Scenario::S1);
    let (_, scan) = scan(&image);
    let found = find(&scan, target(&image)).unwrap();
    let local = dos_timestamp_to_filetime(EXFAT_TEST_TIMESTAMP, EXFAT_TEST_INCREMENT).unwrap();
    let local_access = dos_timestamp_to_filetime(EXFAT_TEST_TIMESTAMP, 0).unwrap();

    // The images record UTC-3, so UTC is three hours later.
    assert_eq!(EXFAT_TEST_UTC_OFFSET, 0x80 | 0x74);
    assert_eq!(found.times.created, Some(FileTime(local + 3 * HOUR_TICKS)));
    assert_eq!(found.times.modified, Some(FileTime(local + 3 * HOUR_TICKS)));
    assert_eq!(
        found.times.accessed,
        Some(FileTime(local_access + 3 * HOUR_TICKS))
    );
    assert_eq!(found.name_times, None);
}

#[test]
fn fat32_times_are_decoded() {
    let image = image(Fs::Fat32, Scenario::S1);
    let (_, scan) = scan(&image);
    let found = find(&scan, target(&image)).unwrap();

    assert!(found.times.modified.is_some());
    assert!(found.times.created.is_some());
}

#[test]
fn a_damaged_exfat_set_is_kept_with_a_checksum_note() {
    let mut image = image(Fs::Exfat, Scenario::S1);
    let name: Vec<u8> = "S1 photo"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let name_at = image
        .bytes
        .windows(name.len())
        .position(|window| window == name.as_slice())
        .unwrap();
    // The File entry is two entries before the name's File Name entry (name at byte 2).
    let file_entry = name_at - 2 - 64;
    assert_eq!(image.bytes[file_entry], 0x05, "a deleted File entry");
    // Change LastAccessedTimestamp: the name stays, the SetChecksum no longer matches.
    image.bytes[file_entry + 16] ^= 0x01;

    let (_, scan) = scan(&image);
    let found = find(&scan, target(&image)).unwrap();

    assert!(found.notes.contains(&CandidateNote::SetChecksumMismatch));
}

#[test]
fn a_cancelled_scan_stops_on_both_file_systems() {
    for fs in BOTH {
        let image = image(fs, Scenario::S1);
        let mut source = MemorySource::new(image.bytes.clone());
        let cancel = CancelToken::new();
        cancel.cancel();
        let result = match fs {
            Fs::Fat32 => fat32::scan(&mut source, &options(CarveScope::Off), &cancel),
            Fs::Exfat => exfat::scan(&mut source, &options(CarveScope::Off), &cancel),
        };

        assert!(matches!(result, Err(RecoveryError::Cancelled)), "{fs:?}");
    }
}

#[test]
fn the_other_file_system_is_refused_by_each_scanner() {
    let fat = image(Fs::Fat32, Scenario::S1);
    let ex = image(Fs::Exfat, Scenario::S1);
    let none = CancelToken::new();
    let off = options(CarveScope::Off);

    assert!(matches!(
        exfat::scan(&mut MemorySource::new(fat.bytes.clone()), &off, &none),
        Err(RecoveryError::Format { .. })
    ));
    assert!(matches!(
        fat32::scan(&mut MemorySource::new(ex.bytes.clone()), &off, &none),
        Err(RecoveryError::Format { .. })
    ));
}

#[test]
fn a_truncated_image_fails_without_panicking() {
    for fs in BOTH {
        let image = image(fs, Scenario::S2);
        let cut = image.bytes[..64 * 1024].to_vec();
        let mut source = MemorySource::new(cut);
        let result = match fs {
            Fs::Fat32 => fat32::scan(&mut source, &options(CarveScope::Off), &CancelToken::new()),
            Fs::Exfat => exfat::scan(&mut source, &options(CarveScope::Off), &CancelToken::new()),
        };

        assert!(result.is_err(), "{fs:?}");
    }
}

fn fat_s1() -> &'static Vec<u8> {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| image(Fs::Fat32, Scenario::S1).bytes)
}

fn exfat_s1() -> &'static Vec<u8> {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| image(Fs::Exfat, Scenario::S1).bytes)
}

/// Overwrites `bytes` at the given positions of its first `span` bytes.
fn corrupt(base: &[u8], span: usize, edits: &[(usize, u8)]) -> Vec<u8> {
    let mut bytes = base.to_vec();
    for (position, value) in edits {
        bytes[position % span] = *value;
    }
    bytes
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn corrupted_metadata_never_panics_either_scanner(
        edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..64)
    ) {
        // The first 600 KiB hold both images' boot regions, FATs, bitmaps and folders.
        let span = 600 * 1024;
        let options = options(CarveScope::Off);
        let fat = corrupt(fat_s1(), span, &edits);
        let ex = corrupt(exfat_s1(), span, &edits);
        let _ = fat32::scan(&mut MemorySource::new(fat), &options, &CancelToken::new());
        let _ = exfat::scan(&mut MemorySource::new(ex), &options, &CancelToken::new());
    }
}
