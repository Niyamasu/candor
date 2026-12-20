//! NTFS deleted-entry scan (part H.2.3) over the synthetic NTFS image of
//! `candor_testkit::images::ntfs` (labelled synthetic in its ground truth): S1 and S2 come back
//! byte-exact by SHA-256, S3 (fragmented) is Intact, S4 is PartiallyOverwritten, S5 is
//! Unrecoverable (LikelyTrimmed), a live file is never reported, and Intact is never reported
//! when any cluster of a deleted file is in use again. Every image is a `MemorySource`.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use candor_core::recovery::read::stream_pieces;
use candor_core::recovery::{
    CandidateData, CarveScope, Condition, DataPiece, FsKind, PartialReason, PathState,
    RecoveryCandidate, RecoveryScan, RecoveryScanOptions, RecoverySource, UnrecoverableReason,
    scan_source,
};
use candor_fs_parsers::ntfs::runlist::DataRun;
use candor_os::{ByteExtent, CancelToken, MemorySource};
use candor_testkit::images::ntfs::{
    CLUSTER_BYTES, NtfsImageBuilder, ROOT_RECORD, scenario_image, synthetic_content,
};
use candor_testkit::images::{ExpectedOutcome, Scenario, SyntheticImage, TruthFile, sha256_hex};
use proptest::prelude::*;

/// Scans `bytes` without carving, so every candidate comes from `$MFT`.
fn scan_bytes(bytes: Vec<u8>) -> RecoveryScan {
    let options = RecoveryScanOptions {
        carve: CarveScope::Off,
        ..RecoveryScanOptions::default()
    };
    let mut source = MemorySource::new(bytes);

    scan_source(&mut source, &options, &CancelToken::new()).unwrap()
}

/// The candidate whose path is the ground-truth path (`/` there, `\` in the scan).
fn candidate_for<'a>(scan: &'a RecoveryScan, file: &TruthFile) -> &'a RecoveryCandidate {
    let wanted = file.path.replace('/', "\\");

    scan.candidates
        .iter()
        .find(|candidate| {
            candidate
                .path
                .as_ref()
                .is_some_and(|path| path.to_string_lossy() == wanted)
        })
        .unwrap_or_else(|| panic!("no candidate for {}", file.path))
}

/// The SHA-256 of the candidate's recovered content, read back from the image.
fn recovered_sha256(image: &[u8], candidate: &RecoveryCandidate) -> String {
    match &candidate.data {
        CandidateData::Resident { bytes } => sha256_hex(bytes),
        CandidateData::Pieces { pieces } => {
            let mut source = MemorySource::new(image.to_vec());
            let mut content: Vec<u8> = Vec::new();
            let streamed = stream_pieces(
                &mut source,
                pieces,
                candidate.size,
                &CancelToken::new(),
                &mut |chunk: &[u8]| {
                    content.extend_from_slice(chunk);
                    Ok(())
                },
            )
            .unwrap();

            assert_eq!(streamed, candidate.size, "every byte is located");
            sha256_hex(&content)
        }
        other => panic!("unexpected data {other:?}"),
    }
}

/// The stored extents of a candidate (sparse pieces have none).
fn stored_extents(candidate: &RecoveryCandidate) -> Vec<ByteExtent> {
    match &candidate.data {
        CandidateData::Pieces { pieces } => pieces
            .iter()
            .filter_map(|piece| match piece {
                DataPiece::Stored { extent } => Some(*extent),
                DataPiece::Zeroes { .. } => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The deleted file of `scenario` in the image's ground truth.
fn truth_of(image: &SyntheticImage, scenario: Scenario) -> &TruthFile {
    image
        .truth
        .files
        .iter()
        .find(|file| file.deleted && file.scenario == scenario)
        .unwrap()
}

#[test]
fn the_image_is_detected_as_synthetic_ntfs() {
    let image = scenario_image().unwrap();
    let scan = scan_bytes(image.bytes.clone());

    assert!(image.truth.synthetic);
    assert_eq!(image.truth.file_system, "ntfs");
    assert_eq!(scan.file_system, Some(FsKind::Ntfs));
    assert!(scan.candidates.iter().all(|candidate| candidate.source
        == RecoverySource::FileSystemEntry {
            file_system: FsKind::Ntfs
        }));
}

#[test]
fn s1_resident_and_s2_contiguous_recover_byte_exact() {
    let image = scenario_image().unwrap();
    let scan = scan_bytes(image.bytes.clone());

    for scenario in [Scenario::S1, Scenario::S2] {
        let truth = truth_of(&image, scenario);
        let found = candidate_for(&scan, truth);

        assert_eq!(found.condition, Condition::Intact, "{scenario:?}");
        assert_eq!(found.path_state, PathState::Full, "{scenario:?}");
        assert_eq!(found.size, truth.size, "{scenario:?}");
        assert_eq!(
            recovered_sha256(&image.bytes, found),
            truth.sha256,
            "{scenario:?}"
        );
        assert_eq!(stored_extents(found), truth.extents, "{scenario:?}");
    }

    let s1 = candidate_for(&scan, truth_of(&image, Scenario::S1));

    assert!(matches!(s1.data, CandidateData::Resident { .. }));
}

#[test]
fn s3_fragmented_is_intact_and_byte_exact_on_ntfs() {
    let image = scenario_image().unwrap();
    let scan = scan_bytes(image.bytes.clone());
    let truth = truth_of(&image, Scenario::S3);
    let found = candidate_for(&scan, truth);

    assert_eq!(truth.expected, ExpectedOutcome::Intact);
    assert_eq!(found.condition, Condition::Intact);
    assert_eq!(
        stored_extents(found).len(),
        3,
        "three fragments, one going backwards"
    );
    assert_eq!(stored_extents(found), truth.extents);
    assert_eq!(recovered_sha256(&image.bytes, found), truth.sha256);
}

#[test]
fn s4_partly_overwritten_is_reported_so() {
    let image = scenario_image().unwrap();
    let scan = scan_bytes(image.bytes.clone());
    let found = candidate_for(&scan, truth_of(&image, Scenario::S4));

    assert_eq!(
        found.condition,
        Condition::PartiallyOverwritten {
            reason: PartialReason::SomeExtentsReused
        }
    );
    assert!(!found.is_intact_unverified());
}

#[test]
fn s5_trimmed_clusters_are_unrecoverable() {
    let image = scenario_image().unwrap();
    let scan = scan_bytes(image.bytes.clone());
    let found = candidate_for(&scan, truth_of(&image, Scenario::S5));

    assert_eq!(
        found.condition,
        Condition::Unrecoverable {
            reason: UnrecoverableReason::LikelyTrimmed
        }
    );
}

#[test]
fn every_deleted_file_is_found_and_no_live_file_is_reported() {
    let image = scenario_image().unwrap();
    let scan = scan_bytes(image.bytes.clone());
    let deleted: usize = image.truth.files.iter().filter(|file| file.deleted).count();
    let live: Vec<&TruthFile> = image
        .truth
        .files
        .iter()
        .filter(|file| !file.deleted)
        .collect();

    assert_eq!(scan.candidates.len(), deleted);
    assert!(!live.is_empty());

    for file in live {
        let wanted = file.path.replace('/', "\\");
        let is_reported = scan.candidates.iter().any(|candidate| {
            candidate
                .path
                .as_ref()
                .is_some_and(|path| path.to_string_lossy() == wanted)
        });

        assert!(!is_reported, "live file {} reported", file.path);
    }
}

#[test]
fn the_limitations_name_the_unused_ntfs_evidence() {
    let image = scenario_image().unwrap();
    let scan = scan_bytes(image.bytes);

    assert!(
        !scan.limitations.is_empty(),
        "the $UsnJrnl/$LogFile/$I30 limitation is always stated"
    );
}

/// A ten-cluster file at cluster 20, deleted, then one of its clusters taken by a live file.
fn image_with_reused_cluster(reused: u64) -> Vec<u8> {
    let cluster_bytes: usize = usize::try_from(CLUSTER_BYTES).unwrap();
    let mut builder = NtfsImageBuilder::new();
    let content = synthetic_content("victim", 10 * cluster_bytes - 7);
    let victim = builder
        .add_file(
            "victim.bin",
            ROOT_RECORD,
            &content,
            &[DataRun {
                lcn: Some(20),
                clusters: 10,
            }],
        )
        .unwrap();

    builder.delete(victim).unwrap();
    builder
        .add_file(
            "taker.bin",
            ROOT_RECORD,
            &synthetic_content("taker", cluster_bytes),
            &[DataRun {
                lcn: Some(20 + reused),
                clusters: 1,
            }],
        )
        .unwrap();

    builder.build("reused-cluster", Vec::new()).unwrap().bytes
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn intact_is_never_reported_when_a_cluster_is_in_use(reused in 0_u64..10) {
        let scan = scan_bytes(image_with_reused_cluster(reused));
        let victim = scan
            .candidates
            .iter()
            .find(|candidate| candidate.name.as_ref().is_some_and(|name| name.to_string_lossy() == "victim.bin"))
            .unwrap();

        prop_assert_ne!(victim.condition, Condition::Intact);
        prop_assert_eq!(
            victim.condition,
            Condition::PartiallyOverwritten { reason: PartialReason::SomeExtentsReused }
        );
        prop_assert_eq!(scan.candidates.len(), 1, "the live taker is never a candidate");
    }
}
