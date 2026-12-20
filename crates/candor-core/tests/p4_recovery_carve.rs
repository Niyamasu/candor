//! Deep scan (part H.2.4) over in-memory images: the committed carving seeds
//! (`fuzz/corpus/carve_*`) are written into the free clusters of a noise-filled image and must
//! come back byte-exact; a file cut by an allocated cluster is reported StructureInvalid at the
//! cut; random data gives no candidate. Every image is a `MemorySource` (nothing on disk).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::path::PathBuf;

use candor_core::recovery::scan::carve::{FIRST_READ_BYTES, carve};
use candor_core::recovery::{
    AllocationView, CandidateData, CandidateNote, CarveRegion, CarveScope, Condition, DataPiece,
    FsKind, PathState, RecoveryCandidate, RecoveryError, RecoveryScanOptions, RecoverySource,
    Verification, VolumeLayout, scan_source,
};
use candor_fs_parsers::carve::CarveFormat;
use candor_os::{CancelToken, MemorySource};
use sha2::{Digest, Sha256};

/// The test cluster size.
const CLUSTER: usize = 4096;

/// The seeds: corpus folder, file name and format.
const SEEDS: [(&str, &str, CarveFormat); 10] = [
    ("carve_jpeg", "baseline.jpg", CarveFormat::Jpeg),
    ("carve_jpeg", "two_scans.jpg", CarveFormat::Jpeg),
    ("carve_png", "gray.png", CarveFormat::Png),
    ("carve_png", "text.png", CarveFormat::Png),
    ("carve_zip", "stored.zip", CarveFormat::Zip),
    ("carve_zip", "descriptor.zip", CarveFormat::Zip),
    ("carve_pdf", "single.pdf", CarveFormat::Pdf),
    ("carve_pdf", "incremental.pdf", CarveFormat::Pdf),
    ("carve_mp4", "faststart.mp4", CarveFormat::Mp4),
    ("carve_mp4", "camera.mov", CarveFormat::Mp4),
];

/// An allocation bitmap over clusters numbered from 2, the data area at offset 0.
struct Bitmap {
    layout: VolumeLayout,
    allocated: Vec<bool>,
}

impl AllocationView for Bitmap {
    fn layout(&self) -> &VolumeLayout {
        &self.layout
    }

    fn is_allocated(&self, cluster: u64) -> bool {
        cluster
            .checked_sub(self.layout.first_cluster)
            .and_then(|index| self.allocated.get(usize::try_from(index).ok()?).copied())
            .unwrap_or(true)
    }
}

/// A noise-filled image with its allocation bitmap (every cluster free at first).
struct Image {
    bytes: Vec<u8>,
    bitmap: Bitmap,
}

impl Image {
    fn new(clusters: usize, seed: u64) -> Self {
        Self {
            bytes: noise(clusters * CLUSTER, seed),
            bitmap: Bitmap {
                layout: VolumeLayout {
                    file_system: FsKind::Fat32,
                    cluster_bytes: CLUSTER as u32,
                    heap_offset: 0,
                    first_cluster: 2,
                    cluster_count: clusters as u64,
                },
                allocated: vec![false; clusters],
            },
        }
    }

    /// Writes `data` from the start of cluster index `index`; returns its offset.
    fn place(&mut self, index: usize, data: &[u8]) -> u64 {
        let at: usize = index * CLUSTER;

        self.bytes[at..at + data.len()].copy_from_slice(data);
        at as u64
    }

    fn allocate(&mut self, index: usize) {
        self.bitmap.allocated[index] = true;
    }

    fn carve(&self, region: Region, options: &RecoveryScanOptions) -> Vec<RecoveryCandidate> {
        let mut source = MemorySource::new(self.bytes.clone());
        let region: CarveRegion<'_> = match region {
            Region::Free => CarveRegion::FreeSpace(&self.bitmap),
            Region::Whole => CarveRegion::WholeSource,
        };

        carve(&mut source, region, options, &CancelToken::new()).unwrap()
    }
}

#[derive(Clone, Copy)]
enum Region {
    Free,
    Whole,
}

/// Deterministic noise (xorshift64).
fn noise(length: usize, seed: u64) -> Vec<u8> {
    let mut state: u64 = seed | 1;
    let mut out: Vec<u8> = Vec::with_capacity(length + 8);

    while out.len() < length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend(state.to_le_bytes());
    }

    out.truncate(length);
    out
}

fn corpus(folder: &str, name: &str) -> Vec<u8> {
    let path: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(folder)
        .join(name);

    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

/// The single stored extent of a carved candidate.
fn extent_of(candidate: &RecoveryCandidate) -> (usize, usize) {
    match &candidate.data {
        CandidateData::Pieces { pieces } => match pieces.as_slice() {
            [DataPiece::Stored { extent }] => (extent.offset as usize, extent.length as usize),
            other => panic!("unexpected pieces {other:?}"),
        },
        other => panic!("unexpected data {other:?}"),
    }
}

/// A JPEG of about `length` bytes: the baseline seed after COM segments of at most `segment`
/// payload bytes.
fn large_jpeg(length: usize, segment: usize) -> Vec<u8> {
    let baseline: Vec<u8> = corpus("carve_jpeg", "baseline.jpg");
    let mut out: Vec<u8> = vec![0xFF, 0xD8];
    let mut filler: u8 = 0x20;

    while out.len() + baseline.len() < length {
        let payload_length: usize = (length - out.len() - baseline.len()).clamp(1, segment);

        out.extend([0xFF, 0xFE]);
        out.extend(u16::try_from(payload_length + 2).unwrap().to_be_bytes());
        out.extend(std::iter::repeat_n(filler, payload_length));
        filler = filler.wrapping_add(1) | 0x20;
    }

    out.extend_from_slice(&baseline[2..]);
    out
}

fn options() -> RecoveryScanOptions {
    RecoveryScanOptions {
        carve: CarveScope::FreeSpace,
        max_candidates: 1000,
    }
}

/// An image with every seed at an even cluster index from 2.
fn seeded_image() -> (Image, Vec<(u64, Vec<u8>, CarveFormat)>) {
    let mut image = Image::new(64, 0x5EED);
    let mut placed: Vec<(u64, Vec<u8>, CarveFormat)> = Vec::new();

    for (index, (folder, name, format)) in SEEDS.iter().enumerate() {
        let bytes: Vec<u8> = corpus(folder, name);
        let offset: u64 = image.place(2 + 2 * index, &bytes);

        placed.push((offset, bytes, *format));
    }

    (image, placed)
}

#[test]
fn every_seed_in_free_space_comes_back_byte_exact() {
    let (image, placed) = seeded_image();
    let found: Vec<RecoveryCandidate> = image.carve(Region::Free, &options());

    assert_eq!(found.len(), placed.len(), "{found:#?}");

    for (candidate, (offset, bytes, format)) in found.iter().zip(&placed) {
        let (at, length) = extent_of(candidate);

        assert_eq!(candidate.source, RecoverySource::Carved { format: *format });
        assert_eq!(at as u64, *offset);
        assert_eq!(candidate.size, bytes.len() as u64);
        assert_eq!(candidate.verification, Verification::StructureValid);
        assert_eq!(candidate.condition, Condition::Intact);
        assert_eq!(candidate.path_state, PathState::Unknown);
        assert!(candidate.name.is_none() && candidate.path.is_none());
        assert!(candidate.times.modified.is_none() && candidate.name_times.is_none());
        assert!(candidate.notes.is_empty());
        assert_eq!(sha256(&image.bytes[at..at + length]), sha256(bytes));
    }
}

#[test]
fn allocated_clusters_are_skipped_in_free_space_mode_only() {
    let mut image = Image::new(16, 0xA110C);
    let jpeg: Vec<u8> = corpus("carve_jpeg", "baseline.jpg");
    let offset: u64 = image.place(5, &jpeg);

    image.allocate(5);

    assert!(image.carve(Region::Free, &options()).is_empty());

    let whole: Vec<RecoveryCandidate> = image.carve(Region::Whole, &options());

    assert_eq!(whole.len(), 1);
    assert_eq!(extent_of(&whole[0]).0 as u64, offset);
    assert_eq!(whole[0].verification, Verification::StructureValid);
}

#[test]
fn a_file_cut_by_an_allocated_cluster_is_invalid_at_the_cut() {
    let mut image = Image::new(32, 0xF4A6);
    let jpeg: Vec<u8> = large_jpeg(3 * CLUSTER - 100, 65_533);
    let offset: u64 = image.place(10, &jpeg);

    image.allocate(11);

    let found: Vec<RecoveryCandidate> = image.carve(Region::Free, &options());

    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(extent_of(&found[0]), (offset as usize, CLUSTER));
    assert_eq!(
        found[0].verification,
        Verification::StructureInvalid {
            offset: CLUSTER as u64
        }
    );
    assert_eq!(
        found[0].notes,
        vec![CandidateNote::CarvedTruncated { at: CLUSTER as u64 }]
    );
    assert_eq!(found[0].condition, Condition::Intact);
}

#[test]
fn a_file_whose_next_free_cluster_holds_other_data_breaks_inside_it() {
    let mut image = Image::new(32, 0x0DD);
    let jpeg: Vec<u8> = large_jpeg(3 * CLUSTER - 100, 1000);
    let offset: u64 = image.place(10, &jpeg);
    let other: Vec<u8> = noise(CLUSTER, 0xBEEF);

    image.place(11, &other);

    let found: Vec<RecoveryCandidate> = image.carve(Region::Free, &options());
    let Verification::StructureInvalid { offset: broken_at } = found[0].verification else {
        panic!(
            "expected an invalid structure, got {:?}",
            found[0].verification
        );
    };

    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(extent_of(&found[0]).0 as u64, offset);
    assert!(broken_at > CLUSTER as u64, "broke at {broken_at}");
    assert_eq!(found[0].size, broken_at);
    assert!(found[0].notes.is_empty());
}

#[test]
fn a_file_longer_than_the_first_read_is_read_in_growing_steps() {
    let mut image = Image::new(1024, 0x6120);
    let jpeg: Vec<u8> = large_jpeg(usize::try_from(FIRST_READ_BYTES).unwrap() * 5 / 2, 65_533);
    let offset: u64 = image.place(100, &jpeg);
    let found: Vec<RecoveryCandidate> = image.carve(Region::Free, &options());
    let (at, length) = extent_of(&found[0]);

    assert_eq!(found.len(), 1);
    assert_eq!(at as u64, offset);
    assert_eq!(found[0].verification, Verification::StructureValid);
    assert_eq!(sha256(&image.bytes[at..at + length]), sha256(&jpeg));
}

#[test]
fn random_data_gives_no_candidate() {
    let image = Image::new(1024, 0x4D1B);
    let whole: Vec<RecoveryCandidate> = image.carve(Region::Whole, &options());
    let free: Vec<RecoveryCandidate> = image.carve(Region::Free, &options());

    println!(
        "random 4 MiB: {} whole-source and {} free-space candidates",
        whole.len(),
        free.len()
    );
    assert!(whole.is_empty(), "{whole:#?}");
    assert!(free.is_empty(), "{free:#?}");
}

#[test]
fn the_candidate_cap_stops_the_scan() {
    let (image, _) = seeded_image();
    let capped = RecoveryScanOptions {
        carve: CarveScope::FreeSpace,
        max_candidates: 3,
    };

    assert_eq!(image.carve(Region::Free, &capped).len(), 3);
}

#[test]
fn a_cancelled_scan_stops_with_cancelled() {
    let (image, _) = seeded_image();
    let mut source = MemorySource::new(image.bytes.clone());
    let cancel = CancelToken::new();

    cancel.cancel();

    let result = carve(
        &mut source,
        CarveRegion::FreeSpace(&image.bitmap),
        &options(),
        &cancel,
    );

    assert!(matches!(result, Err(RecoveryError::Cancelled)));
}

#[test]
fn an_unknown_source_is_carved_whole_through_the_scan() {
    let (image, placed) = seeded_image();
    let mut source = MemorySource::new(image.bytes.clone());
    let whole = RecoveryScanOptions {
        carve: CarveScope::WholeSource,
        max_candidates: 1000,
    };
    let scan = scan_source(&mut source, &whole, &CancelToken::new()).unwrap();
    let ids: Vec<u32> = scan
        .candidates
        .iter()
        .map(|candidate| candidate.id.0)
        .collect();

    assert_eq!(scan.file_system, None);
    assert_eq!(scan.candidates.len(), placed.len());
    assert_eq!(ids, (0..placed.len() as u32).collect::<Vec<u32>>());
}

#[test]
fn an_empty_free_space_map_finds_nothing() {
    let mut image = Image::new(8, 0xE);
    let jpeg: Vec<u8> = corpus("carve_jpeg", "baseline.jpg");

    image.place(0, &jpeg);

    for index in 0..8 {
        image.allocate(index);
    }

    assert!(image.carve(Region::Free, &options()).is_empty());
    assert_eq!(image.carve(Region::Whole, &options()).len(), 1);
}

/// The five formats, in the order of [`SIGNATURES`].
const FORMATS: [CarveFormat; 5] = [
    CarveFormat::Jpeg,
    CarveFormat::Png,
    CarveFormat::Zip,
    CarveFormat::Pdf,
    CarveFormat::Mp4,
];

/// The five start signatures, as the plan's table gives them.
const SIGNATURES: [&[u8]; 5] = [
    &[0xFF, 0xD8, 0xFF, 0xE0],
    &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
    b"PK\x03\x04",
    b"%PDF-",
    b"\0\0\0\x18ftyp",
];

#[test]
fn signatures_planted_in_random_data_are_never_valid() {
    let clusters: usize = 1024;
    let mut image = Image::new(clusters, 0x51C0);

    for index in 0..clusters {
        image.place(index, SIGNATURES[index % SIGNATURES.len()]);
    }

    let wide = RecoveryScanOptions {
        carve: CarveScope::FreeSpace,
        max_candidates: 2 * clusters,
    };
    let found: Vec<RecoveryCandidate> = image.carve(Region::Free, &wide);
    let valid: usize = found
        .iter()
        .filter(|candidate| candidate.verification == Verification::StructureValid)
        .count();

    println!(
        "4 MiB of noise with a signature at each of {clusters} clusters: {} candidates, {valid} \
         StructureValid",
        found.len()
    );

    for format in FORMATS {
        let of_format: Vec<&RecoveryCandidate> = found
            .iter()
            .filter(|candidate| candidate.source == RecoverySource::Carved { format })
            .collect();
        let cut: usize = of_format
            .iter()
            .filter(|candidate| !candidate.notes.is_empty())
            .count();
        let largest: u64 = of_format
            .iter()
            .map(|candidate| candidate.size)
            .max()
            .unwrap_or(0);

        println!(
            "  {format:?}: {} StructureInvalid ({cut} cut at the run end), largest {largest} bytes",
            of_format.len()
        );
    }

    assert_eq!(valid, 0, "{found:#?}");
    assert!(found.iter().all(|candidate| matches!(
        candidate.verification,
        Verification::StructureInvalid { .. }
    )));
}
