//! Synthetic FAT32 images: `fatfs` formats an in-memory buffer (`std::io::Cursor`), writes the
//! scenario files and deletes them. `fatfs` frees the chain and writes 0xE5 only; the
//! [`HighWordDeletion::Clear`] option also clears the first cluster's high word, as a 2012
//! practitioner report says Windows does (unverified; see PLAN.md H.2.3).
//!
//! Ground-truth extents are found independently of Candor's parsers: each 512-byte chunk of a
//! file's content is located in the image by content search.

use std::collections::HashMap;
use std::io::{Cursor, Seek, SeekFrom, Write};

use candor_fs_parsers::extent::ByteExtent;

use crate::images::truth::{
    ExpectedOutcome, GroundTruth, Scenario, SyntheticImage, TruthFile, sha256_hex,
};

/// Sectors of a synthetic FAT32 image (more than 65 525 clusters of 512 bytes, so fatfs and
/// Windows both see FAT32, and clusters above 0xFFFF exist).
pub const FAT32_IMAGE_SECTORS: u32 = 72_000;

/// Bytes per sector and per cluster of the synthetic images.
pub const FAT32_CLUSTER_BYTES: u32 = 512;

/// The size of the S1 file (one cluster).
pub const SMALL_FILE_BYTES: usize = 300;

/// The size of the S2, S4, S5 and S6 file (128 clusters).
pub const LARGE_FILE_BYTES: usize = 64 * 1024;

/// The first part of the S3 file, written before the file that splits it.
const FRAGMENT_HEAD_BYTES: usize = 4 * 512;

/// The size of the file that splits the S3 file.
const SPLITTER_BYTES: usize = 4 * 512;

/// The S3 file's size.
pub const FRAGMENTED_FILE_BYTES: usize = 12 * 512 + 100;

/// The size of the filler that pushes a file past cluster 0xFFFF.
const FILLER_BYTES: usize = 65_600 * 512;

/// The JPEG bytes that do not belong to a comment segment.
const JPEG_FIXED_BYTES: usize = 174;

/// The largest payload of one JPEG comment segment.
const JPEG_MAX_COMMENT_PAYLOAD: usize = 65_533;

/// How a deletion treats the first cluster's high word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HighWordDeletion {
    /// fatfs behaviour: the entry keeps its first cluster.
    Keep,
    /// The reported Windows behaviour: the high 16 bits are cleared too.
    Clear,
} // End of enum HighWordDeletion.

/// Why a synthetic FAT32 image could not be built.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Fat32ImageError {
    /// fatfs failed.
    #[error("fatfs failed while {step}")]
    Fatfs {
        /// What the builder was doing.
        step: &'static str,
        /// The I/O error fatfs returned.
        #[source]
        source: std::io::Error,
    },
    /// A file's content was not found in the image.
    #[error("the content of {path} was not found in the image")]
    ContentNotFound {
        /// The file's path.
        path: String,
    },
    /// The deleted entry of a file was not found.
    #[error("the deleted entry of {path} was not found")]
    EntryNotFound {
        /// The file's path.
        path: String,
    },
    /// The S3 file was not fragmented, so the scenario is skipped.
    #[error("the S3 file was not fragmented")]
    NotFragmented,
    /// The scenario has no FAT32 form (S7 belongs to the Recycle Bin).
    #[error("scenario {0:?} has no FAT32 image")]
    Unsupported(Scenario),
} // End of enum Fat32ImageError.

/// One file the builder writes.
struct PlannedFile {
    /// The path, `/`-separated.
    path: &'static str,
    /// The content.
    content: Vec<u8>,
} // End of struct PlannedFile.

/// Builds the synthetic FAT32 image of `scenario` (S1 to S6).
///
/// Every image holds a live control file `Docs/keep.txt` next to the scenario's file
/// `Docs/<scenario> photo é.jpg`.
///
/// # Errors
///
/// [`Fat32ImageError`] when fatfs fails, the oracle cannot place the content, S3 did not
/// fragment, or the scenario is S7.
pub fn fat32_image(
    scenario: Scenario,
    deletion: HighWordDeletion,
) -> Result<SyntheticImage, Fat32ImageError> {
    let mut bytes: Vec<u8> = formatted_volume()?;
    let control = PlannedFile {
        path: "Docs/keep.txt",
        content: random_bytes(7, 1_000),
    };
    let target_path: &'static str = target_path(scenario);
    let files: Vec<TruthFile> = match scenario {
        Scenario::S1 | Scenario::S2 | Scenario::S5 => {
            build_simple(&mut bytes, scenario, target_path, &control, deletion)?
        }
        Scenario::S3 => build_fragmented(&mut bytes, target_path, &control)?,
        Scenario::S4 => build_overwritten(&mut bytes, target_path, &control, deletion)?,
        Scenario::S6 => build_formatted(&mut bytes, target_path)?,
        Scenario::S7 => return Err(Fat32ImageError::Unsupported(scenario)),
    }; // End of match scenario.
    let truth = GroundTruth {
        image: format!("fat32-{}", scenario_name(scenario)),
        file_system: "fat32".to_owned(),
        synthetic: true,
        files,
    };

    Ok(SyntheticImage { bytes, truth })
} // End of fn fat32_image.

/// Builds an image whose deleted file starts above cluster 0xFFFF with its high word cleared;
/// a deleted random filler below it makes the low word alone point at free clusters too, so
/// only the content signature can choose.
///
/// # Errors
///
/// As [`fat32_image`].
pub fn fat32_high_cluster_image() -> Result<SyntheticImage, Fat32ImageError> {
    let mut bytes: Vec<u8> = formatted_volume()?;
    let filler = PlannedFile {
        path: "filler.bin",
        content: random_bytes(11, FILLER_BYTES),
    };
    let target = PlannedFile {
        path: "Docs/high photo.jpg",
        content: jpeg_content(12, LARGE_FILE_BYTES),
    };

    write_files(&mut bytes, &[&filler, &target])?;

    let filler_extents: Vec<ByteExtent> = locate_content(&bytes, &filler)?;
    let target_extents: Vec<ByteExtent> = locate_content(&bytes, &target)?;

    delete_files(&mut bytes, &[filler.path, target.path])?;
    clear_high_word(&mut bytes, &target, &target_extents)?;

    let files: Vec<TruthFile> = vec![
        truth_file(
            &filler,
            filler_extents,
            Scenario::S2,
            ExpectedOutcome::Intact,
            true,
        ),
        truth_file(
            &target,
            target_extents,
            Scenario::S2,
            ExpectedOutcome::Intact,
            true,
        ),
    ];
    let truth = GroundTruth {
        image: "fat32-high-cluster".to_owned(),
        file_system: "fat32".to_owned(),
        synthetic: true,
        files,
    };

    Ok(SyntheticImage { bytes, truth })
} // End of fn fat32_high_cluster_image.

/// A JPEG of exactly `size` bytes (178 or more): SOI, JFIF APP0, comment segments of seeded
/// random bytes, quantization, frame and Huffman tables, a scan of 16 bytes without 0xFF, EOI.
/// Each 512-byte chunk of it is unique for a given seed.
#[must_use]
pub fn jpeg_content(seed: u64, size: usize) -> Vec<u8> {
    let mut random = XorShift::new(seed);
    let mut bytes: Vec<u8> = Vec::with_capacity(size);
    let comment_total: usize = size.saturating_sub(JPEG_FIXED_BYTES);

    bytes.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]);
    bytes.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
    push_comments(&mut bytes, comment_total, &mut random);
    push_tables(&mut bytes);
    bytes.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);

    for _ in 0..16 {
        let scan_byte: u8 = random.next_byte() & 0x7F;

        bytes.push(scan_byte);
    } // End of for scan byte.

    bytes.extend_from_slice(&[0xFF, 0xD9]);
    bytes
} // End of fn jpeg_content.

/// `length` seeded pseudo-random bytes (xorshift64*).
#[must_use]
pub fn random_bytes(seed: u64, length: usize) -> Vec<u8> {
    let mut random = XorShift::new(seed);

    (0..length).map(|_| random.next_byte()).collect()
} // End of fn random_bytes.

/// Appends comment segments of exactly `total` bytes (0, or at least 4).
fn push_comments(bytes: &mut Vec<u8>, total: usize, random: &mut XorShift) {
    let mut remaining: usize = total;

    while remaining >= 4 {
        let mut payload: usize = (remaining - 4).min(JPEG_MAX_COMMENT_PAYLOAD);
        let leftover: usize = remaining - 4 - payload;
        let would_strand = leftover > 0 && leftover < 4;

        if would_strand {
            payload -= 4 - leftover;
        } // End of if would_strand.

        let length: u16 = u16::try_from(payload + 2).unwrap_or(u16::MAX);

        bytes.extend_from_slice(&[0xFF, 0xFE]);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend((0..payload).map(|_| random.next_byte()));
        remaining -= payload + 4;
    } // End of while remaining.
} // End of fn push_comments.

/// Appends a quantization table, a 1x1 grayscale baseline frame and DC and AC Huffman tables.
fn push_tables(bytes: &mut Vec<u8>) {
    bytes.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    bytes.extend_from_slice(&[0x01; 64]);
    bytes.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    ]);

    for class in [0x00_u8, 0x10] {
        bytes.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x14, class, 0x01]);
        bytes.extend_from_slice(&[0x00; 15]);
        bytes.push(0x00);
    } // End of for class.
} // End of fn push_tables.

/// A seeded xorshift64* generator.
struct XorShift {
    /// The state (never 0).
    state: u64,
} // End of struct XorShift.

impl XorShift {
    /// A generator from `seed`.
    fn new(seed: u64) -> Self {
        Self {
            state: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
        }
    } // End of fn new.

    /// The next byte.
    fn next_byte(&mut self) -> u8 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;

        let mixed: u64 = self.state.wrapping_mul(0x2545_F491_4F6C_DD1D);

        mixed.to_le_bytes()[7]
    } // End of fn next_byte.
} // End of impl XorShift.

/// The scenario file's path.
fn target_path(scenario: Scenario) -> &'static str {
    match scenario {
        Scenario::S1 => "Docs/S1 photo é.jpg",
        Scenario::S2 => "Docs/S2 photo é.jpg",
        Scenario::S3 => "Docs/S3 photo é.jpg",
        Scenario::S4 => "Docs/S4 photo é.jpg",
        Scenario::S5 => "Docs/S5 photo é.jpg",
        Scenario::S6 => "Docs/S6 photo é.jpg",
        Scenario::S7 => "Docs/S7 photo é.jpg",
    } // End of match scenario.
} // End of fn target_path.

/// The scenario's lowercase name.
fn scenario_name(scenario: Scenario) -> &'static str {
    match scenario {
        Scenario::S1 => "s1",
        Scenario::S2 => "s2",
        Scenario::S3 => "s3",
        Scenario::S4 => "s4",
        Scenario::S5 => "s5",
        Scenario::S6 => "s6",
        Scenario::S7 => "s7",
    } // End of match scenario.
} // End of fn scenario_name.

/// A zeroed buffer formatted as FAT32 with 512-byte clusters.
fn formatted_volume() -> Result<Vec<u8>, Fat32ImageError> {
    let length: usize = (FAT32_IMAGE_SECTORS as usize) * (FAT32_CLUSTER_BYTES as usize);
    let mut bytes: Vec<u8> = vec![0; length];

    format(&mut bytes)?;
    Ok(bytes)
} // End of fn formatted_volume.

/// Formats `bytes` as FAT32 (also the S6 quick format: FATs and root rewritten, data kept).
fn format(bytes: &mut [u8]) -> Result<(), Fat32ImageError> {
    let options = fatfs::FormatVolumeOptions::new()
        .fat_type(fatfs::FatType::Fat32)
        .bytes_per_sector(512)
        .bytes_per_cluster(FAT32_CLUSTER_BYTES)
        .total_sectors(FAT32_IMAGE_SECTORS)
        .volume_label(*b"CANDORTEST ");

    fatfs::format_volume(Cursor::new(bytes), options).map_err(fatfs_error("formatting"))
} // End of fn format.

/// A mapper from an I/O error to [`Fat32ImageError::Fatfs`].
fn fatfs_error(step: &'static str) -> impl Fn(std::io::Error) -> Fat32ImageError {
    move |source| Fat32ImageError::Fatfs { step, source }
} // End of fn fatfs_error.

/// The fixed clock every synthetic FAT32 image is written with.
///
/// fatfs is built without its `chrono` feature (an unmaintained dependency), and its default
/// clock then writes DOS date 0, which is not a valid date. A fixed, valid time also keeps the
/// images byte-identical from run to run.
#[derive(Debug)]
struct FixedClock;

/// The date and time [`FixedClock`] reports: 2024-05-17 10:30:20.
const FIXED_DATE_TIME: fatfs::DateTime = fatfs::DateTime {
    date: fatfs::Date {
        year: 2024,
        month: 5,
        day: 17,
    },
    time: fatfs::Time {
        hour: 10,
        min: 30,
        sec: 20,
        millis: 0,
    },
};

impl fatfs::TimeProvider for FixedClock {
    fn get_current_date(&self) -> fatfs::Date {
        FIXED_DATE_TIME.date
    } // End of fn get_current_date.

    fn get_current_date_time(&self) -> fatfs::DateTime {
        FIXED_DATE_TIME
    } // End of fn get_current_date_time.
} // End of impl TimeProvider for FixedClock.

/// The one [`FixedClock`] instance handed to fatfs (it needs a `'static` reference).
static FIXED_CLOCK: FixedClock = FixedClock;

/// Mounts `bytes`, runs `work` on the file system and unmounts.
fn with_volume(
    bytes: &mut [u8],
    work: impl FnOnce(&fatfs::FileSystem<Cursor<&mut [u8]>>) -> Result<(), Fat32ImageError>,
) -> Result<(), Fat32ImageError> {
    let options: fatfs::FsOptions = fatfs::FsOptions::new().time_provider(&FIXED_CLOCK);
    let file_system =
        fatfs::FileSystem::new(Cursor::new(bytes), options).map_err(fatfs_error("mounting"))?;

    work(&file_system)?;
    file_system.unmount().map_err(fatfs_error("unmounting"))
} // End of fn with_volume.

/// Writes each file (creating `Docs` first) in one mount.
fn write_files(bytes: &mut [u8], files: &[&PlannedFile]) -> Result<(), Fat32ImageError> {
    with_volume(bytes, |file_system| {
        let root = file_system.root_dir();

        root.create_dir("Docs")
            .map_err(fatfs_error("creating Docs"))?;

        for planned in files {
            let mut file = root
                .create_file(planned.path)
                .map_err(fatfs_error("creating a file"))?;

            file.write_all(&planned.content)
                .map_err(fatfs_error("writing a file"))?;
        } // End of for planned.

        Ok(())
    }) // End of closure write.
} // End of fn write_files.

/// Removes each path in one mount.
fn delete_files(bytes: &mut [u8], paths: &[&str]) -> Result<(), Fat32ImageError> {
    with_volume(bytes, |file_system| {
        let root = file_system.root_dir();

        for path in paths {
            root.remove(path).map_err(fatfs_error("removing a file"))?;
        } // End of for path.

        Ok(())
    }) // End of closure delete.
} // End of fn delete_files.

/// S1, S2 and S5: write, delete; S5 then zeroes the freed clusters.
fn build_simple(
    bytes: &mut [u8],
    scenario: Scenario,
    path: &'static str,
    control: &PlannedFile,
    deletion: HighWordDeletion,
) -> Result<Vec<TruthFile>, Fat32ImageError> {
    let size: usize = if scenario == Scenario::S1 {
        SMALL_FILE_BYTES
    } else {
        LARGE_FILE_BYTES
    }; // End of if S1.
    let target = PlannedFile {
        path,
        content: jpeg_content(scenario_seed(scenario), size),
    };

    write_files(bytes, &[&target, control])?;

    let target_extents: Vec<ByteExtent> = locate_content(bytes, &target)?;
    let control_extents: Vec<ByteExtent> = locate_content(bytes, control)?;

    delete_files(bytes, &[target.path])?;
    apply_high_word(bytes, &target, &target_extents, deletion)?;

    let expected: ExpectedOutcome = if scenario == Scenario::S5 {
        zero_extents(bytes, &target_extents);
        ExpectedOutcome::Unrecoverable
    } else {
        ExpectedOutcome::Intact
    }; // End of if S5.

    Ok(vec![
        truth_file(&target, target_extents, scenario, expected, true),
        truth_file(
            control,
            control_extents,
            scenario,
            ExpectedOutcome::Intact,
            false,
        ),
    ])
} // End of fn build_simple.

/// S3: the file's head, a splitter file, then the file's tail, so the file has two pieces;
/// then the file is deleted.
fn build_fragmented(
    bytes: &mut [u8],
    path: &'static str,
    control: &PlannedFile,
) -> Result<Vec<TruthFile>, Fat32ImageError> {
    let target = PlannedFile {
        path,
        content: jpeg_content(scenario_seed(Scenario::S3), FRAGMENTED_FILE_BYTES),
    };
    let splitter = PlannedFile {
        path: "Docs/splitter.bin",
        content: random_bytes(21, SPLITTER_BYTES),
    };

    write_interleaved(bytes, &target, &splitter, control)?;

    let target_extents: Vec<ByteExtent> = locate_content(bytes, &target)?;
    let is_fragmented = target_extents.len() > 1;

    if !is_fragmented {
        return Err(Fat32ImageError::NotFragmented);
    } // End of if not is_fragmented.

    let splitter_extents: Vec<ByteExtent> = locate_content(bytes, &splitter)?;
    let control_extents: Vec<ByteExtent> = locate_content(bytes, control)?;

    delete_files(bytes, &[target.path])?;

    Ok(vec![
        truth_file(
            &target,
            target_extents,
            Scenario::S3,
            ExpectedOutcome::StructureInvalid,
            true,
        ),
        truth_file(
            &splitter,
            splitter_extents,
            Scenario::S3,
            ExpectedOutcome::Intact,
            false,
        ),
        truth_file(
            control,
            control_extents,
            Scenario::S3,
            ExpectedOutcome::Intact,
            false,
        ),
    ])
} // End of fn build_fragmented.

/// Writes the S3 file's head, the splitter and the control, then appends the S3 file's tail.
fn write_interleaved(
    bytes: &mut [u8],
    target: &PlannedFile,
    splitter: &PlannedFile,
    control: &PlannedFile,
) -> Result<(), Fat32ImageError> {
    let (head, tail) = target
        .content
        .split_at(FRAGMENT_HEAD_BYTES.min(target.content.len()));

    with_volume(bytes, |file_system| {
        let root = file_system.root_dir();

        root.create_dir("Docs")
            .map_err(fatfs_error("creating Docs"))?;

        let mut file = root
            .create_file(target.path)
            .map_err(fatfs_error("creating the S3 file"))?;

        file.write_all(head)
            .map_err(fatfs_error("writing the head"))?;
        drop(file);
        write_one(&root, splitter)?;
        write_one(&root, control)?;

        let mut reopened = root
            .open_file(target.path)
            .map_err(fatfs_error("reopening the S3 file"))?;

        reopened
            .seek(SeekFrom::End(0))
            .map_err(fatfs_error("seeking the S3 file"))?;
        reopened
            .write_all(tail)
            .map_err(fatfs_error("writing the tail"))
    }) // End of closure interleave.
} // End of fn write_interleaved.

/// Creates and writes one file in an open volume.
fn write_one(
    root: &fatfs::Dir<'_, Cursor<&mut [u8]>>,
    planned: &PlannedFile,
) -> Result<(), Fat32ImageError> {
    let mut file = root
        .create_file(planned.path)
        .map_err(fatfs_error("creating a file"))?;

    file.write_all(&planned.content)
        .map_err(fatfs_error("writing a file"))
} // End of fn write_one.

/// S4: S2, then a live file written over the first half of the freed clusters (the FSInfo
/// next-free hint is reset so allocation starts from the lowest free cluster).
fn build_overwritten(
    bytes: &mut [u8],
    path: &'static str,
    control: &PlannedFile,
    deletion: HighWordDeletion,
) -> Result<Vec<TruthFile>, Fat32ImageError> {
    let target = PlannedFile {
        path,
        content: jpeg_content(scenario_seed(Scenario::S4), LARGE_FILE_BYTES),
    };
    let overwriter = PlannedFile {
        path: "overwrite.bin",
        content: random_bytes(41, LARGE_FILE_BYTES / 2),
    };

    write_files(bytes, &[&target, control])?;

    let target_extents: Vec<ByteExtent> = locate_content(bytes, &target)?;
    let control_extents: Vec<ByteExtent> = locate_content(bytes, control)?;

    delete_files(bytes, &[target.path])?;
    apply_high_word(bytes, &target, &target_extents, deletion)?;
    reset_next_free_hint(bytes);
    with_volume(bytes, |file_system| {
        write_one(&file_system.root_dir(), &overwriter)
    })?;

    let overwriter_extents: Vec<ByteExtent> = locate_content(bytes, &overwriter)?;

    Ok(vec![
        truth_file(
            &target,
            target_extents,
            Scenario::S4,
            ExpectedOutcome::PartiallyOverwritten,
            true,
        ),
        truth_file(
            control,
            control_extents,
            Scenario::S4,
            ExpectedOutcome::Intact,
            false,
        ),
        truth_file(
            &overwriter,
            overwriter_extents,
            Scenario::S4,
            ExpectedOutcome::Intact,
            false,
        ),
    ])
} // End of fn build_overwritten.

/// S6: S2's file written, then the volume quick-formatted (the data area is kept).
fn build_formatted(
    bytes: &mut [u8],
    path: &'static str,
) -> Result<Vec<TruthFile>, Fat32ImageError> {
    let target = PlannedFile {
        path,
        content: jpeg_content(scenario_seed(Scenario::S6), LARGE_FILE_BYTES),
    };

    write_files(bytes, &[&target])?;

    let target_extents: Vec<ByteExtent> = locate_content(bytes, &target)?;

    format(bytes)?;

    Ok(vec![truth_file(
        &target,
        target_extents,
        Scenario::S6,
        ExpectedOutcome::CarvingOnly,
        true,
    )])
} // End of fn build_formatted.

/// The content seed of a scenario's file.
fn scenario_seed(scenario: Scenario) -> u64 {
    match scenario {
        Scenario::S1 => 101,
        Scenario::S2 => 102,
        Scenario::S3 => 103,
        Scenario::S4 => 104,
        Scenario::S5 => 105,
        Scenario::S6 => 106,
        Scenario::S7 => 107,
    } // End of match scenario.
} // End of fn scenario_seed.

/// A truth record.
fn truth_file(
    planned: &PlannedFile,
    extents: Vec<ByteExtent>,
    scenario: Scenario,
    expected: ExpectedOutcome,
    deleted: bool,
) -> TruthFile {
    TruthFile {
        path: planned.path.to_owned(),
        size: planned.content.len() as u64,
        sha256: sha256_hex(&planned.content),
        extents,
        scenario,
        expected,
        deleted,
    }
} // End of fn truth_file.

/// Clears the high word when `deletion` asks for it.
fn apply_high_word(
    bytes: &mut [u8],
    planned: &PlannedFile,
    extents: &[ByteExtent],
    deletion: HighWordDeletion,
) -> Result<(), Fat32ImageError> {
    match deletion {
        HighWordDeletion::Keep => Ok(()),
        HighWordDeletion::Clear => clear_high_word(bytes, planned, extents),
    } // End of match deletion.
} // End of fn apply_high_word.

/// Finds the file's deleted short entry (0xE5, its first cluster and size) and zeroes the
/// first cluster's high word.
fn clear_high_word(
    bytes: &mut [u8],
    planned: &PlannedFile,
    extents: &[ByteExtent],
) -> Result<(), Fat32ImageError> {
    let not_found = || Fat32ImageError::EntryNotFound {
        path: planned.path.to_owned(),
    };
    let first_offset: u64 = extents
        .first()
        .map(|extent| extent.offset)
        .ok_or_else(not_found)?;
    let cluster: u32 = cluster_of_offset(bytes, first_offset).ok_or_else(not_found)?;
    let size: u32 = u32::try_from(planned.content.len()).map_err(|_| not_found())?;
    let entry_offset: usize = find_deleted_entry(bytes, cluster, size).ok_or_else(not_found)?;
    let high_word = bytes
        .get_mut(entry_offset + 20..entry_offset + 22)
        .ok_or_else(not_found)?;

    high_word.fill(0);
    Ok(())
} // End of fn clear_high_word.

/// The offset of the 32-byte deleted short entry whose first cluster and size match.
fn find_deleted_entry(bytes: &[u8], cluster: u32, size: u32) -> Option<usize> {
    let high: [u8; 2] = u16::try_from(cluster >> 16).ok()?.to_le_bytes();
    let low: [u8; 2] = u16::try_from(cluster & 0xFFFF).ok()?.to_le_bytes();
    let size_bytes: [u8; 4] = size.to_le_bytes();

    bytes
        .as_chunks::<32>()
        .0
        .iter()
        .position(|entry| {
            entry.first() == Some(&0xE5)
                && entry.get(11) != Some(&0x0F)
                && entry.get(20..22) == Some(&high[..])
                && entry.get(26..28) == Some(&low[..])
                && entry.get(28..32) == Some(&size_bytes[..])
        })
        .map(|index| index * 32)
} // End of fn find_deleted_entry.

/// The cluster number at byte `offset`, from the image's own BPB (cluster 2 starts the data
/// area after the reserved sectors and the FATs).
fn cluster_of_offset(bytes: &[u8], offset: u64) -> Option<u32> {
    let reserved: u64 = u64::from(u16::from_le_bytes([*bytes.get(14)?, *bytes.get(15)?]));
    let fat_count: u64 = u64::from(*bytes.get(16)?);
    let fat_sectors: u64 = u64::from(u32::from_le_bytes(bytes.get(36..40)?.try_into().ok()?));
    let data_start: u64 = (reserved + fat_count * fat_sectors) * u64::from(FAT32_CLUSTER_BYTES);
    let index: u64 = offset.checked_sub(data_start)? / u64::from(FAT32_CLUSTER_BYTES);

    u32::try_from(index + 2).ok()
} // End of fn cluster_of_offset.

/// Sets the FSInfo next-free hint to "unknown" so the next allocation starts at cluster 2.
fn reset_next_free_hint(bytes: &mut [u8]) {
    let fs_info_sector: Option<usize> = bytes
        .get(48..50)
        .and_then(|raw| <[u8; 2]>::try_from(raw).ok())
        .map(|raw| usize::from(u16::from_le_bytes(raw)));
    let hint_offset: Option<usize> = fs_info_sector.map(|sector| sector * 512 + 492);

    if let Some(hint) = hint_offset.and_then(|offset| bytes.get_mut(offset..offset + 4)) {
        hint.copy_from_slice(&u32::MAX.to_le_bytes());
    } // End of if let hint.
} // End of fn reset_next_free_hint.

/// Zeroes every byte of `extents`, whole clusters (S5, TRIM-like).
fn zero_extents(bytes: &mut [u8], extents: &[ByteExtent]) {
    let cluster: u64 = u64::from(FAT32_CLUSTER_BYTES);

    for extent in extents {
        let start: Option<usize> = usize::try_from(extent.offset).ok();
        let end: Option<usize> = extent
            .end()
            .map(|end| end.div_ceil(cluster) * cluster)
            .and_then(|end| usize::try_from(end).ok());

        if let Some(range) = start
            .zip(end)
            .and_then(|(start, end)| bytes.get_mut(start..end))
        {
            range.fill(0);
        } // End of if let range.
    } // End of for extent.
} // End of fn zero_extents.

/// Where `planned`'s content lies in `bytes`, as merged extents of its logical bytes, found
/// by matching each 512-byte chunk against every 512-byte-aligned block of the image.
fn locate_content(bytes: &[u8], planned: &PlannedFile) -> Result<Vec<ByteExtent>, Fat32ImageError> {
    let index: HashMap<[u8; 16], Vec<u64>> = index_blocks(bytes);
    let not_found = || Fat32ImageError::ContentNotFound {
        path: planned.path.to_owned(),
    };
    let mut extents: Vec<ByteExtent> = Vec::new();
    let mut previous_end: Option<u64> = None;

    for chunk in planned.content.chunks(FAT32_CLUSTER_BYTES as usize) {
        let offset: u64 = find_chunk(bytes, &index, chunk, previous_end).ok_or_else(not_found)?;
        let length: u64 = chunk.len() as u64;

        push_merged(&mut extents, offset, length);
        previous_end = Some(offset + u64::from(FAT32_CLUSTER_BYTES));
    } // End of for chunk.

    Ok(extents)
} // End of fn locate_content.

/// Every 512-byte-aligned block of `bytes` keyed by its first 16 bytes (all-zero keys left out).
fn index_blocks(bytes: &[u8]) -> HashMap<[u8; 16], Vec<u64>> {
    let mut index: HashMap<[u8; 16], Vec<u64>> = HashMap::new();

    for (number, block) in bytes
        .as_chunks::<{ FAT32_CLUSTER_BYTES as usize }>()
        .0
        .iter()
        .enumerate()
    {
        let key: Option<[u8; 16]> = block.get(..16).and_then(|raw| raw.try_into().ok());

        if let Some(key) = key.filter(|key| key.iter().any(|byte| *byte != 0)) {
            index
                .entry(key)
                .or_default()
                .push(number as u64 * u64::from(FAT32_CLUSTER_BYTES));
        } // End of if let key.
    } // End of for number.

    index
} // End of fn index_blocks.

/// The offset of `chunk`: the block right after the previous chunk when it matches, else any
/// indexed block whose bytes match.
fn find_chunk(
    bytes: &[u8],
    index: &HashMap<[u8; 16], Vec<u64>>,
    chunk: &[u8],
    previous_end: Option<u64>,
) -> Option<u64> {
    let matches_at = |offset: u64| -> bool {
        let start: Option<usize> = usize::try_from(offset).ok();

        start
            .and_then(|start| bytes.get(start..start + chunk.len()))
            .is_some_and(|found| found == chunk)
    };
    let next_block: Option<u64> = previous_end.filter(|offset| matches_at(*offset));
    let key: Option<[u8; 16]> = chunk.get(..16).and_then(|raw| raw.try_into().ok());
    let indexed = || {
        key.and_then(|key| index.get(&key))
            .and_then(|offsets| offsets.iter().copied().find(|offset| matches_at(*offset)))
    };

    next_block.or_else(indexed)
} // End of fn find_chunk.

/// Appends `(offset, length)`, merging it into the last extent when it continues it.
fn push_merged(extents: &mut Vec<ByteExtent>, offset: u64, length: u64) {
    if let Some(last) = extents.last_mut() {
        let continues = last.offset + last.length == offset;

        if continues {
            last.length += length;
            return;
        } // End of if continues.
    } // End of if let last.

    extents.push(ByteExtent::new(offset, length));
} // End of fn push_merged.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jpeg_content_has_the_exact_size_and_markers() {
        for size in [180_usize, 181, 300, 512, 70_000, 200_000] {
            let bytes = jpeg_content(1, size);
            assert_eq!(bytes.len(), size, "size {size}");
            assert_eq!(&bytes[..3], &[0xFF, 0xD8, 0xFF]);
            assert_eq!(&bytes[size - 2..], &[0xFF, 0xD9]);
        }
    }

    #[test]
    fn s2_records_one_extent_and_the_entry_is_deleted() {
        let image = fat32_image(Scenario::S2, HighWordDeletion::Keep).unwrap();
        let target = &image.truth.files[0];

        assert!(target.deleted);
        assert_eq!(target.extents.len(), 1);
        assert_eq!(target.extents[0].length, LARGE_FILE_BYTES as u64);
        assert!(image.truth.synthetic);
    }

    #[test]
    fn s3_is_fragmented_and_s7_is_refused() {
        let image = fat32_image(Scenario::S3, HighWordDeletion::Keep).unwrap();

        assert_eq!(image.truth.files[0].extents.len(), 2);
        assert!(matches!(
            fat32_image(Scenario::S7, HighWordDeletion::Keep),
            Err(Fat32ImageError::Unsupported(Scenario::S7))
        ));
    }
}
