//! The recovery scan: detect the file system, list its deleted entries, then carve.
//!
//! Each file system lives in its own module ([`ntfs`], [`exfat`], [`fat32`]); deep scan is
//! [`carve`]. This module only dispatches, merges and numbers the candidates.

use std::collections::HashSet;

use candor_os::{BlockSource, CancelToken, Limitation, LimitationSeverity, Message, read_vec};

use crate::recovery::condition::AllocationView;
use crate::recovery::error::{RecoveryError, RecoveryStep};
use crate::recovery::model::{CandidateData, CandidateId, DataPiece, FsKind, RecoveryCandidate};

pub mod carve;
pub mod exfat;
pub mod fat32;
pub mod ntfs;

/// The bytes read to detect the file system.
pub const BOOT_SECTOR_BYTES: u64 = 512;

/// What deep scan reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CarveScope {
    /// No deep scan.
    Off,
    /// Free clusters only (default).
    #[default]
    FreeSpace,
    /// The whole source ("full" mode; also the only mode without a known file system).
    WholeSource,
} // End of enum CarveScope.

/// What a deep scan covers, as the carver sees it.
#[derive(Clone, Copy)]
pub enum CarveRegion<'a> {
    /// The clusters `allocation` marks free.
    FreeSpace(&'a dyn AllocationView),
    /// Every byte of the source.
    WholeSource,
} // End of enum CarveRegion.

/// Scan options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecoveryScanOptions {
    /// Deep scan.
    pub carve: CarveScope,
    /// The most candidates kept; more are dropped with a Limitation.
    pub max_candidates: usize,
} // End of struct RecoveryScanOptions.

impl Default for RecoveryScanOptions {
    fn default() -> Self {
        Self {
            carve: CarveScope::FreeSpace,
            max_candidates: 100_000,
        }
    } // End of fn default.
} // End of impl Default for RecoveryScanOptions.

/// What one file-system scanner returns.
pub struct FsScan {
    /// The deleted entries found (ids are renumbered by [`scan_source`]).
    pub candidates: Vec<RecoveryCandidate>,
    /// The allocation map (the carving region in free-space mode).
    pub allocation: Box<dyn AllocationView>,
    /// What could not be checked.
    pub limitations: Vec<Limitation>,
} // End of struct FsScan.

/// The result of a recovery scan.
#[derive(Debug, Clone, PartialEq)]
pub struct RecoveryScan {
    /// The file system found, `None` for a whole-source deep scan of an unknown source.
    pub file_system: Option<FsKind>,
    /// Every candidate, numbered in order.
    pub candidates: Vec<RecoveryCandidate>,
    /// What could not be checked.
    pub limitations: Vec<Limitation>,
} // End of struct RecoveryScan.

/// The file system whose boot sector starts `source`, or `None`.
///
/// # Errors
///
/// [`RecoveryError::Block`] when the first sector cannot be read.
pub fn detect_file_system(source: &mut dyn BlockSource) -> Result<Option<FsKind>, RecoveryError> {
    let length: u64 = BOOT_SECTOR_BYTES.min(source.total_bytes());
    let boot: Vec<u8> =
        read_vec(source, 0, length, 4096).map_err(|error| RecoveryError::Block {
            step: RecoveryStep::DetectFileSystem,
            source: error,
        })?;
    let is_ntfs = candor_fs_parsers::ntfs::boot::parse_boot_sector(&boot).is_ok();
    let is_exfat = candor_fs_parsers::exfat::boot::parse_boot_sector(&boot).is_ok();
    let is_fat32 = candor_fs_parsers::fat::boot::parse_boot_sector(&boot).is_ok();

    let found: Option<FsKind> = if is_ntfs {
        Some(FsKind::Ntfs)
    } else if is_exfat {
        Some(FsKind::Exfat)
    } else if is_fat32 {
        Some(FsKind::Fat32)
    } else {
        None
    }; // End of if is_ntfs.

    Ok(found)
} // End of fn detect_file_system.

/// Scans `source`: deleted entries of its file system, then deep scan per `options`.
///
/// # Errors
///
/// [`RecoveryError::UnknownFileSystem`] when no file system is found and the scope is not
/// [`CarveScope::WholeSource`]; any scanner's error.
pub fn scan_source(
    source: &mut dyn BlockSource,
    options: &RecoveryScanOptions,
    cancel: &CancelToken,
) -> Result<RecoveryScan, RecoveryError> {
    let file_system: Option<FsKind> = detect_file_system(source)?;
    let (mut candidates, mut limitations): (Vec<RecoveryCandidate>, Vec<Limitation>) =
        match file_system {
            Some(kind) => scan_file_system(source, kind, options, cancel)?,
            None => carve_unknown(source, options, cancel)?,
        }; // End of match file_system.
    let is_capped = candidates.len() > options.max_candidates;

    if is_capped {
        candidates.truncate(options.max_candidates);
        limitations.push(capped_limitation(options.max_candidates));
    } // End of if is_capped.

    renumber(&mut candidates);
    Ok(RecoveryScan {
        file_system,
        candidates,
        limitations,
    })
} // End of fn scan_source.

/// Deleted entries of `kind`, then deep scan.
fn scan_file_system(
    source: &mut dyn BlockSource,
    kind: FsKind,
    options: &RecoveryScanOptions,
    cancel: &CancelToken,
) -> Result<(Vec<RecoveryCandidate>, Vec<Limitation>), RecoveryError> {
    let scan: FsScan = match kind {
        FsKind::Ntfs => ntfs::scan(source, options, cancel)?,
        FsKind::Exfat => exfat::scan(source, options, cancel)?,
        FsKind::Fat32 => fat32::scan(source, options, cancel)?,
    }; // End of match kind.
    let FsScan {
        mut candidates,
        allocation,
        limitations,
    } = scan;
    let region: Option<CarveRegion<'_>> = match options.carve {
        CarveScope::Off => None,
        CarveScope::FreeSpace => Some(CarveRegion::FreeSpace(allocation.as_ref())),
        CarveScope::WholeSource => Some(CarveRegion::WholeSource),
    }; // End of match options.carve.

    if let Some(region) = region {
        let carved: Vec<RecoveryCandidate> = carve::carve(source, region, options, cancel)?;
        let unlisted: Vec<RecoveryCandidate> = drop_listed_duplicates(&candidates, carved);

        candidates.extend(unlisted);
    } // End of if let region.

    Ok((candidates, limitations))
} // End of fn scan_file_system.

/// Drops carved hits whose content starts where a listed deleted entry's content starts, so
/// one file is never offered twice (selecting all would otherwise restore two copies).
fn drop_listed_duplicates(
    listed: &[RecoveryCandidate],
    carved: Vec<RecoveryCandidate>,
) -> Vec<RecoveryCandidate> {
    let listed_starts: HashSet<u64> = listed.iter().filter_map(first_stored_offset).collect();

    carved
        .into_iter()
        .filter(|hit| !starts_at_listed(&listed_starts, hit))
        .collect()
} // End of fn drop_listed_duplicates.

/// True when `hit`'s content starts at one of `listed_starts`.
fn starts_at_listed(listed_starts: &HashSet<u64>, hit: &RecoveryCandidate) -> bool {
    first_stored_offset(hit).is_some_and(|offset| listed_starts.contains(&offset))
} // End of fn starts_at_listed.

/// The source offset of a candidate's first piece, when that piece is stored bytes.
fn first_stored_offset(candidate: &RecoveryCandidate) -> Option<u64> {
    match &candidate.data {
        CandidateData::Pieces { pieces } => match pieces.first() {
            Some(DataPiece::Stored { extent }) => Some(extent.offset),
            Some(DataPiece::Zeroes { .. }) | None => None,
        },
        CandidateData::Resident { .. }
        | CandidateData::RecycleBinFile { .. }
        | CandidateData::ShadowCopyFile { .. }
        | CandidateData::Unreadable => None,
    } // End of match candidate.data.
} // End of fn first_stored_offset.

/// A whole-source deep scan of a source without a known file system.
fn carve_unknown(
    source: &mut dyn BlockSource,
    options: &RecoveryScanOptions,
    cancel: &CancelToken,
) -> Result<(Vec<RecoveryCandidate>, Vec<Limitation>), RecoveryError> {
    let is_whole = options.carve == CarveScope::WholeSource;

    if !is_whole {
        return Err(RecoveryError::UnknownFileSystem);
    } // End of if not is_whole.

    let carved: Vec<RecoveryCandidate> =
        carve::carve(source, CarveRegion::WholeSource, options, cancel)?;

    Ok((carved, Vec::new()))
} // End of fn carve_unknown.

/// Numbers `candidates` 0, 1, 2, ... in order.
fn renumber(candidates: &mut [RecoveryCandidate]) {
    for (index, candidate) in candidates.iter_mut().enumerate() {
        let id: u32 = u32::try_from(index).unwrap_or(u32::MAX);

        candidate.id = CandidateId(id);
    } // End of for index.
} // End of fn renumber.

/// The Limitation of a capped candidate list.
fn capped_limitation(kept: usize) -> Limitation {
    let kept_count: u64 = u64::try_from(kept).unwrap_or(u64::MAX);

    Limitation::new(
        Message::new("recovery-limit-candidates-capped-what").with_arg("kept", kept_count),
        Message::new("recovery-limit-candidates-capped-why"),
        LimitationSeverity::Partial,
    )
} // End of fn capped_limitation.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::model::{
        Condition, PathState, RecoveredTimes, RecoverySource, Verification,
    };
    use candor_fs_parsers::carve::CarveFormat;
    use candor_os::{ByteExtent, MemorySource};

    #[test]
    fn an_unknown_source_needs_whole_source_carving() {
        let mut source = MemorySource::new(vec![0; 4096]);
        let options = RecoveryScanOptions::default();

        assert!(matches!(
            scan_source(&mut source, &options, &CancelToken::new()),
            Err(RecoveryError::UnknownFileSystem)
        ));
        assert_eq!(detect_file_system(&mut source).unwrap(), None);
    }

    fn piece_candidate(id: u32, offset: u64, source: RecoverySource) -> RecoveryCandidate {
        RecoveryCandidate {
            id: CandidateId(id),
            source,
            name: None,
            path: None,
            path_state: PathState::Unknown,
            size: 10,
            times: RecoveredTimes::default(),
            name_times: None,
            data: CandidateData::Pieces {
                pieces: vec![DataPiece::Stored {
                    extent: ByteExtent::new(offset, 10),
                }],
            },
            condition: Condition::Intact,
            verification: Verification::NotCheckable,
            notes: Vec::new(),
        }
    }

    fn listed_source() -> RecoverySource {
        RecoverySource::FileSystemEntry {
            file_system: FsKind::Fat32,
        }
    }

    fn carved_source() -> RecoverySource {
        RecoverySource::Carved {
            format: CarveFormat::Png,
        }
    }

    #[test]
    fn a_carved_hit_at_a_listed_entry_start_is_dropped() {
        let listed = vec![piece_candidate(1, 4096, listed_source())];
        let carved = vec![piece_candidate(2, 4096, carved_source())];

        assert!(drop_listed_duplicates(&listed, carved).is_empty());
    }

    #[test]
    fn a_carved_hit_elsewhere_is_kept() {
        let listed = vec![piece_candidate(1, 4096, listed_source())];
        let carved = vec![piece_candidate(2, 8192, carved_source())];

        assert_eq!(drop_listed_duplicates(&listed, carved).len(), 1);
    }
}
