//! Deleted entries on exFAT (part H.2.3): read the boot sector, the FAT and the Allocation
//! Bitmap (from the root folder's 0x81 entry; bit 0 = free), walk the folder tree (live
//! folders through their FAT chains or as one run when `NoFatChain` is set, deleted folders
//! assumed contiguous), collect the clusters live files claim, and turn every File entry set
//! whose InUse bit is clear into a candidate. A set without `NoFatChain` lost its chain with
//! the FAT on deletion, so it is read as one run ([`CandidateNote::AssumedContiguous`]); a
//! `SetChecksum` that does not match is a confidence note only
//! ([`CandidateNote::SetChecksumMismatch`]). Paths use `\` and start below the root.

use candor_fs_parsers::FormatError;
use candor_fs_parsers::exfat::boot::{
    EXFAT_BOOT_SECTOR_BYTES, EXFAT_FIRST_DATA_CLUSTER, ExfatBoot, parse_boot_sector,
};
use candor_fs_parsers::exfat::entry_set::{
    ExfatBitmapEntry, ExfatEntrySet, parse_allocation_bitmaps, parse_directory,
};
use candor_fs_parsers::fat::dir_entry::dos_timestamp_to_filetime;
use candor_os::{
    BlockSource, CancelToken, FileTime, Limitation, LimitationSeverity, Message, read_vec,
};
use std::collections::HashSet;

use crate::recovery::condition::{AllocationView, ClaimedClusters, VolumeLayout};
use crate::recovery::error::{RecoveryError, RecoveryStructure};
use crate::recovery::model::{CandidateNote, FsKind, RecoveredTimes, RecoveryCandidate};
use crate::recovery::scan::fat32::{
    ClusterTable, ContentContext, DeletedFile, MAX_ENTRIES_VISITED, WalkStats, as_u64,
    build_candidate, check_cancel, child_path, cluster_runs, clusters_for, format_error,
    metadata_error, queue_directory_guard, read_clusters, read_metadata, walk_limitations,
};
use crate::recovery::scan::{FsScan, RecoveryScanOptions};

/// Bytes of one exFAT FAT entry.
const FAT_ENTRY_BYTES: u64 = 4;

/// The most bytes read from one exFAT folder (the format allows 256 MiB; real folders are far
/// smaller, and larger ones are counted as not fully read).
const MAX_EXFAT_DIRECTORY_BYTES: u64 = 32 * 1024 * 1024;

/// FILETIME ticks in 15 minutes (one UTC-offset step).
const QUARTER_HOUR_TICKS: i64 = 15 * 60 * 10_000_000;

/// The valid bit of a UTC offset field.
const UTC_OFFSET_VALID: u8 = 0x80;

/// The structure name of exFAT folders in errors.
const FOLDER: RecoveryStructure = RecoveryStructure::ExfatFolder;

/// The Allocation Bitmap as allocation map: bit 0 is a free cluster.
struct BitmapAllocation {
    /// The volume layout.
    layout: VolumeLayout,
    /// One bit per cluster from cluster 2.
    bits: Vec<u8>,
} // End of struct BitmapAllocation.

impl AllocationView for BitmapAllocation {
    fn layout(&self) -> &VolumeLayout {
        &self.layout
    } // End of fn layout.

    fn is_allocated(&self, cluster: u64) -> bool {
        let is_inside = self.layout.cluster_offset(cluster).is_some();
        let index: u64 = cluster.saturating_sub(self.layout.first_cluster);
        let byte: Option<u8> = usize::try_from(index / 8)
            .ok()
            .and_then(|position| self.bits.get(position).copied());
        let mask: u8 = 1 << (index % 8);
        let is_free = byte.is_some_and(|value| value & mask == 0);

        !(is_inside && is_free)
    } // End of fn is_allocated.
} // End of impl AllocationView for BitmapAllocation.

/// The parsed volume.
struct ExfatVolume {
    /// The FAT.
    table: ClusterTable,
    /// The Allocation Bitmap.
    allocation: BitmapAllocation,
    /// The root folder's bytes.
    root: Vec<u8>,
} // End of struct ExfatVolume.

/// How a folder's clusters are found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FolderClusters {
    /// Through the FAT chain from the first cluster.
    Chain,
    /// One run of `ceil(length / cluster)` clusters (NoFatChain, or a deleted folder).
    Contiguous {
        /// The folder's DataLength.
        length: u64,
    },
} // End of enum FolderClusters.

/// A folder still to read.
struct ExfatJob {
    /// Its first cluster.
    first_cluster: u64,
    /// How its clusters are found.
    clusters: FolderClusters,
    /// Its path below the root.
    path: Vec<u16>,
    /// True when the folder (or a parent) was deleted.
    is_deleted: bool,
    /// Its depth (the root is 0).
    depth: usize,
} // End of struct ExfatJob.

/// What the walk collected.
#[derive(Default)]
struct WalkState {
    /// Deleted files.
    deleted: Vec<DeletedFile>,
    /// Cluster ranges live files claim.
    claims: Vec<(u64, u64)>,
    /// Folders already queued, by first cluster.
    visited: HashSet<u64>,
    /// What could not be read.
    stats: WalkStats,
    /// Deleted files without NoFatChain spanning several clusters.
    assumed: u64,
} // End of struct WalkState.

/// Lists the deleted entry sets of the exFAT file system on `source`.
///
/// # Errors
///
/// [`RecoveryError::Format`] when the boot sector is not exFAT or the Allocation Bitmap is
/// missing or too short, [`RecoveryError::Block`] when metadata cannot be read,
/// [`RecoveryError::Cancelled`].
pub fn scan(
    source: &mut dyn BlockSource,
    options: &RecoveryScanOptions,
    cancel: &CancelToken,
) -> Result<FsScan, RecoveryError> {
    let volume: ExfatVolume = read_volume(source, cancel)?;
    let walk: WalkState = walk(source, &volume, options.max_candidates, cancel)?;
    let claimed: ClaimedClusters = ClaimedClusters::from_ranges(walk.claims);
    let mut context = ContentContext {
        source,
        allocation: &volume.allocation,
        claimed: &claimed,
        cancel,
    };
    let mut candidates: Vec<RecoveryCandidate> = Vec::with_capacity(walk.deleted.len());

    for file in walk.deleted {
        check_cancel(cancel)?;

        let candidate: RecoveryCandidate = build_candidate(&mut context, FsKind::Exfat, file)?;

        candidates.push(candidate);
    } // End of for file.

    let mut limitations: Vec<Limitation> = walk_limitations(&walk.stats);

    limitations.extend(assumed_limitation(walk.assumed));
    Ok(FsScan {
        candidates,
        allocation: Box::new(volume.allocation),
        limitations,
    })
} // End of fn scan.

/// Reads the boot sector, the FAT, the root folder and the Allocation Bitmap.
fn read_volume(
    source: &mut dyn BlockSource,
    cancel: &CancelToken,
) -> Result<ExfatVolume, RecoveryError> {
    let boot_length: u64 = as_u64(EXFAT_BOOT_SECTOR_BYTES).min(source.total_bytes());
    let boot_bytes: Vec<u8> =
        read_vec(source, 0, boot_length, EXFAT_BOOT_SECTOR_BYTES).map_err(metadata_error)?;
    let boot: ExfatBoot = parse_boot_sector(&boot_bytes)
        .map_err(|error| format_error(RecoveryStructure::ExfatBootSector, error))?;
    let layout = VolumeLayout {
        file_system: FsKind::Exfat,
        cluster_bytes: boot.cluster_bytes(),
        heap_offset: boot.heap_byte_offset(),
        first_cluster: u64::from(EXFAT_FIRST_DATA_CLUSTER),
        cluster_count: u64::from(boot.cluster_count),
    };
    let entry_count: u64 = layout.cluster_count.saturating_add(layout.first_cluster);
    let table_length: u64 = entry_count
        .saturating_mul(FAT_ENTRY_BYTES)
        .min(boot.fat_byte_length());
    let table_bytes: Vec<u8> = read_metadata(
        source,
        boot.fat_byte_offset(),
        table_length,
        RecoveryStructure::ExfatTable,
        cancel,
    )?;
    let table: ClusterTable = ClusterTable::from_bytes(&table_bytes, u32::MAX);
    let root_limit: u64 = directory_cluster_limit(&layout);
    let root_clusters: Vec<u64> = table.chain(&layout, u64::from(boot.root_cluster), root_limit);
    let root: Vec<u8> = read_clusters(source, &layout, &root_clusters, FOLDER, cancel)?;
    let bits: Vec<u8> = read_bitmap(source, &layout, &table, &root, cancel)?;

    Ok(ExfatVolume {
        table,
        allocation: BitmapAllocation { layout, bits },
        root,
    })
} // End of fn read_volume.

/// The first FAT's Allocation Bitmap, one bit per cluster.
fn read_bitmap(
    source: &mut dyn BlockSource,
    layout: &VolumeLayout,
    table: &ClusterTable,
    root: &[u8],
    cancel: &CancelToken,
) -> Result<Vec<u8>, RecoveryError> {
    let entries: Vec<ExfatBitmapEntry> =
        parse_allocation_bitmaps(root).map_err(|error| format_error(FOLDER, error))?;
    let entry: Option<ExfatBitmapEntry> = entries.into_iter().find(|entry| !entry.second_fat);
    let needed: u64 = layout.cluster_count.div_ceil(8);
    let Some(entry) = entry.filter(|entry| entry.data_length >= needed) else {
        return Err(format_error(
            RecoveryStructure::ExfatBitmap,
            FormatError::Invalid {
                format: "exFAT allocation bitmap",
                field: "DataLength",
            },
        ));
    }; // End of let-else entry.
    let cluster_count: u64 = clusters_for(needed, layout);
    let first: u64 = u64::from(entry.first_cluster);
    let chained: Vec<u64> = table.chain(layout, first, cluster_count);
    let is_chain_whole = as_u64(chained.len()) == cluster_count;
    let clusters: Vec<u64> = if is_chain_whole {
        chained
    } else {
        (first..first.saturating_add(cluster_count)).collect()
    }; // End of if is_chain_whole.
    let mut bits: Vec<u8> = read_clusters(
        source,
        layout,
        &clusters,
        RecoveryStructure::ExfatBitmap,
        cancel,
    )?;

    bits.truncate(usize::try_from(needed).unwrap_or(usize::MAX));
    Ok(bits)
} // End of fn read_bitmap.

/// Walks every folder from the root, collecting deleted sets and live claims.
fn walk(
    source: &mut dyn BlockSource,
    volume: &ExfatVolume,
    max_candidates: usize,
    cancel: &CancelToken,
) -> Result<WalkState, RecoveryError> {
    let mut state = WalkState::default();
    let mut jobs: Vec<ExfatJob> = Vec::new();
    let root = ExfatJob {
        first_cluster: 0,
        clusters: FolderClusters::Chain,
        path: Vec::new(),
        is_deleted: false,
        depth: 0,
    };

    visit_folder(volume, &root, &volume.root, &mut state, &mut jobs);

    while let Some(job) = jobs.pop() {
        check_cancel(cancel)?;

        let is_over_cap =
            state.stats.entries >= MAX_ENTRIES_VISITED || state.deleted.len() > max_candidates;

        if is_over_cap {
            let skipped: u64 = as_u64(jobs.len()).saturating_add(1);

            state.stats.truncated = state.stats.truncated.saturating_add(skipped);
            break;
        } // End of if is_over_cap.

        let bytes: Vec<u8> = read_folder(source, volume, &job, cancel)?;
        let is_empty = bytes.is_empty();

        if is_empty {
            state.stats.damaged = state.stats.damaged.saturating_add(1);
            continue;
        } // End of if is_empty.

        visit_folder(volume, &job, &bytes, &mut state, &mut jobs);
    } // End of while let job.

    Ok(state)
} // End of fn walk.

/// Sorts the entry sets of one folder's `bytes`.
fn visit_folder(
    volume: &ExfatVolume,
    job: &ExfatJob,
    bytes: &[u8],
    state: &mut WalkState,
    jobs: &mut Vec<ExfatJob>,
) {
    let Ok(sets) = parse_directory(bytes) else {
        state.stats.damaged = state.stats.damaged.saturating_add(1);
        return;
    }; // End of let-else sets.

    for set in sets {
        visit_set(volume, job, set, state, jobs);
    } // End of for set.
} // End of fn visit_folder.

/// Sorts one set: a folder is queued, a deleted file kept, a live file's clusters claimed.
fn visit_set(
    volume: &ExfatVolume,
    job: &ExfatJob,
    set: ExfatEntrySet,
    state: &mut WalkState,
    jobs: &mut Vec<ExfatJob>,
) {
    state.stats.entries = state.stats.entries.saturating_add(1);

    let is_deleted = !set.in_use || job.is_deleted;
    let path: Vec<u16> = child_path(&job.path, &set.name);

    if set.is_directory() {
        queue_folder(&set, job, path, is_deleted, state, jobs);
    } else if is_deleted {
        let file: DeletedFile = deleted_file(&set, path, &volume.allocation.layout);
        let is_assumed =
            file.chain_lost && file.size > u64::from(volume.allocation.layout.cluster_bytes);

        state.assumed = state.assumed.saturating_add(u64::from(is_assumed));
        state.deleted.push(file);
    } else {
        let claimed: Vec<(u64, u64)> = live_runs(volume, &set);

        state.claims.extend(claimed);
    } // End of if is_directory.
} // End of fn visit_set.

/// Queues a folder set: contiguous when NoFatChain is set or the folder was deleted.
fn queue_folder(
    set: &ExfatEntrySet,
    job: &ExfatJob,
    path: Vec<u16>,
    is_deleted: bool,
    state: &mut WalkState,
    jobs: &mut Vec<ExfatJob>,
) {
    let is_contiguous = set.no_fat_chain || is_deleted;
    let clusters: FolderClusters = if is_contiguous {
        FolderClusters::Contiguous {
            length: set.data_length,
        }
    } else {
        FolderClusters::Chain
    }; // End of if is_contiguous.
    let first_cluster: u64 = u64::from(set.first_cluster);
    let depth: usize = job.depth.saturating_add(1);
    let is_too_large = set.data_length > MAX_EXFAT_DIRECTORY_BYTES;

    if is_too_large {
        state.stats.truncated = state.stats.truncated.saturating_add(1);
    } // End of if is_too_large.

    let is_queued =
        queue_directory_guard(first_cluster, depth, &mut state.visited, &mut state.stats);

    if is_queued {
        jobs.push(ExfatJob {
            first_cluster,
            clusters,
            path,
            is_deleted,
            depth,
        });
    } // End of if is_queued.
} // End of fn queue_folder.

/// The bytes of one folder (empty when none of its clusters is in the data area).
fn read_folder(
    source: &mut dyn BlockSource,
    volume: &ExfatVolume,
    job: &ExfatJob,
    cancel: &CancelToken,
) -> Result<Vec<u8>, RecoveryError> {
    let layout: &VolumeLayout = &volume.allocation.layout;
    let limit: u64 = directory_cluster_limit(layout);
    let clusters: Vec<u64> = match job.clusters {
        FolderClusters::Chain => volume.table.chain(layout, job.first_cluster, limit),
        FolderClusters::Contiguous { length } => contiguous_clusters(
            layout,
            job.first_cluster,
            clusters_for(length, layout).min(limit),
        ),
    }; // End of match job.clusters.

    read_clusters(source, layout, &clusters, FOLDER, cancel)
} // End of fn read_folder.

/// `count` clusters from `first` that lie in the data area.
fn contiguous_clusters(layout: &VolumeLayout, first: u64, count: u64) -> Vec<u64> {
    (first..first.saturating_add(count))
        .take_while(|cluster| layout.cluster_offset(*cluster).is_some())
        .collect()
} // End of fn contiguous_clusters.

/// The most clusters one folder read takes.
fn directory_cluster_limit(layout: &VolumeLayout) -> u64 {
    (MAX_EXFAT_DIRECTORY_BYTES / u64::from(layout.cluster_bytes.max(1))).max(1)
} // End of fn directory_cluster_limit.

/// The clusters a live file holds, as runs.
fn live_runs(volume: &ExfatVolume, set: &ExfatEntrySet) -> Vec<(u64, u64)> {
    let layout: &VolumeLayout = &volume.allocation.layout;
    let first: u64 = u64::from(set.first_cluster);
    let count: u64 = clusters_for(set.data_length, layout);
    let clusters: Vec<u64> = if set.no_fat_chain {
        contiguous_clusters(layout, first, count)
    } else {
        volume.table.chain(layout, first, count)
    }; // End of if set.no_fat_chain.

    cluster_runs(&clusters)
} // End of fn live_runs.

/// The candidate input of a deleted set.
fn deleted_file(set: &ExfatEntrySet, path: Vec<u16>, layout: &VolumeLayout) -> DeletedFile {
    let notes: Vec<CandidateNote> = if set.checksum_matches {
        Vec::new()
    } else {
        vec![CandidateNote::SetChecksumMismatch]
    }; // End of if set.checksum_matches.
    let is_known_contiguous = set.no_fat_chain;
    let has_clusters = clusters_for(set.data_length, layout) > 0;

    DeletedFile {
        name: set.name.clone(),
        path,
        first_cluster: u64::from(set.first_cluster),
        size: set.data_length,
        times: exfat_times(set),
        notes,
        chain_lost: !is_known_contiguous && has_clusters,
    }
} // End of fn deleted_file.

/// The dates of a set, as UTC when the set recorded its offset.
fn exfat_times(set: &ExfatEntrySet) -> RecoveredTimes {
    let [created_offset, modified_offset, accessed_offset] = set.utc_offsets;

    RecoveredTimes {
        created: exfat_time(set.created, set.created_increment_10ms, created_offset),
        modified: exfat_time(set.modified, set.modified_increment_10ms, modified_offset),
        accessed: exfat_time(set.accessed, 0, accessed_offset),
        changed: None,
        deleted: None,
    }
} // End of fn exfat_times.

/// One exFAT timestamp as FILETIME: local time minus the UTC offset when the offset is valid
/// (bit 7), else the local time as recorded.
fn exfat_time(timestamp: u32, increment_10ms: u8, utc_offset: u8) -> Option<FileTime> {
    let local: u64 = dos_timestamp_to_filetime(timestamp, increment_10ms)?;
    let has_offset = utc_offset & UTC_OFFSET_VALID != 0;

    if !has_offset {
        return Some(FileTime(local));
    } // End of if not has_offset.

    let shift: i64 = utc_offset_steps(utc_offset).checked_mul(QUARTER_HOUR_TICKS)?;
    let utc: i64 = i64::try_from(local).ok()?.checked_sub(shift)?;

    u64::try_from(utc).ok().map(FileTime)
} // End of fn exfat_time.

/// The signed 7-bit count of 15-minute steps of a UTC offset field.
fn utc_offset_steps(utc_offset: u8) -> i64 {
    let raw: i64 = i64::from(utc_offset & 0x7F);
    let is_negative = raw >= 0x40;

    if is_negative { raw - 0x80 } else { raw }
} // End of fn utc_offset_steps.

/// The Limitation of `count` files read as assumed contiguous, if any.
fn assumed_limitation(count: u64) -> Option<Limitation> {
    let has_assumed = count > 0;

    has_assumed.then(|| {
        Limitation::new(
            Message::new("recovery-exfat-limit-assumed-what").with_arg("count", count),
            Message::new("recovery-exfat-limit-assumed-why"),
            LimitationSeverity::Partial,
        )
    })
} // End of fn assumed_limitation.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_fs_parsers::fat::dir_entry::dos_timestamp_to_filetime;

    const HOUR_TICKS: u64 = 3600 * 10_000_000;

    #[test]
    fn utc_offsets_are_signed_quarter_hours() {
        assert_eq!(utc_offset_steps(0x80 | 0x74), -12);
        assert_eq!(utc_offset_steps(0x80 | 0x08), 8);
        assert_eq!(utc_offset_steps(0x80 | 0x40), -64);
        assert_eq!(utc_offset_steps(0x80 | 0x3F), 63);
    }

    #[test]
    fn a_valid_offset_converts_local_time_to_utc() {
        let stamp: u32 = (44 << 25) | (3 << 21) | (15 << 16) | (13 << 11);
        let local = dos_timestamp_to_filetime(stamp, 0).unwrap();
        // UTC-3: local 13:00 is 16:00 UTC.
        assert_eq!(
            exfat_time(stamp, 0, 0x80 | 0x74),
            Some(FileTime(local + 3 * HOUR_TICKS))
        );
        // UTC+2: local 13:00 is 11:00 UTC.
        assert_eq!(
            exfat_time(stamp, 0, 0x80 | 0x08),
            Some(FileTime(local - 2 * HOUR_TICKS))
        );
        // No valid bit: the local time as recorded.
        assert_eq!(exfat_time(stamp, 0, 0x74), Some(FileTime(local)));
        assert_eq!(exfat_time(0, 0, 0x80), None);
    }

    #[test]
    fn the_bitmap_marks_set_bits_and_the_outside_as_allocated() {
        let allocation = BitmapAllocation {
            layout: VolumeLayout {
                file_system: FsKind::Exfat,
                cluster_bytes: 512,
                heap_offset: 0,
                first_cluster: 2,
                cluster_count: 10,
            },
            bits: vec![0b0000_0101, 0b0000_0000],
        };
        assert!(allocation.is_allocated(2));
        assert!(!allocation.is_allocated(3));
        assert!(allocation.is_allocated(4));
        assert!(!allocation.is_allocated(11));
        assert!(allocation.is_allocated(12));
        assert!(allocation.is_allocated(1));
    }

    #[test]
    fn contiguous_clusters_stop_at_the_data_area_end() {
        let layout = VolumeLayout {
            file_system: FsKind::Exfat,
            cluster_bytes: 512,
            heap_offset: 0,
            first_cluster: 2,
            cluster_count: 4,
        };
        assert_eq!(contiguous_clusters(&layout, 4, 10), vec![4, 5]);
        assert!(contiguous_clusters(&layout, 0, 3).is_empty());
    }

    #[test]
    fn a_zero_sector_is_not_exfat() {
        let mut source = candor_os::MemorySource::new(vec![0; 4096]);
        let result = scan(
            &mut source,
            &RecoveryScanOptions::default(),
            &CancelToken::new(),
        );
        assert!(matches!(result, Err(RecoveryError::Format { .. })));
    }
}
