//! Deleted entries on FAT32 (part H.2.3): walk the folder tree from the root cluster (live
//! folders through their FAT chains, deleted folders assumed contiguous), collect the clusters
//! live files claim, and turn every 0xE5 entry into a candidate read as one contiguous run of
//! ceil(size / cluster) clusters from its first cluster (the FAT chain of a deleted file is
//! erased). When the first cluster's high word is 0, each high word whose cluster is free is
//! tried and the one whose content starts with a known signature is chosen
//! ([`CandidateNote::FirstClusterGuessed`]); when none matches, the low word is kept. Paths use
//! `\` between components and start below the root (`Docs\photo.jpg`).
//!
//! The items marked `pub(crate)` are shared with the exFAT scanner ([`super::exfat`]).

use std::collections::HashSet;

use candor_fs_parsers::FormatError;
use candor_fs_parsers::carve;
use candor_fs_parsers::fat::boot::{
    FAT_BOOT_SECTOR_BYTES, FAT_FIRST_DATA_CLUSTER, FAT32_CLUSTER_MASK, FatBoot, parse_boot_sector,
};
use candor_fs_parsers::fat::dir_entry::{
    FAT_DIR_ENTRY_BYTES, FatDirEntry, dos_date_to_filetime, dos_timestamp_to_filetime,
    parse_directory,
};
use candor_os::{
    BlockError, BlockSource, ByteExtent, CancelToken, FileTime, Limitation, LimitationSeverity,
    MAX_BLOCK_READ_BYTES, Message, WideText, read_vec,
};

use crate::recovery::condition::{
    AllocationView, ClaimedClusters, DataForm, ExtentState, VolumeLayout, classify, extent_state,
};
use crate::recovery::error::{RecoveryError, RecoveryStep, RecoveryStructure};
use crate::recovery::model::{
    CandidateData, CandidateId, CandidateNote, Condition, DataPiece, FsKind, PathState,
    RecoveredTimes, RecoveryCandidate, RecoverySource, Verification,
};
use crate::recovery::read::read_prefix;
use crate::recovery::scan::{FsScan, RecoveryScanOptions};
use crate::recovery::verify::{MAX_VERIFY_BYTES, verify_bytes};

/// Bytes of one FAT32 entry.
const FAT_ENTRY_BYTES: u64 = 4;

/// The most bytes read from one FAT32 folder (65 536 entries of 32 bytes, the format's limit).
const MAX_FAT_DIRECTORY_BYTES: u64 = 2 * 1024 * 1024;

/// The bytes probed per high word when the first cluster's high word was cleared.
const HIGH_WORD_PROBE_BYTES: u64 = 512;

/// The deepest folder level walked; deeper folders are counted as not read.
pub(crate) const MAX_DIRECTORY_DEPTH: usize = 64;

/// The most directory entries one walk visits; the rest are counted as not read.
pub(crate) const MAX_ENTRIES_VISITED: u64 = 10_000_000;

/// The largest allocation table read into memory (a FAT or an Allocation Bitmap).
pub(crate) const MAX_TABLE_BYTES: u64 = 512 * 1024 * 1024;

/// The bytes probed for a content signature before a full verification read.
pub(crate) const SIGNATURE_PROBE_BYTES: u64 = 4096;

/// The chunk of one metadata read.
const READ_CHUNK_BYTES: u64 = MAX_BLOCK_READ_BYTES as u64;

/// The `\` separator of rebuilt paths.
const PATH_SEPARATOR: u16 = 0x5C;

/// A file allocation table in memory (FAT32 or exFAT), one entry per cluster number.
pub(crate) struct ClusterTable {
    /// The entries, masked, indexed by cluster number.
    entries: Vec<u32>,
} // End of struct ClusterTable.

impl ClusterTable {
    /// The table held in `bytes` (little-endian 32-bit entries), each entry masked by `mask`.
    pub(crate) fn from_bytes(bytes: &[u8], mask: u32) -> Self {
        let entries: Vec<u32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_le_bytes(*chunk) & mask)
            .collect();

        Self { entries }
    } // End of fn from_bytes.

    /// The entry of `cluster`, `None` past the table.
    pub(crate) fn entry(&self, cluster: u64) -> Option<u32> {
        let index: usize = usize::try_from(cluster).ok()?;

        self.entries.get(index).copied()
    } // End of fn entry.

    /// The cluster after `cluster`: `None` at an end-of-chain, free or bad entry, or when the
    /// entry leaves the data area.
    fn next(&self, layout: &VolumeLayout, cluster: u64) -> Option<u64> {
        let next: u64 = u64::from(self.entry(cluster)?);

        layout.cluster_offset(next).map(|_| next)
    } // End of fn next.

    /// The chain from `first`, at most `limit` clusters (the limit also ends a cycle).
    pub(crate) fn chain(&self, layout: &VolumeLayout, first: u64, limit: u64) -> Vec<u64> {
        let mut clusters: Vec<u64> = Vec::new();
        let mut current: Option<u64> = layout.cluster_offset(first).map(|_| first);

        while let Some(cluster) = current {
            let is_full = as_u64(clusters.len()) >= limit;

            if is_full {
                break;
            } // End of if is_full.

            clusters.push(cluster);
            current = self.next(layout, cluster);
        } // End of while let cluster.

        clusters
    } // End of fn chain.
} // End of impl ClusterTable.

/// The FAT as an allocation map: entry 0 is a free cluster.
struct FatAllocation {
    /// The volume layout.
    layout: VolumeLayout,
    /// The FAT.
    table: ClusterTable,
} // End of struct FatAllocation.

impl AllocationView for FatAllocation {
    fn layout(&self) -> &VolumeLayout {
        &self.layout
    } // End of fn layout.

    fn is_allocated(&self, cluster: u64) -> bool {
        let is_inside = self.layout.cluster_offset(cluster).is_some();
        let is_free = self.table.entry(cluster) == Some(0);

        !(is_inside && is_free)
    } // End of fn is_allocated.
} // End of impl AllocationView for FatAllocation.

/// What a folder walk could not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct WalkStats {
    /// Directory entries visited.
    pub(crate) entries: u64,
    /// Folders not read: too deep, too large, already visited, or past the entry cap.
    pub(crate) truncated: u64,
    /// Folders that could not be read or parsed.
    pub(crate) damaged: u64,
} // End of struct WalkStats.

/// A deleted file ready to become a candidate.
pub(crate) struct DeletedFile {
    /// The name, exact UTF-16.
    pub(crate) name: Vec<u16>,
    /// The path below the root, `\`-separated.
    pub(crate) path: Vec<u16>,
    /// The first cluster.
    pub(crate) first_cluster: u64,
    /// The size the entry recorded.
    pub(crate) size: u64,
    /// The decoded dates.
    pub(crate) times: RecoveredTimes,
    /// Notes known before the content is read.
    pub(crate) notes: Vec<CandidateNote>,
    /// True when the cluster chain was lost, so a run of several clusters is an assumption.
    pub(crate) chain_lost: bool,
} // End of struct DeletedFile.

/// What content checks need.
pub(crate) struct ContentContext<'a> {
    /// The scanned source.
    pub(crate) source: &'a mut dyn BlockSource,
    /// The allocation map.
    pub(crate) allocation: &'a dyn AllocationView,
    /// The clusters live files claim.
    pub(crate) claimed: &'a ClaimedClusters,
    /// The caller's cancellation.
    pub(crate) cancel: &'a CancelToken,
} // End of struct ContentContext.

/// A candidate's content and condition.
struct Content {
    /// Where it can be read.
    data: CandidateData,
    /// Its condition.
    condition: Condition,
    /// The clusters the size needs.
    cluster_count: u64,
} // End of struct Content.

/// Clusters of one allocation state.
struct Segment {
    /// The first cluster.
    first: u64,
    /// The cluster count.
    count: u64,
    /// True when allocated or claimed.
    in_use: bool,
} // End of struct Segment.

/// The parsed volume.
struct FatVolume {
    /// The boot sector.
    boot: FatBoot,
    /// The FAT as allocation map.
    allocation: FatAllocation,
} // End of struct FatVolume.

/// A folder still to read.
struct FatJob {
    /// Its first cluster.
    first_cluster: u64,
    /// Its path below the root.
    path: Vec<u16>,
    /// True when the folder (or a parent) was deleted: read as contiguous clusters.
    is_deleted: bool,
    /// Its depth (the root is 0).
    depth: usize,
} // End of struct FatJob.

/// A deleted 0xE5 entry and its path.
struct FoundEntry {
    /// The entry.
    entry: FatDirEntry,
    /// Its path below the root.
    path: Vec<u16>,
} // End of struct FoundEntry.

/// What the walk collected.
#[derive(Default)]
struct WalkState {
    /// Deleted file entries.
    deleted: Vec<FoundEntry>,
    /// Cluster ranges live files claim.
    claims: Vec<(u64, u64)>,
    /// Folders already queued, by first cluster.
    visited: HashSet<u64>,
    /// What could not be read.
    stats: WalkStats,
} // End of struct WalkState.

/// Lists the deleted entries of the FAT32 file system on `source`.
///
/// # Errors
///
/// [`RecoveryError::Format`] when the boot sector is not FAT32 or the FAT is too large,
/// [`RecoveryError::Block`] when metadata cannot be read, [`RecoveryError::Cancelled`].
pub fn scan(
    source: &mut dyn BlockSource,
    options: &RecoveryScanOptions,
    cancel: &CancelToken,
) -> Result<FsScan, RecoveryError> {
    let volume: FatVolume = read_volume(source, cancel)?;
    let walk: WalkState = walk(source, &volume, options.max_candidates, cancel)?;
    let claimed: ClaimedClusters = ClaimedClusters::from_ranges(walk.claims);
    let mut context = ContentContext {
        source,
        allocation: &volume.allocation,
        claimed: &claimed,
        cancel,
    };
    let mut candidates: Vec<RecoveryCandidate> = Vec::with_capacity(walk.deleted.len());
    let mut guessed: u64 = 0;
    let mut unresolved: u64 = 0;

    for found in walk.deleted {
        check_cancel(cancel)?;

        let file: DeletedFile = deleted_file(&mut context, found)?;
        let is_guessed = file.notes.contains(&CandidateNote::FirstClusterGuessed);
        let is_unresolved = file.notes.contains(&CandidateNote::FirstClusterUnresolved);
        let candidate: RecoveryCandidate = build_candidate(&mut context, FsKind::Fat32, file)?;

        guessed = guessed.saturating_add(u64::from(is_guessed));
        unresolved = unresolved.saturating_add(u64::from(is_unresolved));
        candidates.push(candidate);
    } // End of for found.

    let mut limitations: Vec<Limitation> = walk_limitations(&walk.stats);

    limitations.extend(guessed_limitation(guessed));
    limitations.extend(unresolved_limitation(unresolved));
    Ok(FsScan {
        candidates,
        allocation: Box::new(volume.allocation),
        limitations,
    })
} // End of fn scan.

/// Reads the boot sector and the first FAT.
fn read_volume(
    source: &mut dyn BlockSource,
    cancel: &CancelToken,
) -> Result<FatVolume, RecoveryError> {
    let boot_length: u64 = as_u64(FAT_BOOT_SECTOR_BYTES).min(source.total_bytes());
    let boot_bytes: Vec<u8> =
        read_vec(source, 0, boot_length, FAT_BOOT_SECTOR_BYTES).map_err(metadata_error)?;
    let boot: FatBoot = parse_boot_sector(&boot_bytes)
        .map_err(|error| format_error(RecoveryStructure::FatBootSector, error))?;
    let layout = VolumeLayout {
        file_system: FsKind::Fat32,
        cluster_bytes: boot.cluster_bytes(),
        heap_offset: boot.data_offset(),
        first_cluster: u64::from(FAT_FIRST_DATA_CLUSTER),
        cluster_count: u64::from(boot.cluster_count()),
    };
    let entry_count: u64 = layout.cluster_count.saturating_add(layout.first_cluster);
    let table_length: u64 = entry_count
        .saturating_mul(FAT_ENTRY_BYTES)
        .min(boot.fat_bytes());
    let table_bytes: Vec<u8> = read_metadata(
        source,
        boot.fat_offset(),
        table_length,
        RecoveryStructure::FatTable,
        cancel,
    )?;
    let table: ClusterTable = ClusterTable::from_bytes(&table_bytes, FAT32_CLUSTER_MASK);

    Ok(FatVolume {
        boot,
        allocation: FatAllocation { layout, table },
    })
} // End of fn read_volume.

/// Walks every folder from the root, collecting deleted entries and live claims.
fn walk(
    source: &mut dyn BlockSource,
    volume: &FatVolume,
    max_candidates: usize,
    cancel: &CancelToken,
) -> Result<WalkState, RecoveryError> {
    let root: u64 = u64::from(volume.boot.root_cluster);
    let mut state = WalkState::default();
    let mut jobs: Vec<FatJob> = vec![FatJob {
        first_cluster: root,
        path: Vec::new(),
        is_deleted: false,
        depth: 0,
    }];

    state.visited.insert(root);

    while let Some(job) = jobs.pop() {
        check_cancel(cancel)?;

        let is_over_cap =
            state.stats.entries >= MAX_ENTRIES_VISITED || state.deleted.len() > max_candidates;

        if is_over_cap {
            let skipped: u64 = as_u64(jobs.len()).saturating_add(1);

            state.stats.truncated = state.stats.truncated.saturating_add(skipped);
            break;
        } // End of if is_over_cap.

        let entries: Option<Vec<FatDirEntry>> = read_directory(source, volume, &job, cancel)?;
        let Some(entries) = entries else {
            state.stats.damaged = state.stats.damaged.saturating_add(1);
            continue;
        }; // End of let-else entries.

        for entry in entries {
            visit_entry(volume, &job, entry, &mut state, &mut jobs);
        } // End of for entry.
    } // End of while let job.

    Ok(state)
} // End of fn walk.

/// Sorts one entry: a folder is queued, a deleted file kept, a live file's clusters claimed.
fn visit_entry(
    volume: &FatVolume,
    job: &FatJob,
    entry: FatDirEntry,
    state: &mut WalkState,
    jobs: &mut Vec<FatJob>,
) {
    let is_skipped = entry.is_volume_label() || entry.is_dot_entry();

    if is_skipped {
        return;
    } // End of if is_skipped.

    state.stats.entries = state.stats.entries.saturating_add(1);

    let is_deleted = entry.is_deleted || job.is_deleted;
    let path: Vec<u16> = child_path(&job.path, &entry.display_name());

    if entry.is_directory() {
        let child = FatJob {
            first_cluster: u64::from(entry.first_cluster),
            path,
            is_deleted,
            depth: job.depth.saturating_add(1),
        };

        queue_directory(child, state, jobs);
    } else if is_deleted {
        state.deleted.push(FoundEntry { entry, path });
    } else {
        let layout: &VolumeLayout = &volume.allocation.layout;
        let wanted: u64 = clusters_for(u64::from(entry.size), layout);
        let clusters: Vec<u64> =
            volume
                .allocation
                .table
                .chain(layout, u64::from(entry.first_cluster), wanted);

        state.claims.extend(cluster_runs(&clusters));
    } // End of if is_directory.
} // End of fn visit_entry.

/// Queues `child` unless it is too deep, already visited or outside the data area.
pub(crate) fn queue_directory_guard(
    first_cluster: u64,
    depth: usize,
    visited: &mut HashSet<u64>,
    stats: &mut WalkStats,
) -> bool {
    let is_too_deep = depth > MAX_DIRECTORY_DEPTH;
    let is_new = !is_too_deep && visited.insert(first_cluster);

    if !is_new {
        stats.truncated = stats.truncated.saturating_add(1);
    } // End of if not is_new.

    is_new
} // End of fn queue_directory_guard.

/// Queues a FAT folder through [`queue_directory_guard`].
fn queue_directory(child: FatJob, state: &mut WalkState, jobs: &mut Vec<FatJob>) {
    let is_queued = queue_directory_guard(
        child.first_cluster,
        child.depth,
        &mut state.visited,
        &mut state.stats,
    );

    if is_queued {
        jobs.push(child);
    } // End of if is_queued.
} // End of fn queue_directory.

/// The entries of one folder, `None` when it cannot be read as a folder.
fn read_directory(
    source: &mut dyn BlockSource,
    volume: &FatVolume,
    job: &FatJob,
    cancel: &CancelToken,
) -> Result<Option<Vec<FatDirEntry>>, RecoveryError> {
    let layout: &VolumeLayout = &volume.allocation.layout;
    let limit: u64 = (MAX_FAT_DIRECTORY_BYTES / u64::from(layout.cluster_bytes.max(1))).max(1);
    let bytes: Option<Vec<u8>> = if job.is_deleted {
        read_deleted_directory(source, &volume.allocation, job.first_cluster, limit, cancel)?
    } else {
        let clusters: Vec<u64> = volume
            .allocation
            .table
            .chain(layout, job.first_cluster, limit);
        let has_clusters = !clusters.is_empty();

        if has_clusters {
            Some(read_clusters(
                source,
                layout,
                &clusters,
                RecoveryStructure::FatFolder,
                cancel,
            )?)
        } else {
            None
        } // End of if has_clusters.
    }; // End of if job.is_deleted.

    Ok(bytes.and_then(|bytes| parse_directory(&bytes).ok()))
} // End of fn read_directory.

/// A deleted folder's bytes: free clusters from `first` while no end marker was seen; `None`
/// when its first cluster is not free or does not start with the `.` entry (reused).
fn read_deleted_directory(
    source: &mut dyn BlockSource,
    allocation: &FatAllocation,
    first: u64,
    limit: u64,
    cancel: &CancelToken,
) -> Result<Option<Vec<u8>>, RecoveryError> {
    let mut bytes: Vec<u8> = Vec::new();

    for cluster in first..first.saturating_add(limit) {
        check_cancel(cancel)?;

        let is_unusable = allocation.is_allocated(cluster);

        if is_unusable {
            break;
        } // End of if is_unusable.

        let cluster_bytes: Vec<u8> = read_clusters(
            source,
            &allocation.layout,
            &[cluster],
            RecoveryStructure::FatFolder,
            cancel,
        )?;
        let is_first = cluster == first;
        let is_dot_missing = is_first && !starts_with_dot_entry(&cluster_bytes);

        if is_dot_missing {
            return Ok(None);
        } // End of if is_dot_missing.

        let has_end = has_end_marker(&cluster_bytes);

        bytes.extend_from_slice(&cluster_bytes);

        if has_end {
            break;
        } // End of if has_end.
    } // End of for cluster.

    let has_bytes = !bytes.is_empty();

    Ok(has_bytes.then_some(bytes))
} // End of fn read_deleted_directory.

/// True when `bytes` starts with a folder's `.` entry.
fn starts_with_dot_entry(bytes: &[u8]) -> bool {
    let first: &[u8] = bytes.get(..FAT_DIR_ENTRY_BYTES).unwrap_or_default();

    parse_directory(first)
        .ok()
        .and_then(|entries| entries.into_iter().next())
        .is_some_and(|entry| entry.is_dot_entry() && entry.is_directory())
} // End of fn starts_with_dot_entry.

/// True when an entry of `bytes` starts with the 0x00 end-of-folder marker.
pub(crate) fn has_end_marker(bytes: &[u8]) -> bool {
    bytes
        .as_chunks::<32>()
        .0
        .iter()
        .any(|entry| entry.first() == Some(&0))
} // End of fn has_end_marker.

/// The candidate input of a deleted entry, its first cluster resolved.
fn deleted_file(
    context: &mut ContentContext<'_>,
    found: FoundEntry,
) -> Result<DeletedFile, RecoveryError> {
    let size: u64 = u64::from(found.entry.size);
    let (first_cluster, note): (u64, Option<CandidateNote>) =
        resolve_first_cluster(context, &found.entry)?;
    let notes: Vec<CandidateNote> = note.into_iter().collect();

    Ok(DeletedFile {
        name: found.entry.display_name(),
        path: found.path,
        first_cluster,
        size,
        times: fat_times(&found.entry),
        notes,
        chain_lost: true,
    })
} // End of fn deleted_file.

/// The first cluster of a deleted entry and the note on how it was found: when the high word
/// is 0 on a volume with clusters above 0xFFFF, each high word whose cluster is free is probed
/// and the first whose content has a known signature wins (noted as guessed when the high word
/// is not 0); when none matches, the low word stays and the entry is noted as unresolved.
fn resolve_first_cluster(
    context: &mut ContentContext<'_>,
    entry: &FatDirEntry,
) -> Result<(u64, Option<CandidateNote>), RecoveryError> {
    let low: u64 = u64::from(entry.first_cluster);
    let size: u64 = u64::from(entry.size);
    let layout: VolumeLayout = *context.allocation.layout();
    let last_cluster: u64 = layout
        .first_cluster
        .saturating_add(layout.cluster_count)
        .saturating_sub(1);
    let max_high: u64 = last_cluster >> 16;
    let can_guess = entry.first_cluster_high() == 0 && size > 0 && max_high > 0;

    if !can_guess {
        return Ok((low, None));
    } // End of if not can_guess.

    let probe_length: u64 = size.min(HIGH_WORD_PROBE_BYTES);

    for high in 0..=max_high {
        check_cancel(context.cancel)?;

        let cluster: u64 = (high << 16) | low;
        let is_match = has_signature_at(context, cluster, probe_length)?;

        if is_match {
            let is_guessed = high != 0;
            let note: Option<CandidateNote> =
                is_guessed.then_some(CandidateNote::FirstClusterGuessed);

            return Ok((cluster, note));
        } // End of if is_match.
    } // End of for high.

    Ok((low, Some(CandidateNote::FirstClusterUnresolved)))
} // End of fn resolve_first_cluster.

/// True when `cluster` is free, unclaimed, and its first `length` bytes match a carving
/// signature.
fn has_signature_at(
    context: &mut ContentContext<'_>,
    cluster: u64,
    length: u64,
) -> Result<bool, RecoveryError> {
    let offset: Option<u64> = context.allocation.layout().cluster_offset(cluster);
    let is_in_use =
        context.allocation.is_allocated(cluster) || context.claimed.overlaps(cluster, 1);

    let Some(offset) = offset.filter(|_| !is_in_use) else {
        return Ok(false);
    }; // End of let-else offset.

    let probe: Vec<u8> =
        read_vec(context.source, offset, length, MAX_BLOCK_READ_BYTES).map_err(content_error)?;

    Ok(carve::detect(&probe).is_some())
} // End of fn has_signature_at.

/// The dates of a FAT entry (local time as the volume recorded it; FAT keeps no time zone).
fn fat_times(entry: &FatDirEntry) -> RecoveredTimes {
    RecoveredTimes {
        created: dos_timestamp_to_filetime(entry.created, entry.created_increment_10ms)
            .map(FileTime),
        modified: dos_timestamp_to_filetime(entry.modified, 0).map(FileTime),
        accessed: dos_date_to_filetime(entry.accessed_date).map(FileTime),
        changed: None,
        deleted: None,
    }
} // End of fn fat_times.

/// The candidate of `file`: a contiguous run from its first cluster, classified and verified.
///
/// # Errors
///
/// [`RecoveryError::Block`] from a check or verification read, [`RecoveryError::Cancelled`].
pub(crate) fn build_candidate(
    context: &mut ContentContext<'_>,
    file_system: FsKind,
    file: DeletedFile,
) -> Result<RecoveryCandidate, RecoveryError> {
    let content: Content = contiguous_content(context, file.first_cluster, file.size)?;
    let verification: Verification = verify_content(context, &content, file.size)?;
    let mut notes: Vec<CandidateNote> = file.notes;
    let is_assumed = file.chain_lost && content.cluster_count > 1;

    if is_assumed {
        notes.push(CandidateNote::AssumedContiguous);
    } // End of if is_assumed.

    Ok(RecoveryCandidate {
        id: CandidateId(0),
        source: RecoverySource::FileSystemEntry { file_system },
        name: Some(WideText::from_units(file.name)),
        path: Some(WideText::from_units(file.path)),
        path_state: PathState::Full,
        size: file.size,
        times: file.times,
        name_times: None,
        data: content.data,
        condition: content.condition,
        verification,
        notes,
    })
} // End of fn build_candidate.

/// The content of `size` bytes from `first`, split where the allocation state changes, each
/// part classified; clusters past the data area count as in use.
fn contiguous_content(
    context: &mut ContentContext<'_>,
    first: u64,
    size: u64,
) -> Result<Content, RecoveryError> {
    let layout: VolumeLayout = *context.allocation.layout();
    let wanted: u64 = clusters_for(size, &layout);
    let has_start = layout.cluster_offset(first).is_some();

    if size == 0 {
        return Ok(Content {
            data: CandidateData::Pieces { pieces: Vec::new() },
            condition: classify(DataForm::Extents, &[]),
            cluster_count: 0,
        });
    } // End of if size is 0.

    if !has_start {
        return Ok(Content {
            data: CandidateData::Unreadable,
            condition: classify(DataForm::NoRunlist, &[]),
            cluster_count: wanted,
        });
    } // End of if not has_start.

    let data_end: u64 = layout.first_cluster.saturating_add(layout.cluster_count);
    let available: u64 = data_end.saturating_sub(first).min(wanted);
    let segments: Vec<Segment> = split_segments(context, first, available);
    let mut pieces: Vec<DataPiece> = Vec::with_capacity(segments.len());
    let mut states: Vec<ExtentState> = Vec::with_capacity(segments.len().saturating_add(1));
    let mut remaining: u64 = size;

    for segment in &segments {
        check_cancel(context.cancel)?;

        let Some(offset) = layout.cluster_offset(segment.first) else {
            states.push(ExtentState::InUse);
            continue;
        }; // End of let-else offset.
        let length: u64 = segment
            .count
            .saturating_mul(u64::from(layout.cluster_bytes))
            .min(remaining);
        let extent = ByteExtent::new(offset, length);
        let state: ExtentState = segment_state(context, segment, &extent)?;

        remaining = remaining.saturating_sub(length);
        pieces.push(DataPiece::Stored { extent });
        states.push(state);
    } // End of for segment.

    let is_cut = available < wanted;

    if is_cut {
        states.push(ExtentState::InUse);
    } // End of if is_cut.

    Ok(Content {
        data: CandidateData::Pieces { pieces },
        condition: classify(DataForm::Extents, &states),
        cluster_count: wanted,
    })
} // End of fn contiguous_content.

/// The state of one segment: in use without a read, else allocation, claims and zeroes.
fn segment_state(
    context: &mut ContentContext<'_>,
    segment: &Segment,
    extent: &ByteExtent,
) -> Result<ExtentState, RecoveryError> {
    if segment.in_use {
        return Ok(ExtentState::InUse);
    } // End of if segment.in_use.

    extent_state(
        context.source,
        extent,
        context.allocation,
        context.claimed,
        context.cancel,
    )
    .map_err(|error| block_error(RecoveryStep::CheckAllocation, error))
} // End of fn segment_state.

/// Splits `count` clusters from `first` into runs of the same in-use state.
fn split_segments(context: &ContentContext<'_>, first: u64, count: u64) -> Vec<Segment> {
    let mut segments: Vec<Segment> = Vec::new();

    for cluster in first..first.saturating_add(count) {
        let in_use =
            context.allocation.is_allocated(cluster) || context.claimed.overlaps(cluster, 1);

        match segments.last_mut() {
            Some(last) if continues_segment(last, in_use) => {
                last.count = last.count.saturating_add(1);
            }
            _ => segments.push(Segment {
                first: cluster,
                count: 1,
                in_use,
            }),
        } // End of match segments.last_mut.
    } // End of for cluster.

    segments
} // End of fn split_segments.

/// True when a cluster of state `in_use` extends `segment`.
fn continues_segment(segment: &Segment, in_use: bool) -> bool {
    segment.in_use == in_use
} // End of fn continues_segment.

/// The structure check of readable content; NotCheckable for unrecoverable content or when
/// the first bytes match no validator.
fn verify_content(
    context: &mut ContentContext<'_>,
    content: &Content,
    size: u64,
) -> Result<Verification, RecoveryError> {
    let is_unrecoverable = matches!(content.condition, Condition::Unrecoverable { .. });
    let pieces: &[DataPiece] = match &content.data {
        CandidateData::Pieces { pieces } => pieces,
        CandidateData::Resident { .. }
        | CandidateData::RecycleBinFile { .. }
        | CandidateData::ShadowCopyFile { .. }
        | CandidateData::Unreadable => &[],
    }; // End of match content.data.
    let is_unreadable = pieces.is_empty();

    if is_unrecoverable || is_unreadable {
        return Ok(Verification::NotCheckable);
    } // End of if is_unrecoverable.

    let probe: Vec<u8> = read_prefix(
        context.source,
        pieces,
        size,
        SIGNATURE_PROBE_BYTES,
        context.cancel,
    )?;
    let has_format = carve::detect(&probe).is_some();

    if !has_format {
        return Ok(Verification::NotCheckable);
    } // End of if not has_format.

    let bytes: Vec<u8> = read_prefix(
        context.source,
        pieces,
        size,
        MAX_VERIFY_BYTES,
        context.cancel,
    )?;

    Ok(verify_bytes(&bytes))
} // End of fn verify_content.

/// The clusters `size` bytes need.
pub(crate) fn clusters_for(size: u64, layout: &VolumeLayout) -> u64 {
    size.div_ceil(u64::from(layout.cluster_bytes.max(1)))
} // End of fn clusters_for.

/// `clusters` as merged `(first, count)` runs, in order.
pub(crate) fn cluster_runs(clusters: &[u64]) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();

    for cluster in clusters {
        match runs.last_mut() {
            Some((first, count)) if continues_run(*first, *count, *cluster) => {
                *count = count.saturating_add(1);
            }
            _ => runs.push((*cluster, 1)),
        } // End of match runs.last_mut.
    } // End of for cluster.

    runs
} // End of fn cluster_runs.

/// True when `cluster` follows the run `(first, count)`.
fn continues_run(first: u64, count: u64, cluster: u64) -> bool {
    first.checked_add(count) == Some(cluster)
} // End of fn continues_run.

/// The bytes of `clusters`, read run by run.
///
/// # Errors
///
/// [`RecoveryError::Block`] (step ReadMetadata), [`RecoveryError::Cancelled`].
pub(crate) fn read_clusters(
    source: &mut dyn BlockSource,
    layout: &VolumeLayout,
    clusters: &[u64],
    structure: RecoveryStructure,
    cancel: &CancelToken,
) -> Result<Vec<u8>, RecoveryError> {
    let cluster_bytes: u64 = u64::from(layout.cluster_bytes);
    let mut bytes: Vec<u8> = Vec::new();

    for (first, count) in cluster_runs(clusters) {
        let Some(offset) = layout.cluster_offset(first) else {
            continue;
        }; // End of let-else offset.
        let length: u64 = count.saturating_mul(cluster_bytes);
        let run: Vec<u8> = read_metadata(source, offset, length, structure, cancel)?;

        bytes.extend_from_slice(&run);
    } // End of for first.

    Ok(bytes)
} // End of fn read_clusters.

/// `length` bytes at `offset`, read in bounded chunks (cancellable, at most
/// [`MAX_TABLE_BYTES`]).
///
/// # Errors
///
/// [`RecoveryError::Format`] (TooLarge) past the cap, [`RecoveryError::Block`] (step
/// ReadMetadata), [`RecoveryError::Cancelled`].
pub(crate) fn read_metadata(
    source: &mut dyn BlockSource,
    offset: u64,
    length: u64,
    structure: RecoveryStructure,
    cancel: &CancelToken,
) -> Result<Vec<u8>, RecoveryError> {
    let is_too_large = length > MAX_TABLE_BYTES;

    if is_too_large {
        let error = FormatError::TooLarge {
            format: structure.name(),
            size: usize::try_from(length).unwrap_or(usize::MAX),
            limit: usize::try_from(MAX_TABLE_BYTES).unwrap_or(usize::MAX),
        };

        return Err(format_error(structure, error));
    } // End of if is_too_large.

    let mut bytes: Vec<u8> = Vec::with_capacity(usize::try_from(length).unwrap_or_default());
    let mut position: u64 = 0;

    while position < length {
        check_cancel(cancel)?;

        let chunk: u64 = (length - position).min(READ_CHUNK_BYTES);
        let at: u64 = offset.saturating_add(position);
        let part: Vec<u8> =
            read_vec(source, at, chunk, MAX_BLOCK_READ_BYTES).map_err(metadata_error)?;

        bytes.extend_from_slice(&part);
        position = position.saturating_add(chunk);
    } // End of while position.

    Ok(bytes)
} // End of fn read_metadata.

/// `parent\name` (or `name` at the root).
pub(crate) fn child_path(parent: &[u16], name: &[u16]) -> Vec<u16> {
    let mut path: Vec<u16> = Vec::with_capacity(parent.len().saturating_add(name.len() + 1));
    let has_parent = !parent.is_empty();

    if has_parent {
        path.extend_from_slice(parent);
        path.push(PATH_SEPARATOR);
    } // End of if has_parent.

    path.extend_from_slice(name);
    path
} // End of fn child_path.

/// The Limitations of a walk's `stats`.
pub(crate) fn walk_limitations(stats: &WalkStats) -> Vec<Limitation> {
    let mut limitations: Vec<Limitation> = Vec::new();
    let has_truncated = stats.truncated > 0;
    let has_damaged = stats.damaged > 0;

    if has_truncated {
        limitations.push(Limitation::new(
            Message::new("recovery-fat-limit-truncated-what").with_arg("count", stats.truncated),
            Message::new("recovery-fat-limit-truncated-why"),
            LimitationSeverity::Partial,
        ));
    } // End of if has_truncated.

    if has_damaged {
        limitations.push(Limitation::new(
            Message::new("recovery-fat-limit-damaged-what").with_arg("count", stats.damaged),
            Message::new("recovery-fat-limit-damaged-why"),
            LimitationSeverity::Partial,
        ));
    } // End of if has_damaged.

    limitations
} // End of fn walk_limitations.

/// The Limitation of `count` guessed high words, if any.
fn guessed_limitation(count: u64) -> Option<Limitation> {
    let has_guessed = count > 0;

    has_guessed.then(|| {
        Limitation::new(
            Message::new("recovery-fat-limit-guessed-what").with_arg("count", count),
            Message::new("recovery-fat-limit-guessed-why"),
            LimitationSeverity::Info,
        )
    })
} // End of fn guessed_limitation.

/// The limitation for FAT32 files whose first cluster could not be confirmed.
fn unresolved_limitation(count: u64) -> Option<Limitation> {
    let has_unresolved = count > 0;

    has_unresolved.then(|| {
        Limitation::new(
            Message::new("recovery-fat-limit-unresolved-what").with_arg("count", count),
            Message::new("recovery-fat-limit-unresolved-why"),
            LimitationSeverity::Info,
        )
    })
} // End of fn unresolved_limitation.

/// [`RecoveryError::Cancelled`] once `cancel` fires.
pub(crate) fn check_cancel(cancel: &CancelToken) -> Result<(), RecoveryError> {
    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    } // End of if is_cancelled.

    Ok(())
} // End of fn check_cancel.

/// A metadata read failure.
pub(crate) fn metadata_error(error: BlockError) -> RecoveryError {
    block_error(RecoveryStep::ReadMetadata, error)
} // End of fn metadata_error.

/// A content read failure.
fn content_error(error: BlockError) -> RecoveryError {
    block_error(RecoveryStep::ReadContent, error)
} // End of fn content_error.

/// A block error of `step` (a cancelled read is [`RecoveryError::Cancelled`]).
fn block_error(step: RecoveryStep, error: BlockError) -> RecoveryError {
    match error {
        BlockError::Cancelled => RecoveryError::Cancelled,
        source => RecoveryError::Block { step, source },
    } // End of match error.
} // End of fn block_error.

/// A parse failure of `structure`.
pub(crate) fn format_error(structure: RecoveryStructure, source: FormatError) -> RecoveryError {
    RecoveryError::Format { structure, source }
} // End of fn format_error.

/// `value` as u64 (usize never exceeds u64 on supported targets).
pub(crate) fn as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
} // End of fn as_u64.

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(cluster_count: u64) -> VolumeLayout {
        VolumeLayout {
            file_system: FsKind::Fat32,
            cluster_bytes: 512,
            heap_offset: 4096,
            first_cluster: 2,
            cluster_count,
        }
    }

    fn table(entries: &[u32]) -> ClusterTable {
        let bytes: Vec<u8> = entries
            .iter()
            .flat_map(|entry| entry.to_le_bytes())
            .collect();
        ClusterTable::from_bytes(&bytes, FAT32_CLUSTER_MASK)
    }

    #[test]
    fn a_chain_follows_the_fat_and_stops_at_the_end_mark() {
        let fat = table(&[0x0FFF_FFF8, 0x0FFF_FFFF, 3, 5, 0, 0x0FFF_FFFF, 0]);
        assert_eq!(fat.chain(&layout(5), 2, 100), vec![2, 3, 5]);
    }

    #[test]
    fn a_cyclic_chain_is_cut_at_the_limit() {
        let fat = table(&[0, 0, 3, 2]);
        assert_eq!(fat.chain(&layout(2), 2, 5), vec![2, 3, 2, 3, 2]);
    }

    #[test]
    fn a_chain_never_starts_outside_the_data_area() {
        let fat = table(&[0, 0, 0x0FFF_FFFF]);
        assert!(fat.chain(&layout(1), 0, 10).is_empty());
        assert!(fat.chain(&layout(1), 9, 10).is_empty());
    }

    #[test]
    fn the_fat_marks_free_clusters_and_the_outside_as_allocated() {
        let allocation = FatAllocation {
            layout: layout(3),
            table: table(&[0, 0, 0, 0x0FFF_FFFF, 0xF000_0000]),
        };
        assert!(!allocation.is_allocated(2));
        assert!(allocation.is_allocated(3));
        // The reserved high bits are masked: the entry is free.
        assert!(!allocation.is_allocated(4));
        assert!(allocation.is_allocated(1));
        assert!(allocation.is_allocated(5));
    }

    #[test]
    fn runs_merge_consecutive_clusters_only() {
        assert_eq!(
            cluster_runs(&[5, 6, 7, 9, 10, 3]),
            vec![(5, 3), (9, 2), (3, 1)]
        );
        assert!(cluster_runs(&[]).is_empty());
    }

    #[test]
    fn paths_join_with_a_backslash_below_the_root() {
        let docs: Vec<u16> = "Docs".encode_utf16().collect();
        let name: Vec<u16> = "a.jpg".encode_utf16().collect();
        assert_eq!(child_path(&[], &docs), docs);
        assert_eq!(
            String::from_utf16(&child_path(&docs, &name)).unwrap(),
            "Docs\\a.jpg"
        );
    }

    #[test]
    fn the_end_marker_is_found_only_at_an_entry_start() {
        let mut bytes = vec![0x41_u8; 64];
        assert!(!has_end_marker(&bytes));
        bytes[33] = 0;
        assert!(!has_end_marker(&bytes));
        bytes[32] = 0;
        assert!(has_end_marker(&bytes));
    }

    #[test]
    fn a_visited_or_too_deep_folder_is_not_queued_and_is_counted() {
        let mut visited = HashSet::new();
        let mut stats = WalkStats::default();
        assert!(queue_directory_guard(7, 1, &mut visited, &mut stats));
        assert!(!queue_directory_guard(7, 1, &mut visited, &mut stats));
        assert!(!queue_directory_guard(
            8,
            MAX_DIRECTORY_DEPTH + 1,
            &mut visited,
            &mut stats
        ));
        assert_eq!(stats.truncated, 2);
    }

    #[test]
    fn a_zero_sector_is_not_fat32() {
        let mut source = candor_os::MemorySource::new(vec![0; 4096]);
        let result = scan(
            &mut source,
            &RecoveryScanOptions::default(),
            &CancelToken::new(),
        );
        assert!(matches!(result, Err(RecoveryError::Format { .. })));
    }
}
