//! Deleted entries on NTFS (part H.2.3): walk `$MFT` FILE records whose in-use flag is clear,
//! rebuild paths through parent references (checking sequence numbers; `[Orphaned]\name` when a
//! parent was reused), classify extents against `$Bitmap` and the clusters live records claim.
//!
//! The scan reads the boot sector, maps `$MFT` through record 0's runs (falling back to
//! `$MFTMirr`), streams the records in bounded chunks, reads `$Bitmap` (record 6) and turns
//! every deleted base file record into a candidate. Paths use `\` between components and start
//! below the root (`docs\report.txt`). `$UsnJrnl`, `$LogFile` and `$I30` slack are not used yet;
//! a Limitation says so.

use std::collections::{HashMap, HashSet};

use candor_fs_parsers::FormatError;
use candor_fs_parsers::carve;
use candor_fs_parsers::ntfs::boot::{BOOT_SECTOR_BYTES, NtfsBoot, parse_boot_sector};
use candor_fs_parsers::ntfs::record::{
    FileReference, NtfsData, NtfsFileName, NtfsRecord, NtfsTimes, has_file_signature,
    parse_file_record,
};
use candor_fs_parsers::ntfs::runlist::DataRun;
use candor_os::{
    BlockError, BlockSource, ByteExtent, CancelToken, FileTime, Limitation, LimitationSeverity,
    Message, WideText, read_vec,
};

use crate::recovery::condition::{
    AllocationView, ClaimedClusters, DataForm, ExtentState, VolumeLayout, cap_for_short_runs,
    classify, extent_state,
};
use crate::recovery::error::{RecoveryError, RecoveryStep, RecoveryStructure};
use crate::recovery::model::{
    CandidateData, CandidateId, CandidateNote, Condition, DataPiece, FsKind, PathState,
    RecoveredTimes, RecoveryCandidate, RecoverySource, Verification,
};
use crate::recovery::read::{read_prefix, stream_pieces};
use crate::recovery::scan::{FsScan, RecoveryScanOptions};
use crate::recovery::verify::{MAX_VERIFY_BYTES, verify_bytes};

/// The `$MFT` record.
const MFT_RECORD: u64 = 0;

/// The root directory's record.
const ROOT_RECORD: u64 = 5;

/// The `$Bitmap` record.
const BITMAP_RECORD: u64 = 6;

/// Records below this number belong to NTFS itself and are never candidates.
const FIRST_USER_RECORD: u64 = 16;

/// The path prefix of a file whose parent chain broke.
const ORPHANED: &str = "[Orphaned]";

/// The path separator.
const SEPARATOR: u16 = b'\\' as u16;

/// The deepest parent chain followed before the path is called orphaned.
const MAX_PATH_DEPTH: usize = 1024;

/// The bytes read to look for a format signature before a full verification read.
const SIGNATURE_PROBE_BYTES: u64 = 4096;

/// The largest single metadata read (a boot sector or one FILE record).
const MAX_METADATA_READ_BYTES: usize = 64 * 1024;

/// Lists the deleted entries of the file system on `source`.
///
/// # Errors
///
/// [`RecoveryError::Block`] when metadata cannot be read, [`RecoveryError::Format`] when the
/// boot sector, `$MFT` record 0 or `$Bitmap` does not parse, [`RecoveryError::Cancelled`].
pub fn scan(
    source: &mut dyn BlockSource,
    options: &RecoveryScanOptions,
    cancel: &CancelToken,
) -> Result<FsScan, RecoveryError> {
    let boot: NtfsBoot = read_boot(source)?;
    let layout: VolumeLayout = volume_layout(&boot, source.total_bytes());
    let mft: NtfsRecord = read_mft_record(source, &boot)?;
    let index: MftIndex = index_mft(source, &boot, &mft, cancel)?;
    let bitmap: NtfsBitmap = read_bitmap(source, &index, layout, cancel)?;
    let claimed: ClaimedClusters = ClaimedClusters::from_ranges(index.claimed_ranges.clone());
    let mut context = ScanContext {
        source,
        layout,
        bitmap: &bitmap,
        claimed: &claimed,
        cancel,
    };
    let (candidates, cut_short): (Vec<RecoveryCandidate>, u64) =
        build_candidates(&mut context, &index, options.max_candidates)?;
    let limitations: Vec<Limitation> = limitations(index.damaged, cut_short);

    Ok(FsScan {
        candidates,
        allocation: Box::new(bitmap),
        limitations,
    })
} // End of fn scan.

/// Reads and parses the boot sector.
fn read_boot(source: &mut dyn BlockSource) -> Result<NtfsBoot, RecoveryError> {
    let length: u64 = u64::try_from(BOOT_SECTOR_BYTES).unwrap_or(u64::MAX);
    let bytes: Vec<u8> =
        read_vec(source, 0, length, MAX_METADATA_READ_BYTES).map_err(metadata_error)?;

    parse_boot_sector(&bytes)
        .map_err(|error| format_error(RecoveryStructure::NtfsBootSector, error))
} // End of fn read_boot.

/// The cluster layout: clusters from 0, cut to what the source holds.
fn volume_layout(boot: &NtfsBoot, total_bytes: u64) -> VolumeLayout {
    let source_clusters: u64 = total_bytes / u64::from(boot.cluster_bytes.max(1));

    VolumeLayout {
        file_system: FsKind::Ntfs,
        cluster_bytes: boot.cluster_bytes,
        heap_offset: 0,
        first_cluster: 0,
        cluster_count: boot.cluster_count().min(source_clusters),
    }
} // End of fn volume_layout.

/// `$MFT`'s own record 0, from `$MFT` or else from `$MFTMirr`; it must map `$MFT` with runs.
fn read_mft_record(
    source: &mut dyn BlockSource,
    boot: &NtfsBoot,
) -> Result<NtfsRecord, RecoveryError> {
    let primary: Result<NtfsRecord, RecoveryError> = read_record_zero(source, boot, boot.mft_lcn);

    match primary {
        Ok(record) => Ok(record),
        Err(RecoveryError::Format { .. }) => read_record_zero(source, boot, boot.mft_mirror_lcn),
        Err(error) => Err(error),
    } // End of match primary.
} // End of fn read_mft_record.

/// Record 0 at cluster `lcn`, when it is in use with non-resident data.
fn read_record_zero(
    source: &mut dyn BlockSource,
    boot: &NtfsBoot,
    lcn: u64,
) -> Result<NtfsRecord, RecoveryError> {
    let offset: u64 = boot
        .cluster_offset(lcn)
        .ok_or_else(|| mft_record_error("mft cluster"))?;
    let length: u64 = u64::from(boot.record_bytes);
    let bytes: Vec<u8> =
        read_vec(source, offset, length, MAX_METADATA_READ_BYTES).map_err(metadata_error)?;
    let record: NtfsRecord = parse_file_record(&bytes, MFT_RECORD)
        .map_err(|error| format_error(RecoveryStructure::NtfsMftRecord, error))?;
    let maps_mft = record.in_use && matches!(record.data, NtfsData::NonResident { .. });

    if maps_mft {
        Ok(record)
    } else {
        Err(mft_record_error("mft data"))
    } // End of if maps_mft.
} // End of fn read_record_zero.

/// What the `$MFT` walk keeps.
#[derive(Debug, Default)]
struct MftIndex {
    /// Base records by number, for path rebuilding.
    nodes: HashMap<u64, PathNode>,
    /// Deleted base file records: the candidates.
    deleted: Vec<NtfsRecord>,
    /// The `(first, count)` clusters live records claim.
    claimed_ranges: Vec<(u64, u64)>,
    /// `$Bitmap`'s record, when in use.
    bitmap_record: Option<NtfsRecord>,
    /// FILE records that failed their signature, fixups or attributes (`BAAD` included).
    damaged: u64,
} // End of struct MftIndex.

/// What path rebuilding needs of one base record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PathNode {
    /// The record's sequence number.
    pub(crate) sequence: u16,
    /// Whether the record is in use.
    pub(crate) in_use: bool,
    /// The best name, when the record has one.
    pub(crate) name: Option<Vec<u16>>,
    /// The parent of that name.
    pub(crate) parent: Option<FileReference>,
} // End of struct PathNode.

impl PathNode {
    /// The node of `record` (its best name and that name's parent).
    fn of(record: &NtfsRecord) -> Self {
        let best: Option<&NtfsFileName> = record.best_name();

        Self {
            sequence: record.sequence,
            in_use: record.in_use,
            name: best.map(|name| name.name.clone()),
            parent: best.map(|name| name.parent),
        }
    } // End of fn of.

    /// Whether a reference carrying `sequence` still points at this record. Windows bumps a
    /// record's sequence number when it frees it, so a free record one above also matches (the
    /// rule the `mft` crate's path builder uses); 0 means "unchecked".
    fn is_referenced_by(&self, sequence: u16) -> bool {
        let is_unchecked = sequence == 0;
        let is_same = sequence == self.sequence;
        let is_freed_once = !self.in_use && sequence.wrapping_add(1) == self.sequence;

        is_unchecked || is_same || is_freed_once
    } // End of fn is_referenced_by.
} // End of impl PathNode.

impl MftIndex {
    /// Adds one parsed record.
    fn add(&mut self, record: NtfsRecord) {
        let is_base = record.base.is_none();
        let is_bitmap = record.number == BITMAP_RECORD && record.in_use;

        if record.in_use {
            self.claim(&record);
        } // End of if in_use.

        if is_base {
            self.nodes.insert(record.number, PathNode::of(&record));
        } // End of if is_base.

        if is_bitmap {
            self.bitmap_record = Some(record);
        } else if is_candidate(&record) {
            self.deleted.push(record);
        } // End of if is_bitmap.
    } // End of fn add.

    /// Records the clusters of every run of a live record.
    fn claim(&mut self, record: &NtfsRecord) {
        let data_runs: &[DataRun] = match &record.data {
            NtfsData::NonResident { runs, .. } => runs,
            NtfsData::Missing | NtfsData::Resident(_) => &[],
        }; // End of match record.data.

        for run in data_runs.iter().chain(&record.other_runs) {
            if let Some(lcn) = run.lcn {
                self.claimed_ranges.push((lcn, run.clusters));
            } // End of if let lcn.
        } // End of for run.
    } // End of fn claim.
} // End of impl MftIndex.

/// True for a deleted base file record of a user file that kept a name or data.
fn is_candidate(record: &NtfsRecord) -> bool {
    let is_deleted_file = !record.in_use && !record.is_directory && record.base.is_none();
    let is_user_record = record.number >= FIRST_USER_RECORD;
    let has_evidence = !record.names.is_empty() || record.data != NtfsData::Missing;

    is_deleted_file && is_user_record && has_evidence
} // End of fn is_candidate.

/// Cuts the `$MFT` byte stream into records and indexes them.
struct RecordSplitter {
    /// Bytes per record.
    record_bytes: usize,
    /// The start of a record that straddles two chunks.
    carry: Vec<u8>,
    /// The number of the next record.
    next_number: u64,
    /// The index being filled.
    index: MftIndex,
} // End of struct RecordSplitter.

impl RecordSplitter {
    /// Splits one chunk; a partial record at its end waits for the next chunk.
    fn push_chunk(&mut self, chunk: &[u8]) {
        let rest: &[u8] = self.fill_carry(chunk);
        let mut records = rest.chunks_exact(self.record_bytes);

        for record in &mut records {
            self.process(record);
        } // End of for record.

        self.carry.extend_from_slice(records.remainder());
    } // End of fn push_chunk.

    /// Completes a carried record from the front of `chunk`; returns the rest of the chunk.
    fn fill_carry<'a>(&mut self, chunk: &'a [u8]) -> &'a [u8] {
        let has_carry = !self.carry.is_empty();

        if !has_carry {
            return chunk;
        } // End of if not has_carry.

        let needed: usize = self.record_bytes.saturating_sub(self.carry.len());
        let split: usize = needed.min(chunk.len());
        let (head, rest): (&[u8], &[u8]) = chunk.split_at_checked(split).unwrap_or((chunk, &[]));

        self.carry.extend_from_slice(head);

        let is_complete = self.carry.len() == self.record_bytes;

        if is_complete {
            let record: Vec<u8> = std::mem::take(&mut self.carry);

            self.process(&record);
        } // End of if is_complete.

        rest
    } // End of fn fill_carry.

    /// Parses one record (never-used records are skipped; failures are counted).
    fn process(&mut self, bytes: &[u8]) {
        let number: u64 = self.next_number;

        self.next_number = self.next_number.saturating_add(1);

        let is_file = has_file_signature(bytes);
        let is_baad = bytes.get(0..4) == Some(b"BAAD".as_slice());

        if is_file {
            match parse_file_record(bytes, number) {
                Ok(record) => self.index.add(record),
                Err(_) => self.index.damaged += 1,
            } // End of match parse_file_record.
        } else if is_baad {
            self.index.damaged += 1;
        } // End of if is_file.
    } // End of fn process.
} // End of impl RecordSplitter.

/// Streams every `$MFT` record through [`RecordSplitter`] in bounded chunks.
fn index_mft(
    source: &mut dyn BlockSource,
    boot: &NtfsBoot,
    mft: &NtfsRecord,
    cancel: &CancelToken,
) -> Result<MftIndex, RecoveryError> {
    let (runs, size): (&[DataRun], u64) = match &mft.data {
        NtfsData::NonResident { runs, size, .. } => (runs, *size),
        NtfsData::Missing | NtfsData::Resident(_) => (&[], 0),
    }; // End of match mft.data.
    let mapped: MappedRuns =
        map_runs(runs, size, boot.cluster_bytes).ok_or_else(|| mft_record_error("mft runs"))?;
    let mut splitter = RecordSplitter {
        record_bytes: usize::try_from(boot.record_bytes).unwrap_or(usize::MAX),
        carry: Vec::new(),
        next_number: 0,
        index: MftIndex::default(),
    };

    stream_pieces(
        source,
        &mapped.pieces,
        mapped.covered,
        cancel,
        &mut |chunk: &[u8]| {
            splitter.push_chunk(chunk);
            Ok(())
        },
    )
    .map_err(as_metadata_error)?;

    Ok(splitter.index)
} // End of fn index_mft.

/// Pieces of a stream and the bytes they cover (less than the size when runs are missing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MappedRuns {
    /// The pieces, cut to the size.
    pub(crate) pieces: Vec<DataPiece>,
    /// The bytes the pieces cover.
    pub(crate) covered: u64,
} // End of struct MappedRuns.

/// Maps `runs` to pieces of at most `size` bytes; `None` when a cluster offset overflows.
pub(crate) fn map_runs(runs: &[DataRun], size: u64, cluster_bytes: u32) -> Option<MappedRuns> {
    let cluster: u64 = u64::from(cluster_bytes);
    let mut pieces: Vec<DataPiece> = Vec::with_capacity(runs.len());
    let mut covered: u64 = 0;

    for run in runs {
        let remaining: u64 = size - covered;
        let length: u64 = run.clusters.checked_mul(cluster)?.min(remaining);
        let is_done = length == 0;

        if is_done {
            break;
        } // End of if is_done.

        let piece: DataPiece = match run.lcn {
            Some(lcn) => DataPiece::Stored {
                extent: ByteExtent::new(lcn.checked_mul(cluster)?, length),
            },
            None => DataPiece::Zeroes { length },
        }; // End of match run.lcn.

        pieces.push(piece);
        covered += length;
    } // End of for run.

    Some(MappedRuns { pieces, covered })
} // End of fn map_runs.

/// `$Bitmap` as an allocation view: bit `n` of byte `n / 8` is cluster `n`, 1 = allocated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NtfsBitmap {
    /// The volume layout.
    layout: VolumeLayout,
    /// The bitmap bytes.
    bits: Vec<u8>,
} // End of struct NtfsBitmap.

impl NtfsBitmap {
    /// A view of `bits` over `layout`.
    pub(crate) fn new(layout: VolumeLayout, bits: Vec<u8>) -> Self {
        Self { layout, bits }
    } // End of fn new.
} // End of impl NtfsBitmap.

impl AllocationView for NtfsBitmap {
    fn layout(&self) -> &VolumeLayout {
        &self.layout
    } // End of fn layout.

    fn is_allocated(&self, cluster: u64) -> bool {
        let is_inside = cluster < self.layout.cluster_count;
        let byte: Option<u8> = usize::try_from(cluster / 8)
            .ok()
            .and_then(|index| self.bits.get(index).copied());

        match byte {
            Some(value) if is_inside => (value >> (cluster % 8)) & 1 == 1,
            Some(_) | None => true,
        } // End of match byte.
    } // End of fn is_allocated.
} // End of impl AllocationView for NtfsBitmap.

/// Reads `$Bitmap`'s data (record 6); bytes past what it holds count as allocated.
fn read_bitmap(
    source: &mut dyn BlockSource,
    index: &MftIndex,
    layout: VolumeLayout,
    cancel: &CancelToken,
) -> Result<NtfsBitmap, RecoveryError> {
    let needed: u64 = layout.cluster_count.div_ceil(8);
    let record: &NtfsRecord = index
        .bitmap_record
        .as_ref()
        .ok_or_else(|| bitmap_error("record"))?;
    let bits: Vec<u8> = match &record.data {
        NtfsData::Resident(bytes) => bytes.clone(),
        NtfsData::NonResident { runs, size, .. } => {
            let mapped: MappedRuns =
                map_runs(runs, *size, layout.cluster_bytes).ok_or_else(|| bitmap_error("runs"))?;

            read_prefix(source, &mapped.pieces, mapped.covered, needed, cancel)
                .map_err(as_metadata_error)?
        }
        NtfsData::Missing => return Err(bitmap_error("data")),
    }; // End of match record.data.

    Ok(NtfsBitmap::new(layout, bits))
} // End of fn read_bitmap.

/// What building candidates reads from.
struct ScanContext<'a> {
    /// The volume or image.
    source: &'a mut dyn BlockSource,
    /// The cluster layout.
    layout: VolumeLayout,
    /// `$Bitmap`.
    bitmap: &'a NtfsBitmap,
    /// The clusters live records claim.
    claimed: &'a ClaimedClusters,
    /// The caller's cancel token.
    cancel: &'a CancelToken,
} // End of struct ScanContext.

/// The candidates of every deleted record (at most `max + 1`, so the caller sees the cap), and
/// how many have data cut short (runs continued in an extension record).
fn build_candidates(
    context: &mut ScanContext<'_>,
    index: &MftIndex,
    max: usize,
) -> Result<(Vec<RecoveryCandidate>, u64), RecoveryError> {
    let limit: usize = max.saturating_add(1);
    let mut candidates: Vec<RecoveryCandidate> = Vec::new();
    let mut cut_short: u64 = 0;

    for record in index.deleted.iter().take(limit) {
        if context.cancel.is_cancelled() {
            return Err(RecoveryError::Cancelled);
        } // End of if is_cancelled.

        let content: Content = classify_content(context, record)?;

        if content.is_cut_short {
            cut_short += 1;
        } // End of if is_cut_short.

        let candidate: RecoveryCandidate = candidate_of(context, &index.nodes, record, content)?;

        candidates.push(candidate);
    } // End of for record.

    Ok((candidates, cut_short))
} // End of fn build_candidates.

/// A candidate's content and condition.
struct Content {
    /// Where it can be read.
    data: CandidateData,
    /// The logical size.
    size: u64,
    /// The condition.
    condition: Condition,
    /// True when the runs in the record cover less than the size.
    is_cut_short: bool,
} // End of struct Content.

/// Maps the record's `$DATA` and classifies it.
fn classify_content(
    context: &mut ScanContext<'_>,
    record: &NtfsRecord,
) -> Result<Content, RecoveryError> {
    let content: Content = match &record.data {
        NtfsData::Missing => unreadable(0, DataForm::NoRunlist),
        NtfsData::Resident(bytes) => Content {
            data: CandidateData::Resident {
                bytes: bytes.clone(),
            },
            size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            condition: classify(DataForm::Resident, &[]),
            is_cut_short: false,
        },
        NtfsData::NonResident {
            encrypted: true,
            size,
            ..
        } => unreadable(*size, DataForm::Encrypted),
        NtfsData::NonResident {
            compressed: true,
            size,
            ..
        } => unreadable(*size, DataForm::Compressed),
        NtfsData::NonResident { runs, size, .. } => classify_runs(context, runs, *size)?,
    }; // End of match record.data.

    Ok(content)
} // End of fn classify_content.

/// Content that cannot be read, with the form that says why.
fn unreadable(size: u64, form: DataForm) -> Content {
    Content {
        data: CandidateData::Unreadable,
        size,
        condition: classify(form, &[]),
        is_cut_short: false,
    }
} // End of fn unreadable.

/// Classifies non-resident data by the state of each stored extent (sparse pieces are zeroes by
/// design and not checked).
fn classify_runs(
    context: &mut ScanContext<'_>,
    runs: &[DataRun],
    size: u64,
) -> Result<Content, RecoveryError> {
    let mapped: Option<MappedRuns> = map_runs(runs, size, context.layout.cluster_bytes);
    let Some(mapped) = mapped.filter(|mapped| !(mapped.pieces.is_empty() && size > 0)) else {
        return Ok(unreadable(size, DataForm::NoRunlist));
    }; // End of let-else mapped.
    let mut states: Vec<ExtentState> = Vec::with_capacity(mapped.pieces.len());

    for piece in &mapped.pieces {
        if let DataPiece::Stored { extent } = piece {
            push_extent_states(context, extent, &mut states)?;
        } // End of if let Stored.
    } // End of for piece.

    let is_cut_short = mapped.covered < size;
    let classified: Condition = classify(DataForm::Extents, &states);
    let condition: Condition = if is_cut_short {
        cap_for_short_runs(classified)
    } else {
        classified
    }; // End of if is_cut_short.

    Ok(Content {
        is_cut_short,
        data: CandidateData::Pieces {
            pieces: mapped.pieces,
        },
        size,
        condition,
    })
} // End of fn classify_runs.

/// Pushes the states of one stored extent, split where cluster use changes: one NTFS run can
/// span thousands of clusters, and a run of which only some clusters were reused must count as
/// partly reused, not wholly reused. An extent outside the volume is one InUse state.
fn push_extent_states(
    context: &mut ScanContext<'_>,
    extent: &ByteExtent,
    states: &mut Vec<ExtentState>,
) -> Result<(), RecoveryError> {
    let Some((first, count)) = context.layout.cluster_span(extent) else {
        states.push(ExtentState::InUse);
        return Ok(());
    }; // End of let-else span.
    let end: u64 = first.saturating_add(count);
    let mut start: u64 = first;

    loop {
        let is_done = start >= end;

        if is_done {
            break;
        } // End of if is_done.

        if context.cancel.is_cancelled() {
            return Err(RecoveryError::Cancelled);
        } // End of if is_cancelled.

        let in_use: bool = is_cluster_in_use(context, start);
        let stop: u64 = uniform_end(context, start, end, in_use);
        let state: ExtentState = if in_use {
            ExtentState::InUse
        } else {
            let segment: ByteExtent = segment_of(extent, context.layout, start, stop);

            check_extent(context, &segment)?
        }; // End of if in_use.

        states.push(state);
        start = stop;
    } // End of loop segments.

    Ok(())
} // End of fn push_extent_states.

/// True when `$Bitmap` marks `cluster` allocated or a live record claims it.
fn is_cluster_in_use(context: &ScanContext<'_>, cluster: u64) -> bool {
    context.bitmap.is_allocated(cluster) || context.claimed.overlaps(cluster, 1)
} // End of fn is_cluster_in_use.

/// The first cluster after `start` (below `end`) whose use differs from `in_use`, else `end`.
fn uniform_end(context: &ScanContext<'_>, start: u64, end: u64, in_use: bool) -> u64 {
    (start.saturating_add(1)..end)
        .find(|cluster| is_cluster_in_use(context, *cluster) != in_use)
        .unwrap_or(end)
} // End of fn uniform_end.

/// The part of `extent` inside clusters `start..stop` (the extent may end inside a cluster).
fn segment_of(extent: &ByteExtent, layout: VolumeLayout, start: u64, stop: u64) -> ByteExtent {
    let cluster_bytes: u64 = u64::from(layout.cluster_bytes);
    let cluster_start = |cluster: u64| -> u64 {
        cluster
            .saturating_sub(layout.first_cluster)
            .saturating_mul(cluster_bytes)
            .saturating_add(layout.heap_offset)
    };
    let extent_end: u64 = extent.end().unwrap_or(u64::MAX);
    let offset: u64 = cluster_start(start).max(extent.offset);
    let segment_end: u64 = cluster_start(stop).min(extent_end);

    ByteExtent::new(offset, segment_end.saturating_sub(offset))
} // End of fn segment_of.

/// The state of one extent against `$Bitmap`, the claims and its bytes.
fn check_extent(
    context: &mut ScanContext<'_>,
    extent: &ByteExtent,
) -> Result<ExtentState, RecoveryError> {
    extent_state(
        context.source,
        extent,
        context.bitmap,
        context.claimed,
        context.cancel,
    )
    .map_err(|error| block_error(RecoveryStep::CheckAllocation, error))
} // End of fn check_extent.

/// The candidate of `record` with its classified `content`.
fn candidate_of(
    context: &mut ScanContext<'_>,
    nodes: &HashMap<u64, PathNode>,
    record: &NtfsRecord,
    content: Content,
) -> Result<RecoveryCandidate, RecoveryError> {
    let best: Option<&NtfsFileName> = record.best_name();
    let rebuilt: Option<RebuiltPath> = best.map(|name| rebuild_path(nodes, name));
    let verification: Verification = verify_content(context, &content)?;
    let notes: Vec<CandidateNote> = rebuilt
        .as_ref()
        .filter(|path| path.parent_reused)
        .map(|_| vec![CandidateNote::ParentReused])
        .unwrap_or_default();
    let path_state: PathState = rebuilt
        .as_ref()
        .map_or(PathState::Unknown, |path| path.state);

    Ok(RecoveryCandidate {
        id: CandidateId(0),
        source: RecoverySource::FileSystemEntry {
            file_system: FsKind::Ntfs,
        },
        name: best.map(|name| WideText::from_units(name.name.clone())),
        path: rebuilt.map(|path| WideText::from_units(path.units)),
        path_state,
        size: content.size,
        times: record
            .standard_times
            .map(|times| recovered_times(&times))
            .unwrap_or_default(),
        name_times: best.map(|name| recovered_times(&name.times)),
        data: content.data,
        condition: content.condition,
        verification,
        notes,
    })
} // End of fn candidate_of.

/// The structure check of readable content; NotCheckable for unrecoverable content or when the
/// first bytes match no validator (a short probe, so most files cost one small read).
fn verify_content(
    context: &mut ScanContext<'_>,
    content: &Content,
) -> Result<Verification, RecoveryError> {
    let is_unrecoverable = matches!(content.condition, Condition::Unrecoverable { .. });

    if is_unrecoverable {
        return Ok(Verification::NotCheckable);
    } // End of if is_unrecoverable.

    match &content.data {
        CandidateData::Resident { bytes } => Ok(verify_bytes(bytes)),
        CandidateData::Pieces { pieces } => verify_pieces(context, pieces, content.size),
        CandidateData::RecycleBinFile { .. }
        | CandidateData::ShadowCopyFile { .. }
        | CandidateData::Unreadable => Ok(Verification::NotCheckable),
    } // End of match content.data.
} // End of fn verify_content.

/// Probes the first bytes of `pieces`, then verifies up to [`MAX_VERIFY_BYTES`] when a
/// validator matches.
fn verify_pieces(
    context: &mut ScanContext<'_>,
    pieces: &[DataPiece],
    size: u64,
) -> Result<Verification, RecoveryError> {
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
} // End of fn verify_pieces.

/// NTFS times as recovered times (a zero FILETIME is "not kept").
fn recovered_times(times: &NtfsTimes) -> RecoveredTimes {
    RecoveredTimes {
        created: file_time(times.created),
        modified: file_time(times.modified),
        accessed: file_time(times.accessed),
        changed: file_time(times.mft_changed),
        deleted: None,
    }
} // End of fn recovered_times.

/// `ticks` as a FileTime, `None` for 0.
fn file_time(ticks: u64) -> Option<FileTime> {
    (ticks != 0).then_some(FileTime(ticks))
} // End of fn file_time.

/// A rebuilt path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RebuiltPath {
    /// The path below the root, `\`-separated; `[Orphaned]\...` when the chain broke.
    pub(crate) units: Vec<u16>,
    /// Full or Orphaned.
    pub(crate) state: PathState,
    /// True when the chain broke at a parent whose record was reused.
    pub(crate) parent_reused: bool,
} // End of struct RebuiltPath.

/// Why a parent walk stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalkEnd {
    /// The root was reached.
    Root,
    /// A parent's sequence number no longer matches: the record was reused.
    Reused,
    /// A parent is missing, nameless, part of a cycle, or too deep.
    Lost,
} // End of enum WalkEnd.

/// Rebuilds the path of `name` through its parents, checking each sequence number.
pub(crate) fn rebuild_path(nodes: &HashMap<u64, PathNode>, name: &NtfsFileName) -> RebuiltPath {
    let mut components: Vec<&[u16]> = vec![name.name.as_slice()];
    let end: WalkEnd = walk_parents(nodes, name.parent, &mut components);
    let is_full = end == WalkEnd::Root;
    let mut units: Vec<u16> = Vec::new();

    if !is_full {
        units.extend(ORPHANED.encode_utf16());
        units.push(SEPARATOR);
    } // End of if not is_full.

    for (position, component) in components.iter().rev().enumerate() {
        if position > 0 {
            units.push(SEPARATOR);
        } // End of if position.

        units.extend_from_slice(component);
    } // End of for position.

    RebuiltPath {
        units,
        state: if is_full {
            PathState::Full
        } else {
            PathState::Orphaned
        },
        parent_reused: end == WalkEnd::Reused,
    }
} // End of fn rebuild_path.

/// Walks from `parent` to the root, pushing each directory name; cycle-safe and bounded.
fn walk_parents<'a>(
    nodes: &'a HashMap<u64, PathNode>,
    parent: FileReference,
    components: &mut Vec<&'a [u16]>,
) -> WalkEnd {
    let mut reference: FileReference = parent;
    let mut visited: HashSet<u64> = HashSet::new();

    for _ in 0..MAX_PATH_DEPTH {
        let is_root = reference.record == ROOT_RECORD;
        let is_new = visited.insert(reference.record);

        if is_root {
            return WalkEnd::Root;
        } // End of if is_root.

        if !is_new {
            return WalkEnd::Lost;
        } // End of if not is_new.

        let Some(node) = nodes.get(&reference.record) else {
            return WalkEnd::Lost;
        }; // End of let-else node.

        if !node.is_referenced_by(reference.sequence) {
            return WalkEnd::Reused;
        } // End of if not is_referenced_by.

        let (Some(directory), Some(next)) = (node.name.as_deref(), node.parent) else {
            return WalkEnd::Lost;
        }; // End of let-else directory.

        components.push(directory);
        reference = next;
    } // End of for depth.

    WalkEnd::Lost
} // End of fn walk_parents.

/// The scan's limitations: unused evidence always, damaged records and cut-short data when
/// there are any.
fn limitations(damaged: u64, cut_short: u64) -> Vec<Limitation> {
    let mut limitations: Vec<Limitation> = vec![Limitation::new(
        Message::new("recovery-ntfs-limit-evidence-what"),
        Message::new("recovery-ntfs-limit-evidence-why"),
        LimitationSeverity::Partial,
    )];
    let has_damaged = damaged > 0;
    let has_cut_short = cut_short > 0;

    if has_damaged {
        limitations.push(Limitation::new(
            Message::new("recovery-ntfs-limit-damaged-what").with_arg("count", damaged),
            Message::new("recovery-ntfs-limit-damaged-why"),
            LimitationSeverity::Partial,
        ));
    } // End of if has_damaged.

    if has_cut_short {
        limitations.push(Limitation::new(
            Message::new("recovery-ntfs-limit-continued-what").with_arg("count", cut_short),
            Message::new("recovery-ntfs-limit-continued-why"),
            LimitationSeverity::Partial,
        ));
    } // End of if has_cut_short.

    limitations
} // End of fn limitations.

/// A metadata read failure.
fn metadata_error(error: BlockError) -> RecoveryError {
    block_error(RecoveryStep::ReadMetadata, error)
} // End of fn metadata_error.

/// A block error of `step` (a cancelled read is [`RecoveryError::Cancelled`]).
fn block_error(step: RecoveryStep, error: BlockError) -> RecoveryError {
    match error {
        BlockError::Cancelled => RecoveryError::Cancelled,
        source => RecoveryError::Block { step, source },
    } // End of match error.
} // End of fn block_error.

/// Relabels a content read of metadata streams as [`RecoveryStep::ReadMetadata`].
fn as_metadata_error(error: RecoveryError) -> RecoveryError {
    match error {
        RecoveryError::Block { source, .. } => metadata_error(source),
        other => other,
    } // End of match error.
} // End of fn as_metadata_error.

/// A structure that did not parse.
fn format_error(structure: RecoveryStructure, source: FormatError) -> RecoveryError {
    RecoveryError::Format { structure, source }
} // End of fn format_error.

/// `$MFT` record 0 does not map `$MFT`.
fn mft_record_error(field: &'static str) -> RecoveryError {
    format_error(
        RecoveryStructure::NtfsMftRecord,
        FormatError::Invalid {
            format: "ntfs $MFT",
            field,
        },
    )
} // End of fn mft_record_error.

/// `$Bitmap` cannot be read.
fn bitmap_error(field: &'static str) -> RecoveryError {
    format_error(
        RecoveryStructure::NtfsBitmap,
        FormatError::Invalid {
            format: "ntfs $Bitmap",
            field,
        },
    )
} // End of fn bitmap_error.

#[cfg(test)]
mod tests {
    use candor_os::MemorySource;
    use candor_testkit::images::ntfs::{
        NtfsImageBuilder, ROOT_RECORD as IMAGE_ROOT, synthetic_content,
    };

    use super::*;
    use crate::recovery::model::{PartialReason, UnrecoverableReason};

    fn node(
        sequence: u16,
        in_use: bool,
        name: &str,
        parent: u64,
        parent_sequence: u16,
    ) -> PathNode {
        PathNode {
            sequence,
            in_use,
            name: Some(name.encode_utf16().collect()),
            parent: Some(FileReference {
                record: parent,
                sequence: parent_sequence,
            }),
        }
    }

    fn file_name(name: &str, parent: u64, sequence: u16) -> NtfsFileName {
        NtfsFileName {
            parent: FileReference {
                record: parent,
                sequence,
            },
            name: name.encode_utf16().collect(),
            namespace: 1,
            times: NtfsTimes::default(),
        }
    }

    fn text(units: &[u16]) -> String {
        String::from_utf16(units).unwrap()
    }

    #[test]
    fn full_paths_follow_parents_to_the_root() {
        let nodes: HashMap<u64, PathNode> = HashMap::from([
            (20, node(3, true, "a", ROOT_RECORD, 5)),
            (21, node(1, true, "b", 20, 3)),
        ]);
        let path = rebuild_path(&nodes, &file_name("c.txt", 21, 1));

        assert_eq!(text(&path.units), "a\\b\\c.txt");
        assert_eq!(path.state, PathState::Full);
        assert!(!path.parent_reused);
    }

    #[test]
    fn a_reused_parent_orphans_the_path_below_it() {
        // 20 was reused: the reference expects sequence 3, the record is now 5 and in use.
        let nodes: HashMap<u64, PathNode> = HashMap::from([
            (20, node(5, true, "new-dir", ROOT_RECORD, 5)),
            (21, node(1, true, "b", 20, 3)),
        ]);
        let path = rebuild_path(&nodes, &file_name("c.txt", 21, 1));

        assert_eq!(text(&path.units), "[Orphaned]\\b\\c.txt");
        assert_eq!(path.state, PathState::Orphaned);
        assert!(path.parent_reused);
    }

    #[test]
    fn a_deleted_parent_bumped_once_still_matches() {
        let nodes: HashMap<u64, PathNode> =
            HashMap::from([(20, node(4, false, "gone", ROOT_RECORD, 5))]);
        let path = rebuild_path(&nodes, &file_name("c.txt", 20, 3));

        assert_eq!(text(&path.units), "gone\\c.txt");
        assert_eq!(path.state, PathState::Full);

        // The same bump on a record in use is a reuse.
        let reused: HashMap<u64, PathNode> =
            HashMap::from([(20, node(4, true, "other", ROOT_RECORD, 5))]);

        assert!(rebuild_path(&reused, &file_name("c.txt", 20, 3)).parent_reused);
    }

    #[test]
    fn a_parent_cycle_ends_as_orphaned_without_looping() {
        let nodes: HashMap<u64, PathNode> = HashMap::from([
            (20, node(1, true, "x", 21, 1)),
            (21, node(1, true, "y", 20, 1)),
        ]);
        let path = rebuild_path(&nodes, &file_name("c.txt", 20, 1));

        assert_eq!(path.state, PathState::Orphaned);
        assert!(!path.parent_reused);
        assert!(text(&path.units).starts_with("[Orphaned]\\"));
        assert!(text(&path.units).ends_with("x\\c.txt"));

        // A record that is its own parent.
        let own: HashMap<u64, PathNode> = HashMap::from([(30, node(1, true, "self", 30, 1))]);

        assert_eq!(
            text(&rebuild_path(&own, &file_name("c.txt", 30, 1)).units),
            "[Orphaned]\\self\\c.txt"
        );
    }

    #[test]
    fn a_missing_parent_orphans_the_name() {
        let path = rebuild_path(&HashMap::new(), &file_name("c.txt", 99, 1));

        assert_eq!(text(&path.units), "[Orphaned]\\c.txt");
        assert!(!path.parent_reused);
    }

    #[test]
    fn runs_map_to_pieces_cut_to_the_size() {
        let runs = [
            DataRun {
                lcn: Some(10),
                clusters: 2,
            },
            DataRun {
                lcn: None,
                clusters: 1,
            },
            DataRun {
                lcn: Some(3),
                clusters: 4,
            },
        ];
        let mapped = map_runs(&runs, 4096 * 3 + 5, 4096).unwrap();

        assert_eq!(
            mapped.pieces,
            vec![
                DataPiece::Stored {
                    extent: ByteExtent::new(40_960, 8192)
                },
                DataPiece::Zeroes { length: 4096 },
                DataPiece::Stored {
                    extent: ByteExtent::new(12_288, 5)
                },
            ]
        );
        assert_eq!(mapped.covered, 4096 * 3 + 5);
        assert_eq!(map_runs(&runs[..1], 100_000, 4096).unwrap().covered, 8192);
        assert_eq!(
            map_runs(
                &[DataRun {
                    lcn: Some(u64::MAX),
                    clusters: 1
                }],
                10,
                4096
            ),
            None
        );
    }

    #[test]
    fn the_bitmap_reads_bits_and_treats_the_outside_as_allocated() {
        let layout = VolumeLayout {
            file_system: FsKind::Ntfs,
            cluster_bytes: 4096,
            heap_offset: 0,
            first_cluster: 0,
            cluster_count: 12,
        };
        let bitmap = NtfsBitmap::new(layout, vec![0b0000_0101]);

        assert!(bitmap.is_allocated(0));
        assert!(!bitmap.is_allocated(1));
        assert!(bitmap.is_allocated(2));
        assert!(
            bitmap.is_allocated(9),
            "missing bitmap bytes count as allocated"
        );
        assert!(bitmap.is_allocated(12), "outside the volume");
    }

    fn scan_image(bytes: Vec<u8>) -> FsScan {
        let mut source = MemorySource::new(bytes);

        scan(
            &mut source,
            &RecoveryScanOptions::default(),
            &CancelToken::new(),
        )
        .unwrap()
    }

    fn candidate<'a>(found: &'a FsScan, name: &str) -> &'a RecoveryCandidate {
        found
            .candidates
            .iter()
            .find(|candidate| {
                candidate
                    .name
                    .as_ref()
                    .is_some_and(|text| text.to_string_lossy() == name)
            })
            .unwrap()
    }

    #[test]
    fn sparse_compressed_and_encrypted_data_are_mapped() {
        let mut builder = NtfsImageBuilder::new();
        let sparse_runs = [
            DataRun {
                lcn: Some(100),
                clusters: 1,
            },
            DataRun {
                lcn: None,
                clusters: 2,
            },
            DataRun {
                lcn: Some(104),
                clusters: 1,
            },
        ];
        let sparse_content = synthetic_content("sparse", 4 * 4096);
        let sparse = builder
            .add_file("sparse.bin", IMAGE_ROOT, &sparse_content, &sparse_runs)
            .unwrap();
        let packed_content = synthetic_content("packed", 4096);
        let packed = builder
            .add_file(
                "packed.bin",
                IMAGE_ROOT,
                &packed_content,
                &[DataRun {
                    lcn: Some(110),
                    clusters: 1,
                }],
            )
            .unwrap();
        let sealed = builder
            .add_file(
                "sealed.bin",
                IMAGE_ROOT,
                &packed_content,
                &[DataRun {
                    lcn: Some(111),
                    clusters: 1,
                }],
            )
            .unwrap();

        builder.set_data_flags(packed, true, false).unwrap();
        builder.set_data_flags(sealed, false, true).unwrap();

        for number in [sparse, packed, sealed] {
            builder.delete(number).unwrap();
        }

        let image = builder.build("flags", Vec::new()).unwrap();
        let found = scan_image(image.bytes);
        let sparse_found = candidate(&found, "sparse.bin");

        assert_eq!(sparse_found.condition, Condition::Intact);
        assert!(matches!(
            &sparse_found.data,
            CandidateData::Pieces { pieces } if pieces.get(1) == Some(&DataPiece::Zeroes { length: 8192 })
        ));
        assert_eq!(
            candidate(&found, "packed.bin").condition,
            Condition::Unrecoverable {
                reason: UnrecoverableReason::Compressed
            }
        );
        assert_eq!(
            candidate(&found, "sealed.bin").condition,
            Condition::Unrecoverable {
                reason: UnrecoverableReason::Encrypted
            }
        );
        assert_eq!(
            candidate(&found, "sealed.bin").data,
            CandidateData::Unreadable
        );
    }

    #[test]
    fn a_reused_parent_in_an_image_gives_an_orphaned_path() {
        let mut builder = NtfsImageBuilder::new();
        let folder = builder.add_directory("old", IMAGE_ROOT).unwrap();
        let content = synthetic_content("child", 4096);
        let child = builder
            .add_file(
                "child.bin",
                folder,
                &content,
                &[DataRun {
                    lcn: Some(120),
                    clusters: 1,
                }],
            )
            .unwrap();

        builder.delete(child).unwrap();
        builder.delete(folder).unwrap();
        builder
            .reuse_as_directory(folder, "new", IMAGE_ROOT)
            .unwrap();

        let found = scan_image(builder.build("reused", Vec::new()).unwrap().bytes);
        let orphan = candidate(&found, "child.bin");

        assert_eq!(orphan.path_state, PathState::Orphaned);
        assert_eq!(
            orphan.path.as_ref().unwrap().to_string_lossy(),
            "[Orphaned]\\child.bin"
        );
        assert_eq!(orphan.notes, vec![CandidateNote::ParentReused]);
    }

    #[test]
    fn a_deleted_but_not_reused_parent_keeps_the_full_path() {
        let mut builder = NtfsImageBuilder::new();
        let folder = builder.add_directory("kept", IMAGE_ROOT).unwrap();
        let child = builder
            .add_resident_file("note.txt", folder, b"note")
            .unwrap();

        builder.delete(child).unwrap();
        builder.delete(folder).unwrap();

        let found = scan_image(builder.build("kept", Vec::new()).unwrap().bytes);
        let note = candidate(&found, "note.txt");

        assert_eq!(
            note.path.as_ref().unwrap().to_string_lossy(),
            "kept\\note.txt"
        );
        assert_eq!(note.path_state, PathState::Full);
        assert!(note.notes.is_empty());
        assert_eq!(
            found.candidates.len(),
            1,
            "a deleted directory is not a candidate"
        );
    }

    #[test]
    fn partial_reuse_is_reported_and_damaged_records_are_counted() {
        let mut builder = NtfsImageBuilder::new();
        let content = synthetic_content("half", 2 * 4096);
        let file = builder
            .add_file(
                "half.bin",
                IMAGE_ROOT,
                &content,
                &[
                    DataRun {
                        lcn: Some(130),
                        clusters: 1,
                    },
                    DataRun {
                        lcn: Some(140),
                        clusters: 1,
                    },
                ],
            )
            .unwrap();

        builder.delete(file).unwrap();
        builder
            .add_file(
                "taker.bin",
                IMAGE_ROOT,
                &synthetic_content("t", 4096),
                &[DataRun {
                    lcn: Some(140),
                    clusters: 1,
                }],
            )
            .unwrap();

        let mut bytes = builder.build("half", Vec::new()).unwrap().bytes;
        // Tear record 30's fixups: it must count as damaged, not stop the scan.
        let torn = (4 * 4096 + 30 * 1024) as usize;

        bytes[torn..torn + 4].copy_from_slice(b"FILE");
        bytes[torn + 4..torn + 6].copy_from_slice(&0x30_u16.to_le_bytes());
        bytes[torn + 6..torn + 8].copy_from_slice(&3_u16.to_le_bytes());
        bytes[torn + 0x30..torn + 0x32].copy_from_slice(&1_u16.to_le_bytes());

        let found = scan_image(bytes);

        assert_eq!(
            candidate(&found, "half.bin").condition,
            Condition::PartiallyOverwritten {
                reason: PartialReason::SomeExtentsReused
            }
        );
        assert_eq!(found.limitations.len(), 2);
    }

    #[test]
    fn cancellation_and_garbage_are_errors() {
        let image = NtfsImageBuilder::new().build("empty", Vec::new()).unwrap();
        let cancel = CancelToken::new();

        cancel.cancel();

        let mut source = MemorySource::new(image.bytes.clone());

        assert!(matches!(
            scan(&mut source, &RecoveryScanOptions::default(), &cancel),
            Err(RecoveryError::Cancelled)
        ));

        let mut garbage = MemorySource::new(vec![0; 8192]);

        assert!(matches!(
            scan(
                &mut garbage,
                &RecoveryScanOptions::default(),
                &CancelToken::new()
            ),
            Err(RecoveryError::Format { .. })
        ));

        // Record 0 destroyed in $MFT: the scan falls back to $MFTMirr.
        let mut damaged = image.bytes;

        damaged[4 * 4096..4 * 4096 + 4].copy_from_slice(b"XXXX");

        assert!(scan_image(damaged).candidates.is_empty());
    }
}
