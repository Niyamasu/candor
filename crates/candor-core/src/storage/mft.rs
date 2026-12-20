//! The fast storage scan through the NTFS master file table (part A.4.5, A10).
//!
//! The elevated helper reads `$MFT` of one volume read-only and streams metadata frames
//! (`elevation::mft_frames`); this module builds from them the same [`ScanTree`] the walker
//! builds, so every analysis runs unchanged. Hard links are charged once (each extra name is
//! flagged `CHARGED_ELSEWHERE`), folders hold subtree totals, and every result carries the
//! "snapshot" [`Limitation`]: the on-disk MFT of a live volume can lag the cache, so actions
//! re-check each path through the normal API.
//!
//! Rule 8: the scan needs administrator rights, so it starts only from a [`FastScanChoice`],
//! which exists only after the caller showed a [`FastScanNotice`] (operation and reason) and
//! the user accepted it. Default scans never use this module.
//!
//! Fidelity notes (documented, not hidden): NTFS metafiles (records below 24, `$Extend` and
//! its contents) are not listed, as a directory listing does not list them either; a reparse
//! point is not told apart by tag (its file is a file, its folder a folder, and a junction has
//! no MFT children to count); names whose parent record is missing or was reused are counted
//! as orphans and reported as a limitation; the index of received entries is held in memory
//! until the tree is built.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};

use candor_os::recovery::{ElevatedLink, ElevatedSessions};
use candor_os::{
    EntryKind, FileAttributes, FileId, FileKey, FileTime, LimitationSeverity, Message, OsError,
    OsErrorKind, OsOperation, OsTarget, ProgressStage, VolumeSerial, WideText,
};

use super::aggregate::{SizeBasis, charged_bytes, compute_subtree_totals};
use super::issues::ScanIssues;
use super::scan::{ScanCounters, ScanOutcome, ScanStatus};
use super::tree::{MAX_NODES, NodeData, NodeFlags, NodeId, ScanTree, TreeError};
use super::{ProgressCounts, RunControl};
use crate::elevation::mft_frames::{
    MAX_MFT_FRAME_BYTES, MftEntry, MftEntryFlags, MftFrame, MftReference, MftSessionInfo,
    MftSummary, decode_mft_frame, decode_mft_session_info,
};
use crate::elevation::{
    ElevatedOperation, ElevatedOutcome, ElevatedRequest, MAX_RESPONSE_BYTES, PROTOCOL_VERSION,
    ProtocolError, decode_response, encode_request,
};
use crate::error::CoreError;
use crate::limitation::{self, Limitation};

/// Message ids of this module (defined in `recovery.ftl`, fast MFT scan section).
pub mod ids {
    /// "Fast scan of { $volume } through its master file table".
    pub const NOTICE_OPERATION: &str = "recovery-mft-notice-operation";
    /// Why the fast scan needs administrator rights.
    pub const NOTICE_REASON: &str = "recovery-mft-notice-reason";
    /// "These results are a snapshot of the master file table."
    pub const SNAPSHOT_WHAT: &str = "recovery-mft-snapshot-what";
    /// Why a snapshot can lag.
    pub const SNAPSHOT_WHY: &str = "recovery-mft-snapshot-why";
    /// How to get live numbers.
    pub const SNAPSHOT_HOW: &str = "recovery-mft-snapshot-how";
    /// "{ $count } names could not be placed in a folder."
    pub const ORPHANS_WHAT: &str = "recovery-mft-orphans-what";
    /// Why names can be orphaned.
    pub const ORPHANS_WHY: &str = "recovery-mft-orphans-why";
} // End of mod ids.

/// The NTFS record of the root folder.
pub const ROOT_RECORD: u64 = 5;

/// The first record that can hold a user file (0 to 23 are metafiles or reserved).
pub const FIRST_USER_RECORD: u64 = 24;

/// The most entries one fast scan accepts from the helper (one per name, so a little more
/// than the tree can hold).
pub const MAX_MFT_ENTRIES: u64 = 2 * 0xFFFF_FFFF;

/// Nodes placed between two cancellation checks while the tree is built.
const CANCEL_CHECK_INTERVAL: u64 = 4096;

/// NTFS-only attribute bits (`$FILE_NAME` index flags) that Win32 never reports.
const NTFS_INDEX_BITS: u32 = 0x3000_0000;

/// What the user is told before the fast scan asks for administrator rights (rule 8).
#[derive(Debug, Clone, PartialEq)]
pub struct FastScanNotice {
    /// The volume GUID path to scan.
    volume: WideText,
    /// The operation, naming the volume.
    operation: Message,
    /// Why it needs administrator rights.
    reason: Message,
} // End of struct FastScanNotice.

impl FastScanNotice {
    /// The notice for scanning `volume` (a volume GUID path).
    #[must_use]
    pub fn new(volume: WideText) -> Self {
        let operation: Message =
            Message::new(ids::NOTICE_OPERATION).with_arg("volume", volume.to_string_lossy());
        let reason: Message = Message::new(ids::NOTICE_REASON);

        Self {
            volume,
            operation,
            reason,
        }
    } // End of fn new.

    /// The operation to show.
    #[must_use]
    pub fn operation(&self) -> &Message {
        &self.operation
    } // End of fn operation.

    /// The reason to show.
    #[must_use]
    pub fn reason(&self) -> &Message {
        &self.reason
    } // End of fn reason.

    /// The user accepted the notice after it was shown: the scan may start.
    #[must_use]
    pub fn accept(self) -> FastScanChoice {
        FastScanChoice {
            volume: self.volume,
        }
    } // End of fn accept.
} // End of impl FastScanNotice.

/// The user's explicit choice of a fast scan; only [`FastScanNotice::accept`] creates one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastScanChoice {
    /// The volume GUID path to scan.
    volume: WideText,
} // End of struct FastScanChoice.

impl FastScanChoice {
    /// The volume the user chose.
    #[must_use]
    pub fn volume(&self) -> &WideText {
        &self.volume
    } // End of fn volume.
} // End of impl FastScanChoice.

/// The result of a fast scan.
#[derive(Debug)]
pub struct FastScanOutcome {
    /// The tree, issues, counters and limitations, in the walker's shape. The limitations
    /// always include the "snapshot" label.
    pub scan: ScanOutcome,
    /// The volume the helper read.
    pub session: MftSessionInfo,
    /// What the helper read.
    pub summary: MftSummary,
    /// Names whose parent record was missing or reused (not in the tree).
    pub orphans: u64,
} // End of struct FastScanOutcome.

/// What the index knows about one base record.
#[derive(Debug, Clone, Copy, Default)]
struct RecordInfo {
    /// True once an entry of the base record itself arrived.
    has_base: bool,
    /// The base record's sequence number.
    sequence: u16,
    /// True for a directory.
    is_directory: bool,
    /// The data length from the base record.
    logical_size: u64,
    /// The data clusters of the base record, in bytes.
    allocated_size: u64,
    /// The largest data length an extension record reported.
    extension_logical: u64,
    /// The data clusters of extension records, in bytes.
    extension_allocated: u64,
    /// `$STANDARD_INFORMATION` attributes.
    attributes: u32,
    /// Last-write time (0 = unknown).
    modified: u64,
    /// Last-access time (0 = unknown).
    accessed: u64,
    /// Names received for the record (its hard-link count).
    names: u32,
} // End of struct RecordInfo.

/// One name of one record.
#[derive(Debug, Clone)]
struct NameLink {
    /// The folder holding the name.
    parent: MftReference,
    /// The record named.
    child: u64,
    /// The name units.
    name: Vec<u16>,
} // End of struct NameLink.

/// The entries received so far, indexed by record.
#[derive(Debug, Default)]
pub struct MftIndex {
    /// Base records by number.
    records: HashMap<u64, RecordInfo>,
    /// Every name, in arrival order until the tree is built.
    links: Vec<NameLink>,
    /// Entries accepted.
    entries: u64,
    /// True when entries past [`MAX_MFT_ENTRIES`] were dropped.
    truncated: bool,
} // End of struct MftIndex.

impl MftIndex {
    /// An empty index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Entries accepted so far.
    #[must_use]
    pub fn entries(&self) -> u64 {
        self.entries
    } // End of fn entries.

    /// Adds one entry; entries past [`MAX_MFT_ENTRIES`] are dropped and mark the index
    /// truncated.
    pub fn add(&mut self, entry: MftEntry) {
        let is_full = self.entries >= MAX_MFT_ENTRIES;

        if is_full {
            self.truncated = true;
            return;
        } // End of if is_full.

        self.entries = self.entries.saturating_add(1);

        let info: &mut RecordInfo = self.records.entry(entry.record.record).or_default();

        merge_entry(info, &entry);

        let has_name = !entry.name.is_empty();

        if has_name {
            info.names = info.names.saturating_add(1);
            self.links.push(NameLink {
                parent: entry.parent,
                child: entry.record.record,
                name: entry.name,
            });
        } // End of if has_name.
    } // End of fn add.
} // End of impl MftIndex.

/// Adds an entry's sizes and metadata to its record.
fn merge_entry(info: &mut RecordInfo, entry: &MftEntry) {
    let is_extension = entry.flags.contains(MftEntryFlags::EXTENSION);
    let is_first_base_entry = !is_extension && !info.has_base;

    if is_extension {
        info.extension_logical = info.extension_logical.max(entry.logical_size);
        info.extension_allocated = info
            .extension_allocated
            .saturating_add(entry.allocated_size);
    } else if is_first_base_entry {
        info.has_base = true;
        info.sequence = entry.record.sequence;
        info.is_directory = entry.flags.contains(MftEntryFlags::DIRECTORY);
        info.logical_size = entry.logical_size;
        info.allocated_size = entry.allocated_size;
        info.attributes = entry.attributes;
        info.modified = entry.modified;
        info.accessed = entry.accessed;
    } // End of if is_extension.
} // End of fn merge_entry.

/// Runs a fast scan of the volume the user chose and builds the scan tree, with
/// `root_name` (for example `D:\`) as the root's name.
///
/// Starts the elevated helper once (one UAC prompt), reads its session info, then receives
/// metadata frames until the end frame. Cancelling drops the link, which closes the pipe and
/// stops the helper.
///
/// # Errors
///
/// [`CoreError::Os`] when the helper cannot start or the pipe fails, or the helper failed to
/// read the volume (operation `ReadMft`); [`CoreError::Elevation`] for a refusal or a
/// malformed frame; [`CoreError::Cancelled`]; [`CoreError::Tree`] for a tree failure other
/// than its capacity (capacity truncates the result with a limitation).
pub fn fast_scan(
    sessions: &dyn ElevatedSessions,
    choice: &FastScanChoice,
    root_name: &OsStr,
    control: RunControl<'_>,
) -> Result<FastScanOutcome, CoreError> {
    let request: Vec<u8> = encode_request(&scan_request(choice))?;
    let mut link: Box<dyn ElevatedLink> = sessions.open_session(&request, control.cancel())?;
    let session: MftSessionInfo = receive_session_info(link.as_mut(), choice)?;
    let (index, summary): (MftIndex, MftSummary) = receive_entries(link.as_mut(), control)?;

    drop(link);
    build_snapshot(index, session, summary, root_name, control)
} // End of fn fast_scan.

/// The `ScanMft` request for the chosen volume.
fn scan_request(choice: &FastScanChoice) -> ElevatedRequest {
    let volume: WideText = choice.volume.clone();

    ElevatedRequest {
        schema_version: PROTOCOL_VERSION,
        operation: ElevatedOperation::ScanMft { volume },
    }
} // End of fn scan_request.

/// Reads the helper's first response and its session info.
fn receive_session_info(
    link: &mut dyn ElevatedLink,
    choice: &FastScanChoice,
) -> Result<MftSessionInfo, CoreError> {
    let first: Vec<u8> = link.receive(MAX_RESPONSE_BYTES)?;
    let outcome: ElevatedOutcome = decode_response(&first)?.outcome;

    match outcome {
        ElevatedOutcome::Done { stdout, .. } => Ok(decode_mft_session_info(&stdout)?),
        ElevatedOutcome::Refused { reason } => Err(ProtocolError::Refused(reason).into()),
        ElevatedOutcome::Failed { os_code } => Err(read_mft_failed(choice, os_code).into()),
    } // End of match outcome.
} // End of fn receive_session_info.

/// The error for a helper that could not read the volume.
fn read_mft_failed(choice: &FastScanChoice, os_code: Option<i32>) -> OsError {
    let target: OsTarget = OsTarget::Volume(choice.volume.to_string_lossy());
    let error: OsError = OsError::new(OsOperation::ReadMft, target, OsErrorKind::Other);

    match os_code {
        Some(code) => error.with_code(code),
        None => error,
    } // End of match os_code.
} // End of fn read_mft_failed.

/// Receives batches until the end frame, checking cancellation between frames.
fn receive_entries(
    link: &mut dyn ElevatedLink,
    control: RunControl<'_>,
) -> Result<(MftIndex, MftSummary), CoreError> {
    let mut index = MftIndex::new();

    loop {
        let is_cancelled = control.is_cancelled();

        if is_cancelled {
            return Err(CoreError::Cancelled);
        } // End of if is_cancelled.

        let bytes: Vec<u8> = link.receive(MAX_MFT_FRAME_BYTES)?;

        match decode_mft_frame(&bytes)? {
            MftFrame::Batch(entries) => add_batch(&mut index, entries, control),
            MftFrame::End(summary) => return Ok((index, summary)),
        } // End of match frame.
    } // End of loop receive.
} // End of fn receive_entries.

/// Adds one batch and reports progress.
fn add_batch(index: &mut MftIndex, entries: Vec<MftEntry>, control: RunControl<'_>) {
    for entry in entries {
        index.add(entry);
    } // End of for entry.

    let counts = ProgressCounts {
        done: index.entries(),
        total: None,
        bytes: 0,
    };

    control.report(ProgressStage::Scanning, counts, None);
} // End of fn add_batch.

/// Builds the scan tree from a complete index: names are placed top-down from the root
/// record, so every node is created after its parent as the tree requires.
///
/// # Errors
///
/// [`CoreError::Cancelled`]; [`CoreError::Tree`] for a tree failure other than capacity.
pub fn build_snapshot(
    mut index: MftIndex,
    session: MftSessionInfo,
    summary: MftSummary,
    root_name: &OsStr,
    control: RunControl<'_>,
) -> Result<FastScanOutcome, CoreError> {
    index.links.sort_by_key(|link| link.parent.record);

    let orphans: u64 = count_orphans(&index);
    let mut builder = TreeBuilder::new(&index, session);
    let status: ScanStatus = builder.place_all(root_name, control)?;
    let scan: ScanOutcome = builder.finish(status, orphans, control);

    Ok(FastScanOutcome {
        scan,
        session,
        summary,
        orphans,
    })
} // End of fn build_snapshot.

/// Names of user records whose parent record is missing, has no base entry or was reused.
fn count_orphans(index: &MftIndex) -> u64 {
    let orphan_count: usize = index
        .links
        .iter()
        .filter(|link| link.child >= FIRST_USER_RECORD && !has_live_parent(index, link))
        .count();

    u64::try_from(orphan_count).unwrap_or(u64::MAX)
} // End of fn count_orphans.

/// True when the link's parent record is a known base record of the same sequence.
fn has_live_parent(index: &MftIndex, link: &NameLink) -> bool {
    index
        .records
        .get(&link.parent.record)
        .is_some_and(|parent| {
            parent.has_base && parent.is_directory && parent.sequence == link.parent.sequence
        })
} // End of fn has_live_parent.

/// Places the index's names into a new tree.
struct TreeBuilder<'a> {
    /// The complete index (links sorted by parent record).
    index: &'a MftIndex,
    /// The volume read.
    session: MftSessionInfo,
    /// The tree being built.
    tree: ScanTree,
    /// What was counted.
    counters: ScanCounters,
    /// Folders still to place children of: record, sequence, node.
    pending: VecDeque<(u64, u16, NodeId)>,
    /// Folders already queued (stops a corrupt parent cycle).
    entered: HashSet<u64>,
    /// Hard-linked records already charged to one name.
    charged: HashSet<u64>,
} // End of struct TreeBuilder.

impl<'a> TreeBuilder<'a> {
    /// A builder over `index`.
    fn new(index: &'a MftIndex, session: MftSessionInfo) -> Self {
        let capacity: usize = index.links.len().saturating_add(1).min(MAX_NODES);

        Self {
            index,
            session,
            tree: ScanTree::with_capacity(capacity),
            counters: ScanCounters::default(),
            pending: VecDeque::new(),
            entered: HashSet::new(),
            charged: HashSet::new(),
        }
    } // End of fn new.

    /// Adds the root and every reachable name; returns how the placement ended.
    fn place_all(
        &mut self,
        root_name: &OsStr,
        control: RunControl<'_>,
    ) -> Result<ScanStatus, CoreError> {
        let root_info: RecordInfo = self
            .index
            .records
            .get(&ROOT_RECORD)
            .copied()
            .unwrap_or_default();
        let root_data: NodeData = folder_data(&root_info);
        let root: NodeId = self.tree.add_root(root_name, &root_data)?;

        self.counters.entries = 1;
        self.counters.directories = 1;
        self.entered.insert(ROOT_RECORD);
        self.pending
            .push_back((ROOT_RECORD, root_info.sequence, root));

        while let Some((record, sequence, node)) = self.pending.pop_front() {
            self.counters.directories_listed = self.counters.directories_listed.saturating_add(1);

            let placed: Placement = self.place_children(record, sequence, node, control)?;
            let is_truncated = placed == Placement::Full;

            if is_truncated {
                return Ok(ScanStatus::Truncated);
            } // End of if is_truncated.
        } // End of while let pending.

        let is_index_truncated = self.index.truncated;

        Ok(if is_index_truncated {
            ScanStatus::Truncated
        } else {
            ScanStatus::Completed
        })
    } // End of fn place_all.

    /// Places the names held by folder `record`.
    fn place_children(
        &mut self,
        record: u64,
        sequence: u16,
        node: NodeId,
        control: RunControl<'_>,
    ) -> Result<Placement, CoreError> {
        let links: &'a [NameLink] = children_of(self.index, record);

        for link in links {
            let is_placeable = is_placeable(link, record, sequence);

            if !is_placeable {
                continue;
            } // End of if not is_placeable.

            let Some(info) = self.index.records.get(&link.child).copied() else {
                continue;
            }; // End of let-else info.

            let has_base = info.has_base;

            if !has_base {
                continue;
            } // End of if not has_base.

            let placed: Placement = self.place_name(node, link, &info)?;

            if placed == Placement::Full {
                return Ok(Placement::Full);
            } // End of if placed full.

            check_cancel(self.counters.entries, control)?;
        } // End of for link.

        Ok(Placement::Placed)
    } // End of fn place_children.

    /// Adds one name under `parent`; a folder is queued once.
    fn place_name(
        &mut self,
        parent: NodeId,
        link: &NameLink,
        info: &RecordInfo,
    ) -> Result<Placement, CoreError> {
        let name: OsString = WideText::from_units(link.name.clone()).to_os_string();
        let data: NodeData = if info.is_directory {
            folder_data(info)
        } else {
            file_data(info)
        };
        let id: NodeId = match self.tree.add_child(parent, &name, &data) {
            Ok(id) => id,
            Err(TreeError::CapacityExceeded { .. }) => return Ok(Placement::Full),
            Err(error) => return Err(error.into()),
        }; // End of match add_child.

        self.counters.entries = self.counters.entries.saturating_add(1);

        if info.is_directory {
            self.count_folder(link.child, info.sequence, id);
        } else {
            self.count_file(link.child, info, id)?;
        } // End of if is_directory.

        Ok(Placement::Placed)
    } // End of fn place_name.

    /// Counts a folder and queues it the first time it is seen.
    fn count_folder(&mut self, record: u64, sequence: u16, id: NodeId) {
        self.counters.directories = self.counters.directories.saturating_add(1);

        let is_first_time = self.entered.insert(record);

        if is_first_time {
            self.pending.push_back((record, sequence, id));
        } // End of if is_first_time.
    } // End of fn count_folder.

    /// Counts a file; a hard-linked file is charged to its first name only.
    fn count_file(&mut self, record: u64, info: &RecordInfo, id: NodeId) -> Result<(), CoreError> {
        self.counters.files = self.counters.files.saturating_add(1);

        let has_links = info.names > 1;

        if has_links {
            self.charge_once(record, info.sequence, id)?;
        } // End of if has_links.

        let charged: u64 = self
            .tree
            .node(id)
            .map_or(0, |node| charged_bytes(node, SizeBasis::Logical));

        self.counters.logical_bytes = self.counters.logical_bytes.saturating_add(charged);
        Ok(())
    } // End of fn count_file.

    /// Records the file key and flags every name after the first `CHARGED_ELSEWHERE`.
    fn charge_once(&mut self, record: u64, sequence: u16, id: NodeId) -> Result<(), CoreError> {
        let key: FileKey = file_key(self.session.volume_serial, record, sequence);

        self.tree.set_file_key(id, key)?;

        let is_first_name = self.charged.insert(record);

        if !is_first_name {
            if let Some(node) = self.tree.node_mut(id) {
                node.insert_flags(NodeFlags::CHARGED_ELSEWHERE);
            } // End of if let node.

            self.counters.hard_link_repeats = self.counters.hard_link_repeats.saturating_add(1);
        } // End of if not is_first_name.

        Ok(())
    } // End of fn charge_once.

    /// Computes the totals and builds the outcome.
    fn finish(mut self, status: ScanStatus, orphans: u64, control: RunControl<'_>) -> ScanOutcome {
        compute_subtree_totals(&mut self.tree);

        let limitations: Vec<Limitation> = snapshot_limitations(&self.tree, status, orphans);
        let counts = ProgressCounts {
            done: self.counters.entries,
            total: Some(self.counters.entries),
            bytes: self.counters.logical_bytes,
        };

        control.report_finished(counts);

        ScanOutcome {
            tree: self.tree,
            issues: ScanIssues::new(),
            status,
            counters: self.counters,
            limitations,
        }
    } // End of fn finish.
} // End of impl TreeBuilder.

/// Whether a name was added or the tree is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placement {
    /// Added (or skipped on purpose).
    Placed,
    /// The tree reached its capacity.
    Full,
} // End of enum Placement.

/// The links whose parent is `record` (links sorted by parent record).
fn children_of(index: &MftIndex, record: u64) -> &[NameLink] {
    let start: usize = index
        .links
        .partition_point(|link| link.parent.record < record);
    let end: usize = index
        .links
        .partition_point(|link| link.parent.record <= record);

    index.links.get(start..end).unwrap_or_default()
} // End of fn children_of.

/// True for a link that names a user record under the live folder `record`.
fn is_placeable(link: &NameLink, record: u64, sequence: u16) -> bool {
    let is_same_folder_version = link.parent.sequence == sequence;
    let is_self_link = link.child == record;
    let is_user_record = link.child >= FIRST_USER_RECORD;

    is_same_folder_version && !is_self_link && is_user_record
} // End of fn is_placeable.

/// Fails with `Cancelled` every [`CANCEL_CHECK_INTERVAL`] nodes once cancellation is asked.
fn check_cancel(entries: u64, control: RunControl<'_>) -> Result<(), CoreError> {
    let is_check_point = entries.is_multiple_of(CANCEL_CHECK_INTERVAL);
    let is_cancelled = is_check_point && control.is_cancelled();

    if is_cancelled {
        Err(CoreError::Cancelled)
    } else {
        Ok(())
    } // End of if is_cancelled.
} // End of fn check_cancel.

/// Node data of a folder (sizes come from aggregation).
fn folder_data(info: &RecordInfo) -> NodeData {
    let attributes: u32 = (info.attributes & !NTFS_INDEX_BITS) | FileAttributes::DIRECTORY;

    NodeData {
        kind: EntryKind::Directory,
        logical_size: 0,
        allocated_size: 0,
        attributes: FileAttributes(attributes),
        modified: known_time(info.modified),
        accessed: known_time(info.accessed),
        link_count: 1,
    }
} // End of fn folder_data.

/// Node data of a file; extension records add their clusters.
fn file_data(info: &RecordInfo) -> NodeData {
    let logical_size: u64 = info.logical_size.max(info.extension_logical);
    let allocated_size: u64 = info.allocated_size.saturating_add(info.extension_allocated);
    let attributes: u32 = info.attributes & !NTFS_INDEX_BITS;

    NodeData {
        kind: EntryKind::File,
        logical_size,
        allocated_size,
        attributes: FileAttributes(attributes),
        modified: known_time(info.modified),
        accessed: known_time(info.accessed),
        link_count: info.names.max(1),
    }
} // End of fn file_data.

/// A stored `FILETIME`, `None` for 0.
fn known_time(raw: u64) -> Option<FileTime> {
    let is_known = raw != 0;

    is_known.then_some(FileTime(raw))
} // End of fn known_time.

/// The file key NTFS reports for a record: the 64-bit file reference in a 128-bit id.
#[must_use]
pub fn file_key(volume_serial: u64, record: u64, sequence: u16) -> FileKey {
    let reference: u128 = (u128::from(sequence) << 48) | u128::from(record & 0x0000_FFFF_FFFF_FFFF);

    FileKey {
        volume: VolumeSerial(volume_serial),
        file: FileId(reference),
    }
} // End of fn file_key.

/// The limitations of a fast-scan result: always the snapshot label, then capacity and
/// orphans when they apply.
fn snapshot_limitations(tree: &ScanTree, status: ScanStatus, orphans: u64) -> Vec<Limitation> {
    let mut limitations: Vec<Limitation> = vec![snapshot_limitation()];
    let is_truncated = status == ScanStatus::Truncated;
    let has_orphans = orphans > 0;

    if is_truncated {
        let kept: u64 = u64::try_from(tree.len()).unwrap_or(u64::MAX);

        limitations.push(limitation::tree_capacity(kept));
    } // End of if is_truncated.

    if has_orphans {
        limitations.push(orphans_limitation(orphans));
    } // End of if has_orphans.

    limitations
} // End of fn snapshot_limitations.

/// The "snapshot" label every fast-scan result carries.
#[must_use]
pub fn snapshot_limitation() -> Limitation {
    let what = Message::new(ids::SNAPSHOT_WHAT);
    let why = Message::new(ids::SNAPSHOT_WHY);
    let how = Message::new(ids::SNAPSHOT_HOW);

    Limitation::new(what, why, LimitationSeverity::Info).with_how_to_enable(how)
} // End of fn snapshot_limitation.

/// Names that could not be placed.
fn orphans_limitation(count: u64) -> Limitation {
    let what = Message::new(ids::ORPHANS_WHAT).with_arg("count", count);
    let why = Message::new(ids::ORPHANS_WHY);

    Limitation::new(what, why, LimitationSeverity::Partial)
} // End of fn orphans_limitation.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::{CancelToken, NullProgress};

    fn reference(record: u64, sequence: u16) -> MftReference {
        MftReference { record, sequence }
    }

    fn entry(record: u64, parent: u64, name: &str, flags: u8, size: u64) -> MftEntry {
        MftEntry {
            record: reference(record, 1),
            parent: reference(parent, 1),
            name: name.encode_utf16().collect(),
            flags: MftEntryFlags::from_bits(flags).unwrap(),
            logical_size: size,
            allocated_size: size.div_ceil(4096) * 4096,
            attributes: 0x20,
            created: 0,
            modified: 7,
            accessed: 0,
        }
    }

    fn session() -> MftSessionInfo {
        MftSessionInfo {
            volume_serial: 9,
            cluster_bytes: 4096,
            record_bytes: 1024,
            record_count: 100,
        }
    }

    fn build(entries: Vec<MftEntry>) -> FastScanOutcome {
        let mut index = MftIndex::new();

        for one in entries {
            index.add(one);
        }

        let cancel = CancelToken::new();
        let control = RunControl::new(&cancel, &NullProgress);

        build_snapshot(
            index,
            session(),
            MftSummary::default(),
            OsStr::new(r"D:\"),
            control,
        )
        .unwrap()
    }

    #[test]
    fn metafiles_self_links_and_stale_parents_are_not_listed() {
        let dir = MftEntryFlags::DIRECTORY;
        let outcome = build(vec![
            entry(5, 5, ".", dir, 0),
            entry(0, 5, "$MFT", 0, 4096),
            entry(30, 5, "docs", dir, 0),
            entry(31, 30, "a.txt", 0, 10),
            MftEntry {
                parent: reference(30, 2),
                ..entry(32, 30, "stale.txt", 0, 10)
            },
        ]);
        let tree = &outcome.scan.tree;

        assert_eq!(tree.len(), 3);
        assert_eq!(outcome.orphans, 1);
        assert_eq!(outcome.scan.limitations.len(), 2);
        assert_eq!(outcome.scan.limitations[0].what().id(), ids::SNAPSHOT_WHAT);
    }

    #[test]
    fn extension_sizes_add_to_the_base_record() {
        let outcome = build(vec![
            entry(5, 5, ".", MftEntryFlags::DIRECTORY, 0),
            MftEntry {
                allocated_size: 8192,
                ..entry(40, 0, "", MftEntryFlags::EXTENSION, 20_000)
            },
            entry(40, 5, "big.bin", 0, 0),
        ]);
        let tree = &outcome.scan.tree;
        let file = tree.children(tree.roots()[0]).next().unwrap();
        let node = tree.node(file).unwrap();

        assert_eq!(node.logical_size(), 20_000);
        assert_eq!(node.allocated_size(), 8192);
    }

    #[test]
    fn a_parent_cycle_does_not_loop() {
        let dir = MftEntryFlags::DIRECTORY;
        let outcome = build(vec![
            entry(5, 5, ".", dir, 0),
            entry(30, 5, "a", dir, 0),
            entry(31, 30, "b", dir, 0),
            entry(30, 31, "a-again", dir, 0),
        ]);

        assert_eq!(outcome.scan.tree.len(), 4);
        assert_eq!(outcome.scan.status, ScanStatus::Completed);
    }

    #[test]
    fn file_key_packs_sequence_above_the_record() {
        let key = file_key(1, 0x1234, 3);

        assert_eq!(key.file.0, (3u128 << 48) | 0x1234);
        assert_eq!(key.volume, VolumeSerial(1));
    }
}
