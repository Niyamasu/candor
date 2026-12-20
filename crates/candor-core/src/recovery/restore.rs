//! Restoring a confirmed plan: refuses a destination on the source volume or disk, never
//! overwrites (collisions get a suffix), measures what was written.
//!
//! Order of checks (spec rule 2, plan H.2.5): the destination folder's volume identity is
//! compared with the source's BEFORE anything is created; then, for every item, the parent
//! folder is checked again before it is created and right before the file is created, so a
//! junction or mount point swapped in during the run is caught. A relation of
//! [`VolumeRelation::SameVolume`] or [`VolumeRelation::SameDisk`] refuses the write.
//!
//! Content comes from the candidate's data: pieces stream through the [`BlockSource`],
//! resident bytes are written as they are, Recycle Bin `$R` files are read through the
//! [`ContentReader`], and shadow copy files are copied out by the [`ShadowCopySource`] (then
//! read back to hash them). Every written file gets its SHA-256.

use std::path::{Path, PathBuf};

use candor_os::{
    BlockSource, CancelToken, ContentHandle, ContentReader, Message, RecoveredFileSink,
    RecoveredFileWriter, ShadowCopy, ShadowCopySource, ToMessage, VolumeIdentity,
    VolumeIdentityProbe, VolumeRelation, WideText,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cleaning::PlanHash;
use crate::recovery::error::RecoveryError;
use crate::recovery::model::{CandidateData, CandidateId, DataPiece};
use crate::recovery::plan::{
    ConfirmedRecoveryPlan, RecoveryPlanId, RecoveryPlanItem, with_collision_suffix,
};
use crate::recovery::read::{READ_CHUNK_BYTES, stream_pieces};

/// The highest collision suffix tried (` (2)` up to ` (9999)`).
pub const MAX_COLLISION_SUFFIX: u32 = 9_999;

/// Shadow copies a restore may copy from.
pub struct ShadowAccess<'a> {
    /// The helper-backed source.
    pub source: &'a dyn ShadowCopySource,
    /// The listed shadow copies.
    pub copies: &'a [ShadowCopy],
} // End of struct ShadowAccess.

/// Records one item's result as soon as it is known (the caller appends its audit entry); an
/// error halts the restore so no file is left unrecorded.
pub type ItemRecorder<'a> =
    &'a mut dyn FnMut(&RecoveryPlanItem, &ItemResult) -> Result<(), RecoveryError>;

/// What a restore reads from and writes to.
pub struct RestoreServices<'a> {
    /// Resolves the destination's volume and disks.
    pub probe: &'a dyn VolumeIdentityProbe,
    /// Creates folders and new files at the destination.
    pub writer: &'a dyn RecoveredFileWriter,
    /// Reads Recycle Bin `$R` files and shadow copy files written back.
    pub content: &'a dyn ContentReader,
    /// The scanned source, for candidates with pieces.
    pub blocks: Option<&'a mut dyn BlockSource>,
    /// Shadow copies, for shadow copy candidates.
    pub shadow: Option<ShadowAccess<'a>>,
    /// Called after every item, before the next one starts.
    pub recorder: Option<ItemRecorder<'a>>,
} // End of struct RestoreServices.

/// Why an item was not attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkipReason {
    /// The candidate has no readable data.
    Unreadable,
    /// The user cancelled before this item.
    Cancelled,
} // End of enum SkipReason.

/// How one item ended.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum ItemOutcome {
    /// Written completely.
    Written {
        /// The path written (with its collision suffix, if any).
        #[serde(with = "crate::cleaning::wide_path")]
        path: PathBuf,
        /// Bytes written.
        bytes: u64,
        /// SHA-256 of the written content, lowercase hex.
        sha256: String,
    },
    /// Not attempted.
    Skipped {
        /// Why.
        reason: SkipReason,
    },
    /// Failed; a partial file may exist at `path`.
    Failed {
        /// What failed.
        error: Message,
        /// The file that was being written, when one was created.
        #[serde(with = "optional_path")]
        path: Option<PathBuf>,
        /// Bytes written before the failure.
        bytes_written: u64,
    },
} // End of enum ItemOutcome.

/// One item's result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemResult {
    /// The candidate.
    pub candidate: CandidateId,
    /// How it ended.
    pub outcome: ItemOutcome,
} // End of struct ItemResult.

/// What a restore did, measured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RestoreSummary {
    /// The plan id.
    pub plan_id: RecoveryPlanId,
    /// The confirmed hash.
    pub plan_hash: PlanHash,
    /// The destination folder.
    #[serde(with = "crate::cleaning::wide_path")]
    pub destination_folder: PathBuf,
    /// One result per selected item, in plan order.
    pub results: Vec<ItemResult>,
    /// Files written completely.
    pub files_written: u64,
    /// Bytes written, partial files included (measured while writing).
    pub bytes_written: u64,
} // End of struct RestoreSummary.

/// Restores the selected items of `plan` from a source whose volume identity is `source`.
///
/// # Errors
///
/// [`RecoveryError::DestinationOnSourceVolume`] or [`RecoveryError::DestinationOnSourceDisk`]
/// when the destination folder shares the source volume or disk (nothing is created), and
/// [`RecoveryError::Os`] when the destination cannot be identified or created, and the
/// recorder's error (the restore stops after the item it could not record). Item failures are
/// per-item outcomes, not errors.
pub fn restore(
    plan: &ConfirmedRecoveryPlan,
    source: &VolumeIdentity,
    services: &mut RestoreServices<'_>,
    cancel: &CancelToken,
) -> Result<RestoreSummary, RecoveryError> {
    let folder: &Path = &plan.plan().destination_folder;

    check_destination(source, services.probe, folder)?;
    services.writer.ensure_directory(folder)?;
    check_destination(source, services.probe, folder)?;

    let mut results: Vec<ItemResult> = Vec::new();

    for item in plan.selected_items() {
        let result: ItemResult = restore_or_skip(item, source, services, cancel);

        record_item(services, item, &result)?;
        results.push(result);
    } // End of for item.

    Ok(summarize(plan, results))
} // End of fn restore.

/// Hands `result` to the recorder, when there is one.
fn record_item(
    services: &mut RestoreServices<'_>,
    item: &RecoveryPlanItem,
    result: &ItemResult,
) -> Result<(), RecoveryError> {
    match services.recorder.as_deref_mut() {
        Some(recorder) => recorder(item, result),
        None => Ok(()),
    } // End of match recorder.
} // End of fn record_item.

/// Refuses a destination on the source volume or disk.
///
/// # Errors
///
/// [`RecoveryError::DestinationOnSourceVolume`], [`RecoveryError::DestinationOnSourceDisk`],
/// or [`RecoveryError::Os`] when the path cannot be identified.
pub fn check_destination(
    source: &VolumeIdentity,
    probe: &dyn VolumeIdentityProbe,
    path: &Path,
) -> Result<(), RecoveryError> {
    let destination: VolumeIdentity = probe.identify_path(path)?;

    match source.relation_to(&destination) {
        VolumeRelation::SameVolume => Err(RecoveryError::DestinationOnSourceVolume),
        VolumeRelation::SameDisk => Err(RecoveryError::DestinationOnSourceDisk),
        VolumeRelation::Different => Ok(()),
    } // End of match relation.
} // End of fn check_destination.

/// Restores one item unless cancelled or unreadable.
fn restore_or_skip(
    item: &RecoveryPlanItem,
    source: &VolumeIdentity,
    services: &mut RestoreServices<'_>,
    cancel: &CancelToken,
) -> ItemResult {
    let is_cancelled = cancel.is_cancelled();
    let is_unreadable = matches!(item.data, CandidateData::Unreadable);
    let outcome: ItemOutcome = if is_cancelled {
        skipped(SkipReason::Cancelled)
    } else if is_unreadable {
        skipped(SkipReason::Unreadable)
    } else {
        restore_item(item, source, services, cancel)
    }; // End of if is_cancelled.

    ItemResult {
        candidate: item.candidate,
        outcome,
    }
} // End of fn restore_or_skip.

/// A skipped outcome.
fn skipped(reason: SkipReason) -> ItemOutcome {
    ItemOutcome::Skipped { reason }
} // End of fn skipped.

/// Checks, prepares the folder, picks a free name and writes one item.
fn restore_item(
    item: &RecoveryPlanItem,
    source: &VolumeIdentity,
    services: &mut RestoreServices<'_>,
    cancel: &CancelToken,
) -> ItemOutcome {
    let target: PathBuf = match prepare_target(item, source, services) {
        Ok(target) => target,
        Err(error) => {
            return failed(&error, None, 0);
        }
    }; // End of match prepare_target.
    let mut progress = WriteProgress::default();
    let written: Result<String, RecoveryError> =
        write_content(item, &target, services, cancel, &mut progress);

    match written {
        Ok(sha256) => ItemOutcome::Written {
            path: target,
            bytes: progress.bytes,
            sha256,
        },
        Err(error) => {
            let created: Option<PathBuf> = progress.created.then_some(target);

            failed(&error, created, progress.bytes)
        }
    } // End of match written.
} // End of fn restore_item.

/// A failed outcome.
fn failed(error: &RecoveryError, path: Option<PathBuf>, bytes_written: u64) -> ItemOutcome {
    ItemOutcome::Failed {
        error: error.to_message(),
        path,
        bytes_written,
    }
} // End of fn failed.

/// Checks the parent folder, creates it, checks it again and returns a free file path.
fn prepare_target(
    item: &RecoveryPlanItem,
    source: &VolumeIdentity,
    services: &RestoreServices<'_>,
) -> Result<PathBuf, RecoveryError> {
    let parent: &Path = item.destination.parent().unwrap_or(Path::new(""));

    check_destination(source, services.probe, parent)?;
    services.writer.ensure_directory(parent)?;
    check_destination(source, services.probe, parent)?;
    free_path(services.writer, &item.destination)
} // End of fn prepare_target.

/// `path`, or the first of `path (2)`, `path (3)` ... that does not exist.
///
/// # Errors
///
/// [`RecoveryError::DestinationNameExhausted`] past [`MAX_COLLISION_SUFFIX`], or
/// [`RecoveryError::Os`] when existence cannot be checked.
pub fn free_path(writer: &dyn RecoveredFileWriter, path: &Path) -> Result<PathBuf, RecoveryError> {
    'done: {
        let is_taken = writer.exists(path)?;

        if !is_taken {
            break 'done Ok(path.to_path_buf());
        } // End of if not is_taken.

        for number in 2..=MAX_COLLISION_SUFFIX {
            let candidate: PathBuf = with_collision_suffix(path, number);
            let is_candidate_taken = writer.exists(&candidate)?;

            if !is_candidate_taken {
                break 'done Ok(candidate);
            } // End of if not is_candidate_taken.
        } // End of for number.

        Err(RecoveryError::DestinationNameExhausted)
    } // End of block 'done.
} // End of fn free_path.

/// What was written so far for one item.
#[derive(Debug, Default)]
struct WriteProgress {
    /// True once the destination file exists.
    created: bool,
    /// Bytes written.
    bytes: u64,
} // End of struct WriteProgress.

/// Writes the item's content to `target` and returns its SHA-256.
fn write_content(
    item: &RecoveryPlanItem,
    target: &Path,
    services: &mut RestoreServices<'_>,
    cancel: &CancelToken,
    progress: &mut WriteProgress,
) -> Result<String, RecoveryError> {
    match &item.data {
        CandidateData::Pieces { pieces } => {
            let blocks: &mut dyn BlockSource = services
                .blocks
                .as_deref_mut()
                .ok_or(RecoveryError::SourceNotOpen)?;

            write_pieces(
                blocks,
                pieces,
                item.size,
                (services.writer, target),
                cancel,
                progress,
            )
        }
        CandidateData::Resident { bytes } => {
            write_resident(bytes, item.size, (services.writer, target), progress)
        }
        CandidateData::RecycleBinFile { data_path } => write_recycled(
            data_path,
            (services.writer, target),
            services.content,
            cancel,
            progress,
        ),
        CandidateData::ShadowCopyFile {
            shadow_device,
            relative_path,
        } => {
            let file = ShadowFile {
                device: shadow_device,
                relative_path,
            };

            copy_shadow_file(&file, target, services, cancel, progress)
        }
        CandidateData::Unreadable => Err(RecoveryError::SourceNotOpen),
    } // End of match data.
} // End of fn write_content.

/// Where a new file goes: the writer and the free path.
type Destination<'a> = (&'a dyn RecoveredFileWriter, &'a Path);

/// A sink that hashes and counts what it writes.
struct HashingSink {
    /// The destination file.
    sink: Box<dyn RecoveredFileSink>,
    /// The running SHA-256.
    hasher: Sha256,
} // End of struct HashingSink.

impl HashingSink {
    /// Creates the destination file (never overwriting).
    fn create(
        destination: Destination<'_>,
        progress: &mut WriteProgress,
    ) -> Result<Self, RecoveryError> {
        let (writer, target) = destination;
        let sink: Box<dyn RecoveredFileSink> = writer.create_new(target)?;

        progress.created = true;
        Ok(Self {
            sink,
            hasher: Sha256::new(),
        })
    } // End of fn create.

    /// Writes and hashes `chunk`.
    fn push(&mut self, chunk: &[u8], progress: &mut WriteProgress) -> Result<(), RecoveryError> {
        let chunk_bytes: u64 = u64::try_from(chunk.len()).unwrap_or(u64::MAX);

        self.sink.write_all(chunk)?;
        self.hasher.update(chunk);
        progress.bytes = progress.bytes.saturating_add(chunk_bytes);
        Ok(())
    } // End of fn push.

    /// Flushes and closes the file; returns the hex SHA-256.
    fn finish(self) -> Result<String, RecoveryError> {
        let digest: [u8; 32] = self.hasher.finalize().into();

        self.sink.finish()?;
        Ok(hex(&digest))
    } // End of fn finish.
} // End of impl HashingSink.

/// Streams pieces from the source; pieces that end before `size` fail the item (the partial
/// file is reported with its byte count), never a short file reported as written.
fn write_pieces(
    blocks: &mut dyn BlockSource,
    pieces: &[DataPiece],
    size: u64,
    destination: Destination<'_>,
    cancel: &CancelToken,
    progress: &mut WriteProgress,
) -> Result<String, RecoveryError> {
    let mut sink: HashingSink = HashingSink::create(destination, progress)?;

    let streamed: u64 = stream_pieces(blocks, pieces, size, cancel, &mut |chunk: &[u8]| {
        sink.push(chunk, progress)
    })?;
    let is_cut_short = streamed < size;

    if is_cut_short {
        return Err(RecoveryError::ContentCutShort {
            expected: size,
            streamed,
        });
    } // End of if is_cut_short.

    sink.finish()
} // End of fn write_pieces.

/// Writes resident bytes (at most `size`).
fn write_resident(
    bytes: &[u8],
    size: u64,
    destination: Destination<'_>,
    progress: &mut WriteProgress,
) -> Result<String, RecoveryError> {
    let wanted: usize = usize::try_from(size).unwrap_or(usize::MAX);
    let content: &[u8] = bytes.get(..wanted).unwrap_or(bytes);
    let mut sink: HashingSink = HashingSink::create(destination, progress)?;

    sink.push(content, progress)?;
    sink.finish()
} // End of fn write_resident.

/// Copies a Recycle Bin `$R` file, read in bounded chunks.
fn write_recycled(
    data_path: &Path,
    destination: Destination<'_>,
    content: &dyn ContentReader,
    cancel: &CancelToken,
    progress: &mut WriteProgress,
) -> Result<String, RecoveryError> {
    let mut handle: Box<dyn ContentHandle> = content.open(data_path)?;
    let mut sink: HashingSink = HashingSink::create(destination, progress)?;

    read_all(handle.as_mut(), cancel, &mut |chunk: &[u8]| {
        sink.push(chunk, progress)
    })?;
    sink.finish()
} // End of fn write_recycled.

/// A shadow copy file named by a candidate.
struct ShadowFile<'a> {
    /// The shadow copy device.
    device: &'a WideText,
    /// The path inside the shadow copy.
    relative_path: &'a WideText,
} // End of struct ShadowFile.

/// Copies a shadow copy file to `target` through the helper, then reads it back to hash it.
fn copy_shadow_file(
    file: &ShadowFile<'_>,
    target: &Path,
    services: &RestoreServices<'_>,
    cancel: &CancelToken,
    progress: &mut WriteProgress,
) -> Result<String, RecoveryError> {
    let access: &ShadowAccess<'_> = services
        .shadow
        .as_ref()
        .ok_or(RecoveryError::ShadowCopyUnavailable)?;
    let copy: &ShadowCopy = access
        .copies
        .iter()
        .find(|copy| copy.device.eq_ignore_case(file.device))
        .ok_or(RecoveryError::ShadowCopyUnavailable)?;
    let copied: u64 = access
        .source
        .copy_out(copy, file.relative_path, target, cancel)?;

    progress.created = true;
    progress.bytes = copied;
    hash_written_file(services.content, target, cancel)
} // End of fn copy_shadow_file.

/// Reads a written file back and hashes it.
fn hash_written_file(
    content: &dyn ContentReader,
    path: &Path,
    cancel: &CancelToken,
) -> Result<String, RecoveryError> {
    let mut handle: Box<dyn ContentHandle> = content.open(path)?;
    let mut hasher = Sha256::new();

    read_all(handle.as_mut(), cancel, &mut |chunk: &[u8]| {
        hasher.update(chunk);
        Ok(())
    })?;

    let digest: [u8; 32] = hasher.finalize().into();

    Ok(hex(&digest))
} // End of fn hash_written_file.

/// Reads a whole handle in chunks of [`READ_CHUNK_BYTES`]; stops at the size or at a read
/// that returns no bytes.
fn read_all(
    handle: &mut dyn ContentHandle,
    cancel: &CancelToken,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), RecoveryError>,
) -> Result<(), RecoveryError> {
    let size: u64 = handle.size();
    let chunk_size: usize = usize::try_from(READ_CHUNK_BYTES).unwrap_or(usize::MAX);
    let mut buffer: Vec<u8> = vec![0; chunk_size];
    let mut offset: u64 = 0;

    while has_more(offset, size) {
        cancel.check().map_err(|_| RecoveryError::Cancelled)?;

        let read: usize = handle.read_at(offset, &mut buffer)?;
        let is_end = read == 0;

        if is_end {
            break;
        } // End of if is_end.

        let chunk: &[u8] = buffer.get(..read).unwrap_or(&buffer);
        let read_bytes: u64 = u64::try_from(read).unwrap_or(u64::MAX);

        offset = offset.saturating_add(read_bytes);
        sink(chunk)?;
    } // End of while has_more.

    Ok(())
} // End of fn read_all.

/// True while `offset` is before `size`.
fn has_more(offset: u64, size: u64) -> bool {
    offset < size
} // End of fn has_more.

/// Lowercase hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
} // End of fn hex.

/// Lossless serde for an optional path (through [`crate::cleaning::wide_path`]).
mod optional_path {
    use std::path::PathBuf;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// A path in its lossless wire form.
    #[derive(Serialize, Deserialize)]
    struct Wrapped(#[serde(with = "crate::cleaning::wide_path")] PathBuf);

    /// Serializes `path` (`null` when absent).
    pub(super) fn serialize<S: Serializer>(
        path: &Option<PathBuf>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let wrapped: Option<Wrapped> = path.clone().map(Wrapped);

        wrapped.serialize(serializer)
    } // End of fn serialize.

    /// Reads a path or `null`.
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<PathBuf>, D::Error> {
        let wrapped: Option<Wrapped> = Option::deserialize(deserializer)?;

        Ok(wrapped.map(|Wrapped(path)| path))
    } // End of fn deserialize.
} // End of mod optional_path.

/// Totals the results.
fn summarize(plan: &ConfirmedRecoveryPlan, results: Vec<ItemResult>) -> RestoreSummary {
    let files_written: u64 = results
        .iter()
        .filter(|result| matches!(result.outcome, ItemOutcome::Written { .. }))
        .count()
        .try_into()
        .unwrap_or(u64::MAX);
    let bytes_written: u64 = results
        .iter()
        .map(|result| written_bytes(&result.outcome))
        .fold(0_u64, u64::saturating_add);

    RestoreSummary {
        plan_id: plan.plan().id.clone(),
        plan_hash: plan.hash(),
        destination_folder: plan.plan().destination_folder.clone(),
        results,
        files_written,
        bytes_written,
    }
} // End of fn summarize.

/// Bytes an outcome put on the destination.
fn written_bytes(outcome: &ItemOutcome) -> u64 {
    match outcome {
        ItemOutcome::Written { bytes, .. } => *bytes,
        ItemOutcome::Failed { bytes_written, .. } => *bytes_written,
        ItemOutcome::Skipped { .. } => 0,
    } // End of match outcome.
} // End of fn written_bytes.
