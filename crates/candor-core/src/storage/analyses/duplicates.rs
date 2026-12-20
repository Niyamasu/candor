//! Duplicate files (A4), opt-in: group by size (1 MiB minimum by default), drop hard links
//! (same file key), hash the first and last blocks, then a full SHA-256 of the survivors.
//! Content is read through `ContentReader` only, never from cloud placeholders. Review risk,
//! never pre-selected.
//!
//! Stages, each reading only what can still change the answer:
//! 1. Size groups: files charged here (not cloud, not an extra hard-link name), at least the
//!    minimum size; zero-length files are counted apart. A group needs two files.
//! 2. Partial hash: SHA-256 of the first and last block. A file no longer than two blocks is
//!    hashed whole here, and that hash is final.
//! 3. Full hash: SHA-256 of the whole content, for groups still holding two or more files.
//!
//! A file that cannot be opened or read, or whose size changed since the scan, becomes an
//! issue and leaves its group; the analysis goes on.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use candor_os::{ContentHandle, ContentReader, FileKey, OsError, OsOperation, ProgressStage};
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::storage::aggregate::{is_charged_elsewhere, is_file};
use crate::storage::issues::{ScanIssue, ScanIssueKind, ScanIssues};
use crate::storage::tree::{Node, NodeId, ScanTree, TreeError};
use crate::storage::{ProgressCounts, RunControl};
use candor_os::EntryKind;

/// The default minimum size of a duplicate candidate: 1 MiB.
pub const DEFAULT_MIN_SIZE: u64 = 1024 * 1024;
/// The default size of the first and last blocks hashed in stage 2: 64 KiB.
pub const DEFAULT_BLOCK_SIZE: usize = 64 * 1024;
/// The largest block size accepted: 16 MiB.
pub const MAX_BLOCK_SIZE: usize = 16 * 1024 * 1024;

/// A SHA-256 digest.
pub type Sha256Digest = [u8; 32];

/// How duplicates are searched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateOptions {
    /// Files smaller than this are ignored (at least 1).
    pub min_size: u64,
    /// Bytes hashed at each end in stage 2 (1 to [`MAX_BLOCK_SIZE`]).
    pub block_size: usize,
} // End of struct DuplicateOptions.

impl Default for DuplicateOptions {
    fn default() -> Self {
        Self {
            min_size: DEFAULT_MIN_SIZE,
            block_size: DEFAULT_BLOCK_SIZE,
        }
    } // End of fn default.
} // End of impl Default for DuplicateOptions.

impl DuplicateOptions {
    /// Checks the values.
    ///
    /// # Errors
    ///
    /// [`CoreError::InvalidConfig`] when `min_size` is 0 or `block_size` is out of range.
    pub fn validate(&self) -> Result<(), CoreError> {
        let has_valid_min = self.min_size >= 1;
        let has_valid_block = (1..=MAX_BLOCK_SIZE).contains(&self.block_size);

        if !has_valid_min {
            return Err(CoreError::InvalidConfig {
                field: "duplicates.min_size",
                reason: "must be at least 1 byte; zero-length files are counted apart".to_owned(),
            });
        } // End of if not has_valid_min.

        if !has_valid_block {
            return Err(CoreError::InvalidConfig {
                field: "duplicates.block_size",
                reason: format!("must be between 1 and {MAX_BLOCK_SIZE} bytes"),
            });
        } // End of if not has_valid_block.

        Ok(())
    } // End of fn validate.
} // End of impl DuplicateOptions.

/// Files with identical content. Nothing in a group is pre-selected for removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateGroup {
    /// The size of each file.
    pub size: u64,
    /// The SHA-256 of the content.
    pub digest: Sha256Digest,
    /// The files, in creation order.
    pub files: Vec<NodeId>,
} // End of struct DuplicateGroup.

impl DuplicateGroup {
    /// Bytes that keeping one copy would free.
    #[must_use]
    pub fn redundant_bytes(&self) -> u64 {
        let copies: u64 = u64::try_from(self.files.len()).unwrap_or(u64::MAX);

        self.size.saturating_mul(copies.saturating_sub(1))
    } // End of fn redundant_bytes.
} // End of impl DuplicateGroup.

/// How the search ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DuplicateStatus {
    /// Every candidate was checked.
    Completed,
    /// The caller cancelled; the groups found so far are complete and correct.
    Cancelled,
} // End of enum DuplicateStatus.

/// The result of a duplicate search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateReport {
    /// Groups, most redundant bytes first.
    pub groups: Vec<DuplicateGroup>,
    /// Files that could not be read or changed since the scan.
    pub issues: ScanIssues,
    /// Zero-length files seen (not grouped).
    pub empty_files: u64,
    /// Cloud-only files at or above the minimum size, never read.
    pub skipped_cloud: u64,
    /// Content bytes read.
    pub bytes_read: u64,
    /// How the search ended.
    pub status: DuplicateStatus,
} // End of struct DuplicateReport.

/// Finds files with identical content in a scanned tree.
///
/// # Errors
///
/// [`CoreError::InvalidConfig`] for invalid options and [`CoreError::Tree`] when a node's path
/// cannot be rebuilt (a bug). Read failures are issues, not errors.
pub fn find_duplicates<R: ContentReader + ?Sized>(
    tree: &ScanTree,
    reader: &R,
    options: &DuplicateOptions,
    control: RunControl<'_>,
) -> Result<DuplicateReport, CoreError> {
    options.validate()?;

    let candidates: Candidates = collect_candidates(tree, options.min_size);
    let mut hasher = GroupHasher::new(tree, reader, options.block_size, control);
    let mut groups: Vec<DuplicateGroup> = Vec::new();

    for group in candidates.size_groups {
        let is_cancelled = control.is_cancelled();

        if is_cancelled {
            break;
        } // End of if is_cancelled.

        groups.extend(hasher.confirm(&group)?);
    } // End of for group.

    sort_by_redundancy(&mut groups);

    let status: DuplicateStatus = if control.is_cancelled() {
        DuplicateStatus::Cancelled
    } else {
        DuplicateStatus::Completed
    }; // End of if cancelled.

    control.report_finished(hasher.counts());

    Ok(DuplicateReport {
        groups,
        issues: hasher.issues,
        empty_files: candidates.empty_files,
        skipped_cloud: candidates.skipped_cloud,
        bytes_read: hasher.bytes_read,
        status,
    })
} // End of fn find_duplicates.

/// Files of one size, two or more.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SizeGroup {
    size: u64,
    files: Vec<NodeId>,
} // End of struct SizeGroup.

/// The output of stage 1.
#[derive(Debug, Default)]
struct Candidates {
    size_groups: Vec<SizeGroup>,
    empty_files: u64,
    skipped_cloud: u64,
} // End of struct Candidates.

/// Stage 1: groups files charged here by size, largest size first.
fn collect_candidates(tree: &ScanTree, min_size: u64) -> Candidates {
    let mut by_size: HashMap<u64, Vec<NodeId>> = HashMap::new();
    let mut candidates = Candidates::default();

    for id in tree.ids() {
        let Some(node) = tree.node(id) else {
            continue;
        }; // End of let-else node.

        match candidate_class(node, min_size) {
            CandidateClass::Readable => by_size.entry(node.logical_size()).or_default().push(id),
            CandidateClass::Empty => {
                candidates.empty_files = candidates.empty_files.saturating_add(1)
            }
            CandidateClass::Cloud => {
                candidates.skipped_cloud = candidates.skipped_cloud.saturating_add(1);
            }
            CandidateClass::Ignored => {}
        } // End of match class.
    } // End of for id.

    candidates.size_groups = by_size
        .into_iter()
        .map(|(size, files)| SizeGroup {
            size,
            files: distinct_keys(tree, files),
        })
        .filter(|group| group.files.len() >= 2)
        .collect();
    candidates
        .size_groups
        .sort_by_key(|group| std::cmp::Reverse(group.size));
    candidates
} // End of fn collect_candidates.

/// How stage 1 treats one node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateClass {
    /// A local file at or above the minimum size.
    Readable,
    /// A zero-length file.
    Empty,
    /// A cloud-only file at or above the minimum size: never read.
    Cloud,
    /// Anything else (folders, links, small files, extra hard-link names).
    Ignored,
} // End of enum CandidateClass.

/// Classifies one node for stage 1.
fn candidate_class(node: &Node, min_size: u64) -> CandidateClass {
    let is_charged_file = is_file(node) && !is_charged_elsewhere(node);
    let is_cloud = node.kind() == EntryKind::CloudPlaceholder || node.attributes().is_cloud_only();
    let size: u64 = node.logical_size();
    let is_empty = size == 0;
    let is_small = size < min_size;

    if !is_charged_file {
        CandidateClass::Ignored
    } else if is_empty {
        CandidateClass::Empty
    } else if is_small {
        CandidateClass::Ignored
    } else if is_cloud {
        CandidateClass::Cloud
    } else {
        CandidateClass::Readable
    } // End of if not is_charged_file.
} // End of fn candidate_class.

/// Keeps one node per file key (a hard link is the same file, not a duplicate).
fn distinct_keys(tree: &ScanTree, files: Vec<NodeId>) -> Vec<NodeId> {
    let mut seen: HashSet<FileKey> = HashSet::new();

    files
        .into_iter()
        .filter(|id| tree.file_key(*id).is_none_or(|key| seen.insert(key)))
        .collect()
} // End of fn distinct_keys.

/// Sorts groups by redundant bytes, then size, then first file.
fn sort_by_redundancy(groups: &mut [DuplicateGroup]) {
    groups.sort_by(|left, right| {
        right
            .redundant_bytes()
            .cmp(&left.redundant_bytes())
            .then_with(|| right.size.cmp(&left.size))
            .then_with(|| left.files.first().cmp(&right.files.first()))
    });
} // End of fn sort_by_redundancy.

/// Why one file left its group.
#[derive(Debug)]
enum ReadFailure {
    /// The reader refused or failed.
    Os(OsError),
    /// The size or length differs from the scan.
    Changed,
} // End of enum ReadFailure.

/// Stages 2 and 3 for one size group at a time, with one reusable buffer.
struct GroupHasher<'a, R: ?Sized> {
    tree: &'a ScanTree,
    reader: &'a R,
    block_size: usize,
    control: RunControl<'a>,
    buffer: Vec<u8>,
    issues: ScanIssues,
    files_hashed: u64,
    bytes_read: u64,
} // End of struct GroupHasher.

impl<'a, R: ContentReader + ?Sized> GroupHasher<'a, R> {
    /// Creates the hasher; the buffer is allocated on first use.
    fn new(tree: &'a ScanTree, reader: &'a R, block_size: usize, control: RunControl<'a>) -> Self {
        Self {
            tree,
            reader,
            block_size,
            control,
            buffer: Vec::new(),
            issues: ScanIssues::new(),
            files_hashed: 0,
            bytes_read: 0,
        }
    } // End of fn new.

    /// Runs stages 2 and 3 on one size group; returns its confirmed duplicate groups.
    fn confirm(&mut self, group: &SizeGroup) -> Result<Vec<DuplicateGroup>, CoreError> {
        let is_whole_in_blocks = group.size <= self.two_blocks();
        let partial: Vec<(Sha256Digest, Vec<NodeId>)> = self.hash_all(group, HashStage::Partial)?;

        if is_whole_in_blocks {
            return Ok(to_groups(group.size, partial));
        } // End of if is_whole_in_blocks.

        let mut confirmed: Vec<DuplicateGroup> = Vec::new();

        for (_, files) in partial {
            let survivors = SizeGroup {
                size: group.size,
                files,
            };
            let full: Vec<(Sha256Digest, Vec<NodeId>)> =
                self.hash_all(&survivors, HashStage::Full)?;

            confirmed.extend(to_groups(group.size, full));
        } // End of for each partial match.

        Ok(confirmed)
    } // End of fn confirm.

    /// Two blocks in bytes.
    fn two_blocks(&self) -> u64 {
        let block: u64 = u64::try_from(self.block_size).unwrap_or(u64::MAX);

        block.saturating_mul(2)
    } // End of fn two_blocks.

    /// Hashes every file of `group` at `stage`; returns the digests shared by two or more
    /// files. Stops early (keeping what it has) when cancelled.
    fn hash_all(
        &mut self,
        group: &SizeGroup,
        stage: HashStage,
    ) -> Result<Vec<(Sha256Digest, Vec<NodeId>)>, CoreError> {
        let mut by_digest: HashMap<Sha256Digest, Vec<NodeId>> = HashMap::new();

        for id in &group.files {
            let is_cancelled = self.control.is_cancelled();

            if is_cancelled {
                return Ok(Vec::new());
            } // End of if is_cancelled.

            let path: PathBuf = self.tree.path(*id).ok_or(TreeError::UnknownNode(*id))?;

            if let Some(digest) = self.hash_file(&path, group.size, stage) {
                by_digest.entry(digest).or_default().push(*id);
            } // End of if let digest.
        } // End of for id.

        let shared: Vec<(Sha256Digest, Vec<NodeId>)> = by_digest
            .into_iter()
            .filter(|(_, files)| files.len() >= 2)
            .collect();

        Ok(shared)
    } // End of fn hash_all.

    /// Hashes one file; a failure becomes an issue and `None`.
    fn hash_file(&mut self, path: &Path, size: u64, stage: HashStage) -> Option<Sha256Digest> {
        let hashed: Result<Sha256Digest, ReadFailure> = self.read_digest(path, size, stage);

        self.files_hashed = self.files_hashed.saturating_add(1);
        self.report(path);

        match hashed {
            Ok(digest) => Some(digest),
            Err(failure) => {
                self.issues.push(read_issue(path, &failure));
                None
            }
        } // End of match hashed.
    } // End of fn hash_file.

    /// Opens `path`, checks its size and hashes the requested ranges.
    fn read_digest(
        &mut self,
        path: &Path,
        size: u64,
        stage: HashStage,
    ) -> Result<Sha256Digest, ReadFailure> {
        let mut handle: Box<dyn ContentHandle> = self.reader.open(path).map_err(ReadFailure::Os)?;
        let is_same_size = handle.size() == size;

        if !is_same_size {
            return Err(ReadFailure::Changed);
        } // End of if not is_same_size.

        let ranges: Vec<(u64, u64)> = self.ranges(size, stage);
        let mut sha = Sha256::new();

        for (start, length) in ranges {
            self.hash_range(handle.as_mut(), &mut sha, start, length)?;
        } // End of for range.

        let digest: Sha256Digest = sha.finalize().into();

        Ok(digest)
    } // End of fn read_digest.

    /// The byte ranges hashed at `stage`: the whole file, or its first and last blocks.
    fn ranges(&self, size: u64, stage: HashStage) -> Vec<(u64, u64)> {
        let block: u64 = u64::try_from(self.block_size).unwrap_or(u64::MAX);
        let is_whole = stage == HashStage::Full || size <= self.two_blocks();

        if is_whole {
            vec![(0, size)]
        } else {
            vec![(0, block), (size.saturating_sub(block), block)]
        } // End of if is_whole.
    } // End of fn ranges.

    /// Feeds `length` bytes from `start` into `sha`; a short read means the file changed.
    fn hash_range(
        &mut self,
        handle: &mut dyn ContentHandle,
        sha: &mut Sha256,
        start: u64,
        length: u64,
    ) -> Result<(), ReadFailure> {
        let buffer_length: usize = self.block_size;

        self.buffer.resize(buffer_length, 0);

        let mut offset: u64 = start;
        let end: u64 = start.saturating_add(length);

        loop {
            let remaining: u64 = end.saturating_sub(offset);
            let is_done = remaining == 0;

            if is_done {
                break;
            } // End of if is_done.

            let wanted: usize = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(buffer_length);
            let chunk: &mut [u8] = self.buffer.get_mut(..wanted).ok_or(ReadFailure::Changed)?;
            let read: usize = handle.read_at(offset, chunk).map_err(ReadFailure::Os)?;
            let is_short = read == 0;

            if is_short {
                return Err(ReadFailure::Changed);
            } // End of if is_short.

            let filled: &[u8] = chunk.get(..read).ok_or(ReadFailure::Changed)?;

            sha.update(filled);

            let read_bytes: u64 = u64::try_from(read).unwrap_or(u64::MAX);

            offset = offset.saturating_add(read_bytes);
            self.bytes_read = self.bytes_read.saturating_add(read_bytes);
        } // End of loop.

        Ok(())
    } // End of fn hash_range.

    /// The progress counts so far.
    fn counts(&self) -> ProgressCounts {
        ProgressCounts {
            done: self.files_hashed,
            total: None,
            bytes: self.bytes_read,
        }
    } // End of fn counts.

    /// Reports hashing progress at `path`.
    fn report(&self, path: &Path) {
        self.control.report(
            ProgressStage::Hashing,
            self.counts(),
            Some(path.to_path_buf()),
        );
    } // End of fn report.
} // End of impl GroupHasher.

/// Which hash a stage computes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashStage {
    /// First and last block (the whole file when it fits in two blocks).
    Partial,
    /// The whole file.
    Full,
} // End of enum HashStage.

/// Turns digest matches into result groups.
fn to_groups(size: u64, matches: Vec<(Sha256Digest, Vec<NodeId>)>) -> Vec<DuplicateGroup> {
    matches
        .into_iter()
        .map(|(digest, files)| sorted_group(size, digest, files))
        .collect()
} // End of fn to_groups.

/// Builds one group with its files in creation order.
fn sorted_group(size: u64, digest: Sha256Digest, mut files: Vec<NodeId>) -> DuplicateGroup {
    files.sort_unstable();

    DuplicateGroup {
        size,
        digest,
        files,
    }
} // End of fn sorted_group.

/// The issue for a file that left its group.
fn read_issue(path: &Path, failure: &ReadFailure) -> ScanIssue {
    match failure {
        ReadFailure::Os(error) => ScanIssue::from_os_error(path.to_path_buf(), error),
        ReadFailure::Changed => ScanIssue::new(
            path.to_path_buf(),
            OsOperation::ReadContent,
            ScanIssueKind::ChangedSinceScan,
        ),
    } // End of match failure.
} // End of fn read_issue.

#[cfg(test)]
mod tests;
