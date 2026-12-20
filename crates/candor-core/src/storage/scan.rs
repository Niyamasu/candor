//! The scanner: drives a `VolumeSource` into a [`super::tree::ScanTree`].
//!
//! Walker threads pull directories from a bounded queue, never follow reparse points, charge
//! each file key once, check the cancellation token between entries, report progress through a
//! `ProgressSink` and turn every failure into a scan issue instead of stopping.
//!
//! Threads: the calling thread owns the tree and is the only one that changes it. Walker
//! threads only call [`VolumeSource::read_dir`] and send the listing back. The number of
//! directories handed out but not yet answered never exceeds the queue capacity, and both
//! channels have that capacity, so neither side ever blocks on a full channel.
//!
//! Link policy: symbolic links, junctions and other name surrogates become nodes and are never
//! entered; a directory whose file key was already entered is not entered again; a file with
//! more than one link is charged to the first name seen and flagged `CHARGED_ELSEWHERE` on the
//! others. A cloud placeholder folder whose listing could download content is not entered.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, ScopedJoinHandle};

use candor_os::{
    CancelToken, DirListing, EntryIssue, EntryKind, EntryMetadata, FileKey, OsError, OsErrorKind,
    OsOperation, ProgressStage, VolumeSource,
};
use crossbeam_channel::{Receiver, Sender, bounded};

use super::aggregate::{SizeBasis, charged_bytes, compute_subtree_totals};
use super::issues::{ScanIssue, ScanIssueKind, ScanIssues};
use super::tree::{NodeData, NodeFlags, NodeId, ScanTree, TreeError};
use super::{ProgressCounts, RunControl};
use crate::error::CoreError;
use crate::limitation::{self, Limitation};

/// The most walker threads one scan may use.
pub const MAX_WORKERS: usize = 64;
/// The default upper bound on walker threads (the scan is I/O-bound).
const DEFAULT_MAX_WORKERS: usize = 8;
/// Walker threads used when the machine does not report its parallelism.
const FALLBACK_WORKERS: usize = 4;
/// The default number of directories handed out at once.
const DEFAULT_QUEUE_CAPACITY: usize = 256;
/// The worker name used in [`CoreError::WorkerFailed`].
const WORKER_NAME: &str = "scan walker";

/// How a scan runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    /// Walker threads (1 to [`MAX_WORKERS`]).
    pub workers: usize,
    /// Directories handed out at once; at least `workers`.
    pub queue_capacity: usize,
} // End of struct ScanOptions.

impl Default for ScanOptions {
    fn default() -> Self {
        let parallelism: usize =
            thread::available_parallelism().map_or(FALLBACK_WORKERS, NonZeroUsize::get);

        Self {
            workers: parallelism.min(DEFAULT_MAX_WORKERS),
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
        }
    } // End of fn default.
} // End of impl Default for ScanOptions.

impl ScanOptions {
    /// Checks the values.
    ///
    /// # Errors
    ///
    /// [`CoreError::InvalidConfig`] when `workers` is 0 or above [`MAX_WORKERS`], or
    /// `queue_capacity` is below `workers`.
    pub fn validate(&self) -> Result<(), CoreError> {
        let has_valid_workers = (1..=MAX_WORKERS).contains(&self.workers);
        let has_valid_queue = self.queue_capacity >= self.workers;

        if !has_valid_workers {
            return Err(CoreError::InvalidConfig {
                field: "scan.workers",
                reason: format!("must be between 1 and {MAX_WORKERS}"),
            });
        } // End of if not has_valid_workers.

        if !has_valid_queue {
            return Err(CoreError::InvalidConfig {
                field: "scan.queue_capacity",
                reason: "must be at least the number of workers".to_owned(),
            });
        } // End of if not has_valid_queue.

        Ok(())
    } // End of fn validate.
} // End of impl ScanOptions.

/// How a scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ScanStatus {
    /// Every reachable directory was listed (issues may still exist).
    Completed,
    /// The caller cancelled; the tree is a consistent subset, unlisted folders are flagged.
    Cancelled,
    /// The tree reached its capacity; the result is partial and a limitation says so.
    Truncated,
} // End of enum ScanStatus.

/// Counts gathered during a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanCounters {
    /// Nodes added to the tree (roots included).
    pub entries: u64,
    /// Regular files.
    pub files: u64,
    /// Plain directories.
    pub directories: u64,
    /// Directories whose listing was read.
    pub directories_listed: u64,
    /// Symbolic links, junctions and other name surrogates (never followed).
    pub links: u64,
    /// Cloud placeholders (files and folders).
    pub cloud_placeholders: u64,
    /// Extra names of hard-linked files (charged to their first name).
    pub hard_link_repeats: u64,
    /// Logical bytes charged so far.
    pub logical_bytes: u64,
} // End of struct ScanCounters.

/// The result of a scan.
#[derive(Debug)]
pub struct ScanOutcome {
    /// The entries found, with subtree totals already computed.
    pub tree: ScanTree,
    /// Every path that could not be read completely.
    pub issues: ScanIssues,
    /// How the scan ended.
    pub status: ScanStatus,
    /// What was counted.
    pub counters: ScanCounters,
    /// What the result cannot show (for example a capacity limit).
    pub limitations: Vec<Limitation>,
} // End of struct ScanOutcome.

/// Scans `roots` through `source` into a new tree.
///
/// A root that cannot be read becomes an issue; one directory's failure never stops the
/// scan. On cancellation the tree holds what was listed so far and the folders not listed are
/// flagged `SIZE_INCOMPLETE`.
///
/// # Errors
///
/// [`CoreError::InvalidConfig`] for invalid options and [`CoreError::WorkerFailed`] when a
/// walker thread panicked (a bug).
pub fn scan<S: VolumeSource + ?Sized>(
    source: &S,
    roots: &[PathBuf],
    options: &ScanOptions,
    control: RunControl<'_>,
) -> Result<ScanOutcome, CoreError> {
    options.validate()?;

    let mut state = ScanState::default();

    for root in roots {
        state.add_root(source, root);
    } // End of for root.

    let has_work = !state.pending.is_empty();

    if has_work {
        walk(source, options, control, &mut state)?;
    } // End of if has_work.

    Ok(state.finish(control))
} // End of fn scan.

/// Runs the walker threads and the coordinator loop until the queue is empty or the scan
/// stops.
fn walk<S: VolumeSource + ?Sized>(
    source: &S,
    options: &ScanOptions,
    control: RunControl<'_>,
    state: &mut ScanState,
) -> Result<(), CoreError> {
    let stop = AtomicBool::new(false);

    thread::scope(|scope| {
        let (job_sender, job_receiver) = bounded::<Job>(options.queue_capacity);
        let (result_sender, result_receiver) = bounded::<JobResult>(options.queue_capacity);
        let worker = Worker {
            source,
            cancel: control.cancel(),
            stop: &stop,
        };
        let handles: Vec<ScopedJoinHandle<'_, ()>> = (0..options.workers)
            .map(|_| {
                let jobs: Receiver<Job> = job_receiver.clone();
                let results: Sender<JobResult> = result_sender.clone();

                scope.spawn(move || worker.run(&jobs, &results))
            })
            .collect();

        drop(job_receiver);
        drop(result_sender);

        let channels = Channels {
            jobs: job_sender,
            results: result_receiver,
            capacity: options.queue_capacity,
        };
        let driven: Result<(), CoreError> = state.drive(&channels, control);

        // Release pairs with the Acquire load in Worker::list: queued jobs are skipped.
        stop.store(true, Ordering::Release);
        drop(channels);

        let joined: Result<(), CoreError> = join_workers(handles);

        driven.and(joined)
    }) // End of thread scope.
} // End of fn walk.

/// Joins every walker; a panicked one is reported as a bug.
fn join_workers(handles: Vec<ScopedJoinHandle<'_, ()>>) -> Result<(), CoreError> {
    let mut has_failed = false;

    for handle in handles {
        has_failed |= handle.join().is_err();
    } // End of for handle.

    if has_failed {
        return Err(worker_failed());
    } // End of if has_failed.

    Ok(())
} // End of fn join_workers.

/// The error for a walker that stopped unexpectedly.
fn worker_failed() -> CoreError {
    CoreError::WorkerFailed {
        worker: WORKER_NAME.to_owned(),
    }
} // End of fn worker_failed.

/// One directory to list.
#[derive(Debug)]
struct Job {
    node: NodeId,
    path: PathBuf,
} // End of struct Job.

/// A walker's answer for one job.
#[derive(Debug)]
struct JobResult {
    node: NodeId,
    path: PathBuf,
    listing: JobListing,
} // End of struct JobResult.

/// What happened to one job.
#[derive(Debug)]
enum JobListing {
    /// The source answered.
    Listed(Result<DirListing, OsError>),
    /// The scan was stopping, so the directory was not read.
    Skipped,
    /// The source panicked while listing (a bug).
    Panicked,
} // End of enum JobListing.

/// The coordinator's ends of the two channels.
#[derive(Debug)]
struct Channels {
    jobs: Sender<Job>,
    results: Receiver<JobResult>,
    capacity: usize,
} // End of struct Channels.

/// What a walker thread needs; copied into each thread.
struct Worker<'a, S: ?Sized> {
    source: &'a S,
    cancel: &'a CancelToken,
    stop: &'a AtomicBool,
} // End of struct Worker.

impl<S: ?Sized> Clone for Worker<'_, S> {
    fn clone(&self) -> Self {
        *self
    } // End of fn clone.
} // End of impl Clone for Worker.

impl<S: ?Sized> Copy for Worker<'_, S> {}

impl<S: VolumeSource + ?Sized> Worker<'_, S> {
    /// Lists directories until the job channel closes.
    fn run(self, jobs: &Receiver<Job>, results: &Sender<JobResult>) {
        for job in jobs {
            let listing: JobListing = self.list(&job.path);
            let result = JobResult {
                node: job.node,
                path: job.path,
                listing,
            };
            let is_unheard = results.send(result).is_err();

            // The coordinator holds the receiver until every walker is joined, so a failed
            // send only happens while it is unwinding; nothing is left to report to.
            if is_unheard {
                break;
            } // End of if is_unheard.
        } // End of for job.
    } // End of fn run.

    /// Lists one directory unless the scan is stopping; a panic in the source is caught so
    /// the coordinator can report it instead of waiting forever.
    fn list(&self, path: &Path) -> JobListing {
        let is_stopping = self.cancel.is_cancelled() || self.stop.load(Ordering::Acquire);

        if is_stopping {
            return JobListing::Skipped;
        } // End of if is_stopping.

        let listed = catch_unwind(AssertUnwindSafe(|| self.source.read_dir(path, self.cancel)));

        match listed {
            Ok(result) => JobListing::Listed(result),
            Err(_panic) => JobListing::Panicked,
        } // End of match listed.
    } // End of fn list.
} // End of impl Worker.

/// Where an entry sits, for building issue paths only when one is needed.
#[derive(Debug, Clone, Copy)]
enum Location<'a> {
    /// A scan root given by the caller.
    Root(&'a Path),
    /// A child of a listed directory.
    Child { parent: &'a Path, name: &'a OsStr },
} // End of enum Location.

impl Location<'_> {
    /// The entry's full path.
    fn path(&self) -> PathBuf {
        match self {
            Self::Root(root) => root.to_path_buf(),
            Self::Child { parent, name } => parent.join(name),
        } // End of match self.
    } // End of fn path.
} // End of impl Location.

/// Everything the coordinator owns while a scan runs.
#[derive(Debug)]
struct ScanState {
    tree: ScanTree,
    issues: ScanIssues,
    counters: ScanCounters,
    status: ScanStatus,
    pending: Vec<NodeId>,
    charged_keys: HashSet<FileKey>,
    entered_directories: HashSet<FileKey>,
} // End of struct ScanState.

impl Default for ScanState {
    fn default() -> Self {
        Self {
            tree: ScanTree::new(),
            issues: ScanIssues::new(),
            counters: ScanCounters::default(),
            status: ScanStatus::Completed,
            pending: Vec::new(),
            charged_keys: HashSet::new(),
            entered_directories: HashSet::new(),
        }
    } // End of fn default.
} // End of impl Default for ScanState.

impl ScanState {
    /// Reads a root's metadata and adds it; an unreadable root becomes an issue.
    fn add_root<S: VolumeSource + ?Sized>(&mut self, source: &S, root: &Path) {
        let metadata: EntryMetadata = match source.metadata(root) {
            Ok(metadata) => metadata,
            Err(error) => {
                self.issues
                    .push(ScanIssue::from_os_error(root.to_path_buf(), &error));
                return;
            }
        }; // End of match metadata.
        let added: Result<(), TreeError> = self.place_root(root, &metadata);

        let is_tree_full = added.is_err();

        if is_tree_full {
            self.status = ScanStatus::Truncated;
        } // End of if is_tree_full.
    } // End of fn add_root.

    /// Adds a root node; a root that is a link is recorded and not followed.
    fn place_root(&mut self, root: &Path, metadata: &EntryMetadata) -> Result<(), TreeError> {
        let kind: EntryKind = metadata.kind();
        let data: NodeData = node_data(metadata, kind);
        let id: NodeId = self.tree.add_root(root.as_os_str(), &data)?;
        let location = Location::Root(root);

        self.place_entry(id, metadata, &location)?;

        let is_link = is_link_kind(kind);

        if is_link {
            self.record_issue(
                id,
                ScanIssue::new(
                    root.to_path_buf(),
                    OsOperation::ReadDirectory,
                    ScanIssueKind::ReparseNotFollowed,
                ),
            );
        } // End of if is_link.

        Ok(())
    } // End of fn place_root.

    /// Hands out directories and applies listings until the work runs out or the scan stops,
    /// then accounts for everything left unlisted.
    fn drive(&mut self, channels: &Channels, control: RunControl<'_>) -> Result<(), CoreError> {
        let mut in_flight: usize = 0;

        loop {
            let should_stop = self.status != ScanStatus::Completed || control.is_cancelled();

            if should_stop {
                break;
            } // End of if should_stop.

            in_flight = self.dispatch(channels, in_flight)?;

            let is_idle = in_flight == 0;

            if is_idle {
                break;
            } // End of if is_idle.

            let result: JobResult = channels.results.recv().map_err(|_| worker_failed())?;

            in_flight = in_flight.saturating_sub(1);

            let path: PathBuf = self.apply(result)?;

            self.report_progress(control, path);
        } // End of loop.

        let was_cancelled = self.status == ScanStatus::Completed && control.is_cancelled();

        if was_cancelled {
            self.status = ScanStatus::Cancelled;
        } // End of if was_cancelled.

        self.abandon(channels, in_flight)
    } // End of fn drive.

    /// Sends pending directories while fewer than `capacity` are out; returns the new count.
    fn dispatch(&mut self, channels: &Channels, mut in_flight: usize) -> Result<usize, CoreError> {
        loop {
            let is_full = in_flight >= channels.capacity;

            if is_full {
                break;
            } // End of if is_full.

            let Some(node) = self.pending.pop() else {
                break;
            }; // End of let-else node.
            let path: PathBuf = self.tree.path(node).ok_or(TreeError::UnknownNode(node))?;

            channels
                .jobs
                .send(Job { node, path })
                .map_err(|_| worker_failed())?;
            in_flight = in_flight.saturating_add(1);
        } // End of loop.

        Ok(in_flight)
    } // End of fn dispatch.

    /// Collects the answers still out and flags every directory that was not listed.
    fn abandon(&mut self, channels: &Channels, in_flight: usize) -> Result<(), CoreError> {
        let mut has_panicked = false;

        for _ in 0..in_flight {
            let result: JobResult = channels.results.recv().map_err(|_| worker_failed())?;

            has_panicked |= matches!(result.listing, JobListing::Panicked);
            self.flag(result.node, NodeFlags::SIZE_INCOMPLETE);
        } // End of for each answer still out.

        let unlisted: Vec<NodeId> = std::mem::take(&mut self.pending);

        for node in unlisted {
            self.flag(node, NodeFlags::SIZE_INCOMPLETE);
        } // End of for node.

        if has_panicked {
            return Err(worker_failed());
        } // End of if has_panicked.

        Ok(())
    } // End of fn abandon.

    /// Applies one walker answer; returns the directory's path for progress.
    fn apply(&mut self, result: JobResult) -> Result<PathBuf, CoreError> {
        match result.listing {
            JobListing::Panicked => return Err(worker_failed()),
            JobListing::Skipped => self.flag(result.node, NodeFlags::SIZE_INCOMPLETE),
            JobListing::Listed(Err(error)) => {
                self.record_listing_failure(result.node, &result.path, &error);
            }
            JobListing::Listed(Ok(listing)) => {
                self.record_listing(result.node, &result.path, listing);
            }
        } // End of match listing.

        Ok(result.path)
    } // End of fn apply.

    /// Records a directory that could not be listed.
    fn record_listing_failure(&mut self, node: NodeId, path: &Path, error: &OsError) {
        let is_cancelled = error.is_cancelled();

        if is_cancelled {
            self.flag(node, NodeFlags::SIZE_INCOMPLETE);
        } else {
            self.record_issue(node, ScanIssue::from_os_error(path.to_path_buf(), error));
        } // End of if is_cancelled.
    } // End of fn record_listing_failure.

    /// Adds a listing's entries and issues under `node`.
    fn record_listing(&mut self, node: NodeId, path: &Path, listing: DirListing) {
        self.counters.directories_listed = self.counters.directories_listed.saturating_add(1);

        for issue in listing.issues {
            self.record_entry_issue(node, path, &issue);
        } // End of for issue.

        for entry in &listing.entries {
            let added: Result<(), TreeError> = self.add_entry(node, path, entry);

            match added {
                Ok(()) => {}
                Err(TreeError::CapacityExceeded { .. } | TreeError::NameBufferFull) => {
                    self.status = ScanStatus::Truncated;
                    self.flag(node, NodeFlags::SIZE_INCOMPLETE);
                    break;
                }
                Err(TreeError::UnknownNode(_)) => {
                    // Not a capacity limit: report the entry instead of calling the scan
                    // truncated, and keep listing its siblings.
                    let entry_path: PathBuf = path.join(&entry.name);

                    self.issues.push(ScanIssue::new(
                        entry_path,
                        OsOperation::ReadDirectory,
                        ScanIssueKind::Other,
                    ));
                    self.flag(node, NodeFlags::SIZE_INCOMPLETE);
                }
            } // End of match added.
        } // End of for entry.
    } // End of fn record_listing.

    /// Records an entry whose metadata could not be read; its folder's size is "at least".
    /// A folder listed without last-access protection is reported but its sizes are complete.
    fn record_entry_issue(&mut self, node: NodeId, path: &Path, issue: &EntryIssue) {
        let entry_path: PathBuf = issue
            .name
            .as_ref()
            .map_or_else(|| path.to_path_buf(), |name| path.join(name));
        let is_size_complete = issue.error.kind() == OsErrorKind::LastAccessNotSuppressed;

        self.issues
            .push(ScanIssue::from_os_error(entry_path, &issue.error));

        if !is_size_complete {
            self.flag(node, NodeFlags::SIZE_INCOMPLETE);
        } // End of if is_size_complete.
    } // End of fn record_entry_issue.

    /// Adds one listed entry under `parent`.
    fn add_entry(
        &mut self,
        parent: NodeId,
        parent_path: &Path,
        entry: &EntryMetadata,
    ) -> Result<(), TreeError> {
        let kind: EntryKind = entry.kind();
        let data: NodeData = node_data(entry, kind);
        let id: NodeId = self.tree.add_child(parent, &entry.name, &data)?;
        let location = Location::Child {
            parent: parent_path,
            name: &entry.name,
        };

        self.place_entry(id, entry, &location)
    } // End of fn add_entry.

    /// Counts a new node and applies the link, cloud and hard-link rules to it.
    fn place_entry(
        &mut self,
        id: NodeId,
        entry: &EntryMetadata,
        location: &Location<'_>,
    ) -> Result<(), TreeError> {
        self.counters.entries = self.counters.entries.saturating_add(1);

        match entry.kind() {
            EntryKind::Directory => {
                self.counters.directories = self.counters.directories.saturating_add(1);
                self.queue_directory(id, entry, location);
            }
            EntryKind::CloudPlaceholder => self.place_cloud(id, entry, location)?,
            EntryKind::File => {
                self.counters.files = self.counters.files.saturating_add(1);
                self.charge_file(id, entry)?;
            }
            EntryKind::Symlink | EntryKind::Junction | EntryKind::OtherReparse => {
                self.counters.links = self.counters.links.saturating_add(1);
            }
        } // End of match kind.

        self.count_bytes(id);
        Ok(())
    } // End of fn place_entry.

    /// Queues a directory for listing unless its file key was already entered.
    fn queue_directory(&mut self, id: NodeId, entry: &EntryMetadata, location: &Location<'_>) {
        let is_repeat = entry
            .file_key
            .is_some_and(|key| !self.entered_directories.insert(key));

        if is_repeat {
            let issue = ScanIssue::new(
                location.path(),
                OsOperation::ReadDirectory,
                ScanIssueKind::ReparseNotFollowed,
            );

            self.record_issue(id, issue);
        } else {
            self.pending.push(id);
        } // End of if is_repeat.
    } // End of fn queue_directory.

    /// Applies the cloud rule: a placeholder folder whose listing could download content is
    /// not entered; a placeholder file is charged like a file and never opened.
    fn place_cloud(
        &mut self,
        id: NodeId,
        entry: &EntryMetadata,
        location: &Location<'_>,
    ) -> Result<(), TreeError> {
        self.counters.cloud_placeholders = self.counters.cloud_placeholders.saturating_add(1);

        let is_directory = entry.attributes.is_directory();
        let is_cloud_only = entry.attributes.is_cloud_only();

        if !is_directory {
            return self.charge_file(id, entry);
        } // End of if not is_directory.

        if is_cloud_only {
            let issue = ScanIssue::new(
                location.path(),
                OsOperation::ReadDirectory,
                ScanIssueKind::CloudNotExpanded,
            );

            self.record_issue(id, issue);
        } else {
            self.queue_directory(id, entry, location);
        } // End of if is_cloud_only.

        Ok(())
    } // End of fn place_cloud.

    /// Charges a file's bytes to its first name: later names of the same file key are flagged
    /// `CHARGED_ELSEWHERE`. Keys are kept only for files that may have more than one link.
    fn charge_file(&mut self, id: NodeId, entry: &EntryMetadata) -> Result<(), TreeError> {
        let Some(key) = entry.file_key else {
            return Ok(());
        }; // End of let-else key.
        let may_have_links = entry.link_count.is_none_or(|count| count > 1);

        if !may_have_links {
            return Ok(());
        } // End of if not may_have_links.

        self.tree.set_file_key(id, key)?;

        let is_first_name = self.charged_keys.insert(key);

        if !is_first_name {
            self.flag(id, NodeFlags::CHARGED_ELSEWHERE);
            self.counters.hard_link_repeats = self.counters.hard_link_repeats.saturating_add(1);
        } // End of if not is_first_name.

        Ok(())
    } // End of fn charge_file.

    /// Adds a node's charged logical bytes to the progress counter.
    fn count_bytes(&mut self, id: NodeId) {
        let charged: u64 = self
            .tree
            .node(id)
            .map_or(0, |node| charged_bytes(node, SizeBasis::Logical));

        self.counters.logical_bytes = self.counters.logical_bytes.saturating_add(charged);
    } // End of fn count_bytes.

    /// Records an issue on a node: the node itself is incomplete.
    fn record_issue(&mut self, node: NodeId, issue: ScanIssue) {
        self.issues.push(issue);
        self.flag(node, NodeFlags::HAS_ISSUE | NodeFlags::SIZE_INCOMPLETE);
    } // End of fn record_issue.

    /// Sets flags on a node.
    fn flag(&mut self, node: NodeId, flags: u8) {
        if let Some(target) = self.tree.node_mut(node) {
            target.insert_flags(flags);
        } // End of if let target.
    } // End of fn flag.

    /// Reports scan progress after one directory.
    fn report_progress(&self, control: RunControl<'_>, current: PathBuf) {
        let counts = ProgressCounts {
            done: self.counters.entries,
            total: None,
            bytes: self.counters.logical_bytes,
        };

        control.report(ProgressStage::Scanning, counts, Some(current));
    } // End of fn report_progress.

    /// Computes the totals and builds the outcome.
    fn finish(mut self, control: RunControl<'_>) -> ScanOutcome {
        compute_subtree_totals(&mut self.tree);

        let limitations: Vec<Limitation> = self.limitations();
        let counts = ProgressCounts {
            done: self.counters.entries,
            total: Some(self.counters.entries),
            bytes: self.counters.logical_bytes,
        };

        control.report_finished(counts);

        ScanOutcome {
            tree: self.tree,
            issues: self.issues,
            status: self.status,
            counters: self.counters,
            limitations,
        }
    } // End of fn finish.

    /// The limitations the result carries.
    fn limitations(&self) -> Vec<Limitation> {
        match self.status {
            ScanStatus::Truncated => {
                let limit: u64 = u64::try_from(self.tree.len()).unwrap_or(u64::MAX);

                vec![limitation::tree_capacity(limit)]
            }
            ScanStatus::Completed | ScanStatus::Cancelled => Vec::new(),
        } // End of match status.
    } // End of fn limitations.
} // End of impl ScanState.

/// True for the kinds that stand for another entry and are never followed.
fn is_link_kind(kind: EntryKind) -> bool {
    matches!(
        kind,
        EntryKind::Symlink | EntryKind::Junction | EntryKind::OtherReparse
    )
} // End of fn is_link_kind.

/// Builds a node from listed metadata. Folders start at 0 bytes (aggregation stores their
/// subtree totals); a file with no allocated size reported is charged its logical size.
fn node_data(entry: &EntryMetadata, kind: EntryKind) -> NodeData {
    let is_container = entry.attributes.is_directory();
    let logical_size: u64 = if is_container { 0 } else { entry.logical_size };
    let reported_allocated: u64 = entry.allocated_size.unwrap_or(entry.logical_size);
    let allocated_size: u64 = if is_container { 0 } else { reported_allocated };

    NodeData {
        kind,
        logical_size,
        allocated_size,
        attributes: entry.attributes,
        modified: entry.times.last_write,
        accessed: entry.times.last_access,
        link_count: entry.link_count.unwrap_or(1),
    }
} // End of fn node_data.

#[cfg(test)]
mod tests;
