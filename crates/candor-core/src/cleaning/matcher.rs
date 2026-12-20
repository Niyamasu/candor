//! Rule matching: a read-only walk of one rule root through [`VolumeSource`].
//!
//! The walk never descends into a reparse point (symlink, junction, other name surrogate) or a
//! cloud placeholder; a matching one becomes a blocked candidate, so it is reported, never
//! acted on. Include and exclude globs match the path relative to the root (`/` separators,
//! case-insensitive). `project-artifact` folders match only when their parent folder holds a
//! marker. Age is judged on the last-write time against an injected `now`; for a folder, the
//! newest last-write time inside it counts. A folder that cannot be listed becomes a
//! [`Limitation`], not a stop; cancellation is checked between entries.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use candor_os::{
    CancelToken, DirListing, EntryKind, EntryMetadata, FileKey, FileTime, Limitation,
    LimitationSeverity, Message, OsError, OsErrorKind, ToMessage, VolumeSource,
};
use candor_rules::{DetectKind, Rule};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};

use super::error::PlanError;
use super::plan::{ItemKind, SkipReason};

/// 100-ns intervals per day.
pub const TICKS_PER_DAY: u64 = 864_000_000_000;

/// Message id: a folder could not be listed (what).
const FOLDER_UNREADABLE: &str = "plan-limitation-folder-unreadable";
/// Message id: some entries of a folder could not be read (what).
const ENTRIES_UNREADABLE: &str = "plan-limitation-entries-unreadable";

/// What one rule looks for, compiled once.
#[derive(Debug, Clone)]
pub struct MatchSpec {
    kind: DetectKind,
    include: GlobSet,
    exclude: GlobSet,
    markers: GlobSet,
    cutoff: AgeCutoff,
} // End of struct MatchSpec.

/// The age filter: none, or the newest last-write time that still counts as old.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgeCutoff {
    /// Every age matches.
    Any,
    /// Only entries written at or before this time match.
    WrittenBy(FileTime),
    /// Nothing can be old enough (the age reaches before 1601).
    Never,
} // End of enum AgeCutoff.

/// One entry the rule matched, with what the walk learned about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The path as found (root plus the names walked).
    pub path: PathBuf,
    /// File or folder (a matched link is reported as what its attributes say).
    pub kind: ItemKind,
    /// The file key, when the listing gave it.
    pub file_key: Option<FileKey>,
    /// Logical bytes (a folder: the sum of its files).
    pub logical_size: u64,
    /// Allocated bytes (an unknown allocated size counts its logical size).
    pub allocated_size: u64,
    /// The last-write time (a folder: the newest inside it).
    pub last_write: Option<FileTime>,
    /// The hard-link count, when known (folders: 1).
    pub link_count: Option<u32>,
    /// The project marker found next to a `project-artifact` folder.
    pub marker: Option<OsString>,
    /// The files to ask the in-use probe about (the file itself, or every file in the folder).
    pub files: Vec<PathBuf>,
    /// Why the candidate cannot be planned, found during the walk.
    pub blocked: Option<SkipReason>,
} // End of struct Candidate.

/// Everything one root's walk found.
#[derive(Debug, Default)]
pub struct MatchOutcome {
    /// The matched candidates, in walk order (sorted by name within each folder).
    pub candidates: Vec<Candidate>,
    /// Folders or entries that could not be read.
    pub limitations: Vec<Limitation>,
} // End of struct MatchOutcome.

/// A folder waiting to be listed: its path and its path relative to the root.
type PendingFolder = (PathBuf, PathBuf);

/// What a folder's subtree adds up to.
#[derive(Debug, Default)]
struct Subtree {
    logical: u64,
    allocated: u64,
    newest: Option<FileTime>,
    files: Vec<PathBuf>,
    blocked: Option<SkipReason>,
} // End of struct Subtree.

impl MatchSpec {
    /// Compiles the globs and the age filter of `rule`.
    ///
    /// # Errors
    ///
    /// [`PlanError::Glob`] for a pattern that does not compile.
    pub fn from_rule(rule: &Rule, now: FileTime) -> Result<Self, PlanError> {
        let detect = &rule.detect;
        let cutoff: AgeCutoff = age_cutoff(rule.preconditions.older_than_days, now);

        Ok(Self {
            kind: detect.kind,
            include: compile(&rule.id, &detect.include)?,
            exclude: compile(&rule.id, &detect.exclude)?,
            markers: compile(&rule.id, &detect.markers)?,
            cutoff,
        })
    } // End of fn from_rule.

    /// True when an entry written at `last_write` is old enough.
    #[must_use]
    pub fn is_old_enough(&self, last_write: Option<FileTime>) -> bool {
        match self.cutoff {
            AgeCutoff::Any => true,
            AgeCutoff::WrittenBy(cutoff) => last_write.is_some_and(|time| time <= cutoff),
            AgeCutoff::Never => false,
        } // End of match self.cutoff.
    } // End of fn is_old_enough.

    /// True when the relative path passes include and exclude.
    fn selects(&self, relative: &Path) -> bool {
        let is_included = self.include.is_match(relative);

        is_included && !self.exclude.is_match(relative)
    } // End of fn selects.

    /// True when an entry is the kind of candidate the rule looks for.
    fn wants(&self, is_directory: bool, relative: &Path, has_marker: bool) -> bool {
        let is_selected = self.selects(relative);

        match self.kind {
            DetectKind::Files => !is_directory && is_selected,
            DetectKind::Dirs => is_directory && is_selected,
            DetectKind::ProjectArtifact => is_directory && is_selected && has_marker,
            DetectKind::None => false,
        } // End of match self.kind.
    } // End of fn wants.

    /// The smallest marker name in a listing, when the rule uses markers.
    fn marker_in(&self, listing: &DirListing) -> Option<OsString> {
        let uses_markers = self.kind == DetectKind::ProjectArtifact;

        if !uses_markers {
            return None;
        } // End of if not uses_markers.

        listing
            .entries
            .iter()
            .filter(|entry| entry.kind() == EntryKind::File)
            .filter(|entry| self.markers.is_match(Path::new(&entry.name)))
            .map(|entry| entry.name.clone())
            .min()
    } // End of fn marker_in.
} // End of impl MatchSpec.

/// Walks `root` and returns what the rule matches there; a missing root matches nothing.
///
/// # Errors
///
/// [`PlanError::Cancelled`] when `cancel` fires.
pub fn match_root(
    source: &dyn VolumeSource,
    root: &Path,
    spec: &MatchSpec,
    cancel: &CancelToken,
) -> Result<MatchOutcome, PlanError> {
    let mut outcome = MatchOutcome::default();
    let mut pending: Vec<PendingFolder> = vec![(root.to_path_buf(), PathBuf::new())];
    let wants_nothing = spec.kind == DetectKind::None;

    if wants_nothing {
        return Ok(outcome);
    } // End of if wants_nothing.

    while let Some((folder, relative)) = pending.pop() {
        let is_root = relative.as_os_str().is_empty();
        let Some(listing) = list_folder(source, &folder, is_root, cancel, &mut outcome)? else {
            continue;
        }; // End of let-else listing.
        let marker: Option<OsString> = spec.marker_in(&listing);
        let mut children: Vec<PendingFolder> = Vec::new();

        for entry in sorted(listing.entries) {
            check_cancel(cancel)?;

            let path: PathBuf = folder.join(&entry.name);
            let child_relative: PathBuf = relative.join(&entry.name);
            let is_directory = entry.attributes.is_directory();
            let is_wanted = spec.wants(is_directory, &child_relative, marker.is_some());

            if is_wanted {
                let found: Option<Candidate> = candidate(
                    source,
                    spec,
                    entry,
                    path,
                    marker.clone(),
                    cancel,
                    &mut outcome,
                )?;

                outcome.candidates.extend(found);
            } else if entry.kind() == EntryKind::Directory {
                children.push((path, child_relative));
            } // End of if is_wanted.
        } // End of for entry.

        // Reverse so the first child by name is listed next (depth-first, name order).
        pending.extend(children.into_iter().rev());
    } // End of while let folder.

    Ok(outcome)
} // End of fn match_root.

/// Lists one folder; `None` (with a limitation, or silently for a missing root) when it fails.
fn list_folder(
    source: &dyn VolumeSource,
    folder: &Path,
    is_root: bool,
    cancel: &CancelToken,
    outcome: &mut MatchOutcome,
) -> Result<Option<DirListing>, PlanError> {
    check_cancel(cancel)?;

    match source.read_dir(folder, cancel) {
        Ok(listing) => {
            note_entry_issues(folder, &listing, outcome);
            Ok(Some(listing))
        }
        Err(error) if error.is_cancelled() => Err(PlanError::Cancelled),
        Err(error) if is_root && error.kind() == OsErrorKind::NotFound => Ok(None),
        Err(error) => {
            outcome.limitations.push(folder_limitation(folder, &error));
            Ok(None)
        }
    } // End of match read_dir.
} // End of fn list_folder.

/// Builds the candidate for a wanted entry, or `None` when it is not old enough.
fn candidate(
    source: &dyn VolumeSource,
    spec: &MatchSpec,
    entry: EntryMetadata,
    path: PathBuf,
    marker: Option<OsString>,
    cancel: &CancelToken,
    outcome: &mut MatchOutcome,
) -> Result<Option<Candidate>, PlanError> {
    let kind: EntryKind = entry.kind();
    let is_directory = entry.attributes.is_directory();
    let own_size: u64 = if is_directory { 0 } else { entry.logical_size };
    let own_allocated: u64 = if is_directory {
        0
    } else {
        entry.allocated_size.unwrap_or(entry.logical_size)
    }; // End of if is_directory.
    let mut subtree = Subtree {
        logical: own_size,
        allocated: own_allocated,
        newest: entry.times.last_write,
        files: Vec::new(),
        blocked: entry_blocker(kind),
    };
    let is_plain_folder = kind == EntryKind::Directory;

    if is_plain_folder {
        measure_folder(source, &path, &mut subtree, cancel, outcome)?;
    } else if subtree.blocked.is_none() {
        subtree.files.push(path.clone());
    } // End of if is_plain_folder.

    let is_old = spec.is_old_enough(subtree.newest);
    let item_kind: ItemKind = if is_directory {
        ItemKind::Directory
    } else {
        ItemKind::File
    }; // End of if is_directory.
    let link_count: Option<u32> = if is_directory {
        Some(1)
    } else {
        entry.link_count
    }; // End of if is_directory.

    Ok(is_old.then_some(Candidate {
        path,
        kind: item_kind,
        file_key: entry.file_key,
        logical_size: subtree.logical,
        allocated_size: subtree.allocated,
        last_write: subtree.newest,
        link_count,
        marker,
        files: subtree.files,
        blocked: subtree.blocked,
    }))
} // End of fn candidate.

/// Sums a folder's files, never following links or opening placeholders; anything that would
/// make moving the folder unsafe blocks it.
fn measure_folder(
    source: &dyn VolumeSource,
    folder: &Path,
    subtree: &mut Subtree,
    cancel: &CancelToken,
    outcome: &mut MatchOutcome,
) -> Result<(), PlanError> {
    let mut pending: Vec<PathBuf> = vec![folder.to_path_buf()];

    while let Some(current) = pending.pop() {
        let listing: DirListing = match list_folder(source, &current, false, cancel, outcome)? {
            Some(listing) => listing,
            None => {
                block(subtree, SkipReason::Unreadable);
                continue;
            }
        }; // End of match list_folder.
        let has_issues = !listing.issues.is_empty();

        if has_issues {
            block(subtree, SkipReason::Unreadable);
        } // End of if has_issues.

        for entry in sorted(listing.entries) {
            check_cancel(cancel)?;
            add_to_subtree(&current, entry, subtree, &mut pending);
        } // End of for entry.
    } // End of while let current.

    Ok(())
} // End of fn measure_folder.

/// What a folder holds now, measured exactly as planning measured it.
#[derive(Debug)]
pub(crate) struct FolderContent {
    /// The sum of the files' logical sizes.
    pub logical: u64,
    /// The newest last-write time of the folder itself and everything inside it.
    pub newest: Option<FileTime>,
    /// Every file inside, for the in-use check.
    pub files: Vec<PathBuf>,
    /// The first reason the folder must not be acted on (link, placeholder, unreadable entry,
    /// extra hard link), if any.
    pub blocked: Option<SkipReason>,
} // End of struct FolderContent.

/// Walks `folder` again (never through a reparse point or placeholder) right before a side
/// effect, so the executor compares what is there now with the plan's size and newest time.
///
/// `own_last_write` is the folder's own last-write time, read by handle.
///
/// # Errors
///
/// [`candor_os::Cancelled`] when `cancel` fired during the walk.
pub(crate) fn measure_folder_now(
    source: &dyn VolumeSource,
    folder: &Path,
    own_last_write: Option<FileTime>,
    cancel: &CancelToken,
) -> Result<FolderContent, candor_os::Cancelled> {
    let mut subtree = Subtree {
        newest: own_last_write,
        ..Subtree::default()
    };
    // The limitations of an unreadable folder are not needed: it blocks the folder instead.
    let mut ignored = MatchOutcome::default();

    // Cancellation is the only error the walk returns (unreadable folders block instead).
    measure_folder(source, folder, &mut subtree, cancel, &mut ignored)
        .map_err(|_| candor_os::Cancelled)?;

    Ok(FolderContent {
        logical: subtree.logical,
        newest: subtree.newest,
        files: subtree.files,
        blocked: subtree.blocked,
    })
} // End of fn measure_folder_now.

/// Adds one entry found inside a candidate folder.
fn add_to_subtree(
    folder: &Path,
    entry: EntryMetadata,
    subtree: &mut Subtree,
    pending: &mut Vec<PathBuf>,
) {
    let kind: EntryKind = entry.kind();
    let path: PathBuf = folder.join(&entry.name);
    let has_extra_links = entry.link_count.is_some_and(|count| count > 1);

    subtree.newest = subtree.newest.max(entry.times.last_write);

    if let Some(reason) = entry_blocker(kind) {
        block(subtree, reason);
        return;
    } // End of if let blocker.

    if kind == EntryKind::Directory {
        pending.push(path);
        return;
    } // End of if directory.

    if has_extra_links {
        block(subtree, SkipReason::ExtraHardLinks);
    } // End of if has_extra_links.

    let allocated: u64 = entry.allocated_size.unwrap_or(entry.logical_size);

    subtree.logical = subtree.logical.saturating_add(entry.logical_size);
    subtree.allocated = subtree.allocated.saturating_add(allocated);
    subtree.files.push(path);
} // End of fn add_to_subtree.

/// Records the first reason a folder cannot be planned.
fn block(subtree: &mut Subtree, reason: SkipReason) {
    subtree.blocked = subtree.blocked.or(Some(reason));
} // End of fn block.

/// The skip reason an entry carries by its kind alone.
fn entry_blocker(kind: EntryKind) -> Option<SkipReason> {
    match kind {
        EntryKind::File | EntryKind::Directory => None,
        EntryKind::Symlink | EntryKind::Junction | EntryKind::OtherReparse => {
            Some(SkipReason::ReparsePoint)
        }
        EntryKind::CloudPlaceholder => Some(SkipReason::CloudPlaceholder),
    } // End of match kind.
} // End of fn entry_blocker.

/// The entries sorted by name, so every walk visits them in one order.
fn sorted(mut entries: Vec<EntryMetadata>) -> Vec<EntryMetadata> {
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    entries
} // End of fn sorted.

/// Fails with [`PlanError::Cancelled`] once `cancel` fired.
fn check_cancel(cancel: &CancelToken) -> Result<(), PlanError> {
    cancel.check().map_err(|_| PlanError::Cancelled)
} // End of fn check_cancel.

/// The age filter for `older_than_days` at `now`.
fn age_cutoff(older_than_days: Option<u32>, now: FileTime) -> AgeCutoff {
    let Some(days) = older_than_days else {
        return AgeCutoff::Any;
    }; // End of let-else days.
    let age_ticks: Option<u64> = u64::from(days).checked_mul(TICKS_PER_DAY);

    match age_ticks.and_then(|ticks| now.0.checked_sub(ticks)) {
        Some(cutoff) => AgeCutoff::WrittenBy(FileTime(cutoff)),
        None => AgeCutoff::Never,
    } // End of match cutoff.
} // End of fn age_cutoff.

/// Compiles globs: case-insensitive, `*` stays inside one name, `\` read as a separator.
fn compile(rule_id: &str, patterns: &[String]) -> Result<GlobSet, PlanError> {
    let mut builder = GlobSetBuilder::new();

    for pattern in patterns {
        let normalized: String = pattern.replace('\\', "/");
        let glob: Glob = GlobBuilder::new(&normalized)
            .case_insensitive(true)
            .literal_separator(true)
            .backslash_escape(false)
            .build()
            .map_err(|_| PlanError::Glob {
                rule_id: rule_id.to_owned(),
                pattern: pattern.clone(),
            })?;

        builder.add(glob);
    } // End of for pattern.

    builder.build().map_err(|_| PlanError::Glob {
        rule_id: rule_id.to_owned(),
        pattern: patterns.join(" "),
    })
} // End of fn compile.

/// Notes a folder some of whose entries could not be read.
fn note_entry_issues(folder: &Path, listing: &DirListing, outcome: &mut MatchOutcome) {
    let Some(first) = listing.issues.first() else {
        return;
    }; // End of let-else first.
    let count: u64 = u64::try_from(listing.issues.len()).unwrap_or(u64::MAX);
    let what: Message = Message::new(ENTRIES_UNREADABLE)
        .with_arg("path", folder.display().to_string())
        .with_arg("count", count);

    outcome.limitations.push(Limitation::new(
        what,
        first.error.to_message(),
        LimitationSeverity::Partial,
    ));
} // End of fn note_entry_issues.

/// The limitation for a folder that could not be listed (display text only).
fn folder_limitation(folder: &Path, error: &OsError) -> Limitation {
    let what: Message =
        Message::new(FOLDER_UNREADABLE).with_arg("path", folder.display().to_string());

    Limitation::new(what, error.to_message(), LimitationSeverity::Partial)
} // End of fn folder_limitation.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn age_cutoff_counts_whole_days_back_from_now() {
        let now = FileTime(10 * TICKS_PER_DAY);

        assert_eq!(age_cutoff(None, now), AgeCutoff::Any);
        assert_eq!(
            age_cutoff(Some(7), now),
            AgeCutoff::WrittenBy(FileTime(3 * TICKS_PER_DAY))
        );
        assert_eq!(age_cutoff(Some(11), now), AgeCutoff::Never);
    } // End of fn age_cutoff_counts_whole_days_back_from_now.

    #[test]
    fn globs_are_case_insensitive_and_keep_star_inside_a_name() {
        let set: GlobSet = compile("t", &["*.tmp".to_owned(), r"cache\**".to_owned()]).unwrap();

        assert!(set.is_match(Path::new("A.TMP")));
        assert!(!set.is_match(Path::new("sub/a.tmp")));
        assert!(set.is_match(Path::new("Cache/x/y")));
        assert!(matches!(
            compile("t", &["a[".to_owned()]),
            Err(PlanError::Glob { .. })
        ));
    } // End of fn globs_are_case_insensitive_and_keep_star_inside_a_name.
} // End of mod tests.
